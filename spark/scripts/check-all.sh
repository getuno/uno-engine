#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Everything in one command: set the stand up (Linux: scripts/setup-linux.sh), build from whatever
# state the tree is in (a fresh clone included), run every suite and print a PASS/FAIL table.
#
#   scripts/check-all.sh            all suites (make check-all)
#   scripts/check-all.sh --fast     without the JS/Python toolchains and suites (make check-fast)
#   scripts/check-all.sh --list     the suites, nothing is run
#
#   CHECK_ONLY='<regex>'   only the suites whose name matches (setup and sdk always run)
#   CHECK_SKIP='<regex>'   leave these out
#   CHECK_JOBS=6           limit build parallelism (cargo, cmake/ninja, wasmtime compile, go)
#   CHECK_CLEAN=1          remove build outputs first (build/, target*/, guest/*/target, */out)
#   CHECK_OUT=<dir>        logs and summary.md (default build/check-all)
#   CHECK_KVM=0            no KVM variants (default: run them when /dev/kvm is usable)
#   SPARK_SIM_PORT=<port>  port of the native cell-system model (default: any free port)
#   SPARK_S2_PORTS=a-b     ports of the mock console in s2-console (default 41400-41409)
#
# Every suite's full output is in $CHECK_OUT/<suite>.log. A suite passes when its command exits 0,
# its own verdict line is there, nothing failed and at least the baseline number of checks passed
# (the numbers of the reference host: a suite that silently ran fewer checks is a failure).
# Exit status: 0 = every suite passed. QEMU runs take the shared-server lock (scripts/qemu-lock.sh).
# Long: run it with nohup, e.g.  nohup make check-all > check-all.log 2>&1 &
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2
. "$ROOT/scripts/host.sh"
MODE=all; LIST=0
for a in "$@"; do
  case "$a" in
    --fast) MODE=fast ;;
    --list) LIST=1 ;;
    *) echo "usage: scripts/check-all.sh [--fast] [--list]" >&2; exit 2 ;;
  esac
done
OUT="${CHECK_OUT:-$ROOT/build/check-all}"
ONLY="${CHECK_ONLY:-}"; SKIP="${CHECK_SKIP:-}"
if [ -n "${CHECK_JOBS:-}" ]; then
  export CARGO_BUILD_JOBS="$CHECK_JOBS" CMAKE_BUILD_PARALLEL_LEVEL="$CHECK_JOBS" RAYON_NUM_THREADS="$CHECK_JOBS" GOMAXPROCS="$CHECK_JOBS"
fi
KVM=0
if [ "${CHECK_KVM:-1}" = 1 ] && [ "$SPARK_HOST" = linux-x86_64 ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then KVM=1; fi
export MICROKIT_SDK="$SPARK_MICROKIT_SDK"
export SPARK_PROGRESS=1     # the gateway suites print each check as it finishes (visible in the logs)

ROWS=()      # "name|where|verdict|result|baseline|seconds"
NFAIL=0
NKNOWN=0

wanted() { # <name> <always: 0|1>
  [ "$2" = 1 ] && return 0
  if [ -n "$ONLY" ] && ! printf '%s\n' "$1" | grep -Eq -- "$ONLY"; then return 1; fi
  if [ -n "$SKIP" ] && printf '%s\n' "$1" | grep -Eq -- "$SKIP"; then return 1; fi
  return 0
}

# Parsers: print "<passed> <failed> <verdict line present: 1|0> [<extra passed>]" for a log.
count_gw() {    # spark-gw suites: markdown rows "| check | PASS | detail |", verdict "ALL PASS";
                # sel4check/sel4comp add end-of-run rows without a detail ("| watchdog alive | PASS |")
  local p f x v=0
  p=$(grep -c -E '^\| [^|]+ \| PASS \| ' "$1"); f=$(grep -c -E '^\| [^|]+ \| \*\*FAIL\*\* \|' "$1")
  x=$(grep -c -E '^\| [^|]+ \| PASS \|$' "$1")
  grep -q '^ALL PASS$' "$1" && v=1
  echo "$p $f $v $x"
}
count_cargo() { # cargo test: "test result: ok. N passed; M failed; ..."
  awk '/^test result:/ { p += $4; f += $6; n++ } END { printf "%d %d %d\n", p, f, (n > 0) }' "$1"
}
count_cells() { # cells spike: one "ISOLATION PASS|FAIL" per test, "CELLS SPIKE DONE" at the end
  local p f v=0
  p=$(tr -d '\r' < "$1" | grep -a -c '^ISOLATION PASS'); f=$(tr -d '\r' < "$1" | grep -a -c -E '^ISOLATION FAIL|CELLMGR FATAL')
  tr -d '\r' < "$1" | grep -a -q '^CELLS SPIKE DONE' && v=1
  echo "$p $f $v"
}
count_hw() {    # hw/tests: "  ok   ..." / "  FAIL ...", verdict "N passed, 0 failed"-like last line
  local p f; p=$(grep -c -E '^  ok  ' "$1"); f=$(grep -c -E '^  FAIL ' "$1")
  echo "$p $f 1"
}
count_none() { echo "0 0 1"; }

# Known failures: a suite listed here that fails in exactly this way (this many failed checks, each
# matching the pattern, everything else passed) is reported as KNOWN and does not fail the run;
# any other failure of it does. Each entry has its reason beside it; nothing is
# skipped or loosened in the suite itself.
#   KNOWN_N_<suite, _ for ->    failed checks
#   KNOWN_RE_<suite>            regex every one of its FAIL rows matches
#   KNOWN_WHY_<suite>           one line for the table
# (No entries now. The one there was — sel4check under KVM, "kernel backstop", a race at native
# speed — is gone: the tariff-exact check accepts either mechanism under KVM and a second check
# proves the backstop by itself with a load several times limit + grace.)

# step <name> <where> <kind[:marker regex]> <baseline: min passed, or -> <always 0|1> <command...>
step() {
  local name=$1 where=$2 kind=$3 base=$4 always=$5; shift 5
  wanted "$name" "$always" || return 0
  if [ "$LIST" = 1 ]; then printf '%-24s %-22s %s\n' "$name" "$where" "$*"; return 0; fi
  local log="$OUT/$name.log" t0 rc dt p f v verdict result marker=
  case "$kind" in *:*) marker=${kind#*:}; kind=${kind%%:*} ;; esac
  printf '=== [%s] %s (%s): %s\n' "$(date -u +%H:%M:%S)" "$name" "$where" "$*"
  t0=$(date +%s)
  "$@" >"$log" 2>&1 </dev/null; rc=$?
  dt=$(( $(date +%s) - t0 ))
  local x=
  read -r p f v x <<<"$("count_$kind" "$log")"
  verdict=PASS
  [ "$rc" = 0 ] || verdict=FAIL
  [ "$v" = 1 ] || verdict=FAIL
  [ "$f" = 0 ] || verdict=FAIL
  if [ -n "$marker" ] && ! tr -d '\r' < "$log" | grep -a -Eq -- "$marker"; then verdict=FAIL; fi
  if [ "$kind" = none ]; then
    result=$([ "$verdict" = PASS ] && echo ok || echo "exit $rc")
  else
    result="$p/$((p + f))"
    [ -n "$x" ] && [ "$x" != 0 ] && result="$result +$x"
    if [ "$base" != - ] && [ "$p" -lt "$base" ]; then verdict=FAIL; result="$result (baseline $base)"; fi
    [ "$rc" = 0 ] || result="$result, exit $rc"
  fi
  local ks="${name//-/_}" kn kre kwhy
  kn="KNOWN_N_$ks"; kre="KNOWN_RE_$ks"; kwhy="KNOWN_WHY_$ks"
  kn=${!kn:-}; kre=${!kre:-}; kwhy=${!kwhy:-}
  if [ -n "$kn" ]; then
    if [ "$v" = 0 ] && [ "$f" = "$kn" ] && { [ "$base" = - ] || [ "$p" -ge $((base - kn)) ]; } \
         && [ "$(grep -E '\*\*FAIL\*\*' "$log" | grep -c -E -- "$kre")" = "$kn" ] && ! grep -q 'TIMEOUT' "$log"; then
      verdict=KNOWN; result="$p/$((p + f))${x:+ +$x}: $kwhy"
    fi
  fi
  case "$verdict" in PASS|KNOWN) ;; *) NFAIL=$((NFAIL + 1)) ;; esac
  [ "$verdict" = KNOWN ] && NKNOWN=$((NKNOWN + 1))
  ROWS+=("$name|$where|$verdict|$result|$base|$dt")
  printf '    %s  %s  (%d s)  %s\n' "$verdict" "$result" "$dt" "$log"
  if [ "$verdict" = FAIL ]; then tr -d '\r' < "$log" | grep -a -v '^\[check\] PASS' | tail -15 | sed 's/^/    | /'; fi
}

if [ "$LIST" = 0 ]; then
  if [ "${CHECK_CLEAN:-0}" = 1 ]; then
    rm -rf build target target-e2e target-cells cells/out cell-system/out guest/*/target
  fi
  mkdir -p "$OUT"
  rm -f "$OUT/summary.md"      # logs of suites not run this time stay
  echo "check-all ($MODE) on $SPARK_HOST, $(git rev-parse --short HEAD 2>/dev/null || echo '?')$(git diff --quiet 2>/dev/null || echo ' +local changes'), logs in $OUT"
fi

FULL=$([ "$MODE" = all ] && echo 1 || echo 0)
TCG="QEMU TCG"; KVMW="QEMU KVM"; HOSTW="host"
# The gateway's suites (gw_native, gw_sel4, gw_net) live in scripts/check-gw.steps with gw.mk, internal
GW=0
if [ -f scripts/check-gw.steps ] && [ -f gw.mk ]; then . scripts/check-gw.steps; GW=1; fi

# --- the stand ---------------------------------------------------------------------------------
if [ "$SPARK_HOST" = linux-x86_64 ]; then
  if [ "$FULL" = 1 ]; then step setup "$HOSTW" none - 1 scripts/setup-linux.sh
  else step setup "$HOSTW" none - 1 scripts/setup-linux.sh --core; fi
  . "$ROOT/scripts/host.sh"     # PATH again: what setup has just installed (node, qemu-system-aarch64, rustup)
fi
# Patched Microkit SDK with our x86_64 kernel. Built when missing or built from other patches (the
# stamp make-sdk.sh leaves); vendor/ may be shared between worktrees, so it is not rebuilt for
# nothing (CHECK_SDK=rebuild forces).
sdk_stale() {
  [ "${CHECK_SDK:-}" = rebuild ] && return 0
  [ -x "$SPARK_CELLS_SDK/bin/microkit" ] && [ -f "$SPARK_CELLS_SDK/board/x86_64_generic/release/elf/sel4_32.elf" ] \
    && [ -f "$SPARK_CELLS_SDK/board/qemu_virt_aarch64/release/elf/initialiser.elf" ] || return 0
  [ "$(cat "$SPARK_CELLS_SDK/.spark-built-from" 2>/dev/null)" != "$(cat cells/patches/*.patch cells/scripts/make-sdk.sh | shasum -a 256 | cut -d' ' -f1)" ]
}
if [ "$LIST" = 1 ] || sdk_stale; then step sdk "$HOSTW" none - 1 cells/scripts/make-sdk.sh; fi

# --- native: the gateway with in-process cells (S1-A..C) ----------------------------------------
if [ "$GW" = 1 ]; then gw_native
else
  # the node's host crates without the gateway (gw.mk and scripts/check-gw.steps are not in this tree)
  step unit        "$HOSTW" cargo 106 0 cargo test -p spark-proto -p spark-core -p spark-manifest -p spark-signer -p spark-deploy
  step core-no-std "$HOSTW" none - 0 cargo check -p spark-core --features component --target aarch64-unknown-none
fi

# --- seL4 in QEMU: the cells spike (isolation) ---------------------------------------------------
step cells-aarch64 "$TCG" cells 13 0 make -C cells run CONFIG=release WASM=1
step cells-x86_64  "$TCG" cells 13 0 make -C cells run BOARD=x86_64_generic CONFIG=release WASM=1
[ "$KVM" = 1 ] && step cells-x86_64-kvm "$KVMW" cells 13 0 env QEMU_ACCEL=kvm make -C cells run BOARD=x86_64_generic CONFIG=release WASM=1

[ "$GW" = 0 ] || gw_sel4

# --- the gateway on the network (docs/NET_PHASE2.md): TCP through the emulated Intel NIC, broker PD, channel
# protection; q35 + intel-iommu + igb, local ports NETCHECK_PORT..+2 (default 41500) ------------------------
step link-unit     "$HOSTW" cargo 26 0 sh -c 'cargo test -p spark-link --features std && cargo test -p spark-bmsg --features proto'
step netlog-test   "$HOSTW" none:'^NETLOG TEST PASS' - 0 make -C netlog test
step broker-net-test "$HOSTW" none:'^BROKER NET TEST PASS' - 0 make -C cell-system BOARD=x86_64_generic SPARK_LINK=net broker-test
[ "$GW" = 0 ] || gw_net
# An image with a device on a machine whose kernel runs without an IOMMU (docs/IOMMU_GATE.md): q35 without
# intel-iommu, with a DMAR table the kernel rejects, with disable_iommu. netlog leaves the NIC alone and says so;
# the cell manager does not start (and starts with the development key)
step netlog-noiommu "$TCG" none:'^NETCHECK noiommu .*: PASS' - 0 make -C netlog check-noiommu
step iommu-gate     "$TCG" none:'^GATECHECK devkey .*: PASS' - 0 make iommu-gate-check

# --- S0: Wasmtime/wasmi in a static PD, isolation probe, network demo ----------------------------
step s0-hello      "$TCG" none:'^hello, world' - 0 sh -c 'make -C hello BUILD_DIR="$PWD/build/hello" MICROKIT_BOARD=qemu_virt_aarch64 MICROKIT_CONFIG=debug LLVM=True && scripts/run-qemu.sh build/hello/loader.img 20 "hello, world"'
step s0-wasmi      "$TCG" none:'^BENCH total_since_reset_us [0-9]' - 0 make run CONFIG=debug
step s0-wasmtime   "$TCG" none:'^BENCH total_since_reset_us [0-9]' - 0 make run CONFIG=release RUNTIME=wasmtime
step s0-x86_64     "$TCG" none:'^BENCH total_since_reset_us [0-9]' - 0 make run BOARD=x86_64_generic CONFIG=debug RUNTIME=wasmtime
step s0-native     "$HOSTW" none:'^BENCH ' - 0 make native
step s0-isolation  "$TCG" none:'^SPARK isolation probe done' - 0 make -C isolation run NSLOTS=4 CONFIG=release
[ "$FULL" = 1 ] && step s0-net "$TCG" none:'^first response: .*200 OK' - 0 sh -c 'make net CONFIG=debug && make net-test'

# --- fuzz targets of the trusted side's parsers (fuzz/, internal): seeds, saved corpus, fixed mutations
[ ! -f fuzz/targets.mk ] || step fuzz-smoke    "$HOSTW" none:'^FUZZ SMOKE PASS' - 0 make fuzz-smoke

# --- the hardware scripts' offline checks and batch 1 (internal: hw/ is not in the public tree)
[ ! -f hw/check-all.steps ] || . hw/check-all.steps

[ "$LIST" = 1 ] && exit 0

# --- summary ---------------------------------------------------------------------------------------
{
  echo "## check-all ($MODE): $([ "$NFAIL" = 0 ] && echo "ALL SUITES PASS" || echo "$NFAIL SUITE(S) FAILED")$([ "$NKNOWN" = 0 ] || echo ", $NKNOWN with a known failure")"
  echo
  echo "$(date -u '+%Y-%m-%d %H:%M UTC'), $SPARK_HOST, commit $(git rev-parse --short HEAD 2>/dev/null || echo '?')$(git diff --quiet 2>/dev/null || echo ' +local changes')"
  echo
  echo "| suite | where | verdict | passed/total | baseline (Mac) | time, s |"
  echo "|---|---|---|---|---|---|"
  for r in "${ROWS[@]}"; do
    IFS='|' read -r name where verdict result base dt <<<"$r"
    echo "| $name | $where | $([ "$verdict" = FAIL ] && echo '**FAIL**' || echo "$verdict") | $result | $base | $dt |"
  done
} > "$OUT/summary.md"
echo
cat "$OUT/summary.md"
[ "$NFAIL" = 0 ]
