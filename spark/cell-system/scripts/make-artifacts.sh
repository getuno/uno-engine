#!/bin/bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# AOT-compile the WASI guests for a cell target (NOT the build host): the cell's Wasmtime engine
# rejects a darwin artifact. Same engine flags as the cell runtime (root Makefile WT_FLAGS + epoch).
# Usage: scripts/make-artifacts.sh <aarch64|x86_64>
set -eu
ARCH="${1:-aarch64}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
case "$ARCH" in
  aarch64) TGT=aarch64-unknown-none; OUT="$ROOT/build/sel4-aarch64" ;;
  x86_64)  TGT=x86_64-unknown-none;  OUT="$ROOT/build/sel4-x86_64" ;;
  *) echo "arch must be aarch64 or x86_64" >&2; exit 2 ;;
esac
. "$ROOT/scripts/host.sh"
WT="$SPARK_WASMTIME_CLI"
mkdir -p "$OUT"
# Every artifact the gateway deploys is made by the deploy front (crates/spark-deploy,
# docs/DEPLOY_CHECK.md): the deploy check (no start function), then the pinned compiler with the
# cell's engine flags (component model on for a component). It has no option that skips the check.
DEPLOY="${SPARK_DEPLOY:-${CARGO_TARGET_DIR:-$ROOT/target}/debug/spark-deploy}"
[ -x "$DEPLOY" ] || (cd "$ROOT" && cargo build -q -p spark-deploy) || exit 1
aot() { "$DEPLOY" build --target "$TGT" "$1" -o "$2"; }
# What the deploy front gives the compiler, for the two test fixtures below that are made around it: the cell's
# engine flags and the CPU features of the target (x86_64: SSE3..SSE4.2 — an x86_64 cell executes no other code).
ENGINE_FLAGS="-O signals-based-traps=n -O memory-reservation=0 -O memory-guard-size=0 \
  -O memory-reservation-for-growth=0 -O memory-init-cow=n \
  -W concurrency-support=n -W threads=n -W shared-everything-threads=n -W component-model=n \
  -W gc-support=n -W gc=n -W function-references=n -W exceptions=n -W stack-switching=n \
  -W epoch-interruption=y"
CPU_FLAGS="$("$DEPLOY" cpu-flags "$TGT")"
H="$ROOT/guest/hostfns/target/wasm32-unknown-unknown/release/spark_guest_hostfns.wasm"
# hostfns.wasm goes along: the deploy-path row of sel4check builds it again through the same path.
[ -f "$H" ] && cp "$H" "$OUT/hostfns.wasm" && aot "$OUT/hostfns.wasm" "$OUT/hostfns.cwasm"
# Start-up fixtures (guest/start-loop): the binaries the deploy check must refuse, and a reactor with
# an endless _initialize (guest code: the deploy path accepts it).
for g in start-loop nested-start heavy-start init-loop; do "$DEPLOY" wat2wasm "$ROOT/guest/start-loop/$g.wat" "$OUT/$g.wasm"; done
aot "$OUT/init-loop.wasm" "$OUT/init-loop.cwasm"
# TEST FIXTURE ONLY, around the deploy check: the module with an endless start function, compiled
# with the bare compiler (`spark-deploy build` refuses it). sel4check loads it to prove that the
# start-up allowance stops a start function that got through anyway. Nothing else may be built so.
# shellcheck disable=SC2086
"$WT" compile --target "$TGT" $CPU_FLAGS $ENGINE_FLAGS "$OUT/start-loop.wasm" -o "$OUT/unchecked-start-loop.cwasm" \
  && echo "TEST FIXTURE (unchecked): start-loop -> $OUT/unchecked-start-loop.cwasm"
# TEST FIXTURE ONLY, x86_64: the test guest compiled for plain x86_64, without those CPU features — what the
# deploy path made earlier and what a bare `wasmtime compile` makes. In a cell its float rounding gave
# wrong answers; sel4check loads it to prove that the cell now refuses to execute it (crates/spark-core/src/x86abi.rs).
rm -f "$OUT/hostfns-plain-cpu.cwasm"
if [ -n "$CPU_FLAGS" ] && [ -f "$OUT/hostfns.wasm" ]; then
  # shellcheck disable=SC2086
  "$WT" compile --target "$TGT" $ENGINE_FLAGS "$OUT/hostfns.wasm" -o "$OUT/hostfns-plain-cpu.cwasm" \
    && echo "TEST FIXTURE (plain x86_64, the cell must refuse it): hostfns -> $OUT/hostfns-plain-cpu.cwasm"
fi
rm -f "$OUT/start-loop.cwasm"    # its name before the deploy check: never leave an old one around
GUESTS="rust-hello c-hello go-hello"
[ "${SPARK_SKIP_GO:-0}" = 1 ] && GUESTS="rust-hello c-hello"
for g in $GUESTS; do
  [ -f "$ROOT/build/native/$g.wasm" ] && aot "$ROOT/build/native/$g.wasm" "$OUT/$g.cwasm"
done
# Components (JS on StarlingMonkey, Python on CPython) for `sel4comp`, if `make s1-comp-guests` built
# them. SPARK_SKIP_GO=1 / SPARK_COMP=0 skip the big ones. SPARK_COMP_AOT=1 adds JS with weval AOT
# (js-hello-aot: 40% more machine code than js-hello; `sel4comp` takes it only when asked, SPARK_LANGS).
if [ "${SPARK_COMP:-1}" = 1 ]; then
  COMPS="js-hello py-hello"
  [ "${SPARK_COMP_AOT:-0}" = 1 ] && COMPS="$COMPS js-hello-aot"
  for g in $COMPS; do
    W="$ROOT/build/comp/$g.wasm"
    [ -f "$W" ] && aot "$W" "$OUT/$g.cwasm"
  done
fi
true
