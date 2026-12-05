#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does the G1 self-check K2 (g1/bench.c, selfcheck_k2) notice a kernel without kernel-patches/vtx/0016
# (a failed VM entry leaves the kernel in a sane state), or with one part of it taken out? For each
# mutant: build the G1 kernel (the patch left out with G1_VTX_SKIP, or a mutant from
# tests/vtx/k2-mutants on top with G1_KPATCH_EXTRA) and the benchmark with only its self-checks
# (G1_SELFCHECK_ONLY), run it under QEMU+KVM with nested VT-x and require that selfcheck_k2 says
# "ok":false - or that there is no such record at all (the kernel died or hung before it).
# Nested KVM, NOT hardware.
#   no-0016          the kernel as before vtx/0016 (2 cores): reproduces the defect
#   no-0016-1core    the same on one core
#   k2-no-swapgs     the second swapgs left out (2 cores). On one core it changes nothing visible -
#                    the unicore kernel does not use GS and c_exit_hook() reloads the thread's GS
#                    base - so there is no one-core variant (checked: ok true, 09/10.10.2026)
#   k2-no-host-msrs  the host SYSCALL MSRs not restored (1 core)
#   k2-no-stack      the failure path stays on the stack inside the VCPU object (2 cores, debug
#                    kernel: only its assertion notices; release kernels have none)
#   k2-dl-bit22      exit bit 22 still offered with VMEnter deadlines (1 core, KernelX86VTXDeadline)
# Usage: k2-mutants.sh            (one QEMU at a time; ONLY="k2-no-swapgs ..." runs just these)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TIMEOUT=${K2_MUTANT_TIMEOUT:-180}
rc=0
mutant() { # name, config, nodes, deadline (0/1), skip (vtx numbers) or "", mutant patch name or ""
  m=$1; cfg=$2; nodes=$3; dl=$4; skip=$5; mp=$6
  case " ${ONLY:-$m} " in *" $m "*) ;; *) return ;; esac
  extra=""; [ -n "$mp" ] && extra=$ROOT/tests/vtx/k2-mutants/$mp.patch
  var=$cfg; [ "$nodes" = 1 ] || var=$var-smp$nodes
  [ -n "$skip" ] && var=$var-skip$(echo "$skip" | tr , -)
  [ "$dl" = 1 ] && var=$var-dl
  [ -n "$mp" ] && var=$var-x$mp
  make -C "$ROOT" -s JOBS="${JOBS:-4}" g1-bench G1_CONFIG="$cfg" G1_NODES="$nodes" G1_DEADLINE="$dl" G1_VTX_SKIP="$skip" \
    G1_KPATCH_EXTRA="$extra" G1_CFLAGS=-DG1_SELFCHECK_ONLY >/dev/null 2>&1 || { echo "ERROR  $m: build"; rc=1; return; }
  make -C "$ROOT" -s g1-bench-run G1_CONFIG="$cfg" G1_NODES="$nodes" G1_DEADLINE="$dl" G1_VTX_SKIP="$skip" \
    G1_KPATCH_EXTRA="$extra" G1_TIMEOUT="$TIMEOUT" >/dev/null 2>&1
  log=$ROOT/out/g1/run-$var.log
  rec=$(grep -a -o 'G1|{"bench":"selfcheck_k2".*' "$log" | head -1)
  if [ -z "$rec" ]; then
    echo "caught $m: no selfcheck_k2 record - the kernel died or hung (log out/g1/run-$var.log, last lines below)"
    grep -a -v '^\s*$' "$log" | tail -3 | cut -c1-200 | sed 's/^/         /'
  elif echo "$rec" | grep -q '"ok":false'; then
    echo "caught $m: ok false   $(echo "$rec" | cut -c1-420)"
  else
    echo "MISSED $m: ok true   $(echo "$rec" | cut -c1-420)"
    rc=1
  fi
}
mutant no-0016 release 2 0 0016 ""
mutant no-0016-1core release 1 0 0016 ""
mutant k2-no-swapgs release 2 0 "" k2-no-swapgs
mutant k2-no-host-msrs release 1 0 "" k2-no-host-msrs
mutant k2-no-stack debug 2 0 "" k2-no-stack
mutant k2-dl-bit22 release 1 1 "" k2-dl-bit22
if [ $rc = 0 ]; then echo "[k2-mutants] PASS: every mutant caught (nested KVM, not hardware)"
else echo "[k2-mutants] FAIL"; fi
exit $rc
