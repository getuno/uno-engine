#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Step K1, the whole check from a clean tree (docs/K1_HARDENING_REPORT.md §5). On the test server under
# vmm, in a worktree of k1/hardening-1: one QEMU at a time (this script runs them one after another),
# nice, JOBS=4. Every step goes to $LOG/<n>-<name>.log, a summary line per step to $LOG/summary.
# QEMU TCG (SVM, AMD-Vi) and QEMU+KVM with nested VT-x (VMX): NOT hardware.
# Usage: scripts/k1/verify.sh [log dir]     (~2 h; exit 0 only if every step passed)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOG=${1:-$HOME/log/k1/verify}
cd "$ROOT"
rm -rf build out "$LOG"
mkdir -p "$LOG"
export UNO_VMM_PORT_RANGE=${UNO_VMM_PORT_RANGE:-42300-42599}
M="nice -n 10 make JOBS=4"
n=0
fails=0
step() { # name, command...; the step's log is grepped for the lines that say how it went
  name=$1; shift
  n=$((n + 1))
  f=$LOG/$(printf %02d $n)-$name.log
  start=$(date +%s)
  "$@" > "$f" 2>&1
  rc=$?
  what=$(grep -hE '^\[run\] [0-9]+ PASS|^caught|^MISSED|^ERROR|x1-intel-run10 .*PASS|X2.*PASS|PASS$|^identical|^DIFFERENT|^svm/|^vtx/|^all |UNEXPECTED|FAIL:|selfcheck_k1|SMP:' "$f" | tail -8 | tr '\n' ';' | cut -c1-600)
  echo "$name rc=$rc $(($(date +%s) - start))s  $what" >> "$LOG/summary"
  [ $rc = 0 ] || fails=$((fails + 1))
}
step svm-build          $M svm-spike
step svm-run            $M svm-spike-run
step svm-release-build  $M svm-spike SVM_CONFIG=release
step svm-release-run    $M svm-spike-run SVM_CONFIG=release
step svm-smp2-build     $M svm-spike SVM_NODES=2
step svm-smp2-run       $M svm-spike-run SVM_NODES=2 SVM_TIMEOUT=300
step svm-mutants        $M svm-mutants
step amdvi-build        $M amdvi-spike
step amdvi-run          $M amdvi-spike-run
step v5-build           $M v5-amd
step v5-run             $M v5-amd-run
step g1-build           $M g1-bench
step g1-run             $M g1-bench-run
step g1-smp2-build      $M g1-bench G1_NODES=2
step g1-smp2-run        $M g1-bench-run G1_NODES=2
step vtx-mutants        $M vtx-mutants
step x1-build           $M x1-intel
step x1-run10           $M x1-intel-run10
step x2vmx-build        $M x2-vmx
step x2vmx-run          $M x2-vmx-run
step hw-check           $M hw-check
step g1hw-smp10-build   $M g1-hw G1_NODES=10
step g1hw-smp10-rehears $M hw-rehearsal-g1 G1_NODES=10
step x1hw-build         $M x1-hw
step x1hw-rehearsal     $M hw-rehearsal-x1
step vtx-identical      $M vtx-identical
step k1-identical       $M k1-identical
echo "K1 VERIFY: $n steps, $fails failed" >> "$LOG/summary"
cat "$LOG/summary"
[ $fails = 0 ]
