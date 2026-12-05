#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm step MC (docs/SMP_MULTICORE_REPORT.md): the whole check, from a clean tree, on the Intel
# test server under the user vmm. Nested KVM (VT-x) / QEMU TCG (SVM), NOT hardware.
# One QEMU at a time; ~2 h. Usage: scripts/mc/verify.sh <log dir>     (MC_QUICK=1: without x2-check)
#  1. root of the hang, VMM level: X2 on VT-x, 4 VCPUs on 4 host cores with HLT exits, the kernel
#     WITHOUT svm/0013 and with the diagnostic print: must hang right after the guest starts, after
#     the line "UNO-DIAG ... timer_driver now belongs to core N ... core N runs idle_thread"
#  2. the same kernel WITH svm/0013 (+ the print): must pass; the print shows the same moves
#  3. root of the hang, kernel level: G1 self-check MC on 2 cores (a passive server called from core 1)
#     and K1 (incl. the event re-queue of vtx/0012), with and without the patches (mutants svm0013,
#     0012; and the K1 mutants 0008-0011 again)
#  4. G1 on 3 cores (two VCPUs of one VM, unmap) and the hardware rehearsal of G1 on 10 cores
#  5. SVM spike (TCG): 1 core and 2 cores, the event re-queue check (svm/0005) and its mutant
#  6. make X2_CHECK_VMX=1 x2-check: AMD matrix + AMD on 4 host cores; VMX matrix + 4 host cores with
#     HLT exits, hotplug on 4 host cores, HLT in the guest on 4 host cores; every run twice
#  7. x1-intel-run10 (the one-VCPU X1 VMM, regression) and the x1smp4 rehearsal
#  8. mc-identical: which kernels svm/0013 and vtx/0012 change (byte for byte)
set -u
cd "$(dirname "$0")/../.."
L=${1:?log dir}
mkdir -p "$L"
S=$L/summary
: > "$S"
M="nice -n 10 make JOBS=${JOBS:-4}"
export UNO_VMM_PORT_RANGE=${UNO_VMM_PORT_RANGE:-42300-42599}
fails=0
step() { # name, command...
  n=$1; shift
  t0=$(date +%s)
  if sh -c "$*" > "$L/$n.log" 2>&1; then r=PASS; else r=FAIL; fails=$((fails + 1)); fi
  echo "$(date -u +%H:%M) $n: $r ($(( $(date +%s) - t0 )) s)" | tee -a "$S"
}
git log --oneline -1 | tee -a "$S"
rm -rf build out

N4="X2V_NODES=4 X2V_HLT_EXIT=1"
# 1. must hang (the run fails on its timeout) and print the move to an idle core first
step hang-without-svm0013 "$M x2-vmx-smp $N4 X2V_KSKIP=svm/0013 X2V_KDIAG=1 && \
  ! X2V_TIMEOUT=120 $M x2-vmx-smp-run $N4 X2V_KSKIP=svm/0013 X2V_KDIAG=1 && \
  grep -a -q 'UNO-DIAG core [0-9]: running thread timer_driver now belongs to core [0-9], queued there; core [0-9] runs idle_thread' \
    out/x2/run-vmx-smp-n4-nosvm0013-kdiag.log && \
  ! grep -a -q 'virtio_blk virtio' out/x2/run-vmx-smp-n4-nosvm0013-kdiag.log"
grep -a 'UNO-DIAG' out/x2/run-vmx-smp-n4-nosvm0013-kdiag.log | head -5 > "$L/hang-without-svm0013.diag" 2>/dev/null
# 2. with the fix: passes, the same moves happen
step pass-with-svm0013-diag "$M x2-vmx-smp $N4 X2V_KDIAG=1 && $M x2-vmx-smp-run $N4 X2V_KDIAG=1"
grep -a -c 'UNO-DIAG' out/x2/run-vmx-smp-n4-kdiag.log > "$L/pass-with-svm0013.diag-count" 2>/dev/null
# 3. kernel level
step g1-2cores-selfchecks "$M g1-bench G1_NODES=2 G1_CFLAGS=-DG1_SELFCHECK_ONLY && \
  { $M g1-bench-run G1_NODES=2 G1_TIMEOUT=150 || true; } && \
  grep -a -q '\"bench\":\"selfcheck_mc\",\"ok\":true' out/g1/run-release-smp2.log && \
  grep -a -q '\"events_requeued\":true' out/g1/run-release-smp2.log && \
  grep -a -q '\"bench\":\"selfcheck_k1\",\"ok\":true' out/g1/run-release-smp2.log"
grep -a -o 'G1|{"bench":"selfcheck_mc".*' out/g1/run-release-smp2.log > "$L/g1-2cores-mc.json" 2>/dev/null
step vtx-mutants "sh scripts/vtx/mutants.sh release"
# 4. G1 in full on 3 cores; the hardware image of the batch (run 1) on 10 cores, rehearsal
step g1-3cores "$M g1-bench G1_NODES=3 && $M g1-bench-run G1_NODES=3 && \
  grep -q '\"smp_unmap_ok\":true' out/g1/run-release-smp3.log && grep -q '\"smp_vcpus\":2' out/g1/run-release-smp3.log && \
  grep -q '\"bench\":\"selfcheck_mc\",\"ok\":true' out/g1/run-release-smp3.log"
step g1-hw-smp10 "$M g1-hw G1_NODES=10 && $M hw-rehearsal-g1 G1_NODES=10 && \
  grep -q 'selfcheck K1: WBINVD exits, controls ok, CR2 kept, SMP ok' out/hw/g1-release-smp10-screen-p1.txt && \
  grep -q 'selfcheck K1: injected events kept' out/hw/g1-release-smp10-screen-p1.txt && \
  grep -q 'selfcheck MC: passive server on 2 cores ok, 2000 calls' out/hw/g1-release-smp10-screen-p1.txt"
cp out/hw/g1-release-smp10-screen-p1.txt "$L/" 2>/dev/null
# 5. SVM spike
step svm-spike "$M svm-spike && $M svm-spike-run && grep -a -q 'PASS event re-queue: an injected #GP' build/svm/run-debug.log"
step svm-spike-2cores "$M svm-spike SVM_NODES=2 && $M svm-spike-run SVM_NODES=2"
step svm-mutant-event-requeue "ONLY=no-event-requeue SPARK_ENGINE=\$PWD/vendor/spark sh scripts/svm/mutants.sh build/svm-mutants"
# 6. X2 matrix
if [ "${MC_QUICK:-0}" != 1 ]; then
  step x2-check "X2_CHECK_VMX=1 $M x2-check"
  cp out/x2/check/summary.txt "$L/x2-check.summary" 2>/dev/null
fi
# 7. regression
step x1-intel-run10 "$M x1-intel && $M x1-intel-run10"
step x1-hw-smp "$M x1-hw-smp && $M hw-rehearsal-x1smp"
# 8. byte for byte
step mc-identical "$M mc-identical"
echo "---- $S ----"
cat "$S"
if [ $fails = 0 ]; then echo "MC VERIFY: PASS"; else echo "MC VERIFY: FAIL ($fails)"; exit 1; fi
