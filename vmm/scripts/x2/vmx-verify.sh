#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm X2 on Intel VT-x: the whole check of the step (docs/X2_VMX_SMP_REPORT.md), from a clean
# tree, on the Intel reference machine under the user vmm. Nested KVM / QEMU TCG, NOT hardware.
# One QEMU at a time; ~1 h. Usage: scripts/x2/vmx-verify.sh <log dir>
#   1. make X2_CHECK_VMX=1 x2-check   SVM matrix (TCG) + VMX: x2-vmx, x2-vmx-smp 4/2/1 VCPUs,
#                                     x2-vmx-hotplug, 4 VCPUs on 4 host cores; every run twice
#   2. G1 self-check K1 on 3 cores: two VCPUs of one VM on cores 1 and 2, a page unmapped on core 0
#      (g1-bench-run G1_NODES=3), and the kernel without vtx/0011 must be caught (vtx-mutants)
#   3. the hardware image x1smp4 (10 guests with 4 VCPUs each) and its rehearsal (OVMF -> GRUB)
#   4. regression of the one-VCPU hardware image x1 (x1/hw changed): x1-hw + hw-rehearsal-x1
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
step x2-check "X2_CHECK_VMX=1 $M x2-check"
cp out/x2/check/summary.txt "$L/x2-check.summary" 2>/dev/null
step g1-3cores "$M g1-bench G1_NODES=3 && $M g1-bench-run G1_NODES=3 && grep -q '\"smp_unmap_ok\":true' out/g1/run-release-smp3.log && grep -q '\"smp_vcpus\":2' out/g1/run-release-smp3.log"
step vtx-mutant-0011-2vcpu "ONLY='0011 0011-2vcpu' sh scripts/vtx/mutants.sh release"
step x1-hw-smp "$M x1-hw-smp && $M hw-rehearsal-x1smp"
cp out/hw/x1smp4-screen.txt "$L/" 2>/dev/null
step x1-hw "$M x1-hw && $M hw-rehearsal-x1"
echo "---- $S ----"
cat "$S"
if [ $fails = 0 ]; then echo "VMX-SMP VERIFY: PASS"; else echo "VMX-SMP VERIFY: FAIL ($fails)"; exit 1; fi
