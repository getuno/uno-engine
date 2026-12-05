#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# uno-vmm X2: build and run the whole X2 matrix in QEMU TCG (emulation, NOT hardware), every run
# X2_REPEAT times (default 2), and print one summary line per run plus the hotplug times.
#   smp 4 VCPUs, smp 2, smp 1 (single-VCPU path), hotplug (8 possible, 2 online), and with
#   X2_CHECK_VMX=1 also x2-vmx and the same matrix on Intel VT-x (x2-vmx-smp 4/2/1,
#   x2-vmx-hotplug; needs nested KVM on an Intel host, not hardware).
# Usage (from the top of the repo): scripts/x2/check.sh     or    make x2-check
# Logs: out/x2/check/<run>.log (make output) and out/x2/run-*.log (console of the last run).
set -u
cd "$(dirname "$0")/../.."
R=${X2_REPEAT:-2}
D=out/x2/check
mkdir -p "$D"
MAKE=${MAKE:-make}
SUM=$D/summary.txt
: > "$SUM"
fails=0

note() { echo "$*" | tee -a "$SUM"; }

# one configuration: <label> <build goal> <run goal> [make variables...]
one() {
  label=$1; build=$2; run=$3; shift 3
  if ! $MAKE --no-print-directory "$build" "$@" > "$D/$label-build.log" 2>&1; then
    note "X2CHECK $label build FAIL (log $D/$label-build.log)"
    tail -20 "$D/$label-build.log"
    fails=$((fails + R))
    return
  fi
  i=1
  while [ "$i" -le "$R" ]; do
    t0=$(date +%s)
    $MAKE --no-print-directory "$run" "$@" > "$D/$label-run$i.log" 2>&1
    rc=$?
    t=$(( $(date +%s) - t0 ))
    cp "$(ls -t out/x2/run-*.log | head -1)" "$D/$label-console$i.log" 2>/dev/null
    if [ $rc -eq 0 ]; then
      note "X2CHECK $label run $i/$R PASS in ${t} s"
    else
      note "X2CHECK $label run $i/$R FAIL in ${t} s: $(grep -a -m1 -E '\[qemu_run\] FAIL|rror' "$D/$label-run$i.log" | cut -c1-240)"
      fails=$((fails + 1))
    fi
    grep -a -E 'X2PLUG_OK|X2UNPLUG_OK|X2CYCLE_OK|X2 MARK' "$D/$label-run$i.log" | sed "s/^/  [$label $i] /" >> "$SUM"
    i=$((i + 1))
  done
}

# X2_CHECK_SVM=0: leave out the AMD SVM matrix (QEMU TCG), e.g. for a VMX-only change with X2_CHECK_VMX=1
if [ "${X2_CHECK_SVM:-1}" = 1 ]; then
  one smp4 x2-smp x2-smp-run
  one smp2 x2-smp x2-smp-run X2_VCPUS=2 X2_ONLINE=2
  one smp1 x2-smp x2-smp-run X2_VCPUS=1 X2_ONLINE=1
  one hotplug x2-hotplug x2-hotplug-run
fi
# X2_CHECK_SVM_SMP=1: seL4 on 4 host cores (QEMU -smp 4, multi-threaded TCG), VCPU threads on cores
# 1, 2, 3, 1 (VCPU 0 and 3 share core 1), core 0 for the VMM's main thread, the drivers and the host
# device interrupts; guest timers through the timer driver called from the VCPU threads
# (kernel-patches/svm/0013), and with deadlines on VMEnter. A guest on core 0 breaks under QEMU TCG -
# an emulator defect, docs/SMP_MULTICORE_REPORT.md 6.1. Not in the default matrix: TCG with 4 threads
# is slow, and AMD on several host cores is not hardware-tested.
if [ "${X2_CHECK_SVM_SMP:-0}" = 1 ]; then
  one smp4-4cores x2-smp x2-smp-run X2_NODES=4 X2_DEADLINE=0
  one smp4-4cores-deadline x2-smp x2-smp-run X2_NODES=4
  one hotplug-4cores x2-hotplug x2-hotplug-run X2_NODES=4
fi
if [ "${X2_CHECK_VMX:-0}" = 1 ]; then
  # Intel VT-x, nested KVM (docs/X2_VMX_SMP_REPORT.md): the X1 VMM on the X2 libvmm (one VCPU),
  # then the X2 VMM with 4 / 2 / 1 VCPUs and hotplug
  one vmx x2-vmx x2-vmx-run
  one vmx-smp4 x2-vmx-smp x2-vmx-smp-run
  one vmx-smp2 x2-vmx-smp x2-vmx-smp-run X2_VCPUS=2 X2_ONLINE=2
  one vmx-smp1 x2-vmx-smp x2-vmx-smp-run X2_VCPUS=1 X2_ONLINE=1
  one vmx-hotplug x2-vmx-hotplug x2-vmx-hotplug-run
  # seL4 on 4 host cores, VCPU threads spread over them: HLT exits, a halted VCPU's timeouts go to the
  # timer driver from VCPU threads on cores 1-3 (kernel-patches/svm/0013); VCPUs on and off at run time
  one vmx-smp4-4cores x2-vmx-smp x2-vmx-smp-run X2V_NODES=4
  one vmx-hotplug-4cores x2-vmx-hotplug x2-vmx-hotplug-run X2V_NODES=4
  # the same with HLT kept in the guest (as the hardware image x1smp4)
  one vmx-smp4-4cores-hltin x2-vmx-smp x2-vmx-smp-run X2V_NODES=4 X2V_HLT_EXIT=0
fi

echo "---- summary (QEMU TCG emulation / nested KVM for vmx*, not hardware) ----"
cat "$SUM"
if [ $fails -eq 0 ]; then echo "X2CHECK: PASS"; else echo "X2CHECK: FAIL ($fails failed)"; exit 1; fi
