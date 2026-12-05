#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does the SVM spike test notice a kernel that leaves stale guest translations behind? Build the
# spike kernel with one deliberate defect at a time (applied to a private copy of the prepared
# source, never to the patches) and require that the run FAILS on the check that guards against it.
# QEMU TCG drops the guest's cached translations at every VMRUN, so "the access faults" passes with
# or without a flush; the [TLB] checks look at what the kernel asked the CPU to do (TLB_CONTROL and
# the ASID of the VMRUN after the change) - that is what these defects must trip.
# Usage: mutants.sh <work dir>      (debug kernel; one QEMU at a time; ONLY="name ..." runs just these)
set -u
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KOPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON"
EPT=src/arch/x86/kernel/ept.c
OBJ=src/arch/x86/object/objecttype.c
SVM=src/arch/x86/object/svm.c
THREAD=src/kernel/thread.c
CTRAPS=src/arch/x86/c_traps.c
DL="-DKernelX86SVMDeadline=ON"
rc=0
mutant() { # name, file, sed expression, check that must fail [, cores [, extra kernel options]]
  name=$1; file=$2; expr=$3; want=$4; nodes=${5:-1}
  kopts="$KOPTS ${6:-}"; run_extra=""
  if [ "$nodes" != 1 ]; then kopts="$KOPTS -DKernelMaxNumNodes=$nodes -DKernelNumDomains=1"; run_extra="-smp $nodes"; fi
  case " ${ONLY:-$name} " in *" $name "*) ;; *) return ;; esac
  rm -rf "$W/src" "$W/k"
  "$ROOT/scripts/svm/prepare-src.sh" "$W/src" >/dev/null || { echo "ERROR  $name: prepare"; rc=1; return; }
  cp "$W/src/$file" "$W/before.c"
  sed -i "$expr" "$W/src/$file"
  if cmp -s "$W/src/$file" "$W/before.c"; then echo "ERROR  $name: the edit did not apply"; rc=1; return; fi
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/src" "$W/k" debug $kopts >/dev/null 2>&1 ||
    { echo "ERROR  $name: kernel build"; rc=1; return; }
  "$ROOT/scripts/svm/build-test.sh" "$W/k" "$W/test.elf" >/dev/null 2>&1 || { echo "ERROR  $name: test build"; rc=1; return; }
  # shellcheck disable=SC2086
  python3 -I "$ROOT/tests/svm/run.py" "$W/k/sel4_32.elf" "$W/test.elf" "$W/$name.log" 240 $run_extra >/dev/null 2>&1
  if grep -qF "[svm] FAIL $want" "$W/$name.log"; then
    echo "caught $name: FAIL \"$want\" ($(grep -c '^\[svm\] FAIL' "$W/$name.log") checks failed, $(grep -c '^\[svm\] PASS' "$W/$name.log") passed)"
  else
    echo "MISSED $name: expected FAIL \"$want\""; grep -E '^\[svm\] (FAIL|PASS \[TLB\])|SVM SPIKE' "$W/$name.log" | tail -8; rc=1
  fi
}
mkdir -p "$W"
# 1. Page_Unmap / deleting a mapped frame cap clears the NPT entry but requests no flush
#    (the state before kernel-patches/svm/0008)
mutant no-unmap-flush $EPT '/^void unmapEPTPage(/,/^}/ s/^    invept(find_ret.ept);$/    (void)find_ret;/' \
  "[TLB] the VMRUN after Page_Unmap flushes"
# 2. deleting an NPT root requests no flush (the state before kernel-patches/svm/0009)
mutant no-root-flush $OBJ 's/^            invept((ept_pml4e_t \*)cap_ept_pml4_cap_get_capPML4BasePtr(cap));$//' \
  "[TLB] after the NPT root is deleted and retyped"
# 3. the test itself: a kernel that flushes at every VMRUN would make "[TLB]" pass for any reason;
#    the check requires the VMRUN before the change NOT to flush
mutant always-flush $SVM 's/= __atomic_exchange_n(&svm_flush_all\[cpu\], false, __ATOMIC_SEQ_CST) ?$/= 1 ?/' \
  "[TLB] the VMRUN after Page_Unmap flushes"
# 4. multi-core: the flush is requested, but a core running a guest right now is not made to exit
#    (the state before kernel-patches/svm/0010)
mutant no-smp-kick $SVM 's/^        doRemoteMaskOp0Arg(IpiRemoteCall_SVMFlushNPT, mask);$/        (void)mask;/' \
  "SMP: Page_Unmap on core 0 stops a guest running on core 1" 2
# 5. WBINVD is not a forced intercept (the state before kernel-patches/svm/0011)
mutant no-wbinvd-intercept $SVM 's/                          SEL4_SVM_INTERCEPT_XSETBV | SEL4_SVM_INTERCEPT_WBINVD)$/                          SEL4_SVM_INTERCEPT_XSETBV)/' \
  "guest WBINVD exits to the VMM"
# 6-12. VMEnter with a deadline (kernel-patches/svm/0012, KernelX86SVMDeadline; the tests run only
#    with the option). The guests spin until 200-400 ms after the deadline, so a missed deadline
#    is a late exit (a FAIL), not a hang.
# 6. the timer is never armed for a VCPU deadline: it only fires with a scheduler tick (a thread with
#    a 400 ms budget gets its 5 ms deadline 400 ms late)
mutant no-dl-arm $SVM 's/^                svm_timer_write(deadline);$/                (void)0;/' \
  "deadline: guest of a thread with a 400 ms budget exits at its 5 ms deadline (the kernel armed the timer for it)" 1 "$DL"
# 7. after the timer interrupt the guest is resumed without looking at the deadline
mutant no-dl-resume $THREAD 's/^        svm_deadline_resume(NODE_STATE(ksCurThread));$/        (void)0;/' \
  "deadline: a spinning guest exits with SEL4_SVM_EXIT_DEADLINE at 2/5/10 ms deadlines (9 runs), never early" 1 "$DL"
# 8. VMEnter does not look at a deadline that has already passed: the guest runs first
mutant no-dl-at-vmenter $CTRAPS 's/^            svm_deadline_resume(NODE_STATE(ksCurThread));$/            (void)0;/' \
  "deadline: already passed at VMEnter -> exit before the guest runs, EVENTINJ returned unconsumed" 1 "$DL"
# 9. the deadline register is not cleared with the deadline exit: entering again exits at once
mutant no-dl-mr-clear $SVM 's/^    setMR(tcb, buffer, SEL4_VMENTER_CALL_SVM_DEADLINE_MR, 0);$//' \
  "deadline: exit message echoes the flag, clears EXITINTINFO and the deadline register (one exit per deadline)" 1 "$DL"
# 10. the deadline register is read without the flag (a VMM that never asked gets deadline exits)
mutant dl-ignores-flag $SVM 's/vcpu->deadline = vcpu->deadline_on && buffer ?/vcpu->deadline = buffer ?/' \
  "deadline: VMEnter without the flag ignores the deadline register and returns no flag" 1 "$DL"
# 11. deadline 0 does not cancel: the deadline of an earlier VMEnter is kept
mutant dl-sticky $SVM 's/getSyscallArg(SEL4_VMENTER_CALL_SVM_DEADLINE_MR, buffer) : 0;$/(getSyscallArg(SEL4_VMENTER_CALL_SVM_DEADLINE_MR, buffer) ?: vcpu->deadline) : 0;/' \
  "deadline: cancelled (next VMEnter with deadline 0): the guest runs past it, no deadline exit" 1 "$DL"
# 12. the deadline exit comes 2 ms early
mutant dl-early $SVM 's/^        if (now >= deadline) {$/        if (now + 2000 * x86KStscMhz >= deadline) {/' \
  "deadline: a spinning guest exits with SEL4_SVM_EXIT_DEADLINE at 2/5/10 ms deadlines (9 runs), never early" 1 "$DL"
# 13. an event whose delivery a #VMEXIT interrupted is dropped instead of put back into EVENTINJ
#    (the state without kernel-patches/svm/0005's re-queue; docs/SMP_MULTICORE_REPORT.md)
mutant no-event-requeue $SVM 's/^    VMCB64(vcpu, SEL4_SVM_VMCB_EVENTINJ) = info;$/    VMCB64(vcpu, SEL4_SVM_VMCB_EVENTINJ) = 0;/' \
  "event re-queue: an injected interrupt whose delivery hit an NPF is injected again"
rm -rf "$W/src" "$W/k" "$W/before.c"
exit $rc
