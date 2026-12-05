#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does the E2 test notice a kernel whose interrupt remapping is wrong? Build the test kernel (Spark
# configuration + KernelVTDIntRemap, debug) with one deliberate defect at a time (applied to a private
# copy of the prepared source, never to the patches) and require that the run FAILS on the check that
# guards against it. Runs on the QEMU of scripts/vtd/build-qemu.sh (TCG); one QEMU at a time.
# A mutant listed as "emulator" is one the emulator cannot show (it is reported, not counted).
# Usage: mutants.sh <work dir>      (ONLY="name ..." runs just these)
set -u
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# VTD_MUTANTS=gd: the mutants of kernel-patches/vtx/0017 instead (KernelVTDGuestDMA, step P3): the test
# kernel has both options, the IOMMU runs in caching mode (VTD_CM=1), the checks are the "large:" ones
SET=${VTD_MUTANTS:-ir}
case $SET in
  ir) KOPTS="-DKernelVTDIntRemap=ON";;
  gd) KOPTS="-DKernelVTDIntRemap=ON -DKernelVTDGuestDMA=ON"; export VTD_CM=1;;
  *) echo "VTD_MUTANTS: ir or gd"; exit 2;;
esac
DRV=src/plat/pc99/machine/intel-vtd.c
rc=0
mutant() { # name, sed expression on $DRV, check that must fail ("HANG": the run must not reach the tests) [, emulator]
  name=$1; expr=$2; want=$3; kind=${4:-}
  case " ${ONLY:-$name} " in *" $name "*) ;; *) return ;; esac
  rm -rf "$W/src" "$W/k"
  "$ROOT/scripts/vtd/prepare-src.sh" "$W/src" >/dev/null || { echo "ERROR  $name: prepare"; rc=1; return; }
  cp "$W/src/$DRV" "$W/before.c"
  sed -i "$expr" "$W/src/$DRV"
  if cmp -s "$W/src/$DRV" "$W/before.c"; then echo "ERROR  $name: the edit did not apply"; rc=1; return; fi
  # shellcheck disable=SC2086
  JOBS=${JOBS:-4} "$ROOT/scripts/svm/build-kernel.sh" "$W/src" "$W/k" debug $KOPTS >/dev/null 2>&1 ||
    { echo "ERROR  $name: kernel build"; rc=1; return; }
  "$ROOT/scripts/vtd/build-test.sh" "$W/k" "$W/test.elf" >/dev/null 2>&1
  t=300; [ "$want" = HANG ] && t=90
  python3 -I "$ROOT/tests/vtd/run.py" "$W/k/sel4_32.elf" "$W/test.elf" "$W/$name.log" $t >/dev/null 2>&1
  nfail=$(grep -c '^\[vtd\] FAIL' "$W/$name.log")
  through=$(grep -c 'INTERRUPT WENT THROUGH' "$W/$name.log")
  if [ "$want" = HANG ]; then
    if ! grep -q "root task up" "$W/$name.log"; then echo "caught $name: the kernel never reached the root task (boot hangs)"
    else echo "MISSED $name: expected the boot to hang"; tail -5 "$W/$name.log"; rc=1; fi
  elif grep -q "^\[vtd\] FAIL $want" "$W/$name.log"; then
    echo "caught $name: FAIL \"$want\" ($nfail checks failed, $through interrupts went through)"
  elif [ "$kind" = emulator ]; then
    echo "not visible in the emulator: $name (expected: QEMU does not cache what it removes; $nfail checks failed)"
  else
    echo "MISSED $name: expected FAIL \"$want\""; tail -5 "$W/$name.log"; rc=1
  fi
}
mkdir -p "$W"
if [ "$SET" = gd ]; then
H=include/arch/x86/arch/object/iospace.h
IO=src/arch/x86/object/iospace.c
VTDC=src/plat/pc99/machine/intel-vtd.c
# 1. lookups do not stop at a 2 MiB entry: a 4 KiB map inside it reads the frame as a table and writes it
DRV=$H; mutant gd-no-stop 's/^#define VTD_GD_STOP_AT_PAGE(slot) || ((slot)->words\[0\] & VTD_GD_PTE_PS)$/#define VTD_GD_STOP_AT_PAGE(slot)/' \
  "large: a 4 KiB frame inside the 2 MiB mapping is refused"
# 2. the entry of a 2 MiB frame lacks the page size bit: the unit reads the frame as a table
DRV=$H; mutant gd-no-ps 's/(iopte).words\[0\] |= VTD_GD_PTE_PS;/(void)(iopte);/' \
  "large: DMA writes at 0, 4 KiB+, 1 MiB+ and the last 8 bytes of both frames arrive"
# 3. unmapping a 2 MiB frame looks for a last-level entry: the entry stays, the device keeps the frame
DRV=$IO; mutant gd-unmap-level '/^void unmapIOPage(/,/^}/ s/lu_ret.level != VTD_GD_PAGE_LEVEL(cap)/lu_ret.level != 0/' \
  "large: after Page_Unmap of the 2 MiB frame its DMA is blocked at once"
# 4. no alignment check of the I/O address
DRV=$VTDC; mutant gd-no-align 's/^    if (io_address & MASK(seL4_LargePageBits)) {$/    if (0) {/' \
  "large: unaligned with the tables in place: refused as such (seL4_InvalidCapability), not mapped"
# 5. an I/O page table is installed in a last-level slot (as the stock code does)
DRV=$H; mutant gd-leaf-iopt 's/^#define VTD_GD_IOPT_IN_LAST_LEVEL(level) || (word_t)(level) >= x86KSnumIOPTLevels$/#define VTD_GD_IOPT_IN_LAST_LEVEL(level)/' \
  "large: an I/O page table in a last-level slot is refused (it would be a page the device writes)"
# 6. not a defect: the kernel takes the unit for one without 2 MiB pages - the map must then be refused
DRV=$VTDC; mutant gd-sllps-off 's/^    if (!((cap >> VTD_CAP_SLLPS_2M) & 1)) {$/    if (1) {/' \
  "large: a 2 MiB frame maps at a 2 MiB aligned I/O address"
# 7. caching mode refused again (the stock check): the IOMMU of the run is in caching mode, the boot halts
DRV=include/plat/pc99/plat/machine/intel-vtd.h; mutant gd-cm-refused 's/^#define VTD_GD_CM_REFUSED && false$/#define VTD_GD_CM_REFUSED/' \
  HANG
# 8. caching mode without the invalidations after a map. QEMU caches no not-present entry, so the run
# cannot show it (hardware in caching mode is an emulated IOMMU by definition).
DRV=$VTDC; mutant gd-cm-no-flush 's/^    if (!vtdGdCachingMode) {$/    if (1) {/' \
  "large: DMA writes at 0, 4 KiB+, 1 MiB+ and the last 8 bytes of both frames arrive" emulator
rm -rf "$W/src" "$W/k" "$W/before.c"
exit $rc
fi
# 1. entries do not verify the source ID (SVT = 0): any device may use any issued vector
mutant ir-no-sid 's/^    vtdIrt\[2 \* vector + 1\] = VTD_IRTE_SVT_SID | sid;$/    vtdIrt[2 * vector + 1] = sid;/' \
  "A sends a vector whose handler belongs to another source"
# 2. the compatibility format is allowed (GCMD.CFI = 1): the table is bypassed altogether
mutant ir-cfi-on 's/^        vtd_gcmd(i, VTD_IRE, true);$/        vtd_gcmd(i, VTD_CFI, true);\n        vtd_gcmd(i, VTD_IRE, true);/' \
  "compat: A sends the compatibility format with another source's vector"
# 3. deleting an IRQ handler leaves its entry present
mutant ir-no-release '/^void vtd_ir_masked(/,/^}/ s/^    vtdIrt\[2 \* vector\] = 0;$/    return;/' \
  "A's IRQ handler deleted: its entry is gone"
# 4. issuing an IRQ handler creates no entry
mutant ir-no-entry 's/^    vtdIrt\[2 \* vector\] = low;$/    vtdIrt[2 * vector] = 0;/' \
  "GetMSI for A: A's MSI arrives"
# 5. the IOAPIC pin stays in the compatibility format (blocked)
mutant ir-no-ioapic-rte 's/^    if (x86_irq_state_get_irqType(state) == x86_irq_state_irq_ioapic) {$/    if (0) {/' \
  "IOAPIC pin interrupt (edu A INTx) arrives"
# 6. the IOAPIC's entry names another source ID (needs the IOAPIC requester ID of the test QEMU)
mutant ir-ioapic-sid 's/^        sid = vtdIoapicSource\[ioapic\] & MASK(16);$/        sid = (vtdIoapicSource[ioapic] \& MASK(16)) ^ 1;/' \
  "IOAPIC pin interrupt (edu A INTx) arrives"
# 7. a level-triggered pin gets an edge entry: no EOI reaches the IOAPIC, the pin fires once
mutant ir-ioapic-edge 's/^            low |= VTD_IRTE_TM_LEVEL;$/            low |= 0;/' \
  "and again after IRQHandler_Ack"
# 8. register-based invalidation after QIE: the unit ignores it, the kernel waits forever
mutant ir-no-qi-inv '/^bool_t vtd_ir_invalidate(/,/^}/ s/^    if (!vtdQueuedInv) {$/    if (true) {/' HANG
# 9. the IOTLB invalidation through the queue does nothing
mutant ir-no-iotlb-inv '/^bool_t vtd_ir_invalidate(/,/^}/ s/^        if (what == VTD_IR_INV_CONTEXT) {$/        if (what == VTD_IR_INV_IOTLB) { continue; }\n        if (what == VTD_IR_INV_CONTEXT) {/' \
  "after Page_Unmap: blocked at once"
# 10. the context cache invalidation through the queue does nothing
mutant ir-no-cc-inv '/^bool_t vtd_ir_invalidate(/,/^}/ s/^        if (what == VTD_IR_INV_CONTEXT) {$/        if (what == VTD_IR_INV_CONTEXT) { continue; }\n        if (what == VTD_IR_INV_CONTEXT) {/' \
  "after deleting the IOSpace cap: blocked"
# 11. no interrupt entry cache invalidation after an entry changes. QEMU reads the entry from memory
# for every emulated interrupt (it caches entries only in KVM routes), so the run cannot show it.
mutant ir-no-iec '/^static void vtd_ir_flush_entry(/,/^}/ s/^        vtd_qi_push(i, VTD_QI_IEC_INDEX(index), 0);$/        (void)index;/' \
  "A's IRQ handler deleted: its entry is gone" emulator
rm -rf "$W/src" "$W/k" "$W/before.c"
exit $rc
