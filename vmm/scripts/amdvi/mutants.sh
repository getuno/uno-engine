#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Does the AMD-Vi test notice a kernel that is wrong? Build the spike kernel with one deliberate
# defect at a time (applied to a private copy of the prepared source, never to the patches) and
# require that the run FAILS on the check that guards against it.
# Usage: mutants.sh <work dir>      (debug kernel; one QEMU at a time; ONLY="name ..." runs just these)
set -u
W=$1
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KOPTS="-DKernelVTX=ON -DKernelX86_64VTX64BitGuests=ON -DKernelX86SVM=ON -DKernelAMDVi=ON"
DRV=src/plat/pc99/machine/amd-vi.c
OBJ=src/arch/x86/object/iospace_amdvi.c
rc=0
mutant() { # name, file, sed expression, check that must fail [, other log line that also shows the defect]
  name=$1; file=$2; expr=$3; want=$4; also=${5:-}
  case " ${ONLY:-$name} " in *" $name "*) ;; *) return ;; esac
  rm -rf "$W/src" "$W/k"
  "$ROOT/scripts/amdvi/prepare-src.sh" "$W/src" >/dev/null || { echo "ERROR  $name: prepare"; rc=1; return; }
  cp "$W/src/$file" "$W/before.c"
  sed -i "$expr" "$W/src/$file"
  if cmp -s "$W/src/$file" "$W/before.c"; then echo "ERROR  $name: the edit did not apply"; rc=1; return; fi
  # shellcheck disable=SC2086
  JOBS=${JOBS:-6} "$ROOT/scripts/svm/build-kernel.sh" "$W/src" "$W/k" debug $KOPTS >/dev/null 2>&1 ||
    { echo "ERROR  $name: kernel build"; rc=1; return; }
  "$ROOT/scripts/amdvi/build-test.sh" "$W/k" "$W/test.elf" >/dev/null 2>&1
  python3 -I "$ROOT/tests/amdvi/run.py" "$W/k/sel4_32.elf" "$W/test.elf" "$W/$name.log" 120 >/dev/null 2>&1
  if grep -q "^\[amdvi\] FAIL $want" "$W/$name.log"; then
    echo "caught $name: FAIL \"$want\" ($(grep -c '^\[amdvi\] FAIL' "$W/$name.log") checks failed, $(grep -c 'DMA WENT THROUGH' "$W/$name.log") DMA went through, $(grep -c 'INTERRUPT WENT THROUGH' "$W/$name.log") interrupts went through)"
  elif [ -n "$also" ] && grep -q "$also" "$W/$name.log" && ! grep -q "AMDVI SPIKE PASS" "$W/$name.log"; then
    echo "caught $name: the run stopped with \"$also\" after: $(grep '^\[amdvi\] PASS' "$W/$name.log" | tail -1)"
  else
    echo "MISSED $name: expected FAIL \"$want\""; tail -5 "$W/$name.log"; rc=1
  fi
}
mkdir -p "$W"
# 1. unmapping a page does not flush the IOMMU's cached translation
mutant no-page-flush $DRV '/^void amdvi_flush(/,/^}/ s|^        if (all) {$|        if (!all) { continue; }\n&|' \
  "after Page_Unmap: blocked at once"
# 2. an unmapped I/O page table keeps its entries
mutant no-table-clear $OBJ '/clearMemory((void \*)cap_io_page_table_cap_get_capIOPTBasePtr(cap), seL4_IOPageTableBits);/d' \
  "stale table: mapped again, the device does not translate through the forged table"
# 3. deny state the way Linux writes it (V, TV, Mode 0, no permissions): QEMU passes such DMA through
mutant deny-mode0 $DRV 's/return AMDVI_DTE_V | AMDVI_DTE_TV | AMDVI_DTE_MODE(AMDVI_IOPT_LEVELS) | pptr_to_paddr(amdviEmptyRoot);/return AMDVI_DTE_V | AMDVI_DTE_TV | pptr_to_paddr(amdviEmptyRoot);/' \
  "device without IOSpace: DMA write to a host address blocked"
# 4. the device table entry is not returned to deny when the root table goes away
mutant no-detach $DRV 's/^    dte->w\[0\] = amdvi_deny_dte0();$/    (void)dte;/' \
  "after deleting the IOSpace cap: everything blocked"
# Interrupt remapping (kernel-patches/amdvi/0003)
HDR=include/plat/pc99/plat/machine/amd-vi.h
# 5. devices without a table are not refused: interrupt fields invalid, MSIs pass unremapped
mutant ir-default-pass $DRV '/^BOOT_CODE bool_t amdvi_init(/,/^}/ s/^        amdviDevTable\[device\].w\[2\] = AMDVI_DTE2_IV | AMDVI_DTE2_INT_CTL_ABORT;$/        amdviDevTable[device].w[2] = 0;/' \
  "no IRQ handler for the device: its MSI is refused"
# 6. a device with a table may send NMIs untranslated (NMIPass)
# (the NMI reaches the CPU while the root task runs: seL4 reports it as exception 2 of that thread)
mutant ir-nmi-pass $DRV 's/pptr_to_paddr(amdvi_irt(table)) | AMDVI_DTE2_INT_CTL_REMAP;/pptr_to_paddr(amdvi_irt(table)) | AMDVI_DTE2_INT_CTL_REMAP | BIT(58);/' \
  "A sends an NMI" "user exception 0x2 "
# 7. deleting an IRQ handler forgets the IRQ but leaves its entry enabled
mutant ir-no-release $DRV '/^static void amdvi_irq_release(/,/^}/ s/^    amdviIrqSource\[irq\] = 0;$/    amdviIrqSource[irq] = 0;\n    return;/' \
  "A's IRQ handler deleted: A cannot reach its former vector"
# 8. the removed entry is not cleared: the table goes back to the pool with it enabled
mutant ir-stale-entry $DRV '/^static void amdvi_irq_release(/,/^}/ { s/^    entry\[0\] = 0;$/    (void)entry;/; s/^    entry\[1\] = 0;$// }' \
  "a table returned to the pool and given to A"
# 9. tables of 256 entries: an "arbitrated" MSI indexes past the end of the table into the next one
mutant ir-table-256 $HDR 's/^#define AMDVI_IRT_LEN_LOG2          9$/#define AMDVI_IRT_LEN_LOG2          8/' \
  "A with 'arbitrated' and B's vector"
# 10. GetIOAPIC does not create the IOAPIC's entry
mutant ir-no-ioapic $DRV '/^void amdvi_mask_interrupt(/,/^}/ s/^        device = amdvi_ioapic_device(x86_irq_state_irq_ioapic_get_id(state));$/        device = -1ul;/' \
  "IOAPIC pin interrupt (edu A INTx) arrives"
# 11. no explicit EOI at the IOAPIC: in QEMU the level-triggered pin then fires only once
mutant ir-no-ioapic-eoi $DRV 's/^            amdviIoapicEoi\[ioapic\] = (regs\[AMDVI_IOAPIC_WINDOW \/ 4\] \& 0xff) >= 0x20;$/            amdviIoapicEoi[ioapic] = false;/' \
  "and again after IRQHandler_Ack"
rm -rf "$W/src" "$W/k" "$W/before.c"
exit $rc
