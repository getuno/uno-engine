/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * pci_bar.h — which BAR holds a PCI device's registers: the first memory BAR with a base that is not 0 (E2 27.11,
 * for the class 02:00:00 window). Why not BAR0: the Realtek RTL8111/8168 has BAR0 = I/O ports (256 bytes), BAR1
 * unused (reads 0), BAR2+3 = the registers (64-bit memory, 4 KiB), BAR4+5 = the MSI-X table. Intel e1000e, xHCI
 * and NVMe have their registers in a memory BAR0, so for them the answer is BAR0 as before.
 *
 * The rule: BAR0..BAR5 in order; an I/O BAR (bit 0) and a BAR that reads 0 are skipped; a 64-bit memory BAR takes
 * two slots (its high half is the next one). None found: index -1, base 0 (the caller says "unassigned").
 * Reads only — no BAR sizing (that would write the BARs). The capDL initialiser's walk (UnoPci::find_class in
 * manager/patches/rust-sel4/0002-capdl-pci-window.patch) must use the same rule, or it and the PD land on
 * different registers.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef uint32_t (*pci_bar_rd32_t)(void *ctx, uint32_t off); /* the device's configuration space, dword at off */

/* returns the BAR's index (0..5), or -1; *base: its base address (the type bits cleared) */
static inline int pci_first_mem_bar(pci_bar_rd32_t rd, void *ctx, uint64_t *base)
{
    *base = 0;
    for (uint32_t i = 0; i < 6; i++) {
        uint32_t lo = rd(ctx, 0x10 + 4 * i);
        if (lo & 1) {
            continue; /* I/O */
        }
        bool is64 = (lo & 0x6) == 0x4;
        uint64_t b = lo & ~0xfu;
        if (is64) {
            if (i == 5) {
                break; /* a 64-bit BAR cannot start in the last slot */
            }
            b |= (uint64_t)rd(ctx, 0x10 + 4 * (i + 1)) << 32;
        }
        if (b != 0) {
            *base = b;
            return (int)i;
        }
        if (is64) {
            i++; /* skip its high half */
        }
    }
    return -1;
}
