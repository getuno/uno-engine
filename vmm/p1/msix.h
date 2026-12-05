/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * P2: MSI-X of a passed-through PCI device (docs/P1_PASSTHROUGH_DESIGN.md §5, docs/P2_REPORT.md).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>

/* The guest's view of the device's MSI-X BAR: a guest physical page the VMM traps (not in the NPT). */
#ifndef P1_MSIX_GPA
#define P1_MSIX_GPA 0x40078000ull
#endif
/* Host physical address of the device's MSI-X BAR (QEMU virtio-pci: BAR1, table + PBA in one page);
 * must match P1_PT_MSIX_PADDR in p1/meta.py, checked at boot */
#ifndef P1_MSIX_PADDR
#define P1_MSIX_PADDR 0xFEBC4000ull
#endif
/* Where this VMM sees that page (p1/meta.py maps it into the VMM only, uncached) */
#ifndef P1_MSIX_VADDR
#define P1_MSIX_VADDR 0x30000000ull
#endif
#define P1_MSIX_BAR_SIZE 0x1000
/* Host vectors issued for the device (p1/meta.py: MSI IRQ handlers 00:07.0 handle i, IRQControl vector
 * argument P1_MSIX_IRQ + i, channel P1_MSIX_CH + i). The guest is shown at most this many entries. */
#define P1_MSIX_MAX 4
#define P1_MSIX_IRQ 30
#ifndef P1_MSIX_CH
#define P1_MSIX_CH 50
#endif

#if defined(P1_CELL)
/* P2: a VMM cell of the VM manager. Host vectors are not issued in advance: on the first unmask of
 * entry i the VMM asks the manager (VMM_OP_MSI), which issues the handler for this VM's device only
 * and returns the CPU vector (0: refused). Channel P1_MSIX_CH + i. Provided by the cell VMM. */
uint8_t p1_msix_issue(int entry);
#endif
/* seL4 x86: the CPU vector of IRQControl "vector" argument a is a + 0x30 (IRQ_INT_OFFSET + irq_user_min) */
#define P1_CPU_VECTOR(a) ((a) + 0x30)

/* Configuration space: the device's MSI-X capability was found at `cap` (real config), with the real
 * Message Control `ctl`, Table Offset/BIR `table` and PBA Offset/BIR `pba`. True: MSI-X is given to the
 * guest (caller keeps the capability in the guest's list); false: hidden (INTx only). Before the guest runs. */
bool p1_msix_init(uint8_t cap, uint16_t ctl, uint32_t table, uint32_t pba, uint64_t bar_paddr);

/* The guest's MSI-X BAR index and its size, for the configuration space shadow */
int p1_msix_bar(void);

/* Message Control as the guest sees it (table size limited to P1_MSIX_MAX, its enable and mask bits) */
uint16_t p1_msix_guest_ctl(void);
/* The guest wrote Message Control (only bits 15 enable and 14 function mask are writable) */
void p1_msix_write_ctl(uint16_t val);

/* A notification for one of the device's host vectors. False: not one of ours. */
bool p1_msix_notified(microkit_channel ch);
