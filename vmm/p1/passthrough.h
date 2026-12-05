/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * P1: one real PCI device passed through to the guest (docs/P1_PASSTHROUGH_DESIGN.md).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Host BDF of the passed-through device (QEMU: -device ...,addr=0x7) */
#ifndef P1_PT_BUS
#define P1_PT_BUS 0
#endif
#ifndef P1_PT_DEV
#define P1_PT_DEV 7
#endif
#ifndef P1_PT_FN
#define P1_PT_FN 0
#endif

/* Host physical address of its memory BAR: must match P1_PT_BAR_PADDR in p1/meta.py (the BAR is mapped
 * into the guest statically); checked at boot */
#ifndef P1_PT_BAR_PADDR /* uno-vmm P3: the Intel reference machine's build sets its own (-D) */
#define P1_PT_BAR_PADDR 0xFEBFC000ull
#endif

/* Microkit I/O port id of the host configuration mechanism #1 ports 0xCF8-0xCFF (p1/meta.py) */
#define P1_PCI_CFG_IOPORT_ID 0

/* A BAR of the device as the VMM knows it (probed on the stand; from the manager in a VMM cell) */
struct p1_bar {
    uint64_t addr;  /* host physical address of a memory BAR, port of an I/O BAR */
    uint64_t size;
    bool io, is64;
};
#if defined(P1_CELL)
/* P2, VMM cell: the BARs the manager gives (BAR sizing would write them, which the manager refuses) */
void p1_cell_bars(struct p1_bar bars[6]);
#endif

/* The device's real configuration space, dword at `off` (the stand: host mechanism #1 ports; a VMM
 * cell: through the VM manager, which allows only this VM's device and only Command and MSI-X writes) */
uint32_t p1_host_cfg_read32(uint8_t off);
void p1_host_cfg_write32(uint8_t off, uint32_t val);

/* Read the device, set it up for the guest. Before the guest starts. */
bool p1_passthrough_init(void);

/* A notification for the passed-through device (its INTx). False: not one of ours. */
#include <microkit.h>
bool p1_passthrough_notified(microkit_channel ch);
