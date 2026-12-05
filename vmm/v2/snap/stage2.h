/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm V2: the VMM maps guest RAM into its VM's stage-2 itself, 4 KiB at a time, so that a
 * snapshot can be restored lazily (a page is loaded on the guest's first touch).
 *
 * Capabilities given to the VMM by the system description (v2/snap/meta.py, Microkit tool patch
 * v2/microkit-patches): the VM's stage-2 root, a CNode with caps to every guest RAM frame (index
 * 1 + page), and an untyped for stage-2 page tables (retyped into free slots of that CNode).
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>

#define S2_ROOT_SLOT(s)     ((seL4_CPtr)(s) << (seL4_WordBits - 6)) /* PD_ROOT_CAP_BITS = 6 */
#define S2_CAP_VM_VSPACE    S2_ROOT_SLOT(1)
#define S2_CAP_FRAMES_CNODE S2_ROOT_SLOT(2)
#define S2_FRAMES_CNODE_BITS 17
#define S2_CAP_PT_UNTYPED   S2_ROOT_SLOT(3)
#define S2_FRAME_CAP(page)  (S2_CAP_FRAMES_CNODE | (1 + (seL4_CPtr)(page)))

/* VMM-only snapshot store (setvar_vaddr in the system description) */
#define UNO_SNAP_STORE_SIZE 0x10200000ul
extern uintptr_t uno_snap_store_vaddr;

void s2_init(uint64_t ram_gpa, uint64_t nr_pages);
bool s2_map(uint64_t page);
bool s2_unmap(uint64_t page);
bool s2_is_mapped(uint64_t page);
bool s2_map_all(void);
bool s2_unmap_all(void);
uint64_t s2_nr_mapped(void);
uint64_t s2_nr_page_tables(void);
