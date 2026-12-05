/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S1: the VMM maps guest RAM into its VM's nested page tables (AMD NPT; the seL4 objects
 * are the EPT ones) itself, 4 KiB at a time, so that a snapshot can be restored lazily: a page
 * that is not mapped faults into the VMM on the guest's first touch.
 *
 * Capabilities from the system description (s1/meta.py, Microkit tool patch
 * s1/patches/microkit/0001): the VM's NPT root, a CNode with caps to every guest RAM frame (index
 * 1 + page; index 0 is the CNode itself) and an untyped for the NPT tables (retyped into free
 * slots of that CNode). Same scheme as v2/snap/stage2.h on aarch64.
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>

#define NPT_ROOT_SLOT(s)      ((seL4_CPtr)(s) << (seL4_WordBits - 6)) /* PD_ROOT_CAP_BITS = 6 */
#define NPT_CAP_ROOT          NPT_ROOT_SLOT(1)
#define NPT_CAP_FRAMES_CNODE  NPT_ROOT_SLOT(2)
#define NPT_FRAMES_CNODE_BITS 17
#define NPT_CAP_UNTYPED       NPT_ROOT_SLOT(3)
#define NPT_FRAME_CAP(page)   (NPT_CAP_FRAMES_CNODE | (1 + (seL4_CPtr)(page)))

/* Creates the NPT tables for [ram_gpa, ram_gpa + nr_pages * 4 KiB) (nothing mapped yet). */
bool npt_init(uint64_t ram_gpa, uint64_t nr_pages);
bool npt_map(uint64_t page);
bool npt_unmap(uint64_t page);
bool npt_is_mapped(uint64_t page);
bool npt_map_all(void);
bool npt_unmap_all(void);
uint64_t npt_nr_mapped(void);
uint64_t npt_nr_tables(void);
