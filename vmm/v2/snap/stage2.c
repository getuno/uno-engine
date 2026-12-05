/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm V2: stage-2 mapping of guest RAM owned by the VMM (see stage2.h).
 */
#include <string.h>
#include <libvmm/util/util.h>
#include "stage2.h"

uintptr_t uno_snap_store_vaddr;

#define S2_MAX_PAGES (1ul << 18) /* 1 GiB of guest RAM */

static uint64_t gpa_base, npages, nmapped, npts;
static uint64_t next_free_slot;
static uint64_t mapped[S2_MAX_PAGES / 64];

void s2_init(uint64_t ram_gpa, uint64_t nr_pages)
{
    assert(nr_pages <= S2_MAX_PAGES && 1 + nr_pages < (1ul << S2_FRAMES_CNODE_BITS));
    gpa_base = ram_gpa;
    npages = nr_pages;
    next_free_slot = 1 + nr_pages; /* page tables go after the frame caps */
}

bool s2_is_mapped(uint64_t page)
{
    return (mapped[page / 64] >> (page % 64)) & 1;
}

static bool new_page_table(uint64_t gpa)
{
    if (next_free_slot >= (1ul << S2_FRAMES_CNODE_BITS)) {
        LOG_VMM_ERR("s2: no free slot for a page table\n");
        return false;
    }
    seL4_CPtr pt = S2_CAP_FRAMES_CNODE | next_free_slot;
    /* destination: the frames CNode itself (its cptr names the CNode via the self cap at index 0) */
    seL4_Error err = seL4_Untyped_Retype(S2_CAP_PT_UNTYPED, seL4_ARM_PageTableObject, 0, S2_CAP_FRAMES_CNODE, 0, 0,
                                         next_free_slot, 1);
    if (err) {
        LOG_VMM_ERR("s2: retype page table: %d\n", err);
        return false;
    }
    next_free_slot++;
    err = seL4_ARM_PageTable_Map(pt, S2_CAP_VM_VSPACE, gpa, seL4_ARM_Default_VMAttributes);
    if (err) {
        LOG_VMM_ERR("s2: map page table at 0x%lx: %d\n", gpa, err);
        return false;
    }
    npts++;
    return true;
}

bool s2_map(uint64_t page)
{
    if (page >= npages) {
        return false;
    }
    if (s2_is_mapped(page)) {
        return true;
    }
    uint64_t gpa = gpa_base + page * 0x1000;
    for (int level = 0; level < 4; level++) {
        seL4_Error err = seL4_ARM_Page_Map(S2_FRAME_CAP(page), S2_CAP_VM_VSPACE, gpa, seL4_ReadWrite,
                                           seL4_ARM_Default_VMAttributes);
        if (err == seL4_NoError) {
            mapped[page / 64] |= 1ull << (page % 64);
            nmapped++;
            return true;
        }
        if (err != seL4_FailedLookup || !new_page_table(gpa)) {
            LOG_VMM_ERR("s2: map page 0x%lx: %d\n", gpa, err);
            return false;
        }
    }
    return false;
}

bool s2_unmap(uint64_t page)
{
    if (page >= npages || !s2_is_mapped(page)) {
        return true;
    }
    seL4_Error err = seL4_ARM_Page_Unmap(S2_FRAME_CAP(page));
    if (err) {
        LOG_VMM_ERR("s2: unmap page %lu: %d\n", page, err);
        return false;
    }
    mapped[page / 64] &= ~(1ull << (page % 64));
    nmapped--;
    return true;
}

bool s2_map_all(void)
{
    for (uint64_t i = 0; i < npages; i++) {
        if (!s2_map(i)) {
            return false;
        }
    }
    return true;
}

bool s2_unmap_all(void)
{
    for (uint64_t w = 0; w < (npages + 63) / 64; w++) {
        while (mapped[w]) {
            uint64_t i = w * 64 + __builtin_ctzll(mapped[w]);
            if (!s2_unmap(i)) {
                return false;
            }
        }
    }
    return true;
}

uint64_t s2_nr_mapped(void)
{
    return nmapped;
}

uint64_t s2_nr_page_tables(void)
{
    return npts;
}
