/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* uno-vmm S1: NPT mapping of guest RAM owned by the VMM (see npt.h). */
#include <string.h>
#include <libvmm/util/util.h>
#include "npt.h"

#define NPT_MAX_PAGES (1ul << 16) /* 256 MiB of guest RAM */

static uint64_t gpa_base, npages, nmapped, ntables;
static uint64_t next_free_slot;
static uint64_t mapped[NPT_MAX_PAGES / 64];

bool npt_is_mapped(uint64_t page)
{
    return (mapped[page / 64] >> (page % 64)) & 1;
}

static bool new_table(seL4_Word type, uint64_t gpa)
{
    if (next_free_slot >= (1ul << NPT_FRAMES_CNODE_BITS)) {
        LOG_VMM_ERR("npt: no free slot for a table\n");
        return false;
    }
    seL4_CPtr cap = NPT_CAP_FRAMES_CNODE | next_free_slot;
    /* destination: the frames CNode itself (its cptr names the CNode through the cap at index 0) */
    seL4_Error err = seL4_Untyped_Retype(NPT_CAP_UNTYPED, type, 0, NPT_CAP_FRAMES_CNODE, 0, 0, next_free_slot, 1);
    if (err) {
        LOG_VMM_ERR("npt: retype table type %lu: %d\n", type, err);
        return false;
    }
    next_free_slot++;
    switch (type) {
    case seL4_X86_EPTPDPTObject:
        err = seL4_X86_EPTPDPT_Map(cap, NPT_CAP_ROOT, gpa, seL4_X86_EPT_Default_VMAttributes);
        break;
    case seL4_X86_EPTPDObject:
        err = seL4_X86_EPTPD_Map(cap, NPT_CAP_ROOT, gpa, seL4_X86_EPT_Default_VMAttributes);
        break;
    default:
        err = seL4_X86_EPTPT_Map(cap, NPT_CAP_ROOT, gpa, seL4_X86_EPT_Default_VMAttributes);
        break;
    }
    if (err) {
        LOG_VMM_ERR("npt: map table type %lu at 0x%lx: %d\n", type, gpa, err);
        return false;
    }
    ntables++;
    return true;
}

bool npt_init(uint64_t ram_gpa, uint64_t nr_pages)
{
    if (nr_pages > NPT_MAX_PAGES || 1 + nr_pages >= (1ul << NPT_FRAMES_CNODE_BITS) || (ram_gpa & 0x3fffffff)
        || nr_pages * 0x1000 > 0x40000000) {
        LOG_VMM_ERR("npt: unsupported guest RAM 0x%lx + %lu pages\n", ram_gpa, nr_pages);
        return false;
    }
    gpa_base = ram_gpa;
    npages = nr_pages;
    next_free_slot = 1 + nr_pages; /* tables go after the frame caps */
    /* guest RAM is inside one 1 GiB: one PDPT, one PD, a PT per 2 MiB */
    if (!new_table(seL4_X86_EPTPDPTObject, ram_gpa) || !new_table(seL4_X86_EPTPDObject, ram_gpa)) {
        return false;
    }
    for (uint64_t off = 0; off < nr_pages * 0x1000; off += 0x200000) {
        if (!new_table(seL4_X86_EPTPTObject, ram_gpa + off)) {
            return false;
        }
    }
    return true;
}

bool npt_map(uint64_t page)
{
    if (page >= npages) {
        return false;
    }
    if (npt_is_mapped(page)) {
        return true;
    }
    uint64_t gpa = gpa_base + page * 0x1000;
    seL4_Error err = seL4_X86_Page_MapEPT(NPT_FRAME_CAP(page), NPT_CAP_ROOT, gpa, seL4_ReadWrite,
                                          seL4_X86_EPT_Default_VMAttributes);
    if (err) {
        LOG_VMM_ERR("npt: map page 0x%lx: %d\n", gpa, err);
        return false;
    }
    mapped[page / 64] |= 1ull << (page % 64);
    nmapped++;
    return true;
}

bool npt_unmap(uint64_t page)
{
    if (page >= npages || !npt_is_mapped(page)) {
        return true;
    }
    seL4_Error err = seL4_X86_Page_Unmap(NPT_FRAME_CAP(page));
    if (err) {
        LOG_VMM_ERR("npt: unmap page %lu: %d\n", page, err);
        return false;
    }
    mapped[page / 64] &= ~(1ull << (page % 64));
    nmapped--;
    return true;
}

bool npt_map_all(void)
{
    for (uint64_t i = 0; i < npages; i++) {
        if (!npt_map(i)) {
            return false;
        }
    }
    return true;
}

bool npt_unmap_all(void)
{
    for (uint64_t w = 0; w < (npages + 63) / 64; w++) {
        while (mapped[w]) {
            uint64_t i = w * 64 + __builtin_ctzll(mapped[w]);
            if (!npt_unmap(i)) {
                return false;
            }
        }
    }
    return true;
}

uint64_t npt_nr_mapped(void)
{
    return nmapped;
}

uint64_t npt_nr_tables(void)
{
    return ntables;
}
