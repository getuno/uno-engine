/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* uno-vmm D1: hot-plug memory of the guest, mapped into the VM's NPT by the VMM (see memplug.h). */
#include <string.h>
#include <libvmm/util/util.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/snapshot.h>
#include "memplug.h"

struct memplug_stats memplug_stats;
static uint64_t mapped[(MEMPLUG_NR_BLOCKS + 63) / 64];
static uint32_t nmapped;
static uint64_t next_free_slot = 1 + MEMPLUG_NR_BLOCKS; /* tables go after the frame caps */

static uint64_t us_since(uint64_t t0)
{
    return (guest_time_host_tsc_now() - t0) * 1000000 / guest_time_tsc_hz();
}

static seL4_Error new_table(seL4_Word type, uint64_t gpa)
{
    if (next_free_slot >= (1ul << MEMPLUG_FRAMES_BITS)) {
        LOG_VMM_ERR("memplug: no free slot for a table\n");
        return seL4_NotEnoughMemory;
    }
    seL4_CPtr cap = MEMPLUG_CAP_FRAMES | next_free_slot;
    seL4_Error err = seL4_Untyped_Retype(MEMPLUG_CAP_UNTYPED, type, 0, MEMPLUG_CAP_FRAMES, 0, 0, next_free_slot, 1);
    if (err) {
        LOG_VMM_ERR("memplug: retype table type %lu: %d\n", type, err);
        return err;
    }
    next_free_slot++;
    if (type == seL4_X86_EPTPDPTObject) {
        err = seL4_X86_EPTPDPT_Map(cap, MEMPLUG_CAP_VSPACE, gpa, seL4_X86_EPT_Default_VMAttributes);
    } else {
        err = seL4_X86_EPTPD_Map(cap, MEMPLUG_CAP_VSPACE, gpa, seL4_X86_EPT_Default_VMAttributes);
    }
    if (err == seL4_NoError) {
        memplug_stats.tables++;
    }
    return err;
}

bool memplug_init(void)
{
    /* the region is one 1 GiB-aligned quarter: one PD (2 MiB entries); a PDPT only if the
     * PML4 entry has none yet */
    _Static_assert((MEMPLUG_GPA & 0x3fffffff) == 0 && MEMPLUG_SIZE <= 0x40000000, "one PD covers the region");
    seL4_Error err = new_table(seL4_X86_EPTPDObject, MEMPLUG_GPA);
    if (err == seL4_FailedLookup) {
        /* the table we retyped stays in its slot: map a PDPT, then that PD */
        if (new_table(seL4_X86_EPTPDPTObject, MEMPLUG_GPA) != seL4_NoError) {
            return false;
        }
        err = seL4_X86_EPTPD_Map(MEMPLUG_CAP_FRAMES | (next_free_slot - 2), MEMPLUG_CAP_VSPACE, MEMPLUG_GPA,
                                 seL4_X86_EPT_Default_VMAttributes);
        if (err == seL4_NoError) {
            memplug_stats.tables++;
        }
    }
    if (err) {
        LOG_VMM_ERR("memplug: NPT table for 0x%lx: %d\n", MEMPLUG_GPA, err);
        return false;
    }
    return true;
}

bool memplug_is_mapped(uint32_t b)
{
    return b < MEMPLUG_NR_BLOCKS && ((mapped[b / 64] >> (b % 64)) & 1);
}

uint32_t memplug_nr_mapped(void)
{
    return nmapped;
}

bool memplug_map(uint32_t b)
{
    if (b >= MEMPLUG_NR_BLOCKS) {
        return false;
    }
    if (memplug_is_mapped(b)) {
        return true;
    }
    /* whatever the frame held before (an earlier plug) is not the guest's any more */
    uint64_t t0 = guest_time_host_tsc_now();
    memset((void *)(MEMPLUG_VADDR + (uint64_t)b * MEMPLUG_BLOCK), 0, MEMPLUG_BLOCK);
    memplug_stats.zero_us += us_since(t0);
    t0 = guest_time_host_tsc_now();
    seL4_Error err = seL4_X86_Page_MapEPT(MEMPLUG_FRAME_CAP(b), MEMPLUG_CAP_VSPACE, MEMPLUG_GPA + (uint64_t)b * MEMPLUG_BLOCK,
                                          seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes);
    if (err) {
        LOG_VMM_ERR("memplug: map block %u: %d\n", b, err);
        return false;
    }
    memplug_stats.map_us += us_since(t0);
    mapped[b / 64] |= 1ull << (b % 64);
    nmapped++;
    memplug_stats.maps++;
    return true;
}

bool memplug_unmap(uint32_t b)
{
    if (!memplug_is_mapped(b)) {
        return true;
    }
    uint64_t t0 = guest_time_host_tsc_now();
    seL4_Error err = seL4_X86_Page_Unmap(MEMPLUG_FRAME_CAP(b));
    if (err) {
        LOG_VMM_ERR("memplug: unmap block %u: %d\n", b, err);
        return false;
    }
    memplug_stats.unmap_us += us_since(t0);
    mapped[b / 64] &= ~(1ull << (b % 64));
    nmapped--;
    memplug_stats.unmaps++;
    return true;
}
