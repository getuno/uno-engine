/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for libvmm src/guest_ram.c (vendor, as is) — the single gate of every VMM access to guest RAM:
 * virtio rings and buffers reach guest memory only through gpa_to_hva(gpa, size), with gpa and size chosen by the
 * guest. Formal scout 09.11 (docs/FORMAL_SCOUT_1109.md), the same properties as the Lean routes:
 *   T1 containment: for ANY gpa and size, a non-NULL result p lies in one registered region: start <= gpa,
 *      gpa + size <= start + size_i (mathematical, 128-bit), p == vaddr_i + (gpa - start).
 *   T2 invariant: after any sequence of 4 guest_ram_add_region calls with arbitrary arguments: len <= 3,
 *      sizes > 0, regions pairwise disjoint as mathematical intervals.
 * GR_LAZY: s1/guest_ram_lazy.c (S1/U1, later the cell VMM of C5): T1 and full T2 as with GR_PATCHED, plus T3: the
 *   lazy-restore hook s1_lazy_touch() is called only for a range inside one region (the VMM never loads snapshot
 *   pages outside the guest's RAM), and a damaged snapshot (s1_dead, which the hook may set) always gives NULL.
 * GR_PATCHED: the same with v13/patches/libvmm/0002 (wrap refused) — then T2 holds in full, wrapping regions included.
 * GR_EXPECT_FAIL: reachability witnesses (a non-NULL result; a rejected overlap) and T2 for regions whose end wraps
 * past 2^64 (the C does not check gpa_start + size for overflow); with GR_LAZY (which refuses such regions) the third
 * witness is "the hook is called" instead.
 * The cell VMM's whole lazy path (the real hook, cell_npt.c, cell_vmm.c's callers): harness_guest_ram_cell.c.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#if defined(GR_LAZY)
#include "../../s1/guest_ram_lazy.c"   /* S1/U1's copy with the lazy-restore hooks (and the WRAP check) */
#elif defined(GR_PATCHED)
#include "build/guest_ram_patched.c"   /* vendor + v13/patches/libvmm/0002, prepared by run.sh */
#else
#include "../../vendor/libvmm/src/guest_ram.c"
#endif
#include "build/ranges_overlap.c"

guest_t guest;

uint64_t nondet_uint64_t(void);
bool nondet_bool(void);

#if defined(GR_LAZY)
bool s1_lazy_active;
bool s1_dead;
static int touches;
static bool contained(uint64_t gpa, size_t size, void *p);
static bool in_one_region(uint64_t gpa, uint64_t size)
{
    for (size_t i = 0; i < guest.guest_ram_regions_len; i++) {
        struct guest_ram_region *r = &guest.guest_ram_regions[i];
        if ((unsigned __int128)r->gpa_start <= gpa && (unsigned __int128)gpa + size <= (unsigned __int128)r->gpa_start + r->size) {
            return true;
        }
    }
    return false;
}
/* stub of s1/snapshot.c's hook: loads pages (not modelled), and may find the snapshot damaged */
void s1_lazy_touch(uint64_t gpa, uint64_t size)
{
    __CPROVER_assert(s1_lazy_active, "T3: the hook runs only during a lazy restore");
    __CPROVER_assert(in_one_region(gpa, size), "T3: the hook is asked only for a range inside one region");
    touches++;
    if (nondet_bool()) {
        s1_dead = true;
    }
}
#endif

typedef unsigned __int128 u128;

static bool contained(uint64_t gpa, size_t size, void *p)
{
    for (size_t i = 0; i < guest.guest_ram_regions_len; i++) {
        struct guest_ram_region *r = &guest.guest_ram_regions[i];
        if ((u128)r->gpa_start <= gpa && (u128)gpa + size <= (u128)r->gpa_start + r->size
            && (uintptr_t)p == (uintptr_t)r->vmm_vaddr + (gpa - r->gpa_start)) {
            return true;
        }
    }
    return false;
}

static bool invariant(bool allow_wrap)
{
    if (guest.guest_ram_regions_len > GUEST_MAX_RAM_REGIONS) {
        return false;
    }
    for (size_t i = 0; i < guest.guest_ram_regions_len; i++) {
        struct guest_ram_region *a = &guest.guest_ram_regions[i];
        if (a->size == 0) {
            return false;
        }
        for (size_t j = i + 1; j < guest.guest_ram_regions_len; j++) {
            struct guest_ram_region *b = &guest.guest_ram_regions[j];
            bool wraps = (u128)a->gpa_start + a->size > UINT64_MAX || (u128)b->gpa_start + b->size > UINT64_MAX;
            if (allow_wrap && wraps) {
                continue;
            }
            bool disjoint = (u128)a->gpa_start + a->size <= b->gpa_start || (u128)b->gpa_start + b->size <= a->gpa_start;
            if (!disjoint) {
                return false;
            }
        }
    }
    return true;
}

int main(void)
{
    guest.guest_ram_regions_len = 0;
    bool rejected_overlap = false;
    for (int k = 0; k < 4; k++) {
        if (!nondet_bool()) {
            break;
        }
        struct guest_ram_region r;
        r.gpa_start = nondet_uint64_t();
        r.size = nondet_uint64_t();
        uintptr_t va = nondet_uint64_t();
        __CPROVER_assume(va != 0);
        /* the VMM's own mapping of a region does not wrap the address space (it is a real mapping) */
        __CPROVER_assume((u128)va + r.size <= UINT64_MAX);
        r.vmm_vaddr = (void *)va;
        size_t before = guest.guest_ram_regions_len;
        bool ok = guest_ram_add_region(r);
        __CPROVER_assert(ok == (guest.guest_ram_regions_len == before + 1), "T2: add reports what it did");
        if (!ok && before < GUEST_MAX_RAM_REGIONS && r.size != 0) {
            rejected_overlap = true;
        }
        __CPROVER_assert(invariant(true), "T2: len <= 3, sizes > 0, non-wrapping regions disjoint");
#if defined(GR_PATCHED) || defined(GR_LAZY)
        __CPROVER_assert(invariant(false), "T2 full (patched): all regions disjoint");
#endif
    }

    uint64_t gpa = nondet_uint64_t();
    size_t size = nondet_uint64_t();
#if defined(GR_LAZY)
    s1_lazy_active = nondet_bool();
    s1_dead = nondet_bool();
#endif
    void *p = gpa_to_hva(gpa, size);
#if defined(GR_LAZY)
    __CPROVER_assert(!(s1_dead && p != NULL), "T3: a damaged snapshot never yields guest memory");
    __CPROVER_assert(touches <= 1, "T3: at most one hook call per access");
#endif
    if (p != NULL) {
        __CPROVER_assert(contained(gpa, size, p), "T1: [gpa, gpa+size) inside one region, p = vaddr + offset");
    }
#ifdef GR_EXPECT_FAIL
    __CPROVER_assert(p == NULL, "REACH: some access is allowed");
    __CPROVER_assert(!rejected_overlap, "REACH: an overlapping region is refused");
#if defined(GR_LAZY)
    __CPROVER_assert(touches == 0, "REACH: the hook is called");
#else
    __CPROVER_assert(invariant(false), "WRAP: all regions disjoint, including those whose end wraps past 2^64");
#endif
#endif
    return 0;
}
