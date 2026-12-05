/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness, gap 5.1 step 4 (docs/SNAP_CELL_51.md §6 row 4): the seam of the lazy RESTORE in the M1 cell VMM —
 * "the VMM owns a chunk's contents until it hands the chunk to the guest with VMM_OP_MEM_POPULATE" — in the build that
 * goes into the cell (manager/sys/m1.mk: s1/guest_ram_lazy.c in place of libvmm's guest_ram.o, manager/sys/cell_npt.c,
 * s1/snapshot.c's lazy code, the gap 5.1 block of manager/sys/cell_vmm.c). All of it is the source as it is
 * (extract_cell_lazy.sh pulls the functions out verbatim at run time); stubbed are only Microkit, the libvmm timer,
 * the manager's answers (mgr_call) and the two functions that touch the snapshot's bytes (verify_chunk: is a chunk
 * damaged, load_page: copy one 4 KiB page) — the shadow state below is kept by those stubs.
 *
 * The world: guest RAM as the cell lays it out for a VM with a snapshot window (one region [0, ram_max) at ram_hva:
 * the manager gives snapshot windows only to VMs of at most 512 chunks, backend.rs snap_window_chunks, i.e. below the
 * PCI hole at 3 GiB, so there is no region from 4 GiB; cell_vmm.c guest_init) of GC_CHUNKS chunks (the cell's are
 * 2 MiB = 512 pages; run.sh uses extract_cell_lazy.sh GEOM=small, 4 or 2 pages, so that chunks and steps fit), any
 * chunk may be damaged, the manager may refuse any POPULATE, the background timer may have no slot. After the lazy
 * RESTORE (held), GC_STEPS steps, each any of: an access of the VMM's own through gpa_to_hva() with any gpa and size
 * (then the VMM may write what it got); a nested page fault of the guest at any gpa; a VM exit or notification
 * (lazy_poll); the background timer firing; the manager's HOLD (PAUSE: lazy_finish); its RUN (vCPU running or
 * halted).
 *
 *   L1  an access that gets guest memory gets exactly [gpa, gpa+size) of the one region (p = ram_hva + gpa), and
 *       every byte of it was loaded from the snapshot first (any byte: a nondet offset)
 *   L2  a page is loaded from the snapshot once: what the VMM wrote into it afterwards is never overwritten
 *       (unless the manager refused a chunk: then the VM is going away, L8)
 *   L3  a chunk goes to the guest (POPULATE) only when all of its pages are loaded
 *   L4  ... and once, and only a chunk of this VM's RAM
 *   L5  a damaged snapshot yields no guest memory, and is reported as RESTORED ok=0 with the vCPU off
 *   L6  RESTORE_COMPLETE only when every chunk is with the guest and no damage was found; once
 *   L7  a guest fault the VMM takes (true) leaves the chunk with the guest, or the guest stopped
 *   L8  VMM_FAILED only after a refused POPULATE, with the vCPU off
 *   L9  the restore cannot get stuck: s1 done with no damage and no refusal means no chunk is left (lazy_check
 *       reports COMPLETE at its next call)
 *   L10 a HOLD (PAUSE) ends the lazy restore: COMPLETE, or damage / refusal reported
 * GC_EXPECT_FAIL: reachability witnesses (REACH:), so that the properties above are not vacuous.
 * MUT=... in extract_cell_lazy.sh, -DCELL_LAZY_MUTANT_MAP_BEFORE_COPY: the mutants of run.sh (each must break one).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "cell.h"
#include "cell_npt.h"
#include "snapshot.h"
#include <libvmm/guest.h>

#ifndef GC_CHUNKS
#define GC_CHUNKS 2
#endif
#ifndef GC_STEPS
#define GC_STEPS 3
#endif
#define PAGES_MAX (GC_CHUNKS * CELL_NPT_CHUNK_PAGES)
/* the geometry (extract_cell_lazy.sh GEOM=full: the cell's 512 pages per chunk; GEOM=small: 4 or 2) is one for all */
_Static_assert(S1_PAGES_PER_CHUNK == CELL_NPT_CHUNK_PAGES, "s1's chunk is cell_npt.c's");

bool nondet_bool(void);
uint64_t nondet_uint64_t(void);
unsigned nondet_unsigned(void);

guest_t guest;
extern bool s1_lazy_active, s1_dead;

/* from the extracts (build/s1_lazy.c, build/cell_lazy.c) */
void h_s1_lazy_restored(uint64_t ram_gpa, uint64_t ram_size);
void h_cell_restored(void);
void h_cell_run(bool on);
void h_cell_hold(void);
void h_cell_timer(void);
void h_cell_exit(void);
bool h_cell_npf(uint64_t gpa, uint64_t info1);
bool h_cell_reported(void);
extern struct cell_config cell_config;
bool h_cell_npt_start(void);

/* ---- shadow state ---- */
static uint64_t nr_pages, nr_chunks;
static bool damaged[GC_CHUNKS];
static bool content[PAGES_MAX];        /* the page holds the snapshot's data (load_page ran for it) */
static uint16_t content_n[GC_CHUNKS];  /* ... pages of the chunk that do */
static bool populated[GC_CHUNKS];      /* the manager mapped the chunk for the guest */
static uint64_t nr_populated;
static bool refused;                   /* the manager refused a POPULATE */
static bool vcpu_off;
static bool rep_complete, rep_damaged, rep_failed;
static bool timer_armed;
static bool any_access, any_npf;

void h_vcpu_off(void)
{
    vcpu_off = true;
}

bool h_verify_chunk(uint64_t c)
{
    __CPROVER_assert(c < nr_chunks, "L4: only chunks of this VM's RAM are checked");
    return !damaged[c];
}

void h_load_page(uint64_t page, bool zero_fill)
{
    __CPROVER_assert(page < nr_pages, "L1: only pages of guest RAM are loaded");
    __CPROVER_assert(zero_fill, "L2: a lazy load writes the whole page");
    uint64_t c = page / CELL_NPT_CHUNK_PAGES;
    __CPROVER_assert(!damaged[c], "L5: no page of a damaged chunk is loaded");
    __CPROVER_assert(!content[page] || refused, "L2: a page is loaded once (the VMM's writes are not overwritten)");
    if (!content[page]) {
        content[page] = true;
        content_n[c]++;
    }
}

uint64_t h_mgr_call(uint64_t op, uint16_t count, uint64_t a0, uint64_t a1)
{
    if (op == VMM_OP_MEM_POPULATE) {
        __CPROVER_assert(count == 1, "L4: POPULATE has one argument");
        __CPROVER_assert(a0 < nr_chunks, "L4: POPULATE names a chunk of this VM's RAM");
        __CPROVER_assert(!populated[a0], "L4: a chunk goes to the guest once");
        __CPROVER_assert(content_n[a0] == CELL_NPT_CHUNK_PAGES, "L3: a chunk goes to the guest only when loaded");
        __CPROVER_assert(!rep_complete && !rep_damaged && !rep_failed, "L6: no POPULATE after the end was reported");
        if (nondet_bool()) {
            refused = true;
            return VMM_E_DENIED;
        }
        populated[a0] = true;
        nr_populated++;
        return VMM_OK;
    }
    __CPROVER_assert(op == VMM_OP_REPORT && count == 2, "the lazy code makes no other call");
    __CPROVER_assert(!rep_complete && !rep_damaged && !rep_failed, "L6: the end of the lazy restore is reported once");
    if (a0 == VMM_REPORT_RESTORE_COMPLETE) {
        __CPROVER_assert(nr_populated == nr_chunks, "L6: COMPLETE only when every chunk is with the guest");
        __CPROVER_assert(!s1_dead && !refused, "L6: COMPLETE only without damage or refusal");
        rep_complete = true;
    } else if (a0 == VMM_REPORT_RESTORED) {
        __CPROVER_assert(a1 == 0 && s1_dead && vcpu_off, "L5: damage is RESTORED ok=0, the vCPU off");
        rep_damaged = true;
    } else {
        __CPROVER_assert(a0 == VMM_REPORT_VMM_FAILED && refused && vcpu_off, "L8: VMM_FAILED after a refusal, vCPU off");
        rep_failed = true;
    }
    return VMM_OK;
}

int h_request_timeout(void)
{
    if (nondet_bool()) {
        return -1; /* no free slot */
    }
    timer_armed = true;
    return 4;
}

void h_cancel_timeout(int t)
{
    (void)t;
    timer_armed = false;
}

static void vmm_access(void)
{
    uint64_t gpa = nondet_uint64_t();
    size_t size = nondet_uint64_t();
    bool dead_before = s1_dead;
    uint8_t *p = gpa_to_hva(gpa, size);
    if (p == NULL) {
        return;
    }
    any_access = true;
    __CPROVER_assert(!s1_dead, "L5: a damaged snapshot yields no guest memory");
    __CPROVER_assert(!dead_before, "L5: ... nor once it was found");
    __CPROVER_assert((unsigned __int128)gpa + size <= cell_config.ram_max, "L1: inside guest RAM");
    __CPROVER_assert((uintptr_t)p == cell_config.ram_hva + gpa, "L1: p = ram_hva + gpa");
    uint64_t o = nondet_uint64_t();
    if (o < size) {
        __CPROVER_assert(content[(gpa + o) / S1_PAGE_SIZE], "L1: every byte the VMM gets was loaded first");
    }
}

static void npf(void)
{
    uint64_t gpa = nondet_uint64_t();
    uint64_t info1 = nondet_uint64_t();
    bool took = h_cell_npf(gpa, info1);
    if (took) {
        any_npf = true;
        __CPROVER_assert(gpa < cell_config.ram_max, "L7: only faults in guest RAM are the lazy restore's");
        uint64_t c = gpa / S1_CHUNK_SIZE;
        __CPROVER_assert(populated[c] || s1_dead || refused, "L7: after the fault the chunk is with the guest, or the guest stops");
        __CPROVER_assert(!(s1_dead || refused) || vcpu_off, "L7: ... stopped");
    }
}

static bool mgr_holds = true; /* the manager holds the guest (RESTORE until RUN, PAUSE) */

int main(void)
{
    /* ---- the VM: guest_init()'s one region, s1_init(), cell_npt_lazy_start(), s1_restore(LAZY) ---- */
    /* exactly GC_CHUNKS chunks, a constant of the run (run.sh runs each size on its own): a nondet size makes the
     * modulo of cell_npt_next_unmapped() (by the number of chunks) a 64-bit divider at every turn */
    unsigned chunks = GC_CHUNKS;
    uint64_t ram_hva = nondet_uint64_t();
    __CPROVER_assume(ram_hva != 0 && ram_hva % S1_CHUNK_SIZE == 0);
    __CPROVER_assume((unsigned __int128)ram_hva + (uint64_t)chunks * S1_CHUNK_SIZE <= UINT64_MAX);
    cell_config.ram_max = (uint64_t)chunks * S1_CHUNK_SIZE;
    cell_config.ram_hva = ram_hva;
    nr_pages = cell_config.ram_max / S1_PAGE_SIZE;
    nr_chunks = chunks;
    for (unsigned c = 0; c < GC_CHUNKS; c++) {
        damaged[c] = nondet_bool();
    }
    guest.guest_ram_regions_len = 0;
    bool added = guest_ram_add_region((struct guest_ram_region) {
        .gpa_start = 0, .size = cell_config.ram_max, .vmm_vaddr = (void *)ram_hva });
    __CPROVER_assert(added, "the cell's RAM region is accepted");
    __CPROVER_assert(h_cell_npt_start(), "cell_npt_lazy_start takes the RAM of any VM with a snapshot window");
    h_s1_lazy_restored(0, cell_config.ram_max);
    h_cell_restored();

    for (int step = 0; step < GC_STEPS; step++) {
        switch (nondet_unsigned() % 6) {
        case 0:
            vmm_access(); /* a device's, on a notification or an exit: the lazy_poll() after it is the next step */
            break;
        case 1:
            if (!mgr_holds && !vcpu_off) {
                npf();
            }
            break;
        case 2:
            h_cell_exit();
            break;
        case 3:
            if (timer_armed) {
                h_cell_timer();
            }
            break;
        case 4:
            if (!mgr_holds) {
                mgr_holds = true;
                h_cell_hold();
                __CPROVER_assert(rep_complete || rep_damaged || rep_failed, "L10: a PAUSE ends the lazy restore");
            }
            break;
        default:
            if (mgr_holds) {
                mgr_holds = false;
                h_cell_run(nondet_bool()); /* running, or halted (hlt): 8 chunks per background turn */
            }
            break;
        }
        __CPROVER_assert(s1_lazy_active || s1_dead || refused || cell_npt_chunks_left() == 0,
                         "L9: s1 done without damage or refusal leaves no chunk behind");
        __CPROVER_assert(!rep_complete || (nr_populated == nr_chunks && !s1_lazy_active), "L6: COMPLETE is the end");
#ifdef GC_EXPECT_FAIL
        __CPROVER_assert(!any_access, "REACH: the VMM gets guest memory during a lazy restore");
        __CPROVER_assert(!any_npf, "REACH: a guest fault is taken");
        __CPROVER_assert(nr_populated == 0, "REACH: a chunk goes to the guest");
        __CPROVER_assert(!rep_complete, "REACH: RESTORE_COMPLETE");
        __CPROVER_assert(!rep_damaged, "REACH: RESTORED ok=0 (damage found)");
        __CPROVER_assert(!rep_failed, "REACH: VMM_FAILED (a POPULATE refused)");
#endif
    }
    return 0;
}
