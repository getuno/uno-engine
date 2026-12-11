/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness: a cell's memory quota and the block pool of the cell manager (engine.c:
 * blk_take, obj_new, cell_destroy / eng_cell_destroy, and eviction through spark_reclaim) against
 * hostile cells.
 *
 * All of a cell's memory is 64 KiB blocks of one pool: its frames (map_cluster), page tables and
 * kernel objects (obj_new) and cap tree. engine.c takes a block in one place only, blk_take, which
 * checks the cell's quota first, and gives blocks back in one place only, cell_destroy (all of the
 * cell's blocks); the pool is filled once at start. run.sh checks this on engine.c before every
 * run (the writes to the pool, the chains and nblk are counted and must be exactly these), so
 * what is proven here holds for every caller: a memory fault in any window, a mailbox, a page
 * table, a kernel object.
 *
 * Two cells share a pool of P blocks; each has any quota (0..P+1 blocks, so a quota may be larger
 * than what is left in the pool). Up to N_OP steps, each chosen by the model checker: a block for
 * cell 0 or 1 (what any memory fault or object of a cell does: blk_take), a kernel object of any
 * size for either cell (obj_new, which takes a block when its object block is full), the
 * destruction of either cell (eng_cell_destroy), or a new cell in a free slot (with any quota: the
 * reset cell_create does, modelled below). Eviction (spark_reclaim, the Rust half) may destroy the
 * other cell when the pool is empty, never the one asking. Every kernel call answers anything
 * (kernel_any.h); a failure unwinds (die) and the step ends there (eng_longjmp below), the cell's
 * kill being its destruction, a step of its own.
 *
 * Properties, after every step and at every unwind:
 *   1. A cell never holds more blocks than its quota (nblk <= quota_blk), also at the failing step
 *      of an unwind, and nblk is exactly the length of its chain of blocks.
 *   2. Every block is in exactly one place: the free pool or one cell's chain (no block in two
 *      cells, none lost, none freed twice): pool + chains = all P blocks, pairwise disjoint.
 *   3. A destroyed cell holds nothing (no blocks, empty chain); its blocks are back in the pool.
 *   4. A cell stopped for its quota (DEATH_MEMLIMIT) is stopped exactly at its quota, and one
 *      stopped for the pool (DEATH_NOMEM) only when the pool is empty.
 *   5. A live cell's object block is one of its own blocks.
 * Bounds: P blocks, two cells, up to N_OP steps; the block arrays, cell table and heap bitmap of
 * engine.c shrunk to that (run.sh). Stand-ins: every seL4 call answers any error or value (kernel_any.h),
 * the Rust half's eviction any choice that frees another cell. What is checked is the manager's
 * accounting of blocks, not the kernel, and not what the kernel does with a block's memory. */
#include <stdbool.h>
#include <stdint.h>
#include "engine_model.c"   /* engine.c with three array sizes shrunk, made by run.sh */
#include "kernel_any.h"

#ifndef P
#define P 6
#endif
#ifndef N_OP
#define N_OP 4
#endif

const uint64_t spark_start_allowance_us = 4000000; /* spark_proto::START_ALLOWANCE_US */

uint64_t nondet_u64(void);
unsigned nondet_unsigned(void);
bool nondet_bool(void);

/* ---- the cell being served: where an unwind lands */
static int cur = -1;
static uint32_t tsc_info[8]; /* the kernel's TSC page: freq() reads the frequency in MHz */
static uint64_t jb[24];

/* Is block b in cell k's chain? */
static bool holds(int k, uint16_t b)
{
    uint32_t len = 0;
    for (uint16_t x = cells[k].blk_head; x != NONE && x < P && len <= P; x = blk_next[x], len++)
        if (x == b) return true;
    return false;
}

/* Properties 1-3 and 5 over the whole pool. */
static void check_pool(void)
{
    bool seen[P] = { 0 };
    unsigned n = 0;
    __CPROVER_assert(pool_nfree <= P, "the pool never holds more than all blocks");
    for (unsigned i = 0; i < pool_nfree && i < P; i++) {
        uint16_t b = pool_free[i];
        __CPROVER_assert(b < P, "a free block is a block of the pool");
        if (b >= P) return;
        __CPROVER_assert(!seen[b], "a free block is free once");
        seen[b] = true;
        n++;
    }
    for (int k = 0; k < 2; k++) {
        const struct cell *c = &cells[k];
        uint32_t len = 0;
        for (uint16_t b = c->blk_head; b != NONE && len <= P; b = blk_next[b]) {
            __CPROVER_assert(b < P, "a cell's block is a block of the pool");
            if (b >= P) return;
            __CPROVER_assert(!seen[b], "a cell's block is nowhere else (not free, not the neighbour's)");
            seen[b] = true;
            len++;
            n++;
        }
        __CPROVER_assert(len == c->nblk, "nblk is the length of the cell's chain");
        __CPROVER_assert(c->nblk <= c->quota_blk, "a cell never holds more blocks than its quota");
        if (!c->live) __CPROVER_assert(c->nblk == 0 && c->blk_head == NONE, "a destroyed cell holds nothing");
        if (c->live && c->obj_blk != NONE) __CPROVER_assert(holds(k, c->obj_blk), "a live cell's object block is its own");
    }
    __CPROVER_assert(n == P, "every block is free or held: none lost");
}

/* An unwind (die() with a landing pad set): the step ends here; the landing pad's kill (the cell's
 * destruction) is checked as its own step from every state between steps. A block is linked into
 * a chain in blk_take with no unwind in between, so the chains are whole at every unwind. */
int eng_setjmp(uint64_t *buf) { (void)buf; return 0; }
void eng_longjmp(uint64_t *buf)
{
    (void)buf;
    __CPROVER_assert(cur == 0 || cur == 1, "an unwind only while a cell is served");
    __CPROVER_assert(cells[cur].nblk <= cells[cur].quota_blk, "a cell never holds more blocks than its quota (at an unwind)");
    if (fail_code == DEATH_MEMLIMIT)
        __CPROVER_assert(cells[cur].nblk == cells[cur].quota_blk, "stopped for its quota exactly at its quota");
    if (fail_code == DEATH_NOMEM)
        __CPROVER_assert(pool_nfree == 0, "stopped for the pool only when it is empty");
    check_pool();
    __CPROVER_assume(0);
}

/* Eviction: the Rust half destroys an idle cell other than the one asking, or none. */
int spark_reclaim(int for_cell)
{
    __CPROVER_assert(for_cell == cur, "eviction is asked for the cell being served");
    if (for_cell != 1 && cells[1].live && nondet_bool()) { eng_cell_destroy(1); return 1; }
    if (for_cell != 0 && cells[0].live && nondet_bool()) { eng_cell_destroy(0); return 1; }
    return 0;
}

/* cell_create's reset of a free slot (engine.c: memset, blk_head, obj_blk, quota_blk), with any
 * quota; the rest of cell_create (its kernel objects) goes through obj_new, a step of its own. */
static void renew(int k)
{
    struct cell *c = &cells[k];
    if (c->live) return;
    *c = (struct cell){ 0 };   /* memset(c, 0, sizeof(*c)): engine.c's memset is a byte loop */
    c->blk_head = NONE;
    c->obj_blk = NONE;
    c->quota_blk = nondet_unsigned();
    __CPROVER_assume(c->quota_blk <= P + 1);
    c->live = true;
}

int main(void)
{
    tsc_info_base = (uintptr_t)tsc_info;
    tsc_info[4] = 3000;
    for (unsigned i = 0; i < P; i++) pool_free[i] = (uint16_t)i;
    pool_nfree = pool_total = P;
    for (int k = 0; k < 2; k++) {
        cells[k].live = false;
        cells[k].blk_head = NONE;
        cells[k].nblk = 0;
        renew(k);
    }
    unwind = jb;
    check_pool();
    for (int s = 0; s < N_OP; s++) {
        unsigned op = nondet_unsigned();
        int k = nondet_bool() ? 1 : 0;
        if (op == 0) {
            if (cells[k].live) {
                cur = k;
                (void)blk_take(&cells[k]);
                cur = -1;
            }
        } else if (op == 1) {
            if (cells[k].live) {
                cur = k;
                unsigned bits = nondet_unsigned();
                __CPROVER_assume(bits <= BLK_BITS);
                obj_new(&cells[k], CN_SELF, 0, nondet_sel4_word(), 0, bits);
                cur = -1;
            }
        } else if (op == 2) {
            eng_cell_destroy(k);
        } else {
            renew(k);
        }
        check_pool();
    }
    return 0;
}
