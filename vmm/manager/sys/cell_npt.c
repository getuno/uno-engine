/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm C5.1 and gap 5.1: s1/npt.h for the M1 cell VMM. The cell does not own its nested page tables: the manager
 * maps RAM, in chunks of 2 MiB.
 *
 * Eager (C5.1): the manager maps every RAM chunk the VMM asked for before the guest runs, so for s1/snapshot.c all of
 * guest RAM is always mapped and there is nothing to do here.
 *
 * Lazy (gap 5.1, docs/SNAP_CELL_51.md §2.2; cell_npt_lazy_start()): the manager deferred the RAM — the chunks are in
 * this VMM's address space, not in the guest's page tables. For s1/snapshot.c "mapped" then means "loaded from the
 * snapshot": npt_map(page) records a 4 KiB page as loaded (the VMM's own accesses load single pages, s1_lazy_touch),
 * and when the last page of a chunk is loaded the chunk goes to the guest: populate(chunk), the manager's
 * VMM_OP_MEM_POPULATE, once per chunk. The guest never sees a chunk that is not completely loaded.
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "npt.h"
#include "cell_npt.h"

#define MAX_PAGES ((uint64_t)CELL_NPT_MAX_CHUNKS * CELL_NPT_CHUNK_PAGES)

static uint64_t pages;
static bool lazy;   /* a lazy restore was started (stays set when it is complete: everything is loaded then) */
static bool failed; /* the manager refused a chunk */
static bool (*populate_fn)(uint64_t chunk);
static uint64_t loaded[MAX_PAGES / 64];              /* per page: loaded from the snapshot */
static uint16_t chunk_loaded[CELL_NPT_MAX_CHUNKS];   /* per chunk: pages loaded */
static uint64_t chunk_mapped[CELL_NPT_MAX_CHUNKS / 64]; /* per chunk: handed to the guest */
static uint64_t nr_loaded, nr_chunks, nr_chunks_mapped;

/* Not called in the cell (s1/snapshot.c does not; the S1 stand's own VMM creates its page tables here): the eager
 * state, in which all of RAM is with the guest. */
bool npt_init(uint64_t ram_gpa, uint64_t nr_pages)
{
    (void)ram_gpa;
    pages = nr_pages;
    lazy = false;
    failed = false;
    return true;
}

bool cell_npt_lazy_start(uint64_t nr_pages, bool (*populate)(uint64_t chunk))
{
    if (!populate || nr_pages == 0 || nr_pages % CELL_NPT_CHUNK_PAGES || nr_pages > MAX_PAGES) {
        return false;
    }
    pages = nr_pages;
    memset(loaded, 0, sizeof(loaded));
    memset(chunk_loaded, 0, sizeof(chunk_loaded));
    memset(chunk_mapped, 0, sizeof(chunk_mapped));
    nr_loaded = 0;
    nr_chunks = pages / CELL_NPT_CHUNK_PAGES;
    nr_chunks_mapped = 0;
    populate_fn = populate;
    failed = false;
    lazy = true;
    return true;
}

bool cell_npt_lazy(void)
{
    return lazy && nr_chunks_mapped != nr_chunks;
}

bool cell_npt_failed(void)
{
    return failed;
}

bool cell_npt_chunk_mapped(uint64_t chunk)
{
    if (!lazy) {
        return true;
    }
    return chunk < nr_chunks && (chunk_mapped[chunk / 64] >> (chunk % 64) & 1);
}

uint64_t cell_npt_chunks_left(void)
{
    return lazy ? nr_chunks - nr_chunks_mapped : 0;
}

uint64_t cell_npt_next_unmapped(uint64_t from)
{
    if (!lazy || nr_chunks_mapped == nr_chunks) {
        return UINT64_MAX;
    }
    for (uint64_t i = 0; i < nr_chunks; i++) {
        uint64_t c = (from + i) % nr_chunks;
        if (!(chunk_mapped[c / 64] >> (c % 64) & 1)) {
            return c;
        }
    }
    return UINT64_MAX;
}

/* hand a chunk whose pages are all loaded to the guest */
static bool chunk_done(uint64_t c)
{
    if (!populate_fn(c)) {
        failed = true;
        return false;
    }
    chunk_mapped[c / 64] |= 1ull << (c % 64);
    nr_chunks_mapped++;
    return true;
}

#if defined(CELL_LAZY_MUTANT_MAP_BEFORE_COPY)
bool cell_npt_mutant_hand_over(uint64_t c)
{
    if (!lazy || failed || c >= nr_chunks || (chunk_mapped[c / 64] >> (c % 64) & 1)) {
        return false;
    }
    return chunk_done(c);
}
#endif

bool npt_map(uint64_t page)
{
    if (!lazy) {
        return true;
    }
    if (page >= pages || failed) {
        return false;
    }
    if (loaded[page / 64] >> (page % 64) & 1) {
        return true;
    }
    loaded[page / 64] |= 1ull << (page % 64);
    nr_loaded++;
    uint64_t c = cell_npt_chunk_of(page);
    if (++chunk_loaded[c] == CELL_NPT_CHUNK_PAGES) {
        return chunk_done(c);
    }
    return true;
}

bool npt_unmap(uint64_t page)
{
    return false;
}

/* For s1/snapshot.c: is the page loaded (a page that is not must be loaded before anyone reads it)? */
bool npt_is_mapped(uint64_t page)
{
    if (!lazy) {
        return true;
    }
    return page < pages && (loaded[page / 64] >> (page % 64) & 1);
}

/* Eager: nothing to do. Lazy (s1_lazy_abandon: the contents do not matter any more): every chunk that is not with
 * the guest yet goes to it as it is. */
bool npt_map_all(void)
{
    if (!lazy) {
        return true;
    }
    for (uint64_t c = 0; c < nr_chunks; c++) {
        if (!(chunk_mapped[c / 64] >> (c % 64) & 1)) {
            if (failed || !chunk_done(c)) {
                return false;
            }
            chunk_loaded[c] = CELL_NPT_CHUNK_PAGES;
        }
    }
    memset(loaded, 0xff, (size_t)(pages / 8));
    nr_loaded = pages;
    return true;
}

/* The manager never takes RAM out of the guest's page tables for a restore: a restore is into a new cell. */
bool npt_unmap_all(void)
{
    return false;
}

/* s1_restore() compares this with the guest's pages. Eager: "all mapped" (it needs no npt_map_all(); with pages = 0
 * any value that is not 0). Lazy: the pages loaded — 0 at the start (nothing to unmap), all of them at the end, which
 * is when the last chunk went to the guest (chunks are whole: cell_npt_lazy_start). */
uint64_t npt_nr_mapped(void)
{
    if (lazy) {
        return nr_loaded;
    }
    return pages ? pages : 1;
}

uint64_t npt_nr_tables(void)
{
    return 0;
}
