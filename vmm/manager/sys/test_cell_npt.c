/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of cell_npt.c (gap 5.1, docs/SNAP_CELL_51.md §2.2), the bookkeeping of a lazy RESTORE in the cell VMM:
 * a chunk goes to the guest exactly once, and only when all of its 512 pages are loaded; a refusal of the manager is
 * fatal; without a lazy restore everything is "mapped", as before. Built and run by `make m1-test` (make m1-npt-test).
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "npt.h"
#include "cell_npt.h"

#define CHUNKS 96u /* the C5 stand's 192 MiB */
static unsigned calls[CELL_NPT_MAX_CHUNKS];
static unsigned total;
static uint64_t refuse = UINT64_MAX;
static bool check_loaded; /* at the call every page of the chunk is loaded */

static bool populate(uint64_t chunk)
{
    assert(chunk < CELL_NPT_MAX_CHUNKS);
    if (check_loaded) {
        for (uint64_t p = chunk * CELL_NPT_CHUNK_PAGES; p < (chunk + 1) * CELL_NPT_CHUNK_PAGES; p++) {
            assert(npt_is_mapped(p));
        }
    }
    assert(!cell_npt_chunk_mapped(chunk)); /* not yet: the manager has not answered */
    if (chunk == refuse) {
        return false;
    }
    calls[chunk]++;
    total++;
    return true;
}

static void start(uint64_t chunks)
{
    memset(calls, 0, sizeof(calls));
    total = 0;
    refuse = UINT64_MAX;
    check_loaded = true;
    assert(cell_npt_lazy_start(chunks * CELL_NPT_CHUNK_PAGES, populate));
}

static uint64_t rnd_state = 0x51c0ffee;
static uint64_t rnd(void)
{
    rnd_state ^= rnd_state << 13;
    rnd_state ^= rnd_state >> 7;
    rnd_state ^= rnd_state << 17;
    return rnd_state;
}

int main(void)
{
    /* eager (C5.1), unchanged — the cell as it starts, nothing was ever called: everything is mapped (s1_restore
     * wants "not 0" where it does not know the pages), nothing is asked of the manager */
    assert(!cell_npt_lazy() && !cell_npt_failed() && cell_npt_chunks_left() == 0);
    assert(npt_nr_mapped() != 0 && npt_is_mapped(0) && npt_is_mapped(12345));
    assert(cell_npt_chunk_mapped(0) && cell_npt_chunk_mapped(CHUNKS - 1) && cell_npt_next_unmapped(0) == UINT64_MAX);
    assert(npt_map(7) && npt_map_all() && !npt_unmap(7) && !npt_unmap_all());
    assert(npt_init(0, CHUNKS * CELL_NPT_CHUNK_PAGES) && npt_nr_mapped() == CHUNKS * CELL_NPT_CHUNK_PAGES);

    /* what cannot be restored lazily: not whole chunks, too much, nothing, no callback */
    assert(!cell_npt_lazy_start(CELL_NPT_CHUNK_PAGES + 1, populate) && !cell_npt_lazy());
    assert(!cell_npt_lazy_start((uint64_t)(CELL_NPT_MAX_CHUNKS + 1) * CELL_NPT_CHUNK_PAGES, populate));
    assert(!cell_npt_lazy_start(0, populate) && !cell_npt_lazy_start(CELL_NPT_CHUNK_PAGES, NULL));
    assert(!cell_npt_lazy() && npt_is_mapped(12345)); /* a refusal changes nothing */
    assert(cell_npt_lazy_start((uint64_t)CELL_NPT_MAX_CHUNKS * CELL_NPT_CHUNK_PAGES, populate));

    /* lazy: nothing is loaded at the start (s1_restore wants 0 mapped) */
    start(CHUNKS);
    assert(cell_npt_lazy() && npt_nr_mapped() == 0 && cell_npt_chunks_left() == CHUNKS);
    assert(!npt_is_mapped(0) && !cell_npt_chunk_mapped(0) && cell_npt_next_unmapped(5) == 5);
    assert(!npt_map(CHUNKS * CELL_NPT_CHUNK_PAGES) && !npt_is_mapped(CHUNKS * CELL_NPT_CHUNK_PAGES));
    assert(!cell_npt_chunk_mapped(CHUNKS));
    /* 511 pages of chunk 3: loaded, the chunk is not the guest's */
    for (uint64_t i = 0; i < CELL_NPT_CHUNK_PAGES - 1; i++) {
        assert(npt_map(3 * CELL_NPT_CHUNK_PAGES + i));
    }
    assert(total == 0 && !cell_npt_chunk_mapped(3) && npt_nr_mapped() == CELL_NPT_CHUNK_PAGES - 1);
    assert(npt_map(3 * CELL_NPT_CHUNK_PAGES)); /* again: counted once */
    assert(total == 0 && npt_nr_mapped() == CELL_NPT_CHUNK_PAGES - 1);
    /* the last page: handed over, once */
    assert(npt_map(4 * CELL_NPT_CHUNK_PAGES - 1));
    assert(total == 1 && calls[3] == 1 && cell_npt_chunk_mapped(3) && cell_npt_chunks_left() == CHUNKS - 1);
    assert(npt_map(4 * CELL_NPT_CHUNK_PAGES - 1) && total == 1);
    assert(cell_npt_next_unmapped(3) == 4 && cell_npt_next_unmapped(CHUNKS - 1) == CHUNKS - 1);

    /* every page in a random order: every chunk exactly once, each when its last page is in; at the end all of RAM */
    start(CHUNKS);
    uint64_t n = (uint64_t)CHUNKS * CELL_NPT_CHUNK_PAGES;
    uint32_t *order = malloc(n * sizeof(*order));
    assert(order);
    for (uint64_t i = 0; i < n; i++) {
        order[i] = (uint32_t)i;
    }
    for (uint64_t i = n - 1; i > 0; i--) {
        uint64_t j = rnd() % (i + 1);
        uint32_t t = order[i];
        order[i] = order[j];
        order[j] = t;
    }
    for (uint64_t i = 0; i < n; i++) {
        unsigned before = total;
        assert(npt_map(order[i]) && npt_is_mapped(order[i]) && npt_nr_mapped() == i + 1);
        assert(total - before <= 1 && cell_npt_chunks_left() == CHUNKS - total);
        if (total != before) {
            assert(calls[cell_npt_chunk_of(order[i])] == 1 && cell_npt_chunk_mapped(cell_npt_chunk_of(order[i])));
        }
        if (rnd() % 64 == 0) {
            assert(npt_map(order[rnd() % (i + 1)])); /* a page that is in already */
        }
    }
    free(order);
    assert(total == CHUNKS && !cell_npt_lazy() && cell_npt_next_unmapped(0) == UINT64_MAX);
    for (uint64_t c = 0; c < CHUNKS; c++) {
        assert(calls[c] == 1 && cell_npt_chunk_mapped(c));
    }
    assert(npt_nr_mapped() == n && npt_map_all() && total == CHUNKS && !cell_npt_failed());

    /* the manager refuses a chunk: fatal, nothing more is loaded or handed over */
    start(4);
    refuse = 2;
    for (uint64_t p = 0; p < 4 * CELL_NPT_CHUNK_PAGES; p++) {
        bool ok = npt_map(p);
        assert(ok == (p < 3 * CELL_NPT_CHUNK_PAGES - 1));
    }
    assert(cell_npt_failed() && total == 2 && !cell_npt_chunk_mapped(2) && !cell_npt_chunk_mapped(3));
    assert(!npt_map_all() && total == 2 && cell_npt_chunks_left() == 2);
    /* another lazy restore starts clean */
    assert(cell_npt_lazy_start(4 * CELL_NPT_CHUNK_PAGES, populate) && !cell_npt_failed() && cell_npt_chunks_left() == 4);

    /* s1_lazy_abandon: what is left goes over as it is, once per chunk */
    start(8);
    for (uint64_t p = 0; p < CELL_NPT_CHUNK_PAGES; p++) {
        assert(npt_map(5 * CELL_NPT_CHUNK_PAGES + p));
    }
    assert(npt_map(17) && total == 1);
    check_loaded = false;
    assert(npt_map_all() && total == 8 && npt_nr_mapped() == 8 * CELL_NPT_CHUNK_PAGES && !cell_npt_lazy());
    for (uint64_t c = 0; c < 8; c++) {
        assert(calls[c] == 1);
    }
    assert(npt_map(17) && npt_map_all() && total == 8);

#if defined(CELL_LAZY_MUTANT_MAP_BEFORE_COPY)
    /* the stand's mutant (cell_vmm.c lazy_npf, M1S_LAZY_MUTANT=1): the chunk the guest touched goes over before its
     * pages are loaded. The check in populate() must stop it (make m1-npt-test runs this build and wants it to fail) */
    start(4);
    assert(npt_map(CELL_NPT_CHUNK_PAGES + 3));
    cell_npt_mutant_hand_over(1);
    printf("cell_npt: the mutant was not caught\n");
    return 0;
#endif
    printf("cell_npt: PASS\n");
    return 0;
}
