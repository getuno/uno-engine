/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm gap 5.1 (docs/SNAP_CELL_51.md §2.2): what the cell VMM adds to s1/npt.h for a lazy RESTORE whose RAM the
 * manager deferred. The manager owns the nested page tables and maps RAM in chunks of 2 MiB; the VMM owns the
 * contents. s1/snapshot.c loads 4 KiB pages (npt_map(page) = "this page is loaded"); when all 512 pages of a chunk
 * are loaded, the chunk is handed to the guest once, through the callback (VMM_OP_MEM_POPULATE).
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>

#define CELL_NPT_CHUNK_PAGES 512u /* 2 MiB of 4 KiB pages */
#define CELL_NPT_MAX_CHUNKS 512u  /* the S1 format's limit (s1/snapshot.c MAX_CHUNKS; the manager's SNAP_RAM_MAX) */

/* The index of the chunk a page is in, and the pure counters below, are checked on the host: test_cell_npt.c (make m1-test). */
static inline uint64_t cell_npt_chunk_of(uint64_t page)
{
    return page / CELL_NPT_CHUNK_PAGES;
}

/* Before s1_restore(LAZY) of a guest with `nr_pages` of RAM: no page is loaded, no chunk is in the guest's page
 * tables. `populate(chunk)` asks the manager to map a chunk whose pages are all loaded; false from it is fatal for
 * the restore (cell_npt_failed()). false: this RAM cannot be restored lazily (not whole chunks, or too many). */
bool cell_npt_lazy_start(uint64_t nr_pages, bool (*populate)(uint64_t chunk));
/* A lazy restore was started and not every chunk is with the guest yet. */
bool cell_npt_lazy(void);
/* The chunk is in the guest's page tables (always, when no lazy restore is under way). */
bool cell_npt_chunk_mapped(uint64_t chunk);
/* Chunks still to be handed to the guest; the first of them at or after `from` (wrapping), or UINT64_MAX. */
uint64_t cell_npt_chunks_left(void);
uint64_t cell_npt_next_unmapped(uint64_t from);
/* The manager refused a chunk. */
bool cell_npt_failed(void);
#if defined(CELL_LAZY_MUTANT_MAP_BEFORE_COPY)
/* The stand's mutant only (cell_vmm.c lazy_npf, M1S_LAZY_MUTANT=1): hand the chunk to the guest as it is, before any
 * of its pages is loaded. */
bool cell_npt_mutant_hand_over(uint64_t chunk);
#endif
