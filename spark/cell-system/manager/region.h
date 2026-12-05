/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Artifact regions of the cell manager (docs/SHARED_RUNTIME.md §5): the bookkeeping only, no seL4
 * calls, so that it can be checked on any host (manager/test_region.c, `make region-test`).
 *
 * A region is the frames holding one stored artifact (a code artifact — a shared runtime or an
 * app's own engine — or a deploy bundle), in 2 MiB frames of the storage untyped. The untyped only
 * hands out fresh memory (its watermark never goes back), so a region that is freed keeps its
 * frames: a later artifact that needs at most as many frames takes them (best fit: the smallest
 * that fits). Frames are never coalesced across regions — the same model as spark_proto::store::
 * Frames, which the Rust half and the model (spark-cell-sim) use. Which artifact is freed is the
 * Rust half's choice (spark_proto::store::Lru: least recently used, referenced by no deploy). */
#ifndef SPARK_REGION_H
#define SPARK_REGION_H

#include <stdbool.h>
#include <stdint.h>

/* Regions at once (stored, freed-with-frames, or being staged). More than the frames of the
 * largest storage untyped (STORE_BITS 32: 2048 frames), so a free slot is never what is missing. */
#define RGN_MAX 4096

enum { RGN_EMPTY, RGN_STAGING, RGN_LIVE, RGN_DEAD };

struct region {
    uint64_t first;     /* CN slot of its first frame (frames are consecutive slots) */
    uint64_t held;      /* frames it owns (0: an empty slot) */
    uint64_t n_large;   /* frames the artifact uses (<= held) */
    uint64_t size;      /* the artifact's bytes */
    uint8_t state;
};

/* Frames an artifact of `len` bytes takes (at least one). */
static inline uint64_t rgn_frames(uint64_t len, uint64_t frame)
{
    uint64_t n = (len + frame - 1) / frame;
    return n ? n : 1;
}

/* Where to stage an artifact of `n` frames: the freed region with the fewest frames that are
 * enough (*fresh = false: its frames are reused), else an empty slot (*fresh = true: the caller
 * allocates `n` new frames, if the untyped has them). -1: no slot at all. */
static inline int rgn_pick(const struct region *g, int max, uint64_t n, bool *fresh)
{
    int best = -1, empty = -1;
    for (int i = 0; i < max; i++) {
        if (g[i].state == RGN_DEAD && g[i].held >= n && (best < 0 || g[i].held < g[best].held)) best = i;
        if (g[i].state == RGN_EMPTY && empty < 0) empty = i;
    }
    *fresh = best < 0;
    return best >= 0 ? best : empty;
}

/* Can the storage untyped of 2^ut_bits bytes, used up to its watermark `wm`, give `n` more frames
 * and still keep `margin` bytes for the manager's own small objects (page tables of its windows)?
 * Retyping aligns the watermark up to the object's size first. */
static inline bool rgn_fresh_fits(uint64_t wm, uint64_t n, uint64_t frame, unsigned ut_bits, uint64_t margin)
{
    uint64_t ut = 1ull << ut_bits;
    uint64_t at = (wm + frame - 1) / frame * frame;
    if (at > ut || n > (ut - at) / frame) return false;
    return ut - at - n * frame >= margin;
}

/* Frames not holding a stored artifact: fresh ones left in the untyped, and those of freed regions. */
static inline uint64_t rgn_free_frames(const struct region *g, int max, uint64_t wm, uint64_t frame, unsigned ut_bits, uint64_t margin)
{
    uint64_t ut = 1ull << ut_bits, at = (wm + frame - 1) / frame * frame, n = 0;
    if (at + margin < ut) n = (ut - at - margin) / frame;
    for (int i = 0; i < max; i++)
        if (g[i].state == RGN_DEAD) n += g[i].held;
    return n;
}

#endif
