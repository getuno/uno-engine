/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness: the artifact store's bookkeeping of the cell manager (region.h: rgn_frames,
 * rgn_pick, rgn_fresh_fits, rgn_free_frames), what engine.c's stage_begin and eng_store_free_bytes
 * decide with. A tenant chooses its artifacts' sizes and, through its deploys, which regions are
 * live, staged or freed; the bookkeeping must not hand it frames of an artifact still in use, nor
 * fewer frames than its artifact needs, nor storage beyond the untyped.
 *
 * Properties, for every input within the bounds:
 *   1. rgn_frames: the frames cover the artifact exactly: (n - 1) * frame < len <= n * frame
 *      (n = 1 for len 0), no unsigned overflow.
 *   2. rgn_pick: it returns a freed region (RGN_DEAD) with at least n frames, the smallest such
 *      (best fit), *fresh = false; if there is none, the first empty slot, *fresh = true; -1 only
 *      if there is neither. Never a live or staging region (an artifact in use, or being
 *      uploaded, is never given to another artifact).
 *   3. rgn_fresh_fits: true exactly when the watermark aligned up to a frame, plus n frames, plus
 *      the margin, is within the untyped (the arithmetic of a specification in 128 bits), no
 *      unsigned overflow.
 *   4. rgn_free_frames: exactly the fresh frames left above the margin plus the frames of the
 *      freed regions (128-bit specification), no unsigned overflow.
 * Bounds: up to N_RG regions in any states and sizes (the functions take any table; engine.c's
 * has RGN_MAX), frame any power of two 2^12..2^30, untyped 2^ut_bits with ut_bits up to 48 (256 TiB), the
 * watermark and the margin up to the untyped's size, a region up to the untyped's frames, an
 * artifact up to 512 MiB (lib.rs stage_begin refuses anything larger before engine.c sees it).
 * Pure functions, no seL4 call: nothing is stubbed. Not covered: how engine.c's staging then uses
 * the pick (the frame slots, rgn_next, the mapping). */
#include <stdbool.h>
#include <stdint.h>
#include "region.h"

#ifndef N_RG
#define N_RG 4
#endif
#define LEN_MAX (512ull << 20)

uint64_t nondet_u64(void);
unsigned nondet_unsigned(void);
uint8_t nondet_u8(void);

typedef unsigned __int128 u128;

int main(void)
{
    unsigned fb = nondet_unsigned(), ut_bits = nondet_unsigned();
    __CPROVER_assume(fb >= 12 && fb <= 30 && ut_bits >= fb && ut_bits <= 48);
    uint64_t frame = 1ull << fb, ut = 1ull << ut_bits;

    /* 1. rgn_frames */
    uint64_t len = nondet_u64();
    __CPROVER_assume(len <= LEN_MAX);
    uint64_t n = rgn_frames(len, frame);
    __CPROVER_assert(n >= 1, "at least one frame");
    __CPROVER_assert((u128)n * frame >= len, "the frames hold the whole artifact");
    __CPROVER_assert(len == 0 ? n == 1 : (u128)(n - 1) * frame < len, "no frame more than needed");

    /* 2. rgn_pick, on a table of any states and sizes, for any number of frames */
    struct region g[N_RG];
    for (int i = 0; i < N_RG; i++) {
        g[i].state = nondet_u8();
        __CPROVER_assume(g[i].state <= RGN_DEAD);
        g[i].held = nondet_u64();
        __CPROVER_assume(g[i].held <= ut / frame);
        g[i].first = nondet_u64(); g[i].n_large = nondet_u64(); g[i].size = nondet_u64();
    }
    uint64_t want = nondet_u64();
    bool fresh = nondet_u8() & 1;
    int r = rgn_pick(g, N_RG, want, &fresh);
    __CPROVER_assert(r >= -1 && r < N_RG, "a slot of the table or -1");
    bool any_dead = false, any_empty = false;
    int first_empty = -1;
    for (int i = 0; i < N_RG; i++) {
        if (g[i].state == RGN_DEAD && g[i].held >= want) any_dead = true;
        if (g[i].state == RGN_EMPTY) { any_empty = true; if (first_empty < 0) first_empty = i; }
    }
    if (r >= 0) {
        __CPROVER_assert(g[r].state == RGN_DEAD || g[r].state == RGN_EMPTY, "never a live or staging region");
        if (!fresh) {
            __CPROVER_assert(g[r].state == RGN_DEAD && g[r].held >= want, "a reused region has enough frames");
            for (int i = 0; i < N_RG; i++)
                if (g[i].state == RGN_DEAD && g[i].held >= want)
                    __CPROVER_assert(g[r].held <= g[i].held, "best fit: the smallest freed region that is enough");
        } else {
            __CPROVER_assert(!any_dead, "fresh frames only when no freed region is enough");
            __CPROVER_assert(r == first_empty, "fresh: the first empty slot");
        }
    } else {
        __CPROVER_assert(!any_dead && !any_empty, "-1 only when there is no freed region that fits and no empty slot");
    }

    /* 3. rgn_fresh_fits */
    uint64_t wm = nondet_u64(), margin = nondet_u64(), k = nondet_u64();
    __CPROVER_assume(wm <= ut && margin <= ut);
    u128 at = ((u128)wm + frame - 1) / frame * frame;
    bool fits = rgn_fresh_fits(wm, k, frame, ut_bits, margin);
    __CPROVER_assert(fits == (at + (u128)k * frame + margin <= ut), "fits exactly when aligned watermark + frames + margin is within the untyped");

    /* 4. rgn_free_frames */
    uint64_t free = rgn_free_frames(g, N_RG, wm, frame, ut_bits, margin);
    u128 spec = at + margin < ut ? (ut - at - margin) / frame : 0;
    for (int i = 0; i < N_RG; i++)
        if (g[i].state == RGN_DEAD) spec += g[i].held;
    __CPROVER_assert(free == spec, "free frames: fresh above the margin plus those of freed regions");
    return 0;
}
