/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host check of the cell manager's region bookkeeping (manager/region.h): `make -C cell-system
 * region-test`. engine.c does the same steps with kernel calls in between. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../region.h"

#define FRAME (2ull << 20)
#define MARGIN (4ull << 20)

static struct region g[RGN_MAX];
static uint64_t wm, next_slot;
static unsigned ut_bits;

/* engine.c's eng_stage_begin + eng_stage_end(keep = 1), without the kernel. */
static int stage(uint64_t len)
{
    uint64_t n = rgn_frames(len, FRAME);
    bool fresh;
    int r = rgn_pick(g, RGN_MAX, n, &fresh);
    if (r < 0) return -1;
    if (fresh) {
        if (!rgn_fresh_fits(wm, n, FRAME, ut_bits, MARGIN)) return -1;
        wm = (wm + FRAME - 1) / FRAME * FRAME + n * FRAME;
        g[r] = (struct region){ .first = next_slot, .held = n };
        next_slot += n;
    }
    g[r].n_large = n;
    g[r].size = len;
    g[r].state = RGN_LIVE;
    return r;
}

static void reset(unsigned bits, uint64_t own)
{
    memset(g, 0, sizeof g);
    ut_bits = bits;
    wm = own;   /* the manager's own objects come first (endpoint, prog text, ...) */
    next_slot = 0;
}

static void basics(void)
{
    assert(rgn_frames(0, FRAME) == 1 && rgn_frames(1, FRAME) == 1 && rgn_frames(FRAME, FRAME) == 1 && rgn_frames(FRAME + 1, FRAME) == 2);
    /* 2^28: 128 frames; minus the margin (2 frames) */
    assert(rgn_fresh_fits(0, 126, FRAME, 28, MARGIN));
    assert(!rgn_fresh_fits(0, 127, FRAME, 28, MARGIN));
    assert(!rgn_fresh_fits(1, 126, FRAME, 28, MARGIN));   /* the watermark is aligned up first */
    assert(!rgn_fresh_fits(1ull << 29, 1, FRAME, 28, MARGIN));
    assert(!rgn_fresh_fits(0, ~0ull / 2, FRAME, 31, MARGIN));
    /* best fit among freed regions; an empty slot only when none fits */
    reset(28, 0);
    int a = stage(4 * FRAME), b = stage(6 * FRAME), c = stage(FRAME);
    assert(a == 0 && b == 1 && c == 2);
    g[b].state = RGN_DEAD;
    g[a].state = RGN_DEAD;
    bool fresh;
    assert(rgn_pick(g, RGN_MAX, 3, &fresh) == a && !fresh);
    assert(rgn_pick(g, RGN_MAX, 5, &fresh) == b && !fresh);
    assert(rgn_pick(g, RGN_MAX, 7, &fresh) == 3 && fresh);
    int d = stage(3 * FRAME);
    assert(d == a && g[d].held == 4 && g[d].n_large == 3);
    assert(rgn_free_frames(g, RGN_MAX, wm, FRAME, 28, MARGIN) == 128 - 11 - 2 + 6);
}

/* The hackathon with STORE_BITS=31: two shared runtimes, 300 apps redeployed 20 times (each
 * version's bundle freed when the next is in), ten apps with an engine of their own. */
static void hackathon(void)
{
    reset(31, 16ull << 20);
    assert(stage(71453552) >= 0 && stage(79526883) >= 0);
    for (int i = 0; i < 10; i++) assert(stage(80ull << 20) >= 0);
    static int cur[300];
    for (int v = 0; v <= 20; v++)
        for (int app = 0; app < 300; app++) {
            int r = stage(40 << 10);
            assert(r >= 0);
            if (v) g[cur[app]].state = RGN_DEAD;   /* eng_region_free of the replaced version */
            cur[app] = r;
        }
    uint64_t live = 0, dead = 0;
    for (int i = 0; i < RGN_MAX; i++) live += g[i].state == RGN_LIVE, dead += g[i].state == RGN_DEAD;
    assert(live == 312 && dead == 1);   /* the frames of old versions are reused, not grown */
    printf("hackathon: %llu regions live, store used %llu MiB of 2048\n", (unsigned long long)live, (unsigned long long)(wm >> 20));
    /* the default image (STORE_BITS=28, 256 MiB): both runtimes, then ~90 MiB */
    reset(28, 16ull << 20);
    assert(stage(71453552) >= 0 && stage(79526883) >= 0);
    assert(stage(100ull << 20) < 0);
    assert(stage(80ull << 20) >= 0);
}

int main(void)
{
    basics();
    hackathon();
    puts("region-test: ok");
    return 0;
}
