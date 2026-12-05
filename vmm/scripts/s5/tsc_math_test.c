/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm S5: host test of the guest TSC scaling arithmetic of s5/patches/libvmm (tsc_scale, tsc_unscale:
 * the VMM's freestanding code, 128-bit multiply and one DIVQ instead of a 128-bit division). The functions
 * are cut out of a prepared libvmm tree's guest_time.c (make s5-unit) into tsc_math.inc and checked here
 * against the host compiler's 128-bit division, for the VT-x (16.48) and SVM (8.32) fixed points:
 *   unscale(g) is the least h with scale(h) >= g (or UINT64_MAX when no 64-bit h reaches g),
 *   scale is floor((h * ratio) >> frac),
 *   the ratio of s1_tsc_ratio_plan (round(guest_hz << frac / host_hz)) as the same DIVQ computes it.
 * Usage: tsc_math_test   (exit 0: PASS)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static uint64_t tsc_ratio;
static unsigned tsc_ratio_frac;
#include "tsc_math.inc"

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return rng;
}

static int fails;

static void check(uint64_t ratio, unsigned frac, uint64_t g)
{
    tsc_ratio = ratio;
    tsc_ratio_frac = frac;
    uint64_t h = tsc_unscale(g);
    unsigned __int128 want = (((unsigned __int128)g << frac) + ratio - 1) / ratio; /* ceil(g * 2^frac / ratio) */
    uint64_t want64 = want > UINT64_MAX ? UINT64_MAX : (uint64_t)want;
    if (h != want64) {
        printf("FAIL unscale ratio 0x%lx frac %u g 0x%lx: 0x%lx, want 0x%lx\n", ratio, frac, g, h, want64);
        fails++;
        return;
    }
    if (h != UINT64_MAX) {
        if (tsc_scale(h) < g || (h && tsc_scale(h - 1) >= g)) {
            printf("FAIL minimality ratio 0x%lx frac %u g 0x%lx h 0x%lx\n", ratio, frac, g, h);
            fails++;
        }
    }
}

static uint64_t plan_ratio(uint64_t guest_hz, uint64_t host_hz, unsigned frac)
{
    unsigned __int128 n = ((unsigned __int128)guest_hz << frac) + host_hz / 2;
    uint64_t hi = (uint64_t)(n >> 64), lo = (uint64_t)n, q = 0, r;
    if (hi < host_hz) {
        __asm__("divq %4" : "=a"(q), "=d"(r) : "a"(lo), "d"(hi), "rm"(host_hz));
        (void)r;
    }
    return q;
}

int main(void)
{
    long n = 0;
    unsigned fracs[2] = { 48, 32 };
    for (int k = 0; k < 2; k++) {
        unsigned frac = fracs[k];
        /* ratios around 1 (the products' range: 0.5 .. 2), the extremes, and random */
        uint64_t ratios[] = { 1ull << frac, (1ull << frac) / 10 * 11, (1ull << frac) / 10 * 9, (1ull << frac) / 10 * 13,
                              (1ull << frac) / 10 * 7, 1, 3, frac == 32 ? (1ull << 40) - 1 : UINT64_MAX };
        for (unsigned i = 0; i < sizeof(ratios) / sizeof(ratios[0]); i++) {
            uint64_t gs[] = { 0, 1, 2, 1000, 2400000000ull, 1ull << 40, 1ull << 63, UINT64_MAX - 1, UINT64_MAX };
            for (unsigned j = 0; j < sizeof(gs) / sizeof(gs[0]); j++, n++) {
                check(ratios[i], frac, gs[j]);
            }
            for (int j = 0; j < 100000; j++, n++) {
                check(ratios[i], frac, rnd() >> (rnd() % 64));
            }
        }
        for (int j = 0; j < 200000; j++, n++) {
            uint64_t r = rnd() >> (rnd() % 64);
            if (frac == 32) {
                r &= (1ull << 40) - 1;
            }
            check(r ? r : 1, frac, rnd() >> (rnd() % 64));
        }
        /* the plan's ratio against the 128-bit division (rounded) for realistic rates and the edges */
        for (int j = 0; j < 100000; j++, n++) {
            uint64_t g = 100000000 + rnd() % 6000000000ull, h = 100000000 + rnd() % 6000000000ull;
            unsigned __int128 want = (((unsigned __int128)g << frac) + h / 2) / h;
            if (plan_ratio(g, h, frac) != (uint64_t)want) {
                printf("FAIL plan guest %lu host %lu frac %u\n", g, h, frac);
                fails++;
            }
        }
        /* a ratio that does not fit 64 bits gives 0 (refused by the plan) */
        if (plan_ratio(UINT64_MAX / 2, 1, frac) != 0) {
            printf("FAIL plan overflow frac %u\n", frac);
            fails++;
        }
    }
    printf("S5 TSC math: %ld cases, %d failures: %s\n", n, fails, fails ? "FAIL" : "PASS");
    return fails != 0;
}
