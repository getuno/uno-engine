/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of the TSC calibration of v13/patches/libvmm/0009 (src/arch/x86_64/tsc.c,
 * amd_clocks_now() and measure_tsc_frequency_amd(); review docs/reviews/TSC_CAL_0009.md).
 * The two functions are copied here unchanged except for rdtsc()/sddf_timer_time_now(), which
 * run on a simulated machine: true time in picoseconds, a TSC at TSC_HZ, and the manager's clock
 * (svc.rs Clock::now_ns: the manager's own TSC reading scaled by its calibrated rate, here the same
 * rate). Every call to the manager can be delayed before it reads its clock (it is busy, or
 * the call waits in its queue) and after (the caller runs again later). The old code (before 0009)
 * is here too, for comparison.
 *
 *   cc -O1 -Wall -Werror -o /tmp/test_tsc_bracket v13/test_tsc_bracket.c && /tmp/test_tsc_bracket
 *
 * Prints one line per case and "TSC BRACKET: PASS" or "TSC BRACKET: FAIL n". Cases marked
 * "(finding)" pass when they show the behaviour the review describes (not a desired behaviour).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define TSC_HZ 4469249241ull /* the M1 stand under TCG, 11.11 (eubk-loop-tsc-1.log) */
#define RDTSC_COST_PS 20000ull /* 20 ns */

static uint64_t now_ps, tsc_base, calls;
/* delays of the k-th call to the manager (k from 0), ps: before it reads its clock, after */
static void (*delays)(uint64_t k, uint64_t *pre, uint64_t *post);

static uint64_t tsc_at(uint64_t ps)
{
    return tsc_base + (uint64_t)(((unsigned __int128)ps * TSC_HZ) / 1000000000000ull);
}

static uint64_t rdtsc(void)
{
    uint64_t v = tsc_at(now_ps);
    now_ps += RDTSC_COST_PS;
    return v;
}

static uint64_t sddf_timer_time_now(int ch)
{
    (void)ch;
    uint64_t pre = 1000000, post = 1000000; /* 1 us each way: a PPC */
    if (delays) {
        delays(calls, &pre, &post);
    }
    calls++;
    now_ps += pre;
    uint64_t ns = now_ps / 1000;
    now_ps += post;
    return ns;
}

#define LOG_TSC(...) do { if (verbose) printf(__VA_ARGS__); } while (0)
static int verbose;
typedef int microkit_channel;

/* ---- copied from 0009 (tsc.c lines 183-244 of the prepared tree; with S3 and N1 of TSC_CAL_0009) ---- */
#define AMD_MEASURE_NS 20000000ull
#define AMD_MEASURE_RUNS 5
#define AMD_READ_TRIES 5

static uint64_t amd_clocks_now(microkit_channel timer_ch, uint64_t *tsc, uint64_t *width)
{
    uint64_t ns = 0;
    *width = UINT64_MAX;
    for (int k = 0; k < AMD_READ_TRIES; k++) {
        uint64_t before = rdtsc();
        uint64_t now = sddf_timer_time_now(timer_ch);
        uint64_t after = rdtsc();
        if (k == 0 || after - before < *width) {
            *width = after - before;
            *tsc = before + (after - before) / 2;
            ns = now;
        }
    }
    return ns;
}

static uint64_t measure_tsc_frequency_amd(microkit_channel timer_ch)
{
    uint64_t hz[AMD_MEASURE_RUNS];
    uint64_t widest = 0;
    for (int i = 0; i < AMD_MEASURE_RUNS; i++) {
        uint64_t tsc_pre, tsc_post, w_pre, w_post;
        uint64_t ns_pre = amd_clocks_now(timer_ch, &tsc_pre, &w_pre);
        while (sddf_timer_time_now(timer_ch) - ns_pre < AMD_MEASURE_NS) {
        }
        uint64_t ns_post = amd_clocks_now(timer_ch, &tsc_post, &w_post);
        /* dt * 10^9 would overflow u64 past 2^64 / 10^9 ticks (3.7 s at 5 GHz: a long stall of this
         * thread under TCG); split, there is no overflow while dn < 18 s */
        uint64_t dt = tsc_post - tsc_pre, dn = ns_post - ns_pre;
        hz[i] = dt / dn * 1000000000ull + (dt % dn) * 1000000000ull / dn;
        if (w_pre > widest) {
            widest = w_pre;
        }
        if (w_post > widest) {
            widest = w_post;
        }
    }
    for (int i = 1; i < AMD_MEASURE_RUNS; i++) {
        for (int j = i; j > 0 && hz[j - 1] > hz[j]; j--) {
            uint64_t t = hz[j];
            hz[j] = hz[j - 1];
            hz[j - 1] = t;
        }
    }
    LOG_TSC("    median %lu Hz, min %lu, max %lu, widest %lu ticks\n", hz[AMD_MEASURE_RUNS / 2], hz[0],
            hz[AMD_MEASURE_RUNS - 1], widest);
    return hz[AMD_MEASURE_RUNS / 2];
}
/* ---- end of the copy ---- */

/* the code before 0009 (v5/patches/libvmm/0004) */
static uint64_t measure_old(microkit_channel timer_ch)
{
    uint64_t hz[AMD_MEASURE_RUNS];
    for (int i = 0; i < AMD_MEASURE_RUNS; i++) {
        uint64_t ns_pre = sddf_timer_time_now(timer_ch);
        uint64_t tsc_pre = rdtsc();
        uint64_t ns_post;
        do {
            ns_post = sddf_timer_time_now(timer_ch);
        } while (ns_post - ns_pre < AMD_MEASURE_NS);
        uint64_t tsc_post = rdtsc();
        hz[i] = ((tsc_post - tsc_pre) * 1000000000ull) / (ns_post - ns_pre);
    }
    for (int i = 1; i < AMD_MEASURE_RUNS; i++) {
        for (int j = i; j > 0 && hz[j - 1] > hz[j]; j--) {
            uint64_t t = hz[j];
            hz[j] = hz[j - 1];
            hz[j - 1] = t;
        }
    }
    return hz[AMD_MEASURE_RUNS / 2];
}

static int64_t ppm(uint64_t hz)
{
    return ((int64_t)hz - (int64_t)TSC_HZ) * 1000000 / (int64_t)TSC_HZ;
}

static int failed, cases;
static void check(const char *name, int ok, int64_t got_ppm)
{
    cases++;
    printf("%-96s %8ld ppm  %s\n", name, (long)got_ppm, ok ? "ok" : "FAIL");
    if (!ok) {
        failed++;
    }
}

static void reset(uint64_t base, void (*d)(uint64_t, uint64_t *, uint64_t *))
{
    now_ps = 0;
    tsc_base = base;
    calls = 0;
    delays = d;
}

/* --- scenarios --- */

/* the first try of every clock pair is late by 5 ms after the manager's reading (the eubk flake) */
static uint64_t pair_start[64];
static int npairs;
static void late_first(uint64_t k, uint64_t *pre, uint64_t *post)
{
    for (int i = 0; i < npairs; i++) {
        if (pair_start[i] == k) {
            *post = 5000000000ull;
        }
    }
}

/* Old code: the call right after a run's start/end is late (reading, then 5 ms off the CPU, then RDTSC) */
static uint64_t old_late_k[16];
static void old_late(uint64_t k, uint64_t *pre, uint64_t *post)
{
    for (int i = 0; i < 16; i++) {
        if (old_late_k[i] == k && k) {
            *post = 5000000000ull;
        }
    }
}

/* every call waits behind other cells' calls: before and after uniform in [0, Q], pseudo-random */
static uint64_t storm_q_ps, lcg = 12345;
static uint64_t rnd(uint64_t n)
{
    lcg = lcg * 6364136223846793005ull + 1442695040888963407ull;
    return n ? (lcg >> 11) % n : 0;
}
static void storm(uint64_t k, uint64_t *pre, uint64_t *post)
{
    (void)k;
    *pre = 1000000 + rnd(storm_q_ps);
    *post = 1000000 + rnd(storm_q_ps);
}

/* a sustained asymmetric delay at the end pairs only: after the reading, D ps before the caller runs */
static int in_end_pair;
static uint64_t asym_ps;
static void asym(uint64_t k, uint64_t *pre, uint64_t *post)
{
    (void)k;
    if (in_end_pair) {
        *post = asym_ps;
    }
}

/* one long stall (S ps) inside the busy loop of run 0 */
static uint64_t stall_ps, stall_at;
static void stall(uint64_t k, uint64_t *pre, uint64_t *post)
{
    if (k == stall_at) {
        *post = stall_ps;
    }
}

int main(int argc, char **argv)
{
    verbose = argc > 1;
    uint64_t hz;

    reset(1000, NULL);
    hz = measure_tsc_frequency_amd(0);
    check("clean: 1 us each way", llabs(ppm(hz)) <= 1, ppm(hz));

    reset(UINT64_MAX - 50000000ull, NULL); /* the TSC wraps 2^64 in run 0 */
    hz = measure_tsc_frequency_amd(0);
    check("TSC wraps 2^64 during the runs (modular differences)", llabs(ppm(hz)) <= 1, ppm(hz));

    /* the first try of every pair 5 ms late: find the call numbers of a clean pass first */
    reset(1000, NULL);
    {
        npairs = 0;
        uint64_t t, w;
        for (int i = 0; i < AMD_MEASURE_RUNS; i++) {
            pair_start[npairs++] = calls;
            uint64_t ns_pre = amd_clocks_now(0, &t, &w);
            while (sddf_timer_time_now(0) - ns_pre < AMD_MEASURE_NS) {
            }
            pair_start[npairs++] = calls;
            amd_clocks_now(0, &t, &w);
        }
    }
    reset(1000, late_first);
    hz = measure_tsc_frequency_amd(0);
    check("0009: first try of every pair 5 ms late -> not taken", llabs(ppm(hz)) <= 1, ppm(hz));

    /* the old code with a 5 ms late RDTSC after the end reading of 3 runs of 5 */
    reset(1000, NULL);
    {
        int n = 0;
        for (int i = 0; i < AMD_MEASURE_RUNS; i++) {
            uint64_t ns_pre = sddf_timer_time_now(0);
            (void)rdtsc();
            uint64_t ns_post;
            do {
                ns_post = sddf_timer_time_now(0);
            } while (ns_post - ns_pre < AMD_MEASURE_NS);
            if (i < 3) {
                old_late_k[n++] = calls; /* the next call: at its post the end RDTSC is late */
            }
            (void)rdtsc();
        }
    }
    /* the late delay must hit the call whose reading ends the run: shift by one (the end reading
     * is calls-1 when recorded) */
    for (int i = 0; i < 16; i++) {
        if (old_late_k[i]) {
            old_late_k[i]--;
        }
    }
    reset(1000, old_late);
    hz = measure_old(0);
    check("old code: 3 of 5 runs with a 5 ms late RDTSC -> median off (the flake)", ppm(hz) > 10000, ppm(hz));

    /* sustained asymmetric delay at the end of each run: all 5 tries wide, the narrowest still wide */
    {
        asym_ps = 400000000ull; /* 400 us after each reading, every try of every end pair */
        reset(1000, asym);
        uint64_t h[AMD_MEASURE_RUNS];
        for (int i = 0; i < AMD_MEASURE_RUNS; i++) {
            uint64_t tp, tq, w1, w2;
            in_end_pair = 0;
            uint64_t ns_pre = amd_clocks_now(0, &tp, &w1);
            while (sddf_timer_time_now(0) - ns_pre < AMD_MEASURE_NS) {
            }
            in_end_pair = 1;
            uint64_t ns_post = amd_clocks_now(0, &tq, &w2);
            in_end_pair = 0;
            h[i] = ((tq - tp) * 1000000000ull) / (ns_post - ns_pre);
        }
        hz = h[2];
        check("(finding) 0009: all 5 tries 400 us wide on one side -> accepted, ~1 % off", ppm(hz) > 9000, ppm(hz));
    }

    /* storm: N other cells calibrating at once, each call waits a random share of the queue */
    struct {
        const char *name;
        uint64_t q_ps;
        int64_t bound_ppm; /* the finding: worst median over 200 starts beyond this */
    } st[] = {
        { "(finding) storm 50 cells x 1 us (hardware-like)", 50000000ull, 0 },
        { "(finding) storm 50 cells x 30 us (TCG-like)", 1500000000ull, 0 },
    };
    for (unsigned s = 0; s < sizeof(st) / sizeof(st[0]); s++) {
        storm_q_ps = st[s].q_ps;
        int64_t worst = 0, worst_old = 0;
        int over = 0, over_old = 0; /* starts a RESTORE would refuse (> 1 %) */
        for (int r = 0; r < 200; r++) {
            reset(1000, storm);
            int64_t p = ppm(measure_tsc_frequency_amd(0));
            over += llabs(p) > 10000;
            if (llabs(p) > llabs(worst)) {
                worst = p;
            }
            reset(1000, storm);
            p = ppm(measure_old(0));
            over_old += llabs(p) > 10000;
            if (llabs(p) > llabs(worst_old)) {
                worst_old = p;
            }
        }
        char name[200];
        snprintf(name, sizeof name, "%s; >1 %%: %d/200 (old %d/200, worst %ld ppm)", st[s].name, over, over_old,
                 (long)worst_old);
        check(name, 1, worst);
    }

    /* overflow: one run lasts more than 2^64 / 10^9 ticks (4.1 s at 4.47 GHz), not 180 s */
    stall_ps = 5000000000000ull; /* 5 s */
    stall_at = 20;               /* inside the busy loop of run 0 */
    reset(1000, stall);
    {
        uint64_t tp, tq, w1, w2;
        uint64_t ns_pre = amd_clocks_now(0, &tp, &w1);
        while (sddf_timer_time_now(0) - ns_pre < AMD_MEASURE_NS) {
        }
        uint64_t ns_post = amd_clocks_now(0, &tq, &w2);
        uint64_t one = ((tq - tp) * 1000000000ull) / (ns_post - ns_pre);
        uint64_t d = tq - tp, n = ns_post - ns_pre;
        uint64_t fixed = d / n * 1000000000ull + (d % n) * 1000000000ull / n;
        check("(finding) a 5 s stall in one run: (dt * 10^9) wraps, that run reads garbage", llabs(ppm(one)) > 100000,
              ppm(one));
        check("  the same run with dt / dn * 10^9 + (dt % dn) * 10^9 / dn", llabs(ppm(fixed)) <= 1, ppm(fixed));
    }
    reset(1000, stall);
    hz = measure_tsc_frequency_amd(0);
    check("  ... one such run of 5: the median holds (0009 computes the run split: it reads right)",
          llabs(ppm(hz)) <= 1, ppm(hz));

    if (failed) {
        printf("TSC BRACKET: FAIL %d of %d\n", failed, cases);
        return 1;
    }
    printf("TSC BRACKET: PASS (%d cases)\n", cases);
    return 0;
}
