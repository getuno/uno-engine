/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S5 + TSC tolerance (docs/TSC_TOLERANCE.md): the pure decision of a restore about the guest's TSC
 * rate. No dependencies, so the VMM (s1/snapshot_profile.c), the host test (s1/test_tsc_plan.c) and the CBMC
 * harness (formal/cbmc/harness_tsc_plan.c) all compile this very code.
 *
 * The snapshot carries the rate its guest was told (guest_hz), this host ticks at host_hz. The rule:
 *   |host - guest| / guest <= tolerance:            no scaling (the guest's clock drifts by at most that);
 *   beyond it, the host can scale the guest's TSC:  scale by guest / host (fixed point, `frac` bits);
 *   beyond it, the host cannot (Broadwell, QEMU TCG without the test patch), or the ratio is outside what the
 *   hardware takes: the restore is refused, the VM is cold-booted instead (CPU_REFUSED_TSC_* to the manager).
 * Tolerance: 500 ppm on hardware (what Linux's NTP frequency correction still covers, MAXFREQ), 10000 ppm
 * (1 %) under QEMU TCG and in the standalone QEMU stands; the manager may give another per node
 * (cell_config.tsc_tol_ppm), 0 = this default.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define S1_TSC_TOLERANCE_HW_PPM  500u
#define S1_TSC_TOLERANCE_TCG_PPM 10000u
/* What a configured tolerance is cut to: 10 % (beyond it nobody wants an unscaled guest clock) */
#define S1_TSC_TOLERANCE_MAX_PPM 100000u

/* The STATS.stop_arg / VM_CRASHED.arg classes of these refusals (uno-ctl proto.rs CPU_REFUSED_TSC_*,
 * cpuprof/cpu_profile.h CPU_PROFILE_REFUSED_TSC_*) */
#define S1_TSC_REFUSED_NO_SCALING 9
#define S1_TSC_REFUSED_RATIO 10

enum s1_tsc_verdict {
    S1_TSC_SAME = 0,       /* within the tolerance: no scaling, *ratio 0 */
    S1_TSC_SCALE = 1,      /* beyond it, scaled: *ratio = round(guest * 2^frac / host), within 1..ratio_max */
    S1_TSC_NO_SCALING = 2, /* beyond it, this host cannot scale: refused */
    S1_TSC_RATIO = 3,      /* beyond it, the ratio is outside the hardware's range: refused */
    S1_TSC_BAD = 4,        /* the snapshot's rate is 0: refused (a broken header, not a CPU matter) */
};

/* The tolerance in force: `asked` (cell_config.tsc_tol_ppm; 0 = not given) or the build's default, cut to
 * S1_TSC_TOLERANCE_MAX_PPM. */
static inline uint64_t s1_tsc_tolerance(uint64_t asked, uint64_t dflt)
{
    uint64_t t = asked ? asked : dflt;
    return t > S1_TSC_TOLERANCE_MAX_PPM ? S1_TSC_TOLERANCE_MAX_PPM : t;
}

/* (host - guest) / guest in ppm, guest != 0. A broken or hostile header's rate must not wrap into "within
 * the tolerance": 64-bit arithmetic only below 2^43 Hz (|diff| * 10^6 < 2^63), beyond that saturated. */
static inline int64_t s1_tsc_ppm(uint64_t host_hz, uint64_t guest_hz)
{
    if (host_hz < (1ull << 43) && guest_hz < (1ull << 43)) {
        return ((int64_t)host_hz - (int64_t)guest_hz) * 1000000 / (int64_t)guest_hz;
    }
    return host_hz > guest_hz ? INT64_MAX : INT64_MIN;
}

static inline uint64_t s1_tsc_abs_ppm(int64_t ppm)
{
    return ppm < 0 ? (ppm == INT64_MIN ? (uint64_t)INT64_MAX + 1 : (uint64_t)-ppm) : (uint64_t)ppm;
}

#if defined(S1_TSC_PLAN_CBMC) /* formal/cbmc/harness_tsc_plan.c */
uint64_t nondet_uint64_t(void);
#endif

/* round(guest * 2^frac / host); 0 if it does not fit 64 bits (or host is 0). frac <= 63. */
static inline uint64_t s1_tsc_ratio_of(uint64_t host_hz, uint64_t guest_hz, unsigned frac)
{
    unsigned __int128 n = ((unsigned __int128)guest_hz << frac) + host_hz / 2;
    uint64_t hi = (uint64_t)(n >> 64), lo = (uint64_t)(n & UINT64_MAX), q = 0;
    if (hi < host_hz) { /* the quotient fits 64 bits (and host_hz != 0) */
#if defined(S1_TSC_PLAN_CBMC) /* formal/cbmc/harness_tsc_plan.c */
        /* CBMC: the floor division by its definition (the DIVQ below is checked against the compiler's 128-bit
         * division by scripts/s5/tsc_math_test.c) */
        q = nondet_uint64_t();
        __CPROVER_assume((unsigned __int128)q * host_hz <= n && n - (unsigned __int128)q * host_hz < host_hz);
#else
        uint64_t r;
        __asm__("divq %4" : "=a"(q), "=d"(r) : "a"(lo), "d"(hi), "rm"(host_hz)); /* no 128-bit division in the VMM */
        (void)r;
#endif
    }
    (void)lo;
    return q;
}

/* The decision. can_scale: this host's kernel scales the guest's TSC (it is only asked when it matters:
 * the caller first decides with true and, on SCALE, asks the kernel and decides again with false if it
 * cannot). Order: within the tolerance; a ratio no hardware takes; a host that cannot scale; scaled.
 * *ratio: 0 unless SCALE. *ppm: (host - guest) / guest (unchanged on BAD). */
static inline enum s1_tsc_verdict s1_tsc_decide(uint64_t host_hz, uint64_t guest_hz, uint64_t tol_ppm, bool can_scale,
                                                unsigned frac, uint64_t ratio_max, uint64_t *ratio, int64_t *ppm)
{
    *ratio = 0;
    if (guest_hz == 0) {
        return S1_TSC_BAD;
    }
    *ppm = s1_tsc_ppm(host_hz, guest_hz);
    if (s1_tsc_abs_ppm(*ppm) <= tol_ppm) {
        return S1_TSC_SAME;
    }
    uint64_t q = s1_tsc_ratio_of(host_hz, guest_hz, frac);
    if (q == 0 || q > ratio_max) {
        return S1_TSC_RATIO; /* no hardware could: whether this host scales does not matter */
    }
    if (!can_scale) {
        return S1_TSC_NO_SCALING;
    }
    *ratio = q;
    return S1_TSC_SCALE;
}

/* STATS.stop_arg of a refusal (uno-ctl cpu_refused_tsc): class in 63:56, host kHz in 55:28, the snapshot's
 * in 27:0, each saturated at 2^28 - 1 kHz; 0 for SAME / SCALE / BAD (BAD is a broken snapshot: RESTORE_FAILED). */
static inline uint64_t s1_tsc_refusal(enum s1_tsc_verdict v, uint64_t host_hz, uint64_t guest_hz)
{
    const uint64_t max = (1ull << 28) - 1;
    uint64_t h = host_hz / 1000, s = guest_hz / 1000;
    h = h > max ? max : h;
    s = s > max ? max : s;
    uint64_t cls = v == S1_TSC_NO_SCALING ? S1_TSC_REFUSED_NO_SCALING : v == S1_TSC_RATIO ? S1_TSC_REFUSED_RATIO : 0;
    return cls ? cls << 56 | h << 28 | s : 0;
}
