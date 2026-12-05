/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for s1/tsc_plan.h — the TSC decision of a restore (docs/TSC_TOLERANCE.md): within the tolerance
 * no scaling; beyond it the ratio guest/host on a host that scales; refused on a host that cannot, or when the
 * ratio is outside the hardware's. The header is included directly (pure), so what is verified is the code the
 * VMM runs (s1/snapshot_profile.c: s1_tsc_ratio_plan), except the one DIVQ: here the floor division is given by
 * its definition (S1_TSC_PLAN_CBMC), the DIVQ itself is checked against 128-bit division by
 * scripts/s5/tsc_math_test.c. Any host and snapshot rate (all 2^64 values), any tolerance the VMM can be given
 * (s1_tsc_tolerance of any asked value and either build default), either answer of the kernel. Properties,
 * against specifications written from the rule's wording, not from the code:
 *   T1 tolerance: a snapshot rate of 0 → BAD; for rates below 2^43 Hz (8.8 THz) an exact difference
 *      |host - guest| / guest <= tol → SAME; for any rates >= tol + 1 ppm → never SAME (truncation can only
 *      widen by less than 1 ppm); SAME exactly when the reported |ppm| <= tol; *ratio 0 unless SCALE.
 *   T2 ppm: below 2^43 Hz the reported ppm is (host - guest) * 10^6 / guest truncated toward zero; above it
 *      saturated with the right sign, and never SAME.
 *   T3 scaled: SCALE only on a host that scales; 1 <= ratio <= ratio_max; ratio = round(guest * 2^frac / host)
 *      (|ratio * host - guest * 2^frac| <= host / 2).
 *   T4 refused: NO_SCALING exactly when beyond the tolerance, the ratio is in range and the host cannot scale
 *      (the same inputs with a host that can give SCALE); RATIO exactly when beyond and no ratio in range, the
 *      same answer whether the host scales or not.
 *   T5 code: s1_tsc_refusal() is CPU_REFUSED_TSC_NO_SCALING (9) / _RATIO (10) << 56 for those two verdicts with
 *      min(Hz / 1000, 2^28 - 1) of the host in 55:28 and of the snapshot in 27:0, and 0 for SAME / SCALE / BAD
 *      (uno-ctl proto.rs cpu_refused_tsc).
 *   T6 setting: s1_tsc_tolerance(asked, default) is asked (or the default when 0), cut to 100000 ppm.
 *
 * -DTP_SVM: the SVM fixed point (8.32, ratio at most 2^40 - 1); default VT-x (16.48, any 64-bit ratio).
 * -DTP_EXPECT_FAIL adds five assertions that must fail (REACH): SAME, SCALE, NO_SCALING, RATIO and a SCALE
 * with a 500 ppm tolerance at 501 ppm are reachable — the harness is not vacuous.
 */
#include <stdbool.h>
#include <stdint.h>
#include <assert.h>

#if !defined(TP_HOST_SMOKE) /* (a gcc run of the harness with random inputs uses the DIVQ instead) */
#define S1_TSC_PLAN_CBMC 1
#endif
#include "../../s1/tsc_plan.h"

uint64_t nondet_uint64_t(void);
bool nondet_bool(void);

#if defined(TP_SVM)
#define FRAC 32
#define RATIO_MAX ((1ull << 40) - 1)
#else
#define FRAC 48
#define RATIO_MAX UINT64_MAX
#endif

typedef __int128 i128;
typedef unsigned __int128 u128;

static u128 absdiff(uint64_t a, uint64_t b)
{
    return a > b ? (u128)(a - b) : (u128)(b - a);
}

static uint64_t khz(uint64_t hz)
{
    uint64_t k = hz / 1000;
    return k > (1ull << 28) - 1 ? (1ull << 28) - 1 : k;
}

int main(void)
{
    uint64_t host = nondet_uint64_t(), guest = nondet_uint64_t();
    uint64_t asked = nondet_uint64_t();
    uint64_t dflt = nondet_bool() ? S1_TSC_TOLERANCE_HW_PPM : S1_TSC_TOLERANCE_TCG_PPM;
    bool can_scale = nondet_bool();

    /* T6 */
    uint64_t tol = s1_tsc_tolerance(asked, dflt);
    uint64_t want_tol = asked ? asked : dflt;
    want_tol = want_tol > S1_TSC_TOLERANCE_MAX_PPM ? S1_TSC_TOLERANCE_MAX_PPM : want_tol;
    __CPROVER_assert(tol == want_tol, "T6: the tolerance in force is the asked one (0: the default), cut to 10 %");

    uint64_t ratio = 0xdead;
    int64_t ppm = 0x5eed;
    enum s1_tsc_verdict v = s1_tsc_decide(host, guest, tol, can_scale, FRAC, RATIO_MAX, &ratio, &ppm);

    /* the other answer of the kernel, for T4 */
    uint64_t ratio2 = 0;
    int64_t ppm2 = 0;
    enum s1_tsc_verdict v2 = s1_tsc_decide(host, guest, tol, !can_scale, FRAC, RATIO_MAX, &ratio2, &ppm2);

    __CPROVER_assert(v <= S1_TSC_BAD, "the verdict is one of the five");
    __CPROVER_assert(v == S1_TSC_SCALE || ratio == 0, "T1: no ratio unless SCALE");

    if (guest == 0) {
        __CPROVER_assert(v == S1_TSC_BAD && ppm == 0x5eed, "T1: a snapshot rate of 0 is BAD, ppm untouched");
    } else {
        __CPROVER_assert(v != S1_TSC_BAD, "T1: BAD only for a rate of 0");
        bool real = host < (1ull << 43) && guest < (1ull << 43); /* below 8.8 THz: every real CPU */
        u128 d = absdiff(host, guest);
        /* T1 against the exact difference */
        if (real && d * 1000000 <= (u128)tol * guest) {
            __CPROVER_assert(v == S1_TSC_SAME, "T1: within the tolerance (exactly) -> no scaling");
        }
        if (d * 1000000 >= ((u128)tol + 1) * guest) {
            __CPROVER_assert(v != S1_TSC_SAME, "T1: 1 ppm or more beyond the tolerance -> never unscaled");
        }
        __CPROVER_assert((v == S1_TSC_SAME) == (s1_tsc_abs_ppm(ppm) <= tol), "T1: SAME exactly when |ppm| <= tol");
        /* T2: truncation toward zero, by its definition (no 128-bit division in the specification) */
        if (real) {
            i128 num = ((i128)host - (i128)guest) * 1000000, p = ppm, g = guest;
            __CPROVER_assert(num >= 0 ? p * g <= num && num < (p + 1) * g : (p - 1) * g < num && num <= p * g,
                             "T2: ppm = (host - guest) * 10^6 / guest, truncated toward zero");
        } else {
            __CPROVER_assert(ppm == (host > guest ? INT64_MAX : INT64_MIN), "T2: saturated beyond 2^43 Hz");
            __CPROVER_assert(v != S1_TSC_SAME, "T2: a rate beyond 2^43 Hz is never within the tolerance");
        }
        /* T3 */
        if (v == S1_TSC_SCALE) {
            __CPROVER_assert(can_scale, "T3: scaled only on a host that scales");
            __CPROVER_assert(ratio >= 1 && ratio <= RATIO_MAX, "T3: the ratio is in the hardware's range");
            u128 n = (u128)guest << FRAC, m = (u128)ratio * host;
            u128 err = m > n ? m - n : n - m;
            __CPROVER_assert(err <= host / 2, "T3: ratio = round(guest * 2^frac / host)");
        }
        /* T4 */
        if (v == S1_TSC_NO_SCALING) {
            __CPROVER_assert(!can_scale && v2 == S1_TSC_SCALE, "T4: NO_SCALING = the host cannot, where one that can scales");
        }
        if (v == S1_TSC_SCALE) {
            __CPROVER_assert(v2 == S1_TSC_NO_SCALING, "T4: the same snapshot on a host that cannot scale is refused");
        }
        if (v == S1_TSC_RATIO) {
            __CPROVER_assert(v2 == S1_TSC_RATIO, "T4: RATIO whether the host scales or not");
            __CPROVER_assert(s1_tsc_abs_ppm(ppm) > tol, "T4: RATIO only beyond the tolerance");
        }
        if (v == S1_TSC_SAME) {
            __CPROVER_assert(v2 == S1_TSC_SAME && ppm2 == ppm, "T4: within the tolerance the kernel's answer does not matter");
        }
    }

    /* T5 */
    uint64_t code = s1_tsc_refusal(v, host, guest);
    if (v == S1_TSC_NO_SCALING || v == S1_TSC_RATIO) {
        uint64_t cls = v == S1_TSC_NO_SCALING ? 9 : 10;
        __CPROVER_assert(code == (cls << 56 | khz(host) << 28 | khz(guest)), "T5: class 9/10, host and snapshot kHz");
    } else {
        __CPROVER_assert(code == 0, "T5: no CPU refusal code for SAME / SCALE / BAD");
    }

#if defined(TP_EXPECT_FAIL)
    __CPROVER_assert(v != S1_TSC_SAME, "REACH: SAME");
    __CPROVER_assert(v != S1_TSC_SCALE, "REACH: SCALE");
    __CPROVER_assert(v != S1_TSC_NO_SCALING, "REACH: NO_SCALING");
    __CPROVER_assert(v != S1_TSC_RATIO, "REACH: RATIO");
    __CPROVER_assert(!(tol == 500 && guest == 2100000000ull && host == 2101052100ull && v == S1_TSC_SCALE),
                     "REACH: 501 ppm beyond 500 is scaled on a host that scales");
#endif
    return 0;
}
