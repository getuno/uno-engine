/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of the TSC tolerance of a restore (docs/TSC_TOLERANCE.md): s1/snapshot_profile.c as it is (its
 * s1_tsc_ratio_plan on the pure s1/tsc_plan.h), compiled with gcc of this machine against stubs/ (microkit's
 * VCPU field calls answer as the simulated kernel here says: with or without TSC scaling).
 *
 *   for a in "" -DCONFIG_X86_SVM; do for b in "-DCELL_SNAP" "-DCELL_SNAP -DCELL_QEMU_TCG" ""; do
 *     cc -O1 -Wall -Werror -Wno-format-truncation $a $b -I s1/test_tsc_plan/stubs -I s1 -I cpuprof -o /tmp/test_tsc_plan \
 *        s1/test_tsc_plan/test_tsc_plan.c && /tmp/test_tsc_plan || break 2; done; done
 *
 * Checks: within the tolerance no scaling (ratio 0); beyond it on a host with TSC scaling the ratio guest/host;
 * beyond it on a host without: refused with "TSC <host> Hz vs snapshot <guest> Hz (<ppm> ppm > <tol> ppm), no
 * TSC scaling on this host" and the manager's code CPU_REFUSED_TSC_NO_SCALING with both rates in kHz; a ratio
 * outside the hardware's: CPU_REFUSED_TSC_RATIO; the default 500 ppm in a cell on hardware, 10000 under TCG and
 * in the standalone stands; a tolerance of 10000 given by the manager: the old behaviour (1 %); 0 = the
 * default; more than 100000 is cut.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#include "../snapshot_profile.c"

/* ---- what snapshot_profile.c needs besides the TSC part (s1_header_check_profile; never called here) ---- */
static struct cpu_profile the_profile;
const struct cpu_profile *cpu_profile_find(const char *name, uint32_t version)
{
    (void)name;
    (void)version;
    return NULL;
}
uint64_t cpu_profile_hash(const struct cpu_profile *p)
{
    (void)p;
    return 0;
}
const struct cpu_profile *cpu_profile_current(void)
{
    return &the_profile;
}
bool cpu_profile_host_covers(const struct cpu_profile *p, char why[CPU_PROFILE_WHY])
{
    (void)p;
    (void)why;
    return true;
}
void cpu_profile_known(char *buf, size_t n)
{
    snprintf(buf, n, "-");
}

/* ---- the simulated kernel ---- */
static int kernel_scales;
static unsigned long field_reads;
static uint64_t field_value;
#define NO_FIELD 3 /* seL4_InvalidArgument: a kernel without KernelX86VTXTSCScaling / KernelX86SVMTSCRatio */
seL4_X86_VCPU_ReadVMCS_t seL4_X86_VCPU_ReadVMCS(unsigned long vcpu, unsigned long field)
{
    (void)vcpu;
    field_reads++;
    return (seL4_X86_VCPU_ReadVMCS_t) { .error = kernel_scales && field == TSC_RATIO_FIELD ? 0 : NO_FIELD,
                                        .value = field_value };
}
seL4_X86_VCPU_WriteVMCS_t seL4_X86_VCPU_WriteVMCS(unsigned long vcpu, unsigned long field, uint64_t value)
{
    (void)vcpu;
    if (!kernel_scales || field != TSC_RATIO_FIELD) {
        return (seL4_X86_VCPU_WriteVMCS_t) { .error = NO_FIELD };
    }
    field_value = value;
    return (seL4_X86_VCPU_WriteVMCS_t) { .error = 0 };
}
seL4_X86_VCPU_ReadVMCB_t seL4_X86_VCPU_ReadVMCB(unsigned long vcpu, unsigned long field)
{
    seL4_X86_VCPU_ReadVMCS_t r = seL4_X86_VCPU_ReadVMCS(vcpu, field);
    return (seL4_X86_VCPU_ReadVMCB_t) { .error = r.error, .value = r.value };
}
seL4_X86_VCPU_WriteVMCB_t seL4_X86_VCPU_WriteVMCB(unsigned long vcpu, unsigned long field, uint64_t value)
{
    return (seL4_X86_VCPU_WriteVMCB_t) { .error = seL4_X86_VCPU_WriteVMCS(vcpu, field, value).error };
}

/* ---- the test ---- */
static int fails, cases;

#define CHECK(cond, ...)                                                                                     \
    do {                                                                                                     \
        if (!(cond)) {                                                                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                      \
            printf(__VA_ARGS__);                                                                             \
            printf("\n");                                                                                    \
            fails++;                                                                                         \
        }                                                                                                    \
    } while (0)

struct outcome {
    bool ok;
    uint64_t ratio;
    int64_t ppm;
    uint64_t refusal;
    char why[CPU_PROFILE_WHY];
};

static struct outcome plan(uint64_t host, uint64_t guest, int scales)
{
    struct outcome o = { .ppm = 12345 };
    kernel_scales = scales;
    field_reads = 0;
    memset(o.why, 0, sizeof(o.why));
    o.ok = s1_tsc_ratio_plan(host, guest, 7, &o.ratio, &o.ppm, o.why);
    o.refusal = s1_tsc_refusal_arg();
    cases++;
    return o;
}

/* round(guest * 2^frac / host), by the compiler's 128-bit division */
static uint64_t want_ratio(uint64_t host, uint64_t guest)
{
    return (uint64_t)((((unsigned __int128)guest << S1_TSC_RATIO_FRAC) + host / 2) / host);
}

static uint64_t khz_code(unsigned cls, uint64_t host, uint64_t guest)
{
    return (uint64_t)cls << 56 | (host / 1000) << 28 | guest / 1000;
}

#define GUEST ((uint64_t)2100000000) /* the snapshot's rate */
#define PPM(p) (GUEST + GUEST / 1000000 * (p))

int main(void)
{
#if defined(CELL_SNAP) && !defined(CELL_QEMU_TCG)
    const uint64_t want_default = 500;
    const char *build = "cell, hardware";
#elif defined(CELL_SNAP)
    const uint64_t want_default = 10000;
    const char *build = "cell, QEMU TCG";
#else
    const uint64_t want_default = 10000;
    const char *build = "standalone stand";
#endif
    CHECK(s1_tsc_tolerance_ppm() == want_default, "default %" PRIu64 ", want %" PRIu64, s1_tsc_tolerance_ppm(),
          want_default);
    CHECK(s1_tsc_set_tolerance_ppm(0) == want_default, "0 = the default");

    /* 1. on hardware's tolerance 500 ppm: within it no scaling, whether the host scales or not */
    s1_tsc_set_tolerance_ppm(500);
    for (int scales = 0; scales < 2; scales++) {
        int64_t within[] = { 0, 1, -1, 499, -499, 500, -500 };
        for (unsigned i = 0; i < sizeof(within) / sizeof(within[0]); i++) {
            struct outcome o = plan(PPM(within[i]), GUEST, scales);
            CHECK(o.ok && o.ratio == 0 && o.ppm == within[i] && o.refusal == 0,
                  "%+" PRId64 " ppm (scaling %d): ok %d ratio %#" PRIx64 " ppm %" PRId64, within[i], scales, o.ok,
                  o.ratio, o.ppm);
            CHECK(field_reads == 0, "within the tolerance the kernel is not asked");
        }
    }

    /* 2. beyond it, the host scales: the ratio guest / host */
    int64_t beyond[] = { 501, -501, 600, -600, 5000, -5000, 10000, -10000, 100000, -300000, 1000000 };
    for (unsigned i = 0; i < sizeof(beyond) / sizeof(beyond[0]); i++) {
        uint64_t host = PPM(beyond[i]);
        struct outcome o = plan(host, GUEST, 1);
        CHECK(o.ok && o.ratio == want_ratio(host, GUEST) && o.ratio != 0 && o.refusal == 0,
              "%+" PRId64 " ppm with scaling: ok %d ratio %#" PRIx64 " want %#" PRIx64 " (%s)", beyond[i], o.ok,
              o.ratio, want_ratio(host, GUEST), o.why);
        CHECK(o.ppm == beyond[i], "ppm %" PRId64 " want %" PRId64, o.ppm, beyond[i]);
        CHECK(field_reads == 1, "the kernel is asked once");
    }

    /* 3. beyond it, the host cannot scale (Broadwell): refused, with the line and the manager's code */
    for (unsigned i = 0; i < sizeof(beyond) / sizeof(beyond[0]); i++) {
        uint64_t host = PPM(beyond[i]);
        struct outcome o = plan(host, GUEST, 0);
        char want[CPU_PROFILE_WHY];
        snprintf(want, sizeof(want), "TSC %" PRIu64 " Hz vs snapshot %" PRIu64 " Hz (%" PRIu64
                 " ppm > 500 ppm), no TSC scaling on this host (", host, GUEST,
                 (uint64_t)(beyond[i] < 0 ? -beyond[i] : beyond[i]));
        CHECK(!o.ok && o.ratio == 0 && !strncmp(o.why, want, strlen(want)), "%+" PRId64 " ppm without scaling: ok %d "
              "ratio %#" PRIx64 " why \"%s\", want \"%s...\"", beyond[i], o.ok, o.ratio, o.why, want);
        CHECK(o.refusal == khz_code(CPU_PROFILE_REFUSED_TSC_NO_SCALING, host, GUEST), "refusal %#" PRIx64 " want %#"
              PRIx64, o.refusal, khz_code(CPU_PROFILE_REFUSED_TSC_NO_SCALING, host, GUEST));
        CHECK(strlen(o.why) < CPU_PROFILE_WHY - 1, "the line fits (%zu): \"%s\"", strlen(o.why), o.why);
        if (i == 0) {
            printf("CPU_PROFILE_UNSUPPORTED: %s\n", o.why); /* the line as the VMM prints it */
        }
    }
    /* a new restore clears the code; a broken header (rate 0) is not a CPU matter */
    s1_tsc_refusal_clear();
    CHECK(s1_tsc_refusal_arg() == 0, "cleared");
    {
        struct outcome o = plan(GUEST, 0, 0);
        CHECK(!o.ok && o.refusal == 0 && strstr(o.why, "is 0"), "rate 0: ok %d refusal %#" PRIx64, o.ok, o.refusal);
    }

    /* 4. a ratio outside the hardware's: refused as such, on a host with scaling or without */
    {
        uint64_t host = GUEST / 300; /* the guest x300: SVM 8.32 tops at 255.99; VT-x x300 fits 16.48 */
        struct outcome o = plan(host, GUEST, 1);
#if defined(CONFIG_X86_SVM)
        CHECK(!o.ok && o.refusal == khz_code(CPU_PROFILE_REFUSED_TSC_RATIO, host, GUEST) && strstr(o.why, "ratio outside"),
              "x300 on SVM: ok %d why \"%s\"", o.ok, o.why);
#else
        CHECK(o.ok && o.ratio == want_ratio(host, GUEST), "x300 on VT-x: ok %d why \"%s\"", o.ok, o.why);
#endif
        host = GUEST / 70000; /* beyond 16.48 too */
        for (int scales = 0; scales < 2; scales++) {
            o = plan(host, GUEST, scales);
            CHECK(!o.ok && o.refusal == khz_code(CPU_PROFILE_REFUSED_TSC_RATIO, host, GUEST)
                      && strstr(o.why, "ratio outside"),
                  "x70000 (scaling %d): ok %d why \"%s\"", scales, o.ok, o.why);
        }
        /* a hostile header beyond 2^43 Hz does not wrap into "within"; kHz saturate at 2^28 - 1 */
        o = plan(GUEST, UINT64_MAX, 0);
        CHECK(!o.ok && o.ppm == INT64_MIN && o.refusal >> 56 != 0 && (o.refusal & ((1ull << 28) - 1)) == (1ull << 28) - 1,
              "huge rate: ok %d ppm %" PRId64 " refusal %#" PRIx64, o.ok, o.ppm, o.refusal);
    }

    /* 5. the manager gives 10000 ppm (1 %): the old behaviour, within 1 % no scaling, beyond it as before */
    CHECK(s1_tsc_set_tolerance_ppm(10000) == 10000, "1 %%");
    {
        int64_t within[] = { 501, -501, 5000, -5000, 9999, 10000, -10000 };
        for (unsigned i = 0; i < sizeof(within) / sizeof(within[0]); i++) {
            struct outcome o = plan(PPM(within[i]), GUEST, 0);
            CHECK(o.ok && o.ratio == 0 && o.refusal == 0, "1 %%, %+" PRId64 " ppm without scaling: ok %d (%s)",
                  within[i], o.ok, o.why);
        }
        struct outcome o = plan(PPM(10001), GUEST, 1);
        CHECK(o.ok && o.ratio == want_ratio(PPM(10001), GUEST), "1 %%, +10001 ppm with scaling");
        o = plan(PPM(-10001), GUEST, 0);
        CHECK(!o.ok && strstr(o.why, "(10001 ppm > 10000 ppm), no TSC scaling on this host"), "1 %%, -10001: \"%s\"",
              o.why);
    }
    /* 0 = the build's default again; too large is cut to 10 % */
    CHECK(s1_tsc_set_tolerance_ppm(0) == want_default, "0 again");
    CHECK(s1_tsc_set_tolerance_ppm(5000000) == S1_TSC_TOLERANCE_MAX_PPM, "cut to 100000");
    CHECK(s1_tsc_tolerance(0, 500) == 500 && s1_tsc_tolerance(7, 500) == 7 && s1_tsc_tolerance(100001, 500) == 100000,
          "s1_tsc_tolerance");

    /* 6. the ratio goes into the VCPU once (s1_tsc_ratio_write), 0 = 1.0 */
    {
        kernel_scales = 1;
        uint64_t cur = 0;
        CHECK(s1_tsc_ratio_write(7, 0, &cur) && cur == 0, "1.0 on a VCPU at 1.0: nothing written");
        CHECK(s1_tsc_ratio_write(7, 12345, &cur) && cur == 12345 && field_value == 12345, "written");
        kernel_scales = 0;
        CHECK(!s1_tsc_ratio_write(7, 999, &cur) && cur == 12345, "refused by a kernel without scaling");
    }

    if (fails) {
        printf("TSC PLAN (%s, %s): FAIL (%d of %d cases)\n", build, S1_TSC_RATIO_FRAC == 32 ? "SVM" : "VT-x", fails,
               cases);
        return 1;
    }
    printf("TSC PLAN (%s, %s): PASS (%d cases)\n", build, S1_TSC_RATIO_FRAC == 32 ? "SVM" : "VT-x", cases);
    return 0;
}
