/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* uno-vmm S4: the CPU profile part of the snapshot header (snapshot_profile.h). */
#include <string.h>
#include <microkit.h>
#include <sddf/util/printf.h>
#include <libvmm/util/util.h>
#include "snapshot_profile.h"

_Static_assert(sizeof(struct s1_header) <= S1_PAGE_SIZE, "the header is one page");
_Static_assert(S1_MAX_XSAVE == CPU_PROFILE_MAX_XSAVE, "XSAVE layout of the header = of the profile");

void s1_header_put_profile(struct s1_header *h)
{
    const struct cpu_profile *p = cpu_profile_current();
    memset(h->cpu_profile, 0, sizeof(h->cpu_profile));
    memcpy(h->cpu_profile, p->name, sizeof(h->cpu_profile));
    h->cpu_profile_version = p->version;
    h->cpu_profile_vendor = p->host_vendor;
    h->cpu_profile_hash = cpu_profile_hash(p);
    h->num_xsave = p->num_xsave;
    for (uint32_t i = 0; i < S1_MAX_XSAVE; i++) {
        h->xsave_layout[i] = i < p->num_xsave ? (struct s1_xsave_comp) { .comp = p->xsave[i].comp,
                                                                         .offset = p->xsave[i].offset,
                                                                         .size = p->xsave[i].size }
                                              : (struct s1_xsave_comp) { 0 };
    }
}

bool s1_header_check_profile(const struct s1_header *h, char why[CPU_PROFILE_WHY])
{
    char name[sizeof(h->cpu_profile)];
    size_t i;
    for (i = 0; i < sizeof(name) - 1 && h->cpu_profile[i]; i++) {
        name[i] = (h->cpu_profile[i] >= 0x20 && h->cpu_profile[i] < 0x7f) ? h->cpu_profile[i] : '?';
    }
    name[i] = 0;
    /* 1. a profile this VMM knows */
    const struct cpu_profile *p = cpu_profile_find(name, h->cpu_profile_version);
    if (!p) {
        char known[128];
        cpu_profile_known(known, sizeof(known));
        sddf_snprintf(why, CPU_PROFILE_WHY, "snapshot profile %s v%u is unknown to this VMM (knows %s)", name,
                      h->cpu_profile_version, known);
        return false;
    }
    /* 2. the same definition */
    if (h->cpu_profile_hash != cpu_profile_hash(p) || h->cpu_profile_vendor != p->host_vendor) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "snapshot profile %s v%u hash 0x%016lx, this VMM's 0x%016lx", name,
                      h->cpu_profile_version, h->cpu_profile_hash, cpu_profile_hash(p));
        return false;
    }
    /* 3. the VM's own profile: a VM keeps its profile for life, also across a restore */
    const struct cpu_profile *cur = cpu_profile_current();
    if (p != cur) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "snapshot profile %s v%u, this VM was started with %s v%u", name,
                      h->cpu_profile_version, cur->name, cur->version);
        return false;
    }
    /* 4. the host has everything the profile shows the guest */
#if !defined(S4_MUTANT_NO_COVERAGE)
    if (!cpu_profile_host_covers(p, why)) {
        return false;
    }
#endif
    /* 5. the XSAVE state in the snapshot is laid out as the profile says */
    bool layout = h->num_xsave == p->num_xsave && h->xcr0 == p->xcr0;
    for (uint32_t k = 0; layout && k < p->num_xsave; k++) {
        layout = h->xsave_layout[k].comp == p->xsave[k].comp && h->xsave_layout[k].offset == p->xsave[k].offset
              && h->xsave_layout[k].size == p->xsave[k].size;
    }
    if (!layout) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "snapshot XSAVE (XCR0 0x%lx, %u components) is not profile %s's", h->xcr0,
                      h->num_xsave, p->name);
        return false;
    }
    return true;
}

/* ---- uno-vmm S5: TSC scaling (snapshot_profile.h) ---- */

#if defined(CONFIG_X86_SVM)
#define TSC_RATIO_FIELD 0x1000ul      /* SEL4_SVM_TSC_RATIO (kernel-patches/svm/0014) */
#if defined(SEL4_SVM_TSC_RATIO)
_Static_assert(SEL4_SVM_TSC_RATIO == TSC_RATIO_FIELD && SEL4_SVM_TSC_RATIO_FRAC_BITS == S1_TSC_RATIO_FRAC
               && SEL4_SVM_TSC_RATIO_MAX == S1_TSC_RATIO_MAX, "the kernel's TSC_RATIO field");
#endif
static int tsc_ratio_read(unsigned long vcpu, uint64_t *v)
{
    seL4_X86_VCPU_ReadVMCB_t r = seL4_X86_VCPU_ReadVMCB(vcpu, TSC_RATIO_FIELD);
    *v = r.value;
    return r.error;
}
static int tsc_ratio_put(unsigned long vcpu, uint64_t v)
{
    return seL4_X86_VCPU_WriteVMCB(vcpu, TSC_RATIO_FIELD, v).error;
}
#define TSC_SCALING_WHAT "AMD TSC_RATIO, KernelX86SVMTSCRatio"
#else
#define TSC_RATIO_FIELD 0x2032ul      /* VMCS TSC multiplier (kernel-patches/vtx/0019) */
static int tsc_ratio_read(unsigned long vcpu, uint64_t *v)
{
    seL4_X86_VCPU_ReadVMCS_t r = seL4_X86_VCPU_ReadVMCS(vcpu, TSC_RATIO_FIELD);
    *v = r.value;
    return r.error;
}
static int tsc_ratio_put(unsigned long vcpu, uint64_t v)
{
    return seL4_X86_VCPU_WriteVMCS(vcpu, TSC_RATIO_FIELD, v).error;
}
#define TSC_SCALING_WHAT "VT-x TSC multiplier, KernelX86VTXTSCScaling"
#endif

_Static_assert(S1_TSC_REFUSED_NO_SCALING == CPU_PROFILE_REFUSED_TSC_NO_SCALING
               && S1_TSC_REFUSED_RATIO == CPU_PROFILE_REFUSED_TSC_RATIO, "the TSC refusal classes");

static uint64_t tsc_tolerance_ppm = S1_TSC_TOLERANCE_DEFAULT_PPM;
static uint64_t tsc_refusal;

uint64_t s1_tsc_set_tolerance_ppm(uint64_t ppm)
{
    tsc_tolerance_ppm = s1_tsc_tolerance(ppm, S1_TSC_TOLERANCE_DEFAULT_PPM);
    return tsc_tolerance_ppm;
}

uint64_t s1_tsc_tolerance_ppm(void)
{
    return tsc_tolerance_ppm;
}

uint64_t s1_tsc_refusal_arg(void)
{
    return tsc_refusal;
}

void s1_tsc_refusal_clear(void)
{
    tsc_refusal = 0;
}

bool s1_tsc_ratio_plan(uint64_t host_hz, uint64_t guest_hz, unsigned long vcpu, uint64_t *ratio, int64_t *ppm,
                       char why[CPU_PROFILE_WHY])
{
#if defined(S1_TEST_TSC_SKEW_PPM)
    /* test only (a negative stand case, docs/TSC_TOLERANCE.md): this host "ticks" S1_TEST_TSC_SKEW_PPM faster */
    host_hz += host_hz / 1000000 * (S1_TEST_TSC_SKEW_PPM);
#endif
    const uint64_t tol = tsc_tolerance_ppm;
    tsc_refusal = 0;
    enum s1_tsc_verdict v = s1_tsc_decide(host_hz, guest_hz, tol, true, S1_TSC_RATIO_FRAC, S1_TSC_RATIO_MAX, ratio, ppm);
    int err = 0;
    if (v == S1_TSC_SCALE) {
        /* beyond the tolerance: can this host's kernel scale at all (else "no scaling" is the answer) */
        uint64_t cur;
        err = tsc_ratio_read(vcpu, &cur);
        if (err) {
            v = s1_tsc_decide(host_hz, guest_hz, tol, false, S1_TSC_RATIO_FRAC, S1_TSC_RATIO_MAX, ratio, ppm);
        }
    }
    tsc_refusal = s1_tsc_refusal(v, host_hz, guest_hz);
    switch (v) {
    case S1_TSC_SAME:
    case S1_TSC_SCALE:
        return true;
    case S1_TSC_BAD:
        sddf_snprintf(why, CPU_PROFILE_WHY, "TSC rate of the snapshot is 0");
        return false;
    case S1_TSC_NO_SCALING:
        sddf_snprintf(why, CPU_PROFILE_WHY, "TSC %lu Hz vs snapshot %lu Hz (%lu ppm > %lu ppm), no TSC scaling on "
                      "this host (%s: error %d)", host_hz, guest_hz, s1_tsc_abs_ppm(*ppm), tol, TSC_SCALING_WHAT, err);
        return false;
    case S1_TSC_RATIO:
    default:
        sddf_snprintf(why, CPU_PROFILE_WHY, "TSC %lu Hz vs snapshot %lu Hz (%lu ppm > %lu ppm): TSC ratio outside the "
                      "hardware's (%u.%u, at most 0x%lx)", host_hz, guest_hz,
                      s1_tsc_abs_ppm(*ppm), tol, 64 - S1_TSC_RATIO_FRAC, S1_TSC_RATIO_FRAC, (uint64_t)S1_TSC_RATIO_MAX);
        return false;
    }
}

bool s1_tsc_ratio_write(unsigned long vcpu, uint64_t ratio, uint64_t *cur)
{
    if (ratio == *cur) {
        return true; /* also: no scaling on a kernel or host without it */
    }
    int err = tsc_ratio_put(vcpu, ratio ? ratio : 1ull << S1_TSC_RATIO_FRAC);
    if (err) {
        LOG_VMM_ERR("the kernel refuses TSC ratio 0x%lx (%d)\n", ratio, err);
        return false;
    }
    *cur = ratio;
    return true;
}
