/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm: the guest's CPU from a profile (cpu_profile.h, docs/SNAPSHOT_CPU_PROFILE.md).
 * Built into the VMMs of the snapshot stands (s1/s1.mk, s2/s2.mk, s3/s3.mk) with the generated table
 * (cpu_profiles_gen.c) and -DUNO_CPU_PROFILE="<default profile>".
 */
#include <string.h>
#include <microkit.h>
#include <sddf/util/printf.h>
#include <libvmm/guest.h>
#include <libvmm/util/util.h>
#include <libvmm/arch/x86_64/vcpu.h>
#include <libvmm/arch/x86_64/vmcs.h>
#include <libvmm/arch/x86_64/svm.h>
#if __has_include(<libvmm/arch/x86_64/smp.h>)
/* the X2 tree (S3): several VCPUs, one VMM thread each */
#include <libvmm/arch/x86_64/smp.h>
#define PROFILE_SMP 1
#endif
#include "cpu_profile.h"

#if !defined(UNO_CPU_PROFILE)
#error "uno-vmm: build with -DUNO_CPU_PROFILE=\"<profile name>\" (cpuprof/profiles)"
#endif

extern guest_t guest;
uint64_t s1_hash(const void *p, size_t n, uint64_t seed);

static const struct cpu_profile *cur;
static struct cpu_profile_host_override overrides[CPU_PROFILE_MAX_OVERRIDES];
static unsigned num_overrides;

#define CPUID_1_ECX_OSXSAVE (1u << 27)
#define CPUID_1_EDX_HTT (1u << 28)
#define CPUID_80000001_EDX_SYSCALL (1u << 11)

/* ---------------------------------------------------------------- table ------------------- */

uint64_t cpu_profile_hash(const struct cpu_profile *p)
{
    return s1_hash(p, sizeof(*p), CPU_PROFILE_HASH_SEED);
}

const struct cpu_profile *cpu_profile_find(const char *name, uint32_t version)
{
    for (unsigned i = 0; i < cpu_profiles_num; i++) {
        if (!strncmp(cpu_profiles[i].name, name, sizeof(cpu_profiles[i].name)) && cpu_profiles[i].version == version) {
            return &cpu_profiles[i];
        }
    }
    return NULL;
}

void cpu_profile_known(char *buf, size_t n)
{
    size_t pos = 0;
    buf[0] = 0;
    for (unsigned i = 0; i < cpu_profiles_num && pos < n; i++) {
        pos += sddf_snprintf(buf + pos, n - pos, "%s%s v%u", i ? ", " : "", cpu_profiles[i].name,
                             cpu_profiles[i].version);
    }
}

const struct cpu_profile *cpu_profile_current(void)
{
    return cur;
}

const struct cpu_profile *cpu_profile_by_hash(uint64_t hash)
{
    for (unsigned i = 0; i < cpu_profiles_num; i++) {
        if (cpu_profile_hashes[i] == hash) {
            return &cpu_profiles[i];
        }
    }
    return NULL;
}

/* V13 (uno-ctl 1.3 §6.1): the structured form of the latest refusal, next to the text in `why` */
static uint64_t refusal;

static void refuse(unsigned class, uint64_t detail)
{
    refusal = (uint64_t)class << 56 | (detail & 0x00FFFFFFFFFFFFFFull);
}

uint64_t cpu_profile_refusal(void)
{
    return refusal;
}

static void name_of(const char *src, char *dst)
{
    /* a profile name from outside (control page, snapshot header): at most 31 printable characters */
    size_t i;
    for (i = 0; i < 31 && src[i]; i++) {
        dst[i] = (src[i] >= 0x20 && src[i] < 0x7f) ? src[i] : '?';
    }
    dst[i] = 0;
}

bool cpu_profile_select(const char *name, uint32_t version, char why[CPU_PROFILE_WHY])
{
    char n[32];
    if (!name || !name[0]) {
        name = UNO_CPU_PROFILE;
        version = 0;
    }
    name_of(name, n);
    const struct cpu_profile *p = NULL;
    for (unsigned i = 0; i < cpu_profiles_num && !p; i++) {
        /* version 0: the build default, whose version is part of its name */
        if (!strncmp(cpu_profiles[i].name, n, sizeof(n)) && (version == 0 || cpu_profiles[i].version == version)) {
            p = &cpu_profiles[i];
        }
    }
    if (!p) {
        char known[128];
        cpu_profile_known(known, sizeof(known));
        sddf_snprintf(why, CPU_PROFILE_WHY, "profile %s v%u unknown to this VMM (knows %s)", n, version, known);
        refuse(CPU_PROFILE_REFUSED_UNKNOWN, 0);
        return false;
    }
    unsigned idx = p - cpu_profiles;
    if (cpu_profile_hash(p) != cpu_profile_hashes[idx]) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "profile %s: table hash 0x%lx, generated 0x%lx (build broken)", p->name,
                      cpu_profile_hash(p), cpu_profile_hashes[idx]);
        refuse(CPU_PROFILE_REFUSED_HASH, 0);
        return false;
    }
    /* the guest's XSAVE state is the kernel's XSAVE image: the kernel must save what the profile shows */
    if (p->xcr0 != CONFIG_XSAVE_FEATURE_SET || p->xsave_size != CONFIG_XSAVE_SIZE) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "profile %s XSAVE 0x%lx / %u bytes, this seL4 kernel 0x%x / %u", p->name,
                      p->xcr0, p->xsave_size, CONFIG_XSAVE_FEATURE_SET, CONFIG_XSAVE_SIZE);
        refuse(CPU_PROFILE_REFUSED_XSAVE_SIZE, (uint64_t)(CONFIG_XSAVE_SIZE & 0xFFFFFF) << 24 | (p->xsave_size & 0xFFFFFF));
        return false;
    }
    cur = p;
    return true;
}

/* ---------------------------------------------------------------- host --------------------- */

void cpu_profile_set_host_overrides(const struct cpu_profile_host_override *o, unsigned n)
{
    num_overrides = n < CPU_PROFILE_MAX_OVERRIDES ? n : CPU_PROFILE_MAX_OVERRIDES;
    memcpy(overrides, o, num_overrides * sizeof(*o));
}

static void host_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
    cpuid(leaf, sub, &r[0], &r[1], &r[2], &r[3]);
    for (unsigned i = 0; i < num_overrides; i++) {
        const struct cpu_profile_host_override *o = &overrides[i];
        if (o->leaf == leaf && o->subleaf == sub && o->reg < 4) {
            r[o->reg] = o->op ? o->value : (r[o->reg] & ~o->value);
        }
    }
}

static const struct cpu_profile_leaf *leaf_of(const struct cpu_profile *p, uint32_t leaf, uint32_t sub)
{
    for (uint32_t i = 0; i < p->num_leaves; i++) {
        if (p->leaves[i].leaf == leaf && p->leaves[i].subleaf == sub) {
            return &p->leaves[i];
        }
    }
    return NULL;
}

static const char *const REG[4] = { "EAX", "EBX", "ECX", "EDX" };

/* Feature registers: every bit the profile sets must be set on the host (bits the VMM fills itself
 * are not compared: OSXSAVE is the guest's CR4, HTT its VCPU count). */
static const struct {
    uint32_t leaf, sub, reg, ignore;
} feature_regs[] = {
    { 0x1, 0, 2, CPUID_1_ECX_OSXSAVE }, { 0x1, 0, 3, CPUID_1_EDX_HTT },
    { 0x6, 0, 0, 0 },
    { 0x7, 0, 1, 0 }, { 0x7, 0, 2, 0 }, { 0x7, 0, 3, 0 }, { 0x7, 1, 0, 0 },
    { 0xd, 0, 0, 0 }, { 0xd, 0, 3, 0 }, { 0xd, 1, 0, 0 },
    { 0x80000001, 0, 2, 0 }, { 0x80000001, 0, 3, 0 },
    { 0x80000007, 0, 3, 0 }, { 0x80000008, 0, 1, 0 },
};

/* A few names for the reasons (the rest: leaf and bit) */
static const char *bit_name(uint32_t leaf, uint32_t sub, uint32_t reg, int bit)
{
    static const struct {
        uint32_t leaf, reg;
        int bit;
        const char *name;
    } names[] = {
        { 1, 2, 0, "SSE3" }, { 1, 2, 1, "PCLMULQDQ" }, { 1, 2, 9, "SSSE3" }, { 1, 2, 13, "CMPXCHG16B" },
        { 1, 2, 19, "SSE4.1" }, { 1, 2, 20, "SSE4.2" }, { 1, 2, 22, "MOVBE" }, { 1, 2, 23, "POPCNT" },
        { 1, 2, 25, "AES" }, { 1, 2, 26, "XSAVE" }, { 1, 2, 28, "AVX" }, { 1, 2, 30, "RDRAND" },
        { 1, 3, 1, "VME" }, { 1, 3, 27, "SS (self-snoop)" }, { 7, 1, 0, "FSGSBASE" }, { 7, 1, 5, "AVX2" },
        { 7, 1, 7, "SMEP" }, { 7, 1, 19, "ADX" }, { 7, 1, 20, "SMAP" }, { 7, 1, 23, "CLFLUSHOPT" },
        { 0xd, 0, 0, "XCR0 x87" }, { 0xd, 0, 1, "XCR0 SSE" }, { 0xd, 0, 2, "XCR0 AVX" },
        { 0x80000001, 2, 0, "LAHF/SAHF" }, { 0x80000001, 2, 5, "LZCNT" }, { 0x80000001, 2, 8, "PREFETCHW" },
        { 0x80000001, 3, 11, "SYSCALL" }, { 0x80000001, 3, 20, "NX" }, { 0x80000001, 3, 26, "1 GiB pages" },
        { 0x80000001, 3, 29, "long mode" },
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (names[i].leaf == leaf && names[i].reg == reg && names[i].bit == bit && sub == 0) {
            return names[i].name;
        }
    }
    return "";
}

bool cpu_profile_host_covers(const struct cpu_profile *p, char why[CPU_PROFILE_WHY])
{
    uint32_t h[4];
    host_cpuid(0, 0, h);
    uint32_t vendor = (h[1] == 0x756e6547 && h[3] == 0x49656e69 && h[2] == 0x6c65746e) ? CPU_PROFILE_VENDOR_INTEL
                    : (h[1] == 0x68747541 && h[3] == 0x69746e65 && h[2] == 0x444d4163) ? CPU_PROFILE_VENDOR_AMD
                    : 0;
    if (vendor != p->host_vendor) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "profile %s is for %s hosts, this host is %.4s%.4s%.4s", p->name,
                      p->host_vendor == CPU_PROFILE_VENDOR_INTEL ? "GenuineIntel" : "AuthenticAMD", (char *)&h[1],
                      (char *)&h[3], (char *)&h[2]);
        refuse(CPU_PROFILE_REFUSED_VENDOR, vendor);
        return false;
    }
    uint32_t max_basic = h[0];
    host_cpuid(0x80000000, 0, h);
    uint32_t max_ext = h[0];
    for (size_t i = 0; i < sizeof(feature_regs) / sizeof(feature_regs[0]); i++) {
        const struct cpu_profile_leaf *l = leaf_of(p, feature_regs[i].leaf, feature_regs[i].sub);
        if (!l) {
            continue;
        }
        uint32_t want = (&l->eax)[feature_regs[i].reg] & ~feature_regs[i].ignore;
        if (!want) {
            continue;
        }
        uint32_t leaf = feature_regs[i].leaf;
        if (leaf < 0x80000000 ? leaf > max_basic : leaf > max_ext) {
            h[0] = h[1] = h[2] = h[3] = 0;
        } else {
            host_cpuid(leaf, feature_regs[i].sub, h);
        }
        uint32_t missing = want & ~h[feature_regs[i].reg];
        if (missing) {
            int bit = __builtin_ctz(missing);
            const char *nm = bit_name(leaf, feature_regs[i].sub, feature_regs[i].reg, bit);
            sddf_snprintf(why, CPU_PROFILE_WHY, "host lacks CPUID 0x%x.%u %s bit %d%s%s%s of profile %s", leaf,
                          feature_regs[i].sub, REG[feature_regs[i].reg], bit, nm[0] ? " (" : "", nm, nm[0] ? ")" : "",
                          p->name);
            refuse(CPU_PROFILE_REFUSED_CPUID, (uint64_t)leaf << 24 | (uint64_t)(feature_regs[i].sub & 0xff) << 16
                                                  | (uint64_t)feature_regs[i].reg << 8 | (unsigned)bit);
            return false;
        }
    }
    /* XSAVE: the host's area for all it supports is at least the profile's; components the profile
     * has beyond x87/SSE sit where the profile says (standard format) */
    host_cpuid(0xd, 0, h);
    if (h[2] < p->xsave_size) {
        sddf_snprintf(why, CPU_PROFILE_WHY, "host XSAVE area %u bytes (CPUID 0xD.0 ECX), profile %s needs %u", h[2],
                      p->name, p->xsave_size);
        refuse(CPU_PROFILE_REFUSED_XSAVE_SIZE, (uint64_t)(h[2] & 0xFFFFFF) << 24 | (p->xsave_size & 0xFFFFFF));
        return false;
    }
    for (uint32_t i = 0; i < p->num_xsave; i++) {
        const struct cpu_profile_xsave *x = &p->xsave[i];
        if (x->comp < 2) {
            continue;
        }
        host_cpuid(0xd, x->comp, h);
        if (h[0] != x->size || h[1] != x->offset) {
            sddf_snprintf(why, CPU_PROFILE_WHY, "host XSAVE component %u at %u size %u, profile %s: at %u size %u",
                          x->comp, h[1], h[0], p->name, x->offset, x->size);
            refuse(CPU_PROFILE_REFUSED_XSAVE_LAYOUT, x->comp & 0xff);
            return false;
        }
    }
    /* address sizes: the guest must not be promised more than the host walks */
    const struct cpu_profile_leaf *a = leaf_of(p, 0x80000008, 0);
    if (a) {
        if (max_ext < 0x80000008) {
            h[0] = 0;
        } else {
            host_cpuid(0x80000008, 0, h);
        }
        if ((h[0] & 0xff) < (a->eax & 0xff) || ((h[0] >> 8) & 0xff) < ((a->eax >> 8) & 0xff)) {
            sddf_snprintf(why, CPU_PROFILE_WHY, "host address bits %u physical / %u virtual, profile %s: %u / %u",
                          h[0] & 0xff, (h[0] >> 8) & 0xff, p->name, a->eax & 0xff, (a->eax >> 8) & 0xff);
            refuse(CPU_PROFILE_REFUSED_ADDR_BITS, (h[0] & 0xff) << 8 | (a->eax & 0xff));
            return false;
        }
    }
    return true;
}

/* ---------------------------------------------------------------- VM setup ----------------- */

bool cpu_profile_vm_setup(const void *ctl_page, char why[CPU_PROFILE_WHY])
{
    const struct cpu_profile_ctl *c = (const struct cpu_profile_ctl *)((const uint8_t *)ctl_page + CPU_PROFILE_CTL_OFF);
    const char *name = NULL;
    uint32_t version = 0;
    if (ctl_page && !memcmp(c->magic, "UNOS4PRF", 8)) {
        name = c->profile;
        version = c->version;
        cpu_profile_set_host_overrides(c->overrides, c->num_overrides);
        for (unsigned i = 0; i < num_overrides; i++) {
            LOG_VMM("UNO_S4 TEST: host CPUID 0x%x.%u %s %s 0x%x for the coverage check (not a real host)\n",
                    overrides[i].leaf, overrides[i].subleaf, overrides[i].reg < 4 ? REG[overrides[i].reg] : "?",
                    overrides[i].op ? "reads" : "loses bits", overrides[i].value);
        }
    }
    if (!cpu_profile_select(name, version, why)) {
        LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: %s\n", why);
        return false;
    }
    return true;
}

bool cpu_profile_vm_start(const void *ctl_page, bool cold_boot)
{
    char why[CPU_PROFILE_WHY];
    if (!cpu_profile_vm_setup(ctl_page, why)) {
        LOG_VMM_ERR("UNO_S4 VM not started: no CPU profile\n");
        return false;
    }
    cpu_profile_print();
#if defined(S4_MUTANT_NO_COVERAGE)
    LOG_VMM("UNO_S1 MUTANT S4_NO_COVERAGE: a restore does not check that the host covers the profile\n");
#endif
    const struct cpu_profile_ctl *c = (const struct cpu_profile_ctl *)((const uint8_t *)ctl_page + CPU_PROFILE_CTL_OFF);
    if (!memcmp(c->magic, "UNOS4PRF", 8) && (c->flags & CPU_PROFILE_CTL_DUMP)) {
        cpu_profile_dump();
    }
    if (cold_boot && !cpu_profile_host_covers(cur, why)) {
        LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: %s\n", why);
        LOG_VMM_ERR("UNO_S4 VM not started: this host does not cover CPU profile %s v%u\n", cur->name, cur->version);
        return false;
    }
    return true;
}

void cpu_profile_print(void)
{
    char why[CPU_PROFILE_WHY];
    bool ok = cpu_profile_host_covers(cur, why);
    LOG_VMM("UNO_S4 CPU profile %s v%u hash 0x%016lx (%s host, XCR0 0x%lx, XSAVE %u bytes): %s%s\n", cur->name,
            cur->version, cpu_profile_hash(cur), cur->host_vendor == CPU_PROFILE_VENDOR_INTEL ? "Intel" : "AMD", cur->xcr0,
            cur->xsave_size, ok ? "host covers it" : "HOST DOES NOT COVER IT: ", ok ? "" : why);
}

/* ---------------------------------------------------------------- guest view --------------- */

bool uno_cpu_profile_active(void)
{
    return cur != NULL;
}

static bool has_subleaves(uint32_t leaf)
{
    switch (leaf) {
    case 0x4: case 0x7: case 0xb: case 0xd: case 0xf: case 0x10: case 0x12: case 0x14: case 0x17: case 0x18:
    case 0x1d: case 0x1e: case 0x1f: case 0x20: case 0x23: case 0x24: case 0x8000001d: case 0x80000020:
    case 0x80000026:
        return true;
    default:
        return false;
    }
}

static uint32_t num_vcpus(void)
{
#if defined(PROFILE_SMP)
    return x86_num_vcpus;
#else
    return 1;
#endif
}

static uint32_t vcpu_self(void)
{
#if defined(PROFILE_SMP)
    return vmm_vcpu_self();
#else
    return 0;
#endif
}

/* APIC ID bits that select the core: one package, one thread per core, APIC ID = VCPU number
 * (as X2's topology, x2/patches/libvmm) */
static uint32_t core_id_bits(void)
{
    uint32_t bits = 0;
    while ((1ul << bits) < num_vcpus()) {
        bits++;
    }
    return bits;
}

bool uno_cpu_profile_cpuid(seL4_VCPUContext *vctx)
{
    uint32_t leaf = vctx->eax, sub = has_subleaves(leaf) ? (uint32_t)vctx->ecx : 0;
    uint32_t r[4] = { 0, 0, 0, 0 };
    const struct cpu_profile_leaf *l = leaf_of(cur, leaf, sub);
    if (l) {
        r[0] = l->eax;
        r[1] = l->ebx;
        r[2] = l->ecx;
        r[3] = l->edx;
    }
    uint32_t n = num_vcpus();
    switch (leaf) {
    case 0x1: {
#if defined(CONFIG_X86_SVM)
        uint64_t cr4 = svm_guest_cr4();
#else
        uint64_t cr4 = microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_CR4);
#endif
        if (cr4 & (1ul << 18)) { /* CR4.OSXSAVE */
            r[2] |= CPUID_1_ECX_OSXSAVE;
        }
        if (n > 1) {
            r[1] |= (vcpu_self() << 24) | ((1u << core_id_bits()) << 16);
            r[3] |= CPUID_1_EDX_HTT;
        }
        break;
    }
    case 0x4:
        if (n > 1 && (r[0] & 0x1f)) {
            r[0] |= ((1u << core_id_bits()) - 1) << 26;
        }
        break;
    case 0xb: {
        uint32_t level = vctx->ecx & 0xff;
        r[2] = level;
        r[3] = vcpu_self();
        if (n > 1) {
            if (level == 0) {
                r[1] = 1;
                r[2] |= 1 << 8;
            } else if (level == 1) {
                r[0] = core_id_bits();
                r[1] = n;
                r[2] |= 2 << 8;
            }
        }
        break;
    }
    case 0x15: { /* crystal = TSC / k (k = 1 below 4.29 GHz: ECX is 32 bits), the frequency the VMM measured
                  * (and a snapshot carries). Same k as libvmm's cpuid.c, where the LAPIC timer also counts at the
                  * crystal rate with this k (v5/patches/libvmm/0009, guest_time_crystal_div; every tree since 29.10) —
                  * the profile does not depend on that function, so k is computed here. */
        uint64_t k = 1;
        while ((guest.tsc_hz / k) > 0xffffffffull) {
            k++;
        }
        r[0] = 1;
        r[1] = k;
        r[2] = guest.tsc_hz / k;
        r[3] = 0;
        break;
    }
    case 0x16:
        r[0] = r[1] = r[2] = guest.tsc_hz / 1000000;
        r[3] = 0;
        break;
    case 0x80000001:
        if (!guest_in_64_bits()) {
            r[3] &= ~CPUID_80000001_EDX_SYSCALL;
        }
        break;
    default:
        break;
    }
    vctx->eax = r[0];
    vctx->ebx = r[1];
    vctx->ecx = r[2];
    vctx->edx = r[3];
    return true;
}

/* MSRs that say what the CPU is (not architectural state): only the profile answers them */
static bool identity_msr(uint32_t msr)
{
    switch (msr) {
    case 0x17:  /* IA32_PLATFORM_ID */
    case 0x35:  /* MSR_CORE_THREAD_COUNT */
    case 0x8b:  /* IA32_BIOS_SIGN_ID */
    case 0xce:  /* MSR_PLATFORM_INFO */
    case 0x10a: /* IA32_ARCH_CAPABILITIES */
    case 0x1a0: /* IA32_MISC_ENABLE */
    case 0xc0010015: /* AMD HWCR */
    case 0xc0011029: /* AMD DE_CFG */
    case 0x8b | 0xc0010000: /* AMD PATCH_LEVEL 0xc001008b */
        return true;
    default:
        return false;
    }
}

static const struct cpu_profile_msr *msr_of(uint32_t msr)
{
    for (uint32_t i = 0; i < cur->num_msrs; i++) {
        if (cur->msrs[i].index == msr) {
            return &cur->msrs[i];
        }
    }
    return NULL;
}

int uno_cpu_profile_rdmsr(uint32_t msr, uint64_t *value)
{
    if (!cur) {
        return -1;
    }
    const struct cpu_profile_msr *m = msr_of(msr);
    if (m) {
        *value = m->value;
        return 1;
    }
    return identity_msr(msr) ? 0 : -1;
}

int uno_cpu_profile_wrmsr(uint32_t msr, uint64_t value)
{
    if (!cur) {
        return -1;
    }
    const struct cpu_profile_msr *m = msr_of(msr);
    if (m) {
        return (m->flags & CPU_PROFILE_MSR_WI) ? 1 : 0;
    }
    return identity_msr(msr) ? 0 : -1;
}

/* ---------------------------------------------------------------- test dump ---------------- */

void cpu_profile_dump(void)
{
    static const uint32_t ranges[][2] = { { 0, 0x16 }, { 0x80000000, 0x80000008 } };
    for (int r = 0; r < 2; r++) {
        for (uint32_t leaf = ranges[r][0]; leaf <= ranges[r][1]; leaf++) {
            uint32_t subs = leaf == 4 || leaf == 0xb || leaf == 0xd ? 4 : leaf == 7 ? 2 : 1;
            for (uint32_t s = 0; s < subs; s++) {
                seL4_VCPUContext v = { 0 };
                v.eax = leaf;
                v.ecx = s;
                uno_cpu_profile_cpuid(&v);
                LOG_VMM("UNO_S4 CPUID %08x.%u %08lx %08lx %08lx %08lx\n", leaf, s, v.eax, v.ebx, v.ecx, v.edx);
            }
        }
    }
    /* what this host (on the stand: QEMU's -cpu) reports for a few leaves: differs, the guest's does not */
    static const uint32_t host_leaves[][2] = { { 0x1, 0 }, { 0x4, 2 }, { 0x4, 3 }, { 0x7, 0 }, { 0xd, 0 },
                                               { 0x80000006, 0 }, { 0x80000008, 0 } };
    for (size_t i = 0; i < sizeof(host_leaves) / sizeof(host_leaves[0]); i++) {
        uint32_t h[4];
        host_cpuid(host_leaves[i][0], host_leaves[i][1], h);
        LOG_VMM("UNO_S4 HOST CPUID %08x.%u %08x %08x %08x %08x\n", host_leaves[i][0], host_leaves[i][1], h[0], h[1],
                h[2], h[3]);
    }
    for (uint32_t i = 0; i < cur->num_msrs; i++) {
        uint64_t v = 0;
        uno_cpu_profile_rdmsr(cur->msrs[i].index, &v);
        LOG_VMM("UNO_S4 MSR %08x %016lx %s\n", cur->msrs[i].index, v,
                cur->msrs[i].flags & CPU_PROFILE_MSR_WI ? "wi" : "ro");
    }
}
