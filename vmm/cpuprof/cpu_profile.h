/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm: CPU profile of the guest (docs/SNAPSHOT_CPU_PROFILE.md). A named, versioned set of
 * CPUID leaves and identity MSRs (cpuprof/profiles/<name>.profile, turned into C by cpuprof/gen.py). The
 * VM gets one before it starts and keeps it for its life (also across snapshots: a snapshot names its
 * profile, the restore checks it). The guest sees the profile, not the host: libvmm asks this code
 * for every CPUID and for the identity MSRs (weak hooks, s4/patches/libvmm/0001). The host only has to
 * cover the profile: every feature bit the profile reports is the host's too, its XSAVE area is at
 * least as large with the profile's components at the same places, it has as many address bits.
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define CPU_PROFILE_MAX_XSAVE 8
#define CPU_PROFILE_MAX_LEAVES 48
#define CPU_PROFILE_MAX_MSRS 8
#define CPU_PROFILE_HASH_SEED 0x43505531ull /* cpuprof/gen.py HASH_SEED */

enum { CPU_PROFILE_VENDOR_INTEL = 1, CPU_PROFILE_VENDOR_AMD = 2 };
enum { CPU_PROFILE_MSR_RO = 1, CPU_PROFILE_MSR_WI = 2 };

struct cpu_profile_xsave {
    uint32_t comp, offset, size, reserved;
};
struct cpu_profile_leaf {
    uint32_t leaf, subleaf, eax, ebx, ecx, edx;
};
struct cpu_profile_msr {
    uint32_t index, flags;
    uint64_t value;
};

/* Binary form; the profile hash is s1_hash() over it (cpuprof/gen.py packs the same layout). */
struct cpu_profile {
    char name[32];
    uint32_t version;
    uint32_t host_vendor;          /* CPU_PROFILE_VENDOR_*: the hosts it is for */
    uint64_t xcr0;                 /* XSAVE features of the guest */
    uint32_t xsave_size;           /* standard XSAVE area for xcr0 */
    uint32_t num_xsave, num_leaves, num_msrs;
    struct cpu_profile_xsave xsave[CPU_PROFILE_MAX_XSAVE];
    struct cpu_profile_leaf leaves[CPU_PROFILE_MAX_LEAVES];   /* sorted by (leaf, subleaf) */
    struct cpu_profile_msr msrs[CPU_PROFILE_MAX_MSRS];        /* sorted by index */
};
_Static_assert(sizeof(struct cpu_profile) == 1472, "struct cpu_profile is cpuprof/gen.py LAYOUT");

/* cpu_profiles_gen.c (cpuprof/gen.py) */
extern const struct cpu_profile cpu_profiles[];
extern const uint64_t cpu_profile_hashes[];
extern const unsigned cpu_profiles_num;

/* Profile of a VM: selected once, before guest_init() (libvmm's initialise_cpuid() and the first
 * CPUID of the guest come after). `name` NULL or "": the build's default (UNO_CPU_PROFILE). */
#define CPU_PROFILE_WHY 160
const struct cpu_profile *cpu_profile_find(const char *name, uint32_t version);
uint64_t cpu_profile_hash(const struct cpu_profile *p);
bool cpu_profile_select(const char *name, uint32_t version, char why[CPU_PROFILE_WHY]);
const struct cpu_profile *cpu_profile_current(void);
/* The host has everything the profile promises (true), or why[] says the first thing it lacks
 * ("CPUID 0x7.0 EBX bit 23 (CLFLUSHOPT)"). */
bool cpu_profile_host_covers(const struct cpu_profile *p, char why[CPU_PROFILE_WHY]);
/* V13 (uno-ctl 1.3, docs/UNO_CTL.md §6.1): the latest refusal of cpu_profile_select() or
 * cpu_profile_host_covers() in the form the manager reports (VMM_REPORT_CPU_REFUSED, STATS.stop_arg):
 * bits 63:56 the class below, 55:0 its detail. */
#define CPU_PROFILE_REFUSED_UNKNOWN 1      /* no profile of that name / hash on this VMM */
#define CPU_PROFILE_REFUSED_HASH 2         /* hash mismatch (snapshot, or the generated table) */
#define CPU_PROFILE_REFUSED_NOT_THIS_VM 3  /* the snapshot's profile is not the VM's (s1/snapshot_profile.c) */
#define CPU_PROFILE_REFUSED_VENDOR 4       /* detail: this host's vendor (CPU_PROFILE_VENDOR_*, 0 unknown) */
#define CPU_PROFILE_REFUSED_CPUID 5        /* detail: leaf 55:24, subleaf 23:16, register 15:8, bit 7:0 */
#define CPU_PROFILE_REFUSED_XSAVE_SIZE 6   /* detail: host 47:24, profile 23:0 (bytes) */
#define CPU_PROFILE_REFUSED_XSAVE_LAYOUT 7 /* detail: component 7:0 */
#define CPU_PROFILE_REFUSED_ADDR_BITS 8    /* detail: host 15:8, profile 7:0 (physical bits) */
/* TSC (s1/tsc_plan.h, docs/TSC_TOLERANCE.md), refused by a restore only: detail host kHz 55:28, snapshot kHz 27:0 */
#define CPU_PROFILE_REFUSED_TSC_NO_SCALING 9 /* beyond the tolerance, the host cannot scale the guest's TSC */
#define CPU_PROFILE_REFUSED_TSC_RATIO 10     /* beyond it, the ratio is outside the hardware's range */
uint64_t cpu_profile_refusal(void);
/* The profile with this hash (cpu_profile_hashes[]), or NULL: V13 selects by the hash CREATE names. */
const struct cpu_profile *cpu_profile_by_hash(uint64_t hash);
/* One line per VM start: profile, hash, host coverage. */
void cpu_profile_print(void);
/* Print every leaf / subleaf the guest may read, as the guest would read it now (test: the same
 * on every host). */
void cpu_profile_dump(void);
/* Names known to this VMM, "a v1, b v1" */
void cpu_profile_known(char *buf, size_t n);

/* Test only (stand scripts, never in a product): the host CPUID that the coverage check sees is
 * changed, as if the host lacked bits or had a smaller XSAVE area. op 0: clear the bits of `value`
 * in the register; op 1: the register reads `value`. reg: 0 EAX, 1 EBX, 2 ECX, 3 EDX. */
struct cpu_profile_host_override {
    uint32_t leaf, subleaf, reg, op, value, reserved;
};
#define CPU_PROFILE_MAX_OVERRIDES 4
void cpu_profile_set_host_overrides(const struct cpu_profile_host_override *o, unsigned n);

/* The guest's view, used by libvmm through weak hooks (s4/patches/libvmm/0001). */
#include <microkit.h>
bool uno_cpu_profile_active(void);
bool uno_cpu_profile_cpuid(seL4_VCPUContext *vctx);
/* 1: the profile's value / write handled; 0: #GP (an identity MSR the profile does not have);
 * -1: not an identity MSR, libvmm handles it */
int uno_cpu_profile_rdmsr(uint32_t msr, uint64_t *value);
int uno_cpu_profile_wrmsr(uint32_t msr, uint64_t value);

/* The VM parameters a stand passes in the control page of the snapshot store (s1/s2/s3 client_vmm.c,
 * scripts/s1/s1_run.py): at offset CPU_PROFILE_CTL_OFF of the control page, magic "UNOS4PRF". */
#define CPU_PROFILE_CTL_OFF 0x100
struct cpu_profile_ctl {
    char magic[8];                 /* "UNOS4PRF" */
    char profile[32];              /* "" = the build's default */
    uint32_t version;
    uint32_t num_overrides;        /* test only */
    uint32_t flags;                /* CPU_PROFILE_CTL_* */
    uint32_t reserved;
    struct cpu_profile_host_override overrides[CPU_PROFILE_MAX_OVERRIDES];
};
#define CPU_PROFILE_CTL_DUMP 0x1   /* print the guest's CPUID / MSR view at start (cpu_profile_dump) */
/* At VMM start, before guest_init(): the profile of this VM (control page or the build default), test
 * overrides, the self check of the generated table, kernel XSAVE = profile XSAVE. False: the VM
 * cannot run with it; `why` is set (a line "CPU_PROFILE_UNSUPPORTED: ..." was printed). The host
 * coverage is not part of this: cpu_profile_host_covers() (boot and restore refuse on it). */
bool cpu_profile_vm_setup(const void *ctl_page, char why[CPU_PROFILE_WHY]);
/* The VMM's start (s1/s2/s3 client_vmm.c init(), before guest_arch_init()): cpu_profile_vm_setup(), the
 * profile line, and for a cold boot the host coverage (a restore checks it against the snapshot,
 * s1/snapshot_profile.c). False: the VM must not start (CPU_PROFILE_UNSUPPORTED printed). */
bool cpu_profile_vm_start(const void *ctl_page, bool cold_boot);
