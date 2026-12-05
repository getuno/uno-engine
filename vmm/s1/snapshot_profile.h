/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S4: the CPU profile part of the snapshot header, format 1.1 (s1/snapshot.h, used by the S1,
 * S2 and S3 VMMs; docs/SNAPSHOT_CPU_PROFILE.md). The snapshot names the guest's CPU profile, its hash and
 * XSAVE layout; a restore is refused with "CPU_PROFILE_UNSUPPORTED: <reason>" unless this VMM knows the
 * profile with the same hash, the VM runs it and the host covers it.
 */
#pragma once

#include <stdbool.h>
#include "snapshot.h"
#include "cpu_profile.h"

/* Save: the VM's profile into the header. */
void s1_header_put_profile(struct s1_header *h);
/* Restore: false if the snapshot cannot run here; why[] says why (the caller prints
 * "CPU_PROFILE_UNSUPPORTED: <why>"). */
bool s1_header_check_profile(const struct s1_header *h, char why[CPU_PROFILE_WHY]);

/* ---- uno-vmm S5: the guest's TSC rate on another host (TSC scaling; docs/SNAPSHOT_CPU_PROFILE.md step 3,
 * docs/TSC_TOLERANCE.md) ----
 * A snapshot carries the TSC rate its guest was told (h->tsc_hz). This host's rate within the tolerance: no
 * scaling, as before S5. Otherwise the kernel scales the guest's TSC by guest rate / host rate: VT-x "use TSC
 * scaling" with the VMCS TSC multiplier (16.48 fixed point; kernel option KernelX86VTXTSCScaling, a CPU with the
 * control: Skylake-SP / Ice Lake and later), AMD the TSC_RATIO MSR (8.32, at most 255.99; KernelX86SVMTSCRatio,
 * CPUID 0x8000000A EDX TscRateMsr). A host that cannot: the restore is refused (CPU_PROFILE_UNSUPPORTED, the
 * manager is told CPU_REFUSED_TSC_NO_SCALING), the VM is cold-booted instead.
 * The tolerance (the pure decision: tsc_plan.h): 500 ppm in the cell VMM on hardware; 1 % (10000 ppm) under
 * QEMU TCG (-DCELL_QEMU_TCG, M1S_TCG=1: the emulator's TSC is noisy and has no TSC_RATIO) and in the standalone
 * QEMU stands S1/S2/S3/U1 (not cells: no -DCELL_SNAP; their S5 tests are written for 1 %). The manager may set
 * another per node (cell_config.tsc_tol_ppm, s1_tsc_set_tolerance_ppm); a build may set the default with
 * -DS1_TSC_TOLERANCE_DEFAULT_PPM=N. */
#include "tsc_plan.h"
#if !defined(S1_TSC_TOLERANCE_DEFAULT_PPM)
#if defined(CELL_QEMU_TCG) || !defined(CELL_SNAP)
#define S1_TSC_TOLERANCE_DEFAULT_PPM S1_TSC_TOLERANCE_TCG_PPM
#else
#define S1_TSC_TOLERANCE_DEFAULT_PPM S1_TSC_TOLERANCE_HW_PPM
#endif
#endif
#if defined(CONFIG_X86_SVM)
#define S1_TSC_RATIO_FRAC 32
#define S1_TSC_RATIO_MAX  ((1ull << 40) - 1)    /* bits 63:40 of TSC_RATIO are reserved */
#else
#define S1_TSC_RATIO_FRAC 48
#define S1_TSC_RATIO_MAX  UINT64_MAX            /* any 64-bit multiplier (SDM vol. 3C 25.6.5) */
#endif
/* The tolerance of the next restores: `ppm` (0: the build's default S1_TSC_TOLERANCE_DEFAULT_PPM; cut to
 * S1_TSC_TOLERANCE_MAX_PPM); returns the one in force. */
uint64_t s1_tsc_set_tolerance_ppm(uint64_t ppm);
uint64_t s1_tsc_tolerance_ppm(void);
/* The ratio this host needs for a guest told guest_hz: *ratio 0 if within the tolerance (no scaling), else
 * guest_hz / host_hz with S1_TSC_RATIO_FRAC fraction bits. *ppm: (host - guest) / guest in ppm. false and why[]
 * (the caller prints "CPU_PROFILE_UNSUPPORTED: <why>", e.g. "TSC <host> Hz vs snapshot <guest> Hz (<ppm> ppm >
 * <tol> ppm), no TSC scaling on this host (...)") if scaling is needed and the kernel of this host cannot scale
 * (asked on the VCPU `vcpu`), or the ratio is out of the hardware's range. */
bool s1_tsc_ratio_plan(uint64_t host_hz, uint64_t guest_hz, unsigned long vcpu, uint64_t *ratio, int64_t *ppm,
                       char why[CPU_PROFILE_WHY]);
/* The latest s1_tsc_ratio_plan() refusal as the manager reports it (VMM_REPORT_CPU_REFUSED, STATS.stop_arg:
 * CPU_PROFILE_REFUSED_TSC_* << 56 | host kHz << 28 | snapshot kHz), 0 if it did not refuse for the CPU. */
uint64_t s1_tsc_refusal_arg(void);
void s1_tsc_refusal_clear(void);
/* Puts the ratio (0: 1.0) into the VCPU `vcpu` unless it has it already (*cur: what it has, 0: 1.0;
 * updated). false if the kernel refuses. */
bool s1_tsc_ratio_write(unsigned long vcpu, uint64_t ratio, uint64_t *cur);
