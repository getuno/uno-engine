/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S2: memory snapshots of a Linux guest on Intel VT-x (docs/S2_REPORT.md). The file format
 * and the VMM interface are S1's (s1/snapshot.h, format 1.0); what differs on VMX is the VCPU
 * record (type 11 instead of 1), the architecture ("x86_64-vmx") and the VMM ABI string. A
 * snapshot of the S1 (SVM) VMM is refused by this one and the other way round.
 */
#pragma once

#include "../s1/snapshot.h"

#define S2_ARCH    "x86_64-vmx"
#define S2_VMM_ABI "uno-vmm s2 x1-vmx 1"

enum { S2_REC_VCPU_VMX = 11 };

/* VCPU record: counts, then field ids (u16 VMCS encodings, padded to 8 bytes), VMCS values, GPRs,
 * the kernel's XSAVE image */
struct s2_vcpu_vmx_hdr {
    uint32_t num_fields;           /* VMCS fields, (id, value) */
    uint32_t gpr_words;
    uint32_t fpu_words;            /* XSAVE image of the kernel, 64-bit words */
    uint32_t reserved;
    uint64_t rip, ppvc, irq_info;  /* passed with every VMEnter */
    uint64_t xcr0, cr2;
    uint64_t kernel_gs_base, star, lstar, cstar, sfmask;
};
