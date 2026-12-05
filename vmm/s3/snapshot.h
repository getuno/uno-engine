/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S3: memory snapshots of a Linux guest with several VCPUs on Intel VT-x (docs/S3_REPORT.md).
 * The file format, store, checks and lazy restore are S1's (s1/snapshot.h, format 1.0) with S2's
 * VMX VCPU record; what is new is one VCPU record, one local APIC record and one SMP record per
 * VCPU (types 12-14, each with the VCPU's number), the header's num_vcpus = the guest's VCPUs, and
 * the VMM ABI string. A snapshot of the S2 VMM (one VCPU, records 11 and 2) is refused by this one,
 * as is one with another number of VCPUs.
 */
#pragma once

#include "../s2/snapshot.h"

#define S3_VMM_ABI "uno-vmm s3 x2-vmx smp 1"

enum {
    /* struct s2_vcpu_vmx_hdr + data as S2's record 11; hdr.reserved = the VCPU's number. Every
     * VCPU, also one waiting for a SIPI: the SIPI sets registers, segments and controls, but what
     * INIT leaves alone (MSRs, FPU, ...) is the guest's. */
    S3_REC_VCPU_VMX = 12,
    S3_REC_LAPIC = 13,     /* struct s3_lapic_rec, every VCPU */
    S3_REC_VCPU_SMP = 14,  /* struct s3_vcpu_smp, every VCPU */
};

struct s3_lapic_rec {
    uint32_t index;
    uint32_t reserved;
    struct s1_lapic_state lapic;
};

/* What libvmm's x86 SMP layer (smp.h) keeps about a VCPU besides its registers */
struct s3_vcpu_smp {
    uint32_t index;
    uint8_t allowed;       /* the guest may start it (x2load plug / unplug, uno-ctl SET_VCPUS) */
    uint8_t wait_sipi;     /* after reset or INIT: only a SIPI starts it */
    uint8_t init_pending;  /* INIT / SIPI / NMI sent by another VCPU, not yet taken */
    uint8_t nmi_pending;
    int32_t sipi_vector;   /* -1: none */
    uint8_t is_on;         /* enters the guest (started and not halted) */
    uint8_t halted;        /* HLT exit: waits for an interrupt */
    uint8_t has_vmx;       /* a VMX record of this VCPU is in the snapshot (always, from this VMM;
                            * 0 is accepted only for a VCPU waiting for a SIPI) */
    uint8_t reserved0;
    uint64_t reserved[2];
};

/* ---- VMM side (s3/snapshot.c): S1's interface (s1/snapshot.h) for the rest, and ---- */

#if defined(S3_MUTANT_LOST_VCPU) || defined(S3_MUTANT_NO_LAPIC) || defined(S3_MUTANT_TSC_ONE) \
    || defined(S3_MUTANT_NO_SMP) || defined(S3_MUTANT_DL_NO_TSC_OFFSET)
#define S3_MUTANT 1
#endif

/* Number of VCPUs of this guest (the snapshot must have as many). */
void s3_set_num_vcpus(size_t n);
/* Save: on the thread of VCPU v, parked (vmm_smp_pause_all), lock held: its registers into the
 * VMM's memory. */
bool s3_save_vcpu(size_t v);
/* Save: all VCPUs parked and saved (s3_save_vcpu), lock held, any thread: SMP state, local APICs,
 * devices, time, RAM, header into the store at `off`. */
bool s3_save(uint64_t off, uint64_t max_size, uint64_t seq);
/* Restore, every VCPU parked (or not started yet: a new instance), lock held: checks the snapshot,
 * RAM (eagerly or lazily), devices, local APICs, time and the SMP state of every VCPU. Then every
 * VCPU thread calls s3_restore_vcpu() (vmm_smp_resume_all). */
bool s3_restore(uint64_t off, uint64_t max_size, enum s1_restore_mode mode, bool fresh, uint64_t *seq);
/* On the thread of VCPU v after s3_restore(): its registers, TSC offset, halted state. False: the
 * kernel refused them (the VMM then pauses the guest for good). */
bool s3_restore_vcpu(size_t v);
/* Destroy (test), every VCPU parked: RAM, devices, local APICs (all but the ID), time; then every
 * VCPU thread poisons its VCPU with s3_destroy_vcpu(). */
void s3_destroy(void);
void s3_destroy_vcpu(size_t v);
