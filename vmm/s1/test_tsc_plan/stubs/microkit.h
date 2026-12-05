/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* host stub for s1/test_tsc_plan (s1/snapshot_profile.c on gcc of this machine): the VCPU field calls answer
 * as the test's simulated kernel says (test_tsc_plan.c: kernel_scales) */
#pragma once
#include <stdint.h>
typedef struct { uint64_t rip; } seL4_VCPUContext;
typedef struct { int error; uint64_t value; } seL4_X86_VCPU_ReadVMCS_t, seL4_X86_VCPU_ReadVMCB_t;
typedef struct { int error; } seL4_X86_VCPU_WriteVMCS_t, seL4_X86_VCPU_WriteVMCB_t;
seL4_X86_VCPU_ReadVMCS_t seL4_X86_VCPU_ReadVMCS(unsigned long vcpu, unsigned long field);
seL4_X86_VCPU_WriteVMCS_t seL4_X86_VCPU_WriteVMCS(unsigned long vcpu, unsigned long field, uint64_t value);
seL4_X86_VCPU_ReadVMCB_t seL4_X86_VCPU_ReadVMCB(unsigned long vcpu, unsigned long field);
seL4_X86_VCPU_WriteVMCB_t seL4_X86_VCPU_WriteVMCB(unsigned long vcpu, unsigned long field, uint64_t value);
