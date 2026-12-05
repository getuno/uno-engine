/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark cell manager: the few things that differ between aarch64 and x86_64. */
#pragma once
#include <stdint.h>
#include <microkit.h>

#if defined(CONFIG_ARCH_AARCH64)
#define ARCH_NAME "aarch64"
#define OBJ_VSPACE seL4_ARM_VSpaceObject
#define OBJ_PAGE   seL4_ARM_SmallPageObject
#define OBJ_LARGE  seL4_ARM_LargePageObject

static inline uint64_t now(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(v)); return v; }
static inline uint64_t freq(void) { uint64_t v; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v)); return v; }

static inline seL4_Error arch_page_map(seL4_CPtr frame, seL4_CPtr vspace, seL4_Word va, seL4_CapRights_t r, int exec)
{
    seL4_Word attr = seL4_ARM_Default_VMAttributes | (exec ? 0 : seL4_ARM_ExecuteNever);
    return seL4_ARM_Page_Map(frame, vspace, va, r, attr);
}
/* All translation levels are the same object type on AArch64; the kernel maps a new
 * table at the first level that is missing for `va`. */
static inline seL4_Word arch_pt_type(seL4_Word missing) { (void)missing; return seL4_ARM_PageTableObject; }
static inline seL4_Error arch_pt_map(seL4_CPtr pt, seL4_Word missing, seL4_CPtr vspace, seL4_Word va)
{
    (void)missing;
    return seL4_ARM_PageTable_Map(pt, vspace, va, seL4_ARM_Default_VMAttributes);
}
static inline seL4_Error arch_asid_assign(seL4_CPtr pool, seL4_CPtr vspace) { return seL4_ARM_ASIDPool_Assign(pool, vspace); }
/* Make freshly written code visible to instruction fetch (D-cache clean to PoU + I-cache
 * invalidate), done through the manager's own temporary mapping. */
static inline seL4_Error arch_sync_code(seL4_CPtr own_vspace, seL4_Word start, seL4_Word end)
{
    return seL4_ARM_VSpace_Unify_Instruction(own_vspace, start, end);
}
static inline void arch_set_entry(seL4_UserContext *c, seL4_Word pc, seL4_Word sp, const seL4_Word a[4])
{
    c->pc = pc; c->sp = sp; c->spsr = 0;
    c->x0 = a[0]; c->x1 = a[1]; c->x2 = a[2]; c->x3 = a[3];
}
#define ARCH_ENTRY_REGS 7 /* pc, sp, spsr, x0..x3 */
static inline seL4_Word fault_ip(void) { return seL4_GetMR(seL4_VMFault_IP); }

#elif defined(CONFIG_ARCH_X86_64)
#define ARCH_NAME "x86_64"
#define OBJ_VSPACE seL4_X64_PML4Object
#define OBJ_PAGE   seL4_X86_4K
#define OBJ_LARGE  seL4_X86_LargePageObject

extern uintptr_t tsc_info_base;
static inline uint64_t now(void) { uint32_t lo, hi; __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi)); return ((uint64_t)hi << 32) | lo; }
static inline uint64_t freq(void) { return (uint64_t)*(volatile uint32_t *)(tsc_info_base + 16) * 1000000ull; }

/* Execute-never needs Uno's patched seL4 (seL4_X86_ExecuteNever, docs/KERNEL_PATCHES.md):
 * upstream seL4 x86_64 maps every user page executable. */
static inline seL4_Error arch_page_map(seL4_CPtr frame, seL4_CPtr vspace, seL4_Word va, seL4_CapRights_t r, int exec)
{
    seL4_Word attr = seL4_X86_Default_VMAttributes | (exec ? 0 : seL4_X86_ExecuteNever);
    return seL4_X86_Page_Map(frame, vspace, va, r, attr);
}
static inline seL4_Word arch_pt_type(seL4_Word missing)
{
    switch (missing) {
    case SEL4_MAPPING_LOOKUP_NO_PDPT: return seL4_X86_PDPTObject;
    case SEL4_MAPPING_LOOKUP_NO_PD:   return seL4_X86_PageDirectoryObject;
    default:                          return seL4_X86_PageTableObject;
    }
}
static inline seL4_Error arch_pt_map(seL4_CPtr pt, seL4_Word missing, seL4_CPtr vspace, seL4_Word va)
{
    switch (missing) {
    case SEL4_MAPPING_LOOKUP_NO_PDPT: return seL4_X86_PDPT_Map(pt, vspace, va, seL4_X86_Default_VMAttributes);
    case SEL4_MAPPING_LOOKUP_NO_PD:   return seL4_X86_PageDirectory_Map(pt, vspace, va, seL4_X86_Default_VMAttributes);
    default:                          return seL4_X86_PageTable_Map(pt, vspace, va, seL4_X86_Default_VMAttributes);
    }
}
static inline seL4_Error arch_asid_assign(seL4_CPtr pool, seL4_CPtr vspace) { return seL4_X86_ASIDPool_Assign(pool, vspace); }
static inline seL4_Error arch_sync_code(seL4_CPtr own_vspace, seL4_Word start, seL4_Word end)
{
    (void)own_vspace; (void)start; (void)end; /* coherent instruction cache */
    return seL4_NoError;
}
static inline void arch_set_entry(seL4_UserContext *c, seL4_Word pc, seL4_Word sp, const seL4_Word a[4])
{
    c->rip = pc; c->rsp = sp; c->rflags = 0;
    c->rdi = a[0]; c->rsi = a[1]; c->rdx = a[2]; c->rcx = a[3];
}
#define ARCH_ENTRY_REGS 9 /* rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi */
static inline seL4_Word fault_ip(void) { return seL4_GetMR(seL4_VMFault_IP); }
#else
#error "unsupported architecture"
#endif
