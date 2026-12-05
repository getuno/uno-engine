/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm X1 for hardware, diagnostic build (make x1-hwdbg, variant x1dbg): a status panel of the
 * VMM in the lower part of the screen, for a guest that hangs on the test server where the only
 * output is a BMC screenshot (512x384: the 64x24 text screen at half size).
 *
 * Included by vmm_hw.c only (after its globals) when X1HW_DEBUG is set. Nothing here changes
 * what the guest sees or how its exits are handled, except the two "try" switches at the end:
 *   X1HW_TRY_HLT_EXIT     HLT exits to the VMM and is treated as a no-op (the guest's idle loop
 *                         spins instead of halting the logical processor inside VMX non-root)
 *   X1HW_TRY_CPUID_PLAIN  the CPUID leaves that libvmm passes through from the host are made to
 *                         look like the rehearsal's (QEMU -cpu host, -smp 1): leaf 4 without
 *                         the core/thread counts, no invariant TSC, 40 physical address bits
 *
 * Screen: rows 0-4 header (as in x1), rows 5-12 guest console (scrolls), rows 13-23 the panel:
 * six pages, DBG_PAGE_SECS seconds each, redrawn once a second from the VMM's tick. The guest is
 * not stopped at its verdict: the pages go on turning over an idle guest (the steady state).
 *   1 EXITS  totals, per second, top 8 reasons, last MSR / CPUID / port / EPT address, guest RIP
 *            now and 1-3 s ago, the last distinct RIPs seen at timer exits (where it spins)
 *   2 IRQ    RFLAGS.IF, interruptibility, activity state (1 = HLT), injections, LAPIC, timers,
 *            TSC and host HPET (time of the VMM), CR0/CR4/EFER
 *   3 VMCS   pin / primary / secondary / exit / entry controls: now, may-be-1, must-be-1 (the
 *            last two are what the kernel derived from the IA32_VMX_* capability MSRs and its
 *            own masks); IA32_VMX_MISC; host CPUID words
 *   4 MSR    every MSR the guest touched: R/W, number, count, "GP" if the VMM does not know it
 *            (the guest then gets #GP)
 *   5 CPUID  leaves the guest asked for, and what the VMM answers for the key ones
 *   6 TIMER  the VMX preemption timer as the VMM arms it: how often it was already expired (armed
 *            with 0) and after which kind of exit, how often it was raised to the minimum, how
 *            many deadlines were delivered with another exit, the period of the guest's LAPIC timer
 */
#pragma once

#include <sel4/arch/vmenter.h>
#include <libvmm/arch/x86_64/apic.h>
#include <libvmm/arch/x86_64/cpuid.h>
#include <libvmm/arch/x86_64/vmcs.h>

#ifndef X1HW_TRY_HLT_EXIT
#define X1HW_TRY_HLT_EXIT 0
#endif
#ifndef X1HW_TRY_CPUID_PLAIN
#define X1HW_TRY_CPUID_PLAIN 0
#endif

#define DBG_LOG_END 13 /* the guest console scrolls in rows [X1HW_ROW_BODY, DBG_LOG_END) */
#define DBG_ROW0 13
#ifndef DBG_PAGE_SECS
#define DBG_PAGE_SECS 8 /* -DDBG_PAGE_SECS=1: a rehearsal that draws every page before the guest is done */
#endif
#define DBG_NPAGES 6

#define DBG_R_EXTINT 0x01
#define DBG_R_IRQWIN 0x07
#define DBG_R_CPUID 0x0a
#define DBG_R_HLT 0x0c
#define DBG_R_IO 0x1e
#define DBG_R_RDMSR 0x1f
#define DBG_R_WRMSR 0x20
#define DBG_R_EPT 0x30
#define DBG_R_PREEMPT 0x34
#define DBG_NREASON 0x40 /* the slot after the last one counts everything else (VM-entry failure) */

static const char *dbg_reason_name(unsigned r)
{
    switch (r) {
    case 0x00: return "EXC/NMI";
    case 0x01: return "EXTINT";
    case 0x02: return "TRIPLE";
    case 0x03: return "INIT";
    case 0x04: return "SIPI";
    case 0x07: return "IRQWIN";
    case 0x08: return "NMIWIN";
    case 0x09: return "TASKSW";
    case 0x0a: return "CPUID";
    case 0x0c: return "HLT";
    case 0x0d: return "INVD";
    case 0x0e: return "INVLPG";
    case 0x0f: return "RDPMC";
    case 0x10: return "RDTSC";
    case 0x12: return "VMCALL";
    case 0x1c: return "CR";
    case 0x1d: return "DR";
    case 0x1e: return "IO";
    case 0x1f: return "RDMSR";
    case 0x20: return "WRMSR";
    case 0x21: return "BADGST";
    case 0x22: return "MSRLOAD";
    case 0x24: return "MWAIT";
    case 0x25: return "MTF";
    case 0x27: return "MONITOR";
    case 0x28: return "PAUSE";
    case 0x29: return "MCE";
    case 0x2b: return "TPRTHR";
    case 0x2c: return "APICACC";
    case 0x2d: return "VEOI";
    case 0x2e: return "GDTIDT";
    case 0x2f: return "LDTTR";
    case 0x30: return "EPTVIOL";
    case 0x31: return "EPTMISC";
    case 0x32: return "INVEPT";
    case 0x33: return "RDTSCP";
    case 0x34: return "PREEMPT";
    case 0x35: return "INVVPID";
    case 0x36: return "WBINVD";
    case 0x37: return "XSETBV";
    case 0x38: return "APICWR";
    case DBG_NREASON: return "OTHER";
    default: return "?";
    }
}

/* ---------- what is recorded ---------- */

struct dbg_exit {
    uint32_t reason;
    uint64_t rip, qual, ilen, gpa, rflags, intr;
    seL4_VCPUContext ctx;
};
static struct dbg_exit dx; /* the exit being handled */

static uint64_t dbg_cnt[DBG_NREASON + 1], dbg_cnt_prev[DBG_NREASON + 1];
static uint64_t dbg_total, dbg_total_prev, dbg_rate;
static uint32_t dbg_last_reason;
static uint32_t dbg_full_rows; /* rows of the whole screen (the console is told a shorter one) */

/* RIP: one sample per second, and the distinct values seen at asynchronous exits */
static uint64_t dbg_rip_hist[4];
#define DBG_NRIP 6
static uint64_t dbg_arip[DBG_NRIP];
static unsigned dbg_arip_next;
static uint64_t dbg_arip_last, dbg_arip_same;

/* MSRs */
struct dbg_msr {
    uint32_t msr;
    uint8_t wr, gp, used;
    uint32_t n;
};
#define DBG_NMSR 30
static struct dbg_msr dbg_msrs[DBG_NMSR];
static uint64_t dbg_msr_rd, dbg_msr_wr, dbg_msr_gp, dbg_msr_lost;
static uint32_t dbg_msr_last_rd, dbg_msr_last_wr;

/* CPUID */
#define DBG_NLEAF 28
static uint32_t dbg_leafs[DBG_NLEAF];
static unsigned dbg_nleaf;
static uint64_t dbg_leaf_lost;
static uint32_t dbg_cpuid_last, dbg_cpuid_last_sub;

/* ports, EPT */
static uint32_t dbg_io_last_port, dbg_io_other; /* other: not the guest console (COM1) */
static uint64_t dbg_ept_last_gpa;

/* injections */
static uint64_t dbg_inj_ext, dbg_inj_exc;
static uint32_t dbg_inj_vec[256];
static uint32_t dbg_inj_last;
static uint64_t dbg_entry_info; /* VM-entry interruption information after the last exit */
static uint64_t dbg_ppc;        /* primary controls after the last exit (bit 2: waiting for a window) */

/* sampled once a second */
static uint64_t dbg_activity, dbg_ptimer, dbg_pin_now;
/* the timer counters of vmm_hw.c and libvmm one second ago: raised, armed 0, below the minimum, delivered
 * with another exit, injected interrupts */
static uint64_t dbg_pt_prev[6];
/* libvmm (x1/patches/libvmm/0009): WriteVMCS system calls for the guest's timer (3 per armed timer,
 * 2 to stop it; 0 with deadlines on VMEnter, VMX_DEADLINE) */
extern uint64_t vmx_timer_vmcs_writes;
static bool dbg_want_sample;
static bool dbg_timed_out;

/* VM-execution controls: what the kernel lets through (probed before the guest is set up) */
struct dbg_ctl {
    const char *name;
    uint32_t field;
    uint32_t may1, must1;
};
static struct dbg_ctl dbg_ctls[5] = {
    { "pin  ", VMX_CONTROL_PIN_EXECUTION_CONTROLS, 0, 0 },
    { "prim ", VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, 0, 0 },
    { "sec  ", VMX_CONTROL_SECONDARY_PROCESSOR_CONTROLS, 0, 0 },
    { "exit ", VMX_CONTROL_EXIT_CONTROLS, 0, 0 },
    { "entry", VMX_CONTROL_ENTRY_CONTROLS, 0, 0 },
};
static uint64_t dbg_vmx_misc;

/* The kernel answers a VMCS write with the value it really wrote: (value | must-be-1) & may-be-1.
 * All ones gives may-be-1, zero gives must-be-1 (capability MSR and the kernel's own mask). The
 * VMM cannot read the IA32_VMX_* MSRs itself (the kernel offers IA32_VMX_MISC only). Called
 * before guest_init(): libvmm writes all five fields again when it sets up the VCPU, and the
 * primary controls are passed on every VM entry. */
static void dbg_probe_controls(void)
{
    for (unsigned i = 0; i < 5; i++) {
        seL4_X86_VCPU_WriteVMCS_t r = seL4_X86_VCPU_WriteVMCS(BASE_VCPU_CAP + 0, dbg_ctls[i].field, 0xffffffffull);
        if (r.error == seL4_NoError) {
            dbg_ctls[i].may1 = (uint32_t)r.written;
        }
        r = seL4_X86_VCPU_WriteVMCS(BASE_VCPU_CAP + 0, dbg_ctls[i].field, 0);
        if (r.error == seL4_NoError) {
            dbg_ctls[i].must1 = (uint32_t)r.written;
        }
    }
    dbg_vmx_misc = microkit_vcpu_x86_read_msr(0, 0x485);
}

/* ---------- CPUID as the guest gets it ---------- */

static void dbg_cpuid_plain_fixup(uint32_t leaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
#if X1HW_TRY_CPUID_PLAIN
    if (leaf == 0x4) {
        *a &= 0x00003fffu; /* one thread shares each cache, one core in the package */
    } else if (leaf == 0x80000007) {
        *d &= ~(1u << 8); /* no invariant TSC */
    } else if (leaf == 0x80000008) {
        if ((*a & 0xff) > 40) {
            *a = (*a & ~0xffu) | 40;
        }
    }
#endif
}

static bool dbg_cpuid_is_plain_leaf(uint32_t leaf)
{
    return X1HW_TRY_CPUID_PLAIN && (leaf == 0x4 || leaf == 0x80000007 || leaf == 0x80000008);
}

/* What the VMM answers for a leaf: libvmm's emulation run on a scratch context */
static void dbg_cpuid_answer(uint32_t leaf, uint32_t sub, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    seL4_VCPUContext v;
    memset(&v, 0, sizeof(v));
    v.eax = leaf;
    v.ecx = sub;
    emulate_cpuid(&v);
    *a = (uint32_t)v.eax;
    *b = (uint32_t)v.ebx;
    *c = (uint32_t)v.ecx;
    *d = (uint32_t)v.edx;
    dbg_cpuid_plain_fixup(leaf, a, b, c, d);
}

/* ---------- hooks: before and after libvmm handles an exit ---------- */

static void dbg_pre(void)
{
    dx.reason = (uint32_t)microkit_mr_get(SEL4_VMENTER_FAULT_REASON_MR);
    dx.rip = microkit_mr_get(SEL4_VMENTER_CALL_EIP_MR);
    dx.qual = microkit_mr_get(SEL4_VMENTER_FAULT_QUALIFICATION_MR);
    dx.ilen = microkit_mr_get(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
    dx.gpa = microkit_mr_get(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR);
    dx.rflags = microkit_mr_get(SEL4_VMENTER_FAULT_RFLAGS_MR);
    dx.intr = microkit_mr_get(SEL4_VMENTER_FAULT_GUEST_INT_MR);
    dx.ctx.eax = microkit_mr_get(SEL4_VMENTER_FAULT_EAX);
    dx.ctx.ebx = microkit_mr_get(SEL4_VMENTER_FAULT_EBX);
    dx.ctx.ecx = microkit_mr_get(SEL4_VMENTER_FAULT_ECX);
    dx.ctx.edx = microkit_mr_get(SEL4_VMENTER_FAULT_EDX);
    dx.ctx.esi = microkit_mr_get(SEL4_VMENTER_FAULT_ESI);
    dx.ctx.edi = microkit_mr_get(SEL4_VMENTER_FAULT_EDI);
    dx.ctx.ebp = microkit_mr_get(SEL4_VMENTER_FAULT_EBP);
    dx.ctx.r8 = microkit_mr_get(SEL4_VMENTER_FAULT_R8);
    dx.ctx.r9 = microkit_mr_get(SEL4_VMENTER_FAULT_R9);
    dx.ctx.r10 = microkit_mr_get(SEL4_VMENTER_FAULT_R10);
    dx.ctx.r11 = microkit_mr_get(SEL4_VMENTER_FAULT_R11);
    dx.ctx.r12 = microkit_mr_get(SEL4_VMENTER_FAULT_R12);
    dx.ctx.r13 = microkit_mr_get(SEL4_VMENTER_FAULT_R13);
    dx.ctx.r14 = microkit_mr_get(SEL4_VMENTER_FAULT_R14);
    dx.ctx.r15 = microkit_mr_get(SEL4_VMENTER_FAULT_R15);

    unsigned r = dx.reason < DBG_NREASON ? dx.reason : DBG_NREASON;
    dbg_cnt[r]++;
    dbg_total++;
    dbg_last_reason = r;

    switch (dx.reason) {
    case DBG_R_CPUID: {
        uint32_t leaf = (uint32_t)dx.ctx.eax;
        dbg_cpuid_last = leaf;
        dbg_cpuid_last_sub = (uint32_t)dx.ctx.ecx;
        unsigned i = 0;
        while (i < dbg_nleaf && dbg_leafs[i] != leaf) {
            i++;
        }
        if (i == dbg_nleaf) {
            if (dbg_nleaf < DBG_NLEAF) {
                dbg_leafs[dbg_nleaf++] = leaf;
            } else {
                dbg_leaf_lost++;
            }
        }
        break;
    }
    case DBG_R_RDMSR:
        dbg_msr_rd++;
        dbg_msr_last_rd = (uint32_t)dx.ctx.ecx;
        break;
    case DBG_R_WRMSR:
        dbg_msr_wr++;
        dbg_msr_last_wr = (uint32_t)dx.ctx.ecx;
        break;
    case DBG_R_IO: {
        uint32_t port = (uint32_t)(dx.qual >> 16) & 0xffff;
        if (port < COM1_PORT || port >= COM1_PORT + 8) {
            dbg_io_last_port = port;
            dbg_io_other++;
        }
        break;
    }
    case DBG_R_EPT:
        dbg_ept_last_gpa = dx.gpa;
        break;
    case DBG_R_PREEMPT:
    case DBG_R_IRQWIN:
        /* asynchronous: the RIP is where the guest happened to be */
        if (dx.rip == dbg_arip_last) {
            dbg_arip_same++;
        } else {
            dbg_arip_same = 0;
            dbg_arip_last = dx.rip;
            unsigned i = 0;
            while (i < DBG_NRIP && dbg_arip[i] != dx.rip) {
                i++;
            }
            if (i == DBG_NRIP) {
                dbg_arip[dbg_arip_next] = dx.rip;
                dbg_arip_next = (dbg_arip_next + 1) % DBG_NRIP;
            }
        }
        break;
    default:
        break;
    }
}

static void dbg_post(bool success)
{
    /* both are kept by libmicrokit and passed to the kernel with the next VM entry: no system call */
    dbg_entry_info = microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_ENTRY_INTERRUPTION_INFO);
    dbg_ppc = microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS);
    bool gp = false;
    if (success && (dbg_entry_info & (1ull << 31))) {
        unsigned type = (dbg_entry_info >> 8) & 7, vec = dbg_entry_info & 0xff;
        if (type == 0) {
            dbg_inj_ext++;
            dbg_inj_vec[vec]++;
            dbg_inj_last = vec;
        } else {
            dbg_inj_exc++;
            gp = (type == 3 && vec == 13);
        }
    }
    if (dx.reason == DBG_R_RDMSR || dx.reason == DBG_R_WRMSR) {
        uint32_t msr = (uint32_t)dx.ctx.ecx;
        uint8_t wr = dx.reason == DBG_R_WRMSR;
        if (gp) {
            dbg_msr_gp++;
        }
        unsigned i = 0;
        while (i < DBG_NMSR && dbg_msrs[i].used && !(dbg_msrs[i].msr == msr && dbg_msrs[i].wr == wr)) {
            i++;
        }
        if (i == DBG_NMSR) {
            /* full: an unknown MSR is worth more than a known one */
            for (i = 0; gp && i < DBG_NMSR && dbg_msrs[i].gp; i++) {
            }
            if (!gp || i == DBG_NMSR) {
                dbg_msr_lost++;
                i = DBG_NMSR;
            } else {
                dbg_msrs[i].used = 0;
            }
        }
        if (i < DBG_NMSR) {
            if (!dbg_msrs[i].used) {
                dbg_msrs[i].used = 1;
                dbg_msrs[i].msr = msr;
                dbg_msrs[i].wr = wr;
                dbg_msrs[i].n = 0;
            }
            dbg_msrs[i].gp = gp;
            dbg_msrs[i].n++;
        }
    }
#if X1HW_TRY_CPUID_PLAIN
    if (success && dx.reason == DBG_R_CPUID && dbg_cpuid_is_plain_leaf((uint32_t)dx.ctx.eax)) {
        /* libvmm has written the registers with the host's values: write them again, changed.
         * CPUID changes RAX, RBX, RCX and RDX only. */
        uint32_t a, b, c, d;
        dbg_cpuid_answer((uint32_t)dx.ctx.eax, (uint32_t)dx.ctx.ecx, &a, &b, &c, &d);
        seL4_VCPUContext v = dx.ctx;
        v.eax = a;
        v.ebx = b;
        v.ecx = c;
        v.edx = d;
        microkit_vcpu_x86_write_regs(0, &v);
    }
#endif
#if X1HW_TRY_HLT_EXIT
    /* libvmm writes its own default (without HLT exiting) whenever it has nothing to wait for */
    if (success && !(dbg_ppc & (1ull << 7))) {
        microkit_vcpu_x86_write_vmcs(0, VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, dbg_ppc | (1ull << 7));
    }
#endif
    if (success && dbg_want_sample) {
        /* after libvmm has programmed the preemption timer for the next deadline */
        dbg_want_sample = false;
        dbg_ptimer = microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_PREEMPTION_TIMER_VALUE);
        dbg_pin_now = microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_PIN_EXECUTION_CONTROLS);
    }
}

#if X1HW_TRY_HLT_EXIT
/* HLT as a no-op: skip it, end the STI shadow it ended, keep the timer programmed. Whatever the
 * guest waits for arrives as usual (preemption timer exit, injection on the next entry). */
static void dbg_try_hlt(void)
{
    guest_time_maintenance();
    microkit_vcpu_x86_write_vmcs(0, VMX_GUEST_RIP, dx.rip + dx.ilen);
    if (dx.intr & 1) {
        microkit_vcpu_x86_write_vmcs(0, VMX_GUEST_INTERRUPTABILITY, dx.intr & ~1ull);
    }
}
#endif

/* ---------- the panel ---------- */

static char dbg_buf[2 * FBCON_MAX_COLS];

static void dbg_row(unsigned r, enum fbcon_attr attr)
{
    uint32_t rows = st->con.rows;
    st->con.rows = dbg_full_rows;
    fbcon_write_at(&st->con, DBG_ROW0 + r, 0, dbg_buf, attr, 1);
    st->con.rows = rows;
}

static void dbg_blank(unsigned r0, unsigned r1)
{
    dbg_buf[0] = 0;
    for (unsigned r = r0; r < r1; r++) {
        dbg_row(r, FBCON_NORMAL);
    }
}

static int dbg_lapic_top(int reg0)
{
    for (int i = 7; i >= 0; i--) {
        uint32_t v = lapic_read_reg(reg0 + i * 0x10);
        for (int j = 31; v && j >= 0; j--) {
            if (v & (1u << j)) {
                return i * 32 + j;
            }
        }
    }
    return -1;
}

/* Guest memory around a kernel RIP (the debug build boots with nokaslr: virtual
 * 0xffffffff80000000 is physical 0) or an identity-mapped one (early boot). */
static const uint8_t *dbg_rip_mem(uint64_t rip)
{
    uint64_t gpa;
    if (rip >= 0xffffffff80000000ull) {
        gpa = rip - 0xffffffff80000000ull;
    } else {
        gpa = rip;
    }
    if (gpa < 8 || gpa + 8 > X1HW_GUEST_RAM_SIZE) {
        return 0;
    }
    return (const uint8_t *)(X1HW_GUEST_RAM_VADDR + gpa);
}

static void dbg_page_exits(unsigned page)
{
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u EXITS total %lu +%lu/s last %s", page + 1, DBG_NPAGES, dbg_total,
                  dbg_rate, dbg_reason_name(dbg_last_reason));
    dbg_row(0, FBCON_TITLE);

    /* top 8 reasons */
    bool taken[DBG_NREASON + 1];
    memset(taken, 0, sizeof(taken));
    for (unsigned k = 0; k < 4; k++) {
        char *p = dbg_buf;
        *p = 0;
        for (unsigned h = 0; h < 2; h++) {
            int best = -1;
            for (unsigned i = 0; i <= DBG_NREASON; i++) {
                if (!taken[i] && dbg_cnt[i] && (best < 0 || dbg_cnt[i] > dbg_cnt[best])) {
                    best = i;
                }
            }
            if (best < 0) {
                break;
            }
            taken[best] = true;
            p += sddf_snprintf(p, 40, "%-7s%10lu +%-9lu  ", dbg_reason_name(best), dbg_cnt[best],
                               dbg_cnt[best] - dbg_cnt_prev[best]);
        }
        dbg_row(1 + k, FBCON_NORMAL);
    }
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "MSR rd %lu wr %lu #GP %lu last r %x w %x", dbg_msr_rd, dbg_msr_wr, dbg_msr_gp,
                  dbg_msr_last_rd, dbg_msr_last_wr);
    dbg_row(5, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "CPUID last %x.%x  port %x (%u)  EPT gpa %lx", dbg_cpuid_last,
                  dbg_cpuid_last_sub, dbg_io_last_port, dbg_io_other, dbg_ept_last_gpa);
    dbg_row(6, FBCON_NORMAL);

    const uint8_t *m = dbg_rip_mem(dbg_rip_hist[0]);
    char *p = dbg_buf;
    p += sddf_snprintf(p, 40, "RIP %016lx ", dbg_rip_hist[0]);
    if (m) {
        p += sddf_snprintf(p, 40, "%02x%02x|%02x%02x%02x%02x%02x%02x ", m[-2], m[-1], m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    if (dbg_rip_hist[0] == dbg_rip_hist[1] && dbg_rip_hist[1] == dbg_rip_hist[2] && dbg_rip_hist[2] == dbg_rip_hist[3]) {
        sddf_snprintf(p, 24, "SAME x%lu", dbg_arip_same);
    } else {
        sddf_snprintf(p, 24, "MOVES");
    }
    dbg_row(7, FBCON_BRIGHT);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "-1s %016lx -2s %016lx -3s %016lx", dbg_rip_hist[1], dbg_rip_hist[2],
                  dbg_rip_hist[3]);
    dbg_row(8, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "at %016lx %016lx %016lx", dbg_arip[0], dbg_arip[1], dbg_arip[2]);
    dbg_row(9, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "   %016lx %016lx %016lx", dbg_arip[3], dbg_arip[4], dbg_arip[5]);
    dbg_row(10, FBCON_NORMAL);
}

static void dbg_page_irq(unsigned page)
{
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u IRQ+TIME", page + 1, DBG_NPAGES);
    dbg_row(0, FBCON_TITLE);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "IF=%u rflags %lx intr %lx act %lu%s irqwin-wait %u", (unsigned)(dx.rflags >> 9) & 1,
                  dx.rflags, dx.intr, dbg_activity, dbg_activity == 1 ? "(HLT)" : dbg_activity == 0 ? "(run)" : "(!)",
                  (unsigned)(dbg_ppc >> 2) & 1);
    dbg_row(1, FBCON_BRIGHT);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "inject: irq %lu last vec %x  exc %lu  entry-info %lx", dbg_inj_ext, dbg_inj_last,
                  dbg_inj_exc, dbg_entry_info);
    dbg_row(2, FBCON_NORMAL);

    /* the four vectors injected most */
    char *p = dbg_buf;
    p += sddf_snprintf(p, 16, "vec:count ");
    bool taken[256];
    memset(taken, 0, sizeof(taken));
    for (unsigned k = 0; k < 4; k++) {
        int best = -1;
        for (unsigned i = 0; i < 256; i++) {
            if (!taken[i] && dbg_inj_vec[i] && (best < 0 || dbg_inj_vec[i] > dbg_inj_vec[best])) {
                best = i;
            }
        }
        if (best < 0) {
            break;
        }
        taken[best] = true;
        p += sddf_snprintf(p, 24, "%x:%u ", best, dbg_inj_vec[best]);
    }
    dbg_row(3, FBCON_NORMAL);

    uint32_t lvtt = lapic_read_reg(REG_LAPIC_TIMER);
    unsigned mode = (lvtt >> 17) & 3;
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "LAPIC timer lvt %x %s%s vec %x icnt %x dcr %x", lvtt,
                  mode == 0 ? "oneshot" : mode == 1 ? "periodic" : mode == 2 ? "TSC-DEADLINE" : "mode3",
                  (lvtt & (1u << 16)) ? " MASKED" : "", lvtt & 0xff, lapic_read_reg(REG_LAPIC_INIT_CNT),
                  lapic_read_reg(REG_LAPIC_DCR));
    dbg_row(4, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "LAPIC svr %x tpr %x IRR top %d ISR top %d lint0 %x", lapic_read_reg(REG_LAPIC_SVR),
                  lapic_read_reg(REG_LAPIC_TPR), dbg_lapic_top(REG_LAPIC_IRR_0), dbg_lapic_top(REG_LAPIC_ISR_0),
                  lapic_read_reg(REG_LAPIC_LVT_LINT0));
    dbg_row(5, FBCON_NORMAL);
    /* the next deadline of anything (guest LAPIC timer, guest HPET, the VMM's one-second tick) */
    unsigned shift = dbg_vmx_misc & 0x1f;
    uint64_t us = host_tsc_hz ? ((dbg_ptimer << shift) * 1000 / (host_tsc_hz / 1000)) : 0;
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "next deadline in %lu us (ptimer %lx pin %lx)", us, dbg_ptimer, dbg_pin_now);
    dbg_row(6, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "timer exits %lu +%lu/s  window exits %lu  HLT exits %lu", dbg_cnt[DBG_R_PREEMPT],
                  dbg_cnt[DBG_R_PREEMPT] - dbg_cnt_prev[DBG_R_PREEMPT], dbg_cnt[DBG_R_IRQWIN], dbg_cnt[DBG_R_HLT]);
    dbg_row(7, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "VMM time: TSC %lx  host HPET %x", rdtsc(), hpet_now());
    dbg_row(8, FBCON_NORMAL);
    uint64_t cr0 = microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_CR0);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "CR0 %lx%s CR4 %lx EFER %lx", cr0, (cr0 & (1ull << 30)) ? " CD=1!" : "",
                  microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_CR4), microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_EFER));
    dbg_row(9, FBCON_NORMAL);
    /* the fixes of vmm_hw.c: how often the preemption timer was raised to its minimum, the CR0
     * guest/host mask (60000000: the guest does not own CD and NW), timer exits in a row at one RIP */
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "ptimer min %lu clamps %lu cr0mask %lx stall %u%s", ptimer_min, ptimer_clamps,
                  cr0_mask_now, stall_exits, livelock ? " LIVELOCK" : "");
    dbg_row(10, FBCON_BRIGHT);
}

static void dbg_page_vmcs(unsigned page)
{
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u VMCS controls: now / may-be-1 / must-be-1", page + 1, DBG_NPAGES);
    dbg_row(0, FBCON_TITLE);
    for (unsigned i = 0; i < 5; i++) {
        uint64_t now = microkit_vcpu_x86_read_vmcs(0, dbg_ctls[i].field);
        sddf_snprintf(dbg_buf, sizeof(dbg_buf), "%s %08x  %08x  %08x", dbg_ctls[i].name, (uint32_t)now, dbg_ctls[i].may1,
                      dbg_ctls[i].must1);
        dbg_row(1 + i, FBCON_BRIGHT);
    }
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "IA32_VMX_MISC %lx (timer shift %u)", dbg_vmx_misc, (unsigned)(dbg_vmx_misc & 0x1f));
    dbg_row(6, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "cr0 mask %lx shadow %lx cr4 mask %lx shadow %lx",
                  microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_CR0_MASK), microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_CR0_READ_SHADOW),
                  microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_CR4_MASK), microkit_vcpu_x86_read_vmcs(0, VMX_CONTROL_CR4_READ_SHADOW));
    dbg_row(7, FBCON_NORMAL);
    uint32_t a, b, c, d, a6, b7, d7, a4, a8;
    cpuid(1, 0, &a, &b, &c, &d);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "HOST cpuid 1: a %08x c %08x d %08x", a, c, d);
    dbg_row(8, FBCON_NORMAL);
    cpuid(6, 0, &a6, &b, &c, &d);
    cpuid(7, 0, &a, &b7, &c, &d);
    cpuid(4, 0, &a4, &b, &c, &d);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "HOST 6.a %08x 7.b %08x 4.a %08x", a6, b7, a4);
    dbg_row(9, FBCON_NORMAL);
    cpuid(0x80000007, 0, &a, &b, &c, &d7);
    cpuid(0x80000008, 0, &a8, &b, &c, &d);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "HOST 80000007.d %08x 80000008.a %08x try h%u c%u", d7, a8, X1HW_TRY_HLT_EXIT,
                  X1HW_TRY_CPUID_PLAIN);
    dbg_row(10, FBCON_NORMAL);
}

static void dbg_page_msr(unsigned page)
{
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u MSR rd %lu wr %lu #GP %lu (GP: VMM does not know it)", page + 1,
                  DBG_NPAGES, dbg_msr_rd, dbg_msr_wr, dbg_msr_gp);
    dbg_row(0, FBCON_TITLE);
    /* unknown ones first */
    unsigned row = 1, col = 0;
    char *p = dbg_buf;
    *p = 0;
    for (unsigned pass = 0; pass < 2; pass++) {
        for (unsigned i = 0; i < DBG_NMSR && row <= 10; i++) {
            if (!dbg_msrs[i].used || dbg_msrs[i].gp != (pass == 0)) {
                continue;
            }
            p += sddf_snprintf(p, 24, "%c %08x*%-5u%s ", dbg_msrs[i].wr ? 'W' : 'R', dbg_msrs[i].msr, dbg_msrs[i].n,
                               dbg_msrs[i].gp ? "GP" : "  ");
            if (++col == 3) {
                dbg_row(row++, pass == 0 ? FBCON_BRIGHT : FBCON_NORMAL);
                col = 0;
                p = dbg_buf;
                *p = 0;
            }
        }
        if (col && row <= 10) {
            dbg_row(row++, pass == 0 ? FBCON_BRIGHT : FBCON_NORMAL);
            col = 0;
            p = dbg_buf;
            *p = 0;
        }
    }
    if (row <= 10 && dbg_msr_lost) {
        sddf_snprintf(dbg_buf, sizeof(dbg_buf), "(+ %lu accesses to MSRs that did not fit)", dbg_msr_lost);
        dbg_row(row++, FBCON_NORMAL);
    }
    if (row <= 10) {
        dbg_blank(row, 11);
    }
}

static void dbg_page_cpuid(unsigned page)
{
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u CPUID calls %lu: leaves asked, key answers", page + 1, DBG_NPAGES,
                  dbg_cnt[DBG_R_CPUID]);
    dbg_row(0, FBCON_TITLE);
    char *p = dbg_buf;
    *p = 0;
    unsigned row = 1;
    for (unsigned i = 0; i < dbg_nleaf; i++) {
        if (p - dbg_buf > 54 && row == 1) {
            dbg_row(row++, FBCON_NORMAL);
            p = dbg_buf;
            *p = 0;
        }
        if (p - dbg_buf <= 54) {
            p += sddf_snprintf(p, 12, "%x ", dbg_leafs[i]);
        }
    }
    if (dbg_leaf_lost) {
        sddf_snprintf(p, 8, "...");
    }
    dbg_row(row++, FBCON_NORMAL);
    if (row == 2) {
        dbg_blank(2, 3);
    }
    static const struct {
        uint32_t leaf, sub;
        const char *name;
    } key[8] = {
        { 0x1, 0, "1" },   { 0x4, 0, "4.0" }, { 0x6, 0, "6" },         { 0x7, 0, "7.0" },
        { 0xb, 0, "b.0" }, { 0x15, 0, "15" }, { 0x80000007, 0, "8..7" }, { 0x80000008, 0, "8..8" },
    };
    for (unsigned i = 0; i < 8; i++) {
        uint32_t a, b, c, d;
        dbg_cpuid_answer(key[i].leaf, key[i].sub, &a, &b, &c, &d);
        sddf_snprintf(dbg_buf, sizeof(dbg_buf), "%-5sa %08x b %08x c %08x d %08x", key[i].name, a, b, c, d);
        dbg_row(3 + i, FBCON_NORMAL);
    }
}

/* Page 6: why and how often the guest is entered with a short or expired preemption timer.
 * "+n/s" is the last second. */
static void dbg_page_timer(unsigned page)
{
#if defined(VMX_DEADLINE)
    /* deadlines on VMEnter (vmm_hw.c X1HW_DL_TAG): the limit is in TSC ticks, "armed 0" = due at entry */
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u TIMER DL min %u us = %lu tsc due@exit %u near %u", page + 1,
                  DBG_NPAGES, X1HW_PTIMER_MIN_US, ptimer_min, X1HW_TIMER_DUE_AT_EXIT, X1HW_PTIMER_MIN_NEAR);
#else
    unsigned shift = dbg_vmx_misc & 0x1f;
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), " DBG %u/%u TIMER min %u us = %lu (shift %u) due@exit %u near %u", page + 1,
                  DBG_NPAGES, X1HW_PTIMER_MIN_US, ptimer_min, shift, X1HW_TIMER_DUE_AT_EXIT, X1HW_PTIMER_MIN_NEAR);
#endif
    dbg_row(0, FBCON_TITLE);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "raised to min %lu +%lu/s", ptimer_clamps, ptimer_clamps - dbg_pt_prev[0]);
    dbg_row(1, FBCON_BRIGHT);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "armed 0 (deadline due) %lu +%lu/s", ptimer_zero, ptimer_zero - dbg_pt_prev[1]);
    dbg_row(2, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "  in %lu runs of exits, longest run %lu", ptimer_zero_runs, ptimer_zero_run_max);
    dbg_row(3, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "  after PREEMPT %lu IO %lu EPT %lu", ptimer_zero_after[PT_AFTER_PREEMPT],
                  ptimer_zero_after[PT_AFTER_IO], ptimer_zero_after[PT_AFTER_EPT]);
    dbg_row(4, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "  after MSR %lu CPUID %lu other %lu", ptimer_zero_after[PT_AFTER_MSR],
                  ptimer_zero_after[PT_AFTER_CPUID], ptimer_zero_after[PT_AFTER_OTHER]);
    dbg_row(5, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "armed below min, not 0: %lu +%lu/s", ptimer_near, ptimer_near - dbg_pt_prev[2]);
    dbg_row(6, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "deadlines delivered with another exit %lu +%lu/s", guest_time_due_at_exit_count,
                  guest_time_due_at_exit_count - dbg_pt_prev[3]);
    dbg_row(7, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "timer exits %lu +%lu/s  irq injected %lu +%lu/s", dbg_cnt[DBG_R_PREEMPT],
                  dbg_cnt[DBG_R_PREEMPT] - dbg_cnt_prev[DBG_R_PREEMPT], dbg_inj_ext, dbg_inj_ext - dbg_pt_prev[4]);
    dbg_row(8, FBCON_NORMAL);
    /* the guest's LAPIC timer: the divide configuration register encodes 2, 4, 8, 16, 32, 64, 128, 1 */
    uint32_t lvtt = lapic_read_reg(REG_LAPIC_TIMER), icnt = lapic_read_reg(REG_LAPIC_INIT_CNT);
    uint32_t dcr = lapic_read_reg(REG_LAPIC_DCR);
    unsigned dv = ((dcr & 8) >> 1) | (dcr & 3);
    uint64_t div = dv == 7 ? 1 : 2ull << dv;
    unsigned mode = (lvtt >> 17) & 3;
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "guest LAPIC timer %s icnt %x /%lu = %lu us", mode == 0 ? "oneshot" : mode == 1 ? "periodic" : "?",
                  icnt, div, host_tsc_hz ? (uint64_t)icnt * div * 1000 / (host_tsc_hz / 1000) : 0);
    dbg_row(9, FBCON_NORMAL);
    sddf_snprintf(dbg_buf, sizeof(dbg_buf), "exits %lu +%lu/s  stall %u  timer WriteVMCS %lu +%lu/s%s", dbg_total, dbg_rate,
                  stall_exits, vmx_timer_vmcs_writes, vmx_timer_vmcs_writes - dbg_pt_prev[5], livelock ? " LIVELOCK" : "");
    dbg_row(10, FBCON_NORMAL);
}

static unsigned dbg_secs;

static void dbg_draw(void)
{
    unsigned page = (dbg_secs / DBG_PAGE_SECS) % DBG_NPAGES;
    switch (page) {
    case 0:
        dbg_page_exits(page);
        break;
    case 1:
        dbg_page_irq(page);
        break;
    case 2:
        dbg_page_vmcs(page);
        break;
    case 3:
        dbg_page_msr(page);
        break;
    case 4:
        dbg_page_cpuid(page);
        break;
    default:
        dbg_page_timer(page);
        break;
    }
}

/* Once a second, from the VMM's tick: that is inside the handling of a VM exit (a preemption timer
 * exit, or any other one that the tick was due at), so dx describes where the guest was. */
static void dbg_tick(void)
{
    dbg_secs++;
    dbg_rate = dbg_total - dbg_total_prev;
    for (int i = 3; i > 0; i--) {
        dbg_rip_hist[i] = dbg_rip_hist[i - 1];
    }
    dbg_rip_hist[0] = dx.rip;
    dbg_activity = microkit_vcpu_x86_read_vmcs(0, VMX_GUEST_ACTIVITY);
    dbg_want_sample = true;
    dbg_draw();
    dbg_total_prev = dbg_total;
    memcpy(dbg_cnt_prev, dbg_cnt, sizeof(dbg_cnt_prev));
    dbg_pt_prev[0] = ptimer_clamps;
    dbg_pt_prev[1] = ptimer_zero;
    dbg_pt_prev[2] = ptimer_near;
    dbg_pt_prev[3] = guest_time_due_at_exit_count;
    dbg_pt_prev[4] = dbg_inj_ext;
    dbg_pt_prev[5] = vmx_timer_vmcs_writes;
}

/* The guest is stopped for good (an exit the VMM cannot handle): keep the pages turning, by the
 * TSC, so that a screenshot at any later time shows one of them. Never returns. */
static void dbg_spin_forever(void)
{
    for (;;) {
        uint64_t t0 = rdtsc();
        while (host_tsc_hz && rdtsc() - t0 < host_tsc_hz) {
        }
        dbg_secs++;
        dbg_rate = 0;
        dbg_draw();
    }
}

/* The console scrolls in the rows above the panel only */
static void dbg_screen_setup(void)
{
    dbg_full_rows = st->con.rows;
    if (dbg_full_rows > DBG_LOG_END) {
        st->con.rows = DBG_LOG_END;
    }
    st->con.scroll_step = 2;
}
