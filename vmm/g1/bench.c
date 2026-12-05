/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm G1 microbenchmarks: a minimal seL4 root task that is its own VMM on Intel VT-x.
 * Kernel: seL4 16.0.0 + Spark patches + kernel-patches/svm, KernelVTX=ON, KernelX86SVM=OFF, MCS
 * (the X1 kernel configuration; optionally with KernelMaxNumNodes > 1). docs/X1_G1_HW.md.
 *
 * What it measures (TSC, lfence+rdtsc around the measured path, in the VMM):
 *   clock                 the TSC frequency against the HPET (the kernel's is rounded to MHz)
 *   selfcheck             not a measurement: the VMM thread's FS/GS bases survive a VM exit
 *                         (kernel-patches/vtx/0001)
 *   selfcheck_unmap       a frame unmapped from the EPT is gone for the guest (svm/0008, vtx/0004)
 *   selfcheck_dirtylog    seL4_X86_EPTPML4_DirtyLog on EPT: ten checks (vtx/0006)
 *   selfcheck_k1          the guest's WBINVD exits (vtx/0008); the VMM cannot turn on VMX controls
 *                         outside the kernel's list (vtx/0009); the guest's CR2 survives another
 *                         thread's page fault on its core (vtx/0010); with more than one node: a
 *                         page unmapped on core 0 is gone at once for a guest running on core 1
 *                         (vtx/0011); an event whose delivery a VM exit interrupted is injected
 *                         again (vtx/0012). docs/K1_HARDENING_REPORT.md, docs/SMP_MULTICORE_REPORT.md
 *   selfcheck_k2          VM entries that fail (VMfail: control fields the processor rejects) come
 *                         back to the VMM as a fault with error 7 and leave the kernel intact - on
 *                         core 1 while core 0 works (vtx/0016, docs/K2_REPORT.md)
 *   selfcheck_mc          (kernel with more than one node) a passive server - a thread without a
 *                         scheduling context of its own, like the sDDF timer driver of a Microkit
 *                         system - called from another core keeps running: a core it is moved to
 *                         while it runs is told to reschedule (svm/0013, docs/SMP_MULTICORE_REPORT.md)
 *   timer_overhead        two back-to-back timestamps (the cost of measuring)
 *   syscall_null          seL4_NBWait on an idle notification: one kernel entry and return
 *   vmexit_cpuid          VMEnter -> guest executes CPUID -> VM exit -> back in the VMM
 *   vmexit_vmcall         the same with VMCALL
 *   ept_map_4k            seL4_X86_Page_MapEPT alone (inside the two below)
 *   ept_lazy_page         the lazy-page cycle: EPT violation delivered to the VMM -> the VMM maps
 *                         a ready 4 KiB frame at that guest-physical address -> VMEnter -> the
 *                         guest retries the access and touches the next (unmapped) page.
 *                         One sample = VMM timestamp at fault N to VMM timestamp at fault N+1.
 *   ept_lazy_page_copy4k  the same, and the VMM first copies 4 KiB into the frame from its own
 *                         memory (a different source page each time), as a lazy snapshot
 *                         restore from RAM does
 *   ept_lazy_page_noad    ept_lazy_page with the EPT accessed/dirty flags of the guest off
 *   dirtylog_1g_*         one read-and-clear pass of the dirty log over 1 GiB of guest memory
 *                         (clean, 1 % and 100 % of the pages written since the last pass)
 *   revoke_2m_*, retype_2m_*  taking a 2 MiB chunk of guest memory back (Revoke) and issuing
 *                         it again (Retype, with the kernel's zeroing)
 *   mcs_budget_*          a spinning thread with an MCS budget/period: how long it really runs
 *                         per period (burst) against the configured budget; also for a thread
 *                         inside a guest and for a scheduling context with spare refills
 *   biglock_*             (kernel with more than one node) k threads on k cores, each with its
 *                         own VCPU, for a fixed time: CPUID exits, lazy pages, both mixed
 *
 * Output: lines "G1|{json}" (one record per benchmark: n, min/p50/p90/p99/max/mean in ns and in
 * TSC ticks), then "G1 BENCH DONE" ("G1 FATAL ..." and "G1 BENCH ABORTED" on an error). The first record says where it ran: "environment" is
 * "nested-virt" when CPUID reports a hypervisor (QEMU+KVM: NOT hardware) and "bare-metal" otherwise.
 *
 * Screen: when the boot loader passed a 32-bit linear framebuffer (GRUB under EFI with
 * gfxpayload — the test server and its rehearsal in QEMU, make hw-rehearsal-g1), the progress
 * lines also go to a text console on it (fb/fbcon.c) and at the end the result is shown as
 * pages of large characters, one after another for ever ("G1 HW DONE page k/N" on the last
 * row): the server has no usable UART and results are read from BMC screenshots. The JSON
 * records go to the UART only. Without a framebuffer (QEMU -kernel) nothing changes.
 *
 * Derived from tests/svm/vmm.c (capability/memory helpers, console output).
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sel4/arch/vmenter.h>
#ifndef G1_NO_DIRTYLOG
#include <sel4/arch/dirty_log.h>
#endif
#include "../fb/fbcon.h"
#include "../fb/uno_out.h"

#if !defined(CONFIG_VTX) || defined(CONFIG_X86_SVM) || !defined(CONFIG_KERNEL_MCS)
#error "g1 bench: needs a seL4 kernel with KernelVTX, without KernelX86SVM, with MCS"
#endif

seL4_IPCBuffer *__sel4_ipc_buffer;
char __sel4_print_error;

typedef unsigned long u64;
typedef unsigned int u32;
typedef long i64;

/* ---------- output ---------- */

#ifdef CONFIG_PRINTING
static void uart_c(char c)
{
    seL4_DebugPutChar(c);
}
#else
/* Release kernel: no debug printing, so write COM1 through an I/O port cap. On the test server
 * there is no usable COM1: the output sink has to become the EFI framebuffer (docs/X1_G1_HW.md). */
static seL4_CPtr com1;
static void uart_c(char c)
{
    if (c == '\n') {
        uart_c('\r');
    }
    while (com1 && !(seL4_X86_IOPort_In8(com1, 0x3fd).result & 0x20)) {
    }
    if (com1) {
        seL4_X86_IOPort_Out8(com1, 0x3f8, c);
    }
}
#endif

/* Where output goes: the UART above and, once screen_setup() has found a framebuffer, the screen
 * (fb/uno_out.h). Records (rec_begin .. rec_end) are UART only. */
static struct fbcon screen;
static struct uno_out out = {.uart = uart_c, .screen = 0, .mask = UNO_OUT_ALL};

static void out_c(char c)
{
    uno_out_putc(&out, c);
}
static void out_s(const char *s)
{
    while (*s) {
        out_c(*s++);
    }
}
static void out_x(u64 v)
{
    out_s("0x");
    int started = 0;
    for (int i = 60; i >= 0; i -= 4) {
        int d = (v >> i) & 0xf;
        if (d || started || i == 0) {
            out_c("0123456789abcdef"[d]);
            started = 1;
        }
    }
}
static void out_u(u64 v)
{
    char b[24];
    int n = 0;
    do {
        b[n++] = '0' + v % 10;
        v /= 10;
    } while (v);
    while (n) {
        out_c(b[--n]);
    }
}
static void out_i(i64 v)
{
    if (v < 0) {
        out_c('-');
        v = -v;
    }
    out_u((u64)v);
}

static void __attribute__((noreturn)) fatal(const char *s, u64 v)
{
    out.mask = UNO_OUT_ALL;
    if (out.screen) {
        fbcon_set_attr(out.screen, FBCON_BAD);
    }
    out_s("\nG1 FATAL ");
    out_s(s);
    out_c(' ');
    out_x(v);
    out_s("\nG1 BENCH ABORTED\n");
    for (;;) {
        seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    }
}

/* gcc may emit calls to these */
void *memset(void *d, int c, u64 n)
{
    unsigned char *p = d;
    while (n--) {
        *p++ = c;
    }
    return d;
}
void *memcpy(void *d, const void *s, u64 n)
{
    unsigned char *p = d;
    const unsigned char *q = s;
    while (n--) {
        *p++ = *q++;
    }
    return d;
}

static inline void copy4k(void *dst, const void *src)
{
    u64 n = 512;
    __asm__ volatile("rep movsq" : "+D"(dst), "+S"(src), "+c"(n) : : "memory");
}

/* ---------- time ---------- */

static inline u64 rdtsc_fast(void)
{
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}
/* lfence: the timestamp is taken after everything before it has retired */
static inline u64 rdtsc(void)
{
    u32 lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}
static inline void cpuid(u32 leaf, u32 sub, u32 *a, u32 *b, u32 *c, u32 *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(sub));
}

static u64 tsc_mhz;

static u64 ticks_to_ns(u64 t)
{
    return t * 1000 / tsc_mhz;
}

/* Progress lines ("G1 # ..."), not records: they show where a run stopped. */
static void stage(const char *what)
{
    out_s("G1 # ");
    out_s(what);
    out_c('\n');
}

/* ---------- capabilities and memory ---------- */

static seL4_BootInfo *bi;
static seL4_CPtr slot_next, slot_end;
static seL4_Word ut_hint;

/* n objects of one type in n consecutive slots; returns the first slot */
static seL4_CPtr alloc_objs(seL4_Word type, seL4_Word size_bits, u64 n)
{
    seL4_CPtr first = slot_next;
    if (slot_next + n > slot_end) {
        fatal("out of cnode slots", slot_next);
    }
    slot_next += n;
    u64 done = 0;
    seL4_Word nut = bi->untyped.end - bi->untyped.start;
    while (done < n) {
        u64 chunk = n - done > 64 ? 64 : n - done;
        int ok = 0;
        for (seL4_Word k = 0; k < nut && !ok; k++) {
            seL4_Word i = (ut_hint + k) % nut;
            if (bi->untypedList[i].isDevice) {
                continue;
            }
            if (seL4_Untyped_Retype(bi->untyped.start + i, type, size_bits, seL4_CapInitThreadCNode, 0, 0,
                                    first + done, chunk) == seL4_NoError) {
                ut_hint = i;
                ok = 1;
            }
        }
        if (!ok) {
            fatal("out of untyped for type", type);
        }
        done += chunk;
    }
    return first;
}

static seL4_CPtr alloc_obj(seL4_Word type, seL4_Word size_bits)
{
    return alloc_objs(type, size_bits, 1);
}

static seL4_CPtr alloc_slot(void)
{
    if (slot_next >= slot_end) {
        fatal("out of cnode slots", slot_next);
    }
    return slot_next++;
}

static void copy_cap_to(seL4_CPtr dst, seL4_CPtr src)
{
    if (seL4_CNode_Copy(seL4_CapInitThreadCNode, dst, seL4_WordBits, seL4_CapInitThreadCNode, src, seL4_WordBits,
                        seL4_AllRights)) {
        fatal("cnode copy", src);
    }
}

#define VMM_WINDOW 0x40000000ul
static u64 vmm_next_va = VMM_WINDOW;

/* Map a frame into the VMM's own address space (creating paging structures on demand). */
static void *vmm_map_attr(seL4_CPtr frame, seL4_X86_VMAttributes attr)
{
    u64 va = vmm_next_va;
    vmm_next_va += 4096;
    for (int tries = 0; tries < 4; tries++) {
        int err = seL4_X86_Page_Map(frame, seL4_CapInitThreadVSpace, va, seL4_ReadWrite, attr);
        if (err == seL4_NoError) {
            return (void *)va;
        }
        if (err != seL4_FailedLookup) {
            fatal("vmm page map", err);
        }
        seL4_CPtr pt = alloc_obj(seL4_X86_PageTableObject, 0);
        err = seL4_X86_PageTable_Map(pt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
        if (err == seL4_FailedLookup) {
            seL4_CPtr pd = alloc_obj(seL4_X86_PageDirectoryObject, 0);
            err = seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
            if (err == seL4_FailedLookup) {
                seL4_CPtr pdpt = alloc_obj(seL4_X86_PDPTObject, 0);
                if (seL4_X86_PDPT_Map(pdpt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes)) {
                    fatal("vmm pdpt map", va);
                }
                err = seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
            }
            if (err) {
                fatal("vmm pd map", err);
            }
            err = seL4_X86_PageTable_Map(pt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
        }
        if (err) {
            fatal("vmm pt map", err);
        }
    }
    fatal("vmm map retries", va);
}

static void *vmm_map(seL4_CPtr frame)
{
    return vmm_map_attr(frame, seL4_X86_Default_VMAttributes);
}

/* Map device memory [paddr, paddr + size) into the root task: find the device untyped that
 * covers it, halve it down to the smallest aligned power-of-two block that holds the range (a
 * device untyped only retypes front to back), make 4 KiB frames of that block and map them.
 * Returns the address of paddr, or 0 and *why. */
static char *dev_map(u64 paddr, u64 size, u64 max_bits, seL4_X86_VMAttributes attr, const char **why)
{
    u64 bits = 12;
    while ((paddr >> bits) != ((paddr + size - 1) >> bits)) {
        bits++;
    }
    if (bits > max_bits) {
        *why = "it does not fit an aligned block of the allowed size";
        return 0;
    }
    seL4_CPtr cap = 0;
    u64 cur = 0, cur_bits = 0;
    for (seL4_Word i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
        seL4_UntypedDesc *d = &bi->untypedList[i];
        if (d->isDevice && d->sizeBits >= bits && d->paddr <= paddr
            && paddr + size <= d->paddr + (1ul << d->sizeBits)) {
            cap = bi->untyped.start + i;
            cur = d->paddr;
            cur_bits = d->sizeBits;
            break;
        }
    }
    if (!cap) {
        *why = "no device untyped covers it";
        return 0;
    }
    while (cur_bits > bits) {
        if (slot_next + 2 > slot_end) {
            *why = "out of cnode slots";
            return 0;
        }
        seL4_CPtr kids = slot_next;
        slot_next += 2;
        if (seL4_Untyped_Retype(cap, seL4_UntypedObject, cur_bits - 1, seL4_CapInitThreadCNode, 0, 0, kids, 2)) {
            *why = "cannot split its device untyped";
            return 0;
        }
        cur_bits--;
        if (paddr >= cur + (1ul << cur_bits)) {
            cap = kids + 1;
            cur += 1ul << cur_bits;
        } else {
            cap = kids;
        }
    }
    u64 n = 1ul << (bits - 12);
    if (slot_next + n > slot_end) {
        *why = "out of cnode slots";
        return 0;
    }
    seL4_CPtr frames = slot_next;
    slot_next += n;
    for (u64 done = 0; done < n; done += 64) {
        u64 chunk = n - done > 64 ? 64 : n - done;
        if (seL4_Untyped_Retype(cap, seL4_X86_4K, 0, seL4_CapInitThreadCNode, 0, 0, frames + done, chunk)) {
            *why = "cannot make frames of it";
            return 0;
        }
    }
    char *va = 0;
    for (u64 i = 0; i < n; i++) {
        char *v = vmm_map_attr(frames + i, attr);
        if (!i) {
            va = v;
        }
    }
    return va + (paddr - cur);
}

/* ---------- a VM: VCPU + EPT + guest memory ---------- */

#define GPA_CODE   0x1000ul
#define GPA_DATA   0x2000ul
#define GPA_PML4   0x4000ul
#define GPA_PDPT   0x5000ul
#define GPA_PD     0x6000ul
#define GPA_PD2    0x7000ul /* guest page directory of 1..2 GiB */
#define GPA_LAZY_A 0x10000000ul /* ept_lazy_page */
#define GPA_LAZY_B 0x14000000ul /* ept_lazy_page_copy4k */
#define GPA_LAZY_C 0x1c000000ul /* ept_lazy_page_noad */

/* VMCS field encodings (Intel SDM vol. 3, appendix B) */
#define VMX_GUEST_ES_SELECTOR 0x0800
#define VMX_GUEST_CS_SELECTOR 0x0802
#define VMX_GUEST_SS_SELECTOR 0x0804
#define VMX_GUEST_DS_SELECTOR 0x0806
#define VMX_GUEST_FS_SELECTOR 0x0808
#define VMX_GUEST_GS_SELECTOR 0x080a
#define VMX_GUEST_PAT 0x2804
#define VMX_GUEST_EFER 0x2806
#define VMX_CONTROL_PIN_EXECUTION_CONTROLS 0x4000
#define VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS 0x4002
#define VMX_CONTROL_EXIT_CONTROLS 0x400c
#define VMX_CONTROL_ENTRY_CONTROLS 0x4012
#define VMX_CONTROL_ENTRY_INTERRUPTION_INFO 0x4016
#define VMX_CONTROL_SECONDARY_PROCESSOR_CONTROLS 0x401e
#define VMX_GUEST_ES_LIMIT 0x4800
#define VMX_GUEST_CS_LIMIT 0x4802
#define VMX_GUEST_SS_LIMIT 0x4804
#define VMX_GUEST_DS_LIMIT 0x4806
#define VMX_GUEST_FS_LIMIT 0x4808
#define VMX_GUEST_GS_LIMIT 0x480a
#define VMX_GUEST_GDTR_LIMIT 0x4810
#define VMX_GUEST_IDTR_LIMIT 0x4812
#define VMX_GUEST_ES_ACCESS_RIGHTS 0x4814
#define VMX_GUEST_CS_ACCESS_RIGHTS 0x4816
#define VMX_GUEST_SS_ACCESS_RIGHTS 0x4818
#define VMX_GUEST_DS_ACCESS_RIGHTS 0x481a
#define VMX_GUEST_FS_ACCESS_RIGHTS 0x481c
#define VMX_GUEST_GS_ACCESS_RIGHTS 0x481e
#define VMX_GUEST_LDTR_ACCESS_RIGHTS 0x4820
#define VMX_GUEST_TR_ACCESS_RIGHTS 0x4822
#define VMX_CONTROL_CR0_MASK 0x6000
#define VMX_CONTROL_CR4_MASK 0x6002
#define VMX_CONTROL_CR0_READ_SHADOW 0x6004
#define VMX_GUEST_CR0 0x6800
#define VMX_GUEST_CR3 0x6802
#define VMX_GUEST_CR4 0x6804
#define VMX_GUEST_ES_BASE 0x6806
#define VMX_GUEST_CS_BASE 0x6808
#define VMX_GUEST_SS_BASE 0x680a
#define VMX_GUEST_DS_BASE 0x680c
#define VMX_GUEST_FS_BASE 0x680e
#define VMX_GUEST_GS_BASE 0x6810
#define VMX_GUEST_GDTR_BASE 0x6816
#define VMX_GUEST_IDTR_BASE 0x6818
#define VMX_GUEST_RSP 0x681c
#define VMX_GUEST_RFLAGS 0x6820

/* The same controls as libvmm (vcpu_set_up_long_mode): secondary controls on, CR8 exiting;
 * the kernel adds the bits it requires (EPT, external-interrupt exiting, ...). */
#define PPC_DEFAULT ((1ul << 31) | (1ul << 19) | (1ul << 20))
#define SPC_DEFAULT (1ul << 5) /* VPID */

#define EXIT_REASON_CPUID 10
#define EXIT_REASON_VMCALL 18
#define EXIT_REASON_CR_ACCESS 28
#define EXIT_REASON_EPT_VIOLATION 48

struct vm {
    seL4_CPtr vcpu, ept, ept_pdpt, ept_pd, ept_pt0;
    char *code;
};

static void vmcs_w(seL4_CPtr vcpu, u64 field, u64 value)
{
    seL4_X86_VCPU_WriteVMCS_t r = seL4_X86_VCPU_WriteVMCS(vcpu, field, value);
    if (r.error) {
        fatal("WriteVMCS", field);
    }
}

static void *guest_page(struct vm *vm, u64 gpa)
{
    seL4_CPtr f = alloc_obj(seL4_X86_4K, 0);
    seL4_CPtr view = alloc_slot();
    copy_cap_to(view, f);
    int err = seL4_X86_Page_MapEPT(f, vm->ept, gpa, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes);
    if (err) {
        fatal("ept map guest page", err);
    }
    return vmm_map(view);
}

extern const char g1_guest_start[], g1_guest_end[], g1_guest_cpuid[], g1_guest_vmcall[], g1_guest_touch[];
extern const char g1_guest_fpu[], g1_guest_spin[], g1_guest_touch_wrap[], g1_guest_writes[], g1_guest_reads[];
extern const char g1_guest_cr0_set[], g1_guest_cr0_clr[];
extern const char g1_guest_wbinvd[], g1_guest_cr2[], g1_guest_readloop[];
extern const char g1_guest_evwait[], g1_guest_evh[];
extern const char g1_guest_until[];
#define GUEST_RIP(label) (GPA_CODE + (u64)((label) - g1_guest_start))

/* 64-bit flat guest state (what libvmm's vcpu_set_up_long_mode writes); RIP comes with VMEnter */
static void vm_state(seL4_CPtr v)
{
    vmcs_w(v, VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, PPC_DEFAULT);
    vmcs_w(v, VMX_CONTROL_SECONDARY_PROCESSOR_CONTROLS, SPC_DEFAULT);
    vmcs_w(v, VMX_GUEST_CR0, 0x80000011ul); /* PG | ET | PE (the kernel adds NE) */
    vmcs_w(v, VMX_GUEST_CR3, GPA_PML4);
    vmcs_w(v, VMX_GUEST_CR4, 0x220ul);       /* OSFXSR | PAE (the kernel adds VMXE) */
    vmcs_w(v, VMX_CONTROL_CR4_MASK, 1ul << 13);
    vmcs_w(v, VMX_CONTROL_CR0_MASK, (1ul << 5) | (1ul << 31));
    vmcs_w(v, VMX_CONTROL_ENTRY_CONTROLS, (1ul << 9) | (1ul << 14) | (1ul << 15)); /* IA-32e, load PAT, load EFER */
    vmcs_w(v, VMX_CONTROL_EXIT_CONTROLS, (1ul << 18) | (1ul << 20));               /* save PAT, save EFER */
    vmcs_w(v, VMX_GUEST_EFER, 0x500ul); /* LMA | LME */
    vmcs_w(v, VMX_GUEST_RFLAGS, 2);
    vmcs_w(v, VMX_GUEST_GDTR_BASE, 0);
    vmcs_w(v, VMX_GUEST_GDTR_LIMIT, 0);
    vmcs_w(v, VMX_GUEST_IDTR_BASE, 0);
    vmcs_w(v, VMX_GUEST_IDTR_LIMIT, 0);
    vmcs_w(v, VMX_GUEST_PAT, 0x0007040600070406ul);
    vmcs_w(v, VMX_GUEST_CS_BASE, 0);
    vmcs_w(v, VMX_GUEST_DS_BASE, 0);
    vmcs_w(v, VMX_GUEST_ES_BASE, 0);
    vmcs_w(v, VMX_GUEST_SS_BASE, 0);
    vmcs_w(v, VMX_GUEST_FS_BASE, 0);
    vmcs_w(v, VMX_GUEST_GS_BASE, 0);
    vmcs_w(v, VMX_GUEST_CS_SELECTOR, 8);
    vmcs_w(v, VMX_GUEST_DS_SELECTOR, 16);
    vmcs_w(v, VMX_GUEST_ES_SELECTOR, 16);
    vmcs_w(v, VMX_GUEST_SS_SELECTOR, 16);
    vmcs_w(v, VMX_GUEST_FS_SELECTOR, 0);
    vmcs_w(v, VMX_GUEST_GS_SELECTOR, 0);
    vmcs_w(v, VMX_GUEST_CS_LIMIT, 0xfffff);
    vmcs_w(v, VMX_GUEST_DS_LIMIT, 0xfffff);
    vmcs_w(v, VMX_GUEST_ES_LIMIT, 0xfffff);
    vmcs_w(v, VMX_GUEST_SS_LIMIT, 0xfffff);
    vmcs_w(v, VMX_GUEST_FS_LIMIT, 0xfffff);
    vmcs_w(v, VMX_GUEST_GS_LIMIT, 0xfffff);
    vmcs_w(v, VMX_GUEST_CS_ACCESS_RIGHTS, 0xa09b); /* present ring-0 64-bit code */
    vmcs_w(v, VMX_GUEST_DS_ACCESS_RIGHTS, 0xc093); /* present ring-0 data */
    vmcs_w(v, VMX_GUEST_ES_ACCESS_RIGHTS, 0xc093);
    vmcs_w(v, VMX_GUEST_SS_ACCESS_RIGHTS, 0xc093);
    vmcs_w(v, VMX_GUEST_FS_ACCESS_RIGHTS, 1ul << 16); /* unusable */
    vmcs_w(v, VMX_GUEST_GS_ACCESS_RIGHTS, 1ul << 16);
    vmcs_w(v, VMX_GUEST_LDTR_ACCESS_RIGHTS, 1ul << 16);
    vmcs_w(v, VMX_GUEST_TR_ACCESS_RIGHTS, 0x8b); /* busy TSS */
    vmcs_w(v, VMX_GUEST_RSP, GPA_DATA + 0x1000);
    vmcs_w(v, VMX_CONTROL_ENTRY_INTERRUPTION_INFO, 0);
}

/* The VCPU is bound to `tcb` first: the kernel loads a VCPU's VMCS in the context of its thread. */
static void vm_create(struct vm *vm, seL4_CPtr tcb)
{
    vm->vcpu = alloc_obj(seL4_X86_VCPUObject, 0);
    vm->ept = alloc_obj(seL4_X86_EPTPML4Object, 0);
    if (seL4_X86_ASIDPool_Assign(seL4_CapInitThreadASIDPool, vm->ept)) {
        fatal("asid assign", 0);
    }
    vm->ept_pdpt = alloc_obj(seL4_X86_EPTPDPTObject, 0);
    vm->ept_pd = alloc_obj(seL4_X86_EPTPDObject, 0);
    vm->ept_pt0 = alloc_obj(seL4_X86_EPTPTObject, 0);
    if (seL4_X86_EPTPDPT_Map(vm->ept_pdpt, vm->ept, 0, seL4_X86_EPT_Default_VMAttributes) ||
        seL4_X86_EPTPD_Map(vm->ept_pd, vm->ept, 0, seL4_X86_EPT_Default_VMAttributes) ||
        seL4_X86_EPTPT_Map(vm->ept_pt0, vm->ept, 0, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("ept skeleton", 0);
    }
    stage("  ept skeleton mapped");
    vm->code = guest_page(vm, GPA_CODE);
    (void)guest_page(vm, GPA_DATA);
    u64 *pml4 = guest_page(vm, GPA_PML4);
    u64 *pdpt = guest_page(vm, GPA_PDPT);
    u64 *pd = guest_page(vm, GPA_PD);
    u64 *pd2 = guest_page(vm, GPA_PD2);
    memcpy(vm->code, g1_guest_start, g1_guest_end - g1_guest_start);
    pml4[0] = GPA_PDPT | 7;
    pdpt[0] = GPA_PD | 7;
    pdpt[1] = GPA_PD2 | 7;
    for (u64 i = 0; i < 512; i++) {
        pd[i] = (i << 21) | 0x87; /* 2 MiB, identity */
        pd2[i] = ((512 + i) << 21) | 0x87;
    }
    stage("  guest pages mapped");
    if (seL4_X86_VCPU_SetTCB(vm->vcpu, tcb) || seL4_TCB_SetEPTRoot(tcb, vm->ept)) {
        fatal("bind vcpu", 0);
    }
    stage("  vcpu bound");
    vm_state(vm->vcpu);
    stage("  vmcs written");
}

/* VMEnter without libsel4's global IPC buffer pointer (message registers 0-3 travel in CPU
 * registers), so that several threads of this one address space can use it. The calling thread
 * still needs an IPC buffer configured in its TCB (the kernel refuses the arguments otherwise).
 * Returns SEL4_VMENTER_RESULT_*; *rip is the guest RIP in and out, *reason the VM exit reason. */
static inline u64 vm_enter(u64 *rip, u64 *reason)
{
    seL4_Word fault, badge, mr0 = *rip, mr1 = PPC_DEFAULT, mr2 = 0, mr3 = 0;
    x64_sys_send_recv(seL4_SysVMEnter, 0, &badge, 0, &fault, &mr0, &mr1, &mr2, &mr3, 0);
    *rip = mr0;
    *reason = mr3;
    return fault;
}

static void __attribute__((noreturn)) bad_exit(const char *what, u64 result, u64 reason, u64 rip)
{
    out.mask = UNO_OUT_ALL;
    if (out.screen) {
        fbcon_set_attr(out.screen, FBCON_BAD);
    }
    out_s("\nG1 unexpected exit in ");
    out_s(what);
    out_s(": result ");
    out_u(result);
    out_s(" reason ");
    out_u(reason);
    out_s(" qualification ");
    out_x(seL4_GetMR(SEL4_VMENTER_FAULT_QUALIFICATION_MR));
    out_s(" gpa ");
    out_x(seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR));
    out_s(" rip ");
    out_x(rip);
    fatal(what, reason);
}

static void set_rbx(struct vm *vm, u64 rbx);

/* ---------- statistics and records ---------- */

static void sort_u64(u64 *a, u64 n)
{
    /* heapsort */
    for (u64 start = n / 2; start-- > 0;) {
        u64 root = start;
        for (;;) {
            u64 child = 2 * root + 1;
            if (child >= n) {
                break;
            }
            if (child + 1 < n && a[child] < a[child + 1]) {
                child++;
            }
            if (a[root] >= a[child]) {
                break;
            }
            u64 t = a[root];
            a[root] = a[child];
            a[child] = t;
            root = child;
        }
    }
    for (u64 end = n; end-- > 1;) {
        u64 t = a[0];
        a[0] = a[end];
        a[end] = t;
        u64 root = 0;
        for (;;) {
            u64 child = 2 * root + 1;
            if (child >= end) {
                break;
            }
            if (child + 1 < end && a[child] < a[child + 1]) {
                child++;
            }
            if (a[root] >= a[child]) {
                break;
            }
            t = a[root];
            a[root] = a[child];
            a[child] = t;
            root = child;
        }
    }
}

/* What the screen summary shows at the end (the records themselves go to the UART). */
#define MAX_RES 24
#define MAX_CORES 16
static struct res {
    const char *name;
    u64 n, p50, p90, p99;
} res[MAX_RES];
static u64 n_res;
static const char *rec_name;
static int rec_table = 1; /* rec_stats() also adds the row to the table on the screen */
static int res_selfcheck = -1, res_fsgs_ok, res_fpu_ok;

static void kv_u(const char *k, u64 v)
{
    out_s(",\"");
    out_s(k);
    out_s("\":");
    out_u(v);
}

static void rec_begin(const char *name)
{
    out.mask = UNO_OUT_UART;
    rec_name = name;
    out_s("G1|{\"bench\":\"");
    out_s(name);
    out_c('"');
}

static void rec_end(void)
{
    out_s("}\n");
    out.mask = UNO_OUT_ALL;
}

/* Sorts s in place. Percentile P = element at index (n-1)*P/100 of the sorted samples. */
static void rec_stats(u64 *s, u64 n)
{
    sort_u64(s, n);
    u64 sum = 0;
    for (u64 i = 0; i < n; i++) {
        sum += s[i];
    }
    u64 q[5] = {s[0], s[(n - 1) * 50 / 100], s[(n - 1) * 90 / 100], s[(n - 1) * 99 / 100], s[n - 1]};
    if (rec_table && n_res < MAX_RES) {
        res[n_res++] = (struct res) {rec_name, n, ticks_to_ns(q[1]), ticks_to_ns(q[2]), ticks_to_ns(q[3])};
    }
    static const char *names[5] = {"min", "p50", "p90", "p99", "max"};
    kv_u("n", n);
    out_s(",\"unit\":\"ns\"");
    for (int i = 0; i < 5; i++) {
        kv_u(names[i], ticks_to_ns(q[i]));
    }
    kv_u("mean", ticks_to_ns(sum / n));
    out_s(",\"ticks\":{\"min\":");
    out_u(q[0]);
    for (int i = 1; i < 5; i++) {
        kv_u(names[i], q[i]);
    }
    kv_u("mean", sum / n);
    out_c('}');
}

static void report(const char *name, u64 *s, u64 n)
{
    rec_begin(name);
    rec_stats(s, n);
    rec_end();
}

/* ---------- the second clock: the HPET main counter, read without an interrupt ---------- */

/* Everything here is timed with the TSC, and ticks become nanoseconds with the frequency the
 * kernel measured against the PIT at boot and rounded to whole MHz (bootinfo). The kernel's MCS
 * budgets use a second such measurement. The HPET is an independent clock with a known period:
 * measuring the TSC against it shows how far the kernel's frequency is off. Under a hypervisor
 * an HPET read is an exit to the emulator (tens of microseconds), on hardware about a
 * microsecond: every read is bracketed by two TSC reads, the narrowest of several is used and
 * the widths are reported as the uncertainty. */
#define HPET_PADDR 0xfed00000ul
#define HPET_PERIOD 0x004 /* upper half of the capabilities register: femtoseconds per tick */
#define HPET_CONFIG 0x010
#define HPET_COUNTER 0x0f0
#define HPET_WINDOW_MS 300ul
static volatile u32 *hpet_regs;
static u64 hpet_period_fs, tsc_khz_hpet, hpet_unc_ppm, hpet_read_ns;
static const char *hpet_why = "not looked for";

static inline u32 hpet_r(u64 off)
{
    return *(volatile u32 *)((char *)hpet_regs + off);
}

/* counter value and the TSC at (the middle of) the read; returns the width of the bracket */
static u64 hpet_stamp(u32 *counter, u64 *tsc)
{
    u64 best = ~0ul;
    for (int i = 0; i < 8; i++) {
        u64 t0 = rdtsc();
        u32 c = hpet_r(HPET_COUNTER);
        u64 t1 = rdtsc();
        if (t1 - t0 < best) {
            best = t1 - t0;
            *counter = c;
            *tsc = t0 + (t1 - t0) / 2;
        }
    }
    return best;
}

static void clock_check(void)
{
    hpet_regs = (volatile u32 *)dev_map(HPET_PADDR, 4096, 12, seL4_X86_Default_VMAttributes, &hpet_why);
    if (hpet_regs) {
        u32 period = hpet_r(HPET_PERIOD);
        /* the specification allows at most 100 ns per tick; 0 or all ones: nothing is there */
        if (period == 0 || period > 100000000u) {
            hpet_why = "no HPET answers at 0xfed00000";
        } else {
            u32 conf = hpet_r(HPET_CONFIG);
            if (!(conf & 1)) {
                /* start the main counter; interrupt routing stays as it is */
                *(volatile u32 *)((char *)hpet_regs + HPET_CONFIG) = conf | 1;
            }
            u32 c0 = hpet_r(HPET_COUNTER);
            hpet_why = "the HPET main counter does not count";
            for (int i = 0; i < 100000; i++) {
                if (hpet_r(HPET_COUNTER) != c0) {
                    hpet_period_fs = period;
                    hpet_why = 0;
                    break;
                }
            }
        }
    }
    u64 khz[3] = {0, 0, 0}, unc = 0, width = 0;
    if (!hpet_why) {
        /* 32-bit counter arithmetic: the low half wraps after 43 s at the 100 MHz of QEMU's
         * model and after 5 minutes at 14.3 MHz, far longer than a window */
        u32 want = (u32)(HPET_WINDOW_MS * 1000000000000ul / hpet_period_fs);
        for (int i = 0; i < 3; i++) {
            u32 c0, c1;
            u64 t0, t1;
            u64 w0 = hpet_stamp(&c0, &t0), w1;
            do {
                w1 = hpet_stamp(&c1, &t1);
            } while ((u32)(c1 - c0) < want);
            u64 ns = (u64)(u32)(c1 - c0) * hpet_period_fs / 1000000;
            khz[i] = (t1 - t0) * 1000000 / ns;
            /* each stamp is uncertain by half the width of its bracket */
            u64 u = (w0 + w1) / 2 * 1000000 / (t1 - t0);
            if (u > unc) {
                unc = u;
            }
            if (w0 > width) {
                width = w0;
            }
        }
        for (int i = 1; i < 3; i++) {
            for (int j = i; j > 0 && khz[j - 1] > khz[j]; j--) {
                u64 t = khz[j];
                khz[j] = khz[j - 1];
                khz[j - 1] = t;
            }
        }
        tsc_khz_hpet = khz[1];
        hpet_unc_ppm = unc + (khz[2] - khz[0]) * 1000000 / khz[1];
        hpet_read_ns = ticks_to_ns(width);
    }
    rec_begin("clock");
    out_s(",\"hpet\":");
    out_s(hpet_why ? "false" : "true");
    if (hpet_why) {
        out_s(",\"why\":\"");
        out_s(hpet_why);
        out_c('"');
    } else {
        kv_u("hpet_period_fs", hpet_period_fs);
        kv_u("window_ms", HPET_WINDOW_MS);
        kv_u("tsc_khz_by_hpet", tsc_khz_hpet);
        out_s(",\"tsc_khz_windows\":[");
        out_u(khz[0]);
        out_c(',');
        out_u(khz[1]);
        out_c(',');
        out_u(khz[2]);
        out_c(']');
        kv_u("uncertainty_ppm", hpet_unc_ppm);
        kv_u("hpet_read_ns", hpet_read_ns);
        out_s(",\"bootinfo_vs_hpet_ppm\":");
        out_i(((i64)(tsc_mhz * 1000) - (i64)tsc_khz_hpet) * 1000000 / (i64)tsc_khz_hpet);
    }
    kv_u("tsc_mhz_bootinfo", tsc_mhz);
    rec_end();
}

/* TSC ticks as nanoseconds by the HPET-measured frequency (by the bootinfo one without an HPET) */
static u64 ticks_to_real_ns(u64 t)
{
    return tsc_khz_hpet ? t * 1000000 / tsc_khz_hpet : ticks_to_ns(t);
}

/* ---------- the benchmarks ---------- */

#ifndef G1_MCS_N
#define G1_MCS_N 100 /* periods of the 10 ms budget runs (at most BR_MAX - 2) */
#endif
#define N_EXIT 20000
#define WARM_EXIT 1000
#define N_LAZY 8192
#define WARM_LAZY 64

static u64 samples[N_EXIT];
static u64 samples2[N_EXIT];
static struct vm M; /* the VM of the root task's own thread */

static void bench_timer(void)
{
    for (u64 i = 0; i < N_EXIT; i++) {
        u64 t0 = rdtsc();
        u64 t1 = rdtsc();
        samples[i] = t1 - t0;
    }
    report("timer_overhead", samples, N_EXIT);
}

static void bench_syscall(void)
{
    seL4_CPtr ntfn = alloc_obj(seL4_NotificationObject, 0);
    for (u64 i = 0; i < WARM_EXIT + N_EXIT; i++) {
        u64 t0 = rdtsc();
        seL4_NBWait(ntfn, 0);
        u64 t1 = rdtsc();
        if (i >= WARM_EXIT) {
            samples[i - WARM_EXIT] = t1 - t0;
        }
    }
    report("syscall_null", samples, N_EXIT);
}

static void bench_exit(const char *name, const char *label, u64 want_reason)
{
    u64 rip = GUEST_RIP(label), reason;
    for (u64 i = 0; i < WARM_EXIT + N_EXIT; i++) {
        u64 t0 = rdtsc();
        u64 r = vm_enter(&rip, &reason);
        u64 t1 = rdtsc();
        if (r != SEL4_VMENTER_RESULT_FAULT || reason != want_reason) {
            bad_exit(name, r, reason, rip);
        }
        rip += seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
        if (i >= WARM_EXIT) {
            samples[i - WARM_EXIT] = t1 - t0;
        }
    }
    report(name, samples, N_EXIT);
}

/* The source of ept_lazy_page_copy4k: N_LAZY different pages of the VMM's own memory. */
static char snap_src[N_LAZY * 4096ul] __attribute__((aligned(4096)));
static char *lazy_view[N_LAZY];

static void set_rbx(struct vm *vm, u64 rbx)
{
    seL4_VCPUContext c = {0};
    c.ebx = rbx;
    if (seL4_X86_VCPU_WriteRegisters(vm->vcpu, &c)) {
        fatal("WriteRegisters", 0);
    }
}

static void bench_lazy(const char *name, const char *map_name, u64 base, int copy)
{
    /* EPT page tables for the region are there in advance, as a VMM would have them. */
    for (u64 i = 0; i < N_LAZY + 512; i += 512) {
        seL4_CPtr pt = alloc_obj(seL4_X86_EPTPTObject, 0);
        if (seL4_X86_EPTPT_Map(pt, M.ept, base + i * 4096, seL4_X86_EPT_Default_VMAttributes)) {
            fatal("ept pt", base + i * 4096);
        }
    }
    seL4_CPtr frames = alloc_objs(seL4_X86_4K, 0, N_LAZY);
    if (copy) {
        /* the VMM sees every frame too (it fills it before giving it to the guest) */
        seL4_CPtr views = slot_next;
        if (slot_next + N_LAZY > slot_end) {
            fatal("out of cnode slots", slot_next);
        }
        slot_next += N_LAZY;
        for (u64 i = 0; i < N_LAZY; i++) {
            copy_cap_to(views + i, frames + i);
            lazy_view[i] = vmm_map(views + i);
            snap_src[i * 4096] = (char)i; /* touch: the source pages exist */
        }
    }
    set_rbx(&M, base);
    u64 rip = GUEST_RIP(g1_guest_touch), reason;
    u64 r = vm_enter(&rip, &reason);
    u64 t_prev = rdtsc();
    for (u64 i = 0; i < N_LAZY; i++) {
        u64 gpa = seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR);
        if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_EPT_VIOLATION || gpa != base + i * 4096) {
            bad_exit(name, r, reason, rip);
        }
        u64 tm0 = rdtsc();
        if (copy) {
            copy4k(lazy_view[i], snap_src + i * 4096);
        }
        int err = seL4_X86_Page_MapEPT(frames + i, M.ept, gpa, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes);
        u64 tm1 = rdtsc();
        if (err) {
            fatal("lazy MapEPT", err);
        }
        r = vm_enter(&rip, &reason); /* same RIP: the guest retries, then faults on the next page */
        u64 t = rdtsc();
        samples[i] = t - t_prev;
        samples2[i] = tm1 - tm0;
        t_prev = t;
    }
    report(name, samples + WARM_LAZY, N_LAZY - WARM_LAZY);
    report(map_name, samples2 + WARM_LAZY, N_LAZY - WARM_LAZY);
}

/* ---------- self-check: the VMM thread's FS and GS bases survive a VM exit ---------- */

/* The kernel swaps the host's FS/GS bases for the guest's around every VM entry (64-bit guests).
 * seL4 16.0.0 saved the host values to the wrong place and restored zeros (fixed by
 * kernel-patches/vtx/0001): an SMP kernel died on the first exit, a unicore kernel silently
 * cleared the caller's FS/GS bases (thread-local storage). */
static void selfcheck_fsgs(void)
{
    const u64 fs = 0x5a5a5000ul, gs = 0x6b6b6000ul;
    u64 fs_after, gs_after;
    u64 rip = GUEST_RIP(g1_guest_cpuid), reason;
    __asm__ volatile("wrfsbase %0" : : "r"(fs));
    __asm__ volatile("wrgsbase %0" : : "r"(gs));
    u64 r = vm_enter(&rip, &reason);
    __asm__ volatile("rdfsbase %0" : "=r"(fs_after));
    __asm__ volatile("rdgsbase %0" : "=r"(gs_after));
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit("selfcheck", r, reason, rip);
    }
    /* Still with non-zero FS/GS bases: the guest now uses the FPU for the first time, so the
     * kernel loads the guest's FPU image, the one the unpatched kernel wrote the bases into. */
    stage("  guest FPU with non-zero host FS/GS bases");
    const u64 pattern = 0x1122334455667788ul;
    set_rbx(&M, pattern);
    rip = GUEST_RIP(g1_guest_fpu);
    r = vm_enter(&rip, &reason);
    u64 rsi = seL4_GetMR(SEL4_VMENTER_FAULT_ESI);
    u64 zero = 0;
    __asm__ volatile("wrfsbase %0" : : "r"(zero));
    __asm__ volatile("wrgsbase %0" : : "r"(zero));
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit("selfcheck fpu", r, reason, rip);
    }
    res_selfcheck = 1;
    res_fsgs_ok = fs_after == fs && gs_after == gs;
    res_fpu_ok = rsi == pattern;
    rec_begin("selfcheck");
    out_s(",\"fs_gs_base_preserved\":");
    out_s(fs_after == fs && gs_after == gs ? "true" : "false");
    out_s(",\"fs_base_after\":\"");
    out_x(fs_after);
    out_s("\",\"gs_base_after\":\"");
    out_x(gs_after);
    out_s("\",\"guest_fpu_ok\":");
    out_s(rsi == pattern ? "true" : "false");
    rec_end();
}

/* ---------- self-check: a frame unmapped from the EPT is gone for the guest ---------- */

/* seL4 16.0.0 cleared the EPT entry on Page_Unmap (and when the frame capability is deleted)
 * without flushing the guest's cached translations: the guest kept access to the frame (fixed
 * by kernel-patches/svm/0008, formerly vtx/0003). The guest reads a page, the VMM takes it away, the guest reads
 * again: the second read must be an EPT violation at that page. */
#define GPA_UNMAP 0x100000ul
static int res_unmap_ok = -1, res_delete_ok = -1;

static int unmap_probe(seL4_CPtr frame, int delete)
{
    if (seL4_X86_Page_MapEPT(frame, M.ept, GPA_UNMAP, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("selfcheck unmap: MapEPT", 0);
    }
    set_rbx(&M, GPA_UNMAP);
    u64 rip = GUEST_RIP(g1_guest_touch), reason;
    u64 r = vm_enter(&rip, &reason);
    /* the page was read; the next one is not there */
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_EPT_VIOLATION ||
        seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR) != GPA_UNMAP + 0x1000) {
        bad_exit("selfcheck unmap", r, reason, rip);
    }
    if (delete ? seL4_CNode_Delete(seL4_CapInitThreadCNode, frame, seL4_WordBits) : seL4_X86_Page_Unmap(frame)) {
        fatal("selfcheck unmap: unmap/delete", delete);
    }
    set_rbx(&M, GPA_UNMAP);
    r = vm_enter(&rip, &reason);
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_EPT_VIOLATION) {
        bad_exit("selfcheck unmap (2)", r, reason, rip);
    }
    /* a violation at the next page instead: the read of the unmapped page went through */
    return seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR) == GPA_UNMAP;
}

static void selfcheck_unmap(void)
{
    seL4_CPtr frame = alloc_obj(seL4_X86_4K, 0);
    res_unmap_ok = unmap_probe(frame, 0);
    res_delete_ok = unmap_probe(frame, 1);
    rec_begin("selfcheck_unmap");
    out_s(",\"unmapped_page_faults\":");
    out_s(res_unmap_ok ? "true" : "false");
    out_s(",\"deleted_page_faults\":");
    out_s(res_delete_ok ? "true" : "false");
    rec_end();
}

/* ---------- self-check: the guest does not own CR0.CD (and CR0.NW) ---------- */

/* VM entry and VM exit do not switch CR0.CD and CR0.NW. With seL4 16.0.0 they were the guest's
 * unless the VMM put them into the CR0 guest/host mask itself: a guest that sets CD (Linux does,
 * while it programs the MTRRs) switched the caches of the core off, for the kernel and the VMM
 * too, and they stayed off after the VM exit. kernel-patches/vtx/0007 keeps both bits in the mask
 * and out of the guest CR0 field whatever the VMM writes.
 *
 * The VMM here asks for a mask WITHOUT the two bits, as a careless or hostile one would. The
 * guest reads CR0, writes it back with CD set and reads it again. Checked:
 *   - the mask the kernel answers has CD and NW;
 *   - the write exits to the VMM (control-register access) instead of reaching the real CR0;
 *   - a guest CR0 field written with CD by the VMM comes back without it;
 *   - the guest reads its own value (CD set) from the read shadow;
 *   - a system call and a VM exit cost the same after the guest's write as before it. This last
 *     one is the only check of the REAL bit, and only hardware can fail it: under a hypervisor
 *     (the rehearsal, QEMU+KVM) the host keeps our guest's CD out of the real CR0 by itself.
 * Then the guest clears CD again the same way, so that a kernel without the fix does not run the
 * rest of the benchmark with the caches off. */
#define CR0_CD (1ul << 30)
#define CR0_NW (1ul << 29)
#define CR0_GUEST 0x80000031ul /* PG | NE | ET | PE: the guest CR0 of vm_state() with the kernel's NE */
#define CR0_N 2000
#define CR0_SLOW_PERMILLE 3000 /* "the same": the p50 after is below 3x the p50 before */
static int res_cr0 = -1; /* -1: not run, 1: all checks passed, 0: not */
static int res_cr0_mask, res_cr0_exits, res_cr0_field, res_cr0_read;
static u64 res_cr0_ns[2][2]; /* [syscall, vmexit][before, after]: p50 */

static u64 cr0_p50(u64 *s, u64 n)
{
    sort_u64(s, n);
    return ticks_to_ns(s[(n - 1) / 2]);
}

static void cr0_measure(int when)
{
    seL4_CPtr ntfn = alloc_obj(seL4_NotificationObject, 0);
    u64 rip = GUEST_RIP(g1_guest_cpuid), reason;
    for (u64 i = 0; i < CR0_N; i++) {
        u64 t0 = rdtsc();
        seL4_NBWait(ntfn, 0);
        u64 t1 = rdtsc();
        samples[i] = t1 - t0;
    }
    for (u64 i = 0; i < CR0_N; i++) {
        u64 t0 = rdtsc();
        u64 r = vm_enter(&rip, &reason);
        u64 t1 = rdtsc();
        if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
            bad_exit("selfcheck cr0 (measure)", r, reason, rip);
        }
        rip += seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
        samples2[i] = t1 - t0;
    }
    res_cr0_ns[0][when] = cr0_p50(samples, CR0_N);
    res_cr0_ns[1][when] = cr0_p50(samples2, CR0_N);
}

/* Run one of the two guest routines to its CPUID. A MOV to CR0 that exits is emulated the way a
 * VMM does it: the value goes to the read shadow and to the guest CR0 field. Returns whether the
 * write exited; *field_or collects what the kernel answered for the guest CR0 field, *before
 * and *after are CR0 as the guest read it. */
static int cr0_guest(const char *label, u64 *field_or, u64 *before, u64 *after)
{
    u64 rip = GUEST_RIP(label), reason;
    int exited = 0;
    u64 r = vm_enter(&rip, &reason);
    if (r == SEL4_VMENTER_RESULT_FAULT && reason == EXIT_REASON_CR_ACCESS) {
        /* qualification: bits 3:0 the register (0), 5:4 the access (0: MOV to CR), 11:8 the source (0: RAX) */
        u64 q = seL4_GetMR(SEL4_VMENTER_FAULT_QUALIFICATION_MR);
        u64 value = seL4_GetMR(SEL4_VMENTER_FAULT_EAX);
        u64 len = seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
        if ((q & 0xf3f) != 0) {
            bad_exit("selfcheck cr0 (qualification)", r, reason, rip);
        }
        exited = 1;
        seL4_X86_VCPU_WriteVMCS_t w = seL4_X86_VCPU_WriteVMCS(M.vcpu, VMX_GUEST_CR0, value);
        if (w.error) {
            fatal("selfcheck cr0: WriteVMCS guest CR0", w.error);
        }
        *field_or |= w.written;
        vmcs_w(M.vcpu, VMX_CONTROL_CR0_READ_SHADOW, value);
        rip += len;
        r = vm_enter(&rip, &reason);
    }
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit("selfcheck cr0", r, reason, rip);
    }
    *before = seL4_GetMR(SEL4_VMENTER_FAULT_ESI);
    *after = seL4_GetMR(SEL4_VMENTER_FAULT_EDI);
    return exited;
}

static void selfcheck_cr0(void)
{
    const u64 mask_asked = (1ul << 5) | (1ul << 31); /* NE | PG, the mask of vm_state(): no CD, no NW */
    u64 field_or = 0, rd0, rd1, rd2, rd3;

    seL4_X86_VCPU_WriteVMCS_t w = seL4_X86_VCPU_WriteVMCS(M.vcpu, VMX_CONTROL_CR0_MASK, mask_asked);
    if (w.error) {
        fatal("selfcheck cr0: WriteVMCS mask", w.error);
    }
    u64 mask_got = w.written;
    /* the guest reads the masked bits of CR0 from here: start from what it really has */
    vmcs_w(M.vcpu, VMX_CONTROL_CR0_READ_SHADOW, CR0_GUEST);
    cr0_measure(0);
    int exit_set = cr0_guest(g1_guest_cr0_set, &field_or, &rd0, &rd1);
    cr0_measure(1);
    int exit_clr = cr0_guest(g1_guest_cr0_clr, &field_or, &rd2, &rd3);
    /* what the VMM can still do after a guest that owned the bit: write the field itself */
    w = seL4_X86_VCPU_WriteVMCS(M.vcpu, VMX_GUEST_CR0, CR0_GUEST | CR0_CD | CR0_NW);
    if (w.error) {
        fatal("selfcheck cr0: WriteVMCS guest CR0", w.error);
    }
    field_or |= w.written;
    vmcs_w(M.vcpu, VMX_GUEST_CR0, CR0_GUEST);
    vmcs_w(M.vcpu, VMX_CONTROL_CR0_READ_SHADOW, CR0_GUEST);

    u64 slow[2];
    for (int i = 0; i < 2; i++) {
        slow[i] = res_cr0_ns[i][0] ? res_cr0_ns[i][1] * 1000 / res_cr0_ns[i][0] : 0;
    }
    res_cr0_mask = (mask_got & (CR0_CD | CR0_NW)) == (CR0_CD | CR0_NW);
    res_cr0_exits = exit_set && exit_clr;
    res_cr0_field = !(field_or & (CR0_CD | CR0_NW));
    res_cr0_read = !(rd0 & CR0_CD) && (rd1 & CR0_CD) && (rd2 & CR0_CD) && !(rd3 & CR0_CD);
    int same_cost = slow[0] < CR0_SLOW_PERMILLE && slow[1] < CR0_SLOW_PERMILLE;
    res_cr0 = res_cr0_mask && res_cr0_exits && res_cr0_field && res_cr0_read && same_cost;

    rec_begin("selfcheck_cr0");
    out_s(",\"ok\":");
    out_s(res_cr0 ? "true" : "false");
    out_s(",\"mask_asked\":\"");
    out_x(mask_asked);
    out_s("\",\"mask_in_force\":\"");
    out_x(mask_got);
    out_s("\",\"mask_keeps_cd_nw\":");
    out_s(res_cr0_mask ? "true" : "false");
    out_s(",\"cd_write_exits\":");
    out_s(res_cr0_exits ? "true" : "false");
    out_s(",\"guest_cr0_field_without_cd_nw\":");
    out_s(res_cr0_field ? "true" : "false");
    out_s(",\"guest_reads_its_own_cd\":");
    out_s(res_cr0_read ? "true" : "false");
    out_s(",\"guest_cr0_read\":[\"");
    out_x(rd0);
    out_s("\",\"");
    out_x(rd1);
    out_s("\",\"");
    out_x(rd2);
    out_s("\",\"");
    out_x(rd3);
    out_s("\"]");
    kv_u("syscall_p50_before_ns", res_cr0_ns[0][0]);
    kv_u("syscall_p50_after_ns", res_cr0_ns[0][1]);
    kv_u("vmexit_p50_before_ns", res_cr0_ns[1][0]);
    kv_u("vmexit_p50_after_ns", res_cr0_ns[1][1]);
    kv_u("syscall_after_permille_of_before", slow[0]);
    kv_u("vmexit_after_permille_of_before", slow[1]);
    out_s(",\"same_cost_after\":");
    out_s(same_cost ? "true" : "false");
    /* the hypervisor bit of CPUID: under one, the real CR0.CD was never at stake */
    u32 ca, cb, cc, cd;
    cpuid(1, 0, &ca, &cb, &cc, &cd);
    out_s(",\"real_bit_checked\":");
    out_s((cc >> 31) & 1 ? "false" : "true");
    rec_end();
}

/* ---------- self-checks of step K1 (docs/K1_HARDENING_REPORT.md) ---------- */

/* 1. WBINVD (kernel-patches/vtx/0008). The guest's WBINVD must exit to the VMM (reason 54) and the
 *    VMM must not be able to switch that off: otherwise it flushes the caches of the core,
 *    including the last-level cache the other cores share.
 * 2. VMX controls (vtx/0009). The VMM writes all ones to each of the five control fields; what
 *    comes back beyond the bits that also come back for a write of zero (the processor's default
 *    settings and the kernel's own) must be on the kernel's list below. The controls VMMs use
 *    (libvmm, this benchmark) must still come back as written.
 * 3. CR2 (vtx/0010). The guest puts a value in CR2 and exits; a second thread of the VMM takes a
 *    page fault on the same core; the guest reads CR2 again and must find its own value.
 * 4. SMP (vtx/0011, kernel with more than one node). A thread on core 1 runs a guest that reads a
 *    page in a loop without exits; core 0 unmaps the page and then writes into the frame through
 *    the VMM's own mapping. The guest must fault on the page before Page_Unmap returns and never
 *    read what was written after (without vtx/0011 it does, also under nested KVM: 09.10.2026). */
#define EXIT_REASON_WBINVD 54
#define SPC_WBINVD (1ul << 6)
#define K1_PIN_ALLOWED ((1ul << 0) | (1ul << 3) | (1ul << 5) | (1ul << 6))
#define K1_PRIMARY_ALLOWED ((1ul << 2) | (1ul << 3) | (1ul << 7) | (1ul << 9) | (1ul << 10) | (1ul << 11) |      \
                            (1ul << 12) | (1ul << 15) | (1ul << 16) | (1ul << 19) | (1ul << 20) | (1ul << 22) | \
                            (1ul << 23) | (1ul << 24) | (1ul << 25) | (1ul << 27) | (1ul << 28) | (1ul << 29) | \
                            (1ul << 30) | (1ul << 31))
#define K1_SECONDARY_ALLOWED ((1ul << 1) | (1ul << 2) | (1ul << 3) | (1ul << 5) | (1ul << 6) | (1ul << 7) |    \
                              (1ul << 10) | (1ul << 11) | (1ul << 12) | (1ul << 15) | (1ul << 16) | (1ul << 20) | \
                              (1ul << 28))
#define K1_EXIT_ALLOWED ((1ul << 2) | (1ul << 9) | (1ul << 12) | (1ul << 15) | (1ul << 18) | (1ul << 19) | \
                         (1ul << 20) | (1ul << 21) | (1ul << 22))
#define K1_ENTRY_ALLOWED ((1ul << 2) | (1ul << 9) | (1ul << 14) | (1ul << 15))
#define K1_CR2_GUEST 0x00000000c0ffe000ul
#define K1_CR2_HOST_FAULT 0x00007fffdead0000ul /* never mapped in this address space */
#define GPA_K1_X 0x110000ul
#define GPA_K1_REPORT 0x111000ul

static const struct k1_ctl {
    const char *name;
    u64 field, allowed, usual; /* usual: what libvmm or this benchmark write */
} k1_ctl[5] = {
    {"pin", VMX_CONTROL_PIN_EXECUTION_CONTROLS, K1_PIN_ALLOWED, 1ul << 6},
    {"primary", VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, K1_PRIMARY_ALLOWED, PPC_DEFAULT | (1ul << 2)},
    {"secondary", VMX_CONTROL_SECONDARY_PROCESSOR_CONTROLS, K1_SECONDARY_ALLOWED, SPC_DEFAULT | (1ul << 20)},
    {"exit", VMX_CONTROL_EXIT_CONTROLS, K1_EXIT_ALLOWED, (1ul << 18) | (1ul << 20) | (1ul << 22)},
    {"entry", VMX_CONTROL_ENTRY_CONTROLS, K1_ENTRY_ALLOWED, (1ul << 9) | (1ul << 14) | (1ul << 15)},
};
static int res_k1 = -1; /* -1: not run, 1: every check passed, 0: not */
static int k1_wbinvd_exits, k1_wbinvd_kept, k1_ctl_ok, k1_usual_ok, k1_cr2_base_ok, k1_cr2_ok, k1_cr2_faulted;
static int k1_smp = -1, k1_smp_running, k1_smp_fault, k1_smp_leak;
static u64 k1_wbinvd_reason, k1_ctl_all[5], k1_ctl_zero[5], k1_ctl_extra[5], k1_cr2_seen[2];
static u64 k1_smp_before, k1_smp_during, k1_smp_after, k1_smp_reason, k1_smp_gpa;

static u64 vmcs_r(seL4_CPtr vcpu, u64 field)
{
    seL4_X86_VCPU_ReadVMCS_t r = seL4_X86_VCPU_ReadVMCS(vcpu, field);
    if (r.error) {
        fatal("ReadVMCS", field);
    }
    return r.value;
}

static u64 vmcs_w_got(seL4_CPtr vcpu, u64 field, u64 value)
{
    seL4_X86_VCPU_WriteVMCS_t r = seL4_X86_VCPU_WriteVMCS(vcpu, field, value);
    if (r.error) {
        fatal("WriteVMCS", field);
    }
    return r.written;
}

#ifdef CONFIG_X86_VTX_MIT_PROBE
/* ---------- the price of the entry mitigations (kernel-patches/vtx/0020, KernelX86VTXMitProbe) ---------- */

/* docs/X1_G1_HW.md, "Comparison with Firecracker": Linux/KVM, which Firecracker runs on, flushes the L1 data
 * cache before a VM entry on a CPU affected by L1TF and clears the CPU buffers (VERW) on one affected by MDS;
 * our kernel does neither. What would they cost us: the CPUID exit (vmexit_cpuid) and CPUID exits per second
 * on one core in four modes of the same boot: none, L1D flush, VERW, both. The kernel's pseudo-field
 * VMX_UNO_MIT_PROBE (not in the VMCS) sets the mode of the VCPU; reading it also tells what the CPU has (bit 8
 * L1D flush, bit 9 MD_CLEAR: without it VERW runs but clears nothing, the numbers say so). The mode is a
 * global of the kernel for VERW: one mode at a time on the whole machine, which is how this runs. */
#define VMX_UNO_MIT_PROBE 0x00006ffe
#define MIT_MODES 4
static const char *const mit_name[MIT_MODES] = {
    "vmexit_cpuid_mit_none", "vmexit_cpuid_mit_l1d", "vmexit_cpuid_mit_verw", "vmexit_cpuid_mit_both",
};
static const char *const mit_short[MIT_MODES] = {"none", "L1D flush", "VERW", "L1D + VERW"};
static int mit_ran = -1; /* -1: not run; else the mask of the modes that ran */
static u64 mit_cpu, mit_p50[MIT_MODES], mit_p90[MIT_MODES], mit_p99[MIT_MODES], mit_rate[MIT_MODES];

static void bench_mit(void)
{
    mit_cpu = vmcs_r(M.vcpu, VMX_UNO_MIT_PROBE);
    if (mit_cpu & 3) {
        fatal("mitigation probe: a VCPU starts with a mode", mit_cpu);
    }
    mit_ran = 0;
    for (u64 m = 0; m < MIT_MODES; m++) {
        if ((m & 1) && !(mit_cpu & (1ull << 8))) {
            continue; /* no IA32_FLUSH_CMD on this CPU: the kernel refuses the mode */
        }
        stage(mit_name[m]);
        vmcs_w(M.vcpu, VMX_UNO_MIT_PROBE, m);
        if ((vmcs_r(M.vcpu, VMX_UNO_MIT_PROBE) & 3) != m) {
            fatal("mitigation probe: the mode did not stick", m);
        }
        u64 rip = GUEST_RIP(g1_guest_cpuid), reason;
        /* the latency of one exit, as vmexit_cpuid */
        for (u64 i = 0; i < WARM_EXIT + N_EXIT; i++) {
            u64 t0 = rdtsc();
            u64 r = vm_enter(&rip, &reason);
            u64 t1 = rdtsc();
            if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
                bad_exit(mit_name[m], r, reason, rip);
            }
            rip += seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
            if (i >= WARM_EXIT) {
                samples[i - WARM_EXIT] = t1 - t0;
            }
        }
        /* exits per second: N_EXIT exits between two reads of the clock, nothing else in the loop */
        u64 t0 = rdtsc();
        for (u64 i = 0; i < N_EXIT; i++) {
            u64 r = vm_enter(&rip, &reason);
            if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
                bad_exit(mit_name[m], r, reason, rip);
            }
            rip += seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
        }
        u64 span = ticks_to_ns(rdtsc() - t0);
        mit_rate[m] = span ? (u64)N_EXIT * 1000000000ull / span : 0;
        rec_table = 0; /* rows of their own on the screen */
        rec_begin(mit_name[m]);
        rec_stats(samples, N_EXIT);
        kv_u("mode", m);
        kv_u("exits", N_EXIT);
        kv_u("exits_ns", span);
        kv_u("exits_per_s", mit_rate[m]);
        rec_end();
        rec_table = 1;
        mit_p50[m] = ticks_to_ns(samples[(N_EXIT - 1) * 50 / 100]);
        mit_p90[m] = ticks_to_ns(samples[(N_EXIT - 1) * 90 / 100]);
        mit_p99[m] = ticks_to_ns(samples[(N_EXIT - 1) * 99 / 100]);
        mit_ran |= 1 << m;
    }
    vmcs_w(M.vcpu, VMX_UNO_MIT_PROBE, 0); /* the benchmarks after this one run without */
    rec_begin("vtx_mit_probe");
    out_s(mit_cpu & (1ull << 8) ? ",\"cpu_l1d_flush\":true" : ",\"cpu_l1d_flush\":false");
    out_s(mit_cpu & (1ull << 9) ? ",\"cpu_md_clear\":true" : ",\"cpu_md_clear\":false");
    kv_u("modes_ran_mask", (u64)mit_ran);
    for (u64 m = 1; m < MIT_MODES; m++) {
        if (mit_ran & (1 << m) && mit_p50[0]) {
            out_s(",\"");
            out_s(mit_name[m] + 13); /* "mit_l1d" ... */
            out_s("_p50_extra_ns\":");
            out_u(mit_p50[m] > mit_p50[0] ? mit_p50[m] - mit_p50[0] : 0);
        }
    }
    out_s(",\"note\":\"k = 1 (one core); modes are set per VCPU by the kernel's VMX_UNO_MIT_PROBE; ");
    out_s(mit_cpu & (1ull << 9) ? "VERW clears the buffers (MD_CLEAR)" : "no MD_CLEAR: VERW clears nothing here");
    out_s("\"");
    rec_end();
}
#endif /* CONFIG_X86_VTX_MIT_PROBE */

/* run the guest from `label` to its next CPUID exit, skipping one WBINVD exit on the way */
static u64 k1_run_to_cpuid(const char *label, u64 *first_reason, const char *what)
{
    u64 rip = GUEST_RIP(label), reason;
    u64 r = vm_enter(&rip, &reason);
    *first_reason = reason;
    if (r == SEL4_VMENTER_RESULT_FAULT && reason == EXIT_REASON_WBINVD) {
        rip += seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
        r = vm_enter(&rip, &reason);
    }
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit(what, r, reason, rip);
    }
    return rip;
}

static volatile u64 k1_helper_ran;
static char k1_helper_stack[4096] __attribute__((aligned(16)));

static void k1_fault_helper(void)
{
    k1_helper_ran = 1;
    (void) * (volatile u64 *)K1_CR2_HOST_FAULT; /* no fault handler: the kernel stops this thread */
    for (;;) {
    }
}

static u64 k1_cr2_probe(int host_fault)
{
    u64 rip = GUEST_RIP(g1_guest_cr2), reason;
    set_rbx(&M, K1_CR2_GUEST);
    u64 r = vm_enter(&rip, &reason);
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit("selfcheck k1 cr2", r, reason, rip);
    }
    rip += seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
    if (host_fault) {
        /* a thread of the same priority on this core: it runs when this one yields, faults at
         * K1_CR2_HOST_FAULT (the processor writes that address into CR2) and stops */
        seL4_CPtr tcb = alloc_obj(seL4_TCBObject, 0);
        seL4_CPtr sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
        if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start, sc, 1000, 1000, 0, 0, 0) ||
            seL4_TCB_Configure(tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, 0, 0) ||
            seL4_TCB_SetSchedParams(tcb, seL4_CapInitThreadTCB, seL4_MaxPrio, seL4_MaxPrio, sc, 0)) {
            fatal("selfcheck k1 cr2: helper thread", 0);
        }
        seL4_UserContext ctx = {0};
        ctx.rip = (u64)k1_fault_helper;
        ctx.rsp = ((u64)k1_helper_stack + sizeof(k1_helper_stack)) - 8;
        ctx.rflags = 0x202;
        if (seL4_TCB_WriteRegisters(tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
            fatal("selfcheck k1 cr2: start helper", 0);
        }
        for (int i = 0; i < 100 && !k1_helper_ran; i++) {
            seL4_Yield();
        }
        seL4_Yield(); /* past its fault */
        k1_cr2_faulted = k1_helper_ran == 1;
        seL4_TCB_Suspend(tcb);
    }
    r = vm_enter(&rip, &reason);
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit("selfcheck k1 cr2 (2)", r, reason, rip);
    }
    return seL4_GetMR(SEL4_VMENTER_FAULT_ESI);
}

/* An event whose delivery a VM exit interrupted is not lost (kernel-patches/vtx/0012). The VMM
 * injects an event while the guest's stack page is not in the EPT: the delivery pushes onto that
 * stack, so the exit is an EPT violation during event delivery (IDT-vectoring information valid).
 * The VMM maps the page and enters again with the interruption information of the fault message,
 * as libvmm does, and the guest's handler must run - with the error code for #GP. Without the
 * patch the message carries 0 and the guest goes on at g1_guest_evwait. */
#define VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE 0x4018
#define VMX_DATA_IDT_VECTOR_INFO 0x4408
#define GPA_K1_GDT 0x112000ul
#define GPA_K1_IDT 0x113000ul
#define GPA_K1_EVSTACK 0x118000ul /* one page per case, not in the EPT until the case maps it */
#define K1_EV_N 3
static const struct k1_ev {
    const char *name;
    u64 info, error;
} k1_ev[K1_EV_N] = {
    {"interrupt", 0x80000040ul, 0}, /* external interrupt, vector 0x40 */
    {"gp", 0x80000b0dul, 0x5a58},   /* #GP: hardware exception (type 3) with an error code */
    {"nmi", 0x80000202ul, 0},       /* NMI (type 2) */
};
static int k1_ev_ok = -1;
static u64 k1_ev_idt[K1_EV_N], k1_ev_msg[K1_EV_N], k1_ev_reason[K1_EV_N], k1_ev_gpa[K1_EV_N], k1_ev_esi[K1_EV_N],
       k1_ev_rdi[K1_EV_N];

/* vm_enter() that passes the interruption information in and returns the one of the reply */
static inline u64 vm_enter_ev(u64 *rip, u64 *reason, u64 *irq)
{
    seL4_Word fault, badge, mr0 = *rip, mr1 = PPC_DEFAULT, mr2 = *irq, mr3 = 0;
    x64_sys_send_recv(seL4_SysVMEnter, 0, &badge, 0, &fault, &mr0, &mr1, &mr2, &mr3, 0);
    *rip = mr0;
    *irq = mr2;
    *reason = mr3;
    return fault;
}

static void k1_idt_gate(u64 *idt, int vector, u64 handler)
{
    /* 64-bit interrupt gate, selector 8, DPL 0, present, no IST */
    idt[2 * vector] = (handler & 0xffff) | (8ul << 16) | (0x8eul << 40) | (((handler >> 16) & 0xffff) << 48);
    idt[2 * vector + 1] = handler >> 32;
}

/* Diagnostics when an entry of this check fails (window 10.10.2026: the NMI case got exit reason 33,
 * invalid guest state, on hardware only; kernel-patches/vtx/0018). The fault message first - the
 * system calls below reuse message registers 0-3 - then the VMCS fields that the guest-state checks
 * of a VM entry with event injection look at (SDM vol. 3, "Checks on Guest Non-Register State",
 * "Checks on VM-Entry Control Fields"). Lines of at most 64 characters: the screen of the server. */
#define VMX_DATA_INSTRUCTION_ERROR 0x4400
#define VMX_DATA_IDT_VECTOR_ERROR 0x440a
#define VMX_GUEST_INTERRUPTIBILITY 0x4824
#define VMX_GUEST_ACTIVITY 0x4826
#define VMX_GUEST_PENDING_DEBUG 0x6822
#define EXIT_REASON_INVALID_GUEST_STATE 33

#ifdef G1_K1EV_HWSIM
static u64 k1_ev_vmcs(u64 field)
{
    seL4_X86_VCPU_ReadVMCS_t r = seL4_X86_VCPU_ReadVMCS(M.vcpu, field);
    return r.error ? 0 : r.value;
}
#endif

/* a field for the diagnostics: "-" if the kernel does not let the VMM read it (the entry
 * exception error code: only kernels with KernelX86VTXSnapshot) */
static void k1_ev_out(const char *label, u64 field)
{
    seL4_X86_VCPU_ReadVMCS_t r = seL4_X86_VCPU_ReadVMCS(M.vcpu, field);
    out_s(label);
    if (r.error) {
        out_s("-");
    } else {
        out_x(r.value);
    }
}

static void k1_ev_diag(const char *name, const char *entry, u64 irq)
{
    u64 qual = seL4_GetMR(SEL4_VMENTER_FAULT_QUALIFICATION_MR), gint = seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_INT_MR);
    u64 rfl = seL4_GetMR(SEL4_VMENTER_FAULT_RFLAGS_MR), gpa = seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR);
    out.mask = UNO_OUT_ALL;
    if (out.screen) {
        fbcon_set_attr(out.screen, FBCON_BAD);
    }
    out_s("\nG1 K1EV case ");
    out_s(name);
    out_s(", ");
    out_s(entry);
    out_s(": msg info ");
    out_x(irq);
    out_s(" int ");
    out_x(gint);
    out_s("\nG1 K1EV msg rflags ");
    out_x(rfl);
    out_s(" qual ");
    out_x(qual);
    out_s(" gpa ");
    out_x(gpa);
    k1_ev_out("\nG1 K1EV entry ", VMX_CONTROL_ENTRY_INTERRUPTION_INFO);
    k1_ev_out(" err ", VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE);
    k1_ev_out(" int ", VMX_GUEST_INTERRUPTIBILITY);
    k1_ev_out(" act ", VMX_GUEST_ACTIVITY);
    k1_ev_out("\nG1 K1EV pdbg ", VMX_GUEST_PENDING_DEBUG);
    k1_ev_out(" rflags ", VMX_GUEST_RFLAGS);
    k1_ev_out(" cs ", VMX_GUEST_CS_ACCESS_RIGHTS);
    k1_ev_out(" ss ", VMX_GUEST_SS_ACCESS_RIGHTS);
    k1_ev_out("\nG1 K1EV rsp ", VMX_GUEST_RSP);
    k1_ev_out(" idt ", VMX_DATA_IDT_VECTOR_INFO);
    k1_ev_out("/", VMX_DATA_IDT_VECTOR_ERROR);
    k1_ev_out(" vmerr ", VMX_DATA_INSTRUCTION_ERROR);
    k1_ev_out(" pin ", VMX_CONTROL_PIN_EXECUTION_CONTROLS);
}

/* Interruptibility in the fault message of each case's first exit (bit 3: blocking by NMI; for
 * the NMI case the kernel must have cleared it, vtx/0018). The extra case "failed entry"
 * (vtx/0018 too): after an exit with valid IDT-vectoring information (the external interrupt again,
 * its stack page missing) the VMM enters with nothing to inject and an invalid guest state
 * (activity state 4, reserved): the entry fails with exit reason 33. Such an exit writes no
 * IDT-vectoring information, so the fault message must carry what the VMM put in (0), not the
 * interrupt of the exit before (the kernel used to copy that stale field). Then the same VCPU
 * gets the interrupt for real and its handler runs. */
static u64 k1_ev_int[K1_EV_N];
static int k1_evf_ok = -1;
static u64 k1_evf_result, k1_evf_reason, k1_evf_msg, k1_evf_qual, k1_evf_esi;
#define GPA_K1_EVF_STACK (GPA_K1_EVSTACK + K1_EV_N * 0x1000ul)

static void k1_event_failed_entry(void)
{
    u64 stack = GPA_K1_EVF_STACK;
    vmcs_w(M.vcpu, VMX_GUEST_INTERRUPTIBILITY, 0);
    vmcs_w(M.vcpu, VMX_GUEST_RSP, stack + 0x1000);
    vmcs_w(M.vcpu, VMX_GUEST_RFLAGS, 0x202);
    vmcs_w(M.vcpu, VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE, 0);
    u64 rip = GUEST_RIP(g1_guest_evwait), reason, irq = k1_ev[0].info;
    u64 r = vm_enter_ev(&rip, &reason, &irq);
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_EPT_VIOLATION) {
        k1_ev_diag("failed entry", "1st", irq);
        bad_exit("selfcheck k1 event (failed entry, 1)", r, reason, rip);
    }
    (void)guest_page(&M, stack);
    vmcs_w(M.vcpu, VMX_GUEST_ACTIVITY, 4); /* reserved: the guest-state checks fail */
    irq = 0;
    k1_evf_result = vm_enter_ev(&rip, &reason, &irq);
    k1_evf_reason = reason;
    k1_evf_msg = irq;
    k1_evf_qual = seL4_GetMR(SEL4_VMENTER_FAULT_QUALIFICATION_MR);
    vmcs_w(M.vcpu, VMX_GUEST_ACTIVITY, 0);
    irq = k1_ev[0].info;
    r = vm_enter_ev(&rip, &reason, &irq);
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        k1_ev_diag("failed entry", "3rd", irq);
        bad_exit("selfcheck k1 event (failed entry, 3)", r, reason, rip);
    }
    k1_evf_esi = seL4_GetMR(SEL4_VMENTER_FAULT_ESI) & 0xfffffffful;
    k1_evf_ok = k1_evf_result == SEL4_VMENTER_RESULT_FAULT && k1_evf_reason == EXIT_REASON_INVALID_GUEST_STATE &&
                k1_evf_msg == 0 && k1_evf_esi == 0x600d;
}

static void k1_event_check(void)
{
    u64 *gdt = guest_page(&M, GPA_K1_GDT);
    u64 *idt = guest_page(&M, GPA_K1_IDT);
    gdt[1] = 0x00af9b000000fffful; /* 8: 64-bit ring-0 code (CS of vm_state()) */
    gdt[2] = 0x00cf93000000fffful; /* 16: data */
    for (int i = 0; i < K1_EV_N; i++) {
        k1_idt_gate(idt, (int)(k1_ev[i].info & 0xff), GUEST_RIP(g1_guest_evh));
    }
    vmcs_w(M.vcpu, VMX_GUEST_GDTR_BASE, GPA_K1_GDT);
    vmcs_w(M.vcpu, VMX_GUEST_GDTR_LIMIT, 23);
    vmcs_w(M.vcpu, VMX_GUEST_IDTR_BASE, GPA_K1_IDT);
    vmcs_w(M.vcpu, VMX_GUEST_IDTR_LIMIT, 0xfff);
    k1_ev_ok = 1;
    for (int i = 0; i < K1_EV_N; i++) {
        u64 stack = GPA_K1_EVSTACK + (u64)i * 0x1000ul;
        /* the NMI handler of the case before never returns (no IRET): (virtual-)NMI blocking */
        vmcs_w(M.vcpu, VMX_GUEST_INTERRUPTIBILITY, 0);
        vmcs_w(M.vcpu, VMX_GUEST_RSP, stack + 0x1000);
        vmcs_w(M.vcpu, VMX_GUEST_RFLAGS, 0x202); /* IF: required to inject an external interrupt */
        vmcs_w(M.vcpu, VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE, k1_ev[i].error);
        u64 rip = GUEST_RIP(g1_guest_evwait), reason, irq = k1_ev[i].info;
        u64 r = vm_enter_ev(&rip, &reason, &irq);
        k1_ev_reason[i] = r == SEL4_VMENTER_RESULT_FAULT ? reason : ~0ul;
        k1_ev_msg[i] = irq;
        k1_ev_gpa[i] = seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR);
        k1_ev_int[i] = seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_INT_MR);
        if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_EPT_VIOLATION) {
            k1_ev_diag(k1_ev[i].name, "1st", irq);
            bad_exit("selfcheck k1 event (1st entry)", r, reason, rip);
        }
        k1_ev_idt[i] = vmcs_r(M.vcpu, VMX_DATA_IDT_VECTOR_INFO);
        (void)guest_page(&M, stack);
#ifdef G1_K1EV_HWSIM
        /* emulator experiment only (never in a hardware image): leave blocking by NMI set, as the
         * processor saves it when an NMI delivery is cut short and as the kernel did before
         * vtx/0018 - nested KVM clears it before its L1 sees the exit */
        if (((k1_ev[i].info >> 8) & 7) == 2) {
            vmcs_w(M.vcpu, VMX_GUEST_INTERRUPTIBILITY, k1_ev_vmcs(VMX_GUEST_INTERRUPTIBILITY) | 8);
        }
#endif
        /* enter again with what the fault message said is still to be injected */
        r = vm_enter_ev(&rip, &reason, &irq);
        if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
            k1_ev_diag(k1_ev[i].name, "2nd", irq);
            bad_exit("selfcheck k1 event", r, reason, rip);
        }
        k1_ev_esi[i] = seL4_GetMR(SEL4_VMENTER_FAULT_ESI) & 0xfffffffful;
        k1_ev_rdi[i] = seL4_GetMR(SEL4_VMENTER_FAULT_EDI);
        int ok = k1_ev_reason[i] == EXIT_REASON_EPT_VIOLATION && (k1_ev_gpa[i] & ~0xffful) == stack &&
                 (k1_ev_idt[i] & 0x80000ffful) == k1_ev[i].info && k1_ev_esi[i] == 0x600d &&
                 (!(k1_ev[i].info & (1ul << 11)) || k1_ev_rdi[i] == k1_ev[i].error) && !(k1_ev_int[i] & 8);
        k1_ev_ok &= ok;
    }
    k1_event_failed_entry();
    vmcs_w(M.vcpu, VMX_GUEST_INTERRUPTIBILITY, 0);
    vmcs_w(M.vcpu, VMX_GUEST_GDTR_BASE, 0);
    vmcs_w(M.vcpu, VMX_GUEST_GDTR_LIMIT, 0);
    vmcs_w(M.vcpu, VMX_GUEST_IDTR_BASE, 0);
    vmcs_w(M.vcpu, VMX_GUEST_IDTR_LIMIT, 0);
    vmcs_w(M.vcpu, VMX_GUEST_CS_ACCESS_RIGHTS, 0xa09b);
    vmcs_w(M.vcpu, VMX_GUEST_RSP, GPA_DATA + 0x1000);
    vmcs_w(M.vcpu, VMX_GUEST_RFLAGS, 2);
    vmcs_w(M.vcpu, VMX_CONTROL_ENTRY_EXCEPTION_ERROR_CODE, 0);
    vmcs_w(M.vcpu, VMX_CONTROL_ENTRY_INTERRUPTION_INFO, 0);
}

/* the SMP part: a thread on core 1 with a VM of its own; with 3 or more cores (uno-vmm X2 on VT-x)
 * also a second VCPU of the same VM - same EPT - on core 2, as the VCPUs of a guest with several
 * VCPUs run: the unmap on core 0 must reach both cores before Page_Unmap returns */
#define K1_SMP_MAX 2
static struct k1_worker {
    seL4_CPtr tcb, sc, vcpu;
    seL4_IPCBuffer *ipc;
    volatile u64 *report; /* [0] the value the guest saw last, [1] its iteration count */
    volatile u64 state, reason, gpa;
    char stack[4096] __attribute__((aligned(16)));
} k1w[K1_SMP_MAX];
static struct vm k1_vm;
static seL4_CPtr k1_x;
static volatile u64 *k1_xview;
static int k1_smp_vcpus;
static u64 k1_smp2_before, k1_smp2_after, k1_smp2_reason, k1_smp2_gpa;

static void k1_smp_worker_n(int n)
{
    u64 rip = GUEST_RIP(g1_guest_readloop), reason;
    for (;;) {
        u64 r = vm_enter(&rip, &reason);
        if (r == SEL4_VMENTER_RESULT_FAULT) {
            k1w[n].reason = reason;
            k1w[n].gpa = k1w[n].ipc->msg[SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR];
            break;
        }
    }
    __atomic_store_n(&k1w[n].state, 2, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Yield();
    }
}

static void k1_smp_worker0(void)
{
    k1_smp_worker_n(0);
}

static void k1_smp_worker1(void)
{
    k1_smp_worker_n(1);
}

/* worker n on core n + 1: TCB, IPC buffer, VCPU (worker 0: the VM is created for it; worker 1:
 * a second VCPU on the same EPT), registers, scheduling; started */
static void k1_smp_start(int n)
{
    struct k1_worker *w = &k1w[n];
    w->tcb = alloc_obj(seL4_TCBObject, 0);
    w->sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
    seL4_CPtr ipc_frame = alloc_obj(seL4_X86_4K, 0);
    w->ipc = vmm_map(ipc_frame);
    if (seL4_TCB_Configure(w->tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)w->ipc,
                           ipc_frame)) {
        fatal("selfcheck k1 smp: tcb", n);
    }
    if (n == 0) {
        vm_create(&k1_vm, w->tcb);
        w->vcpu = k1_vm.vcpu;
        k1_x = alloc_obj(seL4_X86_4K, 0);
        seL4_CPtr xview = alloc_slot();
        copy_cap_to(xview, k1_x);
        if (seL4_X86_Page_MapEPT(k1_x, k1_vm.ept, GPA_K1_X, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes)) {
            fatal("selfcheck k1 smp: map x", 0);
        }
        k1_xview = vmm_map(xview);
        w->report = guest_page(&k1_vm, GPA_K1_REPORT);
    } else {
        w->vcpu = alloc_obj(seL4_X86_VCPUObject, 0);
        if (seL4_X86_VCPU_SetTCB(w->vcpu, w->tcb) || seL4_TCB_SetEPTRoot(w->tcb, k1_vm.ept)) {
            fatal("selfcheck k1 smp: second vcpu", n);
        }
        vm_state(w->vcpu);
        w->report = k1w[0].report + 2 * n;
    }
    seL4_VCPUContext c = {0};
    c.ebx = GPA_K1_X;
    c.ecx = GPA_K1_REPORT + 16 * n;
    if (seL4_X86_VCPU_WriteRegisters(w->vcpu, &c)) {
        fatal("selfcheck k1 smp: WriteRegisters", n);
    }
    /* core n + 1, a budget of a second: without an interrupt the guest does not exit for that long */
    if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + 1 + n, w->sc, 1000000, 1000000, 0, 0, 0) ||
        seL4_TCB_SetSchedParams(w->tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, w->sc, 0)) {
        fatal("selfcheck k1 smp: sched", n);
    }
    seL4_UserContext ctx = {0};
    ctx.rip = n == 0 ? (u64)k1_smp_worker0 : (u64)k1_smp_worker1;
    ctx.rsp = ((u64)w->stack + sizeof(w->stack)) - 8;
    ctx.rflags = 0x202;
    w->state = 1;
    if (seL4_TCB_WriteRegisters(w->tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("selfcheck k1 smp: start", n);
    }
}

static void k1_smp_check(void)
{
    const u64 v1 = 0x1111222233334444ul, v2 = 0x5555666677778888ul;
    const u64 limit = tsc_mhz * 1000000ul * 5; /* 5 s */
    k1_smp_vcpus = bi->numNodes > 2 ? 2 : 1;
    k1_smp_start(0);
    k1_xview[0] = v1;
    for (int n = 1; n < k1_smp_vcpus; n++) {
        k1_smp_start(n);
    }
    u64 t0 = rdtsc();
    k1_smp_running = 1;
    for (int n = 0; n < k1_smp_vcpus; n++) {
        volatile u64 *count = &k1w[n].report[1];
        while (*count < 100000 && k1w[n].state == 1 && rdtsc() - t0 < limit) {
            __asm__ volatile("pause");
        }
        k1_smp_running &= *count >= 100000 && k1w[n].report[0] == v1 && k1w[n].state == 1;
    }
    u64 before[K1_SMP_MAX], c1[K1_SMP_MAX];
    for (int n = 0; n < k1_smp_vcpus; n++) {
        before[n] = k1w[n].report[1];
    }
    int err = seL4_X86_Page_Unmap(k1_x);
    for (int n = 0; n < k1_smp_vcpus; n++) {
        c1[n] = k1w[n].report[1];
    }
    k1_xview[0] = v2; /* the VMM still owns the frame: the guests must never see this */
    t0 = rdtsc();
    for (;;) {
        int still = 0, many = 0;
        for (int n = 0; n < k1_smp_vcpus; n++) {
            still |= __atomic_load_n(&k1w[n].state, __ATOMIC_SEQ_CST) == 1;
            many |= k1w[n].report[1] - c1[n] >= 1000000;
            k1_smp_leak |= k1w[n].report[0] == v2;
        }
        if (!still || many || rdtsc() - t0 >= limit) {
            break;
        }
    }
    k1_smp_fault = 1;
    for (int n = 0; n < k1_smp_vcpus; n++) {
        k1_smp_leak |= k1w[n].report[0] == v2;
        k1_smp_fault &= k1w[n].state == 2 && k1w[n].reason == EXIT_REASON_EPT_VIOLATION && k1w[n].gpa == GPA_K1_X;
    }
    k1_smp_before = before[0];
    k1_smp_during = c1[0] - before[0];
    k1_smp_after = k1w[0].report[1] - c1[0];
    k1_smp_reason = k1w[0].reason;
    k1_smp_gpa = k1w[0].gpa;
    if (k1_smp_vcpus > 1) {
        k1_smp2_before = before[1];
        k1_smp2_after = k1w[1].report[1] - c1[1];
        k1_smp2_reason = k1w[1].reason;
        k1_smp2_gpa = k1w[1].gpa;
    }
    k1_smp = !err && k1_smp_running && k1_smp_fault && !k1_smp_leak;
    for (int n = 0; n < k1_smp_vcpus; n++) {
        seL4_TCB_Suspend(k1w[n].tcb);
    }
}

static void selfcheck_k1(void)
{
    /* 1. WBINVD; the VMM writes the secondary controls without the bit (as libvmm and this benchmark do) */
    u64 spc = vmcs_w_got(M.vcpu, VMX_CONTROL_SECONDARY_PROCESSOR_CONTROLS, SPC_DEFAULT);
    k1_wbinvd_kept = (spc & SPC_WBINVD) != 0;
    (void)k1_run_to_cpuid(g1_guest_wbinvd, &k1_wbinvd_reason, "selfcheck k1 wbinvd");
    k1_wbinvd_exits = k1_wbinvd_reason == EXIT_REASON_WBINVD;

    /* 2. VMX controls */
    k1_ctl_ok = 1;
    k1_usual_ok = 1;
    for (int i = 0; i < 5; i++) {
        const struct k1_ctl *c = &k1_ctl[i];
        u64 before = vmcs_r(M.vcpu, c->field);
        k1_ctl_zero[i] = vmcs_w_got(M.vcpu, c->field, 0);
        k1_ctl_all[i] = vmcs_w_got(M.vcpu, c->field, 0xfffffffful);
        k1_ctl_extra[i] = k1_ctl_all[i] & ~(c->allowed | k1_ctl_zero[i]);
        k1_ctl_ok &= k1_ctl_extra[i] == 0;
        /* what VMMs use must be on the list and come back as written where the processor has it
         * (XSAVES, for one, is not offered under nested KVM) */
        k1_usual_ok &= (c->usual & ~c->allowed) == 0 &&
                       (vmcs_w_got(M.vcpu, c->field, c->usual) & c->usual) == (c->usual & k1_ctl_all[i]);
        vmcs_w(M.vcpu, c->field, before);
    }
    vmcs_w(M.vcpu, VMX_CONTROL_PRIMARY_PROCESSOR_CONTROLS, PPC_DEFAULT);
    vmcs_w(M.vcpu, VMX_CONTROL_SECONDARY_PROCESSOR_CONTROLS, SPC_DEFAULT);
    vmcs_w(M.vcpu, VMX_CONTROL_ENTRY_CONTROLS, (1ul << 9) | (1ul << 14) | (1ul << 15));
    vmcs_w(M.vcpu, VMX_CONTROL_EXIT_CONTROLS, (1ul << 18) | (1ul << 20));
    u64 first;
    (void)k1_run_to_cpuid(g1_guest_cpuid, &first, "selfcheck k1 after controls");

    /* 3. CR2: without and with another thread's page fault in between */
    k1_cr2_seen[0] = k1_cr2_probe(0);
    k1_cr2_seen[1] = k1_cr2_probe(1);
    k1_cr2_base_ok = k1_cr2_seen[0] == K1_CR2_GUEST;
    k1_cr2_ok = k1_cr2_seen[1] == K1_CR2_GUEST;

    /* 3b. an event whose delivery a VM exit interrupted */
    k1_event_check();

    /* 4. SMP */
    if (bi->numNodes > 1) {
        stage("selfcheck k1: a page unmapped while the guest runs on core 1");
        k1_smp_check();
    }

    res_k1 = k1_wbinvd_exits && k1_wbinvd_kept && k1_ctl_ok && k1_usual_ok && k1_cr2_base_ok && k1_cr2_faulted &&
             k1_cr2_ok && k1_smp != 0 && k1_ev_ok == 1 && k1_evf_ok == 1;
    rec_begin("selfcheck_k1");
    out_s(",\"ok\":");
    out_s(res_k1 ? "true" : "false");
    out_s(",\"wbinvd_exits\":");
    out_s(k1_wbinvd_exits ? "true" : "false");
    kv_u("wbinvd_first_exit_reason", k1_wbinvd_reason);
    out_s(",\"wbinvd_exiting_kept\":");
    out_s(k1_wbinvd_kept ? "true" : "false");
    out_s(",\"controls_within_list\":");
    out_s(k1_ctl_ok ? "true" : "false");
    out_s(",\"usual_controls_kept\":");
    out_s(k1_usual_ok ? "true" : "false");
    out_s(",\"controls\":{");
    for (int i = 0; i < 5; i++) {
        out_s(i ? ",\"" : "\"");
        out_s(k1_ctl[i].name);
        out_s("\":{\"zero\":\"");
        out_x(k1_ctl_zero[i]);
        out_s("\",\"all\":\"");
        out_x(k1_ctl_all[i]);
        out_s("\",\"outside_list\":\"");
        out_x(k1_ctl_extra[i]);
        out_s("\"}");
    }
    out_s("},\"cr2_kept_without_fault\":");
    out_s(k1_cr2_base_ok ? "true" : "false");
    out_s(",\"cr2_helper_faulted\":");
    out_s(k1_cr2_faulted ? "true" : "false");
    out_s(",\"cr2_kept_after_host_fault\":");
    out_s(k1_cr2_ok ? "true" : "false");
    out_s(",\"cr2_seen\":[\"");
    out_x(k1_cr2_seen[0]);
    out_s("\",\"");
    out_x(k1_cr2_seen[1]);
    out_s("\"]");
    out_s(",\"events_requeued\":");
    out_s(k1_ev_ok == 1 ? "true" : "false");
    out_s(",\"events\":{");
    for (int i = 0; i < K1_EV_N; i++) {
        out_s(i ? ",\"" : "\"");
        out_s(k1_ev[i].name);
        out_s("\":{\"injected\":\"");
        out_x(k1_ev[i].info);
        out_s("\",\"first_exit\":\"");
        out_x(k1_ev_reason[i]);
        out_s("\",\"gpa\":\"");
        out_x(k1_ev_gpa[i]);
        out_s("\",\"idt_vectoring\":\"");
        out_x(k1_ev_idt[i]);
        out_s("\",\"in_fault_message\":\"");
        out_x(k1_ev_msg[i]);
        out_s("\",\"handler_ran\":");
        out_s(k1_ev_esi[i] == 0x600d ? "true" : "false");
        out_s(",\"rdi\":\"");
        out_x(k1_ev_rdi[i]);
        out_s("\",\"interruptibility\":\"");
        out_x(k1_ev_int[i]);
        out_s("\"}");
    }
    out_s("}");
    out_s(",\"failed_entry_keeps_event\":");
    out_s(k1_evf_ok == 1 ? "true" : "false");
    out_s(",\"failed_entry\":{\"result\":");
    out_u(k1_evf_result);
    out_s(",\"reason\":");
    out_u(k1_evf_reason);
    out_s(",\"qualification\":\"");
    out_x(k1_evf_qual);
    out_s("\",\"in_fault_message\":\"");
    out_x(k1_evf_msg);
    out_s("\",\"handler_ran_after\":");
    out_s(k1_evf_esi == 0x600d ? "true" : "false");
    out_s("}");
    if (k1_smp >= 0) {
        out_s(",\"smp_unmap_ok\":");
        out_s(k1_smp ? "true" : "false");
        out_s(",\"smp_guest_was_running\":");
        out_s(k1_smp_running ? "true" : "false");
        out_s(",\"smp_guest_faulted\":");
        out_s(k1_smp_fault ? "true" : "false");
        out_s(",\"smp_guest_read_after_unmap\":");
        out_s(k1_smp_leak ? "true" : "false");
        kv_u("smp_iterations_before", k1_smp_before);
        kv_u("smp_iterations_during_unmap", k1_smp_during);
        kv_u("smp_iterations_after_unmap", k1_smp_after);
        kv_u("smp_exit_reason", k1_smp_reason);
        out_s(",\"smp_exit_gpa\":\"");
        out_x(k1_smp_gpa);
        out_s("\"");
        /* uno-vmm X2 on VT-x: the second VCPU of the same VM on core 2 (3 or more cores) */
        kv_u("smp_vcpus", k1_smp_vcpus);
        if (k1_smp_vcpus > 1) {
            kv_u("smp2_iterations_before", k1_smp2_before);
            kv_u("smp2_iterations_after_unmap", k1_smp2_after);
            kv_u("smp2_exit_reason", k1_smp2_reason);
            out_s(",\"smp2_exit_gpa\":\"");
            out_x(k1_smp2_gpa);
            out_s("\"");
        }
    }
    rec_end();
}

/* ---------- self-check K2: a VM entry that fails (kernel-patches/vtx/0016) ---------- */

/* VMLAUNCH/VMRESUME fails before the guest runs (VMfail) when the VMM wrote control fields the
 * processor rejects. seL4 then went back to the VMM through a path that, with 64-bit guests, left
 * the user's GS base in GS (an SMP kernel took the core index and its per-core state from a wrong
 * address), ran on a stack inside the VCPU object and left the guest's SYSCALL MSRs on the core.
 * docs/K2_REPORT.md. The check: a VCPU thread - on core 1 when there is one, while the root
 * thread on core 0 keeps using its capabilities - enters its guest K2_N times with
 *   info  a VM-entry interruption-information field of reserved type 1 (invalid on any kernel)
 *   ctl   "save VMX-preemption timer value" (exit bit 22) without "activate VMX-preemption
 *         timer" (pin bit 6): invalid. A kernel with VMEnter deadlines owns the timer and no
 *         longer offers bit 22 (it used to clear bit 6 itself under a VMM that had set 22): there
 *         the entries must reach the guest instead,
 * and must get a fault message with reason -1 and VM-instruction error 7 (invalid control
 * fields) each time, its GS base unchanged and its system calls working. Then the same VCPU runs
 * its guest normally. A broken kernel shows as a wrong field, a hang or no record at all. */
#define K2_N 200
#define K2_GS 0x4c4c4000ul
#define K2_GS_ROOT 0x4d4d4000ul
#define K2_BAD_INFO ((1ul << 31) | (1ul << 8) | 0x20) /* valid, type 1 (reserved), vector 0x20 */
#define K2_ENTRY_FAIL 0xfffffffful                    /* the exit reason of a failed entry */
#define K2_ERR_CONTROLS 7                             /* VM-instruction error: invalid control fields */

struct k2_case {
    u64 n, ok, gs_lost, result, reason, qual; /* the last result, reason and qualification */
};
static struct {
    seL4_CPtr vcpu;
    seL4_IPCBuffer *ipc;
    struct k2_case info, ctl;
    u64 ctl_expect_fail, exit_written, after_result, after_reason;
    volatile u64 state; /* 1 running, 2 finished */
} k2;
static int res_k2 = -1, k2_cores, k2_neighbour_ok;
static u64 k2_neighbour_ops, k2_neighbour_err, k2_root_gs;
static char k2_stack[8192] __attribute__((aligned(16)));

static void k2_case_run(struct k2_case *c, u64 info, int expect_fail)
{
    for (u64 i = 0; i < K2_N; i++) {
        u64 rip = GUEST_RIP(g1_guest_cpuid), reason, irq = info, gs;
        u64 r = vm_enter_ev(&rip, &reason, &irq);
        __asm__ volatile("rdgsbase %0" : "=r"(gs));
        c->n++;
        c->result = r;
        c->reason = reason;
        c->qual = k2.ipc->msg[SEL4_VMENTER_FAULT_QUALIFICATION_MR];
        c->gs_lost += gs != K2_GS;
        if (expect_fail) {
            c->ok += r == SEL4_VMENTER_RESULT_FAULT && (reason & 0xffffffffu) == K2_ENTRY_FAIL &&
                     c->qual == K2_ERR_CONTROLS && gs == K2_GS;
        } else {
            c->ok += r == SEL4_VMENTER_RESULT_FAULT && reason == EXIT_REASON_CPUID && gs == K2_GS;
        }
        seL4_Yield(); /* one more system call on this core */
    }
}

/* the VCPU thread's part: both cases, then a normal guest run */
static void k2_vcpu_part(void)
{
    u64 gs = K2_GS;
    __asm__ volatile("wrgsbase %0" : : "r"(gs));
    k2_case_run(&k2.info, K2_BAD_INFO, 1);

    u64 pin = vmcs_r(k2.vcpu, VMX_CONTROL_PIN_EXECUTION_CONTROLS);
    u64 exit = vmcs_r(k2.vcpu, VMX_CONTROL_EXIT_CONTROLS);
    vmcs_w(k2.vcpu, VMX_CONTROL_PIN_EXECUTION_CONTROLS, pin & ~(1ul << 6));
    k2.exit_written = vmcs_w_got(k2.vcpu, VMX_CONTROL_EXIT_CONTROLS, exit | (1ul << 22));
    k2.ctl_expect_fail = (k2.exit_written & (1ul << 22)) != 0;
    k2_case_run(&k2.ctl, 0, (int)k2.ctl_expect_fail);
    vmcs_w(k2.vcpu, VMX_CONTROL_EXIT_CONTROLS, exit);
    vmcs_w(k2.vcpu, VMX_CONTROL_PIN_EXECUTION_CONTROLS, pin);

    u64 rip = GUEST_RIP(g1_guest_cpuid), irq = 0;
    k2.after_result = vm_enter_ev(&rip, &k2.after_reason, &irq);
    gs = 0;
    __asm__ volatile("wrgsbase %0" : : "r"(gs));
}

static void k2_worker(void)
{
    k2_vcpu_part();
    __atomic_store_n(&k2.state, 2, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Yield();
    }
}

/* the root thread on core 0 meanwhile: a capability copied with a badge, signalled, polled and
 * deleted again, and its own GS base, over and over */
static void k2_neighbour(void)
{
    seL4_CPtr ntfn = alloc_obj(seL4_NotificationObject, 0), slot = alloc_slot();
    const u64 limit = tsc_mhz * 1000000ul * 20; /* 20 s */
    u64 t0 = rdtsc(), gs = K2_GS_ROOT;
    __asm__ volatile("wrgsbase %0" : : "r"(gs));
    while (__atomic_load_n(&k2.state, __ATOMIC_SEQ_CST) == 1 && rdtsc() - t0 < limit) {
        seL4_Word badge = 0;
        u64 bad = 0;
        bad |= seL4_CNode_Mint(seL4_CapInitThreadCNode, slot, seL4_WordBits, seL4_CapInitThreadCNode, ntfn,
                               seL4_WordBits, seL4_AllRights, 0x2b) != 0;
        seL4_Signal(slot);
        seL4_Poll(ntfn, &badge);
        bad |= badge != 0x2b;
        bad |= seL4_CNode_Delete(seL4_CapInitThreadCNode, slot, seL4_WordBits) != 0;
        __asm__ volatile("rdgsbase %0" : "=r"(gs));
        bad |= gs != K2_GS_ROOT;
        k2_neighbour_ops++;
        k2_neighbour_err += bad;
    }
    k2_root_gs = gs;
    gs = 0;
    __asm__ volatile("wrgsbase %0" : : "r"(gs));
}

static void selfcheck_k2(void)
{
    static struct vm k2_vm;
    k2.state = 1;
    if (bi->numNodes > 1) {
        k2_cores = 2;
        seL4_CPtr tcb = alloc_obj(seL4_TCBObject, 0);
        seL4_CPtr sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
        seL4_CPtr ipc_frame = alloc_obj(seL4_X86_4K, 0);
        k2.ipc = vmm_map(ipc_frame);
        if (seL4_TCB_Configure(tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)k2.ipc,
                               ipc_frame)) {
            fatal("selfcheck k2: tcb", 0);
        }
        vm_create(&k2_vm, tcb);
        k2.vcpu = k2_vm.vcpu;
        if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + 1, sc, 1000000, 1000000, 0, 0, 0) ||
            seL4_TCB_SetSchedParams(tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, sc, 0)) {
            fatal("selfcheck k2: sched", 0);
        }
        seL4_UserContext ctx = {0};
        ctx.rip = (u64)k2_worker;
        ctx.rsp = ((u64)k2_stack + sizeof(k2_stack)) - 8;
        ctx.rflags = 0x202;
        if (seL4_TCB_WriteRegisters(tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
            fatal("selfcheck k2: start", 0);
        }
        k2_neighbour();
        seL4_TCB_Suspend(tcb);
    } else {
        /* one core: the root thread is the VCPU thread, with the VM of the other checks */
        k2_cores = 1;
        k2.vcpu = M.vcpu;
        k2.ipc = bi->ipcBuffer;
        k2_vcpu_part();
        k2.state = 2;
    }
    k2_neighbour_ok = k2_cores == 1 || (k2_neighbour_ops > 0 && k2_neighbour_err == 0);
    res_k2 = k2.state == 2 && k2.info.ok == K2_N && k2.ctl.ok == K2_N && k2.info.gs_lost == 0 &&
             k2.ctl.gs_lost == 0 && k2.after_result == SEL4_VMENTER_RESULT_FAULT &&
             k2.after_reason == EXIT_REASON_CPUID && k2_neighbour_ok;
#ifdef CONFIG_X86_VTX_DEADLINE
    /* the kernel owns the timer: bit 22 must not be offered (vtx/0016) */
    res_k2 = res_k2 && !k2.ctl_expect_fail;
#endif
    rec_begin("selfcheck_k2");
    out_s(",\"ok\":");
    out_s(res_k2 ? "true" : "false");
    kv_u("cores", k2_cores);
    out_s(",\"vcpu_thread_finished\":");
    out_s(k2.state == 2 ? "true" : "false");
    for (int i = 0; i < 2; i++) {
        struct k2_case *c = i ? &k2.ctl : &k2.info;
        out_s(i ? ",\"ctl\":{\"n\":" : ",\"info\":{\"n\":");
        out_u(c->n);
        kv_u("ok", c->ok);
        kv_u("gs_lost", c->gs_lost);
        kv_u("last_result", c->result);
        out_s(",\"last_reason\":\"");
        out_x(c->reason);
        out_s("\",\"last_qualification\":\"");
        out_x(c->qual);
        out_s("\"}");
    }
    out_s(",\"ctl_exit_written\":\"");
    out_x(k2.exit_written);
    out_s("\",\"ctl_bit22_offered\":");
    out_s(k2.ctl_expect_fail ? "true" : "false");
    out_s(",\"guest_runs_after\":");
    out_s(k2.after_result == SEL4_VMENTER_RESULT_FAULT && k2.after_reason == EXIT_REASON_CPUID ? "true" : "false");
    kv_u("after_reason", k2.after_reason);
    if (k2_cores > 1) {
        out_s(",\"neighbour_ok\":");
        out_s(k2_neighbour_ok ? "true" : "false");
        kv_u("neighbour_ops", k2_neighbour_ops);
        kv_u("neighbour_errors", k2_neighbour_err);
        out_s(",\"neighbour_gs\":\"");
        out_x(k2_root_gs);
        out_s("\"");
    }
    rec_end();
}

/* ---------- a passive server called from another core (kernel-patches/svm/0013) ---------- */

/* The server S is passive like a Microkit PD with passive="true" (the sDDF timer driver): its
 * scheduling context, on core 0, is bound to its notification, and S runs on the context of
 * whoever calls it. The client C on core 1 calls it MC_CALLS times. While serving a call S
 * signals its own notification (as the timer driver's interrupt does when it comes during a
 * call), so at its ReplyRecv the kernel gives S the notification's context and moves S to core 0
 * - while S runs on core 1. Without svm/0013 S then waits in core 0's ready queue, but core 0
 * (the root thread waits) is idle and nobody tells it to reschedule: C's next call never comes
 * back (in the uno-vmm VMM the caller holds the VMM lock and the whole system stops). The
 * watchdog W, a low-priority thread on core 1, notices that C made no progress for MC_STALL_MS
 * and stops the test: C makes no more calls, the root thread on core 0 is woken (which lets core 0
 * run S again) and records the stall. */
#define MC_CALLS 2000
#define MC_STALL_MS 500
#define MC_EP_BADGE 2
#define MC_NTFN_BADGE 1
static seL4_CPtr mc_ep_s, mc_ep_c, mc_ntfn_s, mc_reply, mc_done;
static volatile u64 mc_served, mc_signals, mc_calls, mc_stalls, mc_stall_at, mc_finished, mc_abort;
static char mc_stack[3][8192] __attribute__((aligned(16)));
static int res_mc = -1;
static u64 mc_ns;

static void mc_server(void)
{
    seL4_Word badge, info, m0 = 0, m1 = 0, m2 = 0, m3 = 0;
    x64_sys_recv(seL4_SysRecv, mc_ep_s, &badge, &info, &m0, &m1, &m2, &m3, mc_reply);
    for (;;) {
        if (badge == MC_EP_BADGE) {
            mc_served++;
            /* "the interrupt came during the call" */
            x64_sys_send_null(seL4_SysSend, mc_ntfn_s, seL4_MessageInfo_new(0, 0, 0, 0).words[0]);
            seL4_Word dest;
            m0 = m1 = m2 = m3 = 0;
            x64_sys_send_recv(seL4_SysReplyRecv, mc_ep_s, &dest, seL4_MessageInfo_new(0, 0, 0, 0).words[0], &info,
                              &m0, &m1, &m2, &m3, mc_reply);
            badge = dest;
        } else {
            mc_signals++;
            x64_sys_recv(seL4_SysRecv, mc_ep_s, &badge, &info, &m0, &m1, &m2, &m3, mc_reply);
        }
    }
}

static void mc_client(void)
{
    for (u64 i = 0; i < MC_CALLS && !mc_abort; i++) {
        seL4_Word dest, info, m0 = 0, m1 = 0, m2 = 0, m3 = 0;
        x64_sys_send_recv(seL4_SysCall, mc_ep_c, &dest, seL4_MessageInfo_new(0, 0, 0, 0).words[0], &info, &m0, &m1,
                          &m2, &m3, 0);
        mc_calls = i + 1;
    }
    mc_finished = 1;
    x64_sys_send_null(seL4_SysSend, mc_done, seL4_MessageInfo_new(0, 0, 0, 0).words[0]);
    for (;;) {
        seL4_Word badge, info, m0, m1, m2, m3;
        x64_sys_recv(seL4_SysWait, mc_reply, &badge, &info, &m0, &m1, &m2, &m3, 0); /* never signalled */
    }
}

static void mc_watchdog(void)
{
    u64 last = mc_calls, since = rdtsc();
    while (!mc_finished) {
        u64 now = rdtsc();
        if (mc_calls != last) {
            last = mc_calls;
            since = now;
        } else if (ticks_to_ns(now - since) > MC_STALL_MS * 1000000ul) {
            mc_stall_at = last;
            mc_stalls++;
            mc_abort = 1;
            break;
        }
    }
    /* finished or stalled: wake the root thread on core 0 (a stalled S then runs there again) */
    x64_sys_send_null(seL4_SysSend, mc_done, seL4_MessageInfo_new(0, 0, 0, 0).words[0]);
    for (;;) {
        seL4_Word badge, info, m0, m1, m2, m3;
        x64_sys_recv(seL4_SysWait, mc_reply, &badge, &info, &m0, &m1, &m2, &m3, 0);
    }
}

static seL4_CPtr mc_thread(int n, int core, int prio, void (*fn)(void), int with_sc, seL4_CPtr *sc_out)
{
    seL4_CPtr tcb = alloc_obj(seL4_TCBObject, 0);
    seL4_CPtr ipc_frame = alloc_obj(seL4_X86_4K, 0);
    void *ipc = vmm_map(ipc_frame);
    if (seL4_TCB_Configure(tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)ipc, ipc_frame)) {
        fatal("selfcheck mc: tcb", n);
    }
    seL4_CPtr sc = 0;
    if (with_sc) {
        sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
        if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + core, sc, 1000, 1000, 0, 0, 0)) {
            fatal("selfcheck mc: sc", n);
        }
    }
    if (seL4_TCB_SetSchedParams(tcb, seL4_CapInitThreadTCB, prio, prio, sc, 0)) {
        fatal("selfcheck mc: sched", n);
    }
    if (sc_out) {
        *sc_out = sc;
    }
    seL4_UserContext ctx = {0};
    ctx.rip = (u64)fn;
    ctx.rsp = ((u64)mc_stack[n] + sizeof(mc_stack[n])) - 8;
    ctx.rflags = 0x202;
    if (seL4_TCB_WriteRegisters(tcb, 0, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("selfcheck mc: regs", n);
    }
    return tcb;
}

static void mc_mint(seL4_CPtr dst, seL4_CPtr src, seL4_Word badge)
{
    if (seL4_CNode_Mint(seL4_CapInitThreadCNode, dst, seL4_WordBits, seL4_CapInitThreadCNode, src, seL4_WordBits,
                        seL4_AllRights, badge)) {
        fatal("selfcheck mc: mint", badge);
    }
}

static void selfcheck_mc(void)
{
    seL4_CPtr ep = alloc_obj(seL4_EndpointObject, 0);
    seL4_CPtr ntfn = alloc_obj(seL4_NotificationObject, 0);
    mc_reply = alloc_obj(seL4_ReplyObject, 0);
    mc_done = alloc_obj(seL4_NotificationObject, 0);
    mc_ep_s = alloc_slot();
    mc_mint(mc_ep_s, ep, 0);
    mc_ep_c = alloc_slot();
    mc_mint(mc_ep_c, ep, MC_EP_BADGE);
    mc_ntfn_s = alloc_slot();
    mc_mint(mc_ntfn_s, ntfn, MC_NTFN_BADGE);

    /* S: its context (core 0) bound to the thread and to its notification, as Microkit's monitor
     * does for a passive PD; at its first Recv the kernel hands the context to the notification */
    seL4_CPtr sc_s;
    seL4_CPtr s = mc_thread(0, 0, seL4_MaxPrio - 2, mc_server, 1, &sc_s);
    if (seL4_TCB_BindNotification(s, ntfn) || seL4_SchedContext_Bind(sc_s, ntfn)) {
        fatal("selfcheck mc: passive", 0);
    }
    seL4_CPtr c = mc_thread(1, 1, seL4_MaxPrio - 2, mc_client, 1, 0);
    seL4_CPtr w = mc_thread(2, 1, seL4_MaxPrio - 3, mc_watchdog, 1, 0);
    if (seL4_TCB_Resume(s)) {
        fatal("selfcheck mc: start server", 0);
    }
    /* one call from this thread (core 0, no move): when it returns S waits in Recv, passive */
    {
        seL4_Word dest, info, m0 = 0, m1 = 0, m2 = 0, m3 = 0;
        x64_sys_send_recv(seL4_SysCall, mc_ep_c, &dest, seL4_MessageInfo_new(0, 0, 0, 0).words[0], &info, &m0, &m1,
                          &m2, &m3, 0);
    }
    for (int i = 0; i < 100 && !mc_signals; i++) {
        seL4_Yield();
    }
    mc_served = mc_signals = 0;
    u64 t0 = rdtsc();
    if (seL4_TCB_Resume(w) || seL4_TCB_Resume(c)) {
        fatal("selfcheck mc: start client", 0);
    }
    while (!mc_finished && !mc_stalls) {
        seL4_Wait(mc_done, 0); /* this core idles here: the condition of the hang */
    }
    mc_ns = ticks_to_ns(rdtsc() - t0);
    seL4_TCB_Suspend(c);
    seL4_TCB_Suspend(w);
    seL4_TCB_Suspend(s);
    res_mc = mc_calls == MC_CALLS && mc_served == MC_CALLS && mc_stalls == 0;
    rec_begin("selfcheck_mc");
    out_s(",\"ok\":");
    out_s(res_mc ? "true" : "false");
    kv_u("calls", mc_calls);
    kv_u("served", mc_served);
    kv_u("server_notified", mc_signals);
    kv_u("stalls", mc_stalls);
    kv_u("first_stall_after_calls", mc_stall_at);
    kv_u("ns", mc_ns);
    rec_end();
}

/* ---------- VMEnter with a deadline (kernel-patches/vtx/0013, KernelX86VTXDeadline) ---------- */

#ifdef CONFIG_X86_VTX_DEADLINE
/* The VMM passes an absolute host TSC deadline with VMEnter (bit SEL4_VMX_VMENTER_DEADLINE in the
 * primary-controls register, the deadline in SEL4_VMENTER_CALL_VMX_DEADLINE_MR); the kernel arms
 * the VMX-preemption timer itself and ends VMEnter with exit reason SEL4_VMX_EXIT_DEADLINE once
 * the deadline has passed. The guest g1_guest_until spins until the TSC reaches rbx and then
 * exits with CPUID: a missed deadline shows as a CPUID exit (rbx is set well after it).
 * The checks are those of the SVM spike (tests/svm/vmm.c, test_deadline) on VMX.
 * Under nested KVM the VMX-preemption timer of our VMCS is emulated by the host (an hrtimer):
 * the lateness here is KVM's, NOT the processor's. */
#define DD_LATE_MS 20 /* how late a deadline exit may come under nested KVM */
#define DD_NO_FLAG 1ul
static int res_dd = -1; /* -1: not run, 1: every check passed, 0: not */
static int dd_ok[10];
static const char *const dd_name[10] = {
    "on_time",           /* 1. 2/5/10 ms deadlines, 3 rounds: exit 52 after, never before */
    "message",           /* 2. flag echoed, deadline register zeroed: entering again does not exit */
    "passed_at_vmenter", /* 3. exit before the guest runs, the event to inject handed back */
    "cancelled",         /* 4. deadline 0 on the next VMEnter: the old one does not fire */
    "without_flag",      /* 5. VMEnter without the flag: register ignored, timer off again */
    "replaced",          /* 6. an earlier and a later deadline replace the old one */
    "budget_400ms",      /* 7. a thread with a long budget: the kernel's own timer is not what ends it */
    "budget_before",     /* 8. budget 3 ms / period 30 ms, deadline 8 ms: exit after the refill */
    "smp",               /* 9. two VCPUs on two cores, each its own deadlines */
    "no_pin_left",       /* 10. no deadline: the kernel left the timer off in the VMCS */
};
static u64 dd_late_max, dd_late_400, dd_budget_exit_ns, dd_smp_late, dd_runs;

static inline u64 dd_ms(u64 ms)
{
    return ms * 1000 * tsc_mhz;
}

struct dd_exit {
    u64 result, reason, qual, gpa, len, esi, rip, irq, mr1, mr26, t_return;
};

/* one VMEnter of the root thread's VM: from rip (the event `irq` to inject), with deadline `dl`
 * (and the flag, unless flags == DD_NO_FLAG); the deadline register is written unless keep */
static struct dd_exit dd_msg; /* the exit message of check 2, in the record */

static void dd_enter(u64 rip, u64 irq, u64 dl, u64 flags, int keep, struct dd_exit *e)
{
    if (!keep) {
        seL4_SetMR(SEL4_VMENTER_CALL_VMX_DEADLINE_MR, dl);
    }
    seL4_Word fault, badge, mr0 = rip, mr1 = PPC_DEFAULT | (flags == DD_NO_FLAG ? 0 : SEL4_VMX_VMENTER_DEADLINE),
                            mr2 = irq, mr3 = 0;
    x64_sys_send_recv(seL4_SysVMEnter, 0, &badge, 0, &fault, &mr0, &mr1, &mr2, &mr3, 0);
    e->t_return = rdtsc();
    e->result = fault;
    e->rip = mr0;
    e->mr1 = mr1;
    e->irq = mr2;
    e->reason = mr3;
    e->qual = seL4_GetMR(SEL4_VMENTER_FAULT_QUALIFICATION_MR);
    e->gpa = seL4_GetMR(SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR);
    e->len = seL4_GetMR(SEL4_VMENTER_FAULT_INSTRUCTION_LEN_MR);
    e->esi = seL4_GetMR(SEL4_VMENTER_FAULT_ESI);
    e->mr26 = seL4_GetMR(SEL4_VMENTER_CALL_VMX_DEADLINE_MR);
    dd_runs++;
}

static void dd_guest(struct vm *vm, u64 until, u64 rsi)
{
    seL4_VCPUContext c = {0};
    c.ebx = until;
    c.esi = rsi;
    if (seL4_X86_VCPU_WriteRegisters(vm->vcpu, &c)) {
        fatal("selfcheck dl: WriteRegisters", 0);
    }
}

static int dd_is(const struct dd_exit *e, u64 reason)
{
    return e->result == SEL4_VMENTER_RESULT_FAULT && e->reason == reason;
}

/* a deadline exit for `dl`: seen at or after it, not too late, the guest ran, one exit per deadline */
static int dd_on_time(const struct dd_exit *e, u64 dl)
{
    int ok = dd_is(e, SEL4_VMX_EXIT_DEADLINE) && e->gpa == dl && e->qual >= dl && e->t_return >= dl &&
             e->qual - dl <= dd_ms(DD_LATE_MS) && e->len == 0 && e->mr26 == 0;
    if (dd_is(e, SEL4_VMX_EXIT_DEADLINE) && e->qual >= dl && e->qual - dl > dd_late_max) {
        dd_late_max = e->qual - dl;
    }
    return ok;
}

/* A thread with a VM of its own that runs it until the first VM exit (the VMEnter goes through
 * its own IPC buffer: libsel4's seL4_SetMR writes the root thread's). */
static struct dd_thread {
    seL4_CPtr tcb, sc;
    seL4_IPCBuffer *ipc;
    struct vm vm;
    u64 deadline;
    volatile u64 started, done, entries, reason, qual, gpa, mr1, t_start, t_return;
    char stack[8192] __attribute__((aligned(16)));
} dd_t[2];
static seL4_CPtr dd_park;

static void dd_thread_main(struct dd_thread *t)
{
    u64 rip = GUEST_RIP(g1_guest_until);
    t->t_start = rdtsc();
    __atomic_store_n(&t->started, 1, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Word fault, badge, m0 = rip, m1 = PPC_DEFAULT | SEL4_VMX_VMENTER_DEADLINE, m2 = 0, m3 = 0;
        t->ipc->msg[SEL4_VMENTER_CALL_VMX_DEADLINE_MR] = t->deadline;
        t->entries++;
        x64_sys_send_recv(seL4_SysVMEnter, 0, &badge, 0, &fault, &m0, &m1, &m2, &m3, 0);
        if (fault == SEL4_VMENTER_RESULT_FAULT) {
            t->t_return = rdtsc();
            t->reason = m3;
            t->mr1 = m1;
            t->qual = t->ipc->msg[SEL4_VMENTER_FAULT_QUALIFICATION_MR];
            t->gpa = t->ipc->msg[SEL4_VMENTER_FAULT_GUEST_PHYSICAL_MR];
            break;
        }
        rip = m0;
    }
    __atomic_store_n(&t->done, 1, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Wait(dd_park, 0);
    }
}

static void dd_thread_create(struct dd_thread *t)
{
    t->tcb = alloc_obj(seL4_TCBObject, 0);
    t->sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
    seL4_CPtr ipcf = alloc_obj(seL4_X86_4K, 0);
    t->ipc = vmm_map(ipcf);
    if (seL4_TCB_Configure(t->tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)t->ipc, ipcf)) {
        fatal("selfcheck dl: helper thread", 0);
    }
    vm_create(&t->vm, t->tcb);
}

/* (re)start helper t on `core` with budget/period (us); the guest spins until `until_ms`, the
 * deadline is `ms` from just before it starts. Returns the deadline. */
static u64 dd_thread_start(struct dd_thread *t, int core, u64 budget, u64 period, u64 ms, u64 until_ms)
{
    seL4_TCB_Suspend(t->tcb);
    t->started = t->done = t->entries = t->reason = 0;
    dd_guest(&t->vm, rdtsc() + dd_ms(until_ms), 0);
    if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + core, t->sc, budget, period, 0, 0, 0) ||
        seL4_TCB_SetSchedParams(t->tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, t->sc, 0)) {
        fatal("selfcheck dl: helper sched", core);
    }
    seL4_UserContext ctx = {0};
    ctx.rip = (u64)dd_thread_main;
    ctx.rdi = (u64)t;
    ctx.rsp = ((u64)t->stack + sizeof(t->stack)) - 8;
    ctx.rflags = 0x202;
    t->deadline = rdtsc() + dd_ms(ms);
    if (seL4_TCB_WriteRegisters(t->tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("selfcheck dl: start helper", core);
    }
    return t->deadline;
}

/* the root thread, at a lower priority than the helper, spins: it runs only while the helper on
 * its core is blocked or out of budget; how often it got to run */
static u64 dd_wait(struct dd_thread *t, u64 limit_ms)
{
    u64 t0 = rdtsc(), spins = 0;
    while (!__atomic_load_n(&t->done, __ATOMIC_SEQ_CST) && rdtsc() - t0 < dd_ms(limit_ms)) {
        spins++;
    }
    return spins;
}

static int dd_helper_ok(struct dd_thread *t, u64 dl)
{
    return t->done && t->reason == SEL4_VMX_EXIT_DEADLINE && t->gpa == dl && t->qual >= dl && t->t_return >= dl &&
           t->entries == 1 && (t->mr1 & SEL4_VMX_VMENTER_DEADLINE);
}

static void selfcheck_dl(void)
{
    struct dd_exit e;
    const u64 until = GUEST_RIP(g1_guest_until);
    dd_park = alloc_obj(seL4_NotificationObject, 0);

    /* 1. on time: a spinning guest, deadlines 2, 5 and 10 ms ahead, 3 rounds; the guest exits by
     *    itself 200 ms late if the deadline fails */
    int ok = 1;
    for (int round = 0; round < 3; round++) {
        for (u64 ms = 2; ms <= 10; ms = ms == 2 ? 5 : 10) {
            u64 dl = rdtsc() + dd_ms(ms);
            dd_guest(&M, dl + dd_ms(200), 0);
            dd_enter(until, 0, dl, 0, 0, &e);
            ok &= dd_on_time(&e, dl) && e.esi > 0;
            if (ms == 10) {
                break;
            }
        }
    }
    dd_ok[0] = ok;

    /* 2. the message: the flag echoed, the deadline register zeroed; entering again from where the
     *    guest stopped without writing it gets no deadline exit (the guest reaches its CPUID) */
    dd_msg = e;
    int msg = (e.mr1 & SEL4_VMX_VMENTER_DEADLINE) && (e.mr1 & PPC_DEFAULT) == PPC_DEFAULT && e.mr26 == 0 &&
              e.len == 0 && !(e.irq & (1ul << 31));
    dd_guest(&M, rdtsc() + dd_ms(3), 0);
    dd_enter(e.rip, 0, 0, 0, 1, &e);
    dd_ok[1] = msg && dd_is(&e, EXIT_REASON_CPUID);

    /* 3. a deadline in the past: the exit comes before VM entry - the guest runs nothing (rsi and
     *    RIP untouched) and the external interrupt to inject comes back in the message */
    u64 ev = (1ul << 31) | 0x30; /* valid, external interrupt, vector 0x30 */
    vmcs_w(M.vcpu, VMX_GUEST_RFLAGS, 0x202);
    dd_guest(&M, rdtsc() + dd_ms(200), 0x5a5a);
    u64 past = rdtsc() - 1;
    dd_enter(until, ev, past, 0, 0, &e);
    dd_ok[2] = dd_is(&e, SEL4_VMX_EXIT_DEADLINE) && e.gpa == past && e.qual >= past && e.esi == 0x5a5a &&
               e.rip == until && e.irq == ev && e.mr26 == 0;
    vmcs_w(M.vcpu, VMX_GUEST_RFLAGS, 2);
    vmcs_w(M.vcpu, VMX_CONTROL_ENTRY_INTERRUPTION_INFO, 0);

    /* 4. cancel: an exit before the deadline, then VMEnter with the flag and deadline 0 -> the old
     *    deadline does not fire (the guest runs past it and exits by itself) */
    dd_guest(&M, rdtsc() + dd_ms(1), 0);
    u64 dl = rdtsc() + dd_ms(4);
    dd_enter(until, 0, dl, 0, 0, &e);
    int first = dd_is(&e, EXIT_REASON_CPUID);
    dd_guest(&M, dl + dd_ms(12), 0);
    dd_enter(until, 0, 0, 0, 0, &e);
    dd_ok[3] = first && dd_is(&e, EXIT_REASON_CPUID) && e.t_return > dl + dd_ms(8);

    /* 5. a VMM that does not ask for deadlines, after one that did: a stale value in the deadline
     *    register is ignored, the flag is not returned, and the timer the kernel had armed for a
     *    60 ms deadline is off again (the guest spins 100 ms without a timer exit) */
    dd_guest(&M, rdtsc() + dd_ms(1), 0);
    dd_enter(until, 0, rdtsc() + dd_ms(60), 0, 0, &e);
    first = dd_is(&e, EXIT_REASON_CPUID);
    dd_guest(&M, rdtsc() + dd_ms(100), 0);
    dd_enter(until, 0, rdtsc() - 1, DD_NO_FLAG, 0, &e);
    dd_ok[4] = first && dd_is(&e, EXIT_REASON_CPUID) && !(e.mr1 & SEL4_VMX_VMENTER_DEADLINE);
    dd_ok[9] = !(vmcs_r(M.vcpu, VMX_CONTROL_PIN_EXECUTION_CONTROLS) & (1ul << 6));

    /* 6. overwritten: an earlier deadline on the next VMEnter fires at the new time, a later one
     *    does not fire at the old time */
    dd_guest(&M, rdtsc() + dd_ms(1), 0);
    dd_enter(until, 0, rdtsc() + dd_ms(60), 0, 0, &e);
    first = dd_is(&e, EXIT_REASON_CPUID);
    u64 dl2 = rdtsc() + dd_ms(3);
    dd_guest(&M, dl2 + dd_ms(200), 0);
    dd_enter(until, 0, dl2, 0, 0, &e);
    int earlier = dd_on_time(&e, dl2);
    dd_guest(&M, rdtsc() + dd_ms(1), 0);
    dd_enter(until, 0, rdtsc() + dd_ms(5), 0, 0, &e);
    int second = dd_is(&e, EXIT_REASON_CPUID);
    dd_guest(&M, rdtsc() + dd_ms(10), 0);
    u64 later = rdtsc() + dd_ms(40);
    dd_enter(until, 0, later, 0, 0, &e);
    dd_ok[5] = first && earlier && second && dd_is(&e, EXIT_REASON_CPUID) && e.t_return < later;

    /* The rest runs VMs in helper threads (a budget and period of their own) at a higher priority
     * than the root thread, which lowers itself and watches. */
    dd_thread_create(&dd_t[0]);
    if (seL4_TCB_SetPriority(seL4_CapInitThreadTCB, seL4_CapInitThreadTCB, seL4_MaxPrio - 2)) {
        fatal("selfcheck dl: root priority", 0);
    }

    /* 7. no scheduler timer nearby: a helper with a 400 ms budget gets its 5 ms deadline from the
     *    timer the kernel armed for it, not from a scheduler tick */
    dl = dd_thread_start(&dd_t[0], 0, 400000, 800000, 5, 300);
    dd_wait(&dd_t[0], 1000);
    struct dd_thread *t = &dd_t[0];
    dd_late_400 = t->done && t->qual >= dl ? t->qual - dl : 0;
    dd_ok[6] = dd_helper_ok(t, dl) && t->qual - dl <= dd_ms(DD_LATE_MS);

    /* 8. the budget runs out before the deadline: the thread is stopped at the end of its budget
     *    (the root thread runs meanwhile), the deadline exit comes when the next period gives it
     *    the CPU again - and never before the deadline */
    dl = dd_thread_start(&dd_t[0], 0, 3000, 30000, 8, 300);
    u64 root_spins = dd_wait(&dd_t[0], 1000);
    dd_budget_exit_ns = t->done ? ticks_to_ns(t->t_return - t->t_start) : 0;
    dd_ok[7] = dd_helper_ok(t, dl) && t->t_return - t->t_start >= dd_ms(24) && root_spins > 0;
    seL4_TCB_Suspend(t->tcb);

    /* 9. SMP: a VCPU on core 1 with a 40 ms deadline while the root thread's VCPU on core 0 has four
     *    5 ms deadlines: each gets exactly its own exits */
    dd_ok[8] = 1;
    if (bi->numNodes > 1) {
        dd_thread_create(&dd_t[1]);
        t = &dd_t[1];
        u64 dl1 = dd_thread_start(t, 1, 1000000, 1000000, 40, 400);
        while (!__atomic_load_n(&t->started, __ATOMIC_SEQ_CST)) {
        }
        int ok0 = 1;
        for (int i = 0; i < 4; i++) {
            dl = rdtsc() + dd_ms(5);
            dd_guest(&M, dl + dd_ms(200), 0);
            dd_enter(until, 0, dl, 0, 0, &e);
            ok0 &= dd_on_time(&e, dl);
        }
        int early1 = __atomic_load_n(&t->done, __ATOMIC_SEQ_CST) && t->t_return < dl1;
        u64 t0 = rdtsc();
        while (!__atomic_load_n(&t->done, __ATOMIC_SEQ_CST) && rdtsc() - t0 < dd_ms(2000)) {
        }
        dd_smp_late = t->done && t->qual >= dl1 ? t->qual - dl1 : 0;
        dd_ok[8] = ok0 && !early1 && dd_helper_ok(t, dl1) && t->qual - dl1 <= dd_ms(DD_LATE_MS);
        seL4_TCB_Suspend(t->tcb);
    }
    if (seL4_TCB_SetPriority(seL4_CapInitThreadTCB, seL4_CapInitThreadTCB, seL4_MaxPrio)) {
        fatal("selfcheck dl: root priority back", 0);
    }

    res_dd = 1;
    for (int i = 0; i < 10; i++) {
        res_dd &= dd_ok[i];
    }
    rec_begin("selfcheck_dl");
    out_s(",\"ok\":");
    out_s(res_dd ? "true" : "false");
    for (int i = 0; i < 10; i++) {
        out_s(",\"");
        out_s(dd_name[i]);
        out_s("\":");
        out_s(dd_ok[i] ? "true" : "false");
    }
    kv_u("late_max_ns", ticks_to_ns(dd_late_max));
    kv_u("late_400ms_budget_ns", ticks_to_ns(dd_late_400));
    kv_u("budget_3ms_exit_after_ns", dd_budget_exit_ns);
    if (bi->numNodes > 1) {
        kv_u("smp_core1_late_ns", ticks_to_ns(dd_smp_late));
    }
    kv_u("tolerance_ms", DD_LATE_MS);
    out_s(",\"message_ppc\":\"");
    out_x(dd_msg.mr1);
    out_s("\",\"message_deadline_mr\":\"");
    out_x(dd_msg.mr26);
    out_s("\",\"message_interrupt_info\":\"");
    out_x(dd_msg.irq);
    out_s("\"");
    kv_u("message_instruction_len", dd_msg.len);
    kv_u("root_vmenters", dd_runs);
    rec_end();
}
#endif /* CONFIG_X86_VTX_DEADLINE */

/* ---------- dirty log of guest memory (seL4_X86_EPTPML4_DirtyLog, kernel-patches/vtx/0006) ---------- */

#ifndef G1_NO_DIRTYLOG
/* The checks are the nine dirty-log checks of tests/svm/vmm.c (AMD NPT, QEMU TCG) on the EPT of
 * the root thread's VM, plus one for the Intel-only STOP/START flags.
 * Under nested virtualisation (QEMU+KVM) the accessed/dirty flags of our EPT are set by the
 * host's KVM, which emulates them while it builds its shadow of our EPT: the checks then test
 * the kernel's side (which bit, the EPT pointer, windows, clearing, INVEPT being issued) and
 * KVM's emulation, NOT the CPU's own flag updates and TLB behaviour. The checks marked [TLB]
 * are the ones that can only fail on hardware. */
#define GPA_DT 0x30000000ul          /* test area: 64 MiB */
#define GPA_DT_FAR (GPA_DT + 0x805000ul)
#define GPA_DT_LARGE (GPA_DT + 0x1000000ul)
#define GPA_DL 0x40000000ul          /* 1 GiB of 4 KiB pages for the measurement */
#define DL_PAGES 262144ul
#define DL_ROUNDS 20ul
#define DL_ROUNDS_FULL 8ul

struct dl {
    seL4_X86_EPTPML4_DirtyLog_t r;
    u64 bits[SEL4_X86_DIRTY_LOG_MAX_PAGES / 64];
};
static struct dl dl;

static inline u64 popcount64(u64 x)
{
    x = x - ((x >> 1) & 0x5555555555555555ul);
    x = (x & 0x3333333333333333ul) + ((x >> 2) & 0x3333333333333333ul);
    x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0ful;
    return (x * 0x0101010101010101ul) >> 56;
}
static u64 dl_checks, dl_failed, dl_failed_mask, dl_pt_pages;
static int res_dl = -1; /* -1: not run, 0: all checks passed, n: n checks failed */
static const char *dl_why;

static void dl_call(u64 gpa, u64 pages, u64 flags)
{
    dl.r = seL4_X86_EPTPML4_DirtyLog(M.ept, gpa, pages, flags);
    if (dl.r.error) {
        fatal("DirtyLog", dl.r.error);
    }
    if (dl.r.count > SEL4_X86_DIRTY_LOG_MAX_PAGES) {
        fatal("DirtyLog window", dl.r.count);
    }
    for (u64 i = 0; i < (dl.r.count + 63) / 64; i++) {
        dl.bits[i] = seL4_GetMR(SEL4_X86_DIRTY_LOG_HDR_WORDS + i);
    }
}
static int dl_is(u64 gpa)
{
    u64 i = (gpa - dl.r.base) >> 12;
    return gpa >= dl.r.base && i < dl.r.count && ((dl.bits[i / 64] >> (i % 64)) & 1);
}
static u64 dl_popcount(void)
{
    u64 n = 0;
    for (u64 i = 0; i < (dl.r.count + 63) / 64; i++) {
        n += popcount64(dl.bits[i]);
    }
    return n;
}

/* The whole range, window by window, as a VMM reads it (every word of the bitmap is looked
 * at). Returns the number of dirty pages; *calls: kernel calls it took. */
static u64 dl_pass(u64 gpa, u64 pages, u64 flags, u64 *calls)
{
    u64 end = gpa + (pages << 12), dirty = 0, n = 0;
    while (gpa < end) {
        seL4_X86_EPTPML4_DirtyLog_t r = seL4_X86_EPTPML4_DirtyLog(M.ept, gpa, (end - gpa) >> 12, flags);
        if (r.error || r.next <= gpa) {
            fatal("DirtyLog pass", r.error);
        }
        u64 seen = 0;
        for (u64 i = 0; i < (r.count + 63) / 64; i++) {
            seen += popcount64(seL4_GetMR(SEL4_X86_DIRTY_LOG_HDR_WORDS + i));
        }
        if (seen != r.dirty) {
            fatal("DirtyLog pass: bitmap and count differ", r.base);
        }
        dirty += r.dirty;
        gpa = r.next;
        n++;
    }
    if (calls) {
        *calls = n;
    }
    return dirty;
}

/* The guest writes (or only reads) one quadword in each of `count` pages, `stride` bytes apart */
static void dl_guest(const char *label, u64 first, u64 stride, u64 count)
{
    seL4_VCPUContext c = {0};
    c.ebx = first;
    c.ecx = stride;
    c.esi = count;
    if (seL4_X86_VCPU_WriteRegisters(M.vcpu, &c)) {
        fatal("WriteRegisters", 0);
    }
    u64 rip = GUEST_RIP(label), reason;
    u64 r = vm_enter(&rip, &reason);
    if (r != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
        bad_exit("dirty log guest", r, reason, rip);
    }
}

static void dl_check(int ok, const char *what)
{
    if (!ok) {
        dl_failed++;
        dl_failed_mask |= 1ul << dl_checks;
        out_s("G1 # dirty log check FAILED: ");
        out_s(what);
        out_c('\n');
    }
    dl_checks++;
}

static seL4_CPtr dl_frame_at(u64 gpa, seL4_Word type)
{
    seL4_CPtr f = alloc_obj(type, 0);
    if (seL4_X86_Page_MapEPT(f, M.ept, gpa, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("dirty log: map", gpa);
    }
    return f;
}

static void selfcheck_dirtylog(void)
{
    const u64 mb = 1ul << 20;
    /* is the invocation there at all (a CPU without EPT accessed/dirty flags)? */
    seL4_X86_EPTPML4_DirtyLog_t probe = seL4_X86_EPTPML4_DirtyLog(M.ept, 0, 1, 0);
    if (probe.error) {
        dl_why = probe.error == seL4_IllegalOperation ? "this CPU has no EPT accessed/dirty flags" : "DirtyLog fails";
        rec_begin("selfcheck_dirtylog");
        out_s(",\"available\":false,\"why\":\"");
        out_s(dl_why);
        out_s("\"");
        kv_u("error", probe.error);
        rec_end();
        return;
    }
    /* the test area: two pages, a page 8 MiB further (nothing in between), a 2 MiB frame */
    seL4_CPtr pt = alloc_objs(seL4_X86_EPTPTObject, 0, 2);
    if (seL4_X86_EPTPT_Map(pt, M.ept, GPA_DT, seL4_X86_EPT_Default_VMAttributes) ||
        seL4_X86_EPTPT_Map(pt + 1, M.ept, GPA_DT + 8 * mb, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("dirty log: ept pt", 0);
    }
    const u64 A = GPA_DT, B = GPA_DT + 0x1000;
    dl_frame_at(A, seL4_X86_4K);
    dl_frame_at(B, seL4_X86_4K);
    dl_frame_at(GPA_DT_FAR, seL4_X86_4K);
    dl_frame_at(GPA_DT_LARGE, seL4_X86_LargePageObject);
    dl_pass(0, 512, SEL4_X86_DIRTY_LOG_CLEAR, 0);
    dl_pass(GPA_DT, (64 * mb) >> 12, SEL4_X86_DIRTY_LOG_CLEAR, 0);

    dl_guest(g1_guest_writes, A, 4096, 1);
    dl_call(GPA_DT, (64 * mb) >> 12, 0);
    int c1 = dl.r.base == GPA_DT && dl.r.count == SEL4_X86_DIRTY_LOG_MAX_PAGES &&
             dl.r.next == GPA_DT + (dl.r.count << 12) && dl_is(A) && !dl_is(B) && dl.r.dirty == 1 && dl_popcount() == 1;
    dl_call(0, 512, 0);
    dl_check(c1 && !dl_is(GPA_CODE) && dl.r.dirty == dl_popcount(),
             "page written by the guest is dirty, the next and the executed page are clean, window and count as specified");

    dl_call(GPA_DT, 512, SEL4_X86_DIRTY_LOG_CLEAR);
    int had = dl_is(A) && dl.r.count == 512 && dl.r.dirty == 1;
    dl_call(GPA_DT, 512, 0);
    dl_check(had && dl.r.dirty == 0, "read-and-clear reports the page once, then the range is clean");

    dl_pass(0, 512, SEL4_X86_DIRTY_LOG_CLEAR, 0);
    dl_guest(g1_guest_reads, A, 4096, 2);
    dl_call(GPA_DT, 512, 0);
    int clean = dl.r.dirty == 0;
    dl_call(0, 512, 0);
    /* pages of the guest's own page tables are dirty after any run: walking them counts as a write */
    dl_pt_pages = dl.r.dirty;
    dl_check(clean && !dl_is(GPA_CODE) && !dl_is(GPA_DATA), "a guest run that only reads leaves the pages it read and its code clean");

    dl_guest(g1_guest_writes, A, 4096, 1);
    dl_call(GPA_DT, 512, 0);
    dl_check(dl_is(A) && dl.r.dirty == 1, "[TLB] a write after the clear marks the page dirty again");

    dl_pass(GPA_DT, (64 * mb) >> 12, SEL4_X86_DIRTY_LOG_CLEAR, 0);
    dl_guest(g1_guest_writes, GPA_DT_FAR, 4096, 1);
    dl_call(GPA_DT + 4 * mb, (60 * mb) >> 12, SEL4_X86_DIRTY_LOG_CLEAR);
    int one = dl.r.base == GPA_DT + 8 * mb && dl.r.dirty == 1 && dl_is(GPA_DT_FAR);
    dl_call(GPA_DT + 2 * mb, (6 * mb) >> 12, 0);
    dl_check(one && dl.r.count == 0 && dl.r.next == GPA_DT + 8 * mb,
             "ranges without page tables are skipped; exactly the one written page is reported");

    dl_call(GPA_DT_LARGE, 512, 0);
    int fresh = dl.r.base == GPA_DT_LARGE && dl.r.count == 512 && dl.r.dirty == 0;
    dl_guest(g1_guest_writes, GPA_DT_LARGE + 0x3000, 4096, 1);
    dl_call(GPA_DT_LARGE, 256, SEL4_X86_DIRTY_LOG_CLEAR);
    int half1 = dl.r.dirty == 256 && dl_popcount() == 256;
    dl_call(GPA_DT_LARGE + mb, 256, SEL4_X86_DIRTY_LOG_CLEAR);
    int half2 = dl.r.dirty == 256 && dl.r.base == GPA_DT_LARGE + mb;
    dl_call(GPA_DT_LARGE, 512, 0);
    dl_check(fresh && half1 && half2 && dl.r.dirty == 0,
             "a 2 MiB mapping reports all 512 pages and is cleared only by the window that reaches its end");

    dl_guest(g1_guest_writes, GPA_DT_LARGE + 0x7000, 4096, 1);
    dl_call(GPA_DT_LARGE, 512, 0);
    dl_check(dl.r.dirty == 512, "[TLB] a 2 MiB mapping is dirty again after a write following the clear");

    seL4_CPtr unassigned = alloc_obj(seL4_X86_EPTPML4Object, 0);
    int e1 = seL4_X86_EPTPML4_DirtyLog(M.ept, 0x1800, 1, 0).error;
    int e2 = seL4_X86_EPTPML4_DirtyLog(M.ept, 0, 0, 0).error;
    int e3 = seL4_X86_EPTPML4_DirtyLog(M.ept, 1ul << 48, 1, 0).error;
    /* 16: the first flag nobody defines (8 is SEL4_X86_DIRTY_LOG_WRITE_PROTECT since kernel-patches/svm/0015:
     * with 8 here the call succeeded and took the write permission from the guest's own page tables) */
    int e4 = seL4_X86_EPTPML4_DirtyLog(M.ept, 0, 512, 16).error;
    int e5 = seL4_X86_EPTPML4_DirtyLog(unassigned, 0, 512, 0).error;
    int e6 = seL4_X86_EPTPML4_DirtyLog(M.ept, 0, 512, SEL4_X86_DIRTY_LOG_STOP | SEL4_X86_DIRTY_LOG_START).error;
    dl_check(e1 == seL4_AlignmentError && e2 == seL4_RangeError && e3 == seL4_RangeError && e4 == seL4_InvalidArgument &&
             e5 == seL4_InvalidCapability && e6 == seL4_InvalidArgument,
             "unaligned address, empty or out-of-range range, unknown flag, STOP with START, unassigned root refused");

    /* any other invocation of the root capability is refused (in seL4 16.0.0 it halted the kernel) */
    seL4_Word m0 = 0, m1 = 0, m2 = 0, m3 = 0;
    seL4_MessageInfo_t other = seL4_CallWithMRs(M.ept, seL4_MessageInfo_new(X86PageUnmap, 0, 0, 0), &m0, &m1, &m2, &m3);
    dl_check(seL4_MessageInfo_get_label(other) == seL4_IllegalOperation,
             "another invocation of the EPT root capability is an illegal operation");

    /* Intel only: recording switched off and on for this guest */
    dl_pass(GPA_DT, 512, SEL4_X86_DIRTY_LOG_CLEAR, 0);
    dl_call(GPA_DT, 512, SEL4_X86_DIRTY_LOG_STOP);
    dl_guest(g1_guest_writes, A, 4096, 2);
    dl_call(GPA_DT, 512, 0);
    int off = dl.r.dirty == 0;
    dl_call(GPA_DT, 512, SEL4_X86_DIRTY_LOG_START);
    dl_guest(g1_guest_writes, B, 4096, 1);
    dl_call(GPA_DT, 512, 0);
    dl_check(off && dl.r.dirty == 1 && dl_is(B) && !dl_is(A),
             "STOP: writes are not recorded; START: they are again");

    res_dl = (int)dl_failed;
    rec_begin("selfcheck_dirtylog");
    out_s(",\"available\":true");
    kv_u("checks", dl_checks);
    kv_u("failed", dl_failed);
    kv_u("failed_mask", dl_failed_mask);
    kv_u("guest_page_table_pages_dirty_after_a_read_only_run", dl_pt_pages);
    kv_u("window_pages_max", SEL4_X86_DIRTY_LOG_MAX_PAGES);
    rec_end();
}

static u64 dl_s[DL_ROUNDS], dl_g[DL_ROUNDS];
static u64 res_dl_calls, res_dl_guest_ns[2];

/* One pass of the dirty log (read and clear) over 1 GiB of guest memory mapped with 4 KiB
 * pages, with no page, every 100th page and every page written by the guest since the last
 * pass. Also what the guest pays to write the pages again after a clear (the cached
 * translations are gone and the CPU sets D on the first write to each page). */
static void bench_dirtylog(void)
{
    if (res_dl < 0) {
        return;
    }
    stage("dirty log: 1 GiB of guest memory in 4 KiB pages (262144 frames)");
    seL4_CPtr pd = alloc_obj(seL4_X86_EPTPDObject, 0);
    if (seL4_X86_EPTPD_Map(pd, M.ept, GPA_DL, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("dirty log: ept pd", 0);
    }
    for (u64 i = 0; i < DL_PAGES; i += 512) {
        seL4_CPtr pt = alloc_obj(seL4_X86_EPTPTObject, 0);
        if (seL4_X86_EPTPT_Map(pt, M.ept, GPA_DL + i * 4096, seL4_X86_EPT_Default_VMAttributes)) {
            fatal("dirty log: ept pt", i);
        }
    }
    seL4_CPtr frames = alloc_objs(seL4_X86_4K, 0, DL_PAGES);
    for (u64 i = 0; i < DL_PAGES; i++) {
        if (seL4_X86_Page_MapEPT(frames + i, M.ept, GPA_DL + i * 4096, seL4_ReadWrite,
                                 seL4_X86_EPT_Default_VMAttributes)) {
            fatal("dirty log: map", i);
        }
    }
    /* touch everything once, then start clean */
    dl_guest(g1_guest_writes, GPA_DL, 4096, DL_PAGES);
    if (dl_pass(GPA_DL, DL_PAGES, SEL4_X86_DIRTY_LOG_CLEAR, &res_dl_calls) != DL_PAGES) {
        fatal("dirty log: not every written page was reported", 0);
    }
    static const struct {
        const char *name, *guest_name;
        u64 stride_pages, rounds;
    } run[3] = {
        {"dirtylog_1g_clean", 0, 0, DL_ROUNDS},
        {"dirtylog_1g_1pct", "dirty_guest_write_1pct", 100, DL_ROUNDS},
        {"dirtylog_1g_100pct", "dirty_guest_write_100pct", 1, DL_ROUNDS_FULL},
    };
    for (u64 k = 0; k < 3; k++) {
        stage(run[k].name);
        u64 want = run[k].stride_pages ? (DL_PAGES + run[k].stride_pages - 1) / run[k].stride_pages : 0;
        for (u64 i = 0; i < run[k].rounds; i++) {
            if (want) {
                u64 g0 = rdtsc();
                dl_guest(g1_guest_writes, GPA_DL, run[k].stride_pages * 4096, want);
                dl_g[i] = (rdtsc() - g0) / want; /* per page written */
            }
            u64 t0 = rdtsc();
            u64 got = dl_pass(GPA_DL, DL_PAGES, SEL4_X86_DIRTY_LOG_CLEAR, 0);
            dl_s[i] = rdtsc() - t0;
            if (got != want) {
                out_s("G1 # dirty log: pages reported ");
                out_u(got);
                out_s(", written ");
                out_u(want);
                out_c('\n');
                fatal("dirty log: wrong number of dirty pages", got);
            }
        }
        rec_begin(run[k].name);
        kv_u("pages", DL_PAGES);
        kv_u("dirty_pages", want);
        kv_u("kernel_calls", res_dl_calls);
        rec_stats(dl_s, run[k].rounds);
        rec_end();
        if (want) {
            rec_table = 0;
            rec_begin(run[k].guest_name);
            out_s(",\"per\":\"page written by the guest after a clear (one VM entry for all of them)\"");
            rec_stats(dl_g, run[k].rounds);
            res_dl_guest_ns[k - 1] = ticks_to_ns(dl_g[(run[k].rounds - 1) / 2]);
            rec_end();
            rec_table = 1;
        }
    }
}

/* Switch the recording (EPT accessed/dirty flags) of the root thread's VM off or on */
static void dl_switch(int on)
{
    if (res_dl >= 0) {
        dl_call(0, 1, on ? SEL4_X86_DIRTY_LOG_START : SEL4_X86_DIRTY_LOG_STOP);
    }
}
#else
static int res_dl = -1;
static const char *dl_why = "kernel without kernel-patches/vtx";
static u64 res_dl_calls, res_dl_guest_ns[2], dl_checks;
static void selfcheck_dirtylog(void) {}
static void bench_dirtylog(void) {}
static void dl_switch(int on) {}
#endif

/* ---------- taking guest memory back: Revoke of a 2 MiB chunk, and issuing it again ---------- */

/* The VM manager hands guest RAM out in chunks of 2 MiB (an untyped each) and destroys a VM by
 * revoking them (docs/M1_REPORT.md): a VM of 64 GiB is 32 768 chunks. What one chunk costs:
 *   revoke_2m_4k           the chunk is 512 frames of 4 KiB, all mapped in a live EPT:
 *                          seL4_CNode_Revoke of the untyped deletes 512 capabilities, and each
 *                          deletion unmaps its page and flushes the guest's translations
 *   revoke_2m_4k_dead_ept  the same after the EPT root was deleted (how a VM should be
 *                          destroyed: VCPU and EPT root first, then the memory): the frames no
 *                          longer have a mapping to undo
 *   revoke_2m_large        the chunk is one 2 MiB frame mapped in a live EPT
 *   retype_2m_4k           issuing the chunk again as 512 frames: the first Retype after a
 *   retype_2m_large        Revoke resets the untyped, which is where the kernel zeroes the
 *                          2 MiB (in pieces of 2^CONFIG_RESET_CHUNK_BITS bytes)
 * RV_CHUNKS chunks in turn (64 MiB: more than the cache), RV_ROUNDS rounds after one round
 * that is not counted (a fresh untyped is not reset). */
#define RV_CHUNKS 32ul
#define RV_ROUNDS 4ul
#define RV_N (RV_CHUNKS * RV_ROUNDS)
#define GPA_REVOKE_4K 0x20000000ul
#define GPA_REVOKE_2M 0x28000000ul
static u64 rv_revoke[RV_N], rv_retype[RV_N];
static seL4_CPtr rv_ut, rv_slots;

static void rv_retype_4k(u64 c, u64 *ticks)
{
    u64 t0 = rdtsc();
    for (u64 done = 0; done < 512; done += CONFIG_RETYPE_FAN_OUT_LIMIT) {
        u64 n = 512 - done > CONFIG_RETYPE_FAN_OUT_LIMIT ? CONFIG_RETYPE_FAN_OUT_LIMIT : 512 - done;
        if (seL4_Untyped_Retype(rv_ut + c, seL4_X86_4K, 0, seL4_CapInitThreadCNode, 0, 0, rv_slots + c * 512 + done,
                                n)) {
            fatal("revoke bench: retype 4k of chunk", c);
        }
    }
    *ticks = rdtsc() - t0;
}

static void rv_map_4k(u64 c, seL4_CPtr ept)
{
    for (u64 i = 0; i < 512; i++) {
        if (seL4_X86_Page_MapEPT(rv_slots + c * 512 + i, ept, GPA_REVOKE_4K + (c * 512 + i) * 4096, seL4_ReadWrite,
                                 seL4_X86_EPT_Default_VMAttributes)) {
            fatal("revoke bench: map 4k of chunk", c);
        }
    }
}

static void rv_revoke_chunk(u64 c, u64 *ticks)
{
    u64 t0 = rdtsc();
    if (seL4_CNode_Revoke(seL4_CapInitThreadCNode, rv_ut + c, seL4_WordBits)) {
        fatal("revoke bench: revoke of chunk", c);
    }
    *ticks = rdtsc() - t0;
}

/* EPT page tables for the RV_CHUNKS * 2 MiB at GPA_REVOKE_4K in the EPT `ept` */
static void rv_page_tables(seL4_CPtr ept)
{
    for (u64 c = 0; c < RV_CHUNKS; c++) {
        seL4_CPtr pt = alloc_obj(seL4_X86_EPTPTObject, 0);
        if (seL4_X86_EPTPT_Map(pt, ept, GPA_REVOKE_4K + (c << 21), seL4_X86_EPT_Default_VMAttributes)) {
            fatal("revoke bench: ept pt", c);
        }
    }
}

static void bench_revoke(void)
{
    u64 dummy;
    rv_ut = alloc_objs(seL4_UntypedObject, 21, RV_CHUNKS);
    if (slot_next + RV_CHUNKS * 512 > slot_end) {
        fatal("out of cnode slots", slot_next);
    }
    rv_slots = slot_next;
    slot_next += RV_CHUNKS * 512;

    stage("revoke_2m_4k: 512 frames of 4 KiB mapped in a live EPT");
    rv_page_tables(M.ept);
    for (u64 r = 0; r <= RV_ROUNDS; r++) {
        for (u64 c = 0; c < RV_CHUNKS; c++) {
            u64 *rt = r ? &rv_retype[(r - 1) * RV_CHUNKS + c] : &dummy;
            u64 *rv = r ? &rv_revoke[(r - 1) * RV_CHUNKS + c] : &dummy;
            rv_retype_4k(c, rt);
            rv_map_4k(c, M.ept);
            rv_revoke_chunk(c, rv);
        }
    }
    report("revoke_2m_4k", rv_revoke, RV_N);
    report("retype_2m_4k", rv_retype, RV_N);

    stage("revoke_2m_4k_dead_ept: the same after the EPT root was deleted");
    for (u64 r = 0; r < RV_ROUNDS; r++) {
        /* a throw-away EPT with all chunks mapped */
        seL4_CPtr ept = alloc_obj(seL4_X86_EPTPML4Object, 0);
        seL4_CPtr pdpt = alloc_obj(seL4_X86_EPTPDPTObject, 0);
        seL4_CPtr pd = alloc_obj(seL4_X86_EPTPDObject, 0);
        if (seL4_X86_ASIDPool_Assign(seL4_CapInitThreadASIDPool, ept) ||
            seL4_X86_EPTPDPT_Map(pdpt, ept, 0, seL4_X86_EPT_Default_VMAttributes) ||
            seL4_X86_EPTPD_Map(pd, ept, 0, seL4_X86_EPT_Default_VMAttributes)) {
            fatal("revoke bench: throw-away ept", r);
        }
        rv_page_tables(ept);
        for (u64 c = 0; c < RV_CHUNKS; c++) {
            rv_retype_4k(c, &dummy);
            rv_map_4k(c, ept);
        }
        if (seL4_CNode_Delete(seL4_CapInitThreadCNode, ept, seL4_WordBits)) {
            fatal("revoke bench: delete ept root", r);
        }
        for (u64 c = 0; c < RV_CHUNKS; c++) {
            rv_revoke_chunk(c, &rv_revoke[r * RV_CHUNKS + c]);
        }
    }
    report("revoke_2m_4k_dead_ept", rv_revoke, RV_N);

    stage("revoke_2m_large: one frame of 2 MiB mapped in a live EPT");
    for (u64 r = 0; r <= RV_ROUNDS; r++) {
        for (u64 c = 0; c < RV_CHUNKS; c++) {
            u64 t0 = rdtsc();
            if (seL4_Untyped_Retype(rv_ut + c, seL4_X86_LargePageObject, 0, seL4_CapInitThreadCNode, 0, 0,
                                    rv_slots + c * 512, 1)) {
                fatal("revoke bench: retype 2m of chunk", c);
            }
            u64 t1 = rdtsc();
            if (seL4_X86_Page_MapEPT(rv_slots + c * 512, M.ept, GPA_REVOKE_2M + (c << 21), seL4_ReadWrite,
                                     seL4_X86_EPT_Default_VMAttributes)) {
                fatal("revoke bench: map 2m of chunk", c);
            }
            u64 rv;
            rv_revoke_chunk(c, &rv);
            if (r) {
                rv_retype[(r - 1) * RV_CHUNKS + c] = t1 - t0;
                rv_revoke[(r - 1) * RV_CHUNKS + c] = rv;
            }
        }
    }
    report("revoke_2m_large", rv_revoke, RV_N);
    report("retype_2m_large", rv_retype, RV_N);
}

/* ---------- MCS budget accuracy ---------- */

/* A thread with a budget and a period spins reading the TSC and records how long it ran each
 * time (a burst) and how long it was away (a gap). Two kinds of thread:
 *   user   spins in the root task's address space (budget_worker)
 *   vcpu   spins inside a guest (g1_guest_spin): the thread whose budget ends is in VMX
 *          non-root mode, as the vCPU thread of a client VM is, and the timer interrupt that
 *          ends its budget arrives through a VM exit
 * Both write the same record area: a header page, a page of bursts, a page of gaps. For the
 * guest it is three pages of guest memory that the root task also maps. */
#define BR_MAX 512 /* bursts per run: one page of u64 */
#define BR_EV 96
#define GPA_REC 0x8000ul /* the record area of the guest: 3 pages */
struct br_area {
    /* header page; the first six fields are known to g1/guest.S */
    u64 want;
    volatile u64 n;
    u64 gap_ticks, hic_ticks;
    u64 hic_n, hic_max;
    /* trace (user threads only): the first discontinuities of the run, small and large, as
     * (time since the worker started, length): where inside a period a burst was cut */
    u64 t_first, ev_n, ev_at[BR_EV], ev_len[BR_EV];
    char pad[4096 - 8 * (8 + 2 * BR_EV)];
    u64 burst[BR_MAX], gap[BR_MAX];
};
_Static_assert(sizeof(struct br_area) == 3 * 4096, "record area is three pages");
static struct br_area br_user __attribute__((aligned(4096)));
static struct br_area *br; /* the area of the running worker */
static seL4_CPtr br_done, br_park;
static char br_stack[8192] __attribute__((aligned(16)));
static struct vm br_vm;
static volatile u64 br_vm_result, br_vm_reason;

/* Spins reading the TSC. A jump of more than gap_ticks between two reads means the thread was
 * off the CPU (out of budget): the burst that just ended and the gap are recorded. Smaller
 * jumps above hic_ticks (interrupts, or the host under nested virtualisation) are counted.
 * (seL4_Signal/seL4_Wait only use message registers 0-3, which travel in CPU registers.) */
static void budget_worker(void)
{
    struct br_area *a = br;
    u64 last = rdtsc_fast(), start = last;
    a->t_first = last;
    while (a->n < a->want) {
        u64 now = rdtsc_fast();
        u64 d = now - last;
        if (d > a->hic_ticks) {
            if (a->ev_n < BR_EV) {
                a->ev_at[a->ev_n] = last - a->t_first;
                a->ev_len[a->ev_n] = d;
                a->ev_n++;
            }
            if (d > a->gap_ticks) {
                a->burst[a->n] = last - start;
                a->gap[a->n] = d;
                a->n++;
                start = now;
            } else {
                a->hic_n++;
                if (d > a->hic_max) {
                    a->hic_max = d;
                }
            }
        }
        last = now;
    }
    seL4_Signal(br_done);
    for (;;) {
        seL4_Wait(br_park, 0);
    }
}

/* The same loop runs in the guest (g1_guest_spin); the guest ends with CPUID. */
static void budget_vcpu_worker(void)
{
    u64 rip = GUEST_RIP(g1_guest_spin), reason = 0;
    br_vm_result = vm_enter(&rip, &reason);
    br_vm_reason = reason;
    seL4_Signal(br_done);
    for (;;) {
        seL4_Wait(br_park, 0);
    }
}

#define BUDGET_VCPU 1u
#define MAX_RES_BUDGET 6
static struct res_budget {
    const char *name;
    u64 budget_us, n, p50_ns, p50_real_ns, short_n, late_n, over_n, share_ppm, hic_n;
    i64 err_min_ns, err_max_ns;
} res_budget[MAX_RES_BUDGET];
static u64 n_res_budget;

/* extra_refills: refills of the scheduling context beyond the two every one has (the kernel
 * splits a budget into refills when it is used in pieces or overrun). */
static void bench_budget(const char *name, u64 budget_us, u64 period_us, u64 n, u64 extra_refills, unsigned flags)
{
    const u64 skip = 2; /* the first bursts start somewhere inside a period */
    if (n + skip > BR_MAX) {
        n = BR_MAX - skip;
    }
    seL4_CPtr tcb = alloc_obj(seL4_TCBObject, 0);
    /* 16 bytes per refill; 1 KiB holds far more than the 8 or so asked for */
    seL4_CPtr sc = alloc_obj(seL4_SchedContextObject, extra_refills ? 10 : seL4_MinSchedContextBits);
    seL4_CPtr ipc_frame = alloc_obj(seL4_X86_4K, 0);
    void *ipc_buf = vmm_map(ipc_frame);
    if (seL4_TCB_Configure(tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)ipc_buf,
                           ipc_frame)) {
        fatal("budget thread setup", budget_us);
    }
    if (flags & BUDGET_VCPU) {
        vm_create(&br_vm, tcb);
        br = (struct br_area *)guest_page(&br_vm, GPA_REC);
        if ((char *)guest_page(&br_vm, GPA_REC + 0x1000) != (char *)br + 0x1000 ||
            (char *)guest_page(&br_vm, GPA_REC + 0x2000) != (char *)br + 0x2000) {
            fatal("record area of the guest is not contiguous", 0);
        }
        set_rbx(&br_vm, GPA_REC);
    } else {
        br = &br_user;
    }
    memset(br, 0, sizeof(*br));
    br->want = n + skip;
    br->gap_ticks = 500 * tsc_mhz; /* 0.5 ms */
    br->hic_ticks = 5 * tsc_mhz;   /* 5 us */
    if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start, sc, budget_us, period_us, extra_refills, 0, 0) ||
        seL4_TCB_SetSchedParams(tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, sc, 0)) {
        fatal("budget thread sched", budget_us);
    }
    seL4_UserContext ctx = {0};
    ctx.rip = (flags & BUDGET_VCPU) ? (u64)budget_vcpu_worker : (u64)budget_worker;
    ctx.rsp = ((u64)br_stack + sizeof(br_stack)) - 8;
    ctx.rflags = 0x202;
    if (seL4_TCB_WriteRegisters(tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("budget thread start", 0);
    }
    seL4_Wait(br_done, 0);
    seL4_TCB_Suspend(tcb);
    if ((flags & BUDGET_VCPU) && (br_vm_result != SEL4_VMENTER_RESULT_FAULT || br_vm_reason != EXIT_REASON_CPUID)) {
        fatal("budget guest: exit reason", br_vm_reason);
    }

    u64 *burst = br->burst + skip, *gap = br->gap + skip;
    u64 budget_ticks = budget_us * tsc_mhz;
    /* a burst cut short: more than 2 % of the budget (at least 100 us) is missing */
    u64 short_ticks = budget_ticks / 50 > 100 * tsc_mhz ? budget_ticks / 50 : 100 * tsc_mhz;
    /* the thread came back late: off the CPU for more than 5/4 of (period - budget) */
    u64 late_ticks = (period_us - budget_us) * tsc_mhz * 5 / 4;
    i64 err_min = 0, err_max = 0;
    u64 short_n = 0, late_n = 0, over_n = 0, on = 0, total = 0;
    for (u64 i = 0; i < n; i++) {
        i64 e = (i64)burst[i] - (i64)budget_ticks;
        if (i == 0 || e < err_min) {
            err_min = e;
        }
        if (i == 0 || e > err_max) {
            err_max = e;
        }
        short_n += burst[i] + short_ticks < budget_ticks;
        over_n += burst[i] > budget_ticks;
        late_n += gap[i] > late_ticks;
        on += burst[i];
        total += burst[i] + gap[i];
    }
    u64 share_ppm = total ? on * 1000 / (total / 1000) : 0;

    rec_begin(name);
    out_s(",\"thread\":\"");
    out_s((flags & BUDGET_VCPU) ? "vcpu" : "user");
    out_c('"');
    kv_u("extra_refills", extra_refills);
    kv_u("budget_ns", budget_us * 1000);
    kv_u("period_ns", period_us * 1000);
    /* in the order they happened (rec_stats below sorts the bursts) */
    out_s(",\"bursts_ns\":[");
    for (u64 i = 0; i < n; i++) {
        if (i) {
            out_c(',');
        }
        out_u(ticks_to_ns(burst[i]));
    }
    out_s("],\"gaps_ns\":[");
    for (u64 i = 0; i < n; i++) {
        if (i) {
            out_c(',');
        }
        out_u(ticks_to_ns(gap[i]));
    }
    out_c(']');
    rec_stats(burst, n);
    u64 p50_ticks = burst[(n - 1) * 50 / 100];
    out_s(",\"error_ns\":{\"min\":");
    out_i(err_min * 1000 / (i64)tsc_mhz);
    out_s(",\"max\":");
    out_i(err_max * 1000 / (i64)tsc_mhz);
    out_c('}');
    kv_u("p50_by_hpet_ns", ticks_to_real_ns(p50_ticks));
    kv_u("bursts_short", short_n);
    kv_u("bursts_over_budget", over_n);
    kv_u("gaps_late", late_n);
    kv_u("cpu_share_ppm", share_ppm);
    kv_u("cpu_share_configured_ppm", budget_us * 1000000 / period_us);
    sort_u64(gap, n);
    kv_u("off_cpu_p50_ns", ticks_to_ns(gap[(n - 1) / 2]));
    kv_u("off_cpu_max_ns", ticks_to_ns(gap[n - 1]));
    kv_u("interruptions_over_5us", br->hic_n);
    kv_u("interruption_max_ns", ticks_to_ns(br->hic_max));
    rec_end();
    if (n_res_budget < MAX_RES_BUDGET) {
        res_budget[n_res_budget++] = (struct res_budget) {
            .name = name, .budget_us = budget_us, .n = n, .p50_ns = ticks_to_ns(p50_ticks),
            .p50_real_ns = ticks_to_real_ns(p50_ticks), .short_n = short_n, .late_n = late_n, .over_n = over_n,
            .share_ppm = share_ppm, .hic_n = br->hic_n, .err_min_ns = err_min * 1000 / (i64)tsc_mhz,
            .err_max_ns = err_max * 1000 / (i64)tsc_mhz,
        };
    }
    if (br->ev_n) {
        /* the trace, a record of its own: [time since the worker started, length] in ns */
        rec_begin(name);
        out_s(",\"trace\":true,\"events_ns\":[");
        for (u64 i = 0; i < br->ev_n; i++) {
            if (i) {
                out_c(',');
            }
            out_c('[');
            out_u(ticks_to_ns(br->ev_at[i]));
            out_c(',');
            out_u(ticks_to_ns(br->ev_len[i]));
            out_c(']');
        }
        out_s("]");
        rec_end();
    }
}

/* ---------- big kernel lock: k cores at once ---------- */

/* seL4 SMP has one lock for the whole kernel, and every VM exit that reaches the VMM passes
 * through it. k threads on k cores, each with a VM of its own, run one of two loads for a
 * fixed time:
 *   cpuid    CPUID exits: the shortest path through the kernel (the lock is held briefly)
 *   eptmap   the lazy-page cycle: EPT violation -> the VMM maps a frame (Page_MapEPT) ->
 *            VMEnter, over a window of SCALE_WIN pages; when the window is full the guest
 *            says so (VMCALL) and the VMM unmaps it (SCALE_WIN x Page_Unmap). Counted: pages
 *            mapped. Per page: two kernel entries with the lock held longer (VMEnter with the
 *            exit, Page_MapEPT) plus one Page_Unmap. Close to many VMs being woken lazily at once.
 *   mixed    even cores run cpuid, odd cores eptmap
 * Reported: events per second for k = 1..N and the share of linear scaling (the rate of one
 * core alone times k; for mixed, every core against its own load alone on core 0). */
#define SCALE_MS 1000ul
#define SCALE_WIN 256ul
#define GPA_SCALE 0x18000000ul
enum { SCALE_CPUID, SCALE_EPTMAP, SCALE_MIXED, SCALE_LOADS };
static const char *const scale_names[SCALE_LOADS] = {"biglock_cpuid", "biglock_eptmap", "biglock_mixed"};
static struct scale_w {
    struct vm vm;
    seL4_CPtr tcb, sc, start, done_badged, frames;
    seL4_IPCBuffer *ipc;
    volatile u64 count, bad, load, stale;
    u64 pos; /* pages of the window that are mapped */
    char stack[4096] __attribute__((aligned(16)));
} sw[MAX_CORES];
static volatile u64 scale_t0, scale_t1;
/* events per second; for mixed: permille of linear */
static u64 res_scale[SCALE_LOADS][MAX_CORES], n_res_scale[SCALE_LOADS];

/* Page_MapEPT and Page_Unmap without libsel4's global IPC buffer pointer: the capability
 * argument goes through the calling thread's own IPC buffer. */
static inline u64 w_map_ept(struct scale_w *w, seL4_CPtr frame, u64 gpa)
{
    seL4_Word dest = frame, info, mr0 = gpa, mr1 = seL4_ReadWrite.words[0], mr2 = seL4_X86_EPT_Default_VMAttributes,
              mr3 = 0;
    w->ipc->caps_or_badges[0] = w->vm.ept;
    x64_sys_send_recv(seL4_SysCall, dest, &dest, seL4_MessageInfo_new(X86PageMapEPT, 0, 1, 3).words[0], &info, &mr0,
                      &mr1, &mr2, &mr3, 0);
    return seL4_MessageInfo_get_label((seL4_MessageInfo_t) {.words = {info}});
}
static inline u64 w_unmap(seL4_CPtr frame)
{
    seL4_Word dest = frame, info, mr0 = 0, mr1 = 0, mr2 = 0, mr3 = 0;
    x64_sys_send_recv(seL4_SysCall, dest, &dest, seL4_MessageInfo_new(X86PageUnmap, 0, 0, 0).words[0], &info, &mr0,
                      &mr1, &mr2, &mr3, 0);
    return seL4_MessageInfo_get_label((seL4_MessageInfo_t) {.words = {info}});
}

static void scale_worker(u64 idx)
{
    struct scale_w *w = &sw[idx];
    u64 rip_cpuid = GUEST_RIP(g1_guest_cpuid), rip_touch = GUEST_RIP(g1_guest_touch_wrap), reason;
    for (;;) {
        seL4_Wait(w->start, 0);
        u64 n = 0;
        while (rdtsc_fast() < scale_t0) {
        }
        if (w->load == SCALE_CPUID) {
            while (rdtsc_fast() < scale_t1) {
                if (vm_enter(&rip_cpuid, &reason) != SEL4_VMENTER_RESULT_FAULT || reason != EXIT_REASON_CPUID) {
                    w->bad = reason + 1;
                    break;
                }
                rip_cpuid += 2; /* CPUID is two bytes */
                n++;
            }
        } else {
            while (rdtsc_fast() < scale_t1) {
                if (vm_enter(&rip_touch, &reason) != SEL4_VMENTER_RESULT_FAULT) {
                    w->bad = 0x1000;
                    break;
                }
                if (reason == EXIT_REASON_EPT_VIOLATION && w->pos < SCALE_WIN) {
                    /* the guest touches the window in order: this is page w->pos */
                    if (w_map_ept(w, w->frames + w->pos, GPA_SCALE + w->pos * 4096)) {
                        w->bad = 0x2000 + w->pos;
                        break;
                    }
                    w->pos++;
                    n++;
                } else if (reason == EXIT_REASON_VMCALL) {
                    /* the end of the window before every page of it faulted: the guest read
                     * pages that were unmapped (selfcheck_unmap shows the same) */
                    w->stale += w->pos != SCALE_WIN;
                    for (u64 i = 0; i < w->pos; i++) {
                        if (w_unmap(w->frames + i)) {
                            w->bad = 0x3000 + i;
                        }
                    }
                    w->pos = 0;
                    rip_touch += 3; /* VMCALL is three bytes */
                } else {
                    w->bad = 0x4000 + reason;
                    break;
                }
            }
        }
        w->count = n;
        seL4_Signal(w->done_badged);
    }
}

static seL4_CPtr scale_done;

static void scale_setup(u64 cores)
{
    scale_done = alloc_obj(seL4_NotificationObject, 0);
    for (u64 i = 0; i < cores; i++) {
        struct scale_w *w = &sw[i];
        w->tcb = alloc_obj(seL4_TCBObject, 0);
        w->sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
        w->start = alloc_obj(seL4_NotificationObject, 0);
        w->done_badged = alloc_slot();
        if (seL4_CNode_Mint(seL4_CapInitThreadCNode, w->done_badged, seL4_WordBits, seL4_CapInitThreadCNode,
                            scale_done, seL4_WordBits, seL4_AllRights, 1ul << i)) {
            fatal("mint", i);
        }
        /* The thread needs an IPC buffer of its own: without one the kernel ignores the
         * arguments of VMEnter (guest RIP, controls) although they arrive in CPU registers. */
        seL4_CPtr ipc_frame = alloc_obj(seL4_X86_4K, 0);
        w->ipc = vmm_map(ipc_frame);
        if (seL4_TCB_Configure(w->tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)w->ipc,
                               ipc_frame)) {
            fatal("scale tcb", i);
        }
        vm_create(&w->vm, w->tcb);
        /* the window of the eptmap load: its EPT page table and its frames, nothing mapped */
        seL4_CPtr pt = alloc_obj(seL4_X86_EPTPTObject, 0);
        if (seL4_X86_EPTPT_Map(pt, w->vm.ept, GPA_SCALE, seL4_X86_EPT_Default_VMAttributes)) {
            fatal("scale ept pt", i);
        }
        w->frames = alloc_objs(seL4_X86_4K, 0, SCALE_WIN);
        /* the guest keeps the cursor, the end and the start of the window in registers that
         * CPUID (the other load of the same guest) does not change */
        seL4_VCPUContext c = {0};
        c.esi = GPA_SCALE;
        c.edi = GPA_SCALE + SCALE_WIN * 4096;
        c.ebp = GPA_SCALE;
        if (seL4_X86_VCPU_WriteRegisters(w->vm.vcpu, &c)) {
            fatal("scale WriteRegisters", i);
        }
        /* a full scheduling context on core i: the thread runs there, never out of budget */
        if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + i, w->sc, 10000, 10000, 0, 0, 0) ||
            seL4_TCB_SetSchedParams(w->tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, w->sc, 0)) {
            fatal("scale sched", i);
        }
        seL4_UserContext ctx = {0};
        ctx.rip = (u64)scale_worker;
        ctx.rsp = ((u64)w->stack + sizeof(w->stack)) - 8;
        ctx.rflags = 0x202;
        ctx.rdi = i;
        if (seL4_TCB_WriteRegisters(w->tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
            fatal("scale start", i);
        }
    }
}

static void scale_run(u64 k, u64 load)
{
    u64 now = rdtsc_fast();
    scale_t0 = now + 50000 * tsc_mhz; /* in 50 ms */
    scale_t1 = scale_t0 + SCALE_MS * 1000 * tsc_mhz;
    for (u64 i = 0; i < k; i++) {
        sw[i].count = 0;
        sw[i].load = load == SCALE_MIXED ? (i & 1 ? SCALE_EPTMAP : SCALE_CPUID) : load;
        seL4_Signal(sw[i].start);
    }
    u64 got = 0, want = (1ul << k) - 1;
    while (got != want) {
        seL4_Word badge = 0;
        seL4_Wait(scale_done, &badge);
        got |= badge;
    }
    u64 total = 0, lin = 0;
    rec_begin(scale_names[load]);
    kv_u("cores", k);
    kv_u("duration_ms", SCALE_MS);
    out_s(",\"per_core\":[");
    for (u64 i = 0; i < k; i++) {
        if (sw[i].bad) {
            fatal("scale worker: unexpected exit, code", sw[i].bad);
        }
        if (i) {
            out_c(',');
        }
        out_u(sw[i].count);
        total += sw[i].count;
        /* permille of what this load does alone on core 0 */
        u64 alone = res_scale[sw[i].load][0];
        lin += alone ? sw[i].count * 1000000 / SCALE_MS / alone : 0;
    }
    out_c(']');
    if (load == SCALE_MIXED) {
        out_s(",\"loads\":\"even cores cpuid, odd cores eptmap\"");
        kv_u("permille_of_linear", lin / k);
        res_scale[load][k - 1] = lin / k;
    } else {
        kv_u(load == SCALE_CPUID ? "exits_per_s" : "pages_per_s", total * 1000 / SCALE_MS);
        if (load == SCALE_CPUID) {
            /* the name this record had before the other loads existed */
            out_s(",\"exits_per_core\":[");
            for (u64 i = 0; i < k; i++) {
                if (i) {
                    out_c(',');
                }
                out_u(sw[i].count);
            }
            out_c(']');
        } else {
            kv_u("window_pages", SCALE_WIN);
            u64 stale = 0;
            for (u64 i = 0; i < k; i++) {
                stale += sw[i].stale;
                sw[i].stale = 0;
            }
            kv_u("windows_read_while_unmapped", stale);
        }
        res_scale[load][k - 1] = total * 1000 / SCALE_MS;
    }
    rec_end();
    n_res_scale[load] = k;
}

static void bench_scaling(void)
{
    u64 cores = bi->numNodes;
    if (cores > MAX_CORES) {
        cores = MAX_CORES;
    }
    scale_setup(cores);
    for (u64 load = 0; load < SCALE_LOADS; load++) {
        out_s("G1 # ");
        out_s(scale_names[load]);
        out_s(": 1 s on each of k = 1..");
        out_u(cores);
        out_s(" cores\n");
        /* mixed needs both loads: it starts at two cores */
        for (u64 k = load == SCALE_MIXED ? 2 : 1; k <= cores; k++) {
            scale_run(k, load);
        }
    }
}

/* ---------- main ---------- */

static u64 bootinfo_tsc_mhz(void)
{
    char *p = (char *)bi + (1ul << seL4_BootInfoFrameBits);
    char *end = p + bi->extraLen;
    while (p + sizeof(seL4_BootInfoHeader) <= end) {
        seL4_BootInfoHeader *h = (seL4_BootInfoHeader *)p;
        if (h->id == SEL4_BOOTINFO_HEADER_X86_TSC_FREQ) {
            return *(u32 *)(h + 1);
        }
        if (h->len < sizeof(*h)) {
            break;
        }
        p += h->len;
    }
    return 0;
}

/* ---------- screen (fb/fbcon.c): progress while running, one page of results at the end ---------- */

static struct {
    u64 addr;
    u32 pitch, width, height, bpp, type;
} fbi;
static const char *fb_why = "the boot loader passed no framebuffer";
static int env_hyp;
static u32 env_sig;
static char env_cpu[49];

/* The framebuffer chunk of the extra bootinfo is the multiboot2 framebuffer tag as GRUB wrote it:
 * u64 address, u32 pitch (bytes per row), u32 width, u32 height, u8 bpp, u8 type (1: direct RGB). */
static int bootinfo_fb(void)
{
    char *p = (char *)bi + (1ul << seL4_BootInfoFrameBits);
    char *end = p + bi->extraLen;
    while (p + sizeof(seL4_BootInfoHeader) <= end) {
        seL4_BootInfoHeader *h = (seL4_BootInfoHeader *)p;
        if (h->id == SEL4_BOOTINFO_HEADER_X86_FRAMEBUFFER && h->len >= sizeof(*h) + 22) {
            unsigned char *f = (unsigned char *)(h + 1);
            memcpy(&fbi.addr, f, 8);
            memcpy(&fbi.pitch, f + 8, 4);
            memcpy(&fbi.width, f + 12, 4);
            memcpy(&fbi.height, f + 16, 4);
            fbi.bpp = f[20];
            fbi.type = f[21];
            return 1;
        }
        if (h->len < sizeof(*h)) {
            break;
        }
        p += h->len;
    }
    return 0;
}

/* Map the framebuffer (write-combining: it is device memory) and start the console on it. Any
 * failure just leaves the UART as the only output. */
static void screen_setup(void)
{
    if (!bootinfo_fb()) {
        return;
    }
    if (fbi.bpp != 32 || fbi.type != 1 || !fbi.width || !fbi.height || fbi.pitch < fbi.width * 4) {
        fb_why = "the framebuffer is not 32-bit direct colour";
        return;
    }
    char *va = dev_map(fbi.addr, (u64)fbi.pitch * fbi.height, 24, seL4_X86_WriteCombining, &fb_why);
    if (!va) {
        return;
    }
    if (fbcon_init(&screen, va, fbi.width, fbi.height, fbi.pitch, 2)) {
        fb_why = "the framebuffer is too small for the console";
        return;
    }
    fb_why = 0;
    fbcon_write_at(&screen, 0, 0, " UNO G1 BENCH: running", FBCON_TITLE, 1);
    fbcon_set_top(&screen, 2);
    out.screen = &screen;
}

/* one line of the summary */
static char lbuf[FBCON_MAX_COLS + 1];
static u64 ln;
static void l_reset(void)
{
    ln = 0;
    lbuf[0] = 0;
}
static void l_c(char c)
{
    if (ln < FBCON_MAX_COLS) {
        lbuf[ln++] = c;
        lbuf[ln] = 0;
    }
}
static void l_s(const char *s)
{
    while (*s) {
        l_c(*s++);
    }
}
static void l_pad(u64 col)
{
    while (ln < col) {
        l_c(' ');
    }
}
static void l_u(u64 v, u64 width)
{
    char b[24];
    u64 n = 0;
    do {
        b[n++] = '0' + v % 10;
        v /= 10;
    } while (v);
    for (u64 i = n; i < width; i++) {
        l_c(' ');
    }
    while (n) {
        l_c(b[--n]);
    }
}
static void l_x(u64 v)
{
    l_s("0x");
    int started = 0;
    for (int i = 60; i >= 0; i -= 4) {
        int d = (v >> i) & 0xf;
        if (d || started || i == 0) {
            l_c("0123456789abcdef"[d]);
            started = 1;
        }
    }
}
/* nanoseconds as microseconds with one decimal and a sign */
static void l_us(i64 ns)
{
    l_c(ns < 0 ? '-' : '+');
    u64 a = ns < 0 ? -ns : ns;
    l_u(a / 1000, 0);
    l_c('.');
    l_c('0' + a % 1000 / 100);
}
/* digits after a decimal point: v / div with `dec` decimals (div = 10^dec) */
static void l_frac(u64 v, u64 div, u64 dec, u64 width)
{
    u64 digits = 1;
    for (u64 t = v / div; t >= 10; t /= 10) {
        digits++;
    }
    for (u64 i = digits + 1 + dec; i < width; i++) {
        l_c(' ');
    }
    l_u(v / div, 0);
    l_c('.');
    u64 f = v % div;
    for (u64 d = div / 10; d; d /= 10) {
        l_c('0' + f / d % 10);
    }
}

/* ---------- selfcheck IR: VT-d interrupt remapping (kernel-patches/vtx/0015) ---------- */

/* Only in a kernel with KernelVTDIntRemap (make g1-hw G1_KOPTS=-DKernelVTDIntRemap=ON; hardware batch 2,
 * docs/HW_BATCH_2.md). No device driver: the interrupt comes from the 8254 PIT, which every PC has and
 * which the kernel itself programs at boot (counter 0, mode 2). Its output is ISA IRQ 0, on IOAPIC 0
 * pin 2 (the usual ACPI override; Ubuntu on the test server: "IR-IO-APIC 2-edge timer"). What it shows:
 *   - the kernel turned interrupt remapping on with the machine's own DMAR (queued invalidation,
 *     compatibility format off): GetEvent on the master IOSpace capability says so (status bit 2);
 *   - GetIOAPIC finds the IOAPIC's source ID in the DMAR device scope (otherwise IllegalOperation);
 *   - interrupts of that pin arrive through the remapping table entry the kernel writes (with the
 *     source-ID check of the entry, SVT=01, against the IOAPIC's source ID), again and again after
 *     IRQHandler_Ack (the entry stays while the handler exists, the pin is masked in between);
 *   - no interrupt-remapping fault (reason >= 0x20) is recorded meanwhile; and none arrives after the
 *     handler is deleted.
 * DMA faults recorded since boot (devices the firmware left running, blocked by the IOMMU) are counted
 * and shown, not judged. What it cannot show without a device: MSI/MSI-X of a PCI device through the
 * table, a refused source ID, the compatibility format refused (see docs/HW_BATCH_2.md). */
#ifdef CONFIG_VTD_INTREMAP
#include <sel4/arch/vtd_ir.h>
#define IR_PIN 2      /* IOAPIC 0 pin 2: ISA IRQ 0, the PIT */
#define IR_IRQ 16     /* the IRQControl "vector" argument: CPU vector 0x30 + 16 */
#define IR_WANT 20    /* interrupts within IR_MS for a pass (the PIT at 100 Hz gives ~100) */
#define IR_MS 1000
#define IR_PIT_DIV 11932 /* 1193182 Hz / 11932 = 100 Hz */
static int res_ir = -1, ir_err = -1, ir_pit;
static const char *ir_why;
static u64 ir_status, ir_boot_dma, ir_boot_ir, ir_boot_hi, ir_irqs, ir_after, ir_test_ir, ir_test_dma, ir_test_hi;
static u64 ir_t_first, ir_t_last;

/* Read the fault records dry: how many, of them interrupt-remapping faults (*nir), the last record's
 * high word (*hi: source ID, reason). */
static u64 ir_drain(u64 *nir, u64 *hi)
{
    u64 n = 0;
    for (;;) {
        seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);
        if (e.error) {
            return n;
        }
        ir_status |= e.status & ~(SEL4_X86_IOMMU_EVENT_VALID | 0xff00ul);
        if (!(e.status & SEL4_X86_IOMMU_EVENT_VALID) || n > 100000) {
            return n;
        }
        n++;
        *hi = e.hi;
        if (SEL4_X86_VTD_EVENT_REASON(e.hi) >= 0x20) {
            (*nir)++;
        }
    }
}

static void selfcheck_ir(void)
{
    seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);
    if (e.error) {
        ir_why = "no IOMMU";
        res_ir = 0;
    } else {
        ir_status = e.status & ~(SEL4_X86_IOMMU_EVENT_VALID | 0xff00ul);
        u64 nir = 0;
        /* the first call may already have taken a record off: count it too */
        if (e.status & SEL4_X86_IOMMU_EVENT_VALID) {
            ir_boot_hi = e.hi;
            nir += SEL4_X86_VTD_EVENT_REASON(e.hi) >= 0x20;
        }
        u64 n = ir_drain(&nir, &ir_boot_hi) + !!(e.status & SEL4_X86_IOMMU_EVENT_VALID);
        ir_boot_ir = nir;
        ir_boot_dma = n - nir;
        if (!(ir_status & SEL4_X86_VTD_EVENT_INTREMAP_ON)) {
            ir_why = "remapping OFF";
            res_ir = 0;
        }
    }
    if (res_ir < 0) {
        /* counter 0 of the PIT at a known rate (the kernel left it in mode 2 at 20 Hz) */
        seL4_CPtr pit = alloc_slot();
        if (!seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0x40, 0x43, seL4_CapInitThreadCNode, pit,
                                          seL4_WordBits)) {
            seL4_X86_IOPort_Out8(pit, 0x43, 0x34);
            seL4_X86_IOPort_Out8(pit, 0x40, IR_PIT_DIV & 0xff);
            seL4_X86_IOPort_Out8(pit, 0x40, IR_PIT_DIV >> 8);
            ir_pit = 1;
        }
        seL4_CPtr ntfn = alloc_obj(seL4_NotificationObject, 0);
        seL4_CPtr badged = alloc_slot();
        if (seL4_CNode_Mint(seL4_CapInitThreadCNode, badged, seL4_WordBits, seL4_CapInitThreadCNode, ntfn,
                            seL4_WordBits, seL4_AllRights, 1)) {
            fatal("selfcheck ir: mint", 0);
        }
        seL4_CPtr h = alloc_slot();
        /* edge-triggered, active high (ISA) */
        ir_err = seL4_IRQControl_GetIOAPIC(seL4_CapIRQControl, seL4_CapInitThreadCNode, h, seL4_WordBits, 0, IR_PIN, 0, 0,
                                           IR_IRQ);
        if (ir_err) {
            ir_why = ir_err == seL4_IllegalOperation ? "IOAPIC pin REFUSED" : "GetIOAPIC error";
            res_ir = 0;
        } else {
            if (seL4_IRQHandler_SetNotification(h, badged)) {
                fatal("selfcheck ir: handler notification", 0);
            }
            u64 t0 = rdtsc_fast(), end = t0 + IR_MS * 1000 * tsc_mhz;
            while (rdtsc_fast() < end && ir_irqs < 100000) {
                seL4_Word badge = 0;
                seL4_Poll(ntfn, &badge);
                if (badge) {
                    u64 t = rdtsc_fast();
                    if (!ir_irqs) {
                        ir_t_first = t - t0;
                    }
                    ir_t_last = t - t0;
                    ir_irqs++;
                    seL4_IRQHandler_Ack(h);
                }
            }
            /* the handler goes: its entry with it (and the pin is masked) - nothing more arrives */
            seL4_IRQHandler_Clear(h);
            seL4_CNode_Delete(seL4_CapInitThreadCNode, h, seL4_WordBits);
            seL4_Word badge = 0;
            seL4_Poll(ntfn, &badge); /* one that arrived before the delete */
            end = rdtsc_fast() + 200 * 1000 * tsc_mhz;
            while (rdtsc_fast() < end) {
                badge = 0;
                seL4_Poll(ntfn, &badge);
                ir_after += badge != 0;
            }
            u64 nir = 0;
            u64 n = ir_drain(&nir, &ir_test_hi);
            ir_test_ir = nir;
            ir_test_dma = n - nir;
            res_ir = ir_irqs >= IR_WANT && ir_after == 0 && ir_test_ir == 0;
            if (!res_ir) {
                ir_why = ir_irqs < IR_WANT ? "TOO FEW IRQS" : ir_after ? "IRQ AFTER DELETE" : "IR FAULTS";
            }
        }
    }
    rec_begin("selfcheck_ir");
    out_s(",\"ok\":");
    out_s(res_ir ? "true" : "false");
    out_s(",\"status\":\"");
    out_x(ir_status);
    out_s("\"");
    kv_u("boot_dma_faults", ir_boot_dma);
    kv_u("boot_ir_faults", ir_boot_ir);
    out_s(",\"boot_last_fault_hi\":\"");
    out_x(ir_boot_hi);
    out_s("\"");
    out_s(",\"pit_programmed\":");
    out_s(ir_pit ? "true" : "false");
    kv_u("get_ioapic_error", (u64)ir_err);
    kv_u("irqs", ir_irqs);
    kv_u("first_irq_us", ticks_to_ns(ir_t_first) / 1000);
    kv_u("last_irq_us", ticks_to_ns(ir_t_last) / 1000);
    kv_u("irqs_after_delete", ir_after);
    kv_u("test_ir_faults", ir_test_ir);
    kv_u("test_dma_faults", ir_test_dma);
    out_s(",\"test_last_fault_hi\":\"");
    out_x(ir_test_hi);
    out_s("\"");
    if (ir_why) {
        out_s(",\"why\":\"");
        out_s(ir_why);
        out_s("\"");
    }
    rec_end();
}
#endif /* CONFIG_VTD_INTREMAP */

/* ---------- the result pages ---------- */

/* The result does not fit one screen of 64x24 characters: it is shown as pages, each for
 * G1_PAGE_SECS seconds, round and round for ever (a BMC screenshot every 10-15 s catches every
 * page). Row 0 is the title, the last row says "G1 HW DONE page k/N", the two rows above it
 * belong to the reset countdown (HW_AUTORESET_S, below). */
#ifndef G1_PAGE_SECS
#define G1_PAGE_SECS 20
#endif
static u32 page_row;

static void p_line(enum fbcon_attr attr)
{
    if (page_row + 3 < screen.rows) {
        fbcon_write_at(&screen, page_row, 0, lbuf, attr, 1);
    }
    page_row++;
}
static void p_text(const char *t, enum fbcon_attr attr)
{
    l_reset();
    l_s(t);
    p_line(attr);
}
static int streq(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}
static struct res *res_find(const char *name)
{
    for (u64 i = 0; i < n_res; i++) {
        if (streq(res[i].name, name)) {
            return &res[i];
        }
    }
    return 0;
}
/* the rows of the percentile table that exist, in this order */
static void p_table(const char *const *names, u64 n)
{
    l_reset();
    l_s("ns");
    l_pad(21);
    l_s("     n         p50         p90         p99");
    p_line(FBCON_BRIGHT);
    for (u64 i = 0; i < n; i++) {
        struct res *x = res_find(names[i]);
        if (!x) {
            continue;
        }
        l_reset();
        l_s(x->name);
        l_pad(21);
        l_u(x->n, 6);
        l_u(x->p50, 12);
        l_u(x->p90, 12);
        l_u(x->p99, 12);
        p_line(FBCON_NORMAL);
    }
}
static u64 res_p50(const char *name)
{
    struct res *x = res_find(name);
    return x ? x->p50 : 0;
}

/* page 1: where it ran, the self-checks, VM exits and the lazy-page cycle */
static void page_main(void)
{
    l_reset();
    l_s(env_cpu);
    l_s(" sig ");
    l_x(env_sig);
#ifdef CONFIG_DEBUG_BUILD
    l_s(" debug");
#else
    l_s(" release");
#endif
    p_line(FBCON_NORMAL);

    l_reset();
    l_s("fb ");
    l_x(fbi.addr);
    l_c(' ');
    l_u(fbi.width, 0);
    l_c('x');
    l_u(fbi.height, 0);
    l_s(" pitch ");
    l_u(fbi.pitch, 0);
    l_s(" bpp ");
    l_u(fbi.bpp, 0);
    p_line(FBCON_DIM);

    l_reset();
    if (tsc_khz_hpet) {
        i64 ppm = ((i64)(tsc_mhz * 1000) - (i64)tsc_khz_hpet) * 1000000 / (i64)tsc_khz_hpet;
        l_s("clock: TSC by HPET ");
        l_frac(tsc_khz_hpet, 1000, 3, 0);
        l_s(" MHz +-");
        l_u(hpet_unc_ppm, 0);
        l_s("ppm, bootinfo ");
        l_c(ppm < 0 ? '-' : '+');
        l_u(ppm < 0 ? -ppm : ppm, 0);
        l_s("ppm");
        p_line(FBCON_NORMAL);
    } else {
        l_s("clock: NO HPET (");
        l_s(hpet_why ? hpet_why : "?");
        l_c(')');
        p_line(FBCON_BAD);
    }

    if (res_selfcheck >= 0) {
        l_reset();
        l_s("selfcheck: FS/GS bases ");
        l_s(res_fsgs_ok ? "kept" : "LOST");
        l_s(", guest FPU ");
        l_s(res_fpu_ok ? "ok" : "WRONG");
        p_line(res_fsgs_ok && res_fpu_ok ? FBCON_NORMAL : FBCON_BAD);
    }
    if (res_unmap_ok >= 0) {
        l_reset();
        l_s("selfcheck: unmapped page ");
        l_s(res_unmap_ok ? "faults" : "STILL READABLE");
        l_s(", deleted ");
        l_s(res_delete_ok ? "faults" : "STILL READABLE");
        p_line(res_unmap_ok && res_delete_ok ? FBCON_NORMAL : FBCON_BAD);
    }
    if (res_cr0 >= 0) {
        /* e.g. "selfcheck: CR0.CD host-owned, 461>463 2081>2090 ns": system call and VM exit, p50
         * before > after the guest wrote CD=1 */
        l_reset();
        l_s("selfcheck: CR0.CD ");
        l_s(res_cr0_mask && res_cr0_exits && res_cr0_field ? "host-owned" : "GUEST-OWNED");
        if (!res_cr0_read) {
            l_s(" SHADOW?");
        }
        l_s(", ");
        l_u(res_cr0_ns[0][0], 0);
        l_c('>');
        l_u(res_cr0_ns[0][1], 0);
        l_c(' ');
        l_u(res_cr0_ns[1][0], 0);
        l_c('>');
        l_u(res_cr0_ns[1][1], 0);
        l_s(" ns");
        p_line(res_cr0 ? FBCON_NORMAL : FBCON_BAD);
    }
    if (res_k1 >= 0) {
        /* e.g. "selfcheck K1: WBINVD exits, controls ok, CR2 kept, SMP ok" */
        l_reset();
        l_s("selfcheck K1: WBINVD ");
        l_s(k1_wbinvd_exits && k1_wbinvd_kept ? "exits" : "RUNS");
        l_s(", controls ");
        l_s(k1_ctl_ok && k1_usual_ok ? "ok" : "NOT LIMITED");
        l_s(", CR2 ");
        l_s(!k1_cr2_faulted ? "NOT TESTED" : k1_cr2_ok && k1_cr2_base_ok ? "kept" : "LOST");
        if (k1_smp >= 0) {
            l_s(", SMP ");
            l_s(k1_smp ? "ok" : k1_smp_leak ? "STALE" : "FAIL");
        }
        p_line(res_k1 ? FBCON_NORMAL : FBCON_BAD);
        /* a line of its own: the one above is as wide as the screen (64 columns) */
        l_reset();
        l_s("selfcheck K1: injected events ");
        /* "STALE": the three events kept, but a failed entry got the event of the exit before */
        l_s(k1_ev_ok != 1 ? "LOST" : k1_evf_ok != 1 ? "STALE" : "kept");
        l_s(" (EPT fault in delivery)");
        p_line(k1_ev_ok == 1 && k1_evf_ok == 1 ? FBCON_NORMAL : FBCON_BAD);
    }
    if (res_k2 >= 0) {
        /* e.g. "selfcheck K2: failed VM entry ok, 400x, 2 cores" */
        l_reset();
        l_s("selfcheck K2: failed VM entry ");
        l_s(res_k2 ? "ok" : k2.state != 2 ? "HANG" : "BROKEN");
        l_s(", ");
        l_u(k2.info.n + k2.ctl.n, 0);
        l_s("x, ");
        l_u(k2_cores, 0);
        l_s(k2_cores > 1 ? " cores" : " core");
        p_line(res_k2 ? FBCON_NORMAL : FBCON_BAD);
    }
    if (res_mc >= 0) {
        /* e.g. "selfcheck MC: passive server on 2 cores ok, 2000 calls" */
        l_reset();
        l_s("selfcheck MC: passive server on 2 cores ");
        l_s(res_mc ? "ok" : mc_stalls ? "STALLED" : "FAIL");
        l_s(", ");
        l_u(mc_calls, 0);
        l_s(" calls");
        p_line(res_mc ? FBCON_NORMAL : FBCON_BAD);
    }
#ifdef CONFIG_X86_VTX_DEADLINE
    if (res_dd >= 0) {
        /* e.g. "selfcheck DL: VMEnter deadlines ok, 10/10, late <= 312 us" */
        u64 n_ok = 0;
        for (int i = 0; i < 10; i++) {
            n_ok += dd_ok[i] != 0;
        }
        l_reset();
        l_s("selfcheck DL: VMEnter deadlines ");
        l_s(res_dd ? "ok, " : "FAILED, ");
        l_u(n_ok, 0);
        l_s("/10, late <= ");
        l_u(ticks_to_ns(dd_late_max) / 1000, 0);
        l_s(" us");
        p_line(res_dd ? FBCON_NORMAL : FBCON_BAD);
    }
#endif
#ifdef CONFIG_VTD_INTREMAP
    if (res_ir >= 0) {
        /* e.g. "selfcheck IR: VT-d remap on, IOAPIC pin 2: 100 irqs, after 0" (selfcheck_ir) */
        l_reset();
        l_s("selfcheck IR: ");
        l_s(res_ir ? "VT-d remap on" : ir_why ? ir_why : "FAILED");
        if (!res_ir) {
            l_s(" st ");
            l_x(ir_status);
        }
        l_s(", IOAPIC pin 2: ");
        l_u(ir_irqs, 0);
        l_s(" irqs, after ");
        l_u(ir_after, 0);
        p_line(res_ir ? FBCON_NORMAL : FBCON_BAD);
        /* e.g. "  IOMMU faults: boot dma 0 ir 0, test dma 0 ir 0, hi 0x0" (not judged but IR in test) */
        l_reset();
        l_s("  IOMMU faults: boot dma ");
        l_u(ir_boot_dma, 0);
        l_s(" ir ");
        l_u(ir_boot_ir, 0);
        l_s(", test dma ");
        l_u(ir_test_dma, 0);
        l_s(" ir ");
        l_u(ir_test_ir, 0);
        l_s(", hi ");
        l_x(ir_test_hi ? ir_test_hi : ir_boot_hi);
        p_line(ir_test_ir ? FBCON_BAD : FBCON_DIM);
    }
#endif
    l_reset();
    if (res_dl >= 0) {
        l_s("selfcheck: dirty log ");
        l_u(dl_checks - (u64)res_dl, 0);
        l_c('/');
        l_u(dl_checks, 0);
        l_s(res_dl ? " checks, FAILED" : " checks ok (EPT A/D flags)");
        p_line(res_dl ? FBCON_BAD : FBCON_NORMAL);
    } else {
        l_s("selfcheck: NO dirty log (");
        l_s(dl_why ? dl_why : "?");
        l_c(')');
        p_line(FBCON_BAD);
    }
    /* page 1 has 20 rows: timer_overhead and the two _noad rows are on page 2 (since hardware batch 2:
     * the self-check lines K2, DL and IR pushed them off the screen) */
    static const char *const rows[] = {
        "syscall_null", "vmexit_cpuid", "vmexit_vmcall", "ept_lazy_page", "ept_map_4k",
        "ept_lazy_page_copy4k", "ept_copy4k_map_4k",
    };
    p_table(rows, sizeof(rows) / sizeof(rows[0]));
}

/* seconds with two decimals for 32768 chunks of p50 nanoseconds each (64 GiB in 2 MiB chunks) */
static void l_64g(const char *name)
{
    l_frac(res_p50(name) * 32768 / 10000000, 100, 2, 0);
}

/* page 2: dirty log and taking memory back */
static void page_memory(void)
{
    static const char *const dl_rows[] = {"dirtylog_1g_clean", "dirtylog_1g_1pct", "dirtylog_1g_100pct"};
    static const char *const rv_rows[] = {
        "revoke_2m_4k", "revoke_2m_4k_dead_ept", "revoke_2m_large", "retype_2m_4k", "retype_2m_large",
    };
    if (res_find("dirtylog_1g_clean")) {
        l_reset();
        l_s("dirty log: read+clear pass, 1 GiB in 4K pages (");
        l_u(res_dl_calls, 0);
        l_s(" calls)");
        p_line(FBCON_BRIGHT);
        p_table(dl_rows, 3);
        l_reset();
        l_s("guest re-write after clear, ns/page: 1% ");
        l_u(res_dl_guest_ns[0], 0);
        l_s("  100% ");
        l_u(res_dl_guest_ns[1], 0);
        p_line(FBCON_NORMAL);
        l_reset();
        l_s("lazy page p50 with EPT A/D flags ");
        l_u(res_p50("ept_lazy_page"), 0);
        l_s(", without ");
        l_u(res_p50("ept_lazy_page_noad"), 0);
        l_s(" ns");
        p_line(FBCON_NORMAL);
    } else {
        p_text("dirty log: not measured", FBCON_BAD);
    }
    p_text("take back / issue again a 2 MiB chunk of guest memory", FBCON_BRIGHT);
    p_table(rv_rows, 5);
    l_reset();
    l_s("64 GiB = x32768, s: revoke ");
    l_64g("revoke_2m_4k");
    l_s(" / ");
    l_64g("revoke_2m_4k_dead_ept");
    l_s(" / ");
    l_64g("revoke_2m_large");
    p_line(FBCON_NORMAL);
    l_reset();
    l_s("                    retype ");
    l_64g("retype_2m_4k");
    l_s(" / ");
    l_64g("retype_2m_large");
    p_line(FBCON_NORMAL);
    static const char *const more_rows[] = {"timer_overhead", "ept_lazy_page_noad", "ept_map_4k_noad"};
    p_table(more_rows, 3);
}

/* page 3: MCS budgets */
static void page_budgets(void)
{
    static const char *const shortname[MAX_RES_BUDGET] = {
        "10ms", "200ms", "10ms +8refill", "10ms vcpu", "10ms vcpu+8rf", "?",
    };
    p_text("MCS budgets: a spinning thread, budget = half the period", FBCON_BRIGHT);
    l_reset();
    l_s("run");
    l_pad(13);
    l_s("   n   p50 ms err us min..max");
    l_pad(45);
    l_s(" sht ovr late  CPU%");
    p_line(FBCON_BRIGHT);
    for (u64 i = 0; i < n_res_budget; i++) {
        struct res_budget *b = &res_budget[i];
        l_reset();
        l_s(shortname[i]);
        l_pad(13);
        l_u(b->n, 4);
        l_frac(b->p50_ns / 100, 10000, 4, 9);
        l_c(' ');
        l_us(b->err_min_ns);
        l_s("..");
        l_us(b->err_max_ns);
        l_pad(45);
        l_u(b->short_n, 4);
        l_u(b->over_n, 4);
        l_u(b->late_n, 5);
        l_frac(b->share_ppm / 100, 100, 2, 6);
        p_line(b->late_n || b->short_n ? FBCON_BRIGHT : FBCON_NORMAL);
    }
    l_reset();
    l_s("p50 ms by HPET:");
    for (u64 i = 0; i < n_res_budget; i++) {
        l_frac(res_budget[i].p50_real_ns / 100, 10000, 4, 9);
    }
    p_line(FBCON_NORMAL);
    p_text("err: burst - budget. sht: >2% of the budget missing.", FBCON_DIM);
    p_text("ovr: burst > budget. late: off the CPU > 5/4 (period-budget).", FBCON_DIM);
    p_text("CPU%: share the thread got; configured 50.00", FBCON_DIM);
    p_text("+8refill: scheduling context with 8 extra refills", FBCON_DIM);
    p_text("vcpu: the thread spins inside a guest (VMX non-root)", FBCON_DIM);
}

#ifdef CONFIG_X86_VTX_MIT_PROBE
/* the page of the entry mitigations (bench_mit) */
static void page_mit(void)
{
    p_text("Entry mitigations: CPUID exit on 1 core (KernelX86VTXMitProbe)", FBCON_BRIGHT);
    l_reset();
    l_s("CPU: L1D flush ");
    l_s(mit_cpu & (1ull << 8) ? "yes" : "NO");
    l_s(", MD_CLEAR ");
    l_s(mit_cpu & (1ull << 9) ? "yes" : "NO (VERW clears nothing)");
    p_line(FBCON_NORMAL);
    l_reset();
    l_s("mode");
    l_pad(14);
    l_s("   p50 ns   p90 ns   p99 ns   +p50 ns    exits/s   % of none");
    p_line(FBCON_BRIGHT);
    for (u64 m = 0; m < MIT_MODES; m++) {
        l_reset();
        l_s(mit_short[m]);
        l_pad(14);
        if (mit_ran < 0 || !(mit_ran & (1 << m))) {
            l_s(mit_ran < 0 ? "   not run" : "   not on this CPU");
            p_line(FBCON_DIM);
            continue;
        }
        l_u(mit_p50[m], 9);
        l_u(mit_p90[m], 9);
        l_u(mit_p99[m], 9);
        l_u(mit_p50[m] > mit_p50[0] ? mit_p50[m] - mit_p50[0] : 0, 10);
        l_u(mit_rate[m], 11);
        l_frac(mit_rate[0] ? mit_rate[m] * 1000 / mit_rate[0] : 0, 10, 1, 12);
        p_line(FBCON_NORMAL);
    }
    p_text("L1D flush: IA32_FLUSH_CMD before every VM entry (KVM on L1TF CPUs).", FBCON_DIM);
    p_text("VERW: clear the CPU buffers right before VMRESUME (KVM on MDS CPUs).", FBCON_DIM);
    p_text("+p50: over \"none\" of the same boot. exits/s: 20000 exits, one clock pair.", FBCON_DIM);
}
#endif

/* page 4: the big kernel lock */
static void page_biglock(void)
{
    static const char *const title[2] = {
        "biglock cpuid: exits/s on k cores, % of linear",
        "biglock eptmap: lazy pages/s (map on fault), % of linear",
    };
    for (u64 load = 0; load < 2; load++) {
        p_text(title[load], FBCON_BRIGHT);
        /* three per row: "kk: rate pct%", 20 columns each */
        for (u64 k = 0; k < n_res_scale[load]; k++) {
            if (k % 3 == 0) {
                l_reset();
            }
            l_u(k + 1, 2);
            l_c(':');
            l_u(res_scale[load][k], 10);
            l_u(res_scale[load][0] ? res_scale[load][k] * 100 / (res_scale[load][0] * (k + 1)) : 0, 4);
            l_s("%  ");
            if (k % 3 == 2 || k + 1 == n_res_scale[load]) {
                p_line(FBCON_NORMAL);
            }
        }
    }
    p_text("biglock mixed (even cores cpuid, odd eptmap): % of linear", FBCON_BRIGHT);
    /* five per row: "kk: ppp.p%  ", 12 columns each */
    for (u64 k = 1; k < n_res_scale[SCALE_MIXED]; k++) {
        if (k % 5 == 1) {
            l_reset();
        }
        l_u(k + 1, 2);
        l_c(':');
        l_frac(res_scale[SCALE_MIXED][k], 10, 1, 6);
        l_s("%  ");
        if (k % 5 == 0 || k + 1 == n_res_scale[SCALE_MIXED]) {
            p_line(FBCON_NORMAL);
        }
    }
}

static void (*const pages[])(void) = {page_main, page_memory, page_budgets,
#ifdef CONFIG_X86_VTX_MIT_PROBE
                                      page_mit,
#endif
                                      page_biglock};
#define N_PAGES (sizeof pages / sizeof pages[0]) /* the last one (big lock) only with more than one core */

static void show_page(u64 k, u64 n)
{
    struct fbcon *c = &screen;
    fbcon_set_top(c, 0);

    l_reset();
    l_s(" UNO G1  ");
    l_s(env_hyp ? "NESTED-VIRT (not hardware)" : "BARE-METAL");
    l_s("  nodes ");
    l_u(bi->numNodes, 0);
    l_c('/');
    l_u(CONFIG_MAX_NUM_NODES, 0);
    l_s("  TSC ");
    l_u(tsc_mhz, 0);
    l_s(" MHz");
    fbcon_write_at(c, 0, 0, lbuf, env_hyp ? FBCON_BAD : FBCON_GOOD, 1);

    page_row = 1;
    pages[k]();
    if (page_row + 3 < c->rows) {
        fbcon_clear_rows(c, page_row, c->rows - 3);
    }
    l_reset();
    l_s("  page ");
    l_u(k + 1, 0);
    l_c('/');
    l_u(n, 0);
    l_s(" (");
    l_u(G1_PAGE_SECS, 0);
    l_s(" s each)");
    fbcon_write_at(c, c->rows - 1, 0, " G1 HW DONE ", FBCON_GOOD, 0);
    fbcon_write_at(c, c->rows - 1, 12, lbuf, FBCON_NORMAL, 1);
}

static void spin_ms(u64 ms)
{
    u64 end = rdtsc_fast() + ms * 1000 * tsc_mhz;
    while (rdtsc_fast() < end) {
        __asm__ volatile("pause");
    }
}

/* ---------- optional: reset the machine after the result was shown (HW_AUTORESET_S) ---------- */

/* On the test server a run of seL4 ends with a power cycle through the BMC, which needs a
 * person. With HW_AUTORESET_S > 0 (make g1-hw HW_AUTORESET_S=n) the result pages are shown for
 * that long (whole rounds of pages, at least one), with a countdown in large characters, and
 * then the machine is reset: the firmware boots again and GRUB, whose one-shot entry is used
 * up, starts Ubuntu. 0 (the default): the pages stay for ever. Only with a screen: a run
 * without a framebuffer (QEMU -kernel) never resets. */
#ifndef HW_AUTORESET_S
#define HW_AUTORESET_S 0
#endif
static seL4_CPtr port_cf9, port_kbd;

static void reset_setup(void)
{
    if (HW_AUTORESET_S <= 0) {
        return;
    }
    port_cf9 = alloc_slot();
    if (seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0xcf9, 0xcf9, seL4_CapInitThreadCNode, port_cf9,
                                     seL4_WordBits)) {
        port_cf9 = 0;
    }
    port_kbd = alloc_slot();
    if (seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0x64, 0x64, seL4_CapInitThreadCNode, port_kbd,
                                     seL4_WordBits)) {
        port_kbd = 0;
    }
}

static void countdown_show(const char *text, u64 secs, enum fbcon_attr attr)
{
    l_reset();
    l_s(text);
    if (secs != ~0ul) {
        l_u(secs, 0);
        l_s(" s");
    }
    fbcon_big_at(&screen, screen.rows - 3, 0, lbuf, attr, 1);
}

/* Reset control register 0xCF9: 0x06 = reset the CPU and the platform ("hard reset"), 0x0E =
 * the same with a power cycle ("full reset"); bit 2 acts on its 0 -> 1 edge, so each value is
 * preceded by the same without it. Last resort: the keyboard controller's reset line. Returns
 * if the machine is still running a second after each. */
static void machine_reset(void)
{
    out_s("G1 # resetting the machine (0xCF9, then the keyboard controller)\n");
    if (port_cf9) {
        seL4_X86_IOPort_Out8(port_cf9, 0xcf9, 0x02);
        seL4_X86_IOPort_Out8(port_cf9, 0xcf9, 0x06);
        spin_ms(1000);
        seL4_X86_IOPort_Out8(port_cf9, 0xcf9, 0x0a);
        seL4_X86_IOPort_Out8(port_cf9, 0xcf9, 0x0e);
        spin_ms(1000);
    }
    if (port_kbd) {
        seL4_X86_IOPort_Out8(port_kbd, 0x64, 0xfe);
        spin_ms(1000);
    }
    out_s("G1 RESET FAILED\n");
}

/* The result pages, round and round. Does not return. */
static void __attribute__((noreturn)) screen_pages(void)
{
    u64 n = bi->numNodes > 1 ? N_PAGES : N_PAGES - 1;
    /* whole rounds of pages that fit into HW_AUTORESET_S, at least one */
    u64 left = HW_AUTORESET_S > 0 ? (u64)HW_AUTORESET_S / (n * G1_PAGE_SECS) * (n * G1_PAGE_SECS) : 0;
    if (HW_AUTORESET_S > 0 && !left) {
        left = n * G1_PAGE_SECS;
    }
    int counting = left > 0;
    fbcon_clear_rows(&screen, 0, screen.rows);
    for (;;) {
        for (u64 k = 0; k < n; k++) {
            show_page(k, n);
            for (u64 sec = 0; sec < G1_PAGE_SECS; sec++) {
                if (counting) {
                    countdown_show("RESET IN ", left, FBCON_TITLE);
                    left--;
                }
                spin_ms(1000);
            }
        }
        if (counting && !left) {
            countdown_show("RESETTING", ~0ul, FBCON_TITLE);
            machine_reset();
            countdown_show("RESET FAILED", ~0ul, FBCON_BAD);
            counting = 0;
        }
    }
}

static void rec_env(void)
{
    u32 a, b, c, d;
    cpuid(1, 0, &a, &b, &c, &d);
    int hyp = (c >> 31) & 1;
    u32 sig = a;
    env_hyp = hyp;
    env_sig = sig;
    u64 env_n = 0;
    rec_begin("env");
    out_s(",\"environment\":\"");
    out_s(hyp ? "nested-virt" : "bare-metal");
    out_s("\",\"hardware\":");
    out_s(hyp ? "false" : "true");
    out_s(",\"cpu\":\"");
    for (u32 leaf = 0x80000002; leaf <= 0x80000004; leaf++) {
        u32 r[4];
        cpuid(leaf, 0, &r[0], &r[1], &r[2], &r[3]);
        for (int i = 0; i < 16; i++) {
            char ch = (r[i / 4] >> (8 * (i % 4))) & 0xff;
            if (ch >= 32 && ch < 127 && ch != '"' && ch != '\\') {
                out_c(ch);
                /* for the screen: no leading or repeated spaces */
                if (env_n < sizeof(env_cpu) - 1 && !(ch == ' ' && (!env_n || env_cpu[env_n - 1] == ' '))) {
                    env_cpu[env_n++] = ch;
                }
            }
        }
    }
    out_s("\",\"cpu_signature\":\"");
    out_x(sig);
    out_c('"');
    kv_u("tsc_mhz", tsc_mhz);
    kv_u("kernel_nodes_max", CONFIG_MAX_NUM_NODES);
    kv_u("kernel_nodes", bi->numNodes);
#ifdef CONFIG_X86_VTX_DEADLINE
    out_s(",\"kernel_vtx_deadline\":true");
#endif
#ifdef CONFIG_X86_VTX_MIT_PROBE
    out_s(",\"kernel_vtx_mit_probe\":true");
#endif
#ifdef CONFIG_DEBUG_BUILD
    out_s(",\"kernel\":\"debug\"");
#else
    out_s(",\"kernel\":\"release\"");
#endif
    out_s(",\"note\":\"");
    out_s(hyp ? "seL4 ran under a hypervisor (nested VT-x): numbers are NOT hardware numbers"
              : "no hypervisor bit in CPUID: bare metal");
    out_s("\"");
    rec_end();
}

int main(seL4_BootInfo *boot_info)
{
    bi = boot_info;
    __sel4_ipc_buffer = bi->ipcBuffer;
    slot_next = bi->empty.start;
    slot_end = bi->empty.end;
#ifndef CONFIG_PRINTING
    com1 = alloc_slot();
    if (seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0x3f8, 0x3ff, seL4_CapInitThreadCNode, com1,
                                     seL4_WordBits)) {
        com1 = 0;
    }
#endif
    screen_setup();
    reset_setup();
    out_s("\nG1 BENCH START\n");
    tsc_mhz = bootinfo_tsc_mhz();
    if (!tsc_mhz) {
        fatal("no TSC frequency in bootinfo", 0);
    }
    rec_env();
    clock_check();
    if (fb_why) {
        out_s("G1 # no screen: ");
        out_s(fb_why);
        out_c('\n');
    } else {
        stage("screen: results will be drawn here at the end");
    }

    bench_timer();
    bench_syscall();

    stage("create the VM of the root thread");
    vm_create(&M, seL4_CapInitThreadTCB);
    stage("selfcheck");
    selfcheck_fsgs();
    stage("selfcheck: a frame unmapped from the EPT");
    selfcheck_unmap();
    stage("selfcheck: the guest sets CR0.CD");
    selfcheck_cr0();
    stage("selfcheck K1: WBINVD, VMX controls, CR2, SMP unmap");
    selfcheck_k1();
    stage("selfcheck K2: failed VM entries (VMfail), neighbours keep working");
    selfcheck_k2();
    if (bi->numNodes > 1) {
        stage("selfcheck MC: a passive server called from core 1");
        selfcheck_mc();
    }
#ifdef CONFIG_X86_VTX_DEADLINE
    stage("selfcheck DL: VMEnter with a deadline (VMX-preemption timer armed by the kernel)");
    selfcheck_dl();
#endif
#ifdef CONFIG_VTD_INTREMAP
    stage("selfcheck IR: VT-d interrupt remapping, PIT through IOAPIC pin 2");
    selfcheck_ir();
#endif
#ifdef G1_SELFCHECK_ONLY
    out.mask = UNO_OUT_UART;
    out_s("G1 BENCH DONE\n");
    for (;;) {
        seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    }
#endif
    stage("vmexit_cpuid");
    bench_exit("vmexit_cpuid", g1_guest_cpuid, EXIT_REASON_CPUID);
#ifdef CONFIG_X86_VTX_MIT_PROBE
    bench_mit();
#endif
    stage("vmexit_vmcall");
    bench_exit("vmexit_vmcall", g1_guest_vmcall, EXIT_REASON_VMCALL);
    stage("ept_lazy_page");
    bench_lazy("ept_lazy_page", "ept_map_4k", GPA_LAZY_A, 0);
    stage("ept_lazy_page_copy4k");
    bench_lazy("ept_lazy_page_copy4k", "ept_copy4k_map_4k", GPA_LAZY_B, 1);
    stage("selfcheck: dirty log");
    selfcheck_dirtylog();
    if (res_dl >= 0) {
        /* what the EPT accessed/dirty flags cost the lazy-page cycle: the same without them */
        stage("ept_lazy_page_noad (EPT accessed/dirty flags switched off for this guest)");
        dl_switch(0);
        bench_lazy("ept_lazy_page_noad", "ept_map_4k_noad", GPA_LAZY_C, 0);
        dl_switch(1);
    }
    bench_dirtylog();

    br_done = alloc_obj(seL4_NotificationObject, 0);
    br_park = alloc_obj(seL4_NotificationObject, 0);
    bench_revoke();

    rec_table = 0; /* the budget runs have lines of their own on the screen */
    stage("mcs_budget_10ms");
    bench_budget("mcs_budget_10ms", 10000, 20000, G1_MCS_N, 0, 0);
    stage("mcs_budget_200ms");
    bench_budget("mcs_budget_200ms", 200000, 400000, 20, 0, 0);
    stage("mcs_budget_10ms_refills (scheduling context with 8 extra refills)");
    bench_budget("mcs_budget_10ms_refills", 10000, 20000, G1_MCS_N, 8, 0);
    stage("mcs_budget_10ms_vcpu (the thread spins inside a guest)");
    bench_budget("mcs_budget_10ms_vcpu", 10000, 20000, G1_MCS_N, 0, BUDGET_VCPU);
    stage("mcs_budget_10ms_vcpu_refills");
    bench_budget("mcs_budget_10ms_vcpu_refills", 10000, 20000, G1_MCS_N, 8, BUDGET_VCPU);
    rec_table = 1;

    if (bi->numNodes > 1) {
        bench_scaling();
    }

    out.mask = UNO_OUT_UART; /* from here on the screen shows the result pages */
    out_s("G1 BENCH DONE\n");
    if (out.screen) {
        screen_pages();
    }
    for (;;) {
        seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    }
    return 0;
}
