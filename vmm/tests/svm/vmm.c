/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * SVM spike test: a minimal seL4 root task that acts as a VMM for AMD SVM guests.
 * Runs on the uno-vmm kernel (seL4 16.0.0 + Spark patches + kernel-patches/svm) in
 * QEMU TCG, -cpu EPYC,+svm,+npt. Prints "[svm] PASS/FAIL <name>" and a summary line.
 *
 * What it checks (see docs/AMD_SVM_SPIKE.md): guest exits with the right reason and data
 * (port I/O, CPUID, nested page fault -> map -> continue, HLT), guest FPU state written and
 * read by the VMM, VMRUN refusing bad VMCB state without harming the kernel, kernel-owned
 * VMCB fields not writable, the guest not reaching memory outside its NPT (kernel image,
 * VMM pages, another VM), two VCPUs with separate NPTs, preemption of a spinning guest by
 * the timer + VMM notification, triple fault contained, TCB deletion with a bound VCPU,
 * the dirty log of guest memory (seL4_X86_EPTPML4_DirtyLog) and its write protection (svm/0015); that the VMRUN after an NPT unmap or
 * root deletion flushes the guest's cached translations ([TLB] checks); with a multi-core kernel
 * (make svm-spike SVM_NODES=2) a guest running on core 1 loses an unmapped page at once.
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sel4/arch/svm.h>
#include <sel4/arch/vmenter.h>
#include <sel4/arch/dirty_log.h>

seL4_IPCBuffer *__sel4_ipc_buffer;
char __sel4_print_error;

typedef unsigned long u64;
typedef unsigned int u32;

/* ---------- output ---------- */

#ifdef CONFIG_PRINTING
static void out_c(char c)
{
    seL4_DebugPutChar(c);
}
#else
/* Release kernel: no debug printing, so write COM1 through an I/O port cap */
static seL4_CPtr com1;
static void out_c(char c)
{
    if (c == '\n') {
        out_c('\r');
    }
    while (com1 && !(seL4_X86_IOPort_In8(com1, 0x3fd).result & 0x20)) {
    }
    if (com1) {
        seL4_X86_IOPort_Out8(com1, 0x3f8, c);
    }
}
#endif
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

static int passes, failures;

static void check(int ok, const char *name)
{
    out_s(ok ? "[svm] PASS " : "[svm] FAIL ");
    out_s(name);
    out_c('\n');
    if (ok) {
        passes++;
    } else {
        failures++;
    }
}

static void note(const char *s, u64 v)
{
    out_s("[svm]   ");
    out_s(s);
    out_x(v);
    out_c('\n');
}

static void __attribute__((noreturn)) fatal(const char *s, u64 v)
{
    out_s("[svm] FATAL ");
    out_s(s);
    out_c(' ');
    out_x(v);
    out_s("\nSVM SPIKE DONE\n");
    for (;;) {
        seL4_Yield();
    }
}

static void *memset_(void *d, int c, u64 n)
{
    unsigned char *p = d;
    while (n--) {
        *p++ = c;
    }
    return d;
}
static void memcpy_(void *d, const void *s, u64 n)
{
    unsigned char *p = d;
    const unsigned char *q = s;
    while (n--) {
        *p++ = *q++;
    }
}
/* gcc may emit calls to these */
void *memset(void *d, int c, u64 n)
{
    return memset_(d, c, n);
}
void *memcpy(void *d, const void *s, u64 n)
{
    memcpy_(d, s, n);
    return d;
}

/* ---------- capabilities and memory ---------- */

static seL4_BootInfo *bi;
static seL4_CPtr slot_next, slot_end;

static seL4_CPtr alloc_slot(void)
{
    if (slot_next >= slot_end) {
        fatal("out of cnode slots", slot_next);
    }
    return slot_next++;
}

static seL4_CPtr alloc_obj(seL4_Word type, seL4_Word size_bits)
{
    seL4_CPtr slot = alloc_slot();
    for (seL4_Word i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
        if (bi->untypedList[i].isDevice) {
            continue;
        }
        if (seL4_Untyped_Retype(bi->untyped.start + i, type, size_bits, seL4_CapInitThreadCNode, 0, 0, slot, 1) ==
            seL4_NoError) {
            return slot;
        }
    }
    fatal("out of untyped for type", type);
}

static seL4_CPtr copy_cap(seL4_CPtr src)
{
    seL4_CPtr dst = alloc_slot();
    if (seL4_CNode_Copy(seL4_CapInitThreadCNode, dst, seL4_WordBits, seL4_CapInitThreadCNode, src, seL4_WordBits,
                        seL4_AllRights)) {
        fatal("cnode copy", src);
    }
    return dst;
}

#define VMM_WINDOW 0x10000000ul
static u64 vmm_next_va = VMM_WINDOW;

/* Map a frame into the VMM's own address space (creating paging structures on demand). */
static void *vmm_map(seL4_CPtr frame)
{
    u64 va = vmm_next_va;
    vmm_next_va += 4096;
    for (int tries = 0; tries < 4; tries++) {
        int err = seL4_X86_Page_Map(frame, seL4_CapInitThreadVSpace, va, seL4_ReadWrite, seL4_X86_Default_VMAttributes);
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

/* ---------- a VM: VCPU + NPT + guest memory ---------- */

#define GPA_CODE  0x1000ul
#define GPA_DATA  0x2000ul
#define GPA_PML4  0x4000ul
#define GPA_PDPT  0x5000ul
#define GPA_PD    0x6000ul
#define GPA_DEMAND 0x200000ul

struct vm {
    const char *name;
    seL4_CPtr vcpu, npt, npt_pdpt, npt_pd, npt_pt0;
    u64 *data;          /* VMM view of the guest data page */
    u64 data_hpa;
    u64 *demand;        /* VMM view of the demand-mapped page (A only) */
    seL4_CPtr demand_npt; /* its frame cap mapped into the NPT */
};

static void npt_map_frame(struct vm *vm, seL4_CPtr frame, u64 gpa)
{
    int err = seL4_X86_Page_MapEPT(frame, vm->npt, gpa, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes);
    if (err) {
        fatal("npt map frame", err);
    }
}

/* A guest page: one frame, mapped into the NPT at gpa and into the VMM. */
static void *guest_page_cap(struct vm *vm, u64 gpa, u64 *hpa, seL4_CPtr *npt_cap)
{
    seL4_CPtr f = alloc_obj(seL4_X86_4K, 0);
    if (npt_cap) {
        *npt_cap = f;
    }
    seL4_CPtr view = copy_cap(f);
    npt_map_frame(vm, f, gpa);
    if (hpa) {
        seL4_X86_Page_GetAddress_t a = seL4_X86_Page_GetAddress(f);
        *hpa = a.paddr;
    }
    return vmm_map(view);
}

static void *guest_page(struct vm *vm, u64 gpa, u64 *hpa)
{
    return guest_page_cap(vm, gpa, hpa, 0);
}

static void vmcb_w(seL4_CPtr vcpu, u64 field, u64 value)
{
    seL4_X86_VCPU_WriteVMCB_t r = seL4_X86_VCPU_WriteVMCB(vcpu, field, value);
    if (r.error) {
        fatal("WriteVMCB", field);
    }
}

static u64 vmcb_r(seL4_CPtr vcpu, u64 field)
{
    seL4_X86_VCPU_ReadVMCB_t r = seL4_X86_VCPU_ReadVMCB(vcpu, field);
    if (r.error) {
        fatal("ReadVMCB", field);
    }
    return r.value;
}

static void seg(seL4_CPtr vcpu, int n, u64 sel, u64 attrib, u64 limit, u64 base)
{
    vmcb_w(vcpu, SEL4_SVM_VMCB_SEG_SELECTOR(n), sel);
    vmcb_w(vcpu, SEL4_SVM_VMCB_SEG_ATTRIB(n), attrib);
    vmcb_w(vcpu, SEL4_SVM_VMCB_SEG_LIMIT(n), limit);
    vmcb_w(vcpu, SEL4_SVM_VMCB_SEG_BASE(n), base);
}

#define GUEST_CR0  0x80010033ul /* PG | WP | NE | ET | MP | PE */
#define GUEST_CR4  0x620ul      /* OSXMMEXCPT | OSFXSR | PAE */
#define GUEST_EFER 0x500ul      /* LMA | LME (the kernel adds SVME) */

/* 64-bit flat guest state; RIP is passed on every VMEnter */
static void vm_reset_state(struct vm *vm)
{
    seL4_CPtr v = vm->vcpu;
    seg(v, SEL4_SVM_SEG_CS, 0x08, 0xa9b, 0xffffffff, 0);
    seg(v, SEL4_SVM_SEG_DS, 0x10, 0xc93, 0xffffffff, 0);
    seg(v, SEL4_SVM_SEG_ES, 0x10, 0xc93, 0xffffffff, 0);
    seg(v, SEL4_SVM_SEG_SS, 0x10, 0xc93, 0xffffffff, 0);
    seg(v, SEL4_SVM_SEG_FS, 0x10, 0xc93, 0xffffffff, 0);
    seg(v, SEL4_SVM_SEG_GS, 0x10, 0xc93, 0xffffffff, 0);
    seg(v, SEL4_SVM_SEG_TR, 0x18, 0x08b, 0x67, 0);
    seg(v, SEL4_SVM_SEG_LDTR, 0, 0, 0, 0);
    seg(v, SEL4_SVM_SEG_GDTR, 0, 0, 0, 0);
    seg(v, SEL4_SVM_SEG_IDTR, 0, 0, 0, 0);
    vmcb_w(v, SEL4_SVM_VMCB_CPL, 0);
    vmcb_w(v, SEL4_SVM_VMCB_EFER, GUEST_EFER);
    vmcb_w(v, SEL4_SVM_VMCB_CR0, GUEST_CR0);
    vmcb_w(v, SEL4_SVM_VMCB_CR4, GUEST_CR4);
    vmcb_w(v, SEL4_SVM_VMCB_CR3, GPA_PML4);
    vmcb_w(v, SEL4_SVM_VMCB_RFLAGS, 2);
    vmcb_w(v, SEL4_SVM_VMCB_RSP, GPA_DATA + 0x1000);
    vmcb_w(v, SEL4_SVM_VMCB_DR7, 0x400);
    vmcb_w(v, SEL4_SVM_VMCB_DR6, 0xffff0ff0);
}

extern const char guest_blob_start[], guest_blob_end[];

/* root: an EPT PML4 capability to use as the NPT root, or 0 to allocate one */
static void vm_create_root(struct vm *vm, const char *name, seL4_CPtr root)
{
    vm->name = name;
    vm->vcpu = alloc_obj(seL4_X86_VCPUObject, 0);
    vm->npt = root ? root : alloc_obj(seL4_X86_EPTPML4Object, 0);
    if (seL4_X86_ASIDPool_Assign(seL4_CapInitThreadASIDPool, vm->npt)) {
        fatal("asid assign", 0);
    }
    vm->npt_pdpt = alloc_obj(seL4_X86_EPTPDPTObject, 0);
    vm->npt_pd = alloc_obj(seL4_X86_EPTPDObject, 0);
    vm->npt_pt0 = alloc_obj(seL4_X86_EPTPTObject, 0);
    if (seL4_X86_EPTPDPT_Map(vm->npt_pdpt, vm->npt, 0, seL4_X86_EPT_Default_VMAttributes) ||
        seL4_X86_EPTPD_Map(vm->npt_pd, vm->npt, 0, seL4_X86_EPT_Default_VMAttributes) ||
        seL4_X86_EPTPT_Map(vm->npt_pt0, vm->npt, 0, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("npt skeleton", 0);
    }
    char *code = guest_page(vm, GPA_CODE, 0);
    vm->data = guest_page(vm, GPA_DATA, &vm->data_hpa);
    u64 *pml4 = guest_page(vm, GPA_PML4, 0);
    u64 *pdpt = guest_page(vm, GPA_PDPT, 0);
    u64 *pd = guest_page(vm, GPA_PD, 0);
    memcpy_(code, guest_blob_start, guest_blob_end - guest_blob_start);
    pml4[0] = GPA_PDPT | 7;
    pdpt[0] = GPA_PD | 7;
    for (u64 i = 0; i < 512; i++) {
        pd[i] = (i << 21) | 0x87; /* 2 MiB, identity */
    }
    vm_reset_state(vm);
}

static void vm_create(struct vm *vm, const char *name)
{
    vm_create_root(vm, name, 0);
}

static void vm_bind(struct vm *vm)
{
    if (seL4_X86_VCPU_SetTCB(vm->vcpu, seL4_CapInitThreadTCB) ||
        seL4_TCB_SetEPTRoot(seL4_CapInitThreadTCB, vm->npt)) {
        fatal("bind vcpu", 0);
    }
}

/* ---------- running the guest ---------- */

#define R_EAX 0
#define R_EBX 1
#define R_ECX 2
#define R_EDX 3
#define R_EDI 5
#define R_R12 11
#define R_R13 12
#define R_R14 13
#define R_R15 14
#define NGPR 15

struct exit {
    u64 result, badge, rip, code, info1, info2, nrip, exitintinfo;
    u64 gpr[NGPR];
};

static u64 kernel_page_hpa; /* a host page owned by the kernel (from bootinfo) */
static u64 vmenters;        /* VMEnter calls made by the tests */
static u64 run_intercepts = SEL4_SVM_INTERCEPT_CPUID | SEL4_SVM_INTERCEPT_HLT;

static void vm_run(u64 rip, u64 eventinj, struct exit *e)
{
    seL4_SetMR(SEL4_VMENTER_CALL_EIP_MR, rip);
    seL4_SetMR(SEL4_VMENTER_CALL_SVM_INTERCEPT_MR, run_intercepts);
    seL4_SetMR(SEL4_VMENTER_CALL_SVM_EVENTINJ_MR, eventinj);
    e->badge = 0;
    vmenters++;
    e->result = seL4_VMEnter(&e->badge);
    e->rip = seL4_GetMR(SEL4_VMENTER_CALL_EIP_MR);
    if (e->result == SEL4_VMENTER_RESULT_FAULT) {
        e->code = seL4_GetMR(SEL4_VMENTER_SVM_EXITCODE_MR);
        e->info1 = seL4_GetMR(SEL4_VMENTER_SVM_EXITINFO1_MR);
        e->info2 = seL4_GetMR(SEL4_VMENTER_SVM_EXITINFO2_MR);
        e->nrip = seL4_GetMR(SEL4_VMENTER_SVM_NRIP_MR);
        e->exitintinfo = seL4_GetMR(SEL4_VMENTER_FAULT_EXITINTINFO);
        for (int i = 0; i < NGPR; i++) {
            e->gpr[i] = seL4_GetMR(SEL4_VMENTER_FAULT_EAX + i);
        }
    } else {
        e->code = 0;
    }
}

static void set_gprs(struct vm *vm, const u64 *g)
{
    seL4_VCPUContext c = {
        .eax = g[0], .ebx = g[1], .ecx = g[2], .edx = g[3], .esi = g[4], .edi = g[5], .ebp = g[6],
        .r8 = g[7], .r9 = g[8], .r10 = g[9], .r11 = g[10], .r12 = g[11], .r13 = g[12], .r14 = g[13], .r15 = g[14],
    };
    if (seL4_X86_VCPU_WriteRegisters(vm->vcpu, &c)) {
        fatal("WriteRegisters", 0);
    }
}


static void start_regs(struct vm *vm, u64 mode, u64 marker, u64 forbidden)
{
    u64 g[NGPR] = {0};
    g[R_EDI] = mode;
    g[R_R12] = kernel_page_hpa;
    g[R_R13] = marker;
    g[R_R14] = forbidden;
    set_gprs(vm, g);
}

static void show_exit(const char *what, struct exit *e)
{
    out_s("[svm]   ");
    out_s(what);
    out_s(": result ");
    out_u(e->result);
    out_s(" code ");
    out_x(e->code);
    out_s(" info1 ");
    out_x(e->info1);
    out_s(" info2 ");
    out_x(e->info2);
    out_s(" rip ");
    out_x(e->rip);
    out_s(" nrip ");
    out_x(e->nrip);
    out_c('\n');
}

static int is_exit(struct exit *e, u64 code)
{
    return e->result == SEL4_VMENTER_RESULT_FAULT && e->code == code;
}

static int is_out(struct exit *e, u64 port, u64 size_bit)
{
    return is_exit(e, SEL4_SVM_EXIT_IOIO) && SEL4_SVM_IOIO_PORT(e->info1) == port &&
           !(e->info1 & SEL4_SVM_IOIO_IN) && (e->info1 & size_bit);
}

/* ---------- FPU image helpers (XSAVE standard format, CONFIG_XSAVE_SIZE bytes) ---------- */

static seL4_X86_VCPU_ReadFPU_t fpu_chunk(seL4_CPtr vcpu, u64 idx)
{
    seL4_X86_VCPU_ReadFPU_t c = seL4_X86_VCPU_ReadFPU(vcpu, idx);
    if (c.error) {
        fatal("ReadFPU", idx);
    }
    return c;
}

static int fpu_write(seL4_CPtr vcpu, u64 idx, seL4_X86_VCPU_ReadFPU_t c)
{
    return seL4_X86_VCPU_WriteFPU(vcpu, idx, c.w0, c.w1, c.w2, c.w3, c.w4, c.w5, c.w6, c.w7);
}

/* ---------- second thread for the preemption test ---------- */

static volatile u64 *spin_counter;
static seL4_CPtr t2_ntfn_badged;
static seL4_CPtr t2_park;
static char t2_stack[8192] __attribute__((aligned(16)));

static void thread2(void)
{
    /* Runs only when the VMM thread (spinning in its guest) is preempted by the timer. */
    while (*spin_counter < 100000) {
    }
    seL4_Signal(t2_ntfn_badged);
    for (;;) {
        seL4_Wait(t2_park, 0);
    }
}

/* ---------- the tests ---------- */

static struct vm A, B, C;

static void test_type_separation(void)
{
    /* A normal x86 PML4 (with the kernel's upper-half mappings) must not become an NPT root */
    check(seL4_TCB_SetEPTRoot(seL4_CapInitThreadTCB, seL4_CapInitThreadVSpace) != seL4_NoError,
          "normal PML4 rejected as NPT root (SetEPTRoot)");
    seL4_CPtr f = alloc_obj(seL4_X86_4K, 0);
    check(seL4_X86_Page_MapEPT(f, seL4_CapInitThreadVSpace, 0x1000, seL4_ReadWrite,
                               seL4_X86_EPT_Default_VMAttributes) != seL4_NoError,
          "frame cannot be MapEPT'd into a normal PML4");
}

static void test_vmcb_api(struct vm *vm)
{
    static const u64 owned[] = {
        SEL4_SVM_VMCB_NCR3, SEL4_SVM_VMCB_ASID, SEL4_SVM_VMCB_IOPM_BASE, SEL4_SVM_VMCB_MSRPM_BASE,
        SEL4_SVM_VMCB_NESTED_CTL, SEL4_SVM_VMCB_TLB_CONTROL, SEL4_SVM_VMCB_CLEAN, SEL4_SVM_VMCB_LBR_CTL,
        SEL4_SVM_VMCB_INTERCEPT_MISC3, SEL4_SVM_VMCB_EXITCODE, SEL4_SVM_VMCB_EXITINFO1, SEL4_SVM_VMCB_NRIP,
        0x098 /* AVIC BAR */, 0x0E0 /* AVIC backing page */, 0x108 /* VMSA */, 0x123, 0x5E0 /* S_CET */,
        0x1000, ~0ul,
    };
    int ok = 1;
    for (u64 i = 0; i < sizeof(owned) / sizeof(owned[0]); i++) {
        if (seL4_X86_VCPU_WriteVMCB(vm->vcpu, owned[i], 0x1000).error != seL4_IllegalOperation) {
            note("kernel-owned/unknown field was writable: ", owned[i]);
            ok = 0;
        }
    }
    check(ok, "kernel-owned and unknown VMCB fields refuse writes (19 fields)");

    u64 w = seL4_X86_VCPU_WriteVMCB(vm->vcpu, SEL4_SVM_VMCB_INTERCEPT_MISC1, 0).written;
    u64 need1 = SEL4_SVM_INTERCEPT_INTR | SEL4_SVM_INTERCEPT_NMI | SEL4_SVM_INTERCEPT_SHUTDOWN |
                SEL4_SVM_INTERCEPT_IOIO_PROT | SEL4_SVM_INTERCEPT_MSR_PROT | SEL4_SVM_INTERCEPT_INVLPGA;
    u64 w2 = seL4_X86_VCPU_WriteVMCB(vm->vcpu, SEL4_SVM_VMCB_INTERCEPT_MISC2, 0).written;
    u64 need2 = SEL4_SVM_INTERCEPT_VMRUN | SEL4_SVM_INTERCEPT_VMLOAD | SEL4_SVM_INTERCEPT_VMSAVE |
                SEL4_SVM_INTERCEPT_STGI | SEL4_SVM_INTERCEPT_CLGI | SEL4_SVM_INTERCEPT_XSETBV;
    u64 we = seL4_X86_VCPU_WriteVMCB(vm->vcpu, SEL4_SVM_VMCB_INTERCEPT_EXC, 0).written;
    u64 wd = seL4_X86_VCPU_WriteVMCB(vm->vcpu, SEL4_SVM_VMCB_INTERCEPT_DR, 0).written;
    check((w & need1) == need1 && (w2 & need2) == need2 && (we & 0x60002) == 0x60002 && (wd & 0xf000f) == 0xf000f,
          "mandatory intercepts stay on when the VMM clears them");
    u64 ic = seL4_X86_VCPU_WriteVMCB(vm->vcpu, SEL4_SVM_VMCB_INT_CTL, ~0ul).written;
    check((ic & SEL4_SVM_INT_CTL_V_INTR_MASKING) && !(ic & (1ul << 31)) && !(ic & (1ul << 25)),
          "INT_CTL: V_INTR_MASKING forced, AVIC/vGIF bits stripped");
    vmcb_w(vm->vcpu, SEL4_SVM_VMCB_INT_CTL, 0);
    u64 ef = seL4_X86_VCPU_WriteVMCB(vm->vcpu, SEL4_SVM_VMCB_EFER, GUEST_EFER).written;
    check(ef == (GUEST_EFER | (1ul << 12)), "EFER.SVME forced on in the guest EFER");
    check(vmcb_r(vm->vcpu, SEL4_SVM_VMCB_CR3) == GPA_PML4 && vmcb_r(vm->vcpu, SEL4_SVM_VMCB_SEG_ATTRIB(SEL4_SVM_SEG_CS)) == 0xa9b,
          "VMCB state fields read back");
}

/* VMRUN with state the CPU refuses: a VMEXIT_INVALID fault for the VMM, kernel unharmed */
static void test_bad_vmcb(struct vm *vm)
{
    struct exit e;
    start_regs(vm, 4, 0, 0);

    vmcb_w(vm->vcpu, SEL4_SVM_VMCB_CR0, GUEST_CR0 | (1ul << 32));
    vm_run(GPA_CODE, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_INVALID), "VMRUN with reserved CR0 bit -> VMEXIT_INVALID to the VMM");
    if (!is_exit(&e, SEL4_SVM_EXIT_INVALID)) {
        show_exit("bad CR0", &e);
    }
    vm_reset_state(vm);

    vmcb_w(vm->vcpu, SEL4_SVM_VMCB_EFER, GUEST_EFER | (1ul << 63));
    vm_run(GPA_CODE, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_INVALID), "VMRUN with reserved EFER bit -> VMEXIT_INVALID");
    vm_reset_state(vm);

    vmcb_w(vm->vcpu, SEL4_SVM_VMCB_CR0, 0x80000001ul); /* PG without PE... CR0.PG=1,PE=1 but CR4.PAE=0 below */
    vmcb_w(vm->vcpu, SEL4_SVM_VMCB_CR4, 0);
    vm_run(GPA_CODE, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_INVALID), "VMRUN with long mode but CR4.PAE=0 -> VMEXIT_INVALID");
    vm_reset_state(vm);

    /* NMI vector injected as an exception is an invalid EVENTINJ */
    vm_run(GPA_CODE, SEL4_SVM_EVENT_VALID | SEL4_SVM_EVENT_TYPE_EXCP | 2, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_INVALID), "VMRUN with invalid EVENTINJ -> VMEXIT_INVALID");
    vm_reset_state(vm);
}

static void test_fpu_setup(struct vm *vm)
{
    /* xmm0 = bytes 160..175 = words 20,21 (chunk 2: w4, w5); XSTATE_BV = word 64 (chunk 8: w0) */
    seL4_X86_VCPU_ReadFPU_t c2 = fpu_chunk(vm->vcpu, 2);
    c2.w4 = 0x01234567deadbeeful;
    c2.w5 = 0;
    check(fpu_write(vm->vcpu, 2, c2) == seL4_NoError, "WriteFPU xmm0");
    seL4_X86_VCPU_ReadFPU_t c8 = fpu_chunk(vm->vcpu, 8);
    c8.w0 |= 2; /* XSTATE_BV.SSE: otherwise XRSTOR puts the SSE registers in their init state */
    check(fpu_write(vm->vcpu, 8, c8) == seL4_NoError, "WriteFPU XSAVE header (XSTATE_BV.SSE)");

    seL4_X86_VCPU_ReadFPU_t c0 = fpu_chunk(vm->vcpu, 0), bad = c0;
    bad.w3 = (bad.w3 & ~0xfffffffful) | 0xffffffffu; /* MXCSR with reserved bits */
    int e1 = fpu_write(vm->vcpu, 0, bad);
    seL4_X86_VCPU_ReadFPU_t bad8 = c8;
    bad8.w0 |= 1ul << 62; /* XSTATE_BV bit outside XCR0 */
    int e2 = fpu_write(vm->vcpu, 8, bad8);
    seL4_X86_VCPU_ReadFPU_t bad8b = c8;
    bad8b.w3 = 1; /* reserved header byte */
    int e3 = fpu_write(vm->vcpu, 8, bad8b);
    int e4 = seL4_X86_VCPU_ReadFPU(vm->vcpu, 1000).error;
    seL4_X86_VCPU_ReadFPU_t again = fpu_chunk(vm->vcpu, 0);
    check(e1 == seL4_InvalidArgument && e2 == seL4_InvalidArgument && e3 == seL4_InvalidArgument &&
          e4 == seL4_RangeError && again.w3 == c0.w3,
          "WriteFPU refuses state XRSTOR would fault on (MXCSR, XSTATE_BV, header), image unchanged");
}

static void test_vm_a(struct vm *vm, u64 secret_hpa, volatile u64 *secret)
{
    struct exit e;
    u64 g[NGPR];
    start_regs(vm, 1, 0xaaaa0001aaaa0001ul, secret_hpa);
    /* The VMM's own xmm0 must survive the guest's FPU use and must not leak into the guest
     * (built with -mgeneral-regs-only, so only this code touches SSE registers). */
    u64 mine = 0x7777666655554444ul, back;
    asm volatile("movq %0, %%xmm0" :: "r"(mine));

    vm_run(GPA_CODE, 0, &e);
    check(is_out(&e, 0x99, SEL4_SVM_IOIO_SZ8) && (e.gpr[R_EAX] & 0xff) == 'A',
          "exit IOIO: out8 port 0x99 value 'A'");
    if (!is_out(&e, 0x99, SEL4_SVM_IOIO_SZ8)) {
        show_exit("expected IOIO", &e);
        return;
    }
    note("IOIO next RIP (EXITINFO2) ", e.info2);

    vm_run(e.info2, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_CPUID) && (u32)e.gpr[R_EAX] == 0x40000000u, "exit CPUID leaf 0x40000000");
    if (!is_exit(&e, SEL4_SVM_EXIT_CPUID)) {
        show_exit("expected CPUID", &e);
        return;
    }
    memcpy_(g, e.gpr, sizeof(g));
    g[R_EAX] = 0x40000001;
    g[R_EBX] = 0x536f6e55; /* "UnoS" */
    g[R_ECX] = 0x74654d56; /* "VMet" */
    g[R_EDX] = 0x21217473; /* "st!!" */
    set_gprs(vm, g);

    vm_run(e.rip + 2, 0, &e);
    check(is_out(&e, 0x9a, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0x536f6e55u,
          "guest got the VMM's CPUID answer (out32 0x9a)");

    vm_run(e.info2, 0, &e);
    int npf = is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == GPA_DEMAND && (e.info1 & SEL4_SVM_NPF_GPA) &&
              (e.info1 & SEL4_SVM_NPF_WRITE) && !(e.info1 & SEL4_SVM_NPF_PRESENT);
    check(npf, "exit NPF: write to unmapped GPA 0x200000 (GPA bit, not present)");
    if (!npf) {
        show_exit("expected NPF", &e);
        return;
    }
    /* map a page there and let the guest retry the instruction */
    seL4_CPtr pt1 = alloc_obj(seL4_X86_EPTPTObject, 0);
    if (seL4_X86_EPTPT_Map(pt1, vm->npt, GPA_DEMAND, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("npt pt1", 0);
    }
    vm->demand = guest_page_cap(vm, GPA_DEMAND, 0, &vm->demand_npt);
    u64 npf_rip = e.rip;

    vm_run(npf_rip, 0, &e);
    check(is_out(&e, 0x9b, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0x55667788u &&
          vm->demand[0] == 0x1122334455667788ul,
          "guest continued after the VMM mapped the page; write landed in that frame");

    vm_run(e.info2, 0, &e);
    int kern = is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == kernel_page_hpa && !(e.info1 & SEL4_SVM_NPF_WRITE);
    check(kern, "guest read of a kernel-owned host page's address -> NPF, no access");
    if (!kern) {
        show_exit("expected NPF kernel page", &e);
    }

    vm_run(e.gpr[R_R15], 0, &e);
    int sec = is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == secret_hpa;
    check(sec && *secret == 0x5ec2e75ec2e7ul, "guest read of a VMM page's host address -> NPF, no access");
    if (!sec) {
        show_exit("expected NPF secret", &e);
    }

    vm_run(e.gpr[R_R15], 0, &e);
    check(is_out(&e, 0x9c, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0xdeadbeefu,
          "guest sees xmm0 written by the VMM (WriteFPU)");

    vm_run(e.info2, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_HLT), "exit HLT");
    seL4_X86_VCPU_ReadFPU_t c2 = fpu_chunk(vm->vcpu, 2);
    check(c2.w6 == 0x5555aaaa12345678ul, "VMM reads xmm1 set by the guest (ReadFPU)");
    asm volatile("movq %%xmm0, %0" : "=r"(back));
    check(back == mine, "VMM's own xmm0 intact across guest runs (guest saw its own xmm0)");
    note("nRIP reported at HLT (0 = CPU without NRIP save): ", e.nrip);
}

static void test_vm_b(struct vm *b, struct vm *a)
{
    struct exit e;
    start_regs(b, 2, 0xbbbb0002bbbb0002ul, a->data_hpa);
    vm_run(GPA_CODE, 0, &e);
    check(is_out(&e, 0x9d, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0xbbbb0002u,
          "VM B (own VCPU + NPT, same GPAs) reads its own marker");
    vm_run(e.info2, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == a->data_hpa,
          "VM B read of VM A's page by host address -> NPF");
    vm_run(e.gpr[R_R15], 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == GPA_DEMAND,
          "VM B cannot see the page mapped only into VM A's NPT");
    vm_run(e.gpr[R_R15], 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_HLT), "VM B exit HLT");
    check(a->data[0x800 / 8] == 0xaaaa0001aaaa0001ul && b->data[0x800 / 8] == 0xbbbb0002bbbb0002ul,
          "frames of A and B hold their own markers");
}

static void test_vm_a_again(struct vm *a)
{
    struct exit e;
    start_regs(a, 4, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    check(is_out(&e, 0x9d, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0xaaaa0001u,
          "VM A rebound after B: still sees its own marker");
    vm_run(e.info2, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_HLT), "VM A exit HLT");
}

static void test_preemption(struct vm *a)
{
    seL4_CPtr ntfn = alloc_obj(seL4_NotificationObject, 0);
    t2_park = alloc_obj(seL4_NotificationObject, 0);
    t2_ntfn_badged = alloc_slot();
    if (seL4_CNode_Mint(seL4_CapInitThreadCNode, t2_ntfn_badged, seL4_WordBits, seL4_CapInitThreadCNode, ntfn,
                        seL4_WordBits, seL4_AllRights, 0x42)) {
        fatal("mint", 0);
    }
    if (seL4_TCB_BindNotification(seL4_CapInitThreadTCB, ntfn)) {
        fatal("bind ntfn", 0);
    }
    spin_counter = &a->data[0x900 / 8];
    *spin_counter = 0;

    seL4_CPtr tcb = alloc_obj(seL4_TCBObject, 0);
    seL4_CPtr sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
    if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start, sc, 2000, 2000, 0, 0, 0) ||
        seL4_TCB_Configure(tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, 0, 0) ||
        seL4_TCB_SetSchedParams(tcb, seL4_CapInitThreadTCB, seL4_MaxPrio, seL4_MaxPrio, sc, 0)) {
        fatal("thread2 setup", 0);
    }
    seL4_UserContext ctx = {0};
    ctx.rip = (u64)thread2;
    ctx.rsp = ((u64)t2_stack + sizeof(t2_stack)) - 8;
    ctx.rflags = 0x202;
    if (seL4_TCB_WriteRegisters(tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("thread2 start", 0);
    }

    struct exit e;
    start_regs(a, 5, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    check(e.result == SEL4_VMENTER_RESULT_NOTIF && e.badge == 0x42 && *spin_counter >= 100000,
          "spinning guest preempted by the timer; other thread ran and its signal ended VMEnter");
    note("guest loop iterations before the signal: ", *spin_counter);
    note("guest RIP returned with the notification: ", e.rip);
    /* No VM exit message here: the registers of the interrupted guest come from ReadGPRs.
     * rax lives in the VMCB, the others in the VCPU object; rbx counts with the memory counter
     * (one behind if the guest was stopped between the two increments). */
    seL4_VCPUContext g;
    seL4_Error gerr = seL4_X86_VCPU_ReadGPRs(a->vcpu, &g);
    u64 cnt = *spin_counter;
    check(gerr == seL4_NoError && g.eax == 0x1122334455667788ul && (g.ebx == cnt || g.ebx + 1 == cnt) &&
          g.edi == 5 && g.r12 == kernel_page_hpa,
          "ReadGPRs after a VMEnter ended by a notification: registers of the interrupted guest");
    check(seL4_X86_VCPU_ReadGPRs(B.vcpu, &g) == seL4_IllegalOperation,
          "ReadGPRs of a VCPU not bound to the calling thread is refused");
    seL4_TCB_UnbindNotification(seL4_CapInitThreadTCB);
    seL4_TCB_Suspend(tcb);
}

static void test_triple_fault(struct vm *vm)
{
    struct exit e;
    start_regs(vm, 3, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_SHUTDOWN), "guest triple fault -> SHUTDOWN exit to the VMM (host keeps running)");
    if (!is_exit(&e, SEL4_SVM_EXIT_SHUTDOWN)) {
        show_exit("expected SHUTDOWN", &e);
    }
    /* VMCB state is undefined after SHUTDOWN: reset and run again */
    vm_reset_state(vm);
    start_regs(vm, 4, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    check(is_out(&e, 0x9d, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0xbbbb0002u,
          "same VCPU runs again after reset");
}

/* An event whose delivery a #VMEXIT interrupted is injected again (kernel-patches/svm/0005; the
 * VMX counterpart is vtx/0012, docs/SMP_MULTICORE_REPORT.md). The VMM injects an event while the
 * guest's stack page is not in the NPT: the delivery pushes onto it, so the exit is an NPF during
 * event delivery (EXITINTINFO valid). The VMM maps the page and enters again with the EVENTINJ of
 * the exit message, as libvmm does; the guest's handler must run, with the error code for #GP. */
extern const char guest_evh[];
#define GPA_EV_GDT   0x30000ul
#define GPA_EV_IDT   0x31000ul
#define GPA_EV_STACK 0x38000ul /* one page per case, mapped by the test after the first exit */

static void test_event_requeue(struct vm *vm)
{
    static const struct {
        const char *check;
        u64 ev;
    } evs[3] = {
        {"event re-queue: an injected interrupt whose delivery hit an NPF is injected again",
         SEL4_SVM_EVENT_VALID | SEL4_SVM_EVENT_TYPE_INTR | 0x40},
        {"event re-queue: an injected #GP whose delivery hit an NPF is injected again, with its error code",
         SEL4_SVM_EVENT_VALID | SEL4_SVM_EVENT_EV | SEL4_SVM_EVENT_TYPE_EXCP | 13 | (0x5a58ul << 32)},
        {"event re-queue: an injected NMI whose delivery hit an NPF is injected again",
         SEL4_SVM_EVENT_VALID | SEL4_SVM_EVENT_TYPE_NMI | 2},
    };
    u64 *gdt = guest_page(vm, GPA_EV_GDT, 0);
    u64 *idt = guest_page(vm, GPA_EV_IDT, 0);
    gdt[1] = 0x00af9b000000fffful; /* 8: 64-bit ring-0 code, as CS of vm_reset_state() */
    gdt[2] = 0x00cf93000000fffful; /* 16: data */
    u64 h = GPA_CODE + (u64)(guest_evh - guest_blob_start);
    for (int i = 0; i < 3; i++) {
        int v = (int)(evs[i].ev & 0xff);
        /* 64-bit interrupt gate, selector 8, DPL 0, present */
        idt[2 * v] = (h & 0xffff) | (8ul << 16) | (0x8eul << 40) | (((h >> 16) & 0xffff) << 48);
        idt[2 * v + 1] = h >> 32;
    }
    for (int i = 0; i < 3; i++) {
        struct exit e, e2;
        u64 stack = GPA_EV_STACK + (u64)i * 0x1000ul;
        vm_reset_state(vm);
        seg(vm->vcpu, SEL4_SVM_SEG_GDTR, 0, 0, 23, GPA_EV_GDT);
        seg(vm->vcpu, SEL4_SVM_SEG_IDTR, 0, 0, 0xfff, GPA_EV_IDT);
        vmcb_w(vm->vcpu, SEL4_SVM_VMCB_RSP, stack + 0x1000);
        vmcb_w(vm->vcpu, SEL4_SVM_VMCB_RFLAGS, 0x202);
        start_regs(vm, 12, 0, 0);
        vm_run(GPA_CODE, evs[i].ev, &e);
        u64 back = seL4_GetMR(SEL4_VMENTER_CALL_SVM_EVENTINJ_MR);
        int npf = is_exit(&e, SEL4_SVM_EXIT_NPF) && (e.info2 & ~0xffful) == stack;
        (void)guest_page(vm, stack, 0);
        vm_run(e.rip, back, &e2);
        int ran = is_out(&e2, 0x9c, SEL4_SVM_IOIO_SZ32) && (u32)e2.gpr[R_EAX] == 0x600du &&
                  (!(evs[i].ev & SEL4_SVM_EVENT_EV) || e2.gpr[R_EBX] == 0x5a58);
        int ok = npf && e.exitintinfo == evs[i].ev && back == evs[i].ev && ran;
        check(ok, evs[i].check);
        if (!ok) {
            show_exit("first exit", &e);
            note("  EXITINTINFO: ", e.exitintinfo);
            note("  EVENTINJ in the exit message: ", back);
            show_exit("after mapping the stack", &e2);
            note("  guest eax: ", e2.gpr[R_EAX]);
        }
    }
    vm_reset_state(vm);
}

static void test_tcb_delete(struct vm *vm)
{
    /* Bind a VCPU to a TCB, delete the TCB, reuse its memory as a frame, then rebind the VCPU.
     * Upstream x86 kept a dangling vcpu->vcpuTCB and wrote through it here. */
    seL4_CPtr ut = alloc_obj(seL4_UntypedObject, 12);
    seL4_CPtr t = alloc_slot();
    if (seL4_Untyped_Retype(ut, seL4_TCBObject, 0, seL4_CapInitThreadCNode, 0, 0, t, 1)) {
        fatal("tcb retype", 0);
    }
    if (seL4_X86_VCPU_SetTCB(vm->vcpu, t)) {
        fatal("bind to tcb", 0);
    }
    seL4_CNode_Delete(seL4_CapInitThreadCNode, t, seL4_WordBits);
    seL4_CPtr f = alloc_slot();
    int err = seL4_Untyped_Retype(ut, seL4_X86_4K, 0, seL4_CapInitThreadCNode, 0, 0, f, 1);
    if (err) {
        fatal("reuse retype", err);
    }
    u64 *p = vmm_map(f);
    memset_(p, 0xa5, 4096);
    err = seL4_X86_VCPU_SetTCB(vm->vcpu, seL4_CapInitThreadTCB);
    int intact = 1;
    for (int i = 0; i < 512; i++) {
        if (p[i] != 0xa5a5a5a5a5a5a5a5ul) {
            intact = 0;
        }
    }
    check(err == seL4_NoError && intact, "VCPU rebind after its TCB was deleted and the memory reused: no stale write");
}

/* Read every 4 KiB guest-physical page below 64 MiB: exactly the pages in the NPT are
 * readable, every other one is a nested page fault at that address. Also a stress test of
 * the exit path (about 16k exits). */
static void test_sweep(struct vm *a, u64 nmapped, const u64 *mapped)
{
    const u64 limit = 64ul << 20;
    struct exit e;
    u64 faults = 0, bad = 0;
    start_regs(a, 6, 0, limit);
    vm_run(GPA_CODE, 0, &e);
    while (is_exit(&e, SEL4_SVM_EXIT_NPF)) {
        int was_mapped = 0;
        for (u64 i = 0; i < nmapped; i++) {
            was_mapped |= e.info2 == mapped[i];
        }
        if (was_mapped || e.info2 != e.gpr[R_EBX] || (e.info1 & SEL4_SVM_NPF_WRITE) || !(e.info1 & SEL4_SVM_NPF_GPA)) {
            if (bad++ < 4) {
                show_exit("unexpected sweep fault", &e);
            }
        }
        faults++;
        vm_run(e.gpr[R_R15], 0, &e);
    }
    note("sweep nested page faults: ", faults);
    check(is_exit(&e, SEL4_SVM_EXIT_HLT) && bad == 0 && faults == (limit >> 12) - nmapped,
          "4 KiB sweep of GPA 0..64 MiB: only NPT-mapped pages readable, every other page faults");
}

/* The kernel writes TLB_CONTROL before every VMRUN and the CPU does not change it: read after the
 * exit it tells whether that VMRUN flushed the cached guest translations (1 = all ASIDs). With the
 * ASID it is the only way to see in the emulator whether stale translations could survive: QEMU TCG
 * drops them at every VMRUN anyway, so "the access faults" passes there with or without a flush. */
struct tlb_state {
    u64 asid, ctl;
};

static struct tlb_state tlb_state(struct vm *vm)
{
    struct tlb_state t = {vmcb_r(vm->vcpu, SEL4_SVM_VMCB_ASID), vmcb_r(vm->vcpu, SEL4_SVM_VMCB_TLB_CONTROL)};
    return t;
}

/* Stale translations unusable after `after`: the VMRUN flushed all ASIDs or the VCPU got an ASID
 * it never used (within a generation ASIDs are not reused). `before` is a VMRUN with nothing
 * changed in between, so it must not have flushed (otherwise the check could not fail). */
static int tlb_flushed(const char *what, struct tlb_state before, struct tlb_state after)
{
    out_s("[svm]   TLB ");
    out_s(what);
    out_s(": before ASID ");
    out_u(before.asid);
    out_s(" TLB_CONTROL ");
    out_u(before.ctl);
    out_s(", after ASID ");
    out_u(after.asid);
    out_s(" TLB_CONTROL ");
    out_u(after.ctl);
    out_c('\n');
    return before.ctl == 0 && (after.ctl == 1 || after.asid != before.asid);
}

/* Unmapping a frame from the NPT takes effect for the running guest */
static void test_npt_unmap(struct vm *a)
{
    struct exit e;
    start_regs(a, 7, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    check(is_out(&e, 0x9b, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0x55667788u, "guest reads the demand page");
    vm_run(e.info2, 0, &e);
    struct tlb_state t0 = tlb_state(a);
    if (seL4_X86_Page_Unmap(a->demand_npt)) {
        fatal("npt unmap", 0);
    }
    start_regs(a, 7, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    struct tlb_state t1 = tlb_state(a);
    check(is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == GPA_DEMAND, "after Page_Unmap from the NPT the same read faults");
    check(tlb_flushed("Page_Unmap", t0, t1),
          "[TLB] the VMRUN after Page_Unmap flushes the guest's cached translations");

    /* The same through deleting the mapped frame capability (finaliseCap unmaps it) */
    seL4_CPtr f;
    volatile u64 *p = guest_page_cap(a, GPA_DEMAND, 0, &f);
    p[0] = 0x0123456776543210ul;
    start_regs(a, 7, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    int read = is_out(&e, 0x9b, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0x76543210u;
    vm_run(e.info2, 0, &e);
    t0 = tlb_state(a);
    if (seL4_CNode_Delete(seL4_CapInitThreadCNode, f, seL4_WordBits)) {
        fatal("delete mapped frame cap", 0);
    }
    start_regs(a, 7, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    t1 = tlb_state(a);
    check(read && is_exit(&e, SEL4_SVM_EXIT_NPF) && e.info2 == GPA_DEMAND,
          "after deleting the mapped frame capability the read faults");
    check(tlb_flushed("frame cap deleted", t0, t1),
          "[TLB] the VMRUN after deleting a mapped frame capability flushes the guest's cached translations");
}

/* A VM's NPT root is deleted and a new root is retyped at the same physical address (what a manager
 * does when it destroys a VM and builds the next one from the same memory). The same nCR3 must not
 * let the VCPU keep its ASID and with it translations to the old VM's frames. Under the new, empty
 * root the first access must fault; on hardware without the flush the guest would run on. */
static struct vm D;

static void test_npt_root_reuse(void)
{
    struct exit e;
    seL4_CPtr ut = alloc_obj(seL4_UntypedObject, 12);
    seL4_CPtr r1 = alloc_slot();
    if (seL4_Untyped_Retype(ut, seL4_X86_EPTPML4Object, 0, seL4_CapInitThreadCNode, 0, 0, r1, 1)) {
        fatal("root reuse: first root", 0);
    }
    vm_create_root(&D, "D", r1); /* assigns it an ASID */
    vm_bind(&D);
    start_regs(&D, 2, 0xdddd0004dddd0004ul, 0);
    vm_run(GPA_CODE, 0, &e);
    int ran = is_out(&e, 0x9d, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0xdddd0004u;
    start_regs(&D, 4, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    ran &= is_out(&e, 0x9d, SEL4_SVM_IOIO_SZ32);
    struct tlb_state t0 = tlb_state(&D);

    /* Revoking the untyped deletes the root and the TCB's copy of it */
    if (seL4_CNode_Revoke(seL4_CapInitThreadCNode, ut, seL4_WordBits)) {
        fatal("root reuse: revoke", 0);
    }
    seL4_CPtr r2 = alloc_slot();
    if (seL4_Untyped_Retype(ut, seL4_X86_EPTPML4Object, 0, seL4_CapInitThreadCNode, 0, 0, r2, 1) ||
        seL4_X86_ASIDPool_Assign(seL4_CapInitThreadASIDPool, r2) ||
        seL4_TCB_SetEPTRoot(seL4_CapInitThreadTCB, r2)) {
        fatal("root reuse: second root", 0);
    }
    start_regs(&D, 4, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    struct tlb_state t1 = tlb_state(&D);
    /* the first access is the walk of the guest's own page tables (CR3 = GPA_PML4) or the code fetch */
    check(ran && is_exit(&e, SEL4_SVM_EXIT_NPF) && (e.info2 == GPA_PML4 || e.info2 == GPA_CODE),
          "NPT root deleted, a new empty root at the same address: the guest's first access faults");
    show_exit("first exit under the new root", &e);
    check(tlb_flushed("root deleted and retyped", t0, t1),
          "[TLB] after the NPT root is deleted and retyped at the same address the VCPU cannot use the old translations");
}

/* WBINVD exits to the VMM (kernel-patches/svm/0011), also when the VMM clears the intercept */
static void test_wbinvd(struct vm *a)
{
    struct exit e;
    u64 w = seL4_X86_VCPU_WriteVMCB(a->vcpu, SEL4_SVM_VMCB_INTERCEPT_MISC2, 0).written;
    start_regs(a, 10, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    int exits = is_exit(&e, SEL4_SVM_EXIT_WBINVD);
    if (!exits) {
        show_exit("expected WBINVD", &e);
    }
    vm_run(e.rip + (exits ? 2 : 0), 0, &e);
    check(exits && (w & SEL4_SVM_INTERCEPT_WBINVD) && is_exit(&e, SEL4_SVM_EXIT_HLT),
          "guest WBINVD exits to the VMM (intercept forced on), the VMM skips it");
}

/* Fresh ASIDs until the generation rolls over (QEMU offers 16 ASIDs) */
static void test_asid_churn(struct vm *a)
{
    struct exit e;
    u64 lo = ~0ul, hi = 0, wraps = 0, prev = 0;
    int ok = 1;
    for (int i = 0; i < 40; i++) {
        vmcb_w(a->vcpu, SEL4_SVM_VMCB_CR3, GPA_PML4); /* paging state edited: kernel must pick a new ASID */
        start_regs(a, 4, 0, 0);
        vm_run(GPA_CODE, 0, &e);
        ok &= is_out(&e, 0x9d, SEL4_SVM_IOIO_SZ32) && (u32)e.gpr[R_EAX] == 0xaaaa0001u;
        vm_run(e.info2, 0, &e);
        ok &= is_exit(&e, SEL4_SVM_EXIT_HLT);
        u64 asid = vmcb_r(a->vcpu, SEL4_SVM_VMCB_ASID);
        lo = asid < lo ? asid : lo;
        hi = asid > hi ? asid : hi;
        wraps += asid < prev;
        prev = asid;
    }
    note("ASIDs used: lowest ", lo);
    note("ASIDs used: highest ", hi);
    note("ASID generation rollovers seen: ", wraps);
    check(ok && lo >= 1 && wraps >= 2, "40 runs with forced new ASIDs: rollover handled, guest correct each time");
}

/* VCPU whose TCB has no NPT root: the kernel runs it on an all-zero root, so the very first
 * guest access is a nested page fault */
/* ---------- dirty log of guest memory ---------- */

#define GPA_FAR   0x805000ul  /* a page under its own NPT page table (PD entry 4) */
#define GPA_LARGE 0x1000000ul /* a 2 MiB mapping */

struct dirty_log {
    seL4_X86_EPTPML4_DirtyLog_t r;
    u64 bits[SEL4_X86_DIRTY_LOG_MAX_PAGES / 64];
};

static void dirty_log(struct vm *vm, u64 gpa, u64 pages, u64 flags, struct dirty_log *d)
{
    d->r = seL4_X86_EPTPML4_DirtyLog(vm->npt, gpa, pages, flags);
    if (d->r.error) {
        fatal("DirtyLog", d->r.error);
    }
    if (d->r.count > SEL4_X86_DIRTY_LOG_MAX_PAGES) {
        fatal("DirtyLog window", d->r.count);
    }
    /* the bitmap is in the IPC buffer: take it before the next invocation */
    for (u64 i = 0; i < (d->r.count + 63) / 64; i++) {
        d->bits[i] = seL4_GetMR(SEL4_X86_DIRTY_LOG_HDR_WORDS + i);
    }
}

static int is_dirty(struct dirty_log *d, u64 gpa)
{
    u64 i = (gpa - d->r.base) >> 12;
    return gpa >= d->r.base && i < d->r.count && ((d->bits[i / 64] >> (i % 64)) & 1);
}

static u64 count_bits(struct dirty_log *d)
{
    u64 n = 0;
    for (u64 i = 0; i < d->r.count; i++) {
        n += (d->bits[i / 64] >> (i % 64)) & 1;
    }
    return n;
}

static void guest_write(struct vm *vm, u64 gpa, u64 value)
{
    struct exit e;
    start_regs(vm, 8, value, gpa);
    vm_run(GPA_CODE, 0, &e);
    if (!is_exit(&e, SEL4_SVM_EXIT_HLT)) {
        show_exit("guest write", &e);
        fatal("guest write did not reach HLT", gpa);
    }
}

/* TCG drops the guest's cached translations at every VMRUN, so the checks marked [TLB] cannot
 * fail in the emulator for lack of a flush; on hardware they are the test of it. */
static void test_dirty_log(struct vm *a)
{
    static struct dirty_log d;
    struct exit e;
    const u64 mb = 1ul << 20;

    /* Earlier tests wrote the data page and only executed the code page. */
    dirty_log(a, 0, (64 * mb) >> 12, 0, &d);
    note("dirty pages in the first window: ", d.r.dirty);
    check(d.r.base == 0 && d.r.count == SEL4_X86_DIRTY_LOG_MAX_PAGES && d.r.next == d.r.count << 12 &&
          is_dirty(&d, GPA_DATA) && !is_dirty(&d, GPA_CODE) && d.r.dirty == count_bits(&d) && d.r.dirty < 16,
          "dirty log: page written by the guest is dirty, executed page is clean, window and count as specified");

    dirty_log(a, 0, 512, SEL4_X86_DIRTY_LOG_CLEAR, &d);
    int had = is_dirty(&d, GPA_DATA) && d.r.count == 512;
    dirty_log(a, 0, 512, 0, &d);
    check(had && d.r.dirty == 0, "dirty log: read-and-clear reports the pages once, then the range is clean");

    start_regs(a, 4, 0, 0); /* reads the marker in the data page, writes nothing */
    vm_run(GPA_CODE, 0, &e);
    vm_run(e.info2, 0, &e);
    dirty_log(a, 0, 512, 0, &d);
    check(is_exit(&e, SEL4_SVM_EXIT_HLT) && !is_dirty(&d, GPA_DATA) && !is_dirty(&d, GPA_CODE),
          "dirty log: a guest run that only reads leaves its data and code pages clean");
    note("pages dirty after the read-only run: ", d.r.dirty);
    /* The nested walk treats every access to a guest page table as a write. */
    note("of them guest page-table pages (PML4, PDPT, PD): ",
         is_dirty(&d, GPA_PML4) + is_dirty(&d, GPA_PDPT) + is_dirty(&d, GPA_PD));

    guest_write(a, GPA_DATA + 0xa00, 0x1111);
    dirty_log(a, 0, 512, 0, &d);
    check(is_dirty(&d, GPA_DATA) && !is_dirty(&d, GPA_CODE) && a->data[0xa00 / 8] == 0x1111,
          "dirty log [TLB]: a write after the clear marks the page dirty again");

    /* A page under another page table: the scan steps over the missing tables in between. */
    seL4_CPtr pt = alloc_obj(seL4_X86_EPTPTObject, 0);
    if (seL4_X86_EPTPT_Map(pt, a->npt, GPA_FAR & ~0x1ffffful, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("npt far pt", 0);
    }
    volatile u64 *far = guest_page(a, GPA_FAR, 0);
    dirty_log(a, 4 * mb, (60 * mb) >> 12, 0, &d);
    int clean = d.r.base == 8 * mb && d.r.count == SEL4_X86_DIRTY_LOG_MAX_PAGES && d.r.dirty == 0;
    guest_write(a, GPA_FAR + 0x10, 0x2222);
    dirty_log(a, 4 * mb, (60 * mb) >> 12, SEL4_X86_DIRTY_LOG_CLEAR, &d);
    int one = d.r.base == 8 * mb && d.r.dirty == 1 && is_dirty(&d, GPA_FAR) && far[2] == 0x2222;
    dirty_log(a, d.r.next, (64 * mb - d.r.next) >> 12, 0, &d);
    check(clean && one && d.r.count == 0 && d.r.next == 64 * mb,
          "dirty log: ranges without page tables are skipped; exactly the one written page is reported");

    /* A 2 MiB mapping has one dirty flag: all its pages are reported, and only the window that
     * reaches its end clears it. */
    seL4_CPtr lp = alloc_obj(seL4_X86_LargePageObject, 0);
    if (seL4_X86_Page_MapEPT(lp, a->npt, GPA_LARGE, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("npt large page", 0);
    }
    dirty_log(a, GPA_LARGE, 512, 0, &d);
    int fresh = d.r.base == GPA_LARGE && d.r.count == 512 && d.r.dirty == 0;
    guest_write(a, GPA_LARGE + 0x123458, 0x3333);
    dirty_log(a, GPA_LARGE, 256, SEL4_X86_DIRTY_LOG_CLEAR, &d);
    int half1 = d.r.dirty == 256 && count_bits(&d) == 256;
    dirty_log(a, GPA_LARGE + mb, 256, SEL4_X86_DIRTY_LOG_CLEAR, &d);
    int half2 = d.r.dirty == 256 && d.r.base == GPA_LARGE + mb;
    dirty_log(a, GPA_LARGE, 512, 0, &d);
    check(fresh && half1 && half2 && d.r.dirty == 0,
          "dirty log: 2 MiB mapping reports all 512 pages, cleared only by the window that reaches its end");
    guest_write(a, GPA_LARGE + 0x1000, 0x4444);
    dirty_log(a, GPA_LARGE, 512, 0, &d);
    check(d.r.dirty == 512, "dirty log [TLB]: 2 MiB mapping dirty again after a write following the clear");

    /* Refused requests; none of them may change anything. */
    seL4_CPtr unassigned = alloc_obj(seL4_X86_EPTPML4Object, 0);
    int e1 = seL4_X86_EPTPML4_DirtyLog(a->npt, 0x1800, 1, 0).error;
    int e2 = seL4_X86_EPTPML4_DirtyLog(a->npt, 0, 0, 0).error;
    int e3 = seL4_X86_EPTPML4_DirtyLog(a->npt, 1ul << 48, 1, 0).error;
    int e4 = seL4_X86_EPTPML4_DirtyLog(a->npt, 0, 512, 2).error;
    int e5 = seL4_X86_EPTPML4_DirtyLog(unassigned, 0, 512, 0).error;
    check(e1 == seL4_AlignmentError && e2 == seL4_RangeError && e3 == seL4_RangeError &&
          e4 == seL4_InvalidArgument && e5 == seL4_InvalidCapability,
          "dirty log: unaligned address, empty or out-of-range range, unknown flag, unassigned root refused");
    /* seL4 16.0.0 halts in fail() on any invocation of an EPT PML4 capability */
    seL4_MessageInfo_t reply = seL4_Call(a->npt, seL4_MessageInfo_new(X86EPTPDPTMap, 0, 0, 0));
    check(seL4_MessageInfo_get_label(reply) == seL4_IllegalOperation,
          "an unknown invocation of an EPT PML4 capability is refused (was a kernel halt)");
}


/* ---------- write protection for a fork (SEL4_X86_DIRTY_LOG_WRITE_PROTECT, kernel-patches/svm/0015) ---------- */

#define GPA_WP     0x806000ul  /* a 4 KiB page under the page table of GPA_FAR */
#define GPA_WP2M   0x1200000ul /* a 2 MiB mapping of its own */

/* the guest writes value at gpa: 1 if it reached HLT, 0 if it took a nested page fault on a write there */
static int guest_try_write(struct vm *vm, u64 gpa, u64 value, struct exit *e)
{
    start_regs(vm, 8, value, gpa);
    vm_run(GPA_CODE, 0, e);
    if (is_exit(e, SEL4_SVM_EXIT_HLT)) {
        return 1;
    }
    if (is_exit(e, SEL4_SVM_EXIT_NPF) && (e->info2 & ~0xffful) == (gpa & ~0xffful) && (e->info1 & SEL4_SVM_NPF_WRITE)) {
        return 0;
    }
    show_exit("guest try write", e);
    fatal("guest write: neither HLT nor a write fault", gpa);
    return -1;
}

static void test_write_protect(struct vm *a)
{
    static struct dirty_log d;
    struct exit e;
    seL4_CPtr cap;
    volatile u64 *page = guest_page_cap(a, GPA_WP, 0, &cap);

    /* the guest writes the page (and caches a writable translation), then the page loses write access */
    int before = guest_try_write(a, GPA_WP + 0x40, 0x5151, &e) && page[8] == 0x5151;
    dirty_log(a, GPA_WP, 1, SEL4_X86_DIRTY_LOG_WRITE_PROTECT, &d);
    int reply = d.r.base == GPA_WP && d.r.count == 1 && d.r.dirty == 1;
    int faulted = !guest_try_write(a, GPA_WP + 0x40, 0x6262, &e) && page[8] == 0x5151;
    check(before && reply && faulted,
          "write protect [TLB]: a page the guest wrote faults on the next write and keeps its content");
    dirty_log(a, GPA_WP, 1, SEL4_X86_DIRTY_LOG_WRITE_PROTECT, &d);
    int again = !guest_try_write(a, GPA_WP + 0x48, 0x7373, &e) && page[9] != 0x7373;
    /* write access comes back only by mapping the frame again */
    if (seL4_X86_Page_Unmap(cap)) {
        fatal("wp unmap", 0);
    }
    npt_map_frame(a, cap, GPA_WP);
    int back = guest_try_write(a, GPA_WP + 0x40, 0x6262, &e) && page[8] == 0x6262;
    check(again && back, "write protect: a second call changes nothing; unmap + map gives write access back");

    /* a 2 MiB mapping: protected only by a window that covers all of it */
    seL4_CPtr lp = alloc_obj(seL4_X86_LargePageObject, 0);
    if (seL4_X86_Page_MapEPT(lp, a->npt, GPA_WP2M, seL4_ReadWrite, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("npt large page (wp)", 0);
    }
    const u64 mb = 1ul << 20;
    int fresh = guest_try_write(a, GPA_WP2M + 0x10, 1, &e);
    dirty_log(a, GPA_WP2M, 256, SEL4_X86_DIRTY_LOG_WRITE_PROTECT, &d);
    int half = guest_try_write(a, GPA_WP2M + 0x10, 2, &e);
    dirty_log(a, GPA_WP2M + 4096, 511, SEL4_X86_DIRTY_LOG_WRITE_PROTECT, &d);
    int tail = guest_try_write(a, GPA_WP2M + mb + 0x10, 3, &e);
    dirty_log(a, GPA_WP2M, 512, SEL4_X86_DIRTY_LOG_WRITE_PROTECT | SEL4_X86_DIRTY_LOG_CLEAR, &d);
    int whole = d.r.dirty == 512 && !guest_try_write(a, GPA_WP2M + mb + 0x10, 4, &e);
    check(fresh && half && tail && whole,
          "write protect: a 2 MiB mapping stays writable for windows that do not cover it, loses write access for one that does (with CLEAR too)");
    dirty_log(a, GPA_WP2M, 512, 0, &d);
    check(d.r.dirty == 0, "write protect: a write that faulted did not make the page dirty");
}

/* A fork of one page at the level of the kernel interface (uno-vmm docs/F1_FORK_DESIGN.md §2-§4): the
 * source loses write access, the child maps the same frame read-only through a copy of its cap, the
 * first writer gets a copy, the last holder gets write access back without one. */
#define GPA_COW 0x60000ul

static void test_cow_fork(struct vm *a, struct vm *b)
{
    static struct dirty_log d;
    struct exit e;
    seL4_CPtr fa;
    volatile u64 *pa = guest_page_cap(a, GPA_COW, 0, &fa);
    int a1 = guest_try_write(a, GPA_COW + 0x80, 0xa1, &e);

    dirty_log(a, GPA_COW, 1, SEL4_X86_DIRTY_LOG_WRITE_PROTECT, &d);
    seL4_CPtr fb = copy_cap(fa);
    if (seL4_X86_Page_MapEPT(fb, b->npt, GPA_COW, seL4_CanRead, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("cow: map into B", 0);
    }
    vm_bind(b); /* the VCPU this thread runs */
    int bfault = !guest_try_write(b, GPA_COW + 0x88, 0xb2, &e) && pa[0x88 / 8] != 0xb2;
    /* B's copy: a new frame with the content, writable in place of the shared one */
    seL4_CPtr nb = alloc_obj(seL4_X86_4K, 0);
    volatile u64 *pb = vmm_map(copy_cap(nb));
    for (int i = 0; i < 512; i++) {
        pb[i] = pa[i];
    }
    if (seL4_X86_Page_Unmap(fb)) {
        fatal("cow: unmap from B", 0);
    }
    npt_map_frame(b, nb, GPA_COW);
    int bw = guest_try_write(b, GPA_COW + 0x88, 0xb2, &e) && pb[0x88 / 8] == 0xb2 && pb[0x80 / 8] == 0xa1 &&
             pa[0x88 / 8] != 0xb2;
    check(a1 && bfault && bw,
          "copy on write: after a fork B's write to the shared page faults; B's copy has the content and its write, A's page is untouched");

    /* A holds the frame alone now: one fault, then write access back without a copy */
    vm_bind(a);
    int afault = !guest_try_write(a, GPA_COW + 0x90, 0xa3, &e);
    if (seL4_X86_Page_Unmap(fa)) {
        fatal("cow: unmap from A", 0);
    }
    npt_map_frame(a, fa, GPA_COW);
    int aw = guest_try_write(a, GPA_COW + 0x90, 0xa3, &e) && pa[0x90 / 8] == 0xa3 && pb[0x90 / 8] != 0xa3;
    check(afault && aw,
          "copy on write: the last holder faults once and gets write access back without a copy; B's copy is unaffected");
}

#ifdef CONFIG_X86_SVM_DEADLINE
/* ---------- VMEnter with a deadline (KernelX86SVMDeadline, kernel-patches/svm/0012) ----------
 *
 * The VMM passes an absolute host TSC deadline with VMEnter (flag SEL4_SVM_VMENTER_DEADLINE in the
 * intercept register, value in SEL4_VMENTER_CALL_SVM_DEADLINE_MR); once it has passed, VMEnter
 * returns SEL4_SVM_EXIT_DEADLINE. The guest (mode 11) spins without exits until the TSC reaches
 * r14, set 200-400 ms after the deadline: an exit at the right time can only come from the
 * deadline, and a kernel that misses it still gets its VMEnter back (a FAIL, not a hang).
 * Timings are QEMU TCG emulation, not hardware: "on time" means not before the deadline and at
 * most DL_LATE_MS after it. */
#define DL_LATE_MS 20

static u64 dl_mhz;    /* TSC ticks per microsecond (bootinfo) */
static u64 dl_late_max; /* worst lateness seen, TSC ticks */

static inline u64 dl_rdtsc(void)
{
    u32 lo, hi;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static u64 dl_ms(u64 ms)
{
    return ms * 1000 * dl_mhz;
}

static void note_us(const char *s, u64 ticks)
{
    out_s("[svm]   ");
    out_s(s);
    out_u(ticks / dl_mhz);
    out_s(" us\n");
}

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

struct dl_exit {
    struct exit e;
    u64 mr1, mr26, t_return;
};

/* VMEnter of the root task with a deadline (0: flag set, no deadline; ~0: flag clear and the
 * deadline register holds `stale`, as an old VMM would leave it) */
#define DL_NO_FLAG (~0ul)
static void vm_run_dl(u64 rip, u64 eventinj, u64 deadline, u64 stale, struct dl_exit *d)
{
    u64 icpt = run_intercepts;
    if (deadline == DL_NO_FLAG) {
        seL4_SetMR(SEL4_VMENTER_CALL_SVM_DEADLINE_MR, stale);
    } else {
        icpt |= SEL4_SVM_VMENTER_DEADLINE;
        seL4_SetMR(SEL4_VMENTER_CALL_SVM_DEADLINE_MR, deadline);
    }
    seL4_SetMR(SEL4_VMENTER_CALL_EIP_MR, rip);
    seL4_SetMR(SEL4_VMENTER_CALL_SVM_INTERCEPT_MR, icpt);
    seL4_SetMR(SEL4_VMENTER_CALL_SVM_EVENTINJ_MR, eventinj);
    struct exit *e = &d->e;
    e->badge = 0;
    vmenters++;
    e->result = seL4_VMEnter(&e->badge);
    d->t_return = dl_rdtsc();
    e->rip = seL4_GetMR(SEL4_VMENTER_CALL_EIP_MR);
    d->mr1 = seL4_GetMR(SEL4_VMENTER_CALL_SVM_INTERCEPT_MR);
    d->mr26 = seL4_GetMR(SEL4_VMENTER_CALL_SVM_DEADLINE_MR);
    e->code = e->result == SEL4_VMENTER_RESULT_FAULT ? seL4_GetMR(SEL4_VMENTER_SVM_EXITCODE_MR) : 0;
    e->info1 = seL4_GetMR(SEL4_VMENTER_SVM_EXITINFO1_MR);
    e->info2 = seL4_GetMR(SEL4_VMENTER_SVM_EXITINFO2_MR);
    e->exitintinfo = seL4_GetMR(SEL4_VMENTER_FAULT_EXITINTINFO);
}

/* A deadline exit for deadline `dl`: the right code, the deadline echoed, not early (neither by
 * the kernel's clock nor by ours) and at most DL_LATE_MS late */
static int dl_on_time(struct dl_exit *d, u64 dl)
{
    int ok = is_exit(&d->e, SEL4_SVM_EXIT_DEADLINE) && d->e.info2 == dl && d->e.info1 >= dl &&
             d->t_return >= dl && d->e.info1 - dl <= dl_ms(DL_LATE_MS);
    if (is_exit(&d->e, SEL4_SVM_EXIT_DEADLINE) && d->e.info1 >= dl && d->e.info1 - dl > dl_late_max) {
        dl_late_max = d->e.info1 - dl;
    }
    if (!ok) {
        show_exit("deadline run", &d->e);
        note("  deadline ", dl);
        note("  returned at ", d->t_return);
    }
    return ok;
}

static void dl_guest(struct vm *vm, u64 mode, u64 r14)
{
    u64 g[NGPR] = {0};
    g[R_EDI] = mode;
    g[R_R14] = r14;
    set_gprs(vm, g);
}

/* A helper thread that runs one VM until its first VM exit (it makes the VMEnter system call
 * itself, with its own IPC buffer; libsel4 here has one global IPC buffer pointer). */
struct dl_thread {
    seL4_CPtr tcb, sc;
    seL4_IPCBuffer *ipc;
    u64 icpt, deadline;
    volatile u64 started, t_start, done, entries, code, info1, info2, mr1, t_return;
    char stack[8192] __attribute__((aligned(16)));
};
static struct dl_thread dl_t[2];
static seL4_CPtr dl_park;

static void dl_thread_main(struct dl_thread *t)
{
    u64 rip = GPA_CODE;
    t->t_start = dl_rdtsc();
    __atomic_store_n(&t->started, 1, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Word fault, badge, m0 = rip, m1 = t->icpt, m2 = 0, m3 = 0;
        t->ipc->msg[SEL4_VMENTER_CALL_SVM_DEADLINE_MR] = t->deadline;
        t->entries++;
        x64_sys_send_recv(seL4_SysVMEnter, 0, &badge, 0, &fault, &m0, &m1, &m2, &m3, 0);
        if (fault == SEL4_VMENTER_RESULT_FAULT) {
            t->t_return = dl_rdtsc();
            t->code = m3;
            t->mr1 = m1;
            t->info1 = t->ipc->msg[SEL4_VMENTER_SVM_EXITINFO1_MR];
            t->info2 = t->ipc->msg[SEL4_VMENTER_SVM_EXITINFO2_MR];
            break;
        }
        rip = m0;
    }
    __atomic_store_n(&t->done, 1, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Wait(dl_park, 0);
    }
}

/* Start VM `vm` (registers already set) in helper thread t on `core` with a budget/period (us);
 * its deadline is `ms` from just before it starts. Returns the deadline. */
static u64 dl_thread_start(struct dl_thread *t, struct vm *vm, int core, u64 budget, u64 period, u64 ms)
{
    t->tcb = alloc_obj(seL4_TCBObject, 0);
    t->sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
    seL4_CPtr ipcf = alloc_obj(seL4_X86_4K, 0);
    t->ipc = vmm_map(ipcf);
    t->icpt = run_intercepts | SEL4_SVM_VMENTER_DEADLINE;
    t->started = t->done = t->entries = t->code = 0;
    if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + core, t->sc, budget, period, 0, 0, 0) ||
        seL4_TCB_Configure(t->tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)t->ipc, ipcf) ||
        seL4_TCB_SetSchedParams(t->tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, t->sc, 0) ||
        seL4_X86_VCPU_SetTCB(vm->vcpu, t->tcb) || seL4_TCB_SetEPTRoot(t->tcb, vm->npt)) {
        fatal("deadline: helper thread", core);
    }
    seL4_UserContext ctx = {0};
    ctx.rip = (u64)dl_thread_main;
    ctx.rdi = (u64)t;
    ctx.rsp = ((u64)t->stack + sizeof(t->stack)) - 8;
    ctx.rflags = 0x202;
    t->deadline = dl_rdtsc() + dl_ms(ms);
    if (seL4_TCB_WriteRegisters(t->tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("deadline: start helper", core);
    }
    return t->deadline;
}

/* The root task (at a lower priority than the helpers) waits; it runs only while the helper on its
 * core is blocked or out of budget, and counts how often that happened. */
static u64 dl_wait(struct dl_thread *t, u64 limit_ms)
{
    u64 t0 = dl_rdtsc(), spins = 0;
    while (!__atomic_load_n(&t->done, __ATOMIC_SEQ_CST) && dl_rdtsc() - t0 < dl_ms(limit_ms)) {
        spins++;
    }
    return spins;
}

static struct vm DL;

static void test_deadline(void)
{
    struct dl_exit d;
    vm_create(&DL, "DL");
    volatile u64 *count = &DL.data[0x900 / 8];
    vm_bind(&DL);
    dl_park = alloc_obj(seL4_NotificationObject, 0);

    /* 1. on time: a spinning guest, deadlines 2, 5 and 10 ms ahead, 3 rounds */
    int ok = 1, n = 0;
    for (int round = 0; round < 3; round++) {
        for (u64 ms = 2; ms <= 10; ms = ms == 2 ? 5 : 10) {
            u64 dl = dl_rdtsc() + dl_ms(ms);
            dl_guest(&DL, 11, dl + dl_ms(200)); /* exits by itself 200 ms late if the deadline fails */
            *count = 0;
            vm_run_dl(GPA_CODE, 0, dl, 0, &d);
            ok &= dl_on_time(&d, dl) && *count > 0;
            n++;
            if (ms == 10) {
                break;
            }
        }
    }
    check(ok, "deadline: a spinning guest exits with SEL4_SVM_EXIT_DEADLINE at 2/5/10 ms deadlines (9 runs), never early");
    note_us("deadline: worst lateness so far ", dl_late_max);

    /* 2. the message: flag echoed, deadline register zeroed, so entering again does not exit at once */
    int msg = (d.mr1 & SEL4_SVM_VMENTER_DEADLINE) && d.mr26 == 0 && d.e.exitintinfo == 0;
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(3));
    seL4_SetMR(SEL4_VMENTER_CALL_EIP_MR, GPA_CODE);
    seL4_SetMR(SEL4_VMENTER_CALL_SVM_INTERCEPT_MR, d.mr1);
    seL4_SetMR(SEL4_VMENTER_CALL_SVM_EVENTINJ_MR, 0);
    seL4_Word badge;
    u64 r = seL4_VMEnter(&badge);
    int again = r == SEL4_VMENTER_RESULT_FAULT && seL4_GetMR(SEL4_VMENTER_SVM_EXITCODE_MR) == SEL4_SVM_EXIT_IOIO;
    check(msg && again, "deadline: exit message echoes the flag, clears EXITINTINFO and the deadline register (one exit per deadline)");

    /* 3. a deadline in the past: exit before any guest instruction, the pending event handed back */
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(200));
    *count = 0;
    u64 ev = SEL4_SVM_EVENT_VALID | SEL4_SVM_EVENT_TYPE_INTR | 0x30;
    u64 past = dl_rdtsc() - 1;
    vm_run_dl(GPA_CODE, ev, past, 0, &d);
    check(is_exit(&d.e, SEL4_SVM_EXIT_DEADLINE) && d.e.info2 == past && *count == 0 && d.e.rip == GPA_CODE &&
          seL4_GetMR(SEL4_VMENTER_CALL_SVM_EVENTINJ_MR) == ev,
          "deadline: already passed at VMEnter -> exit before the guest runs, EVENTINJ returned unconsumed");

    /* 4. cancel: an exit before the deadline, then VMEnter with the flag and no deadline -> the old
     *    deadline does not fire (the guest runs past it and exits by itself) */
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(1));
    u64 dl = dl_rdtsc() + dl_ms(4);
    vm_run_dl(GPA_CODE, 0, dl, 0, &d);
    int first = is_out(&d.e, 0x9e, SEL4_SVM_IOIO_SZ32);
    dl_guest(&DL, 11, dl + dl_ms(12));
    vm_run_dl(GPA_CODE, 0, 0, 0, &d);
    check(first && is_out(&d.e, 0x9e, SEL4_SVM_IOIO_SZ32) && d.t_return > dl + dl_ms(8),
          "deadline: cancelled (next VMEnter with deadline 0): the guest runs past it, no deadline exit");

    /* 5. a VMM that does not ask for deadlines: a stale (past) value in the deadline register is ignored */
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(3));
    vm_run_dl(GPA_CODE, 0, DL_NO_FLAG, dl_rdtsc() - 1, &d);
    check(is_out(&d.e, 0x9e, SEL4_SVM_IOIO_SZ32) && !(d.mr1 & SEL4_SVM_VMENTER_DEADLINE),
          "deadline: VMEnter without the flag ignores the deadline register and returns no flag");

    /* 6. overwritten: earlier and later deadlines on the next VMEnter replace the old one */
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(1));
    vm_run_dl(GPA_CODE, 0, dl_rdtsc() + dl_ms(60), 0, &d);
    first = is_out(&d.e, 0x9e, SEL4_SVM_IOIO_SZ32);
    u64 dl2 = dl_rdtsc() + dl_ms(3);
    dl_guest(&DL, 11, dl2 + dl_ms(200));
    vm_run_dl(GPA_CODE, 0, dl2, 0, &d);
    int earlier = dl_on_time(&d, dl2);
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(1));
    vm_run_dl(GPA_CODE, 0, dl_rdtsc() + dl_ms(5), 0, &d);
    int second = is_out(&d.e, 0x9e, SEL4_SVM_IOIO_SZ32);
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(10));
    u64 later = dl_rdtsc() + dl_ms(40);
    vm_run_dl(GPA_CODE, 0, later, 0, &d);
    check(first && earlier && second && is_out(&d.e, 0x9e, SEL4_SVM_IOIO_SZ32) && d.t_return < later,
          "deadline: replaced by an earlier one (fires at the new one) and by a later one (does not fire at the old one)");

    /* The rest runs the VM in a helper thread (budget/period of its own) at a higher priority than
     * the root task, which lowers itself and watches. */
    if (seL4_TCB_SetPriority(seL4_CapInitThreadTCB, seL4_CapInitThreadTCB, seL4_MaxPrio - 2)) {
        fatal("deadline: root priority", 0);
    }

    /* 7. without the scheduler's timer nearby: a helper with a 400 ms budget gets its 5 ms
     *    deadline from the VCPU deadline, not from a scheduler tick */
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(300));
    *count = 0;
    dl = dl_thread_start(&dl_t[0], &DL, 0, 400000, 800000, 5);
    dl_wait(&dl_t[0], 1000);
    struct dl_thread *t = &dl_t[0];
    int timely = t->done && t->code == SEL4_SVM_EXIT_DEADLINE && t->info2 == dl && t->info1 >= dl &&
                 t->t_return >= dl && t->info1 - dl <= dl_ms(DL_LATE_MS) && t->entries == 1 && *count > 0;
    if (t->done && t->info1 >= dl && t->info1 - dl > dl_late_max) {
        dl_late_max = t->info1 - dl;
    }
    note_us("deadline: helper (400 ms budget), lateness ", t->done && t->info1 >= dl ? t->info1 - dl : 0);
    check(timely, "deadline: guest of a thread with a 400 ms budget exits at its 5 ms deadline (the kernel armed the timer for it)");
    seL4_TCB_Suspend(t->tcb);

    /* 8. the budget runs out before the deadline: the thread is stopped at the end of its budget (the
     *    root task runs meanwhile), the deadline exit comes only when the next period gives it the
     *    CPU again, and never before the deadline */
    dl_guest(&DL, 11, dl_rdtsc() + dl_ms(300));
    *count = 0;
    dl = dl_thread_start(&dl_t[1], &DL, 0, 3000, 30000, 8);
    u64 root_spins = dl_wait(&dl_t[1], 1000);
    t = &dl_t[1];
    note_us("deadline: budget 3 ms / period 30 ms, deadline 8 ms: exit after ", t->t_return - t->t_start);
    check(t->done && t->code == SEL4_SVM_EXIT_DEADLINE && t->info2 == dl && t->info1 >= dl && t->t_return >= dl &&
          t->t_return - t->t_start >= dl_ms(24) && root_spins > 0 && *count > 0 && t->entries == 1,
          "deadline: MCS budget before the deadline: preempted at the budget, deadline exit after the refill, not early");
    seL4_TCB_Suspend(t->tcb);

    if (seL4_TCB_SetPriority(seL4_CapInitThreadTCB, seL4_CapInitThreadTCB, seL4_MaxPrio)) {
        fatal("deadline: root priority back", 0);
    }
    note_us("deadline: worst lateness of all on-time checks ", dl_late_max);
}

#if CONFIG_MAX_NUM_NODES > 1
/* Two VCPUs with deadlines on two cores: each gets exactly its own deadline exit */
static struct vm DL1;

static void test_deadline_smp(void)
{
    struct dl_exit d;
    vm_create(&DL1, "DL1");
    dl_guest(&DL1, 11, dl_rdtsc() + dl_ms(400));
    u64 dl1 = dl_thread_start(&dl_t[0], &DL1, 1, 1000000, 1000000, 40);
    while (!__atomic_load_n(&dl_t[0].started, __ATOMIC_SEQ_CST)) {
    }
    /* core 0: the root task's VM, four 5 ms deadlines while the core 1 guest waits for its 40 ms */
    vm_bind(&DL);
    int ok0 = 1;
    for (int i = 0; i < 4; i++) {
        u64 dl = dl_rdtsc() + dl_ms(5);
        dl_guest(&DL, 11, dl + dl_ms(200));
        vm_run_dl(GPA_CODE, 0, dl, 0, &d);
        ok0 &= dl_on_time(&d, dl);
    }
    int early1 = __atomic_load_n(&dl_t[0].done, __ATOMIC_SEQ_CST) && dl_t[0].t_return < dl1;
    u64 t0 = dl_rdtsc();
    while (!__atomic_load_n(&dl_t[0].done, __ATOMIC_SEQ_CST) && dl_rdtsc() - t0 < dl_ms(2000)) {
    }
    struct dl_thread *t = &dl_t[0];
    note_us("deadline smp: core 1 lateness ", t->done && t->info1 >= dl1 ? t->info1 - dl1 : 0);
    check(ok0 && !early1 && t->done && t->code == SEL4_SVM_EXIT_DEADLINE && t->info2 == dl1 && t->info1 >= dl1 &&
          t->t_return >= dl1 && t->info1 - dl1 <= dl_ms(DL_LATE_MS) && t->entries == 1,
          "deadline SMP: VCPUs on cores 0 and 1 each exit at their own deadlines (4 x 5 ms and 40 ms), no extra exits");
    seL4_TCB_Suspend(t->tcb);
}
#endif
#endif /* CONFIG_X86_SVM_DEADLINE */

#if CONFIG_MAX_NUM_NODES > 1
/* ---------- SMP: a guest running on another core when its page is unmapped ---------- */

/* A second thread on core 1 runs VM E. It has its own IPC buffer, but libsel4 here keeps one
 * global IPC buffer pointer (the main thread's), so this thread makes the VMEnter system call
 * directly and reads the exit message from its own buffer. */
static struct vm E;
static seL4_IPCBuffer *t1_ipc;
static volatile u64 t1_state, t1_code, t1_gpa, t1_entries;

static void thread_core1(void)
{
    u64 rip = GPA_CODE;
    for (;;) {
        seL4_Word fault, badge, m0 = rip, m1 = run_intercepts, m2 = 0, m3 = 0;
        t1_entries++;
        x64_sys_send_recv(seL4_SysVMEnter, 0, &badge, 0, &fault, &m0, &m1, &m2, &m3, 0);
        if (fault == SEL4_VMENTER_RESULT_FAULT) {
            t1_code = m3; /* SEL4_VMENTER_SVM_EXITCODE_MR */
            t1_gpa = t1_ipc->msg[SEL4_VMENTER_SVM_EXITINFO2_MR];
            break;
        }
        rip = m0;
    }
    __atomic_store_n(&t1_state, 2, __ATOMIC_SEQ_CST);
    for (;;) {
        seL4_Yield();
    }
}

static inline u64 rdtsc_(void)
{
    u32 lo, hi;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}

static void test_smp_unmap(void)
{
    const u64 v1 = 0x1111222233334444ul, v2 = 0x5555666677778888ul;
    vm_create(&E, "E");
    seL4_CPtr pt1 = alloc_obj(seL4_X86_EPTPTObject, 0);
    if (seL4_X86_EPTPT_Map(pt1, E.npt, GPA_DEMAND, seL4_X86_EPT_Default_VMAttributes)) {
        fatal("smp: npt pt", 0);
    }
    seL4_CPtr xf;
    volatile u64 *x = guest_page_cap(&E, GPA_DEMAND, 0, &xf);
    x[0] = v1;
    volatile u64 *seen = &E.data[0xa00 / 8], *count = &E.data[0xa08 / 8];

    seL4_CPtr tcb = alloc_obj(seL4_TCBObject, 0);
    seL4_CPtr sc = alloc_obj(seL4_SchedContextObject, seL4_MinSchedContextBits);
    seL4_CPtr ipcf = alloc_obj(seL4_X86_4K, 0);
    t1_ipc = vmm_map(ipcf);
    static char stack[8192] __attribute__((aligned(16)));
    /* core 1; one budget of a second: without an interrupt the guest does not exit for that long */
    if (seL4_SchedControl_ConfigureFlags(bi->schedcontrol.start + 1, sc, 1000000, 1000000, 0, 0, 0) ||
        seL4_TCB_Configure(tcb, seL4_CapInitThreadCNode, 0, seL4_CapInitThreadVSpace, 0, (seL4_Word)t1_ipc, ipcf) ||
        seL4_TCB_SetSchedParams(tcb, seL4_CapInitThreadTCB, seL4_MaxPrio - 1, seL4_MaxPrio - 1, sc, 0) ||
        seL4_X86_VCPU_SetTCB(E.vcpu, tcb) || seL4_TCB_SetEPTRoot(tcb, E.npt)) {
        fatal("smp: thread on core 1", 0);
    }
    u64 g[NGPR] = {0};
    g[R_EDI] = 9;
    g[R_R14] = GPA_DEMAND;
    set_gprs(&E, g);
    seL4_UserContext ctx = {0};
    ctx.rip = (u64)thread_core1;
    ctx.rsp = ((u64)stack + sizeof(stack)) - 8;
    ctx.rflags = 0x202;
    t1_state = 1;
    if (seL4_TCB_WriteRegisters(tcb, 1, 0, sizeof(ctx) / sizeof(seL4_Word), &ctx)) {
        fatal("smp: start thread", 0);
    }

    /* The guest on core 1 reads the page in a loop; wait until it has, many times. */
    u64 t0 = rdtsc_();
    while (*count < 100000 && t1_state == 1 && rdtsc_() - t0 < 20000000000ul) {
        asm volatile("pause");
    }
    int running = *count >= 100000 && *seen == v1 && t1_state == 1;
    note("smp: guest loop iterations on core 1 before the unmap: ", *count);

    u64 c0 = *count;
    int err = seL4_X86_Page_Unmap(xf);
    u64 c1 = *count;
    x[0] = v2; /* the VMM still owns the frame and changes it: the guest must never see this */

    int leak = 0;
    t0 = rdtsc_();
    while (__atomic_load_n(&t1_state, __ATOMIC_SEQ_CST) == 1 && *count - c1 < 1000000 && rdtsc_() - t0 < 20000000000ul) {
        leak |= *seen == v2;
    }
    leak |= *seen == v2;
    u64 c2 = *count;
    note("smp: guest iterations while Page_Unmap ran: ", c1 - c0);
    note("smp: guest iterations after Page_Unmap returned: ", c2 - c1);
    note("smp: VMEnter calls of the core 1 thread: ", t1_entries);
    note("smp: exit code of the core 1 guest: ", t1_code);
    check(running && err == seL4_NoError && t1_state == 2 && t1_code == SEL4_SVM_EXIT_NPF && t1_gpa == GPA_DEMAND && !leak,
          "SMP: Page_Unmap on core 0 stops a guest running on core 1 at once (NPF), it never reads the frame afterwards");
    if (leak) {
        out_s("[svm]   smp: the guest on core 1 READ THE FRAME AFTER Page_Unmap RETURNED\n");
    }
    seL4_TCB_Suspend(tcb);
}
#endif

static void test_null_npt(struct vm *c)
{
    struct exit e;
    vm_bind(c);
    if (seL4_CNode_Revoke(seL4_CapInitThreadCNode, c->npt, seL4_WordBits)) {
        fatal("revoke npt", 0);
    }
    start_regs(c, 4, 0, 0);
    vm_run(GPA_CODE, 0, &e);
    check(is_exit(&e, SEL4_SVM_EXIT_NPF), "VCPU without an NPT root: first guest access faults");
    show_exit("no-root exit", &e);
}

static u64 find_kernel_page(void)
{
    /* The root task image starts right after the kernel image; any page between 1 MiB and
     * there that no untyped covers belongs to the kernel. */
    u64 img = seL4_X86_Page_GetAddress(bi->userImageFrames.start).paddr;
    for (u64 a = 0x100000; a < img; a += 0x1000) {
        int covered = 0;
        for (seL4_Word i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
            u64 b = bi->untypedList[i].paddr, sz = 1ul << bi->untypedList[i].sizeBits;
            covered |= a >= b && a < b + sz;
        }
        if (!covered) {
            note("root task image starts at host address ", img);
            return a;
        }
    }
    fatal("no kernel page found", img);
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
    out_s("\n[svm] uno-vmm SVM spike: root task up\n");

    /* A page only the VMM has: the guest gets its host physical address and must not read it */
    seL4_CPtr sf = alloc_obj(seL4_X86_4K, 0);
    volatile u64 *secret = vmm_map(sf);
    *secret = 0x5ec2e75ec2e7ul;
    u64 secret_hpa = seL4_X86_Page_GetAddress(sf).paddr;
    note("VMM secret page host address: ", secret_hpa);

    kernel_page_hpa = find_kernel_page();
    note("kernel-owned host page probed by the guest: ", kernel_page_hpa);
    test_type_separation();

    vm_create(&A, "A");
    vm_bind(&A);
    note("VM A data page host address: ", A.data_hpa);
    test_vmcb_api(&A);
    test_bad_vmcb(&A);
    test_fpu_setup(&A);
    test_vm_a(&A, secret_hpa, secret);

    vm_create(&B, "B");
    vm_bind(&B);
    test_vm_b(&B, &A);

    vm_bind(&A);
    test_vm_a_again(&A);
    {
        const u64 mapped[] = {GPA_CODE, GPA_DATA, GPA_PML4, GPA_PDPT, GPA_PD, GPA_DEMAND};
        test_sweep(&A, 6, mapped);
    }
    test_npt_unmap(&A);
    test_npt_root_reuse();
    vm_bind(&A);
    test_wbinvd(&A);
    test_asid_churn(&A);
    test_dirty_log(&A);
    test_write_protect(&A);
    test_cow_fork(&A, &B);

    test_preemption(&A);

    vm_bind(&B);
    test_triple_fault(&B);
    test_event_requeue(&B);

#ifdef CONFIG_X86_SVM_DEADLINE
    dl_mhz = bootinfo_tsc_mhz();
    if (!dl_mhz) {
        fatal("no TSC frequency in bootinfo", 0);
    }
    test_deadline();
#endif

#if CONFIG_MAX_NUM_NODES > 1
    test_smp_unmap();
#ifdef CONFIG_X86_SVM_DEADLINE
    test_deadline_smp();
#endif
#endif
    vm_create(&C, "C");
    test_null_npt(&C);
    test_tcb_delete(&C);
    note("VMEnter calls: ", vmenters);

    out_s("SVM SPIKE RESULT: ");
    out_u(passes);
    out_s(" passed, ");
    out_u(failures);
    out_s(" failed\n");
    out_s(failures ? "SVM SPIKE FAIL\n" : "SVM SPIKE PASS\n");
    out_s("SVM SPIKE DONE\n");
    for (;;) {
        seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    }
    return 0;
}
