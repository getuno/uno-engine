/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * E2 test: VT-d interrupt remapping (kernel-patches/vtx/0015, KernelVTDIntRemap). A minimal seL4
 * root task that plays device manager and hostile driver for PCI devices behind QEMU's Intel
 * IOMMU (-machine q35,kernel-irqchip=split -device intel-iommu,intremap=on): two "edu" devices
 * (DMA to any address the test names, an MSI capability, an INTx line) and one NVMe controller
 * (a real storage device: admin and I/O queues in memory the test maps for it, MSI-X).
 * Prints "[vtd] PASS/FAIL <name>" and a summary line.
 *
 * The kernel keeps one interrupt remapping table entry per vector, present only while an IRQ
 * handler for that vector is issued, accepting only the source ID of the handler's device.
 * Devices send the remappable format: address SEL4_X86_VTD_IR_MSI_ADDRESS (handle 0, subhandle
 * valid), data = vector. Every refusal is checked twice: nothing arrives at any notification
 * (vectors the test does not expect are held by IRQ handlers of a device that does not exist,
 * the "catch-all", so an interrupt that bypasses remapping to any vector is seen), and the
 * IOMMU recorded a fault naming the device, the reason and the table index
 * (seL4_X86_IOSpace_GetEvent).
 *
 * Checks marked "compat:" and "dma-window:" need what QEMU 11.1.2 does not model (blocking of
 * the compatibility format, the requester ID of a DMA write): tests/vtd/qemu-vtd-test.patch adds
 * it; with the stock QEMU these checks are expected to fail (run.py --stock reports them). The
 * patch also gives the IOAPIC's messages its source ID: without it the IOAPIC checks pass whether
 * or not the kernel's entry names the right source (only the mutants show the difference).
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sel4/arch/vtd_ir.h>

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
    out_s(ok ? "[vtd] PASS " : "[vtd] FAIL ");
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
    out_s("[vtd]   ");
    out_s(s);
    out_x(v);
    out_c('\n');
}

static void __attribute__((noreturn)) fatal(const char *s, u64 v)
{
    out_s("[vtd] FATAL ");
    out_s(s);
    out_c(' ');
    out_x(v);
    out_s("\nVTD IR DONE\n");
    for (;;) {
        seL4_Yield();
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

static void delete_cap(seL4_CPtr cap)
{
    if (seL4_CNode_Delete(seL4_CapInitThreadCNode, cap, seL4_WordBits)) {
        fatal("cnode delete", cap);
    }
}

#define VMM_WINDOW 0x10000000ul
static u64 next_va = VMM_WINDOW;

/* Map a frame into our own address space (creating paging structures on demand). */
static void *map_frame(seL4_CPtr frame)
{
    u64 va = next_va;
    next_va += 4096;
    for (int tries = 0; tries < 4; tries++) {
        int err = seL4_X86_Page_Map(frame, seL4_CapInitThreadVSpace, va, seL4_ReadWrite, seL4_X86_Default_VMAttributes);
        if (err == seL4_NoError) {
            return (void *)va;
        }
        if (err != seL4_FailedLookup) {
            fatal("page map", err);
        }
        seL4_CPtr pt = alloc_obj(seL4_X86_PageTableObject, 0);
        err = seL4_X86_PageTable_Map(pt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
        if (err == seL4_FailedLookup) {
            seL4_CPtr pd = alloc_obj(seL4_X86_PageDirectoryObject, 0);
            err = seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
            if (err == seL4_FailedLookup) {
                seL4_CPtr pdpt = alloc_obj(seL4_X86_PDPTObject, 0);
                if (seL4_X86_PDPT_Map(pdpt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes)) {
                    fatal("pdpt map", va);
                }
                err = seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
            }
            if (err) {
                fatal("pd map", err);
            }
            err = seL4_X86_PageTable_Map(pt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
        }
        if (err) {
            fatal("pt map", err);
        }
    }
    fatal("map retries", va);
}

/* A frame of device memory at a given physical address: split the device untyped that
 * holds it in halves until a 4 KiB piece at the address is left. */
#define MAX_PIECES 160
static struct piece {
    seL4_CPtr cap;
    u64 base, bits;
} pieces[MAX_PIECES];
static int npieces;

static seL4_CPtr device_frame(u64 paddr)
{
    seL4_CPtr ut = 0;
    u64 base = 0, bits = 0;

    for (int i = 0; i < npieces && !ut; i++) {
        if (pieces[i].cap && paddr >= pieces[i].base && paddr - pieces[i].base < (1ul << pieces[i].bits)) {
            ut = pieces[i].cap;
            base = pieces[i].base;
            bits = pieces[i].bits;
            pieces[i].cap = 0;
        }
    }
    for (seL4_Word i = 0; i < bi->untyped.end - bi->untyped.start && !ut; i++) {
        u64 b = bi->untypedList[i].paddr, s = bi->untypedList[i].sizeBits;
        if (bi->untypedList[i].isDevice && paddr >= b && paddr - b < (1ul << s)) {
            ut = bi->untyped.start + i;
            base = b;
            bits = s;
        }
    }
    if (!ut) {
        fatal("no device untyped for", paddr);
    }
    while (bits > 12) {
        seL4_CPtr s = slot_next;
        slot_next += 2;
        if (slot_next > slot_end || npieces == MAX_PIECES) {
            fatal("out of slots splitting untyped", paddr);
        }
        int err = seL4_Untyped_Retype(ut, seL4_UntypedObject, bits - 1, seL4_CapInitThreadCNode, 0, 0, s, 2);
        if (err) {
            fatal("split untyped", err);
        }
        bits--;
        int upper = paddr >= base + (1ul << bits);
        pieces[npieces++] = (struct piece) {
            upper ? s : s + 1, upper ? base : base + (1ul << bits), bits
        };
        ut = upper ? s + 1 : s;
        base += upper ? 1ul << bits : 0;
    }
    seL4_CPtr f = alloc_slot();
    int err = seL4_Untyped_Retype(ut, seL4_X86_4K, 0, seL4_CapInitThreadCNode, 0, 0, f, 1);
    if (err) {
        fatal("device frame", err);
    }
    return f;
}

/* A page of ours that devices are pointed at: `io` is the capability given to Page_MapIO,
 * `view` a copy mapped here. */
struct page {
    seL4_CPtr io, view;
    volatile u64 *va;
    u64 hpa;
};

static struct page new_page(void)
{
    struct page p;
    p.io = alloc_obj(seL4_X86_4K, 0);
    p.view = copy_cap(p.io);
    p.va = map_frame(p.view);
    p.hpa = seL4_X86_Page_GetAddress(p.io).paddr;
    for (int i = 0; i < 512; i++) {
        p.va[i] = 0;
    }
    return p;
}

/* ---------- PCI configuration space (mechanism 1, ports 0xcf8/0xcfc) ---------- */

static seL4_CPtr pci_ports;

static u32 pci_r32(u32 bdf, u32 off)
{
    seL4_X86_IOPort_Out32(pci_ports, 0xcf8, 0x80000000u | (bdf << 8) | (off & 0xfc));
    return seL4_X86_IOPort_In32(pci_ports, 0xcfc).result;
}

static void pci_w32(u32 bdf, u32 off, u32 v)
{
    seL4_X86_IOPort_Out32(pci_ports, 0xcf8, 0x80000000u | (bdf << 8) | (off & 0xfc));
    seL4_X86_IOPort_Out32(pci_ports, 0xcfc, v);
}

static u32 find_cap(u32 bdf, u32 id)
{
    if (!(pci_r32(bdf, 4) & (1u << 20))) {
        return 0;
    }
    for (u32 p = pci_r32(bdf, 0x34) & 0xfc, n = 0; p && n < 48; p = (pci_r32(bdf, p) >> 8) & 0xfc, n++) {
        if ((pci_r32(bdf, p) & 0xff) == id) {
            return p;
        }
    }
    return 0;
}

/* ---------- the edu devices ---------- */

#define EDU_ID          0x11e81234u /* device 0x11e8, vendor 0x1234 */
#define EDU_LIVENESS    0x04
#define EDU_IRQ_RAISE   0x60
#define EDU_IRQ_ACK     0x64
#define EDU_DMA_SRC     0x80
#define EDU_DMA_DST     0x88
#define EDU_DMA_CNT     0x90
#define EDU_DMA_CMD     0x98
#define EDU_CMD_RUN     0x1
#define EDU_CMD_TO_RAM  0x2
#define EDU_BUF         0x40000ul   /* the device's own 4 KiB buffer, in its address terms */

struct dev {
    const char *name;
    u32 bdf;
    volatile unsigned char *mmio;
    seL4_CPtr iospace;
    int ntables;
    u32 msi_cap;
};

static struct dev A = { .name = "A" }, B = { .name = "B" };

static u64 edu_r(struct dev *d, u32 reg)
{
    return *(volatile u64 *)(d->mmio + reg);
}

static void edu_w(struct dev *d, u32 reg, u64 v)
{
    *(volatile u64 *)(d->mmio + reg) = v;
}

/* One DMA transfer of len bytes between bus address addr and the device buffer. */
static void edu_dma(struct dev *d, int to_ram, u64 addr, u64 len)
{
    edu_w(d, EDU_DMA_SRC, to_ram ? EDU_BUF : addr);
    edu_w(d, EDU_DMA_DST, to_ram ? addr : EDU_BUF);
    edu_w(d, EDU_DMA_CNT, len);
    edu_w(d, EDU_DMA_CMD, EDU_CMD_RUN | (to_ram ? EDU_CMD_TO_RAM : 0));
    for (u64 i = 0; edu_r(d, EDU_DMA_CMD) & EDU_CMD_RUN; i++) {
        if (i == 400000000ul) {
            fatal("edu DMA does not finish", addr);
        }
    }
}

static void dev_write(struct dev *d, u64 addr, u64 len)
{
    edu_dma(d, 1, addr, len);
}
static void dev_read(struct dev *d, u64 addr, u64 len)
{
    edu_dma(d, 0, addr, len);
}

static int find_edus(void)
{
    struct dev *devs[2] = { &A, &B };
    int n = 0;

    for (u32 bdf = 0; bdf < 256 && n < 2; bdf += 8) {
        if (pci_r32(bdf, 0) != EDU_ID) {
            continue;
        }
        struct dev *d = devs[n++];
        u64 bar = pci_r32(bdf, 0x10) & ~0xful;
        d->bdf = bdf;
        if (!bar) {
            fatal("edu BAR0 not assigned by firmware", bdf);
        }
        pci_w32(bdf, 4, (pci_r32(bdf, 4) & 0xffff) | 0x6);
        d->mmio = map_frame(device_frame(bar));
        d->msi_cap = find_cap(bdf, 0x05);
        note(d == &A ? "edu A bus/dev/fun: " : "edu B bus/dev/fun: ", bdf);
    }
    return n;
}

/* ---------- IOSpace ---------- */

static int mint_iospace(seL4_CPtr dst, seL4_CPtr src, u64 domain, u32 bdf)
{
    return seL4_CNode_Mint(seL4_CapInitThreadCNode, dst, seL4_WordBits, seL4_CapInitThreadCNode, src, seL4_WordBits,
                           seL4_AllRights, (domain << 16) | bdf);
}

static void dev_iospace(seL4_CPtr *iospace, int *ntables, u64 domain, u32 bdf)
{
    *iospace = alloc_slot();
    *ntables = 0;
    if (mint_iospace(*iospace, seL4_CapIOSpace, domain, bdf)) {
        fatal("mint iospace", bdf);
    }
}

/* Map a frame for a device: try, and add an I/O page table for every missing level. */
static int io_map(seL4_CPtr iospace, int *ntables, seL4_CPtr frame, u64 iova)
{
    for (;;) {
        int err = seL4_X86_Page_MapIO(frame, iospace, seL4_ReadWrite, iova);
        if (err != seL4_FailedLookup) {
            return err;
        }
        if (*ntables == 8) {
            return -1;
        }
        seL4_CPtr pt = alloc_obj(seL4_X86_IOPageTableObject, 0);
        err = seL4_X86_IOPageTable_Map(pt, iospace, iova);
        if (err) {
            return 100 + err;
        }
        (*ntables)++;
    }
}

static void io_map_ok(seL4_CPtr iospace, int *ntables, struct page *p, u64 iova)
{
    int err = io_map(iospace, ntables, p->io, iova);
    if (err) {
        fatal("io map", err);
    }
}

/* ---------- fault records ---------- */

static u64 faults_seen, ir_faults_seen, last_status, last_lo, last_hi;
static int lost_seen;

/* Read the records dry. Returns how many there were; *ok: all of them came from this source,
 * with this reason (or, reason 0: any DMA reason, < 0x20) and, index >= 0, this table index. */
static int drain_faults(u32 sid, u64 reason, int index, int *ok)
{
    int n = 0;
    *ok = 1;
    for (;;) {
        seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);
        if (e.error) {
            fatal("GetEvent", e.error);
        }
        last_status = e.status;
        if (e.status & SEL4_X86_IOMMU_EVENT_OVERFLOW) {
            out_s("[vtd]   fault records were lost\n");
            lost_seen = 1;
        }
        if (!(e.status & SEL4_X86_IOMMU_EVENT_VALID)) {
            return n;
        }
        n++;
        faults_seen++;
        last_lo = e.lo;
        last_hi = e.hi;
        u64 r = SEL4_X86_VTD_EVENT_REASON(e.hi);
        if (r >= 0x20) {
            ir_faults_seen++;
        }
        if (SEL4_X86_VTD_EVENT_SID(e.hi) != sid || (reason ? r != reason : r >= 0x20) ||
            (index >= 0 && SEL4_X86_VTD_EVENT_IR_INDEX(e.lo) != (u64)index)) {
            *ok = 0;
            note("unexpected fault record, lo: ", e.lo);
            note("                         hi: ", e.hi);
        }
        if (n > 1000) {
            fatal("fault records do not end", n);
        }
    }
}

static int no_faults(void)
{
    int ok;
    return drain_faults(0, 0, -1, &ok) == 0;
}

static u64 marker = 0x1000;

/* The device tries to write 8 bytes to bus address addr: `victim` stays untouched and the IOMMU
 * recorded a DMA fault of this device. */
static int write_blocked(struct dev *d, u64 addr, struct page *victim)
{
    int ok, n;
    u64 v = 0xb10c0000ul + marker++;

    victim->va[(addr & 0xfff) / 8] = v;
    dev_write(d, addr, 8);
    n = drain_faults(d->bdf, 0, -1, &ok);
    if (victim->va[(addr & 0xfff) / 8] != v) {
        note("DMA WENT THROUGH to host page ", victim->hpa);
        return 0;
    }
    if (n == 0) {
        out_s("[vtd]   no fault recorded\n");
    }
    return ok && n > 0;
}

/* The device writes through a mapping: 8 bytes arrive in `target` at the offset of addr. */
static int write_arrives(struct dev *d, u64 addr, struct page *target, struct page *src, u64 src_iova)
{
    u64 v = 0x600d0000ul + marker++;

    src->va[0] = v;
    dev_read(d, src_iova, 8);          /* buffer := v */
    target->va[(addr & 0xfff) / 8] = ~v;
    dev_write(d, addr, 8);
    return target->va[(addr & 0xfff) / 8] == v;
}

/* ---------- DMA remapping still works (the invalidations now go through the queue) ---------- */

#define IOVA_1      0x10000000ul
#define IOVA_N      0x20000000ul    /* NVMe */

static struct page P0, P1, P2, P4, SRC;

static void test_boot(void)
{
    seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);

    note("bootinfo numIOPTLevels: ", bi->numIOPTLevels);
    note("GetEvent status: ", e.status);
    check(e.error == seL4_NoError && (int)bi->numIOPTLevels > 0, "IOMMU found: master IOSpace cap answers GetEvent");
    check(!!(e.status & SEL4_X86_VTD_EVENT_INTREMAP_ON), "the kernel reports interrupt remapping on");
    check(!(e.status & SEL4_X86_IOMMU_EVENT_VALID) && no_faults(), "no fault records after boot");
}

static void test_dma(void)
{
    check(write_blocked(&A, P0.hpa, &P0), "device without IOSpace: DMA write blocked, fault names the device");
    dev_iospace(&A.iospace, &A.ntables, 1, A.bdf);
    io_map_ok(A.iospace, &A.ntables, &P1, IOVA_1);
    io_map_ok(A.iospace, &A.ntables, &P2, IOVA_1 + 0x1000);
    io_map_ok(A.iospace, &A.ntables, &SRC, IOVA_1 + 0x5000);
    note("I/O page tables mapped for A: ", A.ntables);
    check(write_arrives(&A, IOVA_1 + 0x1000, &P2, &SRC, IOVA_1 + 0x5000) && no_faults(), "DMA through the mapping arrives");
    check(write_blocked(&A, IOVA_1 + 0x2000, &P0), "DMA beside the mapping blocked");
    check(write_arrives(&A, IOVA_1, &P1, &SRC, IOVA_1 + 0x5000), "before unmap: device writes page 1");
    check(seL4_X86_Page_Unmap(P1.io) == seL4_NoError && write_blocked(&A, IOVA_1, &P1),
          "after Page_Unmap: blocked at once (IOTLB invalidated through the queue)");
    io_map_ok(A.iospace, &A.ntables, &P4, IOVA_1);
    u64 before = P1.va[0];
    check(write_arrives(&A, IOVA_1, &P4, &SRC, IOVA_1 + 0x5000) && P1.va[0] == before,
          "another frame mapped at the same address: the device reaches the new one");
    seL4_CPtr old = A.iospace;
    delete_cap(old);
    check(write_blocked(&A, IOVA_1, &P4), "after deleting the IOSpace cap: blocked (context cache invalidated)");
    seL4_CPtr s = alloc_slot();
    if (mint_iospace(s, seL4_CapIOSpace, 9, B.bdf)) {
        fatal("mint", 9);
    }
    check(seL4_X86_IOSpace_GetEvent(s).error == seL4_IllegalOperation, "GetEvent refused on a device IOSpace cap");
    delete_cap(s);

    /* A gets an address space again for the interrupt tests (DMA to the interrupt range) */
    dev_iospace(&A.iospace, &A.ntables, 2, A.bdf);
    P1 = new_page();
    P2 = new_page();
    SRC = new_page();
    io_map_ok(A.iospace, &A.ntables, &P1, IOVA_1);
    io_map_ok(A.iospace, &A.ntables, &SRC, IOVA_1 + 0x5000);
    check(write_arrives(&A, IOVA_1, &P1, &SRC, IOVA_1 + 0x5000) && no_faults(), "A has a working address space again");
}

/* ---------- interrupts ---------- */

#define NIRQ            108             /* IRQControl "vector" arguments 0-107 (irq_user_min..max) */
#define IRQ_VECTOR(i)   ((i) + 0x30)    /* the CPU vector of argument i = the table index */
#define IRQ_A           1
#define IRQ_B           2
#define IRQ_X           3
#define IRQ_N0          10              /* NVMe MSI-X 0: admin queue */
#define IRQ_N1          11              /* NVMe MSI-X 1: I/O queue */
#define IRQ_FREE        99              /* never issued: its entry is not present */
#define IRQ_PIN0        100             /* IRQs 100-107: IOAPIC pins 16-23 */
#define DEV_NONE        0xfe00u         /* bus/dev/fun of the catch-all: no such device */
#define MSI_REMAP       ((u32)SEL4_X86_VTD_IR_MSI_ADDRESS)
#define MSI_COMPAT      0xfee00000u     /* compatibility format, APIC ID 0 */
#define MSI_HANDLE(h)   (0xfee00010u | (((h) & 0x7fffu) << 5))  /* remappable, no subhandle */
#define FR_INDEX_OVER   SEL4_X86_VTD_FR_IR_INDEX_OVER
#define FR_NOT_PRESENT  SEL4_X86_VTD_FR_IR_ENTRY_P
#define FR_COMPAT       SEL4_X86_VTD_FR_IR_REQ_COMPAT
#define FR_SID          SEL4_X86_VTD_FR_IR_SID_ERR

static seL4_CPtr handler[NIRQ];
static seL4_CPtr ntA, ntB, ntAll, ntIO, ntN;
static u64 irq_refusals, irq_deliveries;

static seL4_CPtr badged(seL4_CPtr ntfn, u64 badge)
{
    seL4_CPtr s = alloc_slot();
    if (seL4_CNode_Mint(seL4_CapInitThreadCNode, s, seL4_WordBits, seL4_CapInitThreadCNode, ntfn, seL4_WordBits,
                        seL4_AllRights, badge)) {
        fatal("mint notification", badge);
    }
    return s;
}

static int issue_msi(int irq, u32 bdf, seL4_CPtr ntfn, u64 badge)
{
    seL4_CPtr s = alloc_slot();
    int err = seL4_IRQControl_GetMSI(seL4_CapIRQControl, seL4_CapInitThreadCNode, s, seL4_WordBits, bdf >> 8,
                                     (bdf >> 3) & 0x1f, bdf & 7, 0, irq);
    if (err) {
        return err;
    }
    if (seL4_IRQHandler_SetNotification(s, badged(ntfn, badge))) {
        fatal("IRQ handler notification", irq);
    }
    handler[irq] = s;
    return 0;
}

static void issue_msi_ok(int irq, u32 bdf, seL4_CPtr ntfn, u64 badge)
{
    int err = issue_msi(irq, bdf, ntfn, badge);
    if (err) {
        note("GetMSI error: ", err);
        fatal("GetMSI for IRQ", irq);
    }
}

static void drop_handler(int irq)
{
    if (handler[irq]) {
        delete_cap(handler[irq]);
        handler[irq] = 0;
    }
}

/* Badges that arrived at ntfn within a while (the root task yields so that QEMU delivers). */
static u64 signals(seL4_CPtr ntfn)
{
    u64 all = 0;
    for (int i = 0; i < 200; i++) {
        seL4_Word badge = 0;
        seL4_Poll(ntfn, &badge);
        all |= badge;
        seL4_Yield();
    }
    return all;
}

static void ack_all(void)
{
    for (int i = 0; i < NIRQ; i++) {
        if (handler[i]) {
            seL4_IRQHandler_Ack(handler[i]);
        }
    }
}

static u64 others_than(seL4_CPtr ntfn)
{
    seL4_CPtr all[5] = { ntA, ntB, ntAll, ntIO, ntN };
    u64 o = 0;
    for (int i = 0; i < 5; i++) {
        if (all[i] != ntfn) {
            o |= signals(all[i]) << (12 * i);
        }
    }
    return o;
}

/* Program the MSI capability of an edu device. */
static void msi_program(struct dev *d, u32 addr, u32 data, int enable)
{
    u32 cap = d->msi_cap;
    u32 ctl = pci_r32(d->bdf, cap) >> 16;
    int is64 = !!(ctl & 0x80);

    pci_w32(d->bdf, cap, (pci_r32(d->bdf, cap) & 0xffff) | ((ctl & ~0x71u) << 16)); /* disable, 1 vector */
    pci_w32(d->bdf, cap + 4, addr);
    if (is64) {
        pci_w32(d->bdf, cap + 8, 0);
    }
    pci_w32(d->bdf, cap + (is64 ? 0xc : 8), data & 0xffff);
    if (enable) {
        pci_w32(d->bdf, cap, (pci_r32(d->bdf, cap) & 0xffff) | (((ctl & ~0x71u) | 1) << 16));
    }
}

/* The device sends one MSI with this address and data. */
static void msi_send(struct dev *d, u32 addr, u32 data)
{
    msi_program(d, addr, data, 1);
    *(volatile u32 *)(d->mmio + EDU_IRQ_RAISE) = 1;
    *(volatile u32 *)(d->mmio + EDU_IRQ_ACK) = 1;
}

/* After something the device sent: nothing arrived anywhere, and the IOMMU recorded the
 * refusal (source, reason, index). */
static int refused_after(u32 sid, u64 reason, int index, const char *what, u64 v)
{
    int ok;
    u64 o = others_than(0);
    ack_all();
    int n = drain_faults(sid, reason, index, &ok);
    irq_refusals++;
    if (o) {
        note("INTERRUPT WENT THROUGH: ", v);
        note("  badges A/B/catch-all/IOAPIC/NVMe (12 bits each): ", o);
        out_s("[vtd]   (");
        out_s(what);
        out_s(")\n");
        return 0;
    }
    if (n == 0) {
        note("no fault recorded for the refused interrupt: ", v);
        return 0;
    }
    return ok;
}

static int irq_refused(struct dev *d, u32 addr, u32 data, u64 reason, int index)
{
    msi_send(d, addr, data);
    return refused_after(d->bdf, reason, index, "MSI", ((u64)addr << 32) | data);
}

/* An interrupt the device may deliver: it arrives at ntfn with this badge, nowhere else, and
 * leaves no fault record. */
static int irq_arrives(struct dev *d, u32 addr, u32 data, seL4_CPtr ntfn, u64 badge)
{
    msi_send(d, addr, data);
    u64 got = signals(ntfn);
    u64 others = others_than(ntfn);
    ack_all();
    irq_deliveries++;
    if (got != badge || others || !no_faults()) {
        note("interrupt did not arrive as expected, MSI data ", data);
        note("  badge got: ", got);
        note("  elsewhere: ", others);
        return 0;
    }
    return 1;
}

static void test_decode(void)
{
    check(seL4_IRQControl_GetMSI(seL4_CapIRQControl, seL4_CapInitThreadCNode, alloc_slot(), seL4_WordBits, 256, 0, 0, 0,
                                 IRQ_FREE) == seL4_RangeError, "GetMSI with bus 256: RangeError, as before");
    check(seL4_IRQControl_GetIOAPIC(seL4_CapIRQControl, seL4_CapInitThreadCNode, alloc_slot(), seL4_WordBits, 1, 16,
                                    1, 1, IRQ_FREE) == seL4_RangeError, "GetIOAPIC of an IOAPIC that does not exist: RangeError");
}

static void test_interrupts(void)
{
    for (int i = 0; i < IRQ_FREE; i++) {
        issue_msi_ok(i, DEV_NONE, ntAll, i + 1);
    }
    check(A.msi_cap && B.msi_cap, "both edu devices have an MSI capability");

    check(irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_FREE), FR_NOT_PRESENT, IRQ_VECTOR(IRQ_FREE)),
          "no IRQ handler for a vector: the entry is not present, A's MSI refused (fault: not present)");
    check(irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), FR_SID, IRQ_VECTOR(IRQ_A)),
          "A sends a vector whose handler belongs to another source: refused (fault: source ID)");

    drop_handler(IRQ_A);
    issue_msi_ok(IRQ_A, A.bdf, ntA, 1);
    check(irq_arrives(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), ntA, 1), "GetMSI for A: A's MSI arrives at A's notification");
    check(irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_B), FR_SID, IRQ_VECTOR(IRQ_B)) &&
          irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_X), FR_SID, IRQ_VECTOR(IRQ_X)) &&
          irq_arrives(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), ntA, 1),
          "A with MSI data rewritten to other vectors: refused; its own vector still arrives");
    check(irq_refused(&B, MSI_REMAP, IRQ_VECTOR(IRQ_A), FR_SID, IRQ_VECTOR(IRQ_A)), "B cannot send the vector issued to A");

    drop_handler(IRQ_B);
    issue_msi_ok(IRQ_B, B.bdf, ntB, 2);
    check(irq_arrives(&B, MSI_REMAP, IRQ_VECTOR(IRQ_B), ntB, 2) &&
          irq_refused(&B, MSI_REMAP, IRQ_VECTOR(IRQ_A), FR_SID, IRQ_VECTOR(IRQ_A)) &&
          irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_B), FR_SID, IRQ_VECTOR(IRQ_B)),
          "two devices with a vector each: each reaches only its own");

    /* the data is the subhandle: delivery mode bits make the index pass the end of the table */
    check(irq_refused(&A, MSI_REMAP, 0x400u | IRQ_VECTOR(IRQ_A), FR_INDEX_OVER, 0x400 | IRQ_VECTOR(IRQ_A)) &&
          irq_refused(&A, MSI_REMAP, 0x100u | IRQ_VECTOR(IRQ_A), FR_INDEX_OVER, 0x100 | IRQ_VECTOR(IRQ_A)) &&
          irq_arrives(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), ntA, 1),
          "A's vector with NMI / arbitrated delivery bits: index past the table, refused");
    /* handle + subhandle: another way to name an entry, the same check */
    check(irq_refused(&A, MSI_REMAP | (1u << 5), IRQ_VECTOR(IRQ_B) - 1, FR_SID, IRQ_VECTOR(IRQ_B)) &&
          irq_refused(&A, MSI_HANDLE(IRQ_VECTOR(IRQ_B)), 0, FR_SID, IRQ_VECTOR(IRQ_B)) &&
          irq_refused(&A, MSI_HANDLE(0x1234), 0, FR_INDEX_OVER, 0x1234),
          "B's entry named by handle + subhandle or handle alone: refused; a handle past the table: refused");
    check(irq_arrives(&A, MSI_HANDLE(IRQ_VECTOR(IRQ_A)), 0x5555, ntA, 1),
          "A's own entry named by handle alone (no subhandle): arrives");

    /* compatibility format: the table is bypassed, so it must be blocked as a whole */
    int compat_blocked = irq_refused(&A, MSI_COMPAT, IRQ_VECTOR(IRQ_X), FR_COMPAT, -1);
    check(compat_blocked, "compat: A sends the compatibility format with another source's vector: blocked");
    check(irq_refused(&A, MSI_COMPAT, IRQ_VECTOR(IRQ_A), FR_COMPAT, -1) && irq_arrives(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), ntA, 1),
          "compat: even with its own vector: blocked; the remappable format still arrives");
    /* an NMI or INIT that got through would stop the test: only sent if the format is blocked */
    check(compat_blocked && irq_refused(&A, MSI_COMPAT, 0x400u | IRQ_VECTOR(IRQ_A), FR_COMPAT, -1) &&
          irq_refused(&A, MSI_COMPAT, 0x500u, FR_COMPAT, -1),
          "compat: NMI and INIT in the compatibility format: blocked (the kernel still runs)");

    /* A's handler goes away; its vector is free, then issued to B */
    drop_handler(IRQ_A);
    check(irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), FR_NOT_PRESENT, IRQ_VECTOR(IRQ_A)),
          "A's IRQ handler deleted: its entry is gone, A refused (fault: not present)");
    issue_msi_ok(IRQ_A, B.bdf, ntB, 1);
    check(irq_arrives(&B, MSI_REMAP, IRQ_VECTOR(IRQ_A), ntB, 1) && irq_arrives(&B, MSI_REMAP, IRQ_VECTOR(IRQ_B), ntB, 2) &&
          irq_refused(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A), FR_SID, IRQ_VECTOR(IRQ_A)),
          "the vector issued again, to B: B reaches it (and its first one), A does not");
    drop_handler(IRQ_A);
    issue_msi_ok(IRQ_A, A.bdf, ntA, 1);
    msi_program(&B, MSI_REMAP, 0, 0);
}

/* A DMA write of the device into the interrupt range is an interrupt request with the
 * device's source ID: the same checks. */
static void dma_irq(struct dev *d, u32 addr, u32 data)
{
    SRC.va[0] = data;
    dev_read(d, IOVA_1 + 0x5000, 4);
    dev_write(d, addr, 4);
}

static void test_dma_window(void)
{
    msi_program(&A, MSI_REMAP, 0, 0);
    dma_irq(&A, MSI_REMAP, IRQ_VECTOR(IRQ_A));
    u64 got = signals(ntA), others = others_than(ntA);
    ack_all();
    check(got == 1 && !others && no_faults(), "a DMA write to the interrupt range with A's own vector arrives (it is an MSI)");
    dma_irq(&A, MSI_REMAP, IRQ_VECTOR(IRQ_B));
    check(refused_after(A.bdf, FR_SID, IRQ_VECTOR(IRQ_B), "DMA", IRQ_VECTOR(IRQ_B)),
          "dma-window: A's DMA write to the interrupt range with B's vector: refused (fault: source ID)");
    dma_irq(&A, MSI_COMPAT, IRQ_VECTOR(IRQ_X));
    check(refused_after(A.bdf, FR_COMPAT, -1, "DMA", IRQ_VECTOR(IRQ_X)),
          "compat: A's DMA write to the interrupt range in the compatibility format: blocked");
}

/* An IOAPIC pin: edu raises INTx when its MSI is off; the kernel switched the pin's entry
 * to the remappable format. */
static void test_ioapic(void)
{
    int pin = -1;

    msi_program(&A, MSI_REMAP, 0, 0);
    msi_program(&B, MSI_REMAP, 0, 0);
    for (int p = 0; p < 8; p++) {
        seL4_CPtr s = alloc_slot();
        int err = seL4_IRQControl_GetIOAPIC(seL4_CapIRQControl, seL4_CapInitThreadCNode, s, seL4_WordBits, 0, 16 + p,
                                            1, 1, IRQ_PIN0 + p);
        if (err) {
            note("GetIOAPIC error: ", err);
            check(0, "GetIOAPIC for pins 16-23");
            return;
        }
        if (seL4_IRQHandler_SetNotification(s, badged(ntIO, 1ul << p))) {
            fatal("IOAPIC handler notification", p);
        }
        handler[IRQ_PIN0 + p] = s;
    }
    *(volatile u32 *)(A.mmio + EDU_IRQ_RAISE) = 1;
    u64 got = signals(ntIO);
    u64 others = others_than(ntIO);
    *(volatile u32 *)(A.mmio + EDU_IRQ_ACK) = 1;
    ack_all();
    for (int p = 0; p < 8; p++) {
        if (got == (1ul << p)) {
            pin = p;
        }
    }
    note("edu A INTx -> IOAPIC pin 16 + ", pin);
    check(pin >= 0 && !others && no_faults(), "IOAPIC pin interrupt (edu A INTx) arrives through its remapping entry");
    if (pin < 0) {
        return;
    }
    *(volatile u32 *)(A.mmio + EDU_IRQ_RAISE) = 1;
    got = signals(ntIO);
    *(volatile u32 *)(A.mmio + EDU_IRQ_ACK) = 1;
    ack_all();
    check(got == (1ul << pin), "and again after IRQHandler_Ack (level-triggered: the IOAPIC saw the EOI)");
    check(irq_refused(&B, MSI_REMAP, IRQ_VECTOR(IRQ_PIN0 + pin), FR_SID, IRQ_VECTOR(IRQ_PIN0 + pin)),
          "B cannot send the vector of the IOAPIC pin");
    msi_program(&B, MSI_REMAP, 0, 0);
    for (int p = 0; p < 8; p++) {
        drop_handler(IRQ_PIN0 + p);
    }
}

/* ---------- NVMe: a real device, its own DMA, MSI-X ---------- */

#define NVME_CLASS      0x010802u   /* mass storage / NVM / NVMe */
#define NV_CAP          0x00
#define NV_CC           0x14
#define NV_CSTS         0x1c
#define NV_AQA          0x24
#define NV_ASQ          0x28
#define NV_ACQ          0x30
#define NV_QSIZE        16
#define DISK_MAGIC      0x545632452d4f4e55ul /* "UNO-E2VT": the first 8 bytes of the disk, see run.py */

static struct {
    u32 bdf;
    volatile unsigned char *regs, *db;
    volatile u32 *msix;
    seL4_CPtr iospace;
    int ntables;
    u32 dstrd;
    struct page asq, acq, idbuf, iosq, iocq, rbuf;
    u32 sq_tail[2], cq_head[2], phase[2];
    u32 cid;
} nv;

static u32 nv_r32(u32 off)
{
    return *(volatile u32 *)(nv.regs + off);
}
static void nv_w32(u32 off, u32 v)
{
    *(volatile u32 *)(nv.regs + off) = v;
}
static void nv_w64(u32 off, u64 v)
{
    nv_w32(off, (u32)v);
    nv_w32(off + 4, (u32)(v >> 32));
}

static void msix_entry(int i, u32 addr, u32 data, int masked)
{
    nv.msix[4 * i + 3] = 1;
    nv.msix[4 * i + 0] = addr;
    nv.msix[4 * i + 1] = 0;
    nv.msix[4 * i + 2] = data;
    nv.msix[4 * i + 3] = masked ? 1 : 0;
}

static int nvme_find(void)
{
    for (u32 bdf = 0; bdf < 256; bdf += 8) {
        if ((pci_r32(bdf, 0) & 0xffff) == 0xffff || (pci_r32(bdf, 8) >> 8) != NVME_CLASS) {
            continue;
        }
        nv.bdf = bdf;
        u64 bar = (pci_r32(bdf, 0x10) & ~0xful) | ((u64)pci_r32(bdf, 0x14) << 32);
        if (!bar) {
            fatal("NVMe BAR0 not assigned", bdf);
        }
        pci_w32(bdf, 4, (pci_r32(bdf, 4) & 0xffff) | 0x6);
        u32 cap = find_cap(bdf, 0x11);
        if (!cap) {
            fatal("NVMe without MSI-X", bdf);
        }
        u32 tbl = pci_r32(bdf, cap + 4);
        if ((tbl & 7) != 0) {
            fatal("NVMe MSI-X table not in BAR0", tbl);
        }
        nv.regs = map_frame(device_frame(bar));
        nv.db = map_frame(device_frame(bar + 0x1000));
        u64 t = bar + (tbl & ~7u);
        volatile unsigned char *tp = (t & ~0xffful) == bar ? nv.regs : (t & ~0xffful) == bar + 0x1000 ? nv.db :
                                     map_frame(device_frame(t & ~0xffful));
        nv.msix = (volatile u32 *)(tp + (t & 0xfff));
        note("  MSI-X table at BAR0 + ", tbl & ~7u);
        msix_entry(0, MSI_REMAP, IRQ_VECTOR(IRQ_N0), 1);
        msix_entry(1, MSI_REMAP, IRQ_VECTOR(IRQ_N1), 1);
        /* MSI-X on, function not masked */
        pci_w32(bdf, cap, (pci_r32(bdf, cap) & ~(1u << 30)) | (1u << 31));
        note("NVMe bus/dev/fun: ", bdf);
        note("  BAR0: ", bar);
        return 1;
    }
    return 0;
}

static volatile u32 *sq_entry(int q)
{
    struct page *p = q ? &nv.iosq : &nv.asq;
    return (volatile u32 *)p->va + 16 * nv.sq_tail[q];
}

static void sq_submit(int q, u32 opcode, u32 nsid, u64 prp1, u32 c10, u32 c11, u32 c12)
{
    volatile u32 *e = sq_entry(q);
    for (int i = 0; i < 16; i++) {
        e[i] = 0;
    }
    e[0] = opcode | (++nv.cid << 16);
    e[1] = nsid;
    e[6] = (u32)prp1;
    e[7] = (u32)(prp1 >> 32);
    e[10] = c10;
    e[11] = c11;
    e[12] = c12;
    nv.sq_tail[q] = (nv.sq_tail[q] + 1) % NV_QSIZE;
    *(volatile u32 *)(nv.db + (2 * q) * (4u << nv.dstrd)) = nv.sq_tail[q];
}

/* The completion of the last command, polled (whether its interrupt arrived is checked apart).
 * Returns its status field (0: success), or -1 if none came. */
static int cq_reap(int q)
{
    struct page *p = q ? &nv.iocq : &nv.acq;
    for (int i = 0; i < 200000; i++) {
        volatile u32 *e = (volatile u32 *)p->va + 4 * nv.cq_head[q];
        u32 dw3 = e[3];
        if (((dw3 >> 16) & 1) == nv.phase[q]) {
            nv.cq_head[q] = (nv.cq_head[q] + 1) % NV_QSIZE;
            if (nv.cq_head[q] == 0) {
                nv.phase[q] ^= 1;
            }
            *(volatile u32 *)(nv.db + (2 * q + 1) * (4u << nv.dstrd)) = nv.cq_head[q];
            return (int)(dw3 >> 17);
        }
        seL4_Yield();
    }
    return -1;
}

static void test_nvme(void)
{
    if (!nvme_find()) {
        check(0, "NVMe controller found");
        return;
    }
    drop_handler(IRQ_N0);
    drop_handler(IRQ_N1);
    issue_msi_ok(IRQ_N0, nv.bdf, ntN, 1);
    issue_msi_ok(IRQ_N1, nv.bdf, ntN, 2);

    dev_iospace(&nv.iospace, &nv.ntables, 3, nv.bdf);
    struct page *pages[6] = { &nv.asq, &nv.acq, &nv.idbuf, &nv.iosq, &nv.iocq, &nv.rbuf };
    for (int i = 0; i < 6; i++) {
        *pages[i] = new_page();
        io_map_ok(nv.iospace, &nv.ntables, pages[i], IOVA_N + 0x1000ul * i);
    }
    u64 cap = nv_r32(NV_CAP) | ((u64)nv_r32(NV_CAP + 4) << 32);
    nv.dstrd = (cap >> 32) & 0xf;
    nv_w32(NV_CC, 0);
    for (int i = 0; nv_r32(NV_CSTS) & 1; i++) {
        if (i == 1000000) {
            fatal("NVMe does not reset", nv_r32(NV_CSTS));
        }
        seL4_Yield();
    }
    nv_w32(NV_AQA, ((NV_QSIZE - 1) << 16) | (NV_QSIZE - 1));
    nv_w64(NV_ASQ, IOVA_N);
    nv_w64(NV_ACQ, IOVA_N + 0x1000);
    nv.phase[0] = nv.phase[1] = 1;
    nv_w32(NV_CC, (4u << 20) | (6u << 16) | 1);
    for (int i = 0; !(nv_r32(NV_CSTS) & 1); i++) {
        if (i == 1000000 || (nv_r32(NV_CSTS) & 2)) {
            fatal("NVMe does not become ready", nv_r32(NV_CSTS));
        }
        seL4_Yield();
    }
    msix_entry(0, MSI_REMAP, IRQ_VECTOR(IRQ_N0), 0);
    msix_entry(1, MSI_REMAP, IRQ_VECTOR(IRQ_N1), 0);

    /* Identify controller: the device writes 4 KiB into our page and interrupts on MSI-X 0 */
    sq_submit(0, 0x06, 0, IOVA_N + 0x2000, 1, 0, 0);
    u64 got = signals(ntN);
    int st = cq_reap(0);
    ack_all();
    const volatile char *model = (const volatile char *)nv.idbuf.va + 24;
    int is_qemu = model[0] == 'Q' && model[1] == 'E' && model[2] == 'M' && model[3] == 'U';
    check(st == 0 && is_qemu && got == 1 && no_faults(),
          "NVMe Identify through its IOSpace: model \"QEMU...\" read, completion interrupt (MSI-X 0, remapped) arrived");

    /* I/O queue pair 1, interrupts on MSI-X 1 */
    sq_submit(0, 0x05, 0, IOVA_N + 0x4000, ((NV_QSIZE - 1) << 16) | 1, (1u << 16) | 3, 0);
    int s1 = cq_reap(0);
    sq_submit(0, 0x01, 0, IOVA_N + 0x3000, ((NV_QSIZE - 1) << 16) | 1, (1u << 16) | 1, 0);
    int s2 = cq_reap(0);
    signals(ntN);
    ack_all();
    check(s1 == 0 && s2 == 0, "NVMe I/O queues created");

    /* read block 0 of the disk */
    nv.rbuf.va[0] = 0;
    sq_submit(1, 0x02, 1, IOVA_N + 0x5000, 0, 0, 0);
    got = signals(ntN);
    st = cq_reap(1);
    ack_all();
    note("NVMe block 0 first word: ", nv.rbuf.va[0]);
    check(st == 0 && nv.rbuf.va[0] == DISK_MAGIC && got == 2 && no_faults(),
          "NVMe read of block 0: the disk's data arrived by DMA, completion interrupt on MSI-X 1 arrived");

    /* the driver turns hostile: MSI-X 1 aimed at A's vector */
    msix_entry(1, MSI_REMAP, IRQ_VECTOR(IRQ_A), 0);
    sq_submit(1, 0x02, 1, IOVA_N + 0x5000, 0, 0, 0);
    st = cq_reap(1);
    check(st == 0 && refused_after(nv.bdf, FR_SID, IRQ_VECTOR(IRQ_A), "NVMe", IRQ_VECTOR(IRQ_A)),
          "NVMe MSI-X entry rewritten to edu A's vector: the read completes, the interrupt is refused (fault: source ID)");
    msix_entry(1, MSI_COMPAT, IRQ_VECTOR(IRQ_X), 0);
    sq_submit(1, 0x02, 1, IOVA_N + 0x5000, 0, 0, 0);
    st = cq_reap(1);
    check(st == 0 && refused_after(nv.bdf, FR_COMPAT, -1, "NVMe", IRQ_VECTOR(IRQ_X)),
          "compat: NVMe MSI-X entry in the compatibility format: blocked");
    msix_entry(1, MSI_REMAP, IRQ_VECTOR(IRQ_N1), 0);
    sq_submit(1, 0x02, 1, IOVA_N + 0x5000, 0, 0, 0);
    got = signals(ntN);
    st = cq_reap(1);
    ack_all();
    check(st == 0 && got == 2 && no_faults(), "NVMe MSI-X entry restored: the interrupt arrives again");

    drop_handler(IRQ_N1);
    sq_submit(1, 0x02, 1, IOVA_N + 0x5000, 0, 0, 0);
    st = cq_reap(1);
    check(st == 0 && refused_after(nv.bdf, FR_NOT_PRESENT, IRQ_VECTOR(IRQ_N1), "NVMe", IRQ_VECTOR(IRQ_N1)),
          "NVMe's IRQ handler for MSI-X 1 deleted: its interrupt is refused (fault: not present)");
    nv_w32(NV_CC, 0);
}

#ifdef CONFIG_VTD_GUEST_DMA
/* ---------- 2 MiB I/O pages (kernel-patches/vtx/0017, KernelVTDGuestDMA) ---------- */

#define IOVA_L      0x40000000ul    /* 2 MiB aligned */
#define LARGE       0x200000ul
#define LARGE_VA    0x40000000ul    /* where we see the 2 MiB frames */

static u64 next_large_va = LARGE_VA;

static volatile u64 *map_large(seL4_CPtr frame)
{
    u64 va = next_large_va;
    next_large_va += LARGE;
    for (int tries = 0; tries < 3; tries++) {
        int err = seL4_X86_Page_Map(frame, seL4_CapInitThreadVSpace, va, seL4_ReadWrite, seL4_X86_Default_VMAttributes);
        if (err == seL4_NoError) {
            return (volatile u64 *)va;
        }
        if (err != seL4_FailedLookup) {
            fatal("large page map", err);
        }
        seL4_CPtr pd = alloc_obj(seL4_X86_PageDirectoryObject, 0);
        err = seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
        if (err == seL4_FailedLookup) {
            seL4_CPtr pdpt = alloc_obj(seL4_X86_PDPTObject, 0);
            if (seL4_X86_PDPT_Map(pdpt, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes)) {
                fatal("pdpt map", va);
            }
            err = seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, va, seL4_X86_Default_VMAttributes);
        }
        if (err) {
            fatal("pd map", err);
        }
    }
    fatal("large map retries", va);
}

/* B is given 2 MiB frames as a guest's RAM is: one I/O page table entry each. */
static void test_large(void)
{
    seL4_CPtr L1 = alloc_obj(seL4_X86_LargePageObject, 0), L2 = alloc_obj(seL4_X86_LargePageObject, 0);
    seL4_CPtr V1 = copy_cap(L1), V2 = copy_cap(L2);
    volatile u64 *l1 = map_large(V1), *l2 = map_large(V2);
    struct page S = new_page(), Q = new_page(), T = new_page();
    for (u64 i = 0; i < LARGE / 8; i++) {
        l1[i] = 0;
        l2[i] = 0;
    }
    dev_iospace(&B.iospace, &B.ntables, 4, B.bdf);
    io_map_ok(B.iospace, &B.ntables, &S, IOVA_1);

    int err = seL4_X86_Page_MapIO(L1, B.iospace, seL4_ReadWrite, IOVA_L + 0x1000);
    check(err != seL4_NoError, "large: a 2 MiB frame at an I/O address that is not 2 MiB aligned is refused");
    int tables = B.ntables;
    err = io_map(B.iospace, &B.ntables, L1, IOVA_L);
    note("large: I/O page tables B needed for the 2 MiB frame: ", B.ntables - tables);
    check(err == seL4_NoError, "large: a 2 MiB frame maps at a 2 MiB aligned I/O address");
    tables = B.ntables;
    err = io_map(B.iospace, &B.ntables, L2, IOVA_L + LARGE);
    check(err == seL4_NoError && B.ntables == tables, "large: the next 2 MiB frame maps beside it (no new table)");
    /* the tables of this GiB exist now: an unaligned address must be refused for itself, not for a missing table */
    seL4_CPtr L3 = alloc_obj(seL4_X86_LargePageObject, 0);
    err = seL4_X86_Page_MapIO(L3, B.iospace, seL4_ReadWrite, IOVA_L + 2 * LARGE + 0x1000);
    check(err == seL4_InvalidCapability,
          "large: unaligned with the tables in place: refused as such (seL4_InvalidCapability), not mapped");

    /* writes anywhere in the frames arrive (one entry translates the whole 2 MiB) */
    int ok = 1;
    u64 offs[4] = { 0, 0x1238, 0x100238, LARGE - 8 };
    for (int i = 0; i < 4; i++) {
        u64 v = 0x1a6e0000ul + marker++;
        S.va[0] = v;
        dev_read(&B, IOVA_1, 8);
        dev_write(&B, IOVA_L + offs[i], 8);
        dev_write(&B, IOVA_L + LARGE + offs[i], 8);
        ok = ok && l1[offs[i] / 8] == v && l2[offs[i] / 8] == v;
    }
    check(ok && no_faults(), "large: DMA writes at 0, 4 KiB+, 1 MiB+ and the last 8 bytes of both frames arrive");
    l1[0x80000 / 8] = 0x5eed5eed5eedul;
    dev_read(&B, IOVA_L + 0x80000, 8);
    dev_write(&B, IOVA_1 + 8, 8);
    check(S.va[1] == 0x5eed5eed5eedul && no_faults(), "large: DMA reads from the 2 MiB frame");

    /* nothing can be put inside a 2 MiB mapping; the frame is not read as a table */
    seL4_CPtr pt = alloc_obj(seL4_X86_IOPageTableObject, 0);
    err = seL4_X86_IOPageTable_Map(pt, B.iospace, IOVA_L + 0x3000);
    check(err == seL4_DeleteFirst, "large: an I/O page table where the 2 MiB frame is: seL4_DeleteFirst");
    err = seL4_X86_Page_MapIO(Q.io, B.iospace, seL4_ReadWrite, IOVA_L + 0x3000);
    check(err != seL4_NoError, "large: a 4 KiB frame inside the 2 MiB mapping is refused");
    u64 v = 0x1a6e0000ul + marker++;
    S.va[0] = v;
    dev_read(&B, IOVA_1, 8);
    dev_write(&B, IOVA_L + 0x3000, 8);
    int clean = 1;
    for (u64 i = 0; i < 512; i++) {
        clean = clean && Q.va[i] == 0;
    }
    check(l1[0x3000 / 8] == v && clean && no_faults(),
          "large: after the refusals the 2 MiB frame is intact and still mapped (nothing was written into it as a table)");

    /* unmap: the device loses the whole 2 MiB at once */
    struct page victim = { .va = l1 + 0x100000 / 8 };
    check(seL4_X86_Page_Unmap(L1) == seL4_NoError && write_blocked(&B, IOVA_L + 0x100238, &victim),
          "large: after Page_Unmap of the 2 MiB frame its DMA is blocked at once");
    victim.va = l1;
    check(write_blocked(&B, IOVA_L, &victim) && write_arrives(&B, IOVA_L + LARGE, (struct page[]){ { .va = l2 } }, &S, IOVA_1),
          "large: the other 2 MiB frame is still mapped");

    /* where the 2 MiB frame was, a table of 4 KiB pages can go now */
    tables = B.ntables;
    err = io_map(B.iospace, &B.ntables, Q.io, IOVA_L + 0x3000);
    check(err == seL4_NoError && B.ntables == tables + 1 && write_arrives(&B, IOVA_L + 0x3000, &Q, &S, IOVA_1),
          "large: after the unmap a 4 KiB page maps there (one new table) and DMA reaches it");
    seL4_CPtr pt2 = alloc_obj(seL4_X86_IOPageTableObject, 0);
    err = seL4_X86_IOPageTable_Map(pt2, B.iospace, IOVA_L + 0x5000);
    struct page none = { .va = T.va };
    check(err == seL4_DeleteFirst && write_blocked(&B, IOVA_L + 0x5000, &none),
          "large: an I/O page table in a last-level slot is refused (it would be a page the device writes)");
    err = io_map(B.iospace, &B.ntables, L1, IOVA_L);
    check(err != seL4_NoError, "large: the 2 MiB frame cannot go back over the table of small pages");

    delete_cap(B.iospace);
    victim.va = l2;
    check(write_blocked(&B, IOVA_L + LARGE, &victim), "large: after deleting B's IOSpace cap its DMA is blocked");
}
#endif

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
    out_s("\n[vtd] uno-vmm E2 VT-d interrupt remapping test: root task up\n");

    pci_ports = alloc_slot();
    if (seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0xcf8, 0xcff, seL4_CapInitThreadCNode, pci_ports,
                                     seL4_WordBits)) {
        fatal("PCI config ports", 0);
    }
    seL4_CPtr *nts[5] = { &ntA, &ntB, &ntAll, &ntIO, &ntN };
    for (int i = 0; i < 5; i++) {
        *nts[i] = alloc_obj(seL4_NotificationObject, 0);
    }

    test_boot();
    int n = find_edus();
    u32 live = 0;
    if (n == 2) {
        *(volatile u32 *)(A.mmio + EDU_LIVENESS) = 0x12345678;
        live = *(volatile u32 *)(A.mmio + EDU_LIVENESS);
    }
    check(n == 2 && live == ~0x12345678u, "two edu devices found, registers answer");
    if (n != 2) {
        fatal("need two edu devices", n);
    }
    P0 = new_page();
    P1 = new_page();
    P2 = new_page();
    P4 = new_page();
    SRC = new_page();

    test_dma();
    test_decode();
    test_interrupts();
    test_dma_window();
    test_ioapic();
    test_nvme();
#ifdef CONFIG_VTD_GUEST_DMA
    test_large();
#endif

    check(no_faults(), "no unexplained fault records at the end");
    check(!lost_seen, "no fault records were lost");
    note("interrupts refused: ", irq_refusals);
    note("interrupts delivered: ", irq_deliveries);
    note("fault records read: ", faults_seen);
    note("  of them interrupt remapping faults: ", ir_faults_seen);

    out_s("VTD IR RESULT: ");
    out_u(passes);
    out_s(" passed, ");
    out_u(failures);
    out_s(" failed\n");
    out_s(failures ? "VTD IR FAIL\n" : "VTD IR PASS\n");
    out_s("VTD IR DONE\n");
    for (;;) {
        seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    }
    return 0;
}
