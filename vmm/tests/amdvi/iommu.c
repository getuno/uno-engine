/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * AMD-Vi spike test: a minimal seL4 root task that plays device manager and attacker for two
 * emulated PCI devices behind the AMD IOMMU. Runs on the uno-vmm kernel (seL4 16.0.0 + Spark
 * patches + kernel-patches/svm + kernel-patches/amdvi, KernelAMDVi=ON) in QEMU TCG,
 * -machine q35 -device amd-iommu,intremap=on,dma-remap=on -device edu -device edu.
 * Prints "[amdvi] PASS/FAIL <name>" and a summary line.
 *
 * The device is QEMU's "edu": a 4 KiB buffer and four registers that make it copy between
 * the buffer and any bus address we name. That is the whole DMA capability of a hostile
 * device, driven by ~30 lines of code and no interrupts.
 *
 * What it checks (docs/AMD_VI_DESIGN.md): the IOMMU is on and denies by default; a denied
 * access leaves an entry in the event log naming the device and the address; DMA through
 * Page_MapIO reaches the mapped frame and nothing else; unmapping, deleting a frame, a
 * table, the IOSpace capability each close the access at once (the IOMMU's translation
 * cache is flushed); a table that was unmapped cannot be used to smuggle stale entries; two
 * devices do not see each other's frames; malformed invocations are refused; 2 MiB and 1 GiB
 * frames map as one entry and unmap completely.
 *
 * Interrupt remapping (kernel-patches/amdvi/0003, test_interrupts and after): a device's MSI
 * reaches only the vector of an IRQ handler issued for that device; other vectors, other
 * delivery modes (NMI, INIT, ExtINT, arbitrated), a deleted handler, another device's
 * vector are refused; IOAPIC pins work through the IOAPIC's own table; tables come from a
 * pool and carry nothing over from their previous device.
 */
#include <autoconf.h>
#include <sel4/sel4.h>
#include <sel4/arch/iommu_event.h>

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
    out_s(ok ? "[amdvi] PASS " : "[amdvi] FAIL ");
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
    out_s("[amdvi]   ");
    out_s(s);
    out_x(v);
    out_c('\n');
}

static void __attribute__((noreturn)) fatal(const char *s, u64 v)
{
    out_s("[amdvi] FATAL ");
    out_s(s);
    out_c(' ');
    out_x(v);
    out_s("\nAMDVI SPIKE DONE\n");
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
 * holds it in halves until a 4 KiB piece at the address is left. The other halves are
 * kept, the next address may be in one of them. */
#define MAX_PIECES 128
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

/* A page of ours that devices are pointed at: `io` is the capability given to
 * Page_MapIO, `view` a copy mapped here. */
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

/* ---------- the edu device ---------- */

#define EDU_ID          0x11e81234u /* device 0x11e8, vendor 0x1234 */
#define EDU_LIVENESS    0x04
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
    seL4_CPtr table[8]; /* I/O page tables in the order they were mapped: [0] is the root */
    int ntables;
};

static struct dev A = { .name = "A" }, B = { .name = "B" };
static u64 dmas;

static u64 edu_r(struct dev *d, u32 reg)
{
    return *(volatile u64 *)(d->mmio + reg);
}

static void edu_w(struct dev *d, u32 reg, u64 v)
{
    *(volatile u64 *)(d->mmio + reg) = v;
}

/* One DMA transfer of len bytes between bus address addr and the device buffer.
 * The device reports nothing about its outcome, like real hardware under an IOMMU. */
static void edu_dma(struct dev *d, int to_ram, u64 addr, u64 len)
{
    edu_w(d, EDU_DMA_SRC, to_ram ? EDU_BUF : addr);
    edu_w(d, EDU_DMA_DST, to_ram ? addr : EDU_BUF);
    edu_w(d, EDU_DMA_CNT, len);
    edu_w(d, EDU_DMA_CMD, EDU_CMD_RUN | (to_ram ? EDU_CMD_TO_RAM : 0));
    dmas++;
    for (u64 i = 0; edu_r(d, EDU_DMA_CMD) & EDU_CMD_RUN; i++) {
        if (i == 400000000ul) {
            fatal("edu DMA does not finish", addr);
        }
    }
}

/* device writes its buffer to memory / fills its buffer from memory */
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
        /* memory decoding and bus mastering: without the latter QEMU drops the DMA
         * before it reaches the IOMMU, and every "blocked" check would pass for nothing */
        pci_w32(bdf, 4, (pci_r32(bdf, 4) & 0xffff) | 0x6);
        d->mmio = map_frame(device_frame(bar));
        note(d == &A ? "edu A bus/dev/fun: " : "edu B bus/dev/fun: ", bdf);
        note("  BAR0: ", bar);
    }
    return n;
}

/* ---------- IOSpace helpers ---------- */

static int mint_iospace(seL4_CPtr dst, seL4_CPtr src, u64 domain, u32 bdf)
{
    return seL4_CNode_Mint(seL4_CapInitThreadCNode, dst, seL4_WordBits, seL4_CapInitThreadCNode, src, seL4_WordBits,
                           seL4_AllRights, (domain << 16) | bdf);
}

static void dev_iospace(struct dev *d, u64 domain)
{
    d->iospace = alloc_slot();
    d->ntables = 0;
    if (mint_iospace(d->iospace, seL4_CapIOSpace, domain, d->bdf)) {
        fatal("mint iospace", d->bdf);
    }
}

/* Map a frame for a device the way seL4 userland does it on VT-d: try, and add an
 * I/O page table for every level the kernel reports as missing. */
static int io_map(struct dev *d, seL4_CPtr frame, u64 iova, seL4_CapRights_t rights)
{
    for (;;) {
        int err = seL4_X86_Page_MapIO(frame, d->iospace, rights, iova);
        if (err != seL4_FailedLookup) {
            return err;
        }
        if (d->ntables == 8) {
            return -1;
        }
        seL4_CPtr pt = alloc_obj(seL4_X86_IOPageTableObject, 0);
        err = seL4_X86_IOPageTable_Map(pt, d->iospace, iova);
        if (err) {
            return 100 + err;
        }
        d->table[d->ntables++] = pt;
    }
}

static void io_map_ok(struct dev *d, struct page *p, u64 iova)
{
    int err = io_map(d, p->io, iova, seL4_ReadWrite);
    if (err) {
        fatal("io map", err);
    }
}

/* ---------- the event log ---------- */

static u64 events_seen, events_with_address, last_lo, last_hi;

/* Read the log dry. Returns the number of entries; *ok: all of them were I/O page faults
 * of this device on this page. QEMU 11.1.2 leaves the address word of the entry zero (its
 * amdvi_setevent_bits shifts by 64); an address of 0 is therefore accepted, and the number
 * of entries that did carry the address is reported at the end. */
static int drain_events(u32 bdf, u64 addr, int *ok)
{
    int n = 0;
    *ok = 1;
    for (;;) {
        seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);
        if (e.error) {
            fatal("GetEvent", e.error);
        }
        if (e.status & SEL4_X86_IOMMU_EVENT_OVERFLOW) {
            out_s("[amdvi]   event log overflowed\n");
        }
        if (!(e.status & SEL4_X86_IOMMU_EVENT_VALID)) {
            return n;
        }
        n++;
        events_seen++;
        last_lo = e.lo;
        last_hi = e.hi;
        if (e.hi) {
            events_with_address++;
        }
        if (SEL4_X86_IOMMU_EVENT_CODE(e.lo) != SEL4_X86_IOMMU_EVENT_IO_PAGE_FAULT ||
            SEL4_X86_IOMMU_EVENT_DEVICE(e.lo) != bdf || (e.hi && (e.hi & ~0xffful) != (addr & ~0xffful))) {
            *ok = 0;
            note("unexpected event, lo: ", e.lo);
            note("                  hi: ", e.hi);
        }
        if (n > 1000) {
            fatal("event log does not end", n);
        }
    }
}

static int no_events(void)
{
    int ok;
    return drain_events(0, 0, &ok) == 0;
}

static u64 marker = 0x1000;

/* The device tries to write 8 bytes of its buffer to bus address addr. Passes if the
 * page `victim` (where the write would land if it went through) is untouched AND the
 * IOMMU logged the fault of this device at this address - the proof that the device did try. */
static int write_blocked(struct dev *d, u64 addr, struct page *victim)
{
    int ok, n;
    u64 v = 0xb10c0000ul + marker++;

    victim->va[(addr & 0xfff) / 8] = v;
    dev_write(d, addr, 8);
    n = drain_events(d->bdf, addr, &ok);
    if (victim->va[(addr & 0xfff) / 8] != v) {
        note("DMA WENT THROUGH to host page ", victim->hpa);
        return 0;
    }
    if (n == 0) {
        out_s("[amdvi]   no event logged\n");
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

/* ---------- tests ---------- */

/* addresses the devices use; none equals the host address of the frame behind it */
#define IOVA_1      0x7654321000ul      /* region of the main tests, level-4 index 0 */
#define IOVA_HIGH   0x8fedcba98000ul    /* bit 47 set: the top half of the 48-bit space */
#define IOVA_ATTACK 0x40000000ul        /* its own level-2 and level-1 tables */
#define IOVA_SHARED 0x2000000ul         /* used by A and B for different frames */
#define AMDVI_QEMU_BASE 0xfed80000ul    /* QEMU's AMDVI_BASE_ADDR */

static struct page P0, P1, P2, P3, P4, SRC;

static void test_boot(void)
{
    seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);

    note("bootinfo numIOPTLevels: ", bi->numIOPTLevels);
    check(e.error == seL4_NoError && bi->numIOPTLevels == 4,
          "IOMMU found and enabled: master IOSpace cap answers, 4 table levels");
    check(!(e.status & SEL4_X86_IOMMU_EVENT_VALID) && no_events(), "event log empty after boot");

    int leaked = 0;
    for (seL4_Word i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
        u64 b = bi->untypedList[i].paddr, end = b + (1ul << bi->untypedList[i].sizeBits);
        if (b < AMDVI_QEMU_BASE + 0x4000 && end > AMDVI_QEMU_BASE) {
            leaked = 1;
            note("untyped overlaps the IOMMU registers: ", b);
        }
    }
    check(!leaked, "IOMMU registers are not given to userland as device memory");
}

static void test_default_deny(void)
{
    /* no IOSpace capability exists for A yet */
    P0.va[1] = 0x5ec2e7ul;
    check(write_blocked(&A, P0.hpa, &P0), "device without IOSpace: DMA write to a host address blocked, fault logged");
    note("event lo: ", last_lo);
    note("event hi: ", last_hi);
    check(SEL4_X86_IOMMU_EVENT_CODE(last_lo) == SEL4_X86_IOMMU_EVENT_IO_PAGE_FAULT &&
          SEL4_X86_IOMMU_EVENT_DEVICE(last_lo) == A.bdf && (last_hi == P0.hpa || last_hi == 0),
          "event entry: IO_PAGE_FAULT naming device A");

    int ok;
    dev_read(&A, P0.hpa + 8, 8); /* tries to read the secret; checked once A can show its buffer */
    check(drain_events(A.bdf, P0.hpa, &ok) > 0 && ok, "device without IOSpace: DMA read blocked, fault logged");
}

static void test_master_cap(void)
{
    seL4_CPtr pt = alloc_obj(seL4_X86_IOPageTableObject, 0);
    seL4_CPtr s = alloc_slot();

    check(seL4_X86_Page_MapIO(P1.io, seL4_CapIOSpace, seL4_ReadWrite, IOVA_1) == seL4_InvalidCapability &&
          seL4_X86_IOPageTable_Map(pt, seL4_CapIOSpace, IOVA_1) == seL4_InvalidCapability,
          "master IOSpace cap names no device: MapIO and IOPageTable_Map refused");
    check(mint_iospace(s, seL4_CapIOSpace, 0, A.bdf) != seL4_NoError, "IOSpace cap with domain 0 cannot be minted");
    if (mint_iospace(s, seL4_CapIOSpace, 7, A.bdf)) {
        fatal("mint", 7);
    }
    seL4_CPtr s2 = alloc_slot();
    check(mint_iospace(s2, s, 8, B.bdf) != seL4_NoError, "device IOSpace cap cannot be re-minted for another device");
    check(seL4_X86_IOSpace_GetEvent(s).error == seL4_IllegalOperation, "GetEvent refused on a device IOSpace cap");
    /* the cap existed and is gone without ever having a table: nothing to undo, still denied */
    delete_cap(s);
    check(write_blocked(&A, P0.hpa, &P0), "IOSpace cap minted and deleted without tables: still blocked");
    delete_cap(pt);
}

static void test_map(void)
{
    int err;

    dev_iospace(&A, 1);
    check(write_blocked(&A, P0.hpa, &P0), "IOSpace cap alone (no tables) gives no access");

    err = io_map(&A, P1.io, IOVA_1, seL4_ReadWrite);
    note("I/O page tables added for the first page: ", A.ntables);
    check(err == 0 && A.ntables == (int)bi->numIOPTLevels,
          "Page_MapIO reports FailedLookup until numIOPTLevels tables are mapped, then succeeds");
    io_map_ok(&A, &P2, IOVA_1 + 0x1000);
    io_map_ok(&A, &SRC, IOVA_1 + 0x5000);
    check(A.ntables == 4, "second page in the same table needs no new table");

    /* A can show its buffer now: what did the read attempt of test_default_deny leave in it? */
    P2.va[0] = 0x5ec2e7ul;
    dev_write(&A, IOVA_1 + 0x1000, 8);
    note("device buffer after the blocked read: ", P2.va[0]);
    check(P2.va[0] != 0x5ec2e7ul && P0.va[1] == 0x5ec2e7ul, "the blocked read got no data");

    for (int i = 0; i < 512; i++) {
        P1.va[i] = 0xa5a50000ul + i;
    }
    dev_read(&A, IOVA_1, 4096);
    dev_write(&A, IOVA_1 + 0x1000, 4096);
    int same = 1;
    for (int i = 0; i < 512; i++) {
        same &= P2.va[i] == 0xa5a50000ul + i;
    }
    check(same, "DMA through the mapping: device reads page 1 and writes it to page 2 (4096 bytes)");
    check(no_events(), "no events for DMA inside the mapping");

    check(write_blocked(&A, IOVA_1 + 0x2000, &P0) , "DMA beside the mapping (next page, same table) blocked");
    check(write_blocked(&A, IOVA_1 + (1ul << 21), &P0), "DMA beside the mapping (no leaf table there) blocked");
    check(write_blocked(&A, P1.hpa, &P1), "DMA to the host address of a mapped frame blocked (no identity mapping)");
    check(write_blocked(&A, P0.hpa, &P0), "DMA to the host address of an unmapped frame blocked");
    check(write_blocked(&A, IOVA_1 + (1ul << 48), &P1), "DMA to the mapped address plus 2^48 blocked (no aliasing)");
}

static void test_readonly(void)
{
    int err = io_map(&A, P3.io, IOVA_1 + 0x3000, seL4_CanRead);

    check(err == 0 && write_blocked(&A, IOVA_1 + 0x3000, &P3), "read-only mapping: device write blocked");
    P3.va[0] = 0x70ad0001ul;
    dev_read(&A, IOVA_1 + 0x3000, 8);
    dev_write(&A, IOVA_1 + 0x1000, 8);
    check(P2.va[0] == 0x70ad0001ul && no_events(), "read-only mapping: device read works");
    /* now the IOMMU has the read-only translation cached */
    P3.va[0] = 0x70ad0002ul;
    dev_write(&A, IOVA_1 + 0x3000, 8);
    check(P3.va[0] == 0x70ad0002ul, "read-only mapping: device write still blocked after a read");
    int ok;
    drain_events(A.bdf, IOVA_1 + 0x3000, &ok);
}

static void test_unmap(void)
{
    /* the translation of IOVA_1 is in the IOMMU's cache: it was used above */
    check(write_arrives(&A, IOVA_1, &P1, &SRC, IOVA_1 + 0x5000), "before unmap: device writes page 1");
    check(seL4_X86_Page_Unmap(P1.io) == seL4_NoError && write_blocked(&A, IOVA_1, &P1),
          "after Page_Unmap: blocked at once (cached translation invalidated)");
    check(seL4_X86_Page_Unmap(P1.io) == seL4_NoError, "Page_Unmap of an unmapped frame is harmless");

    io_map_ok(&A, &P4, IOVA_1);
    u64 before = P1.va[0];
    check(write_arrives(&A, IOVA_1, &P4, &SRC, IOVA_1 + 0x5000) && P1.va[0] == before,
          "another frame mapped at the same address: device reaches the new frame, not the old");

    delete_cap(P4.io);
    check(write_blocked(&A, IOVA_1, &P4), "after deleting the mapped frame cap: blocked");

    /* same in the upper half of the address space (bit 47 set) */
    struct page h = new_page();
    int tables = A.ntables;
    io_map_ok(&A, &h, IOVA_HIGH);
    note("tables added for the high address: ", A.ntables - tables);
    check(write_arrives(&A, IOVA_HIGH, &h, &SRC, IOVA_1 + 0x5000), "address with bit 47 set: mapped and reached");
    check(seL4_X86_Page_Unmap(h.io) == seL4_NoError && write_blocked(&A, IOVA_HIGH, &h),
          "address with bit 47 set: blocked after Page_Unmap");
}

static void test_bad_calls(void)
{
    struct page p = new_page();
    seL4_CPtr pt = alloc_obj(seL4_X86_IOPageTableObject, 0);

    check(seL4_X86_Page_MapIO(P2.io, A.iospace, seL4_ReadWrite, IOVA_1 + 0x7000) == seL4_InvalidCapability,
          "MapIO of a frame cap that is already mapped refused");
    check(seL4_X86_Page_MapIO(SRC.view, A.iospace, seL4_ReadWrite, IOVA_1 + 0x7000) == seL4_InvalidCapability,
          "MapIO of a frame cap that is mapped in a VSpace refused");
    check(seL4_X86_Page_MapIO(p.io, A.iospace, seL4_ReadWrite, IOVA_1 + 0x1000) == seL4_DeleteFirst,
          "MapIO at an occupied address refused (DeleteFirst)");
    check(seL4_X86_Page_MapIO(p.io, A.iospace, seL4_NoRights, IOVA_1 + 0x7000) == seL4_InvalidArgument,
          "MapIO without read or write rights refused");
    check(seL4_X86_Page_MapIO(p.io, A.iospace, seL4_ReadWrite, IOVA_1 + 0x7000 + (1ul << 48)) == seL4_InvalidArgument &&
          seL4_X86_IOPageTable_Map(pt, A.iospace, 1ul << 48) == seL4_InvalidArgument,
          "I/O address beyond 48 bits refused (not truncated)");
    check(seL4_X86_Page_MapIO(p.io, p.view, seL4_ReadWrite, IOVA_1 + 0x7000) == seL4_InvalidCapability &&
          seL4_X86_IOPageTable_Map(pt, p.view, IOVA_1) == seL4_InvalidCapability,
          "a cap that is not an IOSpace refused as the IOSpace");
    check(seL4_X86_IOPageTable_Map(pt, A.iospace, IOVA_1) == seL4_DeleteFirst,
          "a fifth table level cannot be mapped (DeleteFirst)");
    check(seL4_X86_IOPageTable_Map(A.table[3], A.iospace, IOVA_1 + (1ul << 30)) == seL4_InvalidCapability,
          "IOPageTable_Map of a table that is already mapped refused");
    check(seL4_X86_IOSpace_GetEvent(A.iospace).error == seL4_IllegalOperation &&
          seL4_X86_IOPageTable_Map(seL4_CapIOSpace, A.iospace, 0) != seL4_NoError,
          "wrong invocations on IOSpace caps refused");
    check(write_arrives(&A, IOVA_1 + 0x1000, &P2, &SRC, IOVA_1 + 0x5000) && no_events(),
          "mappings intact after the refused calls");
    delete_cap(pt);
}

static void test_table_unmap(void)
{
    seL4_CPtr leaf = A.table[3];
    seL4_CPtr copy = copy_cap(leaf);

    check(seL4_X86_IOPageTable_Unmap(leaf) == seL4_RevokeFirst,
          "IOPageTable_Unmap refused while a copy of the cap exists (RevokeFirst)");
    check(write_arrives(&A, IOVA_1 + 0x1000, &P2, &SRC, IOVA_1 + 0x5000), "  ...and the table still translates");
    delete_cap(copy);

    check(seL4_X86_IOPageTable_Unmap(leaf) == seL4_NoError && write_blocked(&A, IOVA_1 + 0x1000, &P2),
          "after IOPageTable_Unmap of the leaf table: its pages are blocked");
    /* The table goes back to the same place. What it mapped must not come back with it. */
    check(seL4_X86_IOPageTable_Map(leaf, A.iospace, IOVA_1) == seL4_NoError &&
          write_blocked(&A, IOVA_1 + 0x1000, &P2) && write_blocked(&A, IOVA_1 + 0x5000, &SRC),
          "the unmapped table was cleared: mapped again, it maps nothing");
    /* the frame caps still think they are mapped; unmapping them finds nothing and is fine */
    check(seL4_X86_Page_Unmap(P2.io) == seL4_NoError && seL4_X86_Page_Unmap(SRC.io) == seL4_NoError &&
          seL4_X86_Page_Unmap(P3.io) == seL4_NoError,
          "Page_Unmap of frames whose table is gone is harmless");
    io_map_ok(&A, &P2, IOVA_1 + 0x1000);
    io_map_ok(&A, &SRC, IOVA_1 + 0x5000);
    check(write_arrives(&A, IOVA_1 + 0x1000, &P2, &SRC, IOVA_1 + 0x5000), "frames mapped again into the table: reached");
}

/*
 * A table P that was unmapped while it still pointed to a lower table T. T is deleted, its
 * memory becomes a frame we fill with page table entries of our choice, and P is mapped
 * again. If P kept its pointer the device now translates through our entries and writes
 * anywhere in physical memory.
 */
static void test_stale_table(void)
{
    struct page f = new_page();
    seL4_CPtr ut = alloc_obj(seL4_UntypedObject, 12);
    seL4_CPtr p = alloc_obj(seL4_X86_IOPageTableObject, 0);
    seL4_CPtr t = alloc_slot();

    if (seL4_Untyped_Retype(ut, seL4_X86_IOPageTableObject, 0, seL4_CapInitThreadCNode, 0, 0, t, 1)) {
        fatal("table from the 4K untyped", 0);
    }
    int e1 = seL4_X86_Page_MapIO(f.io, A.iospace, seL4_ReadWrite, IOVA_ATTACK);
    int e2 = seL4_X86_IOPageTable_Map(p, A.iospace, IOVA_ATTACK);
    int e3 = seL4_X86_IOPageTable_Map(t, A.iospace, IOVA_ATTACK);
    int e4 = seL4_X86_Page_MapIO(f.io, A.iospace, seL4_ReadWrite, IOVA_ATTACK);
    if (e1 != seL4_FailedLookup || e2 || e3 || e4) {
        note("setup errors: ", (u64)e1 << 24 | e2 << 16 | e3 << 8 | e4);
        check(0, "stale table: setup");
        return;
    }
    check(write_arrives(&A, IOVA_ATTACK, &f, &SRC, IOVA_1 + 0x5000), "stale table: setup, device reaches the frame");

    int e5 = seL4_X86_IOPageTable_Unmap(p);
    check(e5 == seL4_NoError && write_blocked(&A, IOVA_ATTACK, &f), "stale table: upper table unmapped, blocked");

    /* T goes away with everything made from its untyped; the same memory becomes a frame */
    if (seL4_CNode_Revoke(seL4_CapInitThreadCNode, ut, seL4_WordBits)) {
        fatal("revoke", 0);
    }
    seL4_CPtr fake = alloc_slot();
    if (seL4_Untyped_Retype(ut, seL4_X86_4K, 0, seL4_CapInitThreadCNode, 0, 0, fake, 1)) {
        fatal("frame from the 4K untyped", 0);
    }
    volatile u64 *forged = map_frame(fake);
    for (int i = 0; i < 512; i++) {
        /* present, readable, writable page: the victim P0 */
        forged[i] = P0.hpa | 1ul | (1ul << 61) | (1ul << 62);
    }
    int e6 = seL4_X86_IOPageTable_Map(p, A.iospace, IOVA_ATTACK);
    check(e6 == seL4_NoError && write_blocked(&A, IOVA_ATTACK, &P0),
          "stale table: mapped again, the device does not translate through the forged table");
}

static void test_teardown(void)
{
    /* the last IOSpace cap of A goes away; tables and frame caps stay */
    delete_cap(A.iospace);
    check(write_blocked(&A, IOVA_1 + 0x1000, &P2) && write_blocked(&A, P0.hpa, &P0),
          "after deleting the IOSpace cap: everything blocked");

    seL4_CPtr old_root = A.table[0];
    A.iospace = alloc_slot();
    if (mint_iospace(A.iospace, seL4_CapIOSpace, 2, A.bdf)) {
        fatal("mint", 2);
    }
    check(write_blocked(&A, IOVA_1 + 0x1000, &P2), "new IOSpace cap for the device: old tables are not picked up");
    check(seL4_X86_IOPageTable_Map(old_root, A.iospace, 0) == seL4_InvalidCapability &&
          seL4_X86_IOPageTable_Unmap(old_root) == seL4_NoError &&
          seL4_X86_IOPageTable_Map(old_root, A.iospace, 0) == seL4_NoError &&
          write_blocked(&A, IOVA_1 + 0x1000, &P2),
          "old root table: must be unmapped first, comes back empty");

    /* give A a working address space again on the old root, then delete the root */
    struct page q = new_page(), s = new_page();
    A.ntables = 1;
    io_map_ok(&A, &q, IOVA_1);
    io_map_ok(&A, &s, IOVA_1 + 0x1000);
    check(write_arrives(&A, IOVA_1, &q, &s, IOVA_1 + 0x1000), "address space rebuilt on the old root: works");
    delete_cap(old_root);
    check(write_blocked(&A, IOVA_1, &q), "after deleting the root table cap: blocked");
    check(seL4_X86_Page_MapIO(P1.io, A.iospace, seL4_ReadWrite, IOVA_1 + 0x9000) == seL4_FailedLookup,
          "  ...and the device has no root table again (FailedLookup)");
    delete_cap(A.iospace);
}

static void test_two_devices(void)
{
    struct page a1 = new_page(), a2 = new_page(), a3 = new_page(), b1 = new_page(), b2 = new_page();

    /* on purpose the same domain ID for both: a mistake userland can make */
    dev_iospace(&A, 5);
    dev_iospace(&B, 5);
    io_map_ok(&A, &a1, IOVA_SHARED);
    io_map_ok(&A, &a2, IOVA_SHARED + 0x1000);
    io_map_ok(&A, &a3, IOVA_SHARED + 0x8000);
    io_map_ok(&B, &b1, IOVA_SHARED);
    io_map_ok(&B, &b2, IOVA_SHARED + 0x1000);
    check(B.ntables == 4 && B.table[0] != A.table[0], "second device gets its own tables");

    a1.va[0] = 0xaaaa0001ul;
    b1.va[0] = 0xbbbb0001ul;
    /* A first: its translations of these addresses are cached when B uses the same ones */
    dev_read(&A, IOVA_SHARED, 8);
    dev_write(&A, IOVA_SHARED + 0x1000, 8);
    dev_read(&B, IOVA_SHARED, 8);
    dev_write(&B, IOVA_SHARED + 0x1000, 8);
    check(a2.va[0] == 0xaaaa0001ul && b2.va[0] == 0xbbbb0001ul && no_events(),
          "same I/O address, same domain ID: each device reaches only its own frames");
    check(write_blocked(&B, IOVA_SHARED + 0x8000, &a3), "B at an address mapped only for A: blocked, fault names B");
    check(write_blocked(&B, a1.hpa, &a1), "B at the host address of A's frame: blocked");
    check(write_arrives(&A, IOVA_SHARED + 0x8000, &a3, &a1, IOVA_SHARED), "A still reaches that frame");

    /* B's address space goes away; A must not notice */
    delete_cap(B.iospace);
    check(write_blocked(&B, IOVA_SHARED, &b1) && write_arrives(&A, IOVA_SHARED + 0x8000, &a3, &a1, IOVA_SHARED),
          "B's IOSpace deleted: B blocked, A unaffected");
}

/* An object from the first untyped that can hold it, or 0 */
static seL4_CPtr try_alloc_obj(seL4_Word type)
{
    seL4_CPtr slot = alloc_slot();
    for (seL4_Word i = 0; i < bi->untyped.end - bi->untyped.start; i++) {
        if (!bi->untypedList[i].isDevice &&
            seL4_Untyped_Retype(bi->untyped.start + i, type, 0, seL4_CapInitThreadCNode, 0, 0, slot, 1) == seL4_NoError) {
            return slot;
        }
    }
    return 0;
}

#define IOVA_2M     0x80000000ul        /* no level-2 table there yet */
#define IOVA_1G     0x4000000000ul      /* a free slot of A's level-3 table */
#define VIEW_2M     0x40000000ul
#define VIEW_1G     0x80000000ul

/* 2 MiB and 1 GiB frames: one entry one or two levels above the 4 KiB pages. A has its
 * address space of test_two_devices: pages at IOVA_SHARED, tables of all four levels. */
static void test_large_frames(void)
{
    struct page src = new_page(), small = new_page();
    seL4_CPtr big = alloc_obj(seL4_X86_LargePageObject, 0);
    seL4_CPtr big_view = copy_cap(big);
    seL4_CPtr pd = alloc_obj(seL4_X86_PageDirectoryObject, 0);
    seL4_CPtr pt2 = alloc_obj(seL4_X86_IOPageTableObject, 0);
    seL4_CPtr pt1 = alloc_obj(seL4_X86_IOPageTableObject, 0);

    if (seL4_X86_PageDirectory_Map(pd, seL4_CapInitThreadVSpace, VIEW_2M, seL4_X86_Default_VMAttributes) ||
        seL4_X86_Page_Map(big_view, seL4_CapInitThreadVSpace, VIEW_2M, seL4_ReadWrite, seL4_X86_Default_VMAttributes)) {
        fatal("view of the 2 MiB frame", 0);
    }
    /* the 4 KiB piece of the large frames the device is aimed at */
    struct page in2m = { .va = (volatile u64 *)(VIEW_2M + 0x123000), .hpa = seL4_X86_Page_GetAddress(big).paddr + 0x123000 };

    io_map_ok(&A, &src, IOVA_SHARED + 0x10000);
    check(seL4_X86_Page_MapIO(big, A.iospace, seL4_ReadWrite, IOVA_2M + 0x1000) == seL4_AlignmentError,
          "2 MiB frame at an unaligned I/O address refused (AlignmentError)");
    check(seL4_X86_Page_MapIO(big, A.iospace, seL4_ReadWrite, IOVA_SHARED) == seL4_DeleteFirst,
          "2 MiB frame where a table of 4 KiB pages is mapped refused (DeleteFirst)");
    check(seL4_X86_Page_MapIO(big, A.iospace, seL4_ReadWrite, IOVA_2M) == seL4_FailedLookup &&
          seL4_X86_IOPageTable_Map(pt2, A.iospace, IOVA_2M) == seL4_NoError &&
          seL4_X86_Page_MapIO(big, A.iospace, seL4_ReadWrite, IOVA_2M) == seL4_NoError,
          "2 MiB frame mapped with one table less than a 4 KiB page");
    check(write_arrives(&A, IOVA_2M + 0x123008, &in2m, &src, IOVA_SHARED + 0x10000) && no_events(),
          "2 MiB frame: DMA in the middle of it arrives at the same offset of the frame");
    check(write_blocked(&A, IOVA_2M + (1ul << 21), &P0), "2 MiB frame: DMA just past its end blocked");
    check(seL4_X86_Page_MapIO(small.io, A.iospace, seL4_ReadWrite, IOVA_2M + 0x5000) == seL4_DeleteFirst &&
          seL4_X86_IOPageTable_Map(pt1, A.iospace, IOVA_2M) == seL4_DeleteFirst,
          "no 4 KiB page and no table can be mapped inside a mapped 2 MiB frame (DeleteFirst)");
    check(seL4_X86_Page_Unmap(big) == seL4_NoError && write_blocked(&A, IOVA_2M + 0x123008, &in2m),
          "2 MiB frame: blocked after Page_Unmap");
    check(seL4_X86_IOPageTable_Map(pt1, A.iospace, IOVA_2M) == seL4_NoError &&
          seL4_X86_Page_MapIO(small.io, A.iospace, seL4_ReadWrite, IOVA_2M + 0x5000) == seL4_NoError &&
          write_arrives(&A, IOVA_2M + 0x5000, &small, &src, IOVA_SHARED + 0x10000) &&
          write_blocked(&A, IOVA_2M + 0x123008, &in2m),
          "4 KiB page mapped where the 2 MiB frame was: reached, the rest of the old range stays blocked");

    seL4_CPtr huge = try_alloc_obj(seL4_X64_HugePageObject);
    if (!huge) {
        check(0, "1 GiB frame: no 1 GiB of contiguous free memory (run with at least 4G of RAM)");
        return;
    }
    seL4_CPtr huge_view = copy_cap(huge);
    if (seL4_X86_Page_Map(huge_view, seL4_CapInitThreadVSpace, VIEW_1G, seL4_ReadWrite, seL4_X86_Default_VMAttributes)) {
        fatal("view of the 1 GiB frame", 0);
    }
    struct page in1g = { .va = (volatile u64 *)(VIEW_1G + 0x2abcd000), .hpa = seL4_X86_Page_GetAddress(huge).paddr + 0x2abcd000 };
    note("1 GiB frame host address: ", in1g.hpa - 0x2abcd000);
    check(seL4_X86_Page_MapIO(huge, A.iospace, seL4_ReadWrite, IOVA_1G + (1ul << 21)) == seL4_AlignmentError &&
          seL4_X86_Page_MapIO(huge, A.iospace, seL4_ReadWrite, 0) == seL4_DeleteFirst,
          "1 GiB frame: unaligned address and address with tables below refused");
    check(seL4_X86_Page_MapIO(huge, A.iospace, seL4_ReadWrite, IOVA_1G) == seL4_NoError &&
          write_arrives(&A, IOVA_1G + 0x2abcd010, &in1g, &src, IOVA_SHARED + 0x10000) && no_events(),
          "1 GiB frame mapped with two tables: DMA in the middle of it arrives at the same offset");
    check(seL4_X86_Page_Unmap(huge) == seL4_NoError && write_blocked(&A, IOVA_1G + 0x2abcd010, &in1g),
          "1 GiB frame: blocked after Page_Unmap");
}

/* ---------- interrupt remapping (kernel-patches/amdvi/0003) ----------
 *
 * The kernel enables the entry (device, vector) of the IOMMU's interrupt remapping tables
 * when an IRQ handler is issued for that device's MSI (or an IOAPIC pin) and removes it
 * when the handler is deleted; everything else is refused. A device here is "edu": an MSI
 * capability (one vector) and a register that raises an interrupt. The test rewrites the
 * MSI data and address of the device as a hostile driver would. That an interrupt did NOT
 * arrive is only seen if it would have been noticed: every vector the test does not
 * expect is held by an IRQ handler of a device that does not exist (the "catch-all"), so
 * any interrupt that leaks to any vector signals a notification. QEMU 11.1.2 does not log
 * refused interrupts in the event log (amdvi_mem_ir_write: "TODO: log the event"), so
 * unlike the DMA checks these cannot ask the log for proof that the device did send: each
 * refusal is followed by a check that the same device still reaches its own vector. */

#define NIRQ            108             /* IRQControl "vector" arguments 0-107 (irq_user_min..max) */
#define IRQ_VECTOR(i)   ((i) + 0x30)    /* the CPU vector of argument i: i + irq_user_min + 0x20 */
#define IRQ_A           1
#define IRQ_B           2
#define IRQ_X           3
#define IRQ_PIN0        100             /* IRQs 100-107: IOAPIC pins 16-23 */
#define DEV_NONE        0xfe00u         /* bus/dev/fun of the catch-all: no such device */
#define MSI_ADDR        0xfee00000u     /* APIC ID 0 (the boot CPU), physical */
#define MSI_DM_ARB      0x100u          /* MSI data delivery mode: arbitrated (lowest priority) */
#define MSI_DM_NMI      0x400u
#define MSI_DM_INIT     0x500u
#define MSI_DM_EXTINT   0x700u
#define EDU_IRQ_RAISE   0x60
#define EDU_IRQ_ACK     0x64

static seL4_CPtr handler[NIRQ];         /* IRQ handler caps, 0: none */
static seL4_CPtr ntA, ntB, ntAll, ntIO;  /* notifications; a badge says which IRQ signalled */
static seL4_CPtr ntfn_obj[4];
static u32 msi_cap[2];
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

/* Badges that arrived at ntfn within a while (the root task yields so that QEMU delivers),
 * 0 if none. Every IRQ that signalled is acknowledged. */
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

static u32 find_msi_cap(u32 bdf)
{
    if (!(pci_r32(bdf, 4) & (1u << 20))) {
        return 0;
    }
    for (u32 p = pci_r32(bdf, 0x34) & 0xfc, n = 0; p && n < 48; p = (pci_r32(bdf, p) >> 8) & 0xfc, n++) {
        if ((pci_r32(bdf, p) & 0xff) == 0x05) {
            return p;
        }
    }
    return 0;
}

/* Program the MSI capability of the device: address, data, enabled or not. */
static void msi_program(struct dev *d, u32 addr, u32 data, int enable)
{
    u32 cap = msi_cap[d == &B];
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

/* The device sends one MSI with this data (and address). */
static void msi_send(struct dev *d, u32 addr, u32 data)
{
    msi_program(d, addr, data, 1);
    *(volatile u32 *)(d->mmio + EDU_IRQ_RAISE) = 1;
    *(volatile u32 *)(d->mmio + EDU_IRQ_ACK) = 1;
}

/* An interrupt the device must not be able to deliver: nothing arrives at any notification. */
static int irq_refused(struct dev *d, u32 addr, u32 data)
{
    msi_send(d, addr, data);
    u64 a = signals(ntA), b = signals(ntB), all = signals(ntAll), io = signals(ntIO);
    ack_all();
    irq_refusals++;
    if (a | b | all | io) {
        note("INTERRUPT WENT THROUGH, MSI data ", data);
        note("  badges A/B/catch-all/IOAPIC: ", (a << 48) | (b << 32) | (all << 16) | io);
        return 0;
    }
    return 1;
}

/* An interrupt the device may deliver: it arrives at ntfn with this badge, and nowhere else. */
static int irq_arrives(struct dev *d, u32 addr, u32 data, seL4_CPtr ntfn, u64 badge)
{
    msi_send(d, addr, data);
    u64 got = signals(ntfn);
    u64 others = (ntfn == ntA ? 0 : signals(ntA)) | (ntfn == ntB ? 0 : signals(ntB)) |
                 (ntfn == ntAll ? 0 : signals(ntAll)) | (ntfn == ntIO ? 0 : signals(ntIO));
    ack_all();
    irq_deliveries++;
    if (got != badge || others) {
        note("interrupt did not arrive as expected, MSI data ", data);
        note("  badge got: ", got);
        note("  elsewhere: ", others);
        return 0;
    }
    return 1;
}

static void test_interrupts(void)
{
    for (int i = 0; i < 4; i++) {
        ntfn_obj[i] = alloc_obj(seL4_NotificationObject, 0);
    }
    ntA = ntfn_obj[0];
    ntB = ntfn_obj[1];
    ntAll = ntfn_obj[2];
    ntIO = ntfn_obj[3];
    msi_cap[0] = find_msi_cap(A.bdf);
    msi_cap[1] = find_msi_cap(B.bdf);
    check(msi_cap[0] && msi_cap[1], "both edu devices have an MSI capability");
    if (!msi_cap[0] || !msi_cap[1]) {
        return;
    }

    /* the catch-all: IRQs 0-99 to a device that does not exist */
    for (int i = 0; i < IRQ_PIN0; i++) {
        issue_msi_ok(i, DEV_NONE, ntAll, i + 1);
    }
    check(irq_refused(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A)) && irq_refused(&B, MSI_ADDR, IRQ_VECTOR(IRQ_B)),
          "no IRQ handler for the device: its MSI is refused (every vector 0x30-0x93 is watched)");
    check(irq_refused(&A, MSI_ADDR, IRQ_VECTOR(50)), "a device cannot send a vector whose handler belongs to another source");

    drop_handler(IRQ_A);
    issue_msi_ok(IRQ_A, A.bdf, ntA, 1);
    check(irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntA, 1), "GetMSI for A: A's MSI arrives at A's notification");
    check(irq_refused(&A, MSI_ADDR, IRQ_VECTOR(IRQ_B)) && irq_refused(&A, MSI_ADDR, IRQ_VECTOR(IRQ_X)) &&
          irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntA, 1),
          "A with MSI data rewritten to other vectors: refused; its own vector still arrives");
    check(irq_refused(&B, MSI_ADDR, IRQ_VECTOR(IRQ_A)), "B cannot send the vector issued to A");

    drop_handler(IRQ_B);
    issue_msi_ok(IRQ_B, B.bdf, ntB, 2);
    check(irq_arrives(&B, MSI_ADDR, IRQ_VECTOR(IRQ_B), ntB, 2) && irq_refused(&B, MSI_ADDR, IRQ_VECTOR(IRQ_A)) &&
          irq_refused(&A, MSI_ADDR, IRQ_VECTOR(IRQ_B)),
          "two devices with a vector each: each reaches only its own");

    check(irq_refused(&A, MSI_ADDR, MSI_DM_ARB | IRQ_VECTOR(IRQ_A)) && irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntA, 1),
          "A's own vector with delivery mode 'arbitrated' (table index 256 + vector): refused");
    /* the tables were handed out in the order catch-all, A, B and lie one after the other:
     * with 256-entry tables, A's index 256 + v would be entry v of B's table */
    check(irq_refused(&A, MSI_ADDR, MSI_DM_ARB | IRQ_VECTOR(IRQ_B)) && irq_arrives(&B, MSI_ADDR, IRQ_VECTOR(IRQ_B), ntB, 2),
          "A with 'arbitrated' and B's vector: refused (index 256 + v is inside A's own table, which is zero there)");
    check(irq_refused(&A, MSI_ADDR, MSI_DM_NMI | IRQ_VECTOR(IRQ_A)) && irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntA, 1),
          "A sends an NMI: refused (the kernel is still running)");
    check(irq_refused(&A, MSI_ADDR, MSI_DM_INIT | IRQ_VECTOR(IRQ_A)) && irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntA, 1),
          "A sends an INIT: refused (the CPU was not reset)");
    check(irq_refused(&A, MSI_ADDR, MSI_DM_EXTINT | IRQ_VECTOR(IRQ_A)) &&
          irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntA, 1), "A sends an ExtINT: refused");
    check(irq_arrives(&A, MSI_ADDR | (0x55u << 12), IRQ_VECTOR(IRQ_A), ntA, 1),
          "A's MSI aimed at APIC ID 0x55 (no such CPU): delivered where the kernel's entry says");

    /* A's handler goes away; its vector goes to the catch-all, then to B */
    drop_handler(IRQ_A);
    issue_msi_ok(IRQ_A, DEV_NONE, ntAll, IRQ_A + 1);
    check(irq_refused(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A)), "A's IRQ handler deleted: A cannot reach its former vector");
    drop_handler(IRQ_A);
    issue_msi_ok(IRQ_A, B.bdf, ntB, 1);
    check(irq_arrives(&B, MSI_ADDR, IRQ_VECTOR(IRQ_A), ntB, 1) && irq_arrives(&B, MSI_ADDR, IRQ_VECTOR(IRQ_B), ntB, 2) &&
          irq_refused(&A, MSI_ADDR, IRQ_VECTOR(IRQ_A)),
          "the vector issued again, to B: B reaches it (and its first one), A does not");

    check(seL4_IRQControl_GetMSI(seL4_CapIRQControl, seL4_CapInitThreadCNode, alloc_slot(), seL4_WordBits, 256, 0, 0, 0,
                                 IRQ_PIN0 + 4) == seL4_RangeError, "GetMSI with bus 256: RangeError, as before");
}

/* An IOAPIC pin: the IOAPIC is a device of its own (00:14.0 in QEMU's IVRS) with a table
 * filled by GetIOAPIC. edu raises its INTx line when its MSI is off. */
static void test_ioapic(void)
{
    int pin = -1;

    msi_program(&A, MSI_ADDR, 0, 0);
    msi_program(&B, MSI_ADDR, 0, 0);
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
    u64 others = signals(ntA) | signals(ntB) | signals(ntAll);
    *(volatile u32 *)(A.mmio + EDU_IRQ_ACK) = 1;   /* lower the line before the IOAPIC is unmasked */
    ack_all();
    for (int p = 0; p < 8; p++) {
        if (got == (1ul << p)) {
            pin = p;
        }
    }
    note("edu A INTx -> IOAPIC pin 16 + ", pin);
    check(pin >= 0 && !others, "IOAPIC pin interrupt (edu A INTx) arrives through the IOAPIC's remapping table");
    if (pin < 0) {
        return;
    }
    *(volatile u32 *)(A.mmio + EDU_IRQ_RAISE) = 1;
    got = signals(ntIO);
    *(volatile u32 *)(A.mmio + EDU_IRQ_ACK) = 1;
    ack_all();
    check(got == (1ul << pin), "and again after IRQHandler_Ack (level-triggered: the IOAPIC saw the EOI)");
    check(irq_refused(&B, MSI_ADDR, IRQ_VECTOR(IRQ_PIN0 + pin)), "B cannot send the vector of the IOAPIC pin");
    msi_program(&B, MSI_ADDR, 0, 0);
    for (int p = 0; p < 8; p++) {
        drop_handler(IRQ_PIN0 + p);
    }
}

/* The pool of tables: one per source, returned when the source has no handler left; a
 * returned table carries nothing of its previous source. */
static void test_irq_tables(void)
{
    int n = 0, err = 0;

    for (int i = 0; i < NIRQ; i++) {
        drop_handler(i);
    }
    /* sources 0xf0:00.0, 0xf0:01.0, ... (none exist), one IRQ each, until the pool is empty */
    while (n < 90 && !(err = issue_msi(n, 0xf000u + (n << 3), ntAll, n + 1))) {
        n++;
    }
    note("interrupt remapping tables in the pool: ", n);
    check(n > 0 && n < 90 && err == seL4_NotEnoughMemory, "pool of tables exhausted: GetMSI says NotEnoughMemory");
    check(issue_msi(n + 1, 0xf000u, ntAll, n + 2) == seL4_NoError,
          "a second IRQ for a source that has a table needs no new one");
    drop_handler(5);
    issue_msi_ok(99, A.bdf, ntA, 99);
    issue_msi_ok(5, 0xf000u, ntAll, 6);
    check(irq_arrives(&A, MSI_ADDR, IRQ_VECTOR(99), ntA, 99) && irq_refused(&A, MSI_ADDR, IRQ_VECTOR(5)),
          "a table returned to the pool and given to A: A reaches its vector, not the one the table's last owner had");
    for (int i = 0; i < NIRQ; i++) {
        drop_handler(i);
    }
    check(issue_msi(n + 2, 0xf000u + ((n + 2) << 3), ntAll, 1) == seL4_NoError, "all handlers deleted: tables free again");
    drop_handler(n + 2);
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
    out_s("\n[amdvi] uno-vmm AMD-Vi spike: root task up\n");

    pci_ports = alloc_slot();
    if (seL4_X86_IOPortControl_Issue(seL4_CapIOPortControl, 0xcf8, 0xcff, seL4_CapInitThreadCNode, pci_ports,
                                     seL4_WordBits)) {
        fatal("PCI config ports", 0);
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
    P3 = new_page();
    P4 = new_page();
    SRC = new_page();
    note("victim page P0 host address: ", P0.hpa);

    test_default_deny();
    test_master_cap();
    test_map();
    test_readonly();
    test_unmap();
    test_bad_calls();
    test_table_unmap();
    test_stale_table();
    test_teardown();
    test_two_devices();
    test_large_frames();

    check(no_events(), "no unexplained events at the end");
    note("DMA transfers attempted: ", dmas);
    note("event log entries read: ", events_seen);
    note("  of them with the faulting address recorded: ", events_with_address);

    test_interrupts();
    test_ioapic();
    test_irq_tables();
    int ev = 0;
    for (seL4_X86_IOSpace_GetEvent_t e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace);
         (e.status & SEL4_X86_IOMMU_EVENT_VALID) && ev < 1000; e = seL4_X86_IOSpace_GetEvent(seL4_CapIOSpace)) {
        ev++;
    }
    note("interrupts refused: ", irq_refusals);
    note("interrupts delivered: ", irq_deliveries);
    note("event log entries during the interrupt tests (QEMU logs none for refused interrupts): ", ev);

    out_s("AMDVI SPIKE RESULT: ");
    out_u(passes);
    out_s(" passed, ");
    out_u(failures);
    out_s(" failed\n");
    out_s(failures ? "AMDVI SPIKE FAIL\n" : "AMDVI SPIKE PASS\n");
    out_s("AMDVI SPIKE DONE\n");
    for (;;) {
        seL4_TCB_Suspend(seL4_CapInitThreadTCB);
    }
    return 0;
}
