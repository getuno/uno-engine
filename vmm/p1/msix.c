/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * P2: MSI-X of a passed-through PCI device (docs/P1_PASSTHROUGH_DESIGN.md §5).
 *
 * The device's MSI-X table is never in the guest's NPT. The guest's accesses to it trap here; the
 * guest's table (address, data, mask of each entry) lives in this file. The real table, which the
 * device reads, is written only by this file:
 *
 *   real entry i:  address 0xFEE00000 (boot CPU), data = host vector H_i, mask = the guest's mask of i
 *                  (Intel VT-d, -DP1_VTD_IR: address 0xFEE00018, the remappable format; MSI_REAL_ADDR)
 *
 * H_i is the vector of an IRQ handler issued to this VMM for this device and handle i (IRQControl
 * GetMSI; with kernel-patches/amdvi/0003 that also enables exactly the IOMMU interrupt remapping entry
 * (00:07.0, H_i)). On the stand the handlers are issued statically by the system description
 * (p1/meta.py); with the VM manager they are issued when the guest first unmasks the entry
 * (docs/P2_REPORT.md). Either way the device can only ever reach H_0..H_{n-1}: whatever else it
 * sends, the IOMMU drops.
 *
 *   device sends H_i -> IOMMU remaps (00:07.0, H_i) -> seL4 -> notification on channel P1_MSIX_CH + i
 *     -> here: the guest's entry i unmasked -> inject the guest's vector V_g (data bits 7:0) of entry i
 *              masked (entry, function mask, MSI-X off) -> keep it pending, inject on unmask
 *
 * Masking is done by the device itself: the real entry's mask follows the guest's, so a masked entry
 * makes the device set its pending bit (PBA) and send on unmask, as the guest expects of real hardware.
 * The guest changing V_g (with or without masking) changes nothing on the host: the next interrupt
 * of entry i is injected with the new V_g.
 */
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/apic.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/instruction.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <sddf/util/printf.h>
#include "msix.h"
#include "passthrough.h"

#define MSI_ADDR_BASE 0xFEE00000u
#define MSI_ADDR_WINDOW 0xFFF00000u
/* Address of the REAL entries. Intel VT-d with interrupt remapping (kernel-patches/vtx/0015,
 * KernelVTDIntRemap; build with -DP1_VTD_IR): the remappable format, handle 0 + subhandle valid, so
 * the entry index is the data (the host vector H_i), whose entry the kernel made for (bus:dev.fn, H_i)
 * when it issued the handler (docs/E2_VTD_IR_REPORT.md). AMD (default): the compatibility format,
 * which AMD-Vi remaps by the data. */
#if defined(P1_VTD_IR)
#define MSI_REAL_ADDR 0xFEE00018u
#else
#define MSI_REAL_ADDR MSI_ADDR_BASE
#endif
#define MSIX_ENTRY_SIZE 16
#define MSIX_CTRL_MASKBIT 0x1u
#define MC_ENABLE 0x8000u
#define MC_FMASK 0x4000u
#define MC_TABLE_SIZE 0x07FFu

struct entry {
    uint32_t addr_lo, addr_hi, data, ctrl; /* as the guest wrote them */
    bool pending;                          /* fired while masked for the guest: inject on unmask */
    bool seen_unmask, seen_fire, warned;
    uint32_t fired, injected, held, refused, changes;
};

static struct entry ent[P1_MSIX_MAX];
static int nent;            /* entries the guest sees */
static int nreal;           /* entries of the real table */
static int bar;             /* the MSI-X BAR index (table and PBA must share it) */
static uint8_t cap;         /* the capability's offset in configuration space */
static uint32_t table_off, pba_off;
static uint16_t guest_mc;   /* enable and function mask as the guest set them */
static volatile uint32_t *real;
static int logged;
/* Host vector of each entry (0: not issued yet) */
static uint8_t hv[P1_MSIX_MAX];

static uint8_t host_vector(int i)
{
    return hv[i];
}

static volatile uint32_t *real_entry(int i)
{
    return real + (table_off + MSIX_ENTRY_SIZE * i) / 4;
}

/* What the guest programmed is an interrupt this VMM can deliver: a fixed or lowest-priority MSI
 * to the local APIC window (one VCPU, so the destination ID does not choose anything), vector >= 16. */
static bool guest_entry_valid(const struct entry *e)
{
    uint32_t mode = (e->data >> 8) & 7;
    return (e->addr_lo & MSI_ADDR_WINDOW) == MSI_ADDR_BASE && e->addr_hi == 0 && (mode == 0 || mode == 1)
        && (e->data & 0xFF) >= 16;
}

static bool deliverable(int i)
{
    return (guest_mc & MC_ENABLE) && !(guest_mc & MC_FMASK) && !(ent[i].ctrl & MSIX_CTRL_MASKBIT)
        && guest_entry_valid(&ent[i]);
}

static void inject(int i)
{
    uint8_t v = ent[i].data & 0xFF;
    if (lapic_inject_vector(v)) {
        ent[i].injected++;
    } else {
        ent[i].refused++;
    }
    if (!ent[i].seen_fire) {
        ent[i].seen_fire = true;
        printf("P1MSI|entry %d: first interrupt from the device on host vector 0x%02x, injected as guest vector 0x%02x\n",
               i, host_vector(i), v);
    }
}

/* The real entry's mask follows the guest's (an entry the guest programmed with something this VMM
 * cannot deliver stays masked on the device); a pending interrupt goes in once deliverable. */
static void sync_entry(int i)
{
    struct entry *e = &ent[i];
    bool masked = (e->ctrl & MSIX_CTRL_MASKBIT) || !guest_entry_valid(e);
    if (!(e->ctrl & MSIX_CTRL_MASKBIT) && !guest_entry_valid(e) && !e->warned) {
        e->warned = true;
        printf("P1MSI|entry %d unmasked with address 0x%x:%08x data 0x%x: not deliverable, kept masked on the device\n", i,
               e->addr_hi, e->addr_lo, e->data);
    }
    volatile uint32_t *r = real_entry(i);
#if defined(P1_CELL)
    if (!masked && !hv[i]) {
        /* first unmask: the manager issues a host vector for this entry of this VM's device */
        hv[i] = p1_msix_issue(i);
        if (!hv[i]) {
            printf("P1MSI|entry %d: the manager issued no host vector, kept masked on the device\n", i);
            masked = true;
        } else {
            r[2] = hv[i];
        }
    }
#endif
    r[3] = (r[3] & ~MSIX_CTRL_MASKBIT) | (masked ? MSIX_CTRL_MASKBIT : 0);
    if (!masked && !e->seen_unmask) {
        e->seen_unmask = true;
        printf("P1MSI|entry %d unmasked by the guest: guest vector 0x%02x, the device sends host vector 0x%02x\n", i,
               e->data & 0xFF, host_vector(i));
    }
    if (e->pending && deliverable(i)) {
        e->pending = false;
        inject(i);
    }
}

bool p1_msix_notified(microkit_channel ch)
{
    if (ch < P1_MSIX_CH || ch >= P1_MSIX_CH + P1_MSIX_MAX) {
        return false;
    }
    int i = ch - P1_MSIX_CH;
    microkit_irq_ack(ch);
    if (i >= nent) {
        /* an entry the guest does not have: cannot be programmed by anyone but this file */
        printf("P1MSI|interrupt on host vector 0x%02x of entry %d, which the guest does not have\n", host_vector(i), i);
        return true;
    }
    ent[i].fired++;
    if (deliverable(i)) {
        inject(i);
    } else {
        ent[i].pending = true;
        ent[i].held++;
    }
    return true;
}

static uint32_t table_read(uint32_t off)
{
    if (off >= table_off && off < table_off + MSIX_ENTRY_SIZE * nent) {
        struct entry *e = &ent[(off - table_off) / MSIX_ENTRY_SIZE];
        switch ((off - table_off) % MSIX_ENTRY_SIZE / 4) {
        case 0:
            return e->addr_lo;
        case 1:
            return e->addr_hi;
        case 2:
            return e->data;
        default:
            return e->ctrl;
        }
    }
    if (off == pba_off) {
        /* the device's pending bits (set while an entry is masked) and the ones held here */
        uint32_t bits = real[pba_off / 4] & ((1u << nent) - 1);
        for (int i = 0; i < nent; i++) {
            bits |= ent[i].pending ? 1u << i : 0;
        }
        return bits;
    }
    return 0;
}

static void table_write(uint32_t off, uint32_t v)
{
    if (off < table_off || off >= table_off + MSIX_ENTRY_SIZE * nent) {
        return; /* PBA and the rest of the page are read-only */
    }
    int i = (off - table_off) / MSIX_ENTRY_SIZE;
    struct entry *e = &ent[i];
    switch ((off - table_off) % MSIX_ENTRY_SIZE / 4) {
    case 0:
        e->addr_lo = v;
        break;
    case 1:
        e->addr_hi = v;
        break;
    case 2:
        if ((v & 0xFF) != (e->data & 0xFF) && e->seen_unmask) {
            e->changes++;
            if (logged++ < 32) {
                printf("P1MSI|entry %d: guest vector 0x%02x -> 0x%02x (%s), host vector stays 0x%02x\n", i, e->data & 0xFF,
                       v & 0xFF, (e->ctrl & MSIX_CTRL_MASKBIT) ? "entry masked" : "entry live", host_vector(i));
            }
        }
        e->data = v;
        break;
    default:
        e->ctrl = v & MSIX_CTRL_MASKBIT;
        break;
    }
    sync_entry(i);
}

static bool msix_mmio(size_t vcpu_id, size_t offset, size_t qualification, decoded_instruction_ret_t decoded_ins,
                      seL4_VCPUContext *vctx, void *cookie)
{
    int width = mem_access_width_to_bytes(decoded_ins);
    bool is_read = ept_fault_is_read(qualification);
    uint64_t data = 0;
    if (!is_read && !mem_write_get_data(decoded_ins, qualification, vctx, &data)) {
        return false;
    }
    if ((width == 4 || width == 8) && offset % width == 0) {
        for (int k = 0; k < width / 4; k++) {
            if (is_read) {
                data |= (uint64_t)table_read(offset + 4 * k) << (32 * k);
            } else {
                table_write(offset + 4 * k, data >> (32 * k));
            }
        }
    } else if (logged++ < 32) {
        /* the PCI spec allows aligned dword and qword accesses only */
        printf("P1MSI|guest %s of %d bytes at MSI-X offset 0x%lx ignored\n", is_read ? "read" : "write", width, offset);
    }
    if (is_read && !mem_read_set_data(decoded_ins, qualification, vctx, offset, data)) {
        return false;
    }
    return true;
}

int p1_msix_bar(void)
{
    return nent ? bar : -1;
}

uint16_t p1_msix_guest_ctl(void)
{
    return guest_mc | (nent - 1);
}

void p1_msix_write_ctl(uint16_t val)
{
    uint16_t old = guest_mc;
    guest_mc = val & (MC_ENABLE | MC_FMASK);
    /* the device follows the guest's enable and function mask; its table was programmed at init */
    uint32_t r = p1_host_cfg_read32(cap);
    p1_host_cfg_write32(cap, (r & ~((uint32_t)(MC_ENABLE | MC_FMASK) << 16)) | ((uint32_t)guest_mc << 16));
    if ((old ^ guest_mc) & MC_ENABLE) {
        printf("P1MSI|guest %s MSI-X\n", (guest_mc & MC_ENABLE) ? "enabled" : "disabled");
    }
    for (int i = 0; i < nent; i++) {
        if (ent[i].pending && deliverable(i)) {
            ent[i].pending = false;
            inject(i);
        }
    }
}

#if defined(P1_TEST_HOOKS)
/* Stand only: make the device send a vector it was not given, to show that the IOMMU drops it.
 * Port P1_TEST_PORT, one byte: 'f' entry 1 sends the vector of the HPET's IOAPIC pin (issued, but to
 * another source), 'u' a vector issued to nobody, 'r' back to its own host vector, 'c' counters. */
#define P1_TEST_PORT 0x5e1
#define P1_TEST_ENTRY 0 /* the config-change vector: a dropped config interrupt loses nothing for good */
#define P1_FOREIGN_IRQ 107  /* the HPET timer: IOAPIC pin 2 (sDDF board.py) */
#define P1_UNISSUED_IRQ 90  /* no IRQ handler anywhere in the system */

static void print_counters(void)
{
    for (int i = 0; i < nent; i++) {
        struct entry *e = &ent[i];
        printf("P1MSI|entry %d: host 0x%02x guest 0x%02x %s fired %u injected %u held %u refused %u vector changes %u%s\n", i,
               host_vector(i), e->data & 0xFF, (e->ctrl & MSIX_CTRL_MASKBIT) ? "masked" : "live", e->fired, e->injected,
               e->held, e->refused, e->changes, e->pending ? " pending" : "");
    }
}

static bool test_port(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx, void *cookie)
{
    if (!pio_fault_is_write(qualification)) {
        pio_emulate_read(qualification, vctx, 0);
        return true;
    }
    uint32_t v = 0;
    pio_get_write_data(qualification, vctx, &v);
    volatile uint32_t *r = real_entry(P1_TEST_ENTRY);
    switch (v & 0xFF) {
    case 'f':
        r[2] = P1_CPU_VECTOR(P1_FOREIGN_IRQ);
        printf("P1MSI|test: real entry %d now sends vector 0x%02x (issued to the HPET's IOAPIC pin, not to this device)\n",
               P1_TEST_ENTRY, P1_CPU_VECTOR(P1_FOREIGN_IRQ));
        break;
    case 'u':
        r[2] = P1_CPU_VECTOR(P1_UNISSUED_IRQ);
        printf("P1MSI|test: real entry %d now sends vector 0x%02x (issued to nobody)\n", P1_TEST_ENTRY,
               P1_CPU_VECTOR(P1_UNISSUED_IRQ));
        break;
    case 'r':
        r[2] = host_vector(P1_TEST_ENTRY);
        printf("P1MSI|test: real entry %d sends its own host vector 0x%02x again\n", P1_TEST_ENTRY,
               host_vector(P1_TEST_ENTRY));
        break;
    default:
        print_counters();
        break;
    }
    return true;
}
#endif

bool p1_msix_init(uint8_t c, uint16_t ctl, uint32_t table, uint32_t pba, uint64_t bar_paddr)
{
    cap = c;
    nreal = (ctl & MC_TABLE_SIZE) + 1;
    bar = table & 7;
    table_off = table & ~7u;
    pba_off = pba & ~7u;
    int n = nreal < P1_MSIX_MAX ? nreal : P1_MSIX_MAX;
    if ((pba & 7) != (uint32_t)bar || bar_paddr != P1_MSIX_PADDR || table_off + MSIX_ENTRY_SIZE * nreal > P1_MSIX_BAR_SIZE
        || pba_off + 8 > P1_MSIX_BAR_SIZE) {
        printf("P1MSI|MSI-X not given to the guest: table BAR%d+0x%x, PBA BAR%d+0x%x, BAR at 0x%lx (expected one page at "
               "0x%lx)\n", bar, table_off, pba & 7, pba_off, (unsigned long)bar_paddr, (unsigned long)P1_MSIX_PADDR);
        return false;
    }
    real = (volatile uint32_t *)P1_MSIX_VADDR;
    /* The device's MSI-X stays off until the guest enables it. Every real entry: masked, the boot CPU,
     * its host vector; entries the guest does not see never get unmasked. The device decodes its BAR
     * for these writes (memory decoding is the guest's to switch afterwards; the table keeps its contents). */
    uint32_t cmd = p1_host_cfg_read32(0x04);
    p1_host_cfg_write32(0x04, (cmd & 0xFFFF) | 0x2);
    p1_host_cfg_write32(cap, p1_host_cfg_read32(cap) & ~((uint32_t)(MC_ENABLE | MC_FMASK) << 16));
#if !defined(P1_CELL)
    for (int i = 0; i < n; i++) {
        hv[i] = P1_CPU_VECTOR(P1_MSIX_IRQ + i); /* issued statically (p1/meta.py) */
    }
#endif
    for (int i = 0; i < nreal; i++) {
        volatile uint32_t *r = real_entry(i);
        r[3] = r[3] | MSIX_CTRL_MASKBIT;
        r[0] = MSI_REAL_ADDR;
        r[1] = 0;
        r[2] = i < n ? host_vector(i) : 0;
    }
    bool ok = true;
    for (int i = 0; i < n; i++) {
        ent[i] = (struct entry) { .ctrl = MSIX_CTRL_MASKBIT };
        if (real_entry(i)[2] != host_vector(i) || !(real_entry(i)[3] & MSIX_CTRL_MASKBIT)) {
            printf("P1MSI|real entry %d reads back data 0x%x control 0x%x: MSI-X not given\n", i, real_entry(i)[2],
                   real_entry(i)[3]);
            ok = false;
        }
    }
    p1_host_cfg_write32(0x04, cmd & 0xFFFF);
    if (!ok) {
        return false;
    }
    if (!fault_register_ept_exception_handler(P1_MSIX_GPA, P1_MSIX_BAR_SIZE, msix_mmio, NULL)) {
        return false;
    }
#if defined(P1_TEST_HOOKS)
    if (!fault_register_pio_exception_handler(P1_TEST_PORT, 1, test_port, NULL)) {
        return false;
    }
#endif
    nent = n;
#if defined(P1_CELL)
    printf("P1MSI|device MSI-X: %d entries (guest sees %d), table BAR%d+0x%x, PBA BAR%d+0x%x; host vectors issued by the "
           "manager on first unmask; guest BAR%d at GPA 0x%lx, trapped\n", nreal, nent, bar, table_off, bar, pba_off, bar,
           (unsigned long)P1_MSIX_GPA);
#else
    printf("P1MSI|device MSI-X: %d entries (guest sees %d), table BAR%d+0x%x, PBA BAR%d+0x%x; host vectors 0x%02x-0x%02x "
           "(IRQ handlers issued for this device); guest BAR%d at GPA 0x%lx, trapped\n", nreal, nent, bar, table_off, bar,
           pba_off, host_vector(0), host_vector(nent - 1), bar, (unsigned long)P1_MSIX_GPA);
#endif
    return true;
}
