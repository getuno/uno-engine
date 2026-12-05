/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * P1: a real PCI device passed through to the guest (docs/P1_PASSTHROUGH_DESIGN.md).
 *
 * The VMM is the only one that touches the device's real configuration space, through the host's
 * configuration mechanism #1 (I/O ports 0xCF8/0xCFC, an I/O port capability of this PD). The guest
 * never reaches those ports: its own 0xCF8/0xCFC accesses trap into libvmm's virtual PCI bus.
 *
 * What the static system description does (p1/meta.py), so that this file does not have to:
 *  - the device's memory BAR is mapped into the guest's NPT at P1_PT_BAR_GPA as uncached device memory:
 *    the guest drives the device's registers without VM exits;
 *  - an IOMMU address space (AMD-Vi domain) for the device's BDF maps the guest's RAM at I/O address =
 *    guest physical address, and nothing else: the guest programs DMA with guest physical addresses,
 *    the IOMMU turns them into the frames of this guest; any other address is refused by the IOMMU;
 *  - the device's INTx: IOAPIC pins of the q35 PCI interrupt lines (GSI 16-23) are given to this PD as
 *    level-triggered IRQ handlers (interrupt remapping: the IOAPIC's own table, kernel-patches/amdvi/0003).
 *
 * This file: the guest-visible configuration space (a shadow of the real one, filtered) and INTx.
 * MSI-X (P2): the capability stays in the guest's list, the MSI-X BAR is trapped, p1/msix.c.
 */
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <sddf/util/printf.h>
#include "passthrough.h"
#include "msix.h"

#define PCI_CFG_ADDR_PORT 0xCF8
#define PCI_CFG_DATA_PORT 0xCFC

#define PCI_VENDOR_ID 0x00
#define PCI_COMMAND 0x04
#define PCI_CLASS_REV 0x08
#define PCI_HEADER 0x0C
#define PCI_BAR0 0x10
#define PCI_CAP_PTR 0x34
#define PCI_INTERRUPT 0x3C

#define PCI_COMMAND_IO 0x1
#define PCI_COMMAND_MEMORY 0x2

static uint32_t cfg_addr(uint8_t off)
{
    return 0x80000000u | ((uint32_t)P1_PT_BUS << 16) | ((uint32_t)P1_PT_DEV << 11) | ((uint32_t)P1_PT_FN << 8)
         | (off & 0xFCu);
}

#if !defined(P1_CELL)
uint32_t p1_host_cfg_read32(uint8_t off)
{
    microkit_x86_ioport_write_32(P1_PCI_CFG_IOPORT_ID, PCI_CFG_ADDR_PORT, cfg_addr(off));
    return microkit_x86_ioport_read_32(P1_PCI_CFG_IOPORT_ID, PCI_CFG_DATA_PORT);
}

void p1_host_cfg_write32(uint8_t off, uint32_t val)
{
    microkit_x86_ioport_write_32(P1_PCI_CFG_IOPORT_ID, PCI_CFG_ADDR_PORT, cfg_addr(off));
    microkit_x86_ioport_write_32(P1_PCI_CFG_IOPORT_ID, PCI_CFG_DATA_PORT, val);
}
#endif

/* What the guest is given of the device (filled by the probe, used by the shadow in the next stage) */
static struct p1_bar bars[6];

/* Size a BAR the standard way (all ones, read back, restore) with decoding switched off. */
static void probe_bars(void)
{
    uint32_t cmd = p1_host_cfg_read32(PCI_COMMAND);
    p1_host_cfg_write32(PCI_COMMAND, cmd & ~(uint32_t)(PCI_COMMAND_IO | PCI_COMMAND_MEMORY));
    for (int i = 0; i < 6; i++) {
        uint8_t off = PCI_BAR0 + 4 * i;
        uint32_t lo = p1_host_cfg_read32(off);
        p1_host_cfg_write32(off, 0xFFFFFFFFu);
        uint32_t mask = p1_host_cfg_read32(off);
        p1_host_cfg_write32(off, lo);
        if (mask == 0) {
            continue;
        }
        struct p1_bar *b = &bars[i];
        if (lo & 1) {
            b->io = true;
            b->addr = lo & ~3u;
            b->size = (~(mask & ~3u) + 1) & 0xFFFF;
            continue;
        }
        b->addr = lo & ~0xFu;
        uint64_t m = mask & ~0xFu;
        if (((lo >> 1) & 3) == 2) {
            /* 64-bit memory BAR: the next register holds the upper half */
            b->is64 = true;
            uint32_t hi = p1_host_cfg_read32(off + 4);
            p1_host_cfg_write32(off + 4, 0xFFFFFFFFu);
            uint32_t mhi = p1_host_cfg_read32(off + 4);
            p1_host_cfg_write32(off + 4, hi);
            b->addr |= (uint64_t)hi << 32;
            m |= (uint64_t)mhi << 32;
        } else {
            m |= 0xFFFFFFFF00000000ull;
        }
        b->size = ~m + 1;
        if (b->is64) {
            i++;
        }
    }
    p1_host_cfg_write32(PCI_COMMAND, cmd);
}

static bool probe(void)
{
    uint32_t id = p1_host_cfg_read32(PCI_VENDOR_ID);
    if ((id & 0xFFFF) == 0xFFFF) {
        LOG_VMM_ERR("P1PT: no device at host %02x:%02x.%x\n", P1_PT_BUS, P1_PT_DEV, P1_PT_FN);
        return false;
    }
    uint32_t cls = p1_host_cfg_read32(PCI_CLASS_REV);
    uint32_t irq = p1_host_cfg_read32(PCI_INTERRUPT);
    printf("P1PT|device %02x:%02x.%x vendor 0x%04x device 0x%04x class 0x%06x header 0x%02x\n", P1_PT_BUS,
           P1_PT_DEV, P1_PT_FN, id & 0xFFFF, id >> 16, cls >> 8, (p1_host_cfg_read32(PCI_HEADER) >> 16) & 0xFF);
#if defined(P1_CELL)
    p1_cell_bars(bars);
#else
    probe_bars();
#endif
    for (int i = 0; i < 6; i++) {
        if (bars[i].size) {
            printf("P1PT|BAR%d %s addr 0x%lx size 0x%lx\n", i, bars[i].io ? "io " : bars[i].is64 ? "m64" : "m32",
                   (unsigned long)bars[i].addr, (unsigned long)bars[i].size);
        }
    }
    printf("P1PT|interrupt line %u pin %u\n", irq & 0xFF, (irq >> 8) & 0xFF);
    uint8_t cap = p1_host_cfg_read32(PCI_CAP_PTR) & 0xFC;
    for (int n = 0; cap && n < 48; n++) {
        uint32_t h = p1_host_cfg_read32(cap);
        printf("P1PT|cap 0x%02x id 0x%02x\n", cap, h & 0xFF);
        cap = (h >> 8) & 0xFC;
    }
    return true;
}

/* ---- what the guest sees ---- */

#define P1_GUEST_SLOT 5          /* guest 00:05.0; its INTA is GSI 11 in libvmm's DSDT (_PRT) */
#define P1_GUEST_GSI 11
#define P1_PT_BAR 4              /* the device's memory BAR (64-bit) */
#ifndef P1_PT_BAR_GPA
#define P1_PT_BAR_GPA 0x40070000ull /* inside the virtual PCI window 0x40000000-0x4007ffff (DSDT) */
#endif
#define P1_HOST_PIN_FIRST 16     /* q35 PCI INTx lines: IOAPIC pins 16-23 ... */
#define P1_HOST_PIN_CH 40        /* ... are channels 40-47 of this PD (p1/meta.py) */
#define P1_HOST_PINS 8

#define PCI_STATUS_CAP_LIST 0x10
#define PCI_COMMAND_MASTER 0x4
#define PCI_COMMAND_INTX_DISABLE 0x400
#define PCI_ROM 0x30
#define CMD_PASSED (PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER | PCI_COMMAND_INTX_DISABLE)

static uint32_t shadow[64];
static uint32_t bar_flags;          /* low 4 bits of the real BAR: memory, 64-bit, prefetchable */
static uint8_t msix_cap;            /* the MSI-X capability, if the guest is given MSI-X; else 0 */
static uint32_t msix_bar_flags;
static uint32_t host_pins_pending;  /* host INTx lines raised and not yet acknowledged */
static uint32_t host_pins_seen;
static int bad_writes;

static uint8_t sh8(uint16_t off)
{
    return (shadow[off / 4] >> (8 * (off % 4))) & 0xFF;
}

static void sh_put(uint16_t off, int width, uint32_t val)
{
    for (int i = 0; i < width; i++) {
        uint16_t o = off + i;
        uint32_t m = 0xFFu << (8 * (o % 4));
        shadow[o / 4] = (shadow[o / 4] & ~m) | (((val >> (8 * i)) & 0xFF) << (8 * (o % 4)));
    }
}

#define PCI_CAP_MSIX 0x11

/* MSI-X capability at `cap` of the shadow: hand the device's table to p1/msix.c and show the guest its
 * MSI-X BAR at P1_MSIX_GPA. False: MSI-X is hidden (the guest uses INTx). */
static bool msix_shadow(uint8_t cap)
{
    uint32_t table = shadow[cap / 4 + 1], pba = shadow[cap / 4 + 2];
    int b = table & 7;
    if (b == P1_PT_BAR || bars[b].io || bars[b].is64 || !bars[b].size
        || !p1_msix_init(cap, shadow[cap / 4] >> 16, table, pba, bars[b].addr)) {
        return false;
    }
    msix_cap = cap;
    msix_bar_flags = p1_host_cfg_read32(PCI_BAR0 + 4 * b) & 0xF;
    shadow[PCI_BAR0 / 4 + b] = (uint32_t)P1_MSIX_GPA | msix_bar_flags;
    shadow[cap / 4] = (shadow[cap / 4] & 0xFFFFu) | ((uint32_t)p1_msix_guest_ctl() << 16);
    return true;
}

/* The guest's view: the real header and capabilities, then everything the guest must not control
 * replaced. Only virtio's vendor-specific capabilities (id 0x09) stay in the list: they say where
 * in the BAR the device's registers are, offsets that do not change with the BAR's address. */
static void build_shadow(void)
{
    for (int i = 0; i < 64; i++) {
        shadow[i] = p1_host_cfg_read32(4 * i);
    }
    shadow[PCI_COMMAND / 4] = (uint32_t)PCI_STATUS_CAP_LIST << 16;  /* Command 0 until the guest sets it */
    for (int i = 0; i < 6; i++) {
        shadow[PCI_BAR0 / 4 + i] = 0;
    }
    bar_flags = p1_host_cfg_read32(PCI_BAR0 + 4 * P1_PT_BAR) & 0xF;
    shadow[PCI_BAR0 / 4 + P1_PT_BAR] = (uint32_t)P1_PT_BAR_GPA | bar_flags;
    shadow[PCI_BAR0 / 4 + P1_PT_BAR + 1] = (uint32_t)(P1_PT_BAR_GPA >> 32);
    shadow[0x28 / 4] = 0;           /* CardBus CIS */
    shadow[PCI_ROM / 4] = 0;        /* no expansion ROM */
    shadow[PCI_INTERRUPT / 4] = (shadow[PCI_INTERRUPT / 4] & 0xFFFF0000u) | (1u << 8) | P1_GUEST_GSI;
    /* capability list: keep vendor-specific ones and MSI-X (if p1/msix.c takes the device's table) */
    uint8_t keep[48];
    int n = 0;
    uint8_t cap = sh8(PCI_CAP_PTR) & 0xFC;
    for (int i = 0; cap && i < 48; i++) {
        if (sh8(cap) == 0x09) {
            keep[n++] = cap;
        } else if (sh8(cap) == PCI_CAP_MSIX && msix_shadow(cap)) {
            keep[n++] = cap;
        } else {
            printf("P1PT|capability id 0x%02x at 0x%02x hidden from the guest\n", sh8(cap), cap);
        }
        cap = sh8(cap + 1) & 0xFC;
    }
    sh_put(PCI_CAP_PTR, 1, n ? keep[0] : 0);
    for (int i = 0; i < n; i++) {
        sh_put(keep[i] + 1, 1, i + 1 < n ? keep[i + 1] : 0);
    }
    if (!n) {
        shadow[PCI_COMMAND / 4] &= ~((uint32_t)PCI_STATUS_CAP_LIST << 16);
    }
}

static void write_bar(int idx, uint32_t v)
{
    uint32_t *r = &shadow[PCI_BAR0 / 4 + idx];
    if (msix_cap && idx == p1_msix_bar()) {
        /* the MSI-X BAR: a page the VMM traps at a fixed guest address (32-bit memory BAR on the stand) */
        if (v == 0xFFFFFFFFu) {
            *r = ((uint32_t)~(P1_MSIX_BAR_SIZE - 1) & 0xFFFFFFF0u) | msix_bar_flags;
            return;
        }
        if ((v & ~0xFu) != (uint32_t)P1_MSIX_GPA) {
            printf("P1PT|guest moved BAR%d to 0x%x: not supported, it stays at 0x%lx\n", idx, v & ~0xFu,
                   (unsigned long)P1_MSIX_GPA);
        }
        *r = (uint32_t)P1_MSIX_GPA | msix_bar_flags;
    } else if (idx == P1_PT_BAR) {
        if (v == 0xFFFFFFFFu) {
            *r = ((uint32_t)~(bars[P1_PT_BAR].size - 1) & 0xFFFFFFF0u) | bar_flags; /* sizing */
            return;
        }
        if ((v & ~0xFu) != (uint32_t)P1_PT_BAR_GPA) {
            printf("P1PT|guest moved BAR%d to 0x%x: not supported, it stays at 0x%lx\n", idx, v & ~0xFu,
                   (unsigned long)P1_PT_BAR_GPA);
        }
        *r = (uint32_t)P1_PT_BAR_GPA | bar_flags;
    } else if (idx == P1_PT_BAR + 1 && bars[P1_PT_BAR].is64) {
        if (v == 0xFFFFFFFFu) {
            *r = (uint32_t)(~(bars[P1_PT_BAR].size - 1) >> 32);
            return;
        }
        if (v != (uint32_t)(P1_PT_BAR_GPA >> 32)) {
            printf("P1PT|guest moved BAR%d (upper half) to 0x%x: not supported\n", idx, v);
        }
        *r = (uint32_t)(P1_PT_BAR_GPA >> 32);
    }
    /* other BARs do not exist for the guest: they read as 0 whatever is written */
}

static bool cfg_access(bool is_read, uint16_t off, int width, uint64_t *data, void *cookie)
{
    if (off >= 256 || width < 1 || width > 4 || (off % 4) + width > 4) {
        return false;
    }
    if (is_read) {
        *data = shadow[off / 4];
#if defined(P1_CFG_TRACE)
        printf("P1PT|cfg read 0x%02x/%d = 0x%08x\n", off, width, shadow[off / 4]);
#endif
        return true;
    }
    uint32_t v = (uint32_t)*data;
#if defined(P1_CFG_TRACE)
    printf("P1PT|cfg write 0x%02x/%d 0x%x\n", off, width, v);
#endif
    if (off >= PCI_BAR0 && off < PCI_BAR0 + 24) {
        if (width == 4) {
            write_bar((off - PCI_BAR0) / 4, v);
        }
    } else if (off == PCI_COMMAND) {
        /* memory decoding, bus mastering (the device's DMA, confined by the IOMMU) and INTx masking
         * reach the device; nothing else of Command, and no Status bit */
        uint16_t cmd = v & CMD_PASSED;
        uint32_t host = p1_host_cfg_read32(PCI_COMMAND) & 0xFFFF;
        p1_host_cfg_write32(PCI_COMMAND, (host & ~(uint32_t)CMD_PASSED) | cmd);
        shadow[PCI_COMMAND / 4] = (shadow[PCI_COMMAND / 4] & 0xFFFF0000u) | cmd;
    } else if (msix_cap && off >= msix_cap && off < msix_cap + 4) {
        /* MSI-X Message Control (bytes 2-3 of the capability): enable and function mask */
        uint16_t mc = shadow[msix_cap / 4] >> 16;
        if (off == msix_cap && width == 4) {
            mc = v >> 16;
        } else if (off == msix_cap + 2 && width >= 2) {
            mc = v;
        } else if (off == msix_cap + 3 && width == 1) {
            mc = (mc & 0xFF) | (v << 8);
        } else {
            return true; /* capability ID, next pointer, table size: read-only */
        }
        p1_msix_write_ctl(mc);
        shadow[msix_cap / 4] = (shadow[msix_cap / 4] & 0xFFFFu) | ((uint32_t)p1_msix_guest_ctl() << 16);
    } else if (off == PCI_INTERRUPT && width == 1) {
        sh_put(off, 1, v);  /* Interrupt Line is a scratch register for the OS */
    } else if (bad_writes++ < 8) {
        printf("P1PT|guest write to configuration offset 0x%02x (%d bytes, 0x%x) ignored\n", off, width, v);
    }
    return true;
}

/* The guest acknowledged (EOI) its pin: let the host lines fire again. */
static void guest_pin_ack(irq_routing_info_t route, void *cookie)
{
    for (int i = 0; i < P1_HOST_PINS; i++) {
        if (host_pins_pending & (1u << i)) {
            microkit_irq_ack(P1_HOST_PIN_CH + i);
        }
    }
    host_pins_pending = 0;
}

bool p1_passthrough_notified(microkit_channel ch)
{
    if (p1_msix_notified(ch)) {
        return true;
    }
    if (ch < P1_HOST_PIN_CH || ch >= P1_HOST_PIN_CH + P1_HOST_PINS) {
        return false;
    }
    uint32_t bit = 1u << (ch - P1_HOST_PIN_CH);
    if (!(host_pins_seen & bit)) {
        host_pins_seen |= bit;
        printf("P1PT|device INTx arrives on host IOAPIC pin %u (remapped by AMD-Vi), injected as guest GSI %d\n",
               P1_HOST_PIN_FIRST + (ch - P1_HOST_PIN_CH), P1_GUEST_GSI);
    }
    host_pins_pending |= bit;
    if (!virq_inject(X86_IOAPIC_IRQ_ROUTE(0, P1_GUEST_GSI))) {
        /* the guest has the pin masked: nothing will EOI it, so do not leave the host line blocked */
        guest_pin_ack(X86_IOAPIC_IRQ_ROUTE(0, P1_GUEST_GSI), NULL);
    }
    return true;
}

bool p1_passthrough_init(void)
{
    if (!probe()) {
        return false;
    }
    if (!bars[P1_PT_BAR].size || bars[P1_PT_BAR].io) {
        LOG_VMM_ERR("P1PT: the device has no memory BAR%d\n", P1_PT_BAR);
        return false;
    }
    if (bars[P1_PT_BAR].addr != P1_PT_BAR_PADDR) {
        LOG_VMM_ERR("P1PT: BAR%d is at 0x%lx, the system maps 0x%lx into the guest: fix p1/meta.py\n", P1_PT_BAR,
                    (unsigned long)bars[P1_PT_BAR].addr, (unsigned long)P1_PT_BAR_PADDR);
        return false;
    }
    build_shadow();
    uint32_t id = shadow[0];
    if (pci_register_passthrough_device(0, P1_GUEST_SLOT, 0, id & 0xFFFF, id >> 16, cfg_access, NULL)
        == INVALID_PCI_DEVICE_HANDLE) {
        return false;
    }
    if (!virq_register(X86_IOAPIC_IRQ_ROUTE(0, P1_GUEST_GSI), guest_pin_ack, NULL)) {
        return false;
    }
    printf("P1PT|guest sees it at 00:%02x.0, BAR%d at GPA 0x%lx (NPT, device memory), INTA -> GSI %d%s\n",
           P1_GUEST_SLOT, P1_PT_BAR, (unsigned long)P1_PT_BAR_GPA, P1_GUEST_GSI,
           msix_cap ? ", MSI-X (table trapped)" : "");
    return true;
}
