/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * nic_drv.h — a PCI Ethernet driver inside the PD «nic» (nic/nic_pd.c). E1 27.11; E2 writes Realtek 8111
 * (r8169.c) against it, E1 Intel e1000e (e1000e.c).
 *
 * Why one PD for the PCI Ethernet drivers, not one PD each: the system maps ONE window for the class 02:00:00
 * (the capDL initialiser puts it at BAR0 of the first Ethernet controller on the bus, docs/PCI_WINDOW.md), and
 * Microkit gives the PCI configuration ports 0xCF8 to one PD only. The PD finds the device, picks the driver by
 * vendor:device, and does everything around it: the sDDF queues and the port page (nic/netport.h) towards the
 * multiplexer, bus mastering in the Command register, MSI, the timer. A driver only knows its device's registers.
 *
 * The life of a driver (the PD calls; every call is from the PD's one thread, nothing concurrent):
 *
 *   match(vendor, device)        → a model name, or NULL: not mine
 *   probe(dev)                   registers only, NO DMA: reset the device, check it is what match said (a register
 *                                that must read back, a reset that must finish), read its MAC, set it up to see the
 *                                link (PHY on, autonegotiation). Returns 0, or -1 with dev->why set (the PD refuses
 *                                the port: NETPORT_REFUSED, no DMA ever).
 *   link(dev, &mbps)             registers/PHY only: 1 link up, 0 down. Called every tick (10 ms) and on interrupts.
 *   start(dev)                   only with a link and the multiplexer's RUN, and with bus mastering just switched on
 *                                by the PD: program the rings in dev->dma (the PD's DMA memory, physical address
 *                                dev->dma_io), switch receive/transmit on. Returns 0 or -1 (dev->why).
 *   rx_give(dev, io)             one empty 2048-byte RX buffer (io address); 0, or -1 when the ring is full
 *   rx_take(dev, &io, &len)      one received frame: 0, or -1 when there is none. The driver hands back the io it
 *                                was given; a frame with an error is handed back with len 0.
 *   tx_put(dev, io, len)         one frame to send; 0, or -1 when the ring is full
 *   tx_done(dev, &io)            one sent frame's buffer: 0, or -1 when none has finished
 *   stop(dev)                    switch receive/transmit off and make sure the device does no more DMA (wait for
 *                                it, or reset it). After stop the PD takes every buffer back with drain(); it
 *                                switches bus mastering off right after.
 *   drain(dev, &io, &is_tx)      after stop: the buffers still in the rings, one per call (0), -1 when empty
 *   irq(dev)                     the device's interrupt: read/clear its cause; the PD then polls rx/tx/link
 *
 * Memory: dev->regs is the window (uncached), dev->dma is the PD's DMA memory (uncached, physically contiguous,
 * dev->dma_size bytes at io dev->dma_io): descriptor rings only — frames live in sDDF's regions (io addresses).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define NIC_WHY_LEN 80
#define NIC_BUF_SIZE 2048u   /* sDDF's NET_BUFFER_SIZE: every RX buffer is this big */

typedef struct nic_dev {
    volatile uint8_t *regs;    /* BAR0 through the window */
    uint64_t regs_size;
    uint8_t *dma;              /* descriptor rings */
    uint64_t dma_io;
    uint64_t dma_size;
    uint16_t vendor, device, subvendor, subdevice;
    uint8_t revision;
    uint8_t bus, dev, func;
    uint8_t mac[6];            /* set by probe (the device's own) */
    uint8_t client_mac[6];     /* the MAC the clients' frames carry (the multiplexer's page): accept it */
    const char *model;         /* from match */
    char why[NIC_WHY_LEN];     /* a refusal, for the log and the port page */
    void *priv;                /* the driver's own state (static in the driver) */
    int8_t bar;                /* the BAR the window is at (nic/pci_bar.h): a driver checks it is its registers' */
} nic_dev_t;

typedef struct nic_drv {
    const char *name;          /* "e1000e", "r8169": the port's name */
    const char *(*match)(uint16_t vendor, uint16_t device);
    int (*probe)(nic_dev_t *d);
    int (*link)(nic_dev_t *d, uint32_t *mbps);
    int (*start)(nic_dev_t *d);
    int (*rx_give)(nic_dev_t *d, uint64_t io);
    int (*rx_take)(nic_dev_t *d, uint64_t *io, uint32_t *len);
    int (*tx_put)(nic_dev_t *d, uint64_t io, uint32_t len);
    int (*tx_done)(nic_dev_t *d, uint64_t *io);
    void (*stop)(nic_dev_t *d);
    int (*drain)(nic_dev_t *d, uint64_t *io, bool *is_tx);
    void (*irq)(nic_dev_t *d);
} nic_drv_t;

/* the drivers linked into the PD (nic/nic.mk NIC_DRIVERS=e1000e r8169); nic_pd.c tries them in this order */
extern const nic_drv_t nic_drv_e1000e;
extern const nic_drv_t nic_drv_r8169;

/* helpers the PD gives the drivers */
void nic_delay_us(uint32_t us);       /* busy wait (the TSC through the timer's clock) */
void nic_log(const char *fmt, ...);   /* "NIC|<driver>: ..." on the console */

static inline uint32_t nic_rd32(nic_dev_t *d, uint32_t off)
{
    return *(volatile uint32_t *)(d->regs + off);
}
static inline void nic_wr32(nic_dev_t *d, uint32_t off, uint32_t v)
{
    *(volatile uint32_t *)(d->regs + off) = v;
}
static inline uint16_t nic_rd16(nic_dev_t *d, uint32_t off)
{
    return *(volatile uint16_t *)(d->regs + off);
}
static inline void nic_wr16(nic_dev_t *d, uint32_t off, uint16_t v)
{
    *(volatile uint16_t *)(d->regs + off) = v;
}
static inline uint8_t nic_rd8(nic_dev_t *d, uint32_t off)
{
    return *(volatile uint8_t *)(d->regs + off);
}
static inline void nic_wr8(nic_dev_t *d, uint32_t off, uint8_t v)
{
    *(volatile uint8_t *)(d->regs + off) = v;
}
