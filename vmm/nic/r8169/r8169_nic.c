/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * r8169_nic.c — nic_drv_r8169: the Realtek RTL8111/8168 core (r8169.c) inside the PD «nic» (nic/nic_drv.h). Only
 * glue: the registers through the window (dev->regs: the MMIO BAR, BAR2 of the 8168 — refused at any other
 * dev->bar), the delay and the log of the PD; the rings in dev->dma. The rules are the core's and the PD's: no DMA before a link on this port (start()
 * checks PHYstatus again), any mismatch is a refusal with dev->why set. docs/R8169.md.
 */
#include <stddef.h>

#include "../nic_drv.h"
#include "r8169.h"

static r8169_t r8169_dev; /* one Realtek port per PD: the window holds one device */

static uint8_t o_rd8(void *c, uint32_t off) { return nic_rd8(c, off); }
static uint16_t o_rd16(void *c, uint32_t off) { return nic_rd16(c, off); }
static uint32_t o_rd32(void *c, uint32_t off) { return nic_rd32(c, off); }
static void o_wr8(void *c, uint32_t off, uint8_t v) { nic_wr8(c, off, v); }
static void o_wr16(void *c, uint32_t off, uint16_t v) { nic_wr16(c, off, v); }
static void o_wr32(void *c, uint32_t off, uint32_t v) { nic_wr32(c, off, v); }
static void o_delay(void *c, uint32_t us) { (void)c; nic_delay_us(us); }
/* the PD prefixes "NIC|r8169: " and wants the newline: the core's lines start with "r8169: " */
static void o_log(void *c, const char *line)
{
    (void)c;
    const char *p = "r8169: ";
    const char *s = line;
    while (*p && *s == *p) {
        p++;
        s++;
    }
    nic_log("%s\n", *p ? line : s);
}

static void set_why(nic_dev_t *dev, const char *s)
{
    size_t i = 0;
    for (; s[i] && i + 1 < NIC_WHY_LEN; i++) {
        dev->why[i] = s[i];
    }
    dev->why[i] = 0;
}

static r8169_t *R(nic_dev_t *dev) { return dev->priv; }

static int drv_probe(nic_dev_t *dev)
{
    dev->priv = &r8169_dev;
    r8169_dev.probed = false;
    if (dev->bar != 2) {
        /* the 8168's registers are BAR2 (BAR0 is I/O): another BAR is someone else's registers or unassigned */
        set_why(dev, "the window is not at BAR2 (the 8168's registers): no DMA");
        nic_log("refused: %s (BAR%d)\n", dev->why, dev->bar);
        return -1;
    }
    if (!dev->regs || dev->regs_size < 256) {
        set_why(dev, "the window is smaller than the registers: no DMA");
        nic_log("refused: %s\n", dev->why);
        return -1;
    }
    r8169_ops_t ops = {
        .ctx = dev,
        .rd8 = o_rd8, .rd16 = o_rd16, .rd32 = o_rd32,
        .wr8 = o_wr8, .wr16 = o_wr16, .wr32 = o_wr32,
        .delay_us = o_delay, .log = o_log,
    };
    /* promiscuous: the clients' frames carry the multiplexer's MAC (dev->client_mac), not the NIC's; the
     * multiplexer filters. */
    if (r8169_probe(&r8169_dev, &ops, dev->dma, dev->dma_io, dev->dma_size, true) != 0) {
        set_why(dev, r8169_dev.why);
        return -1;
    }
    for (int i = 0; i < 6; i++) {
        dev->mac[i] = r8169_dev.mac[i];
    }
    return 0;
}

static int drv_link(nic_dev_t *dev, uint32_t *mbps) { return r8169_link(R(dev), mbps); }

static int drv_start(nic_dev_t *dev)
{
    if (r8169_start(R(dev)) != 0) {
        set_why(dev, R(dev)->why);
        return -1;
    }
    return 0;
}

static int drv_rx_give(nic_dev_t *dev, uint64_t io) { return r8169_rx_give(R(dev), io); }
static int drv_rx_take(nic_dev_t *dev, uint64_t *io, uint32_t *len) { return r8169_rx_take(R(dev), io, len); }
static int drv_tx_put(nic_dev_t *dev, uint64_t io, uint32_t len) { return r8169_tx_put(R(dev), io, len); }
static int drv_tx_done(nic_dev_t *dev, uint64_t *io) { return r8169_tx_done(R(dev), io); }
static void drv_stop(nic_dev_t *dev) { r8169_stop(R(dev)); }
static int drv_drain(nic_dev_t *dev, uint64_t *io, bool *is_tx) { return r8169_drain(R(dev), io, is_tx); }
static void drv_irq(nic_dev_t *dev) { r8169_irq(R(dev)); }

const nic_drv_t nic_drv_r8169 = {
    .name = "r8169",
    .match = r8169_match,
    .probe = drv_probe,
    .link = drv_link,
    .start = drv_start,
    .rx_give = drv_rx_give,
    .rx_take = drv_rx_take,
    .tx_put = drv_tx_put,
    .tx_done = drv_tx_done,
    .stop = drv_stop,
    .drain = drv_drain,
    .irq = drv_irq,
};
