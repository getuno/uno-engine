/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * r8169_model.c — the RTL8111/8168 model of r8169_model.h.
 */
#include "r8169_model.h"

#include <stdio.h>
#include <string.h>

#include "../r8169_regs.h"

static void violate(model_t *m, const char *what, uint32_t off, uint32_t val)
{
    if (m->violations++ == 0) {
        snprintf(m->violation, sizeof m->violation, "%s (offset %#x value %#x)", what, off, val);
    }
}

static uint32_t get(const model_t *m, uint32_t off, int w)
{
    uint32_t v = 0;
    for (int i = 0; i < w; i++) {
        v |= (uint32_t)m->regs[(off + (uint32_t)i) & 0xff] << (8 * i);
    }
    return v;
}

static void put(model_t *m, uint32_t off, uint32_t v, int w)
{
    for (int i = 0; i < w; i++) {
        m->regs[(off + (uint32_t)i) & 0xff] = (uint8_t)(v >> (8 * i));
    }
}

bool model_bme(const model_t *m)
{
    return m->bme;
}

uint32_t model_rd32(const model_t *m, uint32_t off)
{
    return get(m, off, 4);
}

static uint8_t *at(model_t *m, uint64_t pa, uint32_t len, const char *what)
{
    if (pa < m->pa || pa + len > m->pa + m->size) {
        violate(m, what, (uint32_t)(pa >> 32), (uint32_t)pa);
        return NULL;
    }
    return m->va + (pa - m->pa);
}

static uint8_t *buf_at(model_t *m, uint64_t pa, uint32_t len, const char *what)
{
    if (pa < m->data_pa || pa + len > m->data_pa + m->data_size) {
        violate(m, what, (uint32_t)(pa >> 32), (uint32_t)pa);
        return NULL;
    }
    return m->data_va + (pa - m->data_pa);
}

static uint64_t ring(const model_t *m, uint32_t lo)
{
    return (uint64_t)get(m, lo + 4, 4) << 32 | get(m, lo, 4);
}

/* the NIC sends what the driver queued */
static void tx_run(model_t *m)
{
    if (!(m->regs[R_CHIP_CMD] & CMD_TX_EN) || !model_bme(m)) {
        return; /* stopped or reset: the NIC fetches nothing */
    }
    for (int n = 0; n < 4096; n++) {
        uint8_t *d = at(m, ring(m, R_TX_DESC_LO) + 16ull * m->tx_idx, 16, "TX descriptor outside the DMA region");
        if (!d) {
            return;
        }
        uint32_t o1;
        uint64_t a;
        memcpy(&o1, d, 4);
        memcpy(&a, d + 8, 8);
        if (!(o1 & DESC_OWN)) {
            return;
        }
        uint32_t len = o1 & TXD_LEN_MASK;
        if ((o1 & (DESC_FS | DESC_LS)) != (DESC_FS | DESC_LS) || len > 2048) {
            violate(m, "TX descriptor not one whole frame", m->tx_idx, o1);
            return;
        }
        uint8_t *b = buf_at(m, a, len, "TX buffer outside the data region");
        if (!b) {
            return;
        }
        if (m->tx_n < MODEL_TX_MAX) {
            memcpy(m->tx_frame[m->tx_n], b, len);
            m->tx_len[m->tx_n] = len;
        }
        m->tx_n++;
        o1 &= ~DESC_OWN;
        memcpy(d, &o1, 4);
        m->tx_idx = (o1 & DESC_EOR) ? 0 : m->tx_idx + 1;
        if (m->tx_idx >= 4096 / 16) {
            violate(m, "TX ring without EOR within a page", m->tx_idx, 0);
            return;
        }
    }
}

bool model_wire_rx(model_t *m, const uint8_t *frame, uint32_t len, bool bad)
{
    if (!m->link || !model_bme(m) || !(m->regs[R_CHIP_CMD] & CMD_RX_EN) ||
        !(get(m, R_RX_CONFIG, 4) & RXCFG_ACCEPT_MASK) || !ring(m, R_RX_DESC_LO) ||
        (m->ocp && (get(m, R_MISC, 4) & MISC_RXDV_GATED))) {
        m->rx_not_receiving++;
        return false;
    }
    uint8_t *d = at(m, ring(m, R_RX_DESC_LO) + 16ull * m->rx_idx, 16, "RX descriptor outside the DMA region");
    if (!d) {
        return false;
    }
    uint32_t o1;
    uint64_t a;
    memcpy(&o1, d, 4);
    memcpy(&a, d + 8, 8);
    if (!(o1 & DESC_OWN)) {
        m->rx_no_desc++;
        return false;
    }
    uint32_t size = o1 & RXD_LEN_MASK;
    if (len + 4 > size) {
        violate(m, "RX buffer smaller than a frame", m->rx_idx, o1);
        return false;
    }
    uint8_t *b = buf_at(m, a, size, "RX buffer outside the data region");
    if (!b) {
        return false;
    }
    memcpy(b, frame, len);
    memset(b + len, 0xcc, 4); /* the CRC */
    uint32_t eor = o1 & DESC_EOR;
    o1 = eor | DESC_FS | DESC_LS | (bad ? RXD_RES : 0) | (len + 4);
    memcpy(d, &o1, 4);
    m->rx_idx = eor ? 0 : m->rx_idx + 1;
    if (m->rx_idx >= 4096 / 16) {
        violate(m, "RX ring without EOR within a page", m->rx_idx, 0);
    }
    return true;
}

static void record(model_t *m, model_ev_kind_t k, uint32_t off, uint32_t v)
{
    if (m->ev_n < MODEL_EV_MAX) {
        m->ev[m->ev_n++] = (model_ev_t){ k, off, v, m->link };
    }
}

static void phy_cmd(model_t *m, uint32_t off, uint32_t v)
{
    uint32_t flag = 0x80000000u;
    uint32_t r;
    if (off == R_GPHY_OCP) {
        uint32_t addr = ((v >> 16) & 0x7fff) * 2;
        if (!m->ocp || addr < OCP_STD_PHY_BASE || addr >= OCP_STD_PHY_BASE + 64) {
            put(m, off, v & ~flag, 4); /* no answer: a read never completes */
            return;
        }
        r = (addr - OCP_STD_PHY_BASE) / 2;
    } else {
        if (m->ocp) {
            put(m, off, v & ~flag, 4);
            return;
        }
        r = (v >> 16) & 0x1f;
    }
    if (v & flag) {
        uint16_t val = (uint16_t)v;
        if (r == MII_BMCR) {
            val &= (uint16_t)~(BMCR_ANRESTART | BMCR_PDOWN);
        }
        m->phy[r] = val;
        put(m, off, v & ~flag, 4);
    } else {
        put(m, off, (v & 0xffff0000u) | flag | m->phy[r], 4);
    }
}

static void wr(model_t *m, uint32_t off, uint32_t v, int w)
{
    m->mmio_writes++;
    record(m, w == 1 ? EV_WR8 : w == 2 ? EV_WR16 : EV_WR32, off, v);
    switch (off) {
    case R_CHIP_CMD:
        if (v & CMD_RESET) {
            /* a reset that never finishes does nothing: RX/TX stay as they were */
            m->regs[off] = (uint8_t)(CMD_RESET | (m->reset_stuck ? m->regs[off] & (CMD_RX_EN | CMD_TX_EN) : 0));
            m->reset_left = m->reset_stuck ? 1 << 30 : 3;
            m->rx_idx = m->tx_idx = 0;
            return;
        }
        if ((v & (CMD_RX_EN | CMD_TX_EN)) && !m->link) {
            violate(m, "RX/TX switched on without a link", off, v);
        }
        if ((v & (CMD_RX_EN | CMD_TX_EN)) && !model_bme(m)) {
            violate(m, "RX/TX switched on before bus mastering", off, v);
        }
        if ((v & (CMD_RX_EN | CMD_TX_EN)) && (!ring(m, R_RX_DESC_LO) || !ring(m, R_TX_DESC_LO))) {
            violate(m, "RX/TX switched on before the ring addresses", off, v);
        }
        m->regs[off] = (uint8_t)(v & (CMD_RX_EN | CMD_TX_EN));
        return;
    case R_TX_DESC_LO:
    case R_TX_DESC_HI:
    case R_RX_DESC_LO:
    case R_RX_DESC_HI:
        if (!m->link) {
            violate(m, "a ring address written without a link", off, v);
        }
        if (m->regs[R_CFG9346] != CFG9346_UNLOCK) {
            violate(m, "a ring address written with the config registers locked", off, v);
        }
        put(m, off, v, w);
        if ((off == R_TX_DESC_LO || off == R_RX_DESC_LO) && (v & 0xff)) {
            violate(m, "a ring address not 256-byte aligned", off, v);
        }
        return;
    case R_TX_POLL:
        if (!m->link || !model_bme(m) || !(m->regs[R_CHIP_CMD] & CMD_TX_EN)) {
            violate(m, "TX poll without link, bus mastering or TX on", off, v);
            return;
        }
        if ((v & TXPOLL_NPQ) && !m->tx_hold) {
            tx_run(m);
        }
        return;
    case R_INTR_STATUS:
        put(m, off, get(m, off, 2) & ~v, 2);
        return;
    case R_TX_CONFIG:
        put(m, off, (v & 0x000fffffu) | ((uint32_t)m->xid << 20), 4);
        return;
    case R_PHYAR:
    case R_GPHY_OCP:
        phy_cmd(m, off, v);
        return;
    default:
        put(m, off, v, w);
    }
}

static uint32_t rd(model_t *m, uint32_t off, int w)
{
    if (m->all_ones) {
        return w == 1 ? 0xff : w == 2 ? 0xffff : 0xffffffffu;
    }
    if (off == R_CHIP_CMD && m->reset_left > 0 && --m->reset_left == 0) {
        m->regs[off] = 0;
    }
    if (off == R_MCU && !m->fifo_stuck) {
        return (uint32_t)m->regs[off] | MCU_TX_EMPTY | MCU_RX_EMPTY;
    }
    if (off == R_PHY_STATUS) {
        return m->link ? (uint32_t)(PHYST_LINK | PHYST_FULL_DUP | m->speed_bits) : 0;
    }
    return get(m, off, w);
}

static uint8_t o_rd8(void *c, uint32_t off) { return (uint8_t)rd(c, off, 1); }
static uint16_t o_rd16(void *c, uint32_t off) { return (uint16_t)rd(c, off, 2); }
static uint32_t o_rd32(void *c, uint32_t off) { return rd(c, off, 4); }
static void o_wr8(void *c, uint32_t off, uint8_t v) { wr(c, off, v, 1); }
static void o_wr16(void *c, uint32_t off, uint16_t v) { wr(c, off, v, 2); }
static void o_wr32(void *c, uint32_t off, uint32_t v) { wr(c, off, v, 4); }

void model_set_bme(model_t *m, bool on)
{
    record(m, EV_BME, 0, on);
    if (on && !m->link) {
        violate(m, "bus mastering switched on without a link", 0, 1);
    }
    m->bme = on || m->bme_stuck;
}

static void o_delay(void *c, uint32_t us)
{
    (void)c;
    (void)us;
}

static void o_log(void *c, const char *line)
{
    model_t *m = c;
    if (m->log_n < 64) {
        snprintf(m->log[m->log_n++], sizeof m->log[0], "%s", line);
    }
}

void model_tx_release(model_t *m)
{
    m->tx_hold = false;
    tx_run(m);
}

void model_init(model_t *m, uint16_t vendor, uint16_t device, uint16_t xid, bool ocp, const uint8_t mac[6])
{
    (void)vendor;
    (void)device;
    memset(m, 0, sizeof(*m));
    m->xid = xid;
    m->ocp = ocp;
    put(m, R_TX_CONFIG, (uint32_t)xid << 20, 4);
    memcpy(m->regs + R_IDR0, mac, 6);
    m->phy[MII_BMCR] = BMCR_ANENABLE;
    m->phy[MII_PHYID1] = REALTEK_PHYID1;
    m->phy[MII_PHYID2] = 0xc800;
    m->speed_bits = PHYST_1000F;
}

void model_ops(model_t *m, r8169_ops_t *ops)
{
    *ops = (r8169_ops_t){
        .ctx = m,
        .rd8 = o_rd8, .rd16 = o_rd16, .rd32 = o_rd32,
        .wr8 = o_wr8, .wr16 = o_wr16, .wr32 = o_wr32,
        .delay_us = o_delay, .log = o_log,
    };
}

void model_rings(model_t *m, void *va, uint64_t pa, size_t size)
{
    m->va = va;
    m->pa = pa;
    m->size = size;
}

void model_data(model_t *m, void *va, uint64_t pa, size_t size)
{
    m->data_va = va;
    m->data_pa = pa;
    m->data_size = size;
}
