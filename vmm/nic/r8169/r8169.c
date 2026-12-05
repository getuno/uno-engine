/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * r8169.c — the core of the Realtek RTL8111/8168 driver (r8169.h, docs/R8169.md). Written from the public register
 * descriptions of the RTL8169/8111/8168 families; Linux's r8169 (GPL) was only compared against for behaviour, no
 * code is taken from it.
 *
 *  probe  — the window must hold registers (not all ones); RX/TX and interrupts off (the firmware may have left
 *           the NIC running); the hardware version (XID in TxConfig) must be a family of the table (else refused,
 *           XID named); 8168G+: the management firmware's hold on the MAC released; soft reset, must finish; the
 *           PHY must answer with Realtek's ID; the station address must be a valid unicast; autonegotiation on.
 *           No ring address is written, RX/TX stay off.
 *  start  — only with a link (PHYstatus, checked here): the rings (all descriptors the driver's), their
 *           addresses, 8168G+: the RXDV gate opened, RX/TX on, the receive filter, interrupts.
 *  stop   — no new frames accepted, 8168G+: the RXDV gate closed and the FIFOs drained, RX/TX off, soft reset:
 *           the NIC does no DMA after it (the PD then switches bus mastering off).
 *
 * No PHY firmware patches are loaded and no per-revision PHY tuning is done: the PHY runs on its power-on defaults
 * (autonegotiation on, kicked once). Which revisions that is a question for: docs/R8169.md §3.
 */
#include "r8169.h"
#include "r8169_regs.h"

#include <string.h>

/* ---- the families --------------------------------------------------------------------------------------------- */
/* XID = TxConfig bits 20..31 masked with 0xfcf (bits 4..5 vary within a family); the value/mask pairs are the
 * hardware version numbers of the 8111/8168 datasheets and errata; first match wins. */
static const struct xid_ent {
    uint16_t mask, val;
    r8169_family_t fam;
    const char *name;
} xids[] = {
    { 0x7cf, 0x502, R8169_FAM_8168EP, "RTL8111EP/8168EP" },
    { 0x7cf, 0x501, R8169_FAM_8168EP, "RTL8111EP/8168EP" },
    { 0x7cf, 0x500, R8169_FAM_8168EP, "RTL8111EP/8168EP" },
    { 0x7cf, 0x541, R8169_FAM_8168H, "RTL8111H/8168H" },
    { 0x7cf, 0x540, R8169_FAM_8168H, "RTL8111H/8168H" },
    { 0x7cf, 0x5c8, R8169_FAM_8411B, "RTL8411B" },
    { 0x7cf, 0x509, R8169_FAM_8168GU, "RTL8111GU/8168GU" },
    { 0x7cf, 0x4c1, R8169_FAM_8168G, "RTL8111G/8168G" },
    { 0x7cf, 0x4c0, R8169_FAM_8168G, "RTL8111G/8168G" },
    { 0x7c8, 0x488, R8169_FAM_8411, "RTL8411" },
    { 0x7cf, 0x481, R8169_FAM_8168F, "RTL8111F/8168F" },
    { 0x7cf, 0x480, R8169_FAM_8168F, "RTL8111F/8168F" },
    { 0x7c8, 0x2c8, R8169_FAM_8168E_VL, "RTL8111E-VL/8168E-VL" },
    /* known, not driven: named in the refusal */
    { 0x7cf, 0x641, R8169_FAM_NONE, "RTL8125B (2.5G)" },
    { 0x7cf, 0x609, R8169_FAM_NONE, "RTL8125A (2.5G)" },
    { 0x7cf, 0x54b, R8169_FAM_NONE, "RTL8117" },
    { 0x7cf, 0x54a, R8169_FAM_NONE, "RTL8117" },
    { 0x7cf, 0x2c1, R8169_FAM_NONE, "RTL8168E" },
    { 0x7c8, 0x2c0, R8169_FAM_NONE, "RTL8168E" },
    { 0x7cf, 0x28a, R8169_FAM_NONE, "RTL8168DP" },
    { 0x7cf, 0x28b, R8169_FAM_NONE, "RTL8168DP" },
    { 0x7c8, 0x280, R8169_FAM_NONE, "RTL8168D" },
    { 0x7c8, 0x3c0, R8169_FAM_NONE, "RTL8168C" },
    { 0x7c8, 0x380, R8169_FAM_NONE, "RTL8168B" },
    { 0x7c8, 0x300, R8169_FAM_NONE, "RTL8168B" },
};

r8169_family_t r8169_family(uint16_t xid, const char **name)
{
    for (size_t i = 0; i < sizeof(xids) / sizeof(xids[0]); i++) {
        if ((xid & xids[i].mask) == xids[i].val) {
            if (name) {
                *name = xids[i].name;
            }
            return xids[i].fam;
        }
    }
    if (name) {
        *name = "unknown";
    }
    return R8169_FAM_NONE;
}

const char *r8169_match(uint16_t vendor, uint16_t device)
{
    return vendor == 0x10ec && (device == 0x8168 || device == 0x8161) ? "RTL8111/8168" : NULL;
}

/* ---- helpers -------------------------------------------------------------------------------------------------- */
#define RD8(d, o) ((d)->ops.rd8((d)->ops.ctx, (o)))
#define RD16(d, o) ((d)->ops.rd16((d)->ops.ctx, (o)))
#define RD32(d, o) ((d)->ops.rd32((d)->ops.ctx, (o)))
#define WR8(d, o, v) ((d)->ops.wr8((d)->ops.ctx, (o), (v)))
#define WR16(d, o, v) ((d)->ops.wr16((d)->ops.ctx, (o), (v)))
#define WR32(d, o, v) ((d)->ops.wr32((d)->ops.ctx, (o), (v)))

static void delay(r8169_t *d, uint32_t us)
{
    if (d->ops.delay_us) {
        d->ops.delay_us(d->ops.ctx, us);
    }
}

static size_t put_s(char *b, size_t cap, size_t p, const char *s)
{
    while (*s && p + 1 < cap) {
        b[p++] = *s++;
    }
    b[p] = 0;
    return p;
}

static size_t put_hex(char *b, size_t cap, size_t p, uint32_t v, int digits)
{
    static const char hx[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0 && p + 1 < cap; i--) {
        b[p++] = hx[(v >> (4 * i)) & 0xf];
    }
    b[p] = 0;
    return p;
}

static void say(r8169_t *d)
{
    if (d->ops.log) {
        d->ops.log(d->ops.ctx, d->line);
    }
}

/* a refusal: `why` for the port page, the same in the log */
static int refuse(r8169_t *d, const char *a, const char *b, uint32_t val, int digits)
{
    size_t p = put_s(d->why, sizeof d->why, 0, a);
    if (b) {
        p = put_s(d->why, sizeof d->why, p, b);
    }
    if (digits) {
        p = put_s(d->why, sizeof d->why, p, " 0x");
        put_hex(d->why, sizeof d->why, p, val, digits);
    }
    p = put_s(d->line, sizeof d->line, 0, "r8169: refused: ");
    p = put_s(d->line, sizeof d->line, p, d->why);
    put_s(d->line, sizeof d->line, p, " - no DMA");
    say(d);
    d->probed = false;
    return -1;
}

/* ---- the PHY -------------------------------------------------------------------------------------------------- */
#define PHY_TRIES 100   /* x 25 us: 2.5 ms, far above the ~25 us an access takes */

uint16_t r8169_phy_read(r8169_t *d, uint8_t r)
{
    if (d->g_plus) {
        uint32_t addr = OCP_STD_PHY_BASE + 2u * (r & 0x1f);
        WR32(d, R_GPHY_OCP, addr << 15);
        for (int i = 0; i < PHY_TRIES; i++) {
            delay(d, 25);
            uint32_t v = RD32(d, R_GPHY_OCP);
            if (v & OCP_FLAG) {
                return (uint16_t)v;
            }
        }
        return 0xffff;
    }
    WR32(d, R_PHYAR, (uint32_t)(r & 0x1f) << 16);
    for (int i = 0; i < PHY_TRIES; i++) {
        delay(d, 25);
        uint32_t v = RD32(d, R_PHYAR);
        if (v & PHYAR_FLAG) {
            delay(d, 20); /* the datasheets ask for 20 us after the completion flag */
            return (uint16_t)v;
        }
    }
    return 0xffff;
}

static bool phy_write(r8169_t *d, uint8_t r, uint16_t v)
{
    uint32_t reg = d->g_plus ? R_GPHY_OCP : R_PHYAR;
    uint32_t cmd = d->g_plus ? OCP_FLAG | ((OCP_STD_PHY_BASE + 2u * (r & 0x1f)) << 15) | v
                             : PHYAR_FLAG | (uint32_t)(r & 0x1f) << 16 | v;
    WR32(d, reg, cmd);
    for (int i = 0; i < PHY_TRIES; i++) {
        delay(d, 25);
        if (!(RD32(d, reg) & 0x80000000u)) {
            if (!d->g_plus) {
                delay(d, 20);
            }
            return true;
        }
    }
    return false;
}

/* ---- probe: no DMA -------------------------------------------------------------------------------------------- */
static bool soft_reset(r8169_t *d)
{
    WR8(d, R_CHIP_CMD, CMD_RESET);
    for (int i = 0; i < 1000; i++) { /* x 10 us: 10 ms */
        delay(d, 10);
        if (!(RD8(d, R_CHIP_CMD) & CMD_RESET)) {
            return true;
        }
    }
    return false;
}

int r8169_probe(r8169_t *d, const r8169_ops_t *ops, void *ring_va, uint64_t ring_io, uint64_t ring_size,
                bool promisc)
{
    memset(d, 0, sizeof(*d));
    d->ops = *ops;
    d->ring_va = ring_va;
    d->ring_io = ring_io;
    d->promisc = promisc;
    if (!ring_va || ring_size < R8169_DMA_SIZE || (ring_io & 0xfff) || ((uintptr_t)ring_va & 0xfff)) {
        return refuse(d, "the DMA memory for the rings is too small or not page aligned: size", NULL,
                      (uint32_t)ring_size, 8);
    }
    uint32_t txcfg = RD32(d, R_TX_CONFIG);
    if (txcfg == 0xffffffffu) {
        return refuse(d, "the registers read all ones (no device in the window)", NULL, 0, 0);
    }
    /* the firmware (UEFI's network stack) may have left the NIC working: receive and transmit off first */
    WR32(d, R_RX_CONFIG, RD32(d, R_RX_CONFIG) & ~RXCFG_ACCEPT_MASK);
    WR8(d, R_CHIP_CMD, 0);
    WR16(d, R_INTR_MASK, 0);
    WR16(d, R_INTR_STATUS, 0xffff);

    d->xid = (uint16_t)TXCFG_XID(txcfg);
    d->fam = r8169_family(d->xid, &d->fam_name);
    d->g_plus = d->fam >= R8169_FAM_8168G;
    if (d->fam == R8169_FAM_NONE) {
        return refuse(d, "hardware version not driven: ", d->fam_name, d->xid, 3);
    }
    if (d->fam == R8169_FAM_8168E_VL) {
        return refuse(d, "RTL8111E-VL pads short frames wrongly (sent in place): not driven, XID", NULL, d->xid, 3);
    }
    if (d->g_plus && (RD8(d, R_MCU) & MCU_NOW_IS_OOB)) {
        WR8(d, R_MCU, (uint8_t)(RD8(d, R_MCU) & ~MCU_NOW_IS_OOB)); /* the management firmware lets go of the MAC */
    }
    if (!soft_reset(d)) {
        return refuse(d, "the soft reset does not finish: ChipCmd", NULL, RD8(d, R_CHIP_CMD), 2);
    }
    d->phyid1 = r8169_phy_read(d, MII_PHYID1);
    d->phyid2 = r8169_phy_read(d, MII_PHYID2);
    if (d->phyid1 != REALTEK_PHYID1) {
        return refuse(d, "the PHY does not answer with Realtek's ID: PHYID1", NULL, d->phyid1, 4);
    }
    bool zero = true, ones = true;
    for (int i = 0; i < 6; i++) {
        d->mac[i] = RD8(d, R_IDR0 + (uint32_t)i);
        zero = zero && d->mac[i] == 0;
        ones = ones && d->mac[i] == 0xff;
    }
    if (zero || ones || (d->mac[0] & 1)) {
        return refuse(d, "no valid station address in IDR0-5: first byte", NULL, d->mac[0], 2);
    }
    /* the PHY: autonegotiation on and kicked once, powered up if the firmware left it down */
    uint16_t bmcr = r8169_phy_read(d, MII_BMCR);
    if ((bmcr & BMCR_PDOWN) || !(bmcr & BMCR_ANENABLE)) {
        phy_write(d, MII_BMCR, BMCR_ANENABLE | BMCR_ANRESTART);
    }
    d->probed = true;
    size_t p = put_s(d->line, sizeof d->line, 0, "r8169: ");
    p = put_s(d->line, sizeof d->line, p, d->fam_name);
    p = put_s(d->line, sizeof d->line, p, " XID 0x");
    p = put_hex(d->line, sizeof d->line, p, d->xid, 3);
    p = put_s(d->line, sizeof d->line, p, ", PHY ");
    p = put_hex(d->line, sizeof d->line, p, d->phyid1, 4);
    p = put_s(d->line, sizeof d->line, p, ":");
    p = put_hex(d->line, sizeof d->line, p, d->phyid2, 4);
    p = put_s(d->line, sizeof d->line, p, ", MAC ");
    for (int i = 0; i < 6; i++) {
        p = put_hex(d->line, sizeof d->line, p, d->mac[i], 2);
        p = put_s(d->line, sizeof d->line, p, i < 5 ? ":" : "");
    }
    put_s(d->line, sizeof d->line, p, "; no DMA until a link");
    say(d);
    return 0;
}

int r8169_link(r8169_t *d, uint32_t *mbps)
{
    uint8_t ps = d->probed ? RD8(d, R_PHY_STATUS) : 0;
    if (ps == 0xff || !(ps & PHYST_LINK)) {
        if (mbps) {
            *mbps = 0;
        }
        return 0; /* 0xff: the device went away (or a read failed): no link */
    }
    if (mbps) {
        *mbps = (ps & PHYST_1000F) ? 1000 : (ps & PHYST_100) ? 100 : (ps & PHYST_10) ? 10 : 0;
    }
    return 1;
}

/* ---- the rings: from start() to stop() only -------------------------------------------------------------------- */
typedef struct {
    volatile uint32_t opts1, opts2;
    volatile uint64_t addr;
} desc_t;
_Static_assert(sizeof(desc_t) * R8169_RX_N == R8169_RING_BYTES, "a ring is one page");

static desc_t *rx_ring(r8169_t *d)
{
    return (desc_t *)d->ring_va;
}

static desc_t *tx_ring(r8169_t *d)
{
    return (desc_t *)(d->ring_va + R8169_RING_BYTES);
}

int r8169_start(r8169_t *d)
{
    if (!d->probed || d->running) {
        return -1;
    }
    if (!r8169_link(d, NULL)) {
        put_s(d->why, sizeof d->why, 0, "start without a link: refused (no DMA before a link)");
        return -1;
    }
    memset(d->ring_va, 0, R8169_DMA_SIZE); /* every descriptor the driver's (OWN clear) */
    rx_ring(d)[R8169_RX_N - 1].opts1 = DESC_EOR;
    tx_ring(d)[R8169_TX_N - 1].opts1 = DESC_EOR;
    d->rx_fill = d->rx_next = d->tx_fill = d->tx_next = 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    uint64_t rx = d->ring_io, tx = d->ring_io + R8169_RING_BYTES;
    WR8(d, R_CFG9346, CFG9346_UNLOCK);
    WR16(d, R_INTR_MITIGATE, 0);
    WR16(d, R_CPLUS_CMD, (uint16_t)(RD16(d, R_CPLUS_CMD) & ~(CPCMD_RX_VLAN | CPCMD_RX_CSUM)));
    WR8(d, R_MAX_TX_PKT, MAX_TX_PKT_DFLT);
    WR16(d, R_RX_MAX_SIZE, R8169_BUF);
    WR32(d, R_TX_DESC_HI, (uint32_t)(tx >> 32));
    WR32(d, R_TX_DESC_LO, (uint32_t)tx);
    WR32(d, R_RX_DESC_HI, (uint32_t)(rx >> 32));
    WR32(d, R_RX_DESC_LO, (uint32_t)rx);
    WR8(d, R_CFG9346, CFG9346_LOCK);
    if (d->g_plus) {
        WR32(d, R_MISC, RD32(d, R_MISC) & ~MISC_RXDV_GATED); /* else the 8168G+ never receives */
    }
    WR8(d, R_CHIP_CMD, CMD_TX_EN | CMD_RX_EN);
    uint32_t rxcfg = RXCFG_DMA_UNLIM | RXCFG_MULTI_EN | RXCFG_128_INT_EN | (d->g_plus ? RXCFG_EARLY_OFF : 0);
    rxcfg |= RXCFG_ACCEPT_BCAST | RXCFG_ACCEPT_MCAST | RXCFG_ACCEPT_MY_PHYS | (d->promisc ? RXCFG_ACCEPT_ALL_PHYS : 0);
    WR32(d, R_RX_CONFIG, rxcfg);
    WR32(d, R_TX_CONFIG, TXCFG_IFG_STD | TXCFG_DMA_UNLIM | TXCFG_AUTO_FIFO);
    WR32(d, R_MAR0, 0xffffffffu); /* every multicast (IPv6 neighbour discovery, mDNS) */
    WR32(d, R_MAR0 + 4, 0xffffffffu);
    WR16(d, R_INTR_STATUS, 0xffff);
    WR16(d, R_INTR_MASK, INT_RX_OK | INT_RX_ERR | INT_TX_OK | INT_TX_ERR | INT_RX_NO_DESC | INT_LINK_CHG);
    d->running = true;
    d->starts++;
    return 0;
}

int r8169_rx_give(r8169_t *d, uint64_t io)
{
    if (!d->running || d->rx_fill - d->rx_next >= R8169_RX_N || !io || (io & 7)) {
        return -1;
    }
    uint32_t i = d->rx_fill % R8169_RX_N;
    desc_t *r = &rx_ring(d)[i];
    d->rx_io[i] = io;
    r->opts2 = 0;
    r->addr = io;
    __atomic_thread_fence(__ATOMIC_SEQ_CST); /* the address before the ownership */
    r->opts1 = DESC_OWN | (i == R8169_RX_N - 1 ? DESC_EOR : 0) | R8169_BUF;
    d->rx_fill++;
    return 0;
}

int r8169_rx_take(r8169_t *d, uint64_t *io, uint32_t *len)
{
    if (d->rx_next == d->rx_fill) {
        return -1;
    }
    uint32_t i = d->rx_next % R8169_RX_N;
    uint32_t o = rx_ring(d)[i].opts1;
    if (o & DESC_OWN) {
        return -1;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST); /* the status before the data */
    uint32_t n = o & RXD_LEN_MASK;
    bool ok = !(o & RXD_RES) && (o & (DESC_FS | DESC_LS)) == (DESC_FS | DESC_LS) && n >= 4 + 14 && n <= R8169_BUF;
    *io = d->rx_io[i];
    *len = ok ? n - 4 : 0; /* the CRC off; an error (or a frame split over buffers): len 0 */
    d->rx_errors += !ok;
    d->rx_next++;
    return 0;
}

int r8169_tx_put(r8169_t *d, uint64_t io, uint32_t len)
{
    if (!d->running || d->tx_fill - d->tx_next >= R8169_TX_N || !io || len < 14 || len > 1514) {
        return -1;
    }
    uint32_t i = d->tx_fill % R8169_TX_N;
    desc_t *t = &tx_ring(d)[i];
    d->tx_io[i] = io;
    t->opts2 = 0;
    t->addr = io;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    t->opts1 = DESC_OWN | DESC_FS | DESC_LS | (i == R8169_TX_N - 1 ? DESC_EOR : 0) | len; /* the NIC pads to 60 */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    d->tx_fill++;
    WR8(d, R_TX_POLL, TXPOLL_NPQ);
    return 0;
}

int r8169_tx_done(r8169_t *d, uint64_t *io)
{
    if (d->tx_next == d->tx_fill || (tx_ring(d)[d->tx_next % R8169_TX_N].opts1 & DESC_OWN)) {
        return -1;
    }
    *io = d->tx_io[d->tx_next % R8169_TX_N];
    d->tx_next++;
    return 0;
}

void r8169_stop(r8169_t *d)
{
    if (!d->running) {
        return;
    }
    WR16(d, R_INTR_MASK, 0);
    WR32(d, R_RX_CONFIG, RD32(d, R_RX_CONFIG) & ~RXCFG_ACCEPT_MASK); /* no new frames */
    if (d->g_plus) {
        WR32(d, R_MISC, RD32(d, R_MISC) | MISC_RXDV_GATED);
        int i;
        for (i = 0; i < 1000; i++) { /* x 100 us: 100 ms for the FIFOs to drain */
            if ((RD8(d, R_MCU) & (MCU_TX_EMPTY | MCU_RX_EMPTY)) == (MCU_TX_EMPTY | MCU_RX_EMPTY)) {
                break;
            }
            delay(d, 100);
        }
        d->stop_slow += i == 1000;
    }
    WR8(d, R_CHIP_CMD, 0);
    if (!soft_reset(d)) {
        d->stop_slow++;
        put_s(d->line, sizeof d->line, 0, "r8169: stop: the soft reset does not finish (bus mastering goes off next)");
        say(d);
    }
    d->running = false;
}

int r8169_drain(r8169_t *d, uint64_t *io, bool *is_tx)
{
    if (d->running) {
        return -1;
    }
    if (d->rx_next != d->rx_fill) {
        *io = d->rx_io[d->rx_next++ % R8169_RX_N];
        *is_tx = false;
        return 0;
    }
    if (d->tx_next != d->tx_fill) {
        *io = d->tx_io[d->tx_next++ % R8169_TX_N];
        *is_tx = true;
        return 0;
    }
    return -1;
}

void r8169_irq(r8169_t *d)
{
    if (!d->probed) {
        return;
    }
    uint16_t is = RD16(d, R_INTR_STATUS);
    if (is && is != 0xffff) {
        WR16(d, R_INTR_STATUS, is);
    }
}
