/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * e1000e.c — Intel PCIe gigabit Ethernet, the "e1000e" family, inside the PD «nic» (nic/nic_drv.h). E1 27.11.
 * Written from Intel's public datasheets (82574 GbE Controller Family Datasheet; Intel Ethernet Connection
 * I217/I218/I219 datasheets) and the register map they share; no code taken from any other driver.
 *
 * Two init paths, one data path (legacy descriptors, 256 RX + 256 TX, 2048-byte RX buffers):
 *   - 82574L / 82583V (MODEL_82574): the controller with its PHY inside; MAC from the NVM (EERD) after the
 *     reset's auto-read. This is what QEMU's -device e1000e emulates: THIS PATH IS THE ONE TESTED (QEMU).
 *   - I217 / I218 / I219 (MODEL_PCH): the MAC in the chipset (PCH), the PHY outside it on MDIO address 2, the
 *     Management Engine (ME) next to it. MAC taken from RAR0 before the reset (the NVM is the BIOS flash, not
 *     EERD); the software/firmware semaphore (EXTCNF_CTRL.SWFLAG) around the reset and the PHY; a PHY that does
 *     not answer → one LANPHYPC power cycle, then refused. NOT TESTED on hardware: written to the datasheet.
 *     Not handled (documented, docs/V_LIVE.md §5): ULP exit when the ME holds the PHY in ultra-low-power (we
 *     refuse instead: "PHY does not answer"), K1 power state tuning at 1 Gb/s, EEE, the ME's own traffic.
 *
 * The DMA rules (nic/netport.h): probe() and link() touch registers and the PHY only; rings are programmed and
 * RX/TX switched on only in start() (a link, the multiplexer's RUN, bus mastering just on); stop() switches them
 * off, waits for the device's bus master to go idle and resets the MAC, so nothing is in flight when the PD
 * takes the buffers back.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "nic_drv.h"

/* registers (offsets in BAR0) */
#define CTRL 0x0000
#define STATUS 0x0008
#define EECD 0x0010
#define EERD 0x0014
#define CTRL_EXT 0x0018
#define MDIC 0x0020
#define ICR 0x00C0
#define IMS 0x00D0
#define IMC 0x00D8
#define RCTL 0x0100
#define TCTL 0x0400
#define TIPG 0x0410
#define EXTCNF_CTRL 0x0F00
#define RDBAL 0x2800
#define RDBAH 0x2804
#define RDLEN 0x2808
#define RDH 0x2810
#define RDT 0x2818
#define RDTR 0x2820
#define RXDCTL 0x2828
#define TDBAL 0x3800
#define TDBAH 0x3804
#define TDLEN 0x3808
#define TDH 0x3810
#define TDT 0x3818
#define TXDCTL 0x3828
#define MTA 0x5200
#define RAL(n) (0x5400 + 8 * (n))
#define RAH(n) (0x5404 + 8 * (n))
#define GCR 0x5B00
#define FWSM 0x5B54

#define CTRL_GIO_MASTER_DISABLE (1u << 2)
#define CTRL_SLU (1u << 6)
#define CTRL_ILOS (1u << 7)
#define CTRL_FRCSPD (1u << 11)
#define CTRL_FRCDPX (1u << 12)
#define CTRL_LANPHYPC_OVERRIDE (1u << 16)
#define CTRL_LANPHYPC_VALUE (1u << 17)
#define CTRL_RST (1u << 26)
#define CTRL_PHY_RST (1u << 31)

#define STATUS_LU (1u << 1)
#define STATUS_SPEED_SHIFT 6
#define STATUS_LAN_INIT_DONE (1u << 9)
#define STATUS_GIO_MASTER_EN (1u << 19)

#define EECD_AUTO_RD (1u << 9)
#define EERD_START 1u
#define EERD_DONE (1u << 1)

#define MDIC_READY (1u << 28)
#define MDIC_ERROR (1u << 30)
#define MDIC_OP_WRITE (1u << 26)
#define MDIC_OP_READ (2u << 26)

#define EXTCNF_SWFLAG (1u << 5)
#define FWSM_FW_VALID (1u << 15)
#define RAH_AV (1u << 31)

#define RCTL_EN (1u << 1)
#define RCTL_BAM (1u << 15)
#define RCTL_SECRC (1u << 26)

#define TCTL_EN (1u << 1)
#define TCTL_PSP (1u << 3)
#define TCTL_CT(x) ((uint32_t)(x) << 4)
#define TCTL_COLD(x) ((uint32_t)(x) << 12)
#define TCTL_RTLC (1u << 24)

#define ICR_TXDW (1u << 0)
#define ICR_LSC (1u << 2)
#define ICR_RXDMT0 (1u << 4)
#define ICR_RXO (1u << 6)
#define ICR_RXT0 (1u << 7)

/* PHY registers (IEEE 802.3 clause 22) */
#define PHY_BMCR 0
#define PHY_ID1 2
#define BMCR_ANENABLE (1u << 12)
#define BMCR_ANRESTART (1u << 9)

#define RING 256u
#define DESC 16u

/* legacy descriptors (82574 datasheet §7.1.4 / §7.2.10; the same layout on I219) */
typedef struct {
    uint64_t addr;
    uint16_t length;
    uint16_t csum;
    uint8_t status;
    uint8_t errors;
    uint16_t special;
} rx_desc_t;
typedef struct {
    uint64_t addr;
    uint16_t length;
    uint8_t cso;
    uint8_t cmd;
    uint8_t status;
    uint8_t css;
    uint16_t special;
} tx_desc_t;
_Static_assert(sizeof(rx_desc_t) == DESC && sizeof(tx_desc_t) == DESC, "descriptor size");

#define RXD_DD 0x01
#define RXD_EOP 0x02
#define RXE_MASK 0x97 /* CE, SE, SEQ, CXE, RXE: a bad frame */
#define TXD_EOP 0x01
#define TXD_IFCS 0x02
#define TXD_RS 0x08
#define TXD_DD 0x01

enum { MODEL_82574 = 1, MODEL_PCH = 2 };

static struct e1k {
    int kind;
    uint8_t phy_addr;
    volatile rx_desc_t *rx;
    volatile tx_desc_t *tx;
    uint64_t rx_io[RING], tx_io[RING];
    unsigned rx_tail, rx_next, rx_n; /* given at tail, taken at next; n held */
    unsigned tx_tail, tx_next, tx_n;
    bool running;
} e;

static void why(nic_dev_t *d, const char *s)
{
    size_t n = strlen(s);
    if (n >= NIC_WHY_LEN) {
        n = NIC_WHY_LEN - 1;
    }
    memcpy(d->why, s, n);
    d->why[n] = 0;
}

/* the registers a refusal is decided on, into the log: what the device really answered */
static void regdump(nic_dev_t *d, const char *when)
{
    nic_log("%s: CTRL 0x%08x STATUS 0x%08x EECD 0x%08x EERD 0x%08x RAL0 0x%08x RAH0 0x%08x\n", when, nic_rd32(d, CTRL),
            nic_rd32(d, STATUS), nic_rd32(d, EECD), nic_rd32(d, EERD), nic_rd32(d, RAL(0)), nic_rd32(d, RAH(0)));
}

/* ---- the IDs ---------------------------------------------------------------------------------------------------- */

static const struct {
    uint16_t id;
    uint8_t kind;
    const char *model;
} ids[] = {
    { 0x10D3, MODEL_82574, "82574L" },
    { 0x150C, MODEL_82574, "82583V" },
    { 0x153A, MODEL_PCH, "I217-LM" },
    { 0x153B, MODEL_PCH, "I217-V" },
    { 0x155A, MODEL_PCH, "I218-LM" },
    { 0x1559, MODEL_PCH, "I218-V" },
    { 0x15A0, MODEL_PCH, "I218-LM" },
    { 0x15A1, MODEL_PCH, "I218-V" },
    { 0x15A2, MODEL_PCH, "I218-LM" },
    { 0x15A3, MODEL_PCH, "I218-V" },
    { 0x156F, MODEL_PCH, "I219-LM" },
    { 0x1570, MODEL_PCH, "I219-V" },
    { 0x15B7, MODEL_PCH, "I219-LM" },
    { 0x15B8, MODEL_PCH, "I219-V" },
    { 0x15B9, MODEL_PCH, "I219-LM" },
    { 0x15D7, MODEL_PCH, "I219-LM" },
    { 0x15D8, MODEL_PCH, "I219-V" },
    { 0x15E3, MODEL_PCH, "I219-LM" },
    { 0x15D6, MODEL_PCH, "I219-V" },
    { 0x15BD, MODEL_PCH, "I219-LM" },
    { 0x15BE, MODEL_PCH, "I219-V" },
    { 0x15BB, MODEL_PCH, "I219-LM" },
    { 0x15BC, MODEL_PCH, "I219-V" },
    { 0x15DF, MODEL_PCH, "I219-LM" },
    { 0x15E0, MODEL_PCH, "I219-V" },
    { 0x15E1, MODEL_PCH, "I219-LM" },
    { 0x15E2, MODEL_PCH, "I219-V" },
    { 0x0D4E, MODEL_PCH, "I219-LM" },
    { 0x0D4F, MODEL_PCH, "I219-V" },
    { 0x0D4C, MODEL_PCH, "I219-LM" },
    { 0x0D4D, MODEL_PCH, "I219-V" },
    { 0x0D53, MODEL_PCH, "I219-LM" },
    { 0x0D55, MODEL_PCH, "I219-V" },
    { 0x15FB, MODEL_PCH, "I219-LM" },
    { 0x15FC, MODEL_PCH, "I219-V" },
    { 0x15F9, MODEL_PCH, "I219-LM" },
    { 0x15FA, MODEL_PCH, "I219-V" },
    { 0x15F4, MODEL_PCH, "I219-LM" },
    { 0x15F5, MODEL_PCH, "I219-V" },
    { 0x1A1E, MODEL_PCH, "I219-LM" },
    { 0x1A1F, MODEL_PCH, "I219-V" },
    { 0x1A1C, MODEL_PCH, "I219-LM" },
    { 0x1A1D, MODEL_PCH, "I219-V" },
    { 0x550A, MODEL_PCH, "I219-LM" },
    { 0x550B, MODEL_PCH, "I219-V" },
    { 0x550C, MODEL_PCH, "I219-LM" },
    { 0x550D, MODEL_PCH, "I219-V" },
    { 0x550E, MODEL_PCH, "I219-LM" },
    { 0x550F, MODEL_PCH, "I219-V" },
    { 0x5510, MODEL_PCH, "I219-LM" },
    { 0x5511, MODEL_PCH, "I219-V" },
    { 0x0DC5, MODEL_PCH, "I219-LM" },
    { 0x0DC6, MODEL_PCH, "I219-V" },
    { 0x0DC7, MODEL_PCH, "I219-LM" },
    { 0x0DC8, MODEL_PCH, "I219-V" },
    { 0x57A0, MODEL_PCH, "I219-LM" },
    { 0x57A1, MODEL_PCH, "I219-V" },
};

static int kind_of(uint16_t vendor, uint16_t device, const char **model)
{
    if (vendor != 0x8086) {
        return 0;
    }
    for (unsigned i = 0; i < sizeof ids / sizeof ids[0]; i++) {
        if (ids[i].id == device) {
            if (model) {
                *model = ids[i].model;
            }
            return ids[i].kind;
        }
    }
    return 0;
}

static const char *e1k_match(uint16_t vendor, uint16_t device)
{
    const char *m = NULL;
    return kind_of(vendor, device, &m) ? m : NULL;
}

/* ---- small helpers ------------------------------------------------------------------------------------------------ */

/* poll a register until (value & mask) == want; up to `us` microseconds in 10 µs steps */
static bool poll(nic_dev_t *d, uint32_t reg, uint32_t mask, uint32_t want, uint32_t us)
{
    for (uint32_t t = 0;; t += 10) {
        if ((nic_rd32(d, reg) & mask) == want) {
            return true;
        }
        if (t >= us) {
            return false;
        }
        nic_delay_us(10);
    }
}

static int mdic(nic_dev_t *d, bool write, uint8_t reg, uint16_t *val)
{
    uint32_t v = ((uint32_t)reg << 16) | ((uint32_t)e.phy_addr << 21) | (write ? MDIC_OP_WRITE | *val : MDIC_OP_READ);
    nic_wr32(d, MDIC, v);
    for (int t = 0; t < 200; t++) { /* 2 ms; a PHY access takes ~64 µs at 2.5 MHz */
        nic_delay_us(10);
        v = nic_rd32(d, MDIC);
        if (v & MDIC_READY) {
            if (v & MDIC_ERROR) {
                return -1;
            }
            if (!write) {
                *val = v & 0xFFFF;
            }
            return 0;
        }
    }
    return -1;
}

static bool mac_ok(const uint8_t m[6])
{
    bool zero = true, ones = true;
    for (int i = 0; i < 6; i++) {
        zero &= m[i] == 0;
        ones &= m[i] == 0xFF;
    }
    return !zero && !ones && !(m[0] & 1);
}

static void rar_read(nic_dev_t *d, int n, uint8_t m[6], bool *valid)
{
    uint32_t lo = nic_rd32(d, RAL(n)), hi = nic_rd32(d, RAH(n));
    for (int i = 0; i < 4; i++) {
        m[i] = (lo >> (8 * i)) & 0xFF;
    }
    m[4] = hi & 0xFF;
    m[5] = (hi >> 8) & 0xFF;
    *valid = hi & RAH_AV;
}

static void rar_write(nic_dev_t *d, int n, const uint8_t m[6])
{
    nic_wr32(d, RAH(n), 0); /* invalid while changing */
    nic_wr32(d, RAL(n), m[0] | (m[1] << 8) | (m[2] << 16) | ((uint32_t)m[3] << 24));
    nic_wr32(d, RAH(n), m[4] | (m[5] << 8) | RAH_AV);
}

/* the software/firmware semaphore of the PCH parts (EXTCNF_CTRL.SWFLAG): the ME may own the PHY and the MAC's
 * configuration; it can hold the flag for a while */
static bool swflag_get(nic_dev_t *d)
{
    for (int t = 0; t < 1000; t++) { /* up to 1 s */
        uint32_t v = nic_rd32(d, EXTCNF_CTRL);
        if (!(v & EXTCNF_SWFLAG)) {
            nic_wr32(d, EXTCNF_CTRL, v | EXTCNF_SWFLAG);
        }
        if (nic_rd32(d, EXTCNF_CTRL) & EXTCNF_SWFLAG) {
            return true;
        }
        nic_delay_us(1000);
    }
    return false;
}
static void swflag_put(nic_dev_t *d)
{
    nic_wr32(d, EXTCNF_CTRL, nic_rd32(d, EXTCNF_CTRL) & ~EXTCNF_SWFLAG);
}

/* stop the MAC's bus master and reset the MAC: after this the device does no DMA (82574 §5.2.3 / the master
 * disable procedure) */
static bool quiesce_reset(nic_dev_t *d, bool *master_idle)
{
    nic_wr32(d, IMC, 0xFFFFFFFF);
    nic_wr32(d, RCTL, nic_rd32(d, RCTL) & ~RCTL_EN);
    nic_wr32(d, TCTL, nic_rd32(d, TCTL) & ~TCTL_EN);
    nic_delay_us(1000);
    nic_wr32(d, CTRL, nic_rd32(d, CTRL) | CTRL_GIO_MASTER_DISABLE);
    *master_idle = poll(d, STATUS, STATUS_GIO_MASTER_EN, 0, 10000);
    bool sem = e.kind == MODEL_PCH ? swflag_get(d) : true;
    nic_wr32(d, CTRL, nic_rd32(d, CTRL) | CTRL_RST);
    nic_delay_us(e.kind == MODEL_PCH ? 20000 : 1000);
    bool done = poll(d, CTRL, CTRL_RST, 0, 100000);
    if (e.kind == MODEL_PCH) {
        /* the PCH reloads its configuration from the flash after a reset */
        poll(d, STATUS, STATUS_LAN_INIT_DONE, STATUS_LAN_INIT_DONE, 150000);
        nic_wr32(d, STATUS, nic_rd32(d, STATUS) & ~STATUS_LAN_INIT_DONE);
        if (sem) {
            swflag_put(d);
        }
    }
    nic_wr32(d, IMC, 0xFFFFFFFF);
    (void)nic_rd32(d, ICR);
    return done;
}

/* the MAC side of the link: auto speed/duplex from the PHY, link up */
static void link_setup(nic_dev_t *d)
{
    uint32_t c = nic_rd32(d, CTRL);
    c &= ~(CTRL_FRCSPD | CTRL_FRCDPX | CTRL_ILOS | CTRL_PHY_RST | CTRL_GIO_MASTER_DISABLE);
    c |= CTRL_SLU;
    nic_wr32(d, CTRL, c);
    if (e.kind == MODEL_82574) {
        nic_wr32(d, GCR, nic_rd32(d, GCR) | (1u << 22)); /* 82574 datasheet: GCR bit 22 must be 1 */
    }
    /* filters: nothing until start() */
    for (int i = 0; i < 128; i++) {
        nic_wr32(d, MTA + 4 * i, 0);
    }
    for (int i = 1; i < 16; i++) {
        nic_wr32(d, RAH(i), 0);
    }
}

/* ---- probe: registers and PHY only ---------------------------------------------------------------------------- */

static int e1k_probe(nic_dev_t *d)
{
    memset(&e, 0, sizeof e);
    e.kind = kind_of(d->vendor, d->device, NULL);
    if (!e.kind) {
        why(d, "not an e1000e device");
        return -1;
    }
    e.phy_addr = e.kind == MODEL_PCH ? 2 : 1;
    if (d->bar != 0) {
        why(d, "the registers are not at BAR0 (BAR0 unassigned by the firmware?)");
        return -1;
    }
    if (d->regs_size < 0x10000) {
        why(d, "the register window is smaller than 64 KiB");
        return -1;
    }
    uint32_t st = nic_rd32(d, STATUS);
    if (st == 0xFFFFFFFF) {
        why(d, "STATUS reads 0xffffffff: no device behind the window");
        return -1;
    }
    regdump(d, "before the reset");
    uint8_t pre[6] = { 0 };
    bool pre_valid = false;
    if (e.kind == MODEL_PCH) {
        uint32_t fw = nic_rd32(d, FWSM);
        nic_log("%s: FWSM 0x%08x (%s)\n", d->model, fw, fw & FWSM_FW_VALID ? "the ME firmware is there" : "no ME firmware");
        rar_read(d, 0, pre, &pre_valid); /* the MAC the BIOS loaded: the flash NVM is not reachable through EERD */
    }
    bool idle;
    if (!quiesce_reset(d, &idle)) {
        why(d, "the reset did not finish (CTRL.RST stays set)");
        return -1;
    }
    if (!idle) {
        nic_log("the bus master did not report idle before the reset (it was reset anyway)\n");
    }
    regdump(d, "after the reset");
    if (nic_rd32(d, STATUS) == 0xFFFFFFFF) {
        why(d, "STATUS reads 0xffffffff after the reset");
        return -1;
    }
    if (e.kind == MODEL_82574) {
        if (!poll(d, EECD, EECD_AUTO_RD, EECD_AUTO_RD, 10000)) {
            nic_log("EECD: the NVM auto-read did not report done; reading the NVM directly\n");
        }
    }
    /* the MAC */
    bool valid;
    rar_read(d, 0, d->mac, &valid);
    if (!(valid && mac_ok(d->mac)) && e.kind == MODEL_82574) {
        for (int w = 0; w < 3; w++) {
            nic_wr32(d, EERD, ((uint32_t)w << 2) | EERD_START);
            if (!poll(d, EERD, EERD_DONE, EERD_DONE, 10000)) {
                regdump(d, "EERD");
                why(d, "EERD: the NVM read did not finish");
                return -1;
            }
            uint16_t v = nic_rd32(d, EERD) >> 16;
            d->mac[2 * w] = v & 0xFF;
            d->mac[2 * w + 1] = v >> 8;
        }
        valid = mac_ok(d->mac);
    }
    if (!(valid && mac_ok(d->mac)) && e.kind == MODEL_PCH && pre_valid && mac_ok(pre)) {
        memcpy(d->mac, pre, 6);
        valid = true;
    }
    if (!mac_ok(d->mac)) {
        why(d, "no valid MAC address (RAR0 / NVM)");
        return -1;
    }
    rar_write(d, 0, d->mac);
    /* the PHY: it must answer on MDIO */
    bool sem = e.kind == MODEL_PCH ? swflag_get(d) : true;
    if (!sem) {
        why(d, "the ME holds the PHY semaphore (EXTCNF_CTRL.SWFLAG) for over 1 s");
        return -1;
    }
    uint16_t id1 = 0xFFFF;
    int r = mdic(d, false, PHY_ID1, &id1);
    if ((r || id1 == 0xFFFF || id1 == 0) && e.kind == MODEL_PCH) {
        /* the PHY may be powered down (LANPHYPC low): one power cycle through the override, then ask again */
        nic_log("PHY does not answer (id 0x%04x): LANPHYPC power cycle\n", id1);
        uint32_t c = nic_rd32(d, CTRL);
        nic_wr32(d, CTRL, (c | CTRL_LANPHYPC_OVERRIDE) & ~CTRL_LANPHYPC_VALUE);
        nic_delay_us(1000);
        nic_wr32(d, CTRL, nic_rd32(d, CTRL) & ~CTRL_LANPHYPC_OVERRIDE);
        nic_delay_us(50000);
        r = mdic(d, false, PHY_ID1, &id1);
    }
    if (r || id1 == 0xFFFF || id1 == 0) {
        if (e.kind == MODEL_PCH) {
            swflag_put(d);
        }
        why(d, e.kind == MODEL_PCH ? "PHY does not answer on MDIO (ultra-low-power by the ME? not handled)"
                                   : "PHY does not answer on MDIO");
        return -1;
    }
    uint16_t bmcr = 0;
    if (mdic(d, false, PHY_BMCR, &bmcr) == 0 && !(bmcr & BMCR_ANENABLE)) {
        bmcr |= BMCR_ANENABLE | BMCR_ANRESTART;
        mdic(d, true, PHY_BMCR, &bmcr);
        nic_log("PHY autonegotiation was off: switched on\n");
    }
    if (e.kind == MODEL_PCH) {
        swflag_put(d);
    }
    link_setup(d);
    nic_log("%s: reset done, PHY id 0x%04x at MDIO %u, waiting for a link (no DMA)\n", d->model, id1, e.phy_addr);
    return 0;
}

static int e1k_link(nic_dev_t *d, uint32_t *mbps)
{
    uint32_t st = nic_rd32(d, STATUS);
    if (st == 0xFFFFFFFF) {
        why(d, "STATUS reads 0xffffffff: the device is gone");
        return -1;
    }
    if (!(st & STATUS_LU)) {
        return 0;
    }
    uint32_t sp = (st >> STATUS_SPEED_SHIFT) & 3;
    *mbps = sp == 0 ? 10 : sp == 1 ? 100 : 1000;
    return 1;
}

/* ---- running ------------------------------------------------------------------------------------------------------ */

static int e1k_start(nic_dev_t *d)
{
    if (d->dma_size < 2 * RING * DESC || (d->dma_io & 0x7F)) {
        why(d, "the descriptor memory is too small or not 128-byte aligned");
        return -1;
    }
    e.rx = (volatile rx_desc_t *)d->dma;
    e.tx = (volatile tx_desc_t *)(d->dma + RING * DESC);
    memset(d->dma, 0, 2 * RING * DESC);
    e.rx_tail = e.rx_next = e.rx_n = 0;
    e.tx_tail = e.tx_next = e.tx_n = 0;
    uint64_t rx_io = d->dma_io, tx_io = d->dma_io + RING * DESC;

    nic_wr32(d, IMC, 0xFFFFFFFF);
    nic_wr32(d, CTRL, nic_rd32(d, CTRL) & ~CTRL_GIO_MASTER_DISABLE);
    /* the filters: the device's own MAC, the clients' MAC (the broker's: its DHCP answers come unicast to it),
     * broadcast */
    rar_write(d, 0, d->mac);
    if (mac_ok(d->client_mac) && memcmp(d->client_mac, d->mac, 6) != 0) {
        rar_write(d, 1, d->client_mac);
    }
    /* receive */
    nic_wr32(d, RDBAL, (uint32_t)rx_io);
    nic_wr32(d, RDBAH, (uint32_t)(rx_io >> 32));
    nic_wr32(d, RDLEN, RING * DESC);
    nic_wr32(d, RDH, 0);
    nic_wr32(d, RDT, 0);
    nic_wr32(d, RDTR, 0);
    /* transmit */
    nic_wr32(d, TDBAL, (uint32_t)tx_io);
    nic_wr32(d, TDBAH, (uint32_t)(tx_io >> 32));
    nic_wr32(d, TDLEN, RING * DESC);
    nic_wr32(d, TDH, 0);
    nic_wr32(d, TDT, 0);
    nic_wr32(d, TXDCTL, nic_rd32(d, TXDCTL) | (1u << 22) | (1u << 24)); /* bit 22 must be 1; GRAN: descriptors */
    nic_wr32(d, TIPG, 0x00602008);                                       /* IPGT 8, IPGR1 8, IPGR2 6 (copper) */
    if (nic_rd32(d, RDLEN) != RING * DESC || nic_rd32(d, TDLEN) != RING * DESC || nic_rd32(d, RDBAL) != (uint32_t)rx_io) {
        why(d, "the ring registers do not read back");
        return -1;
    }
    nic_wr32(d, TCTL, TCTL_EN | TCTL_PSP | TCTL_CT(0x0F) | TCTL_COLD(0x3F) | TCTL_RTLC);
    nic_wr32(d, RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC); /* BSIZE 00: 2048 bytes; no long packets */
    (void)nic_rd32(d, ICR);
    nic_wr32(d, IMS, ICR_TXDW | ICR_LSC | ICR_RXDMT0 | ICR_RXO | ICR_RXT0);
    e.running = true;
    return 0;
}

static int e1k_rx_give(nic_dev_t *d, uint64_t io)
{
    if (!e.running || e.rx_n >= RING - 1) {
        return -1;
    }
    volatile rx_desc_t *r = &e.rx[e.rx_tail];
    r->addr = io;
    r->length = 0;
    r->status = 0;
    r->errors = 0;
    e.rx_io[e.rx_tail] = io;
    e.rx_tail = (e.rx_tail + 1) % RING;
    e.rx_n++;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    nic_wr32(d, RDT, e.rx_tail);
    return 0;
}

static int e1k_rx_take(nic_dev_t *d, uint64_t *io, uint32_t *len)
{
    (void)d;
    if (!e.running || e.rx_n == 0) {
        return -1;
    }
    volatile rx_desc_t *r = &e.rx[e.rx_next];
    uint8_t st = r->status;
    if (!(st & RXD_DD)) {
        return -1;
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    uint32_t l = r->length;
    bool bad = !(st & RXD_EOP) || (r->errors & RXE_MASK) || l == 0 || l > NIC_BUF_SIZE;
    *io = e.rx_io[e.rx_next];
    *len = bad ? 0 : l;
    r->status = 0;
    e.rx_next = (e.rx_next + 1) % RING;
    e.rx_n--;
    return 0;
}

static int e1k_tx_put(nic_dev_t *d, uint64_t io, uint32_t len)
{
    if (!e.running || e.tx_n >= RING - 1 || len == 0 || len > 16288) {
        return -1;
    }
    volatile tx_desc_t *t = &e.tx[e.tx_tail];
    t->addr = io;
    t->length = (uint16_t)len;
    t->cso = 0;
    t->css = 0;
    t->special = 0;
    t->status = 0;
    t->cmd = TXD_EOP | TXD_IFCS | TXD_RS;
    e.tx_io[e.tx_tail] = io;
    e.tx_tail = (e.tx_tail + 1) % RING;
    e.tx_n++;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    nic_wr32(d, TDT, e.tx_tail);
    return 0;
}

static int e1k_tx_done(nic_dev_t *d, uint64_t *io)
{
    (void)d;
    if (!e.running || e.tx_n == 0) {
        return -1;
    }
    volatile tx_desc_t *t = &e.tx[e.tx_next];
    if (!(t->status & TXD_DD)) {
        return -1;
    }
    *io = e.tx_io[e.tx_next];
    t->status = 0;
    e.tx_next = (e.tx_next + 1) % RING;
    e.tx_n--;
    return 0;
}

static void e1k_stop(nic_dev_t *d)
{
    bool idle;
    e.running = false;
    bool done = quiesce_reset(d, &idle);
    if (!idle || !done) {
        nic_log("stop: bus master idle %s, reset %s\n", idle ? "yes" : "NOT reported", done ? "done" : "NOT finished");
    }
    rar_write(d, 0, d->mac);
    link_setup(d); /* back to watching the link, no rings */
}

static int e1k_drain(nic_dev_t *d, uint64_t *io, bool *is_tx)
{
    (void)d;
    if (e.running) {
        return -1;
    }
    if (e.rx_n) {
        *io = e.rx_io[e.rx_next];
        *is_tx = false;
        e.rx_next = (e.rx_next + 1) % RING;
        e.rx_n--;
        return 0;
    }
    if (e.tx_n) {
        *io = e.tx_io[e.tx_next];
        *is_tx = true;
        e.tx_next = (e.tx_next + 1) % RING;
        e.tx_n--;
        return 0;
    }
    return -1;
}

static void e1k_irq(nic_dev_t *d)
{
    (void)nic_rd32(d, ICR); /* read-to-clear; the PD then looks at the link and the rings */
}

const nic_drv_t nic_drv_e1000e = {
    .name = "e1000e",
    .match = e1k_match,
    .probe = e1k_probe,
    .link = e1k_link,
    .start = e1k_start,
    .rx_give = e1k_rx_give,
    .rx_take = e1k_rx_take,
    .tx_put = e1k_tx_put,
    .tx_done = e1k_tx_done,
    .stop = e1k_stop,
    .drain = e1k_drain,
    .irq = e1k_irq,
};
