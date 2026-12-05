/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: Intel I350 / 82576 driver, see igb.h. */
#include "igb.h"
#include "fmt.h"
#include <string.h>

/* ---- PCI configuration space (the function's ECAM page) */
#define PCI_VENDOR 0x00
#define PCI_DEVICE 0x02
#define PCI_COMMAND 0x04
#define PCI_COMMAND_MEM 0x0002
#define PCI_COMMAND_MASTER 0x0004
#define PCI_COMMAND_INTX_OFF 0x0400
#define PCI_STATUS 0x06
#define PCI_STATUS_CAPS 0x0010
#define PCI_BAR0 0x10
#define PCI_CAP_PTR 0x34
#define PCI_CAP_MSIX 0x11
#define PCI_ID_INTEL 0x8086
#define PCI_ID_82576 0x10c9
#define PCI_ID_I350 0x1521

/* ---- device registers (same offsets on the 82576 and the I350) */
#define R_CTRL 0x0000
#define CTRL_GIO_MASTER_DISABLE (1u << 2)
#define CTRL_SLU (1u << 6)
#define CTRL_FRCSPD (1u << 11)
#define CTRL_FRCDPX (1u << 12)
#define CTRL_RST (1u << 26)
#define CTRL_RFCE (1u << 27)
#define CTRL_TFCE (1u << 28)
#define CTRL_PHY_RST (1u << 31)
#define R_STATUS 0x0008
#define STATUS_FD (1u << 0)
#define STATUS_LU (1u << 1)
#define STATUS_LAN_ID(s) (((s) >> 2) & 3)
#define STATUS_SPEED(s) (((s) >> 6) & 3)
#define STATUS_GIO_MASTER_ENABLE (1u << 19)
#define R_EEC 0x0010
#define EEC_AUTO_RD (1u << 9)
#define R_EERD 0x0014
#define R_CTRL_EXT 0x0018
#define CTRL_EXT_DRV_LOAD (1u << 28)
#define R_MDIC 0x0020
#define MDIC_REG_SHIFT 16
#define MDIC_PHY_SHIFT 21
#define MDIC_OP_WRITE (1u << 26)
#define MDIC_OP_READ (2u << 26)
#define MDIC_READY (1u << 28)
#define MDIC_ERROR (1u << 30)
#define R_RCTL 0x0100
#define RCTL_EN (1u << 1)
#define RCTL_BAM (1u << 15)
#define RCTL_SECRC (1u << 26)
#define R_TCTL 0x0400
#define TCTL_EN (1u << 1)
#define TCTL_PSP (1u << 3)
#define TCTL_CT_MASK (0xffu << 4)
#define R_ICR 0x1500
#define R_IMC 0x150c
#define R_GPIE 0x1514
#define GPIE_NSICR (1u << 0)
#define GPIE_MSIX_MODE (1u << 4)
#define GPIE_EIAME (1u << 30)
#define GPIE_PBA (1u << 31)
#define R_EICS 0x1520
#define R_EIMS 0x1524
#define R_EIMC 0x1528
#define R_EIAC 0x152c
#define R_EIAM 0x1530
#define R_EICR 0x1580
#define R_IVAR0 0x1700
#define R_IVAR_MISC 0x1740
#define IVAR_VALID 0x80u
#define R_CRCERRS 0x4000
#define R_MPC 0x4010
#define R_RNBC 0x40a0
#define R_MTA 0x5200
#define R_RAL0 0x5400
#define R_RAH0 0x5404
#define RAH_AV (1u << 31)
#define R_SWSM 0x5b50
#define SWSM_SMBI (1u << 0)
#define SWSM_SWESMBI (1u << 1)
#define R_SW_FW_SYNC 0x5b5c
#define R_RDBAL 0xc000
#define R_RDBAH 0xc004
#define R_RDLEN 0xc008
#define R_SRRCTL 0xc00c
#define SRRCTL_BSIZEPKT_2K 2u
#define SRRCTL_DESCTYPE_ADV_ONEBUF (1u << 25)
#define SRRCTL_DROP_EN (1u << 31)
#define R_RDH 0xc010
#define R_RDT 0xc018
#define R_RXDCTL 0xc028
#define R_TDBAL 0xe000
#define R_TDBAH 0xe004
#define R_TDLEN 0xe008
#define R_TDH 0xe010
#define R_TDT 0xe018
#define R_TXDCTL 0xe028
#define XDCTL_WTHRESH_1 (1u << 16)
#define XDCTL_ENABLE (1u << 25)

/* IEEE 802.3 clause 22 PHY registers; the internal PHY answers at address 1 on both chips */
#define PHY_ADDR 1u
#define PHY_BMCR 0
#define BMCR_RESTART_AN 0x0200
#define BMCR_ISOLATE 0x0400
#define BMCR_PDOWN 0x0800
#define BMCR_ANENABLE 0x1000
#define BMCR_LOOPBACK 0x4000
#define PHY_ID1 2
#define PHY_ID2 3

/* advanced receive descriptor: what software writes, and what the device writes back over it */
struct rx_desc {
    union {
        struct { uint64_t pkt_addr, hdr_addr; } read;
        struct { uint32_t info, rss; uint32_t status_error; uint16_t length, vlan; } wb;
    };
};
#define RXD_STAT_DD (1u << 0)
#define RXD_STAT_EOP (1u << 1)
#define RXD_ERR_RXE (1u << 31)

/* advanced transmit data descriptor */
struct tx_desc {
    uint64_t addr;
    uint32_t cmd_type_len;
    uint32_t olinfo_status;
};
#define TXD_DTYP_DATA (3u << 20)
#define TXD_CMD_EOP (1u << 24)
#define TXD_CMD_IFCS (1u << 25)
#define TXD_CMD_RS (1u << 27)
#define TXD_CMD_DEXT (1u << 29)
#define TXD_STAT_DD (1u << 0)
#define TXD_PAYLEN_SHIFT 14

_Static_assert(sizeof(struct rx_desc) == 16 && sizeof(struct tx_desc) == 16, "descriptor size");
_Static_assert(IGB_NDESC % 8 == 0 && IGB_NDESC * 16 <= 0x1000, "ring fits its page");

static inline uint32_t rd(struct igb *d, uint32_t reg) { return *(volatile uint32_t *)(d->regs + reg); }
static inline void wr(struct igb *d, uint32_t reg, uint32_t v) { *(volatile uint32_t *)(d->regs + reg) = v; }
static inline uint16_t cfg16(struct igb *d, uint32_t off) { return *(volatile uint16_t *)(d->cfg + off); }
static inline uint32_t cfg32(struct igb *d, uint32_t off) { return *(volatile uint32_t *)(d->cfg + off); }
static inline void cfg16w(struct igb *d, uint32_t off, uint16_t v) { *(volatile uint16_t *)(d->cfg + off) = v; }

static inline volatile struct rx_desc *rx_ring(struct igb *d) { return (volatile struct rx_desc *)(d->dma + IGB_DMA_RX_RING); }
static inline volatile struct tx_desc *tx_ring(struct igb *d) { return (volatile struct tx_desc *)(d->dma + IGB_DMA_TX_RING); }

/* Poll until (reg & mask) == want; false after timeout_us. */
static bool wait_reg(struct igb *d, uint32_t reg, uint32_t mask, uint32_t want, uint64_t timeout_us)
{
    for (uint64_t end = d->now_us() + timeout_us;;) {
        if ((rd(d, reg) & mask) == want) return true;
        if (d->now_us() >= end) return false;
        d->delay_us(50);
    }
}

const char *igb_err_str(int err)
{
    switch (err) {
    case IGB_OK: return "ok";
    case IGB_E_NO_DEVICE: return "no supported NIC at the configured PCI address";
    case IGB_E_BAR0: return "the NIC's BAR0 is not where this image maps it";
    case IGB_E_RESET: return "the NIC did not come out of reset";
    case IGB_E_MAC: return "no valid MAC address";
    case IGB_E_QUEUE: return "a queue did not start or stop";
    default: return "unknown error";
    }
}

/* ------------------------------------------------------------------ PHY (MDIO) */

/* The MDIO bus is shared with the manageability firmware (BMC pass-through): take the software /
 * firmware semaphore for our port's PHY around every access, as the datasheet requires. */
static bool swsm_get(struct igb *d)
{
    for (uint64_t end = d->now_us() + 100000; d->now_us() < end; d->delay_us(50)) {
        if (rd(d, R_SWSM) & SWSM_SMBI) continue; /* somebody else's; reading it clear also sets it: ours */
        for (end = d->now_us() + 100000; d->now_us() < end; d->delay_us(50)) {
            wr(d, R_SWSM, rd(d, R_SWSM) | SWSM_SWESMBI);
            if (rd(d, R_SWSM) & SWSM_SWESMBI) return true;
        }
        wr(d, R_SWSM, rd(d, R_SWSM) & ~(SWSM_SMBI | SWSM_SWESMBI));
        return false;
    }
    return false;
}
static void swsm_put(struct igb *d) { wr(d, R_SWSM, rd(d, R_SWSM) & ~(SWSM_SMBI | SWSM_SWESMBI)); }

static uint32_t phy_sync_bit(struct igb *d)
{
    static const uint32_t bit[4] = { 1u << 1, 1u << 2, 1u << 5, 1u << 6 }; /* PHY0..PHY3 */
    return bit[STATUS_LAN_ID(rd(d, R_STATUS))];
}

static bool phy_acquire(struct igb *d)
{
    uint32_t m = phy_sync_bit(d);
    for (uint64_t end = d->now_us() + 1000000; d->now_us() < end;) {
        if (!swsm_get(d)) return false;
        uint32_t sync = rd(d, R_SW_FW_SYNC);
        if (!(sync & (m | m << 16))) {
            wr(d, R_SW_FW_SYNC, sync | m);
            swsm_put(d);
            return true;
        }
        swsm_put(d);
        d->delay_us(5000); /* firmware (or a stale owner) has it */
    }
    return false;
}

static void phy_release(struct igb *d)
{
    if (!swsm_get(d)) return;
    wr(d, R_SW_FW_SYNC, rd(d, R_SW_FW_SYNC) & ~phy_sync_bit(d));
    swsm_put(d);
}

static int mdio(struct igb *d, uint32_t op, unsigned reg, uint16_t val)
{
    wr(d, R_MDIC, val | reg << MDIC_REG_SHIFT | PHY_ADDR << MDIC_PHY_SHIFT | op);
    if (!wait_reg(d, R_MDIC, MDIC_READY, MDIC_READY, 20000)) return -1;
    uint32_t v = rd(d, R_MDIC);
    return (v & MDIC_ERROR) ? -1 : (int)(v & 0xffff);
}

/* Whatever ran before us (firmware PXE, Linux shutting down) may have left the PHY powered down,
 * isolated or without auto-negotiation: power it up and restart auto-negotiation (10/100/1000,
 * the advertisement registers keep their EEPROM defaults). */
static void phy_start(struct igb *d)
{
    struct nl_line l = { .n = 0 };
    if (!phy_acquire(d)) {
        d->log("netlog: PHY semaphore busy, PHY left as it is");
        return;
    }
    int id1 = mdio(d, MDIC_OP_READ, PHY_ID1, 0), id2 = mdio(d, MDIC_OP_READ, PHY_ID2, 0);
    int bmcr = mdio(d, MDIC_OP_READ, PHY_BMCR, 0);
    int wrote = -1;
    if (bmcr >= 0) {
        uint16_t v = (uint16_t)((bmcr & ~(BMCR_PDOWN | BMCR_ISOLATE | BMCR_LOOPBACK)) | BMCR_ANENABLE | BMCR_RESTART_AN);
        wrote = mdio(d, MDIC_OP_WRITE, PHY_BMCR, v);
    }
    phy_release(d);
    ln_s(&l, "netlog: PHY id ");
    if (id1 < 0 || id2 < 0) ln_s(&l, "unreadable"); else { ln_x(&l, (uint64_t)id1, 4); ln_c(&l, ':'); ln_x(&l, (uint64_t)id2, 4); }
    ln_s(&l, ", control ");
    if (bmcr < 0) ln_s(&l, "unreadable (PHY left as it is)");
    else { ln_x(&l, (uint64_t)bmcr, 4); ln_s(&l, wrote < 0 ? ", restart of auto-negotiation FAILED" : ", auto-negotiation restarted"); }
    ln_c(&l, 0);
    d->log(l.s);
}

/* ------------------------------------------------------------------ bring-up */

static bool mac_valid(const uint8_t m[6])
{
    uint8_t all_or = 0, all_and = 0xff;
    for (int i = 0; i < 6; i++) { all_or |= m[i]; all_and &= m[i]; }
    return all_or != 0 && all_and != 0xff && !(m[0] & 1);
}

static bool read_mac(struct igb *d)
{
    uint32_t ral = rd(d, R_RAL0), rah = rd(d, R_RAH0);
    for (int i = 0; i < 4; i++) d->mac[i] = (uint8_t)(ral >> (8 * i));
    d->mac[4] = (uint8_t)rah;
    d->mac[5] = (uint8_t)(rah >> 8);
    if ((rah & RAH_AV) && mac_valid(d->mac)) return true;
    /* the device did not load it: read the first three EEPROM words ourselves */
    for (unsigned w = 0; w < 3; w++) {
        wr(d, R_EERD, w << 2 | 1);
        if (!wait_reg(d, R_EERD, 2, 2, 100000)) return false;
        uint32_t v = rd(d, R_EERD) >> 16;
        d->mac[2 * w] = (uint8_t)v;
        d->mac[2 * w + 1] = (uint8_t)(v >> 8);
    }
    d->mac[5] = (uint8_t)(d->mac[5] + STATUS_LAN_ID(rd(d, R_STATUS))); /* one base address per card */
    if (!mac_valid(d->mac)) return false;
    wr(d, R_RAL0, (uint32_t)d->mac[0] | (uint32_t)d->mac[1] << 8 | (uint32_t)d->mac[2] << 16 | (uint32_t)d->mac[3] << 24);
    wr(d, R_RAH0, (uint32_t)d->mac[4] | (uint32_t)d->mac[5] << 8 | RAH_AV);
    return true;
}

static void irqs_off(struct igb *d)
{
    wr(d, R_IMC, 0xffffffff);
    wr(d, R_EIMC, 0xffffffff);
    wr(d, R_EIAC, 0);
    (void)rd(d, R_ICR);
    (void)rd(d, R_EICR);
}

int igb_init(struct igb *d)
{
    struct nl_line l = { .n = 0 };

    /* 1. Is it our device, and is its BAR0 the memory this image maps? Nothing is written before. */
    uint16_t vendor = cfg16(d, PCI_VENDOR);
    d->device_id = cfg16(d, PCI_DEVICE);
    uint32_t bar0 = cfg32(d, PCI_BAR0);
    ln_s(&l, "netlog: PCI id "); ln_x(&l, vendor, 4); ln_c(&l, ':'); ln_x(&l, d->device_id, 4);
    ln_s(&l, ", BAR0 "); ln_x(&l, bar0 & ~0xfu, 8); ln_c(&l, 0);
    d->log(l.s);
    if (vendor != PCI_ID_INTEL || (d->device_id != PCI_ID_I350 && d->device_id != PCI_ID_82576)) return IGB_E_NO_DEVICE;
    d->is_i350 = d->device_id == PCI_ID_I350;
    if ((bar0 & 1) || (bar0 & ~0xfull) != d->bar0_phys) return IGB_E_BAR0;
    cfg16w(d, PCI_COMMAND, (uint16_t)((cfg16(d, PCI_COMMAND) | PCI_COMMAND_MEM | PCI_COMMAND_INTX_OFF) & ~PCI_COMMAND_MASTER));

    /* 2. Quiesce: no interrupts, no receive, no new DMA; wait for DMA in flight; software reset. */
    irqs_off(d);
    wr(d, R_RCTL, 0);
    wr(d, R_TCTL, TCTL_PSP);
    wr(d, R_CTRL, rd(d, R_CTRL) | CTRL_GIO_MASTER_DISABLE);
    (void)wait_reg(d, R_STATUS, STATUS_GIO_MASTER_ENABLE, 0, 100000);
    wr(d, R_CTRL, rd(d, R_CTRL) | CTRL_RST);
    d->delay_us(3000); /* the datasheets ask for >= 1 ms before the first access after RST */
    if (!wait_reg(d, R_CTRL, CTRL_RST, 0, 500000)) return IGB_E_RESET;
    if (!wait_reg(d, R_EEC, EEC_AUTO_RD, EEC_AUTO_RD, 250000)) d->log("netlog: EEPROM auto-read not reported done, continuing");
    irqs_off(d);

    /* 3. MAC address, filters, link. */
    if (!read_mac(d)) return IGB_E_MAC;
    for (unsigned i = 0; i < 128; i++) wr(d, R_MTA + 4 * i, 0);
    wr(d, R_CTRL_EXT, rd(d, R_CTRL_EXT) | CTRL_EXT_DRV_LOAD); /* tell the firmware a driver owns the port */
    uint32_t ctrl = rd(d, R_CTRL);
    ctrl |= CTRL_SLU;
    ctrl &= ~(CTRL_FRCSPD | CTRL_FRCDPX | CTRL_RFCE | CTRL_TFCE | CTRL_PHY_RST | CTRL_RST | CTRL_GIO_MASTER_DISABLE);
    wr(d, R_CTRL, ctrl);
    phy_start(d);

    /* 4. Rings. The queues must be off while their base and length change. */
    memset(d->dma + IGB_DMA_RX_RING, 0, 0x1000);
    memset(d->dma + IGB_DMA_TX_RING, 0, 0x1000);
    uint64_t rx_buf_iova = d->dma_iova + IGB_DMA_RX_BUF;
    if (d->dma_fault_test) rx_buf_iova += 0x40000000ull; /* far outside what the IOSpace maps */
    for (unsigned i = 0; i < IGB_NDESC; i++) {
        rx_ring(d)[i].read.pkt_addr = rx_buf_iova + (uint64_t)i * IGB_BUF;
        rx_ring(d)[i].read.hdr_addr = 0;
    }
    wr(d, R_RXDCTL, 0);
    wr(d, R_TXDCTL, 0);
    if (!wait_reg(d, R_RXDCTL, XDCTL_ENABLE, 0, 100000) || !wait_reg(d, R_TXDCTL, XDCTL_ENABLE, 0, 100000)) return IGB_E_QUEUE;

    uint64_t rx_iova = d->dma_iova + IGB_DMA_RX_RING, tx_iova = d->dma_iova + IGB_DMA_TX_RING;
    wr(d, R_RDBAL, (uint32_t)rx_iova);
    wr(d, R_RDBAH, (uint32_t)(rx_iova >> 32));
    wr(d, R_RDLEN, IGB_NDESC * 16);
    wr(d, R_SRRCTL, SRRCTL_BSIZEPKT_2K | SRRCTL_DESCTYPE_ADV_ONEBUF | SRRCTL_DROP_EN);
    wr(d, R_RDH, 0);
    wr(d, R_RDT, 0);
    wr(d, R_TDBAL, (uint32_t)tx_iova);
    wr(d, R_TDBAH, (uint32_t)(tx_iova >> 32));
    wr(d, R_TDLEN, IGB_NDESC * 16);
    wr(d, R_TDH, 0);
    wr(d, R_TDT, 0);
    d->rx_next = d->tx_tail = d->tx_clean = 0;

    /* 5. DMA is needed from here on: bus mastering on, then the queues, then receive and transmit. */
    cfg16w(d, PCI_COMMAND, (uint16_t)(cfg16(d, PCI_COMMAND) | PCI_COMMAND_MEM | PCI_COMMAND_MASTER | PCI_COMMAND_INTX_OFF));
    wr(d, R_RXDCTL, XDCTL_ENABLE | XDCTL_WTHRESH_1);
    wr(d, R_TXDCTL, XDCTL_ENABLE | XDCTL_WTHRESH_1);
    if (!wait_reg(d, R_RXDCTL, XDCTL_ENABLE, XDCTL_ENABLE, 100000) ||
        !wait_reg(d, R_TXDCTL, XDCTL_ENABLE, XDCTL_ENABLE, 100000)) return IGB_E_QUEUE;
    wr(d, R_RDT, IGB_NDESC - 1); /* after the enable: all descriptors but one belong to the device */
    wr(d, R_RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC); /* our MAC + broadcast, 2 KiB buffers, FCS stripped */
    wr(d, R_TCTL, (rd(d, R_TCTL) & ~TCTL_CT_MASK) | TCTL_EN | TCTL_PSP | (0x0fu << 4));
    igb_stats(d); /* clear-on-read counters start from here */
    d->hw_missed = d->hw_crc_err = d->hw_rx_no_buf = 0;
    return IGB_OK;
}

bool igb_link(struct igb *d, unsigned *speed, bool *full_duplex)
{
    static const unsigned mbps[4] = { 10, 100, 1000, 1000 };
    uint32_t s = rd(d, R_STATUS);
    if (s == 0xffffffff || !(s & STATUS_LU)) return false; /* all ones: the device fell off the bus */
    if (speed) *speed = mbps[STATUS_SPEED(s)];
    if (full_duplex) *full_duplex = s & STATUS_FD;
    return true;
}

void igb_stats(struct igb *d)
{
    d->hw_crc_err += rd(d, R_CRCERRS);
    d->hw_missed += rd(d, R_MPC);
    d->hw_rx_no_buf += rd(d, R_RNBC);
}

/* ------------------------------------------------------------------ data path */

size_t igb_rx(struct igb *d, uint8_t *dst, size_t cap)
{
    volatile struct rx_desc *r = &rx_ring(d)[d->rx_next];
    uint32_t st = r->wb.status_error;
    if (!(st & RXD_STAT_DD)) return 0;
    size_t len = r->wb.length; /* read once: the device owns this memory until we re-arm */
    size_t n = 0;
    if ((st & RXD_STAT_EOP) && !(st & RXD_ERR_RXE) && len >= 14 && len <= IGB_BUF && len <= cap) {
        memcpy(dst, d->dma + IGB_DMA_RX_BUF + (size_t)d->rx_next * IGB_BUF, len);
        n = len;
        d->rx_ok++;
    } else {
        d->rx_bad++;
    }
    uint64_t base = d->dma_iova + IGB_DMA_RX_BUF;
    if (d->dma_fault_test) base += 0x40000000ull;
    r->read.pkt_addr = base + (uint64_t)d->rx_next * IGB_BUF;
    r->read.hdr_addr = 0; /* also clears DD */
    wr(d, R_RDT, d->rx_next);
    d->rx_next = (d->rx_next + 1) % IGB_NDESC;
    return n ? n : (size_t)-1; /* -1: a descriptor was consumed but its frame dropped */
}

static void tx_reclaim(struct igb *d)
{
    while (d->tx_clean != d->tx_tail && (tx_ring(d)[d->tx_clean].olinfo_status & TXD_STAT_DD)) {
        d->tx_clean = (d->tx_clean + 1) % IGB_NDESC;
        d->tx_ok++;
    }
}

bool igb_tx(struct igb *d, const uint8_t *frame, size_t len)
{
    tx_reclaim(d);
    unsigned next = (d->tx_tail + 1) % IGB_NDESC;
    if (len < 14 || len > 1514 || next == d->tx_clean) {
        d->tx_full++;
        return false;
    }
    uint8_t *buf = d->dma + IGB_DMA_TX_BUF + (size_t)d->tx_tail * IGB_BUF;
    memcpy(buf, frame, len);
    if (len < 60) { memset(buf + len, 0, 60 - len); len = 60; }
    volatile struct tx_desc *t = &tx_ring(d)[d->tx_tail];
    t->addr = d->dma_iova + IGB_DMA_TX_BUF + (uint64_t)d->tx_tail * IGB_BUF;
    t->olinfo_status = (uint32_t)len << TXD_PAYLEN_SHIFT;
    t->cmd_type_len = (uint32_t)len | TXD_DTYP_DATA | TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS | TXD_CMD_DEXT;
    d->tx_tail = next;
    wr(d, R_TDT, next);
    return true;
}

unsigned igb_tx_room(struct igb *d)
{
    tx_reclaim(d);
    return (d->tx_clean + IGB_NDESC - d->tx_tail - 1) % IGB_NDESC;
}

bool igb_tx_idle(struct igb *d)
{
    tx_reclaim(d);
    return d->tx_clean == d->tx_tail;
}

/* ------------------------------------------------------------------ MSI-X (self-test only) */

void igb_msix_enable(struct igb *d, volatile uint8_t *msix, unsigned cpu_vector)
{
    volatile uint32_t *e = (volatile uint32_t *)msix; /* entry 0: address low, high, data, control */
    e[0] = 0xfee00000u; /* local APIC of CPU 0, fixed delivery, edge */
    e[1] = 0;
    e[2] = cpu_vector;
    e[3] = 0;           /* not masked */
    if (cfg16(d, PCI_STATUS) & PCI_STATUS_CAPS) {
        uint8_t p = d->cfg[PCI_CAP_PTR] & 0xfc;
        for (int i = 0; i < 48 && p >= 0x40; i++) {
            if (d->cfg[p] == PCI_CAP_MSIX) {
                cfg16w(d, p + 2u, (uint16_t)((cfg16(d, p + 2u) | 0x8000) & ~0x4000)); /* enable, function mask off */
                break;
            }
            p = d->cfg[p + 1u] & 0xfc;
        }
    }
    wr(d, R_GPIE, GPIE_MSIX_MODE | GPIE_NSICR | GPIE_EIAME | GPIE_PBA);
    wr(d, R_IVAR0, IVAR_VALID | IVAR_VALID << 8); /* RX queue 0 and TX queue 0 -> entry 0 */
    wr(d, R_IVAR_MISC, IVAR_VALID << 8);          /* every other cause -> entry 0 */
    wr(d, R_EIAC, 1);
    wr(d, R_EIAM, 1);
    wr(d, R_EIMS, 1);
}

void igb_msix_kick(struct igb *d) { wr(d, R_EICS, 1); }
void igb_msix_rearm(struct igb *d) { wr(d, R_EIMS, 1); }
