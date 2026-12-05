/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * r8169_regs.h — the registers of the Realtek RTL8111/8168 PCIe gigabit controllers that nic/r8169/r8169.c uses:
 * offsets and bits from the public register descriptions of the RTL8169/8110 and RTL8111/8168 families (the
 * datasheets' "Register Descriptions" tables). Written for this driver; no code of other drivers is copied.
 * All offsets are in the MMIO BAR (BAR2 of the 8168: BAR0 is the same registers as I/O ports).
 */
#pragma once

/* ---- MAC registers -------------------------------------------------------------------------------------------- */
#define R_IDR0            0x00  /* 6 bytes: the station address, loaded from the EEPROM/eFuse at power-on */
#define R_MAR0            0x08  /* 8 bytes: multicast hash */
#define R_TX_DESC_LO      0x20  /* normal-priority TX descriptor ring, 256-byte aligned */
#define R_TX_DESC_HI      0x24
#define R_CHIP_CMD        0x37  /* u8 */
#define   CMD_RESET         0x10  /* self-clearing */
#define   CMD_RX_EN         0x08
#define   CMD_TX_EN         0x04
#define R_TX_POLL         0x38  /* u8 (8168) */
#define   TXPOLL_NPQ        0x40  /* normal-priority queue: descriptors to send */
#define R_INTR_MASK       0x3c  /* u16 */
#define R_INTR_STATUS     0x3e  /* u16, write 1 to clear */
#define   INT_RX_OK         0x0001
#define   INT_RX_ERR        0x0002
#define   INT_TX_OK         0x0004
#define   INT_TX_ERR        0x0008
#define   INT_RX_NO_DESC    0x0010
#define   INT_LINK_CHG      0x0020
#define R_TX_CONFIG       0x40  /* u32; bits 20..31 hold the hardware version (XID) */
#define   TXCFG_IFG_STD     (3u << 24)  /* the standard inter-frame gap */
#define   TXCFG_DMA_UNLIM   (7u << 8)   /* max DMA burst: unlimited */
#define   TXCFG_AUTO_FIFO   (1u << 7)   /* 8168E-VL and later */
#define   TXCFG_XID(v)      (((v) >> 20) & 0xfcf)
#define R_RX_CONFIG       0x44  /* u32 */
#define   RXCFG_ACCEPT_ALL_PHYS 0x01  /* promiscuous */
#define   RXCFG_ACCEPT_MY_PHYS  0x02
#define   RXCFG_ACCEPT_MCAST    0x04
#define   RXCFG_ACCEPT_BCAST    0x08
#define   RXCFG_ACCEPT_MASK     0x3f
#define   RXCFG_DMA_UNLIM       (7u << 8)
#define   RXCFG_EARLY_OFF       (1u << 11)
#define   RXCFG_MULTI_EN        (1u << 14)
#define   RXCFG_128_INT_EN      (1u << 15)
#define R_CFG9346         0x50  /* u8: config-register write lock */
#define   CFG9346_UNLOCK    0xc0
#define   CFG9346_LOCK      0x00
#define R_PHYAR           0x60  /* u32: the PHY's MII registers (8168B..F) */
#define   PHYAR_FLAG        0x80000000u
#define R_PHY_STATUS      0x6c  /* u8: the MAC's view of the PHY */
#define   PHYST_FULL_DUP    0x01
#define   PHYST_LINK        0x02
#define   PHYST_10          0x04
#define   PHYST_100         0x08
#define   PHYST_1000F       0x10
#define R_GPHY_OCP        0xb8  /* u32: the PHY through the OCP bus (8168G and later) */
#define   OCP_FLAG          0x80000000u
#define   OCP_STD_PHY_BASE  0xa400   /* MII register r of page 0 is OCP address 0xa400 + 2 r */
#define R_MCU             0xd3  /* u8 (8168G and later) */
#define   MCU_NOW_IS_OOB    0x80   /* the management firmware (DASH/OOB) owns the MAC */
#define   MCU_TX_EMPTY      0x20   /* the TX FIFO is empty */
#define   MCU_RX_EMPTY      0x10   /* the RX FIFO is empty */
#define R_RX_MAX_SIZE     0xda  /* u16 */
#define R_CPLUS_CMD       0xe0  /* u16 */
#define   CPCMD_RX_VLAN     0x0040
#define   CPCMD_RX_CSUM     0x0020
#define R_INTR_MITIGATE   0xe2  /* u16 */
#define R_RX_DESC_LO      0xe4  /* RX descriptor ring, 256-byte aligned */
#define R_RX_DESC_HI      0xe8
#define R_MAX_TX_PKT      0xec  /* u8 (8168): in 128-byte units */
#define   MAX_TX_PKT_DFLT   0x3f
#define R_MISC            0xf0  /* u32 (8168) */
#define   MISC_RXDV_GATED   (1u << 19)  /* 8168G and later: RX held off until cleared */

/* ---- descriptors (16 bytes: opts1, opts2, the buffer's physical address) --------------------------------------- */
#define DESC_OWN          0x80000000u  /* the NIC owns it */
#define DESC_EOR          0x40000000u  /* the last of the ring */
#define DESC_FS           0x20000000u  /* first segment of a frame */
#define DESC_LS           0x10000000u  /* last segment */
#define RXD_RES           0x00200000u  /* the frame has an error (CRC, runt, too long, FIFO) */
#define RXD_LEN_MASK      0x00003fffu  /* the length the NIC wrote, CRC included */
#define TXD_LEN_MASK      0x0000ffffu

/* ---- PCI configuration space ---------------------------------------------------------------------------------- */
#define PCI_VENDOR        0x00
#define PCI_DEVICE        0x02
#define PCI_COMMAND       0x04
#define   PCI_CMD_IO        0x0001
#define   PCI_CMD_MEM       0x0002
#define   PCI_CMD_MASTER    0x0004
#define   PCI_CMD_INTX_OFF  0x0400
#define PCI_CLASS_REV     0x08  /* class << 8 | revision */
#define PCI_BAR2          0x18

/* ---- the PHY's standard MII registers -------------------------------------------------------------------------- */
#define MII_BMCR          0x00
#define   BMCR_ANRESTART    0x0200
#define   BMCR_PDOWN        0x0800
#define   BMCR_ANENABLE     0x1000
#define MII_BMSR          0x01
#define MII_PHYID1        0x02
#define MII_PHYID2        0x03
#define REALTEK_PHYID1    0x001c  /* Realtek's OUI in PHYID1: every internal PHY of the 8111/8168 */
