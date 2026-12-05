/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * asix.h — USB Ethernet chips without a CDC function (docs/USBNET.md §8): ASIX AX88179/AX88179A/AX88178A
 * (gigabit) and AX88772/772A/772B (100 Mbit, the Apple USB Ethernet Adapter among them). Vendor control
 * requests, the chips' bulk framing, the VID:PID tables. Written from the chips' public register
 * descriptions and the observable behaviour of the adapters; no code taken from other drivers.
 *
 * Pure functions only (no usbh, no state beyond what the caller passes): the host test runs them on their
 * own and the driver (usbnet.c) drives the bring-up with them.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* --- AX88179 / AX88179A / AX88178A ------------------------------------------------------------------ */

/* Vendor requests (bmRequestType 0xC0 read / 0x40 write). ACCESS_MAC: wValue = register, wIndex = wLength =
 * size. ACCESS_PHY: wValue = the PHY's address (AX179_PHY_ADDR), wIndex = PHY register, 2 bytes. */
#define AX179_ACCESS_MAC 0x01
#define AX179_ACCESS_PHY 0x02
#define AX179_PHY_ADDR 0x03

#define AX179_PHYSICAL_LINK_STATUS 0x02 /* 1 byte: USB link speed */
#define AX179_USB_SS 0x04
#define AX179_USB_HS 0x02
#define AX179_RX_CTL 0x0B               /* 2 bytes */
#define AX179_RX_CTL_DROPCRCERR 0x0100
#define AX179_RX_CTL_IPE 0x0200         /* 2-byte pad in front of each frame (the IP header 4-aligned) */
#define AX179_RX_CTL_START 0x0080
#define AX179_RX_CTL_AP 0x0020
#define AX179_RX_CTL_AM 0x0010
#define AX179_RX_CTL_AB 0x0008
#define AX179_RX_CTL_AMALL 0x0002
#define AX179_RX_CTL_PRO 0x0001
#define AX179_NODE_ID 0x10              /* 6 bytes: the MAC */
#define AX179_MEDIUM_STATUS_MODE 0x22   /* 2 bytes */
#define AX179_MEDIUM_GIGAMODE 0x0001
#define AX179_MEDIUM_FULL_DUPLEX 0x0002
#define AX179_MEDIUM_EN_125MHZ 0x0008
#define AX179_MEDIUM_RXFLOW_CTRLEN 0x0010
#define AX179_MEDIUM_TXFLOW_CTRLEN 0x0020
#define AX179_MEDIUM_RECEIVE_EN 0x0100
#define AX179_MEDIUM_PS 0x0200          /* 100 Mbit */
#define AX179_MONITOR_MOD 0x24          /* 1 byte: wake-on-LAN monitor */
#define AX179_PHYPWR_RSTCTL 0x26        /* 2 bytes */
#define AX179_PHYPWR_RSTCTL_IPRL 0x0020 /* internal PHY out of reset */
#define AX179_RX_BULKIN_QCTRL 0x2E      /* 5 bytes: ctrl, timer lo, timer hi, size (KiB - 2), inter-frame gap */
#define AX179_CLK_SELECT 0x33           /* 1 byte */
#define AX179_CLK_SELECT_BCS 0x01
#define AX179_CLK_SELECT_ACS 0x02
#define AX179_RXCOE_CTL 0x34
#define AX179_TXCOE_CTL 0x35
#define AX179_PAUSE_WATERLVL_HIGH 0x54
#define AX179_PAUSE_WATERLVL_LOW 0x55

/* PHY registers: standard MII 0..5, and the speed/link status of the AX88179's PHY */
#define MII_BMCR 0x00
#define MII_BMSR 0x01
#define MII_PHYSID1 0x02
#define MII_PHYSID2 0x03
#define MII_ADVERTISE 0x04
#define MII_LPA 0x05
#define MII_BMCR_RESET 0x8000
#define MII_BMCR_ANENABLE 0x1000
#define MII_BMCR_ANRESTART 0x0200
#define MII_BMSR_LSTATUS 0x0004
#define MII_ADV_CSMA 0x0001
#define MII_ADV_10HALF 0x0020
#define MII_ADV_10FULL 0x0040
#define MII_ADV_100HALF 0x0080
#define MII_ADV_100FULL 0x0100
#define MII_ADV_PAUSE 0x0400
#define AX179_PHYSR 0x11
#define AX179_PHYSR_SPEED_MASK 0xC000
#define AX179_PHYSR_GIGA 0x8000
#define AX179_PHYSR_100 0x4000
#define AX179_PHYSR_FULL 0x2000
#define AX179_PHYSR_LINK 0x0400

/* RX header word (one per frame, in an array at the end of the transfer) */
#define AX179_RXHDR_LEN(h) (((h) >> 16) & 0x1FFF)
#define AX179_RXHDR_CRC_ERR (1u << 29)
#define AX179_RXHDR_DROP_ERR (1u << 31)
#define AX179_TX_HDR_LEN 8
#define AX179_TX_PAD_FLAG 0x80008000u

/* Our RX transfer buffer for the AX88179 (its aggregation): QCTRL size is chosen so the chip's largest
 * aggregate, (size + 2) KiB, stays at least one frame below it (asix_ax179_qctrl). 16 KiB =
 * USBH_DMA_MAX_ALLOC; the host writes no more than the buffer anyway (a longer transfer is a babble error,
 * not an overrun). */
#define AX179_RX_BUF_SIZE (16 * 1024)

/* --- AX88772 / 772A / 772B --------------------------------------------------------------------------- */

#define AX772_CMD_SET_SW_MII 0x06
#define AX772_CMD_READ_MII 0x07   /* wValue = PHY, wIndex = register, 2 bytes */
#define AX772_CMD_WRITE_MII 0x08
#define AX772_CMD_SET_HW_MII 0x0A
#define AX772_CMD_READ_EEPROM 0x0B /* wValue = word, 2 bytes */
#define AX772_CMD_READ_STATMNGSTS 0x09 /* 1 byte: chip code in bits 4..6 */
#define AX772_CHIPCODE_MASK 0x70
#define AX772_CHIPCODE_772 0x00       /* 0x10 AX88772A, 0x20 AX88772B/C */
#define AX772_CMD_WRITE_RX_CTL 0x10
#define AX772_CMD_READ_NODE_ID 0x13
#define AX772_CMD_WRITE_NODE_ID 0x14
#define AX772_CMD_READ_PHY_ID 0x19 /* 2 bytes: [0] secondary, [1] primary PHY address */
#define AX772_CMD_WRITE_MEDIUM 0x1B
#define AX772_CMD_WRITE_GPIOS 0x1F
#define AX772_CMD_SW_RESET 0x20
#define AX772_CMD_SW_PHY_SELECT 0x22

#define AX772_EMBEDDED_PHY 0x10
#define AX772_GPIO_RSE 0x80          /* reload serial EEPROM */
#define AX772_GPIO_RSE_GPO2 0xB0     /* reload serial EEPROM, GPO2 driven high and enabled (AX88772) */
#define AX772_PHYSEL_EMBEDDED 0x01
#define AX772_PHYSEL_SSEN 0x10       /* AX88772A/B: the PHY chosen by software */
#define AX772_SWRESET_CLEAR 0x00
#define AX772_SWRESET_PRL 0x08
#define AX772_SWRESET_IPRL 0x20
#define AX772_SWRESET_IPPD 0x40
#define AX772_RX_CTL_SO 0x0080
#define AX772_RX_CTL_AB 0x0008
#define AX772_RX_CTL_AMALL 0x0002
#define AX772_RX_CTL_PRO 0x0001       /* MFB bits 0: 2048-byte bulk-IN transfers */
#define AX772_MEDIUM_FD 0x0002
#define AX772_MEDIUM_AC 0x0004
#define AX772_MEDIUM_RFC 0x0010
#define AX772_MEDIUM_TFC 0x0020
#define AX772_MEDIUM_RE 0x0100
#define AX772_MEDIUM_PS 0x0200
#define AX772_ADVERTISE (MII_ADV_CSMA | MII_ADV_10HALF | MII_ADV_10FULL | MII_ADV_100HALF | MII_ADV_100FULL)
#define AX772_RX_XFER 2048  /* MFB 2048: the chip ends a bulk-IN transfer at 2048 bytes (a frame may continue) */

/* --- frames ----------------------------------------------------------------------------------------- */

/* Largest frame the chips hand over (VLAN-tagged 1514, or a frame with its FCS): longer ones are bad. Frames
 * of 1515..1518 bytes are passed on cut to 1514 (asix_rx_deliver): a 1514-byte frame with an FCS behind it
 * stays whole, a VLAN frame of that size is damaged either way. */
#define ASIX_RX_MAX_FRAME 1518

typedef void (*asix_deliver_t)(void *ctx, const uint8_t *frame, uint32_t len);

typedef struct asix_rx_stats {
    uint32_t frames;  /* handed to deliver */
    uint32_t dropped; /* CRC/drop flag set, runt, too long */
    uint32_t bad;     /* transfers (or the rest of one) thrown away: header out of bounds, checksum mismatch */
    uint32_t trimmed; /* 1515..1518-byte frames cut to 1514 */
} asix_rx_stats_t;

/* AX88179: one bulk-IN transfer. Layout: frames (each [2-byte pad][frame], 8-aligned), then an array of
 * cnt le32 headers at hdr_off, then the le32 trailer (cnt | hdr_off << 16) in the last 4 bytes. Returns the
 * frames delivered, or -1 when the trailer / header array is out of bounds (nothing delivered). Every
 * offset is checked against len. */
int asix_ax179_rx(const uint8_t *buf, uint32_t len, asix_deliver_t deliver, void *ctx, asix_rx_stats_t *st);

/* AX88179: the TX transfer for one frame into dst (room for len + 9 bytes): le32 len, le32 flags, the frame;
 * when header + frame is a multiple of mps, the pad flag and one pad byte (the chip ends a transfer on a
 * short packet). Returns the transfer length. */
uint32_t asix_ax179_tx(uint8_t *dst, const uint8_t *frame, uint32_t len, uint16_t mps);

/* AX88179: RX_BULKIN_QCTRL (5 bytes) for the link: aggregation up to (size + 2) KiB, below AX179_RX_BUF_SIZE. */
void asix_ax179_qctrl(uint16_t physr, uint8_t usb_link, uint8_t out[5]);
/* AX88179: MEDIUM_STATUS_MODE for the PHY status (receive enabled, flow control both ways). */
uint16_t asix_ax179_medium(uint16_t physr);
const char *asix_ax179_speed(uint16_t physr);

/* AX88772: frames run across bulk-IN transfers: [le32 header: len | ~len << 16][frame][pad to even], the
 * stream cut at 2048 bytes anywhere (inside a header too). The state carries a frame between transfers;
 * reset it after a failed transfer. */
typedef struct asix_ax772_rx {
    uint8_t frame[ASIX_RX_MAX_FRAME];
    uint32_t size;   /* the frame being collected */
    uint32_t have;   /* bytes of it so far */
    uint8_t hdr[4];
    uint8_t hdr_have;
    uint8_t pad;     /* pad byte still to skip */
    bool in_frame;
} asix_ax772_rx_t;

void asix_ax772_rx_reset(asix_ax772_rx_t *r);
/* Feed one transfer; returns the frames delivered, or -1 - delivered when a header was bad (the rest of the
 * transfer is dropped and the state resynchronises at the next transfer). */
int asix_ax772_rx(asix_ax772_rx_t *r, const uint8_t *buf, uint32_t len, asix_deliver_t deliver, void *ctx,
                  asix_rx_stats_t *st);
/* AX88772: TX transfer (room for len + 8): le32 header, the frame, and 0xffff0000 when header + frame is a
 * multiple of mps. Returns the length. */
uint32_t asix_ax772_tx(uint8_t *dst, const uint8_t *frame, uint32_t len, uint16_t mps);
/* AX88772: medium mode from what both sides advertise (MII ADVERTISE & LPA). */
uint16_t asix_ax772_medium(uint16_t adv, uint16_t lpa);
const char *asix_ax772_speed(uint16_t adv, uint16_t lpa);

/* A MAC from the chip is used unless it is all zeros, all ones or multicast. */
bool asix_mac_ok(const uint8_t mac[6]);

/* --- which chip ---------------------------------------------------------------------------------------- */

enum asix_chip {
    CHIP_NONE = 0,
    CHIP_AX88179 = 1,     /* AX88179, AX88179A, AX88178A */
    CHIP_AX88772 = 2,     /* AX88772, AX88772A: MAC in NODE_ID */
    CHIP_AX88772B = 3,    /* AX88772B/C: MAC in the EEPROM (words 4..6) */
    CHIP_RTL815X = 4,     /* Realtek RTL8152/8153 in vendor mode: known, no driver yet (refused with a line) */
};

typedef struct usbnet_chip {
    uint16_t vid, pid;
    uint8_t chip;         /* enum asix_chip */
    const char *name;
} usbnet_chip_t;

/* The table entry for vid:pid, NULL if none. */
const usbnet_chip_t *usbnet_chip_lookup(uint16_t vid, uint16_t pid);
