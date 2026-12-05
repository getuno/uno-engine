/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * asix.c — see asix.h. The framing of the ASIX chips and the table of adapters we know by VID:PID.
 */
#include "asix.h"
#include "usb_desc.h"

#include <string.h>

#define ETH_HDR 14
#define ETH_MAX 1514

_Static_assert((12 + 2) * 1024 + 1536 <= AX179_RX_BUF_SIZE, "AX88179 aggregate must stay a frame below the buffer");

static void rx_deliver(const uint8_t *f, uint32_t len, asix_deliver_t deliver, void *ctx, asix_rx_stats_t *st)
{
    if (len < ETH_HDR || len > ASIX_RX_MAX_FRAME) {
        st->dropped++;
        return;
    }
    if (len > ETH_MAX) {
        st->trimmed++;
        len = ETH_MAX;
    }
    st->frames++;
    deliver(ctx, f, len);
}

/* --- AX88179 ------------------------------------------------------------------------------------------ */

int asix_ax179_rx(const uint8_t *buf, uint32_t len, asix_deliver_t deliver, void *ctx, asix_rx_stats_t *st)
{
    if (len == 0) {
        return 0;
    }
    if (len < 4) {
        st->bad++;
        return -1;
    }
    uint32_t trailer = usb_le32(buf + len - 4);
    uint32_t cnt = trailer & 0xFFFF, hdr_off = trailer >> 16;
    uint32_t body = len - 4;
    /* the header array lies inside the transfer, in front of the trailer; frames lie in front of it */
    if (cnt == 0 || hdr_off > body || cnt > (body - hdr_off) / 4) {
        st->bad++;
        return -1;
    }
    uint32_t pos = 0;
    int n = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        uint32_t h = usb_le32(buf + hdr_off + 4 * i);
        uint32_t plen = AX179_RXHDR_LEN(h); /* the 2-byte pad included */
        if (plen == 0) {
            continue; /* an empty header (alignment): no data behind it */
        }
        if (plen > hdr_off - pos) {
            st->bad++;
            return -1 - n;
        }
        if ((h & (AX179_RXHDR_CRC_ERR | AX179_RXHDR_DROP_ERR)) || plen < 2 + ETH_HDR) {
            st->dropped++;
        } else {
            uint32_t before = st->frames;
            rx_deliver(buf + pos + 2, plen - 2, deliver, ctx, st);
            n += (int)(st->frames - before);
        }
        uint32_t step = (plen + 7) & ~7u;
        pos = step > hdr_off - pos ? hdr_off : pos + step;
    }
    return n;
}

uint32_t asix_ax179_tx(uint8_t *dst, const uint8_t *frame, uint32_t len, uint16_t mps)
{
    uint32_t total = AX179_TX_HDR_LEN + len;
    uint32_t flags = 0;
    bool pad = mps != 0 && total % mps == 0;
    if (pad) {
        flags |= AX179_TX_PAD_FLAG;
    }
    usb_put_le32(dst, len);
    usb_put_le32(dst + 4, flags);
    memcpy(dst + AX179_TX_HDR_LEN, frame, len);
    if (pad) {
        dst[total++] = 0;
    }
    return total;
}

void asix_ax179_qctrl(uint16_t physr, uint8_t usb_link, uint8_t out[5])
{
    /* aggregation timer by link, size 12: (12 + 2) KiB per transfer at most, below AX179_RX_BUF_SIZE */
    static const uint8_t q[4][5] = {
        { 7, 0x4F, 0x00, 12, 0xFF }, /* gigabit over USB 3 */
        { 7, 0x20, 0x03, 12, 0xFF }, /* gigabit over USB 2 */
        { 7, 0xAE, 0x07, 12, 0xFF }, /* 100 Mbit over USB 2/3 */
        { 7, 0xCC, 0x4C, 12, 0x08 }, /* 10 Mbit, or full speed USB */
    };
    int i = 3;
    uint16_t sp = physr & AX179_PHYSR_SPEED_MASK;
    if (sp == AX179_PHYSR_GIGA) {
        i = (usb_link & AX179_USB_SS) ? 0 : (usb_link & AX179_USB_HS) ? 1 : 3;
    } else if (sp == AX179_PHYSR_100) {
        i = (usb_link & (AX179_USB_SS | AX179_USB_HS)) ? 2 : 3;
    }
    memcpy(out, q[i], 5);
}

uint16_t asix_ax179_medium(uint16_t physr)
{
    uint16_t mode = AX179_MEDIUM_RECEIVE_EN | AX179_MEDIUM_TXFLOW_CTRLEN | AX179_MEDIUM_RXFLOW_CTRLEN;
    uint16_t sp = physr & AX179_PHYSR_SPEED_MASK;
    if (sp == AX179_PHYSR_GIGA) {
        mode |= AX179_MEDIUM_GIGAMODE | AX179_MEDIUM_EN_125MHZ;
    } else if (sp == AX179_PHYSR_100) {
        mode |= AX179_MEDIUM_PS;
    }
    if (physr & AX179_PHYSR_FULL) {
        mode |= AX179_MEDIUM_FULL_DUPLEX;
    }
    return mode;
}

const char *asix_ax179_speed(uint16_t physr)
{
    uint16_t sp = physr & AX179_PHYSR_SPEED_MASK;
    bool full = (physr & AX179_PHYSR_FULL) != 0;
    if (sp == AX179_PHYSR_GIGA) {
        return full ? "1 Gbit/s" : "1 Gbit/s half duplex";
    }
    if (sp == AX179_PHYSR_100) {
        return full ? "100 Mbit/s" : "100 Mbit/s half duplex";
    }
    return full ? "10 Mbit/s" : "10 Mbit/s half duplex";
}

/* --- AX88772 ------------------------------------------------------------------------------------------ */

static bool ax772_hdr_ok(uint32_t h)
{
    uint32_t size = h & 0x7FF;
    return ((~h >> 16) & 0x7FF) == size && size >= ETH_HDR && size <= ASIX_RX_MAX_FRAME;
}

void asix_ax772_rx_reset(asix_ax772_rx_t *r)
{
    r->size = 0;
    r->have = 0;
    r->hdr_have = 0;
    r->in_frame = false;
}

int asix_ax772_rx(asix_ax772_rx_t *r, const uint8_t *buf, uint32_t len, asix_deliver_t deliver, void *ctx,
                  asix_rx_stats_t *st)
{
    uint32_t pos = 0;
    int n = 0;
    if (r->in_frame) {
        /* the frame continues here: the next header after it must be a header, else a transfer was lost
         * and the bytes here belong to other frames */
        uint32_t rest = r->size - r->have;
        uint32_t at = rest + (rest & 1);
        if (at + 4 <= len && !ax772_hdr_ok(usb_le32(buf + at))) {
            st->bad++;
            asix_ax772_rx_reset(r);
        }
    }
    while (pos < len) {
        if (r->in_frame) {
            uint32_t take = r->size - r->have;
            if (take > len - pos) {
                take = len - pos;
            }
            memcpy(r->frame + r->have, buf + pos, take);
            r->have += take;
            pos += take;
            if (r->have == r->size) {
                uint32_t before = st->frames;
                rx_deliver(r->frame, r->size, deliver, ctx, st);
                n += (int)(st->frames - before);
                r->in_frame = false;
                if ((take & 1) && pos < len) {
                    pos++; /* frames start on an even offset */
                }
            }
            continue;
        }
        r->hdr[r->hdr_have++] = buf[pos++];
        if (r->hdr_have < 4) {
            continue;
        }
        r->hdr_have = 0;
        uint32_t h = usb_le32(r->hdr);
        if (!ax772_hdr_ok(h)) {
            st->bad++;
            asix_ax772_rx_reset(r);
            return -1 - n;
        }
        r->size = h & 0x7FF;
        r->have = 0;
        r->in_frame = true;
    }
    return n;
}

uint32_t asix_ax772_tx(uint8_t *dst, const uint8_t *frame, uint32_t len, uint16_t mps)
{
    usb_put_le32(dst, (len & 0xFFFF) | ((~len & 0xFFFF) << 16));
    memcpy(dst + 4, frame, len);
    uint32_t total = 4 + len;
    if (mps != 0 && total % mps == 0) {
        usb_put_le32(dst + total, 0xFFFF0000u);
        total += 4;
    }
    return total;
}

uint16_t asix_ax772_medium(uint16_t adv, uint16_t lpa)
{
    uint16_t common = adv & lpa;
    uint16_t mode = AX772_MEDIUM_AC | AX772_MEDIUM_RE;
    if (common & MII_ADV_100FULL) {
        mode |= AX772_MEDIUM_PS | AX772_MEDIUM_FD;
    } else if (common & MII_ADV_100HALF) {
        mode |= AX772_MEDIUM_PS;
    } else if (common & MII_ADV_10FULL) {
        mode |= AX772_MEDIUM_FD;
    }
    if (mode & AX772_MEDIUM_FD) {
        mode |= AX772_MEDIUM_RFC | AX772_MEDIUM_TFC;
    }
    return mode;
}

const char *asix_ax772_speed(uint16_t adv, uint16_t lpa)
{
    uint16_t m = asix_ax772_medium(adv, lpa);
    if (m & AX772_MEDIUM_PS) {
        return (m & AX772_MEDIUM_FD) ? "100 Mbit/s" : "100 Mbit/s half duplex";
    }
    return (m & AX772_MEDIUM_FD) ? "10 Mbit/s" : "10 Mbit/s half duplex";
}

bool asix_mac_ok(const uint8_t mac[6])
{
    bool zero = true, ones = true;
    for (int i = 0; i < 6; i++) {
        zero = zero && mac[i] == 0;
        ones = ones && mac[i] == 0xFF;
    }
    return !zero && !ones && !(mac[0] & 1);
}

/* --- adapters by VID:PID -------------------------------------------------------------------------------- */

static const usbnet_chip_t chips[] = {
    /* AX88179 family: gigabit */
    { 0x0b95, 0x1790, CHIP_AX88179, "ASIX AX88179" },
    { 0x0b95, 0x178a, CHIP_AX88179, "ASIX AX88178A" },
    { 0x04b4, 0x3610, CHIP_AX88179, "Cypress GX3 (AX88179)" },
    { 0x2001, 0x4a00, CHIP_AX88179, "D-Link DUB-1312 (AX88179)" },
    { 0x0df6, 0x0072, CHIP_AX88179, "Sitecom LN-032 (AX88179)" },
    { 0x04e8, 0xa100, CHIP_AX88179, "Samsung (AX88179)" },
    { 0x17ef, 0x304b, CHIP_AX88179, "Lenovo (AX88179)" },
    { 0x0930, 0x0a13, CHIP_AX88179, "Toshiba (AX88179)" },
    { 0x050d, 0x0128, CHIP_AX88179, "Belkin (AX88179)" },
    /* AX88772 family: 100 Mbit */
    { 0x0b95, 0x7720, CHIP_AX88772, "ASIX AX88772" },
    { 0x0b95, 0x772a, CHIP_AX88772, "ASIX AX88772A" },
    { 0x05ac, 0x1402, CHIP_AX88772, "Apple USB Ethernet (AX88772)" },
    { 0x2001, 0x3c05, CHIP_AX88772, "D-Link DUB-E100 (AX88772)" },
    { 0x07d1, 0x3c05, CHIP_AX88772, "D-Link DUB-E100 (AX88772)" },
    { 0x2001, 0x1a02, CHIP_AX88772, "D-Link DUB-E100 C1 (AX88772)" },
    { 0x13b1, 0x0018, CHIP_AX88772, "Linksys USB200M (AX88772)" },
    { 0x1557, 0x7720, CHIP_AX88772, "OQO (AX88772)" },
    { 0x0b95, 0x772b, CHIP_AX88772B, "ASIX AX88772B" },
    { 0x0b95, 0x7e2b, CHIP_AX88772B, "ASIX AX88772B" },
    { 0x17ef, 0x7203, CHIP_AX88772B, "Lenovo U2L100P (AX88772B)" },
    /* Realtek RTL8152/8153 and OEM adapters on them: driven through their CDC-ECM configuration when the
     * firmware has one (TP-Link UE300 and most others); vendor-only ones are refused with a line for now */
    { 0x0bda, 0x8152, CHIP_RTL815X, "Realtek RTL8152" },
    { 0x0bda, 0x8153, CHIP_RTL815X, "Realtek RTL8153" },
    { 0x0bda, 0x8053, CHIP_RTL815X, "Realtek RTL8153" },
    { 0x0bda, 0x8155, CHIP_RTL815X, "Realtek RTL8153" },
    { 0x0bda, 0x8156, CHIP_RTL815X, "Realtek RTL8156" },
    { 0x17ef, 0x7205, CHIP_RTL815X, "Lenovo (RTL8152)" },
    { 0x17ef, 0x3062, CHIP_RTL815X, "Lenovo (RTL8153)" },
    { 0x17ef, 0x3069, CHIP_RTL815X, "Lenovo (RTL8153)" },
    { 0x17ef, 0x720c, CHIP_RTL815X, "Lenovo (RTL8153)" },
    { 0x17ef, 0x7214, CHIP_RTL815X, "Lenovo (RTL8153)" },
    { 0x17ef, 0x721e, CHIP_RTL815X, "Lenovo (RTL8153)" },
    { 0x17ef, 0xa387, CHIP_RTL815X, "Lenovo (RTL8153)" },
    { 0x045e, 0x07ab, CHIP_RTL815X, "Microsoft (RTL8153)" },
    { 0x045e, 0x07c6, CHIP_RTL815X, "Microsoft (RTL8153)" },
    { 0x0955, 0x09ff, CHIP_RTL815X, "Nvidia (RTL8153)" },
    { 0x13b1, 0x0041, CHIP_RTL815X, "Linksys (RTL8153)" },
    { 0x04e8, 0xa101, CHIP_RTL815X, "Samsung (RTL8153)" },
    { 0x2357, 0x0601, CHIP_RTL815X, "TP-Link UE300 (RTL8153)" },
    { 0x2357, 0x0602, CHIP_RTL815X, "TP-Link (RTL8153)" },
};

const usbnet_chip_t *usbnet_chip_lookup(uint16_t vid, uint16_t pid)
{
    for (size_t i = 0; i < sizeof(chips) / sizeof(chips[0]); i++) {
        if (chips[i].vid == vid && chips[i].pid == pid) {
            return &chips[i];
        }
    }
    return NULL;
}
