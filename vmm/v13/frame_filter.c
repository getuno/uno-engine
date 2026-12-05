/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>
#include "frame_filter.h"

#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define ETH_P_ARP 0x0806
#define ARP_LEN 28 /* Ethernet / IPv4 ARP */
#define IP4_HLEN 20

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

void frame_filter_set(struct frame_filter *f, const uint8_t mac[6], const uint8_t ip4[4])
{
    static const uint8_t zero[6];
    memcpy(f->mac, mac, 6);
    f->mac_armed = memcmp(mac, zero, 6) != 0;
    f->ip4 = be32(ip4);
    f->ip4_armed = f->ip4 != 0;
}

static enum frame_filter_drop verdict(const struct frame_filter *f, const uint8_t *frame, size_t len)
{
    if (len < ETH_HLEN) {
        return FF_SHORT;
    }
    if (f->mac_armed && memcmp(frame + 6, f->mac, 6) != 0) {
        return FF_SRC_MAC;
    }
    uint16_t type = (uint16_t)frame[12] << 8 | frame[13];
    const uint8_t *p = frame + ETH_HLEN;
    size_t n = len - ETH_HLEN;
    if (type == ETH_P_ARP) {
        if (n < ARP_LEN) {
            return FF_SHORT;
        }
        /* hardware type 1, protocol 0x0800, lengths 6 / 4: anything else is not an Ethernet/IPv4 ARP */
        if (p[0] != 0 || p[1] != 1 || p[2] != 0x08 || p[3] != 0x00 || p[4] != 6 || p[5] != 4) {
            return FF_ETHERTYPE;
        }
        if (f->mac_armed && memcmp(p + 8, f->mac, 6) != 0) {
            return FF_SRC_MAC;
        }
        uint32_t spa = be32(p + 14);
        if (f->ip4_armed && spa != 0 && spa != f->ip4) {
            return FF_SRC_IP4;
        }
        return FF_PASS;
    }
    if (type == ETH_P_IP) {
        if (n < IP4_HLEN || (p[0] >> 4) != 4) {
            return FF_SHORT;
        }
        if (f->ip4_armed && be32(p + 12) != f->ip4) {
            return FF_SRC_IP4;
        }
        if (!frame_filter_armed(f) && be32(p + 16) != FRAME_FILTER_MMDS_IP4) {
            return FF_NOT_MMDS;
        }
        return FF_PASS;
    }
    return FF_ETHERTYPE;
}

enum frame_filter_drop frame_filter_check(struct frame_filter *f, const uint8_t *frame, size_t len)
{
    enum frame_filter_drop v = verdict(f, frame, len);
    if (v == FF_PASS) {
        f->passed++;
    } else {
        f->dropped++;
        f->dropped_by[v]++;
    }
    return v;
}
