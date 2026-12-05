/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: shared part of the libFuzzer targets (netlog/fuzz/README in docs/FUZZING.md,
 * «netlog»). The code under test is the PD's own proto.c, sha256.c, pktring.h and logring.h,
 * compiled unchanged; the checks here are an independent reading of proto.h's rules.
 *
 * A violated rule calls abort() (libFuzzer saves the input; the replay driver says which). */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../proto.h"
#include "../sha256.h"

#define FZ_CHECK(cond, ...)                                                        \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "NETLOG FUZZ FAIL %s:%d: ", __FILE__, __LINE__);       \
            fprintf(stderr, __VA_ARGS__);                                          \
            fprintf(stderr, "\n");                                                 \
            abort();                                                               \
        }                                                                          \
    } while (0)

/* ------------------------------------------------------------------ the input as decisions */
struct in { const uint8_t *d; size_t n, at; };
static inline uint8_t in_u8(struct in *i) { return i->at < i->n ? i->d[i->at++] : 0; }
static inline uint16_t in_u16(struct in *i) { uint16_t a = in_u8(i); return (uint16_t)(a | in_u8(i) << 8); }
static inline uint32_t in_u32(struct in *i) { uint32_t a = in_u16(i); return a | (uint32_t)in_u16(i) << 16; }
static inline uint64_t in_u64(struct in *i) { uint64_t a = in_u32(i); return a | (uint64_t)in_u32(i) << 32; }
static inline void in_bytes(struct in *i, uint8_t *dst, size_t n)
{
    for (size_t k = 0; k < n; k++) dst[k] = in_u8(i);
}
static inline bool in_empty(const struct in *i) { return i->at >= i->n; }

/* ------------------------------------------------------------------ the world */
static const uint8_t MY_MAC[6] = { 0xac, 0x1f, 0x6b, 0x28, 0x82, 0xfe };
static const uint8_t GW_MAC[6] = { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x52 };
static const uint8_t EVIL_MAC[6] = { 0x02, 0x66, 0x66, 0x66, 0x66, 0x66 };
static const uint8_t PEER_MAC[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t BCAST_MAC[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static const uint8_t MY_IP[4] = { 192, 0, 2, 171 }, GW_IP[4] = { 192, 0, 2, 129 };
static const uint8_t CLIENT_IP[4] = { 198, 51, 100, 18 }, PEER_IP[4] = { 192, 0, 2, 150 };
static const uint8_t OTHER_IP[4] = { 192, 0, 2, 170 }, DNS_IP[4] = { 9, 9, 9, 9 }, DNS2_IP[4] = { 1, 1, 1, 1 };
static const uint8_t SITE_IP[4] = { 93, 184, 216, 34 }, LAN_IP[4] = { 10, 0, 2, 2 }, META_IP[4] = { 169, 254, 169, 254 };
static const uint8_t INFRA_IP[4] = { 198, 51, 100, 151 };
static const uint8_t FZ_KEY[32] = { 0x6e, 0x65, 0x74, 0x6c, 0x6f, 0x67, 0x2d, 0x66, 0x75, 0x7a, 0x7a, 0x2d, 0x6b, 0x65, 0x79, 1,
                                    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17 };
#define FZ_PORT 41100
#define FZ_FWD 41500
#define FZ_PUB 443
#define FZ_PUB_HTTP 80
#define FZ_FETCH_LO 49152u
static const uint16_t FZ_DPORTS[3] = { 80, 443, 8443 };
#define FZ_DEV_PORT 8080

static inline uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline uint64_t be64(const uint8_t *p) { uint64_t v = 0; for (int k = 0; k < 8; k++) v = v << 8 | p[k]; return v; }

static inline const uint8_t *pick_ip(struct in *i, uint8_t raw[4])
{
    static const uint8_t *const IPS[] = { MY_IP, GW_IP, CLIENT_IP, PEER_IP, OTHER_IP, DNS_IP, SITE_IP, LAN_IP, META_IP, INFRA_IP, DNS2_IP };
    uint8_t c = in_u8(i);
    if (c < 0xc0) return IPS[c % (sizeof IPS / sizeof IPS[0])];
    in_bytes(i, raw, 4);
    return raw;
}
static inline const uint8_t *pick_mac(struct in *i, uint8_t raw[6])
{
    static const uint8_t *const MACS[] = { MY_MAC, GW_MAC, EVIL_MAC, PEER_MAC, BCAST_MAC };
    uint8_t c = in_u8(i);
    if (c < 0xe0) return MACS[c % 5];
    in_bytes(i, raw, 6);
    return raw;
}
static inline uint16_t pick_port(struct in *i)
{
    static const uint16_t PORTS[] = { FZ_PORT, FZ_FWD, FZ_FWD + 1, FZ_PUB, FZ_PUB_HTTP, 53, 8443, FZ_DEV_PORT, 0 };
    uint8_t c = in_u8(i);
    if (c < 0x90) return PORTS[c % (sizeof PORTS / sizeof PORTS[0])];
    if (c < 0xc0) return (uint16_t)(FZ_FETCH_LO + in_u8(i));
    return in_u16(i);
}

/* The node's configuration, from the first bytes of the input. */
static inline void fz_cfg(struct in *i, struct nl_cfg *c)
{
    uint8_t f = in_u8(i), g = in_u8(i);
    memset(c, 0, sizeof *c);
    memcpy(c->mac, MY_MAC, 6);
    memcpy(c->ip, MY_IP, 4);
    memcpy(c->gw, GW_IP, 4);
    static const uint8_t PREFIX[4] = { 26, 24, 30, 16 };
    c->prefix = PREFIX[(f >> 6) & 3];
    c->port = FZ_PORT;
    memcpy(c->key, FZ_KEY, 32);
    c->gw_mac_pinned = f & 1;
    if (c->gw_mac_pinned) memcpy(c->gw_mac, GW_MAC, 6);
    if (f & 2) c->fwd_port = FZ_FWD;
    c->peer_pinned = (f & 4) != 0;
    if (c->peer_pinned) memcpy(c->peer, PEER_IP, 4);
    if (f & 8) {
        c->pub_port = FZ_PUB;
        if (f & 16) c->pub_http_port = FZ_PUB_HTTP;
    }
    if (f & 32) {
        c->fetch = true;
        c->fetch_ndports = 3;
        memcpy(c->fetch_dports, FZ_DPORTS, sizeof FZ_DPORTS);
        memcpy(c->fetch_dns[0], DNS_IP, 4);
        memcpy(c->fetch_dns[1], DNS2_IP, 4);
        c->fetch_ndns = (g & 1) ? 2 : 1;
        memcpy(c->fetch_deny[0].ip, INFRA_IP, 4);
        c->fetch_deny[0].prefix = 32;
        c->fetch_deny[1].ip[0] = 93; c->fetch_deny[1].ip[1] = 184; c->fetch_deny[1].prefix = (uint8_t)((g >> 1) & 31); /* 93.184/0..31 */
        c->fetch_ndeny = (g & 64) ? 2 : 1;
        if (g & 128) { /* TESTS ONLY exception */
            memcpy(c->fetch_dev[0].ip, LAN_IP, 4);
            c->fetch_dev[0].port = FZ_DEV_PORT;
            c->fetch_ndev = 1;
        }
    }
}

/* ------------------------------------------------------------------ independent rules (proto.h, docs/FETCH_NODE.md) */
static inline uint32_t ip32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static inline bool in_net(const uint8_t *ip, uint32_t net, unsigned bits)
{
    uint32_t mask = bits == 0 ? 0 : bits >= 32 ? 0xffffffffu : ~((1u << (32 - bits)) - 1);
    return (ip32(ip) & mask) == (net & mask);
}
/* RFC 6890's special-purpose ranges that are not the public internet, and multicast and above. */
static inline bool special(const uint8_t *ip)
{
    static const struct { uint32_t net; unsigned bits; } R[] = {
        { 0x00000000, 8 }, { 0x0a000000, 8 }, { 0x7f000000, 8 }, { 0x64400000, 10 }, { 0xa9fe0000, 16 },
        { 0xac100000, 12 }, { 0xc0a80000, 16 }, { 0xc0000000, 24 }, { 0xc0000200, 24 }, { 0xc6120000, 15 },
        { 0xc6336400, 24 }, { 0xcb007100, 24 }, { 0xe0000000, 3 },
    };
    for (size_t k = 0; k < sizeof R / sizeof R[0]; k++)
        if (in_net(ip, R[k].net, R[k].bits)) return true;
    return false;
}
static inline bool rule_fetch_tcp(const struct nl_cfg *c, const uint8_t *ip, uint16_t port)
{
    if (!c->fetch) return false;
    if (c->fetch_ndev && !memcmp(ip, c->fetch_dev[0].ip, 4) && port == c->fetch_dev[0].port) return true;
    bool p = false;
    for (unsigned k = 0; k < c->fetch_ndports; k++) p |= c->fetch_dports[k] == port;
    if (!p || special(ip) || !memcmp(ip, MY_IP, 4) || !memcmp(ip, GW_IP, 4)) return false;
    for (unsigned k = 0; k < c->fetch_ndeny; k++)
        if (in_net(ip, ip32(c->fetch_deny[k].ip), c->fetch_deny[k].prefix)) return false;
    return true;
}
static inline bool rule_dns(const struct nl_cfg *c, const uint8_t *ip)
{
    for (unsigned k = 0; k < c->fetch_ndns; k++)
        if (!memcmp(ip, c->fetch_dns[k], 4)) return true;
    return false;
}
static inline bool rule_on_link(const struct nl_cfg *c, const uint8_t *ip) { return in_net(ip, ip32(c->ip), c->prefix); }

/* RFC 1071 checksum, written here again (not the code under test's). */
static inline uint16_t csum(const uint8_t *p, size_t n, uint32_t s)
{
    for (size_t k = 0; k + 1 < n; k += 2) s += (uint32_t)(p[k] << 8 | p[k + 1]);
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}
static inline void fix_ip(uint8_t *ip)
{
    put16(ip + 10, 0);
    put16(ip + 10, csum(ip, 20, 0));
}
static inline void fix_l4(uint8_t *ip, size_t total)
{
    uint8_t proto = ip[9];
    size_t l = total - 20;
    uint8_t *l4 = ip + 20;
    uint32_t ps = be16(ip + 12) + be16(ip + 14) + be16(ip + 16) + be16(ip + 18) + proto + (uint32_t)l;
    if (proto == 17 && l >= 8) { put16(l4 + 6, 0); uint16_t c = csum(l4, l, ps); put16(l4 + 6, c ? c : 0xffff); }
    if (proto == 6 && l >= 20) { put16(l4 + 16, 0); put16(l4 + 16, csum(l4, l, ps)); }
    if (proto == 1 && l >= 4) { put16(l4 + 2, 0); put16(l4 + 2, csum(l4, l, 0)); }
}

/* An IPv4 packet (no Ethernet) the input describes: addresses, protocol and ports from the palettes,
 * the length honest or not, checksums right unless the input says otherwise. Returns its length. */
static inline size_t mk_packet(struct in *i, uint8_t *p, size_t cap, const uint8_t *src_default)
{
    uint8_t rs[4], rd[4];
    uint8_t flags = in_u8(i);
    const uint8_t *src = (flags & 1) ? pick_ip(i, rs) : src_default;
    const uint8_t *dst = pick_ip(i, rd);
    static const uint8_t PROTO[4] = { 6, 17, 1, 6 };
    uint8_t proto = (flags & 0x80) ? in_u8(i) : PROTO[(flags >> 1) & 3];
    size_t pay = in_u16(i) % 1500;
    size_t l4 = proto == 6 ? 20 : proto == 17 ? 8 : proto == 1 ? 8 : 0;
    size_t total = 20 + l4 + pay;
    if (total > cap) total = cap;
    memset(p, 0, total);
    p[0] = (flags & 8) ? in_u8(i) : 0x45;
    put16(p + 2, (flags & 16) ? in_u16(i) : (unsigned)total);
    put16(p + 4, in_u16(i));
    put16(p + 6, (flags & 32) ? in_u16(i) : 0x4000);
    p[8] = 64;
    p[9] = proto;
    memcpy(p + 12, src, 4);
    memcpy(p + 16, dst, 4);
    if (total >= 24) { put16(p + 20, pick_port(i)); put16(p + 22, pick_port(i)); }
    if (proto == 17 && total >= 28) put16(p + 24, (flags & 64) ? in_u16(i) : (unsigned)(total - 20));
    if (proto == 6 && total >= 40) { in_bytes(i, p + 24, 8); p[32] = 0x50; p[33] = in_u8(i); }
    if (proto == 1 && total >= 28) { p[20] = in_u8(i) & 1 ? in_u8(i) : 8; p[21] = 0; in_bytes(i, p + 24, 4); }
    size_t h = 20 + l4 < total ? 20 + l4 : total;
    in_bytes(i, p + h, total - h > 64 ? 64 : total - h); /* the rest stays zero: the mutator works on headers */
    if (!(flags & 4)) {
        fix_ip(p);
        if (be16(p + 2) == total) fix_l4(p, total);
    }
    return total;
}
