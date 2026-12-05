/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Target netlog_tx: what netlog takes from the PDs it serves — the packets the broker, the edge and
 * the fetch PD want sent (nl_fwd_tx, nl_pub_tx, nl_fetch_tx), the packet rings those PDs share with
 * it (pktring.h) with a peer that lies about its positions and lengths, and the console ring it
 * reads (logring.h) with a writer that lies about its head; ARP replies fill the neighbour cache so
 * that packets really go out.
 *
 * Checked against an independent reading of proto.h, pktring.h, logring.h and docs/FETCH_NODE.md:
 *  - a packet goes out exactly as given, from our MAC to the MAC learned for its next hop, only if
 *    it passes the PD's rule (broker: TCP from our address and the link ports, to the pinned peer if
 *    there is one; edge: TCP from the public ports; fetch: TCP from a local port to an allowed
 *    public address and port, or UDP to a resolver's port 53), and a refused packet is counted as
 *    refused; otherwise only an ARP request for that next hop;
 *  - the rings never touch a byte outside their region (each is exactly its size on the heap), a
 *    packet taken is 20..1500 bytes and is what the peer wrote, a put never overwrites a slot the
 *    peer has not given back, and a lie costs the liar only;
 *  - a console read returns at most what was asked, from inside the range it reports, and the
 *    bytes are the ring's. */
#include "common.h"
#include "../logring.h"
#include "../pktring.h"

static struct nl_state st;
static uint8_t *out;
static uint64_t now;
static uint8_t *rx_ring, *tx_ring, *con_ring; /* PKR_MR_SIZE, PKR_MR_SIZE, NL_RING_MR_SIZE */
static uint8_t *pkt_buf;
static uint8_t *diag_ring; /* NL_DIAG_MR_SIZE */
static uint64_t diag_pos;
static uint8_t diag_got[NL_DIAG_DATA + 1];
static size_t diag_n;
static void diag_putc(char c) { FZ_CHECK(diag_n < NL_DIAG_DATA, "more than the ring holds"); diag_got[diag_n++] = (uint8_t)c; }                       /* PKR_MAX_PKT */
struct learned { uint8_t ip[4]; uint8_t mac[6]; bool known; };
static struct learned macs[8];

/* Forget what netlog no longer holds (aged out, or its slot given to another neighbour). */
static void prune(void)
{
    for (int k = 0; k < 8; k++) {
        bool held = st.gw.state == 2 && !memcmp(st.gw.ip, macs[k].ip, 4) && !memcmp(st.gw.mac, macs[k].mac, 6);
        for (int j = 0; j < NL_NEIGH; j++)
            held |= st.neigh[j].state == 2 && !memcmp(st.neigh[j].ip, macs[k].ip, 4) && !memcmp(st.neigh[j].mac, macs[k].mac, 6);
        if (!held) macs[k].known = false;
    }
}

static void learn(const uint8_t *ip, const uint8_t *mac)
{
    for (int k = 0; k < 8; k++)
        if (macs[k].known && !memcmp(macs[k].ip, ip, 4)) { memcpy(macs[k].mac, mac, 6); return; }
    prune(); /* netlog holds at most NL_NEIGH + 1, so after this there is room */
    for (int k = 0; k < 8; k++)
        if (!macs[k].known) { memcpy(macs[k].ip, ip, 4); memcpy(macs[k].mac, mac, 6); macs[k].known = true; return; }
    FZ_CHECK(0, "netlog holds more MACs than it has slots");
}

/* The rule a PD's packet must pass, read from proto.h. who: 0 broker, 1 edge, 2 fetch. */
static bool rule(int who, const struct nl_cfg *c, const uint8_t *p, size_t len)
{
    if (len < 28 || len > NL_FRAME_MAX - 14 || p[0] != 0x45 || be16(p + 2) != len || (be16(p + 6) & 0x3fff)) return false;
    if (memcmp(p + 12, MY_IP, 4)) return false;
    const uint8_t *dst = p + 16, *l4 = p + 20;
    uint16_t sport = be16(l4), dport = be16(l4 + 2);
    if (who == 2) {
        if (!c->fetch) return false;
        if (p[9] == 6) return len >= 40 && sport >= FZ_FETCH_LO && rule_fetch_tcp(c, dst, dport);
        if (p[9] == 17) return sport >= FZ_FETCH_LO && dport == 53 && be16(l4 + 4) == len - 20 && rule_dns(c, dst);
        return false;
    }
    if (len < 40 || p[9] != 6) return false;
    if (dst[0] == 0 || dst[0] == 127 || dst[0] >= 224 || !memcmp(dst, MY_IP, 4)) return false;
    if (who == 0) {
        if (!c->fwd_port || (sport != c->fwd_port && sport != c->fwd_port + 1)) return false;
        return !c->peer_pinned || !memcmp(dst, c->peer, 4);
    }
    return c->pub_port && (sport == c->pub_port || (c->pub_http_port && sport == c->pub_http_port));
}

static void send_pkt(int who, struct in *in)
{
    uint8_t p[NL_FRAME_MAX + 16];
    size_t len;
    if (in_u8(in) & 1) {
        len = 20 + in_u16(in) % (NL_FRAME_MAX - 14 + 8 - 20 + 1); /* 20..1508 */
        memset(p, 0, len);
        in_bytes(in, p, len < 64 ? len : 64);
    } else {
        len = mk_packet(in, p, NL_FRAME_MAX - 14 + (in_u8(in) & 7), MY_IP);
    }
    /* the PD's copy out of its ring: exactly len bytes on the heap */
    uint8_t *h = malloc(len ? len : 1);
    memcpy(h, p, len);
    uint64_t *bad = who == 0 ? &st.st.fwd_tx_bad : who == 1 ? &st.st.pub_tx_bad : &st.st.fetch_tx_bad;
    uint64_t bad0 = *bad;
    memset(out, 0xa5, NL_FRAME_MAX);
    size_t n = who == 0 ? nl_fwd_tx(&st, h, len, now, out, NL_FRAME_MAX)
             : who == 1 ? nl_pub_tx(&st, h, len, now, out, NL_FRAME_MAX)
                        : nl_fetch_tx(&st, h, len, now, out, NL_FRAME_MAX);
    bool ok = rule(who, &st.cfg, p, len);
    bool off = (who == 0 && !st.cfg.fwd_port) || (who == 1 && !st.cfg.pub_port) || (who == 2 && !st.cfg.fetch);
    FZ_CHECK(n == 0 || (n >= 60 && n <= NL_FRAME_MAX), "PD %d: a frame of %zu bytes", who, n);
    if (!ok) {
        FZ_CHECK(n == 0, "PD %d: a packet the rule refuses went out (proto %u, %zu bytes)", who, p[9], len);
        FZ_CHECK(off || *bad == bad0 + 1, "PD %d: a refused packet was not counted", who);
    } else {
        FZ_CHECK(*bad == bad0, "PD %d: a packet the rule allows was counted as refused", who);
    }
    if (n) {
        FZ_CHECK(!memcmp(out + 6, MY_MAC, 6), "PD %d: not from our MAC", who);
        const uint8_t *dst = p + 16;
        const uint8_t *hop = rule_on_link(&st.cfg, dst) ? dst : GW_IP;
        if (be16(out + 12) == 0x0806) {
            FZ_CHECK(be16(out + 20) == 1 && !memcmp(out, BCAST_MAC, 6) && !memcmp(out + 38, hop, 4), "PD %d: ARP for another than the next hop", who);
        } else {
            FZ_CHECK(be16(out + 12) == 0x0800 && n == (14 + len < 60 ? 60 : 14 + len) && !memcmp(out + 14, p, len), "PD %d: the packet went out changed", who);
            const uint8_t *want = NULL;
            if (!memcmp(hop, GW_IP, 4) && st.cfg.gw_mac_pinned) want = GW_MAC;
            for (int k = 0; k < 8 && !want; k++)
                if (macs[k].known && !memcmp(macs[k].ip, hop, 4)) want = macs[k].mac;
            FZ_CHECK(want && !memcmp(out, want, 6), "PD %d: sent to a MAC nobody answered for its next hop", who);
        }
    }
    free(h);
}

/* An ARP reply for the last address netlog asked for (or another, as the input says). */
static void arp_reply(struct in *in)
{
    uint8_t mraw[6], ipraw[4], f[60];
    const uint8_t *mac = pick_mac(in, mraw);
    const uint8_t *spa = (in_u8(in) & 1) ? pick_ip(in, ipraw) : NULL;
    uint8_t asked[4];
    if (!spa) {
        memcpy(asked, out + 38, 4); /* the last frame out, if it was our ask */
        spa = (be16(out + 12) == 0x0806) ? asked : GW_IP;
    }
    memcpy(f, MY_MAC, 6); memcpy(f + 6, mac, 6); put16(f + 12, 0x0806);
    uint8_t *a = f + 14;
    put16(a, 1); put16(a + 2, 0x0800); a[4] = 6; a[5] = 4; put16(a + 6, 2);
    memcpy(a + 8, mac, 6); memcpy(a + 14, spa, 4); memcpy(a + 18, MY_MAC, 6); memcpy(a + 24, MY_IP, 4);
    memset(f + 42, 0, 18);
    uint8_t sp[4];
    memcpy(sp, spa, 4);
    struct nl_neigh before[NL_NEIGH + 1];
    before[0] = st.gw;
    memcpy(before + 1, st.neigh, sizeof st.neigh);
    uint8_t tmp[NL_FRAME_MAX];
    size_t n = nl_rx(&st, f, 60, now, tmp, NL_FRAME_MAX);
    FZ_CHECK(n == 0, "an answer to an ARP reply");
    /* whatever netlog now holds for that address is what this reply said */
    struct nl_neigh *all[NL_NEIGH + 1] = { &st.gw, &st.neigh[0], &st.neigh[1], &st.neigh[2], &st.neigh[3] };
    for (int k = 0; k < NL_NEIGH + 1; k++) {
        struct nl_neigh *x = all[k];
        if (x->state == 2 && !memcmp(x->ip, sp, 4) && (memcmp(x->mac, before[k].mac, 6) || before[k].state != 2)) {
            FZ_CHECK(before[k].asked && now - before[k].t_req_ms <= 3000, "learned a MAC netlog had not asked for");
            if (!(k == 0 && st.cfg.gw_mac_pinned)) {
                FZ_CHECK(!memcmp(x->mac, mac, 6), "learned another MAC than the reply's");
                learn(sp, mac);
            }
        }
    }
    if (st.cfg.gw_mac_pinned) FZ_CHECK(!memcmp(st.gw.mac, GW_MAC, 6), "the pinned gateway MAC changed");
}

/* ---------------------------------------------------------------- rings */
struct ring_model { struct pkr_end e; uint32_t written; uint8_t last[PKR_MAX_PKT]; };
static struct ring_model rxm, txm; /* rx: netlog produces (peer consumes); tx: netlog consumes (peer produces) */

static void ring_op(struct in *in)
{
    uint8_t c = in_u8(in);
    struct pkr_hdr *th = (struct pkr_hdr *)tx_ring, *rh = (struct pkr_hdr *)rx_ring;
    switch (c % 6) {
    case 0: { /* the peer (producer) writes a slot and maybe publishes */
        uint32_t idx = (in_u8(in) & 1) ? txm.e.idx + in_u8(in) % 4 : in_u32(in);
        volatile uint8_t *s = tx_ring + PKR_HDR + (size_t)(idx & (PKR_SLOTS - 1)) * PKR_SLOT;
        uint32_t len = (in_u8(in) & 3) ? 20u + in_u16(in) % 1481u : in_u32(in);
        *(volatile uint32_t *)s = len;
        uint32_t fill = in_u8(in);
        for (uint32_t k = 0; k < 64 && k < PKR_SLOT - 8; k++) s[8 + k] = (uint8_t)(fill + k);
        break;
    }
    case 1: /* the peer publishes a count, honest or not */
        th->prod = (in_u8(in) & 1) ? txm.e.idx + in_u8(in) % 8 : in_u32(in);
        break;
    case 2: { /* netlog takes a packet */
        uint32_t prod = th->prod, idx0 = txm.e.idx;
        uint64_t bad0 = txm.e.peer_bad;
        uint32_t stamp = 0;
        size_t n = pkr_get_at(&txm.e, pkt_buf, &stamp);
        FZ_CHECK(n == 0 || (n >= PKR_MIN_PKT && n <= PKR_MAX_PKT), "pkr_get: %zu bytes", n);
        uint32_t avail = prod - idx0;
        if (avail == 0) FZ_CHECK(n == 0 && txm.e.idx == idx0, "a packet from an empty ring");
        if (avail > PKR_SLOTS) FZ_CHECK(n == 0 && txm.e.idx == prod && txm.e.peer_bad == bad0 + 1 && th->cons == prod, "an impossible count was not refused");
        if (n) {
            volatile uint8_t *s = tx_ring + PKR_HDR + (size_t)((txm.e.idx - 1) & (PKR_SLOTS - 1)) * PKR_SLOT;
            FZ_CHECK(*(volatile uint32_t *)s == n, "a packet of another length than its slot's");
            for (size_t k = 0; k < n; k++) FZ_CHECK(pkt_buf[k] == s[8 + k], "packet byte %zu is not the slot's", k);
            FZ_CHECK((uint32_t)(txm.e.idx - idx0) <= avail && th->cons == txm.e.idx, "consumed past what was there");
        }
        break;
    }
    case 3: /* the peer (consumer of netlog's ring) publishes a count, honest or not */
        rh->cons = (in_u8(in) & 1) ? rxm.e.idx - in_u8(in) % (PKR_SLOTS + 2) : in_u32(in);
        break;
    case 4: { /* netlog queues a packet */
        size_t len = in_u16(in) % 1600;
        uint8_t p[1600];
        memset(p, in_u8(in), len);
        uint32_t cons = rh->cons, idx0 = rxm.e.idx;
        uint32_t used = idx0 - cons;
        bool okk = pkr_put_at(&rxm.e, p, len, in_u32(in));
        bool room = used < PKR_SLOTS;
        FZ_CHECK(!okk || (len >= PKR_MIN_PKT && len <= PKR_MAX_PKT && room), "put %zu bytes into a ring with %u in use", len, used);
        if (len >= PKR_MIN_PKT && len <= PKR_MAX_PKT && room) FZ_CHECK(okk, "a packet that fits was refused (%u in use)", used);
        if (okk) {
            FZ_CHECK(rxm.e.idx == idx0 + 1 && rh->prod == rxm.e.idx, "the count after a put");
            volatile uint8_t *s = rx_ring + PKR_HDR + (size_t)(idx0 & (PKR_SLOTS - 1)) * PKR_SLOT;
            FZ_CHECK(*(volatile uint32_t *)s == len && (len == 0 || s[8 + len - 1] == p[len - 1]), "the slot after a put");
        } else {
            FZ_CHECK(rxm.e.idx == idx0, "a refused put moved the count");
        }
        break;
    }
    default: /* a side that starts again */
        if (in_u8(in) & 1) pkr_consumer_resume(&txm.e, (uintptr_t)tx_ring);
        else pkr_producer_resume(&rxm.e, (uintptr_t)rx_ring);
        break;
    }
}

static void console_op(struct in *in)
{
    struct nl_ring_hdr *h = (struct nl_ring_hdr *)con_ring;
    uint8_t c = in_u8(in);
    if (c & 1) h->head = (c & 2) ? in_u64(in) : h->head + in_u32(in);
    uint64_t off = (c & 4) ? in_u64(in) : h->head - in_u16(in), off0 = off;
    size_t max = in_u16(in) % (NL_MAX_DATA + 1);
    uint8_t *dst = malloc(max ? max : 1);
    uint64_t start = 0, end = 0;
    size_t n = nl_ring_read((uintptr_t)con_ring, &off, dst, max, &start, &end);
    uint64_t head = h->head;
    FZ_CHECK(n <= max, "read %zu of %zu", n, max);
    FZ_CHECK(end == head && start == (head > NL_RING_DATA ? head - NL_RING_DATA : 0), "the range reported");
    FZ_CHECK(start <= off && off + n <= end, "data outside the range");
    if (n) FZ_CHECK(off0 <= off || off0 < start, "the read moved backwards");
    for (size_t k = 0; k < n; k++) FZ_CHECK(dst[k] == con_ring[NL_RING_HDR + ((off + k) & (NL_RING_DATA - 1))], "byte %zu is not the ring's", k);
    free(dst);
}

/* The console owner pumps netlog's status lines; here netlog is the liar (its head moves anywhere). */
static void diag_op(struct in *in)
{
    struct nl_diag_hdr *h = (struct nl_diag_hdr *)diag_ring;
    uint8_t c = in_u8(in);
    if (c & 1) h->magic = (c & 2) ? in_u32(in) : NL_DIAG_MAGIC;
    if (c & 4) h->head = (c & 8) ? in_u64(in) : h->head + in_u16(in) % (2 * NL_DIAG_DATA);
    uint64_t pos0 = diag_pos, head = h->head;
    diag_n = 0;
    size_t n = nl_diag_pump((uintptr_t)diag_ring, &diag_pos, diag_putc);
    FZ_CHECK(n == diag_n && n <= NL_DIAG_DATA, "pumped %zu, said %zu", diag_n, n);
    if (h->magic != NL_DIAG_MAGIC) { FZ_CHECK(n == 0 && diag_pos == pos0, "pumped a ring that has not started"); return; }
    FZ_CHECK(diag_pos == head, "the position after a pump");
    FZ_CHECK(n == (head >= pos0 ? (head - pos0 < NL_DIAG_DATA ? head - pos0 : NL_DIAG_DATA) : 0), "pumped %zu bytes", n);
    for (size_t k = 0; k < n; k++)
        FZ_CHECK(diag_got[k] == diag_ring[NL_DIAG_HDR + ((head - n + k) & (NL_DIAG_DATA - 1))], "diag byte %zu", k);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!out) {
        out = malloc(NL_FRAME_MAX);
        rx_ring = calloc(1, PKR_MR_SIZE);
        tx_ring = calloc(1, PKR_MR_SIZE);
        con_ring = malloc(NL_RING_MR_SIZE);
        for (size_t k = 0; k < NL_RING_DATA; k++) con_ring[NL_RING_HDR + k] = (uint8_t)(k * 13 + 1);
        pkt_buf = malloc(PKR_MAX_PKT);
        diag_ring = malloc(NL_DIAG_MR_SIZE);
        for (size_t k = 0; k < NL_DIAG_DATA; k++) diag_ring[NL_DIAG_HDR + k] = (uint8_t)(k * 5 + 2);
    }
    memset(diag_ring, 0, NL_DIAG_HDR);
    diag_pos = 0;
    memset(rx_ring, 0, PKR_HDR);
    memset(tx_ring, 0, PKR_HDR);
    memset(con_ring, 0, NL_RING_HDR);
    nl_ring_init((uintptr_t)con_ring);
    pkr_end_init(&rxm.e, (uintptr_t)rx_ring);
    pkr_end_init(&txm.e, (uintptr_t)tx_ring);
    memset(macs, 0, sizeof macs);
    struct in in = { data, size, 0 };
    struct nl_cfg cfg;
    fz_cfg(&in, &cfg);
    now = 1000 + in_u16(&in);
    uint8_t ent[8];
    in_bytes(&in, ent, sizeof ent);
    nl_init(&st, &cfg, ent, sizeof ent, NULL, NULL);
    nl_link(&st, true, now);
    memset(out, 0, NL_FRAME_MAX);
    for (int step = 0; step < 96 && !in_empty(&in); step++) {
        uint8_t op = in_u8(&in) % 10;
        switch (op) {
        case 0: case 1: case 2: send_pkt(op, &in); break;
        case 3: case 4: arp_reply(&in); break;
        case 5: {
            now += (in_u8(&in) & 1) ? in_u32(&in) : in_u16(&in) % 4000;
            memset(out, 0xa5, NL_FRAME_MAX);
            size_t n = nl_tick(&st, now, out, NL_FRAME_MAX);
            FZ_CHECK(n == 0 || (be16(out + 12) == 0x0806 && !memcmp(out + 38, GW_IP, 4)), "tick sent something other than an ARP request for the gateway");
            prune(); /* the cache ages out what it learned: the harness forgets too */
            break;
        }
        case 6: case 7: ring_op(&in); break;
        case 8: console_op(&in); break;
        default: diag_op(&in); break;
        }
    }
    return 0;
}
