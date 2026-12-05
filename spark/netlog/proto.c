/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: Ethernet / ARP / IPv4 / UDP / ICMP echo and the console protocol, see proto.h.
 *
 * Every read of a received frame is preceded by a length check in the same function; nothing here
 * allocates, loops over attacker-controlled counts, or keeps a pointer into the frame. */
#include "proto.h"
#include "sha256.h"
#include <string.h>

#define ETH_HLEN 14
#define ARP_LEN 28
#define IP_HLEN 20
#define UDP_HLEN 8
#define UDP_OFF (ETH_HLEN + IP_HLEN)
#define PAYLOAD_OFF (UDP_OFF + UDP_HLEN)
#define ETHERTYPE_IP 0x0800
#define ETHERTYPE_ARP 0x0806
#define IPPROTO_UDP 17
#define IPPROTO_TCP 6
#define IPPROTO_ICMP 1
#define TCP_HLEN 20
#define ICMP_HLEN 8
#define PING_PER_S 10u /* echo replies at most, per second */

#define ARP_REPLY_WINDOW_MS 3000u /* a reply counts only this long after our request */
#define ARP_RETRY_MS 1000u
#define GW_REFRESH_MS 30000u
#define NEIGH_TTL_MS 120000u

static const uint8_t MAGIC[4] = { 'U', 'N', 'L', '1' };
static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline uint64_t rd64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void wr64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

/* Internet checksum of p[0..len) added to a running sum; returns the folded one's complement. */
uint16_t nl_inet_checksum(const uint8_t *p, size_t len, uint32_t sum)
{
    size_t i = 0;
    for (; i + 1 < len; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (i < len) sum += (uint32_t)p[i] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint32_t pseudo_sum(const uint8_t *src, const uint8_t *dst, uint16_t udp_len)
{
    return (uint32_t)rd16(src) + rd16(src + 2) + rd16(dst) + rd16(dst + 2) + IPPROTO_UDP + udp_len;
}

static bool on_link(const struct nl_state *s, const uint8_t ip[4])
{
    unsigned bits = s->cfg.prefix;
    for (int i = 0; i < 4 && bits; i++) {
        uint8_t m = bits >= 8 ? 0xff : (uint8_t)(0xff << (8 - bits));
        if ((ip[i] ^ s->cfg.ip[i]) & m) return false;
        bits -= bits >= 8 ? 8 : bits;
    }
    return true;
}

static size_t pad_frame(uint8_t *out, size_t len)
{
    if (len < NL_FRAME_MIN) {
        memset(out + len, 0, NL_FRAME_MIN - len);
        len = NL_FRAME_MIN;
    }
    return len;
}

/* ------------------------------------------------------------------ ARP */

static size_t arp_frame(const struct nl_state *s, uint8_t *out, uint16_t op, const uint8_t eth_dst[6],
                        const uint8_t tha[6], const uint8_t tpa[4])
{
    memcpy(out, eth_dst, 6);
    memcpy(out + 6, s->cfg.mac, 6);
    wr16(out + 12, ETHERTYPE_ARP);
    uint8_t *a = out + ETH_HLEN;
    wr16(a, 1);                /* Ethernet */
    wr16(a + 2, ETHERTYPE_IP); /* IPv4 */
    a[4] = 6;
    a[5] = 4;
    wr16(a + 6, op);
    memcpy(a + 8, s->cfg.mac, 6);
    memcpy(a + 14, s->cfg.ip, 4);
    memcpy(a + 18, tha, 6);
    memcpy(a + 24, tpa, 4);
    return pad_frame(out, ETH_HLEN + ARP_LEN);
}

static size_t arp_request(struct nl_state *s, struct nl_neigh *n, uint64_t now_ms, uint8_t *out)
{
    static const uint8_t zero[6] = { 0 };
    n->asked = true;
    n->t_req_ms = now_ms;
    s->st.tx_arp++;
    return arp_frame(s, out, 1, BCAST, zero, n->ip);
}

static struct nl_neigh *neigh_find(struct nl_state *s, const uint8_t ip[4])
{
    if (!memcmp(ip, s->gw.ip, 4)) return &s->gw;
    for (int i = 0; i < NL_NEIGH; i++) {
        if (s->neigh[i].state && !memcmp(ip, s->neigh[i].ip, 4)) return &s->neigh[i];
    }
    return NULL;
}

/* The cache entry through which ip is reached: the gateway unless ip is a neighbour on our subnet.
 * Called only for peers that have authenticated. */
static struct nl_neigh *route(struct nl_state *s, const uint8_t ip[4])
{
    if (!on_link(s, ip)) return &s->gw;
    struct nl_neigh *n = neigh_find(s, ip);
    if (n) return n;
    n = &s->neigh[0]; /* a free slot, else the one that answered longest ago */
    for (int i = 0; i < NL_NEIGH; i++) {
        if (!s->neigh[i].state) { n = &s->neigh[i]; break; }
        if (s->neigh[i].t_seen_ms < n->t_seen_ms) n = &s->neigh[i];
    }
    memset(n, 0, sizeof *n);
    memcpy(n->ip, ip, 4);
    n->state = 1;
    return n;
}

static size_t arp_in(struct nl_state *s, const uint8_t *f, size_t len, bool to_me, uint64_t now_ms, uint8_t *out)
{
    if (len < ETH_HLEN + ARP_LEN) return 0;
    const uint8_t *a = f + ETH_HLEN;
    if (rd16(a) != 1 || rd16(a + 2) != ETHERTYPE_IP || a[4] != 6 || a[5] != 4) return 0;
    uint16_t op = rd16(a + 6);
    const uint8_t *sha = a + 8, *spa = a + 14, *tpa = a + 24;
    if (memcmp(sha, f + 6, 6)) return 0;         /* sender hardware address must be the frame's source */
    if (memcmp(tpa, s->cfg.ip, 4)) return 0;     /* not about us */
    if (!memcmp(spa, s->cfg.ip, 4)) return 0;    /* somebody claiming our address: never answer, never learn */
    if (op == 1) {
        s->st.rx_arp_me++;
        s->st.tx_arp++;
        return arp_frame(s, out, 2, sha, sha, spa);
    }
    if (op == 2 && to_me) {
        struct nl_neigh *n = neigh_find(s, spa);
        if (!n || !n->asked || now_ms - n->t_req_ms > ARP_REPLY_WINDOW_MS) return 0; /* unsolicited */
        if (n == &s->gw && s->cfg.gw_mac_pinned) {
            if (memcmp(sha, s->cfg.gw_mac, 6)) { s->st.gw_mac_mismatch++; return 0; }
        } else {
            memcpy(n->mac, sha, 6);
        }
        n->state = 2;
        n->asked = false;
        n->t_seen_ms = now_ms;
        s->st.rx_arp_rep++;
    }
    return 0;
}

/* ------------------------------------------------------------------ the console protocol */

static void cookie_for(const struct nl_state *s, const uint8_t ip[4], uint16_t port, uint64_t epoch,
                       uint8_t out[NL_COOKIE_LEN])
{
    uint8_t m[6 + 4 + 2 + 8], tag[SHA256_LEN];
    memcpy(m, "cookie", 6);
    memcpy(m + 6, ip, 4);
    wr16(m + 10, port);
    wr64(m + 12, epoch);
    hmac_sha256(s->boot_secret, sizeof s->boot_secret, m, sizeof m, tag);
    memcpy(out, tag, NL_COOKIE_LEN);
}

static bool cookie_ok(const struct nl_state *s, const uint8_t ip[4], uint16_t port, uint64_t now_ms,
                      const uint8_t cookie[NL_COOKIE_LEN])
{
    uint64_t epoch = now_ms / NL_COOKIE_EPOCH_MS;
    uint8_t c[NL_COOKIE_LEN];
    cookie_for(s, ip, port, epoch, c);
    int ok = ct_equal(c, cookie, NL_COOKIE_LEN);
    if (epoch) {
        cookie_for(s, ip, port, epoch - 1, c);
        ok |= ct_equal(c, cookie, NL_COOKIE_LEN);
    }
    return ok;
}

/* req: NL_REQ_LEN bytes (already copied out of the frame). Writes the reply payload to rep
 * (room for NL_HDR_LEN + NL_MAX_DATA + NL_TAG_LEN) and returns its length, 0 = no reply. */
static size_t request(struct nl_state *s, const uint8_t *req, const uint8_t src_ip[4], uint16_t src_port,
                      uint64_t now_ms, uint8_t *rep)
{
    uint8_t tag[SHA256_LEN];
    hmac_sha256(s->cfg.key, sizeof s->cfg.key, req, NL_REQ_LEN - NL_TAG_LEN, tag);
    /* the tag first, in constant time: a forger learns nothing about which field was wrong */
    int ok = ct_equal(tag, req + NL_REQ_LEN - NL_TAG_LEN, NL_TAG_LEN);
    uint8_t type = req[4];
    ok &= !memcmp(req, MAGIC, 4) && req[5] == 1 && type >= NL_T_HELLO && type <= NL_T_RESET;
    if (!ok) {
        s->st.rx_auth_bad++;
        return 0;
    }
    s->st.rx_auth_ok++;

    bool fresh = ct_equal(req + 16, s->boot_id, 8) && cookie_ok(s, src_ip, src_port, now_ms, req + 24);
    if (fresh) {
        /* Only a request bound to this boot and this address counts as "somebody is there" for the
         * dead-man timer: a recorded packet from an earlier boot must not keep the machine up. */
        s->have_auth = true;
        s->last_auth_ms = now_ms;
        memcpy(s->last_peer_ip, src_ip, 4);
        s->last_peer_port = src_port;
    }
    uint16_t status = (type == NL_T_HELLO || fresh) ? NL_S_OK : NL_S_STALE;
    uint64_t off = 0, start = 0, end = 0;
    size_t want = 0, n = 0;
    if (type == NL_T_READ && fresh) {
        off = rd64(req + 40);
        want = rd16(req + 48);
        if (want > NL_MAX_DATA) want = NL_MAX_DATA;
    }
    if (s->log_read) n = s->log_read(s->log_ctx, &off, rep + NL_HDR_LEN, want, &start, &end);
    if (n > want) n = 0; /* a broken reader must not make us send what was not asked for */
    if (type == NL_T_READ && fresh) s->client_pos = off + n;
    if (type != NL_T_READ || !fresh) off = 0;
    if (type == NL_T_RESET && fresh && !s->reset_armed) {
        s->reset_armed = true;
        s->reset_at_ms = now_ms + NL_RESET_DELAY_MS;
    }
    if (status == NL_S_STALE) s->st.stale++;

    memcpy(rep, MAGIC, 4);
    rep[4] = type | 0x80;
    rep[5] = 1;
    wr16(rep + 6, status);
    memcpy(rep + 8, req + 8, 8);
    memcpy(rep + 16, s->boot_id, 8);
    cookie_for(s, src_ip, src_port, now_ms / NL_COOKIE_EPOCH_MS, rep + 24);
    wr64(rep + 40, start);
    wr64(rep + 48, end);
    wr64(rep + 56, off);
    wr64(rep + 64, now_ms);
    wr32(rep + 72, (s->link ? NL_F_LINK : 0) | (s->gw.state == 2 ? NL_F_GW : 0) |
                   (s->reset_armed ? NL_F_RESETTING : 0) | (s->deadman_ms ? NL_F_DEADMAN : 0));
    wr16(rep + 76, (uint16_t)n);
    wr16(rep + 78, 0);
    hmac_sha256(s->cfg.key, sizeof s->cfg.key, rep, NL_HDR_LEN + n, rep + NL_HDR_LEN + n);
    return NL_HDR_LEN + n + NL_TAG_LEN;
}

/* ------------------------------------------------------------------ ICMP echo */

/* An echo request to our address is answered (at most PING_PER_S a second), so that whoever watches
 * the server by ping - the hoster's monitor - sees it alive under seL4 as under Linux, instead of
 * "hung" and resetting it. It proves nothing and feeds no timer. */
static size_t ping(struct nl_state *s, const uint8_t *f, uint16_t total, uint64_t now_ms, uint8_t *out)
{
    const uint8_t *ip = f + ETH_HLEN, *icmp = ip + IP_HLEN;
    size_t ilen = (size_t)total - IP_HLEN;
    if (ilen < ICMP_HLEN || ETH_HLEN + (size_t)total > NL_FRAME_MAX) return 0;
    if (icmp[0] != 8 || icmp[1] != 0 || nl_inet_checksum(icmp, ilen, 0) != 0) return 0;
    if (now_ms - s->ping_win_ms >= 1000) {
        s->ping_win_ms = now_ms;
        s->ping_n = 0;
    }
    if (s->ping_n >= PING_PER_S) return 0;
    uint8_t peer[4];
    memcpy(peer, ip + 12, 4);
    struct nl_neigh *hop = route(s, peer);
    if (hop->state != 2) {
        if (hop->asked && now_ms - hop->t_req_ms < ARP_RETRY_MS) return 0;
        return arp_request(s, hop, now_ms, out);
    }
    s->ping_n++;
    memcpy(out, hop->mac, 6);
    memcpy(out + 6, s->cfg.mac, 6);
    wr16(out + 12, ETHERTYPE_IP);
    uint8_t *oip = out + ETH_HLEN;
    oip[0] = 0x45;
    oip[1] = 0;
    wr16(oip + 2, total);
    wr16(oip + 4, s->ip_id++);
    wr16(oip + 6, 0x4000);
    oip[8] = 64;
    oip[9] = IPPROTO_ICMP;
    wr16(oip + 10, 0);
    memcpy(oip + 12, s->cfg.ip, 4);
    memcpy(oip + 16, peer, 4);
    wr16(oip + 10, nl_inet_checksum(oip, IP_HLEN, 0));
    uint8_t *oicmp = oip + IP_HLEN;
    memcpy(oicmp, icmp, ilen); /* identifier, sequence and data as they came */
    oicmp[0] = 0;              /* echo reply */
    wr16(oicmp + 2, 0);
    wr16(oicmp + 2, nl_inet_checksum(oicmp, ilen, 0));
    s->st.tx_ping++;
    return pad_frame(out, ETH_HLEN + total);
}

/* ------------------------------------------------------------------ IPv4 / UDP */

/* The broker's TCP ports: the link port and the next one, the data link to the guardian PD
 * (cell-system/broker/net.c BK_DATA_PORT; docs/DATA_LINK.md section 5). Both or neither. */
static bool fwd_port_ok(const struct nl_state *s, uint16_t port)
{
    return s->cfg.fwd_port && (port == s->cfg.fwd_port || port == (uint16_t)(s->cfg.fwd_port + 1));
}

/* ------------------------------------------------------------------ fetch PD (docs/FETCH_NODE.md) */

/* Private and special IPv4 ranges: the same list as fetch/core/src/guard.rs v4_public (and the gateway's
 * crates/spark-gw/src/fetch.rs). Keep the three in step. */
static bool v4_private(const uint8_t *o)
{
    return o[0] == 0 || o[0] == 10 || o[0] == 127 || (o[0] == 100 && (o[1] & 0xc0) == 64) ||
           (o[0] == 169 && o[1] == 254) || (o[0] == 172 && (o[1] & 0xf0) == 16) || (o[0] == 192 && o[1] == 168) ||
           (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 192 && o[1] == 0 && o[2] == 2) ||
           (o[0] == 198 && (o[1] & 0xfe) == 18) || (o[0] == 198 && o[1] == 51 && o[2] == 100) ||
           (o[0] == 203 && o[1] == 0 && o[2] == 113) || o[0] >= 224;
}

static bool net_has(const struct nl_net *n, const uint8_t *ip)
{
    uint32_t a = (uint32_t)n->ip[0] << 24 | n->ip[1] << 16 | n->ip[2] << 8 | n->ip[3];
    uint32_t b = (uint32_t)ip[0] << 24 | ip[1] << 16 | ip[2] << 8 | ip[3];
    uint32_t mask = n->prefix == 0 ? 0 : n->prefix >= 32 ? 0xffffffffu : 0xffffffffu << (32 - n->prefix);
    return (a & mask) == (b & mask);
}

/* A public address fetch may reach: not private or special, not ours, not the gateway's, in no deny entry. */
static bool fetch_public(const struct nl_state *s, const uint8_t *ip)
{
    const struct nl_cfg *c = &s->cfg;
    if (v4_private(ip) || !memcmp(ip, c->ip, 4) || !memcmp(ip, c->gw, 4)) return false;
    for (unsigned i = 0; i < c->fetch_ndeny && i < NL_FETCH_DENY; i++) {
        if (net_has(&c->fetch_deny[i], ip)) return false;
    }
    return true;
}

bool nl_fetch_dst_ok(const struct nl_state *s, const uint8_t ip[4], uint16_t port)
{
    const struct nl_cfg *c = &s->cfg;
    if (!c->fetch) return false;
    for (unsigned i = 0; i < c->fetch_ndev && i < NL_FETCH_DEV; i++) {
        if (!memcmp(c->fetch_dev[i].ip, ip, 4) && c->fetch_dev[i].port == port) return true; /* TESTS ONLY */
    }
    bool port_ok = false;
    for (unsigned i = 0; i < c->fetch_ndports && i < NL_FETCH_DPORTS; i++) port_ok |= c->fetch_dports[i] == port;
    return port_ok && fetch_public(s, ip);
}

int nl_fetch_time_slot(const struct nl_state *s, const uint8_t ip[4], uint16_t port)
{
    const struct nl_cfg *c = &s->cfg;
    if (!c->fetch || port == 0) return -1;
    for (unsigned i = 0; i < c->fetch_ntime && i < NL_FETCH_TIME; i++) {
        if (!memcmp(c->fetch_time[i].ip, ip, 4) && c->fetch_time[i].port == port) return fetch_public(s, ip) ? (int)i : -1;
    }
    return -1;
}

/* the resolvers' port: 53, or a test build's shifted one (netcfg.py fetch_dev_shift) */
static uint16_t fetch_dns_port(const struct nl_state *s)
{
    return s->cfg.fetch_dns_port ? s->cfg.fetch_dns_port : 53;
}

static bool fetch_dns_ok(const struct nl_state *s, const uint8_t *ip)
{
    for (unsigned i = 0; i < s->cfg.fetch_ndns && i < NL_FETCH_DNS; i++) {
        if (!memcmp(s->cfg.fetch_dns[i], ip, 4)) return true;
    }
    return false;
}

static size_t ip_in(struct nl_state *s, const uint8_t *f, size_t len, uint64_t now_ms, uint8_t *out)
{
    if (len < PAYLOAD_OFF) return 0;
    const uint8_t *ip = f + ETH_HLEN;
    if (ip[0] != 0x45) return 0;                       /* IPv4 without options only */
    uint16_t total = rd16(ip + 2);
    if (total < IP_HLEN + UDP_HLEN || (size_t)total > len - ETH_HLEN) return 0;
    if (rd16(ip + 6) & 0x3fff) return 0;               /* no fragments: MF clear, offset 0 */
    if (ip[9] != IPPROTO_UDP && ip[9] != IPPROTO_ICMP && !(ip[9] == IPPROTO_TCP && (s->cfg.fwd_port || s->cfg.pub_port || s->cfg.fetch))) return 0;
    if (memcmp(ip + 16, s->cfg.ip, 4)) return 0;       /* to our address only (no broadcast) */
    const uint8_t *src = ip + 12;
    if (src[0] == 0 || src[0] == 127 || src[0] >= 224 || !memcmp(src, s->cfg.ip, 4)) return 0;
    if (nl_inet_checksum(ip, IP_HLEN, 0) != 0) return 0;
    if (ip[9] == IPPROTO_ICMP) return ping(s, f, total, now_ms, out);
    if (ip[9] == IPPROTO_TCP) {
        /* Phase 2: a TCP segment for the link port goes to the broker PD as it is (lwIP checks the TCP
         * checksum and everything above); one for the public port goes to the edge PD (smoltcp checks
         * it). Nothing is answered here. */
        if (total < IP_HLEN + TCP_HLEN) return 0;
        const uint8_t *tcp = ip + IP_HLEN;
        uint16_t dport = rd16(tcp + 2);
        if (rd16(tcp) == 0 || dport == 0) return 0;
        if (fwd_port_ok(s, dport)) {
            if (s->cfg.peer_pinned && memcmp(src, s->cfg.peer, 4)) return 0;
            s->fwd_len = total;
            s->st.fwd_rx++;
        } else if (s->cfg.pub_port && (dport == s->cfg.pub_port || (s->cfg.pub_http_port && dport == s->cfg.pub_http_port))) {
            s->pub_len = total;
            s->st.pub_rx++;
        } else if (dport >= NL_FETCH_LO && nl_fetch_dst_ok(s, src, rd16(tcp))) {
            /* an answer to the fetch PD: to its ports, from where it may connect (smoltcp checks the rest) */
            s->fetch_len = total;
            s->st.fetch_rx++;
        }
        return 0;
    }
    const uint8_t *udp = f + UDP_OFF;
    uint16_t sport = rd16(udp), dport = rd16(udp + 2), ulen = rd16(udp + 4), csum = rd16(udp + 6);
    if (s->cfg.fetch && dport >= NL_FETCH_LO && sport == fetch_dns_port(s) && fetch_dns_ok(s, src)) {
        /* a resolver's answer to the fetch PD */
        if (ulen != total - IP_HLEN) return 0;
        s->fetch_len = total;
        s->st.fetch_rx++;
        return 0;
    }
    int slot = dport >= NL_FETCH_LO ? nl_fetch_time_slot(s, src, sport) : -1;
    if (slot >= 0) {
        /* a time server's answer: only the first one to the port that asked, in time, not too long */
        struct nl_time_ask *a = &s->time_ask[slot];
        if (!a->open || dport != a->sport || now_ms - a->t_ms > NL_TIME_ANSWER_MS || ulen != total - IP_HLEN ||
            ulen <= UDP_HLEN || ulen > UDP_HLEN + NL_TIME_PAYLOAD) {
            s->st.fetch_time_drop++;
            return 0;
        }
        a->open = false;
        s->fetch_len = total;
        s->st.fetch_rx++;
        s->st.fetch_time_rx++;
        return 0;
    }
    if (dport != s->cfg.port || sport == 0) return 0;
    if (ulen != total - IP_HLEN) return 0;
    if (csum != 0 && nl_inet_checksum(udp, ulen, pseudo_sum(src, ip + 16, ulen)) != 0) return 0;
    s->st.rx_udp_port++;
    if (ulen != UDP_HLEN + NL_REQ_LEN) {
        s->st.rx_auth_bad++;
        return 0;
    }
    uint8_t req[NL_REQ_LEN], peer[4];
    memcpy(req, f + PAYLOAD_OFF, NL_REQ_LEN);
    memcpy(peer, src, 4);
    size_t plen = request(s, req, peer, sport, now_ms, out + PAYLOAD_OFF);
    if (!plen) return 0;

    struct nl_neigh *hop = route(s, peer);
    if (hop->state != 2) {
        /* no hardware address for the next hop yet: ask (at most once a second), the client retries */
        if (hop->asked && now_ms - hop->t_req_ms < ARP_RETRY_MS) return 0;
        return arp_request(s, hop, now_ms, out);
    }
    uint16_t udp_len = (uint16_t)(UDP_HLEN + plen), ip_len = (uint16_t)(IP_HLEN + udp_len);
    memcpy(out, hop->mac, 6);
    memcpy(out + 6, s->cfg.mac, 6);
    wr16(out + 12, ETHERTYPE_IP);
    uint8_t *oip = out + ETH_HLEN;
    oip[0] = 0x45;
    oip[1] = 0;
    wr16(oip + 2, ip_len);
    wr16(oip + 4, s->ip_id++);
    wr16(oip + 6, 0x4000); /* don't fragment */
    oip[8] = 64;
    oip[9] = IPPROTO_UDP;
    wr16(oip + 10, 0);
    memcpy(oip + 12, s->cfg.ip, 4);
    memcpy(oip + 16, peer, 4);
    wr16(oip + 10, nl_inet_checksum(oip, IP_HLEN, 0));
    uint8_t *oudp = out + UDP_OFF;
    wr16(oudp, s->cfg.port);
    wr16(oudp + 2, sport);
    wr16(oudp + 4, udp_len);
    wr16(oudp + 6, 0);
    uint16_t c = nl_inet_checksum(oudp, udp_len, pseudo_sum(s->cfg.ip, peer, udp_len));
    wr16(oudp + 6, c ? c : 0xffff);
    s->st.tx_replies++;
    return pad_frame(out, ETH_HLEN + ip_len);
}

/* ------------------------------------------------------------------ entry points */

void nl_init(struct nl_state *s, const struct nl_cfg *cfg, const uint8_t *entropy, size_t entropy_len,
             nl_log_read_fn log_read, void *log_ctx)
{
    memset(s, 0, sizeof *s);
    s->cfg = *cfg;
    s->log_read = log_read;
    s->log_ctx = log_ctx;
    memcpy(s->gw.ip, cfg->gw, 4);
    if (cfg->gw_mac_pinned) {
        memcpy(s->gw.mac, cfg->gw_mac, 6);
        s->gw.state = 2;
    } else {
        s->gw.state = 1;
    }
    struct hmac_sha256 h;
    uint8_t tag[SHA256_LEN];
    hmac_sha256_init(&h, cfg->key, sizeof cfg->key);
    hmac_sha256_update(&h, "netlog boot secret", 18);
    hmac_sha256_update(&h, entropy, entropy_len);
    hmac_sha256_final(&h, s->boot_secret);
    hmac_sha256(s->boot_secret, sizeof s->boot_secret, "boot-id", 7, tag);
    memcpy(s->boot_id, tag, 8);
    s->ip_id = (uint16_t)(tag[8] << 8 | tag[9]);
}

void nl_link(struct nl_state *s, bool up, uint64_t now_ms)
{
    s->link = up;
    if (up) {
        s->gw_burst = 3;
        s->gw_next_ms = now_ms;
    }
}

size_t nl_rx(struct nl_state *s, const uint8_t *frame, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap)
{
    s->st.rx_frames++;
    s->fwd_len = 0;
    s->pub_len = 0;
    s->fetch_len = 0;
    size_t n = 0;
    if (out_cap >= NL_FRAME_MAX && len >= ETH_HLEN && len <= NL_FRAME_MAX + 4 &&
        !(frame[6] & 1) && memcmp(frame + 6, s->cfg.mac, 6)) { /* source: unicast, not ourselves */
        bool to_me = !memcmp(frame, s->cfg.mac, 6);
        uint16_t type = rd16(frame + 12);
        if (type == ETHERTYPE_ARP && (to_me || !memcmp(frame, BCAST, 6))) {
            n = arp_in(s, frame, len, to_me, now_ms, out);
        } else if (type == ETHERTYPE_IP && to_me) {
            n = ip_in(s, frame, len, now_ms, out);
        }
    }
    if (!n && !s->fwd_len && !s->pub_len && !s->fetch_len) s->st.rx_dropped++;
    return n;
}

/* A packet of the broker (port = fwd_port, pinned = peer_pinned) or of the edge (pub_port, any address). */
static size_t tcp_tx(struct nl_state *s, uint16_t port, bool pinned, uint64_t *sent, uint64_t *bad,
                     const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap)
{
    if (!port || out_cap < NL_FRAME_MAX) return 0;
    bool ok = len >= IP_HLEN + TCP_HLEN && len <= NL_FRAME_MAX - ETH_HLEN;
    ok = ok && pkt[0] == 0x45 && rd16(pkt + 2) == len;         /* no options, exactly one whole packet */
    ok = ok && !(rd16(pkt + 6) & 0x3fff) && pkt[9] == IPPROTO_TCP;
    ok = ok && !memcmp(pkt + 12, s->cfg.ip, 4);                /* from our address ... */
    if (ok) { /* the port only once the length says there is one (a 20-byte packet has none) */
        uint16_t sport = rd16(pkt + IP_HLEN);                  /* ... and its own port(s) only */
        ok = port == s->cfg.fwd_port ? fwd_port_ok(s, sport)
                                     : sport == port || (s->cfg.pub_http_port && sport == s->cfg.pub_http_port);
    }
    if (ok) {
        const uint8_t *dst = pkt + 16;
        ok = dst[0] != 0 && dst[0] != 127 && dst[0] < 224 && memcmp(dst, s->cfg.ip, 4);
        ok = ok && (!pinned || !memcmp(dst, s->cfg.peer, 4));
    }
    if (!ok) {
        (*bad)++;
        return 0;
    }
    uint8_t peer[4];
    memcpy(peer, pkt + 16, 4);
    struct nl_neigh *hop = route(s, peer);
    if (hop->state != 2) {
        s->st.fwd_tx_noarp++;
        if (hop->asked && now_ms - hop->t_req_ms < ARP_RETRY_MS) return 0;
        return arp_request(s, hop, now_ms, out);
    }
    memcpy(out, hop->mac, 6);
    memcpy(out + 6, s->cfg.mac, 6);
    wr16(out + 12, ETHERTYPE_IP);
    memcpy(out + ETH_HLEN, pkt, len);
    (*sent)++;
    return pad_frame(out, ETH_HLEN + len);
}

size_t nl_fwd_tx(struct nl_state *s, const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap)
{
    return tcp_tx(s, s->cfg.fwd_port, s->cfg.peer_pinned, &s->st.fwd_tx, &s->st.fwd_tx_bad, pkt, len, now_ms, out, out_cap);
}

size_t nl_pub_tx(struct nl_state *s, const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap)
{
    return tcp_tx(s, s->cfg.pub_port, false, &s->st.pub_tx, &s->st.pub_tx_bad, pkt, len, now_ms, out, out_cap);
}

size_t nl_fetch_tx(struct nl_state *s, const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap)
{
    if (!s->cfg.fetch || out_cap < NL_FRAME_MAX) return 0;
    bool ok = len >= IP_HLEN + UDP_HLEN && len <= NL_FRAME_MAX - ETH_HLEN;
    ok = ok && pkt[0] == 0x45 && rd16(pkt + 2) == len && !(rd16(pkt + 6) & 0x3fff);
    ok = ok && !memcmp(pkt + 12, s->cfg.ip, 4);
    int slot = -1;
    if (ok) {
        const uint8_t *dst = pkt + 16, *l4 = pkt + IP_HLEN;
        uint16_t sport = rd16(l4), dport = rd16(l4 + 2);
        if (pkt[9] == IPPROTO_TCP) {
            ok = len >= IP_HLEN + TCP_HLEN && sport >= NL_FETCH_LO && nl_fetch_dst_ok(s, dst, dport);
        } else if (pkt[9] == IPPROTO_UDP) {
            ok = sport >= NL_FETCH_LO && rd16(l4 + 4) == len - IP_HLEN;
            if (ok && dport == fetch_dns_port(s) && fetch_dns_ok(s, dst)) {
                /* a DNS query */
            } else if (ok && (slot = nl_fetch_time_slot(s, dst, dport)) >= 0) {
                ok = len > IP_HLEN + UDP_HLEN && len <= IP_HLEN + UDP_HLEN + NL_TIME_PAYLOAD; /* a time request */
                if (!ok) slot = -1;
            } else {
                ok = false;
            }
        } else {
            ok = false;
        }
    }
    if (!ok) {
        s->st.fetch_tx_bad++;
        return 0;
    }
    uint8_t peer[4];
    memcpy(peer, pkt + 16, 4);
    struct nl_neigh *hop = route(s, peer);
    if (hop->state != 2) {
        s->st.fwd_tx_noarp++;
        if (hop->asked && now_ms - hop->t_req_ms < ARP_RETRY_MS) return 0;
        return arp_request(s, hop, now_ms, out);
    }
    memcpy(out, hop->mac, 6);
    memcpy(out + 6, s->cfg.mac, 6);
    wr16(out + 12, ETHERTYPE_IP);
    memcpy(out + ETH_HLEN, pkt, len);
    s->st.fetch_tx++;
    if (slot >= 0) {
        /* the one answer netlog will let in for this server: to this port, within NL_TIME_ANSWER_MS */
        s->time_ask[slot] = (struct nl_time_ask){ .open = true, .sport = rd16(pkt + IP_HLEN), .t_ms = now_ms };
        s->st.fetch_time_tx++;
    }
    return pad_frame(out, ETH_HLEN + len);
}

size_t nl_tick(struct nl_state *s, uint64_t now_ms, uint8_t *out, size_t out_cap)
{
    if (out_cap < NL_FRAME_MAX) return 0;
    for (int i = 0; i < NL_NEIGH; i++) {
        struct nl_neigh *n = &s->neigh[i];
        if ((n->state == 2 && now_ms - n->t_seen_ms > NEIGH_TTL_MS) ||
            (n->state == 1 && n->asked && now_ms - n->t_req_ms > NEIGH_TTL_MS)) {
            memset(n, 0, sizeof *n);
        }
    }
    if (!s->link) return 0;
    struct nl_neigh *g = &s->gw;
    if (now_ms < s->gw_next_ms) return 0;
    bool refresh = g->state == 2 && !s->cfg.gw_mac_pinned && now_ms - g->t_seen_ms >= GW_REFRESH_MS;
    if (s->gw_burst || g->state != 2 || refresh) {
        /* after link-up: tells the gateway and the switch where we are, and us whether it answers;
         * later: a refresh, during which the old address stays valid */
        if (s->gw_burst) s->gw_burst--;
        s->gw_next_ms = now_ms + (g->state == 2 && !s->gw_burst ? GW_REFRESH_MS : ARP_RETRY_MS);
        return arp_request(s, g, now_ms, out);
    }
    return 0;
}

void nl_build_request(uint8_t req[NL_REQ_LEN], const uint8_t key[32], uint8_t type, uint64_t req_id,
                      const uint8_t boot_id[8], const uint8_t cookie[NL_COOKIE_LEN], uint64_t offset, uint16_t max_len)
{
    memset(req, 0, NL_REQ_LEN);
    memcpy(req, MAGIC, 4);
    req[4] = type;
    req[5] = 1;
    wr64(req + 8, req_id);
    if (boot_id) memcpy(req + 16, boot_id, 8);
    if (cookie) memcpy(req + 24, cookie, NL_COOKIE_LEN);
    wr64(req + 40, offset);
    wr16(req + 48, max_len);
    hmac_sha256(key, 32, req, NL_REQ_LEN - NL_TAG_LEN, req + NL_REQ_LEN - NL_TAG_LEN);
}
