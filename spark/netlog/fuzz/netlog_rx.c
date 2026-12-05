/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Target netlog_rx: what netlog takes from the network (nl_rx, nl_tick, nl_link) — raw frames,
 * frames built to get deep (right checksums, our address and ports), ARP, ICMP echo, and the
 * console protocol with requests signed by the right key (the fuzzer cannot forge the tag, so the
 * harness signs; boot id and cookie are the ones learned from replies, or not).
 *
 * Checked against an independent reading of proto.h:
 *  - an answer is a frame of 60..NL_FRAME_MAX bytes from our MAC (the output buffer is exactly
 *    NL_FRAME_MAX bytes on the heap: ASan sees a byte past it);
 *  - only ARP for our address, ICMP echo to us and signed requests to our port are answered;
 *    a reply is signed with the key, echoes the request and goes back to where it came from;
 *  - READ and RESET act only with this boot's id and a cookie the harness itself got for that
 *    address and port in the last two epochs; otherwise STALE, nothing read, no reset;
 *  - a reply is never larger than the request unless the requester proved its address (data
 *    only for a fresh READ), and the data are the log's bytes at the offset the reply names;
 *  - a frame handed on (broker, edge, fetch PD) is one of the three at most, lies inside the
 *    frame, is TCP (or a resolver's UDP answer) to our address and a port of that PD, from the
 *    pinned peer if there is one, and for fetch from where fetch may connect;
 *  - the gateway's pinned MAC never changes; an ARP reply is learned only within 3 s of our ask. */
#include "common.h"

static struct nl_state st;
static uint8_t *out; /* exactly NL_FRAME_MAX bytes */
static uint64_t now;
static uint64_t log_start, log_end;
static int log_lies;

static size_t fake_log(void *ctx, uint64_t *off, uint8_t *dst, size_t max, uint64_t *start, uint64_t *end)
{
    (void)ctx;
    *start = log_start;
    *end = log_end;
    if (*off < log_start) *off = log_start;
    if (*off > log_end) *off = log_end;
    size_t n = log_end - *off < max ? (size_t)(log_end - *off) : max;
    for (size_t k = 0; k < n; k++) dst[k] = (uint8_t)((*off + k) * 7 + 3);
    return log_lies ? max + 1 + (n & 7) : n; /* a lying reader: netlog must not send what was not asked for */
}

/* What the harness knows: the boot id from replies, and cookies by (address, port, epoch issued). */
static uint8_t boot_id[8];
static bool have_boot;
struct cookie { uint8_t ip[4]; uint16_t port; uint64_t epoch; uint8_t c[16]; };
#define FZ_COOKIES 64 /* one per step at most: the harness forgets none (8 lost some, 10.11) */
static struct cookie cookies[FZ_COOKIES];
static unsigned n_cookies;
static uint64_t arp_asked[2][2]; /* [0]: gw, [1]: last on-link ip asked — (ms of the ask, ip32) */
static uint8_t gw_mac_before[6];

static void note_out_arp(size_t n)
{
    if (n < 42 || be16(out + 12) != 0x0806 || be16(out + 20) != 1) return;
    const uint8_t *tpa = out + 38;
    if (!memcmp(tpa, GW_IP, 4)) arp_asked[0][0] = now + 1;
    else { arp_asked[1][0] = now + 1; arp_asked[1][1] = ip32(tpa); }
}

static void cookie_learn(const uint8_t *ip, uint16_t port, const uint8_t *c)
{
    struct cookie *k = &cookies[n_cookies++ % FZ_COOKIES];
    memcpy(k->ip, ip, 4);
    k->port = port;
    k->epoch = now / NL_COOKIE_EPOCH_MS;
    memcpy(k->c, c, 16);
}

/* The boot's secret and id as netlog derives them from the boot's entropy (proto.c nl_init): the
 * entropy is the input's, so the same input's boots are the same boot, and the fuzzer may know its
 * id and a cookie from an earlier run without a reply in this one (10.11, crash-04a02d32: OK where
 * the harness, which had learned no cookie yet, expected STALE). */
static uint8_t boot_secret[32], boot_id_true[8];

static void derive_boot(const uint8_t *ent, size_t n)
{
    uint8_t m[18 + 16], tag[32];
    memcpy(m, "netlog boot secret", 18);
    memcpy(m + 18, ent, n);
    hmac_sha256(FZ_KEY, 32, m, 18 + n, boot_secret);
    hmac_sha256(boot_secret, 32, (const uint8_t *)"boot-id", 7, tag);
    memcpy(boot_id_true, tag, 8);
}

/* The cookie of this boot for an address and port in an epoch (proto.h: valid 64..128 s). */
static bool cookie_true(const uint8_t *ip, uint16_t port, const uint8_t *c)
{
    uint64_t e = now / NL_COOKIE_EPOCH_MS;
    for (int back = 0; back <= 1 && (uint64_t)back <= e; back++) {
        uint8_t m[20], tag[32];
        memcpy(m, "cookie", 6);
        memcpy(m + 6, ip, 4);
        put16(m + 10, port);
        for (int k = 0; k < 8; k++) m[12 + k] = (uint8_t)((e - back) >> (56 - 8 * k));
        hmac_sha256(boot_secret, 32, m, 20, tag);
        if (!memcmp(tag, c, 16)) return true;
    }
    return false;
}

/* A cookie the harness got for exactly this address and port, still in its two epochs. */
static bool cookie_valid(const uint8_t *ip, uint16_t port, const uint8_t *c)
{
    uint64_t e = now / NL_COOKIE_EPOCH_MS;
    for (unsigned k = 0; k < FZ_COOKIES && k < n_cookies; k++) {
        const struct cookie *x = &cookies[k];
        if (!memcmp(x->c, c, 16) && !memcmp(x->ip, ip, 4) && x->port == port && (x->epoch == e || x->epoch + 1 == e)) return true;
    }
    return false;
}

struct sent {
    int kind; /* 0 other, 1 signed request, 2 ARP request for us, 3 ICMP echo to us */
    uint8_t src_ip[4], src_mac[6];
    uint16_t sport;
    uint8_t type;
    uint64_t req_id, off;
    uint16_t max_len;
    bool fresh_expected, current_boot;
};

static void check_forward(const uint8_t *f, size_t len)
{
    int set = (st.fwd_len != 0) + (st.pub_len != 0) + (st.fetch_len != 0);
    FZ_CHECK(set <= 1, "a frame handed to %d PDs", set);
    if (!set) return;
    size_t l = st.fwd_len | st.pub_len | st.fetch_len;
    FZ_CHECK(NL_FWD_OFF + l <= len && l >= 28, "a packet of %zu bytes handed on from a frame of %zu", l, len);
    const uint8_t *ip = f + NL_FWD_OFF, *l4 = ip + 20;
    FZ_CHECK(ip[0] == 0x45 && be16(ip + 2) == l && !memcmp(ip + 16, MY_IP, 4), "handed on: not a whole IPv4 packet to us");
    FZ_CHECK(!(be16(ip + 6) & 0x3fff), "handed on: a fragment");
    uint16_t sport = be16(l4), dport = be16(l4 + 2);
    const struct nl_cfg *c = &st.cfg;
    if (st.fwd_len) {
        FZ_CHECK(ip[9] == 6 && c->fwd_port && (dport == c->fwd_port || dport == c->fwd_port + 1), "to the broker: proto %u port %u", ip[9], dport);
        FZ_CHECK(!c->peer_pinned || !memcmp(ip + 12, c->peer, 4), "to the broker from another than the pinned peer");
    } else if (st.pub_len) {
        FZ_CHECK(ip[9] == 6 && c->pub_port && (dport == c->pub_port || (c->pub_http_port && dport == c->pub_http_port)), "to the edge: proto %u port %u", ip[9], dport);
    } else {
        FZ_CHECK(c->fetch && dport >= FZ_FETCH_LO, "to fetch: port %u", dport);
        if (ip[9] == 6) FZ_CHECK(l >= 40 && rule_fetch_tcp(c, ip + 12, sport), "to fetch: TCP from where it may not connect");
        else FZ_CHECK(ip[9] == 17 && sport == 53 && rule_dns(c, ip + 12) && be16(l4 + 4) == l - 20, "to fetch: UDP that is not a resolver's answer");
    }
}

static void check_reply(const uint8_t *f, size_t len, size_t n, const struct sent *s)
{
    (void)len;
    FZ_CHECK(n == 0 || (n >= 60 && n <= NL_FRAME_MAX), "answer of %zu bytes", n);
    if (!n) return;
    FZ_CHECK(!(st.fwd_len | st.pub_len | st.fetch_len), "a frame both answered and handed on");
    FZ_CHECK(!memcmp(out + 6, MY_MAC, 6), "an answer not from our MAC");
    uint16_t et = be16(out + 12);
    if (et == 0x0806) {
        const uint8_t *a = out + 14;
        FZ_CHECK(be16(a) == 1 && be16(a + 2) == 0x0800 && a[4] == 6 && a[5] == 4, "ARP of another kind");
        FZ_CHECK(!memcmp(a + 8, MY_MAC, 6) && !memcmp(a + 14, MY_IP, 4), "ARP not about us");
        if (be16(a + 6) == 2) {
            FZ_CHECK(s->kind == 2, "an ARP reply to a frame that did not ask for us");
            FZ_CHECK(!memcmp(out, s->src_mac, 6) && !memcmp(a + 24, s->src_ip, 4), "an ARP reply elsewhere");
        } else {
            FZ_CHECK(be16(a + 6) == 1 && !memcmp(out, BCAST_MAC, 6), "ARP op %u", be16(a + 6));
            /* asking for the next hop of somebody we answer (ICMP or a signed request) */
            FZ_CHECK(s->kind == 1 || s->kind == 3, "ARP request on a frame we do not answer (kind %d)", s->kind);
            const uint8_t *hop = rule_on_link(&st.cfg, s->src_ip) ? s->src_ip : GW_IP;
            FZ_CHECK(!memcmp(a + 24, hop, 4), "ARP request for another than the next hop");
            note_out_arp(n);
        }
        return;
    }
    FZ_CHECK(et == 0x0800, "an answer of ethertype %04x", et);
    const uint8_t *ip = out + 14;
    uint16_t total = be16(ip + 2);
    FZ_CHECK(ip[0] == 0x45 && 14 + (size_t)total <= n && csum(ip, 20, 0) == 0, "answer's IPv4 header");
    FZ_CHECK(!memcmp(ip + 12, MY_IP, 4) && !memcmp(ip + 16, s->src_ip, 4), "answer not from us to the asker");
    if (ip[9] == 1) {
        FZ_CHECK(s->kind == 3, "an ICMP answer to a frame that was no echo to us");
        const uint8_t *in_ip = f + 14;
        FZ_CHECK(total == be16(in_ip + 2), "echo reply of another length");
        FZ_CHECK(out[34] == 0 && !memcmp(out + 38, f + 38, total - 24), "echo reply with other data");
        FZ_CHECK(csum(out + 34, total - 20, 0) == 0, "echo reply checksum");
        return;
    }
    FZ_CHECK(ip[9] == 17 && s->kind == 1, "a UDP answer to an unsigned frame");
    const uint8_t *u = ip + 20, *p = u + 8;
    uint16_t ulen = be16(u + 4);
    FZ_CHECK(be16(u) == FZ_PORT && be16(u + 2) == s->sport && ulen == total - 20, "reply's ports");
    uint32_t ps = be16(ip + 12) + be16(ip + 14) + be16(ip + 16) + be16(ip + 18) + 17 + ulen;
    FZ_CHECK(csum(u, ulen, ps) == 0, "reply's UDP checksum");
    size_t plen = ulen - 8;
    FZ_CHECK(plen >= NL_HDR_LEN + NL_TAG_LEN, "reply too short");
    uint8_t tag[32];
    hmac_sha256(FZ_KEY, 32, p, plen - 32, tag);
    FZ_CHECK(!memcmp(tag, p + plen - 32, 32), "reply's tag");
    FZ_CHECK(!memcmp(p, "UNL1", 4) && p[4] == (s->type | 0x80) && p[5] == 1 && be64(p + 8) == s->req_id, "reply does not echo the request");
    uint16_t status = be16(p + 6), dlen = be16(p + 76);
    FZ_CHECK(plen == (size_t)NL_HDR_LEN + dlen + NL_TAG_LEN, "reply length vs data_len");
    memcpy(boot_id, p + 16, 8);
    have_boot = true;
    cookie_learn(s->src_ip, s->sport, p + 24);
    bool fresh = s->fresh_expected;
    if (s->type == NL_T_HELLO) FZ_CHECK(status == NL_S_OK, "HELLO not OK");
    else FZ_CHECK(status == (fresh ? NL_S_OK : NL_S_STALE), "status %u, the harness expected %s", status, fresh ? "OK" : "STALE");
    if (!(s->type == NL_T_READ && fresh)) {
        FZ_CHECK(dlen == 0, "%u bytes of data without a fresh READ", dlen);
        FZ_CHECK(ulen <= 8 + NL_REQ_LEN, "a reply larger than the request to an unproven address");
    } else {
        uint16_t want = s->max_len > NL_MAX_DATA ? NL_MAX_DATA : s->max_len;
        FZ_CHECK(dlen <= want, "%u bytes for %u asked", dlen, want);
        uint64_t off = be64(p + 56);
        FZ_CHECK(off >= log_start && off + dlen <= log_end, "data outside the log");
        FZ_CHECK(!(log_lies && dlen), "a lying reader's bytes were sent");
        for (unsigned k = 0; k < dlen; k++) FZ_CHECK(p[NL_HDR_LEN + k] == (uint8_t)((off + k) * 7 + 3), "data byte %u is not the log's", k);
    }
}

/* What a frame the harness did not sign is, read independently: an ARP request for us (kind 2) or
 * an ICMP echo request to us (kind 3) — the only unsigned frames netlog may answer. */
static void classify(const uint8_t *f, size_t len, struct sent *s)
{
    if (len < 14 || len > NL_FRAME_MAX + 4 || (f[6] & 1) || !memcmp(f + 6, MY_MAC, 6)) return;
    bool to_me = !memcmp(f, MY_MAC, 6);
    uint16_t et = be16(f + 12);
    if (et == 0x0806 && len >= 42 && (to_me || !memcmp(f, BCAST_MAC, 6))) {
        const uint8_t *a = f + 14;
        if (be16(a) == 1 && be16(a + 2) == 0x0800 && a[4] == 6 && a[5] == 4 && be16(a + 6) == 1 && !memcmp(a + 8, f + 6, 6) &&
            !memcmp(a + 24, MY_IP, 4) && memcmp(a + 14, MY_IP, 4)) {
            s->kind = 2;
            memcpy(s->src_mac, a + 8, 6);
            memcpy(s->src_ip, a + 14, 4);
        }
        return;
    }
    if (et != 0x0800 || !to_me || len < 42) return;
    const uint8_t *ip = f + 14;
    uint16_t total = be16(ip + 2);
    const uint8_t *src = ip + 12;
    if (ip[0] != 0x45 || total < 28 || total > len - 14 || (be16(ip + 6) & 0x3fff) || ip[9] != 1 || memcmp(ip + 16, MY_IP, 4)) return;
    if (src[0] == 0 || src[0] == 127 || src[0] >= 224 || !memcmp(src, MY_IP, 4) || csum(ip, 20, 0) != 0) return;
    if (ip[20] != 8 || ip[21] != 0 || csum(ip + 20, total - 20, 0) != 0) return;
    s->kind = 3;
    memcpy(s->src_ip, src, 4);
}

static size_t mk_eth(uint8_t *f, const uint8_t *dmac, const uint8_t *smac, uint16_t type)
{
    memcpy(f, dmac, 6);
    memcpy(f + 6, smac, 6);
    put16(f + 12, type);
    return 14;
}

static size_t udp_frame(uint8_t *f, const uint8_t *smac, const uint8_t *sip, uint16_t sport, const uint8_t *pay, size_t plen)
{
    mk_eth(f, MY_MAC, smac, 0x0800);
    uint8_t *ip = f + 14;
    memset(ip, 0, 28);
    ip[0] = 0x45;
    put16(ip + 2, (unsigned)(28 + plen));
    put16(ip + 6, 0x4000);
    ip[8] = 57;
    ip[9] = 17;
    memcpy(ip + 12, sip, 4);
    memcpy(ip + 16, MY_IP, 4);
    put16(ip + 20, sport);
    put16(ip + 22, FZ_PORT);
    put16(ip + 24, (unsigned)(8 + plen));
    memcpy(ip + 28, pay, plen);
    fix_ip(ip);
    fix_l4(ip, 28 + plen);
    size_t n = 42 + plen;
    if (n < 60) { memset(f + n, 0, 60 - n); n = 60; }
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!out) out = malloc(NL_FRAME_MAX);
    struct in in = { data, size, 0 };
    struct nl_cfg cfg;
    fz_cfg(&in, &cfg);
    now = 1000 + in_u16(&in);
    log_start = 0;
    log_end = 5000;
    log_lies = 0;
    have_boot = false;
    n_cookies = 0;
    memset(cookies, 0, sizeof cookies);
    memset(arp_asked, 0, sizeof arp_asked);
    uint8_t ent[16];
    in_bytes(&in, ent, sizeof ent);
    nl_init(&st, &cfg, ent, sizeof ent, fake_log, NULL);
    derive_boot(ent, sizeof ent);
    nl_link(&st, true, now);
    uint8_t *f = malloc(NL_FRAME_MAX + 4);
    uint8_t last_req[NL_REQ_LEN];
    bool have_last = false;
    for (int step = 0; step < 64 && !in_empty(&in); step++) {
        uint8_t op = in_u8(&in) % 10;
        struct sent s;
        memset(&s, 0, sizeof s);
        size_t len = 0;
        uint8_t rmac[6], rip[4];
        bool reset_before = st.reset_armed;
        memcpy(gw_mac_before, st.gw.mac, 6);
        uint8_t gw_state_before = st.gw.state;
        if (op == 0) { /* raw */
            len = in_u16(&in) % (NL_FRAME_MAX + 5);
            memset(f, 0, len);
            in_bytes(&in, f, len < 96 ? len : 96);
            size_t k = in_u16(&in) % (len + 1); /* a few bytes further in */
            in_bytes(&in, f + k, len - k < 8 ? len - k : 8);
        } else if (op == 1) { /* IPv4 that gets deep */
            const uint8_t *dm = (in_u8(&in) & 7) ? MY_MAC : pick_mac(&in, rmac);
            const uint8_t *sm = pick_mac(&in, rmac);
            mk_eth(f, dm, sm, 0x0800);
            len = 14 + mk_packet(&in, f + 14, NL_FRAME_MAX - 14, CLIENT_IP);
            if (len < 60) { memset(f + len, 0, 60 - len); len = 60; }
        } else if (op == 2 || op == 7 || op == 8) { /* signed request; 7: tampered; 8: the last one again */
            uint8_t req[NL_REQ_LEN], c = in_u8(&in);
            const uint8_t *sip = (c & 1) ? pick_ip(&in, rip) : CLIENT_IP;
            uint16_t sport = (c & 2) ? in_u16(&in) : 40123;
            const uint8_t *sm = (c & 4) ? pick_mac(&in, rmac) : GW_MAC;
            if (op == 8 && have_last) {
                memcpy(req, last_req, NL_REQ_LEN);
            } else {
                uint8_t type = (c & 8) ? in_u8(&in) : (uint8_t)(1 + in_u8(&in) % 3);
                uint8_t bsel = in_u8(&in), b[8], ck[16];
                memset(b, 0, 8);
                memset(ck, 0, 16);
                if (bsel % 3 == 0 && have_boot) memcpy(b, boot_id, 8);
                else if (bsel % 3 == 1) in_bytes(&in, b, 8);
                uint8_t csel = in_u8(&in);
                if (csel % 3 == 0 && n_cookies) memcpy(ck, cookies[(csel / 3) % (n_cookies < FZ_COOKIES ? n_cookies : FZ_COOKIES)].c, 16);
                else if (csel % 3 == 1) in_bytes(&in, ck, 16);
                uint64_t off = (in_u8(&in) & 1) ? in_u64(&in) : in_u16(&in);
                uint16_t max = in_u16(&in);
                nl_build_request(req, FZ_KEY, type, in_u64(&in), b, ck, off, max);
            }
            if (op == 2) { memcpy(last_req, req, NL_REQ_LEN); have_last = true; }
            if (op == 7) {
                uint8_t at = in_u8(&in) % NL_REQ_LEN, x = in_u8(&in);
                req[at] ^= x ? x : 1;
            }
            len = udp_frame(f, sm, sip, sport, req, NL_REQ_LEN);
            uint8_t tag[32];
            hmac_sha256(FZ_KEY, 32, req, NL_REQ_LEN - 32, tag);
            bool signed_ok = !memcmp(tag, req + 96, 32) && !memcmp(req, "UNL1", 4) && req[5] == 1 && req[4] >= 1 && req[4] <= 3;
            s.kind = signed_ok ? 1 : 0;
            memcpy(s.src_ip, sip, 4);
            s.sport = sport;
            s.type = req[4];
            s.req_id = be64(req + 8);
            s.off = be64(req + 40);
            s.max_len = be16(req + 48);
            s.current_boot = have_boot && !memcmp(req + 16, boot_id, 8);
            /* fresh: this boot's id and its cookie for this address and port, whether the harness
             * saw them in a reply of this run or not; one it did see must be that */
            bool learned = s.current_boot && cookie_valid(sip, sport, req + 24);
            s.fresh_expected = !memcmp(req + 16, boot_id_true, 8) && cookie_true(sip, sport, req + 24);
            FZ_CHECK(!learned || s.fresh_expected, "a cookie learned from a reply is not this boot's for that address");
            FZ_CHECK(!have_boot || !memcmp(boot_id, boot_id_true, 8), "replies carry another boot id");
            bool sip_ok = !(sip[0] == 0 || sip[0] == 127 || sip[0] >= 224 || !memcmp(sip, MY_IP, 4));
            if (!sip_ok || !memcmp(sm, MY_MAC, 6) || (sm[0] & 1)) s.kind = 0;
        } else if (op == 3) { /* ARP */
            uint8_t c = in_u8(&in), sha[6], spa[4], tpa[4];
            const uint8_t *dm = (c & 1) ? BCAST_MAC : (c & 2) ? MY_MAC : pick_mac(&in, rmac);
            const uint8_t *sm = pick_mac(&in, rmac);
            memcpy(sha, (c & 4) ? pick_mac(&in, sha) : sm, 6);
            memcpy(spa, pick_ip(&in, rip), 4);
            memcpy(tpa, (c & 8) ? pick_ip(&in, rip) : MY_IP, 4);
            mk_eth(f, dm, sm, 0x0806);
            uint8_t *a = f + 14;
            put16(a, 1); put16(a + 2, 0x0800); a[4] = 6; a[5] = 4;
            put16(a + 6, (c & 16) ? in_u16(&in) : (unsigned)(1 + ((c >> 5) & 1)));
            memcpy(a + 8, sha, 6); memcpy(a + 14, spa, 4); memset(a + 18, 0, 6); memcpy(a + 24, tpa, 4);
            memset(f + 42, 0, 18);
            len = 60;
            if (be16(a + 6) == 1 && !memcmp(tpa, MY_IP, 4) && !memcmp(sha, sm, 6) && memcmp(spa, MY_IP, 4) &&
                !(sm[0] & 1) && memcmp(sm, MY_MAC, 6) && (!memcmp(dm, MY_MAC, 6) || !memcmp(dm, BCAST_MAC, 6))) {
                s.kind = 2;
                memcpy(s.src_mac, sm, 6);
                memcpy(s.src_ip, spa, 4);
            }
        } else if (op == 4) { /* time */
            uint8_t c = in_u8(&in);
            now += (c & 1) ? in_u32(&in) : in_u16(&in);
            memset(out, 0xa5, NL_FRAME_MAX);
            size_t n = nl_tick(&st, now, out, NL_FRAME_MAX);
            FZ_CHECK(n == 0 || (n >= 60 && n <= NL_FRAME_MAX), "tick: %zu bytes", n);
            if (n) {
                FZ_CHECK(be16(out + 12) == 0x0806 && be16(out + 20) == 1 && !memcmp(out + 38, GW_IP, 4), "tick sent something other than an ARP request for the gateway");
                note_out_arp(n);
            }
            continue;
        } else if (op == 5) {
            nl_link(&st, in_u8(&in) & 1, now);
            continue;
        } else if (op == 6) { /* ICMP echo */
            const uint8_t *sip = pick_ip(&in, rip);
            size_t pl = in_u16(&in) % (NL_FRAME_MAX + 4 - 42 + 1); /* up to the largest frame netlog takes */
            mk_eth(f, MY_MAC, GW_MAC, 0x0800);
            uint8_t *ip = f + 14;
            memset(ip, 0, 28 + pl);
            ip[0] = 0x45; put16(ip + 2, (unsigned)(28 + pl)); ip[8] = 64; ip[9] = 1;
            memcpy(ip + 12, sip, 4); memcpy(ip + 16, MY_IP, 4);
            ip[20] = 8; in_bytes(&in, ip + 24, 4); in_bytes(&in, ip + 28, pl < 32 ? pl : 32);
            fix_ip(ip);
            fix_l4(ip, 28 + pl);
            len = 42 + pl;
            if (len < 60) { memset(f + len, 0, 60 - len); len = 60; }
            if (!(sip[0] == 0 || sip[0] == 127 || sip[0] >= 224 || !memcmp(sip, MY_IP, 4))) {
                s.kind = 3;
                memcpy(s.src_ip, sip, 4);
            }
        } else { /* op 9: the log moves */
            uint8_t c = in_u8(&in);
            log_end += (c & 1) ? in_u32(&in) : in_u16(&in);
            log_start = log_end > (1u << 20) ? log_end - (1u << 20) : 0;
            log_lies = (c & 6) == 6;
            continue;
        }
        if (op == 0 || op == 1) classify(f, len, &s);
        if (s.kind == 1 && s.sport == 0) s.kind = 0;
        memset(out, 0xa5, NL_FRAME_MAX);
        size_t n = nl_rx(&st, f, len, now, out, NL_FRAME_MAX);
        check_forward(f, len);
        check_reply(f, len, n, &s);
        if (st.reset_armed && !reset_before) {
            FZ_CHECK(s.kind == 1 && s.type == NL_T_RESET && s.fresh_expected, "reset armed without a fresh signed RESET");
        }
        if (cfg.gw_mac_pinned) FZ_CHECK(!memcmp(st.gw.mac, GW_MAC, 6), "the pinned gateway MAC changed");
        if (memcmp(st.gw.mac, gw_mac_before, 6) || (st.gw.state == 2 && gw_state_before != 2)) {
            FZ_CHECK(op == 3 && arp_asked[0][0] && now + 1 - arp_asked[0][0] <= 3000, "the gateway's MAC learned without our ask (%llu ms after)", (unsigned long long)(now + 1 - arp_asked[0][0]));
        }
    }
    free(f);
    return 0;
}
