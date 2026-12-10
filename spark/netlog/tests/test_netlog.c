/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: host tests (make -C netlog test; built with ASan + UBSan).
 *
 *   1. SHA-256 and HMAC-SHA256 against the NIST / RFC 4231 vectors
 *   2. the shared rings (logring.h), including a writer that lies about its position
 *   3. ARP / IPv4 / UDP / ICMP echo and the console protocol: what must be answered, and what must not
 *   4. garbage: random frames, mutated valid frames, every length, every single-bit flip of a valid
 *      request - no crash, no out-of-bounds access (the sanitizers watch), no reply, no reset
 *
 * The code under test is the PD's own proto.c and sha256.c, compiled unchanged. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../logring.h"
#include "../proto.h"
#include "../sha256.h"

static int n_checks, n_fail;
#define CHECK(cond, ...) do { n_checks++; if (!(cond)) { n_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ------------------------------------------------------------------ helpers */

static uint64_t rng_state = 0x243f6a8885a308d3ull;
static uint64_t rnd(void)
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return rng_state;
}

static void hex(const uint8_t *p, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", p[i]);
}

static const uint8_t MY_MAC[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
static const uint8_t GW_MAC[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
static const uint8_t EVIL_MAC[6] = { 0x02, 0x66, 0x66, 0x66, 0x66, 0x66 };
static const uint8_t PEER_MAC[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
static const uint8_t MY_IP[4] = { 192, 0, 2, 171 }, GW_IP[4] = { 192, 0, 2, 129 };
static const uint8_t CLIENT_IP[4] = { 198, 51, 100, 18 }, PEER_IP[4] = { 192, 0, 2, 150 }, OTHER_IP[4] = { 192, 0, 2, 170 };
static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
#define PORT 41100
#define CPORT 40123
static uint8_t KEY[32];

/* a fake console log: byte i of the log is (uint8_t)(i * 7 + 3) */
static uint64_t log_start, log_end;
static int log_lies; /* a reader that returns more than asked */
static size_t fake_log(void *ctx, uint64_t *off, uint8_t *dst, size_t max, uint64_t *start, uint64_t *end)
{
    (void)ctx;
    *start = log_start; *end = log_end;
    if (*off < log_start) *off = log_start;
    if (*off > log_end) *off = log_end;
    size_t n = log_end - *off < max ? (size_t)(log_end - *off) : max;
    for (size_t i = 0; i < n; i++) dst[i] = (uint8_t)((*off + i) * 7 + 3);
    return log_lies ? n + 5000 : n;
}

static void wr16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static unsigned rd16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }
static uint64_t rd64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }

static size_t mk_arp(uint8_t *f, const uint8_t *edst, const uint8_t *esrc, unsigned op, const uint8_t *sha,
                     const uint8_t *spa, const uint8_t *tha, const uint8_t *tpa)
{
    memset(f, 0, 60);
    memcpy(f, edst, 6); memcpy(f + 6, esrc, 6); wr16(f + 12, 0x0806);
    wr16(f + 14, 1); wr16(f + 16, 0x0800); f[18] = 6; f[19] = 4; wr16(f + 20, op);
    memcpy(f + 22, sha, 6); memcpy(f + 28, spa, 4); memcpy(f + 32, tha, 6); memcpy(f + 38, tpa, 4);
    return 60;
}

static void fix_udp_csum(uint8_t *f)
{
    unsigned ulen = rd16(f + 38);
    uint32_t ps = rd16(f + 26) + rd16(f + 28) + rd16(f + 30) + rd16(f + 32) + 17 + ulen;
    wr16(f + 40, 0);
    unsigned c = nl_inet_checksum(f + 34, ulen, ps);
    wr16(f + 40, c ? c : 0xffff);
}
static void fix_ip_csum(uint8_t *f)
{
    wr16(f + 24, 0);
    wr16(f + 24, nl_inet_checksum(f + 14, 20, 0));
}

static size_t mk_udp(uint8_t *f, const uint8_t *esrc, const uint8_t *sip, unsigned sport, unsigned dport,
                     const uint8_t *payload, size_t plen)
{
    memcpy(f, MY_MAC, 6); memcpy(f + 6, esrc, 6); wr16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45; ip[1] = 0; wr16(ip + 2, (unsigned)(28 + plen)); wr16(ip + 4, 0x4242); wr16(ip + 6, 0); ip[8] = 57; ip[9] = 17;
    memcpy(ip + 12, sip, 4); memcpy(ip + 16, MY_IP, 4);
    fix_ip_csum(f);
    wr16(f + 34, sport); wr16(f + 36, dport); wr16(f + 38, (unsigned)(8 + plen));
    memcpy(f + 42, payload, plen);
    fix_udp_csum(f);
    size_t n = 42 + plen;
    if (n < 60) { memset(f + n, 0, 60 - n); n = 60; }
    return n;
}

struct reply {
    int ok; /* well-formed frame to the right place with a valid tag */
    unsigned type, status, data_len, flags;
    uint8_t boot_id[8], cookie[16], dmac[6];
    uint64_t start, end, offset, req_id;
    const uint8_t *data;
    size_t udp_payload;
};

static struct reply parse_reply(const uint8_t *f, size_t n, const uint8_t *dip, unsigned dport)
{
    struct reply r;
    memset(&r, 0, sizeof r);
    if (n < 42 + NL_HDR_LEN + NL_TAG_LEN || rd16(f + 12) != 0x0800 || f[14] != 0x45 || f[23] != 17) return r;
    unsigned tot = rd16(f + 16), ulen = rd16(f + 38);
    if (tot + 14 > n || ulen != tot - 20 || ulen < 8 + NL_HDR_LEN + NL_TAG_LEN) return r;
    if (nl_inet_checksum(f + 14, 20, 0) != 0) return r;
    uint32_t ps = rd16(f + 26) + rd16(f + 28) + rd16(f + 30) + rd16(f + 32) + 17 + ulen;
    if (nl_inet_checksum(f + 34, ulen, ps) != 0) return r;
    if (memcmp(f + 6, MY_MAC, 6) || memcmp(f + 26, MY_IP, 4) || memcmp(f + 30, dip, 4)) return r;
    if (rd16(f + 34) != PORT || rd16(f + 36) != dport) return r;
    const uint8_t *p = f + 42;
    size_t plen = ulen - 8;
    uint8_t tag[32];
    hmac_sha256(KEY, 32, p, plen - 32, tag);
    if (memcmp(tag, p + plen - 32, 32) || memcmp(p, "UNL1", 4) || p[5] != 1) return r;
    r.type = p[4]; r.status = rd16(p + 6); r.req_id = rd64(p + 8);
    memcpy(r.boot_id, p + 16, 8); memcpy(r.cookie, p + 24, 16);
    r.start = rd64(p + 40); r.end = rd64(p + 48); r.offset = rd64(p + 56);
    r.flags = (unsigned)p[72] << 24 | (unsigned)p[73] << 16 | (unsigned)p[74] << 8 | p[75];
    r.data_len = rd16(p + 76); r.data = p + NL_HDR_LEN;
    if (plen != NL_HDR_LEN + r.data_len + NL_TAG_LEN) return r;
    memcpy(r.dmac, f, 6);
    r.udp_payload = plen;
    r.ok = 1;
    return r;
}

static struct nl_state st;
static uint8_t out[NL_FRAME_MAX + 64]; /* the tail is a canary */
static uint64_t now_ms = 1000;
static uint64_t next_id = 1;

static void fresh_state(int pin_gw)
{
    struct nl_cfg c;
    memset(&c, 0, sizeof c);
    memcpy(c.mac, MY_MAC, 6); memcpy(c.ip, MY_IP, 4); memcpy(c.gw, GW_IP, 4);
    c.prefix = 26; c.port = PORT; memcpy(c.key, KEY, 32);
    c.gw_mac_pinned = pin_gw;
    if (pin_gw) memcpy(c.gw_mac, GW_MAC, 6);
    uint8_t ent[16];
    for (int i = 0; i < 16; i++) ent[i] = (uint8_t)rnd();
    nl_init(&st, &c, ent, sizeof ent, fake_log, NULL);
    nl_link(&st, true, now_ms);
}

static size_t rx(const uint8_t *f, size_t n)
{
    memset(out, 0xa5, sizeof out);
    size_t m = nl_rx(&st, f, n, now_ms, out, NL_FRAME_MAX);
    for (size_t i = NL_FRAME_MAX; i < sizeof out; i++) {
        if (out[i] != 0xa5) { CHECK(0, "nl_rx wrote past NL_FRAME_MAX"); break; }
    }
    CHECK(m == 0 || (m >= 60 && m <= NL_FRAME_MAX), "output frame length %zu", m);
    return m;
}

/* one request from (esrc, sip, sport); returns the parsed reply (ok = 0 if none) */
static struct reply ask_from(unsigned type, const uint8_t *boot_id, const uint8_t *cookie, uint64_t off, unsigned max,
                             const uint8_t *esrc, const uint8_t *sip, unsigned sport, size_t *out_len)
{
    uint8_t req[NL_REQ_LEN], f[1600];
    nl_build_request(req, KEY, (uint8_t)type, next_id++, boot_id, cookie, off, (uint16_t)max);
    size_t n = mk_udp(f, esrc, sip, sport, PORT, req, sizeof req);
    size_t m = rx(f, n);
    if (out_len) *out_len = m;
    struct reply r = parse_reply(out, m, sip, sport);
    if (r.ok) CHECK(r.req_id == next_id - 1 && r.type == (type | 0x80), "reply echoes the request");
    return r;
}
static struct reply ask(unsigned type, const uint8_t *boot_id, const uint8_t *cookie, uint64_t off, unsigned max)
{
    return ask_from(type, boot_id, cookie, off, max, GW_MAC, CLIENT_IP, CPORT, NULL);
}

/* ------------------------------------------------------------------ 1. hashes */

static void test_sha(void)
{
    static const struct { const char *msg, *digest; } v[] = {
        { "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
        { "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1" },
    };
    uint8_t d[32];
    char h[65];
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        struct sha256 s;
        sha256_init(&s);
        sha256_update(&s, v[i].msg, strlen(v[i].msg));
        sha256_final(&s, d);
        hex(d, 32, h);
        CHECK(!strcmp(h, v[i].digest), "SHA-256 vector %zu: %s", i, h);
    }
    { /* one million 'a', fed in uneven pieces */
        struct sha256 s;
        sha256_init(&s);
        uint8_t a[997];
        memset(a, 'a', sizeof a);
        size_t left = 1000000;
        while (left) { size_t n = left < sizeof a ? left : sizeof a; n = 1 + rnd() % n; sha256_update(&s, a, n); left -= n; }
        sha256_final(&s, d);
        hex(d, 32, h);
        CHECK(!strcmp(h, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "SHA-256 of 1e6 x 'a': %s", h);
    }
    /* RFC 4231 */
    static const struct { int klen; uint8_t kbyte; const char *key, *msg; int mrep; uint8_t mbyte; const char *mac; } m[] = {
        { 20, 0x0b, NULL, "Hi There", 0, 0, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7" },
        { 0, 0, "Jefe", "what do ya want for nothing?", 0, 0, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" },
        { 20, 0xaa, NULL, NULL, 50, 0xdd, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe" },
        { 131, 0xaa, NULL, "Test Using Larger Than Block-Size Key - Hash Key First", 0, 0,
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54" },
        { 131, 0xaa, NULL, "This is a test using a larger than block-size key and a larger than block-size data. "
                           "The key needs to be hashed before being used by the HMAC algorithm.", 0, 0,
          "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2" },
    };
    for (size_t i = 0; i < sizeof m / sizeof m[0]; i++) {
        uint8_t key[131], msg[256];
        size_t klen, mlen;
        if (m[i].key) { klen = strlen(m[i].key); memcpy(key, m[i].key, klen); } else { klen = (size_t)m[i].klen; memset(key, m[i].kbyte, klen); }
        if (m[i].msg) { mlen = strlen(m[i].msg); memcpy(msg, m[i].msg, mlen); } else { mlen = (size_t)m[i].mrep; memset(msg, m[i].mbyte, mlen); }
        hmac_sha256(key, klen, msg, mlen, d);
        hex(d, 32, h);
        CHECK(!strcmp(h, m[i].mac), "HMAC-SHA256 RFC 4231 case %zu: %s", i, h);
    }
    uint8_t a[32], b[32];
    memset(a, 7, 32); memset(b, 7, 32);
    CHECK(ct_equal(a, b, 32) == 1, "ct_equal equal");
    for (int i = 0; i < 32; i++) { b[i] ^= 0x80; CHECK(ct_equal(a, b, 32) == 0, "ct_equal differs at %d", i); b[i] ^= 0x80; }
}

/* ------------------------------------------------------------------ 2. rings */

static char pumped[3 * NL_DIAG_DATA];
static size_t n_pumped;
static void pump_c(char c) { if (n_pumped < sizeof pumped) pumped[n_pumped++] = c; }

static void test_rings(void)
{
    uint8_t *ring = calloc(1, NL_RING_MR_SIZE), *buf = malloc(4096);
    uintptr_t base = (uintptr_t)ring;
    uint64_t off, start, end;
    nl_ring_init(base);
    for (int i = 0; i < 1000; i++) nl_ring_putc(base, (char)(i * 7 + 3));
    off = 0;
    size_t n = nl_ring_read(base, &off, buf, 4096, &start, &end);
    CHECK(n == 1000 && off == 0 && start == 0 && end == 1000, "read all: n %zu off %llu", n, (unsigned long long)off);
    int same = 1;
    for (size_t i = 0; i < n; i++) same &= buf[i] == (uint8_t)(i * 7 + 3);
    CHECK(same, "ring content");
    off = 990;
    n = nl_ring_read(base, &off, buf, 4096, &start, &end);
    CHECK(n == 10 && off == 990, "read tail");
    off = 5000;
    n = nl_ring_read(base, &off, buf, 4096, &start, &end);
    CHECK(n == 0 && off == 1000, "read beyond the end is clamped");
    for (uint64_t i = 1000; i < NL_RING_DATA + 5000ull; i++) nl_ring_putc(base, (char)(i * 7 + 3)); /* wrap */
    off = 100;
    n = nl_ring_read(base, &off, buf, 16, &start, &end);
    CHECK(n == 16 && off == 5000 && start == 5000 && end == NL_RING_DATA + 5000ull, "overwritten start moves to the oldest byte: off %llu", (unsigned long long)off);
    CHECK(buf[0] == (uint8_t)(5000 * 7 + 3), "content after wrap");
    CHECK(!nl_ring_reset_requested(base), "no reset request");
    nl_ring_request_reset(base);
    CHECK(nl_ring_reset_requested(base), "reset request seen");
    /* a writer that lies: any head, any offset - the reader must stay inside the mapping (ASan checks) */
    struct nl_ring_hdr *h = (struct nl_ring_hdr *)ring;
    for (int i = 0; i < 200000; i++) {
        h->head = rnd() >> (rnd() % 64);
        off = rnd() >> (rnd() % 64);
        size_t max = rnd() % 4097;
        n = nl_ring_read(base, &off, buf, max, &start, &end);
        if (n > max || off > end || off < start || end - start > NL_RING_DATA) { CHECK(0, "hostile ring head: n %zu", n); break; }
    }
    n_checks++;
    free(ring);

    uint8_t *diag = calloc(1, NL_DIAG_MR_SIZE);
    uintptr_t db = (uintptr_t)diag;
    uint64_t pos = 0;
    CHECK(nl_diag_pump(db, &pos, pump_c) == 0, "diag before init: nothing");
    nl_diag_init(db);
    nl_diag_write(db, "line one\n", 9);
    nl_diag_write(db, "line two\n", 9);
    CHECK(nl_diag_pump(db, &pos, pump_c) == 18 && !memcmp(pumped, "line one\nline two\n", 18), "diag pump");
    CHECK(nl_diag_pump(db, &pos, pump_c) == 0, "diag pump: nothing new");
    for (int i = 0; i < 1000; i++) nl_diag_write(db, "0123456789\n", 11); /* laps the 4 KiB ring */
    n_pumped = 0;
    CHECK(nl_diag_pump(db, &pos, pump_c) == NL_DIAG_DATA, "diag pump after lapping gives the newest 4 KiB");
    struct nl_diag_hdr *dh = (struct nl_diag_hdr *)diag;
    for (int i = 0; i < 20000; i++) { /* a lying netlog cannot make the owner read outside the page */
        dh->head = rnd() >> (rnd() % 64);
        n_pumped = 0;
        if (nl_diag_pump(db, &pos, pump_c) > NL_DIAG_DATA) { CHECK(0, "hostile diag head"); break; }
    }
    n_checks++;
    free(diag);
    free(buf);
}

/* ------------------------------------------------------------------ 3. protocol */

static void test_arp(void)
{
    uint8_t f[1600];
    fresh_state(0);
    size_t m = nl_tick(&st, now_ms, out, NL_FRAME_MAX);
    CHECK(m == 60 && !memcmp(out, BCAST, 6) && !memcmp(out + 6, MY_MAC, 6) && rd16(out + 12) == 0x0806 && rd16(out + 20) == 1 &&
          !memcmp(out + 22, MY_MAC, 6) && !memcmp(out + 28, MY_IP, 4) && !memcmp(out + 38, GW_IP, 4), "ARP request for the gateway after link-up");
    CHECK(nl_tick(&st, now_ms + 10, out, NL_FRAME_MAX) == 0, "no second ARP request within a second");
    CHECK(nl_tick(&st, now_ms + 1000, out, NL_FRAME_MAX) == 60, "ARP retry after a second");

    m = rx(f, mk_arp(f, BCAST, PEER_MAC, 1, PEER_MAC, PEER_IP, (const uint8_t[6]){ 0 }, MY_IP));
    CHECK(m == 60 && !memcmp(out, PEER_MAC, 6) && rd16(out + 20) == 2 && !memcmp(out + 22, MY_MAC, 6) && !memcmp(out + 28, MY_IP, 4) &&
          !memcmp(out + 32, PEER_MAC, 6) && !memcmp(out + 38, PEER_IP, 4), "ARP reply for our address");
    CHECK(rx(f, mk_arp(f, BCAST, PEER_MAC, 1, PEER_MAC, PEER_IP, (const uint8_t[6]){ 0 }, OTHER_IP)) == 0, "no ARP reply for another address");
    CHECK(rx(f, mk_arp(f, BCAST, PEER_MAC, 1, EVIL_MAC, PEER_IP, (const uint8_t[6]){ 0 }, MY_IP)) == 0, "no ARP reply when the sender address is not the frame's source");
    CHECK(rx(f, mk_arp(f, BCAST, PEER_MAC, 1, PEER_MAC, MY_IP, (const uint8_t[6]){ 0 }, MY_IP)) == 0, "no ARP reply to somebody using our address");
    CHECK(rx(f, mk_arp(f, BCAST, MY_MAC, 1, MY_MAC, PEER_IP, (const uint8_t[6]){ 0 }, MY_IP)) == 0, "our own frames reflected: ignored");
    CHECK(rx(f, mk_arp(f, BCAST, BCAST, 1, BCAST, PEER_IP, (const uint8_t[6]){ 0 }, MY_IP)) == 0, "broadcast source address: ignored");
    mk_arp(f, BCAST, PEER_MAC, 1, PEER_MAC, PEER_IP, (const uint8_t[6]){ 0 }, MY_IP);
    f[18] = 8; /* hardware address length */
    CHECK(rx(f, 60) == 0, "ARP with a wrong address length: ignored");
    CHECK(rx(f, 41) == 0, "truncated ARP: ignored");

    /* the gateway's address: only a reply to our own request counts, and only within 3 s */
    fresh_state(0);
    CHECK(rx(f, mk_arp(f, MY_MAC, EVIL_MAC, 2, EVIL_MAC, GW_IP, MY_MAC, MY_IP)) == 0 && st.gw.state != 2, "unsolicited ARP reply for the gateway: not learned");
    nl_tick(&st, now_ms, out, NL_FRAME_MAX);
    now_ms += 4000;
    rx(f, mk_arp(f, MY_MAC, EVIL_MAC, 2, EVIL_MAC, GW_IP, MY_MAC, MY_IP));
    CHECK(st.gw.state != 2, "ARP reply 4 s after the request: not learned");
    nl_tick(&st, now_ms, out, NL_FRAME_MAX);
    rx(f, mk_arp(f, BCAST, GW_MAC, 2, GW_MAC, GW_IP, MY_MAC, MY_IP));
    CHECK(st.gw.state != 2, "ARP reply sent to broadcast: not learned");
    rx(f, mk_arp(f, MY_MAC, GW_MAC, 2, GW_MAC, GW_IP, MY_MAC, MY_IP));
    CHECK(st.gw.state == 2 && !memcmp(st.gw.mac, GW_MAC, 6), "ARP reply to our request: learned");
    rx(f, mk_arp(f, MY_MAC, EVIL_MAC, 2, EVIL_MAC, GW_IP, MY_MAC, MY_IP));
    CHECK(!memcmp(st.gw.mac, GW_MAC, 6), "a later unsolicited reply does not replace the gateway");
    /* pinned gateway: even a reply to our own request cannot change it */
    fresh_state(1);
    nl_tick(&st, now_ms, out, NL_FRAME_MAX);
    rx(f, mk_arp(f, MY_MAC, EVIL_MAC, 2, EVIL_MAC, GW_IP, MY_MAC, MY_IP));
    CHECK(!memcmp(st.gw.mac, GW_MAC, 6) && st.st.gw_mac_mismatch == 1, "pinned gateway MAC survives a racing forged reply");
}

static void test_protocol(void)
{
    uint8_t f[1600], zero8[8] = { 0 }, zero16[16] = { 0 };
    size_t m;
    log_start = 0; log_end = 5000;

    /* gateway unknown: the first authenticated request triggers an ARP request, not a reply */
    fresh_state(0);
    st.gw_burst = 0;
    struct reply r = ask_from(NL_T_HELLO, zero8, zero16, 0, 0, GW_MAC, CLIENT_IP, CPORT, &m);
    CHECK(!r.ok && m == 60 && rd16(out + 12) == 0x0806 && !memcmp(out + 38, GW_IP, 4), "no gateway MAC yet: ARP request instead of the reply");
    ask_from(NL_T_HELLO, zero8, zero16, 0, 0, GW_MAC, CLIENT_IP, CPORT, &m);
    CHECK(m == 0, "... and no second ARP request within a second");
    rx(f, mk_arp(f, MY_MAC, GW_MAC, 2, GW_MAC, GW_IP, MY_MAC, MY_IP));

    r = ask(NL_T_HELLO, zero8, zero16, 0, 0);
    CHECK(r.ok && r.status == NL_S_OK && r.data_len == 0 && r.start == 0 && r.end == 5000, "HELLO answered");
    CHECK(!memcmp(r.dmac, GW_MAC, 6), "reply to a client outside the subnet goes to the gateway's MAC");
    CHECK(r.udp_payload == 112 && r.udp_payload <= NL_REQ_LEN, "HELLO reply is not larger than the request");
    CHECK((r.flags & (NL_F_LINK | NL_F_GW)) == (NL_F_LINK | NL_F_GW), "flags: link, gateway");
    CHECK(!st.have_auth, "HELLO alone does not feed the dead-man timer");
    uint8_t boot[8], cookie[16];
    memcpy(boot, r.boot_id, 8); memcpy(cookie, r.cookie, 16);

    r = ask(NL_T_READ, boot, cookie, 0, 1024);
    int same = r.ok && r.data_len == 1024;
    for (unsigned i = 0; same && i < r.data_len; i++) same = r.data[i] == (uint8_t)(i * 7 + 3);
    CHECK(same && r.status == NL_S_OK && r.offset == 0, "READ 0..1024");
    CHECK(st.have_auth && st.last_auth_ms == now_ms && st.client_pos == 1024, "a fresh READ feeds the dead-man timer and records the client position");
    r = ask(NL_T_READ, boot, cookie, 4990, 5000);
    CHECK(r.ok && r.data_len == 10 && r.offset == 4990 && r.data[0] == (uint8_t)(4990 * 7 + 3), "READ near the end: max_len capped, short data");
    r = ask(NL_T_READ, boot, cookie, 5000, 1024);
    CHECK(r.ok && r.data_len == 0 && r.offset == 5000, "READ at the end: empty");
    r = ask(NL_T_READ, boot, cookie, 99999999, 1024);
    CHECK(r.ok && r.data_len == 0 && r.offset == 5000, "READ beyond the end: clamped");
    log_start = 3000;
    r = ask(NL_T_READ, boot, cookie, 100, 16);
    CHECK(r.ok && r.offset == 3000 && r.data_len == 16 && r.data[0] == (uint8_t)(3000 * 7 + 3), "READ of overwritten data: moved to the oldest byte");
    log_start = 0;
    r = ask(NL_T_READ, boot, cookie, 0, 0);
    CHECK(r.ok && r.data_len == 0, "READ with max_len 0");

    /* cookie binding */
    r = ask_from(NL_T_READ, boot, cookie, 0, 1024, GW_MAC, CLIENT_IP, CPORT + 1, NULL);
    CHECK(r.ok && r.status == NL_S_STALE && r.data_len == 0 && r.udp_payload <= NL_REQ_LEN, "READ with a cookie of another port: STALE, no data");
    r = ask_from(NL_T_READ, boot, cookie, 0, 1024, GW_MAC, (const uint8_t[4]){ 198, 51, 100, 19 }, CPORT, NULL);
    CHECK(r.ok && r.status == NL_S_STALE && r.data_len == 0, "READ with a cookie of another address: STALE, no data");
    r = ask(NL_T_READ, zero8, cookie, 0, 1024);
    CHECK(r.ok && r.status == NL_S_STALE && r.data_len == 0, "READ with another boot id: STALE");
    r = ask(NL_T_READ, boot, zero16, 0, 1024);
    CHECK(r.ok && r.status == NL_S_STALE && r.data_len == 0, "READ without a cookie: STALE");
    CHECK(r.ok && memcmp(r.cookie, zero16, 16), "STALE carries a new cookie");
    memcpy(cookie, r.cookie, 16);
    r = ask(NL_T_READ, boot, cookie, 0, 16);
    CHECK(r.ok && r.status == NL_S_OK && r.data_len == 16, "... which works");

    /* cookie lifetime: valid in its epoch and the next, not later */
    uint64_t t = now_ms;
    now_ms = (t / NL_COOKIE_EPOCH_MS + 1) * NL_COOKIE_EPOCH_MS + 5;
    r = ask(NL_T_READ, boot, cookie, 0, 16);
    CHECK(r.ok && r.status == NL_S_OK, "cookie still valid in the next 64 s window");
    now_ms += NL_COOKIE_EPOCH_MS;
    r = ask(NL_T_READ, boot, cookie, 0, 16);
    CHECK(r.ok && r.status == NL_S_STALE, "cookie refused two windows later");
    memcpy(cookie, r.cookie, 16);

    /* RESET */
    r = ask_from(NL_T_RESET, boot, cookie, 0, 0, GW_MAC, CLIENT_IP, CPORT + 1, NULL);
    CHECK(r.ok && r.status == NL_S_STALE && !st.reset_armed && !(r.flags & NL_F_RESETTING), "RESET from another port: refused");
    r = ask(NL_T_RESET, zero8, cookie, 0, 0);
    CHECK(r.ok && r.status == NL_S_STALE && !st.reset_armed, "RESET with another boot id: refused");
    r = ask(NL_T_RESET, boot, zero16, 0, 0);
    CHECK(r.ok && r.status == NL_S_STALE && !st.reset_armed, "RESET without a cookie: refused");
    { /* a RESET recorded in this boot is useless in the next one (new secret, new boot id) */
        uint8_t req[NL_REQ_LEN], rec[1600];
        nl_build_request(req, KEY, NL_T_RESET, 77, boot, cookie, 0, 0);
        size_t n = mk_udp(rec, GW_MAC, CLIENT_IP, CPORT, PORT, req, sizeof req);
        struct nl_state saved = st;
        fresh_state(0);
        rx(f, mk_arp(f, MY_MAC, GW_MAC, 2, GW_MAC, GW_IP, MY_MAC, MY_IP)); /* unsolicited: ignored, so ... */
        st.gw.state = 2; memcpy(st.gw.mac, GW_MAC, 6);                     /* ... set the gateway directly */
        m = rx(rec, n);
        r = parse_reply(out, m, CLIENT_IP, CPORT);
        CHECK(r.ok && r.status == NL_S_STALE && !st.reset_armed && memcmp(r.boot_id, boot, 8), "RESET replayed into another boot: refused");
        st = saved;
        m = rx(rec, n);
        r = parse_reply(out, m, CLIENT_IP, CPORT);
        CHECK(r.ok && r.status == NL_S_OK && st.reset_armed && st.reset_at_ms == now_ms + NL_RESET_DELAY_MS && (r.flags & NL_F_RESETTING),
              "RESET with this boot's id and a fresh cookie: accepted");
    }

    /* a neighbour on our subnet: resolved by ARP, never by what the frame claims */
    fresh_state(1);
    r = ask_from(NL_T_HELLO, zero8, zero16, 0, 0, PEER_MAC, PEER_IP, 5555, &m);
    CHECK(!r.ok && m == 60 && rd16(out + 12) == 0x0806 && rd16(out + 20) == 1 && !memcmp(out + 38, PEER_IP, 4), "on-link client: ARP request for it first");
    rx(f, mk_arp(f, MY_MAC, PEER_MAC, 2, PEER_MAC, PEER_IP, MY_MAC, MY_IP));
    r = ask_from(NL_T_HELLO, zero8, zero16, 0, 0, EVIL_MAC, PEER_IP, 5555, &m);
    CHECK(r.ok && !memcmp(r.dmac, PEER_MAC, 6), "reply goes to the MAC that answered ARP, not to the frame's source MAC");
    for (int i = 0; i < 18; i++) { /* more neighbours than cache slots */
        uint8_t ip[4] = { 192, 0, 2, (uint8_t)(172 + i) };
        ask_from(NL_T_HELLO, zero8, zero16, 0, 0, PEER_MAC, ip, 5555, &m);
        CHECK(m == 60 && rd16(out + 12) == 0x0806, "neighbour %d: ARP request", i);
    }
    r = ask_from(NL_T_HELLO, zero8, zero16, 0, 0, EVIL_MAC, PEER_IP, 5555, &m);
    CHECK(r.ok && !memcmp(r.dmac, PEER_MAC, 6), "the neighbour that answered ARP keeps its slot over the ones that did not");
    r = ask(NL_T_HELLO, zero8, zero16, 0, 0);
    CHECK(r.ok && !memcmp(r.dmac, GW_MAC, 6), "off-link client still answered through the pinned gateway");

    /* a log reader that returns more than asked must not leak or overflow */
    log_lies = 1;
    memcpy(boot, r.boot_id, 8); memcpy(cookie, r.cookie, 16);
    r = ask(NL_T_READ, boot, cookie, 0, 100);
    CHECK(r.ok && r.data_len == 0, "over-long log read is discarded");
    log_lies = 0;
}

/* ------------------------------------------------------------------ 4. garbage */

/* an ICMP echo request from (esrc, sip) with plen bytes of data */
static size_t mk_ping(uint8_t *f, const uint8_t *esrc, const uint8_t *sip, unsigned seq, size_t plen)
{
    memcpy(f, MY_MAC, 6); memcpy(f + 6, esrc, 6); wr16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45; ip[1] = 0; wr16(ip + 2, (unsigned)(28 + plen)); wr16(ip + 4, 0x7777); wr16(ip + 6, 0x4000); ip[8] = 55; ip[9] = 1;
    memcpy(ip + 12, sip, 4); memcpy(ip + 16, MY_IP, 4);
    fix_ip_csum(f);
    uint8_t *icmp = f + 34;
    icmp[0] = 8; icmp[1] = 0; wr16(icmp + 2, 0); wr16(icmp + 4, 0x1234); wr16(icmp + 6, seq);
    for (size_t i = 0; i < plen; i++) icmp[8 + i] = (uint8_t)(i * 5 + 1);
    wr16(icmp + 2, nl_inet_checksum(icmp, 8 + plen, 0));
    size_t n = 42 + plen;
    if (n < 60) { memset(f + n, 0, 60 - n); n = 60; }
    return n;
}

static void test_ping(void)
{
    uint8_t f[1600];
    fresh_state(1);
    now_ms += 5000;
    size_t n = mk_ping(f, GW_MAC, CLIENT_IP, 1, 56), m = rx(f, n);
    CHECK(m == 98 && !memcmp(out, GW_MAC, 6) && !memcmp(out + 6, MY_MAC, 6) && rd16(out + 12) == 0x0800 && out[14] == 0x45 &&
          rd16(out + 16) == 84 && out[23] == 1 && !memcmp(out + 26, MY_IP, 4) && !memcmp(out + 30, CLIENT_IP, 4) &&
          nl_inet_checksum(out + 14, 20, 0) == 0, "echo request from afar: a reply through the gateway");
    CHECK(out[34] == 0 && out[35] == 0 && nl_inet_checksum(out + 34, 64, 0) == 0 && !memcmp(out + 38, f + 38, 60),
          "echo reply: type 0, valid checksum, identifier, sequence and data as sent");
    CHECK(st.st.tx_ping == 1 && !st.have_auth, "counted; does not count as a console client (dead-man)");
    CHECK(rx(f, mk_ping(f, GW_MAC, CLIENT_IP, 2, 0)) == 60, "echo without data: a padded reply");

    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); f[36] ^= 1;
    CHECK(rx(f, n) == 0, "bad ICMP checksum: dropped");
    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); f[34] = 0; wr16(f + 36, 0); wr16(f + 36, nl_inet_checksum(f + 34, 64, 0));
    CHECK(rx(f, n) == 0, "an echo reply: not answered");
    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); f[35] = 1; wr16(f + 36, 0); wr16(f + 36, nl_inet_checksum(f + 34, 64, 0));
    CHECK(rx(f, n) == 0, "echo with a non-zero code: dropped");
    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); f[33] ^= 1; fix_ip_csum(f);
    CHECK(rx(f, n) == 0, "to another address: dropped");
    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); memcpy(f, BCAST, 6);
    CHECK(rx(f, n) == 0, "in a broadcast frame: dropped");
    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); wr16(f + 20, 0x2000); fix_ip_csum(f);
    CHECK(rx(f, n) == 0, "fragment: dropped");
    mk_ping(f, GW_MAC, CLIENT_IP, 3, 56); wr16(f + 16, 27); fix_ip_csum(f);
    CHECK(rx(f, n) == 0, "shorter than an ICMP header: dropped");
    CHECK(rx(f, mk_ping(f, GW_MAC, CLIENT_IP, 3, 1472)) == 1514, "the largest echo that fits one frame: answered");
    CHECK(rx(f, mk_ping(f, GW_MAC, CLIENT_IP, 3, 1473)) == 0, "larger: dropped");

    /* at most 10 a second */
    now_ms += 1000;
    int got = 0;
    for (int i = 0; i < 25; i++) got += rx(f, mk_ping(f, GW_MAC, CLIENT_IP, (unsigned)i, 8)) != 0;
    CHECK(got == 10, "a flood: %d replies within a second (10 allowed)", got);
    now_ms += 1000;
    CHECK(rx(f, mk_ping(f, GW_MAC, CLIENT_IP, 99, 8)) != 0, "the next second: answered again");

    /* a neighbour on the subnet whose MAC is not known yet: an ARP request first */
    fresh_state(1);
    m = rx(f, mk_ping(f, PEER_MAC, PEER_IP, 1, 8));
    CHECK(m == 60 && rd16(out + 12) == 0x0806 && rd16(out + 20) == 1 && !memcmp(out + 38, PEER_IP, 4), "unknown neighbour: ARP request instead of a reply");
    CHECK(st.st.tx_ping == 0, "no reply yet");
}

static void test_garbage(void)
{
    static uint8_t f[70000]; /* large: the test's own checksum helper follows whatever UDP length it wrote */
    uint8_t zero8[8] = { 0 }, zero16[16] = { 0 }, req[NL_REQ_LEN], good[1600], boot[8], cookie[16];
    fresh_state(1);
    struct reply r = ask(NL_T_HELLO, zero8, zero16, 0, 0);
    memcpy(boot, r.boot_id, 8); memcpy(cookie, r.cookie, 16);
    nl_build_request(req, KEY, NL_T_RESET, 4242, boot, cookie, 0, 0);
    size_t glen = mk_udp(good, GW_MAC, CLIENT_IP, CPORT, PORT, req, sizeof req);
    struct nl_stats before = st.st;

    /* every single-bit flip of the request payload, checksum repaired: the tag must catch each one */
    int replies = 0;
    for (size_t bit = 0; bit < NL_REQ_LEN * 8; bit++) {
        memcpy(f, good, glen);
        f[42 + bit / 8] ^= (uint8_t)(1 << (bit % 8));
        fix_udp_csum(f);
        replies += rx(f, glen) != 0;
    }
    CHECK(replies == 0 && !st.reset_armed && st.st.rx_auth_bad - before.rx_auth_bad == NL_REQ_LEN * 8,
          "%d single-bit flips of a valid RESET: %d replies, reset armed %d", NL_REQ_LEN * 8, replies, st.reset_armed);
    /* every single-bit flip of the headers, checksums NOT repaired */
    replies = 0;
    int allowed = 0;
    for (size_t bit = 0; bit < 42 * 8; bit++) {
        memcpy(f, good, glen);
        f[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        struct nl_state saved = st;
        size_t m = rx(f, glen);
        /* only a changed source MAC (bytes 6..11, still unicast and not ours) leaves a valid request */
        if (m) { if (bit / 8 >= 6 && bit / 8 < 12) allowed++; else replies++; }
        st = saved; /* the accepted ones arm the reset: undo */
    }
    CHECK(replies == 0, "single-bit flips of the Ethernet/IP/UDP headers: %d unexpected replies", replies);
    CHECK(allowed > 0 && allowed <= 48, "(a different source MAC is still a valid request: %d)", allowed);

    /* a request for another port, with IP options, fragmented, to another address, wrong protocol */
    memcpy(f, good, glen); wr16(f + 36, PORT + 1); fix_udp_csum(f);
    CHECK(rx(f, glen) == 0, "other UDP port: dropped");
    memcpy(f, good, glen); f[14] = 0x46; fix_ip_csum(f);
    CHECK(rx(f, glen) == 0, "IP options: dropped");
    memcpy(f, good, glen); wr16(f + 20, 0x2000); fix_ip_csum(f);
    CHECK(rx(f, glen) == 0, "first fragment: dropped");
    memcpy(f, good, glen); wr16(f + 20, 0x0001); fix_ip_csum(f);
    CHECK(rx(f, glen) == 0, "later fragment: dropped");
    memcpy(f, good, glen); f[33] ^= 1; fix_ip_csum(f); fix_udp_csum(f);
    CHECK(rx(f, glen) == 0, "another destination address: dropped");
    memcpy(f, good, glen); f[23] = 1; fix_ip_csum(f);
    CHECK(rx(f, glen) == 0, "ICMP: dropped");
    memcpy(f, good, glen); memcpy(f, BCAST, 6);
    CHECK(rx(f, glen) == 0, "IP in a broadcast frame: dropped");
    memcpy(f, good, glen); memcpy(f + 26, MY_IP, 4); fix_ip_csum(f); fix_udp_csum(f);
    CHECK(rx(f, glen) == 0, "our own address as the source: dropped");
    memcpy(f, good, glen); f[26] = 224; fix_ip_csum(f); fix_udp_csum(f);
    CHECK(rx(f, glen) == 0, "multicast source: dropped");
    memcpy(f, good, glen); wr16(f + 34, 0); fix_udp_csum(f);
    CHECK(rx(f, glen) == 0, "source port 0: dropped");
    memcpy(f, good, glen); wr16(f + 40, 0); /* no UDP checksum: allowed by IPv4, the tag still protects */
    { struct nl_state saved = st; CHECK(rx(f, glen) != 0, "UDP checksum 0 (none): accepted"); st = saved; }
    for (size_t n = 0; n < glen; n++) { /* every truncation of a valid request */
        if (rx(good, n) != 0) { CHECK(0, "truncated to %zu bytes: answered", n); break; }
    }
    n_checks++;
    for (size_t n = glen + 1; n < 2048; n += 7) { /* trailing bytes after the IP packet are padding: fine */
        memcpy(f, good, glen); memset(f + glen, 0xee, n - glen);
        struct nl_state saved = st;
        size_t m = rx(f, n);
        if ((n <= NL_FRAME_MAX + 4) != (m != 0)) { CHECK(0, "frame padded to %zu bytes: reply %zu", n, m); break; }
        st = saved;
    }
    n_checks++;
    CHECK(!st.reset_armed, "nothing above armed the reset");

    /* bulk: random frames and mutated valid frames of every length */
    uint64_t answered = 0, n_frames = 3000000;
    before = st.st;
    for (uint64_t i = 0; i < n_frames; i++) {
        size_t n;
        switch (rnd() % 5) {
        case 0: /* noise */
            n = rnd() % 2048;
            for (size_t k = 0; k < n; k++) f[k] = (uint8_t)rnd();
            break;
        case 1: /* noise behind a plausible Ethernet + IP/ARP start */
            n = 14 + rnd() % 1600;
            for (size_t k = 0; k < n; k++) f[k] = (uint8_t)rnd();
            memcpy(f, rnd() & 1 ? MY_MAC : BCAST, 6); memcpy(f + 6, GW_MAC, 6);
            wr16(f + 12, rnd() & 1 ? 0x0800 : 0x0806);
            if (rnd() & 1) { f[14] = 0x45; f[23] = 17; memcpy(f + 30, MY_IP, 4); wr16(f + 36, PORT); }
            break;
        case 2: /* a valid request with 1..6 bytes changed anywhere */
            memcpy(f, good, glen); n = glen;
            for (int k = 1 + (int)(rnd() % 6); k > 0; k--) f[rnd() % glen] = (uint8_t)rnd();
            break;
        case 3: /* ... changed in the payload, checksums repaired, random length field games */
            memcpy(f, good, glen); n = glen;
            for (int k = 1 + (int)(rnd() % 6); k > 0; k--) f[42 + rnd() % NL_REQ_LEN] ^= (uint8_t)(1 + rnd() % 255);
            if (rnd() % 4 == 0) wr16(f + 38, (unsigned)rnd());
            if (rnd() % 4 == 0) { wr16(f + 16, (unsigned)rnd()); fix_ip_csum(f); }
            fix_udp_csum(f);
            break;
        default: /* ARP with random fields */
            n = mk_arp(f, rnd() & 1 ? MY_MAC : BCAST, PEER_MAC, 1 + (unsigned)(rnd() % 2), PEER_MAC, PEER_IP, MY_MAC, MY_IP);
            for (int k = (int)(rnd() % 4); k > 0; k--) f[14 + rnd() % 28] = (uint8_t)rnd();
            n = 14 + rnd() % 47;
            break;
        }
        now_ms += rnd() % 3;
        size_t m = nl_rx(&st, f, n, now_ms, out, NL_FRAME_MAX);
        if (m) {
            answered++;
            /* whatever was answered must be an ARP reply or a properly authenticated protocol reply */
            int arp = m == 60 && rd16(out + 12) == 0x0806 && rd16(out + 20) == 2;
            int echo = rd16(out + 12) == 0x0800 && out[23] == 1 && out[34] == 0;
            if (echo) { CHECK(0, "frame %llu: an echo reply to garbage", (unsigned long long)i); break; }
            if (!arp) {
                unsigned sport = rd16(f + 34);
                struct reply rr = parse_reply(out, m, f + 26, sport);
                if (!rr.ok || st.st.rx_auth_ok == before.rx_auth_ok) { CHECK(0, "frame %llu: unexpected reply of %zu bytes", (unsigned long long)i, m); break; }
                before.rx_auth_ok = st.st.rx_auth_ok;
            }
        }
        if (rnd() % 1000 == 0) nl_tick(&st, now_ms, out, NL_FRAME_MAX);
    }
    n_checks++;
    printf("  garbage: %llu frames, %llu answered (ARP replies and untouched valid requests), %llu bad tags, %llu dropped\n",
           (unsigned long long)n_frames, (unsigned long long)answered, (unsigned long long)(st.st.rx_auth_bad - before.rx_auth_bad),
           (unsigned long long)(st.st.rx_dropped - before.rx_dropped));
    CHECK(st.st.rx_frames - before.rx_frames == n_frames, "every frame was counted");

    /* output buffer too small: refuse instead of writing */
    CHECK(nl_rx(&st, good, glen, now_ms, out, 100) == 0 && nl_tick(&st, now_ms, out, 100) == 0, "small output buffer: nothing written");
}

/* ------------------------------------------------------------------ 6. phase 2: the TCP fork and the packet rings */
#include "../pktring.h"
#define LPORT 41500

static size_t mk_tcp(uint8_t *f, const uint8_t *esrc, const uint8_t *sip, const uint8_t *dip, unsigned sport, unsigned dport, size_t plen)
{
    memcpy(f, MY_MAC, 6); memcpy(f + 6, esrc, 6); wr16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45; ip[1] = 0; wr16(ip + 2, (unsigned)(40 + plen)); wr16(ip + 4, 0x1111); wr16(ip + 6, 0x4000); ip[8] = 57; ip[9] = 6;
    memcpy(ip + 12, sip, 4); memcpy(ip + 16, dip, 4);
    fix_ip_csum(f);
    memset(f + 34, 0, 20);
    wr16(f + 34, sport); wr16(f + 36, dport); f[46] = 0x50; f[47] = 0x10;
    for (size_t i = 0; i < plen; i++) f[54 + i] = (uint8_t)(i * 3);
    size_t n = 54 + plen;
    if (n < 60) { memset(f + n, 0, 60 - n); n = 60; }
    return n;
}
/* an IPv4 packet as the broker would queue it: TCP from (sip, sport) to (dip, dport) */
static size_t mk_out(uint8_t *p, const uint8_t *sip, unsigned sport, const uint8_t *dip, unsigned dport, size_t plen)
{
    uint8_t f[1600];
    mk_tcp(f, MY_MAC, sip, dip, sport, dport, plen);
    memcpy(p, f + 14, 40 + plen);
    return 40 + plen;
}
static size_t fwd_tx(const uint8_t *p, size_t n)
{
    memset(out, 0xa5, sizeof out);
    size_t m = nl_fwd_tx(&st, p, n, now_ms, out, NL_FRAME_MAX);
    for (size_t i = NL_FRAME_MAX; i < sizeof out; i++) {
        if (out[i] != 0xa5) { CHECK(0, "nl_fwd_tx wrote past NL_FRAME_MAX"); break; }
    }
    CHECK(m == 0 || (m >= 60 && m <= NL_FRAME_MAX), "nl_fwd_tx frame length %zu", m);
    return m;
}

static void test_fwd(void)
{
    uint8_t f[1600], p[1600];
    /* phase 1 image (no link port): TCP is dropped as before, the broker's packets go nowhere */
    fresh_state(1);
    size_t n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    CHECK(rx(f, n) == 0 && st.fwd_len == 0 && st.st.fwd_rx == 0, "no link port: a TCP segment is dropped");
    CHECK(fwd_tx(p, mk_out(p, MY_IP, LPORT, CLIENT_IP, 5555, 10)) == 0, "no link port: nothing of the broker's is sent");

    fresh_state(1);
    st.cfg.fwd_port = LPORT;
    /* in: exactly TCP to our address and the link port */
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    CHECK(rx(f, n) == 0 && st.fwd_len == 140 && st.st.fwd_rx == 1, "a TCP segment for the link port is handed over whole (fwd_len %zu)", st.fwd_len);
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT + 1, 100)) == 0 && st.fwd_len == 140,
          "the data link's port (link port + 1, docs/DATA_LINK.md) is handed over too");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT + 2, 100)) == 0 && st.fwd_len == 0, "another TCP port: not handed over");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, 22, 0)) == 0 && st.fwd_len == 0, "port 22: not handed over");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, OTHER_IP, 5555, LPORT, 100)) == 0 && st.fwd_len == 0, "another destination address: not handed over");
    CHECK(rx(f, mk_tcp(f, GW_MAC, MY_IP, MY_IP, 5555, LPORT, 100)) == 0 && st.fwd_len == 0, "from our own address: not handed over");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 0, LPORT, 100)) == 0 && st.fwd_len == 0, "source port 0: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    f[14 + 6] = 0x20; fix_ip_csum(f); /* more fragments */
    CHECK(rx(f, n) == 0 && st.fwd_len == 0, "a fragment: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    f[14 + 6] = 0; f[14 + 7] = 5; fix_ip_csum(f); /* fragment offset */
    CHECK(rx(f, n) == 0 && st.fwd_len == 0, "a later fragment: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    f[14] = 0x46; fix_ip_csum(f);
    CHECK(rx(f, n) == 0 && st.fwd_len == 0, "IP options: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    f[14 + 10] ^= 1;
    CHECK(rx(f, n) == 0 && st.fwd_len == 0, "bad IP checksum: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    wr16(f + 16, 39); fix_ip_csum(f);
    CHECK(rx(f, n) == 0 && st.fwd_len == 0, "shorter than a TCP header: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 100);
    wr16(f + 16, 1500); fix_ip_csum(f);
    CHECK(rx(f, n) == 0 && st.fwd_len == 0, "a length beyond the frame: not handed over");
    /* the length handed over is the IP packet's, never the frame's (padding, trailers stay behind) */
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 0);
    CHECK(n == 60 && rx(f, n) == 0 && st.fwd_len == 40, "a padded frame: 40 bytes handed over, not 46");
    /* every frame length from nothing to a full frame, random bytes after a valid prefix: never more than the frame */
    for (size_t len = 0; len <= 1514; len++) {
        mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 1460);
        size_t m = rx(f, len);
        CHECK(m == 0 && (st.fwd_len == 0 || NL_FWD_OFF + st.fwd_len <= len), "frame cut to %zu bytes: fwd_len %zu", len, st.fwd_len);
    }

    /* the peer pin: only the gateway's address gets through, either way */
    fresh_state(1);
    st.cfg.fwd_port = LPORT; st.cfg.peer_pinned = true; memcpy(st.cfg.peer, CLIENT_IP, 4);
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 10)) == 0 && st.fwd_len == 50, "pinned peer: its segment is handed over");
    CHECK(rx(f, mk_tcp(f, GW_MAC, PEER_IP, MY_IP, 5555, LPORT, 10)) == 0 && st.fwd_len == 0, "pinned peer: anyone else's is not");
    CHECK(fwd_tx(p, mk_out(p, MY_IP, LPORT, PEER_IP, 5555, 10)) == 0 && st.st.fwd_tx_bad == 1, "pinned peer: the broker cannot send to anyone else");

    /* out: only what a TCP engine on the link port sends */
    fresh_state(1);
    st.cfg.fwd_port = LPORT;
    size_t pn = mk_out(p, MY_IP, LPORT, CLIENT_IP, 5555, 100);
    size_t m = fwd_tx(p, pn);
    CHECK(m == 14 + pn && !memcmp(out, GW_MAC, 6) && !memcmp(out + 6, MY_MAC, 6) && rd16(out + 12) == 0x0800 && !memcmp(out + 14, p, pn),
          "the broker's packet goes out to the gateway's MAC unchanged (%zu bytes)", m);
    CHECK(fwd_tx(p, mk_out(p, MY_IP, LPORT, PEER_IP, 5555, 0)) == 60 && rd16(out + 12) == 0x0806,
          "an on-link peer with no MAC yet: the packet is dropped, an ARP request goes out instead");
    struct { const char *what; int at; uint8_t val; } bad[] = {
        { "UDP", 9, 17 }, { "ICMP", 9, 1 }, { "IP options", 0, 0x46 }, { "IPv6 version", 0, 0x65 }, { "a fragment", 6, 0x20 },
        { "another source address", 15, 1 }, { "to ourselves", 99, 0 }, { "to a multicast address", 16, 224 },
        { "to 0.x", 16, 0 }, { "to loopback", 16, 127 }, { "another source port", 21, 1 },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        pn = mk_out(p, MY_IP, LPORT, CLIENT_IP, 5555, 100);
        if (bad[i].at == 99) memcpy(p + 16, MY_IP, 4);
        else p[bad[i].at] = bad[i].val;
        uint64_t before = st.st.fwd_tx_bad;
        CHECK(fwd_tx(p, pn) == 0 && st.st.fwd_tx_bad == before + 1, "the broker cannot send %s", bad[i].what);
    }
    pn = mk_out(p, MY_IP, LPORT, CLIENT_IP, 5555, 100);
    CHECK(fwd_tx(p, pn - 1) == 0 && fwd_tx(p, pn + 1) == 0 && fwd_tx(p, 39) == 0 && fwd_tx(p, 0) == 0, "a length that is not the packet's own: refused");
    static uint8_t big[4000];
    wr16(big + 2, 1501);
    mk_out(big, MY_IP, LPORT, CLIENT_IP, 5555, 1460);
    wr16(big + 2, 1501);
    CHECK(fwd_tx(big, 1501) == 0, "longer than one frame: refused");
    CHECK(nl_fwd_tx(&st, p, pn, now_ms, out, 100) == 0, "small output buffer: nothing written");
    {   /* netlog_tx fuzz target, 10.11: a 20-byte packet (the ring's smallest) has no ports; netlog read its
         * "source port" from the two bytes after it. A heap block of exactly 20 bytes: ASan sees any read past */
        uint8_t *h20 = malloc(20);
        memcpy(h20, p, 20);
        wr16(h20 + 2, 20);
        uint64_t before = st.st.fwd_tx_bad, pbefore = st.st.pub_tx_bad;
        CHECK(nl_fwd_tx(&st, h20, 20, now_ms, out, NL_FRAME_MAX) == 0 && st.st.fwd_tx_bad == before + 1,
              "a 20-byte packet from the broker: refused, nothing read past it");
        st.cfg.pub_port = 443;
        CHECK(nl_pub_tx(&st, h20, 20, now_ms, out, NL_FRAME_MAX) == 0 && st.st.pub_tx_bad == pbefore + 1,
              "a 20-byte packet from the edge: refused, nothing read past it");
        st.cfg.pub_port = 0;
        free(h20);
    }
    /* garbage from a broker gone wrong: random packets, and valid ones with random damage */
    uint64_t sent = 0;
    for (int i = 0; i < 300000; i++) {
        size_t len = rnd() % 1600;
        if (i & 1) {
            for (size_t j = 0; j < len; j++) p[j] = (uint8_t)rnd();
        } else {
            len = mk_out(p, MY_IP, LPORT, CLIENT_IP, 5555, rnd() % 1400);
            for (int k = (int)(rnd() % 4); k > 0; k--) p[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8));
            if (rnd() % 8 == 0) len = rnd() % 1600;
        }
        m = fwd_tx(p, len);
        if (m && rd16(out + 12) == 0x0800) {
            sent++;
            /* whatever got out is TCP from our address and the link port, unfragmented, of its own length */
            CHECK(out[14] == 0x45 && out[23] == 6 && !memcmp(out + 26, MY_IP, 4) && (rd16(out + 34) == LPORT || rd16(out + 34) == LPORT + 1) && !(rd16(out + 20) & 0x3fff)
                  && rd16(out + 16) == len && m == (14 + len < 60 ? 60 : 14 + len), "a damaged packet that went out is still the link's own TCP");
        }
    }
    n_checks++;
    printf("  fwd: 300000 packets from a broker gone wrong, %llu went out (all of them TCP from the link port), %llu refused\n",
           (unsigned long long)sent, (unsigned long long)st.st.fwd_tx_bad);
}

/* docs/EDGE_SEL4.md: the public port (HTTPS) goes to the edge PD from any address, beside the link port */
#define PPORT 443
static size_t pub_tx(const uint8_t *p, size_t n)
{
    memset(out, 0xa5, sizeof out);
    size_t m = nl_pub_tx(&st, p, n, now_ms, out, NL_FRAME_MAX);
    for (size_t i = NL_FRAME_MAX; i < sizeof out; i++) {
        if (out[i] != 0xa5) { CHECK(0, "nl_pub_tx wrote past NL_FRAME_MAX"); break; }
    }
    CHECK(m == 0 || (m >= 60 && m <= NL_FRAME_MAX), "nl_pub_tx frame length %zu", m);
    return m;
}

static void test_pub(void)
{
    uint8_t f[1600], p[1600];
    fresh_state(1);
    size_t n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, PPORT, 100);
    CHECK(rx(f, n) == 0 && st.pub_len == 0 && st.st.pub_rx == 0, "no public port: TCP to 443 is dropped");
    CHECK(pub_tx(p, mk_out(p, MY_IP, PPORT, CLIENT_IP, 5555, 10)) == 0, "no public port: nothing of the edge's is sent");

    /* both ports, the link one pinned to the gateway */
    fresh_state(1);
    st.cfg.fwd_port = LPORT; st.cfg.peer_pinned = true; memcpy(st.cfg.peer, PEER_IP, 4);
    st.cfg.pub_port = PPORT;
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, PPORT, 100)) == 0 && st.pub_len == 140 && st.fwd_len == 0 && st.st.pub_rx == 1,
          "a segment for the public port from anyone goes to the edge whole (pub_len %zu)", st.pub_len);
    CHECK(rx(f, mk_tcp(f, GW_MAC, PEER_IP, MY_IP, 5555, PPORT, 10)) == 0 && st.pub_len == 50 && st.fwd_len == 0,
          "... also from the gateway's address");
    CHECK(rx(f, mk_tcp(f, GW_MAC, PEER_IP, MY_IP, 5555, LPORT, 10)) == 0 && st.fwd_len == 50 && st.pub_len == 0,
          "the link port still goes to the broker");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, LPORT, 10)) == 0 && st.fwd_len == 0 && st.pub_len == 0,
          "the link port from anyone else: neither");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, 80, 10)) == 0 && st.fwd_len == 0 && st.pub_len == 0,
          "another port: neither");
    CHECK(pub_tx(p, mk_out(p, MY_IP, 80, CLIENT_IP, 5555, 10)) == 0, "without the plain port the edge cannot send from 80");
    st.cfg.pub_http_port = 80;
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, 80, 10)) == 0 && st.pub_len == 50 && st.fwd_len == 0,
          "with the plain port: a segment for 80 from anyone goes to the edge");
    {
        size_t m80 = pub_tx(p, mk_out(p, MY_IP, 80, CLIENT_IP, 5555, 10));
        CHECK(m80 >= 14 + 50 && rd16(out + 34) == 80, "... and the edge's answer from 80 goes out (%zu bytes)", m80);
    }
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, 81, 10)) == 0 && st.pub_len == 0, "81: still neither");
    CHECK(pub_tx(p, mk_out(p, MY_IP, 81, CLIENT_IP, 5555, 10)) == 0, "the edge cannot send from 81");
    st.cfg.pub_http_port = 0;
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 0, PPORT, 10)) == 0 && st.pub_len == 0, "source port 0: not handed over");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, OTHER_IP, 5555, PPORT, 10)) == 0 && st.pub_len == 0, "another destination: not handed over");
    n = mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, PPORT, 100);
    f[14 + 6] = 0x20;
    wr16(f + 14 + 10, 0);
    wr16(f + 14 + 10, nl_inet_checksum(f + 14, 20, 0));
    CHECK(rx(f, n) == 0 && st.pub_len == 0, "a fragment for the public port: not handed over");

    /* out: the edge sends TCP from 443 to anyone (not pinned), nothing else; never from the link port */
    size_t pn = mk_out(p, MY_IP, PPORT, CLIENT_IP, 5555, 100);
    uint64_t pub_sent = st.st.pub_tx;
    size_t m = pub_tx(p, pn);
    CHECK(m == 14 + pn && !memcmp(out, GW_MAC, 6) && !memcmp(out + 14, p, pn) && st.st.pub_tx == pub_sent + 1,
          "the edge's packet to an outside client goes out unchanged (%zu bytes)", m);
    uint64_t before = st.st.pub_tx_bad;
    CHECK(pub_tx(p, mk_out(p, MY_IP, LPORT, PEER_IP, 5555, 10)) == 0 && st.st.pub_tx_bad == before + 1,
          "the edge cannot send from the link port (no talking to the gateway as the broker)");
    before = st.st.fwd_tx_bad;
    CHECK(fwd_tx(p, mk_out(p, MY_IP, PPORT, PEER_IP, 5555, 10)) == 0 && st.st.fwd_tx_bad == before + 1,
          "the broker cannot send from the public port");
    uint64_t sent = 0;
    for (int i = 0; i < 300000; i++) {
        size_t len = rnd() % 1600;
        if (i & 1) {
            for (size_t j = 0; j < len; j++) p[j] = (uint8_t)rnd();
        } else {
            len = mk_out(p, MY_IP, (rnd() & 1) ? PPORT : LPORT, CLIENT_IP, 5555, rnd() % 1400);
            for (int k = (int)(rnd() % 4); k > 0; k--) p[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8));
            if (rnd() % 8 == 0) len = rnd() % 1600;
        }
        m = pub_tx(p, len);
        if (m && rd16(out + 12) == 0x0800) {
            sent++;
            CHECK(out[14] == 0x45 && out[23] == 6 && !memcmp(out + 26, MY_IP, 4) && rd16(out + 34) == PPORT && !(rd16(out + 20) & 0x3fff)
                  && rd16(out + 16) == len, "a damaged packet of the edge that went out is still TCP from 443");
        }
    }
    n_checks++;
    printf("  pub: 300000 packets from an edge gone wrong, %llu went out (all TCP from 443), %llu refused\n",
           (unsigned long long)sent, (unsigned long long)st.st.pub_tx_bad);
}

/* ------------------------------------------------------------------ 7. the fetch PD (docs/FETCH_NODE.md) */
static const uint8_t DNS_IP[4] = { 9, 9, 9, 9 }, SITE_IP[4] = { 93, 184, 216, 34 }, META_IP[4] = { 169, 254, 169, 254 };
static const uint8_t INFRA_IP[4] = { 198, 51, 100, 151 }, LAN_IP[4] = { 10, 0, 2, 2 };

static size_t fetch_tx(const uint8_t *p, size_t n)
{
    memset(out, 0xa5, sizeof out);
    size_t m = nl_fetch_tx(&st, p, n, now_ms, out, NL_FRAME_MAX);
    for (size_t i = NL_FRAME_MAX; i < sizeof out; i++) {
        if (out[i] != 0xa5) { CHECK(0, "nl_fetch_tx wrote past NL_FRAME_MAX"); break; }
    }
    CHECK(m == 0 || (m >= 60 && m <= NL_FRAME_MAX), "nl_fetch_tx frame length %zu", m);
    return m;
}
/* a UDP packet as the fetch PD would queue it (no checksum: netlog does not look at it) */
static size_t mk_out_udp(uint8_t *p, unsigned sport, const uint8_t *dip, unsigned dport, size_t plen)
{
    p[0] = 0x45; p[1] = 0; wr16(p + 2, (unsigned)(28 + plen)); wr16(p + 4, 0x2222); wr16(p + 6, 0x4000); p[8] = 64; p[9] = 17;
    memcpy(p + 12, MY_IP, 4); memcpy(p + 16, dip, 4);
    wr16(p + 10, 0); wr16(p + 10, nl_inet_checksum(p, 20, 0));
    wr16(p + 20, sport); wr16(p + 22, dport); wr16(p + 24, (unsigned)(8 + plen)); wr16(p + 26, 0);
    for (size_t i = 0; i < plen; i++) p[28 + i] = (uint8_t)i;
    return 28 + plen;
}
/* a UDP frame from (sip, sport) to our dport, any payload */
static size_t mk_udp_to(uint8_t *f, const uint8_t *sip, unsigned sport, unsigned dport, size_t plen)
{
    uint8_t pl[512];
    for (size_t i = 0; i < plen && i < sizeof pl; i++) pl[i] = (uint8_t)(i * 7);
    return mk_udp(f, GW_MAC, sip, sport, dport, pl, plen);
}
static void fetch_cfg(void)
{
    fresh_state(1);
    st.cfg.fwd_port = LPORT; st.cfg.pub_port = PPORT; st.cfg.pub_http_port = 80;
    st.cfg.fetch = true;
    static const uint16_t dp[4] = { 80, 443, 8080, 8443 };
    memcpy(st.cfg.fetch_dports, dp, sizeof dp); st.cfg.fetch_ndports = 4;
    memcpy(st.cfg.fetch_dns[0], DNS_IP, 4); st.cfg.fetch_ndns = 1;
    memcpy(st.cfg.fetch_deny[0].ip, INFRA_IP, 4); st.cfg.fetch_deny[0].prefix = 32;
    st.cfg.fetch_deny[1].ip[0] = 203; st.cfg.fetch_deny[1].ip[1] = 0; st.cfg.fetch_deny[1].ip[2] = 114; st.cfg.fetch_deny[1].prefix = 24;
    st.cfg.fetch_ndeny = 2;
}

static void test_fetch(void)
{
    uint8_t f[1600], p[1600];
    fresh_state(1);
    st.cfg.pub_port = PPORT;
    CHECK(rx(f, mk_tcp(f, GW_MAC, SITE_IP, MY_IP, 443, 50000, 100)) == 0 && st.fetch_len == 0 && st.pub_len == 0,
          "no fetch PD: an answer to an ephemeral port is dropped");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, SITE_IP, 443, 10)) == 0, "no fetch PD: nothing of its is sent");

    fetch_cfg();
    /* out: TCP from an ephemeral port to an allowed port of a public address */
    size_t pn = mk_out(p, MY_IP, 50000, SITE_IP, 443, 100);
    uint64_t sent = st.st.fetch_tx;
    size_t m = fetch_tx(p, pn);
    CHECK(m == 14 + pn && !memcmp(out, GW_MAC, 6) && !memcmp(out + 14, p, pn) && st.st.fetch_tx == sent + 1,
          "fetch: TCP 50000 -> 93.184.216.34:443 goes out unchanged (%zu bytes)", m);
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 65535, SITE_IP, 8443, 0)) > 0, "... from 65535 to 8443 too");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 49152, SITE_IP, 80, 0)) > 0, "... from 49152 to 80 too");
    uint64_t bad = st.st.fetch_tx_bad;
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 49151, SITE_IP, 443, 10)) == 0, "fetch cannot send from below 49152");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, PPORT, SITE_IP, 443, 10)) == 0, "... nor from the edge's port 443");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 80, CLIENT_IP, 5555, 10)) == 0, "... nor from the edge's port 80");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, LPORT, PEER_IP, 443, 10)) == 0, "... nor from the link port");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, SITE_IP, 22, 10)) == 0, "fetch cannot connect to port 22");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, SITE_IP, 25, 10)) == 0, "... nor 25");
    CHECK(fetch_tx(p, mk_out(p, OTHER_IP, 50000, SITE_IP, 443, 10)) == 0, "... nor from another source address");
    static const uint8_t priv[][4] = {
        { 10, 0, 2, 2 }, { 127, 0, 0, 1 }, { 169, 254, 169, 254 }, { 172, 16, 0, 1 }, { 172, 31, 255, 255 }, { 192, 168, 1, 1 },
        { 100, 64, 0, 1 }, { 100, 127, 255, 254 }, { 0, 1, 2, 3 }, { 224, 0, 0, 1 }, { 255, 255, 255, 255 }, { 240, 0, 0, 1 },
        { 192, 0, 0, 8 }, { 192, 0, 2, 1 }, { 198, 18, 0, 1 }, { 198, 19, 255, 1 }, { 198, 51, 100, 7 }, { 203, 0, 113, 9 },
        { 192, 0, 2, 171 } /* ours */, { 192, 0, 2, 129 } /* the gateway */, { 198, 51, 100, 151 } /* a deny entry */,
        { 203, 0, 114, 200 } /* in a deny network */,
        { 192, 0, 0, 9 }, { 192, 0, 0, 10 }, { 239, 255, 255, 255 }, /* "global" to Python's is_global: netcfg.py must not differ */
    };
    int all = 1;
    for (size_t i = 0; i < sizeof priv / sizeof priv[0]; i++) {
        if (fetch_tx(p, mk_out(p, MY_IP, 50000, priv[i], 443, 10))) { all = 0; printf("  went out to %u.%u.%u.%u\n", priv[i][0], priv[i][1], priv[i][2], priv[i][3]); }
        if (nl_fetch_dst_ok(&st, priv[i], 443)) all = 0;
    }
    CHECK(all, "fetch cannot reach private, special, own, gateway or denied addresses (%zu kinds)", sizeof priv / sizeof priv[0]);
    static const uint8_t pub_ok[][4] = { { 100, 63, 0, 1 }, { 100, 128, 0, 1 }, { 172, 32, 0, 1 }, { 198, 20, 0, 1 }, { 203, 0, 115, 1 }, { 1, 1, 1, 1 } };
    all = 1;
    for (size_t i = 0; i < sizeof pub_ok / sizeof pub_ok[0]; i++) all &= nl_fetch_dst_ok(&st, pub_ok[i], 443);
    CHECK(all, "... but the public neighbours of those ranges are reachable");
    CHECK(st.st.fetch_tx_bad == bad + 7 + sizeof priv / sizeof priv[0], "every refusal is counted (%llu)",
          (unsigned long long)(st.st.fetch_tx_bad - bad));
    {
        size_t n6 = mk_out(p, MY_IP, 50000, SITE_IP, 443, 10);
        p[0] = 0x60; /* an IPv6 header in place of the IPv4 one: fetch is IPv4-only */
        CHECK(fetch_tx(p, n6) == 0, "fetch cannot send an IPv6 packet");
    }
    CHECK(pub_tx(p, mk_out(p, MY_IP, 50000, SITE_IP, 443, 10)) == 0, "the edge cannot send from a fetch port");
    CHECK(fwd_tx(p, mk_out(p, MY_IP, 50000, PEER_IP, 443, 10)) == 0, "the broker cannot send from a fetch port");

    /* out: DNS to a resolver only */
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, DNS_IP, 53, 30)) > 0 && out[14 + 9] == 17, "fetch: UDP 50001 -> resolver:53 goes out");
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, SITE_IP, 53, 30)) == 0, "... not to another address's 53");
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, DNS_IP, 54, 30)) == 0, "... not to another port of the resolver");
    CHECK(fetch_tx(p, mk_out_udp(p, 1000, DNS_IP, 53, 30)) == 0, "... not from a low port");
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, SITE_IP, 443, 30)) == 0, "no UDP to an allowed TCP port (no QUIC)");
    pn = mk_out_udp(p, 50001, DNS_IP, 53, 30);
    wr16(p + 24, 20);
    CHECK(fetch_tx(p, pn) == 0, "... nor with a UDP length that disagrees with the packet");
    pn = mk_out(p, MY_IP, 50000, SITE_IP, 443, 10);
    p[9] = 1; wr16(p + 10, 0); wr16(p + 10, nl_inet_checksum(p, 20, 0));
    CHECK(fetch_tx(p, pn) == 0, "... nor ICMP");
    pn = mk_out(p, MY_IP, 50000, SITE_IP, 443, 10);
    wr16(p + 6, 0x2000);
    CHECK(fetch_tx(p, pn) == 0, "... nor a fragment");

    /* in */
    CHECK(rx(f, mk_tcp(f, GW_MAC, SITE_IP, MY_IP, 443, 50000, 100)) == 0 && st.fetch_len == 140 && st.pub_len == 0 && st.fwd_len == 0,
          "fetch: TCP from 93.184.216.34:443 to 50000 is handed to the fetch PD whole (%zu)", st.fetch_len);
    CHECK(rx(f, mk_tcp(f, GW_MAC, SITE_IP, MY_IP, 8080, 65535, 0)) == 0 && st.fetch_len == 40, "... from 8080 to 65535 too");
    CHECK(rx(f, mk_tcp(f, GW_MAC, SITE_IP, MY_IP, 22, 50000, 10)) == 0 && st.fetch_len == 0, "not from port 22");
    CHECK(rx(f, mk_tcp(f, GW_MAC, SITE_IP, MY_IP, 443, 49151, 10)) == 0 && st.fetch_len == 0, "not to a port below 49152");
    CHECK(rx(f, mk_tcp(f, GW_MAC, LAN_IP, MY_IP, 443, 50000, 10)) == 0 && st.fetch_len == 0, "not from a private address");
    CHECK(rx(f, mk_tcp(f, GW_MAC, INFRA_IP, MY_IP, 443, 50000, 10)) == 0 && st.fetch_len == 0, "not from a denied address");
    CHECK(rx(f, mk_tcp(f, GW_MAC, CLIENT_IP, MY_IP, 5555, PPORT, 10)) == 0 && st.pub_len == 50 && st.fetch_len == 0,
          "the edge's port still goes to the edge");
    CHECK(rx(f, mk_tcp(f, GW_MAC, SITE_IP, MY_IP, 443, PPORT, 10)) == 0 && st.pub_len == 50 && st.fetch_len == 0,
          "... also from 443 of a site (that is a client of the edge, not an answer to fetch)");
    CHECK(rx(f, mk_udp_to(f, DNS_IP, 53, 50001, 60)) == 0 && st.fetch_len == 88, "a resolver's answer to 50001 goes to the fetch PD (%zu)", st.fetch_len);
    CHECK(rx(f, mk_udp_to(f, SITE_IP, 53, 50001, 60)) == 0 && st.fetch_len == 0, "... not one from another address");
    CHECK(rx(f, mk_udp_to(f, DNS_IP, 54, 50001, 60)) == 0 && st.fetch_len == 0, "... not one from another port");
    CHECK(rx(f, mk_udp_to(f, DNS_IP, 53, 40000, 60)) == 0 && st.fetch_len == 0, "... not one to a low port");
    {
        uint64_t ok = st.st.rx_udp_port;
        uint8_t req[NL_REQ_LEN];
        nl_build_request(req, KEY, NL_T_HELLO, 1, NULL, NULL, 0, 0);
        CHECK(rx(f, mk_udp(f, GW_MAC, CLIENT_IP, 5555, PORT, req, sizeof req)) > 0 && st.st.rx_udp_port == ok + 1 && st.fetch_len == 0,
              "the console still answers");
    }

    /* TESTS ONLY: an exception for the host behind slirp */
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, LAN_IP, 443, 10)) == 0, "without the test exception 10.0.2.2 is refused");
    memcpy(st.cfg.fetch_dev[0].ip, LAN_IP, 4); st.cfg.fetch_dev[0].port = 8443; st.cfg.fetch_ndev = 1;
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, LAN_IP, 8443, 10)) > 0, "with it, exactly 10.0.2.2:8443 goes out");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, LAN_IP, 443, 10)) == 0, "... but not 10.0.2.2:443");
    CHECK(fetch_tx(p, mk_out(p, MY_IP, 50000, META_IP, 8443, 10)) == 0, "... nor the metadata address");
    CHECK(rx(f, mk_tcp(f, GW_MAC, LAN_IP, MY_IP, 8443, 50000, 10)) == 0 && st.fetch_len == 50, "... and its answers come in");
    CHECK(rx(f, mk_tcp(f, GW_MAC, LAN_IP, MY_IP, 443, 50000, 10)) == 0 && st.fetch_len == 0, "... but not from 10.0.2.2:443");
    /* TESTS ONLY (netcfg.py fetch_dev_shift): the resolvers on a shifted port; 0 = 53 as before */
    st.cfg.fetch_dns_port = 40053;
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, DNS_IP, 40053, 30)) > 0, "shifted: UDP to resolver:40053 goes out");
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, DNS_IP, 53, 30)) == 0, "... and no longer to :53");
    CHECK(rx(f, mk_udp_to(f, DNS_IP, 40053, 50001, 60)) == 0 && st.fetch_len == 88, "... its answers from :40053 come in");
    CHECK(rx(f, mk_udp_to(f, DNS_IP, 53, 50001, 60)) == 0 && st.fetch_len == 0, "... not ones from :53");
    st.cfg.fetch_dns_port = 0;
    CHECK(fetch_tx(p, mk_out_udp(p, 50001, DNS_IP, 53, 30)) > 0, "fetch_dns_port 0: resolver:53 again");

    /* a fetch PD gone wrong: whatever goes out is TCP/UDP from a fetch port to an allowed place */
    st.cfg.fetch_ndev = 0;
    uint64_t went = 0;
    for (int i = 0; i < 300000; i++) {
        size_t len = rnd() % 1600;
        if (i % 3 == 0) {
            for (size_t j = 0; j < len; j++) p[j] = (uint8_t)rnd();
        } else {
            const uint8_t *dst = (rnd() & 1) ? SITE_IP : (rnd() & 1) ? DNS_IP : priv[rnd() % (sizeof priv / sizeof priv[0])];
            unsigned sport = (rnd() & 1) ? 49152 + (unsigned)(rnd() % 16384) : (unsigned)(rnd() % 65536);
            unsigned dport = (rnd() & 1) ? (rnd() & 1 ? 443 : 53) : (unsigned)(rnd() % 65536);
            len = (i & 1) ? mk_out(p, MY_IP, sport, dst, dport, rnd() % 1400) : mk_out_udp(p, sport, dst, dport, rnd() % 1400);
            for (int k = (int)(rnd() % 3); k > 0; k--) p[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8));
            if (rnd() % 8 == 0) len = rnd() % 1600;
        }
        m = fetch_tx(p, len);
        if (m && rd16(out + 12) == 0x0800) {
            went++;
            const uint8_t *ip = out + 14;
            unsigned sp = rd16(ip + 20), dp = rd16(ip + 22);
            int fine = ip[0] == 0x45 && !memcmp(ip + 12, MY_IP, 4) && !(rd16(ip + 6) & 0x3fff) && rd16(ip + 2) == len && sp >= 49152;
            if (ip[9] == 6) fine = fine && nl_fetch_dst_ok(&st, ip + 16, (uint16_t)dp) && (dp == 80 || dp == 443 || dp == 8080 || dp == 8443)
                                 && ip[16] != 10 && ip[16] != 127 && ip[16] != 169 && ip[16] < 224 && memcmp(ip + 16, MY_IP, 4);
            else fine = fine && ip[9] == 17 && dp == 53 && !memcmp(ip + 16, DNS_IP, 4);
            CHECK(fine, "a damaged packet of the fetch PD that went out is still allowed (proto %u, %u -> %u)", ip[9], sp, dp);
        }
    }
    n_checks++;
    printf("  fetch: 300000 packets from a fetch PD gone wrong, %llu went out (all allowed), %llu refused\n",
           (unsigned long long)went, (unsigned long long)st.st.fetch_tx_bad);
}

/* docs/NODE_CLOCK.md: UDP to the pinned time servers only, and only their one answer to the port that asked */
static void test_fetch_time(void)
{
    static uint8_t f[1600], p[1600], pl[1100];
    static const uint8_t T1[4] = { 162, 159, 200, 1 }, T2[4] = { 51, 81, 57, 55 }, TPRIV[4] = { 10, 1, 2, 3 },
                         TDENY[4] = { 203, 0, 114, 5 };
    for (size_t i = 0; i < sizeof pl; i++) pl[i] = (uint8_t)(i * 13);
    fetch_cfg();
    CHECK(nl_fetch_time_slot(&st, T1, 2003) < 0, "no time servers configured: none is one");
    CHECK(fetch_tx(p, mk_out_udp(p, 50010, T1, 2003, 1024)) == 0, "... and no UDP goes to it");
    memcpy(st.cfg.fetch_time[0].ip, T1, 4); st.cfg.fetch_time[0].port = 2003;
    memcpy(st.cfg.fetch_time[1].ip, T2, 4); st.cfg.fetch_time[1].port = 2002;
    memcpy(st.cfg.fetch_time[2].ip, TPRIV, 4); st.cfg.fetch_time[2].port = 2002;
    memcpy(st.cfg.fetch_time[3].ip, TDENY, 4); st.cfg.fetch_time[3].port = 2002;
    memcpy(st.cfg.fetch_time[4].ip, MY_IP, 4); st.cfg.fetch_time[4].port = 2002;
    st.cfg.fetch_ntime = 5;

    /* out */
    uint64_t bad = st.st.fetch_tx_bad;
    size_t pn = mk_out_udp(p, 50010, T1, 2003, 1024);
    CHECK(fetch_tx(p, pn) == 14 + pn && st.st.fetch_time_tx == 1, "fetch: a 1024-byte request to 162.159.200.1:2003 goes out");
    CHECK(fetch_tx(p, mk_out_udp(p, 50011, T2, 2002, 1024)) > 0 && st.st.fetch_time_tx == 2, "... and one to 51.81.57.55:2002");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, T1, 2002, 1024)) == 0, "not to another port of a time server");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, T2, 2003, 1024)) == 0, "... nor to another server's port");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, SITE_IP, 2003, 1024)) == 0, "... nor to another address on that port");
    CHECK(fetch_tx(p, mk_out_udp(p, 1000, T1, 2003, 1024)) == 0, "... nor from a low port");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, T1, 2003, 1025)) == 0, "... nor longer than 1024 bytes");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, T1, 2003, 0)) == 0, "... nor empty");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, TPRIV, 2002, 1024)) == 0, "a pinned private address is refused all the same");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, TDENY, 2002, 1024)) == 0, "... and a pinned denied one");
    CHECK(fetch_tx(p, mk_out_udp(p, 50012, MY_IP, 2002, 1024)) == 0, "... and our own address");
    pn = mk_out_udp(p, 50012, T1, 2003, 100);
    wr16(p + 24, 120);
    CHECK(fetch_tx(p, pn) == 0, "... and a UDP length that disagrees with the packet");
    CHECK(st.st.fetch_tx_bad == bad + 10 && st.st.fetch_time_tx == 2, "every refusal is counted (%llu)",
          (unsigned long long)(st.st.fetch_tx_bad - bad));
    CHECK(nl_fetch_time_slot(&st, T1, 2003) == 0 && nl_fetch_time_slot(&st, T2, 2002) == 1 &&
          nl_fetch_time_slot(&st, TPRIV, 2002) < 0 && nl_fetch_time_slot(&st, TDENY, 2002) < 0, "the slots");

    /* in: the one answer to the port that asked */
    uint64_t drop = st.st.fetch_time_drop;
    CHECK(rx(f, mk_udp(f, GW_MAC, T1, 2003, 50011, pl, 1000)) == 0 && st.fetch_len == 0, "an answer of 162.159.200.1 to another port is dropped");
    CHECK(rx(f, mk_udp(f, GW_MAC, T1, 2003, 50010, pl, 1025)) == 0 && st.fetch_len == 0, "... and one longer than 1024 bytes");
    CHECK(rx(f, mk_udp(f, GW_MAC, T1, 2003, 50010, pl, 0)) == 0 && st.fetch_len == 0, "... and an empty one");
    CHECK(rx(f, mk_udp(f, GW_MAC, T1, 2003, 50010, pl, 1024)) == 0 && st.fetch_len == 28 + 1024 && st.st.fetch_time_rx == 1,
          "its answer to 50010 goes to the fetch PD (%zu)", st.fetch_len);
    CHECK(rx(f, mk_udp(f, GW_MAC, T1, 2003, 50010, pl, 1024)) == 0 && st.fetch_len == 0, "... but a second one is dropped (replay)");
    CHECK(rx(f, mk_udp(f, GW_MAC, SITE_IP, 2003, 50011, pl, 100)) == 0 && st.fetch_len == 0, "an unpinned address's datagram is dropped");
    CHECK(rx(f, mk_udp(f, GW_MAC, T2, 2003, 50011, pl, 100)) == 0 && st.fetch_len == 0, "... and one from a wrong port of a pinned one");
    CHECK(rx(f, mk_udp(f, GW_MAC, T2, 2002, 40000, pl, 100)) == 0 && st.fetch_len == 0, "... and one to a low port");
    now_ms += NL_TIME_ANSWER_MS + 1;
    CHECK(rx(f, mk_udp(f, GW_MAC, T2, 2002, 50011, pl, 100)) == 0 && st.fetch_len == 0, "an answer later than 10 s is dropped");
    CHECK(st.st.fetch_time_drop == drop + 5 && st.st.fetch_time_rx == 1, "the drops of the servers' datagrams are counted (%llu)",
          (unsigned long long)(st.st.fetch_time_drop - drop));
    CHECK(fetch_tx(p, mk_out_udp(p, 50020, T2, 2002, 1024)) > 0, "a new request");
    CHECK(rx(f, mk_udp(f, GW_MAC, T2, 2002, 50011, pl, 100)) == 0 && st.fetch_len == 0, "... the old port is no longer open");
    CHECK(rx(f, mk_udp(f, GW_MAC, T2, 2002, 50020, pl, 100)) == 0 && st.fetch_len == 128, "... the new one is, once");
    CHECK(rx(f, mk_udp(f, GW_MAC, TPRIV, 2002, 50020, pl, 100)) == 0 && st.fetch_len == 0, "a pinned private address never comes in");
    CHECK(rx(f, mk_udp_to(f, DNS_IP, 53, 50001, 60)) == 0 && st.fetch_len == 88, "DNS answers still come in");
    {
        uint64_t ok = st.st.rx_udp_port;
        uint8_t req[NL_REQ_LEN];
        nl_build_request(req, KEY, NL_T_HELLO, 1, NULL, NULL, 0, 0);
        CHECK(rx(f, mk_udp(f, GW_MAC, CLIENT_IP, 5555, PORT, req, sizeof req)) > 0 && st.st.rx_udp_port == ok + 1 && st.fetch_len == 0,
              "the console still answers");
        CHECK(fetch_tx(p, mk_out_udp(p, 50021, T1, 2003, 100)) > 0, "a request from 50021");
        CHECK(rx(f, mk_udp(f, GW_MAC, T1, 2003, PORT, req, sizeof req)) > 0 && st.st.rx_udp_port == ok + 2 && st.fetch_len == 0,
              "a datagram of a time server to the console's port is the console's, not fetch's");
    }

    /* a fetch PD gone wrong: whatever UDP goes out is DNS to a resolver or a request to a pinned public server */
    uint64_t went = 0;
    for (int i = 0; i < 200000; i++) {
        static const uint8_t *const dsts[] = { T1, T2, TPRIV, TDENY, MY_IP, DNS_IP, SITE_IP };
        const uint8_t *dst = dsts[rnd() % 7];
        unsigned sport = (rnd() & 1) ? 49152 + (unsigned)(rnd() % 16384) : (unsigned)(rnd() % 65536);
        unsigned dport = (rnd() & 1) ? (rnd() & 1 ? 2002 : 2003) : (rnd() & 1) ? 53 : (unsigned)(rnd() % 65536);
        size_t len = mk_out_udp(p, sport, dst, dport, rnd() % 1300);
        for (int k = (int)(rnd() % 3); k > 0; k--) p[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8));
        size_t m = fetch_tx(p, len);
        if (m && rd16(out + 12) == 0x0800) {
            went++;
            const uint8_t *ip = out + 14;
            unsigned sp = rd16(ip + 20), dp = rd16(ip + 22);
            int fine = ip[0] == 0x45 && ip[9] == 17 && !memcmp(ip + 12, MY_IP, 4) && sp >= 49152 && rd16(ip + 2) == len;
            fine = fine && ((dp == 53 && !memcmp(ip + 16, DNS_IP, 4)) ||
                            (len <= 28 + 1024 && ((dp == 2003 && !memcmp(ip + 16, T1, 4)) || (dp == 2002 && !memcmp(ip + 16, T2, 4)))));
            CHECK(fine, "a damaged UDP packet of the fetch PD that went out is still allowed (%u -> %u)", sp, dp);
        }
    }
    n_checks++;
    printf("  fetch time: 200000 UDP packets from a fetch PD gone wrong, %llu went out (all allowed)\n", (unsigned long long)went);
}

static void test_pktring(void)
{
    static uint8_t mem[PKR_MR_SIZE + 64] __attribute__((aligned(64)));
    static uint8_t pkt[PKR_MAX_PKT + 8], got[PKR_MAX_PKT + 64];
    struct pkr_hdr *h = (struct pkr_hdr *)mem;
    struct pkr_end prod, cons;
    memset(mem, 0, sizeof mem);
    memset(mem + PKR_MR_SIZE, 0x5a, 64); /* canary after the region */
    pkr_end_init(&prod, (uintptr_t)mem);
    pkr_end_init(&cons, (uintptr_t)mem);

    /* order and content through many wraps, every length */
    uint64_t in = 0, outn = 0;
    int bad = 0;
    for (int round = 0; round < 3000; round++) {
        unsigned k = (unsigned)(rnd() % 40);
        for (unsigned i = 0; i < k; i++) {
            size_t len = PKR_MIN_PKT + (size_t)(rnd() % (PKR_MAX_PKT - PKR_MIN_PKT + 1));
            for (size_t j = 0; j < len; j++) pkt[j] = (uint8_t)(in * 31 + j);
            pkt[0] = (uint8_t)len; pkt[1] = (uint8_t)(len >> 8);
            if (pkr_put(&prod, pkt, len)) in++;
            else if (pkr_room(&prod)) bad++;
        }
        k = (unsigned)(rnd() % 40);
        for (unsigned i = 0; i < k; i++) {
            size_t len = pkr_get(&cons, got);
            if (!len) break;
            if (len != ((size_t)got[0] | (size_t)got[1] << 8)) bad++;
            for (size_t j = 2; j < len; j++) if (got[j] != (uint8_t)(outn * 31 + j)) { bad++; break; }
            outn++;
        }
    }
    while (pkr_get(&cons, got)) outn++;
    CHECK(bad == 0 && in == outn && in > 20000, "%llu packets through the ring in order, %llu out, %d damaged", (unsigned long long)in, (unsigned long long)outn, bad);
    CHECK(!pkr_put(&prod, pkt, PKR_MIN_PKT - 1) && !pkr_put(&prod, pkt, PKR_MAX_PKT + 1) && !pkr_put(&prod, pkt, 0), "lengths outside 20..1500 are not queued");
    unsigned fill = 0;
    while (pkr_put(&prod, pkt, 100)) fill++;
    CHECK(fill == PKR_SLOTS && pkr_room(&prod) == 0, "a full ring holds %u packets and takes no more", fill);
    while (pkr_get(&cons, got)) {}

    /* a consumer that lies about its index: the producer writes nothing it should not */
    for (int i = 0; i < 200000; i++) {
        h->cons = (uint32_t)rnd();
        (void)pkr_put(&prod, pkt, PKR_MIN_PKT + (size_t)(rnd() % 1400));
    }
    CHECK(prod.peer_bad > 0, "an impossible consumer index is noticed (%llu times)", (unsigned long long)prod.peer_bad);
    /* a producer that lies about its index and about lengths: the consumer copies nothing out of bounds */
    memset(got + PKR_MAX_PKT, 0x77, 64);
    for (int i = 0; i < 200000; i++) {
        h->prod = (uint32_t)rnd();
        if (i % 3 == 0) h->prod = cons.idx + 1 + (uint32_t)(rnd() % PKR_SLOTS);
        *(volatile uint32_t *)pkr_slot(&cons, cons.idx) = (i & 1) ? (uint32_t)rnd() : (uint32_t)(rnd() % 4000);
        size_t len = pkr_get(&cons, got);
        if (len && (len < PKR_MIN_PKT || len > PKR_MAX_PKT)) bad++;
    }
    int canary = 1;
    for (int i = 0; i < 64; i++) canary &= got[PKR_MAX_PKT + i] == 0x77 && mem[PKR_MR_SIZE + i] == 0x5a;
    CHECK(bad == 0 && canary && cons.peer_bad > 0, "a lying producer: no length outside 20..1500 returned, nothing written out of bounds (%llu refusals)",
          (unsigned long long)cons.peer_bad);

    /* a side that starts again (the restarted broker) picks the ring up where its peer is */
    memset(mem, 0, PKR_MR_SIZE);
    pkr_end_init(&prod, (uintptr_t)mem);
    pkr_end_init(&cons, (uintptr_t)mem);
    for (int i = 0; i < 1000; i++) { (void)pkr_put(&prod, pkt, 60); if (i % 2) (void)pkr_get(&cons, got); }
    struct pkr_end prod2, cons2;
    pkr_producer_resume(&prod2, (uintptr_t)mem);
    CHECK(prod2.idx == prod.idx && pkr_room(&prod2) == pkr_room(&prod), "a producer that starts again continues from its last count");
    while (pkr_get(&cons, got)) {}
    CHECK(pkr_put(&prod2, pkt, 60) && pkr_get(&cons, got) == 60, "... and its next packet arrives");
    for (int i = 0; i < 300; i++) (void)pkr_put(&prod2, pkt, 60);
    pkr_consumer_resume(&cons2, (uintptr_t)mem);
    CHECK(pkr_get(&cons2, got) == 0 && pkr_room(&prod2) == PKR_SLOTS, "a consumer that starts again skips what was queued and frees the ring");
    CHECK(pkr_put(&prod2, pkt, 77) && pkr_get(&cons2, got) == 77, "... and gets the next packet");
}

int main(void)
{
    for (int i = 0; i < 32; i++) KEY[i] = (uint8_t)(0x40 + i);
    test_sha();
    test_rings();
    test_arp();
    test_protocol();
    test_ping();
    test_garbage();
    test_fwd();
    test_pub();
    test_fetch();
    test_fetch_time();
    test_pktring();
    printf("netlog host tests: %d checks, %d failed\n", n_checks, n_fail);
    printf(n_fail ? "NETLOG TEST FAIL\n" : "NETLOG TEST PASS\n");
    return n_fail ? 1 : 0;
}
