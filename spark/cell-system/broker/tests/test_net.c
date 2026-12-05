/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark broker: host test of the network half under ASan + UBSan (docs/NET_PHASE2.md, section 7).
 *
 *   make -C cell-system BOARD=x86_64_generic SPARK_LINK=net broker-test
 *
 * What is under test is what the PD runs: broker/net.c and lwIP with broker/lwip/lwipopts.h, unchanged.
 * This file plays the two neighbours: netlog (it owns the other ends of the two packet rings) and the
 * Rust half (it reads what arrives on a connection and writes it back). The peer on the network is
 * hostile: a few hundred thousand packets - noise, well-formed segments with every field random,
 * segments aimed at live connections (in and out of window, every flag, broken options), IPv4 headers
 * that lie - are pushed through the ring between rounds of honest traffic. Pass: no report from the
 * sanitizers, no lwIP assertion, every packet the broker emits is a TCP segment from its own address
 * and port, every honest connection opened in the middle of it is served - also one whose handshake
 * has a burst of forged SYNs inside its round trip - and after all of it a new connection is still
 * accepted and echoes.
 *
 * Built twice: with lwIP's fixed pools as in the PD (how it behaves when they run out), and with every
 * lwIP object a malloc of its own (BK_HOST_TEST_MALLOC: ASan then sees any overrun or use after free
 * inside lwIP, which a pool hides). netlog's filter (netlog/tests) stands in front of all this in the
 * image; here it is left out on purpose, so lwIP sees more than it ever would. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pktring.h"
#include "logring.h"

/* net.c: set by the Microkit tool in the PD */
extern uintptr_t nl_fwd_rx_base, nl_fwd_tx_base, nl_tsc_base, bk_diag_base;
uintptr_t bk_in_base, bk_out_base;
uint64_t bk_starts(void) { return 1; }
/* broker.c: the guardian PD's rings. Here always "mapped", so that the data listener (BK_CFG_PORT+1) exists too. */
static uint8_t gd_to[0x1000 + 2048], gd_from[0x1000 + 2048]; /* RING_HDR + cap each, as the real regions */
bool bk_rings_guardian(uintptr_t *to_gd, uintptr_t *from_gd, uintptr_t *cap)
{
    *to_gd = (uintptr_t)gd_to;
    *from_gd = (uintptr_t)gd_from;
    *cap = 2048;
    return true;
}
int bk_net_link(int i);
void bk_net_init(void);
void bk_net_event(void);
int bk_net_conns(void);
int bk_net_state(int i);
uint32_t bk_net_gen(int i);
size_t bk_net_read(int i, uint8_t *dst, size_t cap);
size_t bk_net_write(int i, const uint8_t *p, size_t n);
void bk_net_flush(int i);
void bk_net_close(int i);
void bk_net_finish(int i);
void bk_net_keep(int i);
int bk_net_half_open_max(void);

#define US_IP 0x0a00020fu /* 10.0.2.15: tests/stub/link_cfg.h */
#define US_PORT 41500
enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32 };

static uint64_t rng_s = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void)
{
    rng_s ^= rng_s << 13;
    rng_s ^= rng_s >> 7;
    rng_s ^= rng_s << 17;
    return rng_s;
}
static unsigned checks, failed;
static void check(bool ok, const char *what)
{
    checks++;
    if (!ok) {
        failed++;
        printf("FAIL: %s\n", what);
    }
}

/* ---------------------------------------------------------------- the Rust half: an echo, sometimes moody */
static bool chaos;
static int kept = -1;
static uint64_t app_rx, app_conns;
static uint32_t seen_gen[8];

void broker_net_start(void) {}
void broker_net_poll(void)
{
    static uint8_t buf[4096];
    for (int i = 0; i < bk_net_conns(); i++) {
        int st = bk_net_state(i);
        if (st == 0) continue;
        if (bk_net_gen(i) != seen_gen[i]) {
            seen_gen[i] = bk_net_gen(i);
            app_conns++;
            if (kept == i) kept = -1;
        }
        size_t n;
        while ((n = bk_net_read(i, buf, 1 + rnd() % sizeof buf)) > 0) {
            app_rx += n;
            bk_net_write(i, buf, n); /* no room: these bytes are not echoed; the honest rounds stay small */
        }
        bk_net_flush(i);
        if (st == 2) bk_net_finish(i); /* the peer closed its side */
        else if (st == 3) bk_net_close(i);
        else if (chaos && rnd() % 499 == 0) {
            switch (rnd() % 3) {
            case 0: /* "authenticated": like the real one, a newer session ends the one before it */
                if (kept >= 0 && kept != i) bk_net_finish(kept);
                bk_net_keep(i);
                kept = i;
                break;
            case 1: bk_net_close(i); break;
            default: bk_net_finish(i); break;
            }
        }
        if (kept == i && bk_net_state(i) == 0) kept = -1;
    }
}

/* ---------------------------------------------------------------- netlog's ends of the rings, packet building */
static struct pkr_end to_broker, from_broker;
static uint64_t sent, emitted, emitted_bad;

static uint16_t csum(const uint8_t *p, size_t n, uint32_t s)
{
    for (size_t i = 0; i + 1 < n; i += 2) s += (uint32_t)p[i] << 8 | p[i + 1];
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}
static void be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void be32(uint8_t *p, uint32_t v) { be16(p, (uint16_t)(v >> 16)); be16(p + 2, (uint16_t)v); }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)rd16(p) << 16 | rd16(p + 2); }

/* IPv4 (20 bytes, DF) + TCP (20 + options padded to 4) + data, both checksums right. */
static size_t mk(uint8_t *p, uint32_t src, uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags,
                 uint16_t win, const uint8_t *opt, size_t optlen, const uint8_t *data, size_t dlen)
{
    size_t ol = (optlen + 3) & ~(size_t)3, tl = 20 + ol + dlen, n = 20 + tl;
    memset(p, 0, 40 + ol);
    p[0] = 0x45; be16(p + 2, (uint16_t)n); p[6] = 0x40; p[8] = 64; p[9] = 6;
    be32(p + 12, src); be32(p + 16, US_IP);
    be16(p + 10, csum(p, 20, 0));
    uint8_t *t = p + 20;
    be16(t, sport); be16(t + 2, dport); be32(t + 4, seq); be32(t + 8, ack);
    t[12] = (uint8_t)((5 + ol / 4) << 4); t[13] = flags; be16(t + 14, win);
    if (optlen) memcpy(t + 20, opt, optlen);
    if (dlen) memcpy(t + 20 + ol, data, dlen);
    uint32_t ph = (src >> 16) + (src & 0xffff) + (US_IP >> 16) + (US_IP & 0xffff) + 6 + (uint32_t)tl;
    be16(t + 16, csum(t, tl, ph));
    return n;
}
static void fix_tcp_csum(uint8_t *p, size_t n)
{
    uint8_t *t = p + 20;
    size_t tl = n - 20;
    uint32_t src = rd32(p + 12), dst = rd32(p + 16);
    be16(t + 16, 0);
    be16(t + 16, csum(t, tl, (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + 6 + (uint32_t)tl));
}
static void push(const uint8_t *p, size_t n)
{
    if (pkr_put(&to_broker, p, n)) sent++;
}

/* One honest client. */
struct cli {
    uint32_t ip, snd_nxt, rcv_nxt;
    uint16_t port, dport; /* dport: US_PORT (the invocation link) or US_PORT + 1 (the data link) */
    bool est, gone;
    uint8_t got[8192];
    size_t ngot;
};
static struct cli *watch[4];

/* Let the broker work, then take everything it sent: it must all be TCP from its address and port. */
static void pump(void)
{
    static uint8_t out[PKR_MAX_PKT], pkt[80];
    bk_net_event();
    size_t n;
    while ((n = pkr_get(&from_broker, out)) > 0) {
        emitted++;
        size_t hl = (out[0] & 15) * 4u;
        if (n < 40 || out[0] >> 4 != 4 || hl != 20 || out[9] != 6 || rd16(out + 2) != n || rd32(out + 12) != US_IP
            || (rd16(out + 20) != US_PORT && rd16(out + 20) != US_PORT + 1) || (size_t)(out[32] >> 4) * 4 < 20 || 20 + (size_t)(out[32] >> 4) * 4 > n) {
            emitted_bad++;
            continue;
        }
        size_t th = (size_t)(out[32] >> 4) * 4, dl = n - 20 - th;
        uint8_t fl = out[33];
        uint32_t seq = rd32(out + 24);
        for (unsigned k = 0; k < 4; k++) {
            struct cli *c = watch[k];
            if (!c || c->gone || rd32(out + 16) != c->ip || rd16(out + 22) != c->port) continue;
            if (fl & RST) { c->gone = true; continue; }
            if (!c->est) {
                if ((fl & (SYN | ACK)) == (SYN | ACK) && rd32(out + 28) == c->snd_nxt) {
                    c->rcv_nxt = seq + 1;
                    c->est = true;
                    push(pkt, mk(pkt, c->ip, c->port, c->dport, c->snd_nxt, c->rcv_nxt, ACK, 65535, NULL, 0, NULL, 0));
                }
                continue;
            }
            if (seq != c->rcv_nxt) continue; /* a retransmission or out of order: the next ACK says where we are */
            if (dl && c->ngot + dl <= sizeof c->got) {
                memcpy(c->got + c->ngot, out + 20 + th, dl);
                c->ngot += dl;
                c->rcv_nxt += (uint32_t)dl;
            }
            if (fl & FIN) { c->rcv_nxt++; c->gone = true; }
            if (dl || (fl & FIN)) push(pkt, mk(pkt, c->ip, c->port, c->dport, c->snd_nxt, c->rcv_nxt, ACK, 65535, NULL, 0, NULL, 0));
        }
    }
}
static void pump_for(unsigned ms)
{
    for (unsigned i = 0; i < ms; i++) { pump(); usleep(300); }
}

/* Connect to `dport`; `forged` SYNs from other addresses arrive after ours and before our ACK. */
static bool cli_open_to(struct cli *c, unsigned slot, unsigned forged, uint16_t dport)
{
    static uint8_t pkt[80];
    static uint16_t next_port = 20000;
    static const uint8_t mss[4] = { 2, 4, 5, 0xb4 };
    memset(c, 0, sizeof *c);
    c->dport = dport;
    c->ip = 0xb9820000u | (uint32_t)(rnd() & 0xffff);
    c->port = next_port++;
    c->snd_nxt = (uint32_t)rnd();
    watch[slot] = c;
    push(pkt, mk(pkt, c->ip, c->port, c->dport, c->snd_nxt, 0, SYN, 65535, mss, 4, NULL, 0));
    c->snd_nxt++;
    for (unsigned k = 0; k < forged; k++)
        push(pkt, mk(pkt, 0xc6336400u | (uint32_t)(rnd() & 0xff), (uint16_t)(1024 + rnd() % 60000), US_PORT, (uint32_t)rnd(), 0, SYN, 65535, mss, 4, NULL, 0));
    for (int i = 0; i < 2000 && !c->est && !c->gone; i++) { pump(); usleep(200); }
    return c->est;
}
static bool cli_open_amid(struct cli *c, unsigned slot, unsigned forged) { return cli_open_to(c, slot, forged, US_PORT); }
static bool cli_open(struct cli *c, unsigned slot) { return cli_open_amid(c, slot, 0); }
/* Send n bytes in segments of `seg`, wait for the echo of all of them. */
static bool cli_echo(struct cli *c, size_t n, size_t seg)
{
    static uint8_t pkt[1500], data[4096];
    if (n > sizeof data) return false;
    for (size_t i = 0; i < n; i++) data[i] = (uint8_t)rnd();
    size_t before = c->ngot;
    for (size_t off = 0; off < n; off += seg) {
        size_t k = n - off < seg ? n - off : seg;
        push(pkt, mk(pkt, c->ip, c->port, c->dport, c->snd_nxt, c->rcv_nxt, PSH | ACK, 65535, NULL, 0, data + off, k));
        c->snd_nxt += (uint32_t)k;
        pump();
    }
    for (int i = 0; i < 4000 && c->ngot - before < n && !c->gone; i++) { pump(); usleep(200); }
    return c->ngot - before == n && memcmp(c->got + before, data, n) == 0;
}

/* ---------------------------------------------------------------- the hostile peer */
static size_t rand_opts(uint8_t *o)
{
    size_t n = rnd() % 41;
    if (rnd() & 1) { /* structured: kinds lwIP knows, with lengths that lie */
        static const uint8_t kinds[] = { 0, 1, 2, 3, 4, 5, 8, 30, 254 };
        size_t i = 0;
        while (i + 2 <= n) {
            o[i] = kinds[rnd() % sizeof kinds];
            o[i + 1] = (uint8_t)(rnd() % 7 == 0 ? rnd() : rnd() % 12);
            i += 2 + rnd() % 9;
        }
        for (size_t k = 0; k < n; k++) if (rnd() % 5 == 0) o[k] = (uint8_t)rnd();
    } else {
        for (size_t k = 0; k < n; k++) o[k] = (uint8_t)rnd();
    }
    return n;
}

static void hostile(struct cli *live)
{
    static uint8_t p[2048], data[1500], opt[64];
    size_t n = 0, dlen = rnd() % 4 ? rnd() % 64 : rnd() % 1401;
    for (size_t i = 0; i < dlen; i++) data[i] = (uint8_t)rnd();
    size_t ol = rnd() % 3 ? 0 : rand_opts(opt);
    uint32_t src = 0xb9820000u | (uint32_t)(rnd() & 0xff);
    uint16_t sport = (uint16_t)(1024 + rnd() % 8);
    switch (rnd() % 8) {
    case 0: /* noise */
        n = 20 + rnd() % 1481;
        for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd();
        break;
    case 1: /* a well-formed segment, every field random; mostly SYNs so that connections do open */
        n = mk(p, src, sport, US_PORT, (uint32_t)rnd(), (uint32_t)rnd(), rnd() & 1 ? SYN : (uint8_t)rnd(), (uint16_t)rnd(), opt, ol, data, dlen);
        break;
    case 2: case 3: case 4: { /* aimed at a live connection: around its window, any flags */
        if (!live || !live->est || live->gone) return;
        uint32_t seq = live->snd_nxt, ack = live->rcv_nxt;
        switch (rnd() % 6) {
        case 0: seq += (uint32_t)(rnd() % 70000); break;
        case 1: seq -= (uint32_t)(rnd() % 70000); break;
        case 2: seq = (uint32_t)rnd(); break;
        default: break;
        }
        if (rnd() % 4 == 0) ack += (uint32_t)(rnd() % 3 ? rnd() % 100000 : rnd());
        uint8_t fl = rnd() % 3 ? (uint8_t)(ACK | (rnd() & PSH)) : (uint8_t)rnd();
        if (rnd() % 64) fl &= (uint8_t)~RST; /* resets do get through, but not on every other packet */
        n = mk(p, live->ip, live->port, US_PORT, seq, ack, fl, (uint16_t)(rnd() % 4 ? 65535 : rnd()), opt, ol, data, dlen);
        if (rnd() % 16 == 0) { be16(p + 38, (uint16_t)rnd()); fix_tcp_csum(p, n); } /* urgent pointer */
        break;
    }
    case 5: { /* the TCP header lies about itself */
        n = mk(p, src, sport, US_PORT, (uint32_t)rnd(), (uint32_t)rnd(), (uint8_t)rnd(), (uint16_t)rnd(), opt, ol, data, dlen);
        p[32] = (uint8_t)(rnd() << 4 | (rnd() & 15)); /* data offset 0..15, reserved bits */
        fix_tcp_csum(p, n);
        break;
    }
    case 6: { /* the IPv4 header lies */
        n = mk(p, src, sport, US_PORT, (uint32_t)rnd(), (uint32_t)rnd(), (uint8_t)rnd(), (uint16_t)rnd(), opt, ol, data, dlen);
        switch (rnd() % 7) {
        case 0: p[0] = (uint8_t)rnd(); break;                  /* version, header length */
        case 1: be16(p + 2, (uint16_t)rnd()); break;           /* total length */
        case 2: be16(p + 6, (uint16_t)rnd()); break;           /* fragment bits and offset */
        case 3: p[9] = (uint8_t)rnd(); break;                  /* protocol */
        case 4: be32(p + 16, (uint32_t)rnd()); break;          /* not for us */
        case 5: be32(p + 12, rnd() & 1 ? US_IP : 0xffffffffu); break; /* from ourselves, from broadcast */
        default: be16(p + 2, (uint16_t)(n + 1 + rnd() % 64)); break; /* longer than what arrived */
        }
        if (rnd() % 4) { be16(p + 10, 0); be16(p + 10, csum(p, (p[0] & 15) * 4u <= n ? (p[0] & 15) * 4u : 20, 0)); }
        break;
    }
    default: /* cut short */
        n = mk(p, src, sport, US_PORT, (uint32_t)rnd(), (uint32_t)rnd(), (uint8_t)rnd(), (uint16_t)rnd(), opt, ol, data, dlen);
        n = 20 + rnd() % (n - 19);
        break;
    }
    push(p, n);
}

int main(void)
{
    unsigned long total = getenv("BK_TEST_PACKETS") ? strtoul(getenv("BK_TEST_PACKETS"), NULL, 0) : 400000;
    /* each region is its own allocation of exactly the mapped size: ASan guards its ends */
    nl_fwd_rx_base = (uintptr_t)calloc(1, PKR_MR_SIZE);
    nl_fwd_tx_base = (uintptr_t)calloc(1, PKR_MR_SIZE);
    bk_diag_base = (uintptr_t)calloc(1, NL_DIAG_MR_SIZE);
    bk_in_base = (uintptr_t)calloc(1, 4096);
    bk_out_base = (uintptr_t)calloc(1, 4096);
    nl_tsc_base = (uintptr_t)calloc(1, 4096);
    *(uint32_t *)(nl_tsc_base + 16) = 1000; /* "1000 MHz": the broker's clock then runs a few times faster than ours */
    pkr_end_init(&to_broker, nl_fwd_rx_base);
    pkr_end_init(&from_broker, nl_fwd_tx_base);
    bk_net_init();

    static struct cli a, b, c;
    check(cli_open(&a, 0), "an honest client connects");
    check(cli_echo(&a, 3000, 1000), "and gets its bytes back");
    check(app_conns == 1 && app_rx == 3000, "the Rust half saw one connection and exactly those bytes");

    /* the data link (docs/DATA_LINK.md section 5): a second listener on the next port, same lwIP, same slots;
     * the C half tags every connection with the listener that took it and the Rust half sorts them by it */
    static struct cli dl;
    check(cli_open_to(&dl, 1, 0, US_PORT + 1), "a client of the data port connects");
    check(cli_echo(&dl, 2000, 700), "and gets its bytes back too");
    {
        int inv = -1, dat = -1;
        for (int i = 0; i < bk_net_conns(); i++)
            if (bk_net_state(i) != 0) { if (bk_net_link(i) == 1) dat = i; else inv = i; }
        check(inv >= 0 && dat >= 0 && inv != dat, "each connection carries its listener's tag: 0 the invocation link, 1 the data link");
    }

    chaos = true;
    unsigned long honest_ok = 0, honest = 0;
    for (unsigned long i = 0; i < total; i++) {
        if (i % 512 == 0) {
            /* an honest round in the middle of it: a new connection (whatever became of the one before -
             * the hostile packets below are aimed at it), its bytes must come back whole */
            chaos = false;
            pump();
            honest++;
            if (cli_open(&b, 1) && cli_echo(&b, 1 + rnd() % 1200, 1 + rnd() % 700)) honest_ok++;
            chaos = true;
        }
        hostile(&b);
        if (rnd() % 16 == 0) pump();
    }
    chaos = false;
    pump_for(3000);
    printf("hostile packets queued %lu (of %lu rounds), broker emitted %lu; connections the Rust half saw %lu, bytes it read %lu; "
           "honest rounds %lu, echoed in full %lu\n",
           (unsigned long)sent, total, (unsigned long)emitted, (unsigned long)app_conns, (unsigned long)app_rx, honest, honest_ok);
    check(emitted_bad == 0, "everything the broker put on the wire is a TCP segment from its own address and port");
    check(to_broker.peer_bad == 0 && from_broker.peer_bad == 0, "the broker kept both rings consistent");
    check(honest > 100 && honest_ok == honest, "every honest connection opened in the middle of the hostile run was served");

    /* forged SYNs: the backlog is full of them at every moment, and still the door is open */
    static struct cli f;
    unsigned most = (unsigned)bk_net_half_open_max() - 1, flood_ok = 0;
    for (unsigned r = 0; r < 200; r++) flood_ok += cli_open_amid(&f, 3, most) && cli_echo(&f, 500, 500);
    printf("handshakes with %u forged SYNs inside the round trip: %u of 200 completed and echoed\n", most, flood_ok);
    check(flood_ok == 200, "an honest handshake completes with a backlog's worth of forged SYNs inside its round trip");
    check(!(cli_open_amid(&f, 3, most + 1) && cli_echo(&f, 100, 100)),
          "one forged SYN more and it is the honest one that is forgotten (the bound, as documented)");
    check(*(volatile uint64_t *)(bk_in_base + 192) > 1000, "the heartbeat word moved with every event");

    /* afterwards: nothing leaked that a newcomer needs (buffers, connection blocks, slots) */
    bool ok = false;
    for (int t = 0; t < 5 && !ok; t++) {
        ok = cli_open(&c, 2) && cli_echo(&c, 4000, 1400);
        if (!ok) pump_for(2000);
    }
    check(ok, "after all of it a new connection is accepted and echoes 4000 bytes");

    printf("broker net host test: %u checks, %u failed\n", checks, failed);
    puts(failed ? "BROKER NET TEST FAIL" : "BROKER NET TEST PASS");
    return failed ? 1 : 0;
}
