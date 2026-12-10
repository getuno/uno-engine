/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness for Border B6: nl_fetch_tx() in netlog/proto.c.
 *
 * Properties verified for any IPv4 packet of length 0..(NL_FRAME_MAX - NL_FWD_OFF) (1500 bytes):
 *   1. No OOB read/write, no signed overflow, no undefined shift.
 *   2. Return length ret <= out_cap and (ret == 0 || (ret >= NL_FRAME_MIN && ret <= NL_FRAME_MAX)).
 *   3. Production egress wall (fetch_ndev == 0): if nl_fetch_tx() accepts and transmits pkt
 *      (s.st.fetch_tx incremented):
 *      - source IP equals s.cfg.ip;
 *      - protocol is TCP (6) or UDP (17);
 *      - local port sport >= NL_FETCH_LO;
 *      - if TCP: nl_fetch_dst_ok(&s, dst, dport) holds;
 *      - if UDP: destination is either a configured DNS resolver on fetch_dns_port or a pinned
 *        public Roughtime server (nl_fetch_time_slot >= 0). */
#include "proto.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __CPROVER__
#define ASSERT(cond, msg) __CPROVER_assert((cond), (msg))
#define ASSUME(cond) __CPROVER_assume((cond))
uint64_t nondet_u64(void);
size_t nondet_size_t(void);
struct nl_state nondet_nl_state(void);
#else
#include <assert.h>
#define ASSERT(cond, msg) assert(cond)
#define ASSUME(cond) ((void)(cond))
static uint64_t nondet_u64(void) { return 0; }
static size_t nondet_size_t(void) { return 40; }
static struct nl_state nondet_nl_state(void) { struct nl_state z = { 0 }; return z; }
#endif

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

int main(void)
{
    struct nl_state s = nondet_nl_state();
    ASSUME(s.cfg.prefix >= 1 && s.cfg.prefix <= 30);
    s.cfg.fetch_ndev = 0; /* production config */
    uint64_t tx_before = s.st.fetch_tx;

    size_t len = nondet_size_t();
    ASSUME(len <= NL_FRAME_MAX - NL_FWD_OFF);

    size_t out_cap = nondet_size_t();
    ASSUME(out_cap <= NL_FRAME_MAX);

    uint8_t pkt[NL_FRAME_MAX - NL_FWD_OFF];
    uint8_t out[NL_FRAME_MAX];
#ifndef __CPROVER__
    for (size_t i = 0; i < NL_FRAME_MAX - NL_FWD_OFF; i++) pkt[i] = 0;
    for (size_t i = 0; i < NL_FRAME_MAX; i++) out[i] = 0;
#endif

    uint64_t now_ms = nondet_u64();

    size_t ret = nl_fetch_tx(&s, pkt, len, now_ms, out, out_cap);

    ASSERT(ret <= out_cap, "nl_fetch_tx return fits in out_cap");
    ASSERT(ret == 0 || (ret >= NL_FRAME_MIN && ret <= NL_FRAME_MAX), "nl_fetch_tx frame length valid");
    if (out_cap < NL_FRAME_MAX || !s.cfg.fetch) {
        ASSERT(ret == 0 && s.st.fetch_tx == tx_before, "nl_fetch_tx drops when disabled or out_cap too small");
    }

    /* Whenever nl_fetch_tx() accepted pkt for transmission (not dropped / not ARP-only): */
    if (s.st.fetch_tx != tx_before) {
        ASSERT(ret >= NL_FRAME_MIN && ret <= NL_FRAME_MAX, "transmitted frame length valid");
        ASSERT(len >= 28 && len <= NL_FRAME_MAX - NL_FWD_OFF, "transmitted IPv4 length valid");
        const uint8_t *dst = pkt + 16;
        const uint8_t *l4 = pkt + 20;
        uint16_t sport = get16(l4);
        uint16_t dport = get16(l4 + 2);
        ASSERT(memcmp(pkt + 12, s.cfg.ip, 4) == 0, "egress source IP is our own IP");
        ASSERT(sport >= NL_FETCH_LO, "egress local port in fetch range");
        if (pkt[9] == 6) {
            ASSERT(len >= 40, "TCP egress has full TCP header");
            ASSERT(nl_fetch_dst_ok(&s, dst, dport), "TCP egress permitted by nl_fetch_dst_ok");
        } else {
            ASSERT(pkt[9] == 17, "egress protocol is TCP or UDP only");
            uint16_t dns_port = s.cfg.fetch_dns_port ? s.cfg.fetch_dns_port : 53;
            bool is_dns = false;
            unsigned ndns = s.cfg.fetch_ndns < NL_FETCH_DNS ? s.cfg.fetch_ndns : NL_FETCH_DNS;
            for (unsigned i = 0; i < ndns; i++) {
                if (dport == dns_port && memcmp(s.cfg.fetch_dns[i], dst, 4) == 0) is_dns = true;
            }
            bool is_time = nl_fetch_time_slot(&s, dst, dport) >= 0;
            ASSERT(is_dns || is_time, "UDP egress is DNS resolver or pinned Roughtime server only");
        }
    }

    return 0;
}
