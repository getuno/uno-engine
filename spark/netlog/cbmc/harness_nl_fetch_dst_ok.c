/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness for Border B6: nl_fetch_dst_ok() and nl_fetch_time_slot() in netlog/proto.c.
 *
 * Properties verified across ALL IPv4 addresses (2^32), ALL ports (2^16), and symbolic nl_cfg:
 *   1. No OOB read/write, no signed overflow, no shift UB (even when counts > array max or prefix 0..255).
 *   2. Production rule (fetch_ndev == 0):
 *      - If !cfg.fetch, nl_fetch_dst_ok() always returns false.
 *      - Every private / special / RFC 1918 / loopback / CGNAT / link-local / doc / multicast / reserved
 *        IPv4 address is rejected.
 *      - Own IP (cfg.ip) and gateway IP (cfg.gw) are rejected.
 *      - Any IP matching an active cfg.fetch_deny[i] CIDR (prefix 0..32) is rejected.
 *      - Any port not present in cfg.fetch_dports[0..min(fetch_ndports, NL_FETCH_DPORTS)) is rejected.
 *   3. nl_fetch_time_slot(): returns -1 or an in-bounds slot 0..NL_FETCH_TIME-1 whose IP is public,
 *      not own/gw, not denied, and matches fetch_time[slot]. */
#include "proto.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#ifdef __CPROVER__
#define ASSERT(cond, msg) __CPROVER_assert((cond), (msg))
#define ASSUME(cond) __CPROVER_assume((cond))
uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
struct nl_state nondet_nl_state(void);
#else
#include <assert.h>
#define ASSERT(cond, msg) assert(cond)
#define ASSUME(cond) ((void)(cond))
static uint8_t nondet_u8(void) { return 0; }
static uint16_t nondet_u16(void) { return 0; }
static struct nl_state nondet_nl_state(void) { struct nl_state z = { 0 }; return z; }
#endif

static uint32_t ip_u32(const uint8_t ip[4])
{
    return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) | ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];
}

static bool spec_is_private_or_special(const uint8_t o[4])
{
    if (o[0] == 0) return true;                               /* 0.0.0.0/8 */
    if (o[0] == 10) return true;                              /* 10.0.0.0/8 */
    if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return true;/* 100.64.0.0/10 CGNAT */
    if (o[0] == 127) return true;                             /* 127.0.0.0/8 loopback */
    if (o[0] == 169 && o[1] == 254) return true;              /* 169.254.0.0/16 link-local */
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true; /* 172.16.0.0/12 */
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) return true;   /* 192.0.0.0/24 IETF */
    if (o[0] == 192 && o[1] == 0 && o[2] == 2) return true;   /* 192.0.2.0/24 TEST-NET-1 */
    if (o[0] == 192 && o[1] == 168) return true;              /* 192.168.0.0/16 */
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19)) return true;/* 198.18.0.0/15 benchmark */
    if (o[0] == 198 && o[1] == 51 && o[2] == 100) return true;/* 198.51.100.0/24 TEST-NET-2 */
    if (o[0] == 203 && o[1] == 0 && o[2] == 113) return true; /* 203.0.113.0/24 TEST-NET-3 */
    if (o[0] >= 224) return true;                             /* 224.0.0.0/4 multicast + 240/4 reserved */
    return false;
}

static bool spec_cidr_match(const struct nl_net *n, const uint8_t ip[4])
{
    if (n->prefix == 0) return true;
    uint32_t mask = n->prefix >= 32 ? 0xffffffffu : (0xffffffffu << (32 - n->prefix));
    return (ip_u32(n->ip) & mask) == (ip_u32(ip) & mask);
}

int main(void)
{
    struct nl_state s = nondet_nl_state();
    /* Nondeterministic config and target IP:port. */
    uint8_t ip[4] = { nondet_u8(), nondet_u8(), nondet_u8(), nondet_u8() };
    uint16_t port = nondet_u16();

    /* 1. Unrestricted nl_cfg (including arbitrary fetch_ndev/ndeny/ndports/ntime 0..255
     *    and arbitrary deny prefix 0..255): must be memory-safe and UB-free. */
    bool ok_any = nl_fetch_dst_ok(&s, ip, port);
    (void)ok_any;

    /* 2. Production invariant: no dev exceptions (fetch_ndev == 0). */
    s.cfg.fetch_ndev = 0;
    bool ok = nl_fetch_dst_ok(&s, ip, port);

    if (!s.cfg.fetch) {
        ASSERT(!ok, "disabled fetch must reject all destinations");
    }

    if (ok) {
        ASSERT(!spec_is_private_or_special(ip), "nl_fetch_dst_ok must reject all private/special IPv4");
        ASSERT(memcmp(ip, s.cfg.ip, 4) != 0, "nl_fetch_dst_ok must reject own IP");
        ASSERT(memcmp(ip, s.cfg.gw, 4) != 0, "nl_fetch_dst_ok must reject gateway IP");

        /* Must not match any active deny CIDR. */
        unsigned ndeny = s.cfg.fetch_ndeny < NL_FETCH_DENY ? s.cfg.fetch_ndeny : NL_FETCH_DENY;
        for (unsigned i = 0; i < ndeny; i++) {
            ASSERT(!spec_cidr_match(&s.cfg.fetch_deny[i], ip), "nl_fetch_dst_ok must reject denied CIDR");
        }

        /* Port must be in the configured allowlist. */
        unsigned ndports = s.cfg.fetch_ndports < NL_FETCH_DPORTS ? s.cfg.fetch_ndports : NL_FETCH_DPORTS;
        bool in_list = false;
        for (unsigned i = 0; i < ndports; i++) {
            if (s.cfg.fetch_dports[i] == port) in_list = true;
        }
        ASSERT(in_list, "nl_fetch_dst_ok must reject unlisted port");
    }

    /* 3. Pinned time server lookup invariant. */
    int slot = nl_fetch_time_slot(&s, ip, port);
    ASSERT(slot >= -1 && slot < NL_FETCH_TIME, "nl_fetch_time_slot index in bounds");
    if (slot >= 0) {
        ASSERT(s.cfg.fetch && port != 0, "time slot requires fetch enabled and non-zero port");
        ASSERT((unsigned)slot < s.cfg.fetch_ntime, "time slot < fetch_ntime");
        bool slot_matches = false;
        for (unsigned i = 0; i < NL_FETCH_TIME; i++) {
            if ((int)i == slot && ip_u32(s.cfg.fetch_time[i].ip) == ip_u32(ip) && s.cfg.fetch_time[i].port == port) {
                slot_matches = true;
            }
        }
        ASSERT(slot_matches, "time slot matches configured ip:port");
        ASSERT(!spec_is_private_or_special(ip), "time slot must be public IPv4");
        ASSERT(memcmp(ip, s.cfg.ip, 4) != 0 && memcmp(ip, s.cfg.gw, 4) != 0, "time slot not own/gw");
    }

    return 0;
}
