/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness for Border B6: nl_rx() in netlog/proto.c.
 *
 * Properties verified for any received Ethernet frame of length 0..NL_FRAME_MAX (1514 bytes):
 *   1. No OOB read/write on frame[0..NL_FRAME_MAX) or out[0..NL_FRAME_MAX).
 *   2. No signed integer overflow, division by zero, null dereference, or undefined shift.
 *   3. Return length ret satisfies ret <= out_cap and (ret == 0 || (ret >= NL_FRAME_MIN && ret <= NL_FRAME_MAX)).
 *   4. When out_cap < NL_FRAME_MAX, nl_rx() drops the frame and sets fwd_len = pub_len = fetch_len = 0.
 *   5. Forwarding mutual exclusion: at most one of fwd_len, pub_len, fetch_len is non-zero,
 *      and any non-zero forwarded IPv4 length fits within frame[NL_FWD_OFF..len).
 *   6. Production fetch ingress rule (fetch_ndev == 0): any TCP segment forwarded to the fetch PD
 *      targets a local port >= NL_FETCH_LO and comes from a source allowed by nl_fetch_dst_ok().
 *
 * Modular checksum verification:
 *   run.sh uses goto-instrument --replace-calls nl_inet_checksum:cbmc_checksum_stub to replace
 *   nl_inet_checksum() with a sound bounds-checked over-approximation (asserts __CPROVER_r_ok(p, len)
 *   and returns nondet uint16_t), while harness_checksum.c separately verifies the real
 *   nl_inet_checksum() for every length 0..1514 bytes. */
#include "proto.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __CPROVER__
#define ASSERT(cond, msg) __CPROVER_assert((cond), (msg))
#define ASSUME(cond) __CPROVER_assume((cond))
uint16_t nondet_u16(void);
uint64_t nondet_u64(void);
size_t nondet_size_t(void);
bool nondet_bool(void);
struct nl_state nondet_nl_state(void);
#else
#include <assert.h>
#define ASSERT(cond, msg) assert(cond)
#define ASSUME(cond) ((void)(cond))
static uint64_t nondet_u64(void) { return 0; }
static size_t nondet_size_t(void) { return 64; }
static bool nondet_bool(void) { return false; }
static struct nl_state nondet_nl_state(void) { struct nl_state z = { 0 }; return z; }
#endif

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* Sound over-approximation for nl_inet_checksum() used via goto-instrument --replace-calls. */
uint16_t cbmc_checksum_stub(const uint8_t *p, size_t len, uint32_t sum)
{
    (void)sum;
#ifdef __CPROVER__
    if (len > 0) {
        __CPROVER_assert(__CPROVER_r_ok(p, len), "checksum input buffer readable");
    }
    return nondet_u16();
#else
    (void)p;
    (void)len;
    return 0;
#endif
}

/* Symbolic log reader callback: checks writability of dst[0..max) and can return any size
 * (including n > max, exercising proto.c's defensive "if (n > want) n = 0" guard). */
static size_t cbmc_log_read(void *ctx, uint64_t *off, uint8_t *dst, size_t max, uint64_t *start, uint64_t *end)
{
    (void)ctx;
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(off, sizeof *off), "log_read off writable");
    __CPROVER_assert(__CPROVER_w_ok(start, sizeof *start), "log_read start writable");
    __CPROVER_assert(__CPROVER_w_ok(end, sizeof *end), "log_read end writable");
    if (max > 0) {
        __CPROVER_assert(__CPROVER_w_ok(dst, max), "log_read dst writable");
    }
#else
    (void)dst;
    (void)max;
#endif
    *start = nondet_u64();
    *end = nondet_u64();
    *off = nondet_u64();
    return nondet_size_t();
}

int main(void)
{
    struct nl_state s = nondet_nl_state();

    /* Valid nl_cfg preconditions (enforced by netcfg.py at build time). */
    ASSUME(s.cfg.prefix >= 1 && s.cfg.prefix <= 30);
    s.cfg.fetch_ndev = 0; /* production config */
    s.log_read = nondet_bool() ? cbmc_log_read : NULL;
    s.log_ctx = NULL;

    /* Arbitrary Ethernet frame length in 0..NL_FRAME_MAX (1514 bytes). */
    size_t len = nondet_size_t();
    ASSUME(len <= NL_FRAME_MAX);

    size_t out_cap = nondet_size_t();
    ASSUME(out_cap <= NL_FRAME_MAX);

    uint8_t frame[NL_FRAME_MAX];
    uint8_t out[NL_FRAME_MAX];
#ifndef __CPROVER__
    for (size_t i = 0; i < NL_FRAME_MAX; i++) {
        frame[i] = 0;
        out[i] = 0;
    }
#endif

    uint64_t now_ms = nondet_u64();

    size_t ret = nl_rx(&s, frame, len, now_ms, out, out_cap);

    /* Output bounds */
    ASSERT(ret <= out_cap, "nl_rx return fits in out_cap");
    ASSERT(ret == 0 || (ret >= NL_FRAME_MIN && ret <= NL_FRAME_MAX), "nl_rx frame length valid");
    if (out_cap < NL_FRAME_MAX) {
        ASSERT(ret == 0 && s.fwd_len == 0 && s.pub_len == 0 && s.fetch_len == 0,
               "nl_rx drops everything when out_cap < NL_FRAME_MAX");
    }

    /* Mutual exclusion & slice bounds of forwarded packets */
    int n_fwd = (s.fwd_len != 0) + (s.pub_len != 0) + (s.fetch_len != 0);
    ASSERT(n_fwd <= 1, "at most one PD receives a forwarded packet");
    if (s.fwd_len > 0) ASSERT(len >= NL_FWD_OFF && s.fwd_len <= len - NL_FWD_OFF, "fwd_len within frame");
    if (s.pub_len > 0) ASSERT(len >= NL_FWD_OFF && s.pub_len <= len - NL_FWD_OFF, "pub_len within frame");
    if (s.fetch_len > 0) {
        ASSERT(len >= NL_FWD_OFF && s.fetch_len <= len - NL_FWD_OFF, "fetch_len within frame");
        /* If TCP forwarded to fetch PD, verify ingress targets fetch local port range and non-private src. */
        if (frame[NL_FWD_OFF + 9] == 6) {
            const uint8_t *src = frame + NL_FWD_OFF + 12;
            const uint8_t *tcp = frame + NL_FWD_OFF + 20;
            uint16_t sport = get16(tcp);
            uint16_t dport = get16(tcp + 2);
            ASSERT(dport >= NL_FETCH_LO, "fetch TCP ingress targets fetch local port range");
            ASSERT(s.cfg.fetch, "fetch TCP ingress requires fetch enabled");
            ASSERT(src[0] != 0 && src[0] != 10 && src[0] != 127 && src[0] < 224,
                   "fetch TCP ingress rejects private/special source IP");
            ASSERT(!(src[0] == 169 && src[1] == 254) && !(src[0] == 192 && src[1] == 168),
                   "fetch TCP ingress rejects link-local and 192.168/16");
            unsigned ndports = s.cfg.fetch_ndports < NL_FETCH_DPORTS ? s.cfg.fetch_ndports : NL_FETCH_DPORTS;
            bool port_ok = false;
            for (unsigned i = 0; i < ndports; i++) {
                if (s.cfg.fetch_dports[i] == sport) port_ok = true;
            }
            ASSERT(port_ok, "fetch TCP ingress source port in fetch_dports allowlist");
        }
    }

    return 0;
}
