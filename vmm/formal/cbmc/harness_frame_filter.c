/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for v13/frame_filter.c (docs/VERIFICATION_MAP.md §4 (b)3). One nondeterministic frame of any
 * length 0..FF_MAX_LEN with nondeterministic contents, a filter armed with nondeterministic MAC / IPv4 (zero =
 * that half not armed), one call of frame_filter_check(); then the rule of frame_filter.h (= V13_VMM_REPORT
 * §2.3 "Rule") is asserted both ways:
 *   soundness     — whatever passes satisfies the rule (no foreign frame leaves the guest);
 *   completeness  — whatever the rule permits does pass (the filter is not stricter than its documentation);
 * plus: no out-of-bounds read on truncated frames (the frame is a malloc'd object of exactly `len` bytes, so
 * CBMC's --pointer-check / --bounds-check see every read beyond it), the counters, and the libvmm hook's
 * 64-byte peek (v13/patches/libvmm/0001) giving the same verdict as the whole frame.
 *
 * -DFF_EXPECT_FAIL adds assertions that are *expected to fail*: they encode the wording of docs/UNO_CTL.md
 * §5.2b / §5.12 where it differs from the code ("IPv4 to MMDS and the gateway" — the code refuses the gateway, open
 * question 1 of V13_VMM_REPORT §3) and the task's assumption "not armed => everything passes"; the
 * counterexamples CBMC prints are the evidence that the code is stricter than that wording, and that the PASS
 * verdicts are reachable at all (the harness is not vacuous).
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../../v13/frame_filter.h"

#ifndef FF_MAX_LEN
#define FF_MAX_LEN 1600
#endif
#define PEEK 64 /* UNO_NET_TX_FILTER_PEEK of the libvmm hook */

size_t nondet_size_t(void);
uint8_t nondet_uint8_t(void);

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

int main(void)
{
    /* --- the filter: nondeterministic addresses, counters at zero --- */
    struct frame_filter f;
    memset(&f, 0, sizeof(f));
    uint8_t mac[6], ip4[4];
    for (int i = 0; i < 6; i++) {
        mac[i] = nondet_uint8_t();
    }
    for (int i = 0; i < 4; i++) {
        ip4[i] = nondet_uint8_t();
    }
    frame_filter_set(&f, mac, ip4);

    /* frame_filter_set: "zero = not armed", state copied verbatim */
    bool mac_zero = (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
    __CPROVER_assert(f.mac_armed == !mac_zero, "set: mac_armed iff MAC is not all-zero");
    __CPROVER_assert(f.ip4_armed == (rd32(ip4) != 0), "set: ip4_armed iff IPv4 is not zero");
    __CPROVER_assert(f.ip4 == rd32(ip4), "set: ip4 kept in host order");
    __CPROVER_assert(memcmp(f.mac, mac, 6) == 0, "set: mac copied");
    __CPROVER_assert(frame_filter_armed(&f) == (f.mac_armed && f.ip4_armed), "armed = both halves");
    struct frame_filter f_peek = f; /* a second copy for the hook-consistency check */

    /* --- the frame: exactly `len` bytes, nondeterministic contents --- */
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= FF_MAX_LEN);
    uint8_t *frame = malloc(len);
    __CPROVER_assume(frame != NULL); /* CBMC 6: malloc may fail by default; the VMM passes a stack buffer */

    enum frame_filter_drop v = frame_filter_check(&f, frame, len);

    /* --- counters --- */
    __CPROVER_assert(v >= FF_PASS && v <= FF_NOT_MMDS, "verdict is one of the six documented values");
    __CPROVER_assert(f.passed + f.dropped == 1, "counters: exactly one frame counted");
    __CPROVER_assert((v == FF_PASS) == (f.passed == 1), "counters: passed iff PASS");
    __CPROVER_assert(v == FF_PASS || f.dropped_by[v] == 1, "counters: dropped_by[reason]");

    /* --- the rule, soundness: a passed frame satisfies every clause of the header comment --- */
    if (v == FF_PASS) {
        __CPROVER_assert(len >= 14, "pass: has an Ethernet header");
        uint16_t type = (uint16_t)((uint16_t)frame[12] << 8 | frame[13]);
        __CPROVER_assert(type == 0x0806 || type == 0x0800, "pass: ARP or IPv4 only (no IPv6, nothing else)");
        if (f.mac_armed) {
            __CPROVER_assert(memcmp(frame + 6, mac, 6) == 0, "pass, MAC armed: source MAC is the guest's");
        }
        if (type == 0x0806) {
            __CPROVER_assert(len >= 14 + 28, "pass, ARP: whole Ethernet/IPv4 ARP present");
            __CPROVER_assert(frame[14] == 0 && frame[15] == 1 && frame[16] == 0x08 && frame[17] == 0x00 && frame[18] == 6
                                 && frame[19] == 4,
                             "pass, ARP: hardware type 1, protocol 0x0800, lengths 6/4");
            if (f.mac_armed) {
                __CPROVER_assert(memcmp(frame + 22, mac, 6) == 0, "pass, ARP, MAC armed: sender hardware address is the guest's");
            }
            if (f.ip4_armed) {
                uint32_t spa = rd32(frame + 28);
                __CPROVER_assert(spa == 0 || spa == f.ip4, "pass, ARP, IPv4 armed: sender protocol address is the guest's or 0.0.0.0 (probe)");
            }
        } else {
            __CPROVER_assert(len >= 14 + 20, "pass, IPv4: whole IPv4 header present");
            __CPROVER_assert((frame[14] >> 4) == 4, "pass, IPv4: version 4");
            if (f.ip4_armed) {
                __CPROVER_assert(rd32(frame + 26) == f.ip4, "pass, IPv4, IPv4 armed: source address is the guest's");
            }
            if (!frame_filter_armed(&f)) {
                __CPROVER_assert(rd32(frame + 30) == FRAME_FILTER_MMDS_IP4, "pass, IPv4, not fully armed: destination is MMDS only");
            }
        }
        /* UNO_CTL §5.12: the manager arms only a unicast MAC. Then no frame with a multicast/broadcast *source* leaves. */
        if (f.mac_armed && !(mac[0] & 1)) {
            __CPROVER_assert(!(frame[6] & 1), "pass, unicast MAC armed: source MAC is never multicast/broadcast");
        }
    }

    /* --- the rule, completeness: a frame the rule permits is passed, and refusals carry the right reason --- */
    if (len < 14) {
        __CPROVER_assert(v == FF_SHORT, "short Ethernet header => FF_SHORT");
    } else {
        uint16_t type = (uint16_t)((uint16_t)frame[12] << 8 | frame[13]);
        bool src_mac_ok = !f.mac_armed || memcmp(frame + 6, mac, 6) == 0;
        if (!src_mac_ok) {
            __CPROVER_assert(v == FF_SRC_MAC, "foreign source MAC => FF_SRC_MAC (before anything else)");
        } else if (type == 0x0806) {
            if (len < 42) {
                __CPROVER_assert(v == FF_SHORT, "truncated ARP => FF_SHORT");
            } else {
                bool eth_arp = frame[14] == 0 && frame[15] == 1 && frame[16] == 0x08 && frame[17] == 0x00 && frame[18] == 6 && frame[19] == 4;
                bool sha_ok = !f.mac_armed || memcmp(frame + 22, mac, 6) == 0;
                uint32_t spa = rd32(frame + 28);
                bool spa_ok = !f.ip4_armed || spa == 0 || spa == f.ip4;
                if (!eth_arp) {
                    __CPROVER_assert(v == FF_ETHERTYPE, "non-Ethernet/IPv4 ARP => FF_ETHERTYPE");
                } else if (!sha_ok) {
                    __CPROVER_assert(v == FF_SRC_MAC, "ARP foreign sender MAC => FF_SRC_MAC");
                } else if (!spa_ok) {
                    __CPROVER_assert(v == FF_SRC_IP4, "ARP foreign sender IPv4 => FF_SRC_IP4");
                } else {
                    __CPROVER_assert(v == FF_PASS, "ARP about the guest (or probe) => PASS, whatever the arming");
                }
            }
        } else if (type == 0x0800) {
            if (len < 34 || (frame[14] >> 4) != 4) {
                __CPROVER_assert(v == FF_SHORT, "truncated or non-v4 IPv4 header => FF_SHORT");
            } else if (f.ip4_armed && rd32(frame + 26) != f.ip4) {
                __CPROVER_assert(v == FF_SRC_IP4, "IPv4 foreign source => FF_SRC_IP4");
            } else if (!frame_filter_armed(&f) && rd32(frame + 30) != FRAME_FILTER_MMDS_IP4) {
                __CPROVER_assert(v == FF_NOT_MMDS, "IPv4 not to MMDS while not fully armed => FF_NOT_MMDS");
            } else {
                __CPROVER_assert(v == FF_PASS, "IPv4 from the guest (to MMDS if not fully armed) => PASS");
            }
        } else {
            __CPROVER_assert(v == FF_ETHERTYPE, "other ethertype => FF_ETHERTYPE");
        }
    }

    /* --- the libvmm hook sees at most 64 bytes: the verdict must not depend on the rest --- */
    size_t peek_len = len < PEEK ? len : PEEK;
    enum frame_filter_drop vp = frame_filter_check(&f_peek, frame, peek_len);
    __CPROVER_assert(vp == v, "hook: verdict on the 64-byte peek equals the verdict on the whole frame");

#ifdef FF_EXPECT_FAIL
    /* Expected to FAIL — documentation wording the code does not implement, and reachability witnesses. */
    if (len >= 34 && !frame_filter_armed(&f)) {
        uint16_t type = (uint16_t)((uint16_t)frame[12] << 8 | frame[13]);
        bool src_mac_ok = !f.mac_armed || memcmp(frame + 6, mac, 6) == 0;
        bool src_ip_ok = !f.ip4_armed || rd32(frame + 26) == f.ip4;
        if (type == 0x0800 && (frame[14] >> 4) == 4 && src_mac_ok && src_ip_ok && rd32(frame + 30) != FRAME_FILTER_MMDS_IP4) {
            __CPROVER_assert(v == FF_PASS, "DOC §5.2b/§5.12: not fully armed, IPv4 to the gateway (non-MMDS) passes");
        }
    }
    if (!f.mac_armed && !f.ip4_armed) {
        __CPROVER_assert(v == FF_PASS, "TASK (3): not armed => every frame passes");
    }
    __CPROVER_assert(!(v == FF_PASS && frame_filter_armed(&f) && frame[12] == 0x08 && frame[13] == 0x06), "REACH: armed ARP pass is reachable");
    __CPROVER_assert(!(v == FF_PASS && frame_filter_armed(&f) && frame[12] == 0x08 && frame[13] == 0x00), "REACH: armed IPv4 pass is reachable");
    __CPROVER_assert(!(v == FF_PASS && !f.mac_armed && !f.ip4_armed && frame[12] == 0x08 && frame[13] == 0x00), "REACH: unarmed IPv4->MMDS pass is reachable");
    __CPROVER_assert(!(v == FF_PASS && frame_filter_armed(&f) && frame[13] == 0x06 && rd32(frame + 28) == 0), "REACH: armed ARP probe (0.0.0.0) pass is reachable");
    __CPROVER_assert(v != FF_NOT_MMDS, "REACH: FF_NOT_MMDS is reachable");
#endif
    free(frame);
    return 0;
}
