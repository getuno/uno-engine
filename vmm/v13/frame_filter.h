/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm V13: the frame filter of a VM's virtio-net TX path (uno-ctl 1.3 SET_GUEST_ADDR, docs/UNO_CTL.md
 * §5.2b, §5.12; docs/V13_VMM_REPORT.md §2.3). Pure C over a frame and the filter's state, no VMM
 * dependencies: v13/test_frame_filter.c runs it on the build host. The VMM calls frame_filter_pass() for
 * every frame the guest sends (v13/patches/libvmm/0001: the hook in virtio-net's handle_tx_msg) and drops
 * what it refuses, acknowledging the buffer to the guest as sent.
 *
 * Rule (per half of the filter; a zero address = that half is not armed):
 *  - source MAC must be the guest's (when armed by MAC); ARP: the sender hardware address too;
 *  - IPv4 source must be the guest's (when armed by IPv4); ARP: the sender protocol address too, or
 *    0.0.0.0 (an ARP probe);
 *  - while not armed completely, the frame must also be ARP or IPv4 to MMDS (169.254.169.254): a VM
 *    from a golden snapshot speaks with the golden addresses only to MMDS until node-agent arms the
 *    filter. No gateway allowance: the report's open question 1, recommended "none".
 *  - anything that is not ARP or IPv4 is refused (IPv6 and the rest: the node has no use for them here).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FRAME_FILTER_MMDS_IP4 0xA9FEA9FEu /* 169.254.169.254, host order */

struct frame_filter {
    uint8_t mac[6];   /* zero = not armed by MAC */
    bool mac_armed;
    uint32_t ip4;     /* host order; zero = not armed by IPv4 */
    bool ip4_armed;
    uint64_t passed, dropped;
    uint64_t dropped_by[8]; /* by enum frame_filter_drop */
};

enum frame_filter_drop {
    FF_PASS = 0,
    FF_SHORT = 1,        /* shorter than an Ethernet header, or a truncated ARP / IPv4 header */
    FF_ETHERTYPE = 2,    /* not ARP, not IPv4 */
    FF_SRC_MAC = 3,      /* source MAC (or ARP sender MAC) is not the guest's */
    FF_SRC_IP4 = 4,      /* source IPv4 (or ARP sender IPv4) is not the guest's */
    FF_NOT_MMDS = 5,     /* filter not fully armed: IPv4 to somewhere other than MMDS */
};

/* mac: 6 bytes as on the wire (all zero = not armed by MAC); ip4: 4 bytes in network order (zero = not
 * armed by IPv4). Replaces the state; counters stay. */
void frame_filter_set(struct frame_filter *f, const uint8_t mac[6], const uint8_t ip4[4]);
/* The verdict on one frame from the guest (counters updated). */
enum frame_filter_drop frame_filter_check(struct frame_filter *f, const uint8_t *frame, size_t len);
static inline bool frame_filter_pass(struct frame_filter *f, const uint8_t *frame, size_t len)
{
    return frame_filter_check(f, frame, len) == FF_PASS;
}
static inline bool frame_filter_armed(const struct frame_filter *f)
{
    return f->mac_armed && f->ip4_armed;
}
