/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark: a ring of IPv4 packets between the netlog PD (which owns the NIC) and the broker PD
 * (which runs TCP), one ring per direction. Header-only; freestanding.
 *
 *   nl_fwd_rx  netlog -> broker   TCP segments for the link port that passed netlog's filter
 *   nl_fwd_tx  broker -> netlog   packets to send; netlog checks each one again before it goes out
 *
 * Both PDs map a ring read-write. Neither trusts what the other writes there: each side keeps its own
 * index privately and only publishes a copy, reads the peer's index once and treats an impossible value
 * as "nothing there" (consumer) or "no room" (producer), bounds every length, and copies a packet out
 * of the ring before looking at it. A peer that lies can lose its own packets and nothing else. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PKR_SLOTS 256u    /* power of two */
#define PKR_SLOT 2048u    /* bytes per slot: length in the first 4, the producer's stamp in the next 4, the packet after them */
#define PKR_DATA_OFF 8u
#define PKR_MAX_PKT 1500u /* an IPv4 packet that fits one Ethernet frame */
#define PKR_MIN_PKT 20u
#define PKR_HDR 0x1000u
#define PKR_MR_SIZE (PKR_HDR + PKR_SLOTS * PKR_SLOT) /* 0x81000 */

struct pkr_hdr {
    volatile uint32_t prod; /* packets written since boot (free running) */
    uint32_t pad0[15];
    volatile uint32_t cons; /* packets taken since boot */
    uint32_t pad1[15];
};

/* One side's private state for one ring. */
struct pkr_end {
    uintptr_t base;
    uint32_t idx;      /* our own index: the truth, never read back from the shared page */
    uint64_t peer_bad; /* times the peer's index or a slot length was impossible */
};

static inline void pkr_end_init(struct pkr_end *e, uintptr_t base)
{
    e->base = base;
    e->idx = 0;
    e->peer_bad = 0;
}

/* A side that starts again while its peer carries on (the broker PD after the manager restarted it)
 * has no private index to trust, so it takes up the ring where the
 * shared page says it is: the producer continues from the count it last published, the consumer skips
 * everything that is queued (packets for connections the restart forgot). At first boot both are 0. */
static inline void pkr_producer_resume(struct pkr_end *e, uintptr_t base)
{
    e->base = base;
    e->idx = ((struct pkr_hdr *)base)->prod;
    e->peer_bad = 0;
}
static inline void pkr_consumer_resume(struct pkr_end *e, uintptr_t base)
{
    e->base = base;
    e->idx = ((struct pkr_hdr *)base)->prod;
    ((struct pkr_hdr *)base)->cons = e->idx;
    e->peer_bad = 0;
}

static inline volatile uint8_t *pkr_slot(const struct pkr_end *e, uint32_t idx)
{
    return (volatile uint8_t *)(e->base + PKR_HDR + (size_t)(idx & (PKR_SLOTS - 1)) * PKR_SLOT);
}

/* Producer: how many packets fit right now. */
static inline unsigned pkr_room(struct pkr_end *e)
{
    uint32_t used = e->idx - ((struct pkr_hdr *)e->base)->cons;
    if (used > PKR_SLOTS) { /* the consumer claims to have taken what was never written */
        e->peer_bad++;
        return 0;
    }
    return PKR_SLOTS - used;
}

/* Producer: queue one packet. False if it does not fit or the ring is full (the packet is dropped:
 * TCP on either end retransmits). `stamp`: the producer's clock when it queued the packet (the low 32
 * bits of the shared microsecond clock, linkstat.h; 0 = none), kept in the slot's spare word so that
 * the consumer can tell how long the packet lay in the ring. Diagnostics only: never trusted. */
static inline bool pkr_put_at(struct pkr_end *e, const uint8_t *pkt, size_t len, uint32_t stamp)
{
    if (len < PKR_MIN_PKT || len > PKR_MAX_PKT || !pkr_room(e)) return false;
    volatile uint8_t *s = pkr_slot(e, e->idx);
    for (size_t i = 0; i < len; i++) s[PKR_DATA_OFF + i] = pkt[i];
    *(volatile uint32_t *)(s + 4) = stamp;
    *(volatile uint32_t *)s = (uint32_t)len;
    e->idx++;
    ((struct pkr_hdr *)e->base)->prod = e->idx;
    return true;
}
static inline bool pkr_put(struct pkr_end *e, const uint8_t *pkt, size_t len) { return pkr_put_at(e, pkt, len, 0); }

/* Consumer: copy the next packet to dst (room for PKR_MAX_PKT bytes). Returns its length, or 0 if the
 * ring is empty. A slot with an impossible length is skipped. `*stamp` (if not NULL): the producer's
 * stamp of the packet returned. */
static inline size_t pkr_get_at(struct pkr_end *e, uint8_t *dst, uint32_t *stamp)
{
    struct pkr_hdr *h = (struct pkr_hdr *)e->base;
    for (;;) {
        uint32_t avail = h->prod - e->idx;
        if (avail == 0) return 0;
        if (avail > PKR_SLOTS) {
            /* the producer claims more than the ring holds: whatever is there is not trustworthy;
             * start again from where it says it is */
            e->peer_bad++;
            e->idx = h->prod;
            h->cons = e->idx;
            return 0;
        }
        volatile uint8_t *s = pkr_slot(e, e->idx);
        uint32_t len = *(volatile uint32_t *)s; /* read once */
        bool ok = len >= PKR_MIN_PKT && len <= PKR_MAX_PKT;
        if (ok) {
            for (size_t i = 0; i < len; i++) dst[i] = s[PKR_DATA_OFF + i];
            if (stamp) *stamp = *(volatile uint32_t *)(s + 4);
        } else {
            e->peer_bad++;
        }
        e->idx++;
        h->cons = e->idx;
        if (ok) return len;
    }
}
static inline size_t pkr_get(struct pkr_end *e, uint8_t *dst) { return pkr_get_at(e, dst, NULL); }
