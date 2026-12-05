/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark: cheap diagnostics of the gateway link inside the cell system:
 * where a packet waits, and for how long. Three PDs count, the cell manager reads everything and puts it
 * into its Stats reply (cell-system/manager/src/lib.rs: keys nl_*, bk_*, mg_*; the gateway logs what
 * changed around slow calls). Header-only, freestanding; no new memory regions.
 *
 *   netlog's counters   header page of nl_diag  (netlog rw, console owner r)  at LS_STAT_OFF
 *   broker's counters   header page of bk_in    (broker rw, manager rw)       at LS_STAT_OFF
 *   epoch, netlog       header page of nl_ring  (owner rw, netlog r)          at LS_EPOCH_OFF
 *   epoch + stamp, broker  header page of bk_out (manager rw, broker rw)      at LS_EPOCH_OFF, LS_STAMP_OFF
 *
 * A counter is a total since boot, or a window maximum: the manager bumps the epoch word every time it
 * answers Stats, and the owner of a window maximum resets it when it next sees a new epoch (so "max since
 * the last Stats read", give or take a millisecond). The reader trusts nothing here beyond numbers being
 * numbers. Hot paths cost one rdtsc and a few stores; nothing is printed.
 *
 * Time: microseconds of the TSC (rdtsc / MHz, the kernel's TSC MHz from the bootinfo page - the same
 * clock in all three PDs). Packets carry the low 32 bits of it through the packet rings (pktring.h): the
 * consumer's difference is how long the packet lay in the ring. */
#pragma once
#include <stdint.h>

#define LS_MAGIC 0x3154415453534b4cull /* "LKSSTAT1" */
#define LS_EPOCH_OFF 256u /* in the page the reader of the counters writes */
#define LS_STAMP_OFF 264u /* bk_out only: the manager's notify time, 0 once the broker took it */
#define LS_STAT_OFF 512u  /* in the page the counting PD writes */
#define LS_STAT_WORDS 32u /* room reserved for each table (4 KiB page: 512 + 32 * 8 < 4096) */

/* netlog (netlog/netlog.c), one word each */
enum {
    NL_MAGIC = 0,
    NL_EPOCH,        /* the epoch these window maxima belong to */
    NL_ITERS,        /* poll iterations (one per MCS period when nothing holds the PD up) */
    NL_GAP_MAX,      /* window: longest time between two iterations, us (nominal 1000) */
    NL_GAP_N,        /* iterations that came more than LS_GAP_NL_US after the previous one */
    NL_GAP_US,       /* those gaps, summed */
    NL_GAP_RX,       /* of them: iterations that found a frame waiting in the NIC */
    NL_ITER_MAX,     /* window: longest iteration, us (nominal < 250: the budget) */
    NL_RX_BURST_MAX, /* window: most frames taken from the NIC in one iteration */
    NL_RX_FRAMES,    /* frames taken from the NIC */
    NL_RX_FWD,       /* of them, TCP segments handed to the broker */
    NL_RX_RING_FULL, /* segments for the broker dropped: its ring was full */
    NL_TX_PKTS,      /* the broker's packets sent */
    NL_TX_WAIT_MAX,  /* window: longest a broker packet lay in the tx ring before netlog took it, us */
    NL_TX_WAIT_US,   /* those waits, summed */
    NL_TX_FULL,      /* frames dropped: the NIC's transmit ring was full */
    NL_TX_ROOM_MIN,  /* window: fewest free transmit descriptors seen before sending the broker's packets */
    NL_HW_MISSED,    /* NIC: frames missed (receive ring/FIFO full), as the NIC counts them */
    NL_HW_NOBUF,     /* NIC: frames received with no descriptor available */
    NL_STAT_N
};

/* broker (cell-system/broker/net.c) */
enum {
    BK_MAGIC = 0,
    BK_EPOCH,
    BK_EVENTS,       /* bk_net_event calls: netlog's packets or its 10 ms tick, or the manager's signal */
    BK_GAP_MAX,      /* window: longest time between two events, us (nominal <= ~11000: the tick) */
    BK_GAP_N,        /* events more than LS_GAP_BK_US after the previous one */
    BK_GAP_US,       /* those gaps, summed */
    BK_EV_MAX,       /* window: longest event (lwIP input, timers, the Rust half), us */
    BK_EV_US,        /* all events, summed: the broker's own CPU */
    BK_RX_PKTS,      /* packets taken from netlog's ring */
    BK_RX_WAIT_MAX,  /* window: longest a packet lay in the rx ring since netlog put it, us */
    BK_RX_WAIT_US,   /* those waits, summed */
    BK_RX_BURST_MAX, /* window: most packets in one event */
    BK_WAKE_N,       /* events that found the manager's notify stamp */
    BK_WAKE_MAX,     /* window: longest from the manager's notify to the event that saw it, us */
    BK_WAKE_US,      /* those, summed */
    BK_RX_NOBUF,     /* packets dropped: no pbuf */
    BK_TX_FULL,      /* packets refused: netlog's tx ring full (lwIP sends them again) */
    BK_TX_PKTS,      /* packets handed to netlog */
    BK_TCP_REXMIT,   /* lwIP: TCP segments retransmitted */
    BK_STAT_N
};

#define LS_GAP_NL_US 2000u   /* a netlog iteration this late counts as a gap */
#define LS_GAP_BK_US 20000u  /* a broker event this late counts as a gap */

static inline void ls_max(volatile uint64_t *p, uint64_t v)
{
    if (v > *p) *p = v;
}

/* The shared clock: TSC ticks to microseconds (tsc_hz = 0: no clock, everything reads 0). */
static inline uint64_t ls_us(uint64_t tsc, uint64_t tsc_hz)
{
    uint64_t mhz = tsc_hz / 1000000;
    return mhz ? tsc / mhz : 0;
}
/* How long since a 32-bit stamp taken from the same clock (0 if the stamp is 0 or from the future). */
static inline uint32_t ls_since32(uint32_t now32, uint32_t stamp)
{
    uint32_t d = now32 - stamp;
    return stamp && d < 0x80000000u ? d : 0;
}

static inline void ls_init(volatile uint64_t *t, uint64_t n)
{
    for (uint64_t i = 0; i < n; i++) t[i] = 0;
}
