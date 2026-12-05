/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * netport.h — one network driver PD next to others: the port between a driver PD and the multiplexer PD
 * «netmux» (nic/netmux.c, docs/V_LIVE.md §5). E1 27.11, the common interface for every driver of v-live: the usb
 * PD (CDC-ECM / RNDIS), the PCI Ethernet PD «nic» (nic/nic_pd.c: Intel e1000e, E2's Realtek 8111, ...).
 *
 * The data path is sDDF's, unchanged: a driver sees the standard .net_driver_config (net_driver_config_t: an RX
 * free/active queue pair and a TX free/active queue pair, one channel) — only the PD on the other end is the
 * multiplexer, not the virtualisers. Buffers carry io addresses (physical: no IOMMU) of the RX DMA region and the
 * clients' TX data regions, exactly as with the virtualisers. The multiplexer passes descriptors through, it never
 * copies: a frame received by the active driver goes to virt_rx as it is.
 *
 * Next to the queues, one page shared by the two (this header, uno_netport_t): the driver's half says what the
 * port is (device found or not, refused and why, link, its MAC), the multiplexer's half says what the port must
 * do (stand by, or run). The same channel as the queues carries "look at the page" both ways.
 *
 * THE RULES (27.11: no IOMMU — a driver's stray DMA can bring the whole system down, even while the
 * friend uses the USB adapter):
 *
 *  1. No DMA before a link on THIS port AND the multiplexer's RUN. Until then the driver reads registers and the
 *     PHY only: bus mastering off, receive and transmit off, no descriptor ring programmed. A driver of a PCI
 *     device switches bus mastering off at start if the firmware left it on, and resets the device first.
 *  2. Anything unexpected (IDs, a register that reads back wrong, a reset that does not finish, the window not
 *     holding the device) → state NETPORT_REFUSED with one line saying why (`line`, the log, the status page),
 *     and nothing more from this port, ever: no DMA, no buffers taken.
 *  3. RUN with link: the driver programs its rings, switches DMA on, takes RX free buffers from its queue as it
 *     needs them, state NETPORT_RUNNING, `ack_seq` = the command's `cmd_seq`.
 *  4. STANDBY, or the link lost while running: the driver stops the device's DMA and waits until it has stopped
 *     (the device says so, or it is reset), and only then hands back EVERY buffer it holds: RX free buffers on
 *     the RX active queue with len 0 (the multiplexer keeps them, they never reach virt_rx), TX buffers on the
 *     TX free queue (len 0: sent or dropped, either way done). Then `held` = 0, state NETPORT_UP / NETPORT_DOWN,
 *     `ack_seq` = `cmd_seq`, and a notification.
 *  5. A driver holds no buffer while it is not running. A frame that arrives then is dropped by the device or
 *     the driver; a TX buffer that arrives then goes straight back (len 0).
 *
 * The multiplexer (nic/netmux.c):
 *  - the active port is the one whose link came up first; it stays active while its link lasts;
 *  - the active port's link lost → STANDBY to it (it stops itself anyway, rule 4), the port with a link that came
 *    up earliest among the others → RUN; none → frames from the clients are dropped until one comes up;
 *  - it gives RX free buffers only to the active port, keeps the ones handed back (len 0) for the next;
 *  - every change of the active port (and every link loss/gain of it) bumps the clients' link generation
 *    (uno_netlink_t below, read-only to the clients): sDDF's lwIP library restarts DHCP when it sees a new one
 *    (m1v/patches/sddf: lib_sddf_lwip), so the broker asks the new network for an address.
 *
 * Writing the page: seqlock — the writer makes `seq` odd, writes, makes it even; the reader copies between two
 * equal even reads. Each half has one writer.
 */
#pragma once

#include <stdint.h>

#define NETPORT_MAGIC "uno-netport/1"   /* 13 bytes + NUL, in magic[16] */
#define NETPORT_MAGIC_LEN 16
#define NETPORT_LINE_LEN 96
#define NETPORT_NAME_LEN 16

/* the driver's state (drv.state) */
enum {
    NETPORT_INIT = 0,     /* the driver has not looked yet */
    NETPORT_ABSENT = 1,   /* no device for this driver (no Ethernet on the PCI bus, no USB adapter yet): `line` says so */
    NETPORT_REFUSED = 2,  /* a device, but refused (rule 2): `line` says why; final */
    NETPORT_DOWN = 3,     /* ready, no link (cable out); no DMA */
    NETPORT_UP = 4,       /* link up, not running; no DMA, no buffers: may be given RUN */
    NETPORT_RUNNING = 5,  /* link up, running: DMA on, holds buffers */
};

/* the multiplexer's command (mux.cmd) */
enum {
    NETPORT_CMD_STANDBY = 0,
    NETPORT_CMD_RUN = 1,
};

typedef struct uno_netport_drv {
    uint32_t seq;          /* seqlock, odd while the driver writes */
    uint8_t state;         /* NETPORT_* */
    uint8_t link;          /* 1: link up on this port (the PHY / the adapter says so) */
    uint8_t mac[6];        /* the device's own MAC (informational: frames carry the client's MAC) */
    uint32_t speed_mbps;   /* 0: unknown */
    uint32_t link_changes; /* every link up and down counted */
    uint32_t ack_seq;      /* the last mux.cmd_seq the driver has carried out (rule 3, 4) */
    uint32_t held;         /* RX + TX buffers the driver holds now (0 unless RUNNING) */
    uint32_t rx_frames, tx_frames, rx_dropped, tx_dropped;
    char name[NETPORT_NAME_LEN];  /* "usb", "e1000e", "r8169": the driver (+ model in `line`) */
    char line[NETPORT_LINE_LEN];  /* one line for the log and the status page, NUL-terminated */
} uno_netport_drv_t;

typedef struct uno_netport_mux {
    uint32_t seq;          /* seqlock, odd while the multiplexer writes */
    uint32_t cmd_seq;      /* bumped with every command */
    uint8_t cmd;           /* NETPORT_CMD_* */
    uint8_t client_mac[6]; /* the MAC the clients' frames carry: a filtering device accepts it (and broadcast) */
    uint8_t pad;
} uno_netport_mux_t;

typedef struct uno_netport {
    char magic[NETPORT_MAGIC_LEN];  /* written by the system build (meta.py): NETPORT_MAGIC */
    uno_netport_drv_t drv;          /* written by the driver PD only */
    uint8_t pad0[256 - NETPORT_MAGIC_LEN - sizeof(uno_netport_drv_t)];
    uno_netport_mux_t mux;          /* written by the multiplexer only */
} uno_netport_t;

_Static_assert(sizeof(uno_netport_drv_t) == 156, "uno_netport_drv_t layout changed");
_Static_assert(__builtin_offsetof(uno_netport_t, mux) == 256, "uno_netport_t: the mux half at 256");

/* The clients' link page (read-only to the clients): the multiplexer bumps `gen` when the active port changes or
 * its link goes down or up; a client's IP stack restarts DHCP on a new `gen` (lib_sddf_lwip, m1v/patches/sddf). */
#define NETLINK_MAGIC "uno-netlink/1"
typedef struct uno_netlink {
    char magic[16];
    uint32_t seq;          /* seqlock */
    uint32_t gen;          /* bumped on every change of the network behind the clients */
    uint8_t up;            /* 1: an active port with a link */
    uint8_t port;          /* the active port's index (0xFF: none) */
    uint8_t pad[2];
    char name[NETPORT_NAME_LEN];  /* the active port's driver */
    char line[NETPORT_LINE_LEN];  /* "net: e1000e (Intel 82574L) 1000 Mb/s" / "net: no link (usb: no adapter; e1000e: cable out)" */
} uno_netlink_t;

/* seqlock helpers (single writer per half) */
static inline void netport_write_begin(volatile uint32_t *seq)
{
    *seq = *seq + 1;
    __atomic_thread_fence(__ATOMIC_RELEASE);
}
static inline void netport_write_end(volatile uint32_t *seq)
{
    __atomic_thread_fence(__ATOMIC_RELEASE);
    *seq = *seq + 1;
}

/*
 * The reader's side is BOUNDED. The PDs share one core with fixed priorities, and a reader may outrank its writer:
 * netmux (102) reads the usb PD's half (101), the PD nic (103) reads netmux's half (102). A reader that preempts
 * its writer mid-write and then retries in a loop never lets the writer finish: the whole system stops (27.11, the
 * prod smoke of stick v2: netmux at 100 % in its read loop, the usb half's seq odd, the device silent from 10 s
 * after binding). So NETPORT_READ_TRIES copies at most; none consistent → false and `dst` untouched: the caller
 * keeps its last consistent copy. Nothing is lost by that: a writer notifies its reader after every write that
 * changes what the reader decides on (netmux: ports[i].notify; nic_pd: notify_mux; usbnet: port_notify), so the
 * reader looks again once the writer has finished.
 */
#define NETPORT_READ_TRIES 4
static inline int netport_read(const volatile uint32_t *seq, const volatile void *src, void *dst, unsigned n)
{
    for (int t = 0; t < NETPORT_READ_TRIES; t++) {
        uint32_t s1 = *seq;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (s1 & 1) {
            continue;
        }
        uint8_t tmp[256];
        if (n > sizeof tmp) {
            return 0;
        }
        for (unsigned i = 0; i < n; i++) {
            tmp[i] = ((const volatile uint8_t *)src)[i];
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (*seq == s1) {
            for (unsigned i = 0; i < n; i++) {
                ((uint8_t *)dst)[i] = tmp[i];
            }
            return 1;
        }
    }
    return 0;
}
