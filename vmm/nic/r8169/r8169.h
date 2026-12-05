/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * r8169.h — the core of the driver for the Realtek RTL8111/8168 PCIe gigabit Ethernet controller (the second most
 * common wired Ethernet of laptops), docs/R8169.md. Plain C, no seL4: the PD «nic» reaches it through
 * nic/r8169/r8169_nic.c (nic_drv_r8169 of nic/nic_drv.h), the host test through a register model; both give the
 * registers, a delay and a log through r8169_ops_t.
 *
 * The calls are nic_drv.h's: probe (registers and PHY only), link, start (only with a link: the rings and RX/TX
 * on; the PD switches bus mastering on just before), rx_give/rx_take and tx_put/tx_done (zero-copy: io addresses
 * of sDDF buffers, 2048 bytes each), stop (RX/TX off, the FIFOs empty, a soft reset: no more DMA), drain (every
 * buffer still held), irq.
 *
 * The rule (27.11; there is no IOMMU): no DMA before a link on THIS port. Before start() the driver
 * writes no ring address and never switches RX/TX on; start() itself refuses without a link (PHYstatus), whatever
 * the PD thinks. A device the firmware left running is stopped and reset in probe. Any mismatch is a refusal
 * (probe returns -1, `why` says what) and the port gets no DMA ever.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define R8169_RX_N        256    /* descriptors per ring: 256 * 16 = one 4 KiB page */
#define R8169_TX_N        256
#define R8169_RING_BYTES  4096
#define R8169_DMA_SIZE    (2 * R8169_RING_BYTES)  /* RX ring, then TX ring */
#define R8169_BUF         2048   /* sDDF's buffers: one frame each, 1514 + CRC fits */
#define R8169_MIN_FRAME   60
#define R8169_WHY_LEN     80

typedef struct r8169_ops {
    void *ctx;
    uint8_t (*rd8)(void *ctx, uint32_t off);
    uint16_t (*rd16)(void *ctx, uint32_t off);
    uint32_t (*rd32)(void *ctx, uint32_t off);
    void (*wr8)(void *ctx, uint32_t off, uint8_t v);
    void (*wr16)(void *ctx, uint32_t off, uint16_t v);
    void (*wr32)(void *ctx, uint32_t off, uint32_t v);
    void (*delay_us)(void *ctx, uint32_t us);
    void (*log)(void *ctx, const char *line);   /* one line, no newline */
} r8169_ops_t;

typedef enum {
    R8169_FAM_NONE = 0,
    R8169_FAM_8168E_VL,  /* known, refused: it pads short frames wrongly and we send in place (zero-copy) */
    R8169_FAM_8168F,
    R8169_FAM_8411,
    R8169_FAM_8168G,     /* from here on: the PHY through GPHY_OCP, the RXDV gate, the MCU's FIFO flags */
    R8169_FAM_8168GU,
    R8169_FAM_8411B,
    R8169_FAM_8168H,
    R8169_FAM_8168EP,
} r8169_family_t;

typedef struct r8169 {
    r8169_ops_t ops;
    uint8_t *ring_va;          /* R8169_DMA_SIZE bytes, page aligned: RX ring, TX ring */
    uint64_t ring_io;
    bool probed;               /* probe() succeeded */
    bool running;              /* between start() and stop() */
    bool promisc;              /* accept every unicast (the clients' MAC is not the NIC's) */
    uint16_t xid;
    r8169_family_t fam;
    const char *fam_name;
    bool g_plus;               /* 8168G and later */
    uint16_t phyid1, phyid2;
    uint8_t mac[6];
    /* the rings: free-running counters; fill: the next descriptor the driver gives, next: the next the NIC returns */
    uint32_t rx_fill, rx_next, tx_fill, tx_next;
    uint64_t rx_io[R8169_RX_N], tx_io[R8169_TX_N];
    uint32_t rx_errors, starts, stop_slow;
    char why[R8169_WHY_LEN];
    char line[160];            /* the last log line */
} r8169_t;

/* "RTL8111/8168" for 10ec:8168 and 10ec:8161, else NULL (not mine: RTL810x 10ec:8136, RTL8125 10ec:8125 and the
 * rest of the world) */
const char *r8169_match(uint16_t vendor, uint16_t device);

/* The hardware version (XID, TxConfig bits 20..31) to a family; *name is set either way ("unknown" when not in the
 * table). Families other than NONE and E_VL are driven. */
r8169_family_t r8169_family(uint16_t xid, const char **name);

/* Registers and PHY only, no DMA. 0, or -1 with d->why set. ring_va/ring_io: the PD's DMA memory (the rings). */
int r8169_probe(r8169_t *d, const r8169_ops_t *ops, void *ring_va, uint64_t ring_io, uint64_t ring_size,
                bool promisc);

/* 1: link up on this port (*mbps set), 0: down. Registers only. */
int r8169_link(r8169_t *d, uint32_t *mbps);

/* With a link only (checked here again): the rings, RX/TX on. The PD has switched bus mastering on. 0 or -1. */
int r8169_start(r8169_t *d);

int r8169_rx_give(r8169_t *d, uint64_t io);                   /* 0, or -1: the ring is full / not running */
int r8169_rx_take(r8169_t *d, uint64_t *io, uint32_t *len);   /* 0 (len 0: an error frame), or -1: none */
int r8169_tx_put(r8169_t *d, uint64_t io, uint32_t len);      /* 0, or -1: full / not running / bad length */
int r8169_tx_done(r8169_t *d, uint64_t *io);                  /* 0, or -1: none finished */
void r8169_stop(r8169_t *d);                                  /* no DMA after it returns */
int r8169_drain(r8169_t *d, uint64_t *io, bool *is_tx);       /* after stop: 0 per buffer, -1 when none is left */
void r8169_irq(r8169_t *d);

/* The PHY's MII register r (page 0): through PHYAR or GPHY_OCP. 0xffff on a timeout. */
uint16_t r8169_phy_read(r8169_t *d, uint8_t r);
