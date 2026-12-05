/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: polled driver for the Intel I350 (8086:1521) and the 82576
 * (8086:10c9, QEMU's "igb" device): one RX and one TX queue, advanced descriptors, no interrupts,
 * no offloads. Written from Intel's datasheets (I350: 333171, 82576EB: 320961).
 *
 * The device sees memory only through its VT-d IOSpace: every address written into the device is
 * an I/O virtual address (dma_iova + offset), never a physical one. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IGB_NDESC 64u    /* per ring; RDLEN/TDLEN must be a multiple of 128 bytes = 8 descriptors */
#define IGB_BUF 2048u
/* DMA window layout: RX ring, TX ring (a page each), RX buffers, TX buffers */
#define IGB_DMA_RX_RING 0x0000u
#define IGB_DMA_TX_RING 0x1000u
#define IGB_DMA_RX_BUF 0x2000u
#define IGB_DMA_TX_BUF (IGB_DMA_RX_BUF + IGB_NDESC * IGB_BUF)
#define IGB_DMA_SIZE (IGB_DMA_TX_BUF + IGB_NDESC * IGB_BUF) /* 0x42000 */
#define IGB_REGS_SIZE 0x20000u /* the part of BAR0 we map: every register used is below 0x10000 */

enum igb_err {
    IGB_OK = 0,
    IGB_E_NO_DEVICE,     /* the ECAM page does not show an Intel igb-family NIC */
    IGB_E_BAR0,          /* the device's BAR0 is not where the image maps it */
    IGB_E_RESET,         /* CTRL.RST did not clear */
    IGB_E_MAC,           /* no valid MAC address in RAL0/RAH0 or the EEPROM */
    IGB_E_QUEUE,         /* a queue did not enable/disable */
};

struct igb {
    /* set by the caller before igb_init() */
    volatile uint8_t *regs; /* BAR0, IGB_REGS_SIZE bytes, uncached */
    volatile uint8_t *cfg;  /* the function's 4 KiB PCI configuration page (ECAM), uncached */
    uint8_t *dma;           /* IGB_DMA_SIZE bytes, also mapped into the device's IOSpace ... */
    uint64_t dma_iova;      /* ... at this I/O virtual address */
    uint64_t bar0_phys;     /* where the image maps BAR0: checked against the device */
    void (*delay_us)(uint64_t us);
    uint64_t (*now_us)(void);      /* monotonic wall clock: timeouts must not count our own preemptions */
    void (*log)(const char *line); /* one status line, no newline */
    int dma_fault_test;     /* self-test: point the RX buffers outside the IOSpace mapping */

    /* driver state */
    uint16_t device_id;
    bool is_i350;
    uint8_t mac[6];
    unsigned rx_next;  /* next RX descriptor to look at */
    unsigned tx_tail;  /* next TX descriptor to fill */
    unsigned tx_clean; /* oldest TX descriptor not yet seen done */
    uint64_t rx_ok, rx_bad, tx_ok, tx_full;
    uint64_t hw_missed, hw_crc_err, hw_rx_no_buf; /* accumulated clear-on-read counters */
};

int igb_init(struct igb *d);
const char *igb_err_str(int err);

/* STATUS: link up? Fills speed (10/100/1000) and full duplex when up. */
bool igb_link(struct igb *d, unsigned *speed, bool *full_duplex);

/* Copies the next received frame (without FCS) to dst; returns its length, 0 if there is none, or
 * (size_t)-1 if a frame was taken off the ring but dropped (too long for cap, or a receive error;
 * counted in rx_bad). */
size_t igb_rx(struct igb *d, uint8_t *dst, size_t cap);

/* Queues one frame (60..1514 bytes). False if the ring is full (the frame is dropped). */
bool igb_tx(struct igb *d, const uint8_t *frame, size_t len);

/* How many frames igb_tx() would take right now. */
unsigned igb_tx_room(struct igb *d);

/* True when everything queued has left the device (or nothing was queued). */
bool igb_tx_idle(struct igb *d);

/* Folds the device's clear-on-read error counters into d->hw_*. */
void igb_stats(struct igb *d);

/* MSI-X entry 0 for all causes -> the CPU vector given by seL4.
 * msix: the MSI-X table (BAR3). Only for the MSI-X self-test; the console itself polls. */
void igb_msix_enable(struct igb *d, volatile uint8_t *msix, unsigned cpu_vector);
/* Raises the "other" cause by software (ICS) and re-arms the vector after it has fired. */
void igb_msix_kick(struct igb *d);
void igb_msix_rearm(struct igb *d);
