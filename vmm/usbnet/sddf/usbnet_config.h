/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet_config.h — the usbnet PD's own configuration section (.usbnet_config), written by the system's
 * metaprogram next to sDDF's net_driver_config: where the net data regions are mapped in this PD (the
 * driver copies frames between USB buffers and the virtualisers' buffers, so it needs their vaddr, not only
 * the io address the queues carry), the USB DMA pool, and the binding policy.
 */
#pragma once

#include <stdint.h>

#define USBNET_CONFIG_MAGIC_LEN 8
#define USBNET_CONFIG_MAGIC "usbnet/1"
#define USBNET_CONFIG_MAX_TX_REGIONS 8

typedef struct usbnet_region {
    uint64_t vaddr;
    uint64_t paddr; /* the io address the queues carry (sDDF: physical address of the DMA region) */
    uint64_t size;
} usbnet_region_t;

typedef struct usbnet_config {
    char magic[USBNET_CONFIG_MAGIC_LEN];
    uint8_t policy;      /* usbnet_policy_t */
    uint8_t num_tx;      /* client TX data regions (one per net client) */
    uint8_t pad[2];      /* the timer channel comes from the standard .timer_client_config section */
    uint32_t tick_ns_lo; /* tick period, ns (split for alignment-free packing); 0 = no tick */
    uint32_t tick_ns_hi;
    usbnet_region_t rx_data;  /* the RX DMA region of the net virt_rx, mapped here too */
    usbnet_region_t status;   /* the "link + MAC" page (usbnet_status.h) shared with the manager; size 0 = none */
    usbnet_region_t tx_data[USBNET_CONFIG_MAX_TX_REGIONS];
} usbnet_config_t;

/* The metaprogram (usbnet/stand/meta.py) packs this layout by hand: keep them in step. */
_Static_assert(sizeof(usbnet_config_t) == 264, "usbnet_config_t layout changed: update meta.py");
_Static_assert(__builtin_offsetof(usbnet_config_t, rx_data) == 24, "usbnet_config_t: rx_data offset");
_Static_assert(__builtin_offsetof(usbnet_config_t, tx_data) == 72, "usbnet_config_t: tx_data offset");
