/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet_status.h — the "link + adapter MAC" page the driver PD writes into a shared region (lead's decision
 * 26.11): the manager shows `line` on the screen, the log gets the same text; the net broker does not read
 * it yet (frames are delivered by the adapter in promiscuous mode and the virtualiser routes by the clients'
 * baked MACs). The same page is planned for GENET on the Pi. No dependencies beyond usbnet.h.
 *
 * Reader: read seq, copy, read seq again; equal and even = consistent.
 */
#pragma once

#include <stdint.h>

#include "usbnet.h"

#define USBNET_STATUS_MAGIC "usbnet-s/1"
#define USBNET_STATUS_MAGIC_LEN 12
#define USBNET_STATUS_LINE_LEN 96

typedef struct usbnet_status {
    char magic[USBNET_STATUS_MAGIC_LEN];
    uint32_t seq;        /* odd while the writer is inside */
    uint8_t kind;        /* usbnet_kind_t */
    uint8_t link;        /* 1 = frames flow */
    uint8_t promisc;     /* usbnet_promisc_t */
    uint8_t mac_source;  /* usbnet_mac_source_t */
    uint8_t mac[6];
    uint16_t max_frame;  /* bytes, Ethernet header included */
    uint32_t link_changes;
    char state[24];      /* driver state name */
    usbnet_stats_t stats;
    char line[USBNET_STATUS_LINE_LEN]; /* one line for the screen, NUL-terminated */
} usbnet_status_t;
