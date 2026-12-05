/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * cdc_ecm.h — USB CDC Ethernet Control Model 1.2: class requests and notifications. The framing is
 * trivial (one Ethernet frame per bulk transfer, a short packet or ZLP ends it), so there is no data
 * helper here; usbnet.c does it with USBH_F_ZLP.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Class requests (CDC ECM 1.2 table 6) */
#define USB_CDC_SET_ETHERNET_MULTICAST_FILTERS 0x40
#define USB_CDC_SET_ETHERNET_PM_PATTERN_FILTER 0x41
#define USB_CDC_GET_ETHERNET_PM_PATTERN_FILTER 0x42
#define USB_CDC_SET_ETHERNET_PACKET_FILTER 0x43
#define USB_CDC_GET_ETHERNET_STATISTIC 0x44

/* Packet filter bitmap (table 8) */
#define USB_CDC_PACKET_TYPE_PROMISCUOUS 0x01
#define USB_CDC_PACKET_TYPE_ALL_MULTICAST 0x02
#define USB_CDC_PACKET_TYPE_DIRECTED 0x04
#define USB_CDC_PACKET_TYPE_BROADCAST 0x08
#define USB_CDC_PACKET_TYPE_MULTICAST 0x10

/* Notifications (CDC 1.2 table 20), 8-byte header on the interrupt endpoint: bmRequestType 0xA1,
 * bNotification, wValue, wIndex (interface), wLength */
#define USB_CDC_NOTIFY_NETWORK_CONNECTION 0x00
#define USB_CDC_NOTIFY_RESPONSE_AVAILABLE 0x01
#define USB_CDC_NOTIFY_SPEED_CHANGE 0x2A

typedef struct cdc_notification {
    uint8_t type;      /* bNotification */
    uint16_t value;    /* wValue: NETWORK_CONNECTION: 1 = connected */
    uint16_t index;    /* wIndex */
    uint16_t length;   /* wLength of the data that follows (SPEED_CHANGE: 8) */
    uint32_t down_bps; /* SPEED_CHANGE */
    uint32_t up_bps;
} cdc_notification_t;

/* Decode one interrupt-IN completion. Returns false when it is not a CDC notification (shorter than 8
 * bytes or bmRequestType not 0xA1). */
bool cdc_parse_notification(const uint8_t *buf, uint32_t len, cdc_notification_t *out);
