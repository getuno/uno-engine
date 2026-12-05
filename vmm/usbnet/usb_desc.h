/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usb_desc.h — USB descriptor constants and a bounds-checked walk over a configuration descriptor
 * (USB 2.0 §9.5–9.6, USB CDC 1.2 §5.2). Used by usbnet/ (CDC-ECM, RNDIS) and offered to A's HID
 * driver; freestanding (no libc beyond string.h).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The chapter-9 constants both sides use (USB_DT_*, USB_REQ_*, USB_DIR_IN, USB_TYPE_*, USB_RECIP_*) live in the
 * host interface header; only what the class drivers need beyond it is defined here. */
#include "../usb/usbh.h"

/* Descriptor types (CDC 1.2 table 12) */
#define USB_DT_CS_INTERFACE 0x24
#define USB_DT_CS_ENDPOINT 0x25

/* Standard requests (table 9-4) and bmRequestType bits not in usbh.h */
#define USB_REQ_SET_ADDRESS 0x05
#define USB_REQ_GET_CONFIGURATION 0x08
#define USB_DIR_OUT 0x00
#define USB_FEATURE_ENDPOINT_HALT 0

/* Classes */
#define USB_CLASS_COMM 0x02
#define USB_CLASS_CDC_DATA 0x0A
#define USB_CLASS_WIRELESS 0xE0
#define USB_CLASS_MISC 0xEF
#define USB_CLASS_VENDOR 0xFF
/* CDC communication-interface subclasses (CDC 1.2 table 4) and protocols */
#define USB_CDC_SUBCLASS_ACM 0x02
#define USB_CDC_SUBCLASS_ETHERNET 0x06
#define USB_CDC_SUBCLASS_NCM 0x0D
#define USB_CDC_PROTO_NONE 0x00
#define USB_CDC_ACM_PROTO_VENDOR 0xFF
/* RNDIS as "Wireless controller / RF / RNDIS" and as the IAD-based "Misc / RNDIS / Ethernet" */
#define USB_WIRELESS_SUBCLASS_RF 0x01
#define USB_WIRELESS_PROTO_RNDIS 0x03
#define USB_MISC_SUBCLASS_RNDIS 0x04
#define USB_MISC_PROTO_RNDIS_ETHERNET 0x01

/* CDC functional descriptor subtypes (CDC 1.2 table 13) */
#define USB_CDC_HEADER_TYPE 0x00
#define USB_CDC_CALL_MANAGEMENT_TYPE 0x01
#define USB_CDC_ACM_TYPE 0x02
#define USB_CDC_UNION_TYPE 0x06
#define USB_CDC_ETHERNET_TYPE 0x0F
#define USB_CDC_NCM_TYPE 0x1A

/* Endpoint attributes */
#define USB_EP_ADDR_MASK 0x0F
#define USB_EP_DIR_IN 0x80
#define USB_EP_XFER_MASK 0x03
#define USB_EP_XFER_CONTROL 0
#define USB_EP_XFER_ISOC 1
#define USB_EP_XFER_BULK 2
#define USB_EP_XFER_INT 3

typedef struct __attribute__((packed)) usb_device_desc {
    uint8_t bLength, bDescriptorType;
    uint16_t bcdUSB;
    uint8_t bDeviceClass, bDeviceSubClass, bDeviceProtocol, bMaxPacketSize0;
    uint16_t idVendor, idProduct, bcdDevice;
    uint8_t iManufacturer, iProduct, iSerialNumber, bNumConfigurations;
} usb_device_desc_t;

typedef struct __attribute__((packed)) usb_config_desc {
    uint8_t bLength, bDescriptorType;
    uint16_t wTotalLength;
    uint8_t bNumInterfaces, bConfigurationValue, iConfiguration, bmAttributes, bMaxPower;
} usb_config_desc_t;

typedef struct __attribute__((packed)) usb_interface_desc {
    uint8_t bLength, bDescriptorType, bInterfaceNumber, bAlternateSetting, bNumEndpoints;
    uint8_t bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol, iInterface;
} usb_interface_desc_t;

typedef struct __attribute__((packed)) usb_endpoint_desc {
    uint8_t bLength, bDescriptorType, bEndpointAddress, bmAttributes;
    uint16_t wMaxPacketSize;
    uint8_t bInterval;
} usb_endpoint_desc_t;

typedef struct __attribute__((packed)) usb_iad_desc {
    uint8_t bLength, bDescriptorType, bFirstInterface, bInterfaceCount;
    uint8_t bFunctionClass, bFunctionSubClass, bFunctionProtocol, iFunction;
} usb_iad_desc_t;

/* CDC Ethernet Networking functional descriptor (CDC ECM 1.2 §5.4) */
typedef struct __attribute__((packed)) usb_cdc_ether_desc {
    uint8_t bLength, bDescriptorType, bDescriptorSubType, iMACAddress;
    uint32_t bmEthernetStatistics;
    uint16_t wMaxSegmentSize, wNumberMCFilters;
    uint8_t bNumberPowerFilters;
} usb_cdc_ether_desc_t;

/* CDC Union functional descriptor: bMasterInterface0 then bSlaveInterface0.. */
typedef struct __attribute__((packed)) usb_cdc_union_desc {
    uint8_t bLength, bDescriptorType, bDescriptorSubType, bMasterInterface0, bSlaveInterface0;
} usb_cdc_union_desc_t;

static inline uint16_t usb_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static inline uint32_t usb_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void usb_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void usb_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* Cursor over the descriptors of one configuration (the wTotalLength bytes starting at the configuration
 * descriptor). usb_desc_next() yields each descriptor in turn and refuses anything malformed: bLength < 2,
 * a descriptor running past the end, or the header of a known type shorter than its structure. */
typedef struct usb_desc_iter {
    const uint8_t *buf;
    uint16_t len;
    uint16_t pos;
} usb_desc_iter_t;

/* Validates the configuration header (bLength 9, type CONFIG, wTotalLength == len) and positions the
 * cursor after it. Returns false on a malformed header. */
bool usb_desc_iter_init(usb_desc_iter_t *it, const uint8_t *cfg, uint16_t len);

/* Next descriptor: *desc points at bLength; returns false at the end or at the first malformed one
 * (the cursor then stays, so a caller can tell "end" from "bad" with usb_desc_iter_done()). */
bool usb_desc_next(usb_desc_iter_t *it, const uint8_t **desc);
static inline bool usb_desc_iter_done(const usb_desc_iter_t *it)
{
    return it->pos >= it->len;
}

/* The minimum length a well-formed descriptor of this type has (0 = unknown type, only bLength >= 2). */
uint8_t usb_desc_min_len(uint8_t type);

/* Interface lookup: the interface descriptor of (iface, alt) in cfg, or NULL. */
const usb_interface_desc_t *usb_desc_find_interface(const uint8_t *cfg, uint16_t len, uint8_t iface, uint8_t alt);

/* Endpoints of one interface descriptor (the endpoint descriptors that follow it before the next interface
 * descriptor). Fills up to max entries; returns the count found, or -1 on a malformed descriptor. */
int usb_desc_interface_endpoints(const uint8_t *cfg, uint16_t len, const usb_interface_desc_t *ifd,
                                 const usb_endpoint_desc_t **eps, int max);

/* The first class-specific (CS_INTERFACE) descriptor of the given subtype that follows an interface
 * descriptor, before the next interface descriptor; NULL if none. Length-checked against min_len. */
const uint8_t *usb_desc_interface_cs(const uint8_t *cfg, uint16_t len, const usb_interface_desc_t *ifd, uint8_t subtype,
                                     uint8_t min_len);

/* Decode a USB string descriptor (UTF-16LE) of 12 hex digits into a 6-byte MAC (CDC ECM iMACAddress,
 * §5.4: "exactly 12 hex digits, no separators"). Returns false if the descriptor is not that. */
bool usb_desc_mac_from_string(const uint8_t *str_desc, uint16_t len, uint8_t mac[6]);
