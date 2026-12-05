/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm USB: the interface between the xHCI driver PD (usb/xhci.c) and the class-driver PDs that
 * use USB devices (HID keyboard, CDC-ECM / RNDIS network). Shared memory + one Microkit channel per
 * client; see usb/USB_IF.md for the protocol in words.
 *
 * Per client, three memory regions, all mapped into the driver and into the client:
 *   ctrl   USB_CTRL_SIZE bytes: usb_ctrl_t — the request ring (client -> driver) and the response /
 *          event ring (driver -> client), plus the two "signal" words.
 *   desc   USB_DESC_SIZE bytes: USB_MAX_DEVS slots of USB_DESC_SLOT bytes, slot d holds the
 *          descriptors of the client's device d (usb_dev_info_t + raw descriptors). Written by the
 *          driver before the ATTACH event, read-only for the client.
 *   data   the client's transfer buffers (its own size, physically contiguous: the driver gives the
 *          controller physical addresses). Requests name buffers as offsets into this region.
 * One channel: the client notifies after it has queued requests, the driver after it has queued
 * responses or events. A ring is a power-of-two array with free-running 32-bit head/tail indices.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define USB_IF_MAGIC_LEN 5
static const char USB_IF_MAGIC[USB_IF_MAGIC_LEN] = { 'u', 'U', 'S', 'B', 0x1 };
#define USB_IF_VERSION 1

#define USB_REQ_RING 64      /* entries, power of two */
#define USB_RESP_RING 128    /* entries, power of two: completions and ATTACH/DETACH events */
#define USB_MAX_DEVS 8       /* devices per client: index "dev" in requests and events */
#define USB_DESC_SLOT 4096   /* bytes of descriptors kept per device */
#define USB_DESC_SIZE (USB_MAX_DEVS * USB_DESC_SLOT)
#define USB_CTRL_SIZE 0x2000
#define USB_MAX_XFER 0x10000 /* bytes per request */

/* usb_req_t.type */
enum usb_xfer_type {
    USB_XFER_CONTROL = 1,    /* ep = 0; setup[] holds the 8-byte setup packet; data stage at offset/length
                                (length 0: no data stage). Direction from setup[0] bit 7. */
    USB_XFER_BULK = 2,       /* ep = bEndpointAddress (bit 7: IN) */
    USB_XFER_INTERRUPT = 3,  /* ep = bEndpointAddress; the client re-posts after each completion */
};

/* usb_resp_t.kind */
enum usb_event_kind {
    USB_EV_XFER = 1,         /* a request completed: id, status, actual */
    USB_EV_ATTACH = 2,       /* device "dev" is enumerated; descriptors are in desc slot dev; speed set */
    USB_EV_DETACH = 3,       /* device "dev" is gone; its pending requests complete with USB_DISCONNECTED */
};

/* usb_resp_t.status */
enum usb_status {
    USB_OK = 0,
    USB_STALL = 1,           /* the endpoint stalled (control: request not supported); the driver has
                                reset the endpoint, the client may clear the halt itself if it wants */
    USB_TIMEOUT = 2,         /* no response from the device (USB transaction error) */
    USB_BABBLE = 3,
    USB_DISCONNECTED = 4,
    USB_INVALID = 5,         /* bad request: unknown dev/ep, length, offset out of the data region */
    USB_ERROR = 6,           /* any other controller error */
    USB_CANCELLED = 7,       /* endpoint reconfigured (SET_CONFIGURATION / SET_INTERFACE) while pending */
};

/* Device speeds (as the xHCI port speed id) */
enum usb_speed { USB_SPEED_FULL = 1, USB_SPEED_LOW = 2, USB_SPEED_HIGH = 3, USB_SPEED_SUPER = 4 };

typedef struct usb_req {
    uint32_t id;             /* client's cookie, returned in the completion */
    uint8_t dev;             /* 0..USB_MAX_DEVS-1 */
    uint8_t ep;              /* bEndpointAddress; 0 for control */
    uint8_t type;            /* enum usb_xfer_type */
    uint8_t flags;           /* 0 */
    uint32_t offset;         /* data buffer: offset into the client's data region */
    uint32_t length;         /* bytes (<= USB_MAX_XFER) */
    uint8_t setup[8];        /* control: bmRequestType, bRequest, wValue, wIndex, wLength (little endian) */
    uint8_t rsvd[8];
} usb_req_t;
_Static_assert(sizeof(usb_req_t) == 32, "usb_req_t");

typedef struct usb_resp {
    uint32_t id;             /* USB_EV_XFER: the request's id */
    uint8_t dev;
    uint8_t kind;            /* enum usb_event_kind */
    uint8_t status;          /* enum usb_status (USB_EV_XFER) */
    uint8_t speed;           /* USB_EV_ATTACH: enum usb_speed */
    uint32_t actual;         /* USB_EV_XFER: bytes transferred */
    uint32_t rsvd;
} usb_resp_t;
_Static_assert(sizeof(usb_resp_t) == 16, "usb_resp_t");

typedef struct usb_ctrl {
    char magic[USB_IF_MAGIC_LEN];
    uint8_t version;
    uint8_t rsvd0[2];
    /* request ring: client writes req[head % N] then head; driver consumes at tail */
    volatile uint32_t req_head;
    volatile uint32_t req_tail;
    /* response ring: driver writes resp[head % N] then head; client consumes at tail */
    volatile uint32_t resp_head;
    volatile uint32_t resp_tail;
    /* 1 = the other side wants a notification when the ring changes (sDDF-style) */
    volatile uint32_t driver_wants_signal;   /* set by the driver when its request queue ran empty */
    volatile uint32_t client_wants_signal;   /* set by the client when it found no responses */
    uint32_t rsvd1[2];
    usb_req_t req[USB_REQ_RING];
    usb_resp_t resp[USB_RESP_RING];
} usb_ctrl_t;
_Static_assert(sizeof(usb_ctrl_t) <= USB_CTRL_SIZE, "usb_ctrl_t fits the ctrl region");

/* Head of a descriptor slot. The raw descriptors follow at offset USB_DEV_INFO_SIZE: the device
 * descriptor (18 bytes), then every configuration descriptor in full (wTotalLength bytes each,
 * bNumConfigurations of them, in order), as the device returned them. */
typedef struct usb_dev_info {
    uint8_t valid;           /* 1 while the device is attached */
    uint8_t speed;           /* enum usb_speed */
    uint8_t port;            /* root hub port (1-based), 0 behind a hub */
    uint8_t slot;            /* xHCI slot id (debugging) */
    uint16_t desc_len;       /* bytes of raw descriptors that follow */
    uint16_t idVendor;
    uint16_t idProduct;
    uint8_t num_configs;     /* configurations stored */
    uint8_t active_config;   /* bConfigurationValue after SET_CONFIGURATION, 0 before */
    uint8_t rsvd[4];
} usb_dev_info_t;
#define USB_DEV_INFO_SIZE 16
_Static_assert(sizeof(usb_dev_info_t) == USB_DEV_INFO_SIZE, "usb_dev_info_t");
#define USB_DESC_MAX (USB_DESC_SLOT - USB_DEV_INFO_SIZE)

/* Standard USB (chapter 9) bits the two sides need */
#define USB_DIR_IN 0x80
#define USB_TYPE_STANDARD 0x00
#define USB_TYPE_CLASS 0x20
#define USB_TYPE_VENDOR 0x40
#define USB_RECIP_DEVICE 0
#define USB_RECIP_INTERFACE 1
#define USB_RECIP_ENDPOINT 2
#define USB_RECIP_OTHER 3
#define USB_REQ_GET_STATUS 0
#define USB_REQ_CLEAR_FEATURE 1
#define USB_REQ_SET_FEATURE 3
#define USB_REQ_GET_DESCRIPTOR 6
#define USB_REQ_SET_CONFIGURATION 9
#define USB_REQ_GET_INTERFACE 10
#define USB_REQ_SET_INTERFACE 11
#define USB_DT_DEVICE 1
#define USB_DT_CONFIG 2
#define USB_DT_STRING 3
#define USB_DT_INTERFACE 4
#define USB_DT_ENDPOINT 5
#define USB_DT_INTERFACE_ASSOCIATION 11
#define USB_CLASS_CDC 2
#define USB_CLASS_HID 3
#define USB_CLASS_HUB 9
#define USB_CLASS_CDC_DATA 10
#define USB_CLASS_WIRELESS 0xE0
#define USB_CLASS_MISC 0xEF

/* The client's configuration section (.usb_client_config), written by usb/meta.py */
typedef struct usb_client_config {
    char magic[USB_IF_MAGIC_LEN];
    uint8_t version;
    uint8_t channel;         /* channel to the driver */
    uint8_t rsvd;
    uint64_t ctrl_vaddr;
    uint64_t desc_vaddr;
    uint64_t data_vaddr;
    uint64_t data_size;
} usb_client_config_t;

/* ---- ring helpers (both sides) ------------------------------------------------------------ */

static inline bool usb_if_check_magic(const void *p)
{
    const char *m = p;
    for (int i = 0; i < USB_IF_MAGIC_LEN; i++) {
        if (m[i] != USB_IF_MAGIC[i]) {
            return false;
        }
    }
    return true;
}

static inline void usb_if_barrier(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

static inline bool usb_client_config_check(const usb_client_config_t *c)
{
    for (int i = 0; i < USB_IF_MAGIC_LEN; i++) {
        if (c->magic[i] != USB_IF_MAGIC[i]) {
            return false;
        }
    }
    return c->version == USB_IF_VERSION;
}

/* client side */
static inline bool usb_req_enqueue(usb_ctrl_t *c, const usb_req_t *r)
{
    if (c->req_head - c->req_tail >= USB_REQ_RING) {
        return false;
    }
    c->req[c->req_head % USB_REQ_RING] = *r;
    usb_if_barrier();
    c->req_head++;
    return true;
}

static inline bool usb_resp_dequeue(usb_ctrl_t *c, usb_resp_t *out)
{
    if (c->resp_head == c->resp_tail) {
        return false;
    }
    usb_if_barrier();
    *out = c->resp[c->resp_tail % USB_RESP_RING];
    usb_if_barrier();
    c->resp_tail++;
    return true;
}

/* driver side */
static inline bool usb_req_dequeue(usb_ctrl_t *c, usb_req_t *out)
{
    if (c->req_head == c->req_tail) {
        return false;
    }
    usb_if_barrier();
    *out = c->req[c->req_tail % USB_REQ_RING];
    usb_if_barrier();
    c->req_tail++;
    return true;
}

static inline bool usb_resp_enqueue(usb_ctrl_t *c, const usb_resp_t *r)
{
    if (c->resp_head - c->resp_tail >= USB_RESP_RING) {
        return false;
    }
    c->resp[c->resp_head % USB_RESP_RING] = *r;
    usb_if_barrier();
    c->resp_head++;
    return true;
}
