/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet.h — USB Ethernet (CDC-ECM: RTL8153 adapters TP-Link UE300/UE300C; RNDIS: Android phones) as a
 * class driver over usbh.h, with Ethernet frames in and out. The sDDF glue (sddf/usbnet_driver.c) moves
 * the frames between here and the net virtualisers; the host test (test/) runs the same code over a model
 * of QEMU's usb-net. One adapter at a time (the laptop has one); a second matching device is ignored.
 *
 * Flow: usbnet_init() registers the class driver. When the host enumerates a device, usbnet_match() picks
 * a configuration (policy below), the driver configures it (SET_CONFIGURATION, ECM: MAC string +
 * SET_INTERFACE alt + packet filter; RNDIS: INITIALIZE, QUERY MAC, SET packet filter), then posts
 * USBNET_RX_URBS bulk-IN transfers and reports ops->link(true, mac). Frames arrive in ops->rx(); the glue
 * sends with usbnet_tx() and gets ops->tx_done() when the bulk-OUT completes.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "../usb/usbh.h"

typedef enum usbnet_kind {
    USBNET_NONE = 0,
    USBNET_ECM = 1,
    USBNET_RNDIS = 2,
    USBNET_AX88179 = 3, /* ASIX AX88179/179A/178A, vendor protocol (asix.h) */
    USBNET_AX88772 = 4, /* ASIX AX88772/772A/772B (Apple USB Ethernet), vendor protocol */
} usbnet_kind_t;

/* "CDC-ECM", "RNDIS", "ASIX AX88179", ... */
const char *usbnet_kind_name(usbnet_kind_t kind);

/* Which function to bind when a device offers both (QEMU usb-net: configuration 1 ECM, 2 RNDIS). Under the
 * PREFER policies a device with neither is matched by VID:PID against the vendor chips (asix.h): CDC first,
 * then ASIX; the ONLY policies bind the CDC function named and nothing else. */
typedef enum usbnet_policy {
    USBNET_PREFER_ECM = 0,
    USBNET_PREFER_RNDIS = 1,
    USBNET_ONLY_ECM = 2,
    USBNET_ONLY_RNDIS = 3,
} usbnet_policy_t;

/* Promiscuous mode on the adapter (the main path for the broker's MAC routing, 26.11): asked for
 * first; if the adapter refuses, the plain DIRECTED|BROADCAST|ALL_MULTICAST filter is set and the refusal is
 * logged and shown ("adapter refused promiscuous"), never silent. */
typedef enum usbnet_promisc {
    USBNET_PROMISC_UNKNOWN = 0, /* not asked yet / no device */
    USBNET_PROMISC_ON = 1,
    USBNET_PROMISC_REFUSED = 2,
} usbnet_promisc_t;

typedef enum usbnet_mac_source {
    USBNET_MAC_NONE = 0,
    USBNET_MAC_DEVICE = 1,   /* ECM iMACAddress string / RNDIS OID_802_3_CURRENT_ADDRESS or PERMANENT */
    USBNET_MAC_FALLBACK = 2, /* locally administered 02:55:4E:4F:xx:xx */
} usbnet_mac_source_t;

/* The result of matching a device's descriptors (pure function, tested on its own). */
typedef struct usbnet_match {
    usbnet_kind_t kind;
    uint8_t cfg_value;     /* bConfigurationValue to select */
    uint8_t comm_iface;    /* communication (control) interface */
    uint8_t data_iface;    /* data interface */
    uint8_t data_alt;      /* its alternate setting with the bulk endpoints (ECM: usually 1) */
    uint8_t ep_in, ep_out; /* bulk endpoint addresses */
    uint8_t ep_int;        /* interrupt IN of the comm interface, 0 if none */
    uint16_t mps_in, mps_out, mps_int;
    uint8_t imac;          /* ECM: iMACAddress string index (0 = none) */
    uint16_t max_segment;  /* ECM: wMaxSegmentSize; RNDIS: 1514 until QUERY says otherwise */
    bool has_ncm;          /* an NCM function was seen (unsupported before 3.12: logged) */
    uint16_t vid, pid;
    uint8_t chip;          /* vendor chips: enum asix_chip */
    const char *name;      /* vendor chips: the adapter's name from the table */
    /* usbnet_match() returned false for a device that looks like a network adapter we know of but do not
     * drive (an unknown ASIX model, a Realtek without CDC-ECM): why, for the status page */
    const char *refused;
} usbnet_match_t;

/* Returns true and fills *m when the device has a function we drive under the policy. */
bool usbnet_match(const uint8_t *device_desc, const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg,
                  usbnet_policy_t policy, usbnet_match_t *m);

typedef struct usbnet_ops {
    /* up: configured, MAC known, media connected (RNDIS INDICATE_STATUS / ECM NETWORK_CONNECTION may
     * toggle it later). Called with up=false on disconnect. */
    void (*link)(void *ctx, bool up, const uint8_t mac[6]);
    /* One Ethernet frame (14..max_segment bytes); the pointer is valid only during the call. */
    void (*rx)(void *ctx, const uint8_t *frame, uint32_t len);
    /* The frame handed to usbnet_tx() with this cookie is done (status: enum usbh_status). */
    void (*tx_done)(void *ctx, void *cookie, int status);
} usbnet_ops_t;

#define USBNET_RX_URBS USBH_BULK_IN_FLIGHT
#define USBNET_TX_SLOTS 8
/* One USB transfer buffer. RNDIS: we tell the device this is our MaxTransferSize, and the biggest frame we
 * accept is 44 + 1514 (+ alignment); ECM: one frame per transfer. */
#define USBNET_BUF_SIZE 2048
#define USBNET_CTRL_BUF_SIZE 1024
#define USBNET_MIN_FRAME 14
#define USBNET_MAX_FRAME 1514

/* Allocates the DMA buffers (usbh_dma_alloc) and registers with the host. Once. */
void usbnet_init(const usbnet_ops_t *ops, void *ctx, usbnet_policy_t policy);

bool usbnet_is_up(void);
usbnet_kind_t usbnet_kind(void);
const uint8_t *usbnet_mac(void); /* valid when up */
uint16_t usbnet_max_frame(void); /* bytes, Ethernet header included (1514 or the device's) */
const char *usbnet_state_name(void);
usbnet_promisc_t usbnet_promisc(void);
usbnet_mac_source_t usbnet_mac_source(void);

/* Fill the shared status page (usbnet_status.h) with a seqlock-style seq; dst may be unaligned shared
 * memory. Also builds the one-line text for the screen. */
struct usbnet_status;
void usbnet_status_fill(struct usbnet_status *dst);

/* Periodic tick from the glue (sDDF timer, ~100 ms): resumes RNDIS polling while we wait for a
 * RESPONSE_AVAILABLE notification that never comes, so a dead device ends in "failed" instead of waiting
 * for ever. Harmless at any other time. */
void usbnet_tick(void);

/* Queue one frame. 0: taken (tx_done follows); -1: no slot free / link down (try again after tx_done);
 * -2: bad length. The frame is copied, the caller's buffer is free on return. */
int usbnet_tx(const uint8_t *frame, uint32_t len, void *cookie);
int usbnet_tx_free_slots(void);

/* Counters for diagnostics and tests. */
typedef struct usbnet_stats {
    uint32_t rx_frames, rx_bytes, rx_bad, rx_errors, tx_frames, tx_bytes, tx_errors;
    uint32_t ctrl_errors, rndis_polls, rndis_unsolicited, keepalives;
} usbnet_stats_t;
const usbnet_stats_t *usbnet_stats(void);
