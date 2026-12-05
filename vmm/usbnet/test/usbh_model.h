/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbh_model.h — a host-side stand-in for the xHCI host (usbh.h) with a model of the USB network device
 * under it. The device model follows QEMU's hw/usb/dev-network.c (usb-net: configuration 2 RNDIS,
 * configuration 1 CDC-ECM, full speed, GET_ENCAPSULATED_RESPONSE answers one 0x00 byte when nothing is
 * pending, ECM frames end on a short packet or ZLP, RNDIS OUT messages are reassembled by MessageLength),
 * and offers two more descriptor shapes: an Android phone (RNDIS through an IAD, with an ADB interface
 * next to it, high speed) and a TP-Link UE300 (RTL8153: configuration 1 vendor-specific, 2 CDC-ECM).
 *
 * Completions are queued and delivered by model_run(), never from inside a submit, as with a real host.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "../../usb/usbh.h"

typedef enum model_profile {
    PROFILE_QEMU_USBNET = 0, /* 0525:a4a2, cfg 2 RNDIS (02/02/FF), cfg 1 ECM, FS 64 */
    PROFILE_ANDROID_RNDIS,   /* 18d1:4ee4, IAD EF/04/01 + E0/01/03 + data + ADB FF/42/01, HS 512 */
    PROFILE_RTL8153_ECM,     /* 2357:0601, cfg 1 vendor FF, cfg 2 ECM alt 1, HS 512 */
    PROFILE_MTP_ONLY,        /* a phone before tethering is enabled: 06/01/01 only */
    PROFILE_NCM_ONLY,        /* a Pixel in NCM mode: 02/0D/00 + data */
    PROFILE_BROKEN_DESC,     /* QEMU's ECM configuration with a truncated endpoint descriptor */
    /* vendor chips (asix.h): one configuration, interface 0 FF/FF/00, int 81, bulk in 82, bulk out 03, HS 512;
     * a register model of the chip, the PHY with link only when model_set_link(true) */
    PROFILE_AX88179,         /* 0b95:1790 */
    PROFILE_AX88772,         /* 0b95:7720, MAC in NODE_ID */
    PROFILE_AX88772B,        /* 0b95:772b, MAC in the EEPROM, NODE_ID reads zero until written */
    PROFILE_APPLE_AX88772,   /* 05ac:1402, full speed 64 (the old Apple adapter is USB 2.0 HS; FS here for the pad cases) */
    PROFILE_ASIX_UNKNOWN,    /* 0b95:7e99: ASIX vendor shape, not in the table */
    PROFILE_RTL_VENDOR_ONLY, /* 17ef:7205: Realtek RTL8152 vendor configuration only */
    PROFILE_AX88179A_CDC,    /* 0b95:1790 with cfg 1 vendor + cfg 2 CDC-ECM (AX88179A firmware): ECM wins */
} model_profile_t;

typedef struct model_opts {
    bool stall_mac_string;   /* GET_DESCRIPTOR(string iMACAddress) stalls */
    bool stall_filter;       /* SET_ETHERNET_PACKET_FILTER stalls (any value) */
    bool refuse_promisc;     /* ECM: STALL when the filter has PROMISCUOUS; RNDIS: SET_CMPLT NOT_SUPPORTED */
    int rndis_resp_delay;    /* empty GET_ENCAPSULATED_RESPONSE answers before each real one */
    bool rndis_never_answers;
    int rndis_coalesce;      /* pack up to this many queued frames into one bulk IN transfer (0/1 = one) */
    int rndis_pad_to;        /* pad every RNDIS_PACKET_MSG to a multiple of this (0 = none) */
    bool ecm_int_nak;        /* interrupt IN NAKs until a link change (QEMU answers every poll) */
    bool rndis_notify;       /* RNDIS: queue the RESPONSE_AVAILABLE notification (QEMU does) */
    bool rndis_multi_out;    /* process every message of a bulk OUT transfer (QEMU: one per transfer) */
    bool send_keepalive;     /* RNDIS: the device sends a KEEPALIVE_MSG before answering the first QUERY */
    bool stall_clear_halt;   /* CLEAR_FEATURE(ENDPOINT_HALT) STALLs (QEMU usb-net does) */
    int bulk_in_stalls;      /* this many bulk IN submissions complete with STALL first (set via model_stall_bulk_in) */
    /* ASIX */
    bool ax_link_at_attach;  /* the cable is in from the start (else model_set_link(true) plugs it) */
    bool ax_phy_dead;        /* every PHY register reads ffff */
    bool ax_external_phy;    /* AX88772: READ_PHY_ID names an external PHY */
    bool ax_short_mac;       /* the MAC read answers 5 bytes */
    bool ax_zero_mac;        /* NODE_ID / EEPROM hold zeros */
    bool ax_int_silent;      /* the interrupt endpoint never reports (the driver's PHY polling must find the link) */
    bool ax_speed100;        /* AX88179: the PHY negotiates 100 Mbit/s; AX88772: the partner offers 10 half only */
    int ax_coalesce;         /* AX88179: frames per bulk-IN transfer (0/1 = one) */
} model_opts_t;

void model_reset(model_profile_t profile, const model_opts_t *opts);
/* Enumerate: the registered class drivers' probe() is called from here (synchronously, like a host would
 * from its event loop). Returns true if a class driver claimed the device. */
bool model_attach(void);
void model_detach(void);
/* Deliver queued completions (and whatever they trigger) until nothing is pending; returns how many. */
int model_run(void);
/* A frame from the network reaches the device. */
void model_inject_frame(const uint8_t *frame, uint32_t len);
/* ECM: link state change (NETWORK_CONNECTION notification); RNDIS: INDICATE_STATUS media connect/disconnect. */
void model_set_link(bool up);
/* While held, injected frames queue up in the device and are delivered together when released (RNDIS:
 * several packets in one transfer). */
void model_hold_rx(bool hold);
/* Run usbnet_match() over the model's descriptors (no attach). */
#include "../usbnet.h"
bool model_match_only(usbnet_policy_t policy, usbnet_match_t *m);
/* Frames the device sent to the network. */
int model_tx_count(void);
const uint8_t *model_tx_frame(int i, uint32_t *len);
void model_tx_clear(void);

/* Device state for assertions */
uint8_t model_config(void);          /* active bConfigurationValue, 0 = unconfigured */
uint8_t model_alt(uint8_t iface);    /* current alternate setting */
int model_rndis_state(void);         /* 0 uninit, 1 initialised, 2 data */
uint32_t model_rndis_filter(void);
uint32_t model_ecm_filter(void);     /* last accepted SET_ETHERNET_PACKET_FILTER wValue */
uint32_t model_rndis_host_max_transfer(void); /* what the host said in INITIALIZE */
int model_pending_in_urbs(void);     /* bulk IN transfers posted and waiting */
int model_control_count(void);       /* control transfers seen */
int model_bulk_in_submits(void);     /* bulk IN transfers submitted so far */
void model_stall_bulk_in(int n);     /* the next n bulk IN submissions complete with STALL */
const uint8_t *model_mac(void);
/* ASIX: bulk transfers submitted while the chip's port had no link or its receiver was off (the IOMMU rule:
 * must stay 0); the chip's registers as the driver left them. */
int model_ax_bulk_before_link(void);
uint16_t model_ax_rx_ctl(void);
uint16_t model_ax_medium(void);
const uint8_t *model_ax_node_id(void);
int model_ax_tx_bad(void);           /* bulk OUT transfers whose header did not fit the chip's format */
/* ASIX: a raw bulk-IN transfer as the chip would build it, delivered to the next posted URB (malformed
 * input for the driver's parsers). */
void model_ax_inject_raw(const uint8_t *data, uint32_t len);
