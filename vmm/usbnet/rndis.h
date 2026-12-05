/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * rndis.h — Remote NDIS over USB (MS-RNDIS, [MS-RNDIS] §2.2; usb "Remote NDIS" 1.1): message layout,
 * OIDs, and encode/decode helpers with no I/O. Everything is little-endian 32-bit words. The control
 * channel is SEND_ENCAPSULATED_COMMAND / GET_ENCAPSULATED_RESPONSE on the communication interface; data
 * goes over the bulk endpoints as RNDIS_PACKET_MSG, several per transfer allowed.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* CDC requests used by RNDIS (CDC 1.2 table 19) */
#define USB_CDC_SEND_ENCAPSULATED_COMMAND 0x00
#define USB_CDC_GET_ENCAPSULATED_RESPONSE 0x01
/* Notification on the interrupt endpoint: RESPONSE_AVAILABLE = 0x00000001, 0x00000000 (8 bytes) */
#define RNDIS_NOTIFY_RESPONSE_AVAILABLE 0x00000001

/* Message types */
#define RNDIS_PACKET_MSG 0x00000001
#define RNDIS_INITIALIZE_MSG 0x00000002
#define RNDIS_HALT_MSG 0x00000003
#define RNDIS_QUERY_MSG 0x00000004
#define RNDIS_SET_MSG 0x00000005
#define RNDIS_RESET_MSG 0x00000006
#define RNDIS_INDICATE_STATUS_MSG 0x00000007
#define RNDIS_KEEPALIVE_MSG 0x00000008
#define RNDIS_CMPLT 0x80000000
#define RNDIS_INITIALIZE_CMPLT (RNDIS_CMPLT | RNDIS_INITIALIZE_MSG)
#define RNDIS_QUERY_CMPLT (RNDIS_CMPLT | RNDIS_QUERY_MSG)
#define RNDIS_SET_CMPLT (RNDIS_CMPLT | RNDIS_SET_MSG)
#define RNDIS_RESET_CMPLT (RNDIS_CMPLT | RNDIS_RESET_MSG)
#define RNDIS_KEEPALIVE_CMPLT (RNDIS_CMPLT | RNDIS_KEEPALIVE_MSG)

/* Status codes */
#define RNDIS_STATUS_SUCCESS 0x00000000
#define RNDIS_STATUS_FAILURE 0xC0000001
#define RNDIS_STATUS_INVALID_DATA 0xC0010015
#define RNDIS_STATUS_NOT_SUPPORTED 0xC00000BB
#define RNDIS_STATUS_MEDIA_CONNECT 0x4001000B
#define RNDIS_STATUS_MEDIA_DISCONNECT 0x4001000C

/* Versions, flags, medium */
#define RNDIS_MAJOR_VERSION 1
#define RNDIS_MINOR_VERSION 0
#define RNDIS_DF_CONNECTIONLESS 0x00000001
#define RNDIS_MEDIUM_802_3 0x00000000

/* OIDs */
#define OID_GEN_SUPPORTED_LIST 0x00010101
#define OID_GEN_MAXIMUM_FRAME_SIZE 0x00010106
#define OID_GEN_LINK_SPEED 0x00010107
#define OID_GEN_CURRENT_PACKET_FILTER 0x0001010E
#define OID_GEN_MAXIMUM_TOTAL_SIZE 0x00010111
#define OID_GEN_MEDIA_CONNECT_STATUS 0x00010114
#define OID_GEN_PHYSICAL_MEDIUM 0x00010202
#define OID_802_3_PERMANENT_ADDRESS 0x01010101
#define OID_802_3_CURRENT_ADDRESS 0x01010102
#define OID_802_3_MULTICAST_LIST 0x01010103
#define OID_802_3_MAXIMUM_LIST_SIZE 0x01010104

/* Packet filter bits (NDIS_PACKET_TYPE_*) */
#define RNDIS_PACKET_TYPE_DIRECTED 0x00000001
#define RNDIS_PACKET_TYPE_MULTICAST 0x00000002
#define RNDIS_PACKET_TYPE_ALL_MULTICAST 0x00000004
#define RNDIS_PACKET_TYPE_BROADCAST 0x00000008
#define RNDIS_PACKET_TYPE_PROMISCUOUS 0x00000020

/* Media connect status (NdisMediaStateConnected = 0) */
#define RNDIS_MEDIA_STATE_CONNECTED 0
#define RNDIS_MEDIA_STATE_DISCONNECTED 1

/* Fixed sizes */
#define RNDIS_INITIALIZE_MSG_LEN 24
#define RNDIS_INITIALIZE_CMPLT_LEN 52
#define RNDIS_HALT_MSG_LEN 12
#define RNDIS_QUERY_MSG_LEN 28 /* without the information buffer */
#define RNDIS_QUERY_CMPLT_LEN 24
#define RNDIS_SET_MSG_LEN 28
#define RNDIS_SET_CMPLT_LEN 16
#define RNDIS_RESET_MSG_LEN 12
#define RNDIS_RESET_CMPLT_LEN 16
#define RNDIS_KEEPALIVE_MSG_LEN 12
#define RNDIS_KEEPALIVE_CMPLT_LEN 16
#define RNDIS_INDICATE_STATUS_MSG_LEN 20
#define RNDIS_PACKET_MSG_HDR_LEN 44
/* DataOffset is counted from the DataOffset field (byte 8), so a header-only prefix is 44 - 8 */
#define RNDIS_PACKET_DATA_OFFSET (RNDIS_PACKET_MSG_HDR_LEN - 8)

/* --- encoding (all return the message length written into buf; buf must hold it) --- */
size_t rndis_build_initialize(uint8_t *buf, uint32_t req_id, uint32_t max_transfer_size);
size_t rndis_build_halt(uint8_t *buf, uint32_t req_id);
size_t rndis_build_query(uint8_t *buf, uint32_t req_id, uint32_t oid);
size_t rndis_build_set_u32(uint8_t *buf, uint32_t req_id, uint32_t oid, uint32_t value);
size_t rndis_build_set(uint8_t *buf, uint32_t req_id, uint32_t oid, const void *info, uint32_t info_len);
size_t rndis_build_keepalive(uint8_t *buf, uint32_t req_id);
size_t rndis_build_keepalive_cmplt(uint8_t *buf, uint32_t req_id);
/* The 44-byte header of a data packet carrying data_len bytes right after it. */
size_t rndis_build_packet_hdr(uint8_t *buf, uint32_t data_len);

/* --- decoding --- */
typedef struct rndis_resp {
    uint32_t type;   /* RNDIS_*_CMPLT, RNDIS_INDICATE_STATUS_MSG or RNDIS_KEEPALIVE_MSG (device-initiated) */
    uint32_t len;    /* MessageLength (<= the buffer) */
    uint32_t req_id; /* 0 for messages without one (RESET_CMPLT, INDICATE_STATUS) */
    uint32_t status;
    /* INITIALIZE_CMPLT */
    uint32_t max_packets_per_transfer;
    uint32_t max_transfer_size;
    uint32_t packet_alignment_factor;
    /* QUERY_CMPLT: the information buffer (inside the message) */
    const uint8_t *info;
    uint32_t info_len;
} rndis_resp_t;

/* Parse one control-channel message from the device. Returns 0 on a well-formed message, -1 when the
 * buffer is not a message (shorter than 8 bytes, MessageLength > len or < the type's fixed size,
 * information buffer out of bounds). A 1-byte 0x00 ("nothing pending") is -1 too: check len first. */
int rndis_parse_response(const uint8_t *buf, uint32_t len, rndis_resp_t *out);

/* Walk the RNDIS_PACKET_MSGs of one bulk-IN transfer: cb(ctx, frame, frame_len) per packet, in order.
 * Stops at the first malformed packet (header past the end, data out of bounds, MessageLength < 44);
 * returns the number of packets delivered, or -1 - delivered when it stopped early. Trailing bytes shorter
 * than a header (padding) are ignored. */
typedef void (*rndis_frame_cb_t)(void *ctx, const uint8_t *frame, uint32_t len);
int rndis_parse_packets(const uint8_t *buf, uint32_t len, rndis_frame_cb_t cb, void *ctx);
