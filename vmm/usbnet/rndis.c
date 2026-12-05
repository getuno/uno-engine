/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * rndis.c — see rndis.h.
 */
#include "rndis.h"
#include "usb_desc.h"

#include <string.h>

static void hdr(uint8_t *buf, uint32_t type, uint32_t len)
{
    usb_put_le32(buf, type);
    usb_put_le32(buf + 4, len);
}

size_t rndis_build_initialize(uint8_t *buf, uint32_t req_id, uint32_t max_transfer_size)
{
    hdr(buf, RNDIS_INITIALIZE_MSG, RNDIS_INITIALIZE_MSG_LEN);
    usb_put_le32(buf + 8, req_id);
    usb_put_le32(buf + 12, RNDIS_MAJOR_VERSION);
    usb_put_le32(buf + 16, RNDIS_MINOR_VERSION);
    usb_put_le32(buf + 20, max_transfer_size);
    return RNDIS_INITIALIZE_MSG_LEN;
}

size_t rndis_build_halt(uint8_t *buf, uint32_t req_id)
{
    hdr(buf, RNDIS_HALT_MSG, RNDIS_HALT_MSG_LEN);
    usb_put_le32(buf + 8, req_id);
    return RNDIS_HALT_MSG_LEN;
}

size_t rndis_build_query(uint8_t *buf, uint32_t req_id, uint32_t oid)
{
    hdr(buf, RNDIS_QUERY_MSG, RNDIS_QUERY_MSG_LEN);
    usb_put_le32(buf + 8, req_id);
    usb_put_le32(buf + 12, oid);
    usb_put_le32(buf + 16, 0); /* InformationBufferLength */
    usb_put_le32(buf + 20, 0); /* InformationBufferOffset */
    usb_put_le32(buf + 24, 0); /* DeviceVcHandle */
    return RNDIS_QUERY_MSG_LEN;
}

size_t rndis_build_set(uint8_t *buf, uint32_t req_id, uint32_t oid, const void *info, uint32_t info_len)
{
    hdr(buf, RNDIS_SET_MSG, RNDIS_SET_MSG_LEN + info_len);
    usb_put_le32(buf + 8, req_id);
    usb_put_le32(buf + 12, oid);
    usb_put_le32(buf + 16, info_len);
    usb_put_le32(buf + 20, RNDIS_SET_MSG_LEN - 8); /* offset from the RequestID field */
    usb_put_le32(buf + 24, 0);
    if (info_len) {
        memcpy(buf + RNDIS_SET_MSG_LEN, info, info_len);
    }
    return RNDIS_SET_MSG_LEN + info_len;
}

size_t rndis_build_set_u32(uint8_t *buf, uint32_t req_id, uint32_t oid, uint32_t value)
{
    uint8_t v[4];
    usb_put_le32(v, value);
    return rndis_build_set(buf, req_id, oid, v, 4);
}

size_t rndis_build_keepalive(uint8_t *buf, uint32_t req_id)
{
    hdr(buf, RNDIS_KEEPALIVE_MSG, RNDIS_KEEPALIVE_MSG_LEN);
    usb_put_le32(buf + 8, req_id);
    return RNDIS_KEEPALIVE_MSG_LEN;
}

size_t rndis_build_keepalive_cmplt(uint8_t *buf, uint32_t req_id)
{
    hdr(buf, RNDIS_KEEPALIVE_CMPLT, RNDIS_KEEPALIVE_CMPLT_LEN);
    usb_put_le32(buf + 8, req_id);
    usb_put_le32(buf + 12, RNDIS_STATUS_SUCCESS);
    return RNDIS_KEEPALIVE_CMPLT_LEN;
}

size_t rndis_build_packet_hdr(uint8_t *buf, uint32_t data_len)
{
    memset(buf, 0, RNDIS_PACKET_MSG_HDR_LEN);
    hdr(buf, RNDIS_PACKET_MSG, RNDIS_PACKET_MSG_HDR_LEN + data_len);
    usb_put_le32(buf + 8, RNDIS_PACKET_DATA_OFFSET);
    usb_put_le32(buf + 12, data_len);
    return RNDIS_PACKET_MSG_HDR_LEN;
}

int rndis_parse_response(const uint8_t *buf, uint32_t len, rndis_resp_t *out)
{
    memset(out, 0, sizeof(*out));
    if (buf == NULL || len < 8) {
        return -1;
    }
    uint32_t type = usb_le32(buf);
    uint32_t mlen = usb_le32(buf + 4);
    if (mlen < 8 || mlen > len) {
        return -1;
    }
    out->type = type;
    out->len = mlen;
    switch (type) {
    case RNDIS_INITIALIZE_CMPLT:
        if (mlen < RNDIS_INITIALIZE_CMPLT_LEN) {
            return -1;
        }
        out->req_id = usb_le32(buf + 8);
        out->status = usb_le32(buf + 12);
        /* 16 MajorVersion, 20 MinorVersion, 24 DeviceFlags, 28 Medium */
        out->max_packets_per_transfer = usb_le32(buf + 32);
        out->max_transfer_size = usb_le32(buf + 36);
        out->packet_alignment_factor = usb_le32(buf + 40);
        return 0;
    case RNDIS_QUERY_CMPLT: {
        if (mlen < RNDIS_QUERY_CMPLT_LEN) {
            return -1;
        }
        out->req_id = usb_le32(buf + 8);
        out->status = usb_le32(buf + 12);
        uint32_t ilen = usb_le32(buf + 16);
        uint32_t ioff = usb_le32(buf + 20);
        if (ilen == 0) {
            return 0;
        }
        /* offset from the RequestID field; guard the additions against wrap */
        if (ioff > mlen || ilen > mlen || 8 + ioff + ilen > mlen) {
            return -1;
        }
        out->info = buf + 8 + ioff;
        out->info_len = ilen;
        return 0;
    }
    case RNDIS_SET_CMPLT:
    case RNDIS_KEEPALIVE_CMPLT:
        if (mlen < RNDIS_SET_CMPLT_LEN) {
            return -1;
        }
        out->req_id = usb_le32(buf + 8);
        out->status = usb_le32(buf + 12);
        return 0;
    case RNDIS_RESET_CMPLT:
        if (mlen < RNDIS_RESET_CMPLT_LEN) {
            return -1;
        }
        out->status = usb_le32(buf + 8);
        return 0;
    case RNDIS_INDICATE_STATUS_MSG:
        if (mlen < RNDIS_INDICATE_STATUS_MSG_LEN) {
            return -1;
        }
        out->status = usb_le32(buf + 8);
        return 0;
    case RNDIS_KEEPALIVE_MSG:
        if (mlen < RNDIS_KEEPALIVE_MSG_LEN) {
            return -1;
        }
        out->req_id = usb_le32(buf + 8);
        return 0;
    default:
        return -1;
    }
}

int rndis_parse_packets(const uint8_t *buf, uint32_t len, rndis_frame_cb_t cb, void *ctx)
{
    int n = 0;
    uint32_t pos = 0;
    while (len - pos >= RNDIS_PACKET_MSG_HDR_LEN) {
        const uint8_t *m = buf + pos;
        uint32_t type = usb_le32(m);
        uint32_t mlen = usb_le32(m + 4);
        uint32_t doff = usb_le32(m + 8);
        uint32_t dlen = usb_le32(m + 12);
        if (type != RNDIS_PACKET_MSG || mlen < RNDIS_PACKET_MSG_HDR_LEN || mlen > len - pos) {
            return -1 - n;
        }
        /* data starts at byte 8 + DataOffset inside the message */
        if (doff > mlen || dlen > mlen || 8 + doff + dlen > mlen) {
            return -1 - n;
        }
        if (dlen) {
            cb(ctx, m + 8 + doff, dlen);
        }
        n++;
        pos += mlen;
    }
    return n;
}
