/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usb_desc.c — see usb_desc.h. Every access is bounds-checked against wTotalLength; the descriptors come
 * from the device and are untrusted (a phone with a broken gadget stack must not crash the net driver).
 */
#include "usb_desc.h"

#include <string.h>

uint8_t usb_desc_min_len(uint8_t type)
{
    switch (type) {
    case USB_DT_DEVICE:
        return sizeof(usb_device_desc_t);
    case USB_DT_CONFIG:
        return sizeof(usb_config_desc_t);
    case USB_DT_INTERFACE:
        return sizeof(usb_interface_desc_t);
    case USB_DT_ENDPOINT:
        return sizeof(usb_endpoint_desc_t);
    case USB_DT_INTERFACE_ASSOCIATION:
        return sizeof(usb_iad_desc_t);
    case USB_DT_CS_INTERFACE:
        return 3; /* bLength, bDescriptorType, bDescriptorSubType */
    default:
        return 2;
    }
}

bool usb_desc_iter_init(usb_desc_iter_t *it, const uint8_t *cfg, uint16_t len)
{
    it->buf = cfg;
    it->len = 0;
    it->pos = 0;
    if (cfg == NULL || len < sizeof(usb_config_desc_t)) {
        return false;
    }
    const usb_config_desc_t *cd = (const usb_config_desc_t *)cfg;
    if (cd->bLength != sizeof(usb_config_desc_t) || cd->bDescriptorType != USB_DT_CONFIG) {
        return false;
    }
    if (usb_le16(cfg + 2) != len) {
        return false;
    }
    it->len = len;
    it->pos = sizeof(usb_config_desc_t);
    return true;
}

bool usb_desc_next(usb_desc_iter_t *it, const uint8_t **desc)
{
    if (it->pos >= it->len) {
        return false;
    }
    if ((uint32_t)it->len - it->pos < 2) {
        return false; /* a lone byte at the end */
    }
    const uint8_t *d = it->buf + it->pos;
    uint8_t blen = d[0];
    if (blen < 2 || (uint32_t)it->pos + blen > it->len) {
        return false;
    }
    if (blen < usb_desc_min_len(d[1])) {
        return false;
    }
    *desc = d;
    it->pos += blen;
    return true;
}

const usb_interface_desc_t *usb_desc_find_interface(const uint8_t *cfg, uint16_t len, uint8_t iface, uint8_t alt)
{
    usb_desc_iter_t it;
    const uint8_t *d;
    if (!usb_desc_iter_init(&it, cfg, len)) {
        return NULL;
    }
    while (usb_desc_next(&it, &d)) {
        if (d[1] == USB_DT_INTERFACE) {
            const usb_interface_desc_t *ifd = (const usb_interface_desc_t *)d;
            if (ifd->bInterfaceNumber == iface && ifd->bAlternateSetting == alt) {
                return ifd;
            }
        }
    }
    return NULL;
}

/* Position an iterator just after ifd, which must be a descriptor inside cfg. */
static bool iter_after(usb_desc_iter_t *it, const uint8_t *cfg, uint16_t len, const uint8_t *ifd)
{
    if (!usb_desc_iter_init(it, cfg, len)) {
        return false;
    }
    if (ifd < cfg || ifd >= cfg + len) {
        return false;
    }
    const uint8_t *d;
    while (usb_desc_next(it, &d)) {
        if (d == ifd) {
            return true;
        }
    }
    return false;
}

int usb_desc_interface_endpoints(const uint8_t *cfg, uint16_t len, const usb_interface_desc_t *ifd,
                                 const usb_endpoint_desc_t **eps, int max)
{
    usb_desc_iter_t it;
    const uint8_t *d;
    int n = 0;
    if (!iter_after(&it, cfg, len, (const uint8_t *)ifd)) {
        return -1;
    }
    while (usb_desc_next(&it, &d)) {
        if (d[1] == USB_DT_INTERFACE || d[1] == USB_DT_INTERFACE_ASSOCIATION) {
            break;
        }
        if (d[1] == USB_DT_ENDPOINT) {
            if (n < max) {
                eps[n] = (const usb_endpoint_desc_t *)d;
            }
            n++;
        }
    }
    if (!usb_desc_iter_done(&it) && d[1] != USB_DT_INTERFACE && d[1] != USB_DT_INTERFACE_ASSOCIATION) {
        return -1; /* stopped on a malformed descriptor */
    }
    return n > max ? max : n;
}

const uint8_t *usb_desc_interface_cs(const uint8_t *cfg, uint16_t len, const usb_interface_desc_t *ifd, uint8_t subtype,
                                     uint8_t min_len)
{
    usb_desc_iter_t it;
    const uint8_t *d;
    if (!iter_after(&it, cfg, len, (const uint8_t *)ifd)) {
        return NULL;
    }
    while (usb_desc_next(&it, &d)) {
        if (d[1] == USB_DT_INTERFACE || d[1] == USB_DT_INTERFACE_ASSOCIATION) {
            break;
        }
        if (d[1] == USB_DT_CS_INTERFACE && d[2] == subtype) {
            return d[0] >= min_len ? d : NULL;
        }
    }
    return NULL;
}

static int hexval(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool usb_desc_mac_from_string(const uint8_t *str_desc, uint16_t len, uint8_t mac[6])
{
    /* bLength 26 = 2 + 12 UTF-16LE code units */
    if (str_desc == NULL || len < 26 || str_desc[0] < 26 || str_desc[1] != USB_DT_STRING) {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        const uint8_t *u = str_desc + 2 + 4 * i;
        if (u[1] != 0 || u[3] != 0) {
            return false;
        }
        int hi = hexval(u[0]), lo = hexval(u[2]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        mac[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}
