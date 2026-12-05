/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "cdc_ecm.h"
#include "usb_desc.h"

#include <string.h>

bool cdc_parse_notification(const uint8_t *buf, uint32_t len, cdc_notification_t *out)
{
    memset(out, 0, sizeof(*out));
    if (buf == NULL || len < 8 || buf[0] != 0xA1) {
        return false;
    }
    out->type = buf[1];
    out->value = usb_le16(buf + 2);
    out->index = usb_le16(buf + 4);
    out->length = usb_le16(buf + 6);
    if (out->type == USB_CDC_NOTIFY_SPEED_CHANGE && out->length >= 8 && len >= 16) {
        out->down_bps = usb_le32(buf + 8);
        out->up_bps = usb_le32(buf + 12);
    }
    return true;
}
