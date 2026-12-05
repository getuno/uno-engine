/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet_match.c — which function of a USB device we drive. Scans every configuration for
 *   CDC-ECM:  communication interface class 0x02 / subclass 0x06 (CDC 1.2), its Union descriptor names the
 *             data interface, its Ethernet Networking descriptor gives iMACAddress and wMaxSegmentSize; the
 *             data interface (class 0x0A) has an alternate setting with bulk IN + OUT (alt 1 on RTL8153 and
 *             QEMU; alt 0 holds no endpoints so the device may stay idle).
 *   RNDIS:    communication interface 0xE0/0x01/0x03 (Android: Linux f_rndis), or 0xEF/0x04/0x01 through an
 *             Interface Association Descriptor, or 0x02/0x02/0xFF (CDC ACM with vendor protocol: QEMU's
 *             usb-net, old Windows-style gadgets). Data interface from the Union descriptor, else the next
 *             interface; bulk IN + OUT in alt 0.
 * Interfaces we do not know (ADB 0xFF/0x42/0x01 on a phone, Realtek's vendor configuration 1 on the
 * UE300) are skipped. NCM (0x02/0x0D) is noted (has_ncm) and not bound: after 3.12.
 *   Vendor:   no CDC function at all, the PREFER policies: the VID:PID table of asix.h, and a configuration
 *             with a vendor-specific interface (0xFF) holding bulk IN + OUT and an interrupt IN (AX88179,
 *             AX88772: one configuration, interface 0, endpoints 1 int / 2 bulk in / 3 bulk out). A table
 *             entry without that shape, an ASIX device not in the table, a Realtek chip without CDC-ECM:
 *             refused, with the reason in m->refused for the status page.
 * Priority: CDC-ECM (or RNDIS, by policy) > ASIX > nothing.
 */
#include "usbnet.h"
#include "asix.h"
#include "usb_desc.h"
#include "usbnet_port.h"

#include <string.h>

/* The bulk pair of (iface, alt) in cfg; false if the alt setting lacks either direction. */
static bool bulk_pair(const uint8_t *cfg, uint16_t len, const usb_interface_desc_t *ifd, usbnet_match_t *m)
{
    const usb_endpoint_desc_t *eps[8];
    int n = usb_desc_interface_endpoints(cfg, len, ifd, eps, 8);
    bool in = false, out = false;
    for (int i = 0; i < n; i++) {
        if ((eps[i]->bmAttributes & USB_EP_XFER_MASK) != USB_EP_XFER_BULK) {
            continue;
        }
        if ((eps[i]->bEndpointAddress & USB_EP_DIR_IN) && !in) {
            in = true;
            m->ep_in = eps[i]->bEndpointAddress;
            m->mps_in = usb_le16((const uint8_t *)&eps[i]->wMaxPacketSize) & 0x7FF;
        } else if (!(eps[i]->bEndpointAddress & USB_EP_DIR_IN) && !out) {
            out = true;
            m->ep_out = eps[i]->bEndpointAddress;
            m->mps_out = usb_le16((const uint8_t *)&eps[i]->wMaxPacketSize) & 0x7FF;
        }
    }
    return in && out && m->mps_in >= 8 && m->mps_out >= 8;
}

/* The first alternate setting of data_iface with a bulk pair (alt 0..3). */
static bool find_data_alt(const uint8_t *cfg, uint16_t len, uint8_t data_iface, usbnet_match_t *m)
{
    for (uint8_t alt = 0; alt < 4; alt++) {
        const usb_interface_desc_t *d = usb_desc_find_interface(cfg, len, data_iface, alt);
        if (d == NULL) {
            continue;
        }
        if (d->bInterfaceClass != USB_CLASS_CDC_DATA && d->bInterfaceClass != USB_CLASS_VENDOR) {
            continue;
        }
        if (bulk_pair(cfg, len, d, m)) {
            m->data_iface = data_iface;
            m->data_alt = alt;
            return true;
        }
    }
    return false;
}

static void comm_interrupt_ep(const uint8_t *cfg, uint16_t len, const usb_interface_desc_t *ifd, usbnet_match_t *m)
{
    const usb_endpoint_desc_t *eps[4];
    int n = usb_desc_interface_endpoints(cfg, len, ifd, eps, 4);
    for (int i = 0; i < n; i++) {
        if ((eps[i]->bmAttributes & USB_EP_XFER_MASK) == USB_EP_XFER_INT && (eps[i]->bEndpointAddress & USB_EP_DIR_IN)) {
            m->ep_int = eps[i]->bEndpointAddress;
            m->mps_int = usb_le16((const uint8_t *)&eps[i]->wMaxPacketSize) & 0x7FF;
            return;
        }
    }
}

static bool is_rndis_comm(const usb_interface_desc_t *d, const usb_iad_desc_t *iad)
{
    if (d->bInterfaceClass == USB_CLASS_WIRELESS && d->bInterfaceSubClass == USB_WIRELESS_SUBCLASS_RF
        && d->bInterfaceProtocol == USB_WIRELESS_PROTO_RNDIS) {
        return true;
    }
    if (d->bInterfaceClass == USB_CLASS_COMM && d->bInterfaceSubClass == USB_CDC_SUBCLASS_ACM
        && d->bInterfaceProtocol == USB_CDC_ACM_PROTO_VENDOR) {
        return true;
    }
    if (iad != NULL && iad->bFirstInterface == d->bInterfaceNumber && iad->bFunctionClass == USB_CLASS_MISC
        && iad->bFunctionSubClass == USB_MISC_SUBCLASS_RNDIS && iad->bFunctionProtocol == USB_MISC_PROTO_RNDIS_ETHERNET) {
        return true;
    }
    return false;
}

/* Match one configuration; fills *ecm and *rndis (kind != NONE when found). */
static void match_config(const uint8_t *cfg, uint16_t len, usbnet_match_t *ecm, usbnet_match_t *rndis, bool *has_ncm)
{
    usb_desc_iter_t it;
    const uint8_t *d;
    if (!usb_desc_iter_init(&it, cfg, len)) {
        USBNET_LOG("configuration descriptor malformed (len %u), skipped\n", len);
        return;
    }
    uint8_t cfg_value = ((const usb_config_desc_t *)cfg)->bConfigurationValue;
    const usb_iad_desc_t *iad = NULL;
    while (usb_desc_next(&it, &d)) {
        if (d[1] == USB_DT_INTERFACE_ASSOCIATION) {
            iad = (const usb_iad_desc_t *)d;
            continue;
        }
        if (d[1] != USB_DT_INTERFACE) {
            continue;
        }
        const usb_interface_desc_t *ifd = (const usb_interface_desc_t *)d;
        if (ifd->bAlternateSetting != 0) {
            continue;
        }
        if (ifd->bInterfaceClass == USB_CLASS_COMM && ifd->bInterfaceSubClass == USB_CDC_SUBCLASS_NCM) {
            *has_ncm = true;
        }
        if (ecm->kind == USBNET_NONE && ifd->bInterfaceClass == USB_CLASS_COMM
            && ifd->bInterfaceSubClass == USB_CDC_SUBCLASS_ETHERNET) {
            usbnet_match_t m;
            memset(&m, 0, sizeof(m));
            const uint8_t *un = usb_desc_interface_cs(cfg, len, ifd, USB_CDC_UNION_TYPE, sizeof(usb_cdc_union_desc_t));
            const uint8_t *eth = usb_desc_interface_cs(cfg, len, ifd, USB_CDC_ETHERNET_TYPE, sizeof(usb_cdc_ether_desc_t));
            if (eth == NULL) {
                USBNET_LOG("cfg %u iface %u: ECM without an Ethernet Networking descriptor, skipped\n", cfg_value,
                           ifd->bInterfaceNumber);
                continue;
            }
            uint8_t data_iface = un ? ((const usb_cdc_union_desc_t *)un)->bSlaveInterface0 : (uint8_t)(ifd->bInterfaceNumber + 1);
            if (!find_data_alt(cfg, len, data_iface, &m)) {
                USBNET_LOG("cfg %u iface %u: ECM data interface %u has no bulk pair, skipped\n", cfg_value,
                           ifd->bInterfaceNumber, data_iface);
                continue;
            }
            m.kind = USBNET_ECM;
            m.cfg_value = cfg_value;
            m.comm_iface = ifd->bInterfaceNumber;
            m.imac = ((const usb_cdc_ether_desc_t *)eth)->iMACAddress;
            m.max_segment = usb_le16(eth + 8);
            if (m.max_segment < 64 || m.max_segment > USBNET_MAX_FRAME) {
                m.max_segment = USBNET_MAX_FRAME; /* we never go above 1514 anyway */
            }
            comm_interrupt_ep(cfg, len, ifd, &m);
            *ecm = m;
        }
        if (rndis->kind == USBNET_NONE && is_rndis_comm(ifd, iad)) {
            usbnet_match_t m;
            memset(&m, 0, sizeof(m));
            const uint8_t *un = usb_desc_interface_cs(cfg, len, ifd, USB_CDC_UNION_TYPE, sizeof(usb_cdc_union_desc_t));
            uint8_t data_iface = un ? ((const usb_cdc_union_desc_t *)un)->bSlaveInterface0 : (uint8_t)(ifd->bInterfaceNumber + 1);
            if (!find_data_alt(cfg, len, data_iface, &m)) {
                USBNET_LOG("cfg %u iface %u: RNDIS data interface %u has no bulk pair, skipped\n", cfg_value,
                           ifd->bInterfaceNumber, data_iface);
                continue;
            }
            m.kind = USBNET_RNDIS;
            m.cfg_value = cfg_value;
            m.comm_iface = ifd->bInterfaceNumber;
            m.max_segment = USBNET_MAX_FRAME;
            comm_interrupt_ep(cfg, len, ifd, &m);
            *rndis = m;
        }
    }
    if (!usb_desc_iter_done(&it)) {
        USBNET_LOG("cfg %u: malformed descriptor at offset %u, rest ignored\n", cfg_value, it.pos);
    }
}

/* A vendor-specific interface (alt 0) with bulk IN + OUT (and, need_int, an interrupt IN of 8 bytes or more), in
 * any configuration. */
static bool match_vendor(const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg, bool need_int, usbnet_match_t *m)
{
    for (uint8_t c = 0; c < ncfg; c++) {
        usb_desc_iter_t it;
        const uint8_t *d;
        if (!usb_desc_iter_init(&it, cfg[c], cfg_len[c])) {
            continue;
        }
        while (usb_desc_next(&it, &d)) {
            if (d[1] != USB_DT_INTERFACE) {
                continue;
            }
            const usb_interface_desc_t *ifd = (const usb_interface_desc_t *)d;
            if (ifd->bAlternateSetting != 0 || ifd->bInterfaceClass != USB_CLASS_VENDOR) {
                continue;
            }
            usbnet_match_t t;
            memset(&t, 0, sizeof(t));
            if (!bulk_pair(cfg[c], cfg_len[c], ifd, &t)) {
                continue;
            }
            comm_interrupt_ep(cfg[c], cfg_len[c], ifd, &t);
            if (need_int && (t.ep_int == 0 || t.mps_int < 8)) {
                continue;
            }
            t.cfg_value = ((const usb_config_desc_t *)cfg[c])->bConfigurationValue;
            t.comm_iface = ifd->bInterfaceNumber;
            t.data_iface = ifd->bInterfaceNumber;
            *m = t;
            return true;
        }
    }
    return false;
}

const char *usbnet_kind_name(usbnet_kind_t kind)
{
    switch (kind) {
    case USBNET_ECM:
        return "CDC-ECM";
    case USBNET_RNDIS:
        return "RNDIS";
    case USBNET_AX88179:
        return "ASIX AX88179";
    case USBNET_AX88772:
        return "ASIX AX88772";
    default:
        return "none";
    }
}

bool usbnet_match(const uint8_t *device_desc, const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg,
                  usbnet_policy_t policy, usbnet_match_t *m)
{
    usbnet_match_t ecm, rndis;
    bool has_ncm = false;
    memset(&ecm, 0, sizeof(ecm));
    memset(&rndis, 0, sizeof(rndis));
    memset(m, 0, sizeof(*m));
    if (device_desc == NULL || device_desc[0] < sizeof(usb_device_desc_t) || device_desc[1] != USB_DT_DEVICE) {
        return false;
    }
    for (uint8_t i = 0; i < ncfg; i++) {
        match_config(cfg[i], cfg_len[i], &ecm, &rndis, &has_ncm);
    }
    const usb_device_desc_t *dd = (const usb_device_desc_t *)device_desc;
    uint16_t vid = usb_le16(device_desc + 8), pid = usb_le16(device_desc + 10);
    (void)dd;
    if (has_ncm) {
        USBNET_LOG("%04x:%04x offers NCM (not supported before 3.12)\n", vid, pid);
    }
    usbnet_match_t *pick = NULL;
    switch (policy) {
    case USBNET_PREFER_ECM:
        pick = ecm.kind ? &ecm : (rndis.kind ? &rndis : NULL);
        break;
    case USBNET_PREFER_RNDIS:
        pick = rndis.kind ? &rndis : (ecm.kind ? &ecm : NULL);
        break;
    case USBNET_ONLY_ECM:
        pick = ecm.kind ? &ecm : NULL;
        break;
    case USBNET_ONLY_RNDIS:
        pick = rndis.kind ? &rndis : NULL;
        break;
    }
    usbnet_match_t vendor;
    if (pick == NULL && (policy == USBNET_PREFER_ECM || policy == USBNET_PREFER_RNDIS)) {
        const usbnet_chip_t *chip = usbnet_chip_lookup(vid, pid);
        bool asix = chip != NULL && (chip->chip == CHIP_AX88179 || chip->chip == CHIP_AX88772 || chip->chip == CHIP_AX88772B);
        bool shape = match_vendor(cfg, cfg_len, ncfg, asix || (chip == NULL && vid == 0x0b95), &vendor);
        if (asix) {
            if (!shape) {
                m->refused = "ASIX adapter with unexpected descriptors: not supported";
                USBNET_ERR("%04x:%04x %s: no vendor interface with bulk IN/OUT + interrupt IN, not bound\n", vid, pid,
                           chip->name);
                return false;
            }
            vendor.kind = chip->chip == CHIP_AX88179 ? USBNET_AX88179 : USBNET_AX88772;
            vendor.chip = chip->chip;
            vendor.name = chip->name;
            vendor.max_segment = USBNET_MAX_FRAME;
            pick = &vendor;
        } else if (chip != NULL && chip->chip == CHIP_RTL815X && shape) {
            m->refused = "Realtek adapter without CDC-ECM: not supported yet";
            USBNET_ERR("%04x:%04x %s: vendor mode only (no CDC-ECM configuration), not supported yet\n", vid, pid,
                       chip->name);
            return false;
        } else if (chip == NULL && vid == 0x0b95 && shape) {
            m->refused = "unknown ASIX adapter model: not supported";
            USBNET_ERR("%04x:%04x: an ASIX device not in the table, not bound\n", vid, pid);
            return false;
        }
    }
    if (pick == NULL) {
        return false;
    }
    *m = *pick;
    m->has_ncm = has_ncm;
    m->vid = vid;
    m->pid = pid;
    USBNET_LOG("%04x:%04x: %s, cfg %u, comm iface %u, data iface %u alt %u, bulk in %02x/%u out %02x/%u, int %02x/%u\n",
               vid, pid, m->name ? m->name : usbnet_kind_name(m->kind), m->cfg_value, m->comm_iface, m->data_iface,
               m->data_alt, m->ep_in, m->mps_in, m->ep_out, m->mps_out, m->ep_int, m->mps_int);
    return true;
}
