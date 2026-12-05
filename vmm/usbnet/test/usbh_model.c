/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbh_model.c — see usbh_model.h. Host test only (-DUSBNET_HOST_TEST): plain libc.
 */
#include "usbh_model.h"
#include "../asix.h"
#include "../cdc_ecm.h"
#include "../rndis.h"
#include "../usb_desc.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- descriptor builder ---------------------------------------------------------------------------- */

typedef struct db {
    uint8_t buf[1024];
    uint16_t len;
    uint16_t cfg_start;
    uint8_t ifaces;
    uint8_t last_iface;
    bool have_iface;
} db_t;

static void db_put(db_t *d, const uint8_t *b, size_t n)
{
    assert(d->len + n <= sizeof(d->buf));
    memcpy(d->buf + d->len, b, n);
    d->len += (uint16_t)n;
}

static void db_cfg_begin(db_t *d, uint8_t value, uint8_t iconfig)
{
    uint8_t c[9] = { 9, USB_DT_CONFIG, 0, 0, 0, value, iconfig, 0xC0, 0x32 };
    memset(d, 0, sizeof(*d));
    d->cfg_start = 0;
    db_put(d, c, 9);
}

static void db_iad(db_t *d, uint8_t first, uint8_t count, uint8_t cls, uint8_t sub, uint8_t proto)
{
    uint8_t b[8] = { 8, USB_DT_INTERFACE_ASSOCIATION, first, count, cls, sub, proto, 0 };
    db_put(d, b, 8);
}

static void db_iface(db_t *d, uint8_t num, uint8_t alt, uint8_t cls, uint8_t sub, uint8_t proto, uint8_t neps, uint8_t istr)
{
    uint8_t b[9] = { 9, USB_DT_INTERFACE, num, alt, neps, cls, sub, proto, istr };
    db_put(d, b, 9);
    if (!d->have_iface || num != d->last_iface) {
        d->ifaces++;
    }
    d->have_iface = true;
    d->last_iface = num;
}

static void db_ep(db_t *d, uint8_t addr, uint8_t attr, uint16_t mps, uint8_t interval)
{
    uint8_t b[7] = { 7, USB_DT_ENDPOINT, addr, attr, (uint8_t)mps, (uint8_t)(mps >> 8), interval };
    db_put(d, b, 7);
}

static void db_cs(db_t *d, const uint8_t *b)
{
    db_put(d, b, b[0]);
}

static void db_cfg_end(db_t *d)
{
    d->buf[2] = (uint8_t)d->len;
    d->buf[3] = (uint8_t)(d->len >> 8);
    d->buf[4] = d->ifaces;
}

static const uint8_t cs_header[] = { 5, 0x24, 0x00, 0x10, 0x01 };
static const uint8_t cs_callmgmt[] = { 5, 0x24, 0x01, 0x00, 0x01 };
static const uint8_t cs_acm[] = { 4, 0x24, 0x02, 0x00 };
static const uint8_t cs_union01[] = { 5, 0x24, 0x06, 0x00, 0x01 };
/* iMACAddress 3, statistics 0, wMaxSegmentSize 1514, MC filters 0, power filters 0 */
static const uint8_t cs_ether[] = { 13, 0x24, 0x0F, 0x03, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0 };
static const uint8_t cs_ncm[] = { 6, 0x24, 0x1A, 0x00, 0x01, 0x00 };

/* --- the model ------------------------------------------------------------------------------------- */

#define MAX_CFG 2
#define MAX_PENDING 64
#define MAX_FRAMES 64
#define MAX_RESP 16

struct completion {
    usbh_cb_t cb;
    void *cookie;
    int status;
    uint32_t actual;
};

struct in_urb {
    usbh_buf_t buf;
    uint32_t len;
    usbh_cb_t cb;
    void *cookie;
    bool used;
};

struct frame {
    uint8_t data[2048];
    uint32_t len;
};

static struct {
    model_profile_t profile;
    model_opts_t o;
    const usbh_class_driver_t *drv;
    bool attached, claimed;
    usbh_dev_t dev;

    uint8_t dd[18];
    db_t cfg[MAX_CFG];
    uint8_t ncfg;
    uint8_t ecm_cfg, rndis_cfg; /* bConfigurationValue, 0 if none */
    uint8_t mac[6];
    bool high_speed;

    uint8_t config;   /* active configuration value */
    uint8_t alt[8];   /* per interface */
    bool link;

    /* completions */
    struct completion pend[MAX_PENDING];
    int npend;

    /* RNDIS */
    int rndis_state;
    uint32_t filter;
    uint32_t ecm_filter;
    uint32_t host_max_transfer;
    struct { uint8_t data[1024]; uint32_t len; } resp[MAX_RESP];
    int nresp;
    int empty_polls_left;
    bool keepalive_sent;
    uint8_t out_buf[2048];
    uint32_t out_ptr;
    int controls;
    int bulk_in_submits;

    /* data */
    struct in_urb in_urbs[16];
    struct frame rxq[MAX_FRAMES]; /* frames from the network waiting for an IN urb */
    int nrxq;
    struct frame txq[MAX_FRAMES]; /* frames the device sent to the network */
    int ntxq;
    struct { usbh_cb_t cb; void *cookie; usbh_buf_t buf; uint32_t len; bool used; } int_urb;
    uint8_t ecm_out[2048];
    uint32_t ecm_out_len;

    /* ASIX vendor chips */
    uint8_t vendor_cfg;
    struct {
        uint8_t reg[256];   /* AX88179 MAC registers */
        uint16_t phy[32];
        bool phy_powered;
        bool sw_mii;        /* AX88772: MII access by software */
        uint16_t rx_ctl, medium; /* AX88772 */
        uint8_t node_id[6];
        uint16_t eeprom[16];
        int bulk_before_link;
        int tx_bad;
        uint8_t stream[16384]; /* AX88772: the RX byte stream not yet in a transfer */
        uint32_t stream_len;
        uint8_t raw[AX179_RX_BUF_SIZE + 64];
        uint32_t raw_len;
        bool raw_pending;
    } ax;
} M;

static void queue_completion(usbh_cb_t cb, void *cookie, int status, uint32_t actual)
{
    assert(M.npend < MAX_PENDING);
    M.pend[M.npend++] = (struct completion) { cb, cookie, status, actual };
}

static void set_dd(uint16_t vid, uint16_t pid, uint8_t cls, uint8_t ncfg)
{
    uint8_t d[18] = { 18, USB_DT_DEVICE, 0x00, 0x02, cls, 0, 0, 64, (uint8_t)vid, (uint8_t)(vid >> 8), (uint8_t)pid,
                      (uint8_t)(pid >> 8), 0, 0, 1, 2, 10, ncfg };
    memcpy(M.dd, d, 18);
    M.ncfg = ncfg;
}

static void build_profile(void)
{
    uint16_t bulk = M.high_speed ? 512 : 64;
    switch (M.profile) {
    case PROFILE_QEMU_USBNET:
    case PROFILE_BROKEN_DESC: {
        set_dd(0x0525, 0xa4a2, USB_CLASS_COMM, 2);
        db_t *r = &M.cfg[0];
        db_cfg_begin(r, 2, 9);
        db_iface(r, 0, 0, 0x02, 0x02, 0xFF, 1, 6);
        db_cs(r, cs_header);
        db_cs(r, cs_callmgmt);
        db_cs(r, cs_acm);
        db_cs(r, cs_union01);
        db_ep(r, 0x81, USB_EP_XFER_INT, 16, 32);
        db_iface(r, 1, 0, 0x0A, 0, 0, 2, 4);
        db_ep(r, 0x82, USB_EP_XFER_BULK, 64, 0);
        db_ep(r, 0x02, USB_EP_XFER_BULK, 64, 0);
        db_cfg_end(r);
        db_t *e = &M.cfg[1];
        db_cfg_begin(e, 1, 7);
        db_iface(e, 0, 0, 0x02, 0x06, 0x00, 1, 5);
        db_cs(e, cs_header);
        db_cs(e, cs_union01);
        db_cs(e, cs_ether);
        db_ep(e, 0x81, USB_EP_XFER_INT, 16, 32);
        db_iface(e, 1, 0, 0x0A, 0, 0, 0, 0);
        db_iface(e, 1, 1, 0x0A, 0, 0, 2, 4);
        db_ep(e, 0x82, USB_EP_XFER_BULK, 64, 0);
        db_ep(e, 0x02, USB_EP_XFER_BULK, 64, 0);
        db_cfg_end(e);
        if (M.profile == PROFILE_BROKEN_DESC) {
            /* the last endpoint descriptor claims 7 bytes but the configuration ends 3 bytes early */
            e->len -= 3;
            e->buf[2] = (uint8_t)e->len;
            e->buf[3] = (uint8_t)(e->len >> 8);
        }
        M.rndis_cfg = 2;
        M.ecm_cfg = M.profile == PROFILE_BROKEN_DESC ? 0 : 1;
        break;
    }
    case PROFILE_ANDROID_RNDIS: {
        set_dd(0x18d1, 0x4ee4, 0x00, 1);
        db_t *c = &M.cfg[0];
        db_cfg_begin(c, 1, 0);
        db_iad(c, 0, 2, 0xEF, 0x04, 0x01);
        db_iface(c, 0, 0, 0xE0, 0x01, 0x03, 1, 0);
        db_cs(c, cs_header);
        db_cs(c, cs_callmgmt);
        db_cs(c, cs_acm);
        db_cs(c, cs_union01);
        db_ep(c, 0x81, USB_EP_XFER_INT, 8, 9);
        db_iface(c, 1, 0, 0x0A, 0, 0, 2, 0);
        db_ep(c, 0x82, USB_EP_XFER_BULK, bulk, 0);
        db_ep(c, 0x01, USB_EP_XFER_BULK, bulk, 0);
        db_iface(c, 2, 0, 0xFF, 0x42, 0x01, 2, 0);
        db_ep(c, 0x83, USB_EP_XFER_BULK, bulk, 0);
        db_ep(c, 0x03, USB_EP_XFER_BULK, bulk, 0);
        db_cfg_end(c);
        M.rndis_cfg = 1;
        break;
    }
    case PROFILE_RTL8153_ECM: {
        set_dd(0x2357, 0x0601, 0x00, 2);
        db_t *v = &M.cfg[0];
        db_cfg_begin(v, 1, 0);
        db_iface(v, 0, 0, 0xFF, 0xFF, 0x00, 3, 0);
        db_ep(v, 0x81, USB_EP_XFER_BULK, bulk, 0);
        db_ep(v, 0x02, USB_EP_XFER_BULK, bulk, 0);
        db_ep(v, 0x83, USB_EP_XFER_INT, 2, 8);
        db_cfg_end(v);
        db_t *e = &M.cfg[1];
        db_cfg_begin(e, 2, 0);
        db_iface(e, 0, 0, 0x02, 0x06, 0x00, 1, 0);
        db_cs(e, cs_header);
        db_cs(e, cs_union01);
        db_cs(e, cs_ether);
        db_ep(e, 0x83, USB_EP_XFER_INT, 16, 8);
        db_iface(e, 1, 0, 0x0A, 0, 0, 0, 0);
        db_iface(e, 1, 1, 0x0A, 0, 0, 2, 0);
        db_ep(e, 0x81, USB_EP_XFER_BULK, bulk, 0);
        db_ep(e, 0x02, USB_EP_XFER_BULK, bulk, 0);
        db_cfg_end(e);
        M.ecm_cfg = 2;
        break;
    }
    case PROFILE_MTP_ONLY: {
        set_dd(0x18d1, 0x4ee1, 0x00, 1);
        db_t *c = &M.cfg[0];
        db_cfg_begin(c, 1, 0);
        db_iface(c, 0, 0, 0x06, 0x01, 0x01, 3, 0);
        db_ep(c, 0x81, USB_EP_XFER_BULK, bulk, 0);
        db_ep(c, 0x01, USB_EP_XFER_BULK, bulk, 0);
        db_ep(c, 0x82, USB_EP_XFER_INT, 28, 6);
        db_cfg_end(c);
        break;
    }
    case PROFILE_AX88179:
    case PROFILE_AX88772:
    case PROFILE_AX88772B:
    case PROFILE_APPLE_AX88772:
    case PROFILE_ASIX_UNKNOWN:
    case PROFILE_AX88179A_CDC: {
        static const uint16_t pids[][2] = {
            [PROFILE_AX88179] = { 0x0b95, 0x1790 },       [PROFILE_AX88772] = { 0x0b95, 0x7720 },
            [PROFILE_AX88772B] = { 0x0b95, 0x772b },      [PROFILE_APPLE_AX88772] = { 0x05ac, 0x1402 },
            [PROFILE_ASIX_UNKNOWN] = { 0x0b95, 0x7e99 },  [PROFILE_AX88179A_CDC] = { 0x0b95, 0x1790 },
        };
        set_dd(pids[M.profile][0], pids[M.profile][1], 0xFF, M.profile == PROFILE_AX88179A_CDC ? 2 : 1);
        db_t *v = &M.cfg[0];
        db_cfg_begin(v, 1, 0);
        db_iface(v, 0, 0, 0xFF, 0xFF, 0x00, 3, 0);
        db_ep(v, 0x81, USB_EP_XFER_INT, 8, 11);
        db_ep(v, 0x82, USB_EP_XFER_BULK, bulk, 0);
        db_ep(v, 0x03, USB_EP_XFER_BULK, bulk, 0);
        db_cfg_end(v);
        M.vendor_cfg = 1;
        if (M.profile == PROFILE_AX88179A_CDC) {
            db_t *e = &M.cfg[1];
            db_cfg_begin(e, 2, 0);
            db_iface(e, 0, 0, 0x02, 0x06, 0x00, 1, 0);
            db_cs(e, cs_header);
            db_cs(e, cs_union01);
            db_cs(e, cs_ether);
            db_ep(e, 0x83, USB_EP_XFER_INT, 16, 8);
            db_iface(e, 1, 0, 0x0A, 0, 0, 0, 0);
            db_iface(e, 1, 1, 0x0A, 0, 0, 2, 0);
            db_ep(e, 0x81, USB_EP_XFER_BULK, bulk, 0);
            db_ep(e, 0x02, USB_EP_XFER_BULK, bulk, 0);
            db_cfg_end(e);
            M.ecm_cfg = 2;
        }
        break;
    }
    case PROFILE_RTL_VENDOR_ONLY: {
        set_dd(0x17ef, 0x7205, 0x00, 1);
        db_t *v = &M.cfg[0];
        db_cfg_begin(v, 1, 0);
        db_iface(v, 0, 0, 0xFF, 0xFF, 0x00, 3, 0);
        db_ep(v, 0x81, USB_EP_XFER_BULK, bulk, 0);
        db_ep(v, 0x02, USB_EP_XFER_BULK, bulk, 0);
        db_ep(v, 0x83, USB_EP_XFER_INT, 2, 8);
        db_cfg_end(v);
        break;
    }
    case PROFILE_NCM_ONLY: {
        set_dd(0x18d1, 0x4eeb, 0x00, 1);
        db_t *c = &M.cfg[0];
        db_cfg_begin(c, 1, 0);
        db_iad(c, 0, 2, 0x02, 0x0D, 0x00);
        db_iface(c, 0, 0, 0x02, 0x0D, 0x00, 1, 0);
        db_cs(c, cs_header);
        db_cs(c, cs_union01);
        db_cs(c, cs_ether);
        db_cs(c, cs_ncm);
        db_ep(c, 0x81, USB_EP_XFER_INT, 16, 9);
        db_iface(c, 1, 0, 0x0A, 0, 0x01, 0, 0);
        db_iface(c, 1, 1, 0x0A, 0, 0x01, 2, 0);
        db_ep(c, 0x82, USB_EP_XFER_BULK, bulk, 0);
        db_ep(c, 0x01, USB_EP_XFER_BULK, bulk, 0);
        db_cfg_end(c);
        break;
    }
    }
}

void model_reset(model_profile_t profile, const model_opts_t *opts)
{
    const usbh_class_driver_t *drv = M.drv;
    memset(&M, 0, sizeof(M));
    M.drv = drv;
    M.profile = profile;
    if (opts) {
        M.o = *opts;
    }
    M.high_speed = profile != PROFILE_QEMU_USBNET && profile != PROFILE_BROKEN_DESC && profile != PROFILE_APPLE_AX88772;
    static const uint8_t mac[6] = { 0x40, 0x54, 0x00, 0x12, 0x34, 0x56 };
    memcpy(M.mac, mac, 6);
    M.dev = 1;
    M.link = true;
    build_profile();
    if (M.vendor_cfg) {
        M.link = M.o.ax_link_at_attach;
        /* the MAC where each chip keeps it */
        const uint8_t *src = M.o.ax_zero_mac ? (const uint8_t[6]) { 0 } : M.mac;
        if (profile == PROFILE_AX88772B) {
            for (int i = 0; i < 3; i++) {
                M.ax.eeprom[4 + i] = (uint16_t)(src[2 * i] | src[2 * i + 1] << 8);
            }
        } else {
            memcpy(M.ax.node_id, src, 6);
        }
        memcpy(M.ax.reg + AX179_NODE_ID, M.ax.node_id, 6);
        M.ax.phy[MII_BMCR] = MII_BMCR_ANENABLE;
        M.ax.phy[MII_BMSR] = 0x7949;
        M.ax.phy[MII_PHYSID1] = 0x003b;
        M.ax.phy[MII_PHYSID2] = profile == PROFILE_AX88179 || profile == PROFILE_AX88179A_CDC ? 0x1881 : 0x1841;
        M.ax.phy_powered = false; /* until the driver releases the PHY from reset */
    }
}

/* --- endpoint lookup in the active configuration -------------------------------------------------- */

static const db_t *active_cfg(void)
{
    for (int i = 0; i < M.ncfg; i++) {
        if (M.cfg[i].buf[5] == M.config) {
            return &M.cfg[i];
        }
    }
    return NULL;
}

static const usb_endpoint_desc_t *find_ep(uint8_t ep)
{
    const db_t *c = active_cfg();
    if (c == NULL) {
        return NULL;
    }
    for (uint8_t iface = 0; iface < 8; iface++) {
        const usb_interface_desc_t *ifd = usb_desc_find_interface(c->buf, c->len, iface, M.alt[iface]);
        if (ifd == NULL) {
            continue;
        }
        const usb_endpoint_desc_t *eps[8];
        int n = usb_desc_interface_endpoints(c->buf, c->len, ifd, eps, 8);
        for (int i = 0; i < n; i++) {
            if (eps[i]->bEndpointAddress == ep) {
                return eps[i];
            }
        }
    }
    return NULL;
}

uint16_t usbh_ep_max_packet(usbh_dev_t dev, uint8_t ep)
{
    const usb_endpoint_desc_t *e = dev == M.dev ? find_ep(ep) : NULL;
    return e ? usb_le16((const uint8_t *)&e->wMaxPacketSize) : 0;
}

static bool is_rndis(void)
{
    return M.config != 0 && M.config == M.rndis_cfg;
}

static bool is_ecm(void)
{
    return M.config != 0 && M.config == M.ecm_cfg;
}

/* --- RNDIS device side ----------------------------------------------------------------------------- */

static void rndis_queue_resp(const uint8_t *data, uint32_t len)
{
    assert(M.nresp < MAX_RESP);
    memcpy(M.resp[M.nresp].data, data, len);
    M.resp[M.nresp].len = len;
    M.nresp++;
    M.empty_polls_left = M.o.rndis_resp_delay;
    if (M.o.rndis_notify && M.int_urb.used) {
        uint8_t n[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
        memcpy(M.int_urb.buf.vaddr, n, 8);
        M.int_urb.used = false;
        queue_completion(M.int_urb.cb, M.int_urb.cookie, USBH_OK, 8);
    }
}

static void rndis_parse_cmd(const uint8_t *m, uint32_t len)
{
    uint8_t r[128];
    if (len < 8) {
        return;
    }
    uint32_t type = usb_le32(m), mlen = usb_le32(m + 4);
    if (mlen > len) {
        return;
    }
    switch (type) {
    case RNDIS_INITIALIZE_MSG:
        M.rndis_state = 1;
        M.host_max_transfer = usb_le32(m + 20);
        memset(r, 0, 52);
        usb_put_le32(r, RNDIS_INITIALIZE_CMPLT);
        usb_put_le32(r + 4, 52);
        usb_put_le32(r + 8, usb_le32(m + 8));
        usb_put_le32(r + 12, 0);
        usb_put_le32(r + 16, 1);
        usb_put_le32(r + 20, 0);
        usb_put_le32(r + 24, 1);
        usb_put_le32(r + 28, 0);
        usb_put_le32(r + 32, M.o.rndis_coalesce > 1 ? (uint32_t)M.o.rndis_coalesce : 1);
        usb_put_le32(r + 36, 1580);
        usb_put_le32(r + 40, M.o.rndis_pad_to ? (uint32_t)M.o.rndis_pad_to : 0);
        rndis_queue_resp(r, 52);
        return;
    case RNDIS_HALT_MSG:
        M.rndis_state = 0;
        return;
    case RNDIS_QUERY_MSG: {
        uint32_t oid = usb_le32(m + 12);
        uint8_t info[128];
        uint32_t ilen = 0;
        if (M.o.send_keepalive && !M.keepalive_sent) {
            uint8_t k[12];
            M.keepalive_sent = true;
            usb_put_le32(k, RNDIS_KEEPALIVE_MSG);
            usb_put_le32(k + 4, 12);
            usb_put_le32(k + 8, 0x7777);
            rndis_queue_resp(k, 12);
        }
        switch (oid) {
        case OID_802_3_PERMANENT_ADDRESS:
        case OID_802_3_CURRENT_ADDRESS:
            memcpy(info, M.mac, 6);
            ilen = 6;
            break;
        case OID_GEN_MAXIMUM_FRAME_SIZE:
            usb_put_le32(info, 1500);
            ilen = 4;
            break;
        case OID_GEN_LINK_SPEED:
            usb_put_le32(info, 1000000);
            ilen = 4;
            break;
        case OID_GEN_MEDIA_CONNECT_STATUS:
            usb_put_le32(info, 0);
            ilen = 4;
            break;
        case OID_GEN_CURRENT_PACKET_FILTER:
            usb_put_le32(info, M.filter);
            ilen = 4;
            break;
        default:
            ilen = 0; /* QEMU: SUCCESS with an empty information buffer */
            break;
        }
        memset(r, 0, 24);
        usb_put_le32(r, RNDIS_QUERY_CMPLT);
        usb_put_le32(r + 4, 24 + ilen);
        usb_put_le32(r + 8, usb_le32(m + 8));
        usb_put_le32(r + 12, 0);
        usb_put_le32(r + 16, ilen);
        usb_put_le32(r + 20, ilen ? 16 : 0);
        memcpy(r + 24, info, ilen);
        rndis_queue_resp(r, 24 + ilen);
        return;
    }
    case RNDIS_SET_MSG: {
        uint32_t oid = usb_le32(m + 12), ilen = usb_le32(m + 16), ioff = usb_le32(m + 20);
        uint32_t status = 0;
        if (oid == OID_GEN_CURRENT_PACKET_FILTER && ilen >= 4 && 8 + ioff + 4 <= mlen) {
            uint32_t f = usb_le32(m + 8 + ioff);
            if (M.o.refuse_promisc && (f & RNDIS_PACKET_TYPE_PROMISCUOUS)) {
                status = RNDIS_STATUS_NOT_SUPPORTED;
            } else {
                M.filter = f;
                M.rndis_state = M.filter ? 2 : 1;
            }
        } else if (oid != OID_802_3_MULTICAST_LIST) {
            status = RNDIS_STATUS_NOT_SUPPORTED;
        }
        usb_put_le32(r, RNDIS_SET_CMPLT);
        usb_put_le32(r + 4, 16);
        usb_put_le32(r + 8, usb_le32(m + 8));
        usb_put_le32(r + 12, status);
        rndis_queue_resp(r, 16);
        return;
    }
    case RNDIS_KEEPALIVE_MSG:
        usb_put_le32(r, RNDIS_KEEPALIVE_CMPLT);
        usb_put_le32(r + 4, 16);
        usb_put_le32(r + 8, usb_le32(m + 8));
        usb_put_le32(r + 12, 0);
        rndis_queue_resp(r, 16);
        return;
    case RNDIS_KEEPALIVE_CMPLT:
        return; /* the host answered our keepalive */
    case RNDIS_RESET_MSG:
        M.nresp = 0;
        M.out_ptr = 0;
        usb_put_le32(r, RNDIS_RESET_CMPLT);
        usb_put_le32(r + 4, 16);
        usb_put_le32(r + 8, 0);
        usb_put_le32(r + 12, 1);
        rndis_queue_resp(r, 16);
        return;
    default:
        return;
    }
}

static void push_tx(const uint8_t *f, uint32_t len);
static struct in_urb *oldest_in_urb(void);
static bool hold_rx;
static bool hold_rx_flag(void)
{
    return hold_rx;
}

/* --- ASIX device side --------------------------------------------------------------------------- */

static bool ax_family(void)
{
    return M.vendor_cfg != 0;
}

static bool is_asix(void)
{
    return ax_family() && M.config != 0 && M.config == M.vendor_cfg && M.profile != PROFILE_ASIX_UNKNOWN;
}

static bool ax_is179(void)
{
    return M.profile == PROFILE_AX88179 || M.profile == PROFILE_AX88179A_CDC;
}

static bool ax_link(void)
{
    return M.link && M.ax.phy_powered && !M.o.ax_phy_dead;
}

/* the port is live: link, and the MAC's receiver on (RX_CTL start + medium receive enable) */
static bool ax_live(void)
{
    if (!ax_link()) {
        return false;
    }
    if (ax_is179()) {
        uint16_t rx = (uint16_t)(M.ax.reg[AX179_RX_CTL] | M.ax.reg[AX179_RX_CTL + 1] << 8);
        uint16_t md = (uint16_t)(M.ax.reg[AX179_MEDIUM_STATUS_MODE] | M.ax.reg[AX179_MEDIUM_STATUS_MODE + 1] << 8);
        return (rx & AX179_RX_CTL_START) && (md & AX179_MEDIUM_RECEIVE_EN);
    }
    return (M.ax.rx_ctl & AX772_RX_CTL_SO) && (M.ax.medium & AX772_MEDIUM_RE);
}

static uint16_t ax_phy_read(uint8_t reg)
{
    if (M.o.ax_phy_dead || !M.ax.phy_powered) {
        return 0xFFFF;
    }
    uint16_t v = M.ax.phy[reg & 31];
    bool link = ax_link();
    if (reg == MII_BMSR && link) {
        v |= MII_BMSR_LSTATUS;
    }
    if (reg == MII_LPA) {
        v = !link ? 0 : M.o.ax_speed100 ? (MII_ADV_10HALF | MII_ADV_CSMA) : 0x45E1;
    }
    if (reg == AX179_PHYSR && ax_is179()) {
        v = !link ? 0 : (uint16_t)((M.o.ax_speed100 ? AX179_PHYSR_100 : AX179_PHYSR_GIGA) | AX179_PHYSR_FULL | AX179_PHYSR_LINK);
    }
    return v;
}

static void ax_phy_write(uint8_t reg, uint16_t v)
{
    if (reg == MII_BMCR && (v & MII_BMCR_RESET)) {
        M.ax.phy[MII_BMCR] = MII_BMCR_ANENABLE;
        return;
    }
    if (reg < 8) {
        M.ax.phy[reg] = v;
    }
}

static void try_deliver(void);

/* vendor requests; returns the completion status, *actual the data length */
static int ax_control(const usb_setup_t *st, uint8_t *d, uint32_t *actual)
{
    bool in = (st->bmRequestType & 0x80) != 0;
    uint16_t v = st->wValue, idx = st->wIndex, len = st->wLength;
    *actual = in ? len : 0;
    if (ax_is179()) {
        switch (st->bRequest) {
        case AX179_ACCESS_MAC:
            if (idx != len || v + len > 256 || len == 0) {
                return USBH_STALL;
            }
            if (in) {
                if (v == AX179_PHYSICAL_LINK_STATUS) {
                    d[0] = M.high_speed ? AX179_USB_HS : 0;
                } else {
                    memcpy(d, M.ax.reg + v, len);
                }
                if (v == AX179_NODE_ID && M.o.ax_short_mac) {
                    *actual = 5;
                }
            } else {
                memcpy(M.ax.reg + v, d, len);
                if (v == AX179_PHYPWR_RSTCTL) {
                    M.ax.phy_powered = (d[0] & AX179_PHYPWR_RSTCTL_IPRL) != 0;
                }
                try_deliver();
            }
            return USBH_OK;
        case AX179_ACCESS_PHY:
            if (v != AX179_PHY_ADDR || len != 2) {
                return USBH_STALL;
            }
            if (in) {
                usb_put_le16(d, ax_phy_read((uint8_t)idx));
            } else {
                ax_phy_write((uint8_t)idx, usb_le16(d));
            }
            return USBH_OK;
        default:
            return USBH_STALL;
        }
    }
    switch (st->bRequest) {
    case AX772_CMD_SET_SW_MII:
        M.ax.sw_mii = true;
        return USBH_OK;
    case AX772_CMD_SET_HW_MII:
        M.ax.sw_mii = false;
        return USBH_OK;
    case AX772_CMD_READ_MII:
    case AX772_CMD_WRITE_MII:
        if (!M.ax.sw_mii || v != AX772_EMBEDDED_PHY || len != 2) {
            return USBH_STALL;
        }
        if (in) {
            usb_put_le16(d, ax_phy_read((uint8_t)idx));
        } else {
            ax_phy_write((uint8_t)idx, usb_le16(d));
        }
        return USBH_OK;
    case AX772_CMD_READ_EEPROM:
        if (len != 2 || v >= 16) {
            return USBH_STALL;
        }
        usb_put_le16(d, M.ax.eeprom[v]);
        return USBH_OK;
    case AX772_CMD_WRITE_RX_CTL:
        M.ax.rx_ctl = v;
        try_deliver();
        return USBH_OK;
    case AX772_CMD_WRITE_MEDIUM:
        M.ax.medium = v;
        try_deliver();
        return USBH_OK;
    case AX772_CMD_READ_STATMNGSTS:
        if (len != 1) {
            return USBH_STALL;
        }
        d[0] = M.profile == PROFILE_AX88772B ? 0x20 : 0x00;
        return USBH_OK;
    case AX772_CMD_WRITE_GPIOS:
    case AX772_CMD_SW_PHY_SELECT:
        return USBH_OK;
    case AX772_CMD_READ_NODE_ID:
        if (len != 6) {
            return USBH_STALL;
        }
        memcpy(d, M.ax.node_id, 6);
        if (M.o.ax_short_mac) {
            *actual = 5;
        }
        return USBH_OK;
    case AX772_CMD_WRITE_NODE_ID:
        if (len != 6) {
            return USBH_STALL;
        }
        memcpy(M.ax.node_id, d, 6);
        return USBH_OK;
    case AX772_CMD_READ_PHY_ID:
        if (len != 2) {
            return USBH_STALL;
        }
        d[0] = 0xE0;
        d[1] = M.o.ax_external_phy ? 0x01 : AX772_EMBEDDED_PHY;
        return USBH_OK;
    case AX772_CMD_SW_RESET:
        M.ax.phy_powered = (v & AX772_SWRESET_IPRL) && !(v & AX772_SWRESET_IPPD);
        return USBH_OK;
    default:
        return USBH_STALL;
    }
}

static void ax_out(const uint8_t *d, uint32_t len, uint16_t mps)
{
    if (ax_is179()) {
        if (len < AX179_TX_HDR_LEN) {
            M.ax.tx_bad++;
            return;
        }
        uint32_t flen = usb_le32(d), flags = usb_le32(d + 4);
        bool pad = (AX179_TX_HDR_LEN + flen) % mps == 0;
        uint32_t want = AX179_TX_HDR_LEN + flen + (pad ? 1 : 0);
        if (flen > 1514 || len != want || (flags & AX179_TX_PAD_FLAG) != (pad ? AX179_TX_PAD_FLAG : 0)) {
            M.ax.tx_bad++;
            return;
        }
        push_tx(d + AX179_TX_HDR_LEN, flen);
        return;
    }
    if (len < 4) {
        M.ax.tx_bad++;
        return;
    }
    uint32_t h = usb_le32(d), flen = h & 0xFFFF;
    bool pad = (4 + flen) % mps == 0;
    uint32_t want = 4 + flen + (pad ? 4 : 0);
    if ((h >> 16) != (~flen & 0xFFFF) || flen > 1514 || len != want || (pad && usb_le32(d + 4 + flen) != 0xFFFF0000u)) {
        M.ax.tx_bad++;
        return;
    }
    push_tx(d + 4, flen);
}

/* AX88179: frames [2 pad][frame] 8-aligned, the header array, the trailer */
static uint32_t ax179_build(uint8_t *dst, uint32_t cap)
{
    int max = M.o.ax_coalesce > 1 ? M.o.ax_coalesce : 1;
    uint32_t hdrs[64], pos = 0;
    int n = 0;
    while (n < M.nrxq && n < max) {
        uint32_t flen = M.rxq[n].len;
        uint32_t step = (flen + 2 + 7) & ~7u;
        if (pos + step + 4 * (uint32_t)(n + 1) + 4 > cap) {
            break;
        }
        dst[pos] = dst[pos + 1] = 0;
        memcpy(dst + pos + 2, M.rxq[n].data, flen);
        memset(dst + pos + 2 + flen, 0, step - flen - 2);
        hdrs[n] = (flen + 2) << 16;
        pos += step;
        n++;
    }
    if (n == 0) {
        return 0;
    }
    uint32_t hdr_off = pos;
    for (int i = 0; i < n; i++) {
        usb_put_le32(dst + pos, hdrs[i]);
        pos += 4;
    }
    usb_put_le32(dst + pos, (uint32_t)n | hdr_off << 16);
    pos += 4;
    M.nrxq -= n;
    memmove(&M.rxq[0], &M.rxq[n], (size_t)M.nrxq * sizeof(M.rxq[0]));
    return pos;
}

static void ax_try_deliver(void)
{
    for (;;) {
        if (hold_rx_flag()) {
            return;
        }
        struct in_urb *u = oldest_in_urb();
        if (u == NULL) {
            return;
        }
        uint8_t *dst = u->buf.vaddr;
        if (M.ax.raw_pending) {
            M.ax.raw_pending = false;
            u->used = false;
            if (M.ax.raw_len > u->len) {
                queue_completion(u->cb, u->cookie, USBH_ERROR, 0); /* babble */
                continue;
            }
            memcpy(dst, M.ax.raw, M.ax.raw_len);
            queue_completion(u->cb, u->cookie, USBH_OK, M.ax.raw_len);
            continue;
        }
        if (!ax_live()) {
            return;
        }
        if (ax_is179()) {
            if (M.nrxq == 0) {
                return;
            }
            uint32_t n = ax179_build(dst, u->len);
            if (n == 0) {
                return;
            }
            u->used = false;
            queue_completion(u->cb, u->cookie, USBH_OK, n);
            continue;
        }
        /* AX88772: the frames into the byte stream, then the stream cut at 2048 / the buffer */
        while (M.nrxq > 0 && M.ax.stream_len + 4 + M.rxq[0].len + 1 <= sizeof(M.ax.stream)) {
            uint32_t flen = M.rxq[0].len;
            uint8_t *p = M.ax.stream + M.ax.stream_len;
            usb_put_le32(p, flen | ((~flen & 0xFFFF) << 16));
            memcpy(p + 4, M.rxq[0].data, flen);
            M.ax.stream_len += 4 + flen;
            if (flen & 1) {
                M.ax.stream[M.ax.stream_len++] = 0;
            }
            M.nrxq--;
            memmove(&M.rxq[0], &M.rxq[1], (size_t)M.nrxq * sizeof(M.rxq[0]));
        }
        if (M.ax.stream_len == 0) {
            return;
        }
        uint32_t take = M.ax.stream_len;
        uint32_t cap = u->len < AX772_RX_XFER ? u->len : AX772_RX_XFER;
        if (take > cap) {
            take = cap;
        }
        memcpy(dst, M.ax.stream, take);
        M.ax.stream_len -= take;
        memmove(M.ax.stream, M.ax.stream + take, M.ax.stream_len);
        u->used = false;
        queue_completion(u->cb, u->cookie, USBH_OK, take);
    }
}

void model_ax_inject_raw(const uint8_t *data, uint32_t len)
{
    assert(len <= sizeof(M.ax.raw));
    memcpy(M.ax.raw, data, len);
    M.ax.raw_len = len;
    M.ax.raw_pending = true;
    try_deliver();
}

int model_ax_bulk_before_link(void)
{
    return M.ax.bulk_before_link;
}

uint16_t model_ax_rx_ctl(void)
{
    return ax_is179() ? (uint16_t)(M.ax.reg[AX179_RX_CTL] | M.ax.reg[AX179_RX_CTL + 1] << 8) : M.ax.rx_ctl;
}

uint16_t model_ax_medium(void)
{
    return ax_is179() ? (uint16_t)(M.ax.reg[AX179_MEDIUM_STATUS_MODE] | M.ax.reg[AX179_MEDIUM_STATUS_MODE + 1] << 8)
                      : M.ax.medium;
}

const uint8_t *model_ax_node_id(void)
{
    return ax_is179() ? M.ax.reg + AX179_NODE_ID : M.ax.node_id;
}

int model_ax_tx_bad(void)
{
    return M.ax.tx_bad;
}

/* --- data: device -> host ------------------------------------------------------------------------- */

static void try_deliver(void);

static void push_tx(const uint8_t *f, uint32_t len)
{
    assert(M.ntxq < MAX_FRAMES);
    memcpy(M.txq[M.ntxq].data, f, len);
    M.txq[M.ntxq].len = len;
    M.ntxq++;
}

static struct in_urb *oldest_in_urb(void)
{
    for (int i = 0; i < 16; i++) {
        if (M.in_urbs[i].used) {
            return &M.in_urbs[i];
        }
    }
    return NULL;
}

static bool can_deliver(void)
{
    if (is_rndis()) {
        return M.rndis_state == 2;
    }
    if (is_ecm()) {
        return M.alt[1] == 1; /* the bulk endpoints exist only in alt 1 */
    }
    return false;
}

void model_hold_rx(bool hold)
{
    hold_rx = hold;
    if (!hold) {
        try_deliver();
    }
}

bool model_match_only(usbnet_policy_t policy, usbnet_match_t *m)
{
    const uint8_t *cfgs[MAX_CFG];
    uint16_t lens[MAX_CFG];
    for (int i = 0; i < M.ncfg; i++) {
        cfgs[i] = M.cfg[i].buf;
        lens[i] = M.cfg[i].len;
    }
    return usbnet_match(M.dd, cfgs, lens, M.ncfg, policy, m);
}

static void try_deliver(void)
{
    if (is_asix()) {
        ax_try_deliver();
        return;
    }
    while (!hold_rx && M.nrxq > 0 && can_deliver()) {
        struct in_urb *u = oldest_in_urb();
        if (u == NULL) {
            return;
        }
        uint8_t *dst = u->buf.vaddr;
        uint32_t pos = 0;
        if (is_ecm()) {
            if (M.rxq[0].len > u->len) {
                queue_completion(u->cb, u->cookie, USBH_ERROR, 0); /* babble */
                u->used = false;
                memmove(&M.rxq[0], &M.rxq[1], (size_t)(M.nrxq - 1) * sizeof(M.rxq[0]));
                M.nrxq--;
                continue;
            }
            memcpy(dst, M.rxq[0].data, M.rxq[0].len);
            pos = M.rxq[0].len;
            memmove(&M.rxq[0], &M.rxq[1], (size_t)(M.nrxq - 1) * sizeof(M.rxq[0]));
            M.nrxq--;
        } else {
            int max = M.o.rndis_coalesce > 1 ? M.o.rndis_coalesce : 1;
            int n = 0;
            while (M.nrxq > 0 && n < max) {
                uint32_t mlen = RNDIS_PACKET_MSG_HDR_LEN + M.rxq[0].len;
                if (M.o.rndis_pad_to > 1) {
                    mlen = (mlen + M.o.rndis_pad_to - 1) / M.o.rndis_pad_to * M.o.rndis_pad_to;
                }
                uint32_t limit = u->len < M.host_max_transfer ? u->len : M.host_max_transfer;
                if (pos + mlen > limit) {
                    break;
                }
                memset(dst + pos, 0, mlen);
                rndis_build_packet_hdr(dst + pos, M.rxq[0].len);
                usb_put_le32(dst + pos + 4, mlen);
                memcpy(dst + pos + RNDIS_PACKET_MSG_HDR_LEN, M.rxq[0].data, M.rxq[0].len);
                pos += mlen;
                memmove(&M.rxq[0], &M.rxq[1], (size_t)(M.nrxq - 1) * sizeof(M.rxq[0]));
                M.nrxq--;
                n++;
            }
            if (n == 0) {
                queue_completion(u->cb, u->cookie, USBH_ERROR, 0);
                u->used = false;
                M.nrxq--;
                memmove(&M.rxq[0], &M.rxq[1], (size_t)M.nrxq * sizeof(M.rxq[0]));
                continue;
            }
        }
        u->used = false;
        queue_completion(u->cb, u->cookie, USBH_OK, pos);
    }
}

void model_inject_frame(const uint8_t *frame, uint32_t len)
{
    assert(len <= 2048);
    if (M.nrxq >= MAX_FRAMES) {
        return; /* dropped, as a device with a full buffer */
    }
    memcpy(M.rxq[M.nrxq].data, frame, len);
    M.rxq[M.nrxq].len = len;
    M.nrxq++;
    try_deliver();
}

/* --- usbh implementation --------------------------------------------------------------------------- */

static uint8_t dma_pool[512 * 1024];
static size_t dma_used;

usbh_buf_t usbh_dma_alloc(size_t size)
{
    assert(size > 0 && size <= USBH_DMA_MAX_ALLOC); /* as the xHCI host's heap */
    size = (size + 63) & ~(size_t)63;
    if (dma_used + size > sizeof(dma_pool)) {
        return (usbh_buf_t) { NULL, 0 };
    }
    usbh_buf_t b = { dma_pool + dma_used, 0x10000000 + dma_used };
    dma_used += size;
    return b;
}

void usbh_dma_free(usbh_buf_t buf, size_t size)
{
    (void)buf;
    (void)size;
}

int usbh_register_class(const usbh_class_driver_t *drv)
{
    M.drv = drv;
    return 0;
}

static void string_descriptor(uint8_t index, uint8_t *out, uint32_t *len)
{
    const char *str = NULL;
    char macstr[13];
    switch (index) {
    case 1:
        str = "QEMU";
        break;
    case 2:
        str = "RNDIS/QEMU USB Network Device";
        break;
    case 3:
        snprintf(macstr, sizeof(macstr), "%02x%02x%02x%02x%02x%02x", M.mac[0], M.mac[1], M.mac[2], M.mac[3], M.mac[4],
                 M.mac[5]);
        str = macstr;
        break;
    default:
        str = "";
        break;
    }
    size_t n = strlen(str);
    out[0] = (uint8_t)(2 + 2 * n);
    out[1] = USB_DT_STRING;
    for (size_t i = 0; i < n; i++) {
        out[2 + 2 * i] = (uint8_t)str[i];
        out[3 + 2 * i] = 0;
    }
    *len = out[0];
}

int usbh_control(usbh_dev_t dev, const usb_setup_t *setup, usbh_buf_t data, usbh_cb_t cb, void *cookie)
{
    if (dev != M.dev || !M.attached) {
        return USBH_INVALID;
    }
    M.controls++;
    uint8_t type = setup->bmRequestType & 0x60, recip = setup->bmRequestType & 0x1F;
    bool in = (setup->bmRequestType & 0x80) != 0;
    uint8_t *d = data.vaddr;
    if (type == USB_TYPE_STANDARD && recip == USB_RECIP_DEVICE && setup->bRequest == USB_REQ_GET_DESCRIPTOR && in) {
        uint8_t dtype = (uint8_t)(setup->wValue >> 8), idx = (uint8_t)setup->wValue;
        if (dtype == USB_DT_STRING) {
            if (M.o.stall_mac_string && idx == 3) {
                queue_completion(cb, cookie, USBH_STALL, 0);
                return 0;
            }
            uint8_t tmp[256];
            uint32_t len;
            string_descriptor(idx, tmp, &len);
            if (len > setup->wLength) {
                len = setup->wLength;
            }
            memcpy(d, tmp, len);
            queue_completion(cb, cookie, USBH_OK, len);
            return 0;
        }
        queue_completion(cb, cookie, USBH_STALL, 0);
        return 0;
    }
    if (type == USB_TYPE_VENDOR && recip == USB_RECIP_DEVICE && is_asix()) {
        uint32_t actual;
        int st = ax_control(setup, d, &actual);
        queue_completion(cb, cookie, st, st == USBH_OK ? actual : 0);
        return 0;
    }
    if (type == USB_TYPE_CLASS && recip == USB_RECIP_INTERFACE) {
        switch (setup->bRequest) {
        case USB_CDC_SEND_ENCAPSULATED_COMMAND:
            if (!is_rndis() || in || setup->wIndex != 0) {
                queue_completion(cb, cookie, USBH_STALL, 0);
                return 0;
            }
            rndis_parse_cmd(d, setup->wLength);
            queue_completion(cb, cookie, USBH_OK, setup->wLength);
            return 0;
        case USB_CDC_GET_ENCAPSULATED_RESPONSE:
            if (!is_rndis() || !in || setup->wIndex != 0) {
                queue_completion(cb, cookie, USBH_STALL, 0);
                return 0;
            }
            if (M.nresp == 0 || M.o.rndis_never_answers || M.empty_polls_left > 0) {
                if (M.empty_polls_left > 0) {
                    M.empty_polls_left--;
                }
                d[0] = 0;
                queue_completion(cb, cookie, USBH_OK, 1);
                return 0;
            }
            {
                uint32_t len = M.resp[0].len;
                if (len > setup->wLength) {
                    len = setup->wLength;
                }
                memcpy(d, M.resp[0].data, len);
                M.nresp--;
                memmove(&M.resp[0], &M.resp[1], (size_t)M.nresp * sizeof(M.resp[0]));
                queue_completion(cb, cookie, USBH_OK, len);
            }
            return 0;
        case USB_CDC_SET_ETHERNET_PACKET_FILTER:
            if (!is_ecm() || M.o.stall_filter
                || (M.o.refuse_promisc && (setup->wValue & USB_CDC_PACKET_TYPE_PROMISCUOUS))) {
                queue_completion(cb, cookie, USBH_STALL, 0);
                return 0;
            }
            M.ecm_filter = setup->wValue;
            queue_completion(cb, cookie, USBH_OK, 0);
            return 0;
        default:
            queue_completion(cb, cookie, USBH_STALL, 0);
            return 0;
        }
    }
    queue_completion(cb, cookie, USBH_STALL, 0);
    return 0;
}

int usbh_set_configuration(usbh_dev_t dev, uint8_t value, usbh_cb_t cb, void *cookie)
{
    if (dev != M.dev || !M.attached) {
        return USBH_INVALID;
    }
    M.controls++;
    bool ok = value == 0;
    for (int i = 0; i < M.ncfg; i++) {
        ok |= M.cfg[i].buf[5] == value;
    }
    if (!ok) {
        return USBH_INVALID;
    }
    M.config = value;
    memset(M.alt, 0, sizeof(M.alt));
    queue_completion(cb, cookie, USBH_OK, 0);
    return 0;
}

int usbh_set_interface(usbh_dev_t dev, uint8_t iface, uint8_t alt, usbh_cb_t cb, void *cookie)
{
    if (dev != M.dev || !M.attached || iface >= 8) {
        return USBH_INVALID;
    }
    M.controls++;
    const db_t *c = active_cfg();
    if (c == NULL || usb_desc_find_interface(c->buf, c->len, iface, alt) == NULL) {
        queue_completion(cb, cookie, USBH_STALL, 0);
        return 0;
    }
    M.alt[iface] = alt;
    queue_completion(cb, cookie, USBH_OK, 0);
    try_deliver();
    return 0;
}

static void ecm_out(const uint8_t *d, uint32_t len, uint32_t flags, uint16_t mps)
{
    if (M.ecm_out_len + len > sizeof(M.ecm_out)) {
        M.ecm_out_len = 0; /* overflow: drop, as QEMU's out buffer would */
        return;
    }
    memcpy(M.ecm_out + M.ecm_out_len, d, len);
    M.ecm_out_len += len;
    bool ends = len == 0 || (len % mps) != 0 || (flags & USBH_F_ZLP);
    if (ends) {
        if (M.ecm_out_len > 0) {
            push_tx(M.ecm_out, M.ecm_out_len);
        }
        M.ecm_out_len = 0;
    }
}

static void rndis_out(const uint8_t *d, uint32_t len)
{
    if (len > sizeof(M.out_buf) - M.out_ptr) {
        len = (uint32_t)(sizeof(M.out_buf) - M.out_ptr);
    }
    memcpy(M.out_buf + M.out_ptr, d, len);
    M.out_ptr += len;
    for (;;) {
        if (M.out_ptr < 8) {
            return;
        }
        uint32_t mlen = usb_le32(M.out_buf + 4);
        if (M.out_ptr < mlen) {
            return;
        }
        if (usb_le32(M.out_buf) == RNDIS_PACKET_MSG) {
            uint32_t offs = 8 + usb_le32(M.out_buf + 8), size = usb_le32(M.out_buf + 12);
            if (offs < mlen && size < mlen && offs + size <= mlen) {
                push_tx(M.out_buf + offs, size);
            }
        }
        memmove(M.out_buf, M.out_buf + mlen, M.out_ptr - mlen);
        M.out_ptr -= mlen;
        if (!M.o.rndis_multi_out) {
            return;
        }
    }
}

int usbh_bulk(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, uint32_t flags, usbh_cb_t cb, void *cookie)
{
    if (dev != M.dev || !M.attached) {
        return USBH_INVALID;
    }
    const usb_endpoint_desc_t *e = find_ep(ep);
    if (e == NULL || (e->bmAttributes & USB_EP_XFER_MASK) != USB_EP_XFER_BULK) {
        return USBH_INVALID;
    }
    uint16_t mps = usb_le16((const uint8_t *)&e->wMaxPacketSize);
    if (is_asix() && !ax_live()) {
        M.ax.bulk_before_link++; /* the IOMMU rule: no bulk transfer before this port has a link */
    }
    if (ep & USB_EP_DIR_IN) {
        M.bulk_in_submits++;
        if (M.o.bulk_in_stalls > 0) {
            M.o.bulk_in_stalls--;
            queue_completion(cb, cookie, USBH_STALL, 0);
            return 0;
        }
        int n = 0;
        struct in_urb *slot = NULL;
        for (int i = 0; i < 16; i++) {
            if (M.in_urbs[i].used) {
                n++;
            } else if (slot == NULL) {
                slot = &M.in_urbs[i];
            }
        }
        if (slot == NULL || n >= USBH_BULK_IN_FLIGHT) {
            return USBH_NO_RESOURCES;
        }
        *slot = (struct in_urb) { data, len, cb, cookie, true };
        try_deliver();
        return 0;
    }
    if (is_asix()) {
        ax_out(data.vaddr, len, mps);
    } else if (is_ecm()) {
        ecm_out(data.vaddr, len, flags, mps);
    } else if (is_rndis()) {
        rndis_out(data.vaddr, len);
    }
    queue_completion(cb, cookie, USBH_OK, len);
    return 0;
}

int usbh_interrupt(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, usbh_cb_t cb, void *cookie)
{
    if (dev != M.dev || !M.attached) {
        return USBH_INVALID;
    }
    const usb_endpoint_desc_t *e = find_ep(ep);
    if (e == NULL || (e->bmAttributes & USB_EP_XFER_MASK) != USB_EP_XFER_INT || !(ep & USB_EP_DIR_IN)) {
        return USBH_INVALID;
    }
    if (M.int_urb.used) {
        return USBH_NO_RESOURCES;
    }
    if (len < 8) {
        queue_completion(cb, cookie, USBH_STALL, 0);
        return 0;
    }
    uint8_t *d = data.vaddr;
    if (is_asix()) {
        M.int_urb.cb = cb;
        M.int_urb.cookie = cookie;
        M.int_urb.buf = data;
        M.int_urb.len = len;
        M.int_urb.used = true; /* NAK until the link changes */
        return 0;
    }
    if (is_rndis()) {
        if (M.nresp > 0 && M.o.rndis_notify) {
            uint8_t n[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
            memcpy(d, n, 8);
            queue_completion(cb, cookie, USBH_OK, 8);
            return 0;
        }
        M.int_urb.cb = cb;
        M.int_urb.cookie = cookie;
        M.int_urb.buf = data;
        M.int_urb.len = len;
        M.int_urb.used = true; /* NAK until a response is queued */
        return 0;
    }
    /* ECM: the transfer waits for the next interval tick (model_run completes one per call when the device
     * answers every poll, as QEMU does) or for a link change (ecm_int_nak) */
    M.int_urb.cb = cb;
    M.int_urb.cookie = cookie;
    M.int_urb.buf = data;
    M.int_urb.len = len;
    M.int_urb.used = true;
    return 0;
}

void model_set_link(bool up)
{
    M.link = up;
    if (is_asix()) {
        if (!up) {
            M.ax.stream_len = 0; /* the chip drops what it had */
        }
        if (!M.o.ax_int_silent && M.int_urb.used && M.ax.phy_powered) {
            uint8_t n[8] = { 0xA1, 0x00, (uint8_t)(ax_link() ? 1 : 0), 0x00, 0x00, 0x00, 0x00, 0x00 };
            memcpy(M.int_urb.buf.vaddr, n, 8);
            M.int_urb.used = false;
            queue_completion(M.int_urb.cb, M.int_urb.cookie, USBH_OK, 8);
        }
        return;
    }
    if (is_rndis()) {
        uint8_t r[20];
        memset(r, 0, 20);
        usb_put_le32(r, RNDIS_INDICATE_STATUS_MSG);
        usb_put_le32(r + 4, 20);
        usb_put_le32(r + 8, up ? RNDIS_STATUS_MEDIA_CONNECT : RNDIS_STATUS_MEDIA_DISCONNECT);
        rndis_queue_resp(r, 20);
        return;
    }
    if (is_ecm() && M.int_urb.used) {
        uint8_t n[8] = { 0xA1, 0x00, (uint8_t)up, 0x00, 0x00, 0x00, 0x00, 0x00 };
        memcpy(M.int_urb.buf.vaddr, n, 8);
        M.int_urb.used = false;
        queue_completion(M.int_urb.cb, M.int_urb.cookie, USBH_OK, 8);
    }
}

int usbh_cancel(usbh_dev_t dev, uint8_t ep)
{
    if (dev != M.dev) {
        return USBH_INVALID;
    }
    if (ep & USB_EP_DIR_IN) {
        for (int i = 0; i < 16; i++) {
            if (M.in_urbs[i].used) {
                M.in_urbs[i].used = false;
                queue_completion(M.in_urbs[i].cb, M.in_urbs[i].cookie, USBH_CANCELLED, 0);
            }
        }
        if (M.int_urb.used) {
            M.int_urb.used = false;
            queue_completion(M.int_urb.cb, M.int_urb.cookie, USBH_CANCELLED, 0);
        }
    }
    return 0;
}

int usbh_clear_halt(usbh_dev_t dev, uint8_t ep, usbh_cb_t cb, void *cookie)
{
    if (dev != M.dev || !M.attached) {
        return USBH_INVALID;
    }
    (void)ep;
    M.controls++;
    queue_completion(cb, cookie, M.o.stall_clear_halt ? USBH_STALL : USBH_OK, 0);
    return 0;
}

uint8_t usbh_dev_speed(usbh_dev_t dev)
{
    if (dev != M.dev || !M.attached) {
        return 0;
    }
    return M.high_speed ? USBH_SPEED_HIGH : USBH_SPEED_FULL;
}

int model_bulk_in_submits(void)
{
    return M.bulk_in_submits;
}

void model_stall_bulk_in(int n)
{
    M.o.bulk_in_stalls = n;
}

/* --- model control --------------------------------------------------------------------------------- */

bool model_attach(void)
{
    assert(M.drv != NULL);
    M.attached = true;
    const uint8_t *cfgs[MAX_CFG];
    uint16_t lens[MAX_CFG];
    for (int i = 0; i < M.ncfg; i++) {
        cfgs[i] = M.cfg[i].buf;
        lens[i] = M.cfg[i].len;
    }
    M.claimed = M.drv->probe(M.dev, M.dd, cfgs, lens, M.ncfg);
    return M.claimed;
}

void model_detach(void)
{
    if (!M.attached) {
        return;
    }
    M.attached = false;
    for (int i = 0; i < 16; i++) {
        if (M.in_urbs[i].used) {
            M.in_urbs[i].used = false;
            queue_completion(M.in_urbs[i].cb, M.in_urbs[i].cookie, USBH_DISCONNECTED, 0);
        }
    }
    if (M.int_urb.used) {
        M.int_urb.used = false;
        queue_completion(M.int_urb.cb, M.int_urb.cookie, USBH_DISCONNECTED, 0);
    }
    /* every pending completion of a detached device reports the disconnect */
    for (int i = 0; i < M.npend; i++) {
        M.pend[i].status = USBH_DISCONNECTED;
        M.pend[i].actual = 0;
    }
    model_run();
    if (M.claimed) {
        M.drv->disconnected(M.dev);
        M.claimed = false;
    }
    M.config = 0;
}

static int drain(void)
{
    int n = 0;
    while (M.npend > 0) {
        struct completion c = M.pend[0];
        M.npend--;
        memmove(&M.pend[0], &M.pend[1], (size_t)M.npend * sizeof(M.pend[0]));
        c.cb(c.cookie, c.status, c.actual);
        n++;
        assert(n < 100000);
    }
    return n;
}

int model_run(void)
{
    int n = drain();
    /* one interrupt-endpoint interval: QEMU's ECM device answers every poll with NETWORK_CONNECTION; wIndex
     * is the data interface (1), as QEMU writes it */
    if (M.attached && is_ecm() && !M.o.ecm_int_nak && M.int_urb.used) {
        uint8_t nb[8] = { 0xA1, 0x00, (uint8_t)M.link, 0x00, 0x01, 0x00, 0x00, 0x00 };
        memcpy(M.int_urb.buf.vaddr, nb, 8);
        M.int_urb.used = false;
        queue_completion(M.int_urb.cb, M.int_urb.cookie, USBH_OK, 8);
        n += drain();
    }
    return n;
}

int model_tx_count(void)
{
    return M.ntxq;
}

const uint8_t *model_tx_frame(int i, uint32_t *len)
{
    assert(i < M.ntxq);
    *len = M.txq[i].len;
    return M.txq[i].data;
}

void model_tx_clear(void)
{
    M.ntxq = 0;
}

uint8_t model_config(void)
{
    return M.config;
}

uint8_t model_alt(uint8_t iface)
{
    return M.alt[iface];
}

int model_rndis_state(void)
{
    return M.rndis_state;
}

uint32_t model_rndis_filter(void)
{
    return M.filter;
}

uint32_t model_ecm_filter(void)
{
    return M.ecm_filter;
}

uint32_t model_rndis_host_max_transfer(void)
{
    return M.host_max_transfer;
}

int model_pending_in_urbs(void)
{
    int n = 0;
    for (int i = 0; i < 16; i++) {
        n += M.in_urbs[i].used;
    }
    return n;
}

int model_control_count(void)
{
    return M.controls;
}

const uint8_t *model_mac(void)
{
    return M.mac;
}
