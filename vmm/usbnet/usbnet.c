/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet.c — the USB Ethernet class driver: binding (usbnet_match.c), the control sequences of CDC-ECM and
 * RNDIS, bulk data in and out. Everything is driven by usbh completions; one control transfer is in flight
 * at a time; the data path keeps USBNET_RX_URBS bulk-IN transfers posted and USBNET_TX_SLOTS bulk-OUT
 * buffers.
 *
 * RNDIS control: a transaction is SEND_ENCAPSULATED_COMMAND followed by GET_ENCAPSULATED_RESPONSE polls
 * until the matching *_CMPLT arrives (a device with nothing pending answers with a short or empty
 * buffer — QEMU: one 0x00 byte). We poll RNDIS_FAST_POLLS times back to back, then, when the device has an
 * interrupt endpoint, wait for its RESPONSE_AVAILABLE notification (and keep polling slowly if it has
 * none), giving up after RNDIS_MAX_POLLS. Unsolicited KEEPALIVE_MSG gets a KEEPALIVE_CMPLT;
 * INDICATE_STATUS moves the link.
 *
 * Framing: ECM — one frame per transfer, OUT with USBH_F_ZLP (a frame that is a multiple of
 * wMaxPacketSize ends with a zero-length packet, CDC ECM 1.2 §3.3.1); RNDIS — RNDIS_PACKET_MSG with the
 * 44-byte header, several per IN transfer, and OUT padded by one byte (inside MessageLength) when the
 * message is a multiple of wMaxPacketSize, like Linux rndis_host, since many devices end a message on a
 * short packet.
 */
#include "usbnet.h"
#include "usbnet_status.h"
#include "asix.h"
#include "cdc_ecm.h"
#include "rndis.h"
#include "usb_desc.h"
#include "usbnet_port.h"

#include <stddef.h>
#include <string.h>

enum state {
    ST_IDLE = 0,
    ST_SET_CONFIG,
    ST_ECM_GET_MAC,
    ST_ECM_SET_ALT,
    ST_ECM_SET_FILTER,
    ST_RNDIS_INIT,
    ST_RNDIS_QUERY_MAC,
    ST_RNDIS_QUERY_PERM_MAC,
    ST_RNDIS_QUERY_MAXFRAME,
    ST_RNDIS_SET_FILTER,
    ST_VENDOR_INIT,      /* ASIX: reset, PHY power, MAC, PHY checks: control transfers only */
    ST_VENDOR_WAIT_LINK, /* ASIX: no cable / no link yet: PHY polled every tick, no bulk transfers */
    ST_VENDOR_LINK_UP,   /* ASIX: link seen, programming medium mode and RX control */
    ST_VENDOR_LINK_DOWN, /* ASIX: link lost, stopping the MAC's receiver */
    ST_UP,
    ST_FAILED,
};

static const char *const state_names[] = {
    [ST_IDLE] = "idle",
    [ST_SET_CONFIG] = "set-configuration",
    [ST_ECM_GET_MAC] = "ecm-get-mac",
    [ST_ECM_SET_ALT] = "ecm-set-interface",
    [ST_ECM_SET_FILTER] = "ecm-set-filter",
    [ST_RNDIS_INIT] = "rndis-initialize",
    [ST_RNDIS_QUERY_MAC] = "rndis-query-mac",
    [ST_RNDIS_QUERY_PERM_MAC] = "rndis-query-permanent-mac",
    [ST_RNDIS_QUERY_MAXFRAME] = "rndis-query-max-frame",
    [ST_RNDIS_SET_FILTER] = "rndis-set-filter",
    [ST_VENDOR_INIT] = "asix-init",
    [ST_VENDOR_WAIT_LINK] = "waiting-for-link",
    [ST_VENDOR_LINK_UP] = "asix-link-up",
    [ST_VENDOR_LINK_DOWN] = "asix-link-down",
    [ST_UP] = "up",
    [ST_FAILED] = "failed",
};

enum xact { XACT_NONE = 0, XACT_SENDING, XACT_POLLING, XACT_WAIT_NOTIFY, XACT_KEEPALIVE_REPLY };

#define RNDIS_FAST_POLLS 16
#define RNDIS_MAX_POLLS 2048
#define RNDIS_FILTER (RNDIS_PACKET_TYPE_DIRECTED | RNDIS_PACKET_TYPE_BROADCAST | RNDIS_PACKET_TYPE_ALL_MULTICAST)
#define ECM_FILTER (USB_CDC_PACKET_TYPE_DIRECTED | USB_CDC_PACKET_TYPE_BROADCAST | USB_CDC_PACKET_TYPE_ALL_MULTICAST)
#define RNDIS_FILTER_PROMISC (RNDIS_FILTER | RNDIS_PACKET_TYPE_PROMISCUOUS)
#define ECM_FILTER_PROMISC (ECM_FILTER | USB_CDC_PACKET_TYPE_PROMISCUOUS)

struct rx_urb {
    usbh_buf_t buf;
    usbh_buf_t big; /* AX88179: AX179_RX_BUF_SIZE, taken at the first AX88179 (its aggregated transfers) */
    bool posted;
};

/* Vendor bring-up (ASIX): a short script of control transfers run one at a time, with waits counted in
 * ticks (usbnet_tick, ~100 ms). */
enum vop_kind { VOP_WRITE = 1, VOP_READ, VOP_WAIT };
enum vop_id {
    VID_NONE = 0,
    VID_179_USB_LINK,
    VID_179_NODE_ID,
    VID_772_PHY_ID,
    VID_772_CHIPCODE,
    VID_772_NODE_ID,
    VID_772_EEPROM0, /* +1, +2 */
    VID_772_EEPROM1,
    VID_772_EEPROM2,
    VID_PHY_BMSR,
    VID_PHY_ID1,
    VID_PHY_ID2,
    VID_179_PHYSR,
    VID_772_BMSR_LINK,
    VID_772_LPA,
};
#define VOP_DATA_MAC 0x01 /* write: the data is s.mac (6 bytes) */
struct vop {
    uint8_t kind, req, id, flags;
    uint16_t value, index, len;
    uint8_t data[6];
};
#define VSCRIPT_MAX 40
#define VENDOR_UP_POLL_TICKS 10 /* while up: the PHY is read every second too (the interrupt endpoint is the fast path) */

struct tx_slot {
    usbh_buf_t buf;
    bool busy;
    void *cookie;
};

static struct usbnet {
    const usbnet_ops_t *ops;
    void *ctx;
    usbnet_policy_t policy;
    bool initialised;

    usbh_dev_t dev;
    usbnet_match_t m;
    enum state state;
    uint8_t mac[6];
    bool mac_valid;
    bool media_up;    /* what the device says (RNDIS INDICATE_STATUS, ECM NETWORK_CONNECTION) */
    bool link_reported;
    uint32_t link_changes;
    uint8_t promisc;     /* usbnet_promisc_t */
    uint8_t mac_source;  /* usbnet_mac_source_t */
    bool filter_promisc; /* the filter request in flight asks for PROMISCUOUS */

    bool ctrl_busy;
    usbh_buf_t ctrl_buf;
    usb_setup_t setup;
    usbh_buf_t int_buf;
    bool int_armed;

    /* RNDIS */
    enum xact xact;
    uint32_t req_id;
    uint32_t xact_req_id;
    uint32_t polls;
    uint32_t dev_max_transfer;
    uint32_t keepalive_reply_id;
    bool notify_pending;

    /* vendor chips */
    struct {
        struct vop op[VSCRIPT_MAX];
        uint8_t n, pc;
        bool running;
        void (*done)(void);
        uint16_t wait_ticks;
        uint8_t usb_link;      /* AX88179 PHYSICAL_LINK_STATUS */
        uint16_t physr;        /* AX88179 PHY speed/link status */
        uint16_t bmsr, lpa;    /* AX88772 MII */
        uint16_t phy_id1, phy_id2;
        uint8_t chipcode;      /* AX88772: STATMNGSTS & 0x70 (0x00 AX88772, 0x10 772A, 0x20 772B) */
        uint16_t poll_ticks;
        bool poll_now;         /* the interrupt endpoint saw a link change: read the PHY at once */
        const char *speed;
        asix_ax772_rx_t rx772;
        uint32_t trimmed_logged;
    } v;
    bool big_ok;              /* the AX88179 RX buffers (rx[].big) are taken: kept for the PD's life */
    const char *fail_why;     /* for the status page (a static string) */
    const char *refused;      /* the last device refused by usbnet_match() (no adapter bound) */
    uint16_t refused_vid, refused_pid;

    struct rx_urb rx[USBNET_RX_URBS];
    struct tx_slot tx[USBNET_TX_SLOTS];
    bool bufs_ok;             /* DMA buffers taken from the host's heap (at the first probe: the heap exists only after usbh_init) */
    bool rx_halt_pending;
    bool clear_halt_refused;  /* the device STALLs CLEAR_FEATURE(ENDPOINT_HALT) (QEMU usb-net does): logged once */
    uint32_t rx_stall_streak; /* bulk-IN STALL rounds without a good frame in between */
    bool rx_backoff;          /* stalled too often: RX is re-tried from usbnet_tick(), not back-to-back */

    usbnet_stats_t stats;
} s;

static bool is_vendor(void)
{
    return s.m.kind == USBNET_AX88179 || s.m.kind == USBNET_AX88772;
}

static void fail(const char *why)
{
    USBNET_ERR("%s: %s (state %s)\n", s.m.name ? s.m.name : usbnet_kind_name(s.m.kind), why, state_names[s.state]);
    s.state = ST_FAILED;
    s.fail_why = why;
    s.v.running = false;
    s.stats.ctrl_errors++;
}

/* --- link ----------------------------------------------------------------------------------------- */

static void report_link(void)
{
    bool up = s.state == ST_UP && s.media_up;
    if (up != s.link_reported) {
        s.link_reported = up;
        s.link_changes++;
        s.ops->link(s.ctx, up, s.mac);
    }
}

static void fallback_mac(void)
{
    /* locally administered, derived from the device ids: the network sees a stable address per adapter */
    s.mac[0] = 0x02;
    s.mac[1] = 0x55;
    s.mac[2] = 0x4E;
    s.mac[3] = 0x4F;
    s.mac[4] = (uint8_t)(s.dev * 37u);
    s.mac[5] = (uint8_t)(s.m.cfg_value * 101u + s.m.comm_iface);
    s.mac_valid = true;
    s.mac_source = USBNET_MAC_FALLBACK;
    USBNET_LOG("no MAC from the device, using %02x:%02x:%02x:%02x:%02x:%02x\n", s.mac[0], s.mac[1], s.mac[2], s.mac[3],
               s.mac[4], s.mac[5]);
}

/* --- control helpers ------------------------------------------------------------------------------ */

static int control(uint8_t type, uint8_t req, uint16_t value, uint16_t index, uint16_t len, usbh_cb_t cb)
{
    if (s.ctrl_busy) {
        return -1;
    }
    s.setup.bmRequestType = type;
    s.setup.bRequest = req;
    s.setup.wValue = value;
    s.setup.wIndex = index;
    s.setup.wLength = len;
    usbh_buf_t data = len ? s.ctrl_buf : (usbh_buf_t) { NULL, 0 };
    s.ctrl_busy = true;
    int err = usbh_control(s.dev, &s.setup, data, cb, NULL);
    if (err) {
        s.ctrl_busy = false;
    }
    return err;
}

/* --- data path ------------------------------------------------------------------------------------ */

static void rx_done(void *cookie, int status, uint32_t actual);

static void rx_post(struct rx_urb *u)
{
    if (s.state != ST_UP || u->posted) {
        return;
    }
    usbh_buf_t b = u->buf;
    uint32_t len = USBNET_BUF_SIZE;
    if (s.m.kind == USBNET_AX88179) {
        b = u->big;
        len = AX179_RX_BUF_SIZE;
    } else if (s.m.kind == USBNET_AX88772) {
        len = AX772_RX_XFER;
    }
    int err = usbh_bulk(s.dev, s.m.ep_in, b, len, 0, rx_done, u);
    if (err) {
        USBNET_ERR("bulk IN submit failed (%d)\n", err);
        s.stats.rx_errors++;
        return;
    }
    u->posted = true;
}

static void rx_post_all(void)
{
    for (int i = 0; i < USBNET_RX_URBS; i++) {
        rx_post(&s.rx[i]);
    }
}

static void deliver(void *ctx, const uint8_t *frame, uint32_t len)
{
    (void)ctx;
    if (len < USBNET_MIN_FRAME || len > s.m.max_segment) {
        s.stats.rx_bad++;
        return;
    }
    s.stats.rx_frames++;
    s.stats.rx_bytes += len;
    s.ops->rx(s.ctx, frame, len);
}

/* After a STALL round (and the clear-halt attempt): repost at once, but not for ever — a device that STALLs
 * every bulk IN would otherwise keep the PD spinning (STALL → clear halt → repost → STALL …). After
 * RX_STALL_BACKOFF rounds the retry moves to the timer tick, one probe URB at a time. */
#define RX_STALL_BACKOFF 4

static void rx_resume(void)
{
    if (s.state != ST_UP) {
        return;
    }
    if (s.rx_stall_streak >= RX_STALL_BACKOFF) {
        if (!s.rx_backoff) {
            USBNET_ERR("bulk IN stalls persistently (%u rounds); retrying from the timer tick\n", s.rx_stall_streak);
        }
        s.rx_backoff = true;
        return;
    }
    rx_post_all();
}

static void rx_halt_cleared(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    s.rx_halt_pending = false;
    if (status == USBH_DISCONNECTED || status == USBH_CANCELLED || s.dev == 0) {
        return;
    }
    if (status != USBH_OK && !s.clear_halt_refused) {
        /* QEMU usb-net STALLs CLEAR_FEATURE(ENDPOINT_HALT); the endpoint works anyway. Not fatal: go on. */
        USBNET_ERR("clear halt of bulk IN refused (%d); going on without it\n", status);
        s.clear_halt_refused = true;
    }
    rx_resume();
}

static void rx_done(void *cookie, int status, uint32_t actual)
{
    struct rx_urb *u = cookie;
    u->posted = false;
    if (status == USBH_DISCONNECTED || status == USBH_CANCELLED || s.state != ST_UP) {
        return;
    }
    if (status == USBH_STALL) {
        s.stats.rx_errors++;
        if (!s.rx_halt_pending) {
            /* the first STALL of a round: the others of the 8 URBs just drop out until the round is over */
            s.rx_stall_streak++;
            s.rx_halt_pending = true;
            if (usbh_clear_halt(s.dev, s.m.ep_in, rx_halt_cleared, NULL)) {
                s.rx_halt_pending = false;
                rx_resume();
            }
        }
        return;
    }
    if (status != USBH_OK) {
        s.stats.rx_errors++;
        if (s.m.kind == USBNET_AX88772) {
            asix_ax772_rx_reset(&s.v.rx772); /* a frame running across transfers lost its middle */
        }
        rx_post(u);
        return;
    }
    if (s.rx_stall_streak != 0) {
        s.rx_stall_streak = 0;
        s.rx_backoff = false;
        rx_post_all(); /* a good transfer after a stall round: back to the full set of URBs */
    }
    const uint8_t *data = u->buf.vaddr;
    if (s.m.kind == USBNET_ECM) {
        if (actual > 0) {
            deliver(NULL, data, actual);
        }
    } else if (is_vendor()) {
        asix_rx_stats_t st = { 0, 0, 0, 0 };
        int n;
        if (s.m.kind == USBNET_AX88179) {
            n = asix_ax179_rx(u->big.vaddr, actual > AX179_RX_BUF_SIZE ? AX179_RX_BUF_SIZE : actual, deliver, NULL, &st);
        } else {
            n = asix_ax772_rx(&s.v.rx772, data, actual > USBNET_BUF_SIZE ? USBNET_BUF_SIZE : actual, deliver, NULL, &st);
        }
        s.stats.rx_bad += st.bad + st.dropped;
        if (n < 0) {
            USBNET_LOG("%s: malformed bulk IN transfer of %u bytes after %d frames\n", s.m.name, actual, -1 - n);
        }
        if (st.trimmed && s.v.trimmed_logged < 4) {
            s.v.trimmed_logged++;
            USBNET_LOG("%s: frame of 1515..1518 bytes cut to 1514\n", s.m.name);
        }
    } else {
        int n = rndis_parse_packets(data, actual, deliver, NULL);
        if (n < 0) {
            s.stats.rx_bad++;
            USBNET_LOG("RNDIS: malformed bulk IN transfer of %u bytes after %d packets\n", actual, -1 - n);
        }
    }
    rx_post(u);
}

static void tx_done(void *cookie, int status, uint32_t actual)
{
    (void)actual;
    struct tx_slot *t = cookie;
    void *user = t->cookie;
    t->busy = false;
    t->cookie = NULL;
    if (status != USBH_OK) {
        s.stats.tx_errors++;
    }
    s.ops->tx_done(s.ctx, user, status);
}

int usbnet_tx(const uint8_t *frame, uint32_t len, void *cookie)
{
    if (len < USBNET_MIN_FRAME || len > s.m.max_segment) {
        return -2;
    }
    if (s.state != ST_UP) {
        return -1;
    }
    struct tx_slot *t = NULL;
    for (int i = 0; i < USBNET_TX_SLOTS; i++) {
        if (!s.tx[i].busy) {
            t = &s.tx[i];
            break;
        }
    }
    if (t == NULL) {
        return -1;
    }
    uint8_t *b = t->buf.vaddr;
    uint32_t total;
    uint32_t flags = 0;
    if (s.m.kind == USBNET_ECM) {
        memcpy(b, frame, len);
        total = len;
        flags = USBH_F_ZLP;
    } else if (s.m.kind == USBNET_AX88179) {
        total = asix_ax179_tx(b, frame, len, s.m.mps_out);
    } else if (s.m.kind == USBNET_AX88772) {
        total = asix_ax772_tx(b, frame, len, s.m.mps_out);
    } else {
        rndis_build_packet_hdr(b, len);
        memcpy(b + RNDIS_PACKET_MSG_HDR_LEN, frame, len);
        total = RNDIS_PACKET_MSG_HDR_LEN + len;
        if (s.m.mps_out && total % s.m.mps_out == 0) {
            b[total] = 0;
            total++;
            usb_put_le32(b + 4, total); /* the pad byte is inside MessageLength, DataLength excludes it */
        }
    }
    t->busy = true;
    t->cookie = cookie;
    int err = usbh_bulk(s.dev, s.m.ep_out, t->buf, total, flags, tx_done, t);
    if (err) {
        t->busy = false;
        t->cookie = NULL;
        s.stats.tx_errors++;
        return -1;
    }
    s.stats.tx_frames++;
    s.stats.tx_bytes += len;
    return 0;
}

int usbnet_tx_free_slots(void)
{
    int n = 0;
    for (int i = 0; i < USBNET_TX_SLOTS; i++) {
        n += !s.tx[i].busy;
    }
    return n;
}

/* --- interrupt endpoint --------------------------------------------------------------------------- */

static void int_done(void *cookie, int status, uint32_t actual);
static void rndis_poll(void);
static void vendor_poll_link(void);
static void vendor_tick(void);

static void int_arm(void)
{
    if (s.int_armed || s.m.ep_int == 0 || s.dev == 0 || s.state == ST_FAILED || s.state == ST_IDLE) {
        return;
    }
    uint32_t len = s.m.mps_int < 64 ? s.m.mps_int : 64;
    if (len < 8) {
        len = 8;
    }
    if (usbh_interrupt(s.dev, s.m.ep_int, s.int_buf, len, int_done, NULL) == 0) {
        s.int_armed = true;
    }
}

static void int_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    s.int_armed = false;
    if (status == USBH_DISCONNECTED || status == USBH_CANCELLED || s.dev == 0) {
        return;
    }
    if (status == USBH_OK && actual >= 8) {
        const uint8_t *b = s.int_buf.vaddr;
        if (is_vendor()) {
            /* ASIX: byte 2 bit 0 is the PHY link. Only a hint: the PHY read decides (vendor_tick) */
            bool link = (b[2] & 1) != 0;
            bool up = s.state == ST_UP;
            if (link != up && (s.state == ST_UP || s.state == ST_VENDOR_WAIT_LINK)) {
                s.v.poll_now = true;
                vendor_poll_link();
            }
        } else if (s.m.kind == USBNET_RNDIS) {
            /* RESPONSE_AVAILABLE: 0x00000001 0x00000000 (QEMU puts the 1 in byte 0 as well) */
            s.notify_pending = true;
            if (!s.ctrl_busy && (s.xact == XACT_WAIT_NOTIFY || s.state == ST_UP)) {
                rndis_poll();
            }
        } else {
            cdc_notification_t n;
            if (cdc_parse_notification(b, actual, &n) && n.type == USB_CDC_NOTIFY_NETWORK_CONNECTION) {
                bool up = n.value != 0;
                if (up != s.media_up) {
                    USBNET_LOG("CDC-ECM: network %s\n", up ? "connected" : "disconnected");
                    s.media_up = up;
                    report_link();
                }
            }
        }
    }
    int_arm();
}

/* --- bring-up: common ----------------------------------------------------------------------------- */

static void go_up(void)
{
    s.state = ST_UP;
    s.media_up = true; /* until the device says otherwise */
    USBNET_LOG("%s up: MAC %02x:%02x:%02x:%02x:%02x:%02x, max frame %u\n", s.m.name ? s.m.name : usbnet_kind_name(s.m.kind),
               s.mac[0], s.mac[1], s.mac[2], s.mac[3], s.mac[4], s.mac[5], s.m.max_segment);
    rx_post_all();
    int_arm();
    report_link();
}

/* --- bring-up: CDC-ECM ---------------------------------------------------------------------------- */

static void ecm_set_filter(bool promisc);

static void ecm_filter_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    if (status != USBH_OK && s.filter_promisc) {
        /* not silent: the broker's MAC routing relies on promiscuous delivery (docs/USBNET.md §5.1) */
        USBNET_ERR("CDC-ECM: adapter refused promiscuous (%d); setting the directed filter\n", status);
        s.promisc = USBNET_PROMISC_REFUSED;
        ecm_set_filter(false);
        return;
    }
    if (status != USBH_OK) {
        /* optional on many adapters; QEMU accepts it, some RTL8153 firmware stalls it */
        USBNET_LOG("CDC-ECM: SET_ETHERNET_PACKET_FILTER refused (%d), going on\n", status);
    } else if (s.filter_promisc) {
        s.promisc = USBNET_PROMISC_ON;
    }
    go_up();
}

static void ecm_set_filter(bool promisc)
{
    s.state = ST_ECM_SET_FILTER;
    s.filter_promisc = promisc;
    if (control(USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_INTERFACE, USB_CDC_SET_ETHERNET_PACKET_FILTER,
                promisc ? ECM_FILTER_PROMISC : ECM_FILTER, s.m.comm_iface, 0, ecm_filter_done)) {
        fail("SET_ETHERNET_PACKET_FILTER submit");
    }
}

static void ecm_alt_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    if (status != USBH_OK) {
        fail("SET_INTERFACE of the data interface refused");
        return;
    }
    ecm_set_filter(true);
}

static void ecm_after_mac(void)
{
    if (s.m.data_alt != 0) {
        s.state = ST_ECM_SET_ALT;
        s.ctrl_busy = true;
        if (usbh_set_interface(s.dev, s.m.data_iface, s.m.data_alt, ecm_alt_done, NULL)) {
            s.ctrl_busy = false;
            fail("SET_INTERFACE submit");
        }
        return;
    }
    ecm_set_filter(true);
}

static void ecm_mac_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    if (status != USBH_OK || !usb_desc_mac_from_string(s.ctrl_buf.vaddr, actual > 255 ? 255 : (uint16_t)actual, s.mac)) {
        USBNET_LOG("CDC-ECM: MAC string %u unreadable (status %d, %u bytes)\n", s.m.imac, status, actual);
        fallback_mac();
    } else {
        s.mac_valid = true;
        s.mac_source = USBNET_MAC_DEVICE;
    }
    ecm_after_mac();
}

static void ecm_start(void)
{
    if (s.m.imac == 0) {
        fallback_mac();
        ecm_after_mac();
        return;
    }
    s.state = ST_ECM_GET_MAC;
    /* GET_DESCRIPTOR(STRING, iMACAddress), LANGID 0x0409: every adapter we know lists US English */
    if (control(USB_DIR_IN | USB_TYPE_STANDARD | USB_RECIP_DEVICE, USB_REQ_GET_DESCRIPTOR,
                (uint16_t)((USB_DT_STRING << 8) | s.m.imac), 0x0409, 255, ecm_mac_done)) {
        fail("GET_DESCRIPTOR(string) submit");
    }
}

/* --- bring-up: RNDIS ------------------------------------------------------------------------------ */

static void rndis_send_done(void *cookie, int status, uint32_t actual);
static void rndis_poll_done(void *cookie, int status, uint32_t actual);
static void rndis_handle_response(const rndis_resp_t *r);

static void rndis_send(size_t len)
{
    s.xact = XACT_SENDING;
    s.polls = 0;
    if (control(USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_INTERFACE, USB_CDC_SEND_ENCAPSULATED_COMMAND, 0, s.m.comm_iface,
                (uint16_t)len, rndis_send_done)) {
        fail("SEND_ENCAPSULATED_COMMAND submit");
    }
}

static void rndis_send_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    if (status != USBH_OK) {
        fail("SEND_ENCAPSULATED_COMMAND refused");
        return;
    }
    rndis_poll();
}

static void rndis_poll(void)
{
    if (s.ctrl_busy) {
        return;
    }
    s.notify_pending = false;
    s.xact = s.xact == XACT_NONE ? XACT_NONE : XACT_POLLING;
    s.polls++;
    s.stats.rndis_polls++;
    if (control(USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE, USB_CDC_GET_ENCAPSULATED_RESPONSE, 0, s.m.comm_iface,
                USBNET_CTRL_BUF_SIZE, rndis_poll_done)) {
        fail("GET_ENCAPSULATED_RESPONSE submit");
    }
}

static void rndis_keepalive_reply_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    if (s.xact == XACT_KEEPALIVE_REPLY) {
        /* the transaction we interrupted continues */
        s.xact = XACT_POLLING;
        rndis_poll();
    } else if (s.notify_pending) {
        rndis_poll();
    }
}

static void rndis_poll_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    rndis_resp_t r;
    bool got = status == USBH_OK && actual >= 8 && rndis_parse_response(s.ctrl_buf.vaddr, actual, &r) == 0;
    if (status != USBH_OK && status != USBH_STALL) {
        fail("GET_ENCAPSULATED_RESPONSE failed");
        return;
    }
    if (got) {
        if (r.type == RNDIS_KEEPALIVE_MSG) {
            /* the device asks whether we are alive: answer, then go back to what we were doing */
            s.stats.keepalives++;
            if (s.xact == XACT_POLLING) {
                s.xact = XACT_KEEPALIVE_REPLY;
            }
            size_t len = rndis_build_keepalive_cmplt(s.ctrl_buf.vaddr, r.req_id);
            if (control(USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_INTERFACE, USB_CDC_SEND_ENCAPSULATED_COMMAND, 0,
                        s.m.comm_iface, (uint16_t)len, rndis_keepalive_reply_done)) {
                fail("KEEPALIVE_CMPLT submit");
            }
            return;
        }
        if (r.type == RNDIS_INDICATE_STATUS_MSG) {
            s.stats.rndis_unsolicited++;
            if (r.status == RNDIS_STATUS_MEDIA_CONNECT || r.status == RNDIS_STATUS_MEDIA_DISCONNECT) {
                bool up = r.status == RNDIS_STATUS_MEDIA_CONNECT;
                USBNET_LOG("RNDIS: media %s\n", up ? "connected" : "disconnected");
                s.media_up = up;
                report_link();
            }
            if (s.xact == XACT_POLLING) {
                rndis_poll();
            }
            return;
        }
        if (s.xact == XACT_POLLING) {
            bool has_id = r.type != RNDIS_RESET_CMPLT;
            if (!has_id || r.req_id == s.xact_req_id) {
                s.xact = XACT_NONE;
                rndis_handle_response(&r);
                return;
            }
            USBNET_LOG("RNDIS: stale response type %08x id %u (want %u), ignored\n", r.type, r.req_id, s.xact_req_id);
            rndis_poll();
            return;
        }
        /* a response nobody waits for (after UP): ignore */
        s.stats.rndis_unsolicited++;
        return;
    }
    /* nothing pending yet */
    if (s.xact != XACT_POLLING) {
        return;
    }
    if (s.polls >= RNDIS_MAX_POLLS) {
        fail("no response from the device");
        return;
    }
    if (s.polls >= RNDIS_FAST_POLLS && s.m.ep_int != 0) {
        /* let the device tell us; the interrupt completion polls again */
        s.xact = XACT_WAIT_NOTIFY;
        if (s.notify_pending) {
            rndis_poll();
        } else {
            int_arm();
        }
        return;
    }
    rndis_poll();
}

void usbnet_tick(void)
{
    if (s.dev == 0) {
        return;
    }
    if (s.rx_backoff && s.state == ST_UP && !s.rx_halt_pending) {
        /* one probe URB per tick while the endpoint keeps stalling: the first one not in flight */
        s.rx_stall_streak = RX_STALL_BACKOFF - 1;
        for (int i = 0; i < USBNET_RX_URBS; i++) {
            if (!s.rx[i].posted) {
                rx_post(&s.rx[i]);
                break;
            }
        }
    }
    if (is_vendor()) {
        vendor_tick();
        return;
    }
    if (s.m.kind != USBNET_RNDIS || s.ctrl_busy) {
        return;
    }
    if (s.xact == XACT_WAIT_NOTIFY) {
        s.xact = XACT_POLLING;
        if (s.polls >= RNDIS_MAX_POLLS) {
            fail("no response from the device");
            return;
        }
        rndis_poll();
    } else if (s.state == ST_UP && s.notify_pending) {
        rndis_poll();
    }
}

static void rndis_xact(size_t len)
{
    rndis_send(len);
}

static void rndis_start(void)
{
    s.state = ST_RNDIS_INIT;
    s.xact_req_id = ++s.req_id;
    rndis_xact(rndis_build_initialize(s.ctrl_buf.vaddr, s.xact_req_id, USBNET_BUF_SIZE));
}

static void rndis_query(enum state st, uint32_t oid)
{
    s.state = st;
    s.xact_req_id = ++s.req_id;
    rndis_xact(rndis_build_query(s.ctrl_buf.vaddr, s.xact_req_id, oid));
}

static void rndis_handle_response(const rndis_resp_t *r)
{
    switch (s.state) {
    case ST_RNDIS_INIT:
        if (r->type != RNDIS_INITIALIZE_CMPLT || r->status != RNDIS_STATUS_SUCCESS) {
            fail("INITIALIZE refused");
            return;
        }
        s.dev_max_transfer = r->max_transfer_size;
        USBNET_LOG("RNDIS: initialised, device max transfer %u, %u packets per transfer, align %u\n", r->max_transfer_size,
                   r->max_packets_per_transfer, r->packet_alignment_factor);
        rndis_query(ST_RNDIS_QUERY_MAC, OID_802_3_CURRENT_ADDRESS);
        return;
    case ST_RNDIS_QUERY_MAC:
    case ST_RNDIS_QUERY_PERM_MAC:
        if (r->type == RNDIS_QUERY_CMPLT && r->status == RNDIS_STATUS_SUCCESS && r->info_len >= 6) {
            memcpy(s.mac, r->info, 6);
            s.mac_valid = true;
            s.mac_source = USBNET_MAC_DEVICE;
        } else if (s.state == ST_RNDIS_QUERY_MAC) {
            rndis_query(ST_RNDIS_QUERY_PERM_MAC, OID_802_3_PERMANENT_ADDRESS);
            return;
        } else {
            fallback_mac();
        }
        rndis_query(ST_RNDIS_QUERY_MAXFRAME, OID_GEN_MAXIMUM_FRAME_SIZE);
        return;
    case ST_RNDIS_QUERY_MAXFRAME:
        if (r->type == RNDIS_QUERY_CMPLT && r->status == RNDIS_STATUS_SUCCESS && r->info_len >= 4) {
            uint32_t mtu = usb_le32(r->info);
            if (mtu >= 576 && mtu + 14 < USBNET_MAX_FRAME) {
                s.m.max_segment = (uint16_t)(mtu + 14);
            }
        }
        s.state = ST_RNDIS_SET_FILTER;
        s.filter_promisc = true;
        s.xact_req_id = ++s.req_id;
        rndis_xact(rndis_build_set_u32(s.ctrl_buf.vaddr, s.xact_req_id, OID_GEN_CURRENT_PACKET_FILTER,
                                       RNDIS_FILTER_PROMISC));
        return;
    case ST_RNDIS_SET_FILTER:
        if (r->type != RNDIS_SET_CMPLT || r->status != RNDIS_STATUS_SUCCESS) {
            if (s.filter_promisc) {
                USBNET_ERR("RNDIS: adapter refused promiscuous (status 0x%08x); setting the directed filter\n",
                           r->status);
                s.promisc = USBNET_PROMISC_REFUSED;
                s.filter_promisc = false;
                s.xact_req_id = ++s.req_id;
                rndis_xact(rndis_build_set_u32(s.ctrl_buf.vaddr, s.xact_req_id, OID_GEN_CURRENT_PACKET_FILTER,
                                               RNDIS_FILTER));
                return;
            }
            fail("SET packet filter refused");
            return;
        }
        if (s.filter_promisc) {
            s.promisc = USBNET_PROMISC_ON;
        }
        go_up();
        return;
    default:
        return;
    }
}

/* --- bring-up: ASIX vendor chips (asix.h) -----------------------------------------------------------
 *
 * The rule for every driver without an IOMMU (project rule, 27.11): until THIS port has a link, only register and
 * PHY access — control transfers, which the host does into its own buffer. No bulk transfer is posted, the
 * MAC's receiver stays off (RX_CTL 0, no RECEIVE_EN in the medium mode). An answer that does not fit (short
 * read, a PHY that reads 0000/ffff, an external PHY on an AX88772) ends in "failed" with the reason on the
 * status page, before any bulk transfer.
 * Once the PHY reports a link: medium mode for its speed, (AX88179) RX aggregation, RX_CTL with START /
 * promiscuous, then the bulk-IN transfers and TX. Link lost: RX_CTL 0 again, TX refused, back to waiting. */

static void vs_reset(void (*done)(void))
{
    s.v.n = 0;
    s.v.pc = 0;
    s.v.done = done;
    s.v.wait_ticks = 0;
}

static void vs_op(uint8_t kind, uint8_t req, uint16_t value, uint16_t index, uint16_t len, const uint8_t *data,
                  uint8_t id, uint8_t flags)
{
    if (s.v.n >= VSCRIPT_MAX) {
        return; /* scripts are fixed in size; vs_run fails on an overflow (n == max and not all ops added) */
    }
    struct vop *o = &s.v.op[s.v.n++];
    memset(o, 0, sizeof(*o));
    o->kind = kind;
    o->req = req;
    o->value = value;
    o->index = index;
    o->len = len;
    o->id = id;
    o->flags = flags;
    if (data && len <= sizeof(o->data)) {
        memcpy(o->data, data, len);
    }
}

static void vs_write(uint8_t req, uint16_t value, uint16_t index, uint16_t len, const uint8_t *data)
{
    vs_op(VOP_WRITE, req, value, index, len, data, VID_NONE, 0);
}

static void vs_read(uint8_t req, uint16_t value, uint16_t index, uint16_t len, uint8_t id)
{
    vs_op(VOP_READ, req, value, index, len, NULL, id, 0);
}

static void vs_wait(uint16_t ticks)
{
    vs_op(VOP_WAIT, 0, ticks, 0, 0, NULL, VID_NONE, 0);
}

/* AX88179 register access: wValue = register, wIndex = wLength = size */
static void ax179_wr(uint8_t reg, uint16_t len, const uint8_t *data)
{
    vs_write(AX179_ACCESS_MAC, reg, len, len, data);
}

static void ax179_wr16(uint8_t reg, uint16_t v)
{
    uint8_t d[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    ax179_wr(reg, 2, d);
}

static void ax179_wr8(uint8_t reg, uint8_t v)
{
    ax179_wr(reg, 1, &v);
}

static void ax179_phy_rd(uint8_t reg, uint8_t id)
{
    vs_read(AX179_ACCESS_PHY, AX179_PHY_ADDR, reg, 2, id);
}

static void ax179_phy_wr(uint8_t reg, uint16_t v)
{
    uint8_t d[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    vs_write(AX179_ACCESS_PHY, AX179_PHY_ADDR, reg, 2, d);
}

static void ax772_mii_wr(uint8_t reg, uint16_t v)
{
    uint8_t d[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    vs_write(AX772_CMD_WRITE_MII, AX772_EMBEDDED_PHY, reg, 2, d);
}

static void vs_step(void);

static void vs_ctrl_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED || s.dev == 0 || s.state == ST_FAILED) {
        return;
    }
    struct vop *o = &s.v.op[s.v.pc];
    if (status != USBH_OK) {
        USBNET_ERR("%s: vendor request %02x (value %04x index %04x) refused (%d)\n", s.m.name, o->req, o->value, o->index,
                   status);
        fail("adapter refused a register request");
        return;
    }
    if (o->kind == VOP_READ) {
        const uint8_t *b = s.ctrl_buf.vaddr;
        if (actual != o->len) {
            USBNET_ERR("%s: register read %02x/%04x/%04x gave %u of %u bytes\n", s.m.name, o->req, o->value, o->index,
                       actual, o->len);
            fail("short answer to a register read");
            return;
        }
        uint16_t w = o->len >= 2 ? usb_le16(b) : b[0];
        switch (o->id) {
        case VID_179_USB_LINK:
            s.v.usb_link = b[0];
            break;
        case VID_179_NODE_ID:
        case VID_772_NODE_ID:
            memcpy(s.mac, b, 6);
            break;
        case VID_772_EEPROM0:
        case VID_772_EEPROM1:
        case VID_772_EEPROM2:
            memcpy(s.mac + 2 * (o->id - VID_772_EEPROM0), b, 2);
            break;
        case VID_772_CHIPCODE:
            s.v.chipcode = b[0] & AX772_CHIPCODE_MASK;
            break;
        case VID_772_PHY_ID:
            if ((b[1] & 0x1F) != AX772_EMBEDDED_PHY) {
                USBNET_ERR("%s: PHY id %02x %02x: not the embedded PHY\n", s.m.name, b[0], b[1]);
                fail("external PHY: not supported");
                return;
            }
            break;
        case VID_PHY_BMSR:
        case VID_PHY_ID1:
        case VID_PHY_ID2:
            if (w == 0x0000 || w == 0xFFFF) {
                USBNET_ERR("%s: PHY register %u reads %04x: no PHY answers\n", s.m.name, o->index, w);
                fail("PHY does not answer");
                return;
            }
            if (o->id == VID_PHY_ID1) {
                s.v.phy_id1 = w;
            } else if (o->id == VID_PHY_ID2) {
                s.v.phy_id2 = w;
            }
            break;
        case VID_179_PHYSR:
            s.v.physr = w;
            break;
        case VID_772_BMSR_LINK:
            s.v.bmsr = w;
            break;
        case VID_772_LPA:
            s.v.lpa = w;
            break;
        default:
            break;
        }
    }
    s.v.pc++;
    vs_step();
}

static void vs_step(void)
{
    while (s.v.running && s.state != ST_FAILED) {
        if (s.v.pc >= s.v.n) {
            s.v.running = false;
            if (s.v.done) {
                s.v.done();
            }
            return;
        }
        struct vop *o = &s.v.op[s.v.pc];
        if (o->kind == VOP_WAIT) {
            if (s.v.wait_ticks == 0) {
                s.v.wait_ticks = o->value ? o->value : 1;
                return; /* usbnet_tick counts it down */
            }
            return;
        }
        uint8_t *b = s.ctrl_buf.vaddr;
        if (o->kind == VOP_WRITE && o->len) {
            memcpy(b, (o->flags & VOP_DATA_MAC) ? s.mac : o->data, o->len);
        }
        uint8_t type = (o->kind == VOP_READ ? USB_DIR_IN : USB_DIR_OUT) | USB_TYPE_VENDOR | USB_RECIP_DEVICE;
        if (control(type, o->req, o->value, o->index, o->len, vs_ctrl_done)) {
            fail("register request submit");
        }
        return;
    }
}

static void vs_run(void)
{
    if (s.v.n >= VSCRIPT_MAX) {
        fail("internal: vendor script too long");
        return;
    }
    s.v.pc = 0;
    s.v.running = true;
    vs_step();
}

/* tick: a VOP_WAIT counts down here */
static void vs_tick(void)
{
    if (!s.v.running || s.v.wait_ticks == 0) {
        return;
    }
    if (--s.v.wait_ticks == 0) {
        s.v.pc++;
        vs_step();
    }
}

static void vendor_link_up_done(void);
static void vendor_link_down_done(void);

static void vendor_mac_checked(void)
{
    if (asix_mac_ok(s.mac)) {
        s.mac_valid = true;
        s.mac_source = USBNET_MAC_DEVICE;
    } else {
        USBNET_LOG("%s: MAC %02x:%02x:%02x:%02x:%02x:%02x from the chip is unusable\n", s.m.name, s.mac[0], s.mac[1],
                   s.mac[2], s.mac[3], s.mac[4], s.mac[5]);
        fallback_mac();
    }
}

/* Init done: the PHY is powered and negotiating; wait for the link. */
static void vendor_init_done(void)
{
    USBNET_LOG("%s: initialised, MAC %02x:%02x:%02x:%02x:%02x:%02x, PHY id %04x:%04x; waiting for link\n", s.m.name,
               s.mac[0], s.mac[1], s.mac[2], s.mac[3], s.mac[4], s.mac[5], s.v.phy_id1, s.v.phy_id2);
    s.state = ST_VENDOR_WAIT_LINK;
    int_arm();
    vendor_poll_link();
}

/* AX88179 init, part 2 (after the MAC read): the MAC back into NODE_ID (a fallback one too), PHY checks,
 * receiver off, autonegotiation. */
static void ax179_init2(void)
{
    vendor_mac_checked();
    vs_reset(vendor_init_done);
    vs_op(VOP_WRITE, AX179_ACCESS_MAC, AX179_NODE_ID, 6, 6, NULL, VID_NONE, VOP_DATA_MAC);
    ax179_phy_rd(MII_BMSR, VID_PHY_BMSR);
    ax179_phy_rd(MII_PHYSID1, VID_PHY_ID1);
    ax179_phy_rd(MII_PHYSID2, VID_PHY_ID2);
    ax179_wr8(AX179_PAUSE_WATERLVL_LOW, 0x34);
    ax179_wr8(AX179_PAUSE_WATERLVL_HIGH, 0x52);
    ax179_wr8(AX179_RXCOE_CTL, 0);
    ax179_wr8(AX179_TXCOE_CTL, 0);
    ax179_wr8(AX179_MONITOR_MOD, 0); /* out of a wake-on-LAN monitor mode another OS may have left */
    ax179_wr16(AX179_RX_CTL, 0);
    ax179_wr16(AX179_MEDIUM_STATUS_MODE, 0);
    ax179_phy_wr(MII_BMCR, MII_BMCR_ANENABLE | MII_BMCR_ANRESTART);
    vs_run();
}

static void ax179_start(void)
{
    vs_reset(ax179_init2);
    vs_read(AX179_ACCESS_MAC, AX179_PHYSICAL_LINK_STATUS, 1, 1, VID_179_USB_LINK);
    ax179_wr16(AX179_PHYPWR_RSTCTL, 0);
    ax179_wr16(AX179_PHYPWR_RSTCTL, AX179_PHYPWR_RSTCTL_IPRL);
    vs_wait(5); /* the PHY out of reset: 500 ms */
    ax179_wr8(AX179_CLK_SELECT, AX179_CLK_SELECT_BCS | AX179_CLK_SELECT_ACS);
    vs_wait(2);
    vs_read(AX179_ACCESS_MAC, AX179_NODE_ID, 6, 6, VID_179_NODE_ID);
    vs_run();
}

static void ax772_init2(void)
{
    vendor_mac_checked();
    vs_reset(vendor_init_done);
    vs_op(VOP_WRITE, AX772_CMD_WRITE_NODE_ID, 0, 0, 6, NULL, VID_NONE, VOP_DATA_MAC);
    vs_write(AX772_CMD_SET_SW_MII, 0, 0, 0, NULL);
    vs_read(AX772_CMD_READ_MII, AX772_EMBEDDED_PHY, MII_BMSR, 2, VID_PHY_BMSR);
    vs_read(AX772_CMD_READ_MII, AX772_EMBEDDED_PHY, MII_PHYSID1, 2, VID_PHY_ID1);
    vs_read(AX772_CMD_READ_MII, AX772_EMBEDDED_PHY, MII_PHYSID2, 2, VID_PHY_ID2);
    ax772_mii_wr(MII_BMCR, MII_BMCR_RESET);
    vs_wait(1);
    ax772_mii_wr(MII_ADVERTISE, AX772_ADVERTISE);
    ax772_mii_wr(MII_BMCR, MII_BMCR_ANENABLE | MII_BMCR_ANRESTART);
    vs_write(AX772_CMD_SET_HW_MII, 0, 0, 0, NULL);
    vs_run();
}

/* AX88772 reset by chip generation, the embedded PHY selected; then the MAC (inter-packet gaps: reset values). */
static void ax772_reset(void)
{
    vs_reset(ax772_init2);
    if (s.v.chipcode == AX772_CHIPCODE_772) {
        vs_write(AX772_CMD_WRITE_GPIOS, AX772_GPIO_RSE_GPO2, 0, 0, NULL);
        vs_wait(1);
        vs_write(AX772_CMD_SW_PHY_SELECT, AX772_PHYSEL_EMBEDDED, 0, 0, NULL);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_IPPD, 0, 0, NULL);
        vs_wait(1);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_CLEAR, 0, 0, NULL);
        vs_wait(1);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_IPRL | AX772_SWRESET_PRL, 0, 0, NULL);
        vs_wait(2);
    } else {
        /* AX88772A/B/C */
        vs_write(AX772_CMD_WRITE_GPIOS, AX772_GPIO_RSE, 0, 0, NULL);
        vs_wait(1);
        vs_write(AX772_CMD_SW_PHY_SELECT, AX772_PHYSEL_EMBEDDED | AX772_PHYSEL_SSEN, 0, 0, NULL);
        vs_wait(1);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_IPPD | AX772_SWRESET_IPRL, 0, 0, NULL);
        vs_wait(1);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_IPRL, 0, 0, NULL);
        vs_wait(2);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_CLEAR, 0, 0, NULL);
        vs_write(AX772_CMD_SW_RESET, AX772_SWRESET_IPRL, 0, 0, NULL);
        vs_wait(2);
    }
    vs_write(AX772_CMD_WRITE_RX_CTL, 0, 0, 0, NULL); /* receiver off until the link */
    if (s.m.chip == CHIP_AX88772B) {
        vs_read(AX772_CMD_READ_EEPROM, 4, 0, 2, VID_772_EEPROM0);
        vs_read(AX772_CMD_READ_EEPROM, 5, 0, 2, VID_772_EEPROM1);
        vs_read(AX772_CMD_READ_EEPROM, 6, 0, 2, VID_772_EEPROM2);
    } else {
        vs_read(AX772_CMD_READ_NODE_ID, 0, 0, 6, VID_772_NODE_ID);
    }
    vs_run();
}

static void ax772_start(void)
{
    vs_reset(ax772_reset);
    vs_read(AX772_CMD_READ_PHY_ID, 0, 0, 2, VID_772_PHY_ID);
    vs_read(AX772_CMD_READ_STATMNGSTS, 0, 0, 1, VID_772_CHIPCODE);
    vs_run();
}

static void vendor_start(void)
{
    s.state = ST_VENDOR_INIT;
    s.mac_source = USBNET_MAC_NONE;
    if (s.m.kind == USBNET_AX88179) {
        ax179_start();
    } else {
        ax772_start();
    }
}

static bool vendor_has_link(void)
{
    if (s.m.kind == USBNET_AX88179) {
        return (s.v.physr & AX179_PHYSR_LINK) != 0;
    }
    return (s.v.bmsr & MII_BMSR_LSTATUS) != 0;
}

/* The PHY was read (vendor_poll_link): act on a change. */
static void vendor_poll_done(void)
{
    bool link = vendor_has_link();
    if (s.state == ST_VENDOR_WAIT_LINK && link) {
        s.state = ST_VENDOR_LINK_UP;
        vs_reset(vendor_link_up_done);
        if (s.m.kind == USBNET_AX88179) {
            uint8_t q[5];
            asix_ax179_qctrl(s.v.physr, s.v.usb_link, q);
            s.v.speed = asix_ax179_speed(s.v.physr);
            ax179_wr(AX179_RX_BULKIN_QCTRL, 5, q);
            ax179_wr16(AX179_MEDIUM_STATUS_MODE, asix_ax179_medium(s.v.physr));
            ax179_wr16(AX179_RX_CTL, AX179_RX_CTL_DROPCRCERR | AX179_RX_CTL_IPE | AX179_RX_CTL_START | AX179_RX_CTL_AP
                                         | AX179_RX_CTL_AMALL | AX179_RX_CTL_AB | AX179_RX_CTL_PRO);
        } else {
            s.v.speed = asix_ax772_speed(AX772_ADVERTISE, s.v.lpa);
            vs_write(AX772_CMD_WRITE_MEDIUM, asix_ax772_medium(AX772_ADVERTISE, s.v.lpa), 0, 0, NULL);
            vs_write(AX772_CMD_WRITE_RX_CTL, AX772_RX_CTL_SO | AX772_RX_CTL_AB | AX772_RX_CTL_AMALL | AX772_RX_CTL_PRO,
                     0, 0, NULL);
        }
        vs_run();
    } else if (s.state == ST_UP && !link) {
        USBNET_LOG("%s: link lost\n", s.m.name);
        s.state = ST_VENDOR_LINK_DOWN;
        s.media_up = false;
        report_link();
        vs_reset(vendor_link_down_done);
        if (s.m.kind == USBNET_AX88179) {
            ax179_wr16(AX179_RX_CTL, 0);
        } else {
            vs_write(AX772_CMD_WRITE_RX_CTL, 0, 0, 0, NULL);
        }
        vs_run();
    }
}

static void vendor_link_up_done(void)
{
    USBNET_LOG("%s: link up, %s\n", s.m.name, s.v.speed);
    s.promisc = USBNET_PROMISC_ON;
    asix_ax772_rx_reset(&s.v.rx772);
    s.v.poll_ticks = 0;
    go_up();
}

static void vendor_link_down_done(void)
{
    s.state = ST_VENDOR_WAIT_LINK;
    s.v.speed = NULL;
}

/* Read the PHY's link (and, AX88772, the partner's abilities). Only between scripts. */
static void vendor_poll_link(void)
{
    if (s.v.running || s.ctrl_busy || (s.state != ST_VENDOR_WAIT_LINK && s.state != ST_UP)) {
        return;
    }
    s.v.poll_now = false;
    s.v.poll_ticks = 0;
    vs_reset(vendor_poll_done);
    if (s.m.kind == USBNET_AX88179) {
        ax179_phy_rd(AX179_PHYSR, VID_179_PHYSR);
    } else {
        vs_write(AX772_CMD_SET_SW_MII, 0, 0, 0, NULL);
        vs_read(AX772_CMD_READ_MII, AX772_EMBEDDED_PHY, MII_BMSR, 2, VID_772_BMSR_LINK); /* latched: twice */
        vs_read(AX772_CMD_READ_MII, AX772_EMBEDDED_PHY, MII_BMSR, 2, VID_772_BMSR_LINK);
        vs_read(AX772_CMD_READ_MII, AX772_EMBEDDED_PHY, MII_LPA, 2, VID_772_LPA);
        vs_write(AX772_CMD_SET_HW_MII, 0, 0, 0, NULL);
    }
    vs_run();
}

static void vendor_tick(void)
{
    if (s.v.running) {
        vs_tick();
        return;
    }
    if (s.state == ST_VENDOR_WAIT_LINK) {
        vendor_poll_link(); /* every tick while there is no link */
    } else if (s.state == ST_UP && (s.v.poll_now || ++s.v.poll_ticks >= VENDOR_UP_POLL_TICKS)) {
        vendor_poll_link();
    }
}

/* --- enumeration ---------------------------------------------------------------------------------- */

static void config_done(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    s.ctrl_busy = false;
    if (status == USBH_DISCONNECTED) {
        return;
    }
    if (status != USBH_OK) {
        fail("SET_CONFIGURATION refused");
        return;
    }
    if (s.m.kind == USBNET_ECM) {
        ecm_start();
    } else if (is_vendor()) {
        vendor_start();
    } else {
        rndis_start();
    }
}

static void reset_device_state(void)
{
    s.dev = 0;
    s.state = ST_IDLE;
    s.ctrl_busy = false;
    s.int_armed = false;
    s.xact = XACT_NONE;
    s.notify_pending = false;
    s.mac_valid = false;
    s.clear_halt_refused = false;
    s.rx_stall_streak = 0;
    s.rx_backoff = false;
    s.mac_source = USBNET_MAC_NONE;
    s.promisc = USBNET_PROMISC_UNKNOWN;
    s.filter_promisc = false;
    s.media_up = false;
    s.rx_halt_pending = false;
    s.fail_why = NULL;
    memset(&s.v, 0, sizeof(s.v));
    for (int i = 0; i < USBNET_RX_URBS; i++) {
        s.rx[i].posted = false;
    }
}

/* AX88179: the big RX buffers, at its first bind (ECM/RNDIS/AX88772 never take them). */
static bool alloc_big(void)
{
    if (s.big_ok) {
        return true;
    }
    bool ok = true;
    for (int i = 0; i < USBNET_RX_URBS; i++) {
        s.rx[i].big = usbh_dma_alloc(AX179_RX_BUF_SIZE);
        ok = ok && s.rx[i].big.vaddr != NULL;
    }
    if (!ok) {
        for (int i = 0; i < USBNET_RX_URBS; i++) {
            if (s.rx[i].big.vaddr) {
                usbh_dma_free(s.rx[i].big, AX179_RX_BUF_SIZE);
            }
            s.rx[i].big = (usbh_buf_t) { NULL, 0 };
        }
        return false;
    }
    s.big_ok = true;
    return true;
}

/* Buffers from the host's DMA heap, once, for the PD's life (one adapter at a time). Not in usbnet_init():
 * the class driver registers before usbh_init(), and the host's heap exists only after it (the xHCI host
 * enumerates and probes synchronously from usbh_init, so the first probe is the earliest safe moment). */
static bool alloc_buffers(void)
{
    if (s.bufs_ok) {
        return true;
    }
    bool ok = true;
    s.ctrl_buf = usbh_dma_alloc(USBNET_CTRL_BUF_SIZE);
    s.int_buf = usbh_dma_alloc(64);
    ok = ok && s.ctrl_buf.vaddr != NULL && s.int_buf.vaddr != NULL;
    for (int i = 0; i < USBNET_RX_URBS; i++) {
        s.rx[i].buf = usbh_dma_alloc(USBNET_BUF_SIZE);
        ok = ok && s.rx[i].buf.vaddr != NULL;
    }
    for (int i = 0; i < USBNET_TX_SLOTS; i++) {
        s.tx[i].buf = usbh_dma_alloc(USBNET_BUF_SIZE);
        ok = ok && s.tx[i].buf.vaddr != NULL;
    }
    if (!ok) {
        /* give back what was taken; the next probe tries again */
        if (s.ctrl_buf.vaddr) usbh_dma_free(s.ctrl_buf, USBNET_CTRL_BUF_SIZE);
        if (s.int_buf.vaddr) usbh_dma_free(s.int_buf, 64);
        for (int i = 0; i < USBNET_RX_URBS; i++) {
            if (s.rx[i].buf.vaddr) usbh_dma_free(s.rx[i].buf, USBNET_BUF_SIZE);
        }
        for (int i = 0; i < USBNET_TX_SLOTS; i++) {
            if (s.tx[i].buf.vaddr) usbh_dma_free(s.tx[i].buf, USBNET_BUF_SIZE);
        }
        s.ctrl_buf = (usbh_buf_t) { NULL, 0 };
        s.int_buf = (usbh_buf_t) { NULL, 0 };
        for (int i = 0; i < USBNET_RX_URBS; i++) s.rx[i].buf = (usbh_buf_t) { NULL, 0 };
        for (int i = 0; i < USBNET_TX_SLOTS; i++) s.tx[i].buf = (usbh_buf_t) { NULL, 0 };
        return false;
    }
    s.bufs_ok = true;
    return true;
}

static bool probe(usbh_dev_t dev, const uint8_t *device_desc, const uint8_t *const *cfg, const uint16_t *cfg_len,
                  uint8_t ncfg)
{
    usbnet_match_t m;
    if (!usbnet_match(device_desc, cfg, cfg_len, ncfg, s.policy, &m)) {
        if (m.refused != NULL && s.dev == 0) {
            /* a network adapter we know of but do not drive: no transfer at all, the reason on the page */
            s.refused = m.refused;
            s.refused_vid = usb_le16(device_desc + 8);
            s.refused_pid = usb_le16(device_desc + 10);
        }
        return false;
    }
    if (s.dev != 0) {
        USBNET_LOG("device %u matches but device %u is already bound; ignored\n", dev, s.dev);
        return false;
    }
    if (!alloc_buffers() || (m.kind == USBNET_AX88179 && !alloc_big())) {
        USBNET_ERR("usbh_dma_alloc failed: no buffers for device %u, not bound\n", dev);
        return false;
    }
    reset_device_state();
    s.refused = NULL;
    s.dev = dev;
    s.m = m;
    s.state = ST_SET_CONFIG;
    s.ctrl_busy = true;
    if (usbh_set_configuration(dev, m.cfg_value, config_done, NULL)) {
        s.ctrl_busy = false;
        fail("SET_CONFIGURATION submit");
    }
    return true;
}

static void disconnected(usbh_dev_t dev)
{
    if (dev != s.dev || s.dev == 0) {
        return;
    }
    USBNET_LOG("device %u gone (state %s)\n", dev, state_names[s.state]);
    s.state = ST_IDLE;
    report_link();
    for (int i = 0; i < USBNET_TX_SLOTS; i++) {
        if (s.tx[i].busy) {
            /* the host completes pending transfers with USBH_DISCONNECTED before calling us; this is for a
             * host that does not */
            void *user = s.tx[i].cookie;
            s.tx[i].busy = false;
            s.tx[i].cookie = NULL;
            s.ops->tx_done(s.ctx, user, USBH_DISCONNECTED);
        }
    }
    reset_device_state();
}

static const usbh_class_driver_t class_driver = {
    .name = "usbnet",
    .probe = probe,
    .disconnected = disconnected,
};

void usbnet_init(const usbnet_ops_t *ops, void *ctx, usbnet_policy_t policy)
{
    if (s.initialised) {
        return;
    }
    memset(&s, 0, sizeof(s));
    s.ops = ops;
    s.ctx = ctx;
    s.policy = policy;
    s.initialised = true;
    usbh_register_class(&class_driver);
}

bool usbnet_is_up(void)
{
    return s.state == ST_UP && s.media_up;
}

usbnet_kind_t usbnet_kind(void)
{
    return s.dev ? s.m.kind : USBNET_NONE;
}

const uint8_t *usbnet_mac(void)
{
    return s.mac;
}

uint16_t usbnet_max_frame(void)
{
    return s.dev ? s.m.max_segment : USBNET_MAX_FRAME;
}

const char *usbnet_state_name(void)
{
    return state_names[s.state];
}

const usbnet_stats_t *usbnet_stats(void)
{
    return &s.stats;
}

usbnet_promisc_t usbnet_promisc(void)
{
    return (usbnet_promisc_t)s.promisc;
}

usbnet_mac_source_t usbnet_mac_source(void)
{
    return (usbnet_mac_source_t)s.mac_source;
}

/* --- status page (no printf: the PD has none it can trust for a shared page) ------------------------- */

static size_t line_put(char *dst, size_t pos, size_t cap, const char *src)
{
    while (*src && pos + 1 < cap) {
        dst[pos++] = *src++;
    }
    dst[pos] = 0;
    return pos;
}

static size_t line_put_mac(char *dst, size_t pos, size_t cap, const uint8_t mac[6])
{
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 6; i++) {
        char part[4] = { hex[mac[i] >> 4], hex[mac[i] & 0xF], i < 5 ? ':' : 0, 0 };
        pos = line_put(dst, pos, cap, part);
    }
    return pos;
}

static const char *kind_name(void)
{
    return usbnet_kind_name(s.m.kind);
}

static size_t line_put_hex16(char *dst, size_t pos, size_t cap, uint16_t v)
{
    static const char hex[] = "0123456789abcdef";
    char part[5] = { hex[(v >> 12) & 0xF], hex[(v >> 8) & 0xF], hex[(v >> 4) & 0xF], hex[v & 0xF], 0 };
    return line_put(dst, pos, cap, part);
}

void usbnet_status_fill(struct usbnet_status *dst)
{
    usbnet_status_t st;
    memset(&st, 0, sizeof(st));
    memcpy(st.magic, USBNET_STATUS_MAGIC, sizeof(USBNET_STATUS_MAGIC));
    st.kind = (uint8_t)usbnet_kind();
    st.link = usbnet_is_up() ? 1 : 0;
    st.promisc = s.promisc;
    st.mac_source = s.mac_source;
    if (s.mac_valid) {
        memcpy(st.mac, s.mac, 6);
    }
    st.max_frame = usbnet_max_frame();
    st.link_changes = s.link_changes;
    line_put(st.state, 0, sizeof(st.state), state_names[s.state]);
    st.stats = s.stats;

    size_t cap = sizeof(st.line), p = 0;
    if (s.dev == 0 && s.refused != NULL) {
        p = line_put(st.line, p, cap, "no USB network adapter: ");
        p = line_put_hex16(st.line, p, cap, s.refused_vid);
        p = line_put(st.line, p, cap, ":");
        p = line_put_hex16(st.line, p, cap, s.refused_pid);
        p = line_put(st.line, p, cap, " ");
        p = line_put(st.line, p, cap, s.refused);
    } else if (s.dev == 0) {
        p = line_put(st.line, p, cap, "no USB network adapter");
    } else if (s.state == ST_FAILED) {
        p = line_put(st.line, p, cap, kind_name());
        p = line_put(st.line, p, cap, ": failed");
        if (s.fail_why) {
            p = line_put(st.line, p, cap, ": ");
            p = line_put(st.line, p, cap, s.fail_why);
        }
    } else if (s.state == ST_VENDOR_WAIT_LINK || s.state == ST_VENDOR_LINK_DOWN) {
        p = line_put(st.line, p, cap, kind_name());
        p = line_put(st.line, p, cap, ": no link (cable?), MAC ");
        p = line_put_mac(st.line, p, cap, s.mac);
    } else if (s.state != ST_UP) {
        p = line_put(st.line, p, cap, kind_name());
        p = line_put(st.line, p, cap, ": configuring (");
        p = line_put(st.line, p, cap, state_names[s.state]);
        p = line_put(st.line, p, cap, ")");
    } else {
        p = line_put(st.line, p, cap, kind_name());
        p = line_put(st.line, p, cap, s.media_up ? ": link up, MAC " : ": no carrier, MAC ");
        p = line_put_mac(st.line, p, cap, s.mac);
        if (is_vendor() && s.v.speed) {
            p = line_put(st.line, p, cap, ", ");
            p = line_put(st.line, p, cap, s.v.speed);
        }
    }
    if (s.dev != 0 && s.mac_source == USBNET_MAC_FALLBACK) {
        p = line_put(st.line, p, cap, " (fallback MAC)");
    }
    if (s.promisc == USBNET_PROMISC_REFUSED) {
        p = line_put(st.line, p, cap, " - adapter refused promiscuous");
    } else if (s.promisc == USBNET_PROMISC_ON) {
        p = line_put(st.line, p, cap, ", promiscuous");
    }

    /* seqlock-style publish: odd seq while the body is being written */
    uint32_t seq = dst->seq | 1u;
    __atomic_store_n(&dst->seq, seq, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    st.seq = seq + 1;
    memcpy((char *)dst + offsetof(usbnet_status_t, kind), (char *)&st + offsetof(usbnet_status_t, kind),
           sizeof(st) - offsetof(usbnet_status_t, kind));
    memcpy(dst->magic, st.magic, sizeof(st.magic));
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&dst->seq, seq + 1, __ATOMIC_RELEASE);
}

#ifdef USBNET_HOST_TEST
void usbnet_test_set_policy(usbnet_policy_t policy)
{
    s.policy = policy;
}
#endif
