/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * test_usbnet.c — host test of usbnet/ over the usbh model (test/usbh_model.c). Built and run by
 * `make usbnet-test`. Covers: the descriptor walk against malformed input, matching of the QEMU usb-net,
 * Android RNDIS, RTL8153 ECM, MTP-only and NCM-only shapes under every policy, RNDIS message encode/decode
 * and the packet walk, and the whole driver end to end: bring-up sequences, frames both ways with ZLP /
 * pad-byte boundaries, coalesced RNDIS transfers, fault injection (stalled MAC string, stalled filter,
 * delayed and missing RNDIS answers, keepalive), link notifications, disconnect and re-attach.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../asix.h"
#include "../cdc_ecm.h"
#include "../rndis.h"
#include "../usb_desc.h"
#include "../usbnet.h"
#include "../usbnet_status.h"
#include "usbh_model.h"

static int checks;
#define CHECK(c)                                                                                       \
    do {                                                                                               \
        checks++;                                                                                      \
        if (!(c)) {                                                                                    \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                        \
            exit(1);                                                                                   \
        }                                                                                              \
    } while (0)

/* --- ops recorder ---------------------------------------------------------------------------------- */

static struct {
    int link_events;
    bool up;
    uint8_t mac[6];
    int rx_count;
    uint32_t rx_bytes;
    uint8_t last_rx[2048];
    uint32_t last_rx_len;
    int tx_done_count;
    void *last_tx_cookie;
    int last_tx_status;
} R;

static void op_link(void *ctx, bool up, const uint8_t mac[6])
{
    (void)ctx;
    R.link_events++;
    R.up = up;
    memcpy(R.mac, mac, 6);
}

static void op_rx(void *ctx, const uint8_t *frame, uint32_t len)
{
    (void)ctx;
    R.rx_count++;
    R.rx_bytes += len;
    memcpy(R.last_rx, frame, len);
    R.last_rx_len = len;
}

static void op_tx_done(void *ctx, void *cookie, int status)
{
    (void)ctx;
    R.tx_done_count++;
    R.last_tx_cookie = cookie;
    R.last_tx_status = status;
}

static const usbnet_ops_t ops = { op_link, op_rx, op_tx_done };

static void frame_fill(uint8_t *f, uint32_t len, uint8_t seed)
{
    for (uint32_t i = 0; i < len; i++) {
        f[i] = (uint8_t)(seed + i * 7);
    }
}

/* --- descriptor walk ------------------------------------------------------------------------------- */

static void test_desc_iter(void)
{
    uint8_t cfg[] = {
        9, 2, 0, 0, 1, 1, 0, 0xC0, 0x32,   /* config, wTotalLength patched below */
        9, 4, 0, 0, 1, 2, 6, 0, 0,         /* iface 0 */
        5, 0x24, 0, 0x10, 1,               /* header */
        7, 5, 0x81, 3, 16, 0, 32,          /* int ep */
    };
    cfg[2] = sizeof(cfg);
    usb_desc_iter_t it;
    const uint8_t *d;
    CHECK(usb_desc_iter_init(&it, cfg, sizeof(cfg)));
    int n = 0;
    while (usb_desc_next(&it, &d)) {
        n++;
    }
    CHECK(n == 3 && usb_desc_iter_done(&it));
    /* wrong wTotalLength */
    CHECK(!usb_desc_iter_init(&it, cfg, sizeof(cfg) - 1));
    /* bLength 0 inside */
    uint8_t bad[sizeof(cfg)];
    memcpy(bad, cfg, sizeof(cfg));
    bad[9] = 0;
    CHECK(usb_desc_iter_init(&it, bad, sizeof(bad)));
    CHECK(!usb_desc_next(&it, &d) && !usb_desc_iter_done(&it));
    /* interface descriptor shorter than its structure */
    memcpy(bad, cfg, sizeof(cfg));
    bad[9] = 8;
    bad[2] = sizeof(bad) - 1;
    CHECK(usb_desc_iter_init(&it, bad, sizeof(bad) - 1));
    CHECK(!usb_desc_next(&it, &d));
    /* a descriptor running past the end */
    memcpy(bad, cfg, sizeof(cfg));
    bad[23] = 40;
    CHECK(usb_desc_iter_init(&it, bad, sizeof(bad)));
    CHECK(usb_desc_next(&it, &d) && usb_desc_next(&it, &d) && !usb_desc_next(&it, &d) && !usb_desc_iter_done(&it));
    /* endpoints of interface 0 */
    const usb_interface_desc_t *ifd = usb_desc_find_interface(cfg, sizeof(cfg), 0, 0);
    CHECK(ifd != NULL);
    const usb_endpoint_desc_t *eps[4];
    CHECK(usb_desc_interface_endpoints(cfg, sizeof(cfg), ifd, eps, 4) == 1 && eps[0]->bEndpointAddress == 0x81);
    CHECK(usb_desc_find_interface(cfg, sizeof(cfg), 1, 0) == NULL);
    CHECK(usb_desc_interface_cs(cfg, sizeof(cfg), ifd, USB_CDC_HEADER_TYPE, 5) != NULL);
    CHECK(usb_desc_interface_cs(cfg, sizeof(cfg), ifd, USB_CDC_HEADER_TYPE, 6) == NULL);
    CHECK(usb_desc_interface_cs(cfg, sizeof(cfg), ifd, USB_CDC_UNION_TYPE, 5) == NULL);
    /* MAC string */
    uint8_t str[26] = { 26, 3 };
    const char *hex = "405400123456";
    for (int i = 0; i < 12; i++) {
        str[2 + 2 * i] = (uint8_t)hex[i];
    }
    uint8_t mac[6];
    CHECK(usb_desc_mac_from_string(str, 26, mac) && mac[0] == 0x40 && mac[1] == 0x54 && mac[5] == 0x56);
    str[4] = 'g';
    CHECK(!usb_desc_mac_from_string(str, 26, mac));
    str[4] = 'A';
    str[5] = 1;
    CHECK(!usb_desc_mac_from_string(str, 26, mac));
    CHECK(!usb_desc_mac_from_string(str, 20, mac));
    printf("desc iter: ok\n");
}

/* --- matching -------------------------------------------------------------------------------------- */

static bool match_profile(model_profile_t p, usbnet_policy_t policy, usbnet_match_t *m)
{
    model_reset(p, NULL);
    return model_match_only(policy, m);
}

static void test_match(void)
{
    usbnet_match_t m;
    /* QEMU usb-net: ECM is configuration 1 (iface 0 comm, iface 1 alt 1 data), RNDIS is configuration 2 */
    CHECK(match_profile(PROFILE_QEMU_USBNET, USBNET_PREFER_ECM, &m));
    CHECK(m.kind == USBNET_ECM && m.cfg_value == 1 && m.comm_iface == 0 && m.data_iface == 1 && m.data_alt == 1);
    CHECK(m.ep_in == 0x82 && m.ep_out == 0x02 && m.ep_int == 0x81 && m.mps_in == 64 && m.mps_out == 64 && m.mps_int == 16);
    CHECK(m.imac == 3 && m.max_segment == 1514 && !m.has_ncm);
    CHECK(match_profile(PROFILE_QEMU_USBNET, USBNET_PREFER_RNDIS, &m));
    CHECK(m.kind == USBNET_RNDIS && m.cfg_value == 2 && m.comm_iface == 0 && m.data_iface == 1 && m.data_alt == 0);
    CHECK(m.ep_in == 0x82 && m.ep_out == 0x02 && m.ep_int == 0x81 && m.mps_int == 16);
    CHECK(match_profile(PROFILE_QEMU_USBNET, USBNET_ONLY_RNDIS, &m) && m.kind == USBNET_RNDIS);
    CHECK(match_profile(PROFILE_QEMU_USBNET, USBNET_ONLY_ECM, &m) && m.kind == USBNET_ECM);
    /* Android: RNDIS through the IAD, ADB skipped, high speed */
    CHECK(match_profile(PROFILE_ANDROID_RNDIS, USBNET_PREFER_ECM, &m));
    CHECK(m.kind == USBNET_RNDIS && m.cfg_value == 1 && m.data_iface == 1 && m.ep_in == 0x82 && m.ep_out == 0x01);
    CHECK(m.mps_in == 512 && m.mps_out == 512 && m.ep_int == 0x81 && m.mps_int == 8);
    CHECK(!match_profile(PROFILE_ANDROID_RNDIS, USBNET_ONLY_ECM, &m));
    /* UE300: vendor configuration 1 ignored, ECM in configuration 2 */
    CHECK(match_profile(PROFILE_RTL8153_ECM, USBNET_PREFER_RNDIS, &m));
    CHECK(m.kind == USBNET_ECM && m.cfg_value == 2 && m.data_alt == 1 && m.ep_in == 0x81 && m.ep_out == 0x02);
    CHECK(m.ep_int == 0x83 && m.mps_in == 512);
    CHECK(!match_profile(PROFILE_RTL8153_ECM, USBNET_ONLY_RNDIS, &m));
    /* nothing to drive */
    CHECK(!match_profile(PROFILE_MTP_ONLY, USBNET_PREFER_ECM, &m));
    CHECK(!match_profile(PROFILE_NCM_ONLY, USBNET_PREFER_ECM, &m));
    /* a truncated ECM configuration: ECM dropped, RNDIS still found */
    CHECK(match_profile(PROFILE_BROKEN_DESC, USBNET_PREFER_ECM, &m) && m.kind == USBNET_RNDIS);
    CHECK(!match_profile(PROFILE_BROKEN_DESC, USBNET_ONLY_ECM, &m));
    printf("match: ok\n");
}

/* --- RNDIS messages -------------------------------------------------------------------------------- */

static int walk_count;
static uint32_t walk_len;
static void walk_cb(void *ctx, const uint8_t *frame, uint32_t len)
{
    (void)ctx;
    (void)frame;
    walk_count++;
    walk_len += len;
}

static void test_rndis_msgs(void)
{
    uint8_t b[256];
    rndis_resp_t r;
    CHECK(rndis_build_initialize(b, 7, 2048) == 24 && usb_le32(b) == RNDIS_INITIALIZE_MSG && usb_le32(b + 8) == 7
          && usb_le32(b + 20) == 2048);
    CHECK(rndis_build_query(b, 8, OID_802_3_CURRENT_ADDRESS) == 28 && usb_le32(b + 12) == OID_802_3_CURRENT_ADDRESS);
    CHECK(rndis_build_set_u32(b, 9, OID_GEN_CURRENT_PACKET_FILTER, 0xD) == 32 && usb_le32(b + 16) == 4
          && usb_le32(b + 20) == 20 && usb_le32(b + 28) == 0xD);
    CHECK(rndis_build_packet_hdr(b, 100) == 44 && usb_le32(b + 4) == 144 && usb_le32(b + 8) == 36 && usb_le32(b + 12) == 100);
    /* QUERY_CMPLT with a 6-byte info buffer at offset 16 (from byte 8) */
    memset(b, 0, 64);
    usb_put_le32(b, RNDIS_QUERY_CMPLT);
    usb_put_le32(b + 4, 30);
    usb_put_le32(b + 8, 8);
    usb_put_le32(b + 16, 6);
    usb_put_le32(b + 20, 16);
    CHECK(rndis_parse_response(b, 30, &r) == 0 && r.req_id == 8 && r.info_len == 6 && r.info == b + 24);
    CHECK(rndis_parse_response(b, 29, &r) == -1);     /* MessageLength > buffer */
    usb_put_le32(b + 20, 0xFFFFFFF0);                  /* offset wraps */
    CHECK(rndis_parse_response(b, 30, &r) == -1);
    usb_put_le32(b + 20, 16);
    usb_put_le32(b + 16, 7);                           /* info past the end */
    CHECK(rndis_parse_response(b, 30, &r) == -1);
    uint8_t one = 0;
    CHECK(rndis_parse_response(&one, 1, &r) == -1);
    /* packets: two in one transfer, with 8-byte padding on the first */
    uint8_t t[512];
    memset(t, 0, sizeof(t));
    rndis_build_packet_hdr(t, 61);
    usb_put_le32(t + 4, 44 + 64); /* padded to 108 */
    rndis_build_packet_hdr(t + 108, 100);
    walk_count = 0;
    walk_len = 0;
    CHECK(rndis_parse_packets(t, 108 + 144, walk_cb, NULL) == 2 && walk_count == 2 && walk_len == 161);
    /* trailing bytes shorter than a header are ignored */
    CHECK(rndis_parse_packets(t, 108 + 144 + 10, walk_cb, NULL) == 2);
    /* second message truncated */
    CHECK(rndis_parse_packets(t, 108 + 100, walk_cb, NULL) == -2);
    /* DataOffset out of bounds */
    usb_put_le32(t + 8, 200);
    CHECK(rndis_parse_packets(t, 108, walk_cb, NULL) == -1);
    /* not a packet */
    usb_put_le32(t, RNDIS_INITIALIZE_CMPLT);
    CHECK(rndis_parse_packets(t, 108, walk_cb, NULL) == -1);
    /* CDC notification */
    cdc_notification_t n;
    uint8_t nb[8] = { 0xA1, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00 };
    CHECK(cdc_parse_notification(nb, 8, &n) && n.type == USB_CDC_NOTIFY_NETWORK_CONNECTION && n.value == 1 && n.index == 1);
    CHECK(!cdc_parse_notification(nb, 7, &n));
    printf("rndis msgs: ok\n");
}

/* --- end to end ------------------------------------------------------------------------------------ */

static usbnet_stats_t base; /* the driver's counters are cumulative: tests compare against this snapshot */

static void bring_up(model_profile_t p, const model_opts_t *o)
{
    memset(&R, 0, sizeof(R));
    base = *usbnet_stats();
    model_reset(p, o);
    CHECK(model_attach());
    model_run();
}

static void test_ecm_qemu(void)
{
    bring_up(PROFILE_QEMU_USBNET, NULL);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_ECM);
    CHECK(model_config() == 1 && model_alt(1) == 1);
    CHECK(R.link_events == 1 && R.up && memcmp(R.mac, model_mac(), 6) == 0);
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS);
    CHECK((model_ecm_filter() & USB_CDC_PACKET_TYPE_PROMISCUOUS) && usbnet_promisc() == USBNET_PROMISC_ON);
    CHECK(usbnet_mac_source() == USBNET_MAC_DEVICE);
    /* a frame from the network */
    uint8_t f[2048];
    frame_fill(f, 300, 1);
    model_inject_frame(f, 300);
    model_run();
    CHECK(R.rx_count == 1 && R.last_rx_len == 300 && memcmp(R.last_rx, f, 300) == 0);
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS); /* reposted */
    /* 1514 and 64-multiple frames in (ZLP from the device is inside the same transfer) */
    frame_fill(f, 1514, 2);
    model_inject_frame(f, 1514);
    frame_fill(f, 128, 3);
    model_inject_frame(f, 128);
    model_run();
    CHECK(R.rx_count == 3 && R.last_rx_len == 128);
    /* runt and oversize frames are dropped, not delivered */
    model_inject_frame(f, 10);
    model_inject_frame(f, 1600);
    model_run();
    CHECK(R.rx_count == 3 && usbnet_stats()->rx_bad == 2 && usbnet_stats()->rx_errors == 0);
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS);
    /* frames out: 100 bytes (short packet) and 128 bytes (needs a ZLP) */
    frame_fill(f, 100, 4);
    CHECK(usbnet_tx(f, 100, (void *)1) == 0);
    frame_fill(f, 128, 5);
    CHECK(usbnet_tx(f, 128, (void *)2) == 0);
    model_run();
    CHECK(R.tx_done_count == 2 && R.last_tx_cookie == (void *)2 && R.last_tx_status == USBH_OK);
    uint32_t len;
    CHECK(model_tx_count() == 2);
    CHECK(model_tx_frame(0, &len) && len == 100);
    const uint8_t *g = model_tx_frame(1, &len);
    CHECK(len == 128 && g[127] == f[127]);
    CHECK(usbnet_tx(f, 1515, NULL) == -2 && usbnet_tx(f, 13, NULL) == -2);
    /* all slots busy: the model completes synchronously-queued, so fill without running */
    int taken = 0;
    while (usbnet_tx(f, 60, NULL) == 0) {
        taken++;
    }
    CHECK(taken == USBNET_TX_SLOTS && usbnet_tx_free_slots() == 0);
    model_run();
    CHECK(usbnet_tx_free_slots() == USBNET_TX_SLOTS && R.tx_done_count == 2 + USBNET_TX_SLOTS);
    /* QEMU's ECM interrupt answers every poll with "connected": no link flapping */
    CHECK(R.link_events == 1);
    /* detach: link down once, re-attach works */
    model_detach();
    CHECK(R.link_events == 2 && !R.up && !usbnet_is_up() && usbnet_kind() == USBNET_NONE);
    CHECK(model_attach());
    model_run();
    CHECK(usbnet_is_up() && R.link_events == 3 && R.up);
    model_detach();
    printf("ecm qemu: ok (%d controls)\n", model_control_count());
}

static void test_ecm_rtl8153(void)
{
    model_opts_t o = { .ecm_int_nak = true, .stall_filter = true };
    bring_up(PROFILE_RTL8153_ECM, &o);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_ECM && model_config() == 2 && model_alt(1) == 1);
    CHECK(usbnet_stats()->ctrl_errors == base.ctrl_errors); /* a stalled filter is tolerated */
    /* both the promiscuous and the directed filter stalled: up, but flagged, never silent */
    CHECK(usbnet_promisc() == USBNET_PROMISC_REFUSED && model_ecm_filter() == 0);
    uint8_t f[2048];
    /* 512-byte multiple out: ZLP flag; the model only completes the frame if the flag was given */
    frame_fill(f, 1024, 9);
    CHECK(usbnet_tx(f, 1024, NULL) == 0);
    model_run();
    uint32_t len;
    CHECK(model_tx_count() == 1 && model_tx_frame(0, &len) && len == 1024);
    /* link notifications through the interrupt endpoint */
    model_set_link(false);
    model_run();
    CHECK(R.link_events == 2 && !R.up && !usbnet_is_up());
    CHECK(usbnet_tx(f, 100, NULL) == 0); /* the pipe still works while the cable is out */
    model_set_link(true);
    model_run();
    CHECK(R.link_events == 3 && R.up);
    model_detach();
    printf("ecm rtl8153: ok\n");
}

static void test_ecm_no_mac_string(void)
{
    model_opts_t o = { .stall_mac_string = true };
    bring_up(PROFILE_QEMU_USBNET, &o);
    CHECK(usbnet_is_up() && R.mac[0] == 0x02 && memcmp(R.mac, model_mac(), 6) != 0);
    model_detach();
    printf("ecm fallback mac: ok\n");
}

static void test_rndis_qemu(void)
{
    /* the driver is initialised with PREFER_ECM; the RNDIS path needs the policy switch below */
    extern void usbnet_test_set_policy(usbnet_policy_t);
    usbnet_test_set_policy(USBNET_PREFER_RNDIS);
    model_opts_t o = { .rndis_notify = true, .rndis_resp_delay = 2 };
    bring_up(PROFILE_QEMU_USBNET, &o);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_RNDIS);
    CHECK(model_config() == 2 && model_rndis_state() == 2 && (model_rndis_filter() & RNDIS_PACKET_TYPE_DIRECTED));
    CHECK((model_rndis_filter() & RNDIS_PACKET_TYPE_PROMISCUOUS) && usbnet_promisc() == USBNET_PROMISC_ON);
    CHECK(model_rndis_host_max_transfer() == USBNET_BUF_SIZE);
    CHECK(R.link_events == 1 && R.up && memcmp(R.mac, model_mac(), 6) == 0);
    CHECK(usbnet_max_frame() == 1514);
    uint8_t f[2048];
    frame_fill(f, 1514, 1);
    model_inject_frame(f, 1514);
    model_run();
    CHECK(R.rx_count == 1 && R.last_rx_len == 1514 && memcmp(R.last_rx, f, 1514) == 0);
    /* out: 20 bytes gives 64 = a multiple of the packet size, so a pad byte goes inside MessageLength */
    frame_fill(f, 20, 2);
    CHECK(usbnet_tx(f, 20, (void *)7) == 0);
    frame_fill(f, 1514, 3);
    CHECK(usbnet_tx(f, 1514, (void *)8) == 0);
    model_run();
    uint32_t len;
    CHECK(R.tx_done_count == 2 && model_tx_count() == 2);
    CHECK(model_tx_frame(0, &len) && len == 20);
    const uint8_t *g = model_tx_frame(1, &len);
    CHECK(len == 1514 && memcmp(g, f, 1514) == 0);
    /* media disconnect / connect through INDICATE_STATUS (notified on the interrupt endpoint) */
    model_set_link(false);
    model_run();
    CHECK(R.link_events == 2 && !R.up);
    model_set_link(true);
    model_run();
    CHECK(R.link_events == 3 && R.up);
    model_detach();
    CHECK(R.link_events == 4 && !R.up);
    printf("rndis qemu: ok (%d controls, %u polls)\n", model_control_count(), usbnet_stats()->rndis_polls);
}

static void test_rndis_android(void)
{
    /* high speed, coalesced transfers with 8-byte alignment, keepalive from the device, no notifications */
    model_opts_t o = { .rndis_coalesce = 4, .rndis_pad_to = 8, .send_keepalive = true, .rndis_multi_out = true };
    bring_up(PROFILE_ANDROID_RNDIS, &o);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_RNDIS && model_config() == 1);
    CHECK(usbnet_stats()->keepalives == base.keepalives + 1);
    uint8_t f[2048];
    /* three frames queued before an IN urb is free arrive in one transfer */
    model_hold_rx(true);
    frame_fill(f, 61, 1);
    model_inject_frame(f, 61);
    frame_fill(f, 100, 2);
    model_inject_frame(f, 100);
    frame_fill(f, 1514, 3);
    model_inject_frame(f, 1514);
    model_run();
    CHECK(R.rx_count == 0);
    model_hold_rx(false);
    model_run();
    CHECK(R.rx_count == 3 && R.last_rx_len == 1514 && memcmp(R.last_rx, f, 1514) == 0);
    CHECK(usbnet_stats()->rx_bad == base.rx_bad);
    /* 512-byte boundary out: 468 + 44 = 512 */
    frame_fill(f, 468, 4);
    CHECK(usbnet_tx(f, 468, NULL) == 0);
    model_run();
    uint32_t len;
    CHECK(model_tx_count() == 1 && model_tx_frame(0, &len) && len == 468);
    model_detach();
    printf("rndis android: ok\n");
}

static void test_rndis_no_answer(void)
{
    model_opts_t o = { .rndis_never_answers = true };
    memset(&R, 0, sizeof(R));
    base = *usbnet_stats();
    model_reset(PROFILE_ANDROID_RNDIS, &o);
    CHECK(model_attach());
    model_run();
    /* the phone has an interrupt endpoint: after the fast polls the driver waits for its notification, and
     * only the timer tick drives it to the timeout */
    CHECK(!usbnet_is_up() && strcmp(usbnet_state_name(), "rndis-initialize") == 0);
    int ticks = 0;
    while (strcmp(usbnet_state_name(), "failed") != 0 && ticks < 5000) {
        usbnet_tick();
        model_run();
        ticks++;
    }
    CHECK(ticks > 100 && ticks < 2100);
    CHECK(!usbnet_is_up() && R.link_events == 0 && strcmp(usbnet_state_name(), "failed") == 0);
    CHECK(usbnet_stats()->rndis_polls - base.rndis_polls <= 2048 + 1);
    CHECK(usbnet_stats()->ctrl_errors == base.ctrl_errors + 1);
    uint8_t f[64];
    CHECK(usbnet_tx(f, 64, NULL) == -1);
    model_detach();
    /* a device that answers only after its notification (no fast poll hits) */
    model_opts_t o2 = { .rndis_notify = true, .rndis_resp_delay = 40 };
    bring_up(PROFILE_QEMU_USBNET, &o2);
    CHECK(usbnet_is_up());
    model_detach();
    printf("rndis no answer / slow answer: ok\n");
}

/* --- promiscuous refused + status page --------------------------------------------------------------- */

static void check_status_page(bool expect_link, const char *expect_in_line)
{
    static usbnet_status_t page; /* shared page stand-in; keeps seq across fills */
    uint32_t before = page.seq;
    usbnet_status_fill(&page);
    CHECK(memcmp(page.magic, USBNET_STATUS_MAGIC, sizeof(USBNET_STATUS_MAGIC)) == 0);
    CHECK((page.seq & 1) == 0 && page.seq == before + 2);
    CHECK(page.link == (expect_link ? 1 : 0));
    CHECK(page.line[sizeof(page.line) - 1] == 0 && strstr(page.line, expect_in_line) != NULL);
    if (expect_link) {
        CHECK(memcmp(page.mac, usbnet_mac(), 6) == 0 && page.kind == (uint8_t)usbnet_kind());
    }
    printf("  status: \"%s\"\n", page.line);
}

static void test_promisc_refused(void)
{
    extern void usbnet_test_set_policy(usbnet_policy_t);
    /* ECM adapter (UE300 shape) that stalls PROMISCUOUS only: the directed filter is set, the refusal flagged */
    usbnet_test_set_policy(USBNET_PREFER_ECM);
    model_opts_t o = { .refuse_promisc = true };
    bring_up(PROFILE_RTL8153_ECM, &o);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_ECM);
    CHECK(usbnet_promisc() == USBNET_PROMISC_REFUSED);
    CHECK(model_ecm_filter() == (USB_CDC_PACKET_TYPE_DIRECTED | USB_CDC_PACKET_TYPE_BROADCAST
                                 | USB_CDC_PACKET_TYPE_ALL_MULTICAST));
    CHECK(usbnet_stats()->ctrl_errors == base.ctrl_errors);
    check_status_page(true, "adapter refused promiscuous");
    check_status_page(true, "CDC-ECM: link up, MAC ");
    model_detach();
    model_run();
    check_status_page(false, "no USB network adapter");

    /* RNDIS phone that answers NOT_SUPPORTED to PROMISCUOUS: same fallback, link comes up */
    usbnet_test_set_policy(USBNET_PREFER_RNDIS);
    model_opts_t o2 = { .refuse_promisc = true, .rndis_notify = true };
    bring_up(PROFILE_ANDROID_RNDIS, &o2);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_RNDIS);
    CHECK(usbnet_promisc() == USBNET_PROMISC_REFUSED && model_rndis_state() == 2);
    CHECK(model_rndis_filter() == (RNDIS_PACKET_TYPE_DIRECTED | RNDIS_PACKET_TYPE_BROADCAST
                                   | RNDIS_PACKET_TYPE_ALL_MULTICAST));
    check_status_page(true, "RNDIS: link up");
    check_status_page(true, "adapter refused promiscuous");
    /* the status line follows the carrier */
    model_set_link(false);
    model_run();
    check_status_page(false, "no carrier");
    model_detach();
    model_run();

    /* the plain case for the record: QEMU usb-net takes promiscuous */
    model_opts_t o3 = { .rndis_notify = true };
    bring_up(PROFILE_QEMU_USBNET, &o3);
    CHECK(usbnet_promisc() == USBNET_PROMISC_ON);
    check_status_page(true, ", promiscuous");
    model_detach();
    model_run();
    printf("promisc refused + status page: ok\n");
}

/* QEMU usb-net answers STALL to CLEAR_FEATURE(ENDPOINT_HALT). A STALL round on bulk IN must not stop RX:
 * the clear-halt refusal is logged once and the URBs are reposted; a persistently stalling endpoint is
 * retried from the timer tick, not back-to-back. */
static void test_rx_stall(void)
{
    model_opts_t o = { .stall_clear_halt = true };
    bring_up(PROFILE_QEMU_USBNET, &o);
    CHECK(usbnet_is_up() && model_pending_in_urbs() == USBNET_RX_URBS);
    int ctl = model_control_count();
    int subs = model_bulk_in_submits();
    uint8_t f[2048];
    /* one STALL: the reposted URB after a good frame stalls once, clear halt is refused, RX goes on */
    model_stall_bulk_in(1);
    frame_fill(f, 300, 1);
    model_inject_frame(f, 300);
    model_run();
    CHECK(R.rx_count == 1);
    CHECK(usbnet_stats()->rx_errors - base.rx_errors == 1);
    CHECK(model_control_count() == ctl + 1); /* exactly one CLEAR_FEATURE, refused */
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS); /* reposted despite the refusal */
    CHECK(model_bulk_in_submits() == subs + 2);       /* the stalled one and its repost */
    frame_fill(f, 600, 2);
    model_inject_frame(f, 600);
    model_run();
    CHECK(R.rx_count == 2 && R.last_rx_len == 600);
    CHECK(usbnet_is_up());
    /* persistent STALL: bounded number of reposts, then one probe per tick, then recovery */
    subs = model_bulk_in_submits();
    model_stall_bulk_in(1000);
    frame_fill(f, 100, 3);
    model_inject_frame(f, 100);
    model_run();
    CHECK(R.rx_count == 3);
    int rounds = model_bulk_in_submits() - subs;
    CHECK(rounds >= 4 && rounds <= 8); /* not 1000: the driver backed off */
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS - 1);
    subs = model_bulk_in_submits();
    for (int i = 0; i < 5; i++) {
        usbnet_tick();
        model_run();
    }
    CHECK(model_bulk_in_submits() == subs + 5); /* exactly one probe per tick */
    CHECK(usbnet_is_up());
    /* the endpoint recovers: the probe is accepted, the full set of URBs comes back */
    model_stall_bulk_in(0);
    usbnet_tick();
    model_run();
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS);
    frame_fill(f, 1514, 4);
    model_inject_frame(f, 1514);
    model_run();
    CHECK(R.rx_count == 4 && R.last_rx_len == 1514);
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS);
    subs = model_bulk_in_submits();
    usbnet_tick();
    model_run();
    CHECK(model_bulk_in_submits() == subs); /* out of backoff: the tick posts nothing */
    model_detach();
    printf("rx stall: ok\n");
}

static void test_mtp_then_tether(void)
{
    /* the phone appears as MTP first (not ours), then re-enumerates with RNDIS */
    memset(&R, 0, sizeof(R));
    model_reset(PROFILE_MTP_ONLY, NULL);
    CHECK(!model_attach());
    model_run();
    CHECK(!usbnet_is_up() && usbnet_kind() == USBNET_NONE);
    model_detach();
    bring_up(PROFILE_ANDROID_RNDIS, NULL);
    CHECK(usbnet_is_up());
    model_detach();
    printf("mtp then tether: ok\n");
}

/* --- ASIX vendor chips (asix.h, docs/USBNET.md §8) -------------------------------------------------- */

static void ticks(int n)
{
    for (int i = 0; i < n; i++) {
        usbnet_tick();
        model_run();
    }
}

static void test_match_vendor(void)
{
    usbnet_match_t m;
    CHECK(match_profile(PROFILE_AX88179, USBNET_PREFER_ECM, &m));
    CHECK(m.kind == USBNET_AX88179 && m.chip == CHIP_AX88179 && m.cfg_value == 1 && m.comm_iface == 0);
    CHECK(m.ep_in == 0x82 && m.ep_out == 0x03 && m.ep_int == 0x81 && m.mps_in == 512 && m.mps_int == 8);
    CHECK(m.vid == 0x0b95 && m.pid == 0x1790 && m.max_segment == 1514 && m.refused == NULL);
    CHECK(match_profile(PROFILE_AX88179, USBNET_PREFER_RNDIS, &m) && m.kind == USBNET_AX88179);
    CHECK(!match_profile(PROFILE_AX88179, USBNET_ONLY_ECM, &m) && m.refused == NULL);
    CHECK(!match_profile(PROFILE_AX88179, USBNET_ONLY_RNDIS, &m));
    CHECK(match_profile(PROFILE_AX88772, USBNET_PREFER_ECM, &m) && m.kind == USBNET_AX88772 && m.chip == CHIP_AX88772);
    CHECK(match_profile(PROFILE_AX88772B, USBNET_PREFER_ECM, &m) && m.kind == USBNET_AX88772 && m.chip == CHIP_AX88772B);
    CHECK(match_profile(PROFILE_APPLE_AX88772, USBNET_PREFER_ECM, &m) && m.kind == USBNET_AX88772 && m.mps_out == 64);
    /* AX88179A firmware with a CDC-ECM configuration too: CDC first */
    CHECK(match_profile(PROFILE_AX88179A_CDC, USBNET_PREFER_ECM, &m) && m.kind == USBNET_ECM && m.cfg_value == 2);
    /* the UE300 (RTL8153, in the Realtek table) still binds its ECM configuration */
    CHECK(match_profile(PROFILE_RTL8153_ECM, USBNET_PREFER_ECM, &m) && m.kind == USBNET_ECM);
    /* refused with a reason: ASIX not in the table, Realtek without ECM */
    CHECK(!match_profile(PROFILE_ASIX_UNKNOWN, USBNET_PREFER_ECM, &m) && m.refused && strstr(m.refused, "ASIX"));
    CHECK(!match_profile(PROFILE_RTL_VENDOR_ONLY, USBNET_PREFER_ECM, &m) && m.refused && strstr(m.refused, "Realtek"));
    /* table */
    CHECK(usbnet_chip_lookup(0x05ac, 0x1402) && usbnet_chip_lookup(0x05ac, 0x1402)->chip == CHIP_AX88772);
    CHECK(usbnet_chip_lookup(0x0b95, 0x1234) == NULL);
    CHECK(strcmp(usbnet_kind_name(USBNET_AX88179), "ASIX AX88179") == 0);
    printf("match vendor: ok\n");
}

/* frames for the parsers */
static int pf_count;
static uint32_t pf_len[64];
static uint8_t pf_data[64][1600];
static void pf_cb(void *ctx, const uint8_t *f, uint32_t len)
{
    (void)ctx;
    if (pf_count < 64) {
        pf_len[pf_count] = len;
        memcpy(pf_data[pf_count], f, len);
    }
    pf_count++;
}

/* an AX88179 transfer with the given frame lengths (flags per frame) */
static uint32_t ax179_xfer(uint8_t *b, const uint32_t *lens, const uint32_t *flags, int n)
{
    uint32_t pos = 0, hdr[16];
    for (int i = 0; i < n; i++) {
        b[pos] = b[pos + 1] = 0;
        frame_fill(b + pos + 2, lens[i], (uint8_t)(10 + i));
        hdr[i] = (lens[i] + 2) << 16 | (flags ? flags[i] : 0);
        uint32_t step = (lens[i] + 2 + 7) & ~7u;
        memset(b + pos + 2 + lens[i], 0xEE, step - lens[i] - 2);
        pos += step;
    }
    uint32_t off = pos;
    for (int i = 0; i < n; i++) {
        usb_put_le32(b + pos, hdr[i]);
        pos += 4;
    }
    usb_put_le32(b + pos, (uint32_t)n | off << 16);
    return pos + 4;
}

static void test_asix_framing(void)
{
    static uint8_t b[AX179_RX_BUF_SIZE];
    uint8_t f[1600];
    asix_rx_stats_t st;
    /* AX88179 RX: three frames, odd lengths, 8-alignment */
    uint32_t lens[3] = { 60, 1514, 333 };
    uint32_t len = ax179_xfer(b, lens, NULL, 3);
    memset(&st, 0, sizeof(st));
    pf_count = 0;
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == 3 && pf_count == 3 && st.frames == 3 && st.bad == 0);
    for (int i = 0; i < 3; i++) {
        frame_fill(f, lens[i], (uint8_t)(10 + i));
        CHECK(pf_len[i] == lens[i] && memcmp(pf_data[i], f, lens[i]) == 0);
    }
    /* CRC / drop flags and a runt: dropped, the others delivered */
    uint32_t flags[3] = { AX179_RXHDR_CRC_ERR, 0, AX179_RXHDR_DROP_ERR };
    len = ax179_xfer(b, lens, flags, 3);
    memset(&st, 0, sizeof(st));
    pf_count = 0;
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == 1 && pf_len[0] == 1514 && st.dropped == 2);
    uint32_t runt[2] = { 10, 100 };
    len = ax179_xfer(b, runt, NULL, 2);
    memset(&st, 0, sizeof(st));
    pf_count = 0;
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == 1 && pf_len[0] == 100 && st.dropped == 1);
    /* 1518 (FCS or VLAN): cut to 1514; 1519: dropped */
    uint32_t big[2] = { 1518, 1519 };
    len = ax179_xfer(b, big, NULL, 2);
    memset(&st, 0, sizeof(st));
    pf_count = 0;
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == 1 && pf_len[0] == 1514 && st.trimmed == 1 && st.dropped == 1);
    /* malformed: trailer offset past the end, count past the end, a frame running into the headers */
    len = ax179_xfer(b, lens, NULL, 3);
    uint32_t tr = usb_le32(b + len - 4);
    memset(&st, 0, sizeof(st));
    usb_put_le32(b + len - 4, (tr & 0xFFFF) | (len << 16));
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == -1 && st.bad == 1);
    usb_put_le32(b + len - 4, 0x7FFF | (tr & 0xFFFF0000u));
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == -1);
    usb_put_le32(b + len - 4, tr & 0xFFFF0000u); /* count 0 */
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == -1);
    usb_put_le32(b + len - 4, tr);
    uint32_t off = tr >> 16;
    usb_put_le32(b + off + 4, (uint32_t)0x1FFF << 16); /* the second frame claims 8 KiB */
    pf_count = 0;
    CHECK(asix_ax179_rx(b, len, pf_cb, NULL, &st) == -2 && pf_count == 1);
    CHECK(asix_ax179_rx(b, 3, pf_cb, NULL, &st) == -1 && asix_ax179_rx(b, 0, pf_cb, NULL, &st) == 0);
    /* every truncation of a good transfer: never out of bounds (ASan), never more than the frames */
    len = ax179_xfer(b, lens, NULL, 3);
    for (uint32_t l = 0; l <= len; l++) {
        static uint8_t c[AX179_RX_BUF_SIZE];
        memcpy(c, b, l); /* a fresh copy: the parser sees exactly l bytes */
        memset(&st, 0, sizeof(st));
        int r = asix_ax179_rx(c, l, pf_cb, NULL, &st);
        CHECK(r <= 3);
    }
    /* AX88179 TX: header, pad flag + pad byte when header + frame is a multiple of mps */
    frame_fill(f, 100, 1);
    CHECK(asix_ax179_tx(b, f, 100, 512) == 108 && usb_le32(b) == 100 && usb_le32(b + 4) == 0 && memcmp(b + 8, f, 100) == 0);
    CHECK(asix_ax179_tx(b, f, 504, 512) == 513 && usb_le32(b + 4) == AX179_TX_PAD_FLAG && b[512] == 0);
    CHECK(asix_ax179_tx(b, f, 1016, 1024) == 1025);
    /* QCTRL keeps the aggregate below our buffer at every speed */
    uint8_t q[5];
    uint16_t sr[3] = { AX179_PHYSR_GIGA, AX179_PHYSR_100, 0 };
    uint8_t ul[3] = { AX179_USB_SS, AX179_USB_HS, 0 };
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 3; j++) {
            asix_ax179_qctrl(sr[i], ul[j], q);
            CHECK(q[0] == 7 && (q[3] + 2u) * 1024 + 1536 <= AX179_RX_BUF_SIZE);
        }
    }
    CHECK(asix_ax179_medium(AX179_PHYSR_GIGA | AX179_PHYSR_FULL | AX179_PHYSR_LINK)
          == (AX179_MEDIUM_RECEIVE_EN | AX179_MEDIUM_TXFLOW_CTRLEN | AX179_MEDIUM_RXFLOW_CTRLEN | AX179_MEDIUM_GIGAMODE
              | AX179_MEDIUM_EN_125MHZ | AX179_MEDIUM_FULL_DUPLEX));
    CHECK(asix_ax179_medium(AX179_PHYSR_100) == (AX179_MEDIUM_RECEIVE_EN | AX179_MEDIUM_TXFLOW_CTRLEN
                                                 | AX179_MEDIUM_RXFLOW_CTRLEN | AX179_MEDIUM_PS));

    /* AX88772 RX: a stream of frames cut into transfers at every possible point */
    static uint8_t stream[8192];
    uint32_t sl = 0;
    uint32_t l772[5] = { 60, 1514, 61, 333, 1517 };
    for (int i = 0; i < 5; i++) {
        usb_put_le32(stream + sl, l772[i] | ((~l772[i] & 0xFFFF) << 16));
        frame_fill(stream + sl + 4, l772[i], (uint8_t)(20 + i));
        sl += 4 + l772[i];
        if (l772[i] & 1) {
            stream[sl++] = 0;
        }
    }
    static asix_ax772_rx_t rx;
    for (uint32_t cut = 1; cut < sl; cut += (cut < 80 ? 1 : 37)) {
        asix_ax772_rx_reset(&rx);
        memset(&st, 0, sizeof(st));
        pf_count = 0;
        /* even cuts only: the chip ends transfers on 2048 (even) or at the end of data */
        uint32_t c = cut & ~1u;
        if (c == 0) {
            continue;
        }
        int a = asix_ax772_rx(&rx, stream, c, pf_cb, NULL, &st);
        int bn = asix_ax772_rx(&rx, stream + c, sl - c, pf_cb, NULL, &st);
        CHECK(a >= 0 && bn >= 0 && pf_count == 5 && st.bad == 0);
        for (int i = 0; i < 5; i++) {
            uint32_t want = l772[i] > 1514 ? 1514 : l772[i];
            frame_fill(f, l772[i], (uint8_t)(20 + i));
            CHECK(pf_len[i] == want && memcmp(pf_data[i], f, want) == 0);
        }
    }
    /* bad header (complement wrong): the rest of the transfer dropped, the next transfer starts clean */
    asix_ax772_rx_reset(&rx);
    memset(&st, 0, sizeof(st));
    pf_count = 0;
    uint8_t bad[8] = { 60, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(asix_ax772_rx(&rx, bad, 8, pf_cb, NULL, &st) == -1 && st.bad == 1 && pf_count == 0);
    CHECK(asix_ax772_rx(&rx, stream, sl, pf_cb, NULL, &st) == 5);
    /* lost transfer in the middle of a frame: the partial frame is dropped, not glued to other bytes */
    asix_ax772_rx_reset(&rx);
    memset(&st, 0, sizeof(st));
    pf_count = 0;
    uint32_t first = 4 + 60 + 4 + 200; /* inside the 1514-byte frame */
    CHECK(asix_ax772_rx(&rx, stream, first, pf_cb, NULL, &st) == 1);
    CHECK(asix_ax772_rx(&rx, stream, sl, pf_cb, NULL, &st) == 5 && st.bad == 1 && pf_count == 6);
    /* AX88772 TX: header with its complement, 0xffff0000 when header + frame is a multiple of mps */
    frame_fill(f, 60, 3);
    CHECK(asix_ax772_tx(b, f, 60, 64) == 68 && usb_le32(b) == (60u | (0xFFC3u << 16)) && usb_le32(b + 64) == 0xFFFF0000u);
    CHECK(asix_ax772_tx(b, f, 100, 64) == 104 && memcmp(b + 4, f, 100) == 0);
    CHECK(asix_ax772_medium(AX772_ADVERTISE, 0x45E1) == (AX772_MEDIUM_AC | AX772_MEDIUM_RE | AX772_MEDIUM_PS
                                                         | AX772_MEDIUM_FD | AX772_MEDIUM_RFC | AX772_MEDIUM_TFC));
    CHECK(asix_ax772_medium(AX772_ADVERTISE, MII_ADV_10HALF) == (AX772_MEDIUM_AC | AX772_MEDIUM_RE));
    uint8_t mac0[6] = { 0 }, macff[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, macm[6] = { 1, 2, 3, 4, 5, 6 };
    uint8_t macok[6] = { 0x00, 0x0e, 0xc6, 1, 2, 3 };
    CHECK(!asix_mac_ok(mac0) && !asix_mac_ok(macff) && !asix_mac_ok(macm) && asix_mac_ok(macok));
    printf("asix framing: ok\n");
}

static void test_ax88179(void)
{
    model_opts_t o = { .ax_coalesce = 3 };
    bring_up(PROFILE_AX88179, &o);
    CHECK(usbnet_kind() == USBNET_AX88179 && !usbnet_is_up());
    ticks(12); /* PHY reset 500 ms + clock 200 ms, then the first link polls */
    CHECK(strcmp(usbnet_state_name(), "waiting-for-link") == 0);
    /* no cable: not a single bulk transfer, receiver off, TX refused */
    CHECK(model_bulk_in_submits() == 0 && model_ax_bulk_before_link() == 0 && model_pending_in_urbs() == 0);
    CHECK((model_ax_rx_ctl() & AX179_RX_CTL_START) == 0 && (model_ax_medium() & AX179_MEDIUM_RECEIVE_EN) == 0);
    uint8_t f[2048];
    frame_fill(f, 100, 1);
    CHECK(usbnet_tx(f, 100, NULL) == -1);
    CHECK(memcmp(model_ax_node_id(), model_mac(), 6) == 0 && usbnet_mac_source() == USBNET_MAC_DEVICE);
    check_status_page(false, "ASIX AX88179: no link (cable?), MAC 40:54:00:12:34:56");
    ticks(30);
    CHECK(model_ax_bulk_before_link() == 0 && R.link_events == 0);
    /* cable in: the interrupt endpoint says so, the PHY read confirms, medium + RX control, then bulk */
    model_set_link(true);
    model_run();
    CHECK(usbnet_is_up() && R.up && R.link_events == 1 && memcmp(R.mac, model_mac(), 6) == 0);
    CHECK(model_ax_bulk_before_link() == 0 && model_pending_in_urbs() == USBNET_RX_URBS);
    CHECK((model_ax_rx_ctl() & (AX179_RX_CTL_START | AX179_RX_CTL_PRO | AX179_RX_CTL_IPE)) == (AX179_RX_CTL_START | AX179_RX_CTL_PRO | AX179_RX_CTL_IPE));
    CHECK(model_ax_medium() & AX179_MEDIUM_GIGAMODE);
    CHECK(usbnet_promisc() == USBNET_PROMISC_ON);
    check_status_page(true, "ASIX AX88179: link up, MAC 40:54:00:12:34:56, 1 Gbit/s, promiscuous");
    /* frames in, three per transfer */
    uint32_t lens[5] = { 60, 1514, 61, 333, 1000 };
    model_hold_rx(true);
    for (int i = 0; i < 5; i++) {
        frame_fill(f, lens[i], (uint8_t)(30 + i));
        model_inject_frame(f, lens[i]);
    }
    model_hold_rx(false);
    model_run();
    CHECK(R.rx_count == 5 && R.last_rx_len == 1000 && memcmp(R.last_rx, f, 1000) == 0);
    CHECK(model_pending_in_urbs() == USBNET_RX_URBS);
    /* a malformed transfer: counted, the next one fine */
    uint8_t junk[16] = { 0 };
    usb_put_le32(junk + 12, 9 | 0xFFFFu << 16);
    model_ax_inject_raw(junk, 16);
    model_run();
    CHECK(usbnet_stats()->rx_bad > base.rx_bad && R.rx_count == 5);
    frame_fill(f, 200, 9);
    model_inject_frame(f, 200);
    model_run();
    CHECK(R.rx_count == 6 && R.last_rx_len == 200);
    /* frames out, with the pad case (504 + 8 = 512) */
    model_tx_clear();
    frame_fill(f, 100, 4);
    CHECK(usbnet_tx(f, 100, (void *)1) == 0);
    frame_fill(f, 504, 5);
    CHECK(usbnet_tx(f, 504, (void *)2) == 0);
    model_run();
    uint32_t len;
    CHECK(model_tx_count() == 2 && model_ax_tx_bad() == 0);
    const uint8_t *g = model_tx_frame(1, &len);
    CHECK(len == 504 && memcmp(g, f, 504) == 0 && R.tx_done_count == 2);
    /* cable out: link down, receiver stopped, TX refused, no new bulk transfers */
    int submits = model_bulk_in_submits();
    model_set_link(false);
    model_run();
    CHECK(!usbnet_is_up() && !R.up && R.link_events == 2);
    CHECK((model_ax_rx_ctl() & AX179_RX_CTL_START) == 0 && usbnet_tx(f, 100, NULL) == -1);
    ticks(20);
    CHECK(model_bulk_in_submits() == submits && model_ax_bulk_before_link() == 0);
    check_status_page(false, "no link");
    /* and in again, found by polling alone this time (interrupt silent) */
    model_set_link(true);
    ticks(1);
    CHECK(usbnet_is_up() && R.link_events == 3 && model_ax_bulk_before_link() == 0);
    frame_fill(f, 300, 7);
    model_inject_frame(f, 300);
    model_run();
    CHECK(R.last_rx_len == 300 && memcmp(R.last_rx, f, 300) == 0);
    model_detach();
    CHECK(!usbnet_is_up() && R.link_events == 4 && usbnet_kind() == USBNET_NONE);
    printf("ax88179: ok\n");
}

static void test_ax88179_faults(void)
{
    /* no PHY answers: failed before any bulk transfer, the reason on the page */
    model_opts_t o = { .ax_phy_dead = true, .ax_link_at_attach = true };
    bring_up(PROFILE_AX88179, &o);
    ticks(12);
    CHECK(strcmp(usbnet_state_name(), "failed") == 0 && model_bulk_in_submits() == 0 && R.link_events == 0);
    check_status_page(false, "ASIX AX88179: failed: PHY does not answer");
    model_detach();
    /* a short MAC read: failed */
    model_opts_t o2 = { .ax_short_mac = true, .ax_link_at_attach = true };
    bring_up(PROFILE_AX88179, &o2);
    ticks(12);
    CHECK(strcmp(usbnet_state_name(), "failed") == 0 && model_bulk_in_submits() == 0);
    check_status_page(false, "failed: short answer to a register read");
    model_detach();
    /* a zero MAC: the fallback goes into NODE_ID, up with the cable in from the start, 100 Mbit/s */
    model_opts_t o3 = { .ax_zero_mac = true, .ax_link_at_attach = true, .ax_speed100 = true, .ax_int_silent = true };
    bring_up(PROFILE_AX88179, &o3);
    ticks(10);
    CHECK(usbnet_is_up() && usbnet_mac_source() == USBNET_MAC_FALLBACK && R.mac[0] == 0x02);
    CHECK(memcmp(model_ax_node_id(), R.mac, 6) == 0 && model_ax_bulk_before_link() == 0);
    CHECK((model_ax_medium() & (AX179_MEDIUM_PS | AX179_MEDIUM_GIGAMODE)) == AX179_MEDIUM_PS);
    check_status_page(true, "100 Mbit/s");
    model_detach();
    /* an ASIX model not in the table: not bound, no transfer, the page says why */
    memset(&R, 0, sizeof(R));
    model_reset(PROFILE_ASIX_UNKNOWN, NULL);
    CHECK(!model_attach());
    model_run();
    CHECK(model_control_count() == 0 && model_config() == 0);
    check_status_page(false, "no USB network adapter: 0b95:7e99 unknown ASIX adapter model: not supported");
    model_detach();
    model_reset(PROFILE_RTL_VENDOR_ONLY, NULL);
    CHECK(!model_attach());
    check_status_page(false, "17ef:7205 Realtek adapter without CDC-ECM: not supported yet");
    model_detach();
    /* AX88179A with ECM: the ECM path, as any CDC adapter */
    model_opts_t o4 = { .ax_link_at_attach = true };
    bring_up(PROFILE_AX88179A_CDC, &o4);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_ECM && model_config() == 2);
    model_detach();
    printf("ax88179 faults: ok\n");
}

static void test_ax88772(void)
{
    model_opts_t o = { .ax_link_at_attach = true };
    bring_up(PROFILE_AX88772, &o);
    ticks(10);
    CHECK(usbnet_is_up() && usbnet_kind() == USBNET_AX88772 && R.link_events == 1);
    CHECK(memcmp(R.mac, model_mac(), 6) == 0 && model_ax_bulk_before_link() == 0);
    CHECK((model_ax_rx_ctl() & (AX772_RX_CTL_SO | AX772_RX_CTL_PRO)) == (AX772_RX_CTL_SO | AX772_RX_CTL_PRO));
    CHECK((model_ax_medium() & (AX772_MEDIUM_PS | AX772_MEDIUM_FD | AX772_MEDIUM_RE))
          == (AX772_MEDIUM_PS | AX772_MEDIUM_FD | AX772_MEDIUM_RE));
    check_status_page(true, "ASIX AX88772: link up, MAC 40:54:00:12:34:56, 100 Mbit/s");
    /* many frames: the stream crosses 2048-byte transfers inside frames and headers */
    uint8_t f[2048];
    model_hold_rx(true);
    uint32_t total = 0;
    for (int i = 0; i < 12; i++) {
        uint32_t l = 60 + (uint32_t)i * 131;
        frame_fill(f, l, (uint8_t)i);
        model_inject_frame(f, l);
        total += l;
    }
    model_hold_rx(false);
    model_run();
    CHECK(R.rx_count == 12 && R.rx_bytes == total && R.last_rx_len == 60 + 11 * 131 && memcmp(R.last_rx, f, R.last_rx_len) == 0);
    CHECK(usbnet_stats()->rx_bad == base.rx_bad);
    /* TX, the pad case at 512: 508 + 4 */
    model_tx_clear();
    frame_fill(f, 508, 3);
    CHECK(usbnet_tx(f, 508, NULL) == 0);
    frame_fill(f, 61, 4);
    CHECK(usbnet_tx(f, 61, NULL) == 0);
    model_run();
    uint32_t len;
    CHECK(model_tx_count() == 2 && model_ax_tx_bad() == 0 && model_tx_frame(1, &len) && len == 61);
    /* link down and up */
    model_set_link(false);
    model_run();
    CHECK(!usbnet_is_up() && (model_ax_rx_ctl() & AX772_RX_CTL_SO) == 0);
    model_set_link(true);
    model_run();
    CHECK(usbnet_is_up() && R.link_events == 3 && model_ax_bulk_before_link() == 0);
    model_detach();
    printf("ax88772: ok\n");
}

static void test_ax88772_variants(void)
{
    /* AX88772B: MAC from the EEPROM, written into NODE_ID */
    model_opts_t o = { .ax_link_at_attach = true };
    bring_up(PROFILE_AX88772B, &o);
    ticks(10);
    CHECK(usbnet_is_up() && memcmp(R.mac, model_mac(), 6) == 0 && memcmp(model_ax_node_id(), model_mac(), 6) == 0);
    model_detach();
    /* Apple USB Ethernet Adapter, full speed 64: the pad case at 60 + 4; the partner at 10 Mbit/s half */
    model_opts_t o2 = { .ax_speed100 = true };
    bring_up(PROFILE_APPLE_AX88772, &o2);
    ticks(10);
    CHECK(strcmp(usbnet_state_name(), "waiting-for-link") == 0 && model_bulk_in_submits() == 0);
    model_set_link(true);
    model_run();
    CHECK(usbnet_is_up() && (model_ax_medium() & (AX772_MEDIUM_PS | AX772_MEDIUM_FD)) == 0);
    check_status_page(true, "10 Mbit/s half duplex");
    uint8_t f[128];
    frame_fill(f, 60, 1);
    model_tx_clear();
    CHECK(usbnet_tx(f, 60, NULL) == 0);
    model_run();
    uint32_t len;
    CHECK(model_tx_count() == 1 && model_ax_tx_bad() == 0 && model_tx_frame(0, &len) && len == 60);
    model_detach();
    /* an external PHY: refused before any bulk transfer */
    model_opts_t o3 = { .ax_external_phy = true, .ax_link_at_attach = true };
    bring_up(PROFILE_AX88772, &o3);
    ticks(10);
    CHECK(strcmp(usbnet_state_name(), "failed") == 0 && model_bulk_in_submits() == 0);
    check_status_page(false, "ASIX AX88772: failed: external PHY: not supported");
    model_detach();
    /* the next good adapter binds after a failed one is gone */
    bring_up(PROFILE_QEMU_USBNET, NULL);
    CHECK(usbnet_is_up() && usbnet_kind() != USBNET_NONE);
    model_detach();
    printf("ax88772 variants: ok\n");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_desc_iter();
    test_rndis_msgs();
    usbnet_init(&ops, NULL, USBNET_PREFER_ECM);
    test_match();
    test_ecm_qemu();
    test_ecm_rtl8153();
    test_ecm_no_mac_string();
    test_rndis_qemu();
    test_rndis_android();
    test_rndis_no_answer();
    test_promisc_refused();
    test_rx_stall();
    test_mtp_then_tether();
    test_match_vendor();
    test_asix_framing();
    test_ax88179();
    test_ax88179_faults();
    test_ax88772();
    test_ax88772_variants();
    printf("usbnet host test: PASS (%d checks)\n", checks);
    return 0;
}
