/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usb_test: the PD of the QEMU stand — two class drivers over usb/usbh.h on top of the xHCI host library
 * (usb/xhci.c linked into this PD):
 *   hid_kbd   HID boot keyboard (3/1/1): SET_CONFIGURATION, SET_PROTOCOL(boot), one interrupt IN armed
 *             (completes on a key press: not expected in the automated run);
 *   ecm_test  CDC-ECM (2/6): SET_CONFIGURATION, SET_INTERFACE(data, alt with endpoints), bulk OUT of an ARP
 *             request for 10.0.2.2, bulk IN; the reply from QEMU's slirp prints "USBT|ecm: ARP reply ...".
 * Both read the manufacturer string first (a control transfer through the API). Lines USBT|... are what
 * scripts/usb/steps/qemu.json expects.
 */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include <sddf/util/printf.h>
#include <sddf/timer/config.h>
#include <sddf/timer/client.h>
#include "usbh.h"
#include "hid_kbd.h"

#define LOG(...) sddf_printf("USBT|" __VA_ARGS__)

__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;   /* xhci.c uses it via extern */

static unsigned attached, expected = 2, done_count;

static void print_descriptors(usbh_dev_t dev, uint8_t speed, const uint8_t *dd, const uint8_t *const *cfg,
                              const uint16_t *cfg_len, uint8_t ncfg)
{
    LOG("dev %u: %02x%02x:%02x%02x USB %x.%02x class %02x/%02x/%02x %u config(s), speed %u\n", dev, dd[9], dd[8],
        dd[11], dd[10], dd[3], dd[2], dd[4], dd[5], dd[6], ncfg, speed);
    for (uint8_t ci = 0; ci < ncfg; ci++) {
        const uint8_t *c = cfg[ci], *end = c + cfg_len[ci];
        LOG("dev %u: config %u: %u interface(s), %u bytes, attributes 0x%02x\n", dev, c[5], c[4], cfg_len[ci], c[7]);
        const uint8_t *q = c + c[0];
        while (q + 2 <= end && q[0] >= 2 && q + q[0] <= end) {
            if (q[1] == USB_DT_INTERFACE && q[0] >= 9) {
                LOG("dev %u:   interface %u alt %u class %02x/%02x/%02x, %u endpoint(s)\n", dev, q[2], q[3], q[5], q[6], q[7], q[4]);
            } else if (q[1] == USB_DT_ENDPOINT && q[0] >= 7) {
                static const char *types[] = { "control", "isoch", "bulk", "interrupt" };
                LOG("dev %u:     endpoint 0x%02x %s %s mps %u interval %u\n", dev, q[2], types[q[3] & 3],
                    (q[2] & 0x80) ? "in" : "out", (q[4] | (q[5] << 8)) & 0x7FF, q[6]);
            } else if (q[1] == 0x24 && q[0] >= 13 && q[2] == 0x0F) {
                LOG("dev %u:   CDC Ethernet: MAC string index %u, max segment %u\n", dev, q[3], q[8] | (q[9] << 8));
            }
            q += q[0];
        }
    }
}

/* find (iface, alt) with interface class `cls` (subclass `sub` unless 0xFF) and at least `min_eps` endpoints;
 * fills the first bulk/interrupt endpoints found */
typedef struct func {
    bool found;
    uint8_t cfg_value, iface, alt, ep_in, ep_out, ep_intr;
    uint16_t mps_in, mps_intr;
} func_t;

static func_t find_function(const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg, uint8_t cls, uint8_t sub,
                            uint8_t data_cls, uint8_t min_eps)
{
    func_t f = { 0 };
    for (uint8_t ci = 0; ci < ncfg && !f.found; ci++) {
        const uint8_t *c = cfg[ci], *end = c + cfg_len[ci], *q = c + c[0];
        bool match = false, take = false;
        while (q + 2 <= end && q[0] >= 2 && q + q[0] <= end) {
            if (q[1] == USB_DT_INTERFACE && q[0] >= 9) {
                if (q[5] == cls && (sub == 0xFF || q[6] == sub)) {
                    match = true;
                    f.cfg_value = c[5];
                    if (data_cls == 0) {
                        f.iface = q[2];
                        f.alt = q[3];
                    }
                }
                take = match && ((data_cls == 0 && q[5] == cls) || (data_cls && q[5] == data_cls && q[4] >= min_eps));
                if (take && data_cls) {
                    f.iface = q[2];
                    f.alt = q[3];
                }
            } else if (q[1] == USB_DT_ENDPOINT && q[0] >= 7 && take) {
                uint16_t mps = (q[4] | (q[5] << 8)) & 0x7FF;
                if ((q[3] & 3) == 2) {
                    if (q[2] & 0x80) {
                        f.ep_in = q[2];
                        f.mps_in = mps;
                    } else {
                        f.ep_out = q[2];
                    }
                } else if ((q[3] & 3) == 3 && (q[2] & 0x80)) {
                    f.ep_intr = q[2];
                    f.mps_intr = mps;
                }
                f.found = match;
            }
            q += q[0];
        }
    }
    return f;
}

static void check_done(const char *who)
{
    done_count++;
    LOG("%s: checks done (%u of %u)\n", who, done_count, expected);
    if (done_count == expected) {   /* once; re-plugged devices count further */
        LOG("all checks done\n");
    }
}

static void attached_one(void)
{
    attached++;
    if (attached == expected) {
        LOG("attached %u devices\n", attached);
    }
}

/* ---- control transfer helper: manufacturer string ---------------------------------------------- */
static void get_string(usbh_dev_t dev, const uint8_t *dd, usbh_buf_t buf, usbh_cb_t cb, void *cookie)
{
    uint8_t idx = dd[14] ? dd[14] : dd[15];
    usb_setup_t st = { .bmRequestType = USB_DIR_IN | USB_RECIP_DEVICE, .bRequest = USB_REQ_GET_DESCRIPTOR,
                       .wValue = (USB_DT_STRING << 8) | idx, .wIndex = 0x0409, .wLength = 64 };
    int r = usbh_control(dev, &st, buf, cb, cookie);
    if (r != USBH_OK) {
        LOG("dev %u: usbh_control refused: %d\n", dev, r);
    }
}

static void log_string(usbh_dev_t dev, const uint8_t *b, int status, uint32_t actual)
{
    if (status == USBH_OK && actual >= 2) {
        char s[64];
        uint32_t n = 0;
        for (uint32_t i = 2; i + 1 < actual && n < 63; i += 2) {
            s[n++] = b[i] < 0x80 ? (char)b[i] : '?';
        }
        s[n] = 0;
        LOG("dev %u: control transfer ok: string descriptor %u bytes: \"%s\"\n", dev, actual, s);
    } else {
        LOG("dev %u: control transfer (string) failed: status %d actual %u\n", dev, status, actual);
    }
}

/* ---- the product HID keyboard driver (usb/hid_kbd.c): log its events ------------------------------- */
static void key_event(const hid_key_event_t *ev, void *cookie)
{
    switch (ev->kind) {
    case HID_KBD_ATTACHED:
        LOG("kbd %u attached (%u keyboard(s))\n", ev->kbd, hid_kbd_count());
        attached_one();
        check_done("kbd");
        break;
    case HID_KBD_DETACHED:
        LOG("detach: hid_kbd %u\n", ev->kbd);
        if (attached) {
            attached--;
        }
        break;
    case HID_KBD_KEY: {
        char a[8];
        if (ev->ascii >= ' ' && ev->ascii < 127) {
            a[0] = '\''; a[1] = ev->ascii; a[2] = '\''; a[3] = 0;
        } else if (ev->ascii) {
            a[0] = '\\'; a[1] = 'x'; a[2] = "0123456789abcdef"[(ev->ascii >> 4) & 15]; a[3] = "0123456789abcdef"[ev->ascii & 15]; a[4] = 0;
        } else {
            a[0] = '-'; a[1] = 0;
        }
        LOG("key: usage 0x%02x %s mods 0x%02x %s%s\n", ev->usage, a, ev->modifiers, ev->pressed ? "pressed" : "released",
            ev->caps_lock ? " (caps)" : "");
        break;
    }
    }
}

/* ---- ecm_test ------------------------------------------------------------------------------------ */
static struct {
    usbh_dev_t dev;
    func_t f;
    usbh_buf_t out, in;
    uint8_t mac[6];
    int reads;
} ecm;

static void write_arp(uint8_t *b, const uint8_t mac[6])
{
    static const uint8_t ip_src[4] = { 10, 0, 2, 15 }, ip_dst[4] = { 10, 0, 2, 2 };
    for (int i = 0; i < 6; i++) {
        b[i] = 0xFF;
        b[6 + i] = mac[i];
        b[22 + i] = mac[i];
        b[32 + i] = 0;
    }
    b[12] = 0x08; b[13] = 0x06;
    b[14] = 0; b[15] = 1;
    b[16] = 0x08; b[17] = 0;
    b[18] = 6; b[19] = 4;
    b[20] = 0; b[21] = 1;
    for (int i = 0; i < 4; i++) {
        b[28 + i] = ip_src[i];
        b[38 + i] = ip_dst[i];
    }
    for (int i = 42; i < 60; i++) {
        b[i] = 0;
    }
}

static void ecm_clear_halt_cb(void *cookie, int status, uint32_t actual)
{
    LOG("ecm: clear_halt status %d\n", status);
    check_done("ecm");
}

static void ecm_cancel_cb(void *cookie, int status, uint32_t actual)
{
    /* the bulk IN armed just before usbh_cancel(): USBH_CANCELLED unless slirp sent a frame first */
    LOG("ecm: cancel: callback status %d actual %u\n", status, actual);
    if (!ecm.dev) {
        return;
    }
    int r = usbh_clear_halt(ecm.dev, ecm.f.ep_in, ecm_clear_halt_cb, NULL);
    if (r != USBH_OK) {
        LOG("ecm: usbh_clear_halt refused: %d\n", r);
        check_done("ecm");
    }
}

static void ecm_in_cb(void *cookie, int status, uint32_t actual)
{
    const uint8_t *in = ecm.in.vaddr;
    LOG("ecm: bulk IN status %d actual %u\n", status, actual);
    if (status == USBH_OK && actual >= 42 && in[12] == 0x08 && in[13] == 0x06 && in[21] == 2) {
        LOG("ecm: ARP reply from %u.%u.%u.%u is at %02x:%02x:%02x:%02x:%02x:%02x\n", in[28], in[29], in[30], in[31],
            in[22], in[23], in[24], in[25], in[26], in[27]);
        /* API check: arm a bulk IN nothing will answer, cancel it from this callback, then clear_halt */
        int r = usbh_bulk(ecm.dev, ecm.f.ep_in, ecm.in, 1536, 0, ecm_cancel_cb, NULL);
        int c = usbh_cancel(ecm.dev, ecm.f.ep_in);
        LOG("ecm: cancel: bulk armed (%d), usbh_cancel -> %d\n", r, c);
    } else if (status == USBH_OK && ++ecm.reads < 8) {
        usbh_bulk(ecm.dev, ecm.f.ep_in, ecm.in, 1536, 0, ecm_in_cb, NULL);   /* something else (ICMPv6?), again */
    } else {
        check_done("ecm");
    }
}

static void ecm_out_cb(void *cookie, int status, uint32_t actual)
{
    LOG("ecm: bulk OUT 60 bytes (ARP who-has 10.0.2.2) status %d actual %u\n", status, actual);
    if (status != USBH_OK) {
        check_done("ecm");
        return;
    }
    usbh_bulk(ecm.dev, ecm.f.ep_in, ecm.in, 1536, 0, ecm_in_cb, NULL);
}

static void ecm_iface_cb(void *cookie, int status, uint32_t actual)
{
    LOG("ecm: SET_INTERFACE(%u, alt %u) status %d, bulk in 0x%02x mps %u out 0x%02x mps %u\n", ecm.f.iface, ecm.f.alt,
        status, ecm.f.ep_in, usbh_ep_max_packet(ecm.dev, ecm.f.ep_in), ecm.f.ep_out, usbh_ep_max_packet(ecm.dev, ecm.f.ep_out));
    if (status != USBH_OK) {
        check_done("ecm");
        return;
    }
    write_arp(ecm.out.vaddr, ecm.mac);
    usbh_bulk(ecm.dev, ecm.f.ep_out, ecm.out, 60, USBH_F_ZLP, ecm_out_cb, NULL);
}

static void ecm_config_cb(void *cookie, int status, uint32_t actual)
{
    LOG("ecm: SET_CONFIGURATION(%u) status %d\n", ecm.f.cfg_value, status);
    if (status != USBH_OK) {
        check_done("ecm");
        return;
    }
    usbh_set_interface(ecm.dev, ecm.f.iface, ecm.f.alt, ecm_iface_cb, NULL);
}

static void ecm_string_cb(void *cookie, int status, uint32_t actual)
{
    log_string(ecm.dev, ecm.in.vaddr, status, actual);
    usbh_set_configuration(ecm.dev, ecm.f.cfg_value, ecm_config_cb, NULL);
}

static bool ecm_probe(usbh_dev_t dev, const uint8_t *dd, const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg)
{
    uint8_t speed = usbh_dev_speed(dev);
    /* control interface 2/6 (ECM), data interface class 0x0A with 2 endpoints (alt with bulk pair) */
    func_t f = find_function(cfg, cfg_len, ncfg, 2, 6, 0x0A, 2);
    if (!f.found || !f.ep_in || !f.ep_out || ecm.dev) {
        return false;
    }
    ecm.dev = dev;
    ecm.f = f;
    ecm.reads = 0;
    LOG("attach: ecm_test takes device %u (speed %u)\n", dev, speed);
    print_descriptors(dev, speed, dd, cfg, cfg_len, ncfg);
    attached_one();
    if (!ecm.out.vaddr) {
        ecm.out = usbh_dma_alloc(2048);
        ecm.in = usbh_dma_alloc(2048);
    }
    static const uint8_t mac[6] = { 0x02, 0x55, 0x4e, 0x4f, 0x00, 0x01 };
    for (int i = 0; i < 6; i++) {
        ecm.mac[i] = mac[i];
    }
    get_string(dev, dd, ecm.in, ecm_string_cb, NULL);
    return true;
}

static void ecm_disconnected(usbh_dev_t dev)
{
    LOG("detach: ecm_test device %u\n", dev);
    ecm.dev = 0;
    if (attached) {
        attached--;
    }
}

static const usbh_class_driver_t ecm_test = { .name = "ecm_test", .probe = ecm_probe, .disconnected = ecm_disconnected };

#ifndef USBT_FILES
/* ---- msc_test: bulk-only mass storage (SCSI INQUIRY) — the SuperSpeed path with QEMU usb-storage ------- */
static struct {
    usbh_dev_t dev;
    func_t f;
    usbh_buf_t cbw, data, csw;
} msc;

static void msc_csw_cb(void *cookie, int status, uint32_t actual)
{
    const uint8_t *c = msc.csw.vaddr, *d = msc.data.vaddr;
    bool ok = status == USBH_OK && actual == 13 && c[0] == 'U' && c[1] == 'S' && c[2] == 'B' && c[3] == 'S' && c[12] == 0;
    LOG("msc: CSW status %d actual %u signature %c%c%c%c tag %02x%02x%02x%02x residue %u csw status %u\n", status, actual,
        c[0], c[1], c[2], c[3], c[7], c[6], c[5], c[4], c[8] | (c[9] << 8), c[12]);
    if (ok) {
        char vendor[9], product[17];
        for (int i = 0; i < 8; i++) {
            vendor[i] = d[8 + i] >= ' ' ? d[8 + i] : '.';
        }
        for (int i = 0; i < 16; i++) {
            product[i] = d[16 + i] >= ' ' ? d[16 + i] : '.';
        }
        vendor[8] = product[16] = 0;
        LOG("msc: INQUIRY type %u vendor \"%s\" product \"%s\" ok\n", d[0] & 0x1F, vendor, product);
    }
    check_done("msc");
}

static void msc_data_cb(void *cookie, int status, uint32_t actual)
{
    LOG("msc: INQUIRY data IN status %d actual %u\n", status, actual);
    if (status != USBH_OK) {
        check_done("msc");
        return;
    }
    usbh_bulk(msc.dev, msc.f.ep_in, msc.csw, 13, 0, msc_csw_cb, NULL);
}

static void msc_cbw_cb(void *cookie, int status, uint32_t actual)
{
    LOG("msc: CBW OUT status %d actual %u\n", status, actual);
    if (status != USBH_OK) {
        check_done("msc");
        return;
    }
    usbh_bulk(msc.dev, msc.f.ep_in, msc.data, 36, 0, msc_data_cb, NULL);
}

static void msc_config_cb(void *cookie, int status, uint32_t actual)
{
    LOG("msc: set_configuration(%u) status %d; ep in 0x%02x mps %u, ep out 0x%02x mps %u\n", msc.f.cfg_value, status,
        msc.f.ep_in, usbh_ep_max_packet(msc.dev, msc.f.ep_in), msc.f.ep_out, usbh_ep_max_packet(msc.dev, msc.f.ep_out));
    if (status != USBH_OK) {
        check_done("msc");
        return;
    }
    uint8_t *b = msc.cbw.vaddr;
    for (int i = 0; i < 31; i++) {
        b[i] = 0;
    }
    b[0] = 'U'; b[1] = 'S'; b[2] = 'B'; b[3] = 'C';        /* dCBWSignature */
    b[4] = 0x11; b[5] = 0x22; b[6] = 0x33; b[7] = 0x44;    /* dCBWTag */
    b[8] = 36;                                             /* dCBWDataTransferLength */
    b[12] = 0x80;                                          /* bmCBWFlags: data IN */
    b[13] = 0;                                             /* LUN */
    b[14] = 6;                                             /* bCBWCBLength */
    b[15] = 0x12; b[19] = 36;                              /* INQUIRY, allocation length 36 */
    usbh_bulk(msc.dev, msc.f.ep_out, msc.cbw, 31, 0, msc_cbw_cb, NULL);
}

static bool msc_probe(usbh_dev_t dev, const uint8_t *dd, const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg)
{
    uint8_t speed = usbh_dev_speed(dev);
    func_t f = find_function(cfg, cfg_len, ncfg, 8, 6, 0, 2);   /* mass storage, SCSI transparent */
    if (!f.found || !f.ep_in || !f.ep_out || msc.dev) {
        return false;
    }
    msc.dev = dev;
    msc.f = f;
    LOG("attach: msc_test takes device %u (speed %u%s)\n", dev, speed, speed == USBH_SPEED_SUPER ? ", SuperSpeed" : "");
    print_descriptors(dev, speed, dd, cfg, cfg_len, ncfg);
    attached_one();
    if (!msc.cbw.vaddr) {
        msc.cbw = usbh_dma_alloc(64);
        msc.data = usbh_dma_alloc(1024);
        msc.csw = usbh_dma_alloc(64);
    }
    int r = usbh_set_configuration(dev, f.cfg_value, msc_config_cb, NULL);
    if (r != USBH_OK) {
        LOG("msc: usbh_set_configuration refused: %d\n", r);
        check_done("msc");
    }
    return true;
}

static void msc_disconnected(usbh_dev_t dev)
{
    LOG("detach: msc_test device %u\n", dev);
    msc.dev = 0;
    if (attached) {
        attached--;
    }
}

static const usbh_class_driver_t msc_test = { .name = "msc_test", .probe = msc_probe, .disconnected = msc_disconnected };
#endif

#ifdef USBT_FILES
/* ---- files stand (make usb-qemu-files, docs/V4_USB_FILES.md step 2): the real mass storage class driver (usb/msc.c)
 * behind usb/files.c on a QEMU usb-storage disk with a GPT and a UNO-FILES partition (scripts/usb/files_disk.sh, the
 * GUID in USBT_FILES_GUID). From the timer tick at the top level: the layer brings the stick up, then the test writes
 * files and pokes the guard; the host checks the image afterwards (scripts/usb/files_check.sh). ---------------- */
#include "files.h"
#include "files_ring.h"
#include "msc.h"
/* the GUID comes unquoted on the command line (-DUSBT_FILES_GUID=8-4-4-4-12: three shells deep, quotes do not survive) */
#define USBT_STR_(x) #x
#define USBT_STR(x) USBT_STR_(x)
static usb_files_config_t files_cfg;
static uint8_t files_buf[100000];
static unsigned files_step;
/* step 5: the UFL1 ring with the test playing the broker — a header and 64 KiB of data in this PD's own memory */
#define RING_DATA (64u << 10)
static uint8_t __attribute__((aligned(4096))) ring_region[UFL1_HDR_SIZE + RING_DATA];
static volatile struct ufl1_hdr *const rh = (volatile struct ufl1_hdr *)ring_region;
static unsigned ring_notifies;

static void ring_notify(void)
{
    ring_notifies++;
}

/* the broker's side of a request: fields, data, then req_seq (release) */
static void ring_request(uint32_t seq, uint32_t type, const char *name, uint32_t len)
{
    rh->req_type = type;
    rh->req_len = len;
    size_t i = 0;
    for (; name[i] && i < UFL1_REQ_NAME - 1; i++) {
        rh->req_name[i] = name[i];
    }
    for (; i < UFL1_REQ_NAME; i++) {
        rh->req_name[i] = 0;
    }
    __atomic_store_n(&rh->req_seq, seq, __ATOMIC_RELEASE);
}

static bool ring_answered(uint32_t seq)
{
    return __atomic_load_n(&rh->resp_seq, __ATOMIC_ACQUIRE) == seq;
}

static uint64_t files_now_ns(void)
{
    return sddf_timer_time_now(timer_config.driver_id);
}

static void files_stand_init(void)
{
    for (int i = 0; i < 8; i++) {
        files_cfg.magic[i] = USB_FILES_CONFIG_MAGIC[i];
    }
    if (lba_guard_parse_guid(USBT_STR(USBT_FILES_GUID), files_cfg.guid) != 0) {
        LOG("files: bad USBT_FILES_GUID\n");
        return;
    }
    files_init(&files_cfg, files_now_ns);
    files_ring_attach(ring_region, sizeof ring_region, ring_notify);
    LOG("files: ring attached magic 0x%x v%u state 0x%x off %u notifies %u\n", rh->magic, rh->version, rh->state, rh->off_reason,
        ring_notifies);
}

static void files_stand_step(void)
{
    if (files_tick()) {
        LOG("files: state 0x%x off %u free %u KiB: %s\n", files_state(), files_off_reason(), files_free_kib(), files_why());
    }
    if (!(files_state() & FILES_ST_READY) || files_step > 9) {
        return;
    }
    char final[FILES_FINAL_LEN];
    int r;
    switch (files_step++) {
    case 0: {
        /* the guard: every write outside the partition is refused before it reaches the device */
        const lba_guard_t *g = files_guard();
        blkdev_t *gd = (blkdev_t *)&g->dev;
        uint8_t zero[512] = { 0 };
        int r0 = gd->write(gd, 0, 1, zero), r1 = gd->write(gd, 1, 1, zero), r2 = gd->write(gd, g->first - 1, 1, zero),
            r3 = gd->write(gd, g->last + 1, 1, zero), r4 = gd->write(gd, g->last, 2, zero);
        LOG("files: guard LBA %lu..%lu refused outside writes %d %d %d %d %d (refused %u, allowed %u)\n", (unsigned long)g->first,
            (unsigned long)g->last, r0, r1, r2, r3, r4, g->refused, g->allowed);
        break;
    }
    case 1:
        for (unsigned i = 0; i < sizeof files_buf; i++) {
            files_buf[i] = (uint8_t)(i * 7 + 1);
        }
        r = files_write("stand", "txt", files_buf, sizeof files_buf, final);
        LOG("files: write 1 stand.txt %u bytes: %d as \"%s\", free %u KiB\n", (unsigned)sizeof files_buf, r, final, files_free_kib());
        break;
    case 2:
        for (unsigned i = 0; i < 4096; i++) {
            files_buf[i] = (uint8_t)('A' + i % 26);
        }
        r = files_write("stand", "txt", files_buf, 4096, final);
        LOG("files: write 2 stand.txt 4096 bytes: %d as \"%s\", free %u KiB\n", r, final, files_free_kib());
        break;
    case 3: {
        static const char html[] = "<html><body><p>UNO files stand</p></body></html>\n";
        r = files_write("report", "html", (const uint8_t *)html, sizeof html - 1, final);
        LOG("files: write 3 report.html %u bytes: %d as \"%s\"\n", (unsigned)(sizeof html - 1), r, final);
        int rn = files_write("bad name!", "txt", files_buf, 1, final);
        int rx = files_write("x", "exe", files_buf, 1, final);
        int rb = files_write("big", "png", NULL, FILES_FILE_MAX + 1, final);
        const msc_stats_t *st = msc_stats();
        LOG("files: refusals name %d ext %d size %d; msc commands %u reads %u writes %u flushes %u sectors read %u written %u stalls %u resets %u\n",
            rn, rx, rb, st->commands, st->reads, st->writes, st->flushes, st->sectors_read, st->sectors_written, st->stalls, st->resets);
        break;
    }
    /* ---- the ring, the test as the broker: one request per tick, the answer is read on the next (files_tick served it) */
    case 4:
        LOG("files: ring published state 0x%x free %u KiB off %u (notifies so far %u)\n", rh->state, rh->free_kib, rh->off_reason,
            ring_notifies);
        for (unsigned i = 0; i < 30000; i++) {
            ring_region[UFL1_HDR_SIZE + i] = (uint8_t)(i * 3 + 7);
        }
        ring_request(1, UFL1_T_TXT, "ring.txt", 30000);
        break;
    case 5:
        LOG("files: ring request 1 ring.txt 30000 bytes -> answered %d status %u as \"%s\" (served %u, notifies %u)\n", ring_answered(1),
            rh->resp_status, (const char *)rh->resp_name, files_ring_served(), ring_notifies);
        ring_request(2, UFL1_T_TXT, "bad name!.txt", 10);
        break;
    case 6:
        LOG("files: ring request 2 bad name -> answered %d status %u\n", ring_answered(2), rh->resp_status);
        ring_request(3, UFL1_T_PNG, "shot.txt", 10);   /* the extension disagrees with the type */
        break;
    case 7:
        LOG("files: ring request 3 type/extension mismatch -> answered %d status %u\n", ring_answered(3), rh->resp_status);
        ring_request(4, UFL1_T_HTML, "huge.html", RING_DATA + 1);   /* more than the ring's data */
        break;
    case 8:
        LOG("files: ring request 4 over the ring's data -> answered %d status %u\n", ring_answered(4), rh->resp_status);
        ring_request(5, 9, "odd.txt", 10);   /* no such type */
        break;
    case 9:
        LOG("files: ring request 5 unknown type -> answered %d status %u; ring served %u, state 0x%x free %u KiB\n", ring_answered(5),
            rh->resp_status, files_ring_served(), rh->state, rh->free_kib);
        LOG("files: checks done\n");
        break;
    }
}
#endif

/* ---- PD ------------------------------------------------------------------------------------------- */
#define POLL_NS 10000000ull   /* the host's event ring, when it has no interrupt */

void init(void)
{
    LOG("usb PD started: class drivers hid_kbd, ecm_test, msc_test; usbh interface in-PD\n");
    hid_kbd_register(key_event, NULL);
    usbh_register_class(&ecm_test);
#ifdef USBT_FILES
    files_stand_init();   /* the real msc class driver, through files.c */
#else
    usbh_register_class(&msc_test);
#endif
    usbh_init();
    /* a host without an interrupt (USB_IRQ=none, USB_CFG_IOPORT=none) is polled from the timer */
    if (usbh_polling()) {
        LOG("polling the host every %u ms\n", (unsigned)(POLL_NS / 1000000));
        sddf_timer_set_timeout(timer_config.driver_id, POLL_NS);
    }
}

void notified(microkit_channel ch)
{
    if (usbh_notified(ch)) {
        return;
    }
    if (ch == timer_config.driver_id) {
        if (usbh_polling()) {
            usbh_poll();
#ifdef USBT_FILES
            files_stand_step();
#endif
            sddf_timer_set_timeout(timer_config.driver_id, POLL_NS);
        }
        return;
    }
    LOG("notification on unknown channel %u\n", ch);
}
