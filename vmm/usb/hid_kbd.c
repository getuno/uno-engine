/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * hid_kbd.c — USB HID boot-protocol keyboard over usbh.h (see hid_kbd.h).
 *
 * Per keyboard: SET_CONFIGURATION -> SET_PROTOCOL(boot) -> SET_IDLE(0) -> interrupt IN armed for ever (re-armed from
 * its own completion). A report is 8 bytes: modifiers, reserved, 6 usages. Events are the difference with the
 * previous report; a "phantom" report (all usages 0x01, too many keys) is ignored. A stalled interrupt endpoint is
 * recovered with usbh_clear_halt(); other errors are retried a few times, then the keyboard is given up (logged).
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <sddf/util/printf.h>

#include "usbh.h"
#include "hid_kbd.h"

#define LOG(...) sddf_printf("HIDK|" __VA_ARGS__)

#define HID_REQ_SET_REPORT   0x09
#define HID_REQ_SET_IDLE     0x0A
#define HID_REQ_SET_PROTOCOL 0x0B
#define HID_PROTOCOL_BOOT    0
#define REPORT_LEN           8
#define MAX_ERRORS           5

typedef struct kbd {
    usbh_dev_t dev;          /* 0 = free */
    uint8_t iface, ep, state;
    uint16_t mps;
    usbh_buf_t buf;          /* 64 bytes: report at +0, LED report at +32 */
    uint8_t prev[REPORT_LEN];
    uint8_t modifiers;
    bool caps_lock;
    uint8_t errors;
    uint8_t leds;
} kbd_t;

enum { ST_FREE, ST_CONFIG, ST_PROTOCOL, ST_IDLE, ST_RUNNING, ST_RECOVER, ST_DEAD };

static kbd_t kbds[HID_KBD_MAX];
static hid_kbd_event_cb_t event_cb;
static void *event_cookie;

static void emit(kbd_t *k, uint8_t kind, uint8_t usage, bool pressed)
{
    if (!event_cb) {
        return;
    }
    hid_key_event_t ev = { .kind = kind, .kbd = (uint8_t)(k - kbds), .usage = usage, .modifiers = k->modifiers,
                           .pressed = pressed, .caps_lock = k->caps_lock,
                           .ascii = kind == HID_KBD_KEY ? hid_kbd_ascii(usage, k->modifiers, k->caps_lock) : 0 };
    event_cb(&ev, event_cookie);
}

/* ---- US layout ------------------------------------------------------------------------------------ */
static const char plain[] = "abcdefghijklmnopqrstuvwxyz1234567890\n\033\b\t -=[]\\#;'`,./";
static const char shifted[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()\n\033\b\t _+{}|~:\"~<>?";

char hid_kbd_ascii(uint8_t usage, uint8_t modifiers, bool caps_lock)
{
    if (usage >= 0x04 && usage <= 0x38) {
        bool shift = (modifiers & HID_MOD_SHIFT) != 0;
        if (usage <= 0x1D && caps_lock) {   /* letters: Caps Lock inverts Shift */
            shift = !shift;
        }
        char c = (shift ? shifted : plain)[usage - 0x04];
        if ((modifiers & HID_MOD_CTRL) && usage <= 0x1D) {
            return (char)((usage - 0x04 + 1));   /* Ctrl-A .. Ctrl-Z = 1..26 */
        }
        return c;
    }
    if (usage >= 0x59 && usage <= 0x61) {      /* keypad 1..9 */
        return (char)('1' + usage - 0x59);
    }
    switch (usage) {
    case 0x62: return '0';                      /* keypad 0 */
    case 0x58: return '\n';                     /* keypad Enter */
    case 0x54: return '/';
    case 0x55: return '*';
    case 0x56: return '-';
    case 0x57: return '+';
    case 0x63: return '.';
    default: return 0;
    }
}

/* ---- reports -------------------------------------------------------------------------------------- */
static bool in_report(const uint8_t *r, uint8_t usage)
{
    for (int i = 2; i < REPORT_LEN; i++) {
        if (r[i] == usage) {
            return true;
        }
    }
    return false;
}

static void arm(kbd_t *k);

static void handle_report(kbd_t *k, const uint8_t *r, uint32_t len)
{
    if (len < 3) {
        return;
    }
    uint8_t rep[REPORT_LEN] = { 0 };
    for (uint32_t i = 0; i < len && i < REPORT_LEN; i++) {
        rep[i] = r[i];
    }
    if (rep[2] == 0x01) {                      /* phantom state (ErrorRollOver): keep the previous picture */
        return;
    }
    uint8_t changed = rep[0] ^ k->prev[0];
    for (int b = 0; b < 8; b++) {
        if (changed & (1u << b)) {
            bool down = (rep[0] >> b) & 1;
            k->modifiers = down ? (k->modifiers | (1u << b)) : (k->modifiers & ~(1u << b));
            emit(k, HID_KBD_KEY, (uint8_t)(0xE0 + b), down);
        }
    }
    k->modifiers = rep[0];
    for (int i = 2; i < REPORT_LEN; i++) {     /* released: in prev, not in rep */
        if (k->prev[i] && !in_report(rep, k->prev[i])) {
            emit(k, HID_KBD_KEY, k->prev[i], false);
        }
    }
    for (int i = 2; i < REPORT_LEN; i++) {     /* pressed: in rep, not in prev */
        if (rep[i] && !in_report(k->prev, rep[i])) {
            if (rep[i] == 0x39) {               /* Caps Lock toggles on press */
                k->caps_lock = !k->caps_lock;
            }
            emit(k, HID_KBD_KEY, rep[i], true);
        }
    }
    for (int i = 0; i < REPORT_LEN; i++) {
        k->prev[i] = rep[i];
    }
}

static void release_all(kbd_t *k)
{
    for (int i = 2; i < REPORT_LEN; i++) {
        if (k->prev[i]) {
            emit(k, HID_KBD_KEY, k->prev[i], false);
            k->prev[i] = 0;
        }
    }
    for (int b = 0; b < 8; b++) {
        if (k->prev[0] & (1u << b)) {
            k->modifiers &= ~(1u << b);
            emit(k, HID_KBD_KEY, (uint8_t)(0xE0 + b), false);
        }
    }
    k->prev[0] = 0;
}

static void clear_halt_cb(void *cookie, int status, uint32_t actual)
{
    kbd_t *k = cookie;
    if (!k->dev) {
        return;
    }
    LOG("kbd %u: clear_halt status %d\n", (unsigned)(k - kbds), status);
    k->state = ST_RUNNING;
    arm(k);
}

static void report_cb(void *cookie, int status, uint32_t actual)
{
    kbd_t *k = cookie;
    if (!k->dev || status == USBH_DISCONNECTED) {
        return;
    }
    if (status == USBH_OK) {
        k->errors = 0;
        handle_report(k, k->buf.vaddr, actual);
        arm(k);
        return;
    }
    if (status == USBH_STALL && k->state == ST_RUNNING) {
        k->state = ST_RECOVER;
        if (usbh_clear_halt(k->dev, k->ep, clear_halt_cb, k) == USBH_OK) {
            return;
        }
    }
    if (++k->errors >= MAX_ERRORS) {
        LOG("kbd %u: interrupt IN keeps failing (status %d): giving up\n", (unsigned)(k - kbds), status);
        k->state = ST_DEAD;
        return;
    }
    k->state = ST_RUNNING;
    arm(k);
}

static void arm(kbd_t *k)
{
    uint32_t len = k->mps < REPORT_LEN ? k->mps : REPORT_LEN;
    int r = usbh_interrupt(k->dev, k->ep, k->buf, len, report_cb, k);
    if (r != USBH_OK) {
        LOG("kbd %u: usbh_interrupt refused: %d\n", (unsigned)(k - kbds), r);
        k->state = ST_DEAD;
    }
}

/* ---- bring-up ------------------------------------------------------------------------------------- */
static void idle_cb(void *cookie, int status, uint32_t actual)
{
    kbd_t *k = cookie;
    if (!k->dev) {
        return;
    }
    /* SET_IDLE is optional (some keyboards stall it): either way, start reporting */
    k->state = ST_RUNNING;
    arm(k);
    if (k->state == ST_RUNNING) {
        LOG("kbd %u: dev %u ready (iface %u, ep 0x%02x, mps %u%s)\n", (unsigned)(k - kbds), k->dev, k->iface, k->ep, k->mps,
            status == USBH_OK ? "" : ", SET_IDLE refused");
        emit(k, HID_KBD_ATTACHED, 0, false);
    }
}

static void protocol_cb(void *cookie, int status, uint32_t actual)
{
    kbd_t *k = cookie;
    if (!k->dev) {
        return;
    }
    if (status != USBH_OK) {
        LOG("kbd %u: SET_PROTOCOL(boot) status %d: giving up\n", (unsigned)(k - kbds), status);
        k->state = ST_DEAD;
        return;
    }
    k->state = ST_IDLE;
    usb_setup_t st = { .bmRequestType = USB_TYPE_CLASS | USB_RECIP_INTERFACE, .bRequest = HID_REQ_SET_IDLE,
                       .wValue = 0 /* report only on change */, .wIndex = k->iface, .wLength = 0 };
    if (usbh_control(k->dev, &st, (usbh_buf_t){ NULL, 0 }, idle_cb, k) != USBH_OK) {
        idle_cb(k, USBH_INVALID, 0);
    }
}

static void config_cb(void *cookie, int status, uint32_t actual)
{
    kbd_t *k = cookie;
    if (!k->dev) {
        return;
    }
    if (status != USBH_OK) {
        LOG("kbd %u: SET_CONFIGURATION status %d: giving up\n", (unsigned)(k - kbds), status);
        k->state = ST_DEAD;
        return;
    }
    k->mps = usbh_ep_max_packet(k->dev, k->ep);
    k->state = ST_PROTOCOL;
    usb_setup_t st = { .bmRequestType = USB_TYPE_CLASS | USB_RECIP_INTERFACE, .bRequest = HID_REQ_SET_PROTOCOL,
                       .wValue = HID_PROTOCOL_BOOT, .wIndex = k->iface, .wLength = 0 };
    if (usbh_control(k->dev, &st, (usbh_buf_t){ NULL, 0 }, protocol_cb, k) != USBH_OK) {
        protocol_cb(k, USBH_INVALID, 0);
    }
}

/* the first interface of class 3 (HID), subclass 1 (boot), protocol 1 (keyboard) with an interrupt IN endpoint */
static bool find_boot_keyboard(const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg, uint8_t *cfg_value,
                               uint8_t *iface, uint8_t *ep)
{
    for (uint8_t ci = 0; ci < ncfg; ci++) {
        const uint8_t *c = cfg[ci], *end = c + cfg_len[ci], *q = c + c[0];
        bool in_kbd = false;
        while (q + 2 <= end && q[0] >= 2 && q + q[0] <= end) {
            if (q[1] == USB_DT_INTERFACE && q[0] >= 9) {
                in_kbd = q[5] == 3 && q[6] == 1 && q[7] == 1 && q[3] == 0;
                if (in_kbd) {
                    *cfg_value = c[5];
                    *iface = q[2];
                }
            } else if (in_kbd && q[1] == USB_DT_ENDPOINT && q[0] >= 7 && (q[3] & 3) == 3 && (q[2] & 0x80)) {
                *ep = q[2];
                return true;
            }
            q += q[0];
        }
    }
    return false;
}

static bool probe(usbh_dev_t dev, const uint8_t *dd, const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg)
{
    uint8_t cfg_value, iface, ep;
    if (!find_boot_keyboard(cfg, cfg_len, ncfg, &cfg_value, &iface, &ep)) {
        return false;
    }
    kbd_t *k = NULL;
    for (int i = 0; i < HID_KBD_MAX; i++) {
        if (!kbds[i].dev) {
            k = &kbds[i];
            break;
        }
    }
    if (!k) {
        LOG("dev %u: boot keyboard %02x%02x:%02x%02x, but %d keyboards already attached\n", dev, dd[9], dd[8], dd[11], dd[10],
            HID_KBD_MAX);
        return false;
    }
    if (!k->buf.vaddr) {
        k->buf = usbh_dma_alloc(64);
        if (!k->buf.vaddr) {
            LOG("dev %u: no DMA memory for the report buffer\n", dev);
            return false;
        }
    }
    k->dev = dev;
    k->iface = iface;
    k->ep = ep;
    k->state = ST_CONFIG;
    k->modifiers = 0;
    k->errors = 0;
    k->leds = 0;
    for (int i = 0; i < REPORT_LEN; i++) {
        k->prev[i] = 0;
    }
    LOG("kbd %u: dev %u %02x%02x:%02x%02x boot keyboard, config %u iface %u ep 0x%02x, speed %u\n", (unsigned)(k - kbds), dev,
        dd[9], dd[8], dd[11], dd[10], cfg_value, iface, ep, usbh_dev_speed(dev));
    if (usbh_set_configuration(dev, cfg_value, config_cb, k) != USBH_OK) {
        LOG("kbd %u: usbh_set_configuration refused\n", (unsigned)(k - kbds));
        k->dev = 0;
        return false;
    }
    return true;
}

static void disconnected(usbh_dev_t dev)
{
    for (int i = 0; i < HID_KBD_MAX; i++) {
        kbd_t *k = &kbds[i];
        if (k->dev == dev) {
            bool was_ready = k->state >= ST_RUNNING && k->state != ST_DEAD;
            if (was_ready) {
                release_all(k);
            }
            LOG("kbd %u: dev %u gone\n", i, dev);
            k->state = ST_FREE;
            if (was_ready) {
                emit(k, HID_KBD_DETACHED, 0, false);
            }
            k->dev = 0;   /* after the event: the callback may still ask about it */
        }
    }
}

static const usbh_class_driver_t hid_kbd_class = { .name = "hid_kbd", .probe = probe, .disconnected = disconnected };

/* ---- API ------------------------------------------------------------------------------------------ */
void hid_kbd_register(hid_kbd_event_cb_t cb, void *cookie)
{
    event_cb = cb;
    event_cookie = cookie;
    usbh_register_class(&hid_kbd_class);
}

unsigned hid_kbd_count(void)
{
    unsigned n = 0;
    for (int i = 0; i < HID_KBD_MAX; i++) {
        if (kbds[i].dev && kbds[i].state == ST_RUNNING) {
            n++;
        }
    }
    return n;
}

static void leds_cb(void *cookie, int status, uint32_t actual)
{
    kbd_t *k = cookie;
    if (status != USBH_OK) {
        LOG("kbd %u: SET_REPORT(LEDs) status %d\n", (unsigned)(k - kbds), status);
    }
}

int hid_kbd_set_leds(uint8_t kbd, uint8_t leds)
{
    if (kbd >= HID_KBD_MAX || !kbds[kbd].dev || kbds[kbd].state < ST_RUNNING || kbds[kbd].state == ST_DEAD) {
        return USBH_INVALID;
    }
    kbd_t *k = &kbds[kbd];
    k->leds = leds;
    uint8_t *out = (uint8_t *)k->buf.vaddr + 32;
    out[0] = leds;
    usbh_buf_t b = { out, k->buf.paddr + 32 };
    usb_setup_t st = { .bmRequestType = USB_TYPE_CLASS | USB_RECIP_INTERFACE, .bRequest = HID_REQ_SET_REPORT,
                       .wValue = 0x0200 /* output report, id 0 */, .wIndex = k->iface, .wLength = 1 };
    return usbh_control(k->dev, &st, b, leds_cb, k);
}
