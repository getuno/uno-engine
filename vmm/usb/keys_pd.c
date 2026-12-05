/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * keys_pd — the PD «keys» (docs/KBD_CHAT.md): the one owner of the laptop's keyboards, the broker's text input.
 *  - the built-in keyboard on the i8042 (I/O ports 0x60 and 0x64, IRQ1 through the I/O APIC): set 1 (the controller
 *    translating), checked at start with the controller's self-test (command 0xAA, answer 0x55) — one console line
 *    says whether it is there (new laptops may have the built-in keyboard on I2C-HID: then only USB is left);
 *  - USB keyboards: the usb PD (xHCI + usbnet + usb/hid_kbd.c) writes their key presses into the ring of
 *    usb/kbd_ring.h and notifies;
 *  - both go through usb/keys_layout.c (EN / RU ЙЦУКЕН, Shift, Caps Lock; Alt+Shift, Ctrl+Shift, Win+Space toggle)
 *    into the UKT1 page (usb/kbd_text.h) for Spark's broker, with a notification;
 *  - the console: "KEYS|line: <text>" on every Enter (the line as edited with Backspace) and "KEYS|from: ..." (bytes
 *    from the i8042 and presses from USB so far: which keyboard typed it), "KEYS|layout: RU|EN".
 *
 * .keys_config (usb/keys_meta.py:add_keys): the addresses of the two pages, the channels, the I/O port ids.
 */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include <sddf/util/printf.h>
#include "kbd_ring.h"
#include "kbd_text.h"
#include "keys_layout.h"
#include "hid_kbd.h"

#define LOG(...) sddf_printf("KEYS|" __VA_ARGS__)
#define NONE 0xFF

typedef struct keys_config {
    char magic[8];         /* "unokeys1" */
    uint64_t ring_vaddr;   /* usb/kbd_ring.h from the usb PD, rw (tail is ours); 0: no USB keyboards */
    uint64_t text_vaddr;   /* usb/kbd_text.h to the broker, rw */
    uint8_t irq_ch;        /* IRQ1; NONE: no i8042 */
    uint8_t usb_ch;        /* the usb PD; NONE */
    uint8_t broker_ch;     /* the broker; NONE: the console only */
    uint8_t data_port_id;  /* I/O port 0x60 */
    uint8_t cmd_port_id;   /* I/O port 0x64 */
    uint8_t rsvd[3];
} keys_config_t;
_Static_assert(sizeof(keys_config_t) == 32, "keys_config_t: keys_meta.py packs 32 bytes");
__attribute__((__section__(".keys_config"))) keys_config_t keys_config;

#define I8042_DATA 0x60
#define I8042_CMD  0x64
#define ST_OBF 0x01   /* output buffer full: a byte to read at 0x60 */
#define ST_IBF 0x02   /* input buffer full: the controller has not taken our last byte */
#define ST_AUX 0x20   /* the byte is from the second port (touchpad) */
#define WAIT_TRIES 50000

static keys_state_t ks;
static volatile struct kbd_text_page *text;
static volatile kbd_ring_t *ring;
static bool i8042_up;
static uint32_t usb_kbds, dropped;
static uint32_t n_i8042, n_usb; /* bytes from the i8042, presses from the usb PD: which keyboard typed the line */
static uint32_t line[256];
static unsigned line_len;

static uint8_t in8(uint8_t id, uint16_t port)
{
    return microkit_x86_ioport_read_8(id, port);
}

static void out8(uint8_t id, uint16_t port, uint8_t v)
{
    microkit_x86_ioport_write_8(id, port, v);
}

static uint8_t status(void)
{
    return in8(keys_config.cmd_port_id, I8042_CMD);
}

static bool wait_write(void)
{
    for (int i = 0; i < WAIT_TRIES; i++) {
        if (!(status() & ST_IBF)) {
            return true;
        }
    }
    return false;
}

/* one byte from the controller or the keyboard; -1 on timeout */
static int read_byte(void)
{
    for (int i = 0; i < WAIT_TRIES; i++) {
        if (status() & ST_OBF) {
            return in8(keys_config.data_port_id, I8042_DATA);
        }
    }
    return -1;
}

static bool cmd(uint8_t c)
{
    if (!wait_write()) {
        return false;
    }
    out8(keys_config.cmd_port_id, I8042_CMD, c);
    return true;
}

static bool data(uint8_t d)
{
    if (!wait_write()) {
        return false;
    }
    out8(keys_config.data_port_id, I8042_DATA, d);
    return true;
}

static void flush(void)
{
    for (int i = 0; i < 64 && (status() & ST_OBF); i++) {
        (void)in8(keys_config.data_port_id, I8042_DATA);
    }
}

/* the controller's self-test, set 1 by translation, IRQ1 on, the keyboard scanning; one console line either way */
static void i8042_init(void)
{
    uint8_t st = status();
    if (st == 0xFF) {
        LOG("i8042: no controller (status 0xff: nothing at ports 0x60/0x64) — built-in keyboard not on i8042 "
            "(I2C-HID?), USB keyboards only\n");
        return;
    }
    if (!cmd(0xAD) || !cmd(0xA7)) { /* both ports off while we set up */
        LOG("i8042: no controller (status %#x, the controller does not take commands) — USB keyboards only\n", st);
        return;
    }
    flush();
    int cfg = cmd(0x20) ? read_byte() : -1;
    int st_ok = cmd(0xAA) ? read_byte() : -1;
    if (st_ok != 0x55) {
        LOG("i8042: self-test 0xAA answered %s%#x (want 0x55) — no working controller, USB keyboards only\n",
            st_ok < 0 ? "nothing, timeout " : "", st_ok < 0 ? 0 : st_ok);
        return;
    }
    /* the self-test may reset the configuration: write ours. bit0 IRQ1, bit1 IRQ12 off, bit4 0 = keyboard clock on,
     * bit5 1 = second port clock off, bit6 translation to set 1 */
    uint8_t c = (uint8_t)(((cfg < 0 ? 0 : cfg) & ~0x13) | 0x60);
    bool ok = cmd(0x60) && data(c) && cmd(0xAE);
    flush();
    int ack = data(0xF4) ? read_byte() : -1; /* the keyboard: enable scanning */
    ok = ok && cmd(0x60) && data(c | 0x01);
    flush();
    i8042_up = ok;
    LOG("i8042: controller found (self-test 0xAA -> 0x55), config %#x, keyboard %s, IRQ1 %s\n", c | 0x01,
        ack == 0xFA ? "answers (0xF4 -> 0xFA)" : (ack < 0 ? "silent (no keyboard on the first port?)" : "odd answer"),
        ok ? "on" : "FAILED to set");
}

static void publish_state(void)
{
    if (text == 0) {
        return;
    }
    text->state = ((i8042_up || usb_kbds) ? KT_STATE_PRESENT : 0) | (ks.layout ? KT_STATE_RU : 0);
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

static void put_line(void)
{
    static char out[sizeof(line) / sizeof(line[0]) * 4 + 1];
    unsigned n = 0;
    for (unsigned i = 0; i < line_len; i++) {
        n += keys_utf8(line[i], out + n);
    }
    out[n] = 0;
    LOG("line: %s\n", out);
    LOG("from: i8042 %u bytes, usb %u presses\n", n_i8042, n_usb);
}

static void emit(const struct kbd_text_ev *ev, void *cookie)
{
    (void)cookie;
    /* the console's copy of the line */
    if (ev->key == KT_CHAR && line_len < sizeof(line) / sizeof(line[0])) {
        line[line_len++] = ev->cp;
    } else if (ev->key == KT_BACKSPACE && line_len > 0) {
        line_len--;
    } else if (ev->key == KT_ENTER) {
        put_line();
        line_len = 0;
    }
    if (text == 0) {
        return;
    }
    uint32_t head = text->head, tail = __atomic_load_n(&text->tail, __ATOMIC_ACQUIRE);
    if (head - tail >= KBD_TEXT_N) {
        if (dropped++ == 0) {
            LOG("the broker does not read the text page: key events are dropped\n");
        }
        return;
    }
    volatile struct kbd_text_ev *e = &text->ev[head % KBD_TEXT_N];
    e->cp = ev->cp;
    e->key = ev->key;
    e->layout = ev->layout;
    e->mods = ev->mods;
    e->rsvd = 0;
    e->t_ns = ev->t_ns;
    __atomic_store_n(&text->head, head + 1, __ATOMIC_RELEASE);
    if (keys_config.broker_ch != NONE) {
        microkit_notify(keys_config.broker_ch);
    }
}

static void on_layout(uint8_t layout, void *cookie)
{
    (void)cookie;
    LOG("layout: %s\n", layout ? "RU" : "EN");
    publish_state();
}

static void i8042_irq(void)
{
    for (int i = 0; i < 32; i++) {
        uint8_t st = status();
        if (!(st & ST_OBF)) {
            break;
        }
        uint8_t b = in8(keys_config.data_port_id, I8042_DATA);
        if (!(st & ST_AUX)) {
            n_i8042++;
            keys_i8042_byte(&ks, b, 0);
        }
    }
}

static void usb_drain(void)
{
    if (ring == 0 || __atomic_load_n(&ring->magic, __ATOMIC_ACQUIRE) != KBD_RING_MAGIC) {
        return;
    }
    uint32_t head = __atomic_load_n(&ring->head, __ATOMIC_ACQUIRE), tail = ring->tail;
    if (head - tail > KBD_RING_N) {
        LOG("usb: %u key events lost (the ring overflowed)\n", head - tail - KBD_RING_N);
        tail = head - KBD_RING_N;
    }
    for (; tail != head; tail++) {
        volatile kbd_ring_event_t *e = &ring->ev[tail % KBD_RING_N];
        if (e->kind == HID_KBD_KEY) {
            n_usb++;
            keys_usage(&ks, e->usage, e->modifiers, e->pressed, 0);
        }
    }
    __atomic_store_n(&ring->tail, tail, __ATOMIC_RELEASE);
    uint32_t n = ring->kbds;
    if (n != usb_kbds) {
        LOG("usb: %u keyboard%s attached\n", n, n == 1 ? "" : "s");
        usb_kbds = n;
        publish_state();
    }
}

void init(void)
{
    static const char magic[8] = { 'u', 'n', 'o', 'k', 'e', 'y', 's', '1' };
    for (int i = 0; i < 8; i++) {
        if (keys_config.magic[i] != magic[i]) {
            LOG("ERROR: bad .keys_config (usb/keys_meta.py)\n");
            return;
        }
    }
    keys_init(&ks, emit, on_layout, 0);
    ring = (volatile kbd_ring_t *)keys_config.ring_vaddr;
    text = (volatile struct kbd_text_page *)keys_config.text_vaddr;
    if (text) {
        text->head = 0;
        text->tail = 0;
        text->state = 0;
        __atomic_store_n(&text->magic, KBD_TEXT_MAGIC, __ATOMIC_RELEASE);
    }
    if (keys_config.irq_ch != NONE) {
        i8042_init();
        if (i8042_up) {
            microkit_irq_ack(keys_config.irq_ch); /* an edge that came while we set up */
            i8042_irq();
        }
    }
    publish_state();
    LOG("keys PD up: i8042 %s, USB keyboards %s, broker %s, layout EN (Alt+Shift, Ctrl+Shift or Win+Space: RU)\n",
        i8042_up ? "on" : "off", ring ? "through the usb PD" : "none",
        keys_config.broker_ch != NONE ? "notified" : "none (console only)");
    usb_drain();
}

void notified(microkit_channel ch)
{
    if (ch == keys_config.irq_ch && keys_config.irq_ch != NONE) {
        i8042_irq();
        microkit_irq_ack(ch);
    } else if (ch == keys_config.usb_ch && keys_config.usb_ch != NONE) {
        usb_drain();
    } else if (ch == keys_config.broker_ch && keys_config.broker_ch != NONE) {
        /* the broker has nothing to say yet (LEDs, a layout request: later) */
    } else {
        LOG("notification on unknown channel %u\n", ch);
    }
}
