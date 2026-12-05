/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * hid_kbd.h — USB HID keyboard class driver (boot protocol) over usbh.h: the laptop's keyboard for the installer
 * and the console (executor A, 26.11.2026). Up to HID_KBD_MAX keyboards at once (internal + external); each 8-byte
 * boot report is turned into press/release events with the modifier state and a US-layout ASCII hint.
 *
 * Use: hid_kbd_register(cb, cookie) before usbh_init(); events arrive from inside usbh_notified()/usbh_init()
 * (single thread, see usbh.h). hid_kbd_set_leds() for Caps/Num/Scroll lock lamps.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define HID_KBD_MAX 4

/* modifier bits as in the boot report byte 0 */
#define HID_MOD_LCTRL  0x01
#define HID_MOD_LSHIFT 0x02
#define HID_MOD_LALT   0x04
#define HID_MOD_LGUI   0x08
#define HID_MOD_RCTRL  0x10
#define HID_MOD_RSHIFT 0x20
#define HID_MOD_RALT   0x40
#define HID_MOD_RGUI   0x80
#define HID_MOD_CTRL  (HID_MOD_LCTRL | HID_MOD_RCTRL)
#define HID_MOD_SHIFT (HID_MOD_LSHIFT | HID_MOD_RSHIFT)
#define HID_MOD_ALT   (HID_MOD_LALT | HID_MOD_RALT)

/* LED bits for hid_kbd_set_leds() */
#define HID_LED_NUMLOCK    0x01
#define HID_LED_CAPSLOCK   0x02
#define HID_LED_SCROLLLOCK 0x04

/* a few usages (HID Usage Tables, keyboard page 0x07) callers often need */
#define HID_KEY_ENTER     0x28
#define HID_KEY_ESC       0x29
#define HID_KEY_BACKSPACE 0x2A
#define HID_KEY_TAB       0x2B
#define HID_KEY_SPACE     0x2C
#define HID_KEY_F1        0x3A   /* F1..F12 = 0x3A..0x45 */
#define HID_KEY_RIGHT     0x4F
#define HID_KEY_LEFT      0x50
#define HID_KEY_DOWN      0x51
#define HID_KEY_UP        0x52

typedef enum hid_kbd_event_kind {
    HID_KBD_ATTACHED = 1,   /* the keyboard is configured and reporting (usage/ascii unused) */
    HID_KBD_DETACHED,       /* unplugged; its pressed keys are released first (one KEY event each) */
    HID_KBD_KEY,            /* a key went down (pressed) or up */
} hid_kbd_event_kind_t;

typedef struct hid_key_event {
    uint8_t kind;        /* hid_kbd_event_kind_t */
    uint8_t kbd;         /* which keyboard, 0..HID_KBD_MAX-1 */
    uint8_t usage;       /* keyboard-page usage (0x04 = 'a'); modifier keys come as usages 0xE0..0xE7 too */
    uint8_t modifiers;   /* HID_MOD_* state after this event */
    bool pressed;
    bool caps_lock;      /* Caps Lock toggle state the driver tracks (applied to `ascii`) */
    char ascii;          /* US layout: printable char, '\n', '\b', '\t', 27 (Esc); 0 if none */
} hid_key_event_t;

typedef void (*hid_kbd_event_cb_t)(const hid_key_event_t *ev, void *cookie);

/* Registers the class driver with the host (usbh_register_class). Call once, before usbh_init(). */
void hid_kbd_register(hid_kbd_event_cb_t cb, void *cookie);
/* Attached keyboards right now. */
unsigned hid_kbd_count(void);
/* SET_REPORT(output) with the LED bits; USBH_* status (USBH_INVALID if `kbd` is not attached). */
int hid_kbd_set_leds(uint8_t kbd, uint8_t leds);
/* US-layout translation of a usage with the given modifiers and Caps Lock state; 0 if none. */
char hid_kbd_ascii(uint8_t usage, uint8_t modifiers, bool caps_lock);
