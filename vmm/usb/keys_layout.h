/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * keys_layout.h — the PD «keys» logic without seL4 (docs/KBD_CHAT.md): the i8042's set-1 scan codes to HID usages,
 * and HID usages to text with the layout (EN, RU ЙЦУКЕН), Shift, Caps Lock and the layout toggle (Alt+Shift,
 * Ctrl+Shift, Win+Space). Both keyboards — the built-in one on the i8042 and a USB one through the usb PD's ring —
 * end in keys_usage(); the output is UKT1 events (usb/kbd_text.h) through a callback. Host-tested by
 * usb/test_keys_layout.c (make keys-layout-test).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "kbd_text.h"

typedef void (*keys_emit_t)(const struct kbd_text_ev *ev, void *cookie);
/* the layout changed: 0 EN, 1 RU */
typedef void (*keys_layout_cb_t)(uint8_t layout, void *cookie);

typedef struct keys_state {
    uint8_t layout;      /* 0 EN, 1 RU */
    bool caps;
    uint8_t i8042_mods;  /* HID_MOD_* bits of the i8042 keyboard (USB events carry their own) */
    uint8_t i8042_pfx;   /* 0, 0xE0, or the bytes of an E1 (Pause) sequence still to skip */
    uint8_t e1_skip;
    keys_emit_t emit;
    keys_layout_cb_t on_layout;
    void *cookie;
} keys_state_t;

void keys_init(keys_state_t *s, keys_emit_t emit, keys_layout_cb_t on_layout, void *cookie);

/* One key press (pressed) or release of a HID usage with the modifier bits after the event. Presses produce text
 * or an editing key; a modifier press may toggle the layout. Releases change nothing (USB rings carry presses only). */
void keys_usage(keys_state_t *s, uint8_t usage, uint8_t mods, bool pressed, uint64_t t_ns);

/* One byte from the i8042 data port (set 1, the controller translating): keeps the E0/E1 prefixes and the modifier
 * state, calls keys_usage() for a complete code. */
void keys_i8042_byte(keys_state_t *s, uint8_t b, uint64_t t_ns);

/* The code point of a usage in a layout (0: none) — exposed for the tests. */
uint32_t keys_codepoint(uint8_t usage, uint8_t layout, bool shift, bool caps);
/* set-1 make code to usage (e0: after an E0 prefix); 0 if none */
uint8_t keys_set1_usage(uint8_t code, bool e0);

/* UTF-8 of one code point into out (4 bytes room); returns its length */
unsigned keys_utf8(uint32_t cp, char *out);
