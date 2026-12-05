/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* kbd_text.h — the "keys" PD -> Spark broker text ring (UKT1). WIP, exec/e2-kbdchat.
 *
 * One 4 KiB page, SPSC: keys writes events and head; the broker reads and writes tail.
 * keys owns the keyboard (i8042 0x60/0x64 + IRQ1; USB HID usages via KBD_RING from PD usb)
 * and applies the layout (EN / RU JCUKEN, Shift, Caps), so the broker gets ready characters.
 * Producer: write event, barrier, head++, microkit_notify(broker). Full (head - tail == N):
 * the event is dropped and counted in the keys log.
 * Layout toggle in keys: Alt+Shift, Ctrl+Shift, Win+Space. On Enter keys prints
 * "KEYS|line: <line>" to the console. At start keys prints one line saying whether the
 * i8042 answered self-test 0xAA (built-in keyboard may be I2C-HID on new laptops).
 * Agreed format proposal sent to Spark A; broker side: setvar_vaddr "bk_kbd_base", channel 5 (TBC). */
#ifndef KBD_TEXT_H
#define KBD_TEXT_H
#include <stdint.h>

#define KBD_TEXT_MAGIC 0x31544b55u /* "UKT1" */
#define KBD_TEXT_N     252u
#define KBD_TEXT_EV_OFF 0x40u

enum kbd_text_key {
    KT_CHAR = 0, KT_ENTER = 1, KT_BACKSPACE = 2, KT_ESC = 3, KT_TAB = 4,
    KT_LEFT = 5, KT_RIGHT = 6, KT_UP = 7, KT_DOWN = 8, KT_DELETE = 9,
};
#define KT_STATE_PRESENT 0x1u
#define KT_STATE_RU      0x2u
#define KT_MOD_SHIFT 0x1u
#define KT_MOD_CTRL  0x2u
#define KT_MOD_ALT   0x4u

struct kbd_text_ev {
    uint32_t cp;      /* Unicode code point when key == KT_CHAR */
    uint8_t key;      /* enum kbd_text_key */
    uint8_t layout;   /* 0 EN, 1 RU */
    uint8_t mods;     /* KT_MOD_* */
    uint8_t rsvd;
    uint64_t t_ns;
};

struct kbd_text_page {
    uint32_t magic;   /* 0x00 */
    uint32_t head;    /* 0x04, keys */
    uint32_t tail;    /* 0x08, broker */
    uint32_t state;   /* 0x0c, KT_STATE_* */
    uint8_t pad[KBD_TEXT_EV_OFF - 16];
    struct kbd_text_ev ev[KBD_TEXT_N]; /* index = head % KBD_TEXT_N */
};

_Static_assert(sizeof(struct kbd_text_ev) == 16, "event is 16 bytes");
_Static_assert(__builtin_offsetof(struct kbd_text_page, ev) == KBD_TEXT_EV_OFF, "events at 0x40");
_Static_assert(sizeof(struct kbd_text_page) <= 4096, "one page");
#endif
