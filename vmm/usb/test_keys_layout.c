/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * test_keys_layout.c — host test of usb/keys_layout.c (make keys-layout-test): the two visit lines typed as on the
 * QEMU run (scripts/m1/steps/keys*.json), through the i8042 path (set-1 bytes as QEMU's translating controller sends
 * them) and the USB path (usages with the modifier state), the layout toggles, Caps Lock, Backspace.
 */
#include <stdio.h>
#include <string.h>
#include "keys_layout.h"
#include "hid_kbd.h"

static char line[512];
static unsigned len, lines;
static char got[8][512];

static void emit(const struct kbd_text_ev *ev, void *cookie)
{
    (void)cookie;
    if (ev->key == KT_CHAR) {
        len += keys_utf8(ev->cp, line + len);
    } else if (ev->key == KT_BACKSPACE) {
        while (len > 0 && (line[--len] & 0xC0) == 0x80) {
        }
    } else if (ev->key == KT_ENTER) {
        line[len] = 0;
        strcpy(got[lines++ % 8], line);
        len = 0;
    }
}

static int fails;
static void expect(const char *what, const char *want)
{
    const char *have = got[(lines - 1) % 8];
    int ok = strcmp(have, want) == 0;
    printf("%s: \"%s\" %s\n", what, have, ok ? "ok" : "FAIL");
    if (!ok) {
        printf("  want \"%s\"\n", want);
        fails++;
    }
}

/* QEMU qcode names -> set-1 make codes (only the keys the step files use) */
static const struct { const char *name; uint8_t code; bool e0; } qcodes[] = {
    {"a", 0x1E}, {"b", 0x30}, {"c", 0x2E}, {"d", 0x20}, {"e", 0x12}, {"f", 0x21}, {"g", 0x22}, {"h", 0x23},
    {"i", 0x17}, {"j", 0x24}, {"k", 0x25}, {"l", 0x26}, {"m", 0x32}, {"n", 0x31}, {"o", 0x18}, {"p", 0x19},
    {"q", 0x10}, {"r", 0x13}, {"s", 0x1F}, {"t", 0x14}, {"u", 0x16}, {"v", 0x2F}, {"w", 0x11}, {"x", 0x2D},
    {"y", 0x15}, {"z", 0x2C}, {"spc", 0x39}, {"ret", 0x1C}, {"backspace", 0x0E}, {"semicolon", 0x27},
    {"comma", 0x33}, {"caps_lock", 0x3A}, {"shift", 0x2A}, {"alt", 0x38}, {"ctrl", 0x1D},
    {"meta_l", 0x5B, true}, {"kp_enter", 0x1C, true},
};

static const struct { const char *name; uint8_t code; bool e0; } *find(const char *k, size_t n)
{
    for (size_t i = 0; i < sizeof(qcodes) / sizeof(qcodes[0]); i++) {
        if (strlen(qcodes[i].name) == n && memcmp(qcodes[i].name, k, n) == 0) {
            return (void *)&qcodes[i];
        }
    }
    printf("no qcode %.*s\n", (int)n, k);
    fails++;
    return NULL;
}

/* "a b alt+shift ret": each token one QMP send-key; a+b+c pressed in order, released in reverse (as QEMU does) */
static void type_i8042(keys_state_t *s, const char *keys)
{
    const char *p = keys;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *tok = p;
        while (*p && *p != ' ') p++;
        const void *combo[4];
        unsigned nc = 0;
        for (const char *q = tok; q < p && nc < 4;) {
            const char *e = q;
            while (e < p && *e != '+') e++;
            combo[nc++] = find(q, (size_t)(e - q));
            q = e < p ? e + 1 : e;
        }
        for (unsigned i = 0; i < nc; i++) {
            const typeof(qcodes[0]) *c = combo[i];
            if (c->e0) keys_i8042_byte(s, 0xE0, 0);
            keys_i8042_byte(s, c->code, 0);
        }
        for (unsigned i = nc; i-- > 0;) {
            const typeof(qcodes[0]) *c = combo[i];
            if (c->e0) keys_i8042_byte(s, 0xE0, 0);
            keys_i8042_byte(s, c->code | 0x80, 0);
        }
    }
}

/* the USB path: the usages of the same tokens, presses only, the modifier byte after each press */
static void type_usb(keys_state_t *s, const char *keys)
{
    const char *p = keys;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *tok = p;
        while (*p && *p != ' ') p++;
        uint8_t mods = 0;
        for (const char *q = tok; q < p;) {
            const char *e = q;
            while (e < p && *e != '+') e++;
            const typeof(qcodes[0]) *c = (const void *)find(q, (size_t)(e - q));
            uint8_t u = keys_set1_usage(c->code, c->e0);
            if (u >= 0xE0 && u <= 0xE7) mods |= (uint8_t)(1u << (u - 0xE0));
            keys_usage(s, u, mods, true, 0);
            q = e < p ? e + 1 : e;
        }
    }
}

static unsigned toggles;
static void on_layout(uint8_t layout, void *cookie)
{
    (void)layout;
    (void)cookie;
    toggles++;
}

#define EN "p o k a z h i spc t a b l i c u ret"
#define RU "g j r f semicolon b spc n f comma k b w e ret"

int main(void)
{
    for (int path = 0; path < 2; path++) {
        void (*type)(keys_state_t *, const char *) = path ? type_usb : type_i8042;
        const char *name = path ? "usb" : "i8042";
        keys_state_t s;
        char what[64];
        keys_init(&s, emit, on_layout, NULL);
        toggles = 0;
        type(&s, EN);
        snprintf(what, sizeof what, "%s EN", name);
        expect(what, "pokazhi tablicu");
        type(&s, "alt+shift " RU);
        snprintf(what, sizeof what, "%s alt+shift RU", name);
        expect(what, "покажи таблицу");
        type(&s, "ctrl+shift " EN);
        snprintf(what, sizeof what, "%s ctrl+shift EN", name);
        expect(what, "pokazhi tablicu");
        type(&s, "meta_l+spc shift+g j r f backspace backspace r f ret");
        snprintf(what, sizeof what, "%s win+space, Shift, Backspace", name);
        expect(what, "Пока");
        type(&s, "caps_lock g j caps_lock r f ret");
        snprintf(what, sizeof what, "%s Caps Lock", name);
        expect(what, "ПОка");
        if (toggles != 3 || s.layout != 1) {
            printf("%s: %u toggles, layout %u: FAIL\n", name, toggles, s.layout);
            fails++;
        }
    }
    printf("keys layout test: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
