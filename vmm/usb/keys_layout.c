/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * keys_layout.c — see keys_layout.h. No libc beyond the compiler's headers: it is linked into the seL4 PD and into
 * the host test alike.
 */
#include "keys_layout.h"
#include "hid_kbd.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

/* set 1 make codes 0x00..0x58 -> HID usages (keyboard page) */
static const uint8_t set1[0x59] = {
    [0x01] = 0x29, /* Esc */
    [0x02] = 0x1E, [0x03] = 0x1F, [0x04] = 0x20, [0x05] = 0x21, [0x06] = 0x22,
    [0x07] = 0x23, [0x08] = 0x24, [0x09] = 0x25, [0x0A] = 0x26, [0x0B] = 0x27, /* 1..0 */
    [0x0C] = 0x2D, [0x0D] = 0x2E, [0x0E] = 0x2A, [0x0F] = 0x2B,                 /* - = BS Tab */
    [0x10] = 0x14, [0x11] = 0x1A, [0x12] = 0x08, [0x13] = 0x15, [0x14] = 0x17,  /* q w e r t */
    [0x15] = 0x1C, [0x16] = 0x18, [0x17] = 0x0C, [0x18] = 0x12, [0x19] = 0x13,  /* y u i o p */
    [0x1A] = 0x2F, [0x1B] = 0x30, [0x1C] = 0x28, [0x1D] = 0xE0,                 /* [ ] Enter LCtrl */
    [0x1E] = 0x04, [0x1F] = 0x16, [0x20] = 0x07, [0x21] = 0x09, [0x22] = 0x0A,  /* a s d f g */
    [0x23] = 0x0B, [0x24] = 0x0D, [0x25] = 0x0E, [0x26] = 0x0F,                 /* h j k l */
    [0x27] = 0x33, [0x28] = 0x34, [0x29] = 0x35, [0x2A] = 0xE1, [0x2B] = 0x31,  /* ; ' ` LShift \ */
    [0x2C] = 0x1D, [0x2D] = 0x1B, [0x2E] = 0x06, [0x2F] = 0x19, [0x30] = 0x05,  /* z x c v b */
    [0x31] = 0x11, [0x32] = 0x10, [0x33] = 0x36, [0x34] = 0x37, [0x35] = 0x38,  /* n m , . / */
    [0x36] = 0xE5, [0x37] = 0x55, [0x38] = 0xE2, [0x39] = 0x2C, [0x3A] = 0x39,  /* RShift KP* LAlt Space Caps */
    [0x3B] = 0x3A, [0x3C] = 0x3B, [0x3D] = 0x3C, [0x3E] = 0x3D, [0x3F] = 0x3E,
    [0x40] = 0x3F, [0x41] = 0x40, [0x42] = 0x41, [0x43] = 0x42, [0x44] = 0x43,  /* F1..F10 */
    [0x45] = 0x53, [0x46] = 0x47,                                               /* NumLock ScrollLock */
    [0x47] = 0x5F, [0x48] = 0x60, [0x49] = 0x61, [0x4A] = 0x56, [0x4B] = 0x5C,
    [0x4C] = 0x5D, [0x4D] = 0x5E, [0x4E] = 0x57, [0x4F] = 0x59, [0x50] = 0x5A,
    [0x51] = 0x5B, [0x52] = 0x62, [0x53] = 0x63,                                /* the keypad */
    [0x56] = 0x64, [0x57] = 0x44, [0x58] = 0x45,                                /* non-US \, F11, F12 */
};

uint8_t keys_set1_usage(uint8_t code, bool e0)
{
    if (!e0) {
        return code < N(set1) ? set1[code] : 0;
    }
    switch (code) {
    case 0x1C: return 0x58; /* keypad Enter */
    case 0x1D: return 0xE4; /* RCtrl */
    case 0x35: return 0x54; /* keypad / */
    case 0x38: return 0xE6; /* RAlt */
    case 0x47: return 0x4A; /* Home */
    case 0x48: return 0x52; /* Up */
    case 0x49: return 0x4B; /* PgUp */
    case 0x4B: return 0x50; /* Left */
    case 0x4D: return 0x4F; /* Right */
    case 0x4F: return 0x4D; /* End */
    case 0x50: return 0x51; /* Down */
    case 0x51: return 0x4E; /* PgDn */
    case 0x52: return 0x49; /* Insert */
    case 0x53: return 0x4C; /* Delete */
    case 0x5B: return 0xE3; /* LGUI */
    case 0x5C: return 0xE7; /* RGUI */
    case 0x5D: return 0x65; /* Menu */
    default:   return 0;    /* E0 2A/36 (the fake shifts of PrtSc and the arrows), media keys */
    }
}

/* US layout, usages 0x1E..0x38 (digits and punctuation): unshifted, shifted */
static const char us_punct[0x39 - 0x1E][2] = {
    {'1', '!'}, {'2', '@'}, {'3', '#'}, {'4', '$'}, {'5', '%'}, {'6', '^'}, {'7', '&'}, {'8', '*'}, {'9', '('},
    {'0', ')'}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {' ', ' '}, {'-', '_'}, {'=', '+'}, {'[', '{'}, {']', '}'},
    {'\\', '|'}, {'#', '~'}, {';', ':'}, {'\'', '"'}, {'`', '~'}, {',', '<'}, {'.', '>'}, {'/', '?'},
};

/* ЙЦУКЕН: usages a..z (0x04..0x1D), lower case */
static const uint16_t ru_letters[26] = {
    0x0444, 0x0438, 0x0441, 0x0432, 0x0443, 0x0430, 0x043F, 0x0440, 0x0448, 0x043E, 0x043B, 0x0434, 0x044C,
    /* a ф  b и   c с   d в   e у   f а   g п   h р   i ш   j о   k л   l д   m ь */
    0x0442, 0x0449, 0x0437, 0x0439, 0x043A, 0x044B, 0x0435, 0x0433, 0x043C, 0x0446, 0x0447, 0x043D, 0x044F,
    /* n т  o щ   p з   q й   r к   s ы   t е   u г   v м   w ц   x ч   y н   z я */
};

/* ЙЦУКЕН, usages 0x1E..0x38: unshifted, shifted (letters on punctuation keys are lower/upper case) */
static const uint16_t ru_punct[0x39 - 0x1E][2] = {
    {'1', '!'}, {'2', '"'}, {'3', 0x2116}, {'4', ';'}, {'5', '%'}, {'6', ':'}, {'7', '?'}, {'8', '*'}, {'9', '('},
    {'0', ')'}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {' ', ' '}, {'-', '_'}, {'=', '+'},
    {0x0445, 0x0425}, {0x044A, 0x042A},  /* [ х, ] ъ */
    {'\\', '/'}, {'\\', '/'},
    {0x0436, 0x0416}, {0x044D, 0x042D},  /* ; ж, ' э */
    {0x0451, 0x0401},                    /* ` ё */
    {0x0431, 0x0411}, {0x044E, 0x042E},  /* , б, . ю */
    {'.', ','},                          /* / */
};

static bool is_letter(uint32_t cp)
{
    return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') || (cp >= 0x0410 && cp <= 0x044F) || cp == 0x0401 ||
           cp == 0x0451;
}

static uint32_t upper(uint32_t cp)
{
    if (cp >= 'a' && cp <= 'z') {
        return cp - 0x20;
    }
    if (cp >= 0x0430 && cp <= 0x044F) {
        return cp - 0x20;
    }
    if (cp == 0x0451) {
        return 0x0401;
    }
    return cp;
}

static uint32_t lower(uint32_t cp)
{
    if (cp >= 'A' && cp <= 'Z') {
        return cp + 0x20;
    }
    if (cp >= 0x0410 && cp <= 0x042F) {
        return cp + 0x20;
    }
    if (cp == 0x0401) {
        return 0x0451;
    }
    return cp;
}

uint32_t keys_codepoint(uint8_t usage, uint8_t layout, bool shift, bool caps)
{
    uint32_t cp = 0;
    if (usage >= 0x04 && usage <= 0x1D) {
        cp = layout ? ru_letters[usage - 0x04] : (uint32_t)('a' + usage - 0x04);
        return (shift != caps) ? upper(cp) : cp;
    }
    if (usage >= 0x1E && usage <= 0x38) {
        cp = layout ? ru_punct[usage - 0x1E][shift] : (uint32_t)(uint8_t)us_punct[usage - 0x1E][shift];
        if (caps && is_letter(cp)) {
            /* Caps Lock flips the case of letters only (ЙЦУКЕН has letters on the punctuation keys) */
            cp = shift ? lower(cp) : upper(cp);
        }
        return cp;
    }
    return 0;
}

void keys_init(keys_state_t *s, keys_emit_t emit, keys_layout_cb_t on_layout, void *cookie)
{
    *s = (keys_state_t){ .emit = emit, .on_layout = on_layout, .cookie = cookie };
}

static uint8_t kt_mods(uint8_t mods)
{
    return (uint8_t)(((mods & HID_MOD_SHIFT) ? KT_MOD_SHIFT : 0) | ((mods & HID_MOD_CTRL) ? KT_MOD_CTRL : 0) |
                     ((mods & HID_MOD_ALT) ? KT_MOD_ALT : 0));
}

static void toggle(keys_state_t *s)
{
    s->layout ^= 1;
    if (s->on_layout) {
        s->on_layout(s->layout, s->cookie);
    }
}

void keys_usage(keys_state_t *s, uint8_t usage, uint8_t mods, bool pressed, uint64_t t_ns)
{
    if (!pressed || usage == 0) {
        return;
    }
    const bool shift = mods & HID_MOD_SHIFT, ctrl = mods & HID_MOD_CTRL, alt = mods & HID_MOD_ALT,
               gui = mods & (HID_MOD_LGUI | HID_MOD_RGUI);
    if (usage >= 0xE0 && usage <= 0xE7) {
        /* the layout toggle: the second key of Alt+Shift or Ctrl+Shift, in either order (the modifier bits are the
         * state after this press, so they include the key itself) */
        const bool is_shift = usage == 0xE1 || usage == 0xE5, is_alt = usage == 0xE2 || usage == 0xE6,
                   is_ctrl = usage == 0xE0 || usage == 0xE4;
        if ((is_shift && (alt || ctrl)) || ((is_alt || is_ctrl) && shift)) {
            toggle(s);
        }
        return;
    }
    if (usage == 0x39) { /* Caps Lock */
        s->caps = !s->caps;
        return;
    }
    if (usage == HID_KEY_SPACE && gui) { /* Win+Space */
        toggle(s);
        return;
    }
    struct kbd_text_ev ev = { .key = KT_CHAR, .layout = s->layout, .mods = kt_mods(mods), .t_ns = t_ns };
    switch (usage) {
    case HID_KEY_ENTER: case 0x58: ev.key = KT_ENTER; break;
    case HID_KEY_BACKSPACE: ev.key = KT_BACKSPACE; break;
    case HID_KEY_ESC: ev.key = KT_ESC; break;
    case HID_KEY_TAB: ev.key = KT_TAB; break;
    case HID_KEY_LEFT: ev.key = KT_LEFT; break;
    case HID_KEY_RIGHT: ev.key = KT_RIGHT; break;
    case HID_KEY_UP: ev.key = KT_UP; break;
    case HID_KEY_DOWN: ev.key = KT_DOWN; break;
    case 0x4C: ev.key = KT_DELETE; break;
    default:
        if (ctrl || alt || gui) {
            return; /* shortcuts are not text (Ctrl+C and the like are for later) */
        }
        ev.cp = keys_codepoint(usage, s->layout, shift, s->caps);
        if (ev.cp == 0) {
            return;
        }
    }
    s->emit(&ev, s->cookie);
}

static uint8_t mod_bit(uint8_t usage)
{
    return usage >= 0xE0 && usage <= 0xE7 ? (uint8_t)(1u << (usage - 0xE0)) : 0;
}

void keys_i8042_byte(keys_state_t *s, uint8_t b, uint64_t t_ns)
{
    if (s->e1_skip) { /* Pause: E1 1D 45 E1 9D C5, no release */
        s->e1_skip--;
        return;
    }
    if (b == 0xE1) {
        s->e1_skip = 5;
        return;
    }
    if (b == 0xE0) {
        s->i8042_pfx = 0xE0;
        return;
    }
    if (b == 0xFA || b == 0xFE || b == 0xEE || b == 0x00 || b == 0xFF) {
        return; /* ACK, resend, echo, error/overrun: the keyboard's replies, no key has these codes (0xAA is BAT OK
                 * after a reset but also LShift's release, so it goes on as a key) */
    }
    const bool e0 = s->i8042_pfx == 0xE0, release = b & 0x80;
    s->i8042_pfx = 0;
    const uint8_t usage = keys_set1_usage(b & 0x7F, e0);
    if (usage == 0) {
        return;
    }
    const uint8_t bit = mod_bit(usage);
    if (bit) {
        s->i8042_mods = release ? (uint8_t)(s->i8042_mods & ~bit) : (uint8_t)(s->i8042_mods | bit);
    }
    keys_usage(s, usage, s->i8042_mods, !release, t_ns);
}

unsigned keys_utf8(uint32_t cp, char *out)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}
