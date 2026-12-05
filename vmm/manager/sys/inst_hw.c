/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm: the installer's screen on a laptop (docs/INSTALLER_KEYBOARD.md; make m1-hw M1HW_TESTS=1536, M1_HW=1 with
 * M1_INSTALL=1 and no controller in manager/sys/m1.mk). The installer (manager/sel4/mgr/src/selftest.rs t_install)
 * says what the person must see in lines
 *     MGR|SCREEN <row><style>: <text>
 * (ASCII, the font's): style B/G/R a big line (two rows) bright/good/bad, b/g/r/n/d a line bright/good/bad/normal/dim.
 * This file draws them at their row. Below the fixed rows the manager's check lines scroll (MGR|TEST, MGR|RESULT,
 * MGR|FAIL, MGR|PANIC and the ASCII-only MGR|INSTALL lines) — what to photograph if something goes wrong.
 *
 * Linked into the manager with --wrap=microkit_dbg_putc (as mgr_hw.c on stand 64): every character still goes to the
 * seL4 debug console first. No reset here: the installer's last screen stays (the person removes the stick).
 */
#include <stdint.h>
#include <stddef.h>
#include <microkit.h>
#include "fbcon.h"

#ifndef M1HW_FB_VADDR
#error "M1HW_FB_VADDR: where manager/sys/meta.py --hw-fb maps the framebuffer in the manager"
#endif
#ifndef M1HW_FB_WIDTH
#define M1HW_FB_WIDTH 1024
#endif
#ifndef M1HW_FB_HEIGHT
#define M1HW_FB_HEIGHT 768
#endif
#ifndef M1HW_FB_PITCH
#define M1HW_FB_PITCH 4096
#endif

void __real_microkit_dbg_putc(int c);

/* rows the installer owns (selftest.rs SCR_*: 0..10); the log scrolls below */
#define ROW_LOG 12

static struct fbcon con;
static int started, screen, nested;
static char line[512];
static unsigned len;
static char announce[200];

static void cpuid(uint32_t leaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

static char *put_s(char *p, const char *s)
{
    while (*s) {
        *p++ = *s++;
    }
    return p;
}

static char *put_u(char *p, uint64_t v)
{
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n) {
        *p++ = tmp[--n];
    }
    return p;
}

static void puts_real(const char *s)
{
    while (*s) {
        __real_microkit_dbg_putc(*s++);
    }
}

static int starts(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s++ != *prefix++) {
            return 0;
        }
    }
    return 1;
}

static int ascii(const char *s)
{
    for (; *s; s++) {
        if ((unsigned char)*s >= 0x80) {
            return 0;
        }
    }
    return 1;
}

/* the geometry: as mgr_hw.c (the dynamic window and the bootinfo's framebuffer chunk, docs/USB_BOOT.md §2) */
struct fbinfo {
    uint64_t id, len;
    uint64_t addr;
    uint32_t pitch, width, height;
    uint8_t bpp, type;
} __attribute__((packed));

static const char *fb_geometry(void **base, uint32_t *width, uint32_t *height, uint32_t *pitch)
{
    *base = (void *)M1HW_FB_VADDR;
    *width = M1HW_FB_WIDTH;
    *height = M1HW_FB_HEIGHT;
    *pitch = M1HW_FB_PITCH;
#ifdef M1HW_FB_DYNAMIC
    const volatile struct fbinfo *fi = (const volatile struct fbinfo *)M1HW_FBINFO_VADDR;
    if (fi->id != 4 || fi->len < sizeof(*fi)) {
        return "no framebuffer in the bootinfo: built-in";
    }
    if (fi->bpp != 32 || fi->type != 1 || !fi->width || !fi->height || fi->pitch < fi->width * 4u) {
        return "the bootinfo framebuffer is not 32-bit direct colour: built-in";
    }
    uint64_t off = fi->addr & (M1HW_FB_FRAME - 1);
    uint64_t rows = (M1HW_FB_WINDOW - off) / fi->pitch;
    if (rows < 32) {
        return "the bootinfo framebuffer does not fit the window: built-in";
    }
    *base = (void *)(M1HW_FB_VADDR + off);
    *width = fi->width;
    *height = rows < fi->height ? (uint32_t)rows : fi->height;
    *pitch = fi->pitch;
    return "bootinfo";
#else
    return "built-in";
#endif
}

static void screen_init(void)
{
    uint32_t a, b, c, d;
    cpuid(1, &a, &b, &c, &d);
    nested = (c >> 31) & 1;
    void *base;
    uint32_t width, height, pitch;
    const char *how = fb_geometry(&base, &width, &height, &pitch);
    uint32_t scale = width >= 2048 ? 4 : 2;
    int bad = fbcon_init(&con, base, width, height, pitch, scale);
    char *p = put_s(announce, "MGR|HW: installer screen ");
    p = put_u(p, width);
    p = put_s(p, "x");
    p = put_u(p, height);
    p = put_s(p, " scale ");
    p = put_u(p, scale);
    p = put_s(p, " (");
    p = put_s(p, how);
    p = put_s(p, bad || con.rows <= ROW_LOG + 2 ? "): unusable, no screen\n" : ")\n");
    *p = 0;
    if (bad || con.rows <= ROW_LOG + 2) {
        return;
    }
    con.scroll_step = 4;
    screen = 1;
    fbcon_write_at(&con, 0, 0, "UNO INSTALLER", FBCON_TITLE, 1);
    fbcon_write_at(&con, 0, nested ? con.cols - 26 : con.cols - 10, nested ? "NESTED-VIRT (not hardware)" : "BARE-METAL",
                   nested ? FBCON_BAD : FBCON_GOOD, 0);
    fbcon_big_at(&con, 1, 0, "STARTING", FBCON_BRIGHT, 1);
    fbcon_set_top(&con, ROW_LOG);
}

/* "MGR|SCREEN <row><style>: <text>" */
static void screen_cmd(const char *s)
{
    unsigned row = 0;
    int digits = 0;
    while (*s >= '0' && *s <= '9' && digits < 3) {
        row = row * 10 + (unsigned)(*s++ - '0');
        digits++;
    }
    char style = *s++;
    if (!digits || row >= ROW_LOG || s[0] != ':' || s[1] != ' ' || !ascii(s + 2)) {
        return;
    }
    const char *text = s + 2;
    switch (style) {
    case 'B': fbcon_big_at(&con, row, 0, text, FBCON_BRIGHT, 1); break;
    case 'G': fbcon_big_at(&con, row, 0, text, FBCON_GOOD, 1); break;
    case 'R': fbcon_big_at(&con, row, 0, text, FBCON_BAD, 1); break;
    case 'b': fbcon_write_at(&con, row, 0, text, FBCON_BRIGHT, 1); break;
    case 'g': fbcon_write_at(&con, row, 0, text, FBCON_GOOD, 1); break;
    case 'r': fbcon_write_at(&con, row, 0, text, FBCON_BAD, 1); break;
    case 'd': fbcon_write_at(&con, row, 0, text, FBCON_DIM, 1); break;
    default: fbcon_write_at(&con, row, 0, text, FBCON_NORMAL, 1); break;
    }
}

static void log_line(const char *s, enum fbcon_attr attr)
{
    fbcon_set_attr(&con, attr);
    fbcon_puts(&con, s);
    fbcon_putc(&con, '\n');
}

static void end_of_line(void)
{
    line[len] = 0;
    if (announce[0]) {
        puts_real(announce);
        announce[0] = 0;
    }
    if (!screen) {
        return;
    }
    if (starts(line, "MGR|SCREEN ")) {
        screen_cmd(line + 11);
    } else if (starts(line, "MGR|TEST ")) {
        unsigned n = 0;
        while (line[n]) {
            n++;
        }
        int fail = n >= 4 && line[n - 4] == 'F' && line[n - 3] == 'A' && line[n - 2] == 'I' && line[n - 1] == 'L';
        log_line(line + 9, fail ? FBCON_BAD : FBCON_NORMAL);
    } else if (starts(line, "MGR|RESULT ") || starts(line, "MGR|FAIL") || starts(line, "MGR|PANIC")) {
        log_line(line + 4, starts(line, "MGR|RESULT ") && !starts(line, "MGR|RESULT install: FAIL") ? FBCON_BRIGHT : FBCON_BAD);
    } else if (starts(line, "MGR|INSTALL: ") && !starts(line, "MGR|INSTALL: > ") && ascii(line)) {
        log_line(line + 13, FBCON_DIM);
    }
}

void __wrap_microkit_dbg_putc(int c)
{
    __real_microkit_dbg_putc(c);
    if (!started) {
        started = 1;
        screen_init();
    }
    if (c == '\n') {
        end_of_line();
        len = 0;
    } else if (c != '\r' && len < sizeof(line) - 1) {
        line[len++] = (char)c;
    }
}
