/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark: framebuffer text console for x86_64 PDs (build option SPARK_FB=<physical base>).
 *
 * For servers where the only window into the machine is a screenshot of the VGA screen (BMC web
 * preview, 512x384 of a 1024x768 screen): every console byte is also drawn here, with the 8x16 VGA
 * font scaled 2x (16x32 px cells, 64x24 on 1024x768), white on black. Row 0 is a header, black on
 * white: "SPARK seL4 <variant> <boot id> page N". No scrolling: when the page is full it stays as is
 * for SPARK_FB_PAGE_HOLD_MS, then the text area is cleared (a 3 s screenshot poller sees every page).
 * fb_final_begin()/fb_line()/fb_tail() draw a last summary page that the caller holds.
 *
 * The PD maps the framebuffer as a device MR at `fb_base` (uncached: Microkit's cached="false",
 * seL4_X86_CacheDisabled; PAT UC-, so firmware MTRRs may make it write-combining) and the kernel's
 * framebuffer record from GRUB (multiboot2 framebuffer tag, bootinfo prefill "x86_framebuffer") at
 * `fbinfo_base`. If GRUB passed a framebuffer, its geometry is used and its address must equal
 * SPARK_FB (else nothing is drawn: the mapping would be the wrong memory); without one the build-time
 * SPARK_FB_W/H/STRIDE/BPP are trusted. 32 and 16 bpp direct colour only.
 *
 * Everything printed is also kept in RAM (fb_log, 64 KiB ring) from the first byte on, so the final
 * page can show the last lines even after a fatal error. A fault of the PD itself leaves the screen
 * as it was: drawing is synchronous, nothing is buffered before it reaches the framebuffer. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "font8x16.h"
#include "x86hw.h"

#ifndef SPARK_FB_W
#define SPARK_FB_W 1024
#endif
#ifndef SPARK_FB_H
#define SPARK_FB_H 768
#endif
#ifndef SPARK_FB_STRIDE
#define SPARK_FB_STRIDE 4096
#endif
#ifndef SPARK_FB_BPP
#define SPARK_FB_BPP 32
#endif
#ifndef SPARK_FB_PAGE_HOLD_MS
#define SPARK_FB_PAGE_HOLD_MS 6000
#endif
#ifndef SPARK_FB_FINAL_HOLD_MS
#define SPARK_FB_FINAL_HOLD_MS 120000
#endif

/* Mapped size: stride * height rounded up to the MR's page size (same rule as gen_system.py). */
#define FB_MAP_ALIGN ((SPARK_FB) % 0x200000ull == 0 ? 0x200000ull : 0x1000ull)
#define FB_MAP_SIZE (((uint64_t)(SPARK_FB_STRIDE) * (SPARK_FB_H) + FB_MAP_ALIGN - 1) / FB_MAP_ALIGN * FB_MAP_ALIGN)
#define FB_CW 16      /* text cell: 8x16 glyph drawn 2x */
#define FB_CH 32
#define FB_LOG 65536  /* console bytes kept in RAM */

uintptr_t fb_base = 1;      /* Microkit setvar_vaddr: the framebuffer */
uintptr_t fbinfo_base = 1;  /* Microkit setvar_vaddr: seL4 bootinfo record SEL4_BOOTINFO_HEADER_X86_FRAMEBUFFER */

static struct {
    bool on, from_grub, dirty, need_break;
    const char *why_off, *variant, *mode;
    uint64_t grub_addr, boot_id, tsc_hz;
    uint32_t w, h, pitch, bpp;
    unsigned cols, rows, cx, cy, page;
    uint64_t log_len;
    char log[FB_LOG];
} fb;

/* Page hold of the scrolling console; a caller that shows its results on report pages of its own
 * (b1.h) sets it to 0: progress output then never waits. */
static uint64_t fb_page_hold_ms = SPARK_FB_PAGE_HOLD_MS;

static inline uint32_t fb_white(void) { return fb.bpp == 16 ? 0xffffu : 0x00ffffffu; }

/* Fill a rectangle in pixels (x and w even: every write covers 2 pixels). */
static void fb_fill(unsigned x, unsigned y, unsigned w, unsigned h, uint32_t color)
{
    for (unsigned r = y; r < y + h && r < fb.h; r++) {
        uintptr_t line = fb_base + (uintptr_t)r * fb.pitch;
        if (fb.bpp == 32) {
            volatile uint64_t *p = (volatile uint64_t *)(line + (uintptr_t)x * 4);
            uint64_t v = (uint64_t)color << 32 | color;
            for (unsigned i = 0; i < w / 2; i++) p[i] = v;
        } else {
            volatile uint32_t *p = (volatile uint32_t *)(line + (uintptr_t)x * 2);
            uint32_t v = color << 16 | (color & 0xffff);
            for (unsigned i = 0; i < w / 2; i++) p[i] = v;
        }
    }
}

/* One character at text cell (col, row): each font pixel becomes 2x2 screen pixels. */
static void fb_glyph(unsigned col, unsigned row, char ch, bool inverse)
{
    unsigned c = (uint8_t)ch;
    if (c < UNO_FONT_FIRST || c > UNO_FONT_LAST) c = '?';
    const uint8_t *g = uno_font8x16[c - UNO_FONT_FIRST];
    uint32_t fg = inverse ? 0 : fb_white(), bg = inverse ? fb_white() : 0;
    unsigned x0 = col * FB_CW, y0 = row * FB_CH;
    for (unsigned r = 0; r < 16; r++) {
        uint8_t bits = g[r];
        for (unsigned dy = 0; dy < 2; dy++) {
            uintptr_t line = fb_base + (uintptr_t)(y0 + 2 * r + dy) * fb.pitch;
            if (fb.bpp == 32) {
                volatile uint64_t *p = (volatile uint64_t *)(line + (uintptr_t)x0 * 4);
                for (unsigned b = 0; b < 8; b++) {
                    uint32_t v = bits & (0x80 >> b) ? fg : bg;
                    p[b] = (uint64_t)v << 32 | v;
                }
            } else {
                volatile uint32_t *p = (volatile uint32_t *)(line + (uintptr_t)x0 * 2);
                for (unsigned b = 0; b < 8; b++) {
                    uint32_t v = bits & (0x80 >> b) ? fg : bg;
                    p[b] = v << 16 | v;
                }
            }
        }
    }
}

/* Tiny string builder for header and summary lines. */
struct fb_str { char s[80]; unsigned n; };
static void fs_c(struct fb_str *b, char c) { if (b->n < sizeof(b->s) - 1) b->s[b->n++] = c; b->s[b->n] = 0; }
static void fs_s(struct fb_str *b, const char *s) { while (*s) fs_c(b, *s++); }
static void fs_u(struct fb_str *b, uint64_t v)
{
    char t[24]; int i = 0;
    do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (i) fs_c(b, t[--i]);
}
static void fs_x(struct fb_str *b, uint64_t v, int digits)
{
    for (int i = (digits - 1) * 4; i >= 0; i -= 4) fs_c(b, "0123456789abcdef"[(v >> i) & 15]);
}
static void fs_hex(struct fb_str *b, uint64_t v) /* 0x + as few digits as needed */
{
    int d = 1;
    while (d < 16 && v >> (4 * d)) d++;
    fs_s(b, "0x"); fs_x(b, v, d);
}
/* "1024x768x32/4096 @0xfa000000": the mode in use, short enough for one screen line */
static void fs_mode(struct fb_str *b, uint64_t addr)
{
    fs_u(b, fb.w); fs_c(b, 'x'); fs_u(b, fb.h); fs_c(b, 'x'); fs_u(b, fb.bpp); fs_c(b, '/'); fs_u(b, fb.pitch);
    fs_s(b, " @"); fs_hex(b, addr);
}

/* A whole text row: the string, padded with blanks (or cut) to the screen width. */
static void fb_row(unsigned row, const char *s, bool inverse)
{
    unsigned i = 0;
    for (; i < fb.cols && s[i]; i++) fb_glyph(i, row, s[i], inverse);
    for (; i < fb.cols; i++) fb_glyph(i, row, ' ', inverse);
}

static void fb_header(void)
{
    struct fb_str b = { .n = 0 };
    fs_s(&b, "SPARK seL4 "); fs_s(&b, fb.variant); fs_c(&b, ' '); fs_x(&b, fb.boot_id, 16); fs_c(&b, ' ');
    fs_s(&b, fb.mode);
    if (fb.mode[0] == 'p') { fs_c(&b, ' '); fs_u(&b, fb.page); }
    fb_row(0, b.s, true);
}

static void fb_hold_ms(uint64_t ms) { hw_delay_us(fb.tsc_hz, ms * 1000); }

static void fb_clear_text(void)
{
    fb_fill(0, FB_CH, fb.cols * FB_CW, fb.h - FB_CH, 0);
    fb.cx = 0;
    fb.cy = 1;
    fb.dirty = false;
    fb.need_break = false;
}

/* The page is full: leave it on screen, then start the next one. */
static void fb_page_break(void)
{
    fb_hold_ms(fb_page_hold_ms);
    fb_clear_text();
    fb.page++;
    fb_header();
}

/* Geometry only, nothing is drawn: for a PD that joins a screen another PD already owns (b1wdog.c). */
static void fb_setup(const char *variant, uint64_t boot_id, uint64_t tsc_hz)
{
    fb.variant = variant;
    fb.boot_id = boot_id;
    fb.tsc_hz = tsc_hz;
    fb.mode = "page";
    fb.page = 1;
    fb.w = SPARK_FB_W; fb.h = SPARK_FB_H; fb.pitch = SPARK_FB_STRIDE; fb.bpp = SPARK_FB_BPP;
    const volatile uint8_t *bi = (const volatile uint8_t *)fbinfo_base;
    uint64_t addr = fbinfo_base > 1 ? *(const volatile uint64_t *)(bi + 16) : 0; /* after {id, len} */
    if (addr) {
        fb.from_grub = true;
        fb.grub_addr = addr;
        fb.pitch = *(const volatile uint32_t *)(bi + 24);
        fb.w = *(const volatile uint32_t *)(bi + 28);
        fb.h = *(const volatile uint32_t *)(bi + 32);
        fb.bpp = bi[36];
        if (addr != SPARK_FB) { fb.why_off = "GRUB's framebuffer is not at SPARK_FB"; return; }
        if (bi[37] != 1) { fb.why_off = "GRUB's framebuffer is not direct colour"; return; }
    }
    if (fb.bpp != 32 && fb.bpp != 16) { fb.why_off = "framebuffer depth is not 32 or 16 bpp"; return; }
    if ((uint64_t)fb.pitch * fb.h > FB_MAP_SIZE || (uint64_t)fb.w * (fb.bpp / 8) > fb.pitch) {
        fb.why_off = "framebuffer mode is larger than the mapping"; return;
    }
    fb.cols = fb.w / FB_CW;
    fb.rows = fb.h / FB_CH;
    if (fb.cols < 32 || fb.rows < 4) { fb.why_off = "framebuffer too small"; return; }
    fb.on = true;
}

/* Call once, before the first output. tsc_hz = 0: no page holds (nothing to wait with). */
static void fb_init(const char *variant, uint64_t boot_id, uint64_t tsc_hz)
{
    fb_setup(variant, boot_id, tsc_hz);
    if (!fb.on) return;
    fb_fill(0, 0, fb.cols * FB_CW, fb.h, 0);
    fb_clear_text();
    fb_header();
}

/* One character with its top left corner at pixel (x0, y0), every font pixel `k` x `k` screen pixels
 * (k = 2 is the console size; b1.h draws the page number with k = 4). */
static void fb_glyph_px(unsigned x0, unsigned y0, char ch, unsigned k, bool inverse)
{
    unsigned c = (uint8_t)ch;
    if (c < UNO_FONT_FIRST || c > UNO_FONT_LAST) c = '?';
    const uint8_t *g = uno_font8x16[c - UNO_FONT_FIRST];
    for (unsigned r = 0; r < 16; r++)
        for (unsigned b = 0; b < 8; b++)
            fb_fill(x0 + b * k, y0 + r * k, k, k, ((g[r] & (0x80 >> b)) != 0) != inverse ? fb_white() : 0);
}

/* One console byte. */
static void fb_putc(char c)
{
    fb.log[fb.log_len++ % FB_LOG] = c;
    if (!fb.on || fb.mode[0] != 'p' || c == '\r') return;
    if (c == '\n') {
        fb.cx = 0;
        if (++fb.cy >= fb.rows) fb.need_break = true; /* break lazily: the full page stays up */
        return;
    }
    if (c == '\t') c = ' ';
    if (fb.need_break) fb_page_break();
    if (fb.cx >= fb.cols) {
        fb.cx = 0;
        if (++fb.cy >= fb.rows) fb_page_break();
    }
    fb_glyph(fb.cx++, fb.cy, c, false);
    fb.dirty = true;
}

/* Start the final page (mode: header word, e.g. "FINAL PASS"). The page of log on screen is held
 * first, so a poller also sees the last, partial one. */
static void fb_final_begin(const char *mode)
{
    if (!fb.on) return;
    if (fb.dirty || fb.need_break) fb_hold_ms(fb_page_hold_ms);
    fb.mode = mode;
    fb_clear_text();
    fb_header();
}
static unsigned fb_rows_left(void) { return fb.on && fb.cy < fb.rows ? fb.rows - fb.cy : 0; }
static void fb_line(const char *s)
{
    if (fb_rows_left()) fb_row(fb.cy++, s, false);
}

/* The last n lines of everything printed (complete lines; the unfinished one too). */
static void fb_tail(unsigned n)
{
    uint64_t end = fb.log_len, lo = end > FB_LOG ? end - FB_LOG : 0, i = end;
    if (i > lo && fb.log[(i - 1) % FB_LOG] == '\n') i--;
    for (unsigned k = 0; i > lo && k < n; ) { /* walk back over n line starts */
        i--;
        if (fb.log[i % FB_LOG] == '\n' && ++k == n) { i++; break; }
    }
    struct fb_str b = { .n = 0 };
    for (; i < end; i++) {
        char c = fb.log[i % FB_LOG];
        if (c == '\n') { fb_line(b.s); b.n = 0; b.s[0] = 0; }
        else if (c != '\r') fs_c(&b, c);
    }
    if (b.n) fb_line(b.s);
}
