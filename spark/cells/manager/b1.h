/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark, hardware batch 1 (docs/HW_BATCH_SPARK_1.md): how a run shows its answers on a server whose
 * only window is a 512x384 screenshot of the 1024x768 screen every few seconds, and how it ends.
 *
 * While the tests run, the console scrolls on the screen without holds (fbcon.h). The answers are
 * collected here, in a small memory region shared by every PD of the image:
 *   - report pages: a title and up to B1_ROWS lines of 64 characters, written by the tests;
 *   - numbers: one u32 per field of b1_fields.def;
 *   - verdict lines for the final page.
 * b1_show() then draws every page for SPARK_B1_PAGE_HOLD_MS (a big "N/M" page number top right, a
 * footer with the countdown), and last the final page until the reset: the verdict lines and the
 * DATA BLOCK - every number once more as black and white squares of 8x8 pixels (4x4 on the
 * screenshot), 128 per row. hw/b1_decode.py reads the block back from a screenshot, so no figure
 * has to be typed off a picture. Block rows: one sync row (0xAA...), then rows of
 * [row number][13 payload bytes][CRC-16], row 0 being the header {'B','1', version, length, CRC-32}.
 *
 * Ending and watchdog (b1wdog.c, a PD of its own at the highest priority, the only owner of the reset
 * ports): the tests call b1_phase(name, seconds) before every step; a step that outlives its time,
 * a manager that never starts, or state B1_ST_RESET make the watchdog reset the machine, so a hung
 * test cannot leave the server sitting in seL4. Before that reset the watchdog itself shows the pages
 * and the data block collected so far, with a FAIL line naming the step. (A hang inside the kernel is
 * out of its reach.) */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "fbcon.h"

#ifndef SPARK_B1_PAGE_HOLD_MS
#define SPARK_B1_PAGE_HOLD_MS 12000
#endif
#ifndef SPARK_B1_FINAL_HOLD_MS
#define SPARK_B1_FINAL_HOLD_MS 40000
#endif

enum b1_field {
#define B1F(n) B1_##n,
#include "b1_fields.def"
#undef B1F
    B1_NFIELDS
};

#define B1_MAGIC 0x31425f4b52415053ull /* "SPARK_B1" */
#define B1_VERSION 1
#define B1_PAGES 14
#define B1_ROWS 20      /* text rows 2..21 of a report page */
#define B1_COLS 64
#define B1_VERDICTS 8
#define B1_MAX_FIELDS 256
enum { B1_ST_RUN = 1, B1_ST_SHOW = 2, B1_ST_RESET = 3 };
enum { B1_V_SPIKE = 1, B1_V_S1E = 2, B1_V_ALL = 3, B1_V_KDBG = 4 };

struct b1_shared {
    uint64_t magic, state, deadline, tsc_hz, boot_id, t0;
    char phase[56];
    uint32_t n_pages, n_verdicts, n_bad;   /* n_bad: verdict lines that are not PASS */
    uint8_t n_rows[B1_PAGES];
    char title[B1_PAGES][60];
    char rows[B1_PAGES][B1_ROWS][B1_COLS + 1];
    char verdict[B1_VERDICTS][B1_COLS + 1];
    uint32_t val[B1_MAX_FIELDS];
    uint8_t have[B1_MAX_FIELDS];
};
_Static_assert(B1_NFIELDS <= B1_MAX_FIELDS, "too many b1 fields");
_Static_assert(sizeof(struct b1_shared) <= 0x10000, "b1 region is 64 KiB");

uintptr_t b1_base = 1; /* Microkit setvar_vaddr: the shared region */
static inline struct b1_shared *b1(void) { return (struct b1_shared *)b1_base; }
static inline uint64_t b1_state(void) { return *(volatile uint64_t *)&b1()->state; }

static void b1_copy(char *d, const char *s, unsigned max)
{
    unsigned i = 0;
    for (; s[i] && i < max - 1; i++) d[i] = s[i];
    d[i] = 0;
}

/* The first PD of an image starts the report; a later one (role "last" of a two-manager image) joins. */
static void b1_begin(bool first, uint64_t tsc_hz, uint64_t boot_id)
{
    struct b1_shared *s = b1();
    if (first || s->magic != B1_MAGIC) {
        for (unsigned i = 0; i < sizeof(*s); i++) ((volatile char *)s)[i] = 0;
        s->tsc_hz = tsc_hz; s->boot_id = boot_id; s->t0 = hw_rdtsc();
        s->state = B1_ST_RUN;
        s->magic = B1_MAGIC;
    }
}
/* A step starts: its name (shown by the watchdog if it hangs) and how long it may take. */
static void b1_phase(const char *name, unsigned seconds)
{
    struct b1_shared *s = b1();
    b1_copy(s->phase, name, sizeof(s->phase));
    *(volatile uint64_t *)&s->deadline = hw_rdtsc() + s->tsc_hz * seconds;
}
static void b1_set(enum b1_field f, uint64_t v)
{
    b1()->val[f] = v > 0xffffffffull ? 0xffffffffu : (uint32_t)v;
    b1()->have[f] = 1;
}
static uint32_t b1_get(enum b1_field f) { return b1()->have[f] ? b1()->val[f] : 0; }
static void b1_page(const char *title)
{
    struct b1_shared *s = b1();
    if (s->n_pages < B1_PAGES) b1_copy(s->title[s->n_pages++], title, sizeof(s->title[0]));
}
static void b1_row(const char *text)
{
    struct b1_shared *s = b1();
    if (!s->n_pages) return;
    unsigned p = s->n_pages - 1;
    if (s->n_rows[p] < B1_ROWS) b1_copy(s->rows[p][s->n_rows[p]++], text, B1_COLS + 1);
}
/* One line of the final page: "PASS <text>" or "FAIL <text>" (ok < 0: "INFO"). */
static void b1_verdict(int ok, const char *text)
{
    struct b1_shared *s = b1();
    if (ok == 0) s->n_bad++;
    if (s->n_verdicts >= B1_VERDICTS) {
        if (ok != 0) return;
        s->n_verdicts = B1_VERDICTS - 1; /* a failure must be on the page: it takes the last line */
    }
    struct fb_str b = { .n = 0 };
    fs_s(&b, ok > 0 ? "PASS " : ok == 0 ? "FAIL " : "INFO "); fs_s(&b, text);
    b1_copy(s->verdict[s->n_verdicts++], b.s, B1_COLS + 1);
}

/* ---- line building: right-aligned numbers for tables */
static void fs_ur(struct fb_str *b, uint64_t v, unsigned width)
{
    char t[24]; unsigned n = 0;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    for (unsigned i = n; i < width; i++) fs_c(b, ' ');
    while (n) fs_c(b, t[--n]);
}
static void fs_sl(struct fb_str *b, const char *s, unsigned width) /* left-aligned, padded */
{
    unsigned n = 0;
    for (; s[n]; n++) fs_c(b, s[n]);
    for (; n < width; n++) fs_c(b, ' ');
}
/* v/1000 with one decimal ("12.3"): ns as us, us as ms */
static void fs_k1(struct fb_str *b, uint64_t v, unsigned width)
{
    char t[28]; unsigned n = 0;
    uint64_t w = (v + 50) / 100; /* tenths */
    t[n++] = (char)('0' + w % 10); t[n++] = '.'; w /= 10;
    do { t[n++] = (char)('0' + w % 10); w /= 10; } while (w);
    for (unsigned i = n; i < width; i++) fs_c(b, ' ');
    while (n) fs_c(b, t[--n]);
}

/* ---- data block */
static uint32_t b1_crc32(const uint8_t *p, unsigned n)
{
    uint32_t c = 0xffffffffu;
    for (unsigned i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
    }
    return ~c;
}
static uint16_t b1_crc16(const uint8_t *p, unsigned n) /* CRC-16/CCITT-FALSE */
{
    uint16_t c = 0xffff;
    for (unsigned i = 0; i < n; i++) {
        c ^= (uint16_t)p[i] << 8;
        for (int k = 0; k < 8; k++) c = (uint16_t)((c & 0x8000) ? (c << 1) ^ 0x1021 : c << 1);
    }
    return c;
}
#define B1_CELL 8           /* pixels per square */
#define B1_ROW_BYTES 16     /* 128 squares per row */
#define B1_ROW_DATA 13
#define B1_PAYLOAD_MAX 1024
/* Payload: a bitmap of the fields present (B1_NFIELDS bits), then each present value as LEB128. */
static unsigned b1_payload(uint8_t *out)
{
    struct b1_shared *s = b1();
    unsigned n = (B1_NFIELDS + 7) / 8;
    for (unsigned i = 0; i < n; i++) out[i] = 0;
    for (unsigned f = 0; f < B1_NFIELDS; f++) {
        if (!s->have[f]) continue;
        out[f / 8] |= (uint8_t)(1u << (f % 8));
        uint32_t v = s->val[f];
        do {
            if (n >= B1_PAYLOAD_MAX) return n;
            out[n++] = (uint8_t)((v & 0x7f) | (v > 0x7f ? 0x80 : 0));
            v >>= 7;
        } while (v);
    }
    return n;
}
static void b1_block_row(unsigned y, const uint8_t *row)
{
    for (unsigned i = 0; i < B1_ROW_BYTES * 8; i++)
        fb_fill(i * B1_CELL, y, B1_CELL, B1_CELL, (row[i / 8] >> (7 - i % 8)) & 1 ? fb_white() : 0);
}
/* Draw the block from pixel row y0 down, at most max_rows rows of squares. Returns the payload bytes
 * that did not fit (0 = everything is on the screen). */
static unsigned b1_draw_block(unsigned y0, unsigned max_rows)
{
    static uint8_t pl[B1_PAYLOAD_MAX];
    uint8_t row[B1_ROW_BYTES];
    unsigned len = b1_payload(pl), cap = max_rows < 2 ? 0 : (max_rows - 2) * B1_ROW_DATA, lost = 0;
    if (len > cap) { lost = len - cap; len = cap; }
    for (unsigned i = 0; i < B1_ROW_BYTES; i++) row[i] = 0xaa; /* sync: alternating squares */
    b1_block_row(y0, row);
    uint32_t crc = b1_crc32(pl, len);
    unsigned rows = 1 + (len + B1_ROW_DATA - 1) / B1_ROW_DATA;
    for (unsigned r = 0; r < rows; r++) {
        row[0] = (uint8_t)r;
        for (unsigned i = 0; i < B1_ROW_DATA; i++) row[1 + i] = 0;
        if (r == 0) {
            const uint8_t h[B1_ROW_DATA] = { 'B', '1', B1_VERSION, (uint8_t)len, (uint8_t)(len >> 8), (uint8_t)crc,
                (uint8_t)(crc >> 8), (uint8_t)(crc >> 16), (uint8_t)(crc >> 24), (uint8_t)B1_NFIELDS, (uint8_t)(B1_NFIELDS >> 8),
                (uint8_t)lost, (uint8_t)rows };
            for (unsigned i = 0; i < B1_ROW_DATA; i++) row[1 + i] = h[i];
        } else {
            for (unsigned i = 0; i < B1_ROW_DATA && (r - 1) * B1_ROW_DATA + i < len; i++) row[1 + i] = pl[(r - 1) * B1_ROW_DATA + i];
        }
        uint16_t c = b1_crc16(row, 1 + B1_ROW_DATA);
        row[14] = (uint8_t)(c >> 8); row[15] = (uint8_t)c;
        b1_block_row(y0 + (1 + r) * B1_CELL, row);
    }
    return lost;
}

/* ---- showing the report */
static void b1_frame(const char *variant, const char *title, unsigned page, unsigned pages, bool final)
{
    struct b1_shared *s = b1();
    struct fb_str b = { .n = 0 }, n = { .n = 0 };
    fb_fill(0, 0, fb.cols * FB_CW, fb.h, 0);
    fs_u(&n, page); fs_c(&n, '/'); fs_u(&n, pages);
    unsigned big = n.n * 2 + 1; /* text columns taken by the 4x page number */
    fs_s(&b, "SPARK B1 "); fs_s(&b, variant); fs_c(&b, ' '); fs_x(&b, s->boot_id >> 32, 8);
    fs_s(&b, final ? " FINAL" : " RESULTS");
    for (unsigned i = 0; i < fb.cols - big; i++) fb_glyph(i, 0, i < b.n ? b.s[i] : ' ', true);
    for (unsigned i = 0; i < fb.cols - big && title[i]; i++) fb_glyph(i, 1, title[i], false);
    for (unsigned i = 0; i < n.n; i++) fb_glyph_px((fb.cols - big + 1) * FB_CW + i * 32, 0, n.s[i], 4, false);
}
static void b1_footer(unsigned page, unsigned pages, uint64_t left_s, uint64_t reset_s)
{
    struct fb_str b = { .n = 0 };
    fs_s(&b, "PAGE "); fs_u(&b, page); fs_s(&b, " OF "); fs_u(&b, pages);
    if (page < pages) { fs_s(&b, ", next in "); fs_u(&b, left_s); fs_s(&b, " s"); } else fs_s(&b, " (last)");
    fs_s(&b, "; machine reset in "); fs_u(&b, reset_s); fs_s(&b, " s");
    fb_row(fb.rows - 1, b.s, true);
}
/* Console line for the rehearsal (the caller's put_s); the screen is in report mode by then. */
static void b1_log(const char *s);
/* Images with the network console: let its client read the last console lines before the reset (the
 * caller's; nothing to do without the network console). */
static void b1_net_tail(uint64_t hz);

/* Show every page, then the final page for its hold time. Returns whether the verdict is PASS. */
static bool b1_show_pages(const char *variant)
{
    struct b1_shared *s = b1();
    unsigned pages = s->n_pages + 1;
    uint64_t hz = s->tsc_hz, total_ms = (uint64_t)s->n_pages * SPARK_B1_PAGE_HOLD_MS + SPARK_B1_FINAL_HOLD_MS;
    bool pass = s->n_bad == 0 && s->n_verdicts > 0;
    b1_set(B1_run_s, (hw_rdtsc() - s->t0) / (hz ? hz : 1));
    b1_phase("showing the result pages", (unsigned)(total_ms / 1000 + 20));
    *(volatile uint64_t *)&s->state = B1_ST_SHOW;
    fb.mode = "report"; /* console bytes no longer reach the screen */
    if (fb.on) {
        uint64_t t_end = hw_rdtsc() + hz / 1000 * total_ms;
        for (unsigned p = 0; p <= s->n_pages; p++) {
            bool final = p == s->n_pages;
            b1_frame(variant, final ? (pass ? "RESULT: PASS" : "RESULT: FAIL - see the lines below") : s->title[p], p + 1, pages, final);
            if (final) {
                for (unsigned i = 0; i < s->n_verdicts; i++) fb_row(2 + i, s->verdict[i], false);
                b1_draw_block((2 + B1_VERDICTS) * FB_CH, (fb.rows - 3 - B1_VERDICTS) * FB_CH / B1_CELL);
            } else {
                for (unsigned i = 0; i < s->n_rows[p]; i++) fb_row(2 + i, s->rows[p][i], false);
            }
            uint64_t t_page = hw_rdtsc() + hz / 1000 * (final ? SPARK_B1_FINAL_HOLD_MS : SPARK_B1_PAGE_HOLD_MS);
            for (;;) {
                uint64_t now = hw_rdtsc();
                if (now >= t_page) break;
                b1_footer(p + 1, pages, (t_page - now) / hz + 1, (t_end > now ? (t_end - now) / hz : 0) + 1);
                hw_delay_us(hz, 250000);
            }
        }
    }
    return pass;
}

/* Show the report, then ask the watchdog for the reset. Does not return. */
static __attribute__((noreturn)) void b1_show(const char *variant)
{
    struct b1_shared *s = b1();
    uint64_t hz = s->tsc_hz;
    bool pass = b1_show_pages(variant);
    b1_log(pass ? "B1 FINAL PASS\n" : "B1 FINAL FAIL\n");
    b1_log("B1 RESET requested from the watchdog PD\n");
    b1_net_tail(hz);
    *(volatile uint64_t *)&s->state = B1_ST_RESET;
    hw_delay_us(hz, 5000000);
    if (fb.on) fb_row(fb.rows - 1, "RESET FAILED - reset the machine through the BMC", true);
    b1_log("B1 RESET FAILED\n");
    for (;;) seL4_Yield();
}
