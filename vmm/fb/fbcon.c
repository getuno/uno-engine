/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm text console on a linear 32 bit/pixel framebuffer, see fbcon.h.
 */
#include "fbcon.h"
#include "font8x16.h"

/* fg, bg as 0x00RRGGBB; all of them are unchanged by swapping red and blue */
static const uint32_t fbcon_colours[FBCON_NUM_ATTRS][2] = {
    [FBCON_NORMAL] = { 0x00c0c0c0, 0x00000000 },
    [FBCON_BRIGHT] = { 0x00ffffff, 0x00000000 },
    [FBCON_DIM] = { 0x00707070, 0x00000000 },
    [FBCON_GOOD] = { 0x00000000, 0x0000d000 },
    [FBCON_BAD] = { 0x00000000, 0x00ffffff },
    [FBCON_TITLE] = { 0x00ffffff, 0x00404040 },
};

#define CELL_W(c) (UNO_FONT_W * (c)->scale)
#define CELL_H(c) (UNO_FONT_H * (c)->scale)
#define BIG 0x80 /* in the shadow attribute: the cell is a quarter of a double-size character */

static inline volatile uint32_t *row_ptr(struct fbcon *c, uint32_t y)
{
    return (volatile uint32_t *)(uintptr_t)(c->base + (uint64_t)y * c->pitch);
}

/* Draw one glyph with its top left corner at pixel (x, y), every font pixel mag x mag screen pixels. */
static void draw_glyph(struct fbcon *c, uint32_t x, uint32_t y, uint8_t ch, uint32_t attr, uint32_t mag)
{
    if (ch < UNO_FONT_FIRST || ch > UNO_FONT_LAST) {
        ch = '?';
    }
    attr &= ~(uint32_t)BIG;
    if (attr >= FBCON_NUM_ATTRS) {
        attr = FBCON_NORMAL;
    }
    const unsigned char *g = uno_font8x16[ch - UNO_FONT_FIRST];
    uint32_t fg = fbcon_colours[attr][0], bg = fbcon_colours[attr][1];
    for (uint32_t gy = 0; gy < UNO_FONT_H; gy++) {
        unsigned char bits = g[gy];
        for (uint32_t sy = 0; sy < mag; sy++) {
            volatile uint32_t *p = row_ptr(c, y + gy * mag + sy) + x;
            for (uint32_t gx = 0; gx < UNO_FONT_W; gx++) {
                uint32_t v = (bits & (0x80u >> gx)) ? fg : bg;
                for (uint32_t sx = 0; sx < mag; sx++) {
                    *p++ = v;
                }
            }
        }
    }
}

static void put_cell(struct fbcon *c, uint32_t row, uint32_t col, uint8_t ch, uint32_t attr)
{
    if (row >= c->rows || col >= c->cols) {
        return;
    }
    if (c->ch[row][col] == ch && c->at[row][col] == attr) {
        return;
    }
    c->ch[row][col] = ch;
    c->at[row][col] = attr;
    draw_glyph(c, col * CELL_W(c), row * CELL_H(c), ch, attr, c->scale);
}

int fbcon_init(struct fbcon *c, void *base, uint32_t width, uint32_t height, uint32_t pitch, uint32_t scale)
{
    if (!base || !scale || width < UNO_FONT_W * scale || height < UNO_FONT_H * scale || pitch < width * 4) {
        return -1;
    }
    c->base = (uint64_t)(uintptr_t)base;
    c->width = width;
    c->height = height;
    c->pitch = pitch;
    c->scale = scale;
    c->cols = width / (UNO_FONT_W * scale);
    c->rows = height / (UNO_FONT_H * scale);
    if (c->cols > FBCON_MAX_COLS) {
        c->cols = FBCON_MAX_COLS;
    }
    if (c->rows > FBCON_MAX_ROWS) {
        c->rows = FBCON_MAX_ROWS;
    }
    c->top = 0;
    c->scroll_step = 1;
    c->cx = 0;
    c->cy = 0;
    c->attr = FBCON_NORMAL;
    /* every pixel, including the margins right of and below the last cell */
    for (uint32_t y = 0; y < height; y++) {
        volatile uint32_t *p = row_ptr(c, y);
        for (uint32_t x = 0; x < width; x++) {
            p[x] = fbcon_colours[FBCON_NORMAL][1];
        }
    }
    for (uint32_t r = 0; r < FBCON_MAX_ROWS; r++) {
        for (uint32_t k = 0; k < FBCON_MAX_COLS; k++) {
            c->ch[r][k] = ' ';
            c->at[r][k] = FBCON_NORMAL;
        }
    }
    return 0;
}

void fbcon_attach(struct fbcon *c, void *base)
{
    c->base = (uint64_t)(uintptr_t)base;
}

void fbcon_set_top(struct fbcon *c, uint32_t top)
{
    if (top >= c->rows) {
        top = c->rows - 1;
    }
    c->top = top;
    c->cx = 0;
    c->cy = top;
}

void fbcon_set_attr(struct fbcon *c, enum fbcon_attr attr)
{
    c->attr = attr < FBCON_NUM_ATTRS ? attr : FBCON_NORMAL;
}

void fbcon_clear_rows(struct fbcon *c, uint32_t r0, uint32_t r1)
{
    for (uint32_t r = r0; r < r1 && r < c->rows; r++) {
        for (uint32_t k = 0; k < c->cols; k++) {
            put_cell(c, r, k, ' ', FBCON_NORMAL);
        }
    }
    if (c->cy >= r0 && c->cy < r1) {
        c->cx = 0;
        c->cy = r0 < c->top ? c->top : r0;
    }
}

static void scroll(struct fbcon *c)
{
    uint32_t n = c->scroll_step ? c->scroll_step : 1;
    if (n > c->rows - c->top) {
        n = c->rows - c->top;
    }
    for (uint32_t r = c->top; r < c->rows; r++) {
        for (uint32_t k = 0; k < c->cols; k++) {
            if (r + n < c->rows) {
                put_cell(c, r, k, c->ch[r + n][k], c->at[r + n][k]);
            } else {
                put_cell(c, r, k, ' ', FBCON_NORMAL);
            }
        }
    }
    c->cy = c->rows - n;
}

static void newline(struct fbcon *c)
{
    c->cx = 0;
    c->cy++;
    if (c->cy >= c->rows) {
        scroll(c);
    }
}

void fbcon_putc(struct fbcon *c, char ch)
{
    uint8_t u = (uint8_t)ch;
    if (u == '\n') {
        newline(c);
    } else if (u == '\r') {
        c->cx = 0;
    } else if (u == '\t') {
        do {
            fbcon_putc(c, ' ');
        } while (c->cx % 8);
    } else if (u == '\b') {
        if (c->cx) {
            c->cx--;
        }
    } else if (u >= 32) {
        if (c->cx >= c->cols) {
            newline(c);
        }
        put_cell(c, c->cy, c->cx, u > UNO_FONT_LAST ? '?' : u, c->attr);
        c->cx++;
    }
}

void fbcon_puts(struct fbcon *c, const char *s)
{
    while (*s) {
        fbcon_putc(c, *s++);
    }
}

void fbcon_write_at(struct fbcon *c, uint32_t row, uint32_t col, const char *s, enum fbcon_attr attr, int pad)
{
    if (attr >= FBCON_NUM_ATTRS) {
        attr = FBCON_NORMAL;
    }
    while (*s && col < c->cols) {
        uint8_t u = (uint8_t)*s++;
        put_cell(c, row, col++, (u < 32 || u > UNO_FONT_LAST) ? '?' : u, attr);
    }
    while (pad && col < c->cols) {
        put_cell(c, row, col++, ' ', attr);
    }
}

void fbcon_big_at(struct fbcon *c, uint32_t row, uint32_t col, const char *s, enum fbcon_attr attr, int pad)
{
    if (attr >= FBCON_NUM_ATTRS) {
        attr = FBCON_NORMAL;
    }
    if (row + 1 >= c->rows) {
        return;
    }
    while (col + 1 < c->cols && (*s || pad)) {
        uint8_t u = *s ? (uint8_t)*s++ : ' ';
        if (u < 32 || u > UNO_FONT_LAST) {
            u = '?';
        }
        /* the four cells remember the character and the "big" mark, so the same character is
         * not drawn twice and a later normal write always redraws */
        int same = 1;
        for (uint32_t i = 0; i < 4; i++) {
            if (c->ch[row + i / 2][col + i % 2] != u || c->at[row + i / 2][col + i % 2] != (attr | BIG)) {
                same = 0;
            }
        }
        if (!same) {
            draw_glyph(c, col * CELL_W(c), row * CELL_H(c), u, attr, c->scale * 2);
            for (uint32_t i = 0; i < 4; i++) {
                c->ch[row + i / 2][col + i % 2] = u;
                c->at[row + i / 2][col + i % 2] = attr | BIG;
            }
        }
        col += 2;
    }
}
