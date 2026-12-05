/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm text console on a linear 32 bit/pixel framebuffer. No dependencies (no libc, no seL4):
 * the caller maps the framebuffer and passes its address and geometry.
 *
 * Made for the test server, where the only way to read a result is a BMC screenshot scaled down
 * to 512x384: the font is Spleen 8x16 (fb/font8x16.h, BSD-2-Clause) drawn at an integer scale.
 * At scale 2 (the default: 64x24 characters on 1024x768) a 2:1 reduction of the screen by any
 * method (averaging or dropping every other pixel) gives back the original 8x16 glyphs.
 *
 * The console keeps a shadow copy of the text and never reads the framebuffer: on hardware it is
 * uncached device memory, where reads are very slow and writes are slow. Scrolling redraws only
 * the cells whose character changed.
 *
 * Layout: rows [0, top) are a fixed header written with fbcon_write_at()/fbcon_big_at(); rows
 * [top, rows) scroll and are written with fbcon_putc()/fbcon_puts().
 *
 * struct fbcon holds no pointers besides the framebuffer address, so it can live in memory shared
 * by several protection domains that map the framebuffer at the same address (x1/hw).
 */
#pragma once

#include <stdint.h>

#define FBCON_MAX_COLS 128
#define FBCON_MAX_ROWS 48

/* Colours: every pair below looks the same whether the framebuffer is XRGB or XBGR (the boot
 * loader's colour layout is not passed on by the kernel), so none of them can turn a PASS red. */
enum fbcon_attr {
    FBCON_NORMAL = 0, /* light grey on black */
    FBCON_BRIGHT,     /* white on black */
    FBCON_DIM,        /* dark grey on black */
    FBCON_GOOD,       /* black on green */
    FBCON_BAD,        /* black on white (inverse) */
    FBCON_TITLE,      /* white on dark grey */
    FBCON_NUM_ATTRS,
};

struct fbcon {
    uint64_t base;            /* virtual address of pixel (0,0) in the current address space */
    uint32_t width, height;   /* pixels */
    uint32_t pitch;           /* bytes per pixel row */
    uint32_t scale;           /* a character cell is 8*scale x 16*scale pixels */
    uint32_t cols, rows;      /* characters */
    uint32_t top;             /* first row of the scrolling region */
    uint32_t scroll_step;     /* rows freed by one scroll (1 = smooth; more = fewer redraws) */
    uint32_t cx, cy;          /* cursor */
    uint32_t attr;            /* attribute of fbcon_putc() */
    uint8_t ch[FBCON_MAX_ROWS][FBCON_MAX_COLS]; /* shadow: character */
    uint8_t at[FBCON_MAX_ROWS][FBCON_MAX_COLS]; /* shadow: attribute (+ 0x80: part of a double-size character) */
};

/* Clear the whole framebuffer and start with an empty console, cursor at the top left.
 * Returns 0, or -1 if the geometry is unusable (then the console must not be used). */
int fbcon_init(struct fbcon *c, void *base, uint32_t width, uint32_t height, uint32_t pitch, uint32_t scale);

/* The framebuffer address in this address space (a console shared between address spaces). */
void fbcon_attach(struct fbcon *c, void *base);

/* Rows [0, top) become the fixed header; the cursor moves to the first scrolling row. */
void fbcon_set_top(struct fbcon *c, uint32_t top);

void fbcon_set_attr(struct fbcon *c, enum fbcon_attr attr);
void fbcon_putc(struct fbcon *c, char ch);
void fbcon_puts(struct fbcon *c, const char *s);

/* Blank rows [r0, r1); the cursor moves to (r0, 0) if it was inside. */
void fbcon_clear_rows(struct fbcon *c, uint32_t r0, uint32_t r1);

/* Write s at a fixed place, clipped to the row, and blank the rest of the row from the end of s
 * if pad is non-zero. Does not move the cursor. */
void fbcon_write_at(struct fbcon *c, uint32_t row, uint32_t col, const char *s, enum fbcon_attr attr, int pad);

/* The same in double size: every character takes 2x2 cells (rows row and row+1). For the
 * header only: big text must not be inside the scrolling region. */
void fbcon_big_at(struct fbcon *c, uint32_t row, uint32_t col, const char *s, enum fbcon_attr attr, int pad);
