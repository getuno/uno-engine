/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm output: "UART or screen". One place that decides where a character goes, for programs
 * that must work both in the emulator (serial console read by the test runner) and on the test
 * server (no usable UART: the framebuffer console, fb/fbcon.h, read from BMC screenshots).
 *
 * A sink that is not set up is skipped, so the same binary runs in both places:
 *   uart    any function that writes one character (COM1 through an I/O port capability,
 *           seL4_DebugPutChar, ...)
 *   screen  an initialised struct fbcon
 * mask selects the sinks of uno_out_putc(); long machine-readable output (JSON records) is
 * sent with UNO_OUT_UART only, so it does not flood a 64x24 screen.
 */
#pragma once

#include "fbcon.h"

enum { UNO_OUT_UART = 1, UNO_OUT_SCREEN = 2, UNO_OUT_ALL = 3 };

struct uno_out {
    void (*uart)(char c);  /* 0: no UART */
    struct fbcon *screen;  /* 0: no screen */
    unsigned mask;
};

static inline void uno_out_putc(struct uno_out *o, char c)
{
    if ((o->mask & UNO_OUT_UART) && o->uart) {
        o->uart(c);
    }
    if ((o->mask & UNO_OUT_SCREEN) && o->screen) {
        fbcon_putc(o->screen, c);
    }
}

static inline void uno_out_puts(struct uno_out *o, const char *s)
{
    while (*s) {
        uno_out_putc(o, *s++);
    }
}
