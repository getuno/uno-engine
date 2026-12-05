/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * wdog_print.h — the PD's console lines. With sDDF (our stands): sddf_printf. Built with -DWDOG_NO_SDDF (a system
 * without sDDF's util library, e.g. Spark's cell-system): a small formatter over microkit_dbg_puts. It knows %s %c
 * %d %i %u %x %%, a '0' flag, a width and the l/ll/z sizes; anything else prints '?' and the line goes on (its
 * argument is not taken, so the later ones may be off - wdog.c uses none). A release kernel prints nothing either way.
 * wdog/test/print_host.c checks it on the host (make wdog-host-test).
 */
#pragma once

#ifndef WDOG_NO_SDDF
#include <sddf/util/printf.h>
#else
#include <stdarg.h>
#include <microkit.h>

static inline char *wdog_put_u(char *p, char *end, unsigned long long v, unsigned base, unsigned width, char pad)
{
    char t[24];
    unsigned n = 0;
    do {
        t[n++] = "0123456789abcdef"[v % base];
        v /= base;
    } while (v != 0 && n < sizeof(t));
    while (n < width && n < sizeof(t)) {
        t[n++] = pad;
    }
    while (n > 0 && p < end) {
        *p++ = t[--n];
    }
    return p;
}

/* the formatter itself, into buf (size > 0); returns buf */
static inline char *wdog_vformat(char *buf, unsigned size, const char *fmt, va_list ap)
{
    char *p = buf, *end = buf + size - 1;
    for (; *fmt != '\0' && p < end; fmt++) {
        if (*fmt != '%') {
            *p++ = *fmt;
            continue;
        }
        unsigned width = 0, size_l = 0;
        char pad = ' ';
        fmt++;
        if (*fmt == '0') {
            pad = '0';
            fmt++;
        }
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (unsigned)(*fmt++ - '0');
        }
        while (*fmt == 'l' || *fmt == 'z') {
            size_l++;          /* l: long, ll: long long, z: size_t (= long here) */
            fmt++;
        }
        unsigned long long u = 0;
        switch (*fmt) {
        case 's':
            for (const char *s = va_arg(ap, const char *); s != 0 && *s != '\0' && p < end; s++) {
                *p++ = *s;
            }
            continue;
        case 'c':
            *p++ = (char)va_arg(ap, int);
            continue;
        case '%':
            *p++ = '%';
            continue;
        case 'd':
        case 'i': {
            long long v = size_l >= 2 ? va_arg(ap, long long) : size_l == 1 ? va_arg(ap, long) : va_arg(ap, int);
            u = v < 0 ? (unsigned long long)0 - (unsigned long long)v : (unsigned long long)v;
            if (v < 0) {
                unsigned digits = 1;
                for (unsigned long long w = u; w >= 10; w /= 10) {
                    digits++;
                }
                for (; pad == ' ' && width > digits + 1 && p < end; width--) {
                    *p++ = ' ';  /* "   -3": the sign sits next to the digits */
                }
                if (p < end) {
                    *p++ = '-';
                }
                width = width > 0 ? width - 1 : 0;
            }
            p = wdog_put_u(p, end, u, 10, width, pad);
            continue;
        }
        case 'u':
        case 'x':
            u = size_l >= 2 ? va_arg(ap, unsigned long long) : size_l == 1 ? va_arg(ap, unsigned long) : va_arg(ap, unsigned);
            p = wdog_put_u(p, end, u, *fmt == 'x' ? 16 : 10, width, pad);
            continue;
        default:
            /* unknown: a '?' instead, the rest of the line still prints */
            *p++ = '?';
            if (*fmt == '\0') {
                fmt--;          /* a '%' at the very end: stop at the terminator */
            }
            continue;
        }
    }
    *p = '\0';
    return buf;
}

__attribute__((format(printf, 1, 2))) static inline void sddf_printf(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    wdog_vformat(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    microkit_dbg_puts(buf);
}
#endif
