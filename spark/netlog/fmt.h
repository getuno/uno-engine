/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: a line buffer with the few formatters the PD needs (no printf). */
#pragma once
#include <stddef.h>
#include <stdint.h>

struct nl_line {
    char s[160];
    size_t n;
};

static inline void ln_c(struct nl_line *l, char c)
{
    if (l->n < sizeof l->s) l->s[l->n++] = c;
}
static inline void ln_s(struct nl_line *l, const char *s)
{
    while (*s) ln_c(l, *s++);
}
static inline void ln_u(struct nl_line *l, uint64_t v)
{
    char b[24];
    int i = 23;
    b[i] = 0;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    ln_s(l, &b[i]);
}
static inline void ln_x(struct nl_line *l, uint64_t v, int digits)
{
    for (int i = (digits - 1) * 4; i >= 0; i -= 4) ln_c(l, "0123456789abcdef"[(v >> i) & 15]);
}
static inline void ln_mac(struct nl_line *l, const uint8_t m[6])
{
    for (int i = 0; i < 6; i++) { if (i) ln_c(l, ':'); ln_x(l, m[i], 2); }
}
static inline void ln_ip(struct nl_line *l, const uint8_t ip[4])
{
    for (int i = 0; i < 4; i++) { if (i) ln_c(l, '.'); ln_u(l, ip[i]); }
}
