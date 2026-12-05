/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Spark S0 isolation probe: shared helpers (console via PL011 or kernel debug, counter). */
#pragma once
#include <stdint.h>
#include <microkit.h>

static inline uint64_t now(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(v)); return v; }
static inline uint64_t freq(void) { uint64_t v; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v)); return v; }
static inline uint64_t ticks_to_ns(uint64_t t) { return t * 1000000000ull / freq(); }

extern uintptr_t uart_base;
static void put_c(char c) {
    if (uart_base > 1) {
        volatile uint32_t *u = (volatile uint32_t *)uart_base;
        if (c == '\n') { while (u[6] & (1 << 5)) {} u[0] = '\r'; }
        while (u[6] & (1 << 5)) {}
        u[0] = (uint32_t)c;
    } else {
        microkit_dbg_putc(c);
    }
}
static void put_s(const char *s) { while (*s) put_c(*s++); }
static void put_u(uint64_t v) {
    char b[24]; int i = 23; b[i] = 0;
    do { b[--i] = '0' + v % 10; v /= 10; } while (v);
    put_s(&b[i]);
}
static void bench(const char *name, uint64_t v, const char *unit) {
    put_s("BENCH "); put_s(name); put_c(' '); put_u(v); put_c(' '); put_s(unit); put_c('\n');
}
