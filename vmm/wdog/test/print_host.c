/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * print_host.c — wdog_print.h's formatter (-DWDOG_NO_SDDF) on the host, against the C library's snprintf.
 * make wdog-host-test.
 */
#include <stdio.h>
#include <string.h>

#include "wdog_print.h"

static int fails, checks;

#define SAME(...)                                                                                                 \
    do {                                                                                                          \
        char want[256];                                                                                           \
        snprintf(want, sizeof(want), __VA_ARGS__);                                                                \
        host_out[0] = '\0';                                                                                       \
        sddf_printf(__VA_ARGS__);                                                                                 \
        checks++;                                                                                                 \
        if (strcmp(host_out, want) != 0) {                                                                        \
            fails++;                                                                                              \
            printf("FAIL %s:%d: got [%s] want [%s]\n", __FILE__, __LINE__, host_out, want);                      \
        }                                                                                                         \
    } while (0)

static void expect(const char *got, const char *want, int line)
{
    checks++;
    if (strcmp(got, want) != 0) {
        fails++;
        printf("FAIL %s:%d: got [%s] want [%s]\n", __FILE__, line, got, want);
    }
}

static char *fmt_raw(const char *fmt, ...)
{
    static char buf[256];
    va_list ap;
    va_start(ap, fmt);
    wdog_vformat(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return buf;
}

static char *fmt_small(const char *fmt, ...)
{
    static char buf[8];
    va_list ap;
    va_start(ap, fmt);
    wdog_vformat(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return buf;
}

int main(void)
{
    /* every line wdog.c prints, in its shapes */
    SAME("wdog: armed TCO v2 at 0x%x, reset %s without alive\n", 0x460u, "300.0 s");
    SAME("wdog: LPC 00:1f.0 %04x:%04x PMBASE reg %x RCBA reg %x\n", 0x8086u, 0x8d44u, 0x401u, 0xfed1c001u);
    SAME("wdog: CMOS 0x%x = healthy\n", 0x6cu);
    SAME("%u %u %u", 0u, 7u, 4294967295u);
    SAME("%x %x", 0u, 0xffffffffu);
    SAME("[%s] [%s]", "", "a");
    /* what the review asked for */
    SAME("%d %d %d %d", 0, 42, -1, -2147483647 - 1);
    SAME("%i", -17);
    SAME("%ld %lu %lx", -5L, 123456789012UL, 0xfedcba9876UL);
    SAME("%lld %llu %llx", -9223372036854775807LL - 1, 18446744073709551615ULL, 0x1ULL << 63);
    SAME("%zu %zx", (size_t)99, (size_t)0xabc);
    SAME("%c%c", 'o', 'k');
    SAME("%5u|%05u|%08x|%2x", 42u, 42u, 0xbeefu, 0x1234u);
    SAME("%5d|%05d|%2d|%d|%3d", -3, -3, -42, -7, 5);
    SAME("100%%");
    /* unknown specifiers: '?' and the line goes on (no argument taken) */
    expect(fmt_raw("a %q b %u", 7u), "a ? b 7", __LINE__);
    expect(fmt_raw("tail %"), "tail ?", __LINE__);
    expect(fmt_raw("%p then %s", "x"), "? then x", __LINE__);
    /* a line longer than the buffer is cut, never overrun */
    expect(fmt_small("abcdefghij"), "abcdefg", __LINE__);
    expect(fmt_small("%s", "0123456789"), "0123456", __LINE__);
    expect(fmt_small("ab%08x", 0x1u), "ab00000", __LINE__);
    printf("print_host: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
