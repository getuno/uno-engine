/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark, hardware batch 1: the watchdog PD (see b1.h).
 *
 * Highest priority, a tiny budget every SPARK_B1_WDOG_PERIOD (cells/system/gen_system.py): init() never
 * returns, seL4_Yield() gives up the rest of the budget, so the loop below runs once per period whatever
 * the manager is doing - computing, blocked on a cell that never answers, or not started at all.
 * It is the only PD with the reset ports, so the machine always goes back to the firmware (and from
 * there to the GRUB default, Ubuntu):
 *   state B1_ST_RESET            the manager finished showing its pages: reset now;
 *   a step outlived its deadline  banner with the step's name for SPARK_B1_HUNG_HOLD_MS over whatever is on
 *                                 the screen, then the report pages and the data block collected so far
 *                                 (final page: FAIL, the step's name), then reset;
 *   no manager after 120 s        banner, then reset (the report region was never initialised);
 *   SPARK_NET images only         netlog passes on a reset ordered by its authenticated client: reset now.
 * The budget is generous (50 ms every 250 ms) only for that last job: while everything is fine the loop
 * uses a few microseconds per period. */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include "b1.h"
#if SPARK_NET
/* Image with the network console: this PD stays the only owner of the reset ports, and netlog asks
 * here for the reset an authenticated client ordered (netlog/logring.h, docs/NET_I350_PLAN.md). */
#include "logring.h"
uintptr_t nl_reset_base = 1;
#endif

#ifndef SPARK_B1_HUNG_HOLD_MS
#define SPARK_B1_HUNG_HOLD_MS 15000
#endif

uintptr_t tsc_info_base = 1;
static uint64_t hz;

static __attribute__((noreturn)) void reset_machine(void)
{
    hw_reset_cf9(hz);
    hw_reset_kbd(hz);
    if (fb.on) fb_row(fb.rows - 1, "RESET FAILED (0xcf9, 8042) - reset the machine through the BMC", true);
    for (;;) seL4_Yield();
}

static __attribute__((noreturn)) void hung(const char *what, const char *phase)
{
    if (fb.on) {
        struct fb_str b = { .n = 0 };
        fs_s(&b, "WATCHDOG: "); fs_s(&b, what);
        fb_row(fb.rows - 3, b.s, true);
        b.n = 0; fs_s(&b, "step: "); fs_s(&b, phase);
        fb_row(fb.rows - 2, b.s, true);
        uint64_t end = hw_rdtsc() + hz / 1000 * SPARK_B1_HUNG_HOLD_MS;
        for (uint64_t now; (now = hw_rdtsc()) < end; ) {
            b.n = 0; fs_s(&b, "B1 HUNG - result pages in "); fs_u(&b, (end - now) / hz + 1); fs_s(&b, " s, then machine reset");
            fb_row(fb.rows - 1, b.s, true);
            hw_delay_us(hz, 250000);
        }
        if (*(volatile uint64_t *)&b1()->magic == B1_MAGIC) {
            b.n = 0; fs_s(&b, "WATCHDOG: hung in: "); fs_s(&b, phase);
            b1_verdict(0, b.s);
            b1_show_pages("watchdog");
        }
    }
    reset_machine();
}

void init(void)
{
    hz = (uint64_t)*(volatile uint32_t *)(tsc_info_base + 16) * 1000000ull;
    fb_setup("b1", 0, hz);
    uint64_t born = hw_rdtsc();
    for (;;) {
        struct b1_shared *s = b1();
        uint64_t now = hw_rdtsc();
#if SPARK_NET
        if (nl_reset_base > 1 && nl_reset_asked(nl_reset_base)) {
            if (fb.on) fb_row(fb.rows - 1, "NETLOG: machine reset passed on by the network console", true);
            reset_machine();
        }
#endif
        if (*(volatile uint64_t *)&s->magic != B1_MAGIC) {
            if (now - born > hz * 120) hung("the manager did not start within 120 s", "boot");
        } else if (b1_state() == B1_ST_RESET) {
            reset_machine();
        } else {
            uint64_t dl = *(volatile uint64_t *)&s->deadline;
            if (dl && now > dl) {
                char phase[sizeof(s->phase)];
                b1_copy(phase, s->phase, sizeof(phase));
                hung("a step did not finish in its time", phase);
            }
        }
        seL4_Yield();
    }
}

void notified(microkit_channel ch) { (void)ch; }

static void b1_log(const char *s) { (void)s; }
static void b1_net_tail(uint64_t hz) { (void)hz; }
void *memset(void *d, int c, unsigned long n) { char *a = d; while (n--) *a++ = (char)c; return d; }
void *memcpy(void *d, const void *s, unsigned long n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
