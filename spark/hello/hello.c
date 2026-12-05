/*
 * Copyright 2021, Breakaway Consulting Pty. Ltd.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <stdint.h>
#include <microkit.h>

#if defined(CONFIG_ARCH_X86_64)
/* Uno Spark: on x86_64 the PD owns its console UART (SPARK_COM_PORT, hello/Makefile) and programs
 * it itself, so the line appears with a release kernel too, on whichever COM port the server's
 * Serial-over-LAN uses. A debug kernel prints its boot log on the command line's debug_port. */
#include "serial16550.h"
#ifdef SPARK_FB
/* SPARK_FB=<phys>: the same text also on the screen (cells/manager/fbcon.h); hello has no timer
 * and no reset, so it never holds a page and the screen stays as it is at the end. */
#include "fbcon.h"
#ifndef SPARK_VARIANT
#define SPARK_VARIANT "hello"
#endif
#endif
#ifdef SPARK_NET
/* SPARK_NET=1: every console byte also goes into the ring the netlog PD serves over UDP
 * (netlog/logring.h, netlog/client.py); hello then prints netlog's own status lines, forever. */
#include "logring.h"
uintptr_t nl_ring_base = 1, nl_diag_base = 1;
#endif
static void put_c(char c)
{
    if (c == '\n') com_putc('\r');
    com_putc(c);
#ifdef SPARK_FB
    fb_putc(c);
#endif
#ifdef SPARK_NET
    nl_ring_putc(nl_ring_base, c);
#endif
}
static void put_s(const char *s)
{
    for (; *s; s++) put_c(*s);
}
#endif

void init(void)
{
#if defined(CONFIG_ARCH_X86_64)
    com_init();
#ifdef SPARK_NET
    nl_ring_init(nl_ring_base);
#endif
#ifdef SPARK_FB
    fb_init(SPARK_VARIANT, hw_boot_id(hw_rdtsc()), 0);
#endif
    put_s("hello, world\n");
#ifdef SPARK_FB
    struct fb_str b = { .n = 0 };
    if (fb.on) {
        fs_s(&b, "hello: framebuffer "); fs_mode(&b, SPARK_FB);
        fs_s(&b, fb.from_grub ? " (from GRUB)\n" : " (build-time)\n");
    } else {
        fs_s(&b, "hello: framebuffer OFF: "); fs_s(&b, fb.why_off);
        if (fb.from_grub) { fs_s(&b, " (GRUB "); fs_mode(&b, fb.grub_addr); fs_c(&b, ')'); }
        fs_c(&b, '\n');
    }
    put_s(b.s);
#endif
#ifdef SPARK_NET
    /* Never returns: netlog (priority 254) preempts this loop whenever it has something to do; the
     * machine leaves this state by a reset from netlog (client command or its dead-man timer). */
    put_s("hello: console also on the network; netlog's status lines follow\n");
    for (uint64_t pos = 0;;) {
        nl_diag_pump(nl_diag_base, &pos, put_c);
        seL4_Yield();
    }
#endif
#else
    microkit_dbg_puts("hello, world\n");
#endif
}

void notified(microkit_channel ch)
{
}
