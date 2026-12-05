/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm X1 for hardware, protection domain X1_RESET: resets the machine when the VMM that has
 * the final verdict asks for it. Exists only in a system built with HW_AUTORESET_S > 0
 * (x1/hw/meta_hw.py --autoreset): then it is the one owner of the two I/O ports (the kernel
 * hands a port out once, so the VMMs cannot each have them).
 *
 * Reset control register 0xCF9: 0x06 resets the CPU and the platform ("hard reset"), 0x0E does
 * the same with a power cycle ("full reset"); bit 2 acts on its 0 -> 1 edge, so each value is
 * preceded by the same without it. Last resort: the keyboard controller's reset line (command
 * 0xFE to port 0x64). A second between the steps; if the machine survives all of them this
 * returns and the VMM writes "RESET FAILED" on the screen.
 */
#include <stdint.h>
#include <microkit.h>
#include "x1hw.h"

static const struct x1hw_state *const st = (const struct x1hw_state *)X1HW_STATE_VADDR;

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static void spin_ms(uint64_t ms)
{
    uint64_t hz = st->tsc_hz ? st->tsc_hz : 2400000000ull;
    uint64_t end = rdtsc() + ms * (hz / 1000);
    while (rdtsc() < end) {
        __asm__ volatile("pause");
    }
}

void init(void)
{
}

void notified(microkit_channel ch)
{
    microkit_x86_ioport_write_8(X1HW_IOPORT_CF9, 0xcf9, 0x02);
    microkit_x86_ioport_write_8(X1HW_IOPORT_CF9, 0xcf9, 0x06);
    spin_ms(1000);
    microkit_x86_ioport_write_8(X1HW_IOPORT_CF9, 0xcf9, 0x0a);
    microkit_x86_ioport_write_8(X1HW_IOPORT_CF9, 0xcf9, 0x0e);
    spin_ms(1000);
    microkit_x86_ioport_write_8(X1HW_IOPORT_KBD, 0x64, 0xfe);
    spin_ms(1000);
}
