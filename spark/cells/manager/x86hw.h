/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark: small x86_64 helpers for the hardware bring-up builds of the cell manager and hello
 * (black box, framebuffer console): TSC, a boot id, busy delays and the machine reset.
 *
 * The reset needs two Microkit I/O port caps (cells/system/gen_system.py):
 *   <ioport id="1" addr="0xcf9" size="1" />   reset control register of the PCH
 *   <ioport id="2" addr="0x64" size="1" />    8042 keyboard controller (fallback) */
#pragma once
#include <stdint.h>
#include <microkit.h>

#if !defined(CONFIG_ARCH_X86_64)
#error "x86hw.h is x86_64-only"
#endif

#define HW_IOPORT_CF9 1
#define HW_IOPORT_KBD 2

static inline uint64_t hw_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* RDRAND if the CPU has it (CPUID.01H:ECX bit 30), else the TSC: unique per boot, only for matching
 * a screen or a black box to a run. */
static inline uint64_t hw_boot_id(uint64_t tsc)
{
    uint32_t a = 1, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    if (c & (1u << 30)) {
        for (int i = 0; i < 16; i++) {
            uint64_t v;
            uint8_t ok;
            __asm__ volatile("rdrand %0; setc %1" : "=r"(v), "=qm"(ok) :: "cc");
            if (ok) return v;
        }
    }
    return tsc;
}

/* Busy wait; tsc_hz = 0 (unknown) waits not at all. */
static inline void hw_delay_us(uint64_t tsc_hz, uint64_t us)
{
    if (!tsc_hz) return;
    uint64_t end = hw_rdtsc() + tsc_hz / 1000000 * us;
    while (hw_rdtsc() < end) {}
}

/* Platform reset through the PCH reset control register, as Linux reboot=pci does for a warm
 * reset: SYS_RST (bit 1) first, then RST_CPU (bit 2) rising. Returns only if nothing happened. */
static inline void hw_reset_cf9(uint64_t tsc_hz)
{
    __asm__ volatile("mfence" ::: "memory");
    hw_delay_us(tsc_hz, 10000); /* let the memory controller drain the last writes */
    microkit_x86_ioport_write_8(HW_IOPORT_CF9, 0xcf9, 0x02);
    hw_delay_us(tsc_hz, 50);
    microkit_x86_ioport_write_8(HW_IOPORT_CF9, 0xcf9, 0x06);
    hw_delay_us(tsc_hz, 500000);
}

/* Fallback: pulse the reset line through the 8042 keyboard controller. */
static inline void hw_reset_kbd(uint64_t tsc_hz)
{
    for (int i = 0; i < 100000 && (microkit_x86_ioport_read_8(HW_IOPORT_KBD, 0x64) & 0x02); i++) {}
    microkit_x86_ioport_write_8(HW_IOPORT_KBD, 0x64, 0xfe);
    hw_delay_us(tsc_hz, 500000);
}
