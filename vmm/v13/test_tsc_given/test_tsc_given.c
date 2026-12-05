/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Host test of v13/patches/libvmm/0011 (the TSC rate given by the VMM, docs/TSC_FROM_MANAGER.md): libvmm's
 * own src/arch/x86_64/tsc.c of a prepared tree (0004 + 0009 + 0011), compiled with gcc of this machine
 * against stubs (stubs/: microkit, sDDF timer client, rdtsc and cpuid of a simulated host).
 *
 *   L=<a libvmm tree with v13 0009 and 0011 applied>   # e.g. build/v13/libvmm
 *   cc -O1 -Wall -Werror -DCONFIG_X86_SVM -I v13/test_tsc_given/stubs -I $L/include \
 *      -DTSC_C="\"$L/src/arch/x86_64/tsc.c\"" -o /tmp/test_tsc_given v13/test_tsc_given/test_tsc_given.c && /tmp/test_tsc_given
 *
 * Checks: a given rate is taken on AMD without a single call to the timer server; 0 and a rate outside
 * 100 MHz..20 GHz are measured as before; on Intel CPUID leaf 0x15 wins over a given rate, and without
 * leaf 0x15 the given rate is taken.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include TSC_C

const char microkit_name[] = "test";

/* the simulated host: a TSC at HOST_HZ, the timer server's clock in ns; every call moves time on */
#define HOST_HZ 4469249241ull
static uint64_t now_ns;
static unsigned long timer_calls;
static int intel;
static uint32_t max_leaf;

uint64_t sddf_timer_time_now(microkit_channel ch)
{
    (void)ch;
    timer_calls++;
    now_ns += 1500; /* a protected call */
    return now_ns;
}

uint64_t rdtsc(void)
{
    now_ns += 10;
    return (uint64_t)((unsigned __int128)now_ns * HOST_HZ / 1000000000u);
}

void cpuid(uint32_t leaf, uint32_t subleaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    (void)subleaf;
    *a = *b = *c = *d = 0;
    if (leaf == 0) {
        *a = max_leaf;
        if (intel) {
            *b = CPUID_0H_GENUINEINTEL_EBX;
            *c = CPUID_0H_GENUINEINTEL_ECX;
            *d = CPUID_0H_GENUINEINTEL_EDX;
        } else {
            *b = 0x68747541; /* "AuthenticAMD" */
            *c = 0x444d4163;
            *d = 0x69746e65;
        }
    } else if (leaf == 0x15 && max_leaf >= 0x15) {
        *a = 2;     /* TSC / crystal = 200 / 2 */
        *b = 200;
        *c = 24000; /* crystal 24 MHz: TSC 2.4 GHz */
    }
}

static int fails;

static void check(const char *name, int is_intel, uint32_t leaf, uint64_t given, uint64_t want_lo, uint64_t want_hi,
                  int want_timer_calls)
{
    intel = is_intel;
    max_leaf = leaf;
    timer_calls = 0;
    tsc_set_host_hz(given);
    uint64_t hz = get_host_tsc_hz(0);
    int ok = hz >= want_lo && hz <= want_hi && (want_timer_calls ? timer_calls > 0 : timer_calls == 0);
    printf("%s: %s: %lu Hz, %lu calls to the timer server\n", ok ? "PASS" : "FAIL", name, (unsigned long)hz,
           timer_calls);
    fails += !ok;
}

int main(void)
{
    const uint64_t lo = HOST_HZ - HOST_HZ / 100000, hi = HOST_HZ + HOST_HZ / 100000; /* measured: within 10 ppm */
    check("AMD, rate given: taken, nothing measured", 0, 0x10, 4469249241ull, 4469249241ull, 4469249241ull, 0);
    check("AMD, rate 0 (old manager): measured", 0, 0x10, 0, lo, hi, 1);
    check("AMD, rate 5 Hz (not plausible): measured", 0, 0x10, 5, lo, hi, 1);
    check("AMD, rate 30 GHz (not plausible): measured", 0, 0x10, 30000000000ull, lo, hi, 1);
    check("AMD, rate 100 MHz (lowest plausible): taken", 0, 0x10, 100000000ull, 100000000ull, 100000000ull, 0);
    check("Intel with CPUID leaf 0x15, rate given: CPUID wins", 1, 0x16, 4469249241ull, 2400000000ull, 2400000000ull, 0);
    check("Intel without leaf 0x15, rate given: taken", 1, 0x0d, 3000000000ull, 3000000000ull, 3000000000ull, 0);
    tsc_set_host_hz(0);
    printf("TSC GIVEN: %s (7 cases)\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
