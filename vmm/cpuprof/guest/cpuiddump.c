/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm S4: print the CPUID the guest sees (test (a) of docs/SNAPSHOT_CPU_PROFILE.md: the same on
 * every host and every QEMU -cpu, scripts/s1/s1_run.py cpuid). Static Linux user program, in the guest's
 * /root. One line per leaf / subleaf: "CPUID <leaf>.<subleaf> <eax> <ebx> <ecx> <edx>".
 */
#include <stdint.h>
#include <stdio.h>

static void cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}

static void line(uint32_t leaf, uint32_t sub, const uint32_t r[4])
{
    printf("CPUID %08x.%u %08x %08x %08x %08x\n", leaf, sub, r[0], r[1], r[2], r[3]);
}

static void range(uint32_t first)
{
    uint32_t r[4];
    cpuid(first, 0, r);
    uint32_t max = r[0];
    if (max < first || max > first + 0x40) {
        line(first, 0, r);
        return;
    }
    for (uint32_t leaf = first; leaf <= max; leaf++) {
        uint32_t subs = 1;
        if (leaf == 0x4 || leaf == 0xb || leaf == 0x1f) {
            subs = 8; /* until an empty one */
        } else if (leaf == 0x7) {
            cpuid(leaf, 0, r);
            subs = r[0] + 1 > 4 ? 4 : r[0] + 1;
        } else if (leaf == 0xd) {
            subs = 64;
        }
        for (uint32_t sub = 0; sub < subs; sub++) {
            cpuid(leaf, sub, r);
            if (sub > 0 && (leaf == 0x4 ? (r[0] & 0x1f) == 0 : (leaf == 0xb || leaf == 0x1f) ? (r[2] & 0xff00) == 0 : 0)) {
                line(leaf, sub, r);
                break;
            }
            if (leaf == 0xd && sub > 1 && !(r[0] | r[1] | r[2] | r[3])) {
                continue;
            }
            line(leaf, sub, r);
        }
    }
}

int main(void)
{
    range(0);
    range(0x80000000u);
    printf("CPUID_END\n");
    return 0;
}
