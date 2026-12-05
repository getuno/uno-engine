/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * test_pci_bar.c — host test of nic/pci_bar.h: which BAR holds the registers, for the BAR layouts of the devices
 * the windows meet (make r8169-test).
 */
#include <stdio.h>

#include "../../pci_bar.h"

static uint32_t bars[6];
static uint32_t rd(void *ctx, uint32_t off)
{
    (void)ctx;
    return off >= 0x10 && off < 0x28 ? bars[(off - 0x10) / 4] : 0xdeadbeef;
}

static int fails, checks;
static void expect(const char *what, uint32_t b0, uint32_t b1, uint32_t b2, uint32_t b3, uint32_t b4, uint32_t b5,
                   int want_i, uint64_t want_base)
{
    uint32_t v[6] = { b0, b1, b2, b3, b4, b5 };
    for (int i = 0; i < 6; i++) {
        bars[i] = v[i];
    }
    uint64_t base;
    int i = pci_first_mem_bar(rd, NULL, &base);
    checks++;
    if (i != want_i || base != want_base) {
        fails++;
        printf("  FAIL %s: BAR%d %#llx, want BAR%d %#llx\n", what, i, (unsigned long long)base, want_i,
               (unsigned long long)want_base);
    }
}

int main(void)
{
    printf("pci_bar: the first memory BAR with a base\n");
    /* RTL8168 as on a laptop: I/O BAR0, BAR1 0, 64-bit BAR2 (registers), 64-bit BAR4 (MSI-X) */
    expect("RTL8168", 0x0000e001, 0, 0xf7a04004, 0, 0xf7a00004, 0, 2, 0xf7a04000);
    expect("RTL8168 above 4 GiB", 0x0000e001, 0, 0x0000000c, 0x00000060, 0xf7a00004, 0, 2, 0x6000000000ull);
    expect("RTL8168 32-bit BAR2", 0x0000e001, 0, 0xf7a04000, 0, 0, 0, 2, 0xf7a04000);
    /* e1000e: 32-bit memory BAR0 (registers), BAR1 flash, BAR2 I/O */
    expect("e1000e", 0xf7c00000, 0xf7c20000, 0x0000f041, 0, 0, 0, 0, 0xf7c00000);
    /* xHCI / NVMe: 64-bit memory BAR0 */
    expect("xHCI", 0xfebf0004, 0, 0, 0, 0, 0, 0, 0xfebf0000);
    expect("NVMe above 4 GiB", 0x00000004, 0x00000001, 0, 0, 0, 0, 0, 0x100000000ull);
    /* unassigned: a 64-bit BAR0 of 0 is skipped with its high half (BAR1 is not read as a BAR of its own) */
    expect("unassigned 64-bit BAR0, then BAR2", 0x00000004, 0, 0xf0000000, 0, 0, 0, 2, 0xf0000000);
    expect("nothing assigned", 0, 0, 0, 0, 0, 0, -1, 0);
    expect("I/O only", 0x0000e001, 0x0000e101, 0, 0, 0, 0, -1, 0);
    expect("64-bit in the last slot", 0x0000e001, 0, 0, 0, 0, 0xf0000004, -1, 0);
    expect("prefetchable 32-bit", 0x0000e001, 0xf0000008, 0, 0, 0, 0, 1, 0xf0000000);
    printf("pci_bar test: %d checks, %s\n", checks, fails ? "FAIL" : "PASS");
    return fails != 0;
}
