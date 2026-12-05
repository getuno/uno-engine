/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * hog.c — the stand's hung system: on its notification it spins forever at a priority above wdog and the manager
 * stub. Nothing below it runs again; only the chipset's timer can end this.
 */
#include <microkit.h>
#include <sddf/util/printf.h>

void init(void)
{
}

void notified(microkit_channel ch)
{
    sddf_printf("hog: spinning forever\n");
    for (volatile unsigned long n = 0;; n++) {
    }
}
