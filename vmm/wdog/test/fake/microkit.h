/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The host stand-in for <microkit.h> in wdog/test/print_host.c: microkit_dbg_puts appends to a buffer.
 */
#pragma once
#include <string.h>

static char host_out[1024];
static inline void microkit_dbg_puts(const char *s)
{
    strncat(host_out, s, sizeof(host_out) - strlen(host_out) - 1);
}
