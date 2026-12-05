/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC stub (harness_guest_ram.c): guest_t as in vendor libvmm include/libvmm/guest.h (x86_64), RAM part only. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <libvmm/guest_ram.h>
typedef struct guest {
    uint64_t tsc_hz;
    size_t guest_ram_regions_len;
    struct guest_ram_region guest_ram_regions[GUEST_MAX_RAM_REGIONS];
} guest_t;
