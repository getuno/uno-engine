/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal guest_t stub for CBMC verification of libvmm virtio C files.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <libvmm/guest_ram.h>

typedef struct guest {
    uint64_t tsc_hz;
    size_t guest_ram_regions_len;
    struct guest_ram_region guest_ram_regions[GUEST_MAX_RAM_REGIONS];
} guest_t;
