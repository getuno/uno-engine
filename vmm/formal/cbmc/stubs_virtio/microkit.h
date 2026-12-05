/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal Microkit stub for CBMC verification of libvmm virtio C files.
 */
#pragma once

#include <stdint.h>

static const char *microkit_name = "vmm";

typedef struct {
    uint64_t pc;
    uint64_t reg;
} seL4_UserContext;
