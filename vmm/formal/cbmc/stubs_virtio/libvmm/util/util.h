/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal util.h stub for CBMC verification of libvmm virtio C files.
 * Logging is a no-op; assert maps to __CPROVER_assert so any triggered assert fails CBMC.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif

#define LOG_VMM(...) do { } while (0)
#define LOG_VMM_ERR(...) do { } while (0)
#define LOG_BLOCK_ERR(...) do { } while (0)
#define LOG_NET_ERR(...) do { } while (0)
#define printf(...) ((int)0)

#ifndef assert
#define assert(cond) __CPROVER_assert((cond), "libvmm assert: " #cond)
#endif

bool ranges_overlap(uint64_t left_start, uint64_t left_end, uint64_t right_start, uint64_t right_end);
