/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC stub (harness_guest_ram.c): logging is a no-op; ranges_overlap is extracted from vendor util.c by run.sh. */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#define LOG_VMM_ERR(...) do { } while (0)
bool ranges_overlap(uint64_t left_start, uint64_t left_end, uint64_t right_start, uint64_t right_end);
