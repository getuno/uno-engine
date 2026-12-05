/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* host stub for v13/test_tsc_given: printf, LOG_VMM_ERR, and the TSC and CPUID of the simulated host */
#pragma once
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>
#define LOG_VMM_ERR(...) do { printf("%s|ERROR: ", microkit_name); printf(__VA_ARGS__); } while (0)
uint64_t rdtsc(void);
void cpuid(uint32_t leaf, uint32_t subleaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d);
