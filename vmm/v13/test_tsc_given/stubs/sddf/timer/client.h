/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* host stub for v13/test_tsc_given: the timer server's clock (simulated in the test) */
#pragma once
#include <stdint.h>
#include <microkit.h>
uint64_t sddf_timer_time_now(microkit_channel ch);
