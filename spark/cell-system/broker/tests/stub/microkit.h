/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host test (broker/tests/test_net.c): what net.c and cells/manager/x86hw.h want from <microkit.h>.
 * The reset helpers of x86hw.h are never called by the broker; their port calls do nothing here. */
#pragma once
#include <stdint.h>
#define CONFIG_ARCH_X86_64 1
static inline void microkit_x86_ioport_write_8(unsigned ch, uint16_t port, uint8_t v) { (void)ch; (void)port; (void)v; }
static inline uint8_t microkit_x86_ioport_read_8(unsigned ch, uint16_t port) { (void)ch; (void)port; return 0; }
