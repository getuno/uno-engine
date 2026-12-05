/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark broker: lwIP's compiler/platform header. The same file serves the PD (freestanding, the few
 * libc declarations lwIP needs are in ../libc) and the host test (a normal C library). */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define LWIP_NO_INTTYPES_H 1
#define LWIP_NO_UNISTD_H 1
#define LWIP_NO_CTYPE_H 1
#define X8_F "02x"
#define U16_F "u"
#define S16_F "d"
#define X16_F "x"
#define U32_F "u"
#define S32_F "d"
#define X32_F "x"
#define SZT_F "zu"

/* No printf in the PD: lwIP's debug output is off (LWIP_DEBUG 0), and a failed assertion - lwIP found its
 * own state impossible - stops the broker with one status line (net.c); the manager restarts it. */
#define LWIP_PLATFORM_DIAG(x) do { } while (0)
__attribute__((noreturn)) void bk_lwip_assert(const char *msg, int line, const char *file);
#define LWIP_PLATFORM_ASSERT(x) bk_lwip_assert(x, __LINE__, __FILE__)

uint32_t bk_rand32(void);
#define LWIP_RAND() bk_rand32()
