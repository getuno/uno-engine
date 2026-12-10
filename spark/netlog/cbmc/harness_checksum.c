/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* CBMC proof harness for nl_inet_checksum() over every length 0..NL_FRAME_MAX (1514 bytes).
 *
 * Uses exact-size malloc(len) so any read past p[len - 1] is caught as a bounds violation. */
#include "proto.h"
#include <stdint.h>
#include <stdlib.h>

#ifdef __CPROVER__
#define ASSERT(cond, msg) __CPROVER_assert((cond), (msg))
#define ASSUME(cond) __CPROVER_assume((cond))
size_t nondet_size_t(void);
uint32_t nondet_u32(void);
#else
#include <assert.h>
#define ASSERT(cond, msg) assert(cond)
#define ASSUME(cond) ((void)(cond))
static size_t nondet_size_t(void) { return 20; }
static uint32_t nondet_u32(void) { return 0; }
#endif

int main(void)
{
    size_t len = nondet_size_t();
    ASSUME(len <= NL_FRAME_MAX);

    /* Running sum passed by callers in proto.c is either 0 or pseudo_sum() <= 5 * 0xffff + 17. */
    uint32_t sum = nondet_u32();
    ASSUME(sum <= 0x60000u);

    uint8_t *buf = len ? (uint8_t *)malloc(len) : NULL;
    if (len > 0) {
        ASSUME(buf != NULL);
    }

    uint16_t c = nl_inet_checksum(buf, len, sum);
    (void)c;

    free(buf);
    return 0;
}
