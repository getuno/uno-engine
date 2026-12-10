/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Sound over-approximating stubs for SHA-256 / HMAC-SHA256 / ct_equal under CBMC.
 *
 * Proving memory safety and protocol invariants of netlog/proto.c does not require
 * SAT-unrolling 64 rounds of SHA-256 compression. Instead:
 *  - Every input/output buffer passed to hmac_sha256* / ct_equal is bounds-checked
 *    with __CPROVER_r_ok / __CPROVER_w_ok so any OOB pointer/length fails CBMC.
 *  - Outputs and ct_equal return values are nondeterministic, which strictly
 *    over-approximates real crypto (both valid-tag and invalid-tag paths, both
 *    fresh-cookie and stale-cookie paths are explored). */
#include "sha256.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __CPROVER__
uint8_t nondet_u8(void);
int nondet_int(void);
#else
static uint8_t nondet_u8(void) { return 0; }
static int nondet_int(void) { return 0; }
#endif

static void check_read(const void *p, size_t n)
{
#ifdef __CPROVER__
    if (n > 0) {
        __CPROVER_assert(__CPROVER_r_ok(p, n), "crypto input buffer readable");
    }
#else
    (void)p;
    (void)n;
#endif
}

static void check_write_nondet(uint8_t *out, size_t n)
{
#ifdef __CPROVER__
    if (n > 0) {
        __CPROVER_assert(__CPROVER_w_ok(out, n), "crypto output buffer writable");
        __CPROVER_havoc_slice(out, n);
    }
#else
    for (size_t i = 0; i < n; i++) {
        out[i] = nondet_u8();
    }
#endif
}

void sha256_init(struct sha256 *s)
{
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 state writable");
#endif
    s->len = 0;
    s->n = 0;
}

void sha256_update(struct sha256 *s, const void *data, size_t len)
{
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 state writable");
#endif
    check_read(data, len);
    s->len += len;
}

void sha256_final(struct sha256 *s, uint8_t out[SHA256_LEN])
{
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(s, sizeof *s), "sha256 state writable");
#endif
    (void)s;
    check_write_nondet(out, SHA256_LEN);
}

void hmac_sha256_init(struct hmac_sha256 *h, const uint8_t *key, size_t klen)
{
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "hmac state writable");
#endif
    check_read(key, klen);
    h->in.len = 0;
    h->out.len = 0;
}

void hmac_sha256_update(struct hmac_sha256 *h, const void *data, size_t len)
{
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "hmac state writable");
#endif
    check_read(data, len);
    h->in.len += len;
}

void hmac_sha256_final(struct hmac_sha256 *h, uint8_t out[SHA256_LEN])
{
#ifdef __CPROVER__
    __CPROVER_assert(__CPROVER_w_ok(h, sizeof *h), "hmac state writable");
#endif
    (void)h;
    check_write_nondet(out, SHA256_LEN);
}

void hmac_sha256(const uint8_t *key, size_t klen, const void *msg, size_t mlen, uint8_t out[SHA256_LEN])
{
    check_read(key, klen);
    check_read(msg, mlen);
    check_write_nondet(out, SHA256_LEN);
}

int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    check_read(a, n);
    check_read(b, n);
    return nondet_int() ? 1 : 0;
}
