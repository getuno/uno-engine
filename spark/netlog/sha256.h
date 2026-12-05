/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104), written from the standards.
 * No allocation, no libc beyond memcpy/memset; test vectors in tests/test_netlog.c. */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define SHA256_LEN 32
#define SHA256_BLOCK 64

struct sha256 {
    uint32_t h[8];
    uint64_t len;              /* bytes fed so far */
    uint8_t buf[SHA256_BLOCK]; /* partial block */
    size_t n;                  /* bytes in buf */
};

void sha256_init(struct sha256 *s);
void sha256_update(struct sha256 *s, const void *data, size_t len);
void sha256_final(struct sha256 *s, uint8_t out[SHA256_LEN]);

struct hmac_sha256 {
    struct sha256 in, out;
};

void hmac_sha256_init(struct hmac_sha256 *h, const uint8_t *key, size_t klen);
void hmac_sha256_update(struct hmac_sha256 *h, const void *data, size_t len);
void hmac_sha256_final(struct hmac_sha256 *h, uint8_t out[SHA256_LEN]);
void hmac_sha256(const uint8_t *key, size_t klen, const void *msg, size_t mlen, uint8_t out[SHA256_LEN]);

/* 1 if the n bytes are equal; the time does not depend on where they differ. */
int ct_equal(const uint8_t *a, const uint8_t *b, size_t n);
