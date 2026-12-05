/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: MIT */
/*
 * Uno Spark SDK for C and C++ — ABI `spark` v1 (docs/S1_DESIGN.md §4–§5). Header only.
 *
 *   #include "spark.h"
 *   static int handle(void) {
 *       int64_t hits = 0;
 *       spark_kv_incr_str("default", "hits", 1, &hits);
 *       return spark_respond_text(200, "text/plain", "hello", 5) < 0;
 *   }
 *   SPARK_HANDLER(handle)
 *
 * Build as a WASI reactor (wasi-sdk, see SETUP.md):
 *   clang --target=wasm32-wasip1 -mexec-model=reactor -O2 -I sdk/c app.c -o app.wasm
 *
 * The standard library works through WASI: printf/fprintf(stderr) lines go to the Spark's log,
 * getenv() sees public variables, fopen() reads files of the deploy bundle under "/" (writing
 * fails with EROFS), time()/clock_gettime() and getentropy() come from the platform.
 *
 * Conventions: every raw import returns int64_t, >= 0 on success (a length, a number or a host
 * buffer handle) and a negative SPARK_E* code on failure. Large results stay on the host as a
 * buffer: read them with spark_take(), which allocates with malloc() — free with spark_bytes_free().
 * Structured data (HTTP heads, lists, query results) is JSON; bodies and values are raw bytes.
 */
#ifndef UNO_SPARK_H
#define UNO_SPARK_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SPARK_NOT_FOUND (-1)
#define SPARK_BAD_ARG (-2)
#define SPARK_DENIED (-3)
#define SPARK_LIMIT (-4)
#define SPARK_TOO_LARGE (-5)
#define SPARK_TIMEOUT (-6)
#define SPARK_UNAVAILABLE (-7) /* retry later */
#define SPARK_CONFLICT (-8)    /* KV version mismatch */
#define SPARK_INTERNAL (-9)
#define SPARK_NO_MEMORY (-100) /* SDK-side: malloc failed */

#define SPARK_LOG_INFO 1
#define SPARK_LOG_WARN 2
#define SPARK_LOG_ERROR 3

/* ------------------------------------------------------------------ raw ABI (spark v1) */

#define SPARK_IMPORT(name) __attribute__((import_module("spark"), import_name(#name)))

SPARK_IMPORT(log) void spark_log(uint32_t level, const void *msg, size_t len);
SPARK_IMPORT(buf_len) int64_t spark_buf_len(uint32_t h);
SPARK_IMPORT(buf_read) int64_t spark_buf_read(uint32_t h, uint32_t off, void *dst, size_t len);
SPARK_IMPORT(buf_drop) void spark_buf_drop(uint32_t h);

SPARK_IMPORT(req_head) int64_t spark_req_head(void); /* -> buf: {"method","url","headers":[[k,v],...]} */
SPARK_IMPORT(req_body) int64_t spark_req_body(void); /* -> buf */
/* head: {"status": 200, "headers": [["Content-Type", "text/plain"], ...]}. Once per invocation. */
SPARK_IMPORT(respond) int64_t spark_respond(const void *head, size_t hl, const void *body, size_t bl);

SPARK_IMPORT(kv_get) int64_t spark_kv_get(const char *ns, size_t nl, const char *key, size_t kl);
/* opts: JSON {"ttl": seconds >= 60, "if_version": n}, both optional ("" = none). -> new version */
SPARK_IMPORT(kv_put)
int64_t spark_kv_put(const char *ns, size_t nl, const char *key, size_t kl, const void *val, size_t vl, const char *opts, size_t ol);
SPARK_IMPORT(kv_delete) int64_t spark_kv_delete(const char *ns, size_t nl, const char *key, size_t kl);
/* opts: JSON {"prefix", "cursor", "limit"}. -> buf: {"keys": [{"key","version","expires_at"}], "cursor"} */
SPARK_IMPORT(kv_list) int64_t spark_kv_list(const char *ns, size_t nl, const char *opts, size_t ol);
/* Atomic counter (stored as decimal text); the new value is written to *out. */
SPARK_IMPORT(kv_incr) int64_t spark_kv_incr(const char *ns, size_t nl, const char *key, size_t kl, int64_t delta, int64_t *out);

SPARK_IMPORT(storage_get) int64_t spark_storage_get(const char *path, size_t pl);
SPARK_IMPORT(storage_put)
int64_t spark_storage_put(const char *path, size_t pl, const void *data, size_t dl, const char *ctype, size_t cl);
SPARK_IMPORT(storage_delete) int64_t spark_storage_delete(const char *path, size_t pl);
SPARK_IMPORT(storage_list) int64_t spark_storage_list(const char *opts, size_t ol);
/* opts: {"method": "GET"|"PUT", "ttl": seconds}. -> buf: pre-signed URL */
SPARK_IMPORT(storage_url) int64_t spark_storage_url(const char *path, size_t pl, const char *opts, size_t ol);

/* params: JSON array. -> buf: {"columns", "rows", "rowCount"} */
SPARK_IMPORT(db_query)
int64_t spark_db_query(const char *db, size_t dl, const char *sql, size_t sl, const char *params, size_t pl);
/* stmts: JSON [{"sql", "params"}, ...], one transaction. */
SPARK_IMPORT(db_batch) int64_t spark_db_batch(const char *db, size_t dl, const char *stmts, size_t sl);

/* req: OpenAI chat-completions JSON. -> buf: response JSON */
SPARK_IMPORT(ai_chat) int64_t spark_ai_chat(const char *req, size_t rl);

/* head: {"method","url","headers":[[k,v],...]}. -> buf: {"status","headers"}; body buf handle in *body_h */
SPARK_IMPORT(fetch) int64_t spark_fetch(const char *head, size_t hl, const void *body, size_t bl, uint32_t *body_h);

/* Public variable, or a placeholder for a secret that the gateway expands in fetch to the
 * secret's allowed hosts. -> buf */
SPARK_IMPORT(env_get) int64_t spark_env_get(const char *name, size_t nl);
/* Constant-time comparison with a secret: 1 equal, 0 not. */
SPARK_IMPORT(secret_eq) int64_t spark_secret_eq(const char *name, size_t nl, const void *data, size_t dl);
/* alg: "sha256". -> buf: raw MAC */
SPARK_IMPORT(secret_hmac)
int64_t spark_secret_hmac(const char *name, size_t nl, const char *alg, size_t al, const void *data, size_t dl);

/* Export the request handler: SPARK_HANDLER(fn) with `int fn(void)`, 0 = answered. */
#define SPARK_HANDLER(fn)                                                                   \
    __attribute__((export_name("spark_handle"))) int spark_handle(void) { return (fn)(); }

/* ------------------------------------------------------------------ helpers */

typedef struct {
    uint8_t *data; /* NUL-terminated for convenience (not counted in len) */
    size_t len;
} spark_bytes;

static inline const char *spark_error_name(int64_t code) {
    switch (code) {
    case SPARK_NOT_FOUND: return "not_found";
    case SPARK_BAD_ARG: return "bad_arg";
    case SPARK_DENIED: return "denied";
    case SPARK_LIMIT: return "limit";
    case SPARK_TOO_LARGE: return "too_large";
    case SPARK_TIMEOUT: return "timeout";
    case SPARK_UNAVAILABLE: return "unavailable";
    case SPARK_CONFLICT: return "conflict";
    case SPARK_INTERNAL: return "internal";
    case SPARK_NO_MEMORY: return "no_memory";
    default: return code < 0 ? "unknown" : "ok";
    }
}

/* Move host buffer `h` (or pass through an error) into *out; returns the length or an error. */
static inline int64_t spark_take(int64_t h, spark_bytes *out) {
    out->data = NULL;
    out->len = 0;
    if (h < 0) return h;
    int64_t n = spark_buf_len((uint32_t)h);
    if (n < 0) return n;
    uint8_t *p = (uint8_t *)malloc((size_t)n + 1);
    if (!p) {
        spark_buf_drop((uint32_t)h);
        return SPARK_NO_MEMORY;
    }
    int64_t got = spark_buf_read((uint32_t)h, 0, p, (size_t)n);
    spark_buf_drop((uint32_t)h);
    if (got < 0) {
        free(p);
        return got;
    }
    p[got] = 0;
    out->data = p;
    out->len = (size_t)got;
    return got;
}

static inline void spark_bytes_free(spark_bytes *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
}

static inline void spark_log_str(uint32_t level, const char *msg) { spark_log(level, msg, strlen(msg)); }

static inline int64_t spark_request_head(spark_bytes *out) { return spark_take(spark_req_head(), out); }
static inline int64_t spark_request_body(spark_bytes *out) { return spark_take(spark_req_body(), out); }

/* Copy `s` as a JSON string body (no quotes) into dst (may be NULL to measure); returns the length. */
static inline size_t spark__json_escape(char *dst, const char *s, size_t n) {
    static const char hex[] = "0123456789abcdef";
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '"' || ch == '\\') {
            if (dst) dst[o] = '\\', dst[o + 1] = (char)ch;
            o += 2;
        } else if (ch < 0x20) {
            if (dst) memcpy(dst + o, "\\u00", 4), dst[o + 4] = hex[ch >> 4], dst[o + 5] = hex[ch & 15];
            o += 6;
        } else {
            if (dst) dst[o] = (char)ch;
            o += 1;
        }
    }
    return o;
}

/* Small JSON writer over a malloc'd buffer, enough for HTTP heads. */
typedef struct {
    char *p;
    size_t len, cap;
    int oom;
} spark__buf;

static inline void spark__put(spark__buf *b, const char *s, size_t n, int escape) {
    size_t need = escape ? spark__json_escape(NULL, s, n) : n;
    if (b->oom) return;
    if (b->len + need + 1 > b->cap) {
        size_t cap = (b->len + need + 1) * 2;
        char *p = (char *)realloc(b->p, cap);
        if (!p) {
            b->oom = 1;
            return;
        }
        b->p = p;
        b->cap = cap;
    }
    if (escape) spark__json_escape(b->p + b->len, s, n);
    else memcpy(b->p + b->len, s, n);
    b->len += need;
    b->p[b->len] = 0;
}

static inline void spark__lit(spark__buf *b, const char *s) { spark__put(b, s, strlen(s), 0); }
static inline void spark__str(spark__buf *b, const char *s) {
    spark__lit(b, "\"");
    spark__put(b, s, strlen(s), 1);
    spark__lit(b, "\"");
}
static inline void spark__int(spark__buf *b, int64_t v) {
    char tmp[24];
    int i = 23, neg = v < 0;
    uint64_t u = neg ? 0 - (uint64_t)v : (uint64_t)v;
    tmp[i] = 0;
    do tmp[--i] = (char)('0' + u % 10); while ((u /= 10) != 0);
    if (neg) tmp[--i] = '-';
    spark__lit(b, tmp + i);
}

/* `headers`: NULL-terminated array of name, value, name, value, ... (may be NULL). */
static inline void spark__headers(spark__buf *b, const char *const *headers) {
    spark__lit(b, "\"headers\":[");
    for (size_t i = 0; headers && headers[i] && headers[i + 1]; i += 2) {
        spark__lit(b, i ? ",[" : "[");
        spark__str(b, headers[i]);
        spark__lit(b, ",");
        spark__str(b, headers[i + 1]);
        spark__lit(b, "]");
    }
    spark__lit(b, "]");
}

/* Answer the request. `headers` as above. */
static inline int64_t spark_respond_with(int status, const char *const *headers, const void *body, size_t len) {
    spark__buf b = {0};
    spark__lit(&b, "{\"status\":");
    spark__int(&b, status);
    spark__lit(&b, ",");
    spark__headers(&b, headers);
    spark__lit(&b, "}");
    int64_t r = b.oom ? SPARK_NO_MEMORY : spark_respond(b.p, b.len, body, len);
    free(b.p);
    return r;
}

static inline int64_t spark_respond_text(int status, const char *content_type, const void *body, size_t len) {
    const char *h[] = {"Content-Type", content_type, NULL};
    return spark_respond_with(status, h, body, len);
}

/* --- KV (NUL-terminated names) */
static inline int64_t spark_kv_get_str(const char *ns, const char *key, spark_bytes *out) {
    return spark_take(spark_kv_get(ns, strlen(ns), key, strlen(key)), out);
}
static inline int64_t spark_kv_put_str(const char *ns, const char *key, const void *val, size_t len) {
    return spark_kv_put(ns, strlen(ns), key, strlen(key), val, len, "", 0);
}
static inline int64_t spark_kv_delete_str(const char *ns, const char *key) {
    return spark_kv_delete(ns, strlen(ns), key, strlen(key));
}
static inline int64_t spark_kv_incr_str(const char *ns, const char *key, int64_t delta, int64_t *out) {
    return spark_kv_incr(ns, strlen(ns), key, strlen(key), delta, out);
}

/* --- Cloud storage */
static inline int64_t spark_storage_get_str(const char *path, spark_bytes *out) {
    return spark_take(spark_storage_get(path, strlen(path)), out);
}
static inline int64_t spark_storage_put_str(const char *path, const void *data, size_t len, const char *ctype) {
    return spark_storage_put(path, strlen(path), data, len, ctype, strlen(ctype));
}

/* --- Postgres over HTTP and Uno AI (JSON in, JSON out) */
static inline int64_t spark_db_query_str(const char *db, const char *sql, const char *params_json, spark_bytes *out) {
    return spark_take(spark_db_query(db, strlen(db), sql, strlen(sql), params_json, strlen(params_json)), out);
}
static inline int64_t spark_ai_chat_str(const char *req_json, spark_bytes *out) {
    return spark_take(spark_ai_chat(req_json, strlen(req_json)), out);
}

/* --- fetch */
typedef struct {
    int status;
    spark_bytes head; /* {"status","headers"} */
    spark_bytes body;
} spark_response;

static inline void spark_response_free(spark_response *r) {
    spark_bytes_free(&r->head);
    spark_bytes_free(&r->body);
}

/* Outgoing HTTP request through the platform's egress (SSRF-guarded, secrets expanded). */
static inline int64_t spark_fetch_simple(const char *method, const char *url, const char *const *headers, const void *body,
                                         size_t len, spark_response *out) {
    memset(out, 0, sizeof *out);
    spark__buf b = {0};
    spark__lit(&b, "{\"method\":");
    spark__str(&b, method);
    spark__lit(&b, ",\"url\":");
    spark__str(&b, url);
    spark__lit(&b, ",");
    spark__headers(&b, headers);
    spark__lit(&b, "}");
    if (b.oom) {
        free(b.p);
        return SPARK_NO_MEMORY;
    }
    uint32_t body_h = 0;
    int64_t hh = spark_fetch(b.p, b.len, body, len, &body_h);
    free(b.p);
    if (hh < 0) return hh;
    int64_t r = spark_take(hh, &out->head);
    if (r >= 0) r = spark_take((int64_t)body_h, &out->body);
    else spark_buf_drop(body_h);
    if (r < 0) {
        spark_response_free(out);
        return r;
    }
    /* the head is written by the platform: {"headers":[...],"status":N} */
    const char *s = strstr((const char *)out->head.data, "\"status\":");
    out->status = s ? atoi(s + 9) : 0;
    return out->status;
}

/* --- env and secrets */
static inline int64_t spark_env_get_str(const char *name, spark_bytes *out) {
    return spark_take(spark_env_get(name, strlen(name)), out);
}
static inline int64_t spark_secret_eq_str(const char *name, const void *data, size_t len) {
    return spark_secret_eq(name, strlen(name), data, len);
}
static inline int64_t spark_secret_hmac_sha256(const char *name, const void *data, size_t len, spark_bytes *out) {
    return spark_take(spark_secret_hmac(name, strlen(name), "sha256", 6, data, len), out);
}

#ifdef __cplusplus
}
#endif
#endif /* UNO_SPARK_H */
