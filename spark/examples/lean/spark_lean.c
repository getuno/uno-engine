// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// A Lean program as a Spark app: the WASI reactor's `spark_handle` runs the
// program's `main` once per call (a fresh instance per call) with the request body as stdin, and
// answers with the runner's JSON:
//   {"ok", "stdout", "stderr", "result": null, "error", "truncated", "exit", "phases_us": {"exec"}}
// stdout/stderr together at most 64 KiB; error = {"type": "uncaught exception", "message", ...}
// when `main` threw. The program's C (lean -c) is compiled with -Dmain=lean_program_main.
// GET /proof answers the proof log of the build (embedded as lean_proof_log, build.sh --spark).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "spark.h"

int lean_program_main(int argc, char ** argv);
void lean_wasi_set_std_file(int fd, FILE * f);
const char * lean_wasi_error(void);
extern const char lean_proof_log[];
extern const unsigned lean_proof_log_len;
extern const char lean_program_source[];
extern const unsigned lean_program_source_len;

#define MAX_OUT (64 * 1024)

typedef struct { char * p; size_t len, cap; int oom; } buf;
static void put(buf * b, const char * s, size_t n) {
    if (b->oom) return;
    if (b->len + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap : 1024;
        while (c < b->len + n + 1) c *= 2;
        char * q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = 0;
}
static void puts_(buf * b, const char * s) { put(b, s, strlen(s)); }
/* A JSON string of s[0..n): quotes, backslash and control characters escaped; UTF-8 kept. */
static void jstr(buf * b, const char * s, size_t n) {
    put(b, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        char e[8];
        if (c == '"') put(b, "\\\"", 2);
        else if (c == '\\') put(b, "\\\\", 2);
        else if (c == '\n') put(b, "\\n", 2);
        else if (c == '\r') put(b, "\\r", 2);
        else if (c == '\t') put(b, "\\t", 2);
        else if (c < 0x20) { snprintf(e, sizeof e, "\\u%04x", c); put(b, e, 6); }
        else put(b, (const char *)&s[i], 1);
    }
    put(b, "\"", 1);
}
/* At most `max` bytes of s, not splitting a UTF-8 character. */
static size_t cut_utf8(const char * s, size_t n, size_t max) {
    if (n <= max) return n;
    size_t k = max;
    while (k > 0 && ((unsigned char)s[k] & 0xC0) == 0x80) k--;
    return k;
}
static long long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}
static int answer(int status, const char * ctype, const char * body, size_t n) {
    char head[160];
    int hl = snprintf(head, sizeof head, "{\"status\":%d,\"headers\":[[\"content-type\",\"%s\"],[\"cache-control\",\"no-store\"]]}", status, ctype);
    return spark_respond(head, (size_t)hl, body, n) < 0;
}

/* The string value of "key" in the request head's JSON (method and url carry no escapes). */
static size_t jfield(const char * j, const char * key, char * out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char * p = j ? strstr(j, pat) : NULL;
    out[0] = 0;
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == ':') p++;
    if (*p++ != '"') return 0;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) out[n++] = *p++;
    out[n] = 0;
    return n;
}

static int handle(void) {
    spark_bytes head, body;
    char method[16], url[512];
    spark_take(spark_req_head(), &head);
    jfield((const char *)head.data, "method", method, sizeof method);
    jfield((const char *)head.data, "url", url, sizeof url);
    spark_bytes_free(&head);
    /* the path: after "scheme://host", up to '?' */
    const char * path = strstr(url, "://");
    path = path ? strchr(path + 3, '/') : url;
    if (!path) path = "/";
    size_t pl = strcspn(path, "?");
    if (strcmp(method, "GET") == 0 && pl == 6 && strncmp(path, "/proof", 6) == 0)
        return answer(200, "text/plain; charset=utf-8", lean_proof_log, lean_proof_log_len);
    if (strcmp(method, "GET") == 0 && pl == 7 && strncmp(path, "/source", 7) == 0)
        return answer(200, "text/plain; charset=utf-8", lean_program_source, lean_program_source_len);
    if (spark_request_body(&body) < 0) { body.data = NULL; body.len = 0; }

    char * out = NULL, * err = NULL;
    size_t out_n = 0, err_n = 0;
    FILE * o = open_memstream(&out, &out_n);
    FILE * e = open_memstream(&err, &err_n);
    FILE * in = body.len ? fmemopen(body.data, body.len, "r") : NULL;
    if (!o || !e) return answer(500, "application/json", "{\"error\":\"no_memory\"}", 21);
    lean_wasi_set_std_file(0, in);
    lean_wasi_set_std_file(1, o);
    lean_wasi_set_std_file(2, e);

    char * argv[] = {"main", NULL};
    long long t0 = now_us();
    int code = lean_program_main(1, argv);
    long long t1 = now_us();
    fflush(o);
    fflush(e);

    size_t on = cut_utf8(out, out_n, MAX_OUT);
    size_t en = cut_utf8(err, err_n, MAX_OUT - on);
    int truncated = on < out_n || en < err_n;
    const char * uncaught = lean_wasi_error();

    buf b = {0};
    char num[64];
    puts_(&b, "{\"ok\":");
    puts_(&b, code == 0 && !uncaught ? "true" : "false");
    puts_(&b, ",\"stdout\":");
    jstr(&b, out ? out : "", on);
    puts_(&b, ",\"stderr\":");
    jstr(&b, err ? err : "", en);
    puts_(&b, ",\"result\":null,\"error\":");
    if (uncaught) {
        puts_(&b, "{\"type\":\"uncaught exception\",\"message\":");
        jstr(&b, uncaught, strlen(uncaught));
        puts_(&b, ",\"line\":null,\"column\":null}");
    } else if (code != 0) {
        snprintf(num, sizeof num, "{\"type\":\"exit\",\"message\":\"main returned %d\",\"line\":null,\"column\":null}", code);
        puts_(&b, num);
    } else {
        puts_(&b, "null");
    }
    snprintf(num, sizeof num, ",\"truncated\":%s,\"exit\":%d,\"phases_us\":{\"exec\":%lld}}", truncated ? "true" : "false", code, t1 - t0);
    puts_(&b, num);
    if (b.oom) return answer(500, "application/json", "{\"error\":\"no_memory\"}", 21);
    return answer(200, "application/json", b.p, b.len);
}
SPARK_HANDLER(handle)
