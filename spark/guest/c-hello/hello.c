/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: MIT */
/*
 * Spark example in C: the C standard library over WASI plus the `spark` ABI through sdk/c/spark.h.
 *
 * Body: one command per line —
 *   ping              answer "pong" and nothing else (used for start-up numbers)
 *   fetch <url>       GET <url> through the platform
 *   sleep_ms <n>      nanosleep (WASI poll_oneoff: waiting, not CPU)
 *   exit_before <n>   exit(n) before answering
 *   exit_after <n>    exit(n) right after answering
 * Otherwise answers a JSON report of what the platform gave it (the same report as guest/go-hello
 * and guest/rust-hello, checked by `spark-gw langs`).
 */
#include "spark.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

extern char **environ;

/* --- tiny JSON object writer into a fixed buffer (truncates rather than overflows) */
static char out[64 << 10];
static size_t olen;
static int first = 1;

static void raw(const char *s, size_t n) {
    if (olen + n >= sizeof out) n = sizeof out - 1 - olen;
    memcpy(out + olen, s, n);
    olen += n;
    out[olen] = 0;
}
static void key(const char *k) {
    raw(first ? "{\"" : ",\"", 2);
    first = 0;
    raw(k, strlen(k));
    raw("\":", 2);
}
static void jstr(const char *s, size_t n) {
    raw("\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        char esc[8];
        if (c == '"' || c == '\\') esc[0] = '\\', esc[1] = (char)c, raw(esc, 2);
        else if (c < 0x20) raw(esc, (size_t)snprintf(esc, sizeof esc, "\\u%04x", c));
        else raw((const char *)&c, 1);
    }
    raw("\"", 1);
}
static void kstr(const char *k, const char *v) {
    key(k);
    if (v) jstr(v, strlen(v));
    else raw("null", 4);
}
static void kint(const char *k, long long v) {
    char b[32];
    key(k);
    raw(b, (size_t)snprintf(b, sizeof b, "%lld", v));
}

static long long now_ns(clockid_t id) {
    struct timespec ts;
    clock_gettime(id, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* value of "<name> <value>" line in the body, or NULL */
static const char *arg(const char *body, const char *name, char *buf, size_t cap) {
    size_t n = strlen(name);
    for (const char *l = body; l && *l; l = strchr(l, '\n'), l = l ? l + 1 : NULL) {
        if (strncmp(l, name, n) == 0 && (l[n] == ' ' || l[n] == '\n' || l[n] == 0)) {
            const char *v = l[n] == ' ' ? l + n + 1 : l + n;
            size_t len = strcspn(v, "\n");
            if (len >= cap) len = cap - 1;
            memcpy(buf, v, len);
            buf[len] = 0;
            return buf;
        }
    }
    return NULL;
}

static int handle(void) {
    spark_bytes body;
    if (spark_request_body(&body) < 0) return 1;
    const char *b = (const char *)body.data;
    char v[2048];
    olen = 0; /* a fresh instance per request today; stay correct if instances get reused */
    first = 1;

    if (arg(b, "ping", v, sizeof v)) return spark_respond_text(200, "text/plain", "pong", 4) < 0;
    if (arg(b, "exit_before", v, sizeof v)) exit(atoi(v));

    printf("hello from c\n");
    fprintf(stderr, "stderr line from c\n");

    kstr("lang", "c");
    kstr("greeting", getenv("GREETING"));
    key("env_keys");
    raw("[", 1);
    for (char **e = environ; e && *e; e++) {
        if (e != environ) raw(",", 1);
        jstr(*e, strcspn(*e, "="));
    }
    raw("]", 1);

    int64_t hits = -1;
    int64_t r = spark_kv_incr_str("default", "hits", 1, &hits);
    if (r < 0) kstr("kv_error", spark_error_name(r));
    kint("hits", hits);

    if (arg(b, "fetch", v, sizeof v)) {
        spark_response resp;
        int64_t st = spark_fetch_simple("GET", v, NULL, NULL, 0, &resp);
        kint("fetch_status", st);
        if (st >= 0) {
            kstr("fetch_body", (const char *)resp.body.data);
            spark_response_free(&resp);
        }
    }

    long long m0 = now_ns(CLOCK_MONOTONIC);
    kint("realtime_ms", now_ns(CLOCK_REALTIME) / 1000000);
    struct timespec res;
    clock_getres(CLOCK_MONOTONIC, &res);
    kint("clock_res_ns", res.tv_sec * 1000000000LL + res.tv_nsec);

    unsigned char rnd[16];
    char hex[33];
    if (getentropy(rnd, sizeof rnd) == 0) {
        for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", rnd[i]);
        kstr("random", hex);
    }

    FILE *f = fopen("/data/hello.txt", "r");
    if (f) {
        char text[256];
        size_t n = fread(text, 1, sizeof text - 1, f);
        text[n] = 0;
        fclose(f);
        kstr("file", text);
    } else {
        kstr("file_error", strerror(errno));
    }

    key("dir");
    raw("[", 1);
    DIR *d = opendir("/data");
    int nd = 0;
    for (struct dirent *e; d && (e = readdir(d));) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        if (nd++) raw(",", 1);
        jstr(e->d_name, strlen(e->d_name));
    }
    if (d) closedir(d);
    raw("]", 1);

    errno = 0;
    f = fopen("/data/new.txt", "w");
    kstr("write_error", f ? NULL : strerror(errno));
    if (f) fclose(f);
    errno = 0;
    f = fopen("/../etc/passwd", "r");
    kstr("escape_error", f ? NULL : strerror(errno));
    if (f) fclose(f);

    if (arg(b, "sleep_ms", v, sizeof v)) {
        long ms = atol(v);
        struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
        long long t0 = now_ns(CLOCK_MONOTONIC);
        nanosleep(&ts, NULL);
        kint("slept_ms", (now_ns(CLOCK_MONOTONIC) - t0) / 1000000);
    }
    int mono_ok = now_ns(CLOCK_MONOTONIC) >= m0;
    key("monotonic_ok");
    raw(mono_ok ? "true" : "false", mono_ok ? 4 : 5);
    raw("}", 1);

    int64_t rc = spark_respond_text(200, "application/json", out, olen);
    if (arg(b, "exit_after", v, sizeof v)) exit(atoi(v));
    spark_bytes_free(&body);
    return rc < 0;
}

SPARK_HANDLER(handle)
