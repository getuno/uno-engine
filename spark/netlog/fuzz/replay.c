/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The smoke driver of the netlog fuzz targets, for a compiler without libFuzzer (cc with ASan and
 * UBSan): every file named or found in the directories named, each in a heap block of exactly its
 * size, then a fixed set of mutations of each (deterministic: the same inputs on every run).
 *   replay [-m mutations-per-input] <file|dir>...
 * Exit 0 when every input passed; a failed check aborts (common.h FZ_CHECK). */
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static unsigned long runs;
static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint64_t next(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static void one(const uint8_t *d, size_t n)
{
    uint8_t *h = malloc(n ? n : 1);
    memcpy(h, d, n);
    LLVMFuzzerTestOneInput(h, n);
    free(h);
    runs++;
}

static void mutate(const uint8_t *d, size_t n, unsigned count)
{
    size_t cap = n + 64;
    uint8_t *m = malloc(cap);
    for (unsigned k = 0; k < count; k++) {
        memcpy(m, d, n);
        size_t len = n;
        unsigned edits = 1 + next() % 4;
        for (unsigned e = 0; e < edits; e++) {
            uint64_t r = next();
            switch (r % 5) {
            case 0: if (len) m[(r >> 8) % len] ^= (uint8_t)(1u << ((r >> 4) & 7)); break;
            case 1: if (len) m[(r >> 8) % len] = (uint8_t)(r >> 40); break;
            case 2: if (len) len = (r >> 8) % len; break;
            case 3: if (len < cap) m[len++] = (uint8_t)(r >> 8); break;
            default: if (len >= 2) { size_t a = (r >> 8) % len, b = (r >> 24) % len; uint8_t t = m[a]; m[a] = m[b]; m[b] = t; } break;
            }
        }
        one(m, len);
    }
    free(m);
}

static void file(const char *path, unsigned muts)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    uint8_t *buf = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        if (n == cap) { cap = cap ? cap * 2 : 4096; buf = realloc(buf, cap); }
        size_t r = fread(buf + n, 1, cap - n, f);
        if (!r) break;
        n += r;
    }
    fclose(f);
    one(buf, n);
    mutate(buf, n, muts);
    free(buf);
}

static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void path(const char *p, unsigned muts)
{
    struct stat sb;
    if (stat(p, &sb)) { perror(p); exit(2); }
    if (!S_ISDIR(sb.st_mode)) { file(p, muts); return; }
    DIR *d = opendir(p);
    char **names = NULL;
    size_t k = 0, cap = 0;
    for (struct dirent *e; (e = readdir(d));) {
        if (e->d_name[0] == '.') continue;
        if (k == cap) { cap = cap ? cap * 2 : 64; names = realloc(names, cap * sizeof *names); }
        size_t l = strlen(p) + strlen(e->d_name) + 2;
        names[k] = malloc(l);
        snprintf(names[k++], l, "%s/%s", p, e->d_name);
    }
    closedir(d);
    if (k) qsort(names, k, sizeof *names, cmp); /* the same order on every machine */
    for (size_t j = 0; j < k; j++) { path(names[j], muts); free(names[j]); }
    free(names);
}

int main(int argc, char **argv)
{
    unsigned muts = 200;
    int a = 1;
    if (a + 1 < argc && !strcmp(argv[a], "-m")) { muts = (unsigned)strtoul(argv[a + 1], NULL, 10); a += 2; }
    if (a >= argc) { fprintf(stderr, "usage: %s [-m n] <file|dir>...\n", argv[0]); return 2; }
    for (; a < argc; a++) path(argv[a], muts);
    /* and inputs nobody wrote */
    uint8_t r[512];
    for (unsigned k = 0; k < muts * 4; k++) {
        size_t n = next() % sizeof r;
        for (size_t j = 0; j < n; j++) r[j] = (uint8_t)next();
        one(r, n);
    }
    printf("%lu inputs, all checks held\n", runs);
    return 0;
}
