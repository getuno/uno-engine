/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The guest's side of the comparison with Firecracker (docs/X1_G1_HW.md, p. 3 and p. 4): the same static program in
 * the stand's initrd under both engines (manager/sys/guest_init runs it on uno_cpuid=1 / uno_touch=MIB).
 *
 * cpuidloop [N [ROUNDS]]  ROUNDS rounds (default 50) of N CPUID leaf 0 (default 20000), the TSC read before and
 *                         after each round: every CPUID is a VM exit under both engines, so a round's TSC cycles / N is
 *                         the price of one exit and its return as the guest sees it (the worst case: nothing but
 *                         exits). One line: "UNO_CPUID|N n rounds r: TSC cycles per CPUID p50 a p90 b min c max d".
 * cpuidloop touch MIB     writes one byte in every 4 KiB page of MIB MiB (anonymous memory, then freed): the VMM
 *                         has backed all of the guest's RAM afterwards (p. 1: the EPT tables of all of it).
 *                         One line: "UNO_TOUCH|MIB MiB touched in T ms".
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi)::"memory");
    return (uint64_t)hi << 32 | lo;
}

static inline void cpuid0(void)
{
    uint32_t a = 0, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)::"memory");
}

static int cmp(const void *x, const void *y)
{
    uint64_t a = *(const uint64_t *)x, b = *(const uint64_t *)y;
    return a < b ? -1 : a > b;
}

static int touch(unsigned long mib)
{
    struct timespec t0, t1;
    size_t len = (size_t)mib << 20;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    volatile uint8_t *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("UNO_TOUCH|%lu MiB: mmap failed\n", mib);
        return 1;
    }
    for (size_t off = 0; off < len; off += 4096) {
        p[off] = 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    munmap((void *)p, len);
    printf("UNO_TOUCH|%lu MiB touched in %ld ms\n", mib,
           (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "touch")) {
        return touch(strtoul(argv[2], NULL, 0));
    }
    unsigned long n = argc > 1 ? strtoul(argv[1], NULL, 0) : 20000;
    unsigned long rounds = argc > 2 ? strtoul(argv[2], NULL, 0) : 50;
    if (!n || !rounds || rounds > 100000) {
        fprintf(stderr, "usage: cpuidloop [N [ROUNDS]] | cpuidloop touch MIB\n");
        return 2;
    }
    uint64_t *per = calloc(rounds, sizeof(*per));
    if (!per) {
        return 1;
    }
    cpuid0(); /* the first exit's cold paths out of the rounds */
    for (unsigned long r = 0; r < rounds; r++) {
        uint64_t a = rdtsc();
        for (unsigned long i = 0; i < n; i++) {
            cpuid0();
        }
        per[r] = (rdtsc() - a) / n;
    }
    qsort(per, rounds, sizeof(*per), cmp);
    unsigned long p90 = (rounds * 90 + 99) / 100;
    printf("UNO_CPUID|N %lu rounds %lu: TSC cycles per CPUID p50 %llu p90 %llu min %llu max %llu\n", n, rounds,
           (unsigned long long)per[(rounds + 1) / 2 - 1], (unsigned long long)per[p90 ? p90 - 1 : 0],
           (unsigned long long)per[0], (unsigned long long)per[rounds - 1]);
    free(per);
    return 0;
}
