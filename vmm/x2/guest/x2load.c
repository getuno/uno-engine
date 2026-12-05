/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm X2: test helper that runs inside the Linux guest (static binary in the initrd, the
 * guest image has no taskset and no stress-ng).
 *
 *   x2load cpus            possible / present / online CPUs and the size of the affinity mask
 *   x2load load [iters]    one worker per online CPU, pinned to it; each computes the same
 *                          integer + floating-point checksum and reports the CPU it ran on;
 *                          the parent compares every result with its own
 *   x2load irq             /proc/interrupts: local timer and IPIs must have been taken on
 *                          every online CPU
 *   x2load plug N          tell the VMM to allow VCPU N (port 0x5e1), bring CPU N online, run a
 *                          worker pinned to it and mark the moment (port 0x5e2); prints the
 *                          guest's own TSC times of each step
 *   x2load unplug N        take CPU N offline, then tell the VMM to forbid VCPU N
 *   x2load cycle N [K]     K times (default 5): allow VCPU N + bring CPU N online, then CPU N
 *                          offline + forbid; prints min / median / max of both times (guest TSC)
 *   x2load tsc [K]         (S3) the TSCs of all online CPUs agree: K times (default 20) for every
 *                          CPU c: TSC on the first CPU, then on c, then on the first CPU again;
 *                          the reading on c must lie between the other two (a VCPU whose TSC
 *                          offset differs from the others' by more than a migration is caught)
 *
 * The VMM ports are the "VMM state port" of the test stand (x2/client_vmm.c); they stand in
 * for the VM manager's SET_VCPUS command.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define PORT_VCPU_CTL 0x5e1
#define PORT_MARK 0x5e2
#define PORT_TSC_KHZ 0x5e4
#define MAX_CPUS 64

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static int port_fd = -1;

static void port_open(void)
{
    port_fd = open("/dev/port", O_RDWR);
    if (port_fd < 0) {
        perror("x2load: /dev/port");
        exit(2);
    }
}

static void outb(uint16_t port, uint8_t v)
{
    if (pwrite(port_fd, &v, 1, port) != 1) {
        perror("x2load: port write");
        exit(2);
    }
}

static uint8_t inb(uint16_t port)
{
    uint8_t v = 0;
    if (pread(port_fd, &v, 1, port) != 1) {
        perror("x2load: port read");
        exit(2);
    }
    return v;
}

static uint64_t tsc_khz(void)
{
    uint64_t v = 0;
    for (int i = 0; i < 4; i++) {
        v |= (uint64_t)inb(PORT_TSC_KHZ + i) << (8 * i);
    }
    return v;
}

static int read_line(const char *path, char *buf, size_t len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, buf, len - 1);
    close(fd);
    if (n < 0) {
        return -1;
    }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) {
        n--;
    }
    buf[n] = 0;
    return 0;
}

static int write_str(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0) {
        return -errno;
    }
    ssize_t n = write(fd, s, strlen(s));
    int err = n < 0 ? -errno : 0;
    close(fd);
    return err;
}

static int pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        return -errno;
    }
    return 0;
}

/* Integer (xorshift64*) and floating-point work with a result that depends on every step.
 * noipa: the compiler must not conclude that a second call with the same argument (in a forked
 * worker) can reuse the result of the first. */
__attribute__((noipa)) static uint64_t work(uint64_t iters)
{
    uint64_t x = 0x9e3779b97f4a7c15ull, sum = 0;
    double f = 0.0;
    for (uint64_t i = 0; i < iters; i++) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        sum += x * 0x2545f4914f6cdd1dull;
        f += (double)(i & 0xffff) * 0.5;
    }
    return sum ^ (uint64_t)f;
}

static int online_cpus(int *cpus)
{
    cpu_set_t set;
    int n = 0;
    if (sched_getaffinity(0, sizeof(set), &set) != 0) {
        return 0;
    }
    for (int c = 0; c < MAX_CPUS; c++) {
        if (CPU_ISSET(c, &set)) {
            cpus[n++] = c;
        }
    }
    return n;
}

static int cmd_cpus(void)
{
    char possible[64] = "?", present[64] = "?", online[64] = "?";
    int cpus[MAX_CPUS];
    read_line("/sys/devices/system/cpu/possible", possible, sizeof(possible));
    read_line("/sys/devices/system/cpu/present", present, sizeof(present));
    read_line("/sys/devices/system/cpu/online", online, sizeof(online));
    printf("X2CPUS possible=%s present=%s online=%s nproc=%d conf=%ld\n", possible, present, online,
           online_cpus(cpus), sysconf(_SC_NPROCESSORS_CONF));
    return 0;
}

struct result {
    int cpu_before, cpu_after;
    uint64_t sum;
    uint64_t tsc;
};

static int cmd_load(uint64_t iters)
{
    int cpus[MAX_CPUS], pipes[MAX_CPUS][2];
    pid_t pids[MAX_CPUS];
    int n = online_cpus(cpus);
    uint64_t t0 = rdtsc();
    uint64_t expect = work(iters);
    uint64_t t_ref = rdtsc() - t0;

    for (int i = 0; i < n; i++) {
        if (pipe(pipes[i]) != 0) {
            perror("pipe");
            return 2;
        }
        pids[i] = fork();
        if (pids[i] < 0) {
            perror("fork");
            return 2;
        }
        if (pids[i] == 0) {
            struct result r = { -1, -1, 0, 0 };
            if (pin(cpus[i]) == 0) {
                r.cpu_before = sched_getcpu();
                uint64_t t = rdtsc();
                r.sum = work(iters);
                r.tsc = rdtsc() - t;
                r.cpu_after = sched_getcpu();
            }
            if (write(pipes[i][1], &r, sizeof(r)) != sizeof(r)) {
                _exit(3);
            }
            _exit(0);
        }
        close(pipes[i][1]);
    }
    int bad = 0;
    uint64_t mask = 0, t_max = 0;
    for (int i = 0; i < n; i++) {
        struct result r;
        int status = 0;
        if (read(pipes[i][0], &r, sizeof(r)) != sizeof(r)) {
            memset(&r, 0xff, sizeof(r));
        }
        waitpid(pids[i], &status, 0);
        int ok = r.cpu_before == cpus[i] && r.cpu_after == cpus[i] && r.sum == expect && status == 0;
        if (ok) {
            mask |= 1ull << cpus[i];
            t_max = r.tsc > t_max ? r.tsc : t_max;
        } else {
            bad++;
            printf("X2LOAD cpu %d: ran on %d..%d, checksum %016llx, expected %016llx, status %d\n", cpus[i],
                   r.cpu_before, r.cpu_after, (unsigned long long)r.sum, (unsigned long long)expect, status);
        }
    }
    uint64_t t_all = rdtsc() - t0;
    printf("X2LOAD_%s cpus=%d mask=0x%llx iters=%llu checksum=%016llx tsc: reference=%llu slowest_worker=%llu "
           "total=%llu\n", bad ? "FAIL" : "OK", n, (unsigned long long)mask, (unsigned long long)iters,
           (unsigned long long)expect, (unsigned long long)t_ref, (unsigned long long)t_max,
           (unsigned long long)t_all);
    return bad ? 1 : 0;
}

static int cmd_irq(void)
{
    FILE *f = fopen("/proc/interrupts", "r");
    char line[4096];
    int ncpu = 0, cpus[MAX_CPUS];
    uint64_t loc[MAX_CPUS] = { 0 }, ipi[MAX_CPUS] = { 0 };
    if (!f) {
        perror("/proc/interrupts");
        return 2;
    }
    /* header: one "CPUn" column per online CPU */
    if (fgets(line, sizeof(line), f)) {
        for (char *p = strstr(line, "CPU"); p && ncpu < MAX_CPUS; p = strstr(p + 3, "CPU")) {
            cpus[ncpu++] = atoi(p + 3);
        }
    }
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ') {
            p++;
        }
        int is_loc = strncmp(p, "LOC:", 4) == 0;
        int is_ipi = strncmp(p, "RES:", 4) == 0 || strncmp(p, "CAL:", 4) == 0;
        if (!is_loc && !is_ipi) {
            continue;
        }
        p += 4;
        for (int i = 0; i < ncpu; i++) {
            uint64_t v = strtoull(p, &p, 10);
            if (is_loc) {
                loc[i] += v;
            } else {
                ipi[i] += v;
            }
        }
    }
    fclose(f);
    int bad = ncpu == 0;
    printf("X2IRQ");
    for (int i = 0; i < ncpu; i++) {
        printf(" cpu%d:timer=%llu,ipi=%llu", cpus[i], (unsigned long long)loc[i], (unsigned long long)ipi[i]);
        /* with one CPU there is nobody to send an IPI */
        if (loc[i] == 0 || (ncpu > 1 && ipi[i] == 0)) {
            bad = 1;
        }
    }
    printf("\nX2IRQ_%s cpus=%d\n", bad ? "FAIL" : "OK", ncpu);
    return bad;
}

static uint64_t us(uint64_t tsc, uint64_t khz)
{
    return khz ? tsc * 1000 / khz : 0;
}

static int cmd_plug(int cpu)
{
    char path[80];
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu);
    port_open();
    uint64_t khz = tsc_khz();
    int p[2];
    if (pipe(p) != 0) {
        return 2;
    }

    uint64_t t0 = rdtsc();
    outb(PORT_VCPU_CTL, 0x80 | cpu); /* the "SET_VCPUS" of the test stand */
    uint64_t t_cmd = rdtsc();
    int err = write_str(path, "1");
    uint64_t t_online = rdtsc();
    if (err) {
        printf("X2PLUG_FAIL cpu=%d: writing %s: %s\n", cpu, path, strerror(-err));
        return 1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        struct result r = { -1, -1, 0, 0 };
        if (pin(cpu) == 0) {
            r.cpu_before = sched_getcpu();
            r.sum = work(1000);
            r.tsc = rdtsc();
            outb(PORT_MARK, cpu); /* the VMM sees this VM exit on the thread of VCPU `cpu` */
            r.cpu_after = sched_getcpu();
        }
        if (write(p[1], &r, sizeof(r)) != sizeof(r)) {
            _exit(3);
        }
        _exit(0);
    }
    struct result r;
    int status = 0;
    close(p[1]);
    if (read(p[0], &r, sizeof(r)) != sizeof(r)) {
        memset(&r, 0xff, sizeof(r));
    }
    waitpid(pid, &status, 0);
    int ok = r.cpu_before == cpu && r.cpu_after == cpu && r.sum == work(1000) && status == 0;
    printf("X2PLUG_%s cpu=%d ran_on=%d guest_tsc_us: command=%llu online_written=%llu work_done=%llu (tsc_khz=%llu)\n",
           ok ? "OK" : "FAIL", cpu, r.cpu_before, (unsigned long long)us(t_cmd - t0, khz),
           (unsigned long long)us(t_online - t0, khz), (unsigned long long)us(r.tsc - t0, khz),
           (unsigned long long)khz);
    return ok ? 0 : 1;
}

static int cmd_unplug(int cpu)
{
    char path[80];
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu);
    port_open();
    uint64_t khz = tsc_khz();
    uint64_t t0 = rdtsc();
    int err = write_str(path, "0");
    uint64_t t_offline = rdtsc();
    if (err) {
        printf("X2UNPLUG_FAIL cpu=%d: writing %s: %s\n", cpu, path, strerror(-err));
        return 1;
    }
    outb(PORT_VCPU_CTL, cpu); /* forbid the VCPU: the VMM reports whether it was parked */
    uint64_t t_cmd = rdtsc();
    printf("X2UNPLUG_OK cpu=%d guest_tsc_us: offline_written=%llu vmm_told=%llu\n", cpu,
           (unsigned long long)us(t_offline - t0, khz), (unsigned long long)us(t_cmd - t0, khz));
    return 0;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* Up and down K times. "up" = from the VMM's allow command to the end of the write of
 * cpuN/online = 1 (Linux returns when the CPU runs and is in the scheduler); "down" = the write
 * of cpuN/online = 0 (Linux returns when the CPU is dead) plus the forbid command. */
static int cmd_cycle(int cpu, int k)
{
    char path[80];
    uint64_t up[64], down[64];
    if (k < 1 || k > 64) {
        k = 5;
    }
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu);
    port_open();
    uint64_t khz = tsc_khz();
    for (int i = 0; i < k; i++) {
        uint64_t t0 = rdtsc();
        outb(PORT_VCPU_CTL, 0x80 | cpu);
        int err = write_str(path, "1");
        uint64_t t1 = rdtsc();
        if (err) {
            printf("X2CYCLE_FAIL cpu=%d round=%d: online: %s\n", cpu, i, strerror(-err));
            return 1;
        }
        /* the CPU must really run: one pinned process on it */
        pid_t pid = fork();
        if (pid == 0) {
            _exit(pin(cpu) == 0 && sched_getcpu() == cpu ? 0 : 1);
        }
        int status = 1;
        waitpid(pid, &status, 0);
        if (status != 0) {
            printf("X2CYCLE_FAIL cpu=%d round=%d: no process ran on it\n", cpu, i);
            return 1;
        }
        uint64_t t2 = rdtsc();
        err = write_str(path, "0");
        outb(PORT_VCPU_CTL, cpu);
        uint64_t t3 = rdtsc();
        if (err) {
            printf("X2CYCLE_FAIL cpu=%d round=%d: offline: %s\n", cpu, i, strerror(-err));
            return 1;
        }
        up[i] = us(t1 - t0, khz);
        down[i] = us(t3 - t2, khz);
        printf("X2CYCLE round %d: up %llu us, down %llu us\n", i, (unsigned long long)up[i],
               (unsigned long long)down[i]);
    }
    qsort(up, k, sizeof(up[0]), cmp_u64);
    qsort(down, k, sizeof(down[0]), cmp_u64);
    printf("X2CYCLE_OK cpu=%d rounds=%d up_us: min=%llu median=%llu max=%llu down_us: min=%llu median=%llu "
           "max=%llu (guest TSC, tsc_khz=%llu)\n", cpu, k, (unsigned long long)up[0], (unsigned long long)up[k / 2],
           (unsigned long long)up[k - 1], (unsigned long long)down[0], (unsigned long long)down[k / 2],
           (unsigned long long)down[k - 1], (unsigned long long)khz);
    return 0;
}

/* S3: after a snapshot is restored every VCPU must have the guest's TSC (one TSC offset for all). */
static int cmd_tsc(int k)
{
    int cpus[MAX_CPUS];
    int n = online_cpus(cpus);
    int bad = 0;
    int64_t worst = 0; /* largest |c - midpoint| seen, TSC ticks */
    uint64_t span_max = 0;
    if (k < 1) {
        k = 20;
    }
    for (int j = 1; j < n; j++) {
        for (int i = 0; i < k; i++) {
            if (pin(cpus[0]) != 0) {
                return 2;
            }
            uint64_t a = rdtsc();
            if (pin(cpus[j]) != 0 || sched_getcpu() != cpus[j]) {
                printf("X2TSC cpu %d: could not run there\n", cpus[j]);
                return 2;
            }
            uint64_t c = rdtsc();
            if (pin(cpus[0]) != 0) {
                return 2;
            }
            uint64_t b = rdtsc();
            int64_t mid = (int64_t)(c - a) - (int64_t)((b - a) / 2);
            if (mid < 0 ? -mid > worst : mid > worst) {
                worst = mid < 0 ? -mid : mid;
            }
            span_max = b - a > span_max ? b - a : span_max;
            if (!(a <= c && c <= b)) {
                bad++;
                if (bad <= 5) {
                    printf("X2TSC cpu %d round %d: cpu%d %llu, cpu%d %llu, cpu%d %llu (out of order by %lld)\n", cpus[j],
                           i, cpus[0], (unsigned long long)a, cpus[j], (unsigned long long)c, cpus[0],
                           (unsigned long long)b, (long long)(c < a ? (int64_t)(c - a) : (int64_t)(c - b)));
                }
            }
        }
    }
    printf("X2TSC_%s cpus=%d rounds=%d out_of_order=%d worst_from_midpoint=%lld span_max=%llu (TSC ticks)\n",
           bad ? "FAIL" : "OK", n, k, bad, (long long)worst, (unsigned long long)span_max);
    return bad ? 1 : 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "cpus")) {
        return cmd_cpus();
    } else if (argc >= 2 && !strcmp(argv[1], "load")) {
        return cmd_load(argc >= 3 ? strtoull(argv[2], NULL, 0) : 60000000ull);
    } else if (argc >= 2 && !strcmp(argv[1], "irq")) {
        return cmd_irq();
    } else if (argc >= 3 && !strcmp(argv[1], "plug")) {
        return cmd_plug(atoi(argv[2]));
    } else if (argc >= 3 && !strcmp(argv[1], "unplug")) {
        return cmd_unplug(atoi(argv[2]));
    } else if (argc >= 3 && !strcmp(argv[1], "cycle")) {
        return cmd_cycle(atoi(argv[2]), argc >= 4 ? atoi(argv[3]) : 5);
    } else if (argc >= 2 && !strcmp(argv[1], "tsc")) {
        return cmd_tsc(argc >= 3 ? atoi(argv[2]) : 20);
    }
    fprintf(stderr, "usage: x2load cpus | load [iters] | irq | plug N | unplug N | cycle N [K] | tsc [K]\n");
    return 2;
}
