// SPDX-License-Identifier: MIT
/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * uno-vmm 2.2: a uno-ctl client in the service VM over /dev/uno-ctl (UNO_CTL_IOC_CALL), for the stand and
 * for hands. Frames are built by offset from docs/UNO_CTL.md §3, §5 (the production client is b1/unoctl).
 *
 *   unoctl info | hello | stats [VM] | create VM | resume VM | destroy VM | events
 *   unoctl wait SECONDS     wait until the VM manager has signalled the channel once (it serves uno-ctl)
 *   unoctl seq              the seq the driver will continue after (UNO_CTL_IOC_INFO.last_seq)
 *   unoctl selftest         the stand's script: prints UCTL|TEST <name>: PASS/FAIL lines, exit 1 on a failure
 *   unoctl reload-check S   after rmmod/insmod: the driver continues after seq S, and HELLO works
 *   unoctl disk VM WINDOW BACKEND FILE   R2 of gap 2.3: a Linux VM whose disk is FILE, served by BACKEND
 *                           (uno-ring-blk) over ring window WINDOW; the guest writes and reads it back
 *                           (manager/sys/guest_init) and powers off; the file must hold what it wrote
 *   unoctl r3 VM WINDOW BACKEND BASE CYCLES   R3 of gap 2.3: CYCLES rounds of CREATE, guest I/O with a hash
 *                           check, PAUSE (the fence: the backend says quiesced), RESUME, DESTROY on ring window
 *                           WINDOW, each VM's disk a copy of BASE (BACKEND clone); then a read-only disk, a window
 *                           held open (E_RING_BUSY), windows without a VM touched (BACKEND touch); and one cycle of
 *                           parallel load (many requests in flight, PAUSE/RESUME among them)
 *   unoctl net VM WINDOW BACKEND DISK_BACKEND   R4 of gap 2.3: a Linux VM whose network is ring window WINDOW,
 *                           bridged by BACKEND (uno-ring-net) to tap/bridge unob0 here (its disk, which the protocol
 *                           requires, is window WINDOW + 1 served by DISK_BACKEND, uno-ring-blk): ping, an HTTP fetch
 *                           with a hash check and a PAUSE/RESUME in it, forged source MAC/IPv4 cut by the VMM's
 *                           filter, DESTROY, pool back
 *   unoctl r5 VM DISK_WINDOW NET_WINDOW BLK NET SNAP CYCLES   R5 of gap 2.3: a Linux VM with a disk (BLK,
 *                           uno-ring-blk) and a network (NET, uno-ring-net) writes a known pattern; CYCLES rounds of
 *                           SNAPSHOT into a file here (SNAP, uno-ring-snap save) with the disk's copy beside it,
 *                           DESTROY, RESTORE of the file into a new VM (uno-ring-snap restore) that checks its disk and
 *                           pings; then damaged files are refused (RESTORE_FAILED) and the pool is back
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <arpa/inet.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "uno_ctl_uapi.h"

#define MAGIC_REQ 0x4C544355u /* "UCTL" */
#define VER_MINOR 6
enum { OP_HELLO = 0x01, OP_CREATE = 0x10, OP_DESTROY = 0x11, OP_PAUSE = 0x12, OP_RESUME = 0x13, OP_STATS = 0x40,
       OP_LIST = 0x41, OP_EVENT = 0x42 };
enum { S_OK = 0, S_BAD_MAGIC = 1, S_INVALID_ARG = 7, S_NO_SUCH_VM = 8, S_NO_MEMORY = 13, S_RING_BUSY = 15, S_RATE_LIMITED = 16 };
/* manager/sel4/mgr/src/backend.rs images, manager/sys/cell_test.c modes */
#define IMAGE_VMM 0
#define IMAGE_TEST 1
#define MODE_COUNT 3
#define CHUNK_BYTES (2u << 20)
#define DEV "/dev/uno-ctl"

static int fd = -1;
static int failures;

static void put16(uint8_t *b, int o, uint16_t v) { b[o] = v; b[o + 1] = v >> 8; }
static void put32(uint8_t *b, int o, uint32_t v) { put16(b, o, v); put16(b, o + 2, v >> 16); }
static void put64(uint8_t *b, int o, uint64_t v) { put32(b, o, v); put32(b, o + 4, v >> 32); }
static uint16_t get16(const uint8_t *b, int o) { return b[o] | b[o + 1] << 8; }
static uint32_t get32(const uint8_t *b, int o) { return get16(b, o) | (uint32_t)get16(b, o + 2) << 16; }
static uint64_t get64(const uint8_t *b, int o) { return get32(b, o) | (uint64_t)get32(b, o + 4) << 32; }

static void request(struct uno_ctl_call *c, uint16_t op, uint64_t vm)
{
    memset(c, 0, sizeof(*c));
    put32(c->req, 0, MAGIC_REQ);
    put16(c->req, 4, 1);
    put16(c->req, 6, VER_MINOR);
    put16(c->req, 12, op);
    put64(c->req, 16, vm);
}

static int status(const struct uno_ctl_call *c) { return get16(c->rsp, 12); }

static void dev_open(void)
{
    if (fd < 0 && (fd = open(DEV, O_RDWR)) < 0) {
        printf("UCTL|FAIL: open %s: %s\n", DEV, strerror(errno));
        exit(2);
    }
}

/* one request; E_RATE_LIMITED waited out (UNO_CTL.md §11 p. 3), each retry with a new seq */
static int call(struct uno_ctl_call *c)
{
    dev_open();
    for (int i = 0; i < 64; i++) {
        if (ioctl(fd, UNO_CTL_IOC_CALL, c) != 0) {
            printf("UCTL|INFO: UNO_CTL_IOC_CALL opcode 0x%x: %s\n", get16(c->req, 12), strerror(errno));
            return -errno;
        }
        if (status(c) != S_RATE_LIMITED) {
            return status(c);
        }
        usleep(get32(c->rsp, 16) + 1000);
    }
    return status(c);
}

static int simple(uint16_t op, uint64_t vm, struct uno_ctl_call *c)
{
    request(c, op, vm);
    return call(c);
}

static void info(struct uno_ctl_info *i)
{
    dev_open();
    memset(i, 0, sizeof(*i));
    if (ioctl(fd, UNO_CTL_IOC_INFO, i) != 0) {
        printf("UCTL|FAIL: UNO_CTL_IOC_INFO: %s\n", strerror(errno));
        exit(2);
    }
}

static void check(const char *name, int ok)
{
    printf("UCTL|TEST %s: %s\n", name, ok ? "PASS" : "FAIL");
    failures += !ok;
    fflush(stdout);
}

/* uno-ctl 1.6 (docs/GUEST_TIME.md): the manager's HELLO features; CREATE of the R5 VMs carries this VM's time
 * (offset 120, wall_clock_ns) when the manager has FEATURE_WALL_CLOCK */
#define FEATURE_WALL_CLOCK (1ull << 9)
static uint64_t mgr_features;

static void print_hello(const struct uno_ctl_call *c)
{
    mgr_features = get64(c->rsp, 56);
    printf("UCTL|INFO: HELLO: manager %u.%u, req %u rsp %u bytes, max_vcpus %u, max_vms %u, ring_windows %u, "
           "chunk %llu, features 0x%llx (seq %u, %u ring(s), %u us)\n",
           get16(c->rsp, 4), get16(c->rsp, 6), get16(c->rsp, 32), get16(c->rsp, 34), get16(c->rsp, 36),
           get32(c->rsp, 40), get32(c->rsp, 44), (unsigned long long)get64(c->rsp, 48),
           (unsigned long long)get64(c->rsp, 56), c->seq, c->rings, c->wait_us);
}

/* Each `unoctl <cmd>` is its own process (svm_init): one that creates VMs asks the manager its features itself —
 * else mgr_features stays 0 and its CREATEs carry no wall clock (the selftest's HELLO is another process's) */
static void load_features(void)
{
    struct uno_ctl_call c;
    if (simple(OP_HELLO, 0, &c) == S_OK) {
        mgr_features = get64(c.rsp, 56);
    }
    printf("UCTL|INFO: manager features 0x%llx (HELLO of this process)\n", (unsigned long long)mgr_features);
}

static void print_node(const struct uno_ctl_call *c)
{
    printf("UCTL|INFO: node: slots %u, live %u, destroying %u, quarantined %u, cores %u, pool %llu MiB (free %llu), "
           "committed %llu MiB of %llu, cpu %llu ppm, rate_limited %llu, creates %llu\n",
           get32(c->rsp, 36), get32(c->rsp, 40), get32(c->rsp, 44), get32(c->rsp, 48), get32(c->rsp, 52),
           (unsigned long long)(get64(c->rsp, 56) >> 20), (unsigned long long)(get64(c->rsp, 64) >> 20),
           (unsigned long long)(get64(c->rsp, 72) >> 20), (unsigned long long)(get64(c->rsp, 80) >> 20),
           (unsigned long long)get64(c->rsp, 88), (unsigned long long)get64(c->rsp, 96),
           (unsigned long long)get64(c->rsp, 112));
}

static void print_vm(uint64_t vm, const struct uno_ctl_call *c)
{
    printf("UCTL|INFO: vm %llu: status %d, state %u, stop_reason %u, vcpus %u, ram %llu KiB, cpu %llu us, "
           "incarnation %llu\n", (unsigned long long)vm, status(c), c->rsp[36], c->rsp[37], get16(c->rsp, 44),
           (unsigned long long)(get64(c->rsp, 56) >> 10), (unsigned long long)get64(c->rsp, 96),
           (unsigned long long)get64(c->rsp, 24));
}

static int create(uint64_t vm, struct uno_ctl_call *c)
{
    request(c, OP_CREATE, vm);
    uint8_t *b = c->req;
    put64(b, 32, 1);           /* tenant */
    put64(b, 40, CHUNK_BYTES); /* mem_max */
    put64(b, 48, CHUNK_BYTES); /* mem_possible */
    put32(b, 56, 5000);        /* cpu_quota_us: half a core */
    put32(b, 60, 10000);       /* cpu_period_us */
    put16(b, 64, 1);           /* vcpu_online */
    put16(b, 66, 1);           /* vcpu_possible */
    b[68] = 1;                 /* boot_mode BOOT */
    put32(b, 72, vm % 1000);   /* disk_ring */
    put32(b, 76, 0xFFFFFFFF);  /* net_ring: none */
    put32(b, 80, 0xFFFFFFFF);  /* disk2_ring: none */
    put64(b, 88, IMAGE_TEST | MODE_COUNT << 8); /* boot_arg: the counting test cell */
    b[96] = 2;                 /* guest_mac 02:00:00:00:00:vm */
    b[101] = vm;
    b[104] = 10;               /* guest_ip4 10.0.0.vm */
    b[107] = vm;
    return call(c);
}

/* R2: a Linux VM (the cell VMM image) with 256 MiB of RAM and its disk in ring window `window` */
#define DISK_VM_RAM (256ull << 20)
static int create_linux(uint64_t vm, uint32_t window, struct uno_ctl_call *c)
{
    int st;
    request(c, OP_CREATE, vm);
    uint8_t *b = c->req;
    put64(b, 32, 1);           /* tenant */
    put64(b, 40, DISK_VM_RAM); /* mem_max */
    put64(b, 48, DISK_VM_RAM); /* mem_possible */
    put32(b, 56, 10000);       /* cpu_quota_us: a whole core */
    put32(b, 60, 10000);       /* cpu_period_us */
    put16(b, 64, 1);           /* vcpu_online */
    put16(b, 66, 1);           /* vcpu_possible */
    b[68] = 1;                 /* boot_mode BOOT */
    put32(b, 72, window);      /* disk_ring */
    put32(b, 76, 0xFFFFFFFF);  /* net_ring: none */
    put32(b, 80, 0xFFFFFFFF);  /* disk2_ring: none */
    put64(b, 88, IMAGE_VMM);   /* boot_arg: the cell VMM with its Linux guest */
    st = call(c);
    return st;
}

/* the pattern the guest writes (manager/sys/guest_init: yes "$DISK_LINE" | head -c DISK_BYTES) */
#define DISK_LINE "uno-vmm R2 disk ring window, block test\n"
#define DISK_BYTES (8u << 20)

static int disk_holds_pattern(const char *path, uint64_t *size)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    static char buf[1 << 16];
    const size_t ll = sizeof(DISK_LINE) - 1;
    uint64_t at = 0;
    int ok = 1;
    while (ok && at < DISK_BYTES) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n == 0) {
            ok = 0;
            break;
        }
        for (size_t k = 0; k < n && at < DISK_BYTES; k++, at++) {
            if (buf[k] != DISK_LINE[at % ll]) {
                ok = 0;
                break;
            }
        }
    }
    struct stat sb;
    *size = fstat(fileno(f), &sb) == 0 ? (uint64_t)sb.st_size : 0;
    fclose(f);
    return ok && at == DISK_BYTES;
}

static int64_t now_ms(void);

/* R2 of gap 2.3, the stand's disk step (docs/RING_CONTRACT_1110.md §5): CREATE with a disk ring, the backend
 * over /dev/uno-ring<W>, RESUME, wait for the guest to power off, check the file, DESTROY, the pool is back. */
static int disk_test(uint64_t vm, uint32_t window, const char *backend, const char *file)
{
    struct uno_ctl_call c;
    char dev[32], ready[64], win[16];
    snprintf(dev, sizeof(dev), "/dev/uno-ring%u", window);
    snprintf(ready, sizeof(ready), "/tmp/uno-ring%u.ready", window);
    snprintf(win, sizeof(win), "%u", window);
    unlink(ready);

    int st = simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);
    print_node(&c);
    int cr = create_linux(vm, window, &c);
    printf("UCTL|INFO: disk: CREATE vm %llu with disk ring %u: status %d detail %u, meta %llu bytes\n",
           (unsigned long long)vm, window, cr, get32(c.rsp, 16), (unsigned long long)get64(c.rsp, 32));
    pid_t pid = -1;
    int up = 0;
    if (cr == S_OK) {
        pid = fork();
        if (pid == 0) {
            execl(backend, backend, dev, win, file, "--ready", ready, (char *)NULL);
            perror(backend);
            _exit(127);
        }
        for (int k = 0; k < 100 && !up; k++) {
            up = access(ready, F_OK) == 0;
            if (!up) {
                usleep(100000);
            }
        }
    }
    printf("UCTL|INFO: disk: backend %s %s %u %s: pid %d, ready %d\n", backend, dev, window, file, (int)pid, up);
    int rs = up ? simple(OP_RESUME, vm, &c) : -1;
    /* the guest boots, writes, reads back and powers off (emulator: about a minute) */
    int state = 0, reason = 0;
    int64_t t0 = now_ms(), end = t0 + 900 * 1000;
    while (rs == S_OK && now_ms() < end) {
        if (simple(OP_STATS, vm, &c) == S_OK) {
            state = c.rsp[36];
            reason = c.rsp[37];
            if (state == 6) {
                break;
            }
        }
        usleep(500000);
    }
    printf("UCTL|INFO: disk: RESUME %d; the VM %s after %lld ms (state %d, stop reason %d)\n", rs,
           state == 6 ? "stopped" : "did not stop", (long long)(now_ms() - t0), state, reason);
    uint64_t size = 0;
    int holds = disk_holds_pattern(file, &size);
    printf("UCTL|INFO: disk: the file %s (%llu bytes) %s the guest's %u bytes\n", file, (unsigned long long)size,
           holds ? "holds" : "does not hold", DISK_BYTES);
    check("a VM's disk is a file in the service VM: the guest powered off and the file holds what it wrote",
          cr == S_OK && up && rs == S_OK && state == 6 && reason == 1 && holds);

    /* DESTROY: the window leaves the service VM, the pool gets the VM's chunks (and the window's) back */
    int ds = cr == S_OK ? simple(OP_DESTROY, vm, &c) : -1;
    int settled = 0;
    for (int k = 0; k < 600 && !settled; k++) {
        if (simple(OP_STATS, 0, &c) == S_OK && get32(c.rsp, 40) == 0 && get32(c.rsp, 44) == 0 &&
            get64(c.rsp, 64) == free0) {
            settled = 1;
        } else {
            usleep(50000);
        }
    }
    print_node(&c);
    int status = 0, exited = 0;
    if (pid > 0) {
        /* the backend sees the window go (its word on the ring board reads 0) at its next wake-up; it is idle now: stop it */
        kill(pid, SIGTERM);
        exited = waitpid(pid, &status, 0) == pid;
    }
    printf("UCTL|INFO: disk: DESTROY %d, pool back %d (free %llu MiB before CREATE), backend stopped %d\n", ds, settled,
           (unsigned long long)(free0 >> 20), exited);
    check("DESTROY takes the disk window away, the pool is back", st == S_OK && ds == S_OK && settled);
    return failures ? 1 : 0;
}

/* ---- R3 of gap 2.3 (docs/RING_CONTRACT_1110.md §4, §5): the stand's cycles ---- */

/* the guest's side: manager/sys/guest_init ("uno-r3 rw|ro SEED" in block 0) */
#define R3_LINE "uno-r3 cycle %u of the ring disk\n"
#define R3_AT (1u << 20)
#define R3_BYTES (8u << 20)

/* run argv, wait for it; its exit status, or -1 */
static int run(char *const argv[])
{
    pid_t p = fork();
    if (p == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int st;
    if (p < 0 || waitpid(p, &st, 0) != p) {
        return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static uint64_t file_hash(const char *path)
{
    static unsigned char buf[1 << 16];
    uint64_t h = 1469598103934665603ull; /* FNV-1a */
    int f = open(path, O_RDONLY);
    if (f < 0) {
        return 0;
    }
    ssize_t n;
    while ((n = read(f, buf, sizeof(buf))) > 0) {
        for (ssize_t k = 0; k < n; k++) {
            h = (h ^ buf[k]) * 1099511628211ull;
        }
    }
    close(f);
    return h;
}

static int wait_path(const char *path, int exists, int timeout_ms)
{
    for (int64_t end = now_ms() + timeout_ms;;) {
        if ((access(path, F_OK) == 0) == exists) {
            return 1;
        }
        if (now_ms() >= end) {
            return 0;
        }
        usleep(20000);
    }
}

/* the disk after a rw cycle: the seed's pattern at R3_AT, and the guest's verdict in block 1 */
static int r3_data_ok(const char *path, unsigned seed, long *w_ms, long *r_ms)
{
    char line[64], want[8192], got[8192];
    int n = snprintf(line, sizeof(line), R3_LINE, seed);
    int f = open(path, O_RDONLY), ok = f >= 0;
    for (uint32_t at = 0; ok && at < R3_BYTES; at += sizeof(want)) {
        for (size_t k = 0; k < sizeof(want); k++) {
            want[k] = line[(at + k) % (uint32_t)n];
        }
        ok = pread(f, got, sizeof(want), R3_AT + at) == (ssize_t)sizeof(want) && !memcmp(got, want, sizeof(want));
    }
    unsigned s2 = 0;
    char verdict[8] = "";
    memset(got, 0, sizeof(got));
    if (ok) {
        ok = pread(f, got, 4095, 4096) > 0 &&
             sscanf(got, "uno-r3 done %u %7s %*64s %ld %ld", &s2, verdict, w_ms, r_ms) == 4 && s2 == seed &&
             !strcmp(verdict, "PASS");
    }
    if (f >= 0) {
        close(f);
    }
    return ok;
}

struct r3_stats {
    int cycles, ok, busy_retries, drained_cycles, drained_max;
    long w_ms, r_ms; /* sums over the rw cycles */
    int64_t ms;
    /* gap 1.1: the shortest RESUME-to-first-write time of the rw cycles (the guest's boot; 0: none yet) */
    int64_t boot_ms;
};

/* Gap 1.1 (docs/M1_VTX.md): where a PAUSE lands is timed for the emulator, on which the guest boots in ~30 s and
 * its I/O takes seconds. Under (nested) KVM it boots in ~1.2 s and does a cycle's I/O in ~0.2 s, so a fixed
 * 240 ms after the first write, or 2 s after RESUME, finds it powered off and the cycle fails though nothing is
 * wrong. The waits are scaled by this guest's boot time against R3_EMU_BOOT_MS: never longer than before, the
 * same on the emulator. */
#define R3_EMU_BOOT_MS 10000
static useconds_t r3_scaled_us(useconds_t us, int64_t boot_ms)
{
    if (boot_ms <= 0 || boot_ms >= R3_EMU_BOOT_MS) {
        return us;
    }
    return (useconds_t)((uint64_t)us * (uint64_t)boot_ms / R3_EMU_BOOT_MS);
}

/* CREATE, retried while the window is still held by the backend of the VM before (it lets go within ~200 ms) */
static int r3_create(uint64_t vm, uint32_t window, struct uno_ctl_call *c, int *retries)
{
    int st = create_linux(vm, window, c);
    for (int k = 0; st == S_RING_BUSY && k < 100; k++) {
        (*retries)++;
        usleep(100000);
        st = create_linux(vm, window, c);
    }
    return st;
}

/* the node's pool back to `free0` and no VM left */
static int pool_back(uint64_t free0, struct uno_ctl_call *c)
{
    for (int k = 0; k < 600; k++) {
        if (simple(OP_STATS, 0, c) == S_OK && get32(c->rsp, 40) == 0 && get32(c->rsp, 44) == 0 &&
            get64(c->rsp, 64) == free0) {
            return 1;
        }
        usleep(50000);
    }
    return 0;
}

static int vm_state(uint64_t vm, struct uno_ctl_call *c, int *reason)
{
    if (simple(OP_STATS, vm, c) != S_OK) {
        return -1;
    }
    *reason = c->rsp[37];
    return c->rsp[36];
}

/* One cycle: cycle `i` (seed i + 1), read-only or not. 1 = everything held. */
static int r3_cycle(uint64_t vm, uint32_t window, const char *backend, const char *base, unsigned i, int ro,
                    struct r3_stats *t)
{
    struct uno_ctl_call c;
    char dev[32], win[16], file[64], ready[64], quiesced[64], task[64];
    unsigned seed = i + 1;
    int64_t t0 = now_ms();
    snprintf(dev, sizeof(dev), "/dev/uno-ring%u", window);
    snprintf(win, sizeof(win), "%u", window);
    snprintf(file, sizeof(file), "/tmp/r3-disk%u.img", window);
    snprintf(ready, sizeof(ready), "/tmp/r3-%u.ready", window);
    snprintf(quiesced, sizeof(quiesced), "/tmp/r3-%u.quiesced", window);
    unlink(file);
    unlink(ready);
    unlink(quiesced);

    /* the VM's disk: a copy of the base image with the cycle's task in block 0 */
    char *clone_argv[] = { (char *)backend, "clone", (char *)base, file, NULL };
    int cloned = run(clone_argv) == 0;
    int n = snprintf(task, sizeof(task), "uno-r3 %s %u\n", ro ? "ro" : "rw", seed);
    int f = open(file, O_WRONLY);
    cloned = cloned && f >= 0 && pwrite(f, task, n, 0) == n && fsync(f) == 0;
    if (f >= 0) {
        close(f);
    }
    uint64_t hash0 = file_hash(file);
    struct stat st0;
    stat(file, &st0);

    simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);
    int cr = cloned ? r3_create(vm, window, &c, &t->busy_retries) : -1;
    pid_t pid = -1;
    int up = 0;
    if (cr == S_OK) {
        pid = fork();
        if (pid == 0) {
            if (ro) {
                execl(backend, backend, dev, win, file, "--ro", "--ready", ready, "--quiesced", quiesced, (char *)NULL);
            } else {
                execl(backend, backend, dev, win, file, "--ready", ready, "--quiesced", quiesced, (char *)NULL);
            }
            _exit(127);
        }
        up = wait_path(ready, 1, 10000);
    }
    int rs = up ? simple(OP_RESUME, vm, &c) : -1;

    /* PAUSE in the middle of the guest's writes (rw: the file changes; ro: the guest is up a while), at a spot
     * that moves from cycle to cycle */
    int writing = 0;
    if (rs == S_OK) {
        int64_t resumed = now_ms();
        for (int64_t end = now_ms() + (ro ? r3_scaled_us(2000000, t->boot_ms) / 1000 : 180000); now_ms() < end && !writing;) {
            struct stat sb;
            if (!ro && stat(file, &sb) == 0 &&
                (sb.st_mtim.tv_sec != st0.st_mtim.tv_sec || sb.st_mtim.tv_nsec != st0.st_mtim.tv_nsec)) {
                writing = 1;
            } else {
                usleep(10000);
            }
        }
        int64_t boot = now_ms() - resumed;
        if (writing && !ro && (t->boot_ms == 0 || boot < t->boot_ms)) {
            t->boot_ms = boot;
        }
        writing |= ro;
        usleep(r3_scaled_us((i % 5) * 60000, ro ? t->boot_ms : boot));
    }
    int ps = writing ? simple(OP_PAUSE, vm, &c) : -1;
    int q = ps == S_OK && wait_path(quiesced, 1, 30000);
    int drained = -1, reason = 0;
    if (q) {
        FILE *qf = fopen(quiesced, "r");
        if (!qf || fscanf(qf, "drained %d", &drained) != 1) {
            drained = -1;
        }
        if (qf) {
            fclose(qf);
        }
    }
    /* while quiesced nothing reaches the disk */
    uint64_t h1 = q ? file_hash(file) : 0;
    usleep(300000);
    int paused = q && vm_state(vm, &c, &reason) == 4;
    int quiet = q && file_hash(file) == h1;
    int rs2 = ps == S_OK ? simple(OP_RESUME, vm, &c) : -1;
    int unplugged = rs2 == S_OK && wait_path(quiesced, 0, 10000);

    /* the guest finishes, writes its verdict and powers off */
    int state = 0;
    for (int64_t end = now_ms() + 300000; rs2 == S_OK && now_ms() < end;) {
        state = vm_state(vm, &c, &reason);
        if (state == 6) {
            break;
        }
        usleep(200000);
    }
    long w_ms = 0, r_ms = 0;
    int data = state == 6 && reason == 1 && (ro ? file_hash(file) == hash0 : r3_data_ok(file, seed, &w_ms, &r_ms));

    int ds = cr == S_OK ? simple(OP_DESTROY, vm, &c) : -1;
    int pool = ds == S_OK && pool_back(free0, &c);
    /* the backend sees its window go and exits by itself (0) */
    int exited = 0, code = -1;
    for (int64_t end = now_ms() + 10000; pid > 0 && !exited && now_ms() < end;) {
        int wst;
        if (waitpid(pid, &wst, WNOHANG) == pid) {
            exited = 1;
            code = WIFEXITED(wst) ? WEXITSTATUS(wst) : -1;
        } else {
            usleep(20000);
        }
    }
    if (pid > 0 && !exited) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    int ok = cloned && cr == S_OK && up && rs == S_OK && writing && ps == S_OK && q && drained >= 0 && paused &&
             quiet && rs2 == S_OK && unplugged && state == 6 && data && ds == S_OK && pool && exited && code == 0;
    int64_t ms = now_ms() - t0;
    /* short: a kernel log line is cut at ~400 bytes on the way out */
    printf("UCTL|INFO: r3 cycle %u%s: %s %lld ms; clone %d create %d up %d run %d io %d pause %d quiesced %d "
           "drained %d paused %d still %d run %d unplugged %d stop %d/%d data %d w %ld r %ld ms; destroy %d pool %d "
           "exit %d/%d\n",
           seed, ro ? " ro" : "", ok ? "ok" : "FAILED", (long long)ms, cloned, cr, up, rs, writing, ps, q,
           drained, paused, quiet, rs2, unplugged, state, reason, data, w_ms, r_ms, ds, pool, exited, code);
    fflush(stdout);
    unlink(file);
    unlink(ready);
    unlink(quiesced);
    t->cycles++;
    t->ok += ok;
    t->ms += ms;
    if (drained > 0) {
        t->drained_cycles++;
        t->drained_max = drained > t->drained_max ? drained : t->drained_max;
    }
    if (!ro && ok) {
        t->w_ms += w_ms;
        t->r_ms += r_ms;
    }
    return ok;
}

/* The parallel load cycle (seed `seed`): the guest keeps many disk requests in flight at once ("uno-r3 par",
 * manager/sys/guest_init: 8 O_DIRECT writers and 4 O_DIRECT readers with a hash check), the backend's writes go
 * through the kernel's workers while its reads finish inline (--async-writes: answers out of order), and up to
 * R3P_ROUNDS PAUSE/RESUME land in the middle. Held: every pause quiesced with the disk still; at least one found
 * guest requests in flight (answered by the backend but not taken by the plugged VMM: they complete after RESUME);
 * the guest's data and reads check out; the backend answered every request exactly once, more than one at once,
 * with no error. Answers out of order are counted, not required: on the stand (tmpfs, emulator) they came 0 and 2
 * times in ~3000 requests in two runs (Server::complete's order is covered by the unit tests). */
#define R3P_ROUNDS 8
/* Gap 1.1 (docs/M1_VTX.md): how many requests the backend must have had at once (/root/r3-par-most, default 2).
 * On the stand's one host core the service VM (above the VM cells' priority) is entered at the guest's every
 * doorbell; under the emulator its slow answers let 2-3 requests queue up, under nested KVM each one is answered
 * before the guest can queue the next, so the stand on VT-x (M1S_VTX=1) asks for 1. The rest of the check holds. */
static int r3_par_most(void)
{
    int most = 2;
    FILE *f = fopen("/root/r3-par-most", "r");
    if (f) {
        if (fscanf(f, "%d", &most) != 1 || most < 1) {
            most = 2;
        }
        fclose(f);
    }
    return most;
}

/* Gap 1.1: on a fast guest (nested KVM: boot_ms, the rw cycles' RESUME-to-first-write time, far below
 * R3_EMU_BOOT_MS) a request waits in the plugged VMM only for an instant, so one PAUSE in 3-6 finds one: the
 * rounds come closer (scaled as r3_scaled_us) and up to R3P_ROUNDS_FAST of them fit in the guest's load. */
#define R3P_ROUNDS_FAST 40
static int r3_par(uint64_t vm, uint32_t window, const char *backend, const char *base, unsigned seed, int64_t boot_ms)
{
    struct uno_ctl_call c;
    char dev[32], win[16], file[64], ready[64], quiesced[64], stats[64], task[64];
    int64_t t0 = now_ms();
    snprintf(dev, sizeof(dev), "/dev/uno-ring%u", window);
    snprintf(win, sizeof(win), "%u", window);
    snprintf(file, sizeof(file), "/tmp/r3-disk%u.img", window);
    snprintf(ready, sizeof(ready), "/tmp/r3-%u.ready", window);
    snprintf(quiesced, sizeof(quiesced), "/tmp/r3-%u.quiesced", window);
    snprintf(stats, sizeof(stats), "/tmp/r3-%u.stats", window);
    unlink(file);
    unlink(ready);
    unlink(quiesced);
    unlink(stats);
    char *clone_argv[] = { (char *)backend, "clone", (char *)base, file, NULL };
    int cloned = run(clone_argv) == 0;
    int n = snprintf(task, sizeof(task), "uno-r3 par %u\n", seed);
    int f = open(file, O_WRONLY);
    cloned = cloned && f >= 0 && pwrite(f, task, n, 0) == n && fsync(f) == 0;
    if (f >= 0) {
        close(f);
    }
    struct stat st0;
    stat(file, &st0);
    simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);
    int retries = 0;
    int cr = cloned ? r3_create(vm, window, &c, &retries) : -1;
    pid_t pid = -1;
    int up = 0;
    if (cr == S_OK) {
        pid = fork();
        if (pid == 0) {
            execl(backend, backend, dev, win, file, "--ready", ready, "--quiesced", quiesced, "--stats", stats,
                  "--async-writes", (char *)NULL);
            _exit(127);
        }
        up = wait_path(ready, 1, 10000);
    }
    int rs = up ? simple(OP_RESUME, vm, &c) : -1;
    int writing = 0;
    for (int64_t end = now_ms() + 180000; rs == S_OK && now_ms() < end && !writing;) {
        struct stat sb;
        if (stat(file, &sb) == 0 &&
            (sb.st_mtim.tv_sec != st0.st_mtim.tv_sec || sb.st_mtim.tv_nsec != st0.st_mtim.tv_nsec)) {
            writing = 1;
        } else {
            usleep(10000);
        }
    }
    /* PAUSE/RESUME rounds spread over the load (it runs ~17 s on the emulator), every one of them unless the
     * guest is through (it powered off: no more rounds) */
    int rounds = 0, rounds_ok = 0, waiting_max = -1, drained_max = -1, reason = 0, state = 0;
    int max_rounds = r3_scaled_us(1000, boot_ms) < 1000 ? R3P_ROUNDS_FAST : R3P_ROUNDS;
    for (int k = 0; writing && k < max_rounds; k++) {
        usleep(r3_scaled_us(300000 + (seed + k) % 5 * 200000, boot_ms));
        if (vm_state(vm, &c, &reason) == 6) {
            break;
        }
        int ps = simple(OP_PAUSE, vm, &c);
        if (ps != S_OK && vm_state(vm, &c, &reason) == 6) {
            break;
        }
        rounds++;
        int q = ps == S_OK && wait_path(quiesced, 1, 30000);
        int drained = -1, waiting = -1;
        if (q) {
            FILE *qf = fopen(quiesced, "r");
            if (!qf || fscanf(qf, "drained %d waiting %d", &drained, &waiting) != 2) {
                drained = waiting = -1;
            }
            if (qf) {
                fclose(qf);
            }
        }
        uint64_t h1 = q ? file_hash(file) : 0;
        usleep(300000);
        int paused = q && vm_state(vm, &c, &reason) == 4;
        int quiet = q && file_hash(file) == h1;
        int rs2 = ps == S_OK ? simple(OP_RESUME, vm, &c) : -1;
        int unplugged = rs2 == S_OK && wait_path(quiesced, 0, 10000);
        int ok = q && drained >= 0 && waiting >= 0 && paused && quiet && unplugged;
        rounds_ok += ok;
        waiting_max = waiting > waiting_max ? waiting : waiting_max;
        drained_max = drained > drained_max ? drained : drained_max;
        printf("UCTL|INFO: r3 par cycle %u pause %d: pause %d quiesced %d drained %d waiting %d paused %d still %d "
               "run %d unplugged %d\n", seed, rounds, ps, q, drained, waiting, paused, quiet, rs2, unplugged);
        if (!ok) {
            break;
        }
    }
    for (int64_t end = now_ms() + 300000; rs == S_OK && now_ms() < end;) {
        state = vm_state(vm, &c, &reason);
        if (state == 6) {
            break;
        }
        usleep(200000);
    }
    long w_ms = 0, r_ms = 0;
    int data = state == 6 && reason == 1 && r3_data_ok(file, seed, &w_ms, &r_ms);
    int ds = cr == S_OK ? simple(OP_DESTROY, vm, &c) : -1;
    int pool = ds == S_OK && pool_back(free0, &c);
    int exited = 0, code = -1;
    for (int64_t end = now_ms() + 10000; pid > 0 && !exited && now_ms() < end;) {
        int wst;
        if (waitpid(pid, &wst, WNOHANG) == pid) {
            exited = 1;
            code = WIFEXITED(wst) ? WEXITSTATUS(wst) : -1;
        } else {
            usleep(20000);
        }
    }
    if (pid > 0 && !exited) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    /* the backend's counters when the window went */
    long long served = -1, answered = -1, reads = -1, writes = -1, flushes = -1, refused = -1, errors = -1, ooo = -1;
    int most = -1;
    FILE *sf = fopen(stats, "r");
    if (!sf || fscanf(sf, "served %lld answered %lld reads %lld writes %lld flushes %lld refused %lld errors %lld max %d "
                      "ooo %lld", &served, &answered, &reads, &writes, &flushes, &refused, &errors, &most, &ooo) != 9) {
        served = -1;
    }
    if (sf) {
        fclose(sf);
    }
    int once = served > 0 && answered == served && refused == 0 && errors == 0 && reads > 0 && writes > 0;
    int ok = cloned && cr == S_OK && up && rs == S_OK && writing && rounds > 0 && rounds_ok == rounds &&
             waiting_max > 0 && state == 6 && data && ds == S_OK && pool && exited && code == 0 && once &&
             most >= r3_par_most();
    printf("UCTL|INFO: r3 par cycle %u: %s %lld ms; clone %d create %d up %d run %d io %d pauses %d/%d (drained at most "
           "%d, in flight at most %d) stop %d/%d data %d w %ld r %ld ms; destroy %d pool %d exit %d/%d\n",
           seed, ok ? "ok" : "FAILED", (long long)(now_ms() - t0), cloned, cr, up, rs, writing, rounds_ok, rounds,
           drained_max, waiting_max, state, reason, data, w_ms, r_ms, ds, pool, exited, code);
    printf("UCTL|INFO: r3 par cycle %u: backend: %lld served, %lld answered (%lld reads, %lld writes, %lld flushes, %lld "
           "refused, %lld errors), at most %d at once, %lld out of order (counted, not required)\n",
           seed, served, answered, reads, writes, flushes, refused, errors, most, ooo);
    fflush(stdout);
    unlink(file);
    unlink(ready);
    unlink(quiesced);
    unlink(stats);
    return ok;
}

/* A window the service VM holds open is given to no new VM; once let go, it is. */
static int r3_busy(uint64_t vm, uint32_t window)
{
    struct uno_ctl_call c;
    char dev[32];
    snprintf(dev, sizeof(dev), "/dev/uno-ring%u", window);
    simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);
    int h = open(dev, O_RDWR);
    int busy = h >= 0 ? create_linux(vm, window, &c) : -1;
    uint32_t field = get32(c.rsp, 16);
    if (busy == S_OK) {
        simple(OP_DESTROY, vm, &c);
    }
    if (h >= 0) {
        close(h);
    }
    int st = create_linux(vm, window, &c);
    int ds = st == S_OK ? simple(OP_DESTROY, vm, &c) : -1;
    int pool = pool_back(free0, &c);
    printf("UCTL|INFO: r3: window %u held open: CREATE %d (field %u); let go: CREATE %d, DESTROY %d, pool back %d\n",
           window, busy, field, st, ds, pool);
    return busy == S_RING_BUSY && st == S_OK && ds == S_OK && pool;
}

static int r3_test(uint64_t vm, uint32_t window, const char *backend, const char *base, unsigned cycles)
{
    struct r3_stats t = { 0 };
    for (unsigned i = 0; i < cycles; i++) {
        r3_cycle(vm, window, backend, base, i, 0, &t);
    }
    int rw_ok = t.ok == (int)cycles && cycles > 0;
    long w = t.w_ms ? (long)((uint64_t)t.ok * (R3_BYTES >> 10) * 1000 / 1024 / t.w_ms) : 0;
    long r = t.r_ms ? (long)((uint64_t)t.ok * (R3_BYTES >> 10) * 1000 / 1024 / t.r_ms) : 0;
    printf("UCTL|INFO: r3: %d of %u cycles ok in %lld s; CREATE retried %d times on E_RING_BUSY\n", t.ok, cycles,
           (long long)(t.ms / 1000), t.busy_retries);
    printf("UCTL|INFO: r3: %d pauses found requests in flight or queued (at most %d)\n", t.drained_cycles,
           t.drained_max);
    printf("UCTL|INFO: r3: guest I/O (emulator, for reference): writes %ld MiB/s with a pause in them, reads %ld "
           "MiB/s\n", w, r);
    printf("UCTL|INFO: r3: %u cycles\n", cycles);
    check("R3: create, guest I/O with a hash check, pause/quiesce, resume, destroy, every cycle with the pool back",
          rw_ok);
    /* HW_ACCEPT §9 row 20: /root/r3-par-cycles times (default 1); every one must catch a PAUSE with requests in
     * flight and check out, as the single one does */
    unsigned par_n = 1;
    FILE *pf = fopen("/root/r3-par-cycles", "r");
    if (pf) {
        if (fscanf(pf, "%u", &par_n) != 1 || par_n < 1) {
            par_n = 1;
        }
        fclose(pf);
    }
    unsigned par_ok = 0;
    int64_t par_t0 = now_ms();
    for (unsigned i = 0; i < par_n; i++) {
        par_ok += r3_par(vm, window, backend, base, cycles + 2 + i, t.boot_ms) != 0;
    }
    printf("UCTL|INFO: r3 par: %u of %u parallel load cycles ok, each with a PAUSE that found requests in flight "
           "(%lld s)\n", par_ok, par_n, (long long)((now_ms() - par_t0) / 1000));
    check("R3: parallel disk load: PAUSE/RESUME with requests in flight, each answered once with the right data",
          par_ok == par_n);
    struct r3_stats ro = { 0 };
    ro.boot_ms = t.boot_ms; /* gap 1.1: the read-only cycle's PAUSE scaled as the rw cycles' */
    check("R3: a read-only disk: the guest cannot write it and the file is unchanged",
          r3_cycle(vm, window, backend, base, cycles, 1, &ro));
    check("R3: a window held open in the service VM is not given to a new VM (E_RING_BUSY), and is once let go",
          r3_busy(vm, window));
    /* windows without a VM, the one just destroyed and one never given: memcpy and the kernel's copies */
    char d1[32], d2[32];
    snprintf(d1, sizeof(d1), "/dev/uno-ring%u", window);
    snprintf(d2, sizeof(d2), "/dev/uno-ring%u", 1000u);
    char *a1[] = { (char *)backend, "touch", d1, NULL }, *a2[] = { (char *)backend, "touch", d2, NULL };
    int t1 = run(a1), t2 = run(a2);
    struct uno_ctl_call c;
    int hello = simple(OP_HELLO, 0, &c);
    printf("UCTL|INFO: r3: touch of window %u (destroyed) %d, of window 1000 (never given) %d, HELLO after %d\n",
           window, t1, t2, hello);
    check("R3: the service VM touches windows without a VM with rep movs, vector moves and the kernel's copies and "
          "goes on", t1 == 0 && t2 == 0 && hello == S_OK);
    return failures ? 1 : 0;
}

/* ---- R4 of gap 2.3 (docs/RING_CONTRACT_1110.md §5): the VM's network through the service VM ---- */

#define R4_BODY "/tmp/r4-body"
#define R4_BODY_BLOCKS 24 /* x 64 KiB = 1.5 MiB */
#define R4_PORT "8080"
#define R4_LOG "/tmp/r4-http.log"
#define R4_DISK "/tmp/r4-disk.img"

/* R4: a Linux VM with its network in ring window `window`, guest MAC 02:00:00:00:VM:VM and IPv4 10.77.N.2; its
 * disk (the protocol's first disk is mandatory, proto.rs rings_ok) in window `disk` */
static int create_net(uint64_t vm, uint32_t window, uint32_t disk, const uint8_t mac[6], const uint8_t ip[4],
                      struct uno_ctl_call *c)
{
    request(c, OP_CREATE, vm);
    uint8_t *b = c->req;
    put64(b, 32, 1);           /* tenant */
    put64(b, 40, DISK_VM_RAM); /* mem_max */
    put64(b, 48, DISK_VM_RAM); /* mem_possible */
    put32(b, 56, 10000);       /* cpu_quota_us: a whole core */
    put32(b, 60, 10000);       /* cpu_period_us */
    put16(b, 64, 1);           /* vcpu_online */
    put16(b, 66, 1);           /* vcpu_possible */
    b[68] = 1;                 /* boot_mode BOOT */
    put32(b, 72, disk);        /* disk_ring */
    put32(b, 76, window);      /* net_ring */
    put32(b, 80, 0xFFFFFFFF);  /* disk2_ring: none */
    put64(b, 88, IMAGE_VMM);   /* boot_arg: the cell VMM with its Linux guest */
    memcpy(b + 96, mac, 6);
    memcpy(b + 104, ip, 4);
    return call(c);
}

/* the backend's --stats line: the value after `key`, or -1 */
static long net_stat(const char *path, const char *key)
{
    char line[1024], *p; /* uno-ring-net's line with its w_* marks: ~500 bytes */
    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    long v = -1;
    if (fgets(line, sizeof(line), f)) {
        size_t k = strlen(key);
        for (p = line; (p = strstr(p, key)) != NULL; p += k) {
            if ((p == line || p[-1] == ' ') && p[k] == ' ') {
                v = strtol(p + k + 1, NULL, 10);
                break;
            }
        }
    }
    fclose(f);
    return v;
}

static int wait_stat(const char *path, const char *key, long want, int timeout_ms)
{
    for (int64_t end = now_ms() + timeout_ms;;) {
        if (net_stat(path, key) == want) {
            return 1;
        }
        if (now_ms() >= end) {
            return 0;
        }
        usleep(20000);
    }
}

/* the first line of the HTTP server's log starting with `prefix` (the guest's GET /report/...), into `out` */
static int wait_report(const char *prefix, char *out, size_t n, int timeout_ms)
{
    for (int64_t end = now_ms() + timeout_ms;;) {
        FILE *f = fopen(R4_LOG, "r");
        char line[256];
        while (f && fgets(line, sizeof(line), f)) {
            if (!strncmp(line, prefix, strlen(prefix))) {
                line[strcspn(line, "\n")] = 0;
                snprintf(out, n, "%s", line);
                fclose(f);
                return 1;
            }
        }
        if (f) {
            fclose(f);
        }
        if (now_ms() >= end) {
            out[0] = 0;
            return 0;
        }
        usleep(100000);
    }
}

static int sh(const char *cmd)
{
    char *argv[] = { "/bin/sh", "-c", (char *)cmd, NULL };
    return run(argv);
}

static pid_t spawn(char *const argv[])
{
    pid_t p = fork();
    if (p == 0) {
        execv(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    return p;
}

/* wait for `pid` to exit by itself within `ms`: 1 and its exit code, else it is killed */
static int reap(pid_t pid, int ms, int *code)
{
    *code = -1;
    for (int64_t end = now_ms() + ms; pid > 0 && now_ms() < end;) {
        int wst;
        if (waitpid(pid, &wst, WNOHANG) == pid) {
            *code = WIFEXITED(wst) ? WEXITSTATUS(wst) : -1;
            return 1;
        }
        usleep(20000);
    }
    if (pid > 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    return 0;
}

static int net_test(uint64_t vm, uint32_t window, const char *backend, const char *disk_backend)
{
    struct uno_ctl_call c;
    char dev[32], win[16], ready[64], stats[64], mark[64], go[64], macs[32], ips[20], cmd[160], rpt[256] = "";
    /* the VM's disk: the next window, a small file whose first line tells the guest to leave it alone */
    uint32_t disk = window + 1;
    char ddev[32], dwin[16], dready[64];
    snprintf(ddev, sizeof(ddev), "/dev/uno-ring%u", disk);
    snprintf(dwin, sizeof(dwin), "%u", disk);
    snprintf(dready, sizeof(dready), "/tmp/r4-%u.ready", disk);
    unlink(dready);
    uint8_t mac[6] = { 2, 0, 0, 0, (uint8_t)(vm >> 8), (uint8_t)vm };
    uint8_t ip[4] = { 10, 77, (uint8_t)(vm % 250), 2 };
    snprintf(dev, sizeof(dev), "/dev/uno-ring%u", window);
    snprintf(win, sizeof(win), "%u", window);
    snprintf(ready, sizeof(ready), "/tmp/r4-%u.ready", window);
    snprintf(stats, sizeof(stats), "/tmp/r4-%u.stats", window);
    snprintf(mark, sizeof(mark), "/tmp/r4-%u.mark", window);
    snprintf(go, sizeof(go), "/tmp/r4-%u.go", window);
    snprintf(macs, sizeof(macs), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    snprintf(ips, sizeof(ips), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    unlink(ready);
    unlink(stats);
    unlink(mark);
    unlink(go);
    unlink(R4_LOG);

    /* the body: random, 1.5 MiB; its sha256 */
    snprintf(cmd, sizeof(cmd), "dd if=/dev/urandom of=" R4_BODY " bs=65536 count=%d 2>/dev/null", R4_BODY_BLOCKS);
    int body = sh(cmd) == 0;
    char want[80] = "";
    FILE *hp = popen("sha256sum " R4_BODY, "r");
    if (hp) {
        if (fscanf(hp, "%64s", want) != 1) {
            want[0] = 0;
        }
        pclose(hp);
    }
    struct stat bs;
    long size = stat(R4_BODY, &bs) == 0 ? (long)bs.st_size : -1;
    body = body && sh("dd if=/dev/zero of=" R4_DISK " bs=65536 count=128 2>/dev/null && echo 'uno-net idle' | dd of=" R4_DISK
                           " conv=notrunc 2>/dev/null") == 0;

    int st = simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);
    int cr = create_net(vm, window, disk, mac, ip, &c);
    printf("UCTL|INFO: net: CREATE vm %llu with net ring %u (disk ring %u), guest %s %s: status %d detail %u, meta %llu "
           "bytes\n", (unsigned long long)vm, window, disk, macs, ips, cr, get32(c.rsp, 16),
           (unsigned long long)get64(c.rsp, 32));
    pid_t pid = -1, http = -1, dpid = -1;
    int up = 0, addr = 0;
    if (cr == S_OK) {
        char *d[] = { (char *)disk_backend, ddev, dwin, R4_DISK, "--ready", dready, NULL };
        dpid = spawn(d);
        up = wait_path(dready, 1, 10000);
    }
    if (up) {
        char *a[] = { (char *)backend, dev, win, "tap0", "--bridge", "unob0", "--guest", macs, ips, "--ready", ready,
                      "--stats", stats, NULL };
        pid = spawn(a);
        up = wait_path(ready, 1, 10000);
        snprintf(cmd, sizeof(cmd), "ip addr add %u.%u.%u.1/24 dev unob0", ip[0], ip[1], ip[2]);
        addr = up && sh(cmd) == 0;
        char *h[] = { (char *)backend, "http", R4_PORT, R4_BODY, "--log", R4_LOG, "--hold-at", "524288", "--mark", mark,
                      "--go", go, NULL };
        http = spawn(h);
    }
    printf("UCTL|INFO: net: backend %s %s %u tap0 in unob0: pid %d, ready %d, address %d; http pid %d; body %ld bytes "
           "sha256 %.16s...\n", backend, dev, window, (int)pid, up, addr, (int)http, size, want);
    int rs = up && addr && body ? simple(OP_RESUME, vm, &c) : -1;

    /* 1. ping (the guest boots first: emulator, about a minute) */
    int ping = rs == S_OK && wait_report("/report/ping-", rpt, sizeof(rpt), 900000) && !strcmp(rpt, "/report/ping-PASS");
    printf("UCTL|INFO: net: guest report %s; backend: rx %ld tx %ld frames\n", rpt[0] ? rpt : "(none)",
           net_stat(stats, "rx"), net_stat(stats, "tx"));
    check("R4: ping from the guest to the service VM and back over the network window", ping);

    /* 2. the HTTP fetch, with a PAUSE/RESUME once the first 512 KiB are out */
    int held = ping && wait_path(mark, 1, 300000);
    int ps = held ? simple(OP_PAUSE, vm, &c) : -1;
    int plugged = ps == S_OK && wait_stat(stats, "plugged", 1, 10000);
    int reason = 0;
    int paused = plugged && vm_state(vm, &c, &reason) == 4;
    long rx1 = net_stat(stats, "rx");
    usleep(500000);
    long rx2 = net_stat(stats, "rx");
    int rs2 = ps == S_OK ? simple(OP_RESUME, vm, &c) : -1;
    int unplugged = rs2 == S_OK && wait_stat(stats, "plugged", 0, 10000);
    int fd2 = open(go, O_CREAT | O_WRONLY, 0644);
    if (fd2 >= 0) {
        close(fd2);
    }
    int got = wait_report("/report/http-", rpt, sizeof(rpt), 600000);
    long gsize = -1, gms = -1;
    char gsha[80] = "";
    if (got && sscanf(rpt, "/report/http-%ld-%64[0-9a-f]-%ld", &gsize, gsha, &gms) != 3) {
        got = 0;
    }
    int same = got && gsize == size && size >= (1 << 20) && !strcmp(gsha, want);
    printf("UCTL|INFO: net: http: guest got %ld of %ld bytes in %ld ms (emulator), sha256 %s; pause at 512 KiB: %d, "
           "plugged %d, paused %d, rx while plugged %ld -> %ld, resume %d, unplugged %d\n",
           gsize, size, gms, same ? "equal" : "DIFFERENT", ps, plugged, paused, rx1, rx2, rs2, unplugged);
    check("R4: an HTTP fetch of 1.5 MiB from the service VM, sha256 equal", same);
    check("R4: PAUSE/RESUME in the middle of the transfer: the queues are plugged, nothing is given while paused, "
          "the transfer completes", same && plugged && paused && rx1 == rx2 && rx1 >= 0 && unplugged);

    /* 3. forged source MAC and IPv4: the VMM drops them (its counters go up), the service VM sees none */
    long mac0 = net_stat(stats, "vmm_mac"), ip0 = net_stat(stats, "vmm_ip");
    int done = same && wait_report("/report/done-", rpt, sizeof(rpt), 300000);
    usleep(300000);
    long mac1 = net_stat(stats, "vmm_mac"), ip1 = net_stat(stats, "vmm_ip"), foreign = net_stat(stats, "foreign");
    printf("UCTL|INFO: net: forged frames: guest %s; VMM drops by MAC %ld -> %ld, by IPv4 %ld -> %ld (all: %ld); "
           "foreign frames in the window %ld\n", done ? rpt : "(no report)", mac0, mac1, ip0, ip1,
           net_stat(stats, "vmm_dropped"), foreign);
    check("R4: frames with a forged source MAC and a forged source IPv4 are cut by the VMM (its drop counters go up), "
          "the service VM sees none of them",
          done && mac1 > mac0 && ip1 > ip0 && mac0 >= 0 && ip0 >= 0 && foreign == 0 &&
              strstr(rpt, "mac-silent-ip-silent") != NULL);
    printf("UCTL|INFO: net: backend at the end: rx %ld frames %ld bytes, tx %ld frames %ld bytes, not for the guest %ld, "
           "without a buffer %ld, refused %ld\n", net_stat(stats, "rx"), net_stat(stats, "rx_bytes"),
           net_stat(stats, "tx"), net_stat(stats, "tx_bytes"), net_stat(stats, "not_for"), net_stat(stats, "no_buffer"),
           net_stat(stats, "refused"));

    /* 4. DESTROY: the window leaves the service VM (the backend sees it go and exits 0), the pool is back */
    int ds = cr == S_OK ? simple(OP_DESTROY, vm, &c) : -1;
    int pool = ds == S_OK && pool_back(free0, &c);
    int code = -1;
    int exited = reap(pid, 10000, &code);
    int hc, dcode = -1;
    int dexited = reap(dpid, 10000, &dcode);
    reap(http, 0, &hc);
    print_node(&c);
    printf("UCTL|INFO: net: DESTROY %d, pool back %d (free %llu MiB before CREATE), backend exited by itself %d (code %d), "
           "the disk's %d (code %d)\n", ds, pool, (unsigned long long)(free0 >> 20), exited, code, dexited, dcode);
    check("R4: DESTROY takes the network window away (the backend sees it go), the pool is back",
          st == S_OK && ds == S_OK && pool && exited && code == 0 && dexited && dcode == 0);
    unlink(R4_BODY);
    unlink(R4_DISK);
    unlink(dready);
    unlink(ready);
    unlink(mark);
    unlink(go);
    return failures ? 1 : 0;
}

/* ---- R5 of gap 2.3 (docs/RING_CONTRACT_1110.md §4, §5): snapshots of a VM with a disk and a network, as files in
 * the service VM ---- */

/* the guest's side: manager/sys/guest_init ("uno-r5 SEED" in block 0) */
#define R5_LINE "uno-r5 cycle %u of the ring disk\n"
#define R5_AT (1u << 20)
#define R5_BYTES (8u << 20)
#define R5_RAM (192ull << 20)
#define R5_DIR "/tmp/r5"
#define OP_SNAPSHOT 0x20
#define OP_RESTORE 0x21
#define OP_SNAPSHOT_DROP 0x24 /* uno-ctl 1.5 */
#define R5_CLOCK_GAP_S 5       /* uno-ctl 1.6: the first cycle waits this long between the SAVE and the RESTORE */

/* R5: a Linux VM with its disk in window `disk` and its network in `net`, always the same guest MAC and IPv4 (a
 * restored VM is the snapshot's guest: same addresses); boot_mode BOOT or (`snap`) SNAPSHOT */
static void r5_create_frame(uint64_t vm, uint32_t disk, uint32_t net, int snap, struct uno_ctl_call *c)
{
    static const uint8_t mac[6] = { 2, 0, 0, 0, 5, 5 }, ip[4] = { 10, 77, 55, 2 };
    request(c, OP_CREATE, vm);
    uint8_t *b = c->req;
    put64(b, 32, 1);          /* tenant */
    put64(b, 40, R5_RAM);     /* mem_max */
    put64(b, 48, R5_RAM);     /* mem_possible */
    put32(b, 56, 10000);      /* cpu_quota_us: a whole core */
    put32(b, 60, 10000);      /* cpu_period_us */
    put16(b, 64, 1);          /* vcpu_online */
    put16(b, 66, 1);          /* vcpu_possible */
    b[68] = snap ? 2 : 1;     /* boot_mode SNAPSHOT / BOOT */
    put32(b, 72, disk);       /* disk_ring */
    put32(b, 76, net);        /* net_ring */
    put32(b, 80, 0xFFFFFFFF); /* disk2_ring: none */
    put64(b, 88, IMAGE_VMM);  /* boot_arg: the cell VMM with its Linux guest */
    memcpy(b + 96, mac, 6);
    memcpy(b + 104, ip, 4);
    if (mgr_features & FEATURE_WALL_CLOCK) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        put64(b, 120, (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec); /* wall_clock_ns (1.6) */
    }
}

static int64_t real_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec;
}

/* uno-ctl 1.6: the guest's clocks after its R5 line's "SEED SHA256 PING": "rtc R sys S" (the CMOS RTC through
 * /dev/port and the system clock, Unix s, read together) and, in a checked line, "now N" (the system clock after
 * the guest set it from the RTC). 1 = there */
static int r5_clock(const char *rest, long long *rtc, long long *sys, long long *now)
{
    char a[80], b[16];
    *now = -1;
    return sscanf(rest, "%64s %15s rtc %lld sys %lld now %lld", a, b, rtc, sys, now) >= 4;
}

static int r5_create(uint64_t vm, uint32_t disk, uint32_t net, int snap, struct uno_ctl_call *c)
{
    r5_create_frame(vm, disk, net, snap, c);
    int st = call(c);
    /* the windows are held until the backends of the VM before let go (~200 ms after its DESTROY) */
    for (int k = 0; st == S_RING_BUSY && k < 100; k++) {
        usleep(100000);
        r5_create_frame(vm, disk, net, snap, c);
        st = call(c);
    }
    return st;
}

/* SNAPSHOT (`resume_after`: the VM runs on) and RESTORE frames (UNO_CTL.md §5.4, §5.5) */
/* E_NO_MEMORY right after a restore: the window it was filled into is freed at RESTORE_READY, its chunks go back
 * to the pool on the manager's next ticks (UNO_CTL.md: "retry later"); 5 s at most */
static int r5_snapshot(uint64_t vm, uint64_t handle, int resume_after, struct uno_ctl_call *c)
{
    int st = -1;
    for (int k = 0; k < 50; k++) {
        if (k) {
            usleep(100000);
        }
        request(c, OP_SNAPSHOT, vm);
        put16(c->req, 14, resume_after ? 1 : 0);
        put64(c->req, 32, handle);
        st = call(c);
        if (st != S_NO_MEMORY) {
            break;
        }
    }
    return st;
}

/* SNAPSHOT_DROP (UNO_CTL.md §5.13): node-wide, the handle at 32 */
static int r5_drop(uint64_t handle, struct uno_ctl_call *c)
{
    request(c, OP_SNAPSHOT_DROP, 0);
    put64(c->req, 32, handle);
    return call(c);
}

/* the node's free memory once it stops moving (the manager reclaims a freed window on its ticks): two reads 300 ms
 * apart equal (0 on timeout); or, with `want`, once it is `want` (the last read on timeout) */
static uint64_t r5_free(uint64_t want, int timeout_ms)
{
    struct uno_ctl_call c;
    uint64_t last = UINT64_MAX;
    for (int64_t end = now_ms() + timeout_ms; now_ms() < end;) {
        uint64_t f = simple(OP_STATS, 0, &c) == S_OK ? get64(c.rsp, 64) : 0;
        if (f && (want ? f == want : f == last)) {
            return f;
        }
        last = f;
        usleep(300000);
    }
    return want ? last : 0;
}

/* gap 5.1 step 2 (docs/SNAP_CELL_51.md): R5's RESTOREs are RESTORE{lazy} (flags bit 0; svm_init: /root/r5-lazy) */
static int r5_lazy;
#define R5_LAZY_MS 60000 /* RESTORE -> RESTORE_COMPLETE of a running guest: the VMM's timer bounds it (emulator) */
#define S_BUSY 18

static int r5_restore(uint64_t vm, uint64_t handle, struct uno_ctl_call *c)
{
    request(c, OP_RESTORE, vm);
    put16(c->req, 14, r5_lazy ? 1 : 0);
    put64(c->req, 32, handle);
    return call(c);
}

/* until the VM's last asynchronous operation ends: 2 done, 3 error, 0 timeout; `arg` = last_op_arg (pages) */
static int r5_op_end(uint64_t vm, int timeout_ms, uint64_t *arg)
{
    struct uno_ctl_call c;
    for (int64_t end = now_ms() + timeout_ms; now_ms() < end;) {
        if (simple(OP_STATS, vm, &c) == S_OK && get32(c.rsp, 40) >= 2) {
            *arg = get64(c.rsp, 120);
            return (int)get32(c.rsp, 40);
        }
        usleep(50000);
    }
    return 0;
}

/* until the VM is in `state` (or stopped): the state seen, -1 on timeout */
static int r5_state(uint64_t vm, int want, int timeout_ms, int *reason)
{
    struct uno_ctl_call c;
    int s = -1;
    for (int64_t end = now_ms() + timeout_ms; now_ms() < end;) {
        s = vm_state(vm, &c, reason);
        if (s == want || s == 6) {
            return s;
        }
        usleep(100000);
    }
    return -1;
}

/* the line in block `block` of `path` (up to the newline) */
static int r5_block(const char *path, int block, char *out, size_t n)
{
    int f = open(path, O_RDONLY);
    ssize_t r = f >= 0 ? pread(f, out, n - 1, (off_t)block * 4096) : -1;
    if (f >= 0) {
        close(f);
    }
    out[r > 0 ? r : 0] = 0;
    out[strcspn(out, "\n")] = 0;
    return r > 0;
}

/* until block `block` of `path` starts with `prefix`; the line in `out` */
static int r5_wait_block(const char *path, int block, const char *prefix, char *out, size_t n, int timeout_ms)
{
    for (int64_t end = now_ms() + timeout_ms;;) {
        if (r5_block(path, block, out, n) && !strncmp(out, prefix, strlen(prefix))) {
            return 1;
        }
        if (now_ms() >= end) {
            return 0;
        }
        usleep(200000);
    }
}

/* the seed's pattern at R5_AT of `path`, and its sha256 (hex) in `sha` */
static int r5_data_ok(const char *path, unsigned seed, char sha[80])
{
    char line[64], cmd[192];
    static char want[1 << 16], got[1 << 16];
    int n = snprintf(line, sizeof(line), R5_LINE, seed);
    int f = open(path, O_RDONLY), ok = f >= 0;
    for (uint32_t at = 0; ok && at < R5_BYTES; at += sizeof(want)) {
        for (size_t k = 0; k < sizeof(want); k++) {
            want[k] = line[(at + k) % (uint32_t)n];
        }
        ok = pread(f, got, sizeof(want), R5_AT + at) == (ssize_t)sizeof(want) && !memcmp(got, want, sizeof(want));
    }
    if (f >= 0) {
        close(f);
    }
    sha[0] = 0;
    snprintf(cmd, sizeof(cmd), "yes 'uno-r5 cycle %u of the ring disk' | head -c %u | sha256sum", seed, R5_BYTES);
    FILE *p = popen(cmd, "r");
    if (p) {
        if (fscanf(p, "%64s", sha) != 1) {
            sha[0] = 0;
        }
        pclose(p);
    }
    return ok && strlen(sha) == 64;
}

/* the backends of one VM: its disk (FILE) and its network (tap TAP in bridge unob0) */
struct r5_vm {
    uint64_t id;
    pid_t blk, net;
    char disk[64], ready_d[64], ready_n[64], quiesced[64], stats[64];
};

static int r5_backends(struct r5_vm *v, uint32_t dwin, uint32_t nwin, const char *blk, const char *net, const char *tap)
{
    char ddev[32], dw[16], ndev[32], nw[16];
    snprintf(ddev, sizeof(ddev), "/dev/uno-ring%u", dwin);
    snprintf(dw, sizeof(dw), "%u", dwin);
    snprintf(ndev, sizeof(ndev), "/dev/uno-ring%u", nwin);
    snprintf(nw, sizeof(nw), "%u", nwin);
    snprintf(v->ready_d, sizeof(v->ready_d), R5_DIR "/%llu-disk.ready", (unsigned long long)v->id);
    snprintf(v->ready_n, sizeof(v->ready_n), R5_DIR "/%llu-net.ready", (unsigned long long)v->id);
    snprintf(v->quiesced, sizeof(v->quiesced), R5_DIR "/%llu.quiesced", (unsigned long long)v->id);
    snprintf(v->stats, sizeof(v->stats), R5_DIR "/%llu.stats", (unsigned long long)v->id);
    unlink(v->ready_d);
    unlink(v->ready_n);
    unlink(v->quiesced);
    char *d[] = { (char *)blk, ddev, dw, v->disk, "--ready", v->ready_d, "--quiesced", v->quiesced, NULL };
    v->blk = spawn(d);
    char *n[] = { (char *)net, ndev, nw, (char *)tap, "--bridge", "unob0", "--guest", "02:00:00:00:05:05", "10.77.55.2",
                  "--ready", v->ready_n, "--stats", v->stats, NULL };
    v->net = spawn(n);
    int up = wait_path(v->ready_d, 1, 10000) && wait_path(v->ready_n, 1, 10000);
    /* the service VM's address on the bridge (made by the first network backend); there already: fine. The
     * bridge's MAC pinned: Linux gives a bridge the lowest MAC of its ports, so with one tap per VM it would change
     * with every restored VM's new tap, and the restored guest's ARP entry for 10.77.55.1 (in its snapshot)
     * would point at the old one: no answers until the guest's ARP gives up on it */
    sh("ip link set dev unob0 address 02:00:00:00:55:01; ip addr add 10.77.55.1/24 dev unob0 2>/dev/null; "
       "ip addr show unob0 | grep -q 10.77.55.1");
    return up;
}

/* after DESTROY: both backends see their windows go and exit 0 */
static int r5_backends_gone(struct r5_vm *v)
{
    int cb = -1, cn = -1;
    int eb = reap(v->blk, 10000, &cb), en = reap(v->net, 10000, &cn);
    v->blk = v->net = -1;
    return eb && en && cb == 0 && cn == 0;
}

/* run the snapshot backend (uno-ring-snap save|restore VM HANDLE FILE) in the background */
static pid_t r5_snap_backend(const char *snap, const char *op, uint64_t vm, uint64_t handle, const char *file)
{
    char v[24], h[24];
    snprintf(v, sizeof(v), "%llu", (unsigned long long)vm);
    snprintf(h, sizeof(h), "0x%llx", (unsigned long long)handle);
    char *a[] = { (char *)snap, (char *)op, v, h, (char *)file, "--wait-ms", "600000", NULL };
    return spawn(a);
}

/* the file's S1 total_size (header offset 424; uno_ring::S1_TOTAL_SIZE_OFF) and its length */
static int r5_file_size(const char *path, uint64_t *total, uint64_t *len)
{
    uint8_t b[8];
    struct stat sb;
    int f = open(path, O_RDONLY);
    int ok = f >= 0 && pread(f, b, 8, 424) == 8 && fstat(f, &sb) == 0;
    if (f >= 0) {
        close(f);
    }
    *total = ok ? get64(b, 0) : 0;
    *len = ok ? (uint64_t)sb.st_size : 0;
    return ok;
}

/* RESTORE of `file` (snapshot `handle`) into a new VM `v` on the windows: CREATE{SNAPSHOT}, its backends, the
 * snapshot backend, RESTORE, RESUME (steps: their statuses). 1 = CREATE, the backends and RESTORE went, and the
 * snapshot backend ended (`snap_code`: its exit) */
static int64_t now_us(void);

/* the steps of a restore, for the wake's breakdown (docs/X1_G1_HW.md p. 2): when each call returned (now_us) and the
 * CREATE{SNAPSHOT}'s meta_bytes */
struct r5_steps_us {
    int64_t created, backends, restored, resumed;
    uint64_t meta;
};

/* Bare metal 24.11 (docs/TSC_BARE_METAL.md, hw6): the guest maps the uno-ctl windows (rings at 0x1_0000_0000, snapshot
 * slots at 0x4_0000_0000: plain memory of the manager, write-back by design) with the memory type Linux picked for them.
 * seL4's EPT entries keep the guest's PAT (no "ignore PAT"), so on hardware that type is the one used; nested KVM ignores
 * it. With libvmm's MTRRs all UC Linux made them UC- (pat_x_mtrr_type): the RESTORE's fill of ~146 MiB took 2.1 s on
 * hardware, 0.3 s of the wake under KVM. Checked here, where the guest's own view is the same under KVM and on hardware:
 * any mapping in the windows that is not write-back fails the stand. -1: the list is not readable (no line). */
static int r5_window_memtype(void)
{
    struct stat st;
    if (stat("/sys/kernel/debug/x86", &st) != 0) {
        mkdir("/sys/kernel/debug", 0700);
        mount("debugfs", "/sys/kernel/debug", "debugfs", 0, NULL);
    }
    FILE *f = fopen("/sys/kernel/debug/x86/pat_memtype_list", "r");
    if (!f) {
        printf("UCTL|INFO: R5 memory type of the uno-ctl windows: pat_memtype_list not readable (%s)\n", strerror(errno));
        return -1;
    }
    const unsigned long long ring_lo = 0x100000000ull, ring_hi = ring_lo + 1024ull * 0x400000ull;
    const unsigned long long snap_lo = 0x400000000ull, snap_hi = snap_lo + 8ull * 0x80000000ull;
    unsigned wb = 0, other = 0;
    char l[160], bad[160] = "";
    while (fgets(l, sizeof(l), f)) {
        unsigned long long a, b;
        char type[40];
        if (sscanf(l, "PAT: [mem 0x%llx-0x%llx] %39s", &a, &b, type) != 3) {
            continue;
        }
        if (!((a >= ring_lo && a < ring_hi) || (a >= snap_lo && a < snap_hi))) {
            continue;
        }
        if (strcmp(type, "write-back") == 0) {
            wb++;
        } else {
            if (!other) {
                snprintf(bad, sizeof(bad), "%s", l);
                bad[strcspn(bad, "\n")] = 0;
            }
            other++;
        }
    }
    fclose(f);
    printf("UCTL|INFO: R5 memory type of the uno-ctl windows: %u mappings write-back, %u not%s%s\n", wb, other,
           other ? ", first: " : "", bad);
    if (other) {
        printf("UCTL|FAIL: R5 uno-ctl windows mapped %s, not write-back: on hardware every copy through them is uncached "
               "(the guest's MTRRs, libvmm v13/0013)\n", strstr(bad, "] ") ? strstr(bad, "] ") + 2 : "?");
    }
    return (int)other;
}

static int r5_restore_into(struct r5_vm *v, uint32_t dwin, uint32_t nwin, const char *blk, const char *net,
                           const char *snap, const char *tap, uint64_t handle, const char *file, int *snap_code,
                           int *steps, struct r5_steps_us *us)
{
    struct uno_ctl_call c;
    struct r5_steps_us none;
    us = us ? us : &none;
    us->created = us->backends = us->restored = us->resumed = 0;
    int cr = r5_create(v->id, dwin, nwin, 1, &c);
    us->created = now_us();
    us->meta = cr == S_OK ? get64(c.rsp, 32) : 0;
    int up = cr == S_OK && r5_backends(v, dwin, nwin, blk, net, tap);
    us->backends = now_us();
    pid_t sp = up ? r5_snap_backend(snap, "restore", v->id, handle, file) : -1;
    int rr = up ? r5_restore(v->id, handle, &c) : -1;
    us->restored = now_us();
    int rs = rr == S_OK ? simple(OP_RESUME, v->id, &c) : -1;
    us->resumed = now_us();
    int done = sp > 0 && reap(sp, 600000, snap_code);
    steps[0] = cr;
    steps[1] = up;
    steps[2] = rr;
    steps[3] = rs;
    return cr == S_OK && up && rr == S_OK && done;
}

/* gap 5.1 step 2: a lazily restored VM before its SNAPSHOT. While its RAM is still loading (between RESTORE_READY
 * and RESTORE_COMPLETE: last_op_status 1) a SNAPSHOT is E_BUSY and changes nothing (UNO_CTL.md §6); the client waits
 * for RESTORE_COMPLETE (last_op_status 2), which the VMM's timer bounds, and then takes it */
struct r5_lazy_seen {
    unsigned restores, complete, loading, busy;
    int64_t wait_ms, wait_max_ms, total_max_ms;
};

static void r5_lazy_settle(uint64_t vm, int64_t restored_ms, struct r5_lazy_seen *s)
{
    struct uno_ctl_call c;
    if (!r5_lazy) {
        return;
    }
    s->restores++;
    int st = simple(OP_STATS, vm, &c) == S_OK ? (int)get32(c.rsp, 40) : -1;
    int end = st;
    int64_t t0 = now_ms();
    if (st == 1) {
        s->loading++;
        request(&c, OP_SNAPSHOT, vm);
        put64(c.req, 32, 0x55bb);
        int b = call(&c);
        s->busy += b == S_BUSY;
        if (b != S_BUSY) {
            printf("UCTL|INFO: r5 lazy: vm %llu: SNAPSHOT while its RAM is loading: status %d, not E_BUSY\n",
                   (unsigned long long)vm, b);
        }
        uint64_t arg = 0;
        end = r5_op_end(vm, R5_LAZY_MS, &arg);
    }
    int64_t t1 = now_ms(), w = t1 - t0;
    s->complete += end == 2;
    s->wait_ms += w;
    s->wait_max_ms = w > s->wait_max_ms ? w : s->wait_max_ms;
    s->total_max_ms = t1 - restored_ms > s->total_max_ms ? t1 - restored_ms : s->total_max_ms;
    if (end != 2) {
        printf("UCTL|INFO: r5 lazy: vm %llu: last_op_status %d (was %d) %lld ms after its RESTORE: no RESTORE_COMPLETE\n",
               (unsigned long long)vm, end, st, (long long)(t1 - restored_ms));
    }
}

/* The wake of a restored VM as its client sees it (docs/X1_G1_HW.md p. 2, the comparison with Firecracker): from the
 * RESTORE command (CREATE{SNAPSHOT}+RESTORE+RESUME) to the guest kernel's first answer to an ICMP echo. A child of
 * this process sends one echo to the guest every 1 ms from before the command on (raw socket, through bridge
 * unob0 and the new VM's tap) and reports the time of the first reply (now_us) on a pipe. The guest's MAC is pinned
 * in this VM's ARP table for the test, so the probe never waits for ARP (1 s retries): its first echo after the
 * guest runs goes out at once, as from Firecracker's host with a known guest */
#define R5_GUEST_IP "10.77.55.2"
#define R5_PROBE_US 1000
#define R5_PROBE_MAX_S 300
#define R5_WAKE_MAX 1024

struct r5_probe {
    pid_t pid;
    int fd;
    unsigned sent; /* of the probe that reported */
};

/* `on`: pin 10.77.55.2 -> 02:00:00:00:05:05 on unob0 (permanent); else remove it. 1 = done */
static int r5_arp_pin(int on)
{
    struct arpreq r;
    memset(&r, 0, sizeof(r));
    struct sockaddr_in *a = (struct sockaddr_in *)&r.arp_pa;
    a->sin_family = AF_INET;
    inet_pton(AF_INET, R5_GUEST_IP, &a->sin_addr);
    static const unsigned char mac[6] = { 2, 0, 0, 0, 5, 5 };
    r.arp_ha.sa_family = ARPHRD_ETHER;
    memcpy(r.arp_ha.sa_data, mac, 6);
    r.arp_flags = ATF_PERM | ATF_COM;
    snprintf(r.arp_dev, sizeof(r.arp_dev), "unob0");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    int ok = s >= 0 && ioctl(s, on ? SIOCSARP : SIOCDARP, &r) == 0;
    if (s >= 0) {
        close(s);
    }
    return ok;
}

static uint16_t r5_csum(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < n; i += 2) {
        sum += (uint32_t)b[i] << 8 | b[i + 1];
    }
    if (n & 1) {
        sum += (uint32_t)b[n - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

/* the child: echoes every R5_PROBE_US, the first reply's time and the count sent on `out`, then exits */
static void r5_probe_child(int out)
{
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    struct sockaddr_in to = { .sin_family = AF_INET };
    inet_pton(AF_INET, R5_GUEST_IP, &to.sin_addr);
    uint16_t id = (uint16_t)getpid();
    int64_t rep[2] = { -1, 0 };
    int64_t end = now_us() + (int64_t)R5_PROBE_MAX_S * 1000000, next = now_us();
    uint16_t seq = 0;
    while (s >= 0 && now_us() < end) {
        int64_t t = now_us();
        if (t >= next) {
            uint8_t e[16] = { 8, 0 };   /* echo request, code 0 */
            e[4] = id >> 8;
            e[5] = id & 0xff;
            e[6] = seq >> 8;
            e[7] = seq & 0xff;
            memcpy(e + 8, &t, 8);
            uint16_t ck = r5_csum(e, sizeof(e));
            e[2] = ck >> 8;
            e[3] = ck & 0xff;
            sendto(s, e, sizeof(e), MSG_DONTWAIT, (struct sockaddr *)&to, sizeof(to)); /* none yet: dropped */
            seq++;
            rep[1]++;
            next += R5_PROBE_US;
            if (next < t) {
                next = t + R5_PROBE_US; /* late (descheduled): no burst to catch up */
            }
            continue;
        }
        struct pollfd pf = { .fd = s, .events = POLLIN };
        int wait_ms = (int)((next - t + 999) / 1000);
        if (poll(&pf, 1, wait_ms > 0 ? wait_ms : 0) <= 0) {
            continue;
        }
        uint8_t b[256];
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s, b, sizeof(b), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        int64_t got = now_us();
        size_t ihl = n > 0 ? (size_t)(b[0] & 15) * 4 : 0;
        if (n >= (ssize_t)(ihl + 8) && from.sin_addr.s_addr == to.sin_addr.s_addr && b[ihl] == 0 &&
            (b[ihl + 4] << 8 | b[ihl + 5]) == id) {
            rep[0] = got;
            break;
        }
    }
    if (write(out, rep, sizeof(rep)) != sizeof(rep)) {
        _exit(1);
    }
    _exit(s >= 0 ? 0 : 2);
}

static int r5_probe_start(struct r5_probe *p)
{
    int pfd[2];
    p->pid = -1;
    p->fd = -1;
    p->sent = 0;
    if (pipe(pfd)) {
        return 0;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        r5_probe_child(pfd[1]);
    }
    close(pfd[1]);
    if (pid < 0) {
        close(pfd[0]);
        return 0;
    }
    p->pid = pid;
    p->fd = pfd[0];
    return 1;
}

/* the first reply's now_us (-1: none within `timeout_ms`); the probe is gone after this */
static int64_t r5_probe_end(struct r5_probe *p, int timeout_ms)
{
    int64_t rep[2] = { -1, 0 };
    if (p->fd >= 0) {
        struct pollfd pf = { .fd = p->fd, .events = POLLIN };
        if (poll(&pf, 1, timeout_ms) == 1 && read(p->fd, rep, sizeof(rep)) != sizeof(rep)) {
            rep[0] = -1;
        }
        close(p->fd);
    }
    if (p->pid > 0) {
        kill(p->pid, SIGKILL);
        waitpid(p->pid, NULL, 0);
    }
    p->pid = p->fd = -1;
    p->sent = (unsigned)rep[1];
    return rep[0];
}

static int r5_cmp64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

/* the p-th percentile (nearest rank) of `v[0..n)` (sorted in place); 0 when empty */
static int64_t r5_pct(int64_t *v, unsigned n, unsigned p)
{
    if (!n) {
        return 0;
    }
    qsort(v, n, sizeof(*v), r5_cmp64);
    unsigned r = (n * p + 99) / 100;
    return v[r ? r - 1 : 0];
}

/* "12.3" ms from us, into `b` */
static const char *r5_ms(char *b, size_t n, int64_t us)
{
    snprintf(b, n, "%lld.%lld", (long long)(us / 1000), (long long)(us % 1000 / 100));
    return b;
}

/* docs/X1_G1_HW.md day 3 (/root/r5-quiet = 1: M1S_QUIET_WAKE=1, M1HW_QUIET_WAKE=1): this VM's console off the wake's
 * path. Everything this VM prints goes out on its only console, the early serial one (svm_init: /dev/kmsg): a
 * character costs an exit to its VMM and ~57 us on the seL4 debug console under nested KVM, ~87 us at 115200 baud
 * on hardware, where the "UCTL|" lines also go through the manager to the screen. A RESTORE printed ~1000-1400 of
 * them in the middle of the wake (the backends' "ready", "quiesced", "plugged", "unplugged", uno-ring-snap's
 * "restore ... answered"), and this VM is above the restored VM on the same core: all of it was in the wake. With
 * the flag, r5 puts its stdout and stderr (and so its backends') through a relay child that holds what comes from
 * each RESTORE command to the restored guest's first echo reply (after r5_probe_end) and puts it out then. The
 * lines are the same, in the same order, only later; the relay lets go by itself after CON_HOLD_MAX_MS or with a
 * full buffer, and at the end (the pipe's EOF, once r5 and its children are gone) puts out what is left, so
 * svm_init's dmesg checks after r5 see every line. */
static int r5_quiet;
#define CON_HOLD_BYTE '\001' /* in-band, in order with the lines: hold from here */
#define CON_FREE_BYTE '\002' /* ... put it out, hold no more */
#define CON_HOLD_MAX_MS 15000

static int con_write_all(int fd, const char *b, size_t n)
{
    while (n) {
        ssize_t w = write(fd, b, n);
        if (w < 0 && errno == EINTR) {
            continue;
        }
        if (w <= 0) {
            return 0;
        }
        b += w;
        n -= (size_t)w;
    }
    return 1;
}

static void con_relay_main(int in, int out)
{
    static char held[256 * 1024];
    size_t n_held = 0;
    int hold = 0;
    int64_t since = 0;
    char b[4096], o[4096];
    for (;;) {
        struct pollfd pf = { .fd = in, .events = POLLIN };
        int to = -1;
        if (hold) {
            int64_t left = since + CON_HOLD_MAX_MS - now_ms();
            to = left > 0 ? (int)left : 0;
        }
        int pr = poll(&pf, 1, to);
        if (pr < 0 && errno == EINTR) {
            continue;
        }
        if (pr == 0) { /* held too long: out with it (the hold's end will find nothing) */
            con_write_all(out, held, n_held);
            n_held = 0;
            hold = 0;
            continue;
        }
        ssize_t r = read(in, b, sizeof(b));
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            break;
        }
        size_t n_o = 0;
        for (ssize_t i = 0; i < r; i++) {
            char ch = b[i];
            if (ch == CON_HOLD_BYTE || ch == CON_FREE_BYTE) {
                con_write_all(out, o, n_o);
                n_o = 0;
                con_write_all(out, held, n_held);
                n_held = 0;
                hold = ch == CON_HOLD_BYTE;
                since = now_ms();
            } else if (!hold) {
                o[n_o++] = ch;
            } else if (n_held < sizeof(held)) {
                held[n_held++] = ch;
            } else { /* full: out with it, and hold no more until the next hold */
                con_write_all(out, held, n_held);
                n_held = 0;
                hold = 0;
                o[n_o++] = ch;
            }
        }
        con_write_all(out, o, n_o);
    }
    con_write_all(out, held, n_held);
    _exit(0);
}

/* r5's stdout and stderr through the relay, for the rest of this process (its children inherit them) */
static void con_start(void)
{
    int p[2];
    fflush(stdout);
    fflush(stderr);
    if (pipe(p)) {
        return;
    }
    int out = dup(1);
    pid_t pid = out >= 0 ? fork() : -1;
    if (pid == 0) {
        /* only the pipe and the console: not /dev/uno-ctl or anything else r5 has open */
        for (int fd = 3; fd < 1024; fd++) {
            if (fd != p[0] && fd != out) {
                close(fd);
            }
        }
        con_relay_main(p[0], out);
    }
    close(p[0]);
    if (pid < 0) {
        close(p[1]);
        if (out >= 0) {
            close(out);
        }
        printf("UCTL|INFO: r5: no console relay (%s): this VM's lines go out during the wake\n", strerror(errno));
        return;
    }
    close(out);
    dup2(p[1], 1);
    dup2(p[1], 2);
    close(p[1]);
    r5_quiet = 2; /* the relay is there */
}

static void con_mark(char ch)
{
    if (r5_quiet == 2) {
        fflush(stdout);
        con_write_all(1, &ch, 1);
    }
}

static int r5_test(uint64_t vm0, uint32_t dwin, uint32_t nwin, const char *blk, const char *net, const char *snap,
                   unsigned cycles)
{
    if (r5_quiet) {
        con_start();
    }
    struct r5_lazy_seen lz = { 0 };
    int64_t restored_ms = 0;
    struct uno_ctl_call c;
    char line[256], sha[80], file[64], prefix[64];
    const unsigned seed = 5;
    sh("rm -rf " R5_DIR "; mkdir -p " R5_DIR);
    simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);

    /* 1. the source VM: boots, writes 8 MiB of the seed's pattern to its disk, pings the service VM */
    struct r5_vm src = { .id = vm0, .blk = -1, .net = -1 };
    snprintf(src.disk, sizeof(src.disk), R5_DIR "/disk0.img");
    snprintf(line, sizeof(line), "dd if=/dev/zero of=%s bs=1M count=16 2>/dev/null && echo 'uno-r5 %u' | dd of=%s "
             "conv=notrunc 2>/dev/null", src.disk, seed, src.disk);
    int base = sh(line) == 0;
    /* uno-ctl 1.6: this VM's own clock is the machine's (the manager read its RTC for this VM's VMM): at or after
     * the build of this image (/root/build-time, Unix s), within a day of it; the VMM's own RTC said 2026-07-29 */
    long long built = -1;
    FILE *bt = fopen("/root/build-time", "r");
    if (bt) {
        if (fscanf(bt, "%lld", &built) != 1) {
            built = -1;
        }
        fclose(bt);
    }
    int64_t t_svm = real_s();
    printf("UCTL|INFO: r5 clock: the service VM's clock %lld s (Unix), the image was built at %lld s: %+lld s; "
           "manager features 0x%llx (wall clock %s)\n", (long long)t_svm, built, (long long)t_svm - built,
           (unsigned long long)mgr_features, mgr_features & FEATURE_WALL_CLOCK ? "yes" : "no");
    check("R5 clock: the service VM's clock is the machine's (at or after the image's build, within a day of it)",
          built > 0 && t_svm >= built - 2 && t_svm <= built + 86400);
    int64_t t_create = real_s();
    int64_t t0 = now_ms();
    int cr = base ? r5_create(src.id, dwin, nwin, 0, &c) : -1;
    /* docs/X1_G1_HW.md p. 1: what the manager takes from the pool for this VM (CREATE's meta_bytes) */
    uint64_t meta_boot = cr == S_OK ? get64(c.rsp, 32) : 0, meta_snap = 0;
    printf("UCTL|TIME r5 meta: CREATE of a %llu MiB VM with a disk and a network: meta_bytes %llu (%llu MiB, %llu "
           "chunks of 2 MiB), status %d\n", (unsigned long long)(R5_RAM >> 20), (unsigned long long)meta_boot,
           (unsigned long long)(meta_boot >> 20), (unsigned long long)(meta_boot / CHUNK_BYTES), cr);
    fflush(stdout);
    int up = cr == S_OK && r5_backends(&src, dwin, nwin, blk, net, "r5tap0");
    int rs = up ? simple(OP_RESUME, src.id, &c) : -1;
    snprintf(prefix, sizeof(prefix), "uno-r5 wrote %u ", seed);
    int wrote = rs == S_OK && r5_wait_block(src.disk, 1, prefix, line, sizeof(line), 900000);
    int64_t t_seen = real_s();
    int data = wrote && r5_data_ok(src.disk, seed, sha);
    char gsha[80] = "", gping[16] = "";
    if (wrote && sscanf(line + strlen(prefix), "%64s %15s", gsha, gping) != 2) {
        gsha[0] = 0;
    }
    printf("UCTL|INFO: r5: vm %llu (disk ring %u, net ring %u, %llu MiB): create %d backends %d resume %d; in %lld ms "
           "the guest says \"%s\"; the file holds the pattern %d, sha256 %.16s...\n", (unsigned long long)src.id, dwin,
           nwin, (unsigned long long)(R5_RAM >> 20), cr, up, rs, (long long)(now_ms() - t0), wrote ? line : "(nothing)",
           data, sha);
    check("R5: a VM with a disk and a network writes 8 MiB with a known hash to its disk and pings the service VM",
          data && !strcmp(gsha, sha) && !strcmp(gping, "PASS"));
    /* uno-ctl 1.6: the guest booted with the time of its CREATE: its RTC and its system clock (Linux set it from
     * the RTC at boot) within a few seconds of this VM's clock between CREATE and the line */
    long long grtc = -1, gsys = -1, gnow = -1;
    int clk = wrote && r5_clock(line + strlen(prefix), &grtc, &gsys, &gnow);
    printf("UCTL|INFO: r5 clock at boot: the guest's RTC %lld s, system clock %lld s; the service VM's clock %lld s at "
           "CREATE, %lld s when it saw the line (RTC %+lld s from CREATE)\n", grtc, gsys, (long long)t_create,
           (long long)t_seen, grtc - (long long)t_create);
    check("R5 clock: a booted guest's date is the real time (its RTC and system clock within 3 s of the service VM's "
          "clock between CREATE and its line)",
          clk && grtc >= t_create - 3 && grtc <= t_seen + 3 && gsys >= t_create - 3 && gsys <= t_seen + 3);

    /* 2. cycles: SNAPSHOT to a file in this VM, the disk's copy beside it, DESTROY, RESTORE into a new VM from the
     * file, the guest checks its disk and pings */
    unsigned done = 0, files_ok = 0, destroys_ok = 0, drained_ok = 0, clocks_ok = 0, woke = 0, replied = 0;
    /* the wake (docs/X1_G1_HW.md p. 2): us from the RESTORE command to the first echo reply, and its steps */
    static int64_t w_reply[R5_WAKE_MAX], w_create[R5_WAKE_MAX], w_back[R5_WAKE_MAX], w_rest[R5_WAKE_MAX],
        w_resume[R5_WAKE_MAX];
    /* docs/X1_G1_HW.md day 2: the part after RESUME, from the network backend's marks (uno-ring-net --stats w_*):
     * RESUME returned -> the backend unplugged, -> its first frame to the guest, -> the guest's echo reply through
     * it, -> the reply here (the probe) */
    static int64_t p_unplug[R5_WAKE_MAX], p_rx1[R5_WAKE_MAX], p_guest[R5_WAKE_MAX], p_back[R5_WAKE_MAX];
    static int64_t p_plug[R5_WAKE_MAX], p_run[R5_WAKE_MAX];
    unsigned plugs = 0;
    unsigned parts = 0;
    int pinned = up && r5_arp_pin(1);
    if (!pinned) {
        printf("UCTL|INFO: r5 wake: the guest's ARP entry is not pinned (%s): the probe waits for ARP\n",
               strerror(errno));
    }
    int64_t snap_ms = 0, rest_ms = 0, cycle_ms = 0;
    uint64_t last_size = 0, last_pages = 0;
    int ok = data;
    for (unsigned k = 1; ok && k <= cycles; k++) {
        int64_t c0 = now_ms();
        uint64_t handle = 0x5500 + k, pages = 0, total = 0, len = 0;
        snprintf(file, sizeof(file), R5_DIR "/snap%u.s1", k);
        unlink(file);
        if (k > 1) {
            r5_lazy_settle(src.id, restored_ms, &lz); /* src: the previous cycle's restore */
        }
        pid_t sp = r5_snap_backend(snap, "save", src.id, handle, file);
        /* the fence under load: the guest writes its disk all the time (manager/sys/guest_init); with the disk's
         * backend stopped one request soon waits in the window. The SAVE must wait for it (no snapshot while the
         * backend is stopped: the VMM drains before it plugs, cell_vmm.c snap_save) and be taken once it is
         * answered. 2 s, not 500 ms: under TCG on a busy host the SAVE found only an answer from before the stop
         * and nothing new in flight, so it did not wait (cellall 12.11, cycle 1 twice in a row; g41 11.11 once) -
         * most likely the gap between two of the guest's dd runs (a fork and exec in the guest) outlasted 500 ms */
        int stopped = src.blk > 0 && kill(src.blk, SIGSTOP) == 0;
        usleep(2000000);
        int ss = r5_snapshot(src.id, handle, 0, &c);
        uint64_t none = 0;
        int waited = stopped && ss == S_OK && r5_op_end(src.id, 1500, &none) == 0;
        if (stopped) {
            kill(src.blk, SIGCONT);
        }
        int64_t c0s = now_ms();
        int end = ss == S_OK ? r5_op_end(src.id, 600000, &pages) : -1;
        int64_t t_saved = real_s(); /* the guest's state is from before this */
        int scode = -1;
        int saved = end == 2 && reap(sp, 600000, &scode) && scode == 0;
        int64_t c1 = now_ms();
        drained_ok += waited && saved;
        int sized = saved && r5_file_size(file, &total, &len) && total == len && len >= pages * 4096 &&
                    len - pages * 4096 <= CHUNK_BYTES;
        /* the disk's pair: once the VMM drained and plugged it, the backend says the disk is still */
        int still = saved && wait_path(src.quiesced, 1, 30000);
        struct r5_vm dst = { .id = vm0 + k, .blk = -1, .net = -1 };
        snprintf(dst.disk, sizeof(dst.disk), R5_DIR "/disk%u.img", k);
        unlink(dst.disk);
        char *cl[] = { (char *)blk, "clone", src.disk, dst.disk, NULL };
        int paired = still && run(cl) == 0;
        char task[32];
        int tn = snprintf(task, sizeof(task), "uno-r5 check %u\n", k);
        int f = paired ? open(dst.disk, O_WRONLY) : -1;
        paired = f >= 0 && pwrite(f, task, tn, 2 * 4096) == tn && fsync(f) == 0;
        if (f >= 0) {
            close(f);
        }
        printf("UCTL|INFO: r5 cycle %u: the disk's backend stopped %d, SNAPSHOT %d waited for the disk %d; end %d "
               "(%llu pages), uno-ring-snap save %d (code %d) in %lld ms from the backend going on; file %llu bytes "
               "(header says %llu); disk quiesced %d, pair %d\n", k, stopped, ss, waited, end,
               (unsigned long long)pages, saved, scode, (long long)(c1 - c0s), (unsigned long long)len,
               (unsigned long long)total, still, paired);
        files_ok += sized;
        last_size = len;
        last_pages = pages;

        int ds = simple(OP_DESTROY, src.id, &c);
        int gone = ds == S_OK && r5_backends_gone(&src);
        int pool = gone && pool_back(free0, &c);
        destroys_ok += pool;
        unlink(src.disk);

        if (k == 1) {
            sleep(R5_CLOCK_GAP_S); /* uno-ctl 1.6: the restored guest wakes this much later at least */
        }
        struct r5_probe probe = { -1, -1, 0 };
        int probing = sized && paired && pool && r5_probe_start(&probe);
        con_mark(CON_HOLD_BYTE); /* the wake: this VM's lines wait for the first echo reply */
        int64_t t_restore = real_s();
        int64_t c2 = now_ms(), c2u = now_us();
        restored_ms = c2;
        int code = -1, steps[4] = { -1, -1, -1, -1 }, reason = 0;
        struct r5_steps_us su = { 0 };
        int restored = sized && paired && pool &&
                       r5_restore_into(&dst, dwin, nwin, blk, net, snap, k % 2 ? "r5tap1" : "r5tap0", handle, file,
                                       &code, steps, &su) && steps[3] == S_OK && code == 0;
        int running = restored && r5_state(dst.id, 3, 300000, &reason) == 3;
        int64_t c3 = now_ms();
        snprintf(prefix, sizeof(prefix), "uno-r5 checked %u ", k);
        int checked = running && r5_wait_block(dst.disk, 3, prefix, line, sizeof(line), 300000);
        /* the guest has pinged this VM by its checked line: its first echo reply is in by then (or soon) */
        int64_t reply = probing ? r5_probe_end(&probe, checked ? 10000 : 0) : -1;
        con_mark(CON_FREE_BYTE);
        int64_t wake = reply >= c2u ? reply - c2u : -1;
        meta_snap = meta_snap ? meta_snap : su.meta;
        printf("UCTL|INFO: r5 cycle %u wake: first echo reply %lld us after the RESTORE command (%u probes 1 ms apart); "
               "CREATE %lld us, backends %lld us, RESTORE %lld us, RESUME %lld us; CREATE{SNAPSHOT} meta_bytes %llu\n",
               k, (long long)wake, probe.sent, (long long)(su.created ? su.created - c2u : -1),
               (long long)(su.backends && su.created ? su.backends - su.created : -1),
               (long long)(su.restored && su.backends ? su.restored - su.backends : -1),
               (long long)(su.resumed && su.restored ? su.resumed - su.restored : -1), (unsigned long long)su.meta);
        {
            long pl = net_stat(dst.stats, "w_plug"), arp = net_stat(dst.stats, "w_tx1_arp");
            long un = net_stat(dst.stats, "w_unplug"), rx1 = net_stat(dst.stats, "w_rx1"),
                 tx1 = net_stat(dst.stats, "w_tx1"), kind = net_stat(dst.stats, "w_tx1_kind"),
                 echo = net_stat(dst.stats, "w_echo"), before = net_stat(dst.stats, "w_rx_before"),
                 waits = net_stat(dst.stats, "w_waits"), outs = net_stat(dst.stats, "w_idle_outs"),
                 deaf = net_stat(dst.stats, "w_deaf_waits");
#define R5_REL(x) ((x) > 0 ? (long long)((x) - c2u) : -1ll)
            printf("UCTL|INFO: r5 cycle %u net: us after the RESTORE command: RESUME returned %lld, the backend saw the "
                   "VMM plug (snapshot loaded) %lld, unplugged (RUN) %lld, its first frame to the guest %lld, the guest's "
                   "first frame %lld (kind 0x%lx, ARP 0x%lx), its echo reply %lld, the reply here %lld; %ld frames to the "
                   "guest before it, the backend waited %ld times (%ld ran out of %d ms, %ld without the tap)\n", k,
                   R5_REL(su.resumed), R5_REL(pl), R5_REL(un), R5_REL(rx1), R5_REL(tx1), kind, arp, R5_REL(echo),
                   R5_REL(reply), before, waits, outs, 200, deaf);
#undef R5_REL
            if (wake >= 0 && un > 0 && rx1 >= un && echo >= rx1 && reply >= echo && parts < R5_WAKE_MAX) {
                p_unplug[parts] = un - su.resumed;
                p_rx1[parts] = rx1 - un;
                p_guest[parts] = echo - rx1;
                p_back[parts] = reply - echo;
                parts++;
            }
            if (wake >= 0 && pl > 0 && un >= pl && plugs < R5_WAKE_MAX) {
                p_plug[plugs] = pl - su.resumed;
                p_run[plugs] = un - pl;
                plugs++;
            }
        }
        if (k == 1) {
            r5_window_memtype(); /* the cell runs: its ring windows are mapped by the backends */
        }
        replied += wake >= 0;
        if (wake >= 0 && woke < R5_WAKE_MAX) {
            w_reply[woke] = wake;
            w_create[woke] = su.created - c2u;
            w_back[woke] = su.backends - su.created;
            w_rest[woke] = su.restored - su.backends;
            w_resume[woke] = su.resumed - su.restored;
            woke++;
        }
        int64_t t_checked = real_s();
        gsha[0] = gping[0] = 0;
        if (checked && sscanf(line + strlen(prefix), "%64s %15s", gsha, gping) != 2) {
            gsha[0] = 0;
        }
        /* uno-ctl 1.6: the restored guest's RTC reads the time of the RESTORE, not of the snapshot; its system
         * clock (the snapshot's, run on) is behind by about the time between the SAVE and the RESTORE, and after
         * the guest set it from the RTC it is right again */
        long long crtc = -1, csys = -1, cnow = -1;
        int cclk = checked && r5_clock(line + strlen(prefix), &crtc, &csys, &cnow);
        long long gap = (long long)(t_restore - t_saved);
        int clock_ok = cclk && crtc >= t_restore - 2 && crtc <= t_checked + 2 && crtc - csys >= gap - 2 &&
                       cnow >= crtc - 1 && cnow <= t_checked + 2;
        printf("UCTL|INFO: r5 cycle %u clock: SAVE ended at %lld s, RESTORE at %lld s (%lld s later); the restored "
               "guest's RTC %lld s (%+lld s from RESTORE), its system clock %lld s (%lld s behind the RTC), set from "
               "the RTC: %lld s; seen at %lld s: %s\n", k, (long long)t_saved, (long long)t_restore, gap, crtc,
               crtc - (long long)t_restore, csys, crtc - csys, cnow, (long long)t_checked, clock_ok ? "ok" : "FAILED");
        clocks_ok += clock_ok;
        int64_t c4 = now_ms();
        int cyc = sized && paired && pool && running && checked && !strcmp(gsha, sha) && !strcmp(gping, "PASS");
        printf("UCTL|INFO: r5 cycle %u: DESTROY %d backends gone %d pool %d; vm %llu: create %d backends %d RESTORE %d "
               "RESUME %d uno-ring-snap restore %d (code %d), running %d in %lld ms; the guest says \"%s\" after %lld ms; "
               "cycle %s, %lld ms\n", k, ds, gone, pool, (unsigned long long)dst.id, steps[0], steps[1], steps[2],
               steps[3], restored, code, running, (long long)(c3 - c2), checked ? line : "(nothing)",
               (long long)(c4 - c3), cyc ? "ok" : "FAILED", (long long)(c4 - c0));
        unlink(file);
        snap_ms += c1 - c0s;
        rest_ms += c3 - c2;
        cycle_ms += c4 - c0;
        done += cyc;
        ok = cyc;
        src = dst;
    }
    printf("UCTL|TIME r5: %u of %u cycles; per cycle %lld ms (of which ~2 s the test holds the disk's backend stopped): "
           "SNAPSHOT to the file written %lld ms from the backend going on, CREATE+RESTORE (file to window)+RESUME to "
           "running %lld ms; last file %llu bytes for %llu pages (emulator)\n", done, cycles,
           (long long)(cycle_ms / (done ? done : 1)), (long long)(snap_ms / (done ? done : 1)),
           (long long)(rest_ms / (done ? done : 1)), (unsigned long long)last_size, (unsigned long long)last_pages);
    {
        char t[10][24];
        unsigned n = woke;
        int64_t p50 = r5_pct(w_reply, n, 50), p90 = r5_pct(w_reply, n, 90), mx = n ? w_reply[n - 1] : 0;
        int64_t *step[4] = { w_create, w_back, w_rest, w_resume }, q[4][3];
        for (int i = 0; i < 4; i++) {
            q[i][0] = r5_pct(step[i], n, 50);
            q[i][1] = r5_pct(step[i], n, 90);
            q[i][2] = n ? step[i][n - 1] : 0;
        }
        printf("UCTL|TIME r5 wake: %u cycles, first reply p50/p90/max %s/%s/%s ms, create p50 %s, backends p50 %s, "
               "restore p50 %s, resume p50 %s ms; %s (emulator)\n", n, r5_ms(t[0], 24, p50), r5_ms(t[1], 24, p90),
               r5_ms(t[2], 24, mx), r5_ms(t[3], 24, q[0][0]), r5_ms(t[4], 24, q[1][0]), r5_ms(t[5], 24, q[2][0]),
               r5_ms(t[6], 24, q[3][0]), r5_lazy ? "lazy" : "eager");
        printf("UCTL|INFO: r5 wake p90/max: create %s/%s, backends %s/%s, ", r5_ms(t[0], 24, q[0][1]),
               r5_ms(t[1], 24, q[0][2]), r5_ms(t[2], 24, q[1][1]), r5_ms(t[3], 24, q[1][2]));
        printf("restore %s/%s, resume %s/%s ms; meta_bytes CREATE %llu, CREATE{SNAPSHOT} %llu\n",
               r5_ms(t[0], 24, q[2][1]), r5_ms(t[1], 24, q[2][2]), r5_ms(t[2], 24, q[3][1]), r5_ms(t[3], 24, q[3][2]),
               (unsigned long long)meta_boot, (unsigned long long)meta_snap);
        int64_t *part[4] = { p_unplug, p_rx1, p_guest, p_back };
        for (int i = 0; i < 4; i++) {
            q[i][0] = r5_pct(part[i], parts, 50);
            q[i][1] = r5_pct(part[i], parts, 90);
        }
        printf("UCTL|TIME r5 wake parts: %u cycles, p50/p90 ms: RESUME returned -> backend unplugged %s/%s, -> its "
               "first frame to the guest %s/%s, -> the guest's echo reply %s/%s, -> the reply here %s/%s\n", parts,
               r5_ms(t[0], 24, q[0][0]), r5_ms(t[1], 24, q[0][1]), r5_ms(t[2], 24, q[1][0]), r5_ms(t[3], 24, q[1][1]),
               r5_ms(t[4], 24, q[2][0]), r5_ms(t[5], 24, q[2][1]), r5_ms(t[6], 24, q[3][0]), r5_ms(t[7], 24, q[3][1]));
        printf("UCTL|TIME r5 wake restore: %u cycles, p50/p90 ms: RESUME returned -> the VMM's plug (its snapshot "
               "loaded) %s/%s, -> unplug (RUN) %s/%s\n", plugs, r5_ms(t[0], 24, r5_pct(p_plug, plugs, 50)),
               r5_ms(t[1], 24, r5_pct(p_plug, plugs, 90)), r5_ms(t[2], 24, r5_pct(p_run, plugs, 50)),
               r5_ms(t[3], 24, r5_pct(p_run, plugs, 90)));
    }
    if (pinned) {
        r5_arp_pin(0);
    }
    check("R5: SNAPSHOT of a VM with a disk and a network: the pair's file appears in the service VM with the "
          "expected size, every cycle", cycles > 0 && files_ok == cycles);
    check("R5: DESTROY after the snapshot: the backends see their windows go, the pool is back, every cycle",
          cycles > 0 && destroys_ok == cycles);
    check("R5: RESTORE from the file into a new VM: the guest reads its disk (sha256 equal) and pings the service "
          "VM, every cycle", cycles > 0 && done == cycles);
    check("R5: a SNAPSHOT under disk load waits for the requests in flight (none while the disk's backend is "
          "stopped) and is taken once they are answered, every cycle", cycles > 0 && drained_ok == cycles);
    check("R5 clock: a restored guest's RTC reads the time of the RESTORE (not the snapshot's), its stale system "
          "clock is set from it, every cycle", cycles > 0 && clocks_ok == cycles);
    check("R5 wake: a restored guest's kernel answers the service VM's ICMP echo (probed every 1 ms from the RESTORE "
          "command on), every cycle", cycles > 0 && replied == cycles);

    /* 3. damaged files: one with a flipped byte in its header (the VMM refuses it), one cut short (the snapshot
     * backend refuses it); the VM stops with RESTORE_FAILED, never runs; after DESTROY the pool is back */
    if (!ok) {
        /* a cycle failed: the VM it left goes (nothing below runs) */
        if (simple(OP_DESTROY, src.id, &c) == S_OK) {
            r5_backends_gone(&src);
        }
        unlink(src.disk);
    }
    if (ok && cycles > 0) {
        r5_lazy_settle(src.id, restored_ms, &lz); /* the last cycle's restore */
    }
    if (r5_lazy) {
        printf("UCTL|TIME r5 lazy: %u of %u lazily restored VMs reached RESTORE_COMPLETE before their SNAPSHOT; %u were "
               "still loading then (SNAPSHOT E_BUSY %u times), waited %lld ms at most (%lld ms on average); RESTORE to "
               "COMPLETE seen within %lld ms at most (emulator)\n", lz.complete, lz.restores, lz.loading, lz.busy,
               (long long)lz.wait_max_ms, (long long)(lz.loading ? lz.wait_ms / lz.loading : 0),
               (long long)lz.total_max_ms);
        check("R5 lazy: every RESTORE{lazy} from the file finished loading its RAM (RESTORE_COMPLETE) within the bound, "
              "every cycle", cycles > 0 && lz.restores == cycles && lz.complete == cycles);
        check("R5 lazy: a SNAPSHOT while the RAM was still loading was E_BUSY, and the one after RESTORE_COMPLETE was "
              "taken", lz.busy == lz.loading);
    }
    uint64_t handle = 0x55ff, pages = 0;
    snprintf(file, sizeof(file), R5_DIR "/bad.s1");
    unlink(file);
    pid_t sp = ok ? r5_snap_backend(snap, "save", src.id, handle, file) : -1;
    int ss = ok ? r5_snapshot(src.id, handle, 0, &c) : -1;
    int end = ss == S_OK ? r5_op_end(src.id, 600000, &pages) : -1;
    int scode = -1;
    int saved = end == 2 && reap(sp, 600000, &scode) && scode == 0;
    int still = saved && wait_path(src.quiesced, 1, 30000);
    char bad_disk[64];
    snprintf(bad_disk, sizeof(bad_disk), R5_DIR "/disk-bad.img");
    char *cl[] = { (char *)blk, "clone", src.disk, bad_disk, NULL };
    int paired = still && run(cl) == 0;
    int ds = ok ? simple(OP_DESTROY, src.id, &c) : -1;
    int gone = ds == S_OK && r5_backends_gone(&src);
    unlink(src.disk);
    /* the header's byte 256 (inside the hashed header, past magic and total_size): the VMM's check fails */
    int flipped = 0;
    int f = saved ? open(file, O_RDWR) : -1;
    uint8_t b;
    if (f >= 0 && pread(f, &b, 1, 256) == 1) {
        b ^= 0x40;
        flipped = pwrite(f, &b, 1, 256) == 1 && fsync(f) == 0;
    }
    if (f >= 0) {
        close(f);
    }
    char cut[64];
    snprintf(cut, sizeof(cut), R5_DIR "/cut.s1");
    snprintf(line, sizeof(line), "head -c 8192 %s > %s", file, cut);
    int cut_ok = flipped && sh(line) == 0;
    int bad_ok = saved && paired && gone && flipped && cut_ok;
    const char *bad_files[2] = { file, cut };
    for (int i = 0; i < 2; i++) {
        struct r5_vm v = { .id = vm0 + 900 + i, .blk = -1, .net = -1 };
        snprintf(v.disk, sizeof(v.disk), "%s", bad_disk);
        int code = -1, steps[4] = { -1, -1, -1, -1 }, reason = 0;
        int accepted = bad_ok && r5_restore_into(&v, dwin, nwin, blk, net, snap, "r5tap0", handle, bad_files[i],
                                                 &code, steps, NULL);
        int stopped = accepted && r5_state(v.id, 6, 300000, &reason) == 6 && reason == 6;
        uint64_t cpu = 0;
        if (simple(OP_STATS, v.id, &c) == S_OK) {
            cpu = get64(c.rsp, 96);
        }
        int dd = simple(OP_DESTROY, v.id, &c);
        int vg = dd == S_OK && r5_backends_gone(&v);
        int pool = vg && pool_back(free0, &c);
        printf("UCTL|INFO: r5: %s file: create %d backends %d RESTORE %d RESUME %d uno-ring-snap restore %d (code %d); "
               "stopped %d (reason %d, cpu %llu us); DESTROY %d backends gone %d pool %d\n",
               i ? "a cut-short" : "a damaged", steps[0], steps[1], steps[2], steps[3], accepted, code, stopped, reason,
               (unsigned long long)cpu, dd, vg, pool);
        /* the damaged one: filled (the backend's checks pass), refused by the VMM; the cut one: refused by the
         * backend (exit 3: "not ok"), the VMM never gets it */
        bad_ok = bad_ok && stopped && pool && code == (i ? 3 : 0);
    }
    printf("UCTL|INFO: r5: damaged files: SNAPSHOT %d end %d save %d (code %d), pair %d, DESTROY %d gone %d, byte 256 "
           "flipped %d, cut to 8 KiB %d\n", ss, end, saved, scode, paired, ds, gone, flipped, cut_ok);
    check("R5: a damaged snapshot file is refused (RESTORE_FAILED: by the VMM, and one cut short by the service VM's "
          "backend), the VM never runs, the pool is back", bad_ok);
    /* this VM's tmpfs: room for the next snapshot */
    unlink(file);
    unlink(cut);
    unlink(bad_disk);

    /* 4. a SNAPSHOT right after RESUME (B1_DESIGN §3.4 p.6): the cell's VMM is still starting (asking for its RAM,
     * loading Linux) when the manager writes the SAVE. It must be served once the VMM is up, not taken as seen and
     * lost (the VM stayed Snapshotting until its guest powered off). resume_after: the VM runs on, its guest boots,
     * writes its disk and pings; then DESTROY, the pool is back */
    struct r5_vm e = { .id = vm0 + 950, .blk = -1, .net = -1 };
    const unsigned eseed = seed + 1;
    const uint64_t ehandle = 0x55e0;
    snprintf(e.disk, sizeof(e.disk), R5_DIR "/early.img");
    snprintf(line, sizeof(line), "dd if=/dev/zero of=%s bs=1M count=16 2>/dev/null && echo 'uno-r5 %u' | dd of=%s "
             "conv=notrunc 2>/dev/null", e.disk, eseed, e.disk);
    snprintf(file, sizeof(file), R5_DIR "/early.s1");
    unlink(file);
    int eb = sh(line) == 0;
    int ecr = eb ? r5_create(e.id, dwin, nwin, 0, &c) : -1;
    int eup = ecr == S_OK && r5_backends(&e, dwin, nwin, blk, net, "r5tap0");
    pid_t esp = eup ? r5_snap_backend(snap, "save", e.id, ehandle, file) : -1;
    int ers = eup ? simple(OP_RESUME, e.id, &c) : -1;
    int64_t e0 = now_ms();
    int ess = ers == S_OK ? r5_snapshot(e.id, ehandle, 1, &c) : -1;
    uint64_t epages = 0, etotal = 0, elen = 0;
    int eend = ess == S_OK ? r5_op_end(e.id, 120000, &epages) : -1;
    int64_t e1 = now_ms();
    int ecode = -1;
    int esaved = eend == 2 && reap(esp, 60000, &ecode) && ecode == 0;
    if (esp > 0 && eend != 2) {
        reap(esp, 0, &ecode); /* the snapshot never came: the backend still waits for it, it goes */
    }
    int esized = esaved && r5_file_size(file, &etotal, &elen) && etotal == elen && elen >= epages * 4096 &&
                 elen - epages * 4096 <= CHUNK_BYTES;
    /* taken before the guest got far: it had not written its disk yet */
    char eline[256] = "";
    snprintf(prefix, sizeof(prefix), "uno-r5 wrote %u ", eseed);
    int before = esaved && !(r5_block(e.disk, 1, eline, sizeof(eline)) && !strncmp(eline, prefix, strlen(prefix)));
    /* ... and it runs on: the guest boots, writes its pattern and pings */
    int ewrote = esaved && r5_wait_block(e.disk, 1, prefix, eline, sizeof(eline), 900000);
    char esha[80] = "", egsha[80] = "", egping[16] = "";
    int edata = ewrote && r5_data_ok(e.disk, eseed, esha);
    if (ewrote && sscanf(eline + strlen(prefix), "%64s %15s", egsha, egping) != 2) {
        egsha[0] = 0;
    }
    int64_t e2 = now_ms();
    int eds = ecr == S_OK ? simple(OP_DESTROY, e.id, &c) : -1;
    int egone = eds == S_OK && r5_backends_gone(&e);
    int epool = egone && pool_back(free0, &c);
    unlink(e.disk);
    unlink(file);
    printf("UCTL|INFO: r5: SNAPSHOT right after RESUME: vm %llu create %d backends %d RESUME %d SNAPSHOT %d (resume "
           "after) end %d (%llu pages) in %lld ms, uno-ring-snap save %d (code %d), file %llu bytes (header says "
           "%llu); before the guest wrote its disk %d; then the guest says \"%s\" after %lld ms; DESTROY %d backends "
           "gone %d pool %d (emulator)\n", (unsigned long long)e.id, ecr, eup, ers, ess, eend,
           (unsigned long long)epages, (long long)(e1 - e0), esaved, ecode, (unsigned long long)elen,
           (unsigned long long)etotal, before, ewrote ? eline : "(nothing)", (long long)(e2 - e1), eds, egone, epool);
    check("R5: a SNAPSHOT right after RESUME (the VMM still starting) is served, not lost: the file is written, "
          "the VM runs on, its guest boots and pings, the pool is back",
          esized && before && edata && !strcmp(egsha, esha) && !strcmp(egping, "PASS") && epool);

    /* 5. uno-ctl 1.5. a) A disk that does not drain: its backend stopped past the deadline (the VMM's, 10 s:
     * CELL_SNAP_DRAIN_MS_DEFAULT, manager/sys/cell_vmm.c snap_drain_timer). The VMM gives the SAVE up (last_op 3,
     * last_op_arg 2), plugs the disk again and the VM runs on (resume_after); once the backend goes on the guest
     * answers a check, and the next SNAPSHOT is taken. b) SNAPSHOT_DROP: a snapshot no one writes to a file stays in
     * the manager's memory (the node's free memory is lower) until the drop gives it back; a second drop:
     * E_INVALID_ARG. Then DESTROY, the pool is back */
    struct r5_vm d = { .id = vm0 + 960, .blk = -1, .net = -1 };
    const unsigned dseed = seed + 2;
    const uint64_t dh_given_up = 0x55d0, dh_next = 0x55d1, dh_kept = 0x55d2;
    snprintf(d.disk, sizeof(d.disk), R5_DIR "/drain.img");
    snprintf(line, sizeof(line), "dd if=/dev/zero of=%s bs=1M count=16 2>/dev/null && echo 'uno-r5 %u' | dd of=%s "
             "conv=notrunc 2>/dev/null", d.disk, dseed, d.disk);
    snprintf(file, sizeof(file), R5_DIR "/drain.s1");
    unlink(file);
    int db = sh(line) == 0;
    int dcr = db ? r5_create(d.id, dwin, nwin, 0, &c) : -1;
    int dup = dcr == S_OK && r5_backends(&d, dwin, nwin, blk, net, "r5tap0");
    int drs = dup ? simple(OP_RESUME, d.id, &c) : -1;
    snprintf(prefix, sizeof(prefix), "uno-r5 wrote %u ", dseed);
    char dsha[80] = "";
    int dwrote = drs == S_OK && r5_wait_block(d.disk, 1, prefix, line, sizeof(line), 900000) &&
                 r5_data_ok(d.disk, dseed, dsha);
    /* a) the guest writes its disk all the time: with the backend stopped one request waits in the window */
    int dstopped = dwrote && d.blk > 0 && kill(d.blk, SIGSTOP) == 0;
    usleep(1000000);
    int64_t d0 = now_ms();
    int dss = dstopped ? r5_snapshot(d.id, dh_given_up, 1, &c) : -1;
    uint64_t darg = 0;
    int dend = dss == S_OK ? r5_op_end(d.id, 120000, &darg) : -1;
    int64_t dms = now_ms() - d0;
    int dreason = 0;
    int drun = dend == 3 && r5_state(d.id, 3, 10000, &dreason) == 3;
    if (dstopped) {
        kill(d.blk, SIGCONT);
    }
    char task[32], dline[256] = "", dgsha[80] = "", dgping[16] = "";
    int tn = snprintf(task, sizeof(task), "uno-r5 check %u\n", 1u);
    int f5 = drun ? open(d.disk, O_WRONLY) : -1;
    int asked = f5 >= 0 && pwrite(f5, task, tn, 2 * 4096) == tn && fsync(f5) == 0;
    if (f5 >= 0) {
        close(f5);
    }
    snprintf(prefix, sizeof(prefix), "uno-r5 checked %u ", 1u);
    int danswered = asked && r5_wait_block(d.disk, 3, prefix, dline, sizeof(dline), 300000);
    if (danswered && sscanf(dline + strlen(prefix), "%64s %15s", dgsha, dgping) != 2) {
        dgsha[0] = 0;
    }
    int dalive = danswered && !strcmp(dgsha, dsha) && !strcmp(dgping, "PASS");
    pid_t dsp = dalive ? r5_snap_backend(snap, "save", d.id, dh_next, file) : -1;
    int dss2 = dsp > 0 ? r5_snapshot(d.id, dh_next, 1, &c) : -1;
    uint64_t dpages = 0;
    int dend2 = dss2 == S_OK ? r5_op_end(d.id, 600000, &dpages) : -1;
    int dcode = -1;
    int dsaved = dend2 == 2 && reap(dsp, 600000, &dcode) && dcode == 0;
    if (dsp > 0 && dend2 != 2) {
        reap(dsp, 0, &dcode);
    }
    unlink(file);
    printf("UCTL|INFO: r5: a disk that does not drain: vm %llu create %d backends %d RESUME %d wrote %d; the disk's "
           "backend stopped %d, SNAPSHOT %d (resume after) end %d (last_op_arg %llu) in %lld ms, running %d; backend "
           "on: the guest says \"%s\"; the next SNAPSHOT %d end %d (%llu pages), uno-ring-snap save %d (code %d) "
           "(emulator)\n", (unsigned long long)d.id, dcr, dup, drs, dwrote, dstopped, dss, dend,
           (unsigned long long)darg, (long long)dms, drun, danswered ? dline : "(nothing)", dss2, dend2,
           (unsigned long long)dpages, dsaved, dcode);
    check("R5: a SAVE whose disk does not drain is given up after the deadline (last_op_arg 2), the VM runs on, its "
          "guest answers once the disk's backend goes on, the next SNAPSHOT is taken",
          dend == 3 && darg == 2 && dms >= 5000 && dms < 120000 && drun && dalive && dsaved);

    /* b) taken, never written: held in the manager's memory until SNAPSHOT_DROP */
    uint64_t fa = dsaved ? r5_free(0, 15000) : 0;
    int dss3 = fa ? r5_snapshot(d.id, dh_kept, 1, &c) : -1;
    uint64_t kpages = 0;
    int dend3 = dss3 == S_OK ? r5_op_end(d.id, 600000, &kpages) : -1;
    uint64_t fb = dend3 == 2 ? r5_free(0, 15000) : 0;
    int held = fb && fb < fa;
    int dr1 = held ? r5_drop(dh_kept, &c) : -1;
    uint64_t fc = dr1 == S_OK ? r5_free(fa, 15000) : 0;
    int dr2 = dr1 == S_OK ? r5_drop(dh_kept, &c) : -1;
    int dr0 = dr1 == S_OK ? r5_drop(dh_given_up, &c) : -1;
    int dds = dcr == S_OK ? simple(OP_DESTROY, d.id, &c) : -1;
    int dgone = dds == S_OK && r5_backends_gone(&d);
    int dpool = dgone && pool_back(free0, &c);
    unlink(d.disk);
    printf("UCTL|INFO: r5: SNAPSHOT_DROP: SNAPSHOT %d end %d (%llu pages), nobody writes its file: free %llu -> %llu "
           "MiB, held %d; SNAPSHOT_DROP %d, free %llu MiB; again %d, of the given-up handle %d (E_INVALID_ARG = %d); "
           "DESTROY %d backends gone %d pool %d\n", dss3, dend3, (unsigned long long)kpages,
           (unsigned long long)(fa >> 20), (unsigned long long)(fb >> 20), held, dr1, (unsigned long long)(fc >> 20),
           dr2, dr0, S_INVALID_ARG, dds, dgone, dpool);
    check("R5: SNAPSHOT_DROP gives a snapshot held in the manager's memory back (the node's free memory is back), "
          "a second drop and one of a given-up SAVE are E_INVALID_ARG, the pool is back",
          held && dr1 == S_OK && fc == fa && dr2 == S_INVALID_ARG && dr0 == S_INVALID_ARG && dpool);
    sh("rm -rf " R5_DIR);
    return failures ? 1 : 0;
}

static int64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static int wait_manager(int seconds)
{
    struct uno_ctl_info i;
    int64_t end = now_ms() + (int64_t)seconds * 1000;
    do {
        info(&i);
        if (i.status & 1) {
            return 1;
        }
        usleep(100000);
    } while (now_ms() < end);
    return 0;
}

static int events(void)
{
    struct uno_ctl_call c;
    int n = 0;
    for (int i = 0; i < 64; i++) {
        if (simple(OP_EVENT, 0, &c) != S_OK) {
            break;
        }
        n++;
        if (!(get16(c.rsp, 22) & 1)) {
            break;
        }
    }
    return n;
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static int selftest(void)
{
    struct uno_ctl_info i;
    struct uno_ctl_call c;

    info(&i);
    printf("UCTL|INFO: device 0x%x v%u, channel %u, window at 0x%llx, manager %s, %u signals, %u rings, next seq %u\n",
           i.dev_id, i.dev_version, i.channel, (unsigned long long)i.window_phys,
           i.status & 1 ? "has signalled" : "silent", i.signals, i.rings, i.last_seq + 1);
    check("the uno-ctl device is found and /dev/uno-ctl opens", i.dev_id == 0x44544355 && i.dev_version == 1);
    if (!wait_manager(3600)) {
        printf("UCTL|FAIL: the manager never signalled the channel\n");
        return 1;
    }

    /* HELLO */
    int st = simple(OP_HELLO, 0, &c);
    print_hello(&c);
    check("HELLO through /dev/uno-ctl", st == S_OK && get16(c.rsp, 4) == 1 && get16(c.rsp, 32) == 256 &&
          get16(c.rsp, 34) == 256 && get32(c.rsp, 40) == 256 && get64(c.rsp, 48) == CHUNK_BYTES);

    /* round trips (emulator): 20 HELLOs */
    uint32_t us[20];
    unsigned rings = 0;
    int ok = 1;
    for (int k = 0; k < 20; k++) {
        ok &= simple(OP_HELLO, 0, &c) == S_OK;
        us[k] = c.wait_us;
        rings += c.rings;
    }
    qsort(us, 20, sizeof(us[0]), cmp_u32);
    printf("UCTL|INFO: 20 HELLO round trips: min %u us, median %u us, max %u us, %u rings (emulator)\n", us[0],
           us[10], us[19], rings);

    /* STATS of the node */
    st = simple(OP_STATS, 0, &c);
    print_node(&c);
    uint64_t free0 = get64(c.rsp, 64);
    check("STATS of the node through /dev/uno-ctl", ok && st == S_OK && get32(c.rsp, 32) == 2 &&
          get32(c.rsp, 36) == 256 && get64(c.rsp, 56) > 0 && free0 > 0);

    /* lifecycle of a test cell */
    const uint64_t vm = 77;
    int cr = create(vm, &c);
    uint64_t inc = get64(c.rsp, 24);
    printf("UCTL|INFO: CREATE vm %llu: status %d, incarnation %llu, meta %llu bytes\n", (unsigned long long)vm, cr,
           (unsigned long long)inc, (unsigned long long)get64(c.rsp, 32));
    int st0 = simple(OP_STATS, vm, &c);
    int created_state = c.rsp[36];
    int rs = simple(OP_RESUME, vm, &c);
    usleep(500000);
    int st1 = simple(OP_STATS, vm, &c);
    print_vm(vm, &c);
    int running = c.rsp[36];
    uint64_t cpu = get64(c.rsp, 96);
    int ds = simple(OP_DESTROY, vm, &c);
    int gone = simple(OP_STATS, vm, &c);
    int settled = 0;
    for (int k = 0; k < 100 && !settled; k++) {
        if (simple(OP_STATS, 0, &c) == S_OK && get32(c.rsp, 40) == 0 && get32(c.rsp, 44) == 0 &&
            get64(c.rsp, 64) == free0) {
            settled = 1;
        } else {
            usleep(50000);
        }
    }
    print_node(&c);
    printf("UCTL|INFO: lifecycle: CREATE %d, STATS %d (state %d), RESUME %d, STATS %d (state %d, cpu %llu us), "
           "DESTROY %d, STATS after %d, pool back %d\n", cr, st0, created_state, rs, st1, running,
           (unsigned long long)cpu, ds, gone, settled);
    check("CREATE, RESUME, STATS, DESTROY of a test cell through /dev/uno-ctl",
          cr == S_OK && inc != 0 && st0 == S_OK && created_state == 1 && rs == S_OK && st1 == S_OK && running == 3 &&
          cpu > 0 && ds == S_OK && gone == S_NO_SUCH_VM && settled);
    printf("UCTL|INFO: %d EVENT response(s) drained after the lifecycle\n", events());

    /* the manager refuses garbage and goes on */
    request(&c, OP_HELLO, 0);
    put32(c.req, 0, 0x58585858);
    int bad = call(&c);
    int after = simple(OP_HELLO, 0, &c);
    check("a request with a bad magic is refused, the next one is served", bad == S_BAD_MAGIC && after == S_OK);

    /* the driver's side of the window rules */
    void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4096);
    int rw_errno = rw == MAP_FAILED ? errno : 0;
    void *ro = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 4096);
    void *rq = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    uint32_t seq_seen = ro != MAP_FAILED ? *(volatile uint32_t *)((char *)ro + 8) : 0;
    info(&i);
    int mp = ro != MAP_FAILED && mprotect(ro, 4096, PROT_READ | PROT_WRITE) != 0;
    check("the response page maps read-only (a writable mapping is refused), the request page read-write",
          rw == MAP_FAILED && rw_errno == EPERM && ro != MAP_FAILED && rq != MAP_FAILED && seq_seen == i.last_seq && mp);
    printf("UCTL|INFO: driver: %u interrupts, VMM: %u signals, %u rings; last seq %u\n", i.irqs, i.signals, i.rings,
           i.last_seq);
    return failures ? 1 : 0;
}

/* CELLALL: the stand of the one VMM with everything (docs/CELL_VMM_ALL.md), in a file of its own */
#include "unoctl_all.c"

/* gap 5.1 step 5: FORK of a VM with a disk and a network under load, the child on a MAC of its own (unoctl_fork.c) */
#include "unoctl_fork.c"

/* the per-client bench's "our VM" row (docs/BENCH_PER_CLIENT.md; svm_init: /root/bench), in a file of its own */
#include "unoctl_bench.c"

int main(int argc, char **argv)
{
    struct uno_ctl_call c;
    struct uno_ctl_info i;
    const char *cmd = argc > 1 ? argv[1] : "info";
    uint64_t vm = argc > 2 ? strtoull(argv[2], NULL, 0) : 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(cmd, "selftest")) {
        return selftest();
    } else if (!strcmp(cmd, "info") || !strcmp(cmd, "seq")) {
        info(&i);
        if (!strcmp(cmd, "seq")) {
            printf("%u\n", i.last_seq);
        } else {
            printf("device 0x%x v%u channel %u status 0x%x signals %u rings %u last_seq %u irqs %u window 0x%llx\n",
                   i.dev_id, i.dev_version, i.channel, i.status, i.signals, i.rings, i.last_seq, i.irqs,
                   (unsigned long long)i.window_phys);
        }
        return 0;
    } else if (!strcmp(cmd, "wait")) {
        return wait_manager(vm ? (int)vm : 60) ? 0 : 1;
    } else if (!strcmp(cmd, "hello")) {
        int st = simple(OP_HELLO, 0, &c);
        print_hello(&c);
        return st != S_OK;
    } else if (!strcmp(cmd, "stats")) {
        int st = simple(OP_STATS, vm, &c);
        vm ? print_vm(vm, &c) : print_node(&c);
        return st != S_OK;
    } else if (!strcmp(cmd, "create") || !strcmp(cmd, "resume") || !strcmp(cmd, "destroy")) {
        int st = cmd[0] == 'c' ? create(vm, &c) : simple(cmd[0] == 'r' ? OP_RESUME : OP_DESTROY, vm, &c);
        printf("%s vm %llu: status %d detail %u incarnation %llu\n", cmd, (unsigned long long)vm, st,
               get32(c.rsp, 16), (unsigned long long)get64(c.rsp, 24));
        return st != S_OK;
    } else if (!strcmp(cmd, "disk") && argc == 6) {
        load_features();
        return disk_test(vm, (uint32_t)strtoul(argv[3], NULL, 0), argv[4], argv[5]);
    } else if (!strcmp(cmd, "net") && argc == 6) {
        load_features();
        return net_test(vm, (uint32_t)strtoul(argv[3], NULL, 0), argv[4], argv[5]);
    } else if (!strcmp(cmd, "r5") && (argc == 9 || argc == 10)) {
        load_features();
        r5_lazy = argc == 10 && atoi(argv[9]) == 1;
        FILE *q = fopen("/root/r5-quiet", "r");
        if (q) {
            r5_quiet = fgetc(q) == '1';
            fclose(q);
        }
        return r5_test(vm, (uint32_t)strtoul(argv[3], NULL, 0), (uint32_t)strtoul(argv[4], NULL, 0), argv[5], argv[6],
                       argv[7], (unsigned)strtoul(argv[8], NULL, 0));
    } else if (!strcmp(cmd, "all") && argc == 8) {
        return all_test(vm, (uint32_t)strtoul(argv[3], NULL, 0), (uint32_t)strtoul(argv[4], NULL, 0), argv[5], argv[6],
                        argv[7]);
    } else if (!strcmp(cmd, "fork") && argc == 10) {
        return fork_test(vm, (uint32_t)strtoul(argv[3], NULL, 0), (uint32_t)strtoul(argv[4], NULL, 0),
                         (uint32_t)strtoul(argv[5], NULL, 0), (uint32_t)strtoul(argv[6], NULL, 0), argv[7], argv[8],
                         argv[9]);
    } else if (!strcmp(cmd, "bench") && argc == 12) {
        load_features();
        return bench_test((unsigned)vm, (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]), (unsigned)atoi(argv[5]),
                          (unsigned)atoi(argv[6]), (unsigned)atoi(argv[7]), (unsigned)atoi(argv[8]), argv[9], argv[10],
                          argv[11]);
    } else if (!strcmp(cmd, "r3") && argc == 7) {
        load_features();
        return r3_test(vm, (uint32_t)strtoul(argv[3], NULL, 0), argv[4], argv[5], (unsigned)strtoul(argv[6], NULL, 0));
    } else if (!strcmp(cmd, "events")) {
        printf("%d EVENT responses\n", events());
        return 0;
    } else if (!strcmp(cmd, "reload-check")) {
        /* the driver was unloaded and loaded again: it must continue after the response slot's seq (§2, §11 p. 5) */
        info(&i);
        uint32_t before = (uint32_t)vm;
        int st = simple(OP_HELLO, 0, &c);
        check("after a reload the driver continues the seq from the response slot and is served",
              i.last_seq == before && before != 0 && st == S_OK && c.seq == before + 1);
        printf("UCTL|INFO: seq before the reload %u, driver resumed at %u, HELLO went with %u\n", before, i.last_seq,
               c.seq);
        return failures ? 1 : 0;
    }
    fprintf(stderr, "usage: unoctl info|seq|wait S|hello|stats [VM]|create VM|resume VM|destroy VM|events|selftest|"
            "reload-check SEQ|disk VM WINDOW BACKEND FILE|r3 VM WINDOW BACKEND BASE CYCLES|net VM WINDOW BACKEND|"
            "r5 VM DISK_WINDOW NET_WINDOW BLK NET SNAP CYCLES|all VM DISK_WINDOW NET_WINDOW BLK NET SNAP|"
            "fork VM DISK_WINDOW NET_WINDOW CHILD_DISK_WINDOW CHILD_NET_WINDOW BLK NET BACKEND|"
            "bench N CONC HOT SECS SETTLE QUIET SPIN_MS SQSH BLK NET\n");
    return 2;
}
