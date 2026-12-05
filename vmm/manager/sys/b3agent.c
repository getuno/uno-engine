/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm B3: what the guest of a VM whose RAM the manager resizes (uno-ctl SET_MEM_MAX, virtio-mem)
 * sees and does. Runs inside the Linux guest (static binary in the initrd); its mode comes from the
 * kernel command line (uno_b3=N, set by the VMM from the VM's boot_arg):
 *   0 load      a writer that fills 64 MiB with a pattern and checks it, over and over (memory and
 *               CPU load while the RAM changes; its pages move when the guest unplugs memory), and
 *               every time the guest has more plugged memory than ever before, a check that the new
 *               memory is usable: up to 256 MiB taken, written, read back, given back, and how much
 *               of it came from the plugged memory (the Movable zone, where Linux puts it online);
 *   1 stubborn  once the guest has 128 MiB plugged, it takes up to 640 MiB (all but 64 MiB of what is
 *               available) and keeps it: the guest cannot give that memory back;
 *   2 no driver the VMM boots the guest without the virtio-mem driver; the agent only reports;
 *   3 quiet     only reports (timings).
 * In every mode it reports MemTotal whenever it changes. Everything goes to /dev/kmsg (the guest's
 * printk reaches the VMM through the early serial console); lines start with "B3G[mN]".
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <dirent.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PORT_STATUS 0x5e0
#define MODE_LOAD 0
#define MODE_STUBBORN 1
#define MODE_NODRIVER 2
#define MODE_QUIET 3
#define MIB (1024L * 1024)
#define LOAD_BYTES (64 * MIB)
/* what the stubborn guest takes and leaves available, and the use test */
#define HOLD_MAX_MIB 640
#define LEAVE_MIB 64
#define USE_MAX_MIB 256
#define USE_LEAVE_MIB 160
/* memory is taken in steps; a shrink seen between two steps stops the taking (no OOM) */
#define STEP_MIB 16

static int kmsg_fd = -1, mode = MODE_QUIET;

static void say(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(line, sizeof(line), "<2>B3G[m%d] ", mode);
    if (n > 0 && n < (int)sizeof(line)) {
        vsnprintf(line + n, sizeof(line) - n, fmt, ap);
    }
    va_end(ap);
    size_t len = strnlen(line, sizeof(line));
    if (kmsg_fd >= 0 && write(kmsg_fd, line, len) < 0) {
        /* nothing else to tell it to */
    }
    /* Stay busy for 30 ms: the guest kernel prints a /dev/kmsg record on the console later (irq_work);
     * an idle guest (no tick) may not get to it for a long time under this VMM. */
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    do {
        clock_gettime(CLOCK_MONOTONIC, &b);
    } while ((b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec) < 30000000L);
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* A field of /proc/meminfo, MiB (-1: not there). */
static long meminfo_mib(const char *key)
{
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) {
        return -1;
    }
    char line[256];
    long v = -1;
    size_t kl = strlen(key);
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, kl) == 0 && line[kl] == ':') {
            v = strtol(line + kl + 1, NULL, 10) / 1024;
            break;
        }
    }
    fclose(f);
    return v;
}

/* A zone of /proc/zoneinfo: free and managed MiB, 0 if none. */
static void zone_mib(const char *zone, long *free_mib, long *managed_mib)
{
    *free_mib = *managed_mib = 0;
    FILE *f = fopen("/proc/zoneinfo", "r");
    if (!f) {
        return;
    }
    char line[256];
    int in = 0;
    while (fgets(line, sizeof(line), f)) {
        long v;
        if (strncmp(line, "Node ", 5) == 0) {
            const char *z = strstr(line, "zone");
            if (z) {
                z += 4;
                while (*z == ' ') {
                    z++;
                }
            }
            in = z && strncmp(z, zone, strlen(zone)) == 0 && (z[strlen(zone)] == '\n' || z[strlen(zone)] == ' ');
        } else if (in && sscanf(line, " pages free %ld", &v) == 1) {
            *free_mib += v * 4096 / MIB;
        } else if (in && sscanf(line, " managed %ld", &v) == 1) {
            *managed_mib += v * 4096 / MIB;
        }
    }
    fclose(f);
}

/* The Movable zone (hot-plugged memory goes online there): free and managed MiB, 0 if none. */
static void movable_mib(long *free_mib, long *managed_mib)
{
    zone_mib("Movable", free_mib, managed_mib);
}

static int cmdline_mode(void)
{
    char buf[1024] = { 0 };
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0) {
        return MODE_QUIET;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return MODE_QUIET;
    }
    char *p = strstr(buf, "uno_b3=");
    return p && p[7] >= '0' && p[7] <= '9' ? p[7] - '0' : MODE_QUIET;
}

/* is `word` on the kernel command line? */
static int cmdline_has(const char *word)
{
    char buf[1024] = { 0 };
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n > 0 && strstr(buf, word) != NULL;
}

/* uno_ram_mib=N of the kernel command line (the boot RAM the manager gave; the VMM puts it there), 0 if none */
static long cmdline_ram_mib(void)
{
    char buf[1024] = { 0 };
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    char *p = n > 0 ? strstr(buf, "uno_ram_mib=") : NULL;
    return p ? strtol(p + 12, NULL, 10) : 0;
}

static uint64_t pattern(uint64_t seed, size_t i)
{
    return (seed * 0x9e3779b97f4a7c15ull) ^ (i * 0xff51afd7ed558ccdull) ^ i;
}

/* Write `bytes` at `p` with a pattern and read it back; the index of the first bad word, or -1. */
static long fill_check(uint64_t *p, size_t bytes, uint64_t seed)
{
    size_t n = bytes / sizeof(uint64_t);
    for (size_t i = 0; i < n; i++) {
        p[i] = pattern(seed, i);
    }
    for (size_t i = 0; i < n; i++) {
        if (p[i] != pattern(seed, i)) {
            return (long)i;
        }
    }
    return -1;
}

/* Mode 0: the load (a child process, for ever). */
static void load(void)
{
    uint64_t *buf = malloc(LOAD_BYTES);
    if (!buf) {
        say("LOAD FAIL: no memory for %ld MiB", LOAD_BYTES / MIB);
        exit(1);
    }
    uint64_t t0 = now_ms();
    for (uint64_t pass = 1;; pass++) {
        long bad = fill_check(buf, LOAD_BYTES, pass);
        if (bad >= 0) {
            say("LOAD FAIL: pass %llu, word %ld of %ld MiB is wrong", (unsigned long long)pass, bad, LOAD_BYTES / MIB);
            exit(1);
        }
        if (pass % 20 == 0) {
            say("LOAD ok passes=%llu (%ld MiB written and checked each) in %llu s", (unsigned long long)pass,
                LOAD_BYTES / MIB, (unsigned long long)(now_ms() - t0) / 1000);
        }
    }
}

/* Linux memory blocks: present (added) and online; how the guest's own bookkeeping follows the cycles */
static void memory_blocks(int *present, int *online)
{
    *present = *online = 0;
    DIR *d = opendir("/sys/devices/system/memory");
    if (!d) {
        return;
    }
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "memory", 6) != 0 || e->d_name[6] < '0' || e->d_name[6] > '9') {
            continue;
        }
        (*present)++;
        char path[300], state[32] = { 0 };
        snprintf(path, sizeof(path), "/sys/devices/system/memory/%s/state", e->d_name);
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            if (read(fd, state, sizeof(state) - 1) > 0 && strncmp(state, "online", 6) == 0) {
                (*online)++;
            }
            close(fd);
        }
    }
    closedir(d);
}

/* The MemTotal last reported; a new value is reported once (also from inside a long take()). `away`: a
 * sample differed from it since — the next report at the same value is a return and is printed again. */
static long shown_total;
static int away;

/* Where the guest's own memory goes over many resize cycles: /proc/meminfo (kB) and /proc/vmstat (4 KiB
 * pages) the first time MemTotal is at its lowest (the boot RAM), and every later time at that level, the
 * fields that moved by 1 MiB+ (MEMDRIFT, VMDRIFT). vmstat's nr_memmap_pages is the memmap (struct page)
 * the kernel counts as allocated: back to its level while nr_free_pages is not = memmap counted as freed
 * but not given back. */
#define KV_MAX 256
struct kv {
    const char *path;
    long unit_kb;       /* of one value */
    const char *prefix; /* only these fields (vmstat: nr_* are amounts, the rest are event counts) */
    char name[KV_MAX][40];
    long base[KV_MAX];
    int n;
};
static struct kv mi = {.path = "/proc/meminfo", .unit_kb = 1, .prefix = ""},
                 vs = {.path = "/proc/vmstat", .unit_kb = 4, .prefix = "nr_"};
static long mi_low = -1;

static int kv_read(const char *path, char names[][40], long *val)
{
    FILE *f = fopen(path, "r");
    int n = 0;
    if (!f) {
        return 0;
    }
    char line[256];
    while (n < KV_MAX && fgets(line, sizeof(line), f)) {
        size_t k = strcspn(line, ": ");
        if (k == 0 || k >= 40 || !line[k]) {
            continue;
        }
        memcpy(names[n], line, k);
        names[n][k] = 0;
        val[n] = strtol(line + k + 1, NULL, 10);
        n++;
    }
    fclose(f);
    return n;
}

static void kv_drift(struct kv *s, const char *tag, long total)
{
    static char names[KV_MAX][40];
    static long val[KV_MAX];
    int n = kv_read(s->path, names, val);
    char out[400] = "";
    size_t used = 0;
    for (int i = 0; i < n && i < s->n; i++) {
        long d = (val[i] - s->base[i]) * s->unit_kb;
        /* (thresholds and nr_free_pages_blocks follow nr_free_pages; the VMM cuts console lines at ~190) */
        if (strcmp(names[i], s->name[i]) == 0 && strncmp(names[i], s->prefix, strlen(s->prefix)) == 0 &&
            !strstr(names[i], "threshold") && !strstr(names[i], "_blocks") && (d >= 1024 || d <= -1024) && used < sizeof(out) - 56) {
            used += (size_t)snprintf(out + used, sizeof(out) - used, " %s %+ld", names[i], d / 1024);
        }
    }
    say("%s at MemTotal %ld MiB, MiB since first at this level:%s", tag, total, used ? out : " none");
}

static void meminfo_drift(long total)
{
    if (mi_low >= 0 && total > mi_low) {
        return;
    }
    if (mi_low < 0 || total < mi_low) {
        mi_low = total;
        mi.n = kv_read(mi.path, mi.name, mi.base);
        vs.n = kv_read(vs.path, vs.name, vs.base);
        return;
    }
    kv_drift(&mi, "MEMDRIFT", total);
    kv_drift(&vs, "VMDRIFT", total);
}

static void note_total(long total, uint64_t since_ms)
{
    if (total == shown_total && !away) {
        return;
    }
    away = 0;
    int present, online;
    memory_blocks(&present, &online);
    /* (MemFree, Slab, Committed_AS, memory blocks: where the guest's own memory goes over many cycles) */
    say("MEMTOTAL %ld MiB (was %ld), MemAvailable %ld MiB, %llu ms after the first change was seen; MemFree %ld, "
        "Slab %ld, Committed_AS %ld MiB, memory blocks %d present / %d online",
        total, shown_total, meminfo_mib("MemAvailable"), (unsigned long long)(now_ms() - since_ms),
        meminfo_mib("MemFree"), meminfo_mib("Slab"), meminfo_mib("Committed_AS"), present, online);
    shown_total = total;
    meminfo_drift(total);
}

struct taken {
    long mib;      /* taken and written (less than asked if a shrink stopped it) */
    long movable;  /* of it from the Movable zone (the plugged memory), MiB */
    long bad;      /* index of the first wrong word, -1 none, -2 no memory */
    uint64_t ms;
    int stopped;   /* a shrink was seen: stopped early */
};

/* Take up to `mib` MiB in steps, write them, read them back; keep them mapped if `keep`. Stops early
 * when MemTotal drops below `total` (the guest is giving memory back). */
static struct taken take(long mib, long total, int keep)
{
    struct taken t = { 0, 0, -1, 0, 0 };
    uint64_t t0 = now_ms();
    size_t bytes = (size_t)mib * MIB;
    uint64_t *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        t.bad = -2;
        return t;
    }
    size_t step = (size_t)STEP_MIB * MIB / sizeof(uint64_t);
    while (t.mib < mib) {
        long now_total = meminfo_mib("MemTotal");
        note_total(now_total, now_ms());
        if (now_total < total) {
            t.stopped = 1;
            break;
        }
        /* what this step took from the Movable zone; a step during which the zone changed size
         * (the guest plugs or unplugs) is not counted */
        long free0, free1, managed0, managed1;
        movable_mib(&free0, &managed0);
        uint64_t *q = p + (size_t)t.mib / STEP_MIB * step;
        for (size_t i = 0; i < step; i++) {
            q[i] = pattern((uint64_t)mib, (size_t)(q - p) + i);
        }
        movable_mib(&free1, &managed1);
        if (managed0 == managed1 && free0 > free1) {
            t.movable += free0 - free1;
        }
        t.mib += STEP_MIB;
    }
    for (size_t i = 0, n = (size_t)t.mib / STEP_MIB * step; i < n; i++) {
        if (p[i] != pattern((uint64_t)mib, i)) {
            t.bad = (long)i;
            break;
        }
    }
    t.ms = now_ms() - t0;
    if (!keep) {
        munmap(p, bytes);
    }
    return t;
}

/* Gap 4.3: the boot RAM as the guest sees it — "System RAM" of /proc/iomem (all of it, and from 4 GiB: the
 * VMM puts what is above 3 GiB there) and MemTotal against uno_ram_mib; in mode 0, when there is RAM from
 * 4 GiB, it is written and read back (the Normal zone is that RAM; Movable, the plugged memory, goes first). */
#define GIB4 (4ull << 30)
#define LOW_MAX_MIB 3072
static void boot_ram_check(void)
{
    long want = cmdline_ram_mib();
    FILE *f = fopen("/proc/iomem", "r");
    if (want <= 0 || !f) {
        say("BOOTRAM not checked (uno_ram_mib %ld, /proc/iomem %s)", want, f ? "ok" : strerror(errno));
        if (f) {
            fclose(f);
        }
        return;
    }
    unsigned long long all = 0, high = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        int at = 0;
        /* top-level ranges only (nested ones start with spaces) */
        if (line[0] != ' ' && sscanf(line, "%llx-%llx : %n", &a, &b, &at) == 2 && at > 0
            && strncmp(line + at, "System RAM", 10) == 0 && b >= a) {
            all += b - a + 1;
            if (b >= GIB4) {
                high += b + 1 - (a > GIB4 ? a : GIB4);
            }
        }
    }
    fclose(f);
    long all_mib = (long)(all >> 20), high_mib = (long)(high >> 20), total = meminfo_mib("MemTotal");
    long want_high = want > LOW_MAX_MIB ? want - LOW_MAX_MIB : 0;
    /* below 1 MiB Linux keeps the first page and 640 KiB..1 MiB for itself, the ACPI tables are a page or two (and the
     * VM generation ID's page, CELLALL); MemTotal at least 7/8 less 64 MiB, as guest_init's UNO_GUEST RAM: the product
     * kernel keeps ~45 MiB of a small VM (211 of 256 MiB, 147 of 192) */
    int ok = all_mib >= want - 2 && all_mib <= want && high_mib == want_high && total >= want / 8 * 7 - 64;
    say("BOOTRAM System RAM %ld MiB (%ld MiB from 4 GiB) of %ld MiB the VM booted with (%ld MiB from 4 GiB "
        "expected), MemTotal %ld MiB: %s",
        all_mib, high_mib, want, want_high, total, ok ? "ok" : "FAIL");
    if (mode != MODE_LOAD || high_mib == 0) {
        return;
    }
    /* Linux gives user pages from the Movable zone (plugged memory, if the manager grew the guest already)
     * first, then from Normal: take what Movable has free and the RAM from 4 GiB, at most all but 256 MiB */
    long mfree0, mmanaged, nfree0, nfree1, nmanaged;
    movable_mib(&mfree0, &mmanaged);
    zone_mib("Normal", &nfree0, &nmanaged);
    long mib = meminfo_mib("MemAvailable") - 256;
    mib = mib > mfree0 + high_mib ? mfree0 + high_mib : mib;
    mib = mib / STEP_MIB * STEP_MIB;
    if (mib <= 0) {
        return;
    }
    size_t bytes = (size_t)mib * MIB;
    uint64_t *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        say("BOOTRAM FAIL: no %ld MiB to write", mib);
        return;
    }
    uint64_t t0 = now_ms();
    long bad = fill_check(p, bytes, 0x4e3);
    zone_mib("Normal", &nfree1, &nmanaged);
    munmap(p, bytes);
    long from_normal = nfree0 > nfree1 ? nfree0 - nfree1 : 0;
    /* at least half of what Normal had free must have been used (the rest: its watermarks, other zones) */
    int used_ok = from_normal * 2 >= nfree0 || mib < mfree0 + nfree0;
    say("BOOTRAM %ld MiB written and read back, %ld MiB of it from the Normal zone (the RAM from 4 GiB: %ld MiB "
        "managed, %ld free before; the Movable zone had %ld free): %s in %llu ms",
        mib, from_normal, nmanaged, nfree0, mfree0, bad < 0 && used_ok ? "ok" : "FAIL", (unsigned long long)(now_ms() - t0));
}

int main(void)
{
    kmsg_fd = open("/dev/kmsg", O_WRONLY);
    mode = cmdline_mode();
    struct stat st;
    int driver = stat("/sys/bus/virtio/drivers/virtio_mem", &st) == 0;
    long total0 = meminfo_mib("MemTotal");
    say("agent up: MemTotal %ld MiB, MemAvailable %ld MiB, virtio-mem driver %s", total0, meminfo_mib("MemAvailable"),
        driver ? "yes" : "no");
    /* CELLALL (uno_all=1): guest_init tells the VMM "ready" itself, a second 'R' would read as a restarted
     * userland to a VMM that took a snapshot meanwhile (cell_vmm.c snap_guest_ready) */
    int port_fd = cmdline_has("uno_all=1") ? -1 : open("/dev/port", O_RDWR);
    if (port_fd >= 0) {
        uint8_t r = 'R';
        if (pwrite(port_fd, &r, 1, PORT_STATUS) != 1) {
            say("status port: %s", strerror(errno));
        }
    }
    boot_ram_check();
    if (mode == MODE_LOAD) {
        pid_t pid = fork();
        if (pid == 0) {
            load();
        }
    }
    long last = total0, used_max = 0, low = total0, high = total0;
    shown_total = total0;
    uint64_t changed_at = now_ms();
    int held = 0;
    for (;;) {
        usleep(50 * 1000);
        long total = meminfo_mib("MemTotal");
        if (total != shown_total) {
            away = 1;
        }
        if (total != last) {
            last = total;
            changed_at = now_ms();
            low = total < low ? total : low;
            high = total > high ? total : high;
            /* The extremes — the lowest (the boot RAM the manager shrinks back to: the drift check) and the
             * highest — are reported the moment they are sampled; any other value once it has stayed for one more
             * poll. Under the test's cycles the guest never pauses between memory blocks, so a value that had to
             * hold for two polls was never seen at all on a fast host (22.10: no MEMDRIFT line on the Intel). */
            if (total != low && total != high) {
                continue;
            }
        }
        note_total(total, changed_at);
        long mfree, managed;
        movable_mib(&mfree, &managed);
        if (mode == MODE_LOAD && managed > used_max + 64) {
            /* more plugged memory than ever before: is it usable? */
            long mib = meminfo_mib("MemAvailable") - USE_LEAVE_MIB;
            mib = mib > managed ? managed : mib;
            mib = (mib > USE_MAX_MIB ? USE_MAX_MIB : mib) / STEP_MIB * STEP_MIB;
            used_max = managed;
            if (mib > 0) {
                struct taken t = take(mib, total, 0);
                say("USE %ld MiB (MemTotal %ld MiB, %ld MiB plugged) written and read back, %ld MiB of it from the "
                    "plugged memory%s: %s in %llu ms",
                    t.mib, total, managed, t.movable, t.stopped ? " (stopped early: the guest shrinks)" : "",
                    t.bad == -1 ? "ok" : "FAIL", (unsigned long long)t.ms);
            }
        }
        if (mode == MODE_STUBBORN && !held && managed >= 128) {
            long mib = meminfo_mib("MemAvailable") - LEAVE_MIB;
            mib = (mib > HOLD_MAX_MIB ? HOLD_MAX_MIB : mib) / STEP_MIB * STEP_MIB;
            if (mib > 0) {
                struct taken t = take(mib, total, 1);
                held = 1;
                say("HOLD %ld MiB of MemTotal %ld MiB kept for good, %ld MiB of it from the plugged memory (%s, %llu ms)%s; "
                    "MemAvailable now %ld MiB",
                    t.mib, total, t.movable, t.bad == -1 ? "written ok" : "FAIL", (unsigned long long)t.ms,
                    t.stopped ? " (stopped early: the guest shrinks)" : "", meminfo_mib("MemAvailable"));
            }
        }
    }
}
