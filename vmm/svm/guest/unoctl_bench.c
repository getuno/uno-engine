/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: MIT
 *
 * The "our VM" row of the per-client bench (docs/BENCH_PER_CLIENT.md §1, §2), on the service VM's stand: N clients, each
 * a VM of the plain cell VMM built with CELL_BENCH (manager/sys/cell_vmm.c: the product guest kernel, no initrd, the
 * root the shared read-only squashfs SQSH served by BLK --ro on the VM's disk window, /agent as PID 1 answering on TCP
 * port 5000 - scripts/bench/agent), its network by NET on a tap in bridge unob0. #included by unoctl.c (its helpers).
 *
 *   unoctl bench N CONC HOT SECS SETTLE QUIET SPIN_MS SQSH BLK NET
 *
 * Phases as scripts/bench/agent/src/bin/host.rs `run` (the FC/QEMU rows): boot (one VM at a time - the stand has one
 * core: CREATE, backends, RESUME, until the agent answers a ping), quiet, idle (settle), calls (CONC callers round the
 * first HOT clients, a connection each, "ping"), CONC simultaneous "spin SPIN_MS"; then DESTROY of all and the pool back.
 * What is counted and where (all of it inside the stand: a nested-KVM figure, or the hardware's with the HW image):
 *   memory: the manager's pool (free before - free with all up: guest RAM, taken whole at CREATE, + the VM's meta), and
 *           in this VM the backends' Pss (/proc/PID/smaps_rollup) and MemAvailable;
 *   CPU:    each VM's cpu_consumed_us (STATS: its VMM thread, guest + VMM), the backends' utime+stime, this VM's busy
 *           time (/proc/stat); not counted: the manager's and the timer driver's time for the VMs (no counter).
 * Output: "UCTL|BENCH key=value ..." lines (each well under the kernel log's line limit), "UCTL|RESULT bench: PASS|FAIL".
 */
#include <netinet/tcp.h>

#define BENCH_DIR "/tmp/bench"
#define BENCH_RAM (128ull << 20)
#define BENCH_VM0 2000
#define BENCH_WIN0 32 /* windows 32.. (the other stand tests use 7..20); disk 32 + 2i, network 33 + 2i */
#define BENCH_PORT 5000
#define BENCH_MAX 256
#define BENCH_PER_NET 200 /* guests per /24: 10.77.(100 + i / 200).(2 + i % 200), the service VM .1 */

struct bench_vm {
    uint64_t id;
    pid_t blk, net;
    char ip[20], mac[20];
    int64_t create_us, resume_us, up_us; /* when CREATE was sent, RESUME answered, the first pong came */
    uint64_t cpu0, cpu1;                 /* cpu_consumed_us at the idle window's ends */
};

static struct bench_vm bv[BENCH_MAX];

static void bench_addr(unsigned i, char ip[20], char mac[20], uint8_t ipb[4], uint8_t macb[6])
{
    ipb[0] = 10, ipb[1] = 77, ipb[2] = 100 + i / BENCH_PER_NET, ipb[3] = 2 + i % BENCH_PER_NET;
    macb[0] = 2, macb[1] = 0, macb[2] = 0, macb[3] = 0xbb, macb[4] = i >> 8, macb[5] = i & 0xff;
    snprintf(ip, 20, "%u.%u.%u.%u", ipb[0], ipb[1], ipb[2], ipb[3]);
    snprintf(mac, 20, "%02x:%02x:%02x:%02x:%02x:%02x", macb[0], macb[1], macb[2], macb[3], macb[4], macb[5]);
}

static int bench_create(unsigned i, struct uno_ctl_call *c)
{
    uint8_t ipb[4], macb[6];
    bench_addr(i, bv[i].ip, bv[i].mac, ipb, macb);
    request(c, OP_CREATE, bv[i].id);
    uint8_t *b = c->req;
    put64(b, 32, 1);
    put64(b, 40, BENCH_RAM);
    put64(b, 48, BENCH_RAM);
    put32(b, 56, 10000);
    put32(b, 60, 10000);
    put16(b, 64, 1);
    put16(b, 66, 1);
    b[68] = 1; /* BOOT */
    put32(b, 72, BENCH_WIN0 + 2 * i);
    put32(b, 76, BENCH_WIN0 + 2 * i + 1);
    put32(b, 80, 0xFFFFFFFF);
    put64(b, 88, IMAGE_VMM);
    memcpy(b + 96, macb, 6);
    memcpy(b + 104, ipb, 4);
    if (mgr_features & FEATURE_WALL_CLOCK) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        put64(b, 120, (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec);
    }
    return call(c);
}

static int bench_backends(unsigned i, const char *sqsh, const char *blk, const char *net)
{
    char ddev[32], dw[16], ndev[32], nw[16], rd[64], rn[64], tap[16];
    unsigned d = BENCH_WIN0 + 2 * i, n = d + 1;
    snprintf(ddev, sizeof(ddev), "/dev/uno-ring%u", d);
    snprintf(dw, sizeof(dw), "%u", d);
    snprintf(ndev, sizeof(ndev), "/dev/uno-ring%u", n);
    snprintf(nw, sizeof(nw), "%u", n);
    snprintf(rd, sizeof(rd), BENCH_DIR "/%u-disk.ready", i);
    snprintf(rn, sizeof(rn), BENCH_DIR "/%u-net.ready", i);
    snprintf(tap, sizeof(tap), "ubt%u", i);
    unlink(rd);
    unlink(rn);
    char *da[] = { (char *)blk, ddev, dw, (char *)sqsh, "--ro", "--ready", rd, NULL };
    bv[i].blk = spawn(da);
    char *na[] = { (char *)net, ndev, nw, tap, "--bridge", "unob0", "--guest", bv[i].mac, bv[i].ip, "--ready", rn, NULL };
    bv[i].net = spawn(na);
    return wait_path(rd, 1, 20000) && wait_path(rn, 1, 20000);
}

/* one framed request on a connected socket: the status (-1 on error), the body's first bytes in `out` */
static int bench_ask(int s, const char *body, char *out, size_t n)
{
    uint8_t h[8];
    uint32_t l = (uint32_t)strlen(body);
    uint8_t req[256];
    put32(req, 0, l);
    memcpy(req + 4, body, l);
    if (write(s, req, 4 + l) != (ssize_t)(4 + l)) {
        return -1;
    }
    for (size_t got = 0; got < 8;) {
        ssize_t r = read(s, h + got, 8 - got);
        if (r <= 0) {
            return -1;
        }
        got += (size_t)r;
    }
    uint32_t st = get32(h, 0), bl = get32(h, 4);
    char tmp[512];
    size_t at = 0;
    while (bl > 0) {
        ssize_t r = read(s, tmp, bl < sizeof(tmp) ? bl : sizeof(tmp));
        if (r <= 0) {
            return -1;
        }
        if (out && at < n - 1) {
            size_t k = (size_t)r < n - 1 - at ? (size_t)r : n - 1 - at;
            memcpy(out + at, tmp, k);
            at += k;
        }
        bl -= (uint32_t)r;
    }
    if (out) {
        out[at] = 0;
    }
    return (int)st;
}

/* a TCP connection to the agent of VM i within `ms` (-1: none) */
static int bench_connect(unsigned i, int ms)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(BENCH_PORT) };
    inet_pton(AF_INET, bv[i].ip, &a.sin_addr);
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) {
        return -1;
    }
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0 && errno != EINPROGRESS) {
        close(s);
        return -1;
    }
    struct pollfd p = { .fd = s, .events = POLLOUT };
    int e = 0;
    socklen_t el = sizeof(e);
    if (poll(&p, 1, ms) != 1 || getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &el) != 0 || e != 0) {
        close(s);
        return -1;
    }
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) & ~O_NONBLOCK);
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 30 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return s;
}

/* until VM i's agent answers a ping (1), or `ms` pass (0) */
static int bench_wait_up(unsigned i, int ms)
{
    char out[32];
    for (int64_t end = now_ms() + ms; now_ms() < end;) {
        int s = bench_connect(i, 50);
        if (s >= 0) {
            int st = bench_ask(s, "ping", out, sizeof(out));
            close(s);
            if (st == 200 && !strncmp(out, "pong", 4)) {
                bv[i].up_us = now_us();
                return 1;
            }
        }
        usleep(2000);
    }
    return 0;
}

static uint64_t bench_vm_cpu(uint64_t vm)
{
    struct uno_ctl_call c;
    return simple(OP_STATS, vm, &c) == S_OK ? get64(c.rsp, 96) : 0;
}

/* utime + stime of `pid` in us */
static uint64_t bench_proc_cpu(pid_t pid)
{
    char p[64], b[1024];
    snprintf(p, sizeof(p), "/proc/%d/stat", (int)pid);
    FILE *f = fopen(p, "r");
    if (!f) {
        return 0;
    }
    size_t n = fread(b, 1, sizeof(b) - 1, f);
    fclose(f);
    b[n] = 0;
    char *q = strrchr(b, ')');
    unsigned long ut = 0, st = 0;
    if (!q || sscanf(q + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu", &ut, &st) != 2) {
        return 0;
    }
    return (uint64_t)(ut + st) * 1000000ull / (uint64_t)sysconf(_SC_CLK_TCK);
}

/* Pss of `pid` in KiB */
static uint64_t bench_pss(pid_t pid)
{
    char p[64], l[256];
    snprintf(p, sizeof(p), "/proc/%d/smaps_rollup", (int)pid);
    FILE *f = fopen(p, "r");
    uint64_t k = 0;
    while (f && fgets(l, sizeof(l), f)) {
        if (sscanf(l, "Pss: %llu", (unsigned long long *)&k) == 1) {
            break;
        }
    }
    if (f) {
        fclose(f);
    }
    return k;
}

/* this VM's busy and total CPU time (us) from /proc/stat's cpu line */
static void bench_svm_cpu(uint64_t *busy, uint64_t *total)
{
    unsigned long long v[10] = { 0 };
    FILE *f = fopen("/proc/stat", "r");
    if (f) {
        if (fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]) != 8) {
            memset(v, 0, sizeof(v));
        }
        fclose(f);
    }
    uint64_t hz = (uint64_t)sysconf(_SC_CLK_TCK);
    uint64_t t = 0;
    for (int k = 0; k < 8; k++) {
        t += v[k];
    }
    *total = t * 1000000ull / hz;
    *busy = (t - v[3] - v[4]) * 1000000ull / hz;
}

static uint64_t bench_mem_available(void)
{
    char l[128];
    unsigned long long k = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    while (f && fgets(l, sizeof(l), f)) {
        if (sscanf(l, "MemAvailable: %llu", &k) == 1) {
            break;
        }
    }
    if (f) {
        fclose(f);
    }
    return k;
}

static uint64_t bench_backends_cpu(unsigned n)
{
    uint64_t s = 0;
    for (unsigned i = 0; i < n; i++) {
        s += bench_proc_cpu(bv[i].blk) + bench_proc_cpu(bv[i].net);
    }
    return s;
}

static int bench_cmp(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

static int64_t bench_pct(int64_t *v, unsigned n, unsigned p)
{
    if (n == 0) {
        return 0;
    }
    unsigned k = (unsigned)(((uint64_t)n * p + 99) / 100);
    return v[k ? k - 1 : 0];
}

/* the calls phase: `conc` children round the first `hot` VMs, a connection per VM each, "ping" until `secs` pass;
 * latencies (us) into a shared array. The number of calls, bad ones in `bad`. */
#define BENCH_LAT_PER 2000000
static uint64_t bench_calls(unsigned conc, unsigned hot, unsigned secs, int64_t **lat_out, uint64_t *bad)
{
    size_t per = BENCH_LAT_PER;
    int64_t *lat = mmap(NULL, conc * per * sizeof(int64_t) + conc * 2 * sizeof(uint64_t), PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (lat == MAP_FAILED) {
        return 0;
    }
    uint64_t *cnt = (uint64_t *)(lat + conc * per); /* [2t] calls, [2t + 1] bad */
    pid_t kids[64];
    int64_t end = now_us() + (int64_t)secs * 1000000;
    for (unsigned t = 0; t < conc; t++) {
        kids[t] = fork();
        if (kids[t] == 0) {
            int socks[BENCH_MAX];
            for (unsigned k = 0; k < hot; k++) {
                socks[k] = -1;
            }
            char out[16];
            uint64_t n = 0, b = 0;
            for (unsigned k = t; now_us() < end && n < per; k += conc) {
                unsigned v = k % hot;
                int64_t t0 = now_us();
                if (socks[v] < 0) {
                    socks[v] = bench_connect(v, 2000);
                }
                int st = socks[v] >= 0 ? bench_ask(socks[v], "ping", out, sizeof(out)) : -1;
                if (st != 200 || strncmp(out, "pong", 4)) {
                    b++;
                    if (socks[v] >= 0) {
                        close(socks[v]);
                    }
                    socks[v] = -1;
                }
                lat[t * per + n++] = now_us() - t0;
            }
            cnt[2 * t] = n;
            cnt[2 * t + 1] = b;
            _exit(0);
        }
    }
    for (unsigned t = 0; t < conc; t++) {
        waitpid(kids[t], NULL, 0);
    }
    uint64_t total = 0;
    *bad = 0;
    for (unsigned t = 0; t < conc; t++) {
        total += cnt[2 * t];
        *bad += cnt[2 * t + 1];
    }
    int64_t *all = malloc((total ? total : 1) * sizeof(int64_t));
    uint64_t at = 0;
    for (unsigned t = 0; t < conc; t++) {
        memcpy(all + at, lat + t * per, cnt[2 * t] * sizeof(int64_t));
        at += cnt[2 * t];
    }
    munmap(lat, conc * per * sizeof(int64_t) + conc * 2 * sizeof(uint64_t));
    qsort(all, total, sizeof(int64_t), bench_cmp);
    *lat_out = all;
    return total;
}

static int bench_test(unsigned n, unsigned conc, unsigned hot, unsigned secs, unsigned settle, unsigned quiet,
                      unsigned spin, const char *sqsh, const char *blk, const char *net)
{
    struct uno_ctl_call c;
    int ok = 1;
    if (n == 0 || n > BENCH_MAX || conc == 0 || conc > 64) {
        printf("UCTL|FAIL: bench: N 1..%d, CONC 1..64\n", BENCH_MAX);
        return 2;
    }
    hot = hot == 0 || hot > n ? n : hot;
    mkdir(BENCH_DIR, 0700);
    struct stat sb;
    if (stat(sqsh, &sb) != 0) {
        printf("UCTL|FAIL: bench: no %s\n", sqsh);
        return 1;
    }
    /* the service VM's address on each /24 (the bridge comes with the first network backend) */
    if (simple(OP_STATS, 0, &c) != S_OK) {
        printf("UCTL|FAIL: bench: STATS of the node\n");
        return 1;
    }
    uint64_t pool_total = get64(c.rsp, 56), free0 = get64(c.rsp, 64), committed0 = get64(c.rsp, 72);
    uint64_t avail0 = bench_mem_available();
    printf("UCTL|BENCH start n=%u conc=%u hot=%u secs=%u settle=%u quiet=%u spin_ms=%u ram_mib=%llu sqsh_bytes=%lld "
           "pool_mib=%llu free_mib=%llu committed_mib=%llu svm_avail_kib=%llu\n", n, conc, hot, secs, settle, quiet,
           spin, BENCH_RAM >> 20, (long long)sb.st_size, (unsigned long long)(pool_total >> 20),
           (unsigned long long)(free0 >> 20), (unsigned long long)(committed0 >> 20), (unsigned long long)avail0);

    /* boot, one VM at a time */
    int64_t tb = now_us();
    unsigned up = 0, req = n;
    for (unsigned i = 0; i < n; i++) {
        bv[i].id = BENCH_VM0 + i;
        bv[i].blk = bv[i].net = -1;
        bv[i].create_us = now_us();
        int st = bench_create(i, &c);
        if (st != S_OK) {
            printf("UCTL|INFO: bench: CREATE of client %u: status %d detail %u\n", i, st, get32(c.rsp, 16));
            if (i == 0) {
                ok = 0;
                break;
            }
            /* N above what the manager holds: the run goes on with the clients that are up (the ceiling of the
             * implementation: the pool's chunks, the slots, MAX_VMS — status and detail say which) */
            printf("UCTL|BENCH ceiling at=%u status=%d detail=%u\n", i, st, get32(c.rsp, 16));
            printf("UCTL|BENCH = ceiling: CREATE #%u refused, status %d detail %u\n", i + 1, st, get32(c.rsp, 16));
            n = i;
            break;
        }
        if (!bench_backends(i, sqsh, blk, net)) {
            printf("UCTL|INFO: bench: client %u: backends not ready\n", i);
            ok = 0;
            n = i + 1;
            break;
        }
        if (i % BENCH_PER_NET == 0) {
            char cmd[160];
            snprintf(cmd, sizeof(cmd), "ip link set dev unob0 address 02:00:00:00:bb:01; ip addr add 10.77.%u.1/24 dev unob0 "
                     "2>/dev/null; ip link set unob0 up", 100 + i / BENCH_PER_NET);
            sh(cmd);
        }
        if (simple(OP_RESUME, bv[i].id, &c) != S_OK) {
            printf("UCTL|INFO: bench: RESUME of client %u: status %d\n", i, status(&c));
            ok = 0;
            n = i + 1;
            break;
        }
        bv[i].resume_us = now_us();
        if (!bench_wait_up(i, 120000)) {
            printf("UCTL|INFO: bench: client %u (%s) does not answer a ping in 120 s\n", i, bv[i].ip);
            if (i == 0) {
                ok = 0;
                n = i + 1;
                break;
            }
            /* the manager took the CREATE but refused the VMM its RAM at the start ("manager refused RAM chunk":
             * the slots of its CNode, 4.12 rehearsal of m1-s64-bench16): the ceiling as well — this client goes, the
             * run goes on with the ones up */
            int cb = -1, cn = -1;
            simple(OP_DESTROY, bv[i].id, &c);
            int gone1 = (bv[i].blk <= 0 || (reap(bv[i].blk, 20000, &cb) && cb == 0)) &&
                        (bv[i].net <= 0 || (reap(bv[i].net, 20000, &cn) && cn == 0));
            printf("UCTL|BENCH ceiling at=%u start=no_ping_120s backends_exit_0=%d\n", i, gone1);
            printf("UCTL|BENCH = ceiling: VM #%u taken, did not start in 120 s\n", i + 1);
            ok = ok && gone1;
            n = i;
            break;
        }
        up++;
    }
    double boot_all_s = (now_us() - tb) / 1e6;
    int64_t st_create[BENCH_MAX], st_resume[BENCH_MAX];
    for (unsigned i = 0; i < up; i++) {
        st_create[i] = bv[i].up_us - bv[i].create_us;
        st_resume[i] = bv[i].up_us - bv[i].resume_us;
    }
    qsort(st_create, up, sizeof(int64_t), bench_cmp);
    qsort(st_resume, up, sizeof(int64_t), bench_cmp);
    printf("UCTL|BENCH boot up=%u of=%u all_s=%.2f start_us_p50=%lld p99=%lld max=%lld from_resume_us_p50=%lld p99=%lld\n",
           up, req, boot_all_s, (long long)bench_pct(st_create, up, 50), (long long)bench_pct(st_create, up, 99),
           (long long)(up ? st_create[up - 1] : 0), (long long)bench_pct(st_resume, up, 50),
           (long long)bench_pct(st_resume, up, 99));
    /* the screen of the hardware image (manager/sys/mgr_hw.c pins "BENCH = " lines; <= 64 characters each) */
    printf("UCTL|BENCH = up %u of %u in %.0f s; start p50 %lld p99 %lld ms\n", up, req, boot_all_s,
           (long long)bench_pct(st_create, up, 50) / 1000, (long long)bench_pct(st_create, up, 99) / 1000);

    if (up == n && ok) {
        /* memory with all up */
        simple(OP_STATS, 0, &c);
        uint64_t free1 = get64(c.rsp, 64), committed1 = get64(c.rsp, 72);
        uint64_t ram = 0, meta = 0, pss_b = 0, pss_n = 0;
        for (unsigned i = 0; i < n; i++) {
            if (simple(OP_STATS, bv[i].id, &c) == S_OK) {
                ram += get64(c.rsp, 56);
                meta += get64(c.rsp, 64);
            }
            pss_b += bench_pss(bv[i].blk);
            pss_n += bench_pss(bv[i].net);
        }
        uint64_t avail1 = bench_mem_available();
        printf("UCTL|BENCH mem_up pool_per_client_kib=%llu ram_per_client_kib=%llu meta_per_client_kib=%llu "
               "committed_per_client_kib=%llu blk_pss_kib=%llu net_pss_kib=%llu svm_avail_drop_per_client_kib=%lld\n",
               (unsigned long long)((free0 - free1) / n >> 10), (unsigned long long)(ram / n >> 10),
               (unsigned long long)(meta / n >> 10), (unsigned long long)((committed1 - committed0) / n >> 10),
               (unsigned long long)(pss_b / n), (unsigned long long)(pss_n / n), (long long)((int64_t)(avail0 - avail1) / (int64_t)n));
        printf("UCTL|BENCH = MiB/VM: pool %.1f = RAM %.1f + meta %.1f; svm %lld KiB\n",
               (double)((free0 - free1) / n) / (1 << 20), (double)(ram / n) / (1 << 20), (double)(meta / n) / (1 << 20),
               (long long)((int64_t)(avail0 - avail1) / (int64_t)n) + (long long)((pss_b + pss_n) / n));

        /* idle */
        sleep(quiet);
        uint64_t sb0, st0, sb1, st1;
        for (unsigned i = 0; i < n; i++) {
            bv[i].cpu0 = bench_vm_cpu(bv[i].id);
        }
        uint64_t be0 = bench_backends_cpu(n);
        bench_svm_cpu(&sb0, &st0);
        int64_t t0 = now_us();
        sleep(settle);
        for (unsigned i = 0; i < n; i++) {
            bv[i].cpu1 = bench_vm_cpu(bv[i].id);
        }
        uint64_t be1 = bench_backends_cpu(n);
        bench_svm_cpu(&sb1, &st1);
        double wall = (double)(now_us() - t0);
        uint64_t vms = 0;
        for (unsigned i = 0; i < n; i++) {
            vms += bv[i].cpu1 - bv[i].cpu0;
        }
        printf("UCTL|BENCH idle wall_us=%.0f vm_us=%llu backends_us=%llu svm_busy_us=%llu vm_ppm_per_client=%.0f "
               "backends_ppm_per_client=%.0f svm_busy_ppm_per_client=%.0f\n", wall, (unsigned long long)vms,
               (unsigned long long)(be1 - be0), (unsigned long long)(sb1 - sb0), vms / wall * 1e6 / n,
               (be1 - be0) / wall * 1e6 / n, (sb1 - sb0) / wall * 1e6 / n);
        printf("UCTL|BENCH = idle ppm/VM: VM %.0f + rings %.0f + svm %.0f\n", vms / wall * 1e6 / n,
               (be1 - be0) / wall * 1e6 / n, (sb1 - sb0) / wall * 1e6 / n);

        /* calls */
        uint64_t v0 = 0, v1 = 0, bad = 0;
        for (unsigned i = 0; i < hot; i++) {
            v0 += bench_vm_cpu(bv[i].id);
        }
        bench_svm_cpu(&sb0, &st0);
        int64_t t1 = now_us();
        int64_t *lat = NULL;
        uint64_t calls = bench_calls(conc, hot, secs, &lat, &bad);
        double cw = (now_us() - t1) / 1e6;
        for (unsigned i = 0; i < hot; i++) {
            v1 += bench_vm_cpu(bv[i].id);
        }
        bench_svm_cpu(&sb1, &st1);
        printf("UCTL|BENCH calls calls=%llu bad=%llu wall_s=%.2f calls_per_s=%.0f p50_us=%lld p99_us=%lld max_us=%lld "
               "cpu_us_per_call_vms=%.1f cpu_us_per_call_svm=%.1f\n", (unsigned long long)calls,
               (unsigned long long)bad, cw, calls / cw, (long long)bench_pct(lat, (unsigned)calls, 50),
               (long long)bench_pct(lat, (unsigned)calls, 99), (long long)(calls ? lat[calls - 1] : 0),
               calls ? (double)(v1 - v0) / calls : 0, calls ? (double)(sb1 - sb0) / calls : 0);
        printf("UCTL|BENCH = calls %.0f/s on %u, p50 %lld p99 %lld us, bad %llu\n", calls / cw, hot,
               (long long)bench_pct(lat, (unsigned)calls, 50), (long long)bench_pct(lat, (unsigned)calls, 99),
               (unsigned long long)bad);
        printf("UCTL|BENCH = CPU/call: VM %.1f + svm %.1f us\n", calls ? (double)(v1 - v0) / calls : 0,
               calls ? (double)(sb1 - sb0) / calls : 0);
        free(lat);
        ok = ok && calls > 0 && bad == 0;

        /* CONC simultaneous spins; the pool before and after (the guest RAM is the VM's from CREATE on) */
        simple(OP_STATS, 0, &c);
        uint64_t fs0 = get64(c.rsp, 64);
        pid_t kids[64];
        int64_t *sp = mmap(NULL, 64 * sizeof(int64_t), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        for (unsigned t = 0; t < conc; t++) {
            kids[t] = fork();
            if (kids[t] == 0) {
                char body[32], out[64];
                snprintf(body, sizeof(body), "spin %u", spin);
                int64_t a = now_us();
                int s = bench_connect(t % n, 2000);
                int st = s >= 0 ? bench_ask(s, body, out, sizeof(out)) : -1;
                sp[t] = st == 200 ? now_us() - a : -1;
                _exit(0);
            }
        }
        for (unsigned t = 0; t < conc; t++) {
            waitpid(kids[t], NULL, 0);
        }
        simple(OP_STATS, 0, &c);
        uint64_t fs1 = get64(c.rsp, 64);
        int sbad = 0;
        for (unsigned t = 0; t < conc; t++) {
            sbad += sp[t] < 0;
        }
        qsort(sp, conc, sizeof(int64_t), bench_cmp);
        printf("UCTL|BENCH spin conc=%u bad=%d p50_us=%lld max_us=%lld pool_delta_kib=%lld\n", conc, sbad,
               (long long)bench_pct(sp, conc, 50), (long long)sp[conc - 1], (long long)((int64_t)(fs0 - fs1) >> 10));
        printf("UCTL|BENCH = spin x%u: p50 %lld ms, bad %d, pool delta %lld KiB\n", conc,
               (long long)bench_pct(sp, conc, 50) / 1000, sbad, (long long)((int64_t)(fs0 - fs1) >> 10));
        munmap(sp, 64 * sizeof(int64_t));
        ok = ok && sbad == 0;
    }

    /* DESTROY of all, the backends gone, the pool back */
    for (unsigned i = 0; i < n; i++) {
        simple(OP_DESTROY, bv[i].id, &c);
    }
    int gone = 1;
    for (unsigned i = 0; i < n; i++) {
        int cb = -1, cn = -1;
        if (bv[i].blk > 0) {
            gone &= reap(bv[i].blk, 20000, &cb) && cb == 0;
        }
        if (bv[i].net > 0) {
            gone &= reap(bv[i].net, 20000, &cn) && cn == 0;
        }
    }
    uint64_t back = r5_free(free0, 60000);
    printf("UCTL|BENCH end destroyed=%u backends_exit_0=%d pool_back=%d\n", n, gone, back == free0);
    printf("UCTL|BENCH = end: %u destroyed, rings exit 0: %d, pool back: %d\n", n, gone, back == free0);
    ok = ok && gone && back == free0;
    printf("UCTL|RESULT bench: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
