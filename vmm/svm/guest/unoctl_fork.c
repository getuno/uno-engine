/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: MIT
 *
 * Gap 5.1 step 5 on the service VM's stand (docs/SNAP_CELL_51.md "Step 5 - network and load"): FORK of a VM with a disk
 * and a network under load, its child on a MAC of its own. #included by unoctl.c (its helpers: request/call, spawn,
 * the R5 block helpers); `unoctl fork VM DISK NET CHILD_DISK CHILD_NET BLK NET BACKEND`. The guest's side is
 * manager/sys/guest_init "uno-fork SEED" (keep the blocks and lines in step):
 *   1. the source (VM, its disk a file here served by BLK on window DISK, its network by NET on window NET, tap fktap0
 *      in bridge unob0, 02:00:00:00:56:02 / 10.77.56.2, the service VM 10.77.56.1) writes 8 MiB of a known pattern and
 *      pings; then its load: disk records one after the other (O_DIRECT), HTTP fetches of a body from here with a hash
 *      check, a ping a second;
 *   2. the FORK, as a node-agent with ring backends must do it today: the source's disk backend is stopped first (a
 *      request of the guest's stays in flight), PAUSE, FORK{child paused} with the child's windows, MAC
 *      02:00:00:00:56:03 and IPv4 10.77.56.3: the source's VMM must drain its disk before it saves the state, so the
 *      FORK waits; meanwhile the child's backend (BACKEND = uno-backend: disk CHILD_DISK on an empty file of the
 *      disk's size, network CHILD_NET on tap fktap1 with its own MMDS) comes up - the child's VMM starts right after
 *      the source's state is saved and does not start without its disk. Then the disk backend goes on, the FORK
 *      ends, the source stays paused with its disk plugged and still (the fence), and the source's disk is copied over
 *      the child's file: the child's disk is the source's at the FORK;
 *   3. the child's identity into its MMDS (PUT /mmds through uno-backend's API: uno.identity.mac / .ipv4); RESUME of
 *      both. Since 19.11 (CLONE_IDENTITY §6.4) the child's VMM gives its guest FORK's MAC and IPv4 itself: over vsock
 *      to the guest agent (UXI2, mask 0x11), "UNO_ID DONE code=0 applied=0x11" on the console (svm_fork.json); the
 *      stand's old channel (block 2 of the child's copy) is gone;
 *   4. the child's guest sees a new VM generation ID, waits for the agent's new addresses on eth0, puts the source's
 *      MAC back for one MMDS request (V13 must drop it all), the new one again, pings, asks its MMDS again;
 *   5. both run on a few seconds, then "uno-fork stop" into both disks, each guest writes its verdict;
 *   6. the checks below, DESTROY of both, the pool back.
 */
#include <sys/socket.h>
#include <sys/un.h>

#define FK_DIR "/tmp/fork"
#define FK_LINE "uno-fork cycle %u of the ring disk\n"
#define FK_SEED 9u
#define FK_AT (1u << 20)
#define FK_BYTES (8u << 20)
#define FK_RAM (192ull << 20)
#define FK_DISK_MIB 64
#define FK_REC0 4096u  /* the first record's block */
#define FK_RECS 8192u  /* the most records */
#define FK_RUN_S 6     /* both run this long after the child's verdict */
#define OP_FORK 0x22
#define FORK_F_CHILD_PAUSED 1
#define FK_HTTP_PORT "8081"
#define FK_HTTP_LOG FK_DIR "/http.log"

static const uint8_t fk_mac[2][6] = { { 2, 0, 0, 0, 0x56, 2 }, { 2, 0, 0, 0, 0x56, 3 } };
static const uint8_t fk_ip[2][4] = { { 10, 77, 56, 2 }, { 10, 77, 56, 3 } };
static const char *const fk_mac_s[2] = { "02:00:00:00:56:02", "02:00:00:00:56:03" };
static const char *const fk_ip_s[2] = { "10.77.56.2", "10.77.56.3" };

static void fk_create_frame(uint64_t vm, uint32_t disk, uint32_t net, struct uno_ctl_call *c)
{
    request(c, OP_CREATE, vm);
    uint8_t *b = c->req;
    put64(b, 32, 1);          /* tenant */
    put64(b, 40, FK_RAM);     /* mem_max */
    put64(b, 48, FK_RAM);     /* mem_possible */
    put32(b, 56, 10000);      /* cpu_quota_us: a whole core */
    put32(b, 60, 10000);      /* cpu_period_us */
    put16(b, 64, 1);          /* vcpu_online */
    put16(b, 66, 1);          /* vcpu_possible */
    b[68] = 1;                /* boot_mode BOOT */
    put32(b, 72, disk);       /* disk_ring */
    put32(b, 76, net);        /* net_ring */
    put32(b, 80, 0xFFFFFFFF); /* disk2_ring: none */
    put64(b, 88, IMAGE_VMM);  /* boot_arg: the cell VMM with its Linux guest */
    memcpy(b + 96, fk_mac[0], 6);
    memcpy(b + 104, fk_ip[0], 4);
    if (mgr_features & FEATURE_WALL_CLOCK) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        put64(b, 120, (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec); /* wall_clock_ns (1.6) */
    }
}

/* FORK (UNO_CTL.md §5.9): the child `child` paused, on windows `disk` / `net`, with the child's addresses */
static int fk_fork(uint64_t vm, uint64_t child, uint32_t disk, uint32_t net, struct uno_ctl_call *c)
{
    request(c, OP_FORK, vm);
    put16(c->req, 14, FORK_F_CHILD_PAUSED);
    put64(c->req, 32, child);
    put32(c->req, 40, disk);
    put32(c->req, 44, net);
    put32(c->req, 48, 0xFFFFFFFF); /* disk2_ring: none */
    memcpy(c->req + 56, fk_mac[1], 6);
    memcpy(c->req + 64, fk_ip[1], 4);
    return call(c);
}

/* the last operation's status of `vm` (STATS offset 40: 1 in progress, 2 done, 3 failed), -1 if no answer */
static int fk_op(uint64_t vm)
{
    struct uno_ctl_call c;
    return simple(OP_STATS, vm, &c) == S_OK ? (int)get32(c.rsp, 40) : -1;
}

/* `from` over `to` (same inode: a backend may hold `to` open), blocks of zeros left as holes. This VM's /tmp is RAM
 * (336 MiB for everything): three full 64 MiB disks did not fit (19.11, emulator: "cp: write error: No space left on
 * device" at the fence); the guest writes ~9 MiB of them. A hole reads as zeros: the checks see the same bytes. */
static int fk_copy_sparse(const char *from, const char *to)
{
    static char blk[1 << 16];
    static const char zero[4096];
    int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    struct stat st;
    int ok = in >= 0 && out >= 0 && fstat(in, &st) == 0;
    for (off_t at = 0; ok && at < st.st_size;) {
        ssize_t n = pread(in, blk, sizeof(blk), at);
        ok = n > 0;
        for (ssize_t k = 0; ok && k < n; k += sizeof(zero)) {
            size_t len = (size_t)(n - k) < sizeof(zero) ? (size_t)(n - k) : sizeof(zero);
            if (memcmp(blk + k, zero, len))
                ok = pwrite(out, blk + k, len, at + k) == (ssize_t)len;
        }
        at += n > 0 ? n : 0;
    }
    ok = ok && ftruncate(out, st.st_size) == 0;
    if (in >= 0)
        close(in);
    if (out >= 0)
        close(out);
    return ok;
}

/* the pattern at FK_AT of `path` */
static int fk_pattern_ok(const char *path)
{
    char line[64];
    static char want[1 << 16], got[1 << 16];
    int n = snprintf(line, sizeof(line), FK_LINE, FK_SEED);
    int f = open(path, O_RDONLY), ok = f >= 0;
    for (uint32_t at = 0; ok && at < FK_BYTES; at += sizeof(want)) {
        for (size_t k = 0; k < sizeof(want); k++) {
            want[k] = line[(at + k) % (uint32_t)n];
        }
        ok = pread(f, got, sizeof(want), FK_AT + at) == (ssize_t)sizeof(want) && !memcmp(got, want, sizeof(want));
    }
    if (f >= 0) {
        close(f);
    }
    return ok;
}

/* the disk's records: rec[i] = the 32 random hex digits of record i; how many are there one after the other from 0
 * (`n`), whether every block after them is zero (`clean`), and whether any record is malformed (`bad`) */
struct fk_recs {
    unsigned n, bad;
    int clean;
    char (*rnd)[33];
};

static int fk_read_recs(const char *path, struct fk_recs *r)
{
    static char blk[4096];
    int f = open(path, O_RDONLY);
    r->n = r->bad = 0;
    r->clean = 1;
    if (!r->rnd) {
        r->rnd = calloc(FK_RECS, sizeof(*r->rnd));
    }
    if (f < 0 || !r->rnd) {
        if (f >= 0) {
            close(f);
        }
        return 0;
    }
    int ended = 0;
    for (unsigned i = 0; i < FK_RECS; i++) {
        if (pread(f, blk, sizeof(blk), (off_t)(FK_REC0 + i) * 4096) != (ssize_t)sizeof(blk)) {
            r->bad++;
            break;
        }
        int zero = 1;
        for (size_t k = 0; k < sizeof(blk) && zero; k++) {
            zero = blk[k] == 0;
        }
        if (zero) {
            ended = 1;
            continue;
        }
        unsigned idx;
        char rnd[40];
        if (ended || sscanf(blk, "uno-fork rec %u %39s", &idx, rnd) != 2 || idx != i || strlen(rnd) != 32) {
            if (ended) {
                r->clean = 0;
            }
            r->bad++;
            continue;
        }
        memcpy(r->rnd[i], rnd, 33);
        r->n = i + 1;
    }
    close(f);
    return 1;
}

/* the blocks [0, n) of the records of two files equal byte for byte */
static int fk_same_recs(const char *a, const char *b, unsigned n)
{
    static char x[4096], y[4096];
    int fa = open(a, O_RDONLY), fb = open(b, O_RDONLY), ok = fa >= 0 && fb >= 0;
    for (unsigned i = 0; ok && i < n; i++) {
        off_t o = (off_t)(FK_REC0 + i) * 4096;
        ok = pread(fa, x, sizeof(x), o) == (ssize_t)sizeof(x) && pread(fb, y, sizeof(y), o) == (ssize_t)sizeof(y) &&
             !memcmp(x, y, sizeof(x));
    }
    if (fa >= 0) {
        close(fa);
    }
    if (fb >= 0) {
        close(fb);
    }
    return ok;
}

/* the HTTP server's log after byte `from`: lines "/report/fork-ROLE-K-RESULT-SHA" of `role` with `result`, and with a
 * sha256 other than `sha` (`other`) */
static unsigned fk_reports(long from, const char *role, const char *result, const char *sha, unsigned *other)
{
    char line[256], pre[48];
    unsigned n = 0;
    *other = 0;
    snprintf(pre, sizeof(pre), "fork-%s-", role);
    FILE *f = fopen(FK_HTTP_LOG, "r");
    if (!f) {
        return 0;
    }
    if (from > 0) {
        fseek(f, from, SEEK_SET);
    }
    while (fgets(line, sizeof(line), f)) {
        char *p = strstr(line, pre);
        unsigned k;
        char res[8], s[72];
        if (p && sscanf(p + strlen(pre), "%u-%7[a-z]-%71[0-9a-f]", &k, res, s) == 3 && !strcmp(res, result)) {
            n++;
            *other += strcmp(s, sha) != 0;
        }
    }
    fclose(f);
    return n;
}

static long fk_size(const char *path)
{
    struct stat sb;
    return stat(path, &sb) == 0 ? (long)sb.st_size : 0;
}

/* PUT `path` with the JSON `body` to uno-backend's API on the unix socket `sock`: the HTTP status, -1 on no answer */
static int fk_api_put(const char *sock, const char *path, const char *body)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", sock);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        if (s >= 0) {
            close(s);
        }
        return -1;
    }
    char req[1024], rsp[256];
    int n = snprintf(req, sizeof(req), "PUT %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n%s", path, strlen(body), body);
    int code = -1;
    if (write(s, req, n) == n) {
        ssize_t r = read(s, rsp, sizeof(rsp) - 1);
        if (r > 12) {
            rsp[r] = 0;
            if (sscanf(rsp, "HTTP/1.%*d %d", &code) != 1) {
                code = -1;
            }
        }
    }
    close(s);
    return code;
}

/* a line of `cmd`'s output (popen), stripped of the newline */
static void fk_popen(const char *cmd, char *out, size_t n)
{
    out[0] = 0;
    FILE *p = popen(cmd, "r");
    if (p) {
        if (!fgets(out, (int)n, p)) {
            out[0] = 0;
        }
        pclose(p);
    }
    out[strcspn(out, "\n")] = 0;
}

static int fk_write_block(const char *path, int block, const char *line)
{
    int f = open(path, O_WRONLY);
    int n = (int)strlen(line);
    int ok = f >= 0 && pwrite(f, line, n, (off_t)block * 4096) == n && fsync(f) == 0;
    if (f >= 0) {
        close(f);
    }
    return ok;
}

static int fork_test(uint64_t vm0, uint32_t dwin, uint32_t nwin, uint32_t cdwin, uint32_t cnwin, const char *blk,
                     const char *net, const char *backend)
{
    struct uno_ctl_call c;
    char line[512], sha[80] = "", cmd[512];
    const uint64_t child = vm0 + 1;
    const char *d0 = FK_DIR "/disk0.img", *d1 = FK_DIR "/disk1.img", *c0 = FK_DIR "/fork-copy.img";
    int fails0 = failures;
    load_features();
    sh("rm -rf " FK_DIR "; mkdir -p " FK_DIR);
    simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);
    /* sparse files (holes read as zeros): this VM's /tmp is RAM, see fk_copy_sparse */
    snprintf(cmd, sizeof(cmd), "dd if=/dev/zero of=%s bs=1M count=0 seek=%d 2>/dev/null && echo 'uno-fork %u' | dd of=%s "
             "conv=notrunc 2>/dev/null && dd if=/dev/zero of=%s bs=1M count=0 seek=%d 2>/dev/null && "
             "head -c 262144 /dev/urandom > " FK_DIR "/body", d0, FK_DISK_MIB, FK_SEED, d0, d1, FK_DISK_MIB);
    int base = sh(cmd) == 0;
    fk_popen("sha256sum < " FK_DIR "/body | cut -d' ' -f1", sha, sizeof(sha));
    char *h[] = { (char *)net, "http", FK_HTTP_PORT, FK_DIR "/body", "--log", FK_HTTP_LOG, NULL };
    pid_t http = spawn(h);

    /* 1. the source: boots, writes its pattern, pings; then its load */
    struct r5_vm src = { .id = vm0, .blk = -1, .net = -1 };
    snprintf(src.disk, sizeof(src.disk), "%s", d0);
    char ddev[32], dw[16], ndev[32], nw[16];
    snprintf(ddev, sizeof(ddev), "/dev/uno-ring%u", dwin);
    snprintf(dw, sizeof(dw), "%u", dwin);
    snprintf(ndev, sizeof(ndev), "/dev/uno-ring%u", nwin);
    snprintf(nw, sizeof(nw), "%u", nwin);
    snprintf(src.ready_d, sizeof(src.ready_d), FK_DIR "/%llu-disk.ready", (unsigned long long)vm0);
    snprintf(src.ready_n, sizeof(src.ready_n), FK_DIR "/%llu-net.ready", (unsigned long long)vm0);
    snprintf(src.quiesced, sizeof(src.quiesced), FK_DIR "/%llu.quiesced", (unsigned long long)vm0);
    snprintf(src.stats, sizeof(src.stats), FK_DIR "/%llu.stats", (unsigned long long)vm0);
    int64_t t0 = now_ms();
    fk_create_frame(vm0, dwin, nwin, &c);
    int cr = base ? call(&c) : -1;
    int up = 0;
    if (cr == S_OK) {
        char *d[] = { (char *)blk, ddev, dw, src.disk, "--ready", src.ready_d, "--quiesced", src.quiesced, NULL };
        src.blk = spawn(d);
        char *n[] = { (char *)net, ndev, nw, "fktap0", "--bridge", "unob0", "--guest", (char *)fk_mac_s[0],
                      (char *)fk_ip_s[0], "--ready", src.ready_n, "--stats", src.stats, NULL };
        src.net = spawn(n);
        up = wait_path(src.ready_d, 1, 10000) && wait_path(src.ready_n, 1, 10000);
        /* the bridge's MAC pinned as R5 does (a new tap must not change it under the guests' ARP entries) */
        sh("ip link set dev unob0 address 02:00:00:00:55:01; ip addr add 10.77.56.1/24 dev unob0 2>/dev/null; "
           "ip addr show unob0 | grep -q 10.77.56.1");
    }
    int rs = up ? simple(OP_RESUME, vm0, &c) : -1;
    char prefix[64];
    snprintf(prefix, sizeof(prefix), "uno-fork wrote %u ", FK_SEED);
    int wrote = rs == S_OK && r5_wait_block(d0, 1, prefix, line, sizeof(line), 900000);
    char gsha[80] = "", gping[16] = "";
    if (wrote && sscanf(line + strlen(prefix), "%64s %15s", gsha, gping) != 2) {
        gsha[0] = 0;
    }
    /* the load is on: records on the disk, fetches in the HTTP log */
    struct fk_recs r0 = { 0 }, rc = { 0 }, r1 = { 0 };
    unsigned other = 0;
    int loaded = 0;
    for (int64_t end = now_ms() + 300000; wrote && now_ms() < end; usleep(200000)) {
        fk_read_recs(d0, &r0);
        if (r0.n >= 20 && fk_reports(0, "src", "ok", sha, &other) >= 3) {
            loaded = 1;
            break;
        }
    }
    int pattern0 = wrote && fk_pattern_ok(d0);
    printf("UCTL|INFO: fork: source vm %llu (disk ring %u, net ring %u, %llu MiB, %s %s): create %d backends %d "
           "resume %d; in %lld ms the guest says \"%s\"; the pattern %d; load on %d (%u records, %u good fetches)\n",
           (unsigned long long)vm0, dwin, nwin, (unsigned long long)(FK_RAM >> 20), fk_mac_s[0], fk_ip_s[0], cr, up,
           rs, (long long)(now_ms() - t0), wrote ? line : "(nothing)", pattern0, loaded, r0.n,
           fk_reports(0, "src", "ok", sha, &other));
    check("FORK64: the source, a VM with a disk and a network, writes its pattern and pings; then disk records, HTTP "
          "fetches and a ping go on all the time",
          pattern0 && !strcmp(gping, "PASS") && loaded);

    /* 2. the FORK under that load */
    char child_sock[64], child_ready[64], cfg[64], vmname[16], cdw[16], cnw[16];
    snprintf(child_sock, sizeof(child_sock), FK_DIR "/box-%llu.sock", (unsigned long long)child);
    snprintf(child_ready, sizeof(child_ready), FK_DIR "/box-%llu.ready", (unsigned long long)child);
    snprintf(cfg, sizeof(cfg), FK_DIR "/box-%llu.mmds-start.json", (unsigned long long)child);
    snprintf(vmname, sizeof(vmname), "box-%llu", (unsigned long long)child);
    snprintf(cdw, sizeof(cdw), "%u", cdwin);
    snprintf(cnw, sizeof(cnw), "%u", cnwin);
    FILE *cf = fopen(cfg, "w");
    if (cf) {
        fputs("{\"version\":\"V2\",\"network_interfaces\":[\"eth0\"]}\n", cf);
        fclose(cf);
    }
    long log_at = fk_size(FK_HTTP_LOG); /* the fetches after this are from after the FORK's start */
    int stopped = loaded && src.blk > 0 && kill(src.blk, SIGSTOP) == 0;
    usleep(2000000); /* a record of the guest's now waits in the window: the FORK's drain must wait for it */
    int64_t tp = now_ms();
    int ps = stopped ? simple(OP_PAUSE, vm0, &c) : -1;
    int fs = ps == S_OK ? fk_fork(vm0, child, cdwin, cnwin, &c) : -1;
    uint64_t inc = fs == S_OK ? get64(c.rsp, 24) : 0;
    int waiting = fs == S_OK && fk_op(vm0) == 1;
    pid_t cb = -1;
    int cup = 0;
    if (fs == S_OK) {
        char *b[] = { (char *)backend, "--vm", vmname, "--api-sock", child_sock, "--state-dir", FK_DIR, "--ready",
                      child_ready, "--disk-window", cdw, "--disk", (char *)d1, "--net-window", cnw, "--tap", "fktap1",
                      "--guest-mac", (char *)fk_mac_s[1], "--guest-ip", (char *)fk_ip_s[1], "--bridge", "unob0",
                      "--mmds", "--mmds-config", cfg, NULL };
        cb = spawn(b);
        cup = wait_path(child_ready, 1, 20000);
    }
    int held = waiting && cup && fk_op(vm0) == 1; /* the source's FORK still waits for its disk */
    int64_t tc = now_ms();
    if (stopped) {
        kill(src.blk, SIGCONT);
    }
    uint64_t none = 0;
    int send = fs == S_OK ? r5_op_end(vm0, 60000, &none) : -1;
    int still = send == 2 && wait_path(src.quiesced, 1, 30000); /* paused, plugged, the disk still: the fence */
    int64_t tq = now_ms();
    int copied = still && fk_copy_sparse(d0, d1) && fk_copy_sparse(d0, c0);
    char tmpuse[96] = "", memav[48] = "";
    fk_popen("df -k /tmp | awk 'NR == 2 { print $3 \" kB used, \" $4 \" kB free\" }'", tmpuse, sizeof(tmpuse));
    fk_popen("awk '/^MemAvailable:/ { print $2 \" kB\" }' /proc/meminfo", memav, sizeof(memav));
    printf("UCTL|INFO: fork: /tmp at the fence: %s; memory available %s\n", tmpuse, memav);
    /* FORK{CHILD_PAUSED}: the child is held, its VMM not started before its RESUME (finding B: its backends first) */
    int cheld = fs == S_OK && fk_op(child) == 1;
    int reason = -1;
    int cstate = vm_state(child, &c, &reason);
    int sstate = vm_state(vm0, &c, &reason);
    printf("UCTL|INFO: fork: disk backend stopped %d, PAUSE %d, FORK %d (child %llu incarnation %llu), the source's "
           "FORK waits for its disk %d; the child's uno-backend (disk ring %u, net ring %u, %s %s, MMDS) ready %d in "
           "%lld ms, the FORK still waiting %d; the disk backend goes on: the source's FORK ends %d, the fence %d in "
           "%lld ms, the disk copied %d; the child held for its RESUME %d; states: source %d child %d\n",
           stopped, ps, fs, (unsigned long long)child, (unsigned long long)inc, waiting, cdwin, cnwin, fk_mac_s[1],
           fk_ip_s[1], cup, (long long)(tc - tp), held, send, still, (long long)(tq - tc), copied, cheld, sstate, cstate);
    /* a TEST line over 240 characters is cut in two on the console and svm_fork.json's [^\n]* misses it (19.11) */
    check("FORK64: FORK of the loaded VM (disk request in flight): it waits for the drain, the child's backends come "
          "up, the state saved after it, the disk copied at the fence, the child held for RESUME",
          fs == S_OK && inc != 0 && held && send == 2 && copied && cheld && cstate == 2 && sstate == 4);
    /* the child's disk is the source's at the FORK: the pattern, records 0..N one after the other, nothing after */
    int crecs = copied && fk_read_recs(c0, &rc);
    printf("UCTL|INFO: fork: the copy at the fence: pattern %d, %u records one after the other, %u malformed, %s after "
           "them\n", copied && fk_pattern_ok(c0), rc.n, rc.bad, rc.clean ? "zeros" : "NOT zeros");
    check("FORK64: the child's disk is the source's at the FORK: the pattern, every record up to the last one written, "
          "nothing torn or after it",
          crecs && fk_pattern_ok(c0) && rc.n > 0 && rc.bad == 0 && rc.clean);

    /* 3. the child's identity (its MMDS; its guest gets the addresses from its VMM over vsock), then both run */
    char doc[192];
    snprintf(doc, sizeof(doc), "{\"uno\":{\"identity\":{\"mac\":\"%s\",\"ipv4\":\"%s\"}}}", fk_mac_s[1], fk_ip_s[1]);
    int put = cup ? fk_api_put(child_sock, "/mmds", doc) : -1;
    int64_t tr = now_ms();
    int rs0 = simple(OP_RESUME, vm0, &c);
    int rs1 = simple(OP_RESUME, child, &c);
    int cend = rs1 == S_OK ? r5_op_end(child, 60000, &none) : -1;
    int cst1 = vm_state(child, &c, &reason);
    printf("UCTL|INFO: fork: the child's identity: PUT /mmds %d (the guest's addresses: its VMM over vsock); RESUME "
           "source %d child %d; the child's FORK ends %d in %lld ms, state %d; the source was paused %lld ms (the "
           "stand's 2 s with the disk backend stopped included)\n", put, rs0, rs1, cend, (long long)(now_ms() - tr), cst1,
           (long long)(now_ms() - tp + 2000));
    check("FORK64: the held child starts at its RESUME: its VMM comes up with its backends ready, the FORK ends, it runs",
          rs1 == S_OK && cend == 2 && cst1 == 3);

    /* 4. the child's guest: new VM generation ID, MMDS with the old addresses, the new ones, ping, MMDS */
    char cl[256] = "";
    int cv = rs1 == S_OK && r5_wait_block(d1, 3, "uno-fork child ", cl, sizeof(cl), 300000);
    unsigned crec = 0;
    char mold[16] = "", cping[16] = "", cmm[32] = "", cmac[32] = "", cip[32] = "";
    int cparsed = cv && sscanf(cl, "uno-fork child %u mmds-old %15s ping %15s mmds %31s mac %31s ip %31s", &crec, mold,
                               cping, cmm, cmac, cip) == 6;
    int64_t tv = now_ms();
    printf("UCTL|INFO: fork: %lld ms after the RESUME the child says \"%s\"\n", (long long)(tv - tr), cv ? cl : "(nothing)");
    check("FORK64: the child gets a new VM generation ID: its guest sees it (its kernel reseeded the RNG)", cparsed);
    /* 5. both run on, then stop */
    usleep(FK_RUN_S * 1000000);
    int st0 = fk_write_block(d0, 4, "uno-fork stop\n"), st1 = fk_write_block(d1, 4, "uno-fork stop\n");
    char dl0[256] = "", dl1[256] = "";
    int dn0 = st0 && r5_wait_block(d0, 5, "uno-fork done ", dl0, sizeof(dl0), 120000);
    int dn1 = st1 && r5_wait_block(d1, 5, "uno-fork done ", dl1, sizeof(dl1), 120000);
    printf("UCTL|INFO: fork: the source says \"%s\"; the child says \"%s\"\n", dn0 ? dl0 : "(nothing)",
           dn1 ? dl1 : "(nothing)");
    char role0[16] = "", role1[16] = "", s0[80] = "", s1[80] = "";
    unsigned rec0 = 0, rec1 = 0, tx0 = 0, rx0 = 0, tx1 = 0, rx1 = 0, ok0 = 0, bad0 = 0, ok1 = 0, bad1 = 0, we0 = 0, we1 = 0;
    int p0 = dn0 && sscanf(dl0, "uno-fork done %15s rec %u sha %79s ping %u %u fetch %u %u werr %u", role0, &rec0, s0,
                           &tx0, &rx0, &ok0, &bad0, &we0) == 8;
    int p1 = dn1 && sscanf(dl1, "uno-fork done %15s rec %u sha %79s ping %u %u fetch %u %u werr %u", role1, &rec1, s1,
                           &tx1, &rx1, &ok1, &bad1, &we1) == 8;

    /* the network: the child's frames with the source's MAC dropped by its VMM (its window's counter), the source's
     * not at all; the service VM's neighbours: each address at its own MAC */
    char cstats[64], n2[128], n3[128];
    snprintf(cstats, sizeof(cstats), FK_DIR "/%s.net-stats", vmname);
    long cmacdrop = net_stat(cstats, "vmm_mac"), smacdrop = net_stat(src.stats, "vmm_mac");
    long cmmds = net_stat(cstats, "mmds_rx");
    fk_popen("ip neigh show 10.77.56.2 dev unob0", n2, sizeof(n2));
    fk_popen("ip neigh show 10.77.56.3 dev unob0", n3, sizeof(n3));
    unsigned src_after = fk_reports(log_at, "src", "ok", sha, &other);
    unsigned src_other = other;
    unsigned src_bad = fk_reports(log_at, "src", "bad", sha, &other);
    unsigned child_ok = fk_reports(log_at, "child", "ok", sha, &other);
    unsigned child_other = other;
    printf("UCTL|INFO: fork: frames dropped by the VMM for their source MAC: child %ld, source %ld; the child's MMDS "
           "answered %ld frames; neighbours of the service VM: \"%s\", \"%s\"; HTTP fetches after the FORK began: source "
           "%u good (%u with another hash), %u bad; child %u good (%u with another hash)\n", cmacdrop, smacdrop, cmmds,
           n2, n3, src_after, src_other, src_bad, child_ok, child_other);
    printf("UCTL|INFO: fork: with the source's MAC the child reaches nothing, its MMDS included - the MMDS is behind the "
           "VMM's V13 filter (uno-ring-net in the service VM), the filter has the child's MAC from the FORK on; so the "
           "child's VMM gives the guest its addresses over vsock (CLONE_IDENTITY §6.4); the guest's MMDS request with the "
           "source's MAC put back: \"%s\"\n", mold);
    check("FORK64: with the source's MAC the child is cut off by the VMM's filter: no MMDS answer, its frames dropped "
          "(V13 not weakened)",
          cparsed && !strcmp(mold, "none") && cmacdrop > 0);
    check("FORK64: the child's network works on its new MAC: ping, HTTP fetches, its own MMDS answers with that MAC; "
          "the service VM has it at its new address",
          cparsed && !strcmp(cping, "PASS") && !strcmp(cmm, fk_mac_s[1]) && !strcmp(cmac, fk_mac_s[1]) &&
              !strcmp(cip, fk_ip_s[1]) && child_ok > 0 && child_other == 0 && strstr(n3, fk_mac_s[1]) != NULL);
    /* the source: its disk (no damage, the records up to the fork as in the copy, more after), its network (fetches
     * on, ping lost only around the pause), its MAC */
    int recs0 = fk_read_recs(d0, &r0), recs1 = fk_read_recs(d1, &r1);
    unsigned n_fork = rc.n;
    long paused_s = (tr - tp) / 1000 + 2;
    int src_disk = recs0 && fk_pattern_ok(d0) && r0.bad == 0 && r0.clean && r0.n > n_fork &&
                   fk_same_recs(d0, c0, n_fork) && p0 && !strcmp(role0, "src") && we0 == 0 && gsha[0] &&
                   !strcmp(s0, gsha);
    int src_net = p0 && src_after >= 3 && src_other == 0 && src_bad == 0 && bad0 == 0 && tx0 > 0 &&
                  rx0 + (unsigned)paused_s + 3 >= tx0 && smacdrop == 0 && strstr(n2, fk_mac_s[0]) != NULL;
    printf("UCTL|INFO: fork: source: %u records (%u at the fork), %u malformed, the first %u as in the copy %d, the "
           "pattern %d; ping %u sent %u answered (paused ~%ld s); child: %u records, %u malformed, the first %u as in the "
           "copy %d, the pattern %d, its guest saw the fork after record %u\n", r0.n, n_fork, r0.bad, n_fork,
           fk_same_recs(d0, c0, n_fork), fk_pattern_ok(d0), tx0, rx0, paused_s, r1.n, r1.bad, n_fork,
           fk_same_recs(d1, c0, n_fork), fk_pattern_ok(d1), crec);
    check("FORK64: the source runs on with its MAC: its disk not damaged (the pattern, every record as at the FORK, more "
          "after), HTTP fetches after the FORK all good, ping lost only while paused",
          src_disk && src_net);
    /* the two disks part: up to the FORK the same, after it each its own; past the record the child's guest was at
     * when it saw the new VM generation ID (its RNG reseeded) no record of the child's is the source's */
    unsigned same_before = 0, common = 0, same_after = 0;
    unsigned from = crec + 1, upto = r0.n < r1.n ? r0.n : r1.n;
    for (unsigned i = n_fork; i < upto; i++) {
        int same = !strcmp(r0.rnd[i], r1.rnd[i]);
        if (i < from) {
            same_before += same;
        } else {
            common++;
            same_after += same;
        }
    }
    printf("UCTL|INFO: fork: after the FORK (record %u on): records %u..%u of both, %u the same before the child saw its "
           "new VM generation ID (an RNG not reseeded yet), %u of %u after it the same\n", n_fork, n_fork, upto,
           same_before, same_after, common);
    check("FORK64: the disks part after the FORK: the child's has every record up to the FORK, then its own, none of the "
          "source's after it saw the new VM generation ID",
          recs1 && fk_pattern_ok(d1) && r1.bad == 0 && r1.clean && r1.n > from && fk_same_recs(d1, c0, n_fork) && p1 &&
              !strcmp(role1, "child") && we1 == 0 && gsha[0] && !strcmp(s1, gsha) && common >= 3 && same_after == 0);

    /* 6. DESTROY of both, the backends go, the pool back */
    int g1 = simple(OP_DESTROY, child, &c), g0 = simple(OP_DESTROY, vm0, &c);
    int cbc = -1, e0 = r5_backends_gone(&src), ecb = cb > 0 && reap(cb, 15000, &cbc);
    if (http > 0) {
        kill(http, SIGTERM);
        waitpid(http, NULL, 0);
    }
    int back = pool_back(free0, &c);
    printf("UCTL|INFO: fork: DESTROY child %d source %d; the source's backends gone %d, the child's uno-backend exit %d "
           "(%d); pool back %d\n", g1, g0, e0, ecb, cbc, back);
    check("FORK64: DESTROY of both: every backend goes, the pool is back", g1 == S_OK && g0 == S_OK && e0 && ecb &&
          cbc == 0 && back);
    free(r0.rnd);
    free(rc.rnd);
    free(r1.rnd);
    sh("rm -rf " FK_DIR);
    printf("UCTL|RESULT fork: %s\n", failures == fails0 ? "PASS" : "FAIL");
    return failures == fails0 ? 0 : 1;
}
