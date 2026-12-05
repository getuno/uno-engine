/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: MIT
 *
 * CELLALL (docs/CELL_VMM_ALL.md): the service VM's stand of the ONE cell VMM with everything (manager/sys/cell_all.mk,
 * IMAGE_VMM with M1S_CELLALL=1). #included by unoctl.c (its helpers: request/call, the R5 backends and snapshot
 * frames); `unoctl all VM DISK_WINDOW NET_WINDOW BLK NET SNAP`. One VM, every step on it in turn:
 *   1. HELLO: the manager offers SET_VCPUS, SET_MEM_MAX and POWER (IMAGE_VMM's caps), the wall clock (uno-ctl 1.6,
 *      branch rtc) if it has it;
 *   2. CREATE with a disk and a network on PCI, 2 vCPUs possible / 1 online, 192 MiB boot RAM / 320 possible; the
 *      guest writes 8 MiB of a known pattern and pings the service VM (manager/sys/guest_init "uno-all");
 *   3. SET_VCPUS 1 -> 2 (m2agent in the guest), the guest runs on 2 CPUs;
 *   4. SET_MEM_MAX 192 -> 320 MiB (virtio-mem plug, MEM_DONE); the blocks stay plugged;
 *   5. SNAPSHOT with 2 vCPUs online and 128 MiB plugged into a file here (uno-ring-snap), the disk's copy, DESTROY,
 *      the pool is back;
 *   6. a pause of a few seconds, then CREATE{SNAPSHOT} (192 of 320 MiB, 2 vCPUs online) + SET_MEM_MAX 320 MiB on the
 *      Created VM (the plugged blocks are above the boot RAM: docs/MEM_SNAPSHOT_RESTORE.md) + RESTORE + RESUME: the
 *      guest runs on 2 CPUs with the MemTotal it had, the manager holds 320 MiB for it, it reads its disk, pings, its
 *      kernel reseeded the RNG (a new VM generation ID), its RTC reads the RESTORE's time (SKIP, not FAIL, on a manager
 *      before uno-ctl 1.6: no wall clock in HELLO, branch rtc not merged);
 *   7. the restored VM: SET_MEM_MAX 320 -> 192 MiB unplugs the restored blocks, SET_VCPUS 2 -> 1;
 *   8. the second case (the stand's path before 11.11): SNAPSHOT with nothing plugged and 1 vCPU, DESTROY,
 *      CREATE{SNAPSHOT} + RESTORE without SET_MEM_MAX: MemTotal of the boot RAM;
 *   9. POWER (the ACPI button): the guest powers itself off, DESTROY, the backends go, the pool is back;
 *  10. a VM with 3 vCPUs possible / 2 online: SNAPSHOT with the 3rd vCPU offline (waiting for a SIPI), DESTROY,
 *      RESTORE with 2 online: the guest runs on 2 CPUs and lives, then SET_VCPUS 2 -> 3 brings the 3rd up (review
 *      CELLALL must-fix 1: the offline vCPU's "is on" went to libmicrokit's global, the vCPU ran from INIT).
 * Written 11.11.2026 in light mode (dev machine): NOT BUILT, NOT RUN YET (steps 4-10 of memsnap and the review fixes: gcc -Wall
 * -Werror on the host only). Keep the guest's lines in step with guest_init.
 */
#define ALL_DIR "/tmp/all"
#define ALL_LINE "uno-all cycle %u of the ring disk\n"
#define ALL_AT (1u << 20)
#define ALL_BYTES (8u << 20)
#define ALL_BOOT (192ull << 20)
#define ALL_POSSIBLE (320ull << 20)
#define ALL_VCPUS 2
/* the second VM (review CELLALL must-fix 1): 3 vCPUs possible, 2 online, the 3rd offline at SNAPSHOT */
#define ALL_VCPUS3 3
#define OP_POWER 0x14
#define OP_SET_VCPUS 0x32
#define OP_SET_MEM_MAX 0x33
#define ALL_FEATURE_SET_VCPUS (1ull << 0)
#define ALL_FEATURE_SET_MEM_MAX (1ull << 1)
#define ALL_FEATURE_POWER (1ull << 3)
#define ALL_FEATURE_WALL_CLOCK (1ull << 9) /* uno-ctl 1.6 (branch rtc) */

static uint64_t all_features;
static unsigned all_ver_major, all_ver_minor; /* HELLO: the manager's uno-ctl version */
static int all_vcpu_possible = ALL_VCPUS;     /* CREATE's vcpu_possible */

/* the service VM's clock, Unix s (what CREATE sends as wall_clock_ns) */
static long long all_unix(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (long long)t.tv_sec;
}

/* CREATE of the stand's VM: the R5 addresses (r5_backends bridges 02:00:00:00:05:05 / 10.77.55.2), its disk and
 * network windows, `online` of ALL_VCPUS vCPUs, ALL_BOOT of ALL_POSSIBLE; boot_mode BOOT or (`snap`) SNAPSHOT; the
 * wall clock (offset 120, uno-ctl 1.6) when the manager has it: a restore's CREATE carries the RESTORE's time */
static void all_create_frame(uint64_t vm, uint32_t disk, uint32_t net, int online, int snap, struct uno_ctl_call *c)
{
    static const uint8_t mac[6] = { 2, 0, 0, 0, 5, 5 }, ip[4] = { 10, 77, 55, 2 };
    request(c, OP_CREATE, vm);
    uint8_t *b = c->req;
    put64(b, 32, 1);            /* tenant */
    put64(b, 40, ALL_BOOT);     /* mem_max: the boot RAM, the floor of SET_MEM_MAX */
    put64(b, 48, ALL_POSSIBLE); /* mem_possible: the rest is virtio-mem's plug region */
    put32(b, 56, 10000);        /* cpu_quota_us: a whole core, shared by the online vCPUs */
    put32(b, 60, 10000);        /* cpu_period_us */
    put16(b, 64, online);       /* vcpu_online */
    put16(b, 66, all_vcpu_possible); /* vcpu_possible */
    b[68] = snap ? 2 : 1;       /* boot_mode SNAPSHOT / BOOT */
    put32(b, 72, disk);         /* disk_ring */
    put32(b, 76, net);          /* net_ring */
    put32(b, 80, 0xFFFFFFFF);   /* disk2_ring: none */
    put64(b, 88, IMAGE_VMM);    /* boot_arg: IMAGE_VMM = the CELLALL VMM */
    memcpy(b + 96, mac, 6);
    memcpy(b + 104, ip, 4);
    if (all_features & ALL_FEATURE_WALL_CLOCK) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        put16(b, 6, 6); /* ver_minor 1.6 */
        put64(b, 120, (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec); /* wall_clock_ns */
    }
}

static int all_create(uint64_t vm, uint32_t disk, uint32_t net, int online, int snap, struct uno_ctl_call *c)
{
    all_create_frame(vm, disk, net, online, snap, c);
    int st = call(c);
    /* windows held by the backends of a VM before (the R5 or engine stand's) let go within ~200 ms */
    for (int k = 0; st == S_RING_BUSY && k < 100; k++) {
        usleep(100000);
        all_create_frame(vm, disk, net, online, snap, c);
        st = call(c);
    }
    return st;
}

static int all_set_vcpus(uint64_t vm, int n)
{
    struct uno_ctl_call c;
    request(&c, OP_SET_VCPUS, vm);
    put16(c.req, 32, (uint16_t)n);
    return call(&c);
}

static int all_set_mem(uint64_t vm, uint64_t bytes)
{
    struct uno_ctl_call c;
    request(&c, OP_SET_MEM_MAX, vm);
    put64(c.req, 32, bytes);
    return call(&c);
}

/* STATS of the VM until vcpu_online and vcpu_target are both `n` (VCPUS_DONE seen by the manager); 1 or 0 */
static int all_wait_vcpus(uint64_t vm, int n, int timeout_ms)
{
    struct uno_ctl_call c;
    for (int64_t end = now_ms() + timeout_ms; now_ms() < end;) {
        if (simple(OP_STATS, vm, &c) == S_OK && get16(c.rsp, 44) == n && get16(c.rsp, 128) == n) {
            return 1;
        }
        usleep(200000);
    }
    return 0;
}

/* what the guest said to "uno-all check K" (guest_init) */
struct all_seen {
    char sha[80], ping[16];
    int cpus;
    long mem_mib, fork;
    long long rtc, sys, now;
};

/* the seed's pattern at ALL_AT of `path`, and its sha256 (hex) in `sha` */
static int all_data_ok(const char *path, unsigned seed, char sha[80])
{
    char line[64], cmd[192];
    static char want[1 << 16], got[1 << 16];
    int n = snprintf(line, sizeof(line), ALL_LINE, seed);
    int f = open(path, O_RDONLY), ok = f >= 0;
    for (uint32_t at = 0; ok && at < ALL_BYTES; at += sizeof(want)) {
        for (size_t k = 0; k < sizeof(want); k++) {
            want[k] = line[(at + k) % (uint32_t)n];
        }
        ok = pread(f, got, sizeof(want), ALL_AT + at) == (ssize_t)sizeof(want) && !memcmp(got, want, sizeof(want));
    }
    if (f >= 0) {
        close(f);
    }
    sha[0] = 0;
    snprintf(cmd, sizeof(cmd), "yes 'uno-all cycle %u of the ring disk' | head -c %u | sha256sum", seed, ALL_BYTES);
    FILE *p = popen(cmd, "r");
    if (p) {
        if (fscanf(p, "%64s", sha) != 1) {
            sha[0] = 0;
        }
        pclose(p);
    }
    return ok && strlen(sha) == 64;
}

/* "uno-all check K" into block 2 of the disk's file (the guest looks at it once a second past its page cache; the
 * disk's backend reads the file, so the write is seen), then the guest's answer from block 3; 1 = answered */
static int all_ask(const char *disk, unsigned k, struct all_seen *s, int timeout_ms)
{
    char task[40], line[320], prefix[40];
    memset(s, 0, sizeof(*s));
    s->cpus = -1;
    s->mem_mib = s->fork = -1;
    s->rtc = s->sys = s->now = -1;
    int tn = snprintf(task, sizeof(task), "uno-all check %u\n", k);
    int f = open(disk, O_WRONLY);
    int ok = f >= 0 && pwrite(f, task, tn, 2 * 4096) == tn && fsync(f) == 0;
    if (f >= 0) {
        close(f);
    }
    snprintf(prefix, sizeof(prefix), "uno-all checked %u ", k);
    ok = ok && r5_wait_block(disk, 3, prefix, line, sizeof(line), timeout_ms);
    ok = ok && sscanf(line + strlen(prefix), "%64s %15s cpus %d mem %ld fork %ld rtc %lld sys %lld now %lld", s->sha,
                      s->ping, &s->cpus, &s->mem_mib, &s->fork, &s->rtc, &s->sys, &s->now) == 8;
    printf("UCTL|INFO: cellall: check %u: %s\n", k, ok ? line : "(no answer)");
    return ok;
}

/* a step that cannot run on this manager: not a failure (svm_init's RESULT cellall looks for ": FAIL" only) */
static void all_skip(const char *name, const char *why)
{
    printf("UCTL|TEST %s: SKIP (%s)\n", name, why);
    fflush(stdout);
}

/* the guest's disk and ping as at the start */
static int all_io_ok(const struct all_seen *s, const char *sha)
{
    return !strcmp(s->sha, sha) && !strcmp(s->ping, "PASS");
}

/* STATS of the VM until the RAM it holds, mem_max_bytes and mem_target_bytes are all `bytes` (a plug or unplug is
 * over: MEM_DONE code 0); 1 or 0 */
static int all_wait_ram(uint64_t vm, uint64_t bytes, int timeout_ms)
{
    struct uno_ctl_call c;
    for (int64_t end = now_ms() + timeout_ms; now_ms() < end;) {
        if (simple(OP_STATS, vm, &c) == S_OK && get64(c.rsp, 56) == bytes && get64(c.rsp, 72) == bytes &&
            get64(c.rsp, 136) == bytes) {
            return 1;
        }
        usleep(200000);
    }
    return 0;
}

/* the RAM the manager holds for the VM (STATS mem_ram_bytes), MiB; -1 if no answer */
static long all_ram_mib(uint64_t vm)
{
    struct uno_ctl_call c;
    return simple(OP_STATS, vm, &c) == S_OK ? (long)(get64(c.rsp, 56) >> 20) : -1;
}

/* CREATE{SNAPSHOT} with `online` vCPUs; `raise` > 0: SET_MEM_MAX to it on the Created VM (the snapshot's plugged
 * blocks are above the boot RAM, docs/MEM_SNAPSHOT_RESTORE.md); the backends, the snapshot backend, RESTORE, RESUME
 * (steps: CREATE, backends, RESTORE, RESUME, SET_MEM_MAX statuses; -1 not sent); 1 = all went and the snapshot backend
 * ended (`snap_code`: its exit) */
static int all_restore_into(struct r5_vm *v, uint32_t dwin, uint32_t nwin, const char *blk, const char *net,
                            const char *snap, const char *tap, uint64_t handle, const char *file, int online,
                            uint64_t raise, int *snap_code, int *steps)
{
    struct uno_ctl_call c;
    int cr = all_create(v->id, dwin, nwin, online, 1, &c);
    int sm = cr == S_OK && raise ? all_set_mem(v->id, raise) : -1;
    int raised = cr == S_OK && (!raise || sm == S_OK);
    int up = raised && r5_backends(v, dwin, nwin, blk, net, tap);
    pid_t sp = up ? r5_snap_backend(snap, "restore", v->id, handle, file) : -1;
    int rr = up ? r5_restore(v->id, handle, &c) : -1;
    int rs = rr == S_OK ? simple(OP_RESUME, v->id, &c) : -1;
    int done = sp > 0 && reap(sp, 600000, snap_code);
    steps[0] = cr;
    steps[1] = up;
    steps[2] = rr;
    steps[3] = rs;
    steps[4] = sm;
    return cr == S_OK && up && rr == S_OK && done;
}

/* SNAPSHOT of `from` (when `go`) into `file` under `handle` by the snapshot backend, `from`'s disk copied to `to`'s
 * once quiesced, then DESTROY of `from` in any case (if `created`) and the pool back to `free0`; 1 = all of it.
 * `pages`: last_op_arg of the SNAPSHOT; `t_saved`: the service VM's clock when it was written */
static int all_snapshot_to(struct r5_vm *from, int go, int created, struct r5_vm *to, const char *blk,
                           const char *snap, uint64_t handle, const char *file, uint64_t free0, uint64_t *pages,
                           long long *t_saved)
{
    struct uno_ctl_call c;
    uint64_t total = 0, len = 0;
    *pages = 0;
    unlink(file);
    pid_t sp = go ? r5_snap_backend(snap, "save", from->id, handle, file) : -1;
    int ss = go ? r5_snapshot(from->id, handle, 0, &c) : -1;
    int end = ss == S_OK ? r5_op_end(from->id, 600000, pages) : -1;
    int scode = -1;
    int saved = end == 2 && reap(sp, 600000, &scode) && scode == 0;
    *t_saved = all_unix();
    int sized = saved && r5_file_size(file, &total, &len) && total == len && len >= *pages * 4096;
    int still = saved && wait_path(from->quiesced, 1, 30000);
    unlink(to->disk);
    char *cl[] = { (char *)blk, "clone", from->disk, to->disk, NULL };
    int paired = still && run(cl) == 0;
    /* the source goes in any case (a step above failed: nothing below runs, the pool must still come back) */
    int ds = created ? simple(OP_DESTROY, from->id, &c) : -1;
    int gone = ds == S_OK && r5_backends_gone(from);
    int pool = gone && pool_back(free0, &c);
    unlink(from->disk);
    printf("UCTL|INFO: cellall: vm %llu: SNAPSHOT %d end %d (%llu pages), uno-ring-snap save %d (code %d), file %llu "
           "bytes (header says %llu); disk quiesced %d, pair %d; DESTROY %d backends gone %d pool %d\n",
           (unsigned long long)from->id, ss, end, (unsigned long long)*pages, saved, scode, (unsigned long long)len,
           (unsigned long long)total, still, paired, ds, gone, pool);
    return sized && paired && pool;
}

/* Review CELLALL must-fix 1 (s1/snapshot.c, S1_SMP): a VM with 3 vCPUs possible and 2 online (the 3rd waits for a
 * SIPI) is snapshotted and restored. The 3rd vCPU must stay off after RESTORE (before the fix it entered the guest
 * with its INIT registers): the guest runs on 2 CPUs and lives, then SET_VCPUS 2 -> 3 brings the 3rd one up through
 * its SIPI. A VM of its own (`vm` booted, `vm` + 1 restored), after the others are gone. */
static void all_offline_vcpu_case(uint64_t vm, uint32_t dwin, uint32_t nwin, const char *blk, const char *net,
                                 const char *snap, uint64_t free0)
{
    struct uno_ctl_call c;
    struct all_seen s;
    char line[320], prefix[64], sha[80], file[64];
    const unsigned seed = 9;
    const int ask_ms = 300000;
    all_vcpu_possible = ALL_VCPUS3;

    /* boot with 2 of 3 vCPUs online (maxcpus=2: Linux leaves CPU 2 present and offline): disk, ping, 2 CPUs */
    struct r5_vm src = { .id = vm, .blk = -1, .net = -1 };
    snprintf(src.disk, sizeof(src.disk), ALL_DIR "/disk3.img");
    snprintf(line, sizeof(line), "dd if=/dev/zero of=%s bs=1M count=16 2>/dev/null && echo 'uno-all %u' | dd of=%s "
             "conv=notrunc 2>/dev/null", src.disk, seed, src.disk);
    int base = sh(line) == 0;
    int cr = base ? all_create(src.id, dwin, nwin, 2, 0, &c) : -1;
    int up = cr == S_OK && r5_backends(&src, dwin, nwin, blk, net, "alltap0");
    int rs = up ? simple(OP_RESUME, src.id, &c) : -1;
    snprintf(prefix, sizeof(prefix), "uno-all wrote %u ", seed);
    int wrote = rs == S_OK && r5_wait_block(src.disk, 1, prefix, line, sizeof(line), 900000);
    int data = wrote && all_data_ok(src.disk, seed, sha);
    int asked = data && all_ask(src.disk, 200, &s, ask_ms);
    int booted = asked && s.cpus == 2 && all_io_ok(&s, sha);
    int cpus_boot = s.cpus;
    printf("UCTL|INFO: cellall: vm %llu (2 of 3 vCPUs): create %d backends %d resume %d, wrote %d, the pattern %d, "
           "%d cpu\n", (unsigned long long)src.id, cr, up, rs, wrote, data, cpus_boot);

    /* SNAPSHOT with the 3rd vCPU offline, the disk's copy, DESTROY */
    uint64_t handle = 0xa113, pages = 0;
    long long t_saved = 0;
    snprintf(file, sizeof(file), ALL_DIR "/snap3.s1");
    struct r5_vm dst = { .id = vm + 1, .blk = -1, .net = -1 };
    snprintf(dst.disk, sizeof(dst.disk), ALL_DIR "/disk4.img");
    int ok = all_snapshot_to(&src, booted, cr == S_OK, &dst, blk, snap, handle, file, free0, &pages, &t_saved) &&
             booted;
    check("CELLALL: a VM with 2 of 3 vCPUs online boots on 2 CPUs; its SNAPSHOT with the 3rd vCPU offline (waiting for "
          "a SIPI) into a file in the service VM, DESTROY, the pool is back", ok);

    /* RESTORE with 2 of 3 online: 2 CPUs, alive a while later (an offline vCPU running from its INIT registers would
     * have crashed or hung the guest), then SET_VCPUS 2 -> 3 */
    int code = -1, steps[5] = { -1, -1, -1, -1, -1 }, reason = 0;
    int restored = ok && all_restore_into(&dst, dwin, nwin, blk, net, snap, "alltap1", handle, file, 2, 0, &code,
                                          steps) && steps[3] == S_OK && code == 0;
    int running = restored && r5_state(dst.id, 3, 300000, &reason) == 3;
    int online2 = running && all_wait_vcpus(dst.id, 2, 10000);
    int rseen = running && all_ask(dst.disk, 210, &s, ask_ms);
    if (rseen) {
        sleep(10);
        rseen = all_ask(dst.disk, 211, &s, ask_ms);
    }
    int cpus_restored = s.cpus;
    int alive = rseen && s.cpus == 2 && all_io_ok(&s, sha) && r5_state(dst.id, 3, 1000, &reason) == 3;
    int v3 = alive ? all_set_vcpus(dst.id, 3) : -1;
    int v3done = v3 == S_OK && all_wait_vcpus(dst.id, 3, 300000);
    int v3seen = v3done && all_ask(dst.disk, 212, &s, ask_ms);
    /* as in step 3: one more look a few seconds later if the guest's nproc has not caught up yet */
    if (v3seen && s.cpus != 3) {
        sleep(5);
        v3seen = all_ask(dst.disk, 213, &s, ask_ms);
    }
    ok = online2 && alive && v3seen && s.cpus == 3 && all_io_ok(&s, sha);
    int dd = steps[0] == S_OK ? simple(OP_DESTROY, dst.id, &c) : -1;
    int dgone = dd == S_OK && r5_backends_gone(&dst);
    int dpool = dgone && pool_back(free0, &c);
    printf("UCTL|INFO: cellall: vm %llu (2 of 3 vCPUs): create %d backends %d RESTORE %d RESUME %d uno-ring-snap "
           "restore %d (code %d), running %d, 2 vCPUs online %d; the guest: %d cpu, alive %d; SET_VCPUS 3 %d done %d, "
           "%d cpu; DESTROY %d backends gone %d pool %d\n", (unsigned long long)dst.id, steps[0], steps[1], steps[2],
           steps[3], restored, code, running, online2, cpus_restored, alive, v3, v3done, s.cpus, dd, dgone, dpool);
    check("CELLALL: RESTORE of the 2-of-3 snapshot: the guest runs on 2 CPUs (the 3rd vCPU stays off), its disk and "
          "network work; SET_VCPUS 2 -> 3 then brings the 3rd vCPU up (3 CPUs), DESTROY, the pool is back", ok && dpool);
    unlink(file);
    unlink(dst.disk);
    all_vcpu_possible = ALL_VCPUS;
}

static int all_test(uint64_t vm0, uint32_t dwin, uint32_t nwin, const char *blk, const char *net, const char *snap)
{
    struct uno_ctl_call c;
    struct all_seen s;
    char line[320], prefix[64], sha[80], file[64];
    const unsigned seed = 7;
    const int ask_ms = 300000;
    int ok;
    /* the VMs' backends say "ready" in R5_DIR (r5_vm_*), which the R5 stand removes when it ends */
    sh("rm -rf " ALL_DIR "; mkdir -p " ALL_DIR " " R5_DIR);

    /* 1. HELLO */
    int hs = simple(OP_HELLO, 0, &c);
    print_hello(&c);
    all_features = hs == S_OK ? get64(c.rsp, 56) : 0;
    all_ver_major = hs == S_OK ? get16(c.rsp, 4) : 0;
    all_ver_minor = hs == S_OK ? get16(c.rsp, 6) : 0;
    uint64_t need = ALL_FEATURE_SET_VCPUS | ALL_FEATURE_SET_MEM_MAX | ALL_FEATURE_POWER;
    check("CELLALL: the manager offers SET_VCPUS, SET_MEM_MAX and POWER (HELLO features)",
          hs == S_OK && (all_features & need) == need);
    printf("UCTL|INFO: cellall: wall clock (uno-ctl 1.6, branch rtc) %s\n",
           all_features & ALL_FEATURE_WALL_CLOCK ? "offered: CREATE carries the time" : "NOT offered");
    simple(OP_STATS, 0, &c);
    uint64_t free0 = get64(c.rsp, 64);

    /* 2. the VM: boots with 1 of 2 vCPUs and 192 of 320 MiB, writes its disk, pings */
    struct r5_vm src = { .id = vm0, .blk = -1, .net = -1 };
    snprintf(src.disk, sizeof(src.disk), ALL_DIR "/disk0.img");
    snprintf(line, sizeof(line), "dd if=/dev/zero of=%s bs=1M count=16 2>/dev/null && echo 'uno-all %u' | dd of=%s "
             "conv=notrunc 2>/dev/null", src.disk, seed, src.disk);
    int base = sh(line) == 0;
    int64_t t0 = now_ms();
    int cr = base ? all_create(src.id, dwin, nwin, 1, 0, &c) : -1;
    int up = cr == S_OK && r5_backends(&src, dwin, nwin, blk, net, "alltap0");
    int rs = up ? simple(OP_RESUME, src.id, &c) : -1;
    snprintf(prefix, sizeof(prefix), "uno-all wrote %u ", seed);
    int wrote = rs == S_OK && r5_wait_block(src.disk, 1, prefix, line, sizeof(line), 900000);
    int data = wrote && all_data_ok(src.disk, seed, sha);
    char gsha[80] = "", gping[16] = "";
    if (wrote && sscanf(line + strlen(prefix), "%64s %15s", gsha, gping) != 2) {
        gsha[0] = 0;
    }
    int asked = data && all_ask(src.disk, 1, &s, ask_ms);
    long mem_boot = s.mem_mib, fork0 = s.fork;
    printf("UCTL|INFO: cellall: vm %llu (disk ring %u, net ring %u): create %d backends %d resume %d; in %lld ms the "
           "guest says \"%s\"; the file holds the pattern %d; %d cpu, MemTotal %ld MiB, %ld VM forks\n",
           (unsigned long long)src.id, dwin, nwin, cr, up, rs, (long long)(now_ms() - t0), wrote ? line : "(nothing)",
           data, s.cpus, s.mem_mib, s.fork);
    ok = data && !strcmp(gsha, sha) && !strcmp(gping, "PASS") && asked && s.cpus == 1 && all_io_ok(&s, sha);
    check("CELLALL: one VM with a disk and a network on PCI (1 of 2 vCPUs, 192 of 320 MiB) boots, writes 8 MiB with a "
          "known hash to its disk and pings the service VM", ok);

    /* 3. SET_VCPUS 1 -> 2 */
    int v2 = ok ? all_set_vcpus(src.id, 2) : -1;
    int v2done = v2 == S_OK && all_wait_vcpus(src.id, 2, 300000);
    int v2seen = v2done && all_ask(src.disk, 2, &s, ask_ms);
    /* VCPUS_DONE comes when the guest's agent has the CPU online; the check's nproc (the shell's CPU affinity) may
     * follow a moment later (seen once under TCG: "cpus 1" right after the report): one more look
     * a few seconds later */
    if (v2seen && s.cpus != 2) {
        sleep(5);
        v2seen = all_ask(src.disk, 3, &s, ask_ms);
    }
    printf("UCTL|INFO: cellall: SET_VCPUS 2: status %d, done %d, the guest runs on %d cpu\n", v2, v2done, s.cpus);
    ok = v2seen && s.cpus == 2 && all_io_ok(&s, sha);
    check("CELLALL: SET_VCPUS 1 -> 2: VCPUS_DONE, the guest runs on 2 CPUs, its disk and network still work", ok);

    /* 4. SET_MEM_MAX 192 -> 320 MiB: the guest's MemTotal follows (polled: plugging is done when the guest has the
     * blocks, not when the manager answers), the manager holds 320 MiB for it (MEM_DONE). The blocks stay plugged:
     * the snapshot of step 5 holds them (docs/MEM_SNAPSHOT_RESTORE.md) */
    int mu = ok ? all_set_mem(src.id, ALL_POSSIBLE) : -1;
    long mem_up = -1;
    for (unsigned k = 0; mu == S_OK && k < 30; k++) {
        if (all_ask(src.disk, 10 + k, &s, ask_ms) && s.mem_mib >= mem_boot + 120) {
            mem_up = s.mem_mib;
            break;
        }
        sleep(5);
    }
    int mudone = mem_up > 0 && all_wait_ram(src.id, ALL_POSSIBLE, 300000);
    printf("UCTL|INFO: cellall: SET_MEM_MAX 320 MiB: status %d, MemTotal %ld -> %ld MiB, the manager holds %ld MiB "
           "(done %d)\n", mu, mem_boot, mem_up, all_ram_mib(src.id), mudone);
    ok = mudone && s.cpus == 2 && all_io_ok(&s, sha);
    check("CELLALL: SET_MEM_MAX 192 -> 320 MiB: the guest gets 128 MiB more (virtio-mem plug, MEM_DONE)", ok);

    /* 5. SNAPSHOT with 2 vCPUs online and the 128 MiB plugged, the disk's copy, DESTROY */
    uint64_t handle = 0xa110, pages = 0;
    long long t_saved = 0;
    snprintf(file, sizeof(file), ALL_DIR "/snap.s1");
    struct r5_vm dst = { .id = vm0 + 1, .blk = -1, .net = -1 };
    snprintf(dst.disk, sizeof(dst.disk), ALL_DIR "/disk1.img");
    ok = all_snapshot_to(&src, ok, cr == S_OK, &dst, blk, snap, handle, file, free0, &pages, &t_saved) && ok;
    check("CELLALL: SNAPSHOT of the VM with 2 vCPUs online and 128 MiB plugged into a file in the service VM, DESTROY, "
          "the pool is back", ok);

    /* 6. RESTORE after a pause (the RTC must read the RESTORE's time, not the snapshot's): CREATE{SNAPSHOT} with the
     * boot RAM of the snapshot's VM, SET_MEM_MAX to 320 MiB on the Created VM (the plugged blocks are above the boot
     * RAM), RESTORE, RESUME: 2 vCPUs, the 128 MiB plugged, the disk, ping, a new VM generation ID */
    sleep(6);
    int code = -1, steps[5] = { -1, -1, -1, -1, -1 }, reason = 0;
    long long t_restore = all_unix();
    int restored = ok && all_restore_into(&dst, dwin, nwin, blk, net, snap, "alltap1", handle, file, ALL_VCPUS,
                                          ALL_POSSIBLE, &code, steps) && steps[3] == S_OK && code == 0;
    int running = restored && r5_state(dst.id, 3, 300000, &reason) == 3;
    int online2 = running && all_wait_vcpus(dst.id, 2, 10000);
    int held = running && all_wait_ram(dst.id, ALL_POSSIBLE, 60000);
    int rseen = running && all_ask(dst.disk, 60, &s, ask_ms);
    /* the RNG reseed comes with the first run after RESUME; one more look a few seconds later if not seen yet */
    if (rseen && s.fork == fork0) {
        sleep(5);
        rseen = all_ask(dst.disk, 61, &s, ask_ms);
    }
    long long t_checked = all_unix();
    long mem_restored = s.mem_mib;
    printf("UCTL|INFO: cellall: vm %llu: create %d SET_MEM_MAX %d backends %d RESTORE %d RESUME %d uno-ring-snap "
           "restore %d (code %d), running %d (reason %d), 2 vCPUs online %d; the manager holds %ld MiB (done %d); the "
           "guest: %d cpu, MemTotal %ld MiB (%ld before the snapshot), VM forks %ld -> %ld\n",
           (unsigned long long)dst.id, steps[0], steps[4], steps[1], steps[2], steps[3], restored, code, running,
           reason, online2, all_ram_mib(dst.id), held, s.cpus, mem_restored, mem_up, fork0, s.fork);
    ok = rseen && online2 && held && s.cpus == 2 && labs(mem_restored - mem_up) <= 2 && all_io_ok(&s, sha) &&
         s.fork == fork0 + 1;
    check("CELLALL: RESTORE with 128 MiB plugged (CREATE{SNAPSHOT} + SET_MEM_MAX 320 MiB + RESTORE) into a new VM with "
          "2 vCPUs online: the guest runs on 2 CPUs with its MemTotal of the snapshot, reads its disk (sha256 equal), "
          "pings the service VM, and its kernel reseeded its RNG (a new VM generation ID)", ok);
    long long gap = t_restore - t_saved;
    int clock_ok = rseen && (all_features & ALL_FEATURE_WALL_CLOCK) && s.rtc >= t_restore - 2 &&
                   s.rtc <= t_checked + 2 && s.rtc - s.sys >= gap - 2 && s.now >= s.rtc - 1 && s.now <= t_checked + 2;
    printf("UCTL|INFO: cellall: clocks: saved at %lld s, restored at %lld s (%lld s later), checked at %lld s; the "
           "guest's RTC %lld s, its system clock %lld s (%lld s behind the RTC), %lld s once set from the RTC; wall "
           "clock %s\n", t_saved, t_restore, gap, t_checked, s.rtc, s.sys, s.rtc - s.sys, s.now,
           all_features & ALL_FEATURE_WALL_CLOCK ? "offered" : "NOT offered (branch rtc not merged)");
    /* a manager before uno-ctl 1.6 (branch rtc not merged) has no wall clock to give: SKIP, not a failure; from 1.6 on
     * the check is real (a 1.6 manager without bit 9: IMAGE_VMM lacks CELL_CAP_WALL_CLOCK, FAIL) */
    if (!(all_features & ALL_FEATURE_WALL_CLOCK) && all_ver_major == 1 && all_ver_minor < 6) {
        char why[160];
        snprintf(why, sizeof(why), "the manager is uno-ctl %u.%u, its HELLO features lack bit 9 (wall clock, uno-ctl "
                 "1.6, branch rtc not merged)", all_ver_major, all_ver_minor);
        all_skip("CELLALL: the restored guest's RTC reads the time of the RESTORE, not the snapshot's", why);
    } else {
        check("CELLALL: the restored guest's RTC reads the time of the RESTORE, not the snapshot's", clock_ok);
    }
    unlink(file);

    /* 7. the restored VM: the restored blocks unplug (MEM_DONE at the boot RAM), and one vCPU less */
    int md = ok ? all_set_mem(dst.id, ALL_BOOT) : -1;
    int mddone = md == S_OK && all_wait_ram(dst.id, ALL_BOOT, 300000);
    int mdseen = mddone && all_ask(dst.disk, 70, &s, ask_ms);
    long mem_down = s.mem_mib;
    int v1 = mdseen ? all_set_vcpus(dst.id, 1) : -1;
    int v1done = v1 == S_OK && all_wait_vcpus(dst.id, 1, 300000);
    int v1seen = v1done && all_ask(dst.disk, 110, &s, ask_ms);
    printf("UCTL|INFO: cellall: restored VM: SET_MEM_MAX 192 MiB %d done %d, MemTotal %ld -> %ld MiB (%ld at boot); "
           "SET_VCPUS 1 %d done %d, %d cpu\n", md, mddone, mem_restored, mem_down, mem_boot, v1, v1done, s.cpus);
    ok = mdseen && mem_down <= mem_boot + 8 && v1seen && s.cpus == 1 && all_io_ok(&s, sha);
    check("CELLALL: the restored VM: SET_MEM_MAX 320 -> 192 MiB unplugs the restored blocks (MEM_DONE), SET_VCPUS "
          "2 -> 1 takes a CPU away", ok);

    /* 8. the second case: a snapshot with nothing plugged (1 vCPU online) restores at the boot RAM's ceiling, without
     * SET_MEM_MAX (the path of the stand before 11.11) */
    uint64_t handle2 = 0xa111, pages2 = 0;
    long long t_saved2 = 0;
    char file2[64];
    snprintf(file2, sizeof(file2), ALL_DIR "/snap2.s1");
    struct r5_vm dst2 = { .id = vm0 + 2, .blk = -1, .net = -1 };
    snprintf(dst2.disk, sizeof(dst2.disk), ALL_DIR "/disk2.img");
    int saved2 = all_snapshot_to(&dst, ok, steps[0] == S_OK, &dst2, blk, snap, handle2, file2, free0, &pages2,
                                 &t_saved2);
    int code2 = -1, steps2[5] = { -1, -1, -1, -1, -1 };
    reason = 0;
    int restored2 = ok && saved2 && all_restore_into(&dst2, dwin, nwin, blk, net, snap, "alltap0", handle2, file2, 1,
                                                     0, &code2, steps2) && steps2[3] == S_OK && code2 == 0;
    int running2 = restored2 && r5_state(dst2.id, 3, 300000, &reason) == 3;
    int held2 = running2 && all_wait_ram(dst2.id, ALL_BOOT, 60000);
    int rseen2 = running2 && all_ask(dst2.disk, 120, &s, ask_ms);
    printf("UCTL|INFO: cellall: vm %llu: SNAPSHOT (nothing plugged) %d; create %d backends %d RESTORE %d RESUME %d "
           "uno-ring-snap restore %d (code %d), running %d (reason %d); the manager holds %ld MiB (%d); the guest: %d "
           "cpu, MemTotal %ld MiB\n", (unsigned long long)dst2.id, saved2, steps2[0], steps2[1], steps2[2], steps2[3],
           restored2, code2, running2, reason, all_ram_mib(dst2.id), held2, s.cpus, s.mem_mib);
    ok = rseen2 && held2 && s.cpus == 1 && s.mem_mib <= mem_boot + 8 && all_io_ok(&s, sha);
    check("CELLALL: a snapshot with nothing plugged restores at the boot RAM's ceiling without SET_MEM_MAX: 1 CPU, "
          "MemTotal of the boot RAM, its disk and network", ok);
    unlink(file2);

    /* 9. POWER, the ACPI power button: the guest's pwrbtn powers it off */
    request(&c, OP_POWER, dst2.id);
    c.req[32] = 1;           /* action: the ACPI power button */
    put32(c.req, 36, 120000); /* grace_ms */
    int pw = running2 ? call(&c) : -1;
    reason = 0;
    int off = pw == S_OK && r5_state(dst2.id, 6, 180000, &reason) == 6 && reason == 1;
    int dd = steps2[0] == S_OK ? simple(OP_DESTROY, dst2.id, &c) : -1;
    int dgone = dd == S_OK && r5_backends_gone(&dst2);
    int dpool = (dgone || steps2[0] != S_OK) && pool_back(free0, &c);
    printf("UCTL|INFO: cellall: POWER %d: stopped %d (reason %d); DESTROY %d backends gone %d pool %d\n", pw, off,
           reason, dd, dgone, dpool);
    check("CELLALL: POWER (the ACPI power button): the guest powers itself off (stopped, reason 1), DESTROY, the "
          "backends go, the pool is back", off && dpool);

    /* 10. a VM with 3 vCPUs possible, 2 online: SNAPSHOT with the 3rd offline, RESTORE, then the 3rd online */
    all_offline_vcpu_case(vm0 + 3, dwin, nwin, blk, net, snap, free0);
    sh("rm -rf " ALL_DIR " " R5_DIR);
    return failures ? 1 : 0;
}
