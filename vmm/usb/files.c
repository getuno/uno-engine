/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * files.c — the stick's files inside the usb PD (usb/files.h): msc → lba_guard → fat32w, a state machine driven from
 * the PD's timer tick at the top level. Lines FILES|... are what the stand (scripts/usb/steps/files.json) and the
 * v-live log show; one line per change of state, never per tick.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sddf/util/printf.h>
#include "msc.h"
#include "files.h"
#include "files_ring.h"

#define LOG(...) sddf_printf("FILES|" __VA_ARGS__)

/* The PD has no wall clock and the request carries none: every file is stamped with this date (Spark may add a time
 * field to the ring later; docs/V4_USB_FILES.md "Interface with Spark"). */
#define STAMP_YEAR 2026
#define STAMP_MONTH 1
#define STAMP_DAY 1

#define FULL_BELOW (64u << 10)   /* free space under this: FILES_ST_FULL */
#define OP_DEADLINE_NS (30ull * 1000000000ull)  /* one mount or one file at most: a device slower than that is given up */

static struct {
    bool enabled;
    uint8_t guid[16];
    bool mounted;
    uint32_t state, off;
    uint32_t budget_used;          /* bytes, every file rounded up to whole clusters (a tiny file costs one) */
    uint32_t files, errors;
    msc_state_t last_msc;          /* what the last tick saw */
    uint32_t gen_seen;             /* msc_generation() the last tick saw */
    uint32_t gen;                  /* the device the mount belongs to */
    bool mount_tried;              /* one mount attempt per device and MSC state: never a retry every tick */
    bool msc_said;                 /* the MSC refusal / death logged for this device */
    bool timer_said;               /* "no timer" logged */
    uint64_t (*now)(void);
    uint64_t deadline;             /* of the operation in progress (0: none) */
    bool deadline_hit;
    blkdev_t *raw;                 /* msc_blkdev() at mount */
    blkdev_t timed;                /* raw behind the deadline: what the guard is given */
    lba_guard_t guard;
    fat32w_t fs;
    uint8_t sector[BLKDEV_SECTOR]; /* the guard's scratch */
    char why[FAT32W_WHY_LEN];
} f;

/* the UFL1 ring (below) */
static struct {
    volatile struct ufl1_hdr *h;
    volatile uint8_t *data;
    uint32_t data_max;
    void (*notify)(void);
    bool attached;
    uint32_t served;
} ring;

static bool has(const char *s, const char *word);
static void ring_publish_state(void);
static void ring_serve(void);

static void set_why(const char *s)
{
    size_t n = strlen(s);
    if (n >= sizeof f.why) {
        n = sizeof f.why - 1;
    }
    memcpy(f.why, s, n);
    f.why[n] = 0;
}

static void go_off(uint32_t reason, const char *why)
{
    f.mounted = false;
    f.state = 0;
    f.off = reason;
    set_why(why);
}

/* --- the deadline: the raw device behind a clock ------------------------------------------------- */

static int timed_check(void)
{
    if (f.deadline && f.now() > f.deadline) {
        f.deadline_hit = true;
        return BLKDEV_EIO;
    }
    return BLKDEV_OK;
}

static int timed_read(blkdev_t *d, uint64_t lba, uint32_t n, void *buf)
{
    (void)d;
    int rc = timed_check();
    return rc != BLKDEV_OK ? rc : f.raw->read(f.raw, lba, n, buf);
}

static int timed_write(blkdev_t *d, uint64_t lba, uint32_t n, const void *buf)
{
    (void)d;
    int rc = timed_check();
    return rc != BLKDEV_OK ? rc : f.raw->write(f.raw, lba, n, buf);
}

static int timed_flush(blkdev_t *d)
{
    (void)d;
    int rc = timed_check();
    return rc != BLKDEV_OK ? rc : blkdev_flush(f.raw);
}

static void op_begin(void)
{
    f.deadline = f.now() + OP_DEADLINE_NS;
    f.deadline_hit = false;
}

/* true when the operation ran out of time: the device is given up (MSC_DEAD until a replug) and files are off */
static bool op_end(const char *what)
{
    f.deadline = 0;
    if (!f.deadline_hit) {
        return false;
    }
    msc_give_up("too slow: 30 s were not enough for the stick's files");
    go_off(FILES_OFF_OTHER, "the device was too slow (30 s): given up");
    LOG("off: %s took more than 30 s: the device is given up until a replug\n", what);
    return true;
}

void files_init(const usb_files_config_t *cfg, uint64_t (*now_ns)(void))
{
    memset(&f, 0, sizeof f);
    f.now = now_ns;
    if (!cfg || memcmp(cfg->magic, USB_FILES_CONFIG_MAGIC, 8) != 0) {
        go_off(FILES_OFF_OTHER, "no .usb_files_config: the system was built without --files");
        LOG("off: %s\n", f.why);
        return;
    }
    memcpy(f.guid, cfg->guid, 16);
    f.enabled = true;
    go_off(FILES_OFF_NO_STICK, "waiting for the stick");
    msc_register(now_ns);
    char g[37];
    lba_guard_format_guid(f.guid, g);
    LOG("looking for the UNO-FILES partition %s on the boot stick\n", g);
}

bool files_enabled(void)
{
    return f.enabled;
}

static void refresh_state(void)
{
    if (!f.mounted) {
        return;
    }
    uint64_t free = fat32w_free_bytes(&f.fs);
    f.state = FILES_ST_READY;
    if (free < FULL_BELOW) {
        f.state |= FILES_ST_FULL;
    }
    if (f.budget_used >= FILES_BOOT_BUDGET || f.files >= FILES_BOOT_MAX_FILES) {
        f.state |= FILES_ST_BUDGET;
    }
}

/* the stick is up (MSC_READY) and nothing is mounted: arm and mount — once per device (files_tick) */
static void mount_now(void)
{
    f.raw = msc_blkdev();
    f.timed.read = timed_read;
    f.timed.write = timed_write;
    f.timed.flush = timed_flush;
    f.timed.nblocks = f.raw->nblocks;
    f.timed.ctx = NULL;
    f.gen = msc_generation();
    op_begin();
    lba_guard_init(&f.guard, &f.timed);
    if (lba_guard_arm(&f.guard, f.guid, f.sector) != 0) {
        if (!op_end("arming the guard")) {
            go_off(FILES_OFF_BAD_FS, f.guard.why);
            LOG("off: guard not armed: %s\n", f.why);
        }
        return;
    }
    int r = fat32w_mount(&f.fs, &f.guard.dev, f.guard.first, f.guard.last);
    if (r != FAT32W_OK) {
        if (!op_end("mounting")) {
            go_off(r == FAT32W_EIO ? FILES_OFF_OTHER : FILES_OFF_BAD_FS, f.fs.why);
            LOG("off: FAT32 did not mount (%d): %s\n", r, f.why);
        }
        return;
    }
    if (op_end("mounting")) {
        return;
    }
    f.mounted = true;
    f.off = FILES_OFF_NONE;
    f.why[0] = 0;
    refresh_state();
    LOG("ready: UNO-FILES LBA %lu..%lu, %u MiB, cluster %u sectors, free %u KiB%s, %s %s, budget %u MiB per boot\n",
        (unsigned long)f.guard.first, (unsigned long)f.guard.last, (unsigned)(((f.guard.last - f.guard.first + 1) * BLKDEV_SECTOR) >> 20),
        (unsigned)f.fs.spc, files_free_kib(), f.fs.fsinfo_mismatch ? " (FSInfo disagreed, counted from the FAT)" : "",
        msc_vendor(), msc_product(), FILES_BOOT_BUDGET >> 20);
}

bool files_tick(void)
{
    if (!f.enabled) {
        return false;
    }
    uint32_t state0 = f.state, off0 = f.off;
    if (f.now() == 0) {
        /* no timer: no timeout could end a command, so no command is ever started (the device stays unconfigured) */
        if (!f.timer_said) {
            f.timer_said = true;
            go_off(FILES_OFF_OTHER, "the PD has no timer: the stick's files need it for the timeouts");
            LOG("off: %s\n", f.why);
        }
        goto ring;
    }
    if (msc_attach_pending()) {
        msc_bring_up();
    }
    msc_state_t s = msc_state();
    uint32_t g = msc_generation();
    if (g != f.gen_seen) {
        /* a device came or went: whatever was mounted belonged to the old one */
        f.gen_seen = g;
        f.mount_tried = false;
        f.msc_said = false;
        if (f.mounted) {
            go_off(FILES_OFF_NO_STICK, "the stick changed");
            LOG("off: the stick changed under us (%u files written this boot)\n", f.files);
        }
    }
    if (s != f.last_msc) {
        f.last_msc = s;
        f.msc_said = false;
        f.mount_tried = false;
    }
    switch (s) {
    case MSC_READY:
        if (!f.mounted && !f.mount_tried) {
            f.mount_tried = true;   /* one attempt: a stick that is not ours is read once, not every 10 ms */
            mount_now();
        }
        break;
    case MSC_NONE:
    case MSC_ATTACHING:
        if (f.mounted || f.off != FILES_OFF_NO_STICK) {
            bool was = f.mounted;
            go_off(FILES_OFF_NO_STICK, s == MSC_NONE ? "no stick" : "stick coming up");
            if (was) {
                LOG("off: the stick is gone (%u files written this boot)\n", f.files);
            }
        }
        break;
    case MSC_REFUSED:
    case MSC_DEAD:
        if (!f.msc_said) {
            f.msc_said = true;
            const char *w = msc_why();
            bool uas4k = s == MSC_REFUSED && (has(w, "UAS") || has(w, "512"));
            go_off(uas4k ? FILES_OFF_UAS_4K : FILES_OFF_OTHER, w);
            LOG("off: %s: %s\n", s == MSC_REFUSED ? "the device is not for us" : "the class driver gave up", w);
        }
        break;
    }
ring:;
    bool changed = f.state != state0 || f.off != off0;
    if (ring.attached) {
        if (changed) {
            ring_publish_state();
            if (ring.notify) {
                ring.notify();
            }
        }
        ring_serve();
    }
    return changed;
}

/* substring test (the custom libc has no strstr) */
static bool has(const char *s, const char *word)
{
    size_t n = strlen(word);
    for (; *s; s++) {
        if (strncmp(s, word, n) == 0) {
            return true;
        }
    }
    return false;
}

static bool ext_ok(const char *ext)
{
    return ext && (strcmp(ext, "txt") == 0 || strcmp(ext, "html") == 0 || strcmp(ext, "png") == 0);
}

int files_write(const char *base, const char *ext, const uint8_t *data, uint32_t len, char final[FILES_FINAL_LEN])
{
    if (final) {
        final[0] = 0;
    }
    if (!f.enabled || !f.mounted) {
        set_why(f.enabled ? (f.why[0] ? f.why : "off") : "the system was built without --files");
        return FILES_E_OFF;
    }
    if (!base || !fat32w_name_ok(base) || !ext_ok(ext)) {
        set_why("name must be [A-Za-z0-9_-]{1,40} with .txt, .html or .png");
        return FILES_E_NAME;
    }
    if (len > FILES_FILE_MAX) {
        set_why("more than 4 MiB");
        return FILES_E_TOO_BIG;
    }
    /* the budget: whole clusters (an empty file still takes a directory entry and the work of writing it) and a count */
    uint32_t cb = f.fs.spc * BLKDEV_SECTOR;
    uint32_t cost = len == 0 ? cb : ((len + cb - 1) / cb) * cb;
    if (f.files >= FILES_BOOT_MAX_FILES) {
        set_why("the files of this boot are used up (1000)");
        refresh_state();
        return FILES_E_BUDGET;
    }
    if (cost > FILES_BOOT_BUDGET - f.budget_used) {
        set_why("the 32 MiB of this boot are used up");
        refresh_state();
        return FILES_E_BUDGET;
    }
    if (!data && len) {
        set_why("no data");
        return FILES_E_IO;
    }
    if (msc_state() != MSC_READY || msc_generation() != f.gen) {
        go_off(FILES_OFF_NO_STICK, "the stick is gone or changed");
        LOG("off: %s\n", f.why);
        return FILES_E_OFF;
    }
    op_begin();
    int r = fat32w_create(&f.fs, base, ext, data, len, fat32w_dos_date(STAMP_YEAR, STAMP_MONTH, STAMP_DAY), fat32w_dos_time(0, 0, 0), final);
    if (op_end("writing a file")) {
        f.errors++;
        return FILES_E_IO;
    }
    if (r != FAT32W_OK) {
        f.errors++;
        set_why(f.fs.why[0] ? f.fs.why : "write failed");
        LOG("write %s.%s (%u bytes) failed (%d): %s\n", base, ext, len, r, f.why);
        switch (r) {
        case FAT32W_EFULL:
        case FAT32W_EDIR:
            refresh_state();
            return FILES_E_FULL;
        case FAT32W_ENAME:
            return FILES_E_NAME;
        case FAT32W_ETOOBIG:
            return FILES_E_TOO_BIG;
        default:
            /* EIO / EFS / EREFUSED / EARG: the medium or the file system is in doubt; a pulled stick shows up as MSC_NONE
             * on the next tick, a broken file system is left alone from now on */
            if (r == FAT32W_EFS || r == FAT32W_EREFUSED) {
                go_off(FILES_OFF_BAD_FS, f.why);
                LOG("off: %s\n", f.why);
            }
            return FILES_E_IO;
        }
    }
    f.files++;
    f.budget_used += cost;
    refresh_state();
    LOG("wrote %s (%u bytes), free %u KiB, budget left %u KiB\n", final ? final : "?", len, files_free_kib(), files_budget_left() >> 10);
    return FILES_OK;
}

/* --- the UFL1 ring ---------------------------------------------------------------------------------- */

static void ring_publish_state(void)
{
    ring.h->state = f.state;
    ring.h->free_kib = files_free_kib();
    ring.h->off_reason = f.off;
}

static void ring_answer(uint32_t seq, uint32_t status, const char *name)
{
    ring_publish_state();
    ring.h->resp_status = status;
    size_t i = 0;
    for (; name && name[i] && i < UFL1_RESP_NAME - 1; i++) {
        ring.h->resp_name[i] = name[i];
    }
    for (; i < UFL1_RESP_NAME; i++) {
        ring.h->resp_name[i] = 0;
    }
    __atomic_store_n(&ring.h->resp_seq, seq, __ATOMIC_RELEASE);
    ring.served++;
    if (ring.notify) {
        ring.notify();
    }
}

void files_ring_attach(void *region, uint32_t size, void (*notify)(void))
{
    if (!f.enabled || !region || size < UFL1_HDR_SIZE) {
        LOG("ring: not attached (%s)\n", !f.enabled ? "files off" : "no region");
        return;
    }
    ring.h = (volatile struct ufl1_hdr *)region;
    ring.data = (volatile uint8_t *)region + UFL1_HDR_SIZE;
    ring.data_max = size - UFL1_HDR_SIZE < UFL1_DATA_MAX ? size - UFL1_HDR_SIZE : UFL1_DATA_MAX;
    ring.notify = notify;
    ring.attached = true;
    ring_publish_state();
    ring.h->version = UFL1_VERSION;
    __atomic_store_n(&ring.h->magic, UFL1_MAGIC, __ATOMIC_RELEASE);
    uint32_t rs = __atomic_load_n(&ring.h->req_seq, __ATOMIC_ACQUIRE);
    if (rs != ring.h->resp_seq) {
        /* a request from before our start: nobody knows what became of it */
        LOG("ring: request %u from before our start answered with error %u\n", rs, UFL1_E_IO);
        ring_answer(rs, UFL1_E_IO, "");
    }
    LOG("ring: UFL1 v%u at %p, data up to %u KiB, state 0x%x\n", UFL1_VERSION, region, ring.data_max >> 10, f.state);
    if (ring.notify) {
        ring.notify();
    }
}

bool files_ring_attached(void)
{
    return ring.attached;
}

uint32_t files_ring_served(void)
{
    return ring.served;
}

/* one request, if the broker left one: req_seq != resp_seq */
static void ring_serve(void)
{
    uint32_t rs = __atomic_load_n(&ring.h->req_seq, __ATOMIC_ACQUIRE);
    if (rs == ring.h->resp_seq) {
        return;
    }
    uint32_t type = ring.h->req_type, len = ring.h->req_len;
    char name[UFL1_REQ_NAME];
    for (size_t i = 0; i < UFL1_REQ_NAME; i++) {
        name[i] = ring.h->req_name[i];
    }
    name[UFL1_REQ_NAME - 1] = 0;
    const char *ext = type == UFL1_T_TXT ? "txt" : type == UFL1_T_HTML ? "html" : type == UFL1_T_PNG ? "png" : NULL;
    char base[FILES_NAME_MAX + 1];
    char final[FILES_FINAL_LEN];
    final[0] = 0;
    uint32_t status;
    size_t n = strlen(name), e = ext ? strlen(ext) : 0;
    if (!ext || n < e + 2 || name[n - e - 1] != '.' || strcmp(name + n - e, ext) != 0 || n - e - 1 > FILES_NAME_MAX) {
        set_why("req_name must be base.ext with the extension of req_type");
        status = UFL1_E_NAME;
    } else if (len > ring.data_max) {
        set_why("req_len is more than the ring's data");
        status = UFL1_E_TOO_BIG;
    } else {
        memcpy(base, name, n - e - 1);
        base[n - e - 1] = 0;
        status = (uint32_t)files_write(base, ext, (const uint8_t *)ring.data, len, final);
    }
    LOG("ring: request %u %s type %u %u bytes -> status %u%s%s%s%s\n", rs, name, type, len, status, final[0] ? " as " : "", final,
        status ? ": " : "", status ? f.why : "");
    ring_answer(rs, status, final);
}

uint32_t files_state(void)
{
    return f.state;
}

uint32_t files_off_reason(void)
{
    return f.off;
}

uint32_t files_free_kib(void)
{
    if (!f.mounted) {
        return 0;
    }
    uint64_t free = fat32w_free_bytes(&f.fs) >> 10;
    return free > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)free;
}

uint32_t files_budget_left(void)
{
    return FILES_BOOT_BUDGET - f.budget_used;
}

uint32_t files_written(void)
{
    return f.files;
}

const char *files_why(void)
{
    return f.why;
}

const lba_guard_t *files_guard(void)
{
    return f.guard.armed ? &f.guard : NULL;
}
