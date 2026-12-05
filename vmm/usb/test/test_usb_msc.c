/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of the mass storage class driver (usb/msc.c) and the files layer (usb/files.c) against a HOSTILE device and a
 * hostile broker (the review of 3.12, items 1–5): a model of a Bulk-Only stick behind a fake usbh.h (every transfer
 * completes from usbh_poll(), a fake clock advances with the polls), backed by the RAM disk of disk_model.h with the
 * GPT + UNO-FILES fixture of test_usb_files.c. What must hold:
 *   1. a stick that is not ours is read once per plug, not every tick;
 *   2. a data phase shorter than the CSW admits (residue 0) fails the piece: no stale sector passes as read, a short
 *      write is an error;
 *   3. a broker sending empty files is stopped by the budget: each file costs a cluster, 1000 files a boot;
 *   4. no timer → no command is ever started; a device too slow for the 30 s deadline is given up (MSC_DEAD); a device
 *      never READY is refused in bounded time;
 *   5. a replug between two ticks unmounts (the generation), a pull in the middle of a write ends it.
 *   make usb-files-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../usbh.h"
#include "../msc.h"
#include "../files.h"
#include "../files_ring.h"
#include "disk_model.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)
#define CHECK_MSG(c, ...) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* --- the disk (as test_usb_files.c) --------------------------------------------------------------- */
#define NBLOCKS (48u * 2048u)
#define ESP_FIRST 2048u
#define ESP_LAST (ESP_FIRST + 8u * 2048u - 1u)
#define FILES_FIRST (ESP_LAST + 1u)
#define FILES_LAST (FILES_FIRST + 36u * 2048u - 1u)
#define SPC 8
static uint8_t disk[NBLOCKS * BLKDEV_SECTOR];
static ramdisk_t rdisk;
static const uint8_t DISK_GUID[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static const uint8_t ESP_GUID[16] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
static uint8_t FILES_GUID[16];

static void make_disk(const char *label)
{
    memset(disk, 0, sizeof disk);
    gpt_part_t parts[2] = {
        { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" },
    };
    gpt_write(disk, NBLOCKS, DISK_GUID, parts, 2);
    char lab[11];
    memset(lab, ' ', 11);
    memcpy(lab, label, strlen(label) > 11 ? 11 : strlen(label));
    fat32_format(disk + FILES_FIRST * BLKDEV_SECTOR, FILES_LAST - FILES_FIRST + 1, SPC, lab);
    ramdisk_init(&rdisk, disk, NBLOCKS);
}

/* --- the clock ------------------------------------------------------------------------------------ */
#define MS 1000000ull
static uint64_t fake_now = 1000 * MS;   /* 1 s after boot */
static bool no_clock;

static uint64_t t_now(void)
{
    return no_clock ? 0 : fake_now;
}

/* --- the device model: a Bulk-Only stick with knobs ------------------------------------------------- */
#define DEV 1
#define EP_IN 0x81
#define EP_OUT 0x02
enum { PH_CBW, PH_DATA, PH_CSW };

static struct {
    bool present;
    int phase;
    uint8_t cdb[16];
    uint32_t tag, dlen;
    bool din;
    uint8_t status;              /* bCSWStatus of the current command */
    uint8_t key, asc;            /* the sense the device would give */
    uint8_t io[MSC_MAX_SECTORS_PER_CMD * BLKDEV_SECTOR];
    uint32_t iolen;              /* bytes of io to give on IN */
    uint32_t wlba, wn;           /* the WRITE in progress */
    uint32_t cmds;               /* CBWs seen */
    /* knobs */
    uint32_t short_in_by;        /* an IN data phase moves this many bytes less, the CSW still says residue 0 */
    uint32_t short_out_by;       /* the same for OUT: the device takes less, writes what it took, says residue 0 */
    bool tur_not_ready;          /* TEST UNIT READY: NOT READY forever */
    uint64_t delay_ns;           /* every transfer completes this much later */
    uint32_t die_at_cmd;         /* the device vanishes when this CBW arrives (0: never) */
} dv;

static struct {
    bool busy, ctl;
    uint8_t ep;
    usbh_buf_t buf;
    uint32_t len;
    usbh_cb_t cb;
    void *cookie;
    uint64_t at;
} pend;

static const usbh_class_driver_t *drv;
static uint32_t rd_be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

static void exec_cmd(void)
{
    dv.status = 0;
    dv.iolen = 0;
    switch (dv.cdb[0]) {
    case 0x12: /* INQUIRY */
        memset(dv.io, 0, 36);
        dv.io[1] = 0x80; dv.io[2] = 0x06; dv.io[3] = 0x02; dv.io[4] = 31;
        memcpy(dv.io + 8, "UNOTEST ", 8);
        memcpy(dv.io + 16, "HOSTILE STICK   ", 16);
        memcpy(dv.io + 32, "0001", 4);
        dv.iolen = 36;
        break;
    case 0x00: /* TEST UNIT READY */
        if (dv.tur_not_ready) {
            dv.status = 1; dv.key = 2; dv.asc = 0x04;
        }
        break;
    case 0x03: /* REQUEST SENSE */
        memset(dv.io, 0, 18);
        dv.io[0] = 0x70; dv.io[2] = dv.key; dv.io[7] = 10; dv.io[12] = dv.asc;
        dv.iolen = 18;
        break;
    case 0x25: /* READ CAPACITY(10) */
        be32(dv.io, (uint32_t)rdisk.nblocks - 1);
        be32(dv.io + 4, BLKDEV_SECTOR);
        dv.iolen = 8;
        break;
    case 0x28: { /* READ(10) */
        uint32_t lba = rd_be32(dv.cdb + 2), n = (dv.cdb[7] << 8) | dv.cdb[8];
        if (n > MSC_MAX_SECTORS_PER_CMD || rdisk.dev.read(&rdisk.dev, lba, n, dv.io) != BLKDEV_OK) {
            dv.status = 1; dv.key = 5; dv.asc = 0x21;
        } else {
            dv.iolen = n * BLKDEV_SECTOR;
        }
        break;
    }
    case 0x2A: /* WRITE(10): the data comes in the data phase */
        dv.wlba = rd_be32(dv.cdb + 2);
        dv.wn = (dv.cdb[7] << 8) | dv.cdb[8];
        break;
    case 0x35: /* SYNCHRONIZE CACHE(10) */
        break;
    default:
        dv.status = 1; dv.key = 5; dv.asc = 0x20;
    }
}

/* the pending transfer completes now */
static void complete(void)
{
    pend.busy = false;
    usbh_cb_t cb = pend.cb;
    void *cookie = pend.cookie;
    uint8_t *b = pend.buf.vaddr;
    if (!dv.present) {
        cb(cookie, USBH_DISCONNECTED, 0);
        return;
    }
    if (pend.ctl) {
        dv.phase = PH_CBW;   /* a class reset */
        cb(cookie, USBH_OK, 0);
        return;
    }
    if (pend.ep == EP_OUT) {
        if (dv.phase == PH_CBW) {
            if (pend.len != 31 || memcmp(b, "USBC", 4) != 0) {
                cb(cookie, USBH_STALL, 0);
                return;
            }
            dv.cmds++;
            if (dv.die_at_cmd && dv.cmds == dv.die_at_cmd) {
                dv.present = false;
                cb(cookie, USBH_DISCONNECTED, 0);
                drv->disconnected(DEV);
                return;
            }
            dv.tag = b[4] | (b[5] << 8) | ((uint32_t)b[6] << 16) | ((uint32_t)b[7] << 24);
            dv.dlen = b[8] | (b[9] << 8) | ((uint32_t)b[10] << 16) | ((uint32_t)b[11] << 24);
            dv.din = (b[12] & 0x80) != 0;
            memcpy(dv.cdb, b + 15, 16);
            exec_cmd();
            dv.phase = dv.dlen ? PH_DATA : PH_CSW;
            cb(cookie, USBH_OK, 31);
            return;
        }
        if (dv.phase == PH_DATA && !dv.din) {
            uint32_t n = pend.len < dv.dlen ? pend.len : dv.dlen;
            uint32_t act = dv.cdb[0] == 0x2A && n > dv.short_out_by ? n - dv.short_out_by : dv.cdb[0] == 0x2A ? 0 : n;
            if (dv.cdb[0] == 0x2A && act >= BLKDEV_SECTOR) {
                rdisk.dev.write(&rdisk.dev, dv.wlba, act / BLKDEV_SECTOR, b);
            }
            dv.phase = PH_CSW;
            cb(cookie, USBH_OK, act);
            return;
        }
        cb(cookie, USBH_STALL, 0);
        return;
    }
    /* IN */
    if (dv.phase == PH_DATA && dv.din) {
        uint32_t n = pend.len < dv.iolen ? pend.len : dv.iolen;
        uint32_t act = dv.cdb[0] == 0x28 && n > dv.short_in_by ? n - dv.short_in_by : dv.cdb[0] == 0x28 ? 0 : n;
        memcpy(b, dv.io, act);
        dv.phase = PH_CSW;
        cb(cookie, USBH_OK, act);
        return;
    }
    if (dv.phase == PH_CSW) {
        memcpy(b, "USBS", 4);
        b[4] = dv.tag; b[5] = dv.tag >> 8; b[6] = dv.tag >> 16; b[7] = dv.tag >> 24;
        memset(b + 8, 0, 4);   /* residue 0, whatever the data phase moved: the hostile part */
        b[12] = dv.status;
        dv.phase = PH_CBW;
        cb(cookie, USBH_OK, 13);
        return;
    }
    cb(cookie, USBH_STALL, 0);
}

/* --- the fake host --------------------------------------------------------------------------------- */
static uint32_t polls;

void usbh_poll(void)
{
    polls++;
    fake_now += 1 * MS;
    if (pend.busy && fake_now >= pend.at) {
        complete();
    }
}

bool usbh_polling(void) { return true; }

int usbh_bulk(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, uint32_t flags, usbh_cb_t cb, void *cookie)
{
    (void)flags;
    if (dev != DEV || !dv.present) {
        return USBH_INVALID;
    }
    if (pend.busy) {
        return USBH_NO_RESOURCES;
    }
    pend = (typeof(pend)){ .busy = true, .ep = ep, .buf = data, .len = len, .cb = cb, .cookie = cookie, .at = fake_now + dv.delay_ns };
    return USBH_OK;
}

int usbh_control(usbh_dev_t dev, const usb_setup_t *setup, usbh_buf_t data, usbh_cb_t cb, void *cookie)
{
    (void)setup; (void)data;
    if (dev != DEV || !dv.present) {
        return USBH_INVALID;
    }
    pend = (typeof(pend)){ .busy = true, .ctl = true, .cb = cb, .cookie = cookie, .at = fake_now + dv.delay_ns };
    return USBH_OK;
}

int usbh_clear_halt(usbh_dev_t dev, uint8_t ep, usbh_cb_t cb, void *cookie)
{
    (void)ep;
    if (dev != DEV || !dv.present) {
        return USBH_INVALID;
    }
    pend = (typeof(pend)){ .busy = true, .ctl = true, .cb = cb, .cookie = cookie, .at = fake_now + dv.delay_ns };
    return USBH_OK;
}

int usbh_cancel(usbh_dev_t dev, uint8_t ep)
{
    (void)dev; (void)ep;
    if (pend.busy) {
        pend.busy = false;
        pend.cb(pend.cookie, USBH_CANCELLED, 0);
    }
    return USBH_OK;
}

int usbh_set_configuration(usbh_dev_t dev, uint8_t value, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)value;
    cb(cookie, USBH_OK, 0);
    return USBH_OK;
}

int usbh_set_interface(usbh_dev_t dev, uint8_t iface, uint8_t alt, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)iface; (void)alt;
    cb(cookie, USBH_OK, 0);
    return USBH_OK;
}

uint16_t usbh_ep_max_packet(usbh_dev_t dev, uint8_t ep) { (void)dev; (void)ep; return 512; }
uint8_t usbh_dev_speed(usbh_dev_t dev) { (void)dev; return USBH_SPEED_HIGH; }
usbh_buf_t usbh_dma_alloc(size_t size) { usbh_buf_t b = { calloc(1, size), 0 }; b.paddr = (uintptr_t)b.vaddr; return b; }
void usbh_dma_free(usbh_buf_t buf, size_t size) { (void)size; free(buf.vaddr); }
int usbh_register_class(const usbh_class_driver_t *d) { drv = d; return 0; }

/* plug a stick: the descriptors of a 08/06/50 interface with bulk IN 0x81 and OUT 0x02 */
static void plug(void)
{
    static const uint8_t dd[18] = { 18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x81, 0x07, 0x40, 0x55, 0x00, 0x01, 1, 2, 3, 1 };
    static const uint8_t cfg[32] = {
        9, 2, 32, 0, 1, 1, 0, 0x80, 50,
        9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0,
        7, 5, 0x81, 2, 0x00, 0x02, 0,
        7, 5, 0x02, 2, 0x00, 0x02, 0,
    };
    const uint8_t *cfgs[1] = { cfg };
    uint16_t lens[1] = { 32 };
    memset(&dv.phase, 0, sizeof dv - offsetof(typeof(dv), phase)); /* phase.. knobs reset; present set below */
    dv.present = true;
    pend.busy = false;
    CHECK(drv->probe(DEV, dd, cfgs, lens, 1));
}

static void unplug(void)
{
    dv.present = false;
    if (pend.busy) {
        complete();
    }
    drv->disconnected(DEV);
}

/* the PD's tick: poll, then the files layer; 10 ms apart */
static void tick(void)
{
    fake_now += 9 * MS;
    usbh_poll();
    files_tick();
}

static void ticks(unsigned n)
{
    for (unsigned i = 0; i < n; i++) {
        tick();
    }
}

static bool ready_within(unsigned max_ticks)
{
    for (unsigned i = 0; i < max_ticks; i++) {
        tick();
        if (files_state() & FILES_ST_READY) {
            return true;
        }
    }
    return false;
}

static usb_files_config_t cfg;
static unsigned notifies;
static void notify(void) { notifies++; }

static void fresh(const char *label)
{
    make_disk(label);
    no_clock = false;
    files_init(&cfg, t_now);
}

/* --- the tests -------------------------------------------------------------------------------------- */

/* item 1: one mount attempt per plug */
static void test_mount_once(void)
{
    fresh("NOT-OURS");
    plug();
    ticks(20);
    CHECK(msc_state() == MSC_READY);
    CHECK_MSG(files_off_reason() == FILES_OFF_BAD_FS, "off %u: %s", files_off_reason(), files_why());
    uint32_t reads = msc_stats()->reads, cmds = msc_stats()->commands;
    ticks(500);   /* 5 s of ticks */
    CHECK_MSG(msc_stats()->reads == reads && msc_stats()->commands == cmds, "reads %u → %u, commands %u → %u: the mount is retried",
              reads, msc_stats()->reads, cmds, msc_stats()->commands);
    printf("  not ours: %u reads for the one attempt, none in the 500 ticks after\n", reads);
    /* a replug: one more attempt, then quiet again */
    unplug();
    ticks(2);
    CHECK(files_off_reason() == FILES_OFF_NO_STICK);
    plug();
    ticks(20);
    CHECK(msc_stats()->reads > reads);
    reads = msc_stats()->reads;
    ticks(200);
    CHECK(msc_stats()->reads == reads);
    unplug();
    /* and a stick that is ours mounts */
    fresh("UNO-FILES");
    plug();
    CHECK(ready_within(50));
    CHECK(files_off_reason() == FILES_OFF_NONE);
    unplug();
    ticks(2);
    CHECK(files_state() == 0 && files_off_reason() == FILES_OFF_NO_STICK);
}

/* item 2: a short data phase with a clean CSW */
static void test_short_data(void)
{
    fresh("UNO-FILES");
    plug();
    dv.short_in_by = 512;   /* every READ(10) is one sector short */
    ticks(30);
    CHECK(msc_state() == MSC_READY);
    CHECK_MSG(!(files_state() & FILES_ST_READY) && files_off_reason() == FILES_OFF_BAD_FS, "state 0x%x off %u: %s", files_state(),
              files_off_reason(), files_why());
    printf("  short reads: %s\n", files_why());
    /* the block device itself: a read is an error, and the buffer is not the previous command's data */
    uint8_t buf[BLKDEV_SECTOR];
    memset(buf, 0xAB, sizeof buf);
    CHECK(msc_blkdev() != NULL && msc_blkdev()->read(msc_blkdev(), 1, 1, buf) == BLKDEV_EIO);
    CHECK(buf[0] == 0xAB);
    unplug();
    /* short writes: the mount is fine, a file is refused with an I/O error and the volume stays consistent */
    fresh("UNO-FILES");
    plug();
    CHECK(ready_within(50));
    dv.short_out_by = 512;
    char fn[FILES_FINAL_LEN];
    static uint8_t data[20000];
    memset(data, 'w', sizeof data);
    int rc = files_write("short", "txt", data, sizeof data, fn);
    CHECK_MSG(rc == FILES_E_IO, "rc %d %s", rc, files_why());
    dv.short_out_by = 0;
    CHECK(fat_copies_agree(&rdisk.dev, FILES_FIRST) == 1);
    static fat_file_t files[16];
    CHECK(fat_list_root(&rdisk.dev, FILES_FIRST, files, 16) == 0);
    CHECK(fat_count_free(&rdisk.dev, FILES_FIRST) == (long)(files_free_kib() / (SPC * BLKDEV_SECTOR / 1024)));
    rc = files_write("good", "txt", data, sizeof data, fn);
    CHECK_MSG(rc == FILES_OK, "rc %d %s", rc, files_why());
    CHECK(fat_list_root(&rdisk.dev, FILES_FIRST, files, 16) == 1 && strcmp(files[0].name, "good.txt") == 0);
    unplug();
}

/* item 3: a broker that sends empty files */
static uint8_t region[UFL1_HDR_SIZE + 65536];

static void test_budget(void)
{
    fresh("UNO-FILES");
    memset(region, 0, sizeof region);
    files_ring_attach(region, sizeof region, notify);
    plug();
    CHECK(ready_within(50));
    volatile struct ufl1_hdr *h = (volatile struct ufl1_hdr *)region;
    CHECK(h->magic == UFL1_MAGIC && (h->state & UFL1_ST_READY));
    uint32_t budget0 = files_budget_left();
    uint32_t cluster = SPC * BLKDEV_SECTOR;
    unsigned ok = 0, budget_refusals = 0;
    for (uint32_t seq = 1; seq <= FILES_BOOT_MAX_FILES + 3; seq++) {
        h->req_type = UFL1_T_TXT;
        h->req_len = seq % 2;   /* 0 and 1 byte: both must cost a cluster */
        snprintf((char *)h->req_name, UFL1_REQ_NAME, "e%u.txt", seq);
        __atomic_store_n(&h->req_seq, seq, __ATOMIC_RELEASE);
        tick();
        CHECK(h->resp_seq == seq);
        if (h->resp_status == UFL1_OK) {
            ok++;
        } else if (h->resp_status == UFL1_E_BUDGET) {
            budget_refusals++;
        } else {
            CHECK_MSG(false, "request %u: status %u %s", seq, h->resp_status, files_why());
            break;
        }
    }
    CHECK_MSG(ok == FILES_BOOT_MAX_FILES && budget_refusals == 3, "%u written, %u refused by the budget", ok, budget_refusals);
    CHECK(files_written() == FILES_BOOT_MAX_FILES);
    CHECK_MSG(budget0 - files_budget_left() == FILES_BOOT_MAX_FILES * cluster, "budget used %u, want %u", budget0 - files_budget_left(),
              FILES_BOOT_MAX_FILES * cluster);
    CHECK((files_state() & FILES_ST_BUDGET) && (h->state & UFL1_ST_BUDGET));
    printf("  %u empty files: budget %u KiB used, then status %u (E_BUDGET); %u ring notifies\n", ok, (budget0 - files_budget_left()) >> 10,
           UFL1_E_BUDGET, notifies);
    unplug();
    /* and bytes: a file costs whole clusters (4 KiB + 1 B → 8 KiB) */
    fresh("UNO-FILES");
    plug();
    CHECK(ready_within(50));
    static uint8_t data[4097];
    char fn[FILES_FINAL_LEN];
    budget0 = files_budget_left();
    CHECK(files_write("b", "txt", data, sizeof data, fn) == FILES_OK);
    CHECK_MSG(budget0 - files_budget_left() == 2 * cluster, "4097 bytes cost %u", budget0 - files_budget_left());
    unplug();
}

/* item 4: no timer, a slow device, a device never ready */
static void test_deadlines(void)
{
    /* no clock: nothing is ever sent to the device */
    fresh("UNO-FILES");
    no_clock = true;
    plug();
    uint32_t cmds = msc_stats()->commands;
    ticks(100);
    CHECK_MSG(msc_stats()->commands == cmds, "%u commands without a timer", msc_stats()->commands - cmds);
    CHECK(msc_state() == MSC_ATTACHING && msc_blkdev() == NULL);
    CHECK_MSG(files_off_reason() == FILES_OFF_OTHER, "off %u: %s", files_off_reason(), files_why());
    printf("  no timer: %s\n", files_why());
    /* the clock appears: the stick comes up */
    no_clock = false;
    CHECK(ready_within(50));
    unplug();

    /* a slow device: 400 ms per transfer; the mount (dozens of reads) runs into the 30 s deadline */
    fresh("UNO-FILES");
    plug();
    dv.delay_ns = 400 * MS;
    uint64_t t0 = fake_now;
    for (unsigned i = 0; i < 2000 && msc_state() != MSC_DEAD; i++) {
        tick();
    }
    uint64_t took = fake_now - t0;
    CHECK_MSG(msc_state() == MSC_DEAD, "state %u after %llu ms", msc_state(), (unsigned long long)(took / MS));
    CHECK_MSG(files_off_reason() == FILES_OFF_OTHER && !(files_state() & FILES_ST_READY), "off %u: %s", files_off_reason(), files_why());
    CHECK_MSG(took < 60000 * MS, "%llu ms", (unsigned long long)(took / MS));
    printf("  slow mount: given up after %llu ms: %s\n", (unsigned long long)(took / MS), files_why());
    cmds = msc_stats()->commands;
    ticks(100);
    CHECK(msc_stats()->commands == cmds); /* dead: nothing more */
    unplug();

    /* a slow device after the mount: a 4 MiB file is 256 WRITE(10)s — the deadline ends it */
    fresh("UNO-FILES");
    plug();
    CHECK(ready_within(50));
    dv.delay_ns = 400 * MS;
    static uint8_t big[FILES_FILE_MAX];
    char fn[FILES_FINAL_LEN];
    t0 = fake_now;
    int rc = files_write("big", "png", big, sizeof big, fn);
    took = fake_now - t0;
    CHECK_MSG(rc == FILES_E_IO && msc_state() == MSC_DEAD, "rc %d state %u", rc, msc_state());
    CHECK_MSG(took >= 30000 * MS && took < 45000 * MS, "%llu ms", (unsigned long long)(took / MS));
    printf("  slow write: given up after %llu ms, %u sectors written\n", (unsigned long long)(took / MS), msc_stats()->sectors_written);
    ticks(2);
    CHECK(files_off_reason() == FILES_OFF_OTHER);
    unplug();

    /* never READY: refused after the 10 s of retries, in bounded time */
    fresh("UNO-FILES");
    plug();
    dv.tur_not_ready = true;
    t0 = fake_now;
    polls = 0;
    ticks(5);
    took = fake_now - t0;
    CHECK_MSG(msc_state() == MSC_REFUSED, "state %u", msc_state());
    CHECK_MSG(took < 15000 * MS, "%llu ms", (unsigned long long)(took / MS));
    CHECK(files_off_reason() == FILES_OFF_OTHER);
    printf("  never ready: refused after %llu ms, %u polls: %s\n", (unsigned long long)(took / MS), polls, msc_why());
    unplug();
}

/* item 5: the generation */
static void test_generation(void)
{
    fresh("UNO-FILES");
    plug();
    CHECK(ready_within(50));
    uint32_t g1 = msc_generation();
    /* a replug between two ticks: the layer must notice, even though MSC_NONE was never seen — the old mount is dropped
     * and the new stick is brought up and mounted afresh (a full GPT + FAT read again) */
    uint32_t reads = msc_stats()->reads;
    unplug();
    plug();
    CHECK(msc_generation() == g1 + 2 && msc_state() == MSC_ATTACHING);
    CHECK(ready_within(50));
    CHECK_MSG(msc_stats()->reads >= reads + 40, "only %u reads: no fresh mount after the replug", msc_stats()->reads - reads);
    printf("  replug between ticks: remounted with %u reads\n", msc_stats()->reads - reads);
    /* a pull in the middle of a file: the write ends with an error, the layer is off on the next tick */
    static uint8_t data[200000];
    char fn[FILES_FINAL_LEN];
    dv.die_at_cmd = dv.cmds + 6;   /* inside the data writes of the file */
    int rc = files_write("mid", "txt", data, sizeof data, fn);
    CHECK_MSG(rc == FILES_E_IO, "rc %d %s", rc, files_why());
    CHECK(msc_state() == MSC_NONE && msc_blkdev() == NULL);
    tick();
    CHECK(files_off_reason() == FILES_OFF_NO_STICK && files_state() == 0);
    /* a file while the layer thinks it is mounted but the device changed: refused before any command */
    plug();
    CHECK(ready_within(50));
    unplug();
    plug();
    uint32_t cmds = msc_stats()->commands;
    rc = files_write("gone", "txt", data, 100, fn);
    CHECK_MSG(rc == FILES_E_OFF, "rc %d %s", rc, files_why());
    CHECK(msc_stats()->commands == cmds);
    printf("  write after a silent replug: %s\n", files_why());
    unplug();
}

int main(void)
{
    CHECK(lba_guard_parse_guid("6067c6df-38b8-446b-a008-58b531441fa8", FILES_GUID) == 0);
    memcpy(cfg.magic, USB_FILES_CONFIG_MAGIC, 8);
    memcpy(cfg.guid, FILES_GUID, 16);
    cfg.broker_ch = 0xFF;
    printf("item 1: one mount attempt per plug\n");
    test_mount_once();
    printf("item 2: a short data phase behind a clean CSW\n");
    test_short_data();
    printf("item 3: the budget against empty files\n");
    test_budget();
    printf("item 4: no timer, a slow device, a device never ready\n");
    test_deadlines();
    printf("item 5: the device generation\n");
    test_generation();
    printf("%s: %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails ? 1 : 0;
}
