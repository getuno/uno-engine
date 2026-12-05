/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * msc.c — USB mass storage, Bulk-Only Transport, as a synchronous block device (usb/msc.h). Specifications used:
 * USB MSC Bulk-Only Transport 1.0 (CBW §5.1, CSW §5.2, reset recovery §5.3.4, the thirteen cases §6.7), USB MSC
 * Overview 1.4 (class 08, subclass 06 SCSI transparent, protocol 50 BOT / 62 UAS), SPC-4 (INQUIRY, TEST UNIT READY,
 * REQUEST SENSE, fixed sense data), SBC-3 (READ CAPACITY(10), READ(10), WRITE(10), SYNCHRONIZE CACHE(10)).
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sddf/util/printf.h>
#include "usbh.h"
#include "msc.h"

#define LOG(...) sddf_printf("MSC|" __VA_ARGS__)

#define NS_PER_MS 1000000ull
#define T_CMD_NS (3000ull * NS_PER_MS)       /* a CBW out or a CSW in */
#define T_DATA_NS (10000ull * NS_PER_MS)     /* a data phase of up to 16 KiB (a stick erasing before a write) */
#define T_CTRL_NS (2000ull * NS_PER_MS)      /* class reset, Clear Feature */
#define T_CANCEL_NS (500ull * NS_PER_MS)     /* the cancel's own completion */
#define T_READY_NS (10000ull * NS_PER_MS)    /* TEST UNIT READY retries at bring-up */
#define T_RETRY_NS (100ull * NS_PER_MS)
#define RETRY_POLLS_MAX 100000u              /* the retry pause is bounded by polls too, should the clock stand still */

#define CBW_LEN 31
#define CSW_LEN 13
#define SENSE_LEN 18
#define DATA_BUF (MSC_MAX_SECTORS_PER_CMD * BLKDEV_SECTOR)

/* BOT class requests (BOT 1.0 §3) */
#define BOT_REQ_RESET 0xFF
#define BOT_REQ_GET_MAX_LUN 0xFE

/* SCSI operation codes */
#define OP_TEST_UNIT_READY 0x00
#define OP_REQUEST_SENSE 0x03
#define OP_INQUIRY 0x12
#define OP_READ_CAPACITY_10 0x25
#define OP_READ_10 0x28
#define OP_WRITE_10 0x2A
#define OP_SYNCHRONIZE_CACHE_10 0x35

enum dir { DIR_NONE, DIR_IN, DIR_OUT };
enum { CMD_OK = 0, CMD_CHECK = 1, CMD_FAILED = -1 };   /* scsi(): passed, CHECK CONDITION (sense filled), transport failed */
#define XFER_TIMEOUT (-100)                             /* bulk_sync(): no completion in time (not a usbh_status) */

static struct {
    usbh_dev_t dev;
    uint8_t iface, alt, ep_in, ep_out, speed, cfg_value;
    msc_state_t state;
    uint32_t gen;                  /* +1 at every probe() that takes a device and every disconnected(): the users of
                                    * msc_blkdev() remember it and stop when it changed under them */
    bool attach_pending;
    bool in_bring_up;              /* msc_bring_up() runs: its INQUIRY / TUR / READ CAPACITY are the only commands
                                    * allowed while MSC_ATTACHING */
    bool bufs;                     /* DMA buffers allocated (kept across replugs) */
    usbh_buf_t cbw, csw, data, sense, ctl;
    uint32_t tag;
    uint32_t nblocks;              /* READ CAPACITY: last LBA + 1 */
    uint32_t block_len;
    uint8_t sense_key, asc, ascq;  /* the last REQUEST SENSE */
    bool in_sense;                 /* REQUEST SENSE in progress: no nested one */
    bool in_sync;                  /* a command spins: a nested call (from a callback) is refused */
    bool sync_cache_unsupported;   /* the device answered SYNCHRONIZE CACHE with ILLEGAL REQUEST: treated as done */
    char vendor[9], product[17];
    char why[MSC_WHY_LEN];
    blkdev_t blk;
    msc_stats_t stats;
} m;

static uint64_t (*now_ns)(void);

/* --- small helpers ---------------------------------------------------------------------------------- */
static void set_why(const char *a, const char *b, uint32_t n1, uint32_t n2)
{
    /* why = a + b (+ " " + hex n1 + "/" + hex n2 when a starts with '#'): no snprintf in the PD */
    size_t i = 0;
    bool nums = a[0] == '#';
    if (nums) {
        a++;
    }
    while (*a && i < MSC_WHY_LEN - 1) {
        m.why[i++] = *a++;
    }
    while (b && *b && i < MSC_WHY_LEN - 1) {
        m.why[i++] = *b++;
    }
    if (nums) {
        static const char hex[] = "0123456789abcdef";
        const char *sep = " 0x";
        while (*sep && i < MSC_WHY_LEN - 1) {
            m.why[i++] = *sep++;
        }
        for (int s = 28; s >= 0 && i < MSC_WHY_LEN - 1; s -= 4) {
            if (s == 0 || (n1 >> s)) {
                m.why[i++] = hex[(n1 >> s) & 0xF];
            }
        }
        if (i < MSC_WHY_LEN - 1) {
            m.why[i++] = '/';
        }
        for (int s = 28; s >= 0 && i < MSC_WHY_LEN - 1; s -= 4) {
            if (s == 0 || (n2 >> s)) {
                m.why[i++] = hex[(n2 >> s) & 0xF];
            }
        }
    }
    m.why[i] = 0;
}

static void give_up(const char *what)
{
    if (!m.dev) {
        return;   /* the device went away under the command (disconnected() ran from usbh_poll): MSC_NONE, not DEAD */
    }
    if (m.state != MSC_DEAD) {
        set_why(what, "", 0, 0);
        LOG("gave up on dev %u: %s (commands %u, stalls %u, resets %u, timeouts %u)\n", m.dev, m.why, m.stats.commands,
            m.stats.stalls, m.stats.resets, m.stats.timeouts);
        m.state = MSC_DEAD;
    }
}

static void be32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* --- the synchronous core: spin on the polled host ------------------------------------------------- */
static struct {
    volatile bool done;
    int status;
    uint32_t actual;
} sw;

static void sync_cb(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    sw.status = status;
    sw.actual = actual;
    sw.done = true;
}

/* Waits for sw.done; false on timeout (the transfer is then cancelled). */
static bool spin(uint64_t timeout_ns, uint8_t ep_to_cancel)
{
    uint64_t deadline = now_ns() + timeout_ns;
    while (!sw.done) {
        usbh_poll();
        if (!sw.done && now_ns() > deadline) {
            m.stats.timeouts++;
            if (m.dev && ep_to_cancel) {
                usbh_cancel(m.dev, ep_to_cancel);
                uint64_t d2 = now_ns() + T_CANCEL_NS;
                while (!sw.done && now_ns() < d2) {
                    usbh_poll();
                }
            }
            return false;
        }
    }
    return true;
}

static int bulk_sync(uint8_t ep, usbh_buf_t buf, uint32_t len, uint32_t *actual, uint64_t timeout_ns)
{
    if (!m.dev) {
        return USBH_DISCONNECTED;
    }
    sw.done = false;
    int r = usbh_bulk(m.dev, ep, buf, len, 0, sync_cb, NULL);
    if (r != USBH_OK) {
        return r;
    }
    if (!spin(timeout_ns, ep)) {
        return XFER_TIMEOUT;
    }
    if (actual) {
        *actual = sw.actual;
    }
    return sw.status;
}

static int control_sync(const usb_setup_t *setup, usbh_buf_t buf, uint64_t timeout_ns)
{
    if (!m.dev) {
        return USBH_DISCONNECTED;
    }
    sw.done = false;
    int r = usbh_control(m.dev, setup, buf, sync_cb, NULL);
    if (r != USBH_OK) {
        return r;
    }
    if (!spin(timeout_ns, 0)) {
        return XFER_TIMEOUT;
    }
    return sw.status;
}

static int clear_halt_sync(uint8_t ep)
{
    if (!m.dev) {
        return USBH_DISCONNECTED;
    }
    sw.done = false;
    int r = usbh_clear_halt(m.dev, ep, sync_cb, NULL);
    if (r != USBH_OK) {
        return r;
    }
    if (!spin(T_CTRL_NS, 0)) {
        return XFER_TIMEOUT;
    }
    return sw.status;
}

/* BOT 1.0 §5.3.4: Bulk-Only Mass Storage Reset, then Clear Feature HALT on the bulk IN and the bulk OUT endpoint */
static bool reset_recovery(const char *because)
{
    m.stats.resets++;
    LOG("dev %u: reset recovery (%s)\n", m.dev, because);
    usb_setup_t st = { .bmRequestType = USB_TYPE_CLASS | USB_RECIP_INTERFACE, .bRequest = BOT_REQ_RESET, .wValue = 0,
                       .wIndex = m.iface, .wLength = 0 };
    usbh_buf_t none = { 0 };
    int r = control_sync(&st, none, T_CTRL_NS);
    if (r != USBH_OK) {
        set_why("#reset recovery: class reset failed, status", "", (uint32_t)r, 0);
        give_up(m.why);
        return false;
    }
    if (clear_halt_sync(m.ep_in) != USBH_OK || clear_halt_sync(m.ep_out) != USBH_OK) {
        give_up("reset recovery: Clear Feature HALT failed");
        return false;
    }
    return true;
}

/* --- one BOT command ------------------------------------------------------------------------------- */
static int request_sense(void);

/* CBW out, data phase (if any), CSW in. residue: dCSWDataResidue. CMD_OK / CMD_CHECK / CMD_FAILED. */
static int scsi(const uint8_t *cdb, uint8_t cdb_len, enum dir dir, usbh_buf_t data, uint32_t len, uint32_t *actual_out)
{
    /* only a device that is READY, or the bring-up's own commands while ATTACHING: nothing in NONE / REFUSED / DEAD,
     * nothing on a device that is still being configured */
    if (!m.dev || !(m.state == MSC_READY || (m.state == MSC_ATTACHING && m.in_bring_up))) {
        return CMD_FAILED;
    }
    if (now_ns() == 0) {
        /* no clock: no timeout would ever fire, a stuck device would hang the PD */
        give_up("the PD has no timer: the stick's files need it for the timeouts");
        return CMD_FAILED;
    }
    if (!usbh_polling()) {
        give_up("the host is interrupt-driven: a synchronous command needs the polled host (USB_IRQ=none)");
        return CMD_FAILED;
    }
    if (m.in_sync) {
        LOG("dev %u: a command from inside a callback refused (top level only)\n", m.dev);
        return CMD_FAILED;
    }
    m.in_sync = true;
    m.stats.commands++;
    uint8_t *b = m.cbw.vaddr;
    memset(b, 0, CBW_LEN);
    b[0] = 'U'; b[1] = 'S'; b[2] = 'B'; b[3] = 'C';          /* dCBWSignature */
    uint32_t tag = ++m.tag;
    b[4] = tag; b[5] = tag >> 8; b[6] = tag >> 16; b[7] = tag >> 24;   /* dCBWTag, little endian */
    b[8] = len; b[9] = len >> 8; b[10] = len >> 16; b[11] = len >> 24; /* dCBWDataTransferLength */
    b[12] = dir == DIR_IN ? 0x80 : 0x00;                     /* bmCBWFlags */
    b[13] = 0;                                               /* bCBWLUN */
    b[14] = cdb_len;                                         /* bCBWCBLength */
    memcpy(b + 15, cdb, cdb_len);
    int rc = CMD_FAILED;
    uint32_t act = 0;

    int r = bulk_sync(m.ep_out, m.cbw, CBW_LEN, &act, T_CMD_NS);
    if (r == USBH_STALL) {
        /* §6.6.1: the device did not accept the CBW — recovery; the command did not happen */
        m.stats.stalls++;
        reset_recovery("CBW stalled");
        goto out;
    }
    if (r != USBH_OK || act != CBW_LEN) {
        set_why("#CBW out failed: status/actual", "", (uint32_t)r, act);
        give_up(m.why);
        goto out;
    }

    uint32_t data_act = 0;
    if (len) {
        r = bulk_sync(dir == DIR_IN ? m.ep_in : m.ep_out, data, len, &data_act, T_DATA_NS);
        if (r == USBH_STALL) {
            /* §6.7.2 case 4/5 (IN) and §6.7.3 case 9/11 (OUT): the device ended the data phase early — clear the
             * halt and read the CSW, which says how much was done */
            m.stats.stalls++;
            if (clear_halt_sync(dir == DIR_IN ? m.ep_in : m.ep_out) != USBH_OK) {
                give_up("Clear Feature HALT after a stalled data phase failed");
                goto out;
            }
        } else if (r != USBH_OK) {
            set_why("#data phase failed: status/actual", "", (uint32_t)r, data_act);
            give_up(m.why);
            goto out;
        }
    }

    r = bulk_sync(m.ep_in, m.csw, CSW_LEN, &act, T_CMD_NS);
    if (r == USBH_STALL) {
        /* §6.7: a stalled CSW is cleared and the CSW read again, once */
        m.stats.stalls++;
        if (clear_halt_sync(m.ep_in) != USBH_OK) {
            give_up("Clear Feature HALT before the CSW retry failed");
            goto out;
        }
        r = bulk_sync(m.ep_in, m.csw, CSW_LEN, &act, T_CMD_NS);
        if (r == USBH_STALL) {
            m.stats.stalls++;
            reset_recovery("CSW stalled twice");
            goto out;
        }
    }
    if (r != USBH_OK) {
        set_why("#CSW in failed: status/actual", "", (uint32_t)r, act);
        give_up(m.why);
        goto out;
    }
    const uint8_t *c = m.csw.vaddr;
    if (act != CSW_LEN || c[0] != 'U' || c[1] != 'S' || c[2] != 'B' || c[3] != 'S'
        || (uint32_t)(c[4] | (c[5] << 8) | (c[6] << 16) | (c[7] << 24)) != tag) {
        /* §6.3: not a valid and meaningful CSW → reset recovery */
        reset_recovery("CSW invalid (signature/tag/length)");
        goto out;
    }
    uint32_t residue = (uint32_t)(c[8] | (c[9] << 8) | (c[10] << 16) | (c[11] << 24));
    switch (c[12]) {
    case 0x00:   /* command passed */
        if (actual_out) {
            /* what was really moved: never more than the data phase carried, never more than the CSW admits (a device
             * that ends the data phase short and still reports residue 0 gets the short count, so the caller sees it;
             * a residue beyond the request is nonsense and counts as nothing transferred) */
            uint32_t by_csw = residue <= len ? len - residue : 0;
            *actual_out = data_act < by_csw ? data_act : by_csw;
        }
        rc = CMD_OK;
        break;
    case 0x01:   /* command failed: ask why */
        m.stats.check_conditions++;
        if (!m.in_sense) {
            m.in_sync = false;
            request_sense();
            m.in_sync = true;
        }
        rc = CMD_CHECK;
        break;
    default:     /* 0x02 phase error, or reserved */
        reset_recovery(c[12] == 0x02 ? "phase error" : "reserved CSW status");
        break;
    }
out:
    m.in_sync = false;
    return rc;
}

static int request_sense(void)
{
    uint8_t cdb[6] = { OP_REQUEST_SENSE, 0, 0, 0, SENSE_LEN, 0 };
    m.in_sense = true;
    m.sense_key = m.asc = m.ascq = 0;
    uint32_t act = 0;
    int rc = scsi(cdb, 6, DIR_IN, m.sense, SENSE_LEN, &act);
    m.in_sense = false;
    if (rc == CMD_OK && act >= 14) {
        const uint8_t *s = m.sense.vaddr;
        m.sense_key = s[2] & 0x0F;   /* fixed format (response code 0x70/0x71) */
        m.asc = s[12];
        m.ascq = s[13];
    }
    return rc;
}

/* --- the block device ------------------------------------------------------------------------------ */
static int rw(uint64_t lba, uint32_t n, void *buf, bool write)
{
    if (m.state != MSC_READY) {
        return BLKDEV_EIO;
    }
    if (n == 0 || lba >= m.nblocks || n > m.nblocks - lba) {
        return BLKDEV_ERANGE;
    }
    uint32_t gen = m.gen;
    uint8_t *p = buf;
    while (n) {
        /* every piece: still the same device, still ready (a pull or a replug shows up in usbh_poll() while a command
         * spins; the rest of the transfer must not go to another stick) */
        if (m.state != MSC_READY || m.gen != gen) {
            return BLKDEV_EIO;
        }
        uint32_t k = n > MSC_MAX_SECTORS_PER_CMD ? MSC_MAX_SECTORS_PER_CMD : n;
        uint32_t bytes = k * BLKDEV_SECTOR;
        uint8_t cdb[10] = { write ? OP_WRITE_10 : OP_READ_10, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        be32(cdb + 2, (uint32_t)lba);
        cdb[7] = k >> 8;
        cdb[8] = k;
        if (write) {
            memcpy(m.data.vaddr, p, bytes);
            m.stats.writes++;
        } else {
            m.stats.reads++;
        }
        uint32_t act = 0;
        int rc = scsi(cdb, 10, write ? DIR_OUT : DIR_IN, m.data, bytes, &act);
        if (rc == CMD_CHECK) {
            set_why("#check condition on READ/WRITE: key/ASC:ASCQ", write ? " (write)" : " (read)", m.sense_key,
                    ((uint32_t)m.asc << 8) | m.ascq);
            LOG("dev %u: %s LBA %u x%u: CHECK CONDITION key %u ASC 0x%02x ASCQ 0x%02x\n", m.dev, write ? "WRITE(10)" : "READ(10)",
                (uint32_t)lba, k, m.sense_key, m.asc, m.ascq);
            return BLKDEV_EIO;
        }
        if (rc != CMD_OK) {
            return BLKDEV_EIO;
        }
        if (act != bytes) {
            /* act is min(data phase, CSW): a short data phase fails the piece even when the CSW says residue 0, so
             * a stale m.data never passes as a sector read */
            LOG("dev %u: %s LBA %u x%u: %u of %u bytes\n", m.dev, write ? "WRITE(10)" : "READ(10)", (uint32_t)lba, k, act, bytes);
            return BLKDEV_EIO;
        }
        if (!write) {
            memcpy(p, m.data.vaddr, bytes);
            m.stats.sectors_read += k;
        } else {
            m.stats.sectors_written += k;
        }
        p += bytes;
        lba += k;
        n -= k;
    }
    return BLKDEV_OK;
}

static int blk_read(blkdev_t *d, uint64_t lba, uint32_t n, void *buf)
{
    (void)d;
    return rw(lba, n, buf, false);
}

static int blk_write(blkdev_t *d, uint64_t lba, uint32_t n, const void *buf)
{
    (void)d;
    return rw(lba, n, (void *)buf, true);
}

static int blk_flush(blkdev_t *d)
{
    (void)d;
    if (m.state != MSC_READY) {
        return BLKDEV_EIO;
    }
    m.stats.flushes++;
    if (m.sync_cache_unsupported) {
        return BLKDEV_OK;
    }
    uint8_t cdb[10] = { OP_SYNCHRONIZE_CACHE_10, 0, 0, 0, 0, 0, 0, 0, 0, 0 };   /* LBA 0, count 0: everything */
    usbh_buf_t none = { 0 };
    int rc = scsi(cdb, 10, DIR_NONE, none, 0, NULL);
    if (rc == CMD_CHECK) {
        if (m.sense_key == 5) {
            /* ILLEGAL REQUEST: the device has no cache to synchronise (many sticks) — not an error */
            LOG("dev %u: SYNCHRONIZE CACHE(10) not supported (ASC 0x%02x): writes are through\n", m.dev, m.asc);
            m.sync_cache_unsupported = true;
            return BLKDEV_OK;
        }
        LOG("dev %u: SYNCHRONIZE CACHE(10): CHECK CONDITION key %u ASC 0x%02x ASCQ 0x%02x\n", m.dev, m.sense_key, m.asc, m.ascq);
        return BLKDEV_EIO;
    }
    return rc == CMD_OK ? BLKDEV_OK : BLKDEV_EIO;
}

/* --- bring-up: INQUIRY, TEST UNIT READY, READ CAPACITY(10) ---------------------------------------- */
static void copy_printable(char *out, const uint8_t *in, int n)
{
    int end = n;
    while (end > 0 && (in[end - 1] == ' ' || in[end - 1] == 0)) {
        end--;
    }
    for (int i = 0; i < end; i++) {
        out[i] = in[i] >= ' ' && in[i] < 0x7F ? (char)in[i] : '.';
    }
    out[end] = 0;
}

static msc_state_t bring_up(void)
{
    if (now_ns() == 0) {
        set_why("the PD has no timer: the stick's files need it for the timeouts", "", 0, 0);
        LOG("dev %u: refused: %s\n", m.dev, m.why);
        m.state = MSC_REFUSED;
        return m.state;
    }
    if (!usbh_polling()) {
        set_why("the host is interrupt-driven: the stick's files need the polled host (USB_IRQ=none)", "", 0, 0);
        LOG("dev %u: refused: %s\n", m.dev, m.why);
        m.state = MSC_REFUSED;
        return m.state;
    }
    uint32_t act = 0;
    uint8_t inq[6] = { OP_INQUIRY, 0, 0, 0, MSC_INQ_LEN, 0 };
    int rc = scsi(inq, 6, DIR_IN, m.data, MSC_INQ_LEN, &act);
    if (rc != CMD_OK || act < 32) {
        if (m.state != MSC_DEAD) {
            give_up(rc == CMD_CHECK ? "INQUIRY: CHECK CONDITION" : "INQUIRY failed");
        }
        return m.state;
    }
    const uint8_t *d = m.data.vaddr;
    uint8_t type = d[0] & 0x1F, rmb = d[1] >> 7;
    copy_printable(m.vendor, d + 8, 8);
    copy_printable(m.product, d + 16, 16);
    LOG("dev %u: INQUIRY type %u%s vendor \"%s\" product \"%s\" SCSI version %u\n", m.dev, type, rmb ? " removable" : "", m.vendor,
        m.product, d[2]);
    if (type != 0x00) {   /* direct access block device (SBC): not a CD-ROM (5) or an enclosure */
        set_why("#not a direct-access block device: peripheral type", "", type, 0);
        LOG("dev %u: refused: %s\n", m.dev, m.why);
        m.state = MSC_REFUSED;
        return m.state;
    }

    /* the medium may still be coming up: NOT READY / UNIT ATTENTION are retried for a while */
    uint64_t deadline = now_ns() + T_READY_NS;
    unsigned tries = 0;
    for (;;) {
        uint8_t tur[6] = { OP_TEST_UNIT_READY, 0, 0, 0, 0, 0 };
        usbh_buf_t none = { 0 };
        tries++;
        rc = scsi(tur, 6, DIR_NONE, none, 0, NULL);
        if (rc == CMD_OK) {
            break;
        }
        if (rc == CMD_FAILED) {
            if (m.state != MSC_DEAD) {
                give_up("TEST UNIT READY failed");
            }
            return m.state;
        }
        bool retry = (m.sense_key == 2 || m.sense_key == 6) && now_ns() < deadline;
        if (!retry) {
            if (m.sense_key == 2 && m.asc == 0x3A) {
                set_why("no medium in the reader (NOT READY, ASC 0x3A)", "", 0, 0);
            } else {
                set_why("#TEST UNIT READY: CHECK CONDITION key/ASC:ASCQ", "", m.sense_key, ((uint32_t)m.asc << 8) | m.ascq);
            }
            LOG("dev %u: refused after %u tries: %s\n", m.dev, tries, m.why);
            m.state = MSC_REFUSED;
            return m.state;
        }
        uint64_t t = now_ns() + T_RETRY_NS;
        for (uint32_t polls = 0; now_ns() < t && polls < RETRY_POLLS_MAX; polls++) {
            usbh_poll();
        }
        if (m.state != MSC_ATTACHING || !m.dev) {
            return m.state;
        }
    }

    uint8_t cap[10] = { OP_READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    rc = scsi(cap, 10, DIR_IN, m.data, 8, &act);
    if (rc != CMD_OK || act != 8) {
        if (rc == CMD_CHECK) {
            set_why("#READ CAPACITY(10): CHECK CONDITION key/ASC:ASCQ", "", m.sense_key, ((uint32_t)m.asc << 8) | m.ascq);
            LOG("dev %u: refused: %s\n", m.dev, m.why);
            m.state = MSC_REFUSED;
        } else if (m.state != MSC_DEAD) {
            give_up("READ CAPACITY(10) failed");
        }
        return m.state;
    }
    uint32_t last = rd_be32(d), blen = rd_be32(d + 4);
    if (last == 0xFFFFFFFFu) {
        set_why("more than 2 TiB (READ CAPACITY(16) needed): not a stick", "", 0, 0);
        LOG("dev %u: refused: %s\n", m.dev, m.why);
        m.state = MSC_REFUSED;
        return m.state;
    }
    if (blen != BLKDEV_SECTOR) {
        set_why("#sectors are not 512 bytes: block length", "", blen, 0);
        LOG("dev %u: refused: %s\n", m.dev, m.why);
        m.state = MSC_REFUSED;
        return m.state;
    }
    m.nblocks = last + 1;
    m.block_len = blen;
    m.blk.read = blk_read;
    m.blk.write = blk_write;
    m.blk.flush = blk_flush;
    m.blk.nblocks = m.nblocks;
    m.blk.ctx = &m;
    m.sync_cache_unsupported = false;
    m.state = MSC_READY;
    m.why[0] = 0;
    LOG("dev %u: ready: %u sectors of 512 (%u MiB), tries %u, speed %u, ep in 0x%02x mps %u, ep out 0x%02x mps %u\n", m.dev,
        m.nblocks, (uint32_t)(((uint64_t)m.nblocks * BLKDEV_SECTOR) >> 20), tries, m.speed, m.ep_in, usbh_ep_max_packet(m.dev, m.ep_in),
        m.ep_out, usbh_ep_max_packet(m.dev, m.ep_out));
    return m.state;
}

msc_state_t msc_bring_up(void)
{
    if (!m.attach_pending || m.state != MSC_ATTACHING) {
        return m.state;
    }
    m.attach_pending = false;
    m.in_bring_up = true;
    msc_state_t s = bring_up();
    m.in_bring_up = false;
    return s;
}

/* --- the class driver ------------------------------------------------------------------------------ */
typedef struct bot_if {
    bool msc_seen;      /* some mass storage interface exists */
    bool uas_seen;      /* ... with protocol UAS */
    bool found;         /* a 08/06/50 alternate setting with a bulk IN and a bulk OUT endpoint */
    uint8_t cfg_value, iface, alt, ep_in, ep_out;
} bot_if_t;

static bot_if_t find_bot(const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg)
{
    bot_if_t f = { 0 };
    for (uint8_t ci = 0; ci < ncfg && !f.found; ci++) {
        const uint8_t *c = cfg[ci], *end = c + cfg_len[ci], *q = c + c[0];
        bool take = false;
        uint8_t ep_in = 0, ep_out = 0, iface = 0, alt = 0;
        while (q + 2 <= end && q[0] >= 2 && q + q[0] <= end) {
            if (q[1] == USB_DT_INTERFACE && q[0] >= 9) {
                if (take && ep_in && ep_out) {
                    break;   /* the previous alternate setting is complete */
                }
                take = false;
                if (q[5] == 0x08) {
                    f.msc_seen = true;
                    if (q[7] == 0x62) {
                        f.uas_seen = true;
                    }
                    if (q[6] == 0x06 && q[7] == 0x50) {
                        take = true;
                        iface = q[2];
                        alt = q[3];
                        ep_in = ep_out = 0;
                    }
                }
            } else if (q[1] == USB_DT_ENDPOINT && q[0] >= 7 && take && (q[3] & 3) == 2) {
                if ((q[2] & 0x80) && !ep_in) {
                    ep_in = q[2];
                } else if (!(q[2] & 0x80) && !ep_out) {
                    ep_out = q[2];
                }
            }
            q += q[0];
        }
        if (take && ep_in && ep_out) {
            f.found = true;
            f.cfg_value = c[5];
            f.iface = iface;
            f.alt = alt;
            f.ep_in = ep_in;
            f.ep_out = ep_out;
        }
    }
    return f;
}

static void iface_cb(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    if (m.state != MSC_ATTACHING) {
        return;
    }
    if (status != USBH_OK) {
        set_why("#set_interface failed: status", "", (uint32_t)status, 0);
        give_up(m.why);
        return;
    }
    m.attach_pending = true;   /* the PD's tick calls msc_bring_up() */
}

static void config_cb(void *cookie, int status, uint32_t actual)
{
    (void)cookie;
    (void)actual;
    if (m.state != MSC_ATTACHING) {
        return;
    }
    if (status != USBH_OK) {
        set_why("#set_configuration failed: status", "", (uint32_t)status, 0);
        give_up(m.why);
        return;
    }
    if (m.alt != 0) {
        if (usbh_set_interface(m.dev, m.iface, m.alt, iface_cb, NULL) != USBH_OK) {
            give_up("usbh_set_interface refused");
        }
        return;
    }
    m.attach_pending = true;
}

static bool probe(usbh_dev_t dev, const uint8_t *dd, const uint8_t *const *cfg, const uint16_t *cfg_len, uint8_t ncfg)
{
    bot_if_t f = find_bot(cfg, cfg_len, ncfg);
    if (!f.found) {
        if (f.msc_seen && m.state == MSC_NONE) {
            /* a stick we cannot drive: remembered so the files feature can say why it is off */
            set_why(f.uas_seen ? "mass storage over UAS only (no Bulk-Only alternate setting)"
                               : "mass storage, but not SCSI transparent over Bulk-Only (08/06/50)", "", 0, 0);
            LOG("dev %u %02x%02x:%02x%02x: %s\n", dev, dd[9], dd[8], dd[11], dd[10], m.why);
            m.state = MSC_REFUSED;
        }
        return false;
    }
    if (m.dev) {
        LOG("dev %u %02x%02x:%02x%02x: Bulk-Only mass storage, but dev %u is already ours: left alone\n", dev, dd[9], dd[8],
            dd[11], dd[10], m.dev);
        return false;
    }
    if (!m.bufs) {
        m.cbw = usbh_dma_alloc(64);
        m.csw = usbh_dma_alloc(64);
        m.sense = usbh_dma_alloc(64);
        m.data = usbh_dma_alloc(DATA_BUF);
        if (!m.cbw.vaddr || !m.csw.vaddr || !m.sense.vaddr || !m.data.vaddr) {
            LOG("dev %u: no DMA memory for the command buffers\n", dev);
            return false;
        }
        m.bufs = true;
    }
    m.dev = dev;
    m.gen++;
    m.iface = f.iface;
    m.alt = f.alt;
    m.ep_in = f.ep_in;
    m.ep_out = f.ep_out;
    m.cfg_value = f.cfg_value;
    m.speed = usbh_dev_speed(dev);
    m.state = MSC_ATTACHING;
    m.attach_pending = false;
    m.in_sync = m.in_sense = false;
    m.why[0] = 0;
    m.nblocks = 0;
    m.vendor[0] = m.product[0] = 0;
    LOG("dev %u %02x%02x:%02x%02x: Bulk-Only mass storage (SCSI transparent), config %u iface %u alt %u, ep in 0x%02x out 0x%02x, "
        "speed %u\n", dev, dd[9], dd[8], dd[11], dd[10], f.cfg_value, f.iface, f.alt, f.ep_in, f.ep_out, m.speed);
    if (usbh_set_configuration(dev, f.cfg_value, config_cb, NULL) != USBH_OK) {
        LOG("dev %u: usbh_set_configuration refused\n", dev);
        m.dev = 0;
        m.state = MSC_NONE;
        return false;
    }
    return true;
}

static void disconnected(usbh_dev_t dev)
{
    if (m.dev != dev) {
        return;
    }
    LOG("dev %u gone (state %u, commands %u, sectors read %u written %u)\n", dev, m.state, m.stats.commands,
        m.stats.sectors_read, m.stats.sectors_written);
    m.dev = 0;
    m.gen++;
    m.state = MSC_NONE;
    m.attach_pending = false;
    m.in_bring_up = false;
    m.nblocks = 0;
    m.why[0] = 0;
}

static const usbh_class_driver_t msc_class = { .name = "msc", .probe = probe, .disconnected = disconnected };

/* --- API ------------------------------------------------------------------------------------------- */
void msc_register(uint64_t (*now)(void))
{
    now_ns = now;
    usbh_register_class(&msc_class);
}

msc_state_t msc_state(void)
{
    return m.state;
}

const char *msc_why(void)
{
    return m.why;
}

bool msc_attach_pending(void)
{
    return m.attach_pending && m.state == MSC_ATTACHING;
}

uint32_t msc_generation(void)
{
    return m.gen;
}

void msc_give_up(const char *why)
{
    if (m.dev && m.state != MSC_DEAD) {
        give_up(why);
    }
}

blkdev_t *msc_blkdev(void)
{
    return m.state == MSC_READY ? &m.blk : NULL;
}

const char *msc_vendor(void)
{
    return m.vendor;
}

const char *msc_product(void)
{
    return m.product;
}

uint8_t msc_speed(void)
{
    return m.speed;
}

const msc_stats_t *msc_stats(void)
{
    return &m.stats;
}
