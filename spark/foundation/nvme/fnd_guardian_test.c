/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Foundation NVMe stand: the Guardian's side of fnd-log as a test PD (M1_SPEC §13.3, PROTOCOL.md of
 * crates/uno-storage-pd). It drives the Storage PD (crates/uno-storage-pd-microkit) through the two rings
 * and checks what comes back:
 *   1. Hello → the replay: snapshot (if any) and the batches after it; every byte is checked against the
 *      pattern this PD writes (a batch's content is a function of its LSN, a snapshot's of its `upto`);
 *   2. appends FND_STORE_BATCHES batches in rounds of FND_STORE_ROUND, each round ended by a FLUSH → Durable;
 *      when a Durable says `want_checkpoint` (the journal grew past its threshold) a checkpoint is written
 *      before the next round - the journal is finite (M1_SPEC §13: the Guardian checkpoints when asked, or the
 *      journal fills up and the Storage answers E_FULL - that is what happened on 23.10 without this);
 *   3. a checkpoint as of the last batch (CkptBegin/CkptData/CkptEnd) → Checkpointed; also right after a
 *      replay that brought batches (the Guardian has the state: the journal may reclaim). A journal without
 *      room for the snapshot answers CkptRefused instead (nothing written, the tail replays): as the Guardian
 *      does (crates/uno-storage-pd/src/link.rs), the refusal is noted and the appends go on - until E_FULL;
 *   4. FND_STORE_TAIL more batches, FLUSH → Durable (they are what the next boot replays after the snapshot);
 *   5. the verdict: FND-STORE: PASS|FAIL gen=<n> replayed=<batches> snapshot=<upto> last=<lsn> durable=<lsn> checkpointed=<upto>
 *      checkpoints=<written this boot> refused=<checkpoints the storage refused this boot>
 * A second boot on the same disk must replay the snapshot and the tail: that is what proves persistence.
 */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include <sddf/util/printf.h>
#include <sddf/util/util.h>
#include <string.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>

#ifndef FND_STORE_BATCHES
#define FND_STORE_BATCHES 50
#endif
#ifndef FND_STORE_TAIL
#define FND_STORE_TAIL 5
#endif
#ifndef FND_STORE_ROUND
#define FND_STORE_ROUND 500 /* appends per FLUSH */
#endif
#define FND_STORAGE_CH 7 /* meta.py: the channel to the Storage PD; FND_GUARDIAN_CH on its side */

/* fnd-log rings (crates/uno-storage-pd/src/proto.rs): 64-byte header {u32 head, u32 tail, u32 size, u32 magic},
 * then `size` bytes; a frame is u32 len · u8 type · payload (len - 1 bytes), at most size / 2. */
#define RING_HEADER 64
#define RING_MAGIC 0x52444e46u /* "FNDR" little-endian */
uintptr_t fnd_down_base; /* Guardian → Storage (we produce) */
uintptr_t fnd_up_base;   /* Storage → Guardian (we consume) */
uintptr_t fnd_ring_size; /* the region's size; the ring is one page less (the header takes it) */

#define D_HELLO 1
#define D_APPEND 2
#define D_FLUSH 3
#define D_CKPT_BEGIN 4
#define D_CKPT_DATA 5
#define D_CKPT_END 6
#define U_SNAP_BEGIN 0x81
#define U_SNAP_DATA 0x82
#define U_BATCH 0x83
#define U_REPLAY_END 0x84
#define U_DURABLE 0x85
#define U_CHECKPOINTED 0x86
#define U_ERROR 0x87
#define U_CKPT_REFUSED 0x88

__attribute__((__section__(".serial_client_config"))) serial_client_config_t serial_config;
static serial_queue_handle_t serial_tx_queue_handle;
#define LOG(...) do { sddf_printf("GUARDIAN|"); sddf_printf(__VA_ARGS__); } while (0)

struct ring_hdr {
    uint32_t head, tail, size, magic;
};
static volatile struct ring_hdr *down_h, *up_h;
static uint8_t *down_d, *up_d;
static uint32_t ring_size;

static void copy_in(uint32_t at, const uint8_t *src, uint32_t n)
{
    uint32_t off = at % ring_size;
    uint32_t first = n < ring_size - off ? n : ring_size - off;
    memcpy(down_d + off, src, first);
    memcpy(down_d, src + first, n - first);
}

static void copy_out(uint32_t at, uint8_t *dst, uint32_t n)
{
    uint32_t off = at % ring_size;
    uint32_t first = n < ring_size - off ? n : ring_size - off;
    memcpy(dst, up_d + off, first);
    memcpy(dst + first, up_d, n - first);
}

/* Producer: one frame of `type` with two payload parts (either may be empty). false = no room now. */
static bool ring_send(uint8_t type, const uint8_t *a, uint32_t na, const uint8_t *b, uint32_t nb)
{
    uint32_t len = 1 + na + nb;
    if (4 + len > ring_size / 2) {
        return false;
    }
    uint32_t tail = down_h->tail;
    uint32_t free = ring_size - (tail - __atomic_load_n(&down_h->head, __ATOMIC_ACQUIRE));
    if (4 + len > free) {
        return false;
    }
    uint8_t lb[4] = { len & 0xff, (len >> 8) & 0xff, (len >> 16) & 0xff, (len >> 24) & 0xff };
    copy_in(tail, lb, 4);
    copy_in(tail + 4, &type, 1);
    copy_in(tail + 5, a, na);
    copy_in(tail + 5 + na, b, nb);
    __atomic_store_n(&down_h->tail, tail + 4 + len, __ATOMIC_RELEASE);
    return true;
}

/* Consumer: the next frame into `buf` (type in *type, payload length returned; -1 = none, -2 = malformed). */
static uint8_t frame[1 << 20];
static int32_t ring_recv(uint8_t *type)
{
    uint32_t head = up_h->head;
    uint32_t avail = __atomic_load_n(&up_h->tail, __ATOMIC_ACQUIRE) - head;
    if (avail == 0) {
        return -1;
    }
    if (avail < 5 || avail > ring_size) {
        return -2;
    }
    uint8_t lb[4];
    copy_out(head, lb, 4);
    uint32_t len = lb[0] | (lb[1] << 8) | (lb[2] << 16) | ((uint32_t)lb[3] << 24);
    if (len == 0 || 4 + len > ring_size / 2 || 4 + len > avail || len - 1 > sizeof(frame)) {
        return -2;
    }
    copy_out(head + 4, type, 1);
    copy_out(head + 5, frame, len - 1);
    __atomic_store_n(&up_h->head, head + 4 + len, __ATOMIC_RELEASE);
    return (int32_t)(len - 1);
}

static uint64_t u64_at(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) {
        v = (v << 8) | p[i];
    }
    return v;
}
static void put_u64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

/* crc32c (Castagnoli), bitwise: the checkpoint's CkptEnd carries it over the snapshot bytes. */
static uint32_t crc32c(const uint8_t *p, uint32_t n)
{
    uint32_t c = 0xffffffffu;
    for (uint32_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c >> 1) ^ (0x82f63b78u & (0u - (c & 1u)));
        }
    }
    return ~c;
}

/* The content of batch `lsn` and of a snapshot as of `upto`: checkable by any later boot. */
static uint32_t batch_len(uint64_t lsn) { return 100 + (uint32_t)((lsn * 37) % 3000); }
static uint8_t batch_byte(uint64_t lsn, uint32_t j) { return (uint8_t)(lsn * 131 + (uint64_t)j * 7 + 1); }
static uint32_t snap_len(uint64_t upto) { return 10000 + (uint32_t)((upto * 977) % 100000); }
static uint8_t snap_byte(uint64_t upto, uint32_t j) { return (uint8_t)(upto * 53 + (uint64_t)j * 11 + 3); }

enum phase { P_HELLO, P_REPLAY, P_APPEND, P_FLUSH, P_CKPT, P_TAIL, P_TAIL_FLUSH, P_DONE };
static const char *phase_name[] = { "hello", "replay", "append", "flush", "checkpoint", "tail", "tail-flush", "done" };
static enum phase phase = P_HELLO;
static uint64_t last, durable, checkpointed, replay_first_lsn, replayed_batches, snap_upto, snap_total, snap_got;
static bool have_snapshot;
static uint32_t failures, gen, snap_bad, batch_bad;
static uint64_t target;            /* the LSN the current phase waits for */
static uint64_t gen_end;           /* the last LSN of this generation's main appends */
static bool want_ckpt;             /* the storage asked for a checkpoint (Durable.want_checkpoint) */
static uint32_t checkpoints;       /* written this boot (sent and not refused) */
static uint32_t ckpt_refused;      /* refused this boot (CkptRefused: no room in the journal) */
static uint64_t ckpt_refused_upto; /* the last one refused */
static uint64_t ckpt_sent;         /* bytes of the checkpoint sent so far */
static bool ckpt_begun, ckpt_ended;
static uint64_t flush_from;        /* `last` at the previous FLUSH: a round is FND_STORE_ROUND appends */
static uint8_t scratch[1 << 17];   /* 128 KiB: the biggest frame we send */
static uint32_t err_code;

static void verdict(void)
{
    phase = P_DONE;
    bool pass = failures == 0 && err_code == 0;
    sddf_printf("FND-STORE: %s gen=%u replayed=%lu snapshot=%lu last=%lu durable=%lu checkpointed=%lu checkpoints=%u refused=%u\n",
                pass ? "PASS" : "FAIL", gen, replayed_batches, have_snapshot ? snap_upto : 0, last, durable, checkpointed,
                checkpoints, ckpt_refused);
}

static void fail(const char *why)
{
    LOG("FAIL in phase %s: %s\n", phase_name[phase], why);
    failures++;
    verdict();
}

/* Sends everything the current phase still has to send; false = the ring was full, continue when notified. */
static bool drive(void)
{
    switch (phase) {
    case P_HELLO:
        if (!ring_send(D_HELLO, 0, 0, 0, 0)) {
            return false;
        }
        phase = P_REPLAY;
        LOG("Hello sent, waiting for the replay\n");
        return true;
    case P_APPEND:
    case P_TAIL:
        while (last < target) {
            if (phase == P_APPEND && last - flush_from >= FND_STORE_ROUND) {
                break; /* a round is full: FLUSH it first */
            }
            uint64_t lsn = last + 1;
            uint32_t n = batch_len(lsn);
            uint8_t lsnb[8];
            put_u64(lsnb, lsn);
            for (uint32_t j = 0; j < n; j++) {
                scratch[j] = batch_byte(lsn, j);
            }
            if (!ring_send(D_APPEND, lsnb, 8, scratch, n)) {
                return false;
            }
            last = lsn;
        }
        {
            uint8_t lsnb[8];
            put_u64(lsnb, last);
            if (!ring_send(D_FLUSH, lsnb, 8, 0, 0)) {
                return false;
            }
        }
        flush_from = last;
        phase = phase == P_APPEND ? P_FLUSH : P_TAIL_FLUSH;
        if (last == target || phase == P_TAIL_FLUSH) {
            LOG("batches appended up to %lu, FLUSH sent\n", last);
        }
        return true;
    case P_CKPT: {
        uint64_t upto = target;
        uint32_t total = snap_len(upto);
        if (!ckpt_begun) {
            uint8_t hb[16];
            put_u64(hb, upto);
            put_u64(hb + 8, total);
            if (!ring_send(D_CKPT_BEGIN, hb, 16, 0, 0)) {
                return false;
            }
            ckpt_begun = true;
        }
        while (ckpt_sent < total) {
            uint32_t n = total - ckpt_sent < 65536 ? total - (uint32_t)ckpt_sent : 65536;
            for (uint32_t j = 0; j < n; j++) {
                scratch[j] = snap_byte(upto, (uint32_t)ckpt_sent + j);
            }
            if (!ring_send(D_CKPT_DATA, scratch, n, 0, 0)) {
                return false;
            }
            ckpt_sent += n;
        }
        if (!ckpt_ended) {
            /* crc over the whole snapshot (the bytes are a function of upto; compute them again) */
            uint32_t c = 0xffffffffu;
            for (uint32_t j = 0; j < total; j++) {
                c ^= snap_byte(upto, j);
                for (int k = 0; k < 8; k++) {
                    c = (c >> 1) ^ (0x82f63b78u & (0u - (c & 1u)));
                }
            }
            c = ~c;
            uint8_t cb[4] = { c & 0xff, (c >> 8) & 0xff, (c >> 16) & 0xff, c >> 24 };
            if (!ring_send(D_CKPT_END, cb, 4, 0, 0)) {
                return false;
            }
            ckpt_ended = true;
            checkpoints++;
            LOG("checkpoint as of %lu sent (%u bytes), waiting for Checkpointed\n", upto, total);
        }
        return true;
    }
    default:
        return true;
    }
}

static void on_up(uint8_t type, const uint8_t *p, uint32_t n)
{
    switch (type) {
    case U_SNAP_BEGIN:
        if (n != 16 || phase != P_REPLAY) { fail("SnapBegin out of place"); return; }
        have_snapshot = true;
        snap_upto = u64_at(p);
        snap_total = u64_at(p + 8);
        snap_got = 0;
        if (snap_total != snap_len(snap_upto)) {
            LOG("snapshot as of %lu has %lu bytes, the pattern says %u\n", snap_upto, snap_total, snap_len(snap_upto));
            failures++;
        }
        break;
    case U_SNAP_DATA:
        if (!have_snapshot || phase != P_REPLAY) { fail("SnapData out of place"); return; }
        for (uint32_t j = 0; j < n; j++) {
            if (p[j] != snap_byte(snap_upto, (uint32_t)snap_got + j)) {
                snap_bad++;
            }
        }
        snap_got += n;
        break;
    case U_BATCH: {
        if (n < 8 || phase != P_REPLAY) { fail("Batch out of place"); return; }
        uint64_t lsn = u64_at(p);
        uint64_t expect = replayed_batches == 0 ? (have_snapshot ? snap_upto + 1 : 1) : replay_first_lsn + replayed_batches;
        if (replayed_batches == 0) {
            replay_first_lsn = lsn;
        }
        if (lsn != expect) {
            LOG("replayed batch %lu, expected %lu\n", lsn, expect);
            failures++;
        }
        if (n - 8 != batch_len(lsn)) {
            LOG("replayed batch %lu has %u bytes, the pattern says %u\n", lsn, n - 8, batch_len(lsn));
            failures++;
        } else {
            for (uint32_t j = 0; j < n - 8; j++) {
                if (p[8 + j] != batch_byte(lsn, j)) {
                    batch_bad++;
                }
            }
        }
        replayed_batches++;
        break;
    }
    case U_REPLAY_END:
        /* last, durable, max_batch, journal (u64 LE each; uno-storage-pd proto.rs since 11.11) */
        if (n != 32 || phase != P_REPLAY) { fail("ReplayEnd out of place"); return; }
        last = u64_at(p);
        durable = u64_at(p + 8);
        if (have_snapshot && snap_got != snap_total) {
            LOG("snapshot incomplete: %lu of %lu bytes\n", snap_got, snap_total);
            failures++;
        }
        if (snap_bad || batch_bad) {
            LOG("replay content: %u snapshot bytes and %u batch bytes differ from the pattern\n", snap_bad, batch_bad);
            failures++;
        }
        checkpointed = have_snapshot ? snap_upto : 0;
        gen = (uint32_t)(last / (FND_STORE_BATCHES + FND_STORE_TAIL)) + 1;
        LOG("replay: snapshot %s(as of %lu, %lu bytes), %lu batches from %lu, last %lu, durable %lu -> generation %u\n",
            have_snapshot ? "" : "none ", snap_upto, snap_got, replayed_batches, replay_first_lsn, last, durable, gen);
        if (durable != last) {
            LOG("after recovery durable (%lu) must equal last (%lu)\n", durable, last);
            failures++;
        }
        if (failures) {
            verdict();
            return;
        }
        gen_end = last + FND_STORE_BATCHES;
        flush_from = last;
        if (replayed_batches > 0) {
            /* the Guardian has the state again: a checkpoint lets the journal reclaim before more is written */
            phase = P_CKPT;
            target = last;
            ckpt_begun = ckpt_ended = false;
            ckpt_sent = 0;
        } else {
            phase = P_APPEND;
            target = gen_end;
        }
        break;
    case U_DURABLE:
        if (n != 9) { fail("Durable malformed"); return; }
        if (u64_at(p) > durable) {
            durable = u64_at(p);
        }
        if (p[8]) {
            want_ckpt = true;
        }
        if (phase == P_FLUSH && durable >= last) {
            if (last == gen_end || want_ckpt) {
                if (last == gen_end) {
                    LOG("durable %lu: the generation's appends are on the disk (checkpoints so far %u)\n", durable, checkpoints);
                }
                phase = P_CKPT;
                target = last;
                ckpt_begun = ckpt_ended = false;
                ckpt_sent = 0;
                want_ckpt = false;
            } else {
                phase = P_APPEND; /* the next round */
                target = gen_end;
            }
        } else if (phase == P_TAIL_FLUSH && durable >= target) {
            LOG("durable %lu: the tail is on the disk\n", durable);
            verdict();
        }
        break;
    case U_CHECKPOINTED:
        if (n != 8) { fail("Checkpointed malformed"); return; }
        if (u64_at(p) > checkpointed) {
            checkpointed = u64_at(p);
        }
        if (phase == P_CKPT && checkpointed >= target) {
            if (last == gen_end) {
                LOG("checkpointed %lu: the generation's checkpoint\n", checkpointed);
                phase = P_TAIL;
                target = last + FND_STORE_TAIL;
            } else {
                phase = P_APPEND; /* a mid-generation checkpoint (asked for, or after a replay): go on */
                target = gen_end;
            }
        }
        break;
    case U_CKPT_REFUSED:
        /* u64 upto (uno-storage-pd proto.rs): the snapshot as of upto was not written - no room in the journal.
         * Nothing changed on the disk (the old snapshot and the tail replay); the Storage follows it with a
         * Durable whose want_checkpoint is false. As the Guardian does: note it, stop asking, go on appending
         * (a journal that then fills answers E_FULL, an Error - that is a FAIL). */
        if (n != 8) { fail("CkptRefused malformed"); return; }
        ckpt_refused_upto = u64_at(p);
        ckpt_refused++;
        want_ckpt = false;
        LOG("checkpoint as of %lu refused by the storage (no room in the journal; %u refused this boot)\n",
            ckpt_refused_upto, ckpt_refused);
        if (phase == P_CKPT && ckpt_ended && ckpt_refused_upto >= target) {
            if (checkpoints > 0) {
                checkpoints--; /* sent, not written */
            }
            if (last == gen_end) {
                phase = P_TAIL; /* the generation's checkpoint was refused: the tail goes on after the old one */
                target = last + FND_STORE_TAIL;
            } else {
                phase = P_APPEND;
                target = gen_end;
            }
        }
        break;
    case U_ERROR:
        if (n < 10) { fail("Error malformed"); return; }
        err_code = p[0] | (p[1] << 8);
        LOG("storage error %u at lsn %lu: %.*s\n", err_code, u64_at(p + 2), (int)(n - 10), (const char *)(p + 10));
        verdict();
        break;
    default:
        LOG("unknown frame type 0x%x (%u bytes)\n", type, n);
        failures++;
        verdict();
    }
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    serial_queue_init(&serial_tx_queue_handle, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);
    serial_putchar_init(serial_config.tx.id, &serial_tx_queue_handle);
    down_h = (volatile struct ring_hdr *)fnd_down_base;
    up_h = (volatile struct ring_hdr *)fnd_up_base;
    down_d = (uint8_t *)fnd_down_base + RING_HEADER;
    up_d = (uint8_t *)fnd_up_base + RING_HEADER;
    /* The Storage PD formats the rings in its init (higher priority: it ran first); still, look. */
    while (down_h->magic != RING_MAGIC || up_h->magic != RING_MAGIC) {
    }
    ring_size = down_h->size;
    assert(ring_size == up_h->size && ring_size == fnd_ring_size - 0x1000);
    LOG("fnd-log rings of %u KiB attached; %u batches + checkpoint + %u tail per generation\n", ring_size >> 10,
        FND_STORE_BATCHES, FND_STORE_TAIL);
    if (drive()) {
        microkit_notify(FND_STORAGE_CH);
    }
}

void notified(microkit_channel ch)
{
    if (ch != FND_STORAGE_CH) {
        return;
    }
    while (phase != P_DONE) {
        uint8_t type;
        int32_t n = ring_recv(&type);
        if (n == -1) {
            break;
        }
        if (n == -2) {
            fail("malformed frame from the storage");
            return;
        }
        on_up(type, frame, (uint32_t)n);
    }
    if (phase != P_DONE) {
        drive();
        microkit_notify(FND_STORAGE_CH);
    }
}
