/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Foundation NVMe stand: the test client (M1 §13, §18). A protection domain with the lowest priority that
 * talks to blk_virt over the sDDF blk queues and proves the disk path end to end:
 *
 *   1. reads the marker block (persists across runs: generation, seed);
 *   2. WRITEs 51 blocks in six requests of 1, 2, 8, 32, 3 and 5 blocks (32 blocks = 128 KiB, the biggest
 *      PRP transfer of the upstream driver) with a byte pattern derived from the block number and the
 *      generation, so that every run writes different bytes;
 *   3. writes the new marker, FLUSHes;
 *   4. READs the 51 blocks back into another part of its data region and compares every byte;
 *   5. bulk: 1 MiB in eight 128 KiB WRITEs queued at once, FLUSH, eight READs, compared (queue depth 8);
 *   6. error paths that must answer and not hang: zero-length request, a request past the partition,
 *      a transfer bigger than the driver takes, BARRIER (unsupported upstream);
 *   7. one more READ to show the driver still serves after the errors;
 *   8. built with -DFND_SOAK_CYCLES=N (make SOAK=N): N more cycles of "write the 51 blocks with the next
 *      seed, write the marker, FLUSH" - a stream of committed generations for the power-cut check of
 *      run.sh --kill-after-ms (M1_SPEC §13.8): after a kill the marker's seed and the data must agree.
 * Every phase is timed with the TSC ("phase ...: N kcycles"; run.sh turns that into microseconds with the
 * TSC frequency the debug kernel prints - emulator numbers under TCG, not hardware).
 *
 * The verdict is one line: "FND-NVME: PASS ..." or "FND-NVME: FAIL ...". run.sh waits for it and then
 * checks the marker and the pattern in the disk image from the host - the bytes really reached the file.
 * Logs go through the serial virtualiser (sddf_printf).
 */
#include <os/sddf.h>
#include <sddf/util/printf.h>
#include <sddf/util/util.h>
#include <string.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/storage_info.h>
#include <sddf/blk/config.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>

#define LOG(...) do { sddf_printf("FND|"); sddf_printf(__VA_ARGS__); } while (0)

__attribute__((__section__(".blk_client_config"))) blk_client_config_t blk_config;
__attribute__((__section__(".serial_client_config"))) serial_client_config_t serial_config;

static serial_queue_handle_t serial_tx_queue_handle;
static blk_queue_handle_t blk_queue;
static blk_storage_info_t *storage_info;

/* The marker lives in block 100 of the partition; the data in blocks 0..50. */
#define MARKER_BLOCK 100
#define MARKER_MAGIC "FNDNVME1"
struct marker {
    char magic[8];
    uint32_t gen;      /* how many runs wrote this disk */
    uint32_t seed;     /* the pattern seed of the data blocks on it */
    uint32_t blocks;   /* how many data blocks were written */
    uint32_t check;    /* gen ^ seed ^ blocks ^ 0x464e4421 */
};

static const struct { uint32_t block, count; } ranges[] = {
    { 0, 1 }, { 1, 2 }, { 3, 8 }, { 11, 32 }, { 43, 3 }, { 46, 5 },
};
#define NRANGES (sizeof(ranges) / sizeof(ranges[0]))
#define DATA_BLOCKS 51

/* Offsets into the client's data region (2 MiB): write buffers first, read buffers in the second MiB. */
#define WRITE_OFF 0u
#define READ_OFF (1u << 20)
#define MARKER_OFF (READ_OFF - BLK_TRANSFER_SIZE)
#define MARKER_READ_OFF (READ_OFF - 2 * BLK_TRANSFER_SIZE)
#define PROBE_OFF (READ_OFF - 3 * BLK_TRANSFER_SIZE) /* block 0 as found: must be ours or empty */
#define OVERSIZE_BLOCKS 200 /* 800 KiB, more than any transfer the driver takes (MDTS of QEMU: 512 KiB) */
/* Bulk: 8 requests of 32 blocks (128 KiB each, the largest single transfer) from block 200 */
#define BULK_BLOCK 200
#define BULK_REQS 8
#define BULK_COUNT 32

#ifndef FND_SOAK_CYCLES
#define FND_SOAK_CYCLES 0
#endif
/* FND_FLUSH_STORM (make STORM=N): after the error paths, N more FLUSHes one at a time; every answer counts, OK or
 * not. Built with FND_META_EXTRA=--fault-flush-all every one times out: the driver resets the controller, after
 * FND_NVME_MAX_RESETS resets in a row marks it failed and answers the rest at once (patches 0006, 0008). */
#ifndef FND_FLUSH_STORM
#define FND_FLUSH_STORM 0
#endif
/* Read-only mode (make RO=1): not one WRITE or FLUSH - for a machine whose disk is not ours yet. The marker
 * and block 0 are read, the 51 blocks and the bulk range are read (verified against the marker's seed when
 * there is a marker), the error paths are reads, the verdict says mode=read-only. */
#ifndef FND_READ_ONLY
#define FND_READ_ONLY 0
#endif

enum phase {
    P_MARKER_READ,
    P_WRITE,
    P_MARKER_WRITE,
    P_FLUSH,
    P_READ,
    P_BULK_WRITE,
    P_BULK_FLUSH,
    P_BULK_READ,
    P_ERRORS,
    P_AFTER,
    P_STORM,      /* FND_FLUSH_STORM more FLUSHes, one at a time (with --fault-flush-all: the fast-fail path) */
    P_SOAK_WRITE,
    P_SOAK_MARKER,
    P_SOAK_FLUSH,
    P_DONE,
};
static const char *phase_name[] = { "marker-read", "write", "marker-write", "flush", "read", "bulk-write", "bulk-flush",
                                    "bulk-read", "errors", "after-errors", "flush-storm", "soak-write", "soak-marker", "soak-flush",
                                    "done" };
static uint32_t soak_cycles;      /* committed soak cycles so far */
static uint32_t soak_errors;
#define EXPECTED_WRITES (FND_READ_ONLY ? 0 : NRANGES + 1 + BULK_REQS)
#define EXPECTED_READS (NRANGES + 1 + BULK_REQS)
#define EXPECTED_FLUSH (FND_READ_ONLY ? 0 : 2)

static inline uint64_t tsc(void)
{
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
static uint64_t phase_tsc;

static enum phase phase = P_MARKER_READ;
static uint32_t pending;          /* requests of the current phase still without a response */
static uint32_t gen, seed;        /* from the marker on the disk, 0 and 1 on a blank disk */
static bool marker_found;
static bool probe_read;           /* block 0 was read in the marker phase */
static uint32_t failures;         /* anything that makes the verdict FAIL */
static uint32_t ok_writes, ok_reads, ok_flush, errors_answered, notifications;
static uint32_t storm_sent, storm_answered, storm_ok;
static uint32_t mismatches;

static inline uint8_t pattern(uint64_t block, uint32_t j, uint32_t s)
{
    return (uint8_t)(block * 131u + j * 7u + s * 17u + 1u);
}

static void fill(uint8_t *dst, uint64_t block, uint32_t count, uint32_t s)
{
    for (uint32_t b = 0; b < count; b++) {
        for (uint32_t j = 0; j < BLK_TRANSFER_SIZE; j++) {
            dst[b * BLK_TRANSFER_SIZE + j] = pattern(block + b, j, s);
        }
    }
}

static uint32_t verify(const uint8_t *src, uint64_t block, uint32_t count, uint32_t s)
{
    uint32_t bad = 0;
    for (uint32_t b = 0; b < count; b++) {
        for (uint32_t j = 0; j < BLK_TRANSFER_SIZE; j++) {
            if (src[b * BLK_TRANSFER_SIZE + j] != pattern(block + b, j, s)) {
                if (bad < 3) {
                    LOG("mismatch: block %lu byte %u: got %02x want %02x\n", block + b, j,
                        src[b * BLK_TRANSFER_SIZE + j], pattern(block + b, j, s));
                }
                bad++;
            }
        }
    }
    return bad;
}

static void enqueue(blk_req_code_t code, uintptr_t offset, uint64_t block, uint16_t count, uint32_t id)
{
    int err = blk_enqueue_req(&blk_queue, code, offset, block, count, id);
    if (err) {
        LOG("enqueue failed (code %d id %u): request queue full?\n", code, id);
        failures++;
        return;
    }
    pending++;
}

static uintptr_t data(uintptr_t off)
{
    return (uintptr_t)blk_config.data.vaddr + off;
}

static void start_phase(void)
{
    LOG("phase %s\n", phase_name[phase]);
    phase_tsc = tsc();
    switch (phase) {
    case P_MARKER_READ:
        enqueue(BLK_REQ_READ, MARKER_READ_OFF, MARKER_BLOCK, 1, 0);
        enqueue(BLK_REQ_READ, PROBE_OFF, 0, 1, 1); /* the guard against a partition that is not ours */
        break;
    case P_WRITE: {
        uintptr_t off = WRITE_OFF;
        for (uint32_t i = 0; i < NRANGES; i++) {
            fill((uint8_t *)data(off), ranges[i].block, ranges[i].count, seed);
            enqueue(BLK_REQ_WRITE, off, ranges[i].block, ranges[i].count, i);
            off += ranges[i].count * BLK_TRANSFER_SIZE;
        }
        break;
    }
    case P_MARKER_WRITE: {
        struct marker *m = (struct marker *)data(MARKER_OFF);
        memset(m, 0, BLK_TRANSFER_SIZE);
        memcpy(m->magic, MARKER_MAGIC, 8);
        m->gen = gen;
        m->seed = seed;
        m->blocks = DATA_BLOCKS;
        m->check = m->gen ^ m->seed ^ m->blocks ^ 0x464e4421u;
        enqueue(BLK_REQ_WRITE, MARKER_OFF, MARKER_BLOCK, 1, 0);
        break;
    }
    case P_FLUSH:
        enqueue(BLK_REQ_FLUSH, 0, 0, 0, 0);
        break;
    case P_READ: {
        uintptr_t off = READ_OFF;
        memset((void *)data(READ_OFF), 0, DATA_BLOCKS * BLK_TRANSFER_SIZE);
        for (uint32_t i = 0; i < NRANGES; i++) {
            enqueue(BLK_REQ_READ, off, ranges[i].block, ranges[i].count, i);
            off += ranges[i].count * BLK_TRANSFER_SIZE;
        }
        break;
    }
    case P_BULK_WRITE: {
        uintptr_t off = WRITE_OFF;
        for (uint32_t i = 0; i < BULK_REQS; i++) {
            fill((uint8_t *)data(off), BULK_BLOCK + i * BULK_COUNT, BULK_COUNT, seed);
            enqueue(BLK_REQ_WRITE, off, BULK_BLOCK + i * BULK_COUNT, BULK_COUNT, i);
            off += BULK_COUNT * BLK_TRANSFER_SIZE;
        }
        break;
    }
    case P_BULK_FLUSH:
        enqueue(BLK_REQ_FLUSH, 0, 0, 0, 0);
        break;
    case P_BULK_READ: {
        uintptr_t off = READ_OFF;
        memset((void *)data(READ_OFF), 0, BULK_REQS * BULK_COUNT * BLK_TRANSFER_SIZE);
        for (uint32_t i = 0; i < BULK_REQS; i++) {
            enqueue(BLK_REQ_READ, off, BULK_BLOCK + i * BULK_COUNT, BULK_COUNT, i);
            off += BULK_COUNT * BLK_TRANSFER_SIZE;
        }
        break;
    }
    case P_ERRORS:
        /* each must come back with a status other than OK; none may hang */
        enqueue(FND_READ_ONLY ? BLK_REQ_READ : BLK_REQ_WRITE, WRITE_OFF, 0, 0, 0);  /* zero length */
        enqueue(BLK_REQ_READ, READ_OFF, storage_info->capacity - 1, 2, 1);          /* past the partition */
        enqueue(BLK_REQ_READ, READ_OFF, 0, OVERSIZE_BLOCKS, 2);                      /* bigger than the driver takes */
        enqueue(BLK_REQ_BARRIER, 0, 0, 0, 3);                                        /* unsupported upstream */
        break;
    case P_AFTER:
        memset((void *)data(READ_OFF), 0, BLK_TRANSFER_SIZE);
        enqueue(BLK_REQ_READ, READ_OFF, 0, 1, 0);
        break;
    case P_STORM:
        enqueue(BLK_REQ_FLUSH, 0, 0, 0, 100 + storm_sent);
        storm_sent++;
        break;
    case P_SOAK_WRITE: {
        /* the next generation: data first, then the marker, then FLUSH (the order Storage will keep) */
        gen++;
        seed++;
        uintptr_t off = WRITE_OFF;
        for (uint32_t i = 0; i < NRANGES; i++) {
            fill((uint8_t *)data(off), ranges[i].block, ranges[i].count, seed);
            enqueue(BLK_REQ_WRITE, off, ranges[i].block, ranges[i].count, i);
            off += ranges[i].count * BLK_TRANSFER_SIZE;
        }
        break;
    }
    case P_SOAK_MARKER: {
        struct marker *m = (struct marker *)data(MARKER_OFF);
        memset(m, 0, BLK_TRANSFER_SIZE);
        memcpy(m->magic, MARKER_MAGIC, 8);
        m->gen = gen;
        m->seed = seed;
        m->blocks = DATA_BLOCKS;
        m->check = m->gen ^ m->seed ^ m->blocks ^ 0x464e4421u;
        enqueue(BLK_REQ_WRITE, MARKER_OFF, MARKER_BLOCK, 1, 0);
        break;
    }
    case P_SOAK_FLUSH:
        enqueue(BLK_REQ_FLUSH, 0, 0, 0, 0);
        break;
    case P_DONE:
        break;
    }
    sddf_notify(blk_config.virt.id);
}

static void on_response(blk_resp_status_t status, uint16_t count, uint32_t id)
{
    switch (phase) {
    case P_MARKER_READ: {
        if (id == 1) {
            if (status != BLK_RESP_OK) {
                LOG("block 0 read failed: status %d\n", status);
                failures++;
            } else {
                probe_read = true;
            }
            break;
        }
        const struct marker *m = (const struct marker *)data(MARKER_READ_OFF);
        if (status == BLK_RESP_OK && memcmp(m->magic, MARKER_MAGIC, 8) == 0
            && m->check == (m->gen ^ m->seed ^ m->blocks ^ 0x464e4421u)) {
            marker_found = true;
            gen = FND_READ_ONLY ? m->gen : m->gen + 1;
            seed = FND_READ_ONLY ? m->seed : m->seed + 1;
            LOG("marker: generation %u, seed %u, %u blocks from the previous run\n", m->gen, m->seed, m->blocks);
        } else if (status == BLK_RESP_OK) {
            gen = 1;
            seed = 1;
            LOG("marker: none (blank disk), generation 1\n");
        } else {
            LOG("marker read failed: status %d\n", status);
            failures++;
        }
        break;
    }
    case P_WRITE:
        if (status == BLK_RESP_OK && id < NRANGES && count == ranges[id].count) {
            ok_writes++;
        } else {
            LOG("write %u: status %d count %u (want %u)\n", id, status, count, id < NRANGES ? ranges[id].count : 0);
            failures++;
        }
        break;
    case P_MARKER_WRITE:
        if (status == BLK_RESP_OK) {
            ok_writes++;
        } else {
            LOG("marker write: status %d\n", status);
            failures++;
        }
        break;
    case P_FLUSH:
    case P_BULK_FLUSH:
        if (status == BLK_RESP_OK) {
            ok_flush++;
        } else {
            LOG("flush: status %d\n", status);
            failures++;
        }
        break;
    case P_BULK_WRITE:
        if (status == BLK_RESP_OK && count == BULK_COUNT) {
            ok_writes++;
        } else {
            LOG("bulk write %u: status %d count %u\n", id, status, count);
            failures++;
        }
        break;
    case P_BULK_READ:
        if (status == BLK_RESP_OK && count == BULK_COUNT) {
            ok_reads++;
        } else {
            LOG("bulk read %u: status %d count %u\n", id, status, count);
            failures++;
        }
        break;
    case P_READ:
        if (status == BLK_RESP_OK && id < NRANGES && count == ranges[id].count) {
            ok_reads++;
        } else {
            LOG("read %u: status %d count %u\n", id, status, count);
            failures++;
        }
        break;
    case P_ERRORS:
        if (status != BLK_RESP_OK) {
            errors_answered++;
            LOG("error path %u answered: status %d (as it should)\n", id, status);
        } else {
            LOG("error path %u answered OK - the request should have been refused\n", id);
            failures++;
        }
        break;
    case P_AFTER:
        if (status == BLK_RESP_OK && (FND_READ_ONLY && !marker_found ? true : verify((const uint8_t *)data(READ_OFF), 0, 1, seed) == 0)) {
            ok_reads++;
        } else {
            LOG("read after the error paths: status %d\n", status);
            failures++;
        }
        break;
    case P_STORM:
        storm_answered++;
        if (status == BLK_RESP_OK) {
            storm_ok++;
        }
        LOG("storm FLUSH %u answered: status %d (%lu kcycles)\n", storm_answered, status, (unsigned long)((tsc() - phase_tsc) / 1000));
        break;
    case P_SOAK_WRITE:
    case P_SOAK_MARKER:
    case P_SOAK_FLUSH:
        if (status != BLK_RESP_OK) {
            LOG("soak cycle %u %s: status %d\n", soak_cycles, phase_name[phase], status);
            soak_errors++;
            failures++;
        }
        break;
    case P_DONE:
        break;
    }
}

static void finish_phase(void)
{
    if (phase < P_SOAK_WRITE) {
        LOG("phase %s: %lu kcycles\n", phase_name[phase], (unsigned long)((tsc() - phase_tsc) / 1000));
    }
    if (phase == P_SOAK_FLUSH) {
        soak_cycles++;
        if (soak_cycles % 50 == 0 || soak_cycles == FND_SOAK_CYCLES) {
            LOG("soak: %u cycles committed, generation %u\n", soak_cycles, gen);
        }
        phase = (soak_cycles < FND_SOAK_CYCLES && soak_errors == 0) ? P_SOAK_WRITE : P_DONE;
        if (phase == P_DONE) {
            goto done;
        }
        start_phase();
        return;
    }
    if (phase == P_BULK_READ) {
        uint32_t bad = 0;
        uintptr_t off = READ_OFF;
        for (uint32_t i = 0; i < BULK_REQS; i++) {
            bad += verify((const uint8_t *)data(off), BULK_BLOCK + i * BULK_COUNT, BULK_COUNT, seed);
            off += BULK_COUNT * BLK_TRANSFER_SIZE;
        }
        if (FND_READ_ONLY) {
            LOG("bulk read: %u blocks read (read-only: content not checked)\n", BULK_REQS * BULK_COUNT);
        } else {
            mismatches += bad;
            if (bad) {
                failures++;
            }
            LOG("bulk verify: %u blocks, %u bytes differ\n", BULK_REQS * BULK_COUNT, bad);
        }
    }
    if (phase == P_READ && (!FND_READ_ONLY || marker_found)) {
        uintptr_t off = READ_OFF;
        for (uint32_t i = 0; i < NRANGES; i++) {
            mismatches += verify((const uint8_t *)data(off), ranges[i].block, ranges[i].count, seed);
            off += ranges[i].count * BLK_TRANSFER_SIZE;
        }
        if (mismatches) {
            failures++;
        }
        LOG("verify: %u blocks, %u bytes differ%s\n", DATA_BLOCKS, mismatches,
            FND_READ_ONLY ? " (read-only: against the marker's seed)" : "");
    } else if (phase == P_READ) {
        LOG("read: %u blocks read (read-only, no marker: content not checked)\n", DATA_BLOCKS);
    }
    if (phase == P_MARKER_READ && failures == 0 && probe_read) {
        /* The guard (hardware!): we only write a partition that carries our marker or whose block 0 is all
         * zeros (a fresh partition). Anything else (a filesystem, a boot sector) is somebody's data: refuse. */
        const uint8_t *b0 = (const uint8_t *)data(PROBE_OFF);
        bool empty = true;
        for (uint32_t j = 0; j < BLK_TRANSFER_SIZE && empty; j++) {
            empty = b0[j] == 0;
        }
        if (!marker_found && !empty) {
            if (FND_READ_ONLY) {
                LOG("block 0 of the partition is not empty and there is no marker: not our partition; read-only, so fine "
                    "(first bytes %02x %02x %02x %02x %02x %02x %02x %02x)\n", b0[0], b0[1], b0[2], b0[3], b0[4], b0[5],
                    b0[6], b0[7]);
            } else {
                LOG("block 0 of the partition is not empty and there is no marker: not our partition, refusing to write "
                    "(first bytes %02x %02x %02x %02x %02x %02x %02x %02x)\n", b0[0], b0[1], b0[2], b0[3], b0[4], b0[5],
                    b0[6], b0[7]);
                failures++;
            }
        }
    }
    if (phase == P_MARKER_READ && failures) {
        phase = P_DONE;
    } else if (phase == P_AFTER && FND_FLUSH_STORM > 0 && !FND_READ_ONLY) {
        phase = P_STORM;
    } else if (phase == P_STORM && storm_sent < FND_FLUSH_STORM) {
        /* stay: the next FLUSH of the storm */
    } else if (phase == P_AFTER || phase == P_STORM) {
        phase = (FND_SOAK_CYCLES > 0 && failures == 0 && !FND_READ_ONLY) ? P_SOAK_WRITE : P_DONE;
    } else {
        phase++;
    }
    while (FND_READ_ONLY && (phase == P_WRITE || phase == P_MARKER_WRITE || phase == P_FLUSH || phase == P_BULK_WRITE
                             || phase == P_BULK_FLUSH)) {
        phase++; /* read-only: no writing phases */
    }
done:
    if (phase == P_DONE) {
        LOG("writes %u/%u, flush %u/%u, reads %u/%u, error paths answered %u/4, verify mismatches %u, "
            "notifications %u, soak cycles %u/%u, generation %u (marker %s)\n",
            ok_writes, (unsigned)EXPECTED_WRITES, ok_flush, (unsigned)EXPECTED_FLUSH, ok_reads, (unsigned)EXPECTED_READS,
            errors_answered, mismatches, notifications, soak_cycles, (unsigned)FND_SOAK_CYCLES, gen,
            marker_found ? "found" : "new");
        if (FND_FLUSH_STORM > 0) {
            LOG("storm answered %u/%u (%s), %u of them OK\n", storm_answered, (unsigned)FND_FLUSH_STORM,
                storm_answered == FND_FLUSH_STORM ? "all" : "NOT all", storm_ok);
        }
        bool pass = failures == 0 && ok_writes == EXPECTED_WRITES && ok_flush == EXPECTED_FLUSH
                 && ok_reads == EXPECTED_READS && errors_answered == 4 && mismatches == 0
                 && soak_cycles == FND_SOAK_CYCLES && storm_answered == FND_FLUSH_STORM && storm_ok == storm_answered;
        sddf_printf("FND-NVME: %s gen=%u seed=%u blocks=%u capacity=%lu serial=%s%s\n", pass ? "PASS" : "FAIL", gen,
                    seed, DATA_BLOCKS, storage_info->capacity, storage_info->serial_number,
                    FND_READ_ONLY ? " mode=read-only" : "");
        return;
    }
    start_phase();
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    serial_queue_init(&serial_tx_queue_handle, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);
    serial_putchar_init(serial_config.tx.id, &serial_tx_queue_handle);

    assert(blk_config_check_magic(&blk_config));
    blk_queue_init(&blk_queue, blk_config.virt.req_queue.vaddr, blk_config.virt.resp_queue.vaddr,
                   blk_config.virt.num_buffers);
    storage_info = blk_config.virt.storage_info.vaddr;

    /* Lowest priority: spinning here only runs when nothing else can. */
    while (!blk_storage_is_ready(storage_info));
    LOG("disk ready: %lu blocks of %u (partition), sector %u, serial '%s', queue depth %u, data region %lu KiB\n",
        storage_info->capacity, BLK_TRANSFER_SIZE, storage_info->sector_size, storage_info->serial_number,
        storage_info->queue_depth, (unsigned long)blk_config.data.size / 1024);
    assert(blk_config.data.size >= READ_OFF + OVERSIZE_BLOCKS * BLK_TRANSFER_SIZE);
    if (storage_info->capacity <= BULK_BLOCK + BULK_REQS * BULK_COUNT) {
        sddf_printf("FND-NVME: FAIL partition too small (%lu blocks)\n", storage_info->capacity);
        phase = P_DONE;
        return;
    }
    start_phase();
}

void notified(sddf_channel ch)
{
    if (ch != blk_config.virt.id) {
        return;
    }
    notifications++;
    blk_resp_status_t status;
    uint16_t count;
    uint32_t id;
    while (blk_dequeue_resp(&blk_queue, &status, &count, &id) == 0) {
        if (pending == 0) {
            LOG("unexpected response id %u in phase %s\n", id, phase_name[phase]);
            failures++;
            continue;
        }
        pending--;
        on_response(status, count, id);
    }
    if (pending == 0 && phase != P_DONE) {
        finish_phase();
    }
}
