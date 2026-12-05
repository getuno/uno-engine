/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm 8.1: libFuzzer harness for libvmm's virtio-blk (PCI) as the cell VMM ships it
 * (manager/sys/cell_disk.c over the disk ring window, v13/patches/libvmm/0003-0004 and 0006-0008), with BOTH sides hostile:
 *
 *  - the guest: BAR accesses (common config, device config, notify), the virtqueue's rings and descriptor
 *    chains (direct and indirect, any address, length, flags) and every byte of its RAM;
 *  - the server of the sDDF queues (the backend in the service VM): responses with any id, status and
 *    count, any queue index, the plug word, `blk_storage_info` changed after init.
 *
 * The input is a list of operations (see `step`). Properties checked (a violation is a crash):
 *  - memory: ASan/UBSan; libvmm touches the window only at its info page, the two queues and the data area
 *    (the rest is poisoned); guest RAM only inside the RAM region (outside, gpa_to_hva() is NULL);
 *  - every sDDF request the VMM puts in the queue names a block-aligned range inside the data area, a code it
 *    may send, and no write on a read-only disk;
 *  - the device's own pointers (queues, data region, storage info) never change after init, and a request in
 *    flight holds data cells inside the data region (catches writes inside the device struct, which ASan
 *    cannot see);
 *  - a failed libvmm assert = the VMM traps (debug build): with FUZZ_ASSERT_ABORT=1 (how the fixed tree is
 *    fuzzed and replay.sh runs) a crash; without it the input ends there (for a tree with known asserts).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <microkit.h>
#include <libvmm/guest_ram.h>
#include <libvmm/virq.h>
#include <libvmm/virtio/config.h>
#include <libvmm/virtio/block.h>
#include <libvmm/virtio/pci.h>
#include <libvmm/virtio/virtio.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/storage_info.h>
#include <uno_ring.h>

#include "fuzz_common.h"

bool virtio_pci_bar_fault_handle(pci_dev_handle_t pci_dev_handle, uint64_t bar_offset, bool is_read,
                                 int access_width_bytes, uint64_t *data, void *cookie);

#define DISK_CH 6
#define BAR_COMMON 0x0
#define BAR_ISR 0x1000
#define BAR_DEVCFG 0x2000
#define BAR_NOTIFY 0x3000
#define BAR_SIZE 0x4000

/* where the harness's "driver" puts the virtqueue in guest RAM (the guest may put it anywhere else) */
#define Q_DESC (FUZZ_RAM_GPA + 0x0000)
#define Q_AVAIL (FUZZ_RAM_GPA + 0x1000)
#define Q_USED (FUZZ_RAM_GPA + 0x2000)
#define Q_DATA (FUZZ_RAM_GPA + 0x4000)
#define Q_BIG (FUZZ_RAM_GPA + 0x10000)

static struct virtio_blk_device disk;
static blk_queue_handle_t disk_queues;
static bool read_only;
static uint16_t qnum;           /* the queue size the harness's driver set */
static uint16_t avail_idx;      /* its copy of avail->idx */
static uint16_t next_desc;      /* next free descriptor slot it uses */
static uint32_t data_cursor;    /* next free byte of its data area in RAM */

/* what must not change after init */
static struct {
    blk_req_queue_t *req;
    blk_resp_queue_t *resp;
    uintptr_t data_region;
    blk_storage_info_t *info;
    uint32_t cap;
    size_t cells;
} pinned;
static uint32_t srv_head; /* the honest server's head of the request queue */

static void *ram(uint64_t gpa)
{
    return fuzz_ram + (gpa - FUZZ_RAM_GPA);
}

/* One BAR access of the guest. Apart from a status write (a reset clears the device) and a queue kick, an
 * access may change only the registers it names: the transport's registers and the queues' (common config),
 * the interrupt status (ISR) or the device's configuration space (device config). Every other byte of the
 * device must be as it was: ASan cannot see a write that stays inside the device's struct. */
static bool bar(uint64_t off, bool is_read, uint64_t *val)
{
    static struct virtio_blk_device before;
    memcpy(&before, &disk, sizeof(disk));
    bool ok = virtio_pci_bar_fault_handle(1, off, is_read, 4, val, &disk.virtio_device);
    const size_t dev_regs[2] = { 0, sizeof(struct virtio_device) };
    const size_t config[2] = { offsetof(struct virtio_blk_device, config), sizeof(disk.config) };
    const size_t vqs[2] = { offsetof(struct virtio_blk_device, vqs), sizeof(disk.vqs) };
    if (off < BAR_ISR) {
        if (is_read || off != BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS) {
            const size_t allowed[][2] = { { dev_regs[0], dev_regs[1] }, { vqs[0], vqs[1] } };
            fuzz_only_changed(&before, &disk, sizeof(disk), allowed, 2, "a common-config access");
        }
    } else if (off < BAR_DEVCFG) {
        const size_t allowed[][2] = { { dev_regs[0], dev_regs[1] } };
        fuzz_only_changed(&before, &disk, sizeof(disk), allowed, 1, "an ISR access");
    } else if (off < BAR_NOTIFY) {
        const size_t allowed[][2] = { { config[0], config[1] }, { dev_regs[0], dev_regs[1] } };
        fuzz_only_changed(&before, &disk, sizeof(disk), allowed, is_read ? 1 : 2, "a device-config access");
        /* a read past the configuration space must not show the guest the VMM's memory behind it */
        uint64_t c = off - BAR_DEVCFG;
        if (is_read && ok && c + 4 > sizeof(disk.config)) {
            uint64_t inside = c < sizeof(disk.config) ? sizeof(disk.config) - c : 0;
            FUZZ_CHECK((*val & 0xffffffffull) >> (8 * inside) == 0);
        }
    }
    return ok;
}

static void bar_w(uint64_t off, uint32_t v)
{
    uint64_t d = v;
    bar(off, false, &d);
}

static void init_device(fuzz_in_t *in)
{
    uint8_t *w = fuzz_window;
    uint8_t flags = fin_u8(in);
    read_only = flags & 1;
    blk_storage_info_t *info = (blk_storage_info_t *)(w + UNO_RING_INFO_OFF);
    info->read_only = read_only;
    info->capacity = (flags & 2) ? fin_u64(in) : 8192;
    info->ready = true;
    blk_queue_init(&disk_queues, (blk_req_queue_t *)(w + UNO_RING_BLK_REQ_Q_OFF),
                   (blk_resp_queue_t *)(w + UNO_RING_BLK_RESP_Q_OFF), UNO_RING_BLK_QUEUE_CAP);
    memset(&disk, 0, sizeof(disk));
    if (!virtio_pci_blk_init(&disk, 0, 3, X86_IOAPIC_IRQ_ROUTE(0, 11), (uintptr_t)(w + UNO_RING_DATA_OFF),
                             UNO_RING_DATA_SIZE, info, &disk_queues, UNO_RING_BLK_QUEUE_CAP, DISK_CH)) {
        abort();
    }
    pinned.req = disk.queue_h.req_queue;
    pinned.resp = disk.queue_h.resp_queue;
    pinned.data_region = disk.data_region;
    pinned.info = disk.storage_info;
    pinned.cap = disk.queue_h.capacity;
    pinned.cells = disk.num_sddf_data_cells;
    /* libvmm may touch: the info page (read), the queues, the data area */
    static const uint64_t allowed[][2] = {
        { UNO_RING_INFO_OFF, sizeof(blk_storage_info_t) },
        { UNO_RING_BLK_REQ_Q_OFF, sizeof(blk_req_queue_t) + UNO_RING_BLK_QUEUE_CAP * sizeof(blk_req_t) },
        { UNO_RING_BLK_RESP_Q_OFF, sizeof(blk_resp_queue_t) + UNO_RING_BLK_QUEUE_CAP * sizeof(blk_resp_t) },
        { UNO_RING_DATA_OFF, UNO_RING_DATA_SIZE },
    };
    fuzz_window_allow_only(allowed, 4);
    qnum = 0;
    srv_head = 0;
    avail_idx = 0;
    next_desc = 0;
    data_cursor = 0;
}

/* The harness's well-behaved driver: queue size `n`, rings at Q_*, features, DRIVER_OK. */
static void driver_setup(uint16_t n)
{
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE_SEL, 0);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE,
          BIT(VIRTIO_BLK_F_FLUSH) | BIT(VIRTIO_BLK_F_BLK_SIZE) | BIT(VIRTIO_BLK_F_SEG_MAX) | BIT(VIRTIO_F_INDIRECT_DESC));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE_SEL, 1);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE, BIT_HIGH(VIRTIO_F_VERSION_1));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS,
          VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER | VIRTIO_CONFIG_S_FEATURES_OK);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_SELECT, 0);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_SIZE, n);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_DESC_LO, (uint32_t)Q_DESC);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_DESC_HI, (uint32_t)(Q_DESC >> 32));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_AVAIL_LO, (uint32_t)Q_AVAIL);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_AVAIL_HI, (uint32_t)(Q_AVAIL >> 32));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_USED_LO, (uint32_t)Q_USED);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_USED_HI, (uint32_t)(Q_USED >> 32));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_ENABLE, 1);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER
                                                         | VIRTIO_CONFIG_S_FEATURES_OK | VIRTIO_CONFIG_S_DRIVER_OK);
    qnum = n;
    avail_idx = ((struct virtq_avail *)ram(Q_AVAIL))->idx;
}

static struct virtq_desc *desc_at(uint16_t i)
{
    return &((struct virtq_desc *)ram(Q_DESC))[i % qnum];
}

/* A request chain as a driver builds it, its shape and numbers from the input: header (type, sector), data
 * segments, a status byte; direct or through an indirect table; then offered in the avail ring. */
static void driver_request(fuzz_in_t *in)
{
    if (!qnum || qnum > 256) {
        return;
    }
    static const uint32_t types[] = { VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID };
    uint8_t shape = fin_u8(in);
    uint32_t type = (shape & 0x80) ? fin_u32(in) : types[shape & 3];
    uint64_t sector = (shape & 0x40) ? fin_u64(in) : fin_u8(in);
    int nseg = (shape >> 2) & 3;
    bool indirect = shape & 0x10;
    bool odd_len = shape & 0x20;

    struct virtq_desc chain[6];
    int n = 0;
    uint64_t hdr = Q_DATA + data_cursor;
    struct virtio_blk_outhdr h = { .type = type, .ioprio = 0, .sector = sector };
    data_cursor = (data_cursor + 16 + 15) & 0x7fff;
    memcpy(ram(hdr), &h, sizeof(h));
    chain[n++] = (struct virtq_desc) { hdr, sizeof(h), VIRTQ_DESC_F_NEXT, 0 };
    for (int s = 0; s < nseg; s++) {
        uint32_t len = 512u * (1 + fin_u8(in) % 16);
        if (odd_len) {
            len = fin_u16(in);
        }
        if (data_cursor + len > 0x8000) {
            data_cursor = 0;
        }
        uint64_t gpa = Q_DATA + data_cursor;
        data_cursor = (data_cursor + len + 15) & 0x7fff;
        chain[n++] = (struct virtq_desc) { gpa, len, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 0 };
    }
    uint64_t st = Q_DATA + data_cursor;
    data_cursor = (data_cursor + 16) & 0x7fff;
    chain[n++] = (struct virtq_desc) { st, 1, VIRTQ_DESC_F_WRITE, 0 };

    uint16_t head = next_desc % qnum;
    if (indirect) {
        /* the table in the data area, one descriptor in the ring */
        uint64_t tab = Q_DATA + 0x7000 + (head % 8) * 0x100;
        for (int i = 0; i < n; i++) {
            chain[i].next = i + 1;
            if (i == n - 1) {
                chain[i].flags &= ~VIRTQ_DESC_F_NEXT;
            }
        }
        memcpy(ram(tab), chain, n * sizeof(chain[0]));
        *desc_at(head) = (struct virtq_desc) { tab, n * sizeof(chain[0]), VIRTQ_DESC_F_INDIRECT, 0 };
        next_desc++;
    } else {
        for (int i = 0; i < n; i++) {
            uint16_t me = (head + i) % qnum;
            chain[i].next = (head + i + 1) % qnum;
            if (i == n - 1) {
                chain[i].flags &= ~VIRTQ_DESC_F_NEXT;
            }
            *desc_at(me) = chain[i];
        }
        next_desc += n;
    }
    struct virtq_avail *av = ram(Q_AVAIL);
    av->ring[avail_idx % qnum] = head;
    avail_idx++;
    av->idx = avail_idx;
}

/* A read or write with one data descriptor of 512 * (1 + n) bytes in the big area of RAM (Q_BIG..end):
 * header, body, status, direct. */
static void driver_big_request(fuzz_in_t *in)
{
    if (!qnum || qnum > 256) {
        return;
    }
    uint8_t shape = fin_u8(in);
    uint64_t sector = fin_u16(in);
    uint32_t len = 512u * (1 + fin_u16(in) % ((FUZZ_RAM_SIZE - (Q_BIG - FUZZ_RAM_GPA)) / 512));
    uint64_t hdr = Q_DATA + 0x7f00 - 32 * (next_desc % 4);
    struct virtio_blk_outhdr h = { .type = (shape & 1) ? VIRTIO_BLK_T_OUT : VIRTIO_BLK_T_IN, .sector = sector };
    memcpy(ram(hdr), &h, sizeof(h));
    struct virtq_desc chain[3] = {
        { hdr, sizeof(h), VIRTQ_DESC_F_NEXT, 0 },
        { Q_BIG, len, VIRTQ_DESC_F_NEXT | ((shape & 1) ? 0 : VIRTQ_DESC_F_WRITE), 0 },
        { hdr + 16, 1, VIRTQ_DESC_F_WRITE, 0 },
    };
    uint16_t head = next_desc % qnum;
    for (int i = 0; i < 3; i++) {
        chain[i].next = (head + i + 1) % qnum;
        if (i == 2) {
            chain[i].flags &= ~VIRTQ_DESC_F_NEXT;
        }
        *desc_at((head + i) % qnum) = chain[i];
    }
    next_desc += 3;
    struct virtq_avail *av = ram(Q_AVAIL);
    av->ring[avail_idx % qnum] = head;
    avail_idx++;
    av->idx = avail_idx;
}

/* The server's view of what the VMM asks: every request in the queue must be one it may send. */
static void check_request(const blk_req_t *r)
{
    FUZZ_CHECK(r->code == BLK_REQ_READ || r->code == BLK_REQ_WRITE || r->code == BLK_REQ_FLUSH);
    FUZZ_CHECK(!(read_only && r->code == BLK_REQ_WRITE));
    if (r->code == BLK_REQ_READ || r->code == BLK_REQ_WRITE) {
        FUZZ_CHECK(r->count > 0);
        FUZZ_CHECK(r->io_or_offset % UNO_RING_BLOCK == 0);
        FUZZ_CHECK(r->io_or_offset < UNO_RING_DATA_SIZE);
        FUZZ_CHECK((uint64_t)r->count * UNO_RING_BLOCK <= UNO_RING_DATA_SIZE - r->io_or_offset);
        FUZZ_CHECK(r->id < SDDF_MAX_QUEUE_CAPACITY);
    }
}

/* An honest server: answer up to `k` requests, each with its own id; `status` picks OK or an error. */
static void server_honest(fuzz_in_t *in)
{
    uint8_t k = fin_u8(in) % 9;
    uint8_t st = fin_u8(in);
    blk_req_queue_t *q = pinned.req;
    blk_resp_queue_t *rq = pinned.resp;
    /* the honest server keeps its own head: the slots past it up to the tail are what the VMM wrote, whatever
     * a hostile step (server_hostile_indices) left in the shared head */
    if (q->tail - srv_head > UNO_RING_BLK_QUEUE_CAP) {
        srv_head = q->tail - UNO_RING_BLK_QUEUE_CAP;
    }
    if (fuzz_verbose()) {
        fprintf(stderr, "server: req queue head %u (shared %u) tail %u\n", srv_head, q->head, q->tail);
    }
    for (int i = 0; i < k && q->tail != srv_head; i++) {
        blk_req_t r = q->buffers[srv_head % UNO_RING_BLK_QUEUE_CAP];
        q->head = ++srv_head;
        check_request(&r);
        if (fuzz_verbose()) {
            fprintf(stderr, "server: req code %u off %#lx block %lu count %u id %u\n", r.code, r.io_or_offset,
                    r.block_number, r.count, r.id);
        }
        if (r.code == BLK_REQ_READ && r.io_or_offset < UNO_RING_DATA_SIZE && r.count) {
            memset(fuzz_window + UNO_RING_DATA_OFF + r.io_or_offset, 0xa5, UNO_RING_BLOCK);
        }
        blk_resp_t *p = &rq->buffers[rq->tail % UNO_RING_BLK_QUEUE_CAP];
        p->status = (st >> (i % 8)) & 1 ? BLK_RESP_ERR_IO : BLK_RESP_OK;
        p->success_count = r.count;
        p->id = r.id;
        rq->tail++;
    }
    virtio_blk_handle_resp(&disk);
}

/* A hostile server: one response with any id/status/count. */
static void server_hostile_resp(fuzz_in_t *in)
{
    blk_resp_queue_t *rq = pinned.resp;
    blk_resp_t *p = &rq->buffers[rq->tail % UNO_RING_BLK_QUEUE_CAP];
    uint8_t sel = fin_u8(in);
    p->status = fin_u8(in) % 5;
    p->success_count = fin_u16(in);
    p->id = (sel & 1) ? fin_u32(in) : fin_u8(in) % SDDF_MAX_QUEUE_CAPACITY;
    rq->tail++;
    if (sel & 2) {
        virtio_blk_handle_resp(&disk);
    }
}

static void server_hostile_indices(fuzz_in_t *in)
{
    uint8_t sel = fin_u8(in);
    if (sel & 1) {
        pinned.req->head = fin_u32(in);
    }
    if (sel & 2) {
        pinned.resp->tail = fin_u32(in);
    }
    if (sel & 4) {
        pinned.req->plugged = fin_u8(in) & 1;
    }
    if (sel & 8) {
        /* the server rewrites the info page after init */
        pinned.info->read_only = fin_u8(in) & 1;
        pinned.info->capacity = fin_u64(in);
    }
    if (sel & 16) {
        virtio_blk_handle_resp(&disk);
    }
}

static void check_device(void)
{
    FUZZ_CHECK(disk.queue_h.req_queue == pinned.req);
    FUZZ_CHECK(disk.queue_h.resp_queue == pinned.resp);
    FUZZ_CHECK(disk.queue_h.capacity == pinned.cap);
    FUZZ_CHECK(disk.data_region == pinned.data_region);
    FUZZ_CHECK(disk.storage_info == pinned.info);
    FUZZ_CHECK(disk.num_sddf_data_cells == pinned.cells);
    FUZZ_CHECK(disk.read_only == read_only);
    FUZZ_CHECK(disk.virtio_device.device_data == &disk);
    FUZZ_CHECK(disk.virtio_device.vqs == disk.vqs);
    for (int i = 0; i < SDDF_MAX_QUEUE_CAPACITY; i++) {
        reqbk_t *r = &disk.reqsbk[i];
        FUZZ_CHECK(r->state <= VIRTIO_BLK_REQ_STATE_RMW_WRITING);
        if (r->state != VIRTIO_BLK_REQ_STATE_INVALID && r->state != VIRTIO_BLK_REQ_STATE_FLUSHING
            && r->sddf_count_in_flight) {
            FUZZ_CHECK(r->sddf_data_cell_base >= pinned.data_region);
            FUZZ_CHECK(r->sddf_data_cell_base + (uint64_t)r->sddf_count_in_flight * UNO_RING_BLOCK
                       <= pinned.data_region + pinned.cells * UNO_RING_BLOCK);
        }
    }
}

static void step(fuzz_in_t *in)
{
    uint8_t op = fin_u8(in);
    switch (op % 13) {
    case 0: { /* the guest writes its RAM */
        uint16_t off = fin_u16(in) % FUZZ_RAM_SIZE;
        uint8_t len = fin_u8(in);
        for (int i = 0; i < len && off + i < FUZZ_RAM_SIZE; i++) {
            fuzz_ram[off + i] = fin_u8(in);
        }
        break;
    }
    case 1: { /* the guest writes the BAR anywhere */
        uint64_t v = fin_u32(in);
        bar(fin_u16(in) % BAR_SIZE, false, &v);
        break;
    }
    case 2: { /* the guest reads the BAR anywhere */
        uint64_t v = 0;
        bar(fin_u16(in) % BAR_SIZE, true, &v);
        break;
    }
    case 3: /* a driver brings the device up */
        driver_setup((fin_u8(in) & 1) ? VIRTIO_PCI_QUEUE_SIZE : 1u << (fin_u8(in) % 9));
        break;
    case 4:
    case 5:
        driver_request(in);
        break;
    case 6: /* the guest kicks the queue */
        bar_w(BAR_NOTIFY, fin_u8(in) & 1);
        break;
    case 7:
    case 8:
        server_honest(in);
        break;
    case 9:
        server_hostile_resp(in);
        break;
    case 10:
        server_hostile_indices(in);
        break;
    case 11: { /* the guest rewrites a descriptor of the queue */
        if (qnum && qnum <= 256) {
            struct virtq_desc *d = desc_at(fin_u8(in));
            d->addr = (fin_u8(in) & 1) ? fin_u64(in) : FUZZ_RAM_GPA + fin_u16(in);
            d->len = fin_u32(in);
            d->flags = fin_u16(in);
            d->next = fin_u16(in);
        }
        break;
    }
    case 12: /* a request with one big body (up to ~4 MiB, past the data region: chunked) */
        driver_big_request(in);
        break;
    }
    check_device();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_in_t in = { data, size };
    fuzz_reset();
    init_device(&in);
    if (setjmp(fuzz_vmm_died) == 0) {
        for (int steps = 0; fin_more(&in) && steps < 256; steps++) {
            step(&in);
        }
    }
    fuzz_window_unpoison();
    return 0;
}
