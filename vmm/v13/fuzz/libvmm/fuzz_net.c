/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm 8.1: libFuzzer harness for libvmm's virtio-net (PCI) as the cell VMM ships it
 * (manager/sys/cell_net.c over the network ring window, v13/patches/libvmm/0001 and 0005 with
 * virtio_net_set_untrusted_server on), with BOTH sides hostile:
 *
 *  - the guest: BAR accesses, both virtqueues' rings and chains, every byte of its RAM, any frame;
 *  - the server of the four sDDF net queues (the backend in the service VM): any descriptor (offset, length)
 *    in rx active and tx free, any queue index, the "signal me" words.
 *
 * Properties (a violation is a crash): ASan/UBSan; libvmm touches the window only at the four queues and the
 * two data areas (rest poisoned); every descriptor the VMM hands the server (tx active, rx free) names a whole
 * buffer of its area, a tx frame is at most a buffer long; the device's own pointers never change. A failed
 * libvmm assert = the VMM traps (debug build): the input ends there.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <microkit.h>
#include <libvmm/guest_ram.h>
#include <libvmm/virq.h>
#include <libvmm/virtio/config.h>
#include <libvmm/virtio/net.h>
#include <libvmm/virtio/pci.h>
#include <libvmm/virtio/virtio.h>
#include <sddf/network/queue.h>
#include <uno_ring.h>

#include "fuzz_common.h"

bool virtio_pci_bar_fault_handle(pci_dev_handle_t pci_dev_handle, uint64_t bar_offset, bool is_read,
                                 int access_width_bytes, uint64_t *data, void *cookie);

#define NET_CH 8
#define BAR_COMMON 0x0
#define BAR_ISR 0x1000
#define BAR_DEVCFG 0x2000
#define BAR_NOTIFY 0x3000
#define BAR_SIZE 0x4000
#define HDR_LEN sizeof(struct virtio_net_hdr_mrg_rxbuf)

/* the harness driver's two virtqueues in guest RAM: q 0 (RX) and q 1 (TX) */
#define Q_BASE(q) (FUZZ_RAM_GPA + (q) * 0x3000)
#define Q_DESC(q) (Q_BASE(q) + 0x0000)
#define Q_AVAIL(q) (Q_BASE(q) + 0x1000)
#define Q_USED(q) (Q_BASE(q) + 0x2000)
#define Q_DATA (FUZZ_RAM_GPA + 0x8000)

static struct virtio_net_device net;
static net_queue_handle_t net_rx, net_tx;
static uint16_t qnum[2];
static uint16_t avail_idx[2];
static uint16_t next_desc[2];
static uint32_t data_cursor;

static struct {
    net_queue_handle_t rx, tx;
    void *rx_data, *tx_data;
} pinned;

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
    static struct virtio_net_device before;
    memcpy(&before, &net, sizeof(net));
    bool ok = virtio_pci_bar_fault_handle(1, off, is_read, 4, val, &net.virtio_device);
    const size_t dev_regs[2] = { 0, sizeof(struct virtio_device) };
    const size_t config[2] = { offsetof(struct virtio_net_device, config), sizeof(net.config) };
    const size_t vqs[2] = { offsetof(struct virtio_net_device, vqs), sizeof(net.vqs) };
    if (off < BAR_ISR) {
        if (is_read || off != BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS) {
            const size_t allowed[][2] = { { dev_regs[0], dev_regs[1] }, { vqs[0], vqs[1] } };
            fuzz_only_changed(&before, &net, sizeof(net), allowed, 2, "a common-config access");
        }
    } else if (off < BAR_DEVCFG) {
        const size_t allowed[][2] = { { dev_regs[0], dev_regs[1] } };
        fuzz_only_changed(&before, &net, sizeof(net), allowed, 1, "an ISR access");
    } else if (off < BAR_NOTIFY) {
        const size_t allowed[][2] = { { config[0], config[1] }, { dev_regs[0], dev_regs[1] } };
        fuzz_only_changed(&before, &net, sizeof(net), allowed, is_read ? 1 : 2, "a device-config access");
    }
    return ok;
}

static void bar_w(uint64_t off, uint32_t v)
{
    uint64_t d = v;
    bar(off, false, &d);
}

static void init_device(void)
{
    uint8_t *w = fuzz_window;
    net_queue_init(&net_rx, (net_queue_t *)(w + UNO_RING_NET_RX_FREE_OFF), (net_queue_t *)(w + UNO_RING_NET_RX_ACTIVE_OFF),
                   UNO_RING_NET_QUEUE_CAP);
    net_queue_init(&net_tx, (net_queue_t *)(w + UNO_RING_NET_TX_FREE_OFF), (net_queue_t *)(w + UNO_RING_NET_TX_ACTIVE_OFF),
                   UNO_RING_NET_QUEUE_CAP);
    net_buffers_init(&net_rx, 0);
    net_buffers_init(&net_tx, 0);
    net_request_signal_active(&net_rx);
    uint8_t mac[6] = { 2, 0, 0, 0, 0, 7 };
    memset(&net, 0, sizeof(net));
    if (!virtio_pci_net_init(&net, 0, 4, X86_IOAPIC_IRQ_ROUTE(0, 10), &net_rx, &net_tx,
                             (uintptr_t)(w + UNO_RING_NET_RX_DATA_OFF), (uintptr_t)(w + UNO_RING_NET_TX_DATA_OFF), NET_CH,
                             NET_CH, mac, false)) {
        abort();
    }
    virtio_net_set_untrusted_server(&net, UNO_RING_NET_RX_DATA_SIZE, UNO_RING_NET_TX_DATA_SIZE);
    pinned.rx = net.rx;
    pinned.tx = net.tx;
    pinned.rx_data = net.rx_data;
    pinned.tx_data = net.tx_data;
    const uint64_t qbytes = sizeof(net_queue_t) + UNO_RING_NET_QUEUE_CAP * sizeof(net_buff_desc_t);
    const uint64_t allowed[][2] = {
        { UNO_RING_NET_RX_FREE_OFF, qbytes },
        { UNO_RING_NET_RX_ACTIVE_OFF, qbytes },
        { UNO_RING_NET_TX_FREE_OFF, qbytes },
        { UNO_RING_NET_TX_ACTIVE_OFF, qbytes },
        { UNO_RING_NET_RX_DATA_OFF, UNO_RING_NET_RX_DATA_SIZE },
        { UNO_RING_NET_TX_DATA_OFF, UNO_RING_NET_TX_DATA_SIZE },
    };
    fuzz_window_allow_only(allowed, 6);
    memset(qnum, 0, sizeof(qnum));
    memset(avail_idx, 0, sizeof(avail_idx));
    memset(next_desc, 0, sizeof(next_desc));
    data_cursor = 0;
}

static void driver_setup(uint16_t n, uint8_t which)
{
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE_SEL, 0);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE, BIT(VIRTIO_NET_F_MAC) | BIT(VIRTIO_F_INDIRECT_DESC));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE_SEL, 1);
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DRI_FEATURE, BIT_HIGH(VIRTIO_F_VERSION_1));
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS,
          VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER | VIRTIO_CONFIG_S_FEATURES_OK);
    for (int q = 0; q < 2; q++) {
        if (!(which & (1 << q))) {
            continue;
        }
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_SELECT, q);
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_SIZE, n);
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_DESC_LO, (uint32_t)Q_DESC(q));
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_DESC_HI, (uint32_t)(Q_DESC(q) >> 32));
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_AVAIL_LO, (uint32_t)Q_AVAIL(q));
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_AVAIL_HI, (uint32_t)(Q_AVAIL(q) >> 32));
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_USED_LO, (uint32_t)Q_USED(q));
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_USED_HI, (uint32_t)(Q_USED(q) >> 32));
        bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_Q_ENABLE, 1);
        qnum[q] = n;
        avail_idx[q] = ((struct virtq_avail *)ram(Q_AVAIL(q)))->idx;
    }
    bar_w(BAR_COMMON + VIRTIO_PCI_COMMON_DEV_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER
                                                         | VIRTIO_CONFIG_S_FEATURES_OK | VIRTIO_CONFIG_S_DRIVER_OK);
}

static struct virtq_desc *desc_at(int q, uint16_t i)
{
    return &((struct virtq_desc *)ram(Q_DESC(q)))[i % qnum[q]];
}

static uint64_t data_alloc(uint32_t len)
{
    if (data_cursor + len > 0x7000) {
        data_cursor = 0;
    }
    uint64_t gpa = Q_DATA + data_cursor;
    data_cursor = (data_cursor + len + 15) & ~15u;
    return gpa;
}

/* A chain of 1..3 segments of the given total, direct or indirect, offered on queue q. For TX the frame
 * bytes come from the input (header first). */
static void driver_chain(fuzz_in_t *in, int q)
{
    if (!qnum[q] || qnum[q] > 256) {
        return;
    }
    uint8_t shape = fin_u8(in);
    uint32_t total = (shape & 0x80) ? fin_u16(in) % 0x1800 : HDR_LEN + (q ? 14 + fin_u8(in) * 6 : 1514);
    int nseg = 1 + (shape & 3) % 3;
    bool indirect = shape & 4;
    struct virtq_desc chain[3];
    uint32_t left = total;
    for (int s = 0; s < nseg; s++) {
        uint32_t len = (s == nseg - 1) ? left : (left ? fin_u16(in) % (left + 1) : 0);
        left -= len;
        uint64_t gpa = data_alloc(len ? len : 1);
        if (q == 1) {
            /* the first bytes of the segment (virtio-net header, Ethernet and IP headers) from the input */
            uint32_t nb = fin_u8(in) % 65;
            for (uint32_t i = 0; i < nb; i++) {
                uint8_t b = fin_u8(in);
                if (i < len) {
                    ((uint8_t *)ram(gpa))[i] = b;
                }
            }
        }
        chain[s] = (struct virtq_desc) { gpa, len, VIRTQ_DESC_F_NEXT | (q == 0 ? VIRTQ_DESC_F_WRITE : 0), 0 };
    }
    uint16_t head = next_desc[q] % qnum[q];
    if (indirect) {
        uint64_t tab = data_alloc(sizeof(chain));
        for (int i = 0; i < nseg; i++) {
            chain[i].next = i + 1;
            if (i == nseg - 1) {
                chain[i].flags &= ~VIRTQ_DESC_F_NEXT;
            }
        }
        memcpy(ram(tab), chain, nseg * sizeof(chain[0]));
        *desc_at(q, head) = (struct virtq_desc) { tab, nseg * sizeof(chain[0]), VIRTQ_DESC_F_INDIRECT, 0 };
        next_desc[q]++;
    } else {
        for (int i = 0; i < nseg; i++) {
            chain[i].next = (head + i + 1) % qnum[q];
            if (i == nseg - 1) {
                chain[i].flags &= ~VIRTQ_DESC_F_NEXT;
            }
            *desc_at(q, head + i) = chain[i];
        }
        next_desc[q] += nseg;
    }
    struct virtq_avail *av = ram(Q_AVAIL(q));
    av->ring[avail_idx[q] % qnum[q]] = head;
    avail_idx[q]++;
    av->idx = avail_idx[q];
}

static bool buffer_of(uint64_t off, uint64_t size)
{
    return off % NET_BUFFER_SIZE == 0 && off <= size - NET_BUFFER_SIZE;
}

/* An honest server: takes the guest's frames from tx active (checking what the VMM put there) and returns the
 * buffers to tx free; fills up to k rx free buffers with frames of the given lengths into rx active. */
static void server_honest(fuzz_in_t *in)
{
    net_queue_t *txa = pinned.tx.active, *txf = pinned.tx.free;
    if (fuzz_verbose()) {
        fprintf(stderr, "server: tx active %u..%u, tx free %u..%u, rx free %u..%u, rx active %u..%u, used tx %u rx %u\n",
                txa->head, txa->tail, txf->head, txf->tail, pinned.rx.free->head, pinned.rx.free->tail,
                pinned.rx.active->head, pinned.rx.active->tail,
                qnum[1] ? ((struct virtq_used *)ram(Q_USED(1)))->idx : 0, qnum[0] ? ((struct virtq_used *)ram(Q_USED(0)))->idx : 0);
    }
    for (int i = 0; i < 16 && txa->tail != txa->head; i++) {
        net_buff_desc_t d = txa->buffers[txa->head % UNO_RING_NET_QUEUE_CAP];
        txa->head++;
        FUZZ_CHECK(buffer_of(d.io_or_offset, UNO_RING_NET_TX_DATA_SIZE));
        FUZZ_CHECK(d.len <= NET_BUFFER_SIZE);
        if (fuzz_verbose()) {
            fprintf(stderr, "server: tx frame off %#lx len %u\n", d.io_or_offset, d.len);
        }
        d.len = 0;
        txf->buffers[txf->tail % UNO_RING_NET_QUEUE_CAP] = d;
        txf->tail++;
    }
    net_queue_t *rxf = pinned.rx.free, *rxa = pinned.rx.active;
    uint8_t k = fin_u8(in) % 8;
    for (int i = 0; i < k && rxf->tail != rxf->head; i++) {
        net_buff_desc_t d = rxf->buffers[rxf->head % UNO_RING_NET_QUEUE_CAP];
        rxf->head++;
        FUZZ_CHECK(buffer_of(d.io_or_offset, UNO_RING_NET_RX_DATA_SIZE));
        d.len = 14 + fin_u16(in) % (UNO_RING_NET_FRAME_MAX - 13);
        memset(fuzz_window + UNO_RING_NET_RX_DATA_OFF + d.io_or_offset, 0x5a, d.len);
        rxa->buffers[rxa->tail % UNO_RING_NET_QUEUE_CAP] = d;
        rxa->tail++;
    }
    virtio_net_handle_rx(&net);
    virtio_net_handle_tx(&net);
}

/* A hostile server: any descriptor into rx active or tx free. */
static void server_hostile_desc(fuzz_in_t *in)
{
    uint8_t sel = fin_u8(in);
    net_queue_t *q = (sel & 1) ? pinned.tx.free : pinned.rx.active;
    net_buff_desc_t d;
    d.io_or_offset = (sel & 2) ? fin_u64(in) : (uint64_t)fin_u16(in) * ((sel & 4) ? 1 : NET_BUFFER_SIZE);
    d.len = fin_u16(in);
    d.oid = 0;
    q->buffers[q->tail % UNO_RING_NET_QUEUE_CAP] = d;
    q->tail++;
    if (sel & 8) {
        virtio_net_handle_rx(&net);
        virtio_net_handle_tx(&net);
    }
}

static void server_hostile_indices(fuzz_in_t *in)
{
    uint8_t sel = fin_u8(in);
    net_queue_t *qs[4] = { pinned.rx.free, pinned.rx.active, pinned.tx.free, pinned.tx.active };
    net_queue_t *q = qs[sel & 3];
    if (sel & 4) {
        q->head = fin_u16(in);
    }
    if (sel & 8) {
        q->tail = fin_u16(in);
    }
    if (sel & 16) {
        q->consumer_signalled = fin_u32(in);
    }
    if (sel & 32) {
        virtio_net_handle_rx(&net);
        virtio_net_handle_tx(&net);
    }
}

static void check_device(void)
{
    FUZZ_CHECK(net.rx.free == pinned.rx.free && net.rx.active == pinned.rx.active && net.rx.capacity == pinned.rx.capacity);
    FUZZ_CHECK(net.tx.free == pinned.tx.free && net.tx.active == pinned.tx.active && net.tx.capacity == pinned.tx.capacity);
    FUZZ_CHECK(net.rx_data == pinned.rx_data && net.tx_data == pinned.tx_data);
    FUZZ_CHECK(net.rx_data_size == UNO_RING_NET_RX_DATA_SIZE && net.tx_data_size == UNO_RING_NET_TX_DATA_SIZE);
    FUZZ_CHECK(!net.tx_spare_valid || buffer_of(net.tx_spare.io_or_offset, UNO_RING_NET_TX_DATA_SIZE));
    FUZZ_CHECK(net.virtio_device.device_data == &net && net.virtio_device.vqs == net.vqs);
}

static void step(fuzz_in_t *in)
{
    uint8_t op = fin_u8(in);
    switch (op % 13) {
    case 0: {
        uint16_t off = fin_u16(in) % FUZZ_RAM_SIZE;
        uint8_t len = fin_u8(in);
        for (int i = 0; i < len && off + i < FUZZ_RAM_SIZE; i++) {
            fuzz_ram[off + i] = fin_u8(in);
        }
        break;
    }
    case 1: {
        uint64_t v = fin_u32(in);
        bar(fin_u16(in) % BAR_SIZE, false, &v);
        break;
    }
    case 2: {
        uint64_t v = 0;
        bar(fin_u16(in) % BAR_SIZE, true, &v);
        break;
    }
    case 3: {
        uint8_t s = fin_u8(in);
        driver_setup((s & 1) ? VIRTIO_PCI_QUEUE_SIZE : 1u << (s >> 1) % 9, 1 + fin_u8(in) % 3);
        break;
    }
    case 4:
        driver_chain(in, 0);
        break;
    case 5:
    case 6:
        driver_chain(in, 1);
        break;
    case 7: /* the guest kicks a queue (the notify value selects it) */
        bar_w(BAR_NOTIFY, fin_u8(in) % 3);
        break;
    case 8:
    case 9:
        server_honest(in);
        break;
    case 10:
        server_hostile_desc(in);
        break;
    case 11:
        server_hostile_indices(in);
        break;
    case 12: {
        int q = fin_u8(in) & 1;
        if (qnum[q] && qnum[q] <= 256) {
            struct virtq_desc *d = desc_at(q, fin_u8(in));
            d->addr = (fin_u8(in) & 1) ? fin_u64(in) : FUZZ_RAM_GPA + fin_u16(in);
            d->len = fin_u32(in);
            d->flags = fin_u16(in);
            d->next = fin_u16(in);
        }
        break;
    }
    }
    check_device();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_in_t in = { data, size };
    fuzz_reset();
    init_device();
    if (setjmp(fuzz_vmm_died) == 0) {
        for (int steps = 0; fin_more(&in) && steps < 256; steps++) {
            step(&in);
        }
    }
    fuzz_window_unpoison();
    return 0;
}
