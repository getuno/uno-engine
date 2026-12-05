/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for libvmm VirtIO-PCI transport (src/virtio/pci.c) and device config
 * accessors (src/virtio/block.c, src/virtio/net.c) under a fully adversarial guest.
 *
 * Properties checked:
 *   P1 (bounds):   no OOB read/write on dev->vqs[] or device config structs for any
 *                  sequence of BAR accesses (offsets 0..0x4000, arbitrary 64-bit data).
 *   P2 (queue_sel): out-of-range queue_sel (>= num_vqs) is rejected on Q_SIZE, Q_ENABLE,
 *                  Q_DESC/AVAIL/USED writes, returns 0 on Q_SIZE/Q_ENABLE reads, and
 *                  never mutates any queue entry.
 *   P3 (q_size):   invalid Q_SIZE writes (0, > VIRTIO_DEFAULT_QUEUE_SIZE, non-power-of-2)
 *                  are rejected; every queue's virtq.num remains 0 or a power of 2 <= 512.
 *   P4 (notify):   a notify write with queue index >= num_vqs never invokes queue_notify.
 *   P5 (dev_cfg):  virtio-blk and virtio-net config reads never read past their config
 *                  struct and return 0 / false past the end; writes never mutate config.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <microkit.h>
#include <libvmm/pci.h>
#include <libvmm/virq.h>
#include <libvmm/util/util.h>
#include <libvmm/virtio/virtq.h>
#include <libvmm/virtio/virtio.h>
#include <libvmm/virtio/config.h>
#include <libvmm/virtio/pci.h>

/* Stub for virtio_set_interrupt_status called by virtio_pci_isr_read. */
void virtio_set_interrupt_status(struct virtio_device *dev, bool used_buffer, bool config_change)
{
    dev->regs.interrupt_status = (used_buffer ? 0x1u : 0u) | (config_change ? 0x2u : 0u);
}

/* Pull in the real libvmm src/virtio/pci.c verbatim (patched or unpatched per build dir). */
#include "virtio_pci_src.c"

/* Exact virtio_blk_config layout (33 bytes, packed) matching include/libvmm/virtio/block.h. */
struct virtio_blk_config {
    uint64_t capacity;
    uint32_t size_max;
    uint32_t seg_max;
    struct {
        uint16_t cylinders;
        uint8_t heads;
        uint8_t sectors;
    } geometry;
    uint32_t blk_size;
    struct {
        uint8_t physical_block_exp;
        uint8_t alignment_offset;
        uint16_t min_io_size;
        uint32_t opt_io_size;
    } topology;
    uint8_t writeback;
} __attribute__((packed));

struct virtio_blk_device {
    struct virtio_blk_config config;
};

struct virtio_net_config {
    uint8_t mac[6];
} __attribute__((packed));

struct virtio_net_device {
    struct virtio_net_config config;
};

/* Extracted verbatim from src/virtio/block.c and src/virtio/net.c by run_virtio.sh. */
#define device_state(dev) ((struct virtio_blk_device *)((dev)->device_data))
#include "virtio_blk_cfg_src.c"
#undef device_state

#define device_state(dev) ((struct virtio_net_device *)((dev)->device_data))
#include "virtio_net_cfg_src.c"
#undef device_state

uint8_t nondet_uint8_t(void);
uint16_t nondet_uint16_t(void);
uint32_t nondet_uint32_t(void);
uint64_t nondet_uint64_t(void);
bool nondet_bool(void);

static int notify_calls;
static uint32_t last_notify_idx;
static int reset_calls;

static void stub_reset(virtio_device_t *dev)
{
    for (size_t i = 0; i < dev->num_vqs; i++) {
        dev->vqs[i].virtq.num = 0;
        dev->vqs[i].virtq.desc_gpa = 0;
        dev->vqs[i].virtq.avail_gpa = 0;
        dev->vqs[i].virtq.used_gpa = 0;
        dev->vqs[i].last_idx = 0;
        dev->vqs[i].ready = false;
    }
    reset_calls++;
}

static bool stub_get_features(virtio_device_t *dev, uint32_t *features)
{
    (void)dev;
    *features = 0;
    return true;
}

static bool stub_set_features(virtio_device_t *dev, uint32_t features)
{
    (void)dev;
    (void)features;
    return true;
}

static bool stub_queue_notify(virtio_device_t *dev)
{
    __CPROVER_assert(dev->regs.queue_notify < dev->num_vqs,
                     "P4: queue_notify only called for valid queue index");
    __CPROVER_assert(dev->regs.queue_sel < dev->num_vqs,
                     "P4: queue_sel in bounds inside queue_notify");
    notify_calls++;
    last_notify_idx = dev->regs.queue_notify;
    return true;
}

static bool is_valid_qsize(unsigned int n)
{
    return n == 0 || (n <= VIRTIO_DEFAULT_QUEUE_SIZE && (n & (n - 1)) == 0);
}

static bool vq_eq(const virtio_queue_handler_t *a, const virtio_queue_handler_t *b)
{
    return a->ready == b->ready && a->last_idx == b->last_idx &&
           a->virtq.num == b->virtq.num &&
           a->virtq.desc_gpa == b->virtq.desc_gpa &&
           a->virtq.avail_gpa == b->virtq.avail_gpa &&
           a->virtq.used_gpa == b->virtq.used_gpa;
}

static bool blk_cfg_eq(const struct virtio_blk_config *a, const struct virtio_blk_config *b)
{
    return a->capacity == b->capacity && a->size_max == b->size_max &&
           a->seg_max == b->seg_max && a->geometry.cylinders == b->geometry.cylinders &&
           a->geometry.heads == b->geometry.heads && a->geometry.sectors == b->geometry.sectors &&
           a->blk_size == b->blk_size &&
           a->topology.physical_block_exp == b->topology.physical_block_exp &&
           a->topology.alignment_offset == b->topology.alignment_offset &&
           a->topology.min_io_size == b->topology.min_io_size &&
           a->topology.opt_io_size == b->topology.opt_io_size &&
           a->writeback == b->writeback;
}

static bool net_cfg_eq(const struct virtio_net_config *a, const struct virtio_net_config *b)
{
    return a->mac[0] == b->mac[0] && a->mac[1] == b->mac[1] &&
           a->mac[2] == b->mac[2] && a->mac[3] == b->mac[3] &&
           a->mac[4] == b->mac[4] && a->mac[5] == b->mac[5];
}

int main(void)
{
    bool is_net = nondet_bool();
    size_t num_vqs = is_net ? 2 : 1;

    /* Exact-sized static/stack arrays so CBMC --bounds-check catches any OOB vqs[] access
     * without dynamic-size malloc explosion in propositional reduction. */
    virtio_queue_handler_t vqs_blk[1];
    virtio_queue_handler_t vqs_net[2];
    memset(vqs_blk, 0, sizeof(vqs_blk));
    memset(vqs_net, 0, sizeof(vqs_net));
    virtio_queue_handler_t *vqs = is_net ? vqs_net : vqs_blk;

    /* Exact-sized device config structs so CBMC catches any OOB config read/write. */
    struct virtio_blk_device blk_dev;
    struct virtio_net_device net_dev;
    __CPROVER_havoc_slice(&blk_dev, sizeof(blk_dev));
    __CPROVER_havoc_slice(&net_dev, sizeof(net_dev));

    struct virtio_blk_config blk_cfg_orig = blk_dev.config;
    struct virtio_net_config net_cfg_orig = net_dev.config;

    virtio_device_funs_t funs = {
        .device_reset = stub_reset,
        .get_device_features = stub_get_features,
        .set_driver_features = stub_set_features,
        .get_device_config = is_net ? virtio_net_get_device_config : virtio_blk_get_device_config,
        .set_device_config = is_net ? virtio_net_set_device_config : virtio_blk_set_device_config,
        .queue_notify = stub_queue_notify,
    };

    virtio_device_t dev;
    memset(&dev, 0, sizeof(dev));
    dev.transport_type = VIRTIO_TRANSPORT_PCI;
    dev.funs = &funs;
    dev.vqs = vqs;
    dev.num_vqs = num_vqs;
    dev.device_data = is_net ? (void *)&net_dev : (void *)&blk_dev;
    dev.features_happy = nondet_bool();

    bool saw_qsize_ok = false;
    bool saw_qsize_rej = false;
    bool saw_qenable_ok = false;
    bool saw_oob_qsel_rej = false;
    bool saw_oob_notify_ign = false;
    bool saw_devcfg_read = false;

    for (int step = 0; step < 3; step++) {
        uint64_t bar_offset = nondet_uint64_t();
        __CPROVER_assume(bar_offset < VIRTIO_PCI_DEFAULT_BAR_SIZE);
        bool is_read = nondet_bool();
        uint64_t data = nondet_uint64_t();
        uint32_t data32 = (uint32_t)data;

        uint32_t qsel_before = dev.regs.queue_sel;
        int notify_before = notify_calls;
        virtio_queue_handler_t vq0_before = vqs[0];
        virtio_queue_handler_t vq1_before = is_net ? vqs[1] : vqs[0];

        bool ok = virtio_pci_bar_fault_handle(0, bar_offset, is_read, 4, &data, &dev);

        /* P3: queue sizes always remain 0 or a power of 2 <= VIRTIO_DEFAULT_QUEUE_SIZE. */
        for (size_t i = 0; i < num_vqs; i++) {
            __CPROVER_assert(is_valid_qsize(vqs[i].virtq.num),
                             "P3: queue size is always 0 or power-of-2 <= VIRTIO_DEFAULT_QUEUE_SIZE");
        }

        /* P2: out-of-range queue_sel checks in common config. */
        if (bar_offset < VIRTIO_PCI_ISR_BAR_OFF && qsel_before >= num_vqs) {
            if (is_read && (bar_offset == VIRTIO_PCI_COMMON_Q_SIZE || bar_offset == VIRTIO_PCI_COMMON_Q_ENABLE)) {
                __CPROVER_assert(ok && (uint32_t)data == 0,
                                 "P2: OOB queue_sel Q_SIZE/Q_ENABLE read returns 0");
            }
            if (!is_read && (bar_offset == VIRTIO_PCI_COMMON_Q_SIZE || bar_offset == VIRTIO_PCI_COMMON_Q_ENABLE ||
                             bar_offset == VIRTIO_PCI_COMMON_Q_DESC_LO || bar_offset == VIRTIO_PCI_COMMON_Q_DESC_HI ||
                             bar_offset == VIRTIO_PCI_COMMON_Q_AVAIL_LO || bar_offset == VIRTIO_PCI_COMMON_Q_AVAIL_HI ||
                             bar_offset == VIRTIO_PCI_COMMON_Q_USED_LO || bar_offset == VIRTIO_PCI_COMMON_Q_USED_HI)) {
                __CPROVER_assert(!ok, "P2: OOB queue_sel write is rejected");
                __CPROVER_assert(vq_eq(&vqs[0], &vq0_before),
                                 "P2: OOB queue_sel write does not modify vqs[0]");
                if (is_net) {
                    __CPROVER_assert(vq_eq(&vqs[1], &vq1_before),
                                     "P2: OOB queue_sel write does not modify vqs[1]");
                }
                saw_oob_qsel_rej = true;
            }
        }

        /* P3: invalid Q_SIZE write explicitly rejected. */
        if (!is_read && bar_offset == VIRTIO_PCI_COMMON_Q_SIZE && qsel_before < num_vqs) {
            bool valid_sz = (data32 != 0 && data32 <= VIRTIO_DEFAULT_QUEUE_SIZE && (data32 & (data32 - 1)) == 0);
            __CPROVER_assert(ok == valid_sz, "P3: Q_SIZE write accepted iff power-of-2 in 1..=512");
            if (valid_sz) {
                __CPROVER_assert(vqs[qsel_before].virtq.num == data32, "P3: valid Q_SIZE stored");
                saw_qsize_ok = true;
            } else {
                saw_qsize_rej = true;
            }
        }

        if (!is_read && bar_offset == VIRTIO_PCI_COMMON_Q_ENABLE && qsel_before < num_vqs && data32 == 1) {
            saw_qenable_ok = true;
        }

        /* P4: notify with queue >= num_vqs must not invoke queue_notify. */
        if (!is_read && bar_offset >= VIRTIO_PCI_NOTIFY_CFG_BAR_OFF) {
            if (data32 >= num_vqs) {
                __CPROVER_assert(notify_calls == notify_before,
                                 "P4: OOB notify index never invokes queue_notify");
                saw_oob_notify_ign = true;
            } else {
                __CPROVER_assert(notify_calls == notify_before + 1,
                                 "P4: valid notify invokes queue_notify");
            }
        }

        /* P5: device config read past struct returns 0 (blk) or false (net); config never modified. */
        if (bar_offset >= VIRTIO_PCI_DEVICE_CFG_BAR_OFF && bar_offset < VIRTIO_PCI_NOTIFY_CFG_BAR_OFF) {
            uint32_t cfg_off = (uint32_t)(bar_offset - VIRTIO_PCI_DEVICE_CFG_BAR_OFF);
            if (is_read) {
                saw_devcfg_read = true;
                if (!is_net && cfg_off >= sizeof(blk_dev.config)) {
                    __CPROVER_assert(ok && (uint32_t)data == 0,
                                     "P5: virtio-blk config read past config returns 0");
                }
                if (is_net && (cfg_off / sizeof(uint32_t)) >= 2) {
                    __CPROVER_assert(!ok, "P5: virtio-net config read past MAC fails");
                }
            }
        }

        /* P5: device config bytes are read-only for the driver. */
        __CPROVER_assert(blk_cfg_eq(&blk_dev.config, &blk_cfg_orig),
                         "P5: virtio-blk config is never modified by guest");
        __CPROVER_assert(net_cfg_eq(&net_dev.config, &net_cfg_orig),
                         "P5: virtio-net config is never modified by guest");
    }

#ifdef VP_EXPECT_FAIL
    __CPROVER_assert(!saw_qsize_ok, "REACH: valid Q_SIZE write reached");
    __CPROVER_assert(!saw_qsize_rej, "REACH: invalid Q_SIZE write rejected");
    __CPROVER_assert(!saw_qenable_ok, "REACH: valid Q_ENABLE reached");
    __CPROVER_assert(!saw_oob_qsel_rej, "REACH: OOB queue_sel rejection reached");
    __CPROVER_assert(!saw_oob_notify_ign, "REACH: OOB notify ignore reached");
    __CPROVER_assert(!saw_devcfg_read, "REACH: device config read reached");
    __CPROVER_assert(notify_calls == 0, "REACH: valid queue_notify reached");
#endif

    return 0;
}
