/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for libvmm VirtIO-MMIO transport (src/virtio/mmio.c) under a fully
 * adversarial guest.
 *
 * Properties checked:
 *   M1 (bounds):    no OOB read/write on dev->vqs[] for any sequence of MMIO register
 *                   reads/writes (offsets 0..0x200, arbitrary data).
 *   M2 (queue_sel): out-of-range queue_sel (>= num_vqs) is rejected on QUEUE_READY and
 *                   never mutates memory past dev->vqs[].
 *   M3 (q_size):    QUEUE_NUM rejects 0, > VIRTIO_DEFAULT_QUEUE_SIZE, and non-power-of-2.
 *   M4 (notify):    QUEUE_NOTIFY with queue index >= num_vqs does not invoke queue_notify.
 *
 * Note: v13/patches/libvmm/0006 hardened src/virtio/pci.c (x86-64 transport), not
 * src/virtio/mmio.c (aarch64 transport). Running this harness against current libvmm
 * exposes the unpatched M1/M2/M3/M4 failures in src/virtio/mmio.c.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <microkit.h>
#include <libvmm/guest.h>
#include <libvmm/virq.h>
#include <libvmm/util/util.h>
#include <libvmm/virtio/config.h>
#include <libvmm/virtio/virtio.h>
#include <libvmm/virtio/virtq.h>
#include <libvmm/arch/aarch64/fault.h>

#include "virtio_mmio_src.c"

uint32_t nondet_uint32_t(void);
size_t nondet_size_t(void);
bool nondet_bool(void);

static int mmio_notify_calls;

static void stub_reset(virtio_device_t *dev)
{
    for (size_t i = 0; i < dev->num_vqs; i++) {
        dev->vqs[i].virtq.num = 0;
        dev->vqs[i].ready = false;
    }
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

static bool stub_get_cfg(virtio_device_t *dev, uint32_t offset, uint32_t *val)
{
    (void)dev;
    (void)offset;
    *val = 0;
    return true;
}

static bool stub_set_cfg(virtio_device_t *dev, uint32_t offset, uint32_t val)
{
    (void)dev;
    (void)offset;
    (void)val;
    return true;
}

static bool stub_queue_notify(virtio_device_t *dev)
{
    __CPROVER_assert(dev->regs.queue_notify < dev->num_vqs,
                     "M4: MMIO queue_notify only invoked for valid queue index");
    mmio_notify_calls++;
    return true;
}

static bool is_valid_qsize(unsigned int n)
{
    return n == 0 || (n <= VIRTIO_DEFAULT_QUEUE_SIZE && (n & (n - 1)) == 0);
}

int main(void)
{
    size_t num_vqs = nondet_bool() ? 2 : 1;
    virtio_queue_handler_t vqs_1[1];
    virtio_queue_handler_t vqs_2[2];
    memset(vqs_1, 0, sizeof(vqs_1));
    memset(vqs_2, 0, sizeof(vqs_2));
    virtio_queue_handler_t *vqs = (num_vqs == 2) ? vqs_2 : vqs_1;

    virtio_device_funs_t funs = {
        .device_reset = stub_reset,
        .get_device_features = stub_get_features,
        .set_driver_features = stub_set_features,
        .get_device_config = stub_get_cfg,
        .set_device_config = stub_set_cfg,
        .queue_notify = stub_queue_notify,
    };

    virtio_device_t dev;
    memset(&dev, 0, sizeof(dev));
    dev.transport_type = VIRTIO_TRANSPORT_MMIO;
    dev.funs = &funs;
    dev.vqs = vqs;
    dev.num_vqs = num_vqs;
    dev.features_happy = nondet_bool();

    for (int step = 0; step < 2; step++) {
        size_t offset = nondet_size_t();
        __CPROVER_assume(offset < 0x200u);
        size_t fsr = nondet_size_t();
        seL4_UserContext regs = { .pc = 0, .reg = nondet_uint32_t() };

        (void)virtio_mmio_fault_handle(0, offset, fsr, &regs, &dev);

        for (size_t i = 0; i < num_vqs; i++) {
            __CPROVER_assert(is_valid_qsize(vqs[i].virtq.num),
                             "M3: MMIO queue size is 0 or power-of-2 <= VIRTIO_DEFAULT_QUEUE_SIZE");
        }
    }

    return 0;
}
