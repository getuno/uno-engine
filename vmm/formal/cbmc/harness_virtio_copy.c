/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Modular CBMC harness for libvmm scatter-gather chain operations (src/virtio/virtio.c):
 *   VC_OP=0: virtio_desc_chain_payload_len
 *   VC_OP=1: virtio_read_data_from_desc_chain  (guest RAM -> VMM buffer)
 *   VC_OP=2: virtio_write_data_to_desc_chain   (VMM buffer -> guest RAM)
 * combined with patched guest_ram.c (v13/patches/libvmm/0002 + 0007) and real memcpy.
 *
 * Composition (sound over-approximation):
 *   - Termination and memory safety of src/virtio/iterator.c are proved separately in
 *     harness_virtio_iter.c.
 *   - Here, virtio_desc_chain_iterator_new / virtio_desc_chain_iterator_next are modeled as
 *     a sound nondeterministic producer of 0..=MAX_DESCS descriptors with completely arbitrary
 *     (uint64_t gpa, uint32_t len) values (and arbitrary ERROR / EXHAUSTED termination),
 *     which strictly over-approximates every possible direct or indirect chain of length <= MAX_DESCS.
 *
 * Properties checked:
 *   C1 (memory safety): no read or write outside guest RAM or the exact-sized VMM buffer,
 *                       no NULL dereference, no div-by-zero, no signed overflow, no libvmm
 *                       assert failure (including current_list_byte <= end_list_byte).
 *   C2 (termination):   the internal while(true) loop terminates within MAX_DESCS + 2 steps.
 *   C3 (probe):         with --unsigned-overflow-check, checks whether guest-controlled
 *                       desc_gpa + offset or current_desc_start_byte + desc_len wraps 2^64.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <microkit.h>
#include <libvmm/guest.h>
#include <libvmm/guest_ram.h>
#include <libvmm/pci.h>
#include <libvmm/virq.h>
#include <libvmm/util/util.h>
#include <libvmm/virtio/virtq.h>
#include <libvmm/virtio/virtio.h>
#include <libvmm/virtio/iterator.h>

guest_t guest;

uint16_t nondet_uint16_t(void);
uint32_t nondet_uint32_t(void);
uint64_t nondet_uint64_t(void);
unsigned int nondet_uint(void);
bool nondet_bool(void);

#ifndef VC_OP
#define VC_OP 1
#endif

#ifndef GUEST_RAM_SIZE
#define GUEST_RAM_SIZE 64u
#endif
#ifndef VMM_BUF_SIZE
#define VMM_BUF_SIZE   8u
#endif
#ifndef MAX_DESCS
#define MAX_DESCS      3u
#endif

/* Sound over-approximating descriptor chain iterator: yields 0..=MAX_DESCS descriptors with
 * arbitrary uint64_t gpa and uint32_t len, or returns ERROR / EXHAUSTED at any step. */
bool virtio_desc_chain_iterator_new(virtio_queue_handler_t *vq_handler, uint16_t desc_head,
                                    virtio_desc_chain_iterator_t *ret)
{
    (void)desc_head;
    if (!nondet_bool()) {
        return false;
    }
    ret->vq_handler = vq_handler;
    ret->steps = 0;
    ret->terminated = false;
    return true;
}

virtio_desc_chain_iterator_status_t virtio_desc_chain_iterator_next(virtio_desc_chain_iterator_t *iter,
                                                                    uint64_t *gpa, size_t *len)
{
    if (iter->terminated || iter->steps >= MAX_DESCS) {
        return nondet_bool() ? VIRTIO_ITERATOR_EXHAUSTED : VIRTIO_ITERATOR_ERROR;
    }
    unsigned int choice = nondet_uint();
    if (choice == 0u) {
        return VIRTIO_ITERATOR_ERROR;
    }
    if (choice == 1u) {
        iter->terminated = true;
        return VIRTIO_ITERATOR_EXHAUSTED;
    }
    *gpa = nondet_uint64_t();
    *len = (size_t)nondet_uint32_t();
    iter->steps++;
    if (nondet_bool()) {
        iter->terminated = true;
    }
    return VIRTIO_ITERATOR_MOVED;
}

int main(void)
{
    guest.guest_ram_regions_len = 0;

    uint8_t ram[GUEST_RAM_SIZE];
    char vmm_buf[VMM_BUF_SIZE];
    __CPROVER_havoc_slice(ram, GUEST_RAM_SIZE);
    __CPROVER_havoc_slice(vmm_buf, VMM_BUF_SIZE);

    uint64_t gpa_base = nondet_uint64_t();
    __CPROVER_assume(gpa_base <= UINT64_MAX - GUEST_RAM_SIZE);

    guest.guest_ram_regions[0].gpa_start = gpa_base;
    guest.guest_ram_regions[0].size = GUEST_RAM_SIZE;
    guest.guest_ram_regions[0].vmm_vaddr = ram;
    guest.guest_ram_regions_len = 1;

    virtio_queue_handler_t vq;
    memset(&vq, 0, sizeof(vq));
    vq.ready = nondet_bool();
    vq.virtq.num = 4u;

    uint16_t desc_head = nondet_uint16_t();

#if VC_OP == 0
    uint64_t total = virtio_desc_chain_payload_len(&vq, desc_head);
#ifdef VC_EXPECT_FAIL
    __CPROVER_assert(total == 0, "REACH: virtio_desc_chain_payload_len returns non-zero");
#endif
    (void)total;
#elif VC_OP == 1
    uint64_t read_off = nondet_uint64_t();
    uint64_t bytes = nondet_uint64_t();
    __CPROVER_assume(bytes <= VMM_BUF_SIZE);
    __CPROVER_assume(read_off <= UINT64_MAX - bytes);
    bool ok = virtio_read_data_from_desc_chain(&vq, desc_head, bytes, read_off, vmm_buf);
#ifdef VC_EXPECT_FAIL
    __CPROVER_assert(!(ok && bytes > 0), "REACH: virtio_read_data_from_desc_chain copies bytes");
    __CPROVER_assert(ok, "REACH: virtio_read_data_from_desc_chain rejects invalid chain");
#endif
    (void)ok;
#elif VC_OP == 2
    uint64_t write_off = nondet_uint64_t();
    uint64_t bytes = nondet_uint64_t();
    __CPROVER_assume(bytes <= VMM_BUF_SIZE);
    __CPROVER_assume(write_off <= UINT64_MAX - bytes);
    bool ok = virtio_write_data_to_desc_chain(&vq, desc_head, bytes, write_off, vmm_buf);
#ifdef VC_EXPECT_FAIL
    __CPROVER_assert(!(ok && bytes > 0), "REACH: virtio_write_data_to_desc_chain copies bytes");
    __CPROVER_assert(ok, "REACH: virtio_write_data_to_desc_chain rejects invalid chain");
#endif
    (void)ok;
#endif

    return 0;
}
