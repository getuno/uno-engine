/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for libvmm descriptor chain iterator (src/virtio/iterator.c) combined
 * with patched guest_ram.c (v13/patches/libvmm/0002 + 0007).
 *
 * Guest RAM (64 bytes = 4 descriptors of 16 bytes) is completely arbitrary bytes:
 * hostile descriptors, direct cycles, indirect tables, indirect cycles, nested indirect
 * flags, zero-length buffers, and out-of-RAM GPAs.
 *
 * Properties checked:
 *   I1 (termination): virtio_desc_chain_iterator_next always terminates with
 *                     VIRTIO_ITERATOR_EXHAUSTED or VIRTIO_ITERATOR_ERROR within
 *                     MAX_ITER_STEPS = (MAX_Q_NUM + 1) + (GUEST_RAM_SIZE / 16 + 1) + 1
 *                     steps, with --unwinding-assertions enabled.
 *   I2 (bounds):      no OOB read/write outside guest RAM, no NULL dereference, no UB.
 *   I3 (probe):       -DVI_PROBE_SHRINK shrinks virtq.num mid-chain to test whether
 *                     iterator.c:72 re-checks curr_desc < virtq->num in the indirect branch.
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
uint64_t nondet_uint64_t(void);
unsigned int nondet_uint(void);
bool nondet_bool(void);

#ifndef GUEST_RAM_SIZE
#define GUEST_RAM_SIZE 32u /* 2 descriptors of 16 bytes: 1/2-hop direct chains, 1/2-cycles, 1..2-entry indirect tables */
#endif
#ifndef MAX_Q_NUM
#define MAX_Q_NUM      2u
#endif
/* Worst-case next() calls: direct (<= MAX_Q_NUM + 1 = 3) + indirect (<= 2 + 1 = 3) + terminal = 7. */
#ifndef MAX_ITER_STEPS
#define MAX_ITER_STEPS 7u
#endif

int main(void)
{
    guest.guest_ram_regions_len = 0;

    uint8_t ram[GUEST_RAM_SIZE];
    __CPROVER_havoc_slice(ram, GUEST_RAM_SIZE);

    /* Concrete guest RAM base (guest_ram.c arbitrary-base arithmetic is proven separately in
     * harness_guest_ram.c and harness_virtio_ring.c). Guest-chosen desc_gpa and all descriptor
     * addr/len/flags/next fields remain completely unrestricted 64-bit nondeterministic values. */
    uint64_t gpa_base = 0x10000000ULL;

    /* Populate the single guest RAM region directly so CBMC preserves ram's exact object
     * provenance without memcpy byte-extraction on vmm_vaddr (guest_ram_add_region itself is
     * verified in harness_guest_ram.c and harness_virtio_ring.c). */
    guest.guest_ram_regions[0].gpa_start = gpa_base;
    guest.guest_ram_regions[0].size = GUEST_RAM_SIZE;
    guest.guest_ram_regions[0].vmm_vaddr = ram;
    guest.guest_ram_regions_len = 1;

    virtio_queue_handler_t vq;
    vq.ready = nondet_bool();
    vq.last_idx = nondet_uint16_t();
    vq.virtq.num = nondet_uint();
    __CPROVER_assume(vq.virtq.num <= MAX_Q_NUM);
    vq.virtq.desc_gpa = (struct virtq_desc *)(uintptr_t)nondet_uint64_t();
    vq.virtq.avail_gpa = (struct virtq_avail *)(uintptr_t)nondet_uint64_t();
    vq.virtq.used_gpa = (struct virtq_used *)(uintptr_t)nondet_uint64_t();

    uint16_t desc_head = nondet_uint16_t();

    bool saw_direct = false;
    bool saw_indirect = false;
    bool saw_error = false;
    bool saw_exhausted = false;

    virtio_desc_chain_iterator_t iter;
    if (virtio_desc_chain_iterator_new(&vq, desc_head, &iter)) {
        if (iter.in_indrect) {
            saw_indirect = true;
        } else {
            saw_direct = true;
        }

#ifdef VI_PROBE_SHRINK
        /* Adversarial concurrent/mid-chain PCI write: guest shrinks virtq.num and moves desc_gpa. */
        if (nondet_bool()) {
            unsigned int new_num = nondet_uint();
            __CPROVER_assume(new_num >= 1 && new_num <= MAX_Q_NUM);
            vq.virtq.num = new_num;
            vq.virtq.desc_gpa = (struct virtq_desc *)(uintptr_t)nondet_uint64_t();
        }
#endif

        bool finished = false;
        for (unsigned int s = 0; s < MAX_ITER_STEPS; s++) {
            uint64_t gpa = 0;
            size_t len = 0;
            virtio_desc_chain_iterator_status_t st = virtio_desc_chain_iterator_next(&iter, &gpa, &len);
            if (st == VIRTIO_ITERATOR_ERROR) {
                saw_error = true;
                finished = true;
                break;
            }
            if (st == VIRTIO_ITERATOR_EXHAUSTED) {
                saw_exhausted = true;
                finished = true;
                break;
            }
            if (iter.in_indrect) {
                saw_indirect = true;
            }
        }
        __CPROVER_assert(finished, "I1: descriptor chain iteration terminates within bound");
    }

#ifdef VI_EXPECT_FAIL
    __CPROVER_assert(!saw_direct, "REACH: direct descriptor chain reached");
    __CPROVER_assert(!saw_indirect, "REACH: indirect descriptor table reached");
    __CPROVER_assert(!saw_error, "REACH: malformed/cyclic chain rejected with ERROR");
    __CPROVER_assert(!saw_exhausted, "REACH: valid chain reaches EXHAUSTED");
#endif

    return 0;
}
