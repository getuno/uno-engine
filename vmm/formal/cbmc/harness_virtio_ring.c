/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for libvmm virtqueue ring operations (src/virtio/virtio.c) combined with
 * patched guest_ram.c (v13/patches/libvmm/0002 + 0007) under a fully adversarial guest.
 *
 * Properties checked:
 *   R1 (ring bounds): virtio_get_{desc,avail,used}_ring return either NULL or a pointer
 *                     whose entire ring lies inside guest RAM.
 *   R2 (avail/used):  virtio_virtq_peek_avail, virtio_virtq_pop_avail, and
 *                     virtio_virtq_add_used never divide by zero, never dereference NULL,
 *                     and never read/write outside guest RAM for any guest-controlled
 *                     ready/num/desc_gpa/avail_gpa/used_gpa/last_idx and arbitrary ring bytes.
 *   R3 (unready/OOB): when !ready, num == 0, or ring is outside guest RAM, peek/pop return
 *                     false without modifying last_idx or *ret, and add_used leaves guest RAM
 *                     completely unchanged.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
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
size_t nondet_size_t(void);
unsigned int nondet_uint(void);
bool nondet_bool(void);

#define GUEST_RAM_SIZE 256u

static bool ptr_in_guest_ram(const void *p, size_t len, const uint8_t *base)
{
    if (p == NULL) {
        return true;
    }
    uintptr_t addr = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)base;
    uintptr_t hi = lo + GUEST_RAM_SIZE;
    return addr >= lo && len <= GUEST_RAM_SIZE && addr <= hi - len;
}

int main(void)
{
    guest.guest_ram_regions_len = 0;

    uint8_t ram[GUEST_RAM_SIZE];
    __CPROVER_havoc_slice(ram, GUEST_RAM_SIZE);

    uint64_t gpa_base = nondet_uint64_t();
    __CPROVER_assume(gpa_base <= UINT64_MAX - GUEST_RAM_SIZE);

    struct guest_ram_region reg = {
        .gpa_start = gpa_base,
        .size = GUEST_RAM_SIZE,
        .vmm_vaddr = ram,
    };
    bool added = guest_ram_add_region(reg);
    __CPROVER_assert(added, "setup: single valid guest RAM region added");

    /* Completely adversarial virtqueue state (arbitrary GPAs, arbitrary num including 0/odd/huge). */
    virtio_queue_handler_t vq;
    vq.ready = nondet_bool();
    vq.last_idx = nondet_uint16_t();
    vq.virtq.num = nondet_uint();
    /* Keep num <= 512 (plus invalid non-power-of-2 and 0 values); also allow large values via nondet choice. */
    if (nondet_bool()) {
        __CPROVER_assume(vq.virtq.num <= VIRTIO_DEFAULT_QUEUE_SIZE);
    } else {
        __CPROVER_assume(vq.virtq.num <= (UINT32_MAX / sizeof(struct virtq_desc)));
    }
    vq.virtq.desc_gpa = (struct virtq_desc *)(uintptr_t)nondet_uint64_t();
    vq.virtq.avail_gpa = (struct virtq_avail *)(uintptr_t)nondet_uint64_t();
    vq.virtq.used_gpa = (struct virtq_used *)(uintptr_t)nondet_uint64_t();

    /* R1: ring pointer getters always stay inside guest RAM (or return NULL). */
    struct virtq_desc *dr = virtio_get_desc_ring(&vq.virtq);
    struct virtq_avail *ar = virtio_get_avail_ring(&vq.virtq);
    struct virtq_used *ur = virtio_get_used_ring(&vq.virtq);
    __CPROVER_assert(ptr_in_guest_ram(dr, (size_t)vq.virtq.num * sizeof(struct virtq_desc), ram),
                     "R1: desc_ring inside guest RAM");
    __CPROVER_assert(ptr_in_guest_ram(ar, 4 + (size_t)vq.virtq.num * sizeof(uint16_t), ram),
                     "R1: avail_ring inside guest RAM");
    __CPROVER_assert(ptr_in_guest_ram(ur, 4 + (size_t)vq.virtq.num * sizeof(struct virtq_used_elem), ram),
                     "R1: used_ring inside guest RAM");

    /* R2/R3: peek_avail and pop_avail. */
    uint16_t peek_ret = 0xA55Au;
    uint16_t last_before = vq.last_idx;
    bool peek_ok = virtio_virtq_peek_avail(&vq, &peek_ret);
    if (!vq.ready || vq.virtq.num == 0 || ar == NULL) {
        __CPROVER_assert(!peek_ok, "R3: unready/zero-num/OOB avail ring refuses peek");
        __CPROVER_assert(peek_ret == 0xA55Au, "R3: refused peek does not touch *ret");
    }
    __CPROVER_assert(vq.last_idx == last_before, "R2: peek does not modify last_idx");

    uint16_t pop_ret = 0x5AA5u;
    bool pop_ok = virtio_virtq_pop_avail(&vq, &pop_ret);
    __CPROVER_assert(pop_ok == peek_ok, "R2: pop agrees with peek");
    if (pop_ok) {
        __CPROVER_assert(pop_ret == peek_ret, "R2: pop returns same head as peek");
        __CPROVER_assert(vq.last_idx == (uint16_t)(last_before + 1u), "R2: pop increments last_idx");
    } else {
        __CPROVER_assert(vq.last_idx == last_before, "R3: refused pop leaves last_idx unchanged");
        __CPROVER_assert(pop_ret == 0x5AA5u, "R3: refused pop does not touch *ret");
    }

    /* R2/R3: add_used. Universal nondeterministic byte probe checks no byte of RAM changes when invalid. */
    size_t probe = nondet_size_t();
    __CPROVER_assume(probe < GUEST_RAM_SIZE);
    uint8_t ram_before = ram[probe];

    uint16_t used_head = nondet_uint16_t();
    uint32_t used_len = nondet_uint32_t();
    virtio_virtq_add_used(&vq, used_head, used_len);

    if (!vq.ready || vq.virtq.num == 0 || ur == NULL) {
        __CPROVER_assert(ram[probe] == ram_before,
                         "R3: invalid add_used does not write guest RAM");
    }

#ifdef VR_EXPECT_FAIL
    __CPROVER_assert(!peek_ok, "REACH: virtio_virtq_peek_avail succeeds");
    __CPROVER_assert(!pop_ok, "REACH: virtio_virtq_pop_avail succeeds");
    __CPROVER_assert(!(vq.ready && vq.virtq.num > 0 && ur != NULL),
                     "REACH: virtio_virtq_add_used writes to guest RAM");
#endif

    return 0;
}
