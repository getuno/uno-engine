/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm D1: memory the guest gets and gives back on the fly through virtio-mem, in blocks of
 * 2 MiB. The VMM owns a pool of 2 MiB frames (system description d1/meta.py: memory region
 * d1_hotplug, mapped into the VMM, and a CNode with a cap to each frame; Microkit tool patch
 * s1/patches/microkit/0001) and maps a frame into its VM's nested page tables (one large-page NPT
 * entry) when the guest plugs the block, and unmaps it when the guest unplugs it: the frame is
 * back in the pool, the guest cannot reach it any more (the kernel flushes the guest's
 * translations on unmap, kernel-patches/svm/0008). A frame is zeroed before it is mapped again.
 *
 * In the product the pool is the manager's (uno-ctl SET_MEM_MAX, docs/D1_REPORT.md): a plug takes
 * a chunk from the manager, an unplug gives it back (MEM_RELEASE).
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>

/* Must match d1/meta.py */
#define MEMPLUG_GPA           0x100000000ul  /* 4 GiB: above the PCI hole, outside the E820 map */
#define MEMPLUG_SIZE          0x10000000ul   /* 256 MiB */
/* in the VMM (uno-vmm U1: 0x1_4000_0000, above the S1 store at 0x1_0000_0000; u1/meta.py, -DMEMPLUG_VADDR=) */
#ifndef MEMPLUG_VADDR
#define MEMPLUG_VADDR         0x100000000ul
#endif
#define MEMPLUG_BLOCK         0x200000ul
#define MEMPLUG_NR_BLOCKS     (MEMPLUG_SIZE / MEMPLUG_BLOCK)

/* Root cspace slots (d1/meta.py: 1, 2, 3). uno-vmm U1 shares the cspace with s1/npt.h (1, 2, 3 for guest RAM):
 * there the hot-plug caps sit in 4 and 5 (u1/meta.py, -DMEMPLUG_SLOT_FRAMES=4 -DMEMPLUG_SLOT_UNTYPED=5). */
#ifndef MEMPLUG_SLOT_VSPACE
#define MEMPLUG_SLOT_VSPACE   1
#endif
#ifndef MEMPLUG_SLOT_FRAMES
#define MEMPLUG_SLOT_FRAMES   2
#endif
#ifndef MEMPLUG_SLOT_UNTYPED
#define MEMPLUG_SLOT_UNTYPED  3
#endif
#define MEMPLUG_ROOT_SLOT(s)  ((seL4_CPtr)(s) << (seL4_WordBits - 6)) /* PD_ROOT_CAP_BITS = 6 */
#define MEMPLUG_CAP_VSPACE    MEMPLUG_ROOT_SLOT(MEMPLUG_SLOT_VSPACE)
#define MEMPLUG_CAP_FRAMES    MEMPLUG_ROOT_SLOT(MEMPLUG_SLOT_FRAMES)
#define MEMPLUG_FRAMES_BITS   8
#define MEMPLUG_CAP_UNTYPED   MEMPLUG_ROOT_SLOT(MEMPLUG_SLOT_UNTYPED)
#define MEMPLUG_FRAME_CAP(b)  (MEMPLUG_CAP_FRAMES | (1 + (seL4_CPtr)(b)))

struct memplug_stats {
    uint64_t maps, unmaps, map_us, unmap_us, zero_us, tables;
};
extern struct memplug_stats memplug_stats;

/* NPT tables for the region (no block mapped) */
bool memplug_init(void);
bool memplug_map(uint32_t block);
bool memplug_unmap(uint32_t block);
bool memplug_is_mapped(uint32_t block);
uint32_t memplug_nr_mapped(void);
