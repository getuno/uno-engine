/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm X1 for hardware ("X1 without host devices"): what the protection domains share.
 * x1/hw/meta_hw.py reads the addresses and sizes of the regions from this file.
 */
#pragma once

#include <stdint.h>
#include "../../fb/fbcon.h"

/* Where the regions are mapped in every VMM (the same in all of them: the console state is
 * shared and holds the framebuffer address). */
#define X1HW_GUEST_RAM_VADDR 0x20000000ul
#define X1HW_FB_VADDR 0x60000000ul
#define X1HW_HPET_VADDR 0x61000000ul
#define X1HW_STATE_VADDR 0x62000000ul
#define X1HW_IMAGES_VADDR 0x70000000ul

#define X1HW_GUEST_RAM_SIZE 0x10000000ul /* 256 MiB */
#define X1HW_IMAGES_SIZE 0x3000000ul     /* 48 MiB: kernel + initrd + DSDT, checked at build time */
#define X1HW_STATE_SIZE 0x8000ul
#define X1HW_FB_SIZE 0x400000ul          /* 4 MiB: 1024x768x32 is 3 MiB */
#define X1HW_MAX_RUNS 16

/* Guest images, copied once by the X1_IMAGES protection domain into a region that every VMM
 * maps read-only (one copy instead of one per VMM). Offsets from the start of the region. */
#define X1HW_IMAGES_MAGIC 0x31584f4e55474d49ull /* "IMGUNOX1" */
struct x1hw_images {
    uint64_t magic;
    uint64_t kernel_off, kernel_size;
    uint64_t initrd_off, initrd_size;
    uint64_t dsdt_off, dsdt_size;
};

/* Progress of the whole test: N guests are started one after another, each by its own VMM with
 * its own VCPU, in one boot of seL4. Written by the VMM whose turn it is. */
#define X1HW_STATE_MAGIC 0x31584f4e55545331ull
struct x1hw_state {
    uint64_t magic;
    uint32_t runs;                   /* how many guests in total */
    uint32_t run;                    /* the one running now, from 0 */
    uint32_t passed;
    uint32_t stopped;                /* the test is over (all passed, or one failed) */
    uint8_t result[X1HW_MAX_RUNS];   /* '.', 'P' or 'F' */
    uint64_t tsc_hz;                 /* TSC frequency the VMMs use (X1_RESET times its steps with it) */
    struct fbcon con;                /* the screen console, handed from VMM to VMM */
};

/* Screen layout (64x24 characters): rows 0-4 are the header, the guest console scrolls below. */
#define X1HW_ROW_TITLE 0
#define X1HW_ROW_STATUS 1
#define X1HW_ROW_BIG 2 /* and 3: double-size verdict */
#define X1HW_ROW_RUNS 4
#define X1HW_ROW_BODY 5

/* Only in a system built with HW_AUTORESET_S > 0 (x1/hw/meta_hw.py --autoreset): the I/O ports
 * of the protection domain X1_RESET (reset control register 0xCF9, keyboard controller 0x64)
 * and the channel on which a VMM tells it to reset the machine. */
#define X1HW_IOPORT_CF9 0
#define X1HW_IOPORT_KBD 1
#define X1HW_CH_RESET 2

/* Channels of a VMM: started by the previous one, starts the next one. */
#define X1HW_CH_PREV 0
#define X1HW_CH_NEXT 1
