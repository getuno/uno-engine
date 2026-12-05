/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * blkdev.h — a synchronous block device of 512-byte sectors for the stick's files (docs/V4_USB_FILES.md): the LBA
 * guard (usb/lba_guard.h) wraps one, the FAT32 writer (usb/fat32w.h) writes through the guarded one. Implementations:
 * the mass storage class driver in the usb PD (usb/msc.c, READ(10)/WRITE(10)/SYNCHRONIZE CACHE(10) over BOT), a file
 * or a RAM disk in the host tests (usb/test/).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define BLKDEV_SECTOR 512u

enum blkdev_status {
    BLKDEV_OK = 0,
    BLKDEV_EIO = -1,      /* the device failed (USB, SCSI check condition, timeout) */
    BLKDEV_ERANGE = -2,   /* beyond the device, or n == 0 / overflow */
    BLKDEV_EREFUSED = -3, /* refused by the LBA guard: outside the UNO-FILES partition, or the guard is not armed */
};

typedef struct blkdev blkdev_t;
struct blkdev {
    /* n sectors (n * 512 bytes) from / to buf; 0 or a blkdev_status */
    int (*read)(blkdev_t *d, uint64_t lba, uint32_t n, void *buf);
    int (*write)(blkdev_t *d, uint64_t lba, uint32_t n, const void *buf);
    int (*flush)(blkdev_t *d); /* SYNCHRONIZE CACHE; NULL when the device has no cache to flush */
    uint64_t nblocks;          /* sectors on the device; 0 = unknown */
    void *ctx;
};

static inline int blkdev_flush(blkdev_t *d)
{
    return d->flush ? d->flush(d) : BLKDEV_OK;
}
