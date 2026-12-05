/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * disk_model.h — what the host tests of the stick's files share (usb/test/test_usb_files.c, usb_files_tool.c): a RAM
 * disk and a file-backed disk behind usb/blkdev.h (every write logged, faults on demand), a GPT writer (UEFI 2.10
 * §5.3) and a FAT32 formatter (Microsoft FAT32 spec §3) good enough to make the fixtures without mtools, and a small
 * reader that walks the root directory and a file's chain to check what the writer did.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "../blkdev.h"

/* --- a RAM disk ----------------------------------------------------------------------------------- */

#define RAMDISK_LOG 65536

typedef struct ramdisk {
    blkdev_t dev;
    uint8_t *mem;
    uint64_t nblocks;
    uint32_t writes, reads, flushes;
    uint64_t write_lo, write_hi; /* the range every write so far fell into (inclusive); write_lo > write_hi: none */
    uint64_t fail_write_at;      /* a write touching this LBA fails with BLKDEV_EIO (UINT64_MAX: never) */
    uint32_t log_n;
    struct { uint64_t lba; uint32_t n; } log[RAMDISK_LOG];
} ramdisk_t;

void ramdisk_init(ramdisk_t *d, uint8_t *mem, uint64_t nblocks);
void ramdisk_reset_stats(ramdisk_t *d);

/* --- a disk in a file (the tool: images from mformat / sgdisk) ------------------------------------ */

typedef struct filedisk {
    blkdev_t dev;
    FILE *f;
    uint64_t nblocks;
    uint32_t writes;
} filedisk_t;

int filedisk_open(filedisk_t *d, const char *path);
void filedisk_close(filedisk_t *d);

/* --- fixtures ------------------------------------------------------------------------------------- */

typedef struct gpt_part {
    const uint8_t *type;   /* 16 bytes on disk */
    const uint8_t *guid;   /* 16 bytes on disk */
    uint64_t first, last;  /* inclusive */
    const char *name;      /* ASCII, up to 36 */
} gpt_part_t;

/* a protective MBR, the primary and backup GPT (128 entries of 128 bytes) with CRCs, over mem of nblocks sectors */
void gpt_write(uint8_t *mem, uint64_t nblocks, const uint8_t disk_guid[16], const gpt_part_t *parts, int nparts);

/* FAT32 of totsec sectors from mem (sector 0 of the volume): spc sectors per cluster, 2 FATs, 32 reserved sectors,
 * FSInfo in sector 1, backup boot sector in 6, root directory in cluster 2 (zeroed), the label; returns the number of
 * data clusters */
uint32_t fat32_format(uint8_t *mem, uint32_t totsec, uint8_t spc, const char label[11]);

/* --- a reader ------------------------------------------------------------------------------------- */

typedef struct fat_file {
    char name[260];      /* the long name when there is one, else the 8.3 name as "NAME.EXT" */
    uint8_t sfn[11];
    uint32_t first_clus, size;
    uint16_t wdate, wtime;
    int lfn_entries;     /* long entries in front of it (0: none) */
    bool lfn_sum_ok;     /* their checksums matched the short entry */
} fat_file_t;

/* every short entry of the root directory (files and directories, not the volume label) in order; returns the count,
 * -1 when the volume does not parse or the chain is broken; at most max */
int fat_list_root(blkdev_t *dev, uint64_t base, fat_file_t *out, int max);

/* the file's bytes by its chain; returns the bytes read (== size when consistent), -1 on a bad chain / short chain */
long fat_read_file(blkdev_t *dev, uint64_t base, const fat_file_t *f, uint8_t *out, uint32_t max);

/* free clusters counted from FAT 1; -1 on a bad volume */
long fat_count_free(blkdev_t *dev, uint64_t base);

/* FAT 1 and FAT 2 are byte for byte the same (1), differ (0), -1 on a bad volume */
int fat_copies_agree(blkdev_t *dev, uint64_t base);
