/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * fat32w.h — the FAT32 writer of docs/V4_USB_FILES.md step 4: creates files in the root directory of the UNO-FILES
 * partition of the boot stick, through the guarded block device of usb/lba_guard.h. Written from the Microsoft FAT32
 * File System Specification (BPB, FSInfo, FAT entries, short and long directory entries); no code from any other
 * implementation. Pure C, no allocation: everything lives in fat32w_t (about 6 KiB), so the usb PD keeps one as a
 * static, and the host tests run it over a RAM disk or an image file.
 *
 * What it does: mount (BPB and FSInfo checks, the free cluster count from the FAT itself), create one file per call
 * (8.3 entry with a numeric tail + the long name entries; clusters from both FATs; data; size and time; FSInfo), then
 * the device's flush (SYNCHRONIZE CACHE). Names: base [A-Za-z0-9_-]{1,40} and an extension of txt, html or png; an
 * existing name gets -2, -3, … (up to -99). A file is at most 4 MiB. The budget per boot (32 MiB) is the caller's.
 * Order on the medium: data clusters, FAT entries, then the directory entries, then FSInfo — a stick pulled midway
 * leaves at worst a lost cluster chain (fsck repairable), never a directory entry pointing at nothing.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "blkdev.h"

#define FAT32W_NAME_MAX 40
#define FAT32W_FILE_MAX (4u << 20)
#define FAT32W_FINAL_LEN 64 /* base (40) + "-99" + "." + "html" + NUL fits */
#define FAT32W_WHY_LEN 128

enum fat32w_status {
    FAT32W_OK = 0,
    FAT32W_EIO = -1,      /* the device failed */
    FAT32W_EFS = -2,      /* the file system did not pass the checks (mount) or is inconsistent (a bad chain) */
    FAT32W_ENAME = -3,    /* the name is not [A-Za-z0-9_-]{1,40} with an extension txt, html or png */
    FAT32W_ETOOBIG = -4,  /* more than 4 MiB */
    FAT32W_EFULL = -5,    /* not enough free clusters */
    FAT32W_EDIR = -6,     /* the root directory cannot take the entries (or 99 files of that name exist) */
    FAT32W_EREFUSED = -7, /* a write was refused by the LBA guard (should never happen: the guard checked the partition) */
    FAT32W_EARG = -8,     /* bad arguments (NULL, not mounted) */
};

typedef struct fat32w {
    blkdev_t *dev;
    bool mounted;
    uint64_t base;          /* first LBA of the partition (the volume's sector 0) */
    uint64_t part_sectors;  /* sectors in the partition */
    uint32_t spc;           /* sectors per cluster */
    uint32_t rsvd;          /* reserved sectors (the FATs start here) */
    uint32_t nfats;
    uint32_t fatsz;         /* sectors per FAT */
    uint32_t totsec;        /* sectors of the volume */
    uint32_t root_clus;
    uint32_t fsinfo_sec;    /* FSInfo sector (relative) */
    uint32_t data_start;    /* first sector (relative) of cluster 2 */
    uint32_t nclus;         /* data clusters: cluster numbers 2 .. nclus + 1 */
    uint32_t free_count;    /* counted from the FAT at mount, kept up to date */
    uint32_t next_free;     /* where to start looking for a free cluster */
    uint32_t fsinfo_free;   /* what FSInfo said at mount (0xFFFFFFFF: unknown) */
    bool fsinfo_mismatch;   /* FSInfo's free count was not the FAT's */
    uint32_t files_written;
    uint64_t bytes_written;
    /* the FAT sector cache (one sector; written to every FAT copy when evicted or flushed) */
    uint32_t fat_cached;    /* FAT sector index, valid when fat_valid */
    bool fat_valid, fat_dirty;
    uint8_t fat[BLKDEV_SECTOR];
    uint8_t sec[BLKDEV_SECTOR];   /* a directory / boot / FSInfo sector */
    uint8_t buf[4096];            /* FAT scan at mount, zeroing, the padded tail of the data */
    char why[FAT32W_WHY_LEN];     /* the last error, for the log */
} fat32w_t;

/* The partition [first, last] (absolute LBAs) on dev (the guarded device). 0, or FAT32W_EFS / FAT32W_EIO (fs->why). */
int fat32w_mount(fat32w_t *fs, blkdev_t *dev, uint64_t first, uint64_t last);

/* One file: base + "." + ext (ext: "txt", "html" or "png"), len bytes of data, the DOS date/time stamped on it.
 * On success final_name holds the name as created ("base.ext" or "base-N.ext"). The device is flushed before
 * returning 0. On an error after the first write the clusters taken are given back (the FAT is left as it was). */
int fat32w_create(fat32w_t *fs, const char *base, const char *ext, const uint8_t *data, uint32_t len,
                  uint16_t dos_date, uint16_t dos_time, char final_name[FAT32W_FINAL_LEN]);

/* Free space, bytes (free clusters × cluster size). */
uint64_t fat32w_free_bytes(const fat32w_t *fs);

/* [A-Za-z0-9_-]{1,40}: the name rule, for the callers' own checks. */
bool fat32w_name_ok(const char *base);

/* DOS date/time words from a civil date (year 1980..2107, month 1..12, day 1..31; hour 0..23, minute, second). */
uint16_t fat32w_dos_date(unsigned year, unsigned month, unsigned day);
uint16_t fat32w_dos_time(unsigned hour, unsigned minute, unsigned second);
