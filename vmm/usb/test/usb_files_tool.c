/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usb_files_tool — the LBA guard and the FAT32 writer over an image file, for usb/test/usb_files_host.sh: images made
 * by sgdisk and mformat, checked afterwards by sgdisk -v, fsck.fat -n and mtype (the tools the stick is really built
 * with). Every command goes through the guard the way the usb PD will:
 *   usb_files_tool arm   IMG GUID                      arm on the GPT partition GUID; prints the range or the refusal
 *   usb_files_tool sweep IMG GUID                      arm, then try one write at every LBA: prints how many passed
 *   usb_files_tool write IMG GUID BASE EXT FILE [N]    arm, mount, create BASE.EXT (N times) from FILE; prints names
 *   usb_files_tool fill  IMG GUID BASE EXT FILE        create until the volume is full; prints the count and the error
 *   usb_files_tool raw   IMG FIRST LAST BASE EXT FILE  no GPT: mount the volume at [FIRST, LAST] without the guard
 *                                                      (an mformat image on its own) and create one file
 * Exit 0 on the expected result, 1 on a failure, 2 on usage. Secrets: none (the GUID is not a secret).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../fat32w.h"
#include "../lba_guard.h"
#include "disk_model.h"

static uint8_t data[FAT32W_FILE_MAX + 1];
static fat32w_t fs;

static long load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return -1;
    }
    size_t n = fread(data, 1, sizeof data, f);
    fclose(f);
    return (long)n;
}

static int arm(lba_guard_t *g, filedisk_t *d, const char *img, const char *guid_text, bool quiet)
{
    uint8_t guid[16], sec[BLKDEV_SECTOR];
    if (lba_guard_parse_guid(guid_text, guid) != 0) {
        fprintf(stderr, "bad GUID %s\n", guid_text);
        return -1;
    }
    if (filedisk_open(d, img) != 0) {
        perror(img);
        return -1;
    }
    lba_guard_init(g, &d->dev);
    int rc = lba_guard_arm(g, guid, sec);
    if (!quiet) {
        if (rc == 0) {
            printf("armed: LBA %llu..%llu (%llu sectors)\n", (unsigned long long)g->first, (unsigned long long)g->last,
                   (unsigned long long)(g->last - g->first + 1));
        } else {
            printf("not armed: %s\n", g->why);
        }
    }
    return rc;
}

static int create_n(blkdev_t *dev, uint64_t first, uint64_t last, const char *base, const char *ext, const char *file, int n,
                    bool until_full)
{
    long len = load(file);
    if (len < 0) {
        return 1;
    }
    int rc = fat32w_mount(&fs, dev, first, last);
    if (rc != 0) {
        printf("mount: %d %s\n", rc, fs.why);
        return 1;
    }
    printf("mounted: %u clusters of %u sectors, %u free, FSInfo %s\n", fs.nclus, fs.spc, fs.free_count,
           fs.fsinfo_mismatch ? "mismatch" : "agrees");
    int made = 0;
    for (int i = 0; until_full || i < n; i++) {
        char fn[FAT32W_FINAL_LEN];
        rc = fat32w_create(&fs, base, ext, data, (uint32_t)len, fat32w_dos_date(2026, 12, 3), fat32w_dos_time(14, 0, 0), fn);
        if (rc != 0) {
            printf("create #%d: %d %s\n", i + 1, rc, fs.why);
            if (until_full) {
                printf("full after %d files: free %u clusters, FAT ok\n", made, fs.free_count);
                return rc == FAT32W_EFULL ? 0 : 1;
            }
            return 1;
        }
        made++;
        if (!until_full) {
            printf("created %s (%ld bytes)\n", fn, len);
        }
    }
    printf("ok: %d files, free %llu bytes\n", made, (unsigned long long)fat32w_free_bytes(&fs));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        goto usage;
    }
    const char *cmd = argv[1], *img = argv[2];
    filedisk_t d;
    lba_guard_t g;
    if (strcmp(cmd, "arm") == 0 && argc == 4) {
        return arm(&g, &d, img, argv[3], false) == 0 ? 0 : 1;
    }
    if (strcmp(cmd, "sweep") == 0 && argc == 4) {
        if (arm(&g, &d, img, argv[3], false) != 0) {
            return 1;
        }
        uint8_t sec[BLKDEV_SECTOR];
        uint64_t passed = 0, wrong = 0;
        for (uint64_t lba = 0; lba < d.nblocks; lba++) {
            if (d.dev.read(&d.dev, lba, 1, sec) != 0) {
                printf("read %llu failed\n", (unsigned long long)lba);
                return 1;
            }
            int rc = g.dev.write(&g.dev, lba, 1, sec); /* the same bytes back: the image is unchanged where allowed */
            bool inside = lba >= g.first && lba <= g.last;
            if (rc == 0) {
                passed++;
            }
            if ((rc == 0) != inside) {
                wrong++;
            }
        }
        printf("sweep: %llu LBAs, %llu writes passed (partition has %llu), %llu wrong, %u refused\n",
               (unsigned long long)d.nblocks, (unsigned long long)passed, (unsigned long long)(g.last - g.first + 1),
               (unsigned long long)wrong, g.refused);
        filedisk_close(&d);
        return wrong == 0 && passed == g.last - g.first + 1 ? 0 : 1;
    }
    if ((strcmp(cmd, "write") == 0 && (argc == 7 || argc == 8)) || (strcmp(cmd, "fill") == 0 && argc == 7)) {
        if (arm(&g, &d, img, argv[3], false) != 0) {
            return 1;
        }
        int n = argc == 8 ? atoi(argv[7]) : 1;
        int rc = create_n(&g.dev, g.first, g.last, argv[4], argv[5], argv[6], n, cmd[0] == 'f');
        printf("guard: %u writes allowed, %u refused\n", g.allowed, g.refused);
        filedisk_close(&d);
        return rc != 0 || g.refused != 0 ? 1 : 0;
    }
    if (strcmp(cmd, "raw") == 0 && argc == 8) {
        if (filedisk_open(&d, img) != 0) {
            perror(img);
            return 1;
        }
        int rc = create_n(&d.dev, strtoull(argv[3], NULL, 0), strtoull(argv[4], NULL, 0), argv[5], argv[6], argv[7], 1, false);
        filedisk_close(&d);
        return rc;
    }
usage:
    fprintf(stderr, "usage: usb_files_tool arm|sweep IMG GUID | write IMG GUID BASE EXT FILE [N] | fill IMG GUID BASE EXT FILE"
                    " | raw IMG FIRST LAST BASE EXT FILE\n");
    return 2;
}
