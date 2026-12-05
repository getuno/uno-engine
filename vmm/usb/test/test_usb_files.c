/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of the stick's files (docs/V4_USB_FILES.md steps 3 and 4): the LBA guard (usb/lba_guard.c) and the FAT32
 * writer (usb/fat32w.c) over a RAM disk — a GPT with an ESP and UNO-FILES made by disk_model.c, no mtools. What the
 * guard must refuse (every LBA outside the partition, every damaged or wrong GPT), what the writer must produce
 * (names, long entries, chains in both FATs, FSInfo, the data back byte for byte, the full disk), and that the ESP is
 * never touched. The checks with mformat / fsck.fat / mtype are usb/test/usb_files_host.sh (on a Linux machine with mtools).
 *   make usb-files-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../fat32w.h"
#include "../lba_guard.h"
#include "disk_model.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)
#define CHECK_MSG(c, ...) do { checks++; if (!(c)) { printf("FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* the disk: 48 MiB, ESP 8 MiB from 1 MiB, UNO-FILES 36 MiB after it, 4 KiB clusters */
#define NBLOCKS (48u * 2048u)
#define ESP_FIRST 2048u
#define ESP_LAST (ESP_FIRST + 8u * 2048u - 1u)
#define FILES_FIRST (ESP_LAST + 1u)
#define FILES_LAST (FILES_FIRST + 36u * 2048u - 1u)
#define SPC 8

static uint8_t disk[NBLOCKS * BLKDEV_SECTOR];
static uint8_t snapshot[NBLOCKS * BLKDEV_SECTOR];
static uint8_t data[FAT32W_FILE_MAX + 1];
static uint8_t back[FAT32W_FILE_MAX + 1];
static fat32w_t fs;
static fat_file_t files[600];

static const uint8_t DISK_GUID[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static const uint8_t ESP_GUID[16] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
static uint8_t FILES_GUID[16];
static const char *FILES_GUID_TEXT = "6067c6df-38b8-446b-a008-58b531441fa8";

static void make_disk(const char *label, bool fat32)
{
    memset(disk, 0, sizeof disk);
    gpt_part_t parts[2] = {
        { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" },
    };
    gpt_write(disk, NBLOCKS, DISK_GUID, parts, 2);
    /* something in the ESP: a pattern the tests compare afterwards */
    for (uint32_t i = 0; i < (ESP_LAST - ESP_FIRST + 1) * BLKDEV_SECTOR; i++) {
        disk[ESP_FIRST * BLKDEV_SECTOR + i] = (uint8_t)(i * 7 + 3);
    }
    char lab[11];
    memset(lab, ' ', 11);
    memcpy(lab, label, strlen(label) > 11 ? 11 : strlen(label));
    fat32_format(disk + FILES_FIRST * BLKDEV_SECTOR, FILES_LAST - FILES_FIRST + 1, SPC, lab);
    if (!fat32) {
        disk[FILES_FIRST * BLKDEV_SECTOR + 22] = 1; /* FATSz16 != 0: not FAT32 */
    }
}

static bool esp_intact(void)
{
    return memcmp(disk, snapshot, FILES_FIRST * BLKDEV_SECTOR) == 0
        && memcmp(disk + (FILES_LAST + 1) * BLKDEV_SECTOR, snapshot + (FILES_LAST + 1) * BLKDEV_SECTOR,
                  (NBLOCKS - FILES_LAST - 1) * BLKDEV_SECTOR) == 0;
}

static void fill(uint8_t *p, uint32_t n, uint32_t seed)
{
    uint32_t x = seed * 2654435761u + 12345u;
    for (uint32_t i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        p[i] = (uint8_t)(x >> 16);
    }
}

static const fat_file_t *find_file(int n, const char *name)
{
    if (n > 600) {
        n = 600;
    }
    for (int i = 0; i < n; i++) {
        if (strcmp(files[i].name, name) == 0) {
            return &files[i];
        }
    }
    return NULL;
}

/* --- the guard ------------------------------------------------------------------------------------ */

static ramdisk_t rd_arms;

static void test_guard_arms(void)
{
    ramdisk_t *rdp = &rd_arms;
#define rd (*rdp)
    lba_guard_t g;
    uint8_t sec[BLKDEV_SECTOR];
    make_disk("UNO-FILES", true);
    ramdisk_init(&rd, disk, NBLOCKS);
    lba_guard_init(&g, &rd.dev);
    CHECK(!g.armed);
    CHECK(g.dev.write(&g.dev, FILES_FIRST + 100, 1, sec) == BLKDEV_EREFUSED); /* not armed: refused even inside */
    CHECK(g.refused == 1 && rd.writes == 0);
    CHECK(lba_guard_arm(&g, FILES_GUID, sec) == 0);
    CHECK_MSG(g.armed, "%s", g.why);
    CHECK(g.first == FILES_FIRST && g.last == FILES_LAST);
    /* the rule */
    CHECK(lba_guard_write_ok(&g, FILES_FIRST, 1));
    CHECK(lba_guard_write_ok(&g, FILES_LAST, 1));
    CHECK(lba_guard_write_ok(&g, FILES_FIRST, FILES_LAST - FILES_FIRST + 1));
    CHECK(!lba_guard_write_ok(&g, FILES_FIRST, FILES_LAST - FILES_FIRST + 2));
    CHECK(!lba_guard_write_ok(&g, FILES_FIRST - 1, 2));
    CHECK(!lba_guard_write_ok(&g, FILES_LAST, 2));
    CHECK(!lba_guard_write_ok(&g, FILES_FIRST, 0));
    CHECK(!lba_guard_write_ok(&g, 0, 1));
    CHECK(!lba_guard_write_ok(&g, UINT64_MAX, 1));
    CHECK(!lba_guard_write_ok(&g, FILES_LAST, 0xFFFFFFFFu));
    /* the sweep: a one-sector write at every LBA of the disk — refused everywhere but inside */
    memcpy(snapshot, disk, sizeof disk);
    ramdisk_reset_stats(&rd);
    uint32_t wrong = 0;
    for (uint64_t lba = 0; lba < NBLOCKS; lba++) {
        memcpy(sec, disk + lba * BLKDEV_SECTOR, BLKDEV_SECTOR);
        int rc = g.dev.write(&g.dev, lba, 1, sec);
        bool inside = lba >= FILES_FIRST && lba <= FILES_LAST;
        if ((rc == BLKDEV_OK) != inside) {
            wrong++;
        }
    }
    CHECK_MSG(wrong == 0, "%u LBAs wrong", wrong);
    CHECK(rd.writes == FILES_LAST - FILES_FIRST + 1);
    CHECK(rd.write_lo == FILES_FIRST && rd.write_hi == FILES_LAST);
    CHECK(esp_intact());
    /* multi-sector writes crossing either edge */
    CHECK(g.dev.write(&g.dev, FILES_FIRST - 1, 2, sec) == BLKDEV_EREFUSED);
    CHECK(g.dev.write(&g.dev, FILES_LAST, 2, sec) == BLKDEV_EREFUSED);
    static uint8_t eight[8 * BLKDEV_SECTOR];
    memcpy(eight, disk + (FILES_LAST - 7) * BLKDEV_SECTOR, sizeof eight);
    CHECK(g.dev.write(&g.dev, FILES_LAST - 7, 8, eight) == BLKDEV_OK);
    CHECK(esp_intact());
    /* reads pass through anywhere */
    CHECK(g.dev.read(&g.dev, 0, 1, sec) == BLKDEV_OK && sec[510] == 0x55);
    /* GUID text helpers */
    char text[37];
    lba_guard_format_guid(FILES_GUID, text);
    CHECK_MSG(strcmp(text, FILES_GUID_TEXT) == 0, "%s", text);
    uint8_t bd[16];
    CHECK(lba_guard_parse_guid("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", bd) == 0 && memcmp(bd, LBA_GUARD_TYPE_BASIC_DATA, 16) == 0);
    CHECK(lba_guard_parse_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", bd) == 0 && memcmp(bd, LBA_GUARD_TYPE_ESP, 16) == 0);
    CHECK(lba_guard_parse_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93", bd) != 0);
    CHECK(lba_guard_parse_guid("c12a7328-f81f-11d2-ba4b00a0c93ec93b-", bd) != 0);
    CHECK(lba_guard_parse_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec9zb", bd) != 0);
    /* CRC-32 of "123456789" is 0xCBF43926 */
    CHECK(lba_guard_crc32(0, (const uint8_t *)"123456789", 9) == 0xCBF43926u);
    CHECK(lba_guard_crc32(lba_guard_crc32(0, (const uint8_t *)"1234", 4), (const uint8_t *)"56789", 5) == 0xCBF43926u);
#undef rd
}

typedef void (*mutate_t)(void);

static void m_primary_crc(void) { disk[BLKDEV_SECTOR + 16] ^= 1; }
static void m_primary_sig(void) { disk[BLKDEV_SECTOR] ^= 1; }
static void m_primary_mylba(void) { disk[BLKDEV_SECTOR + 24] = 5; uint32_t c = lba_guard_crc32(0, disk + BLKDEV_SECTOR, 92); (void)c; }
static void m_entries_crc(void) { disk[2 * BLKDEV_SECTOR + 128 + 40] ^= 1; } /* UNO-FILES's last LBA: the array's CRC no longer matches */
static void m_backup_crc(void) { disk[(NBLOCKS - 1) * BLKDEV_SECTOR + 16] ^= 1; }
static void m_backup_sig(void) { disk[(NBLOCKS - 1) * BLKDEV_SECTOR + 3] ^= 1; }
static void m_entry_size(void)
{
    uint8_t *h = disk + BLKDEV_SECTOR;
    h[84] = 0; h[85] = 1; /* 256 */
    memset(h + 16, 0, 4);
    uint32_t c = lba_guard_crc32(0, h, 92);
    h[16] = (uint8_t)c; h[17] = (uint8_t)(c >> 8); h[18] = (uint8_t)(c >> 16); h[19] = (uint8_t)(c >> 24);
}
static void regpt(const gpt_part_t *parts, int n) { gpt_write(disk, NBLOCKS, DISK_GUID, parts, n); }
static void m_wrong_guid(void)
{
    uint8_t other[16];
    memcpy(other, FILES_GUID, 16);
    other[0] ^= 0xFF;
    gpt_part_t p[2] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, other, FILES_FIRST, FILES_LAST, "UNO-FILES" } };
    regpt(p, 2);
}
static void m_wrong_type(void)
{
    gpt_part_t p[2] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_ESP, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" } };
    regpt(p, 2);
}
static void m_wrong_name(void)
{
    gpt_part_t p[2] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES2" } };
    regpt(p, 2);
}
static void m_twice(void)
{
    gpt_part_t p[3] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_FIRST + 2047, "UNO-FILES" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST + 2048, FILES_LAST, "UNO-FILES" } };
    regpt(p, 3);
}
static void m_guid_on_esp(void) /* our GUID on the ESP (type ESP): type wrong → off; the ESP stays unwritable */
{
    gpt_part_t p[2] = { { LBA_GUARD_TYPE_ESP, FILES_GUID, ESP_FIRST, ESP_LAST, "UNO-FILES" },
                        { LBA_GUARD_TYPE_BASIC_DATA, ESP_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" } };
    regpt(p, 2);
}
static void m_outside_usable(void)
{
    gpt_part_t p[2] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, NBLOCKS - 2, "UNO-FILES" } };
    regpt(p, 2);
}
static void m_label(void) { disk[FILES_FIRST * BLKDEV_SECTOR + 71 + 4] = 'X'; }
static void m_fstype(void) { disk[FILES_FIRST * BLKDEV_SECTOR + 82 + 3] = '1'; }
static void m_not_fat32(void) { disk[FILES_FIRST * BLKDEV_SECTOR + 22] = 1; }
static void m_boot_sig(void) { disk[FILES_FIRST * BLKDEV_SECTOR + 511] = 0; }
static void m_too_big(void) { disk[FILES_FIRST * BLKDEV_SECTOR + 32 + 3] = 0x10; } /* TotSec32 beyond the partition */
static void m_no_partition(void)
{
    gpt_part_t p[1] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" } };
    regpt(p, 1);
}
static const uint8_t OTHER_GUID[16] = { 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22 };
static void m_overlap(void) /* a third partition shares sectors with UNO-FILES (review item 7) */
{
    gpt_part_t p[3] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" },
                        { LBA_GUARD_TYPE_BASIC_DATA, OTHER_GUID, FILES_FIRST + 1024, FILES_FIRST + 4095, "OTHER" } };
    regpt(p, 3);
}
static void m_overlap_esp(void) /* the ESP's entry reaches into UNO-FILES */
{
    gpt_part_t p[2] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, FILES_FIRST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" } };
    regpt(p, 2);
}
static void m_overlap_tail(void) /* a third partition ending on UNO-FILES's last sector */
{
    gpt_part_t p[3] = { { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                        { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" },
                        { LBA_GUARD_TYPE_BASIC_DATA, OTHER_GUID, FILES_LAST, FILES_LAST, "OTHER" } };
    regpt(p, 3);
}

static void test_guard_refuses(void)
{
    static const struct { const char *name; mutate_t m; } cases[] = {
        { "primary header CRC", m_primary_crc }, { "primary signature", m_primary_sig }, { "MyLBA", m_primary_mylba },
        { "entries CRC", m_entries_crc }, { "backup header CRC", m_backup_crc }, { "backup signature", m_backup_sig },
        { "entry size", m_entry_size }, { "wrong GUID", m_wrong_guid }, { "wrong type", m_wrong_type },
        { "wrong name", m_wrong_name }, { "GUID twice", m_twice }, { "GUID on the ESP", m_guid_on_esp },
        { "outside usable", m_outside_usable }, { "label", m_label }, { "FilSysType", m_fstype },
        { "not FAT32", m_not_fat32 }, { "boot signature", m_boot_sig }, { "volume bigger than partition", m_too_big },
        { "no partition", m_no_partition }, { "another partition overlaps", m_overlap }, { "the ESP overlaps", m_overlap_esp },
        { "overlap on the last sector", m_overlap_tail },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ramdisk_t *rdp = &rd_arms;
#define rd (*rdp)
        lba_guard_t g;
        uint8_t sec[BLKDEV_SECTOR];
        make_disk("UNO-FILES", true);
        cases[i].m();
        memcpy(snapshot, disk, sizeof disk);
        ramdisk_init(&rd, disk, NBLOCKS);
        lba_guard_init(&g, &rd.dev);
        int rc = lba_guard_arm(&g, FILES_GUID, sec);
        CHECK_MSG(rc != 0 && !g.armed, "%s: armed (%s)", cases[i].name, g.why);
        printf("  refused: %-30s %s\n", cases[i].name, g.why);
        /* a write anywhere is refused; nothing on the disk changed */
        CHECK(g.dev.write(&g.dev, FILES_FIRST + 10, 1, sec) == BLKDEV_EREFUSED);
        CHECK(g.dev.write(&g.dev, ESP_FIRST, 1, sec) == BLKDEV_EREFUSED);
        CHECK(rd.writes == 0 && memcmp(disk, snapshot, sizeof disk) == 0);
#undef rd
    }
    /* a disk with no GPT at all (zeros) */
    memset(disk, 0, sizeof disk);
    ramdisk_t *rdp = &rd_arms;
#define rd (*rdp)
    lba_guard_t g;
    uint8_t sec[BLKDEV_SECTOR];
    ramdisk_init(&rd, disk, NBLOCKS);
    lba_guard_init(&g, &rd.dev);
    CHECK(lba_guard_arm(&g, FILES_GUID, sec) != 0 && !g.armed);
    /* and a third partition next to UNO-FILES, not overlapping it, is no reason to refuse */
    make_disk("UNO-FILES", true);
    gpt_part_t p3[3] = { { LBA_GUARD_TYPE_BASIC_DATA, OTHER_GUID, 34, ESP_FIRST - 1, "OTHER" },
                         { LBA_GUARD_TYPE_ESP, ESP_GUID, ESP_FIRST, ESP_LAST, "UNOBOOT" },
                         { LBA_GUARD_TYPE_BASIC_DATA, FILES_GUID, FILES_FIRST, FILES_LAST, "UNO-FILES" } };
    regpt(p3, 3);
    ramdisk_init(&rd, disk, NBLOCKS);
    lba_guard_init(&g, &rd.dev);
    CHECK_MSG(lba_guard_arm(&g, FILES_GUID, sec) == 0 && g.first == FILES_FIRST && g.last == FILES_LAST, "%s", g.why);
#undef rd
}

/* --- the writer ----------------------------------------------------------------------------------- */

static ramdisk_t rdisk;
static lba_guard_t guard;

static void mount_fresh(void)
{
    uint8_t sec[BLKDEV_SECTOR];
    make_disk("UNO-FILES", true);
    ramdisk_init(&rdisk, disk, NBLOCKS);
    lba_guard_init(&guard, &rdisk.dev);
    CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
    memcpy(snapshot, disk, sizeof disk);
    ramdisk_reset_stats(&rdisk);
    int rc = fat32w_mount(&fs, &guard.dev, guard.first, guard.last);
    CHECK_MSG(rc == FAT32W_OK, "%d %s", rc, fs.why);
}

static int create(const char *base, const char *ext, uint32_t len, uint32_t seed, char *final_name)
{
    fill(data, len, seed);
    return fat32w_create(&fs, base, ext, data, len, fat32w_dos_date(2026, 12, 3), fat32w_dos_time(13, 45, 10), final_name);
}

static void check_file(const char *name, uint32_t len, uint32_t seed, int lfn_entries)
{
    int n = fat_list_root(&rdisk.dev, FILES_FIRST, files, 600);
    CHECK(n >= 0);
    const fat_file_t *f = find_file(n, name);
    CHECK_MSG(f != NULL, "%s not in the root directory", name);
    if (!f) {
        return;
    }
    CHECK_MSG(f->size == len, "%s: size %u want %u", name, f->size, len);
    CHECK_MSG(f->lfn_entries == lfn_entries && (lfn_entries == 0 || f->lfn_sum_ok), "%s: %d long entries, sum ok %d",
              name, f->lfn_entries, f->lfn_sum_ok);
    long got = fat_read_file(&rdisk.dev, FILES_FIRST, f, back, sizeof back);
    CHECK_MSG(got == (long)len, "%s: read back %ld", name, got);
    fill(data, len, seed);
    CHECK_MSG(got == (long)len && memcmp(data, back, len) == 0, "%s: bytes differ", name);
    CHECK(f->wdate == fat32w_dos_date(2026, 12, 3) && f->wtime == fat32w_dos_time(13, 45, 10));
}

static void check_volume(void)
{
    long free_n = fat_count_free(&rdisk.dev, FILES_FIRST);
    CHECK_MSG(free_n == (long)fs.free_count, "FAT free %ld, writer thinks %u", free_n, fs.free_count);
    uint8_t fsi[BLKDEV_SECTOR];
    CHECK(rdisk.dev.read(&rdisk.dev, FILES_FIRST + 1, 1, fsi) == 0);
    uint32_t fsi_free = fsi[488] | (fsi[489] << 8) | ((uint32_t)fsi[490] << 16) | ((uint32_t)fsi[491] << 24);
    CHECK_MSG(fsi_free == fs.free_count, "FSInfo free %u, want %u", fsi_free, fs.free_count);
    CHECK(fat_copies_agree(&rdisk.dev, FILES_FIRST) == 1);
    CHECK(esp_intact());
    CHECK(guard.refused == 0);
    CHECK(rdisk.write_lo >= FILES_FIRST && rdisk.write_hi <= FILES_LAST);
}

static void test_writer_basics(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    CHECK(fs.spc == SPC && fs.nfats == 2 && fs.root_clus == 2);
    CHECK(!fs.fsinfo_mismatch);
    uint32_t free0 = fs.free_count;
    CHECK(fat32w_free_bytes(&fs) == (uint64_t)free0 * SPC * 512);
    /* a small file */
    CHECK(create("report", "txt", 1000, 1, fn) == FAT32W_OK);
    CHECK_MSG(strcmp(fn, "report.txt") == 0, "%s", fn);
    CHECK(fs.free_count == free0 - 1);
    check_file("report.txt", 1000, 1, 1);
    CHECK(rdisk.flushes == 1);
    /* the same name: -2, -3 */
    CHECK(create("report", "txt", 5000, 2, fn) == FAT32W_OK && strcmp(fn, "report-2.txt") == 0);
    CHECK(create("Report", "txt", 3, 3, fn) == FAT32W_OK && strcmp(fn, "Report-3.txt") == 0); /* case does not matter */
    check_file("report-2.txt", 5000, 2, 1);
    check_file("Report-3.txt", 3, 3, 1);
    /* other extensions are other names */
    CHECK(create("report", "html", 70000, 4, fn) == FAT32W_OK && strcmp(fn, "report.html") == 0);
    CHECK(create("report", "png", 4097, 5, fn) == FAT32W_OK && strcmp(fn, "report.png") == 0);
    check_file("report.html", 70000, 4, 1);
    check_file("report.png", 4097, 5, 1);
    /* an empty file: no cluster */
    CHECK(create("empty", "txt", 0, 0, fn) == FAT32W_OK && strcmp(fn, "empty.txt") == 0);
    check_file("empty.txt", 0, 0, 1);
    /* exactly one cluster, one byte over */
    CHECK(create("one", "txt", SPC * 512, 6, fn) == FAT32W_OK);
    CHECK(create("one", "txt", SPC * 512 + 1, 7, fn) == FAT32W_OK && strcmp(fn, "one-2.txt") == 0);
    check_file("one.txt", SPC * 512, 6, 1);
    check_file("one-2.txt", SPC * 512 + 1, 7, 1);
    /* the longest name: 40 chars + -NN + .html = 48 → 4 long entries */
    const char *l40 = "abcdefghijklmnopqrstuvwxyz0123456789_-AB";
    CHECK(strlen(l40) == 40);
    CHECK(create(l40, "html", 12345, 8, fn) == FAT32W_OK);
    check_file("abcdefghijklmnopqrstuvwxyz0123456789_-AB.html", 12345, 8, 4);
    CHECK(create(l40, "html", 1, 9, fn) == FAT32W_OK && strcmp(fn, "abcdefghijklmnopqrstuvwxyz0123456789_-AB-2.html") == 0);
    check_file("abcdefghijklmnopqrstuvwxyz0123456789_-AB-2.html", 1, 9, 4);
    /* 13 chars exactly: one entry; 14: two */
    CHECK(create("abcdefghi", "txt", 10, 10, fn) == FAT32W_OK);
    check_file("abcdefghi.txt", 10, 10, 1);
    CHECK(create("abcdefghij", "txt", 10, 11, fn) == FAT32W_OK);
    check_file("abcdefghij.txt", 10, 11, 2);
    /* the 8.3 names behind them differ */
    int n = fat_list_root(&rdisk.dev, FILES_FIRST, files, 600);
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            CHECK_MSG(memcmp(files[i].sfn, files[j].sfn, 11) != 0, "8.3 clash: %s / %s", files[i].name, files[j].name);
        }
    }
    CHECK(memcmp(find_file(n, "report.txt")->sfn, "REPORT~1TXT", 11) == 0);
    CHECK(memcmp(find_file(n, "report-2.txt")->sfn, "REPORT~2TXT", 11) == 0);
    CHECK(memcmp(find_file(n, "report.html")->sfn, "REPORT~1HTM", 11) == 0);
    CHECK(memcmp(find_file(n, "abcdefghijklmnopqrstuvwxyz0123456789_-AB.html")->sfn, "ABCDEF~1HTM", 11) == 0);
    check_volume();
    /* the 4 MiB file and one byte more */
    CHECK(create("big", "png", FAT32W_FILE_MAX, 12, fn) == FAT32W_OK);
    check_file("big.png", FAT32W_FILE_MAX, 12, 1);
    uint32_t before = fs.free_count;
    CHECK(create("big", "png", FAT32W_FILE_MAX + 1, 13, fn) == FAT32W_ETOOBIG);
    CHECK(fs.free_count == before);
    check_volume();
    /* bad names */
    CHECK(create("", "txt", 1, 0, fn) == FAT32W_ENAME);
    CHECK(create("abcdefghijklmnopqrstuvwxyz0123456789_-ABC", "txt", 1, 0, fn) == FAT32W_ENAME); /* 41 */
    CHECK(create("a b", "txt", 1, 0, fn) == FAT32W_ENAME);
    CHECK(create("a.b", "txt", 1, 0, fn) == FAT32W_ENAME);
    CHECK(create("ab", "exe", 1, 0, fn) == FAT32W_ENAME);
    CHECK(create("ab", "TXT", 1, 0, fn) == FAT32W_ENAME);
    CHECK(create("ab", "", 1, 0, fn) == FAT32W_ENAME);
    CHECK(create("..", "txt", 1, 0, fn) == FAT32W_ENAME);
    CHECK(fat32w_create(&fs, "ab", "txt", NULL, 5, 0, 0, fn) == FAT32W_EARG);
    check_volume();
    /* the last write touched the data range only; the directory, FATs and FSInfo lie inside too */
    printf("  basics: %u files, %llu bytes, %u writes, free %u clusters\n", fs.files_written,
           (unsigned long long)fs.bytes_written, rdisk.writes, fs.free_count);
}

/* an 8.3-only file made by another system (no long entries), and a numeric-tail entry of ours */
static void test_writer_existing(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    /* README.TXT as mcopy would write it without a long name: entry 0 of the root */
    uint8_t *root = disk + (FILES_FIRST + fs.data_start) * BLKDEV_SECTOR;
    memcpy(root, "README  TXT", 11);
    root[11] = 0x20;
    memcpy(root + 32, "REPORT~1TXT", 11);
    root[32 + 11] = 0x20;
    /* re-mount: the free count is unchanged (no clusters), the entries are seen */
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
    CHECK(create("readme", "txt", 10, 1, fn) == FAT32W_OK && strcmp(fn, "readme-2.txt") == 0);
    CHECK(create("report", "txt", 10, 2, fn) == FAT32W_OK && strcmp(fn, "report.txt") == 0);
    int n = fat_list_root(&rdisk.dev, FILES_FIRST, files, 600);
    CHECK(n == 4);
    CHECK(memcmp(find_file(n, "report.txt")->sfn, "REPORT~2TXT", 11) == 0); /* ~1 was taken */
    check_file("readme-2.txt", 10, 1, 1);
    check_file("report.txt", 10, 2, 1);
    check_volume();
}

/* 99 files of one name grow the root directory past its cluster; the 100th is refused */
static void test_writer_many(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    for (int k = 1; k <= 99; k++) {
        int rc = create("note", "txt", 100 + k, k, fn);
        CHECK_MSG(rc == FAT32W_OK, "note %d: %d %s", k, rc, fs.why);
        char want[32];
        if (k == 1) {
            strcpy(want, "note.txt");
        } else {
            snprintf(want, sizeof want, "note-%d.txt", k);
        }
        CHECK_MSG(strcmp(fn, want) == 0, "%s want %s", fn, want);
    }
    CHECK(create("note", "txt", 5, 0, fn) == FAT32W_EDIR);
    int n = fat_list_root(&rdisk.dev, FILES_FIRST, files, 600);
    CHECK_MSG(n == 99, "%d entries", n);
    check_file("note.txt", 101, 1, 1);
    check_file("note-50.txt", 150, 50, 1);
    check_file("note-99.txt", 199, 99, 1);
    /* 99 × 2 entries = 198 > 128 per cluster: the root grew */
    CHECK(fs.free_count == fat_count_free(&rdisk.dev, FILES_FIRST));
    uint8_t sec[BLKDEV_SECTOR];
    CHECK(rdisk.dev.read(&rdisk.dev, FILES_FIRST + fs.rsvd, 1, sec) == 0);
    uint32_t root_next = sec[8] | (sec[9] << 8) | ((uint32_t)sec[10] << 16) | ((uint32_t)sec[11] << 24);
    CHECK_MSG((root_next & 0x0FFFFFFF) < 0x0FFFFFF8, "root chain did not grow: FAT[2] = %#x", root_next);
    check_volume();
    /* other names still work after the growth, long ones too */
    CHECK(create("abcdefghijklmnopqrstuvwxyz0123456789", "html", 3000, 7, fn) == FAT32W_OK);
    check_file("abcdefghijklmnopqrstuvwxyz0123456789.html", 3000, 7, 4);
    check_volume();
    printf("  many: 99 notes + 1, root directory of %u clusters, %u writes\n",
           (unsigned)((n * 2 + 127) / 128) + 1, rdisk.writes);
}

/* fill the volume with 4 MiB files: the refusal is clean, the FAT unchanged by it */
static void test_writer_full(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    int ok = 0, rc;
    for (int i = 0; i < 100; i++) {
        rc = create("chunk", "png", FAT32W_FILE_MAX, 100 + i, fn);
        if (rc != FAT32W_OK) {
            break;
        }
        ok++;
    }
    CHECK_MSG(rc == FAT32W_EFULL, "rc %d after %d files", rc, ok);
    CHECK_MSG(ok == 8, "%d files of 4 MiB fit (36 MiB volume)", ok); /* 36 MiB - FATs - root */
    check_volume();
    /* the rest, in smaller pieces, down to the last cluster */
    uint32_t left = fs.free_count;
    uint32_t smaller = (left - 1) * SPC * 512;
    CHECK(create("rest", "txt", smaller, 7, fn) == FAT32W_OK);
    CHECK(fs.free_count == 1);
    check_file("rest.txt", smaller, 7, 1);
    CHECK(create("last", "txt", SPC * 512 + 1, 8, fn) == FAT32W_EFULL);
    CHECK(create("last", "txt", SPC * 512, 8, fn) == FAT32W_OK);
    CHECK(fs.free_count == 0);
    CHECK(create("none", "txt", 1, 9, fn) == FAT32W_EFULL);
    CHECK(create("zero", "txt", 0, 9, fn) == FAT32W_OK); /* an empty file needs no cluster */
    check_file("last.txt", SPC * 512, 8, 1);
    check_file("zero.txt", 0, 9, 1);
    check_volume();
    for (int i = 0; i < ok; i++) {
        char want[32];
        if (i == 0) {
            strcpy(want, "chunk.png");
        } else {
            snprintf(want, sizeof want, "chunk-%d.png", i + 1);
        }
        check_file(want, FAT32W_FILE_MAX, 100 + i, 1);
    }
    printf("  full: %d x 4 MiB + rest, free %u, %u writes\n", ok, fs.free_count, rdisk.writes);
}

/* a device error midway: the clusters taken are given back, nothing dangling */
static void test_writer_io_error(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    CHECK(create("first", "txt", 20000, 1, fn) == FAT32W_OK);
    uint32_t free_before = fs.free_count;
    memcpy(snapshot, disk, sizeof disk);
    /* the 3rd data cluster of the next file fails */
    rdisk.fail_write_at = FILES_FIRST + fs.data_start + (fs.next_free - 2 + 2) * SPC;
    int rc = create("second", "txt", 100000, 2, fn);
    CHECK_MSG(rc == FAT32W_EIO, "rc %d", rc);
    rdisk.fail_write_at = UINT64_MAX;
    CHECK(fs.free_count == free_before);
    CHECK(fat_count_free(&rdisk.dev, FILES_FIRST) == (long)free_before);
    int n = fat_list_root(&rdisk.dev, FILES_FIRST, files, 600);
    CHECK(n == 1 && find_file(n, "second.txt") == NULL);
    /* the FATs are as before (the data area may hold the partial write; that is not a file) */
    CHECK(memcmp(disk + (FILES_FIRST + fs.rsvd) * BLKDEV_SECTOR, snapshot + (FILES_FIRST + fs.rsvd) * BLKDEV_SECTOR,
                 (size_t)fs.nfats * fs.fatsz * BLKDEV_SECTOR) == 0);
    CHECK(fat_copies_agree(&rdisk.dev, FILES_FIRST) == 1);
    /* and the next file is fine */
    CHECK(create("second", "txt", 100000, 2, fn) == FAT32W_OK && strcmp(fn, "second.txt") == 0);
    check_file("second.txt", 100000, 2, 1);
    check_volume();
}

/* the guard, not the writer, is the last line: a guard armed on the wrong range refuses the writer's writes and the
 * disk outside the range stays byte for byte */
static void test_writer_refused(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    memcpy(snapshot, disk, sizeof disk);
    /* pretend the guard's range ends before the data area: every data write is refused */
    guard.last = FILES_FIRST + fs.data_start - 1;
    int rc = create("x", "txt", 5000, 1, fn);
    CHECK_MSG(rc == FAT32W_EREFUSED, "rc %d %s", rc, fs.why);
    CHECK(guard.refused >= 1);
    CHECK(memcmp(disk + (FILES_FIRST + fs.data_start) * BLKDEV_SECTOR, snapshot + (FILES_FIRST + fs.data_start) * BLKDEV_SECTOR,
                 (size_t)(FILES_LAST + 1 - FILES_FIRST - fs.data_start) * BLKDEV_SECTOR) == 0);
    CHECK(fat_list_root(&rdisk.dev, FILES_FIRST, files, 600) == 0);
    guard.last = FILES_LAST;
    /* the writer, mounted on a volume that is not the guard's partition, cannot write anything */
    uint8_t sec[BLKDEV_SECTOR];
    make_disk("UNO-FILES", true);
    ramdisk_init(&rdisk, disk, NBLOCKS);
    lba_guard_init(&guard, &rdisk.dev);
    CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
    /* a FAT32 volume in the ESP's place */
    char lab[11] = "UNO-FILES  ";
    fat32_format(disk + ESP_FIRST * BLKDEV_SECTOR, ESP_LAST - ESP_FIRST + 1, SPC, lab);
    memcpy(snapshot, disk, sizeof disk);
    CHECK(fat32w_mount(&fs, &guard.dev, ESP_FIRST, ESP_LAST) == FAT32W_OK); /* reads pass */
    rc = create("x", "txt", 5000, 1, fn);
    CHECK(rc == FAT32W_EREFUSED);
    CHECK(memcmp(disk, snapshot, sizeof disk) == 0);
    CHECK(rdisk.writes == 0);
}

static void test_mount_refuses(void)
{
    mount_fresh();
    uint8_t sec[BLKDEV_SECTOR];
    /* FSInfo signature */
    make_disk("UNO-FILES", true);
    disk[(FILES_FIRST + 1) * BLKDEV_SECTOR + 484] ^= 1;
    ramdisk_init(&rdisk, disk, NBLOCKS);
    lba_guard_init(&guard, &rdisk.dev);
    CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_EFS);
    /* FSInfo free count wrong: mounted, the FAT's count wins, the flag says so */
    make_disk("UNO-FILES", true);
    disk[(FILES_FIRST + 1) * BLKDEV_SECTOR + 488] ^= 0x55;
    ramdisk_init(&rdisk, disk, NBLOCKS);
    lba_guard_init(&guard, &rdisk.dev);
    CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK && fs.fsinfo_mismatch);
    CHECK(fs.free_count == fat_count_free(&rdisk.dev, FILES_FIRST));
    char fn[FAT32W_FINAL_LEN];
    CHECK(create("a", "txt", 10, 1, fn) == FAT32W_OK);
    check_volume(); /* FSInfo corrected */
    /* sectors per cluster 3; root cluster out of range; FAT too small */
    const struct { int off; uint8_t v; } bad[] = { { 13, 3 }, { 46, 0xFF }, { 36, 1 } };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        make_disk("UNO-FILES", true);
        disk[FILES_FIRST * BLKDEV_SECTOR + bad[i].off] = bad[i].v;
        ramdisk_init(&rdisk, disk, NBLOCKS);
        lba_guard_init(&guard, &rdisk.dev);
        if (lba_guard_arm(&guard, FILES_GUID, sec) == 0) {
            CHECK_MSG(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_EFS, "bad[%zu]: mounted", i);
        }
    }
    /* a broken root chain: FAT[2] points at a free cluster that points nowhere → EFS on create */
    make_disk("UNO-FILES", true);
    ramdisk_init(&rdisk, disk, NBLOCKS);
    lba_guard_init(&guard, &rdisk.dev);
    CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
    uint8_t *fat = disk + (FILES_FIRST + fs.rsvd) * BLKDEV_SECTOR;
    fat[8] = 0x01; fat[9] = 0; fat[10] = 0; fat[11] = 0; /* FAT[2] = 1: invalid */
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
    CHECK(create("a", "txt", 10, 1, fn) == FAT32W_EFS);
}

/* --- the review's hostile cases (3.12) ------------------------------------------------------------- */

/* a short entry by hand at root index idx (the root is one cluster from data_start when the chain is 2 → EOC) */
static void put_sfn(uint32_t root_lba, uint32_t idx, const char name8[8], const char ext3[3])
{
    uint8_t *e = disk + (root_lba + idx / 16) * BLKDEV_SECTOR + (idx % 16) * 32;
    memset(e, 0, 32);
    memcpy(e, name8, 8);
    memcpy(e + 8, ext3, 3);
    e[11] = 0x20;
}

/* item 6: an error while the directory entries are written — before the short entry's sector: everything rolled back;
 * at the short entry's sector: the clusters are kept and the FAT stays consistent (never an entry pointing at freed
 * clusters); a sector holding only the end marker is written first */
static void test_dir_write_order(void)
{
    char fn[FAT32W_FINAL_LEN];
    for (int variant = 0; variant < 3; variant++) {
        mount_fresh();
        uint32_t root_lba = FILES_FIRST + fs.data_start;
        /* variant 0, 1: 15 entries, so a 2-entry name straddles sectors 0 | 1 (long entry 15, short 16, marker 17);
         * variant 2: 14 entries: long 14, short 15 in sector 0, the marker alone in sector 1 */
        uint32_t pre = variant == 2 ? 14 : 15;
        for (uint32_t i = 0; i < pre; i++) {
            char n8[9];
            snprintf(n8, sizeof n8, "F%07u", i);
            put_sfn(root_lba, i, n8, "TXT");
        }
        CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
        uint32_t free_before = fs.free_count;
        memcpy(snapshot, disk, sizeof disk);
        uint32_t fail_sector = variant == 0 ? root_lba : root_lba + 1;
        rdisk.fail_write_at = fail_sector;
        int rc = create("x", "txt", 9000, 7, fn); /* 3 clusters */
        rdisk.fail_write_at = UINT64_MAX;
        CHECK_MSG(rc == FAT32W_EIO, "variant %d: rc %d %s", variant, rc, fs.why);
        long on_disk_free = fat_count_free(&rdisk.dev, FILES_FIRST);
        CHECK(fat_copies_agree(&rdisk.dev, FILES_FIRST) == 1);
        CHECK_MSG(on_disk_free == (long)fs.free_count, "variant %d: FAT free %ld, writer %u", variant, on_disk_free, fs.free_count);
        int n = fat_list_root(&rdisk.dev, FILES_FIRST, files, 600);
        CHECK_MSG(n == (int)pre, "variant %d: %d entries listed", variant, n);
        if (variant == 1) {
            /* the short entry's sector failed: the 3 clusters stay taken (a lost chain at worst), the long entry is an
             * orphan in sector 0 */
            CHECK_MSG(fs.free_count == free_before - 3, "variant 1: free %u, before %u", fs.free_count, free_before);
        } else {
            /* before the short entry: rolled back, the FAT as before, sector 0 untouched in variant 2 */
            CHECK_MSG(fs.free_count == free_before, "variant %d: free %u, before %u", variant, fs.free_count, free_before);
            CHECK(memcmp(disk + (FILES_FIRST + fs.rsvd) * BLKDEV_SECTOR, snapshot + (FILES_FIRST + fs.rsvd) * BLKDEV_SECTOR,
                         (size_t)fs.nfats * fs.fatsz * BLKDEV_SECTOR) == 0);
            if (variant == 2) {
                CHECK(memcmp(disk + root_lba * BLKDEV_SECTOR, snapshot + root_lba * BLKDEV_SECTOR, BLKDEV_SECTOR) == 0);
            }
        }
        CHECK(esp_intact());
        /* the volume still takes files */
        CHECK(create("y", "txt", 100, 8, fn) == FAT32W_OK);
        check_file("y.txt", 100, 8, 1);
        CHECK(fat_count_free(&rdisk.dev, FILES_FIRST) == (long)fs.free_count);
    }
    /* the order on the medium: the FAT is written before the directory entry that points at it */
    mount_fresh();
    ramdisk_reset_stats(&rdisk);
    CHECK(create("order", "txt", 5000, 9, fn) == FAT32W_OK);
    uint32_t fat_lo = FILES_FIRST + fs.rsvd, fat_hi = FILES_FIRST + fs.rsvd + fs.nfats * fs.fatsz - 1;
    uint32_t root_lba = FILES_FIRST + fs.data_start;
    int last_fat = -1, first_dir = -1;
    for (uint32_t i = 0; i < rdisk.log_n && i < RAMDISK_LOG; i++) {
        uint64_t lba = rdisk.log[i].lba;
        if (lba >= fat_lo && lba <= fat_hi) {
            last_fat = (int)i;
        }
        if (lba >= root_lba && lba < root_lba + SPC && first_dir < 0) {
            first_dir = (int)i;
        }
    }
    CHECK_MSG(last_fat >= 0 && first_dir > last_fat, "FAT write #%d, directory write #%d", last_fat, first_dir);
}

/* item 3: the root directory stops at 65536 entries */
static void test_root_full(void)
{
    char fn[FAT32W_FINAL_LEN];
    mount_fresh();
    /* a root chain of 512 clusters (2 → 513): 65536 entries, in both FATs, all taken */
    uint32_t root_lba = FILES_FIRST + fs.data_start;
    for (uint32_t i = 0; i < fs.nfats; i++) {
        uint8_t *fat = disk + (FILES_FIRST + fs.rsvd + i * fs.fatsz) * BLKDEV_SECTOR;
        for (uint32_t c = 2; c <= 513; c++) {
            uint32_t v = c == 513 ? 0x0FFFFFFFu : c + 1;
            fat[c * 4] = (uint8_t)v; fat[c * 4 + 1] = (uint8_t)(v >> 8); fat[c * 4 + 2] = (uint8_t)(v >> 16); fat[c * 4 + 3] = (uint8_t)(v >> 24);
        }
    }
    for (uint32_t idx = 0; idx < 65536; idx++) {
        char n8[9];
        snprintf(n8, sizeof n8, "%08X", idx);
        put_sfn(root_lba, idx, n8, "TXT");
    }
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
    memcpy(snapshot, disk, sizeof disk);
    int rc = create("a", "txt", 10, 1, fn);
    CHECK_MSG(rc == FAT32W_EDIR, "full root: rc %d %s", rc, fs.why);
    CHECK(memcmp(disk, snapshot, sizeof disk) == 0); /* nothing written */
    /* two entries free at the end (marker at 65534): a 2-entry name fits exactly, a 4-entry one does not */
    memset(disk + (root_lba + 65534 / 16) * BLKDEV_SECTOR + (65534 % 16) * 32, 0, 64);
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
    rc = create("abcdefghijklmnopqrstuvwxyz", "txt", 10, 1, fn);
    CHECK_MSG(rc == FAT32W_EDIR, "4 entries into 2: rc %d %s", rc, fs.why);
    rc = create("a", "txt", 10, 1, fn);
    CHECK_MSG(rc == FAT32W_OK, "2 entries into 2: rc %d %s", rc, fs.why);
    {
        /* entry 65534 is the long one, 65535 the short one with the size (the reader's table is too small here) */
        const uint8_t *e = disk + (root_lba + 65534 / 16) * BLKDEV_SECTOR + (65534 % 16) * 32;
        CHECK(e[11] == 0x0F && e[0] == 0x41 && e[1] == 'a');
        CHECK(e[32 + 11] == 0x20 && memcmp(e + 32, "A~1     TXT", 11) == 0 && e[32 + 28] == 10);
        CHECK(fat_count_free(&rdisk.dev, FILES_FIRST) == (long)fs.free_count);
    }
    rc = create("b", "txt", 10, 1, fn);
    CHECK_MSG(rc == FAT32W_EDIR, "root full again: rc %d %s", rc, fs.why);
    /* a chain longer than 65536 entries (513 clusters) is refused at the scan */
    make_disk("UNO-FILES", true);
    for (uint32_t i = 0; i < fs.nfats; i++) {
        uint8_t *fat = disk + (FILES_FIRST + fs.rsvd + i * fs.fatsz) * BLKDEV_SECTOR;
        for (uint32_t c = 2; c <= 514; c++) {
            uint32_t v = c == 514 ? 0x0FFFFFFFu : c + 1;
            fat[c * 4] = (uint8_t)v; fat[c * 4 + 1] = (uint8_t)(v >> 8); fat[c * 4 + 2] = (uint8_t)(v >> 16); fat[c * 4 + 3] = (uint8_t)(v >> 24);
        }
    }
    for (uint32_t idx = 0; idx < 513 * 128; idx++) {
        char n8[9];
        snprintf(n8, sizeof n8, "%08X", idx);
        put_sfn(root_lba, idx, n8, "TXT");
    }
    ramdisk_init(&rdisk, disk, NBLOCKS);
    uint8_t sec[BLKDEV_SECTOR];
    lba_guard_init(&guard, &rdisk.dev);
    CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
    CHECK(fat32w_mount(&fs, &guard.dev, guard.first, guard.last) == FAT32W_OK);
    rc = create("a", "txt", 10, 1, fn);
    CHECK_MSG(rc == FAT32W_EDIR, "overlong root: rc %d %s", rc, fs.why);
}

/* item 4: a FATSz32 far beyond what the clusters need is refused at mount; a formatter's padding is not */
static void test_mount_fat_cap(void)
{
    uint8_t sec[BLKDEV_SECTOR];
    const struct { uint32_t fatsz; int want; const char *what; } cases[] = {
        { 0, FAT32W_OK, "as formatted" }, { 8, FAT32W_OK, "padded by one cluster" }, { 60, FAT32W_OK, "padded by 60 sectors" },
        { 2000, FAT32W_EFS, "2000 sectors (needs ~72)" }, { 36000, FAT32W_EFS, "half the volume" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        make_disk("UNO-FILES", true);
        uint8_t *b = disk + FILES_FIRST * BLKDEV_SECTOR;
        uint32_t fatsz = b[36] | (b[37] << 8) | ((uint32_t)b[38] << 16) | ((uint32_t)b[39] << 24);
        fatsz += cases[i].fatsz;
        b[36] = (uint8_t)fatsz; b[37] = (uint8_t)(fatsz >> 8); b[38] = (uint8_t)(fatsz >> 16); b[39] = (uint8_t)(fatsz >> 24);
        ramdisk_init(&rdisk, disk, NBLOCKS);
        lba_guard_init(&guard, &rdisk.dev);
        CHECK(lba_guard_arm(&guard, FILES_GUID, sec) == 0);
        ramdisk_reset_stats(&rdisk);
        int rc = fat32w_mount(&fs, &guard.dev, guard.first, guard.last);
        CHECK_MSG(rc == cases[i].want, "%s: rc %d %s", cases[i].what, rc, fs.why);
        printf("  FATSz32 %s: %s (%u reads)\n", cases[i].what, rc == FAT32W_OK ? "mounted" : fs.why, rdisk.reads);
    }
}

int main(void)
{
    CHECK(lba_guard_parse_guid(FILES_GUID_TEXT, FILES_GUID) == 0);
    printf("guard: arming and the sweep\n");
    test_guard_arms();
    printf("guard: what is refused\n");
    test_guard_refuses();
    printf("writer: basics\n");
    test_writer_basics();
    printf("writer: existing 8.3 entries\n");
    test_writer_existing();
    printf("writer: 99 of a name\n");
    test_writer_many();
    printf("writer: the full volume\n");
    test_writer_full();
    printf("writer: a device error midway\n");
    test_writer_io_error();
    printf("writer: refused by the guard\n");
    test_writer_refused();
    printf("mount: what is refused\n");
    test_mount_refuses();
    printf("writer: an error while the directory is written (review item 6)\n");
    test_dir_write_order();
    printf("writer: the root directory at 65536 entries (review item 3)\n");
    test_root_full();
    printf("mount: FATSz32 far beyond the clusters (review item 4)\n");
    test_mount_fat_cap();
    printf("%s: %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails ? 1 : 0;
}
