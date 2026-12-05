/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * lba_guard.c — see lba_guard.h. Written from UEFI 2.10 §5.3 (GPT) and the Microsoft FAT32 specification (the boot
 * sector fields read here); no code from any other implementation.
 */
#include "lba_guard.h"

#include <string.h>

const uint8_t LBA_GUARD_TYPE_BASIC_DATA[16] = { 0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                                                0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7 };
const uint8_t LBA_GUARD_TYPE_ESP[16] = { 0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                                         0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B };

/* the GPT header (UEFI 2.10 table 5.5), offsets */
#define GPT_SIG 0
#define GPT_REVISION 8
#define GPT_HEADER_SIZE 12
#define GPT_HEADER_CRC 16
#define GPT_MY_LBA 24
#define GPT_ALT_LBA 32
#define GPT_FIRST_USABLE 40
#define GPT_LAST_USABLE 48
#define GPT_DISK_GUID 56
#define GPT_ENTRIES_LBA 72
#define GPT_ENTRIES_N 80
#define GPT_ENTRY_SIZE 84
#define GPT_ENTRIES_CRC 88
#define GPT_HEADER_MIN 92
/* a partition entry (table 5.6) */
#define ENT_TYPE 0
#define ENT_GUID 16
#define ENT_FIRST 32
#define ENT_LAST 40
#define ENT_ATTR 48
#define ENT_NAME 56
#define ENT_NAME_LEN 72
#define ENTRIES_MAX 1024 /* more than that: not a disk we know */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t lba_guard_crc32(uint32_t state, const uint8_t *p, size_t n)
{
    uint32_t c = ~state;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : c >> 1;
        }
    }
    return ~c;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

int lba_guard_parse_guid(const char *text, uint8_t out[16])
{
    static const uint8_t dash[4] = { 8, 13, 18, 23 };
    size_t n = strlen(text);
    if (n != 36) {
        return -1;
    }
    for (int i = 0; i < 4; i++) {
        if (text[dash[i]] != '-') {
            return -1;
        }
    }
    uint8_t raw[16]; /* the 32 hex digits in text order */
    int k = 0;
    for (size_t i = 0; i < 36; i++) {
        if (text[i] == '-') {
            continue;
        }
        int hi = hexval(text[i]), lo = hexval(text[i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        raw[k++] = (uint8_t)((hi << 4) | lo);
        i++;
    }
    /* groups 1-3 (4, 2, 2 bytes) little endian on disk, groups 4-5 as written */
    out[0] = raw[3]; out[1] = raw[2]; out[2] = raw[1]; out[3] = raw[0];
    out[4] = raw[5]; out[5] = raw[4];
    out[6] = raw[7]; out[7] = raw[6];
    memcpy(out + 8, raw + 8, 8);
    return 0;
}

void lba_guard_format_guid(const uint8_t g[16], char out[37])
{
    static const char hex[] = "0123456789abcdef";
    static const uint8_t order[16] = { 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };
    int o = 0;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out[o++] = '-';
        }
        out[o++] = hex[g[order[i]] >> 4];
        out[o++] = hex[g[order[i]] & 15];
    }
    out[o] = 0;
}

static void why(lba_guard_t *g, const char *s)
{
    size_t n = strlen(s);
    if (n >= LBA_GUARD_WHY_LEN) {
        n = LBA_GUARD_WHY_LEN - 1;
    }
    memcpy(g->why, s, n);
    g->why[n] = 0;
}

/* --- the guarded device --------------------------------------------------------------------------- */

bool lba_guard_write_ok(const lba_guard_t *g, uint64_t lba, uint32_t n)
{
    if (!g->armed || n == 0) {
        return false;
    }
    if (lba < g->first || lba > g->last) {
        return false;
    }
    /* lba <= last < 2^64 - 1, n <= 2^32: no overflow in last - lba */
    return (uint64_t)(n - 1) <= g->last - lba;
}

static int guarded_read(blkdev_t *d, uint64_t lba, uint32_t n, void *buf)
{
    lba_guard_t *g = d->ctx;
    return g->raw->read(g->raw, lba, n, buf);
}

static int guarded_write(blkdev_t *d, uint64_t lba, uint32_t n, const void *buf)
{
    lba_guard_t *g = d->ctx;
    if (!lba_guard_write_ok(g, lba, n)) {
        g->refused++;
        why(g, g->armed ? "write refused: outside the UNO-FILES partition" : "write refused: the guard is not armed");
        return BLKDEV_EREFUSED;
    }
    g->allowed++;
    return g->raw->write(g->raw, lba, n, buf);
}

static int guarded_flush(blkdev_t *d)
{
    lba_guard_t *g = d->ctx;
    return blkdev_flush(g->raw);
}

void lba_guard_init(lba_guard_t *g, blkdev_t *raw)
{
    memset(g, 0, sizeof *g);
    g->raw = raw;
    g->dev.read = guarded_read;
    g->dev.write = guarded_write;
    g->dev.flush = guarded_flush;
    g->dev.nblocks = raw->nblocks;
    g->dev.ctx = g;
    why(g, "not armed yet");
}

/* --- arming: the GPT and the boot sector ---------------------------------------------------------- */

typedef struct gpt_hdr {
    uint64_t my_lba, alt_lba, first_usable, last_usable, entries_lba;
    uint32_t n_entries, entry_size, entries_crc;
    uint8_t disk_guid[16];
} gpt_hdr_t;

/* one header sector into h; NULL ok, else the reason */
static const char *read_header(lba_guard_t *g, uint64_t at, uint8_t *s, gpt_hdr_t *h, const char *which)
{
    if (g->raw->read(g->raw, at, 1, s) != BLKDEV_OK) {
        return which[0] == 'p' ? "GPT: the primary header could not be read" : "GPT: the backup header could not be read";
    }
    if (memcmp(s + GPT_SIG, "EFI PART", 8) != 0) {
        return which[0] == 'p' ? "GPT: no 'EFI PART' signature in LBA 1" : "GPT: the backup header has no signature";
    }
    if (rd32(s + GPT_REVISION) != 0x00010000u) {
        return "GPT: unknown revision";
    }
    uint32_t hsize = rd32(s + GPT_HEADER_SIZE);
    if (hsize < GPT_HEADER_MIN || hsize > BLKDEV_SECTOR) {
        return "GPT: header size out of range";
    }
    uint32_t want = rd32(s + GPT_HEADER_CRC);
    uint8_t saved[4];
    memcpy(saved, s + GPT_HEADER_CRC, 4);
    memset(s + GPT_HEADER_CRC, 0, 4);
    uint32_t got = lba_guard_crc32(0, s, hsize);
    memcpy(s + GPT_HEADER_CRC, saved, 4);
    if (got != want) {
        return which[0] == 'p' ? "GPT: the primary header's CRC does not match" : "GPT: the backup header's CRC does not match";
    }
    h->my_lba = rd64(s + GPT_MY_LBA);
    h->alt_lba = rd64(s + GPT_ALT_LBA);
    h->first_usable = rd64(s + GPT_FIRST_USABLE);
    h->last_usable = rd64(s + GPT_LAST_USABLE);
    memcpy(h->disk_guid, s + GPT_DISK_GUID, 16);
    h->entries_lba = rd64(s + GPT_ENTRIES_LBA);
    h->n_entries = rd32(s + GPT_ENTRIES_N);
    h->entry_size = rd32(s + GPT_ENTRY_SIZE);
    h->entries_crc = rd32(s + GPT_ENTRIES_CRC);
    if (h->my_lba != at) {
        return "GPT: MyLBA is not where the header was read";
    }
    return NULL;
}

/* the UTF-16LE name of an entry is exactly "UNO-FILES" (NUL padded) */
static bool name_is_uno_files(const uint8_t *e)
{
    static const char want[] = "UNO-FILES";
    for (int i = 0; i < ENT_NAME_LEN / 2; i++) {
        uint16_t c = rd16(e + ENT_NAME + 2 * i);
        uint16_t w = i < (int)sizeof(want) - 1 ? (uint16_t)want[i] : 0;
        if (c != w) {
            return false;
        }
    }
    return true;
}

/* the FAT32 boot sector of the partition: label UNO-FILES, FAT32, fits the partition (the writer checks the rest) */
static const char *check_boot_sector(const uint8_t *s, uint64_t part_sectors)
{
    if (s[510] != 0x55 || s[511] != 0xAA) {
        return "UNO-FILES: no boot sector signature";
    }
    if (!(s[0] == 0xEB || s[0] == 0xE9)) {
        return "UNO-FILES: the boot sector does not start with a jump";
    }
    if (rd16(s + 11) != BLKDEV_SECTOR) {
        return "UNO-FILES: not 512 bytes per sector";
    }
    if (rd16(s + 17) != 0 || rd16(s + 19) != 0 || rd16(s + 22) != 0) {
        return "UNO-FILES: not FAT32 (RootEntCnt, TotSec16 or FATSz16 is not 0)";
    }
    uint32_t tot = rd32(s + 32);
    if (tot == 0 || tot > part_sectors) {
        return "UNO-FILES: the file system does not fit the partition";
    }
    if (memcmp(s + 82, "FAT32   ", 8) != 0) {
        return "UNO-FILES: FilSysType is not 'FAT32   '";
    }
    if (memcmp(s + 71, "UNO-FILES  ", 11) != 0) {
        return "UNO-FILES: the volume label is not UNO-FILES";
    }
    return NULL;
}

int lba_guard_arm(lba_guard_t *g, const uint8_t want_guid[16], uint8_t *s)
{
    g->armed = false;
    g->first = g->last = 0;
    memcpy(g->guid, want_guid, 16);
    uint64_t nblocks = g->raw->nblocks;

    gpt_hdr_t p, b;
    const char *e = read_header(g, 1, s, &p, "primary");
    if (e) {
        why(g, e);
        return -1;
    }
    if (p.entry_size != 128) {
        why(g, "GPT: partition entries are not 128 bytes");
        return -1;
    }
    if (p.n_entries == 0 || p.n_entries > ENTRIES_MAX) {
        why(g, "GPT: number of partition entries out of range");
        return -1;
    }
    uint64_t array_bytes = (uint64_t)p.n_entries * p.entry_size;
    uint64_t array_sectors = (array_bytes + BLKDEV_SECTOR - 1) / BLKDEV_SECTOR;
    if (p.first_usable > p.last_usable || p.alt_lba <= p.last_usable || p.alt_lba == 1) {
        why(g, "GPT: usable range or AlternateLBA inconsistent");
        return -1;
    }
    if (nblocks != 0 && (p.alt_lba >= nblocks || p.last_usable >= nblocks)) {
        why(g, "GPT: AlternateLBA or LastUsableLBA beyond the device");
        return -1;
    }
    if (p.entries_lba < 2 || p.entries_lba + array_sectors > p.first_usable) {
        why(g, "GPT: the entry array is not between the header and FirstUsableLBA");
        return -1;
    }
    /* the backup header: valid and in agreement (a disk whose two headers disagree is not one to write to) */
    e = read_header(g, p.alt_lba, s, &b, "backup");
    if (e) {
        why(g, e);
        return -1;
    }
    if (b.alt_lba != 1 || b.first_usable != p.first_usable || b.last_usable != p.last_usable
        || memcmp(b.disk_guid, p.disk_guid, 16) != 0 || b.n_entries != p.n_entries || b.entry_size != p.entry_size
        || b.entries_crc != p.entries_crc) {
        why(g, "GPT: the backup header disagrees with the primary");
        return -1;
    }
    if (b.entries_lba <= p.last_usable || b.entries_lba + array_sectors > b.my_lba) {
        why(g, "GPT: the backup entry array is not between LastUsableLBA and the backup header");
        return -1;
    }

    /* the entries: CRC over the whole array while looking for the one partition */
    uint32_t crc = 0;
    int matches = 0;
    uint64_t first = 0, last = 0;
    uint64_t left = array_bytes;
    for (uint64_t sec = 0; sec < array_sectors; sec++) {
        if (g->raw->read(g->raw, p.entries_lba + sec, 1, s) != BLKDEV_OK) {
            why(g, "GPT: the entry array could not be read");
            return -1;
        }
        size_t n = left < BLKDEV_SECTOR ? (size_t)left : BLKDEV_SECTOR;
        crc = lba_guard_crc32(crc, s, n);
        left -= n;
        for (size_t off = 0; off + 128 <= n; off += 128) {
            const uint8_t *ent = s + off;
            static const uint8_t zero16[16] = { 0 };
            if (memcmp(ent + ENT_TYPE, zero16, 16) == 0) {
                continue; /* unused */
            }
            if (memcmp(ent + ENT_GUID, want_guid, 16) != 0) {
                continue;
            }
            matches++;
            if (memcmp(ent + ENT_TYPE, LBA_GUARD_TYPE_BASIC_DATA, 16) != 0) {
                why(g, "UNO-FILES: the partition with our GUID is not of type Basic Data");
                return -1;
            }
            if (!name_is_uno_files(ent)) {
                why(g, "UNO-FILES: the partition with our GUID is not named UNO-FILES");
                return -1;
            }
            first = rd64(ent + ENT_FIRST);
            last = rd64(ent + ENT_LAST);
        }
    }
    if (crc != p.entries_crc) {
        why(g, "GPT: the entry array's CRC does not match");
        return -1;
    }
    if (matches == 0) {
        why(g, "UNO-FILES: no partition with our GUID: files are off for this boot");
        return -1;
    }
    if (matches > 1) {
        why(g, "UNO-FILES: our GUID appears on more than one partition");
        return -1;
    }
    if (first < p.first_usable || last > p.last_usable || first > last) {
        why(g, "UNO-FILES: the partition lies outside the usable range");
        return -1;
    }
    /* no other used entry may overlap [first, last]: a table where the ESP (or anything) shares sectors with UNO-FILES
     * is not one to write to, whatever the entry with our GUID says */
    for (uint64_t sec = 0; sec < array_sectors; sec++) {
        if (g->raw->read(g->raw, p.entries_lba + sec, 1, s) != BLKDEV_OK) {
            why(g, "GPT: the entry array could not be read");
            return -1;
        }
        size_t n = array_bytes - sec * BLKDEV_SECTOR < BLKDEV_SECTOR ? (size_t)(array_bytes - sec * BLKDEV_SECTOR) : BLKDEV_SECTOR;
        for (size_t off = 0; off + 128 <= n; off += 128) {
            const uint8_t *ent = s + off;
            static const uint8_t zero16[16] = { 0 };
            if (memcmp(ent + ENT_TYPE, zero16, 16) == 0 || memcmp(ent + ENT_GUID, want_guid, 16) == 0) {
                continue; /* unused, or ours */
            }
            uint64_t f2 = rd64(ent + ENT_FIRST), l2 = rd64(ent + ENT_LAST);
            if (f2 <= last && l2 >= first) {
                why(g, "GPT: another partition overlaps UNO-FILES");
                return -1;
            }
        }
    }
    if (g->raw->read(g->raw, first, 1, s) != BLKDEV_OK) {
        why(g, "UNO-FILES: the boot sector could not be read");
        return -1;
    }
    e = check_boot_sector(s, last - first + 1);
    if (e) {
        why(g, e);
        return -1;
    }
    g->first = first;
    g->last = last;
    g->armed = true;
    why(g, "armed");
    return 0;
}
