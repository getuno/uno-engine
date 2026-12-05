/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * disk_model.c — see disk_model.h.
 */
#include "disk_model.h"

#include <stdlib.h>
#include <string.h>
#include "../lba_guard.h"

static void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, (uint16_t)v); w16(p + 2, (uint16_t)(v >> 16)); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }
static uint16_t r16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t r32(const uint8_t *p) { return r16(p) | ((uint32_t)r16(p + 2) << 16); }

/* --- RAM disk ------------------------------------------------------------------------------------- */

static int ram_read(blkdev_t *b, uint64_t lba, uint32_t n, void *buf)
{
    ramdisk_t *d = b->ctx;
    if (n == 0 || lba >= d->nblocks || n > d->nblocks - lba) {
        return BLKDEV_ERANGE;
    }
    d->reads++;
    memcpy(buf, d->mem + lba * BLKDEV_SECTOR, (size_t)n * BLKDEV_SECTOR);
    return BLKDEV_OK;
}

static int ram_write(blkdev_t *b, uint64_t lba, uint32_t n, const void *buf)
{
    ramdisk_t *d = b->ctx;
    if (n == 0 || lba >= d->nblocks || n > d->nblocks - lba) {
        return BLKDEV_ERANGE;
    }
    if (d->fail_write_at >= lba && d->fail_write_at < lba + n) {
        return BLKDEV_EIO;
    }
    d->writes++;
    if (d->log_n < RAMDISK_LOG) {
        d->log[d->log_n].lba = lba;
        d->log[d->log_n].n = n;
    }
    d->log_n++;
    if (lba < d->write_lo) {
        d->write_lo = lba;
    }
    if (lba + n - 1 > d->write_hi || d->write_lo > d->write_hi) {
        d->write_hi = lba + n - 1;
    }
    memcpy(d->mem + lba * BLKDEV_SECTOR, buf, (size_t)n * BLKDEV_SECTOR);
    return BLKDEV_OK;
}

static int ram_flush(blkdev_t *b)
{
    ramdisk_t *d = b->ctx;
    d->flushes++;
    return BLKDEV_OK;
}

void ramdisk_reset_stats(ramdisk_t *d)
{
    d->writes = d->reads = d->flushes = 0;
    d->write_lo = UINT64_MAX;
    d->write_hi = 0;
    d->log_n = 0;
}

void ramdisk_init(ramdisk_t *d, uint8_t *mem, uint64_t nblocks)
{
    memset(d, 0, sizeof *d);
    d->mem = mem;
    d->nblocks = nblocks;
    d->dev.read = ram_read;
    d->dev.write = ram_write;
    d->dev.flush = ram_flush;
    d->dev.nblocks = nblocks;
    d->dev.ctx = d;
    d->fail_write_at = UINT64_MAX;
    ramdisk_reset_stats(d);
}

/* --- file disk ------------------------------------------------------------------------------------ */

static int file_read(blkdev_t *b, uint64_t lba, uint32_t n, void *buf)
{
    filedisk_t *d = b->ctx;
    if (n == 0 || lba >= d->nblocks || n > d->nblocks - lba) {
        return BLKDEV_ERANGE;
    }
    if (fseeko(d->f, (off_t)(lba * BLKDEV_SECTOR), SEEK_SET) != 0 || fread(buf, BLKDEV_SECTOR, n, d->f) != n) {
        return BLKDEV_EIO;
    }
    return BLKDEV_OK;
}

static int file_write(blkdev_t *b, uint64_t lba, uint32_t n, const void *buf)
{
    filedisk_t *d = b->ctx;
    if (n == 0 || lba >= d->nblocks || n > d->nblocks - lba) {
        return BLKDEV_ERANGE;
    }
    if (fseeko(d->f, (off_t)(lba * BLKDEV_SECTOR), SEEK_SET) != 0 || fwrite(buf, BLKDEV_SECTOR, n, d->f) != n) {
        return BLKDEV_EIO;
    }
    d->writes++;
    return BLKDEV_OK;
}

static int file_flush(blkdev_t *b)
{
    filedisk_t *d = b->ctx;
    return fflush(d->f) == 0 ? BLKDEV_OK : BLKDEV_EIO;
}

int filedisk_open(filedisk_t *d, const char *path)
{
    memset(d, 0, sizeof *d);
    d->f = fopen(path, "r+b");
    if (!d->f) {
        return -1;
    }
    if (fseeko(d->f, 0, SEEK_END) != 0) {
        return -1;
    }
    d->nblocks = (uint64_t)ftello(d->f) / BLKDEV_SECTOR;
    d->dev.read = file_read;
    d->dev.write = file_write;
    d->dev.flush = file_flush;
    d->dev.nblocks = d->nblocks;
    d->dev.ctx = d;
    return 0;
}

void filedisk_close(filedisk_t *d)
{
    if (d->f) {
        fclose(d->f);
    }
    d->f = NULL;
}

/* --- GPT ------------------------------------------------------------------------------------------ */

static void gpt_header(uint8_t *h, uint64_t my, uint64_t alt, uint64_t first_usable, uint64_t last_usable,
                       const uint8_t disk_guid[16], uint64_t entries_lba, uint32_t entries_crc)
{
    memset(h, 0, BLKDEV_SECTOR);
    memcpy(h, "EFI PART", 8);
    w32(h + 8, 0x00010000);
    w32(h + 12, 92);
    w64(h + 24, my);
    w64(h + 32, alt);
    w64(h + 40, first_usable);
    w64(h + 48, last_usable);
    memcpy(h + 56, disk_guid, 16);
    w64(h + 72, entries_lba);
    w32(h + 80, 128);
    w32(h + 84, 128);
    w32(h + 88, entries_crc);
    w32(h + 16, lba_guard_crc32(0, h, 92));
}

void gpt_write(uint8_t *mem, uint64_t nblocks, const uint8_t disk_guid[16], const gpt_part_t *parts, int nparts)
{
    /* protective MBR */
    uint8_t *mbr = mem;
    memset(mbr, 0, BLKDEV_SECTOR);
    mbr[446 + 1] = 0; mbr[446 + 2] = 2; mbr[446 + 3] = 0;
    mbr[446 + 4] = 0xEE;
    mbr[446 + 5] = 0xFF; mbr[446 + 6] = 0xFF; mbr[446 + 7] = 0xFF;
    w32(mbr + 446 + 8, 1);
    w32(mbr + 446 + 12, nblocks - 1 > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)(nblocks - 1));
    mbr[510] = 0x55; mbr[511] = 0xAA;
    /* entries */
    uint8_t *ent = mem + 2 * BLKDEV_SECTOR;
    memset(ent, 0, 128 * 128);
    for (int i = 0; i < nparts && i < 128; i++) {
        uint8_t *e = ent + i * 128;
        memcpy(e, parts[i].type, 16);
        memcpy(e + 16, parts[i].guid, 16);
        w64(e + 32, parts[i].first);
        w64(e + 40, parts[i].last);
        for (int k = 0; k < 36 && parts[i].name[k]; k++) {
            w16(e + 56 + 2 * k, (uint8_t)parts[i].name[k]);
        }
    }
    uint32_t ecrc = lba_guard_crc32(0, ent, 128 * 128);
    uint64_t backup_entries = nblocks - 33;
    memcpy(mem + backup_entries * BLKDEV_SECTOR, ent, 128 * 128);
    gpt_header(mem + BLKDEV_SECTOR, 1, nblocks - 1, 34, nblocks - 34, disk_guid, 2, ecrc);
    gpt_header(mem + (nblocks - 1) * BLKDEV_SECTOR, nblocks - 1, 1, 34, nblocks - 34, disk_guid, backup_entries, ecrc);
}

/* --- FAT32 ---------------------------------------------------------------------------------------- */

uint32_t fat32_format(uint8_t *mem, uint32_t totsec, uint8_t spc, const char label[11])
{
    const uint32_t rsvd = 32, nfats = 2;
    /* FAT size: clusters of (totsec - rsvd - 2 * fatsz) / spc, 4 bytes each, +2 entries */
    uint32_t fatsz = 1;
    for (;;) {
        uint32_t data = totsec - rsvd - nfats * fatsz;
        uint32_t nclus = data / spc;
        uint32_t need = ((nclus + 2) * 4 + BLKDEV_SECTOR - 1) / BLKDEV_SECTOR;
        if (need <= fatsz) {
            break;
        }
        fatsz = need;
    }
    uint32_t nclus = (totsec - rsvd - nfats * fatsz) / spc;
    memset(mem, 0, (size_t)(rsvd + nfats * fatsz + spc) * BLKDEV_SECTOR);
    uint8_t *b = mem;
    b[0] = 0xEB; b[1] = 0x58; b[2] = 0x90;
    memcpy(b + 3, "MSWIN4.1", 8);
    w16(b + 11, 512);
    b[13] = spc;
    w16(b + 14, (uint16_t)rsvd);
    b[16] = (uint8_t)nfats;
    w16(b + 17, 0);
    w16(b + 19, 0);
    b[21] = 0xF8;
    w16(b + 22, 0);
    w16(b + 24, 63);
    w16(b + 26, 255);
    w32(b + 28, 0);
    w32(b + 32, totsec);
    w32(b + 36, fatsz);
    w16(b + 40, 0);
    w16(b + 42, 0);
    w32(b + 44, 2);
    w16(b + 48, 1);
    w16(b + 50, 6);
    b[64] = 0x80;
    b[66] = 0x29;
    w32(b + 67, 0x12345678);
    memcpy(b + 71, label, 11);
    memcpy(b + 82, "FAT32   ", 8);
    b[510] = 0x55; b[511] = 0xAA;
    /* FSInfo */
    uint8_t *fi = mem + BLKDEV_SECTOR;
    w32(fi, 0x41615252);
    w32(fi + 484, 0x61417272);
    w32(fi + 488, nclus - 1); /* the root takes one */
    w32(fi + 492, 3);
    w32(fi + 508, 0xAA550000);
    /* backup boot sector and FSInfo at 6, 7 */
    memcpy(mem + 6 * BLKDEV_SECTOR, b, BLKDEV_SECTOR);
    memcpy(mem + 7 * BLKDEV_SECTOR, fi, BLKDEV_SECTOR);
    /* FATs */
    for (uint32_t i = 0; i < nfats; i++) {
        uint8_t *f = mem + (rsvd + i * fatsz) * BLKDEV_SECTOR;
        w32(f, 0x0FFFFFF8);
        w32(f + 4, 0x0FFFFFFF);
        w32(f + 8, 0x0FFFFFFF); /* the root directory: cluster 2 */
    }
    return nclus;
}

/* --- reader --------------------------------------------------------------------------------------- */

typedef struct vol {
    uint32_t spc, rsvd, nfats, fatsz, root, data_start, nclus;
} vol_t;

static int vol_open(blkdev_t *dev, uint64_t base, vol_t *v)
{
    uint8_t s[BLKDEV_SECTOR];
    if (dev->read(dev, base, 1, s) != 0 || s[510] != 0x55 || r16(s + 11) != 512) {
        return -1;
    }
    v->spc = s[13];
    v->rsvd = r16(s + 14);
    v->nfats = s[16];
    v->fatsz = r32(s + 36);
    v->root = r32(s + 44);
    uint32_t totsec = r32(s + 32);
    v->data_start = v->rsvd + v->nfats * v->fatsz;
    if (!v->spc || !v->fatsz || v->data_start >= totsec) {
        return -1;
    }
    v->nclus = (totsec - v->data_start) / v->spc;
    return 0;
}

static long fat_entry(blkdev_t *dev, uint64_t base, const vol_t *v, uint32_t c)
{
    uint8_t s[BLKDEV_SECTOR];
    if (c < 2 || c > v->nclus + 1) {
        return -1;
    }
    if (dev->read(dev, base + v->rsvd + c / 128, 1, s) != 0) {
        return -1;
    }
    return r32(s + (c % 128) * 4) & 0x0FFFFFFF;
}

static uint64_t clus_lba(uint64_t base, const vol_t *v, uint32_t c)
{
    return base + v->data_start + (uint64_t)(c - 2) * v->spc;
}

int fat_list_root(blkdev_t *dev, uint64_t base, fat_file_t *out, int max)
{
    vol_t v;
    if (vol_open(dev, base, &v) != 0) {
        return -1;
    }
    int n = 0;
    uint32_t c = v.root, steps = 0;
    char lfn[260];
    int lfn_n = 0;
    uint8_t lfn_sum = 0;
    bool lfn_ok = false;
    uint8_t s[BLKDEV_SECTOR];
    for (;;) {
        for (uint32_t k = 0; k < v.spc; k++) {
            if (dev->read(dev, clus_lba(base, &v, c) + k, 1, s) != 0) {
                return -1;
            }
            for (int i = 0; i < 16; i++) {
                const uint8_t *e = s + i * 32;
                if (e[0] == 0) {
                    return n;
                }
                if (e[0] == 0xE5) {
                    lfn_n = 0;
                    lfn_ok = false;
                    continue;
                }
                if ((e[11] & 0x3F) == 0x0F) {
                    int ord = e[0] & 0x3F;
                    if (e[0] & 0x40) {
                        memset(lfn, 0, sizeof lfn);
                        lfn_n = ord;
                        lfn_sum = e[13];
                        lfn_ok = true;
                    } else if (!lfn_ok || e[13] != lfn_sum) {
                        lfn_ok = false;
                    }
                    static const uint8_t at[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
                    if (lfn_ok && ord >= 1 && ord <= 20) {
                        for (int j = 0; j < 13; j++) {
                            uint16_t ch = r16(e + at[j]);
                            lfn[(ord - 1) * 13 + j] = ch == 0 || ch == 0xFFFF ? 0 : ch < 0x80 ? (char)ch : '?';
                        }
                    }
                    continue;
                }
                if (e[11] & 0x08) {
                    lfn_n = 0;
                    lfn_ok = false;
                    continue; /* the volume label */
                }
                if (n < max) {
                    fat_file_t *f = &out[n];
                    memset(f, 0, sizeof *f);
                    memcpy(f->sfn, e, 11);
                    uint8_t sum = 0;
                    for (int j = 0; j < 11; j++) {
                        sum = (uint8_t)((((sum & 1) ? 0x80 : 0) + (sum >> 1) + e[j]) & 0xFF);
                    }
                    f->lfn_entries = lfn_ok ? lfn_n : 0;
                    f->lfn_sum_ok = lfn_ok && sum == lfn_sum;
                    if (f->lfn_sum_ok) {
                        strncpy(f->name, lfn, sizeof f->name - 1);
                    } else {
                        int p = 0;
                        for (int j = 0; j < 8 && e[j] != ' '; j++) {
                            f->name[p++] = (char)e[j];
                        }
                        if (e[8] != ' ') {
                            f->name[p++] = '.';
                            for (int j = 8; j < 11 && e[j] != ' '; j++) {
                                f->name[p++] = (char)e[j];
                            }
                        }
                        f->name[p] = 0;
                    }
                    f->first_clus = ((uint32_t)r16(e + 20) << 16) | r16(e + 26);
                    f->size = r32(e + 28);
                    f->wtime = r16(e + 22);
                    f->wdate = r16(e + 24);
                }
                n++;
                lfn_n = 0;
                lfn_ok = false;
            }
        }
        long next = fat_entry(dev, base, &v, c);
        if (next < 0) {
            return -1;
        }
        if (next >= 0x0FFFFFF8) {
            return n;
        }
        if (next < 2 || (uint32_t)next > v.nclus + 1 || ++steps > v.nclus) {
            return -1;
        }
        c = (uint32_t)next;
    }
}

long fat_read_file(blkdev_t *dev, uint64_t base, const fat_file_t *f, uint8_t *out, uint32_t max)
{
    vol_t v;
    if (vol_open(dev, base, &v) != 0) {
        return -1;
    }
    if (f->size == 0) {
        return f->first_clus == 0 ? 0 : -1;
    }
    uint32_t c = f->first_clus, got = 0, steps = 0;
    uint8_t s[BLKDEV_SECTOR];
    while (got < f->size) {
        if (c < 2 || c > v.nclus + 1 || ++steps > v.nclus) {
            return -1;
        }
        for (uint32_t k = 0; k < v.spc && got < f->size; k++) {
            if (dev->read(dev, clus_lba(base, &v, c) + k, 1, s) != 0) {
                return -1;
            }
            uint32_t take = f->size - got < BLKDEV_SECTOR ? f->size - got : BLKDEV_SECTOR;
            if (got + take > max) {
                return -1;
            }
            memcpy(out + got, s, take);
            got += take;
        }
        long next = fat_entry(dev, base, &v, c);
        if (next < 0) {
            return -1;
        }
        if (got < f->size && next >= 0x0FFFFFF8) {
            return -1; /* chain shorter than the size */
        }
        if (got >= f->size && next < 0x0FFFFFF8) {
            return -1; /* chain longer than the size */
        }
        c = (uint32_t)next;
    }
    return (long)got;
}

long fat_count_free(blkdev_t *dev, uint64_t base)
{
    vol_t v;
    if (vol_open(dev, base, &v) != 0) {
        return -1;
    }
    long free_n = 0;
    uint8_t s[BLKDEV_SECTOR];
    for (uint32_t sec = 0; sec < v.fatsz; sec++) {
        if (dev->read(dev, base + v.rsvd + sec, 1, s) != 0) {
            return -1;
        }
        for (uint32_t i = 0; i < 128; i++) {
            uint32_t c = sec * 128 + i;
            if (c >= 2 && c <= v.nclus + 1 && (r32(s + i * 4) & 0x0FFFFFFF) == 0) {
                free_n++;
            }
        }
    }
    return free_n;
}

int fat_copies_agree(blkdev_t *dev, uint64_t base)
{
    vol_t v;
    if (vol_open(dev, base, &v) != 0) {
        return -1;
    }
    if (v.nfats < 2) {
        return 1;
    }
    uint8_t a[BLKDEV_SECTOR], b[BLKDEV_SECTOR];
    for (uint32_t sec = 0; sec < v.fatsz; sec++) {
        if (dev->read(dev, base + v.rsvd + sec, 1, a) != 0 || dev->read(dev, base + v.rsvd + v.fatsz + sec, 1, b) != 0) {
            return -1;
        }
        if (memcmp(a, b, BLKDEV_SECTOR) != 0) {
            return 0;
        }
    }
    return 1;
}
