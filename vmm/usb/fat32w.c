/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * fat32w.c — see fat32w.h. From the Microsoft FAT32 File System Specification (v1.03): §3 (BPB, FSInfo), §4 (the
 * FAT), §6 (directory entries), §7 (long directory entries).
 */
#include "fat32w.h"

#include <string.h>

#define ENT 32u                       /* bytes of a directory entry */
#define EPS (BLKDEV_SECTOR / ENT)     /* entries per sector: 16 */
#define ATTR_RO 0x01
#define ATTR_HIDDEN 0x02
#define ATTR_SYSTEM 0x04
#define ATTR_VOLUME 0x08
#define ATTR_DIR 0x10
#define ATTR_ARCHIVE 0x20
#define ATTR_LFN (ATTR_RO | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME)
#define LFN_CHARS 13
#define LFN_MAX 4                     /* 48 chars of our longest name: 4 entries */
#define FAT_EOC 0x0FFFFFFFu
#define FAT_MASK 0x0FFFFFFFu
#define DUP_MAX 99                    /* base, base-2 … base-99 */
#define TAIL_MAX 9999                 /* ~1 … ~9999 */
#define ROOT_ENT_MAX 65536u           /* entries the root directory may hold (as Windows bounds it): longer is refused */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}

static void why(fat32w_t *fs, const char *s)
{
    size_t n = strlen(s);
    if (n >= FAT32W_WHY_LEN) {
        n = FAT32W_WHY_LEN - 1;
    }
    memcpy(fs->why, s, n);
    fs->why[n] = 0;
}

static int dev_err(fat32w_t *fs, int rc, const char *what)
{
    why(fs, what);
    return rc == BLKDEV_EREFUSED ? FAT32W_EREFUSED : FAT32W_EIO;
}

static int rd(fat32w_t *fs, uint64_t rel, uint32_t n, void *buf)
{
    return fs->dev->read(fs->dev, fs->base + rel, n, buf);
}

static int wr(fat32w_t *fs, uint64_t rel, uint32_t n, const void *buf)
{
    return fs->dev->write(fs->dev, fs->base + rel, n, buf);
}

static uint32_t cluster_bytes(const fat32w_t *fs)
{
    return fs->spc * BLKDEV_SECTOR;
}

static bool cluster_ok(const fat32w_t *fs, uint32_t c)
{
    return c >= 2 && c <= fs->nclus + 1;
}

static uint32_t cluster_sector(const fat32w_t *fs, uint32_t c)
{
    return fs->data_start + (c - 2) * fs->spc;
}

/* --- the FAT, through a one-sector cache ---------------------------------------------------------- */

static int fat_flush(fat32w_t *fs)
{
    if (!fs->fat_valid || !fs->fat_dirty) {
        return FAT32W_OK;
    }
    for (uint32_t i = 0; i < fs->nfats; i++) {
        int rc = wr(fs, fs->rsvd + (uint64_t)i * fs->fatsz + fs->fat_cached, 1, fs->fat);
        if (rc != BLKDEV_OK) {
            return dev_err(fs, rc, "FAT: write failed");
        }
    }
    fs->fat_dirty = false;
    return FAT32W_OK;
}

static int fat_load(fat32w_t *fs, uint32_t c)
{
    uint32_t sec = c / (BLKDEV_SECTOR / 4);
    if (fs->fat_valid && fs->fat_cached == sec) {
        return FAT32W_OK;
    }
    int rc = fat_flush(fs);
    if (rc != FAT32W_OK) {
        return rc;
    }
    fs->fat_valid = false;
    rc = rd(fs, fs->rsvd + sec, 1, fs->fat);
    if (rc != BLKDEV_OK) {
        return dev_err(fs, rc, "FAT: read failed");
    }
    fs->fat_cached = sec;
    fs->fat_valid = true;
    fs->fat_dirty = false;
    return FAT32W_OK;
}

static int fat_get(fat32w_t *fs, uint32_t c, uint32_t *v)
{
    if (!cluster_ok(fs, c)) {
        why(fs, "FAT: cluster number out of range");
        return FAT32W_EFS;
    }
    int rc = fat_load(fs, c);
    if (rc != FAT32W_OK) {
        return rc;
    }
    *v = rd32(fs->fat + (c % (BLKDEV_SECTOR / 4)) * 4) & FAT_MASK;
    return FAT32W_OK;
}

static int fat_set(fat32w_t *fs, uint32_t c, uint32_t v)
{
    if (!cluster_ok(fs, c)) {
        why(fs, "FAT: cluster number out of range");
        return FAT32W_EFS;
    }
    int rc = fat_load(fs, c);
    if (rc != FAT32W_OK) {
        return rc;
    }
    uint8_t *p = fs->fat + (c % (BLKDEV_SECTOR / 4)) * 4;
    wr32(p, (rd32(p) & ~FAT_MASK) | (v & FAT_MASK)); /* the top 4 bits are reserved: kept */
    fs->fat_dirty = true;
    return FAT32W_OK;
}

static bool is_eoc(uint32_t v)
{
    return v >= 0x0FFFFFF8u;
}

/* --- mount ---------------------------------------------------------------------------------------- */

static bool pow2(uint32_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

int fat32w_mount(fat32w_t *fs, blkdev_t *dev, uint64_t first, uint64_t last)
{
    if (fs == NULL || dev == NULL || first > last) {
        return FAT32W_EARG;
    }
    memset(fs, 0, sizeof *fs);
    fs->dev = dev;
    fs->base = first;
    fs->part_sectors = last - first + 1;
    uint8_t *s = fs->sec;
    int rc = rd(fs, 0, 1, s);
    if (rc != BLKDEV_OK) {
        return dev_err(fs, rc, "boot sector: read failed");
    }
    if (s[510] != 0x55 || s[511] != 0xAA || !(s[0] == 0xEB || s[0] == 0xE9)) {
        why(fs, "boot sector: no signature or jump");
        return FAT32W_EFS;
    }
    if (rd16(s + 11) != BLKDEV_SECTOR) {
        why(fs, "boot sector: not 512 bytes per sector");
        return FAT32W_EFS;
    }
    fs->spc = s[13];
    if (!pow2(fs->spc) || fs->spc > 128) {
        why(fs, "boot sector: sectors per cluster not a power of two up to 128");
        return FAT32W_EFS;
    }
    fs->rsvd = rd16(s + 14);
    fs->nfats = s[16];
    if (fs->rsvd == 0 || fs->nfats == 0 || fs->nfats > 2) {
        why(fs, "boot sector: reserved sectors or number of FATs out of range");
        return FAT32W_EFS;
    }
    if (rd16(s + 17) != 0 || rd16(s + 19) != 0 || rd16(s + 22) != 0) {
        why(fs, "boot sector: not FAT32 (RootEntCnt, TotSec16, FATSz16 must be 0)");
        return FAT32W_EFS;
    }
    fs->totsec = rd32(s + 32);
    fs->fatsz = rd32(s + 36);
    if (rd16(s + 40) & 0x0080) {
        why(fs, "boot sector: FAT mirroring is off (ExtFlags): not supported");
        return FAT32W_EFS;
    }
    if (rd16(s + 42) != 0) {
        why(fs, "boot sector: FSVer is not 0.0");
        return FAT32W_EFS;
    }
    fs->root_clus = rd32(s + 44);
    fs->fsinfo_sec = rd16(s + 48);
    if (fs->totsec == 0 || fs->totsec > fs->part_sectors) {
        why(fs, "boot sector: the volume does not fit the partition");
        return FAT32W_EFS;
    }
    if (fs->fatsz == 0 || fs->fsinfo_sec == 0 || fs->fsinfo_sec >= fs->rsvd) {
        why(fs, "boot sector: FATSz32 or FSInfo out of range");
        return FAT32W_EFS;
    }
    if (memcmp(s + 82, "FAT32   ", 8) != 0) {
        why(fs, "boot sector: FilSysType is not 'FAT32   '");
        return FAT32W_EFS;
    }
    uint64_t data_start = (uint64_t)fs->rsvd + (uint64_t)fs->nfats * fs->fatsz;
    if (data_start >= fs->totsec) {
        why(fs, "boot sector: no room for data clusters");
        return FAT32W_EFS;
    }
    fs->data_start = (uint32_t)data_start;
    fs->nclus = (fs->totsec - fs->data_start) / fs->spc;
    if (fs->nclus < 1 || fs->nclus + 2 > 0x0FFFFFF7u) {
        why(fs, "boot sector: cluster count out of range");
        return FAT32W_EFS;
    }
    if ((uint64_t)fs->fatsz * (BLKDEV_SECTOR / 4) < (uint64_t)fs->nclus + 2) {
        why(fs, "boot sector: the FAT is too small for the clusters");
        return FAT32W_EFS;
    }
    /* and not absurdly large either: the mount reads every FAT sector, so a FATSz32 far beyond what the clusters need
     * is a device that wants us to read for minutes (formatters pad by at most a cluster or two) */
    uint64_t fat_needed = ((uint64_t)fs->nclus + 2 + (BLKDEV_SECTOR / 4) - 1) / (BLKDEV_SECTOR / 4);
    if ((uint64_t)fs->fatsz > fat_needed + fat_needed / 4 + 2 * fs->spc + 64) {
        why(fs, "boot sector: the FAT is far larger than the clusters need");
        return FAT32W_EFS;
    }
    if (!cluster_ok(fs, fs->root_clus)) {
        why(fs, "boot sector: root cluster out of range");
        return FAT32W_EFS;
    }
    /* FSInfo (§3: signatures; the counts are hints) */
    rc = rd(fs, fs->fsinfo_sec, 1, s);
    if (rc != BLKDEV_OK) {
        return dev_err(fs, rc, "FSInfo: read failed");
    }
    if (rd32(s) != 0x41615252u || rd32(s + 484) != 0x61417272u || rd32(s + 508) != 0xAA550000u) {
        why(fs, "FSInfo: signatures wrong");
        return FAT32W_EFS;
    }
    fs->fsinfo_free = rd32(s + 488);
    uint32_t hint = rd32(s + 492);
    /* the free count from the FAT itself, 4 KiB at a time */
    uint32_t free_count = 0;
    uint32_t per_buf = sizeof fs->buf / BLKDEV_SECTOR;
    for (uint32_t sec = 0; sec < fs->fatsz; sec += per_buf) {
        uint32_t n = fs->fatsz - sec < per_buf ? fs->fatsz - sec : per_buf;
        rc = rd(fs, fs->rsvd + sec, n, fs->buf);
        if (rc != BLKDEV_OK) {
            return dev_err(fs, rc, "FAT: read failed at mount");
        }
        uint64_t c0 = (uint64_t)sec * (BLKDEV_SECTOR / 4);   /* 64 bits: fatsz is bounded above, but no overflow either way */
        for (uint32_t i = 0; i < n * (BLKDEV_SECTOR / 4); i++) {
            uint64_t c = c0 + i;
            if (c >= 2 && c <= (uint64_t)fs->nclus + 1 && (rd32(fs->buf + i * 4) & FAT_MASK) == 0) {
                free_count++;
            }
        }
    }
    fs->free_count = free_count;
    fs->fsinfo_mismatch = fs->fsinfo_free != 0xFFFFFFFFu && fs->fsinfo_free != free_count;
    fs->next_free = cluster_ok(fs, hint) ? hint : 2;
    fs->mounted = true;
    why(fs, "mounted");
    return FAT32W_OK;
}

uint64_t fat32w_free_bytes(const fat32w_t *fs)
{
    return fs->mounted ? (uint64_t)fs->free_count * cluster_bytes(fs) : 0;
}

/* --- names ---------------------------------------------------------------------------------------- */

static bool name_char(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

bool fat32w_name_ok(const char *base)
{
    size_t n = base ? strlen(base) : 0;
    if (n < 1 || n > FAT32W_NAME_MAX) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (!name_char(base[i])) {
            return false;
        }
    }
    return true;
}

static bool ext_ok(const char *ext)
{
    return ext && (strcmp(ext, "txt") == 0 || strcmp(ext, "html") == 0 || strcmp(ext, "png") == 0);
}

static char upper(char c)
{
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static bool eq_nocase(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (upper(a[i]) != upper(b[i])) {
            return false;
        }
    }
    return true;
}

static uint8_t sfn_checksum(const uint8_t name[11])
{
    uint8_t sum = 0;
    for (int i = 0; i < 11; i++) {
        sum = (uint8_t)((((sum & 1) ? 0x80 : 0) + (sum >> 1) + name[i]) & 0xFF);
    }
    return sum;
}

/* "base" or "base-k" (k 2..99) + "." + ext against name[0..n): the k it matches (1 for plain), 0 for none */
static unsigned match_candidate(const char *name, size_t n, const char *base, size_t blen, const char *ext, size_t elen)
{
    if (n < blen + 1 + elen || !eq_nocase(name, base, blen)) {
        return 0;
    }
    size_t mid = n - elen - 1; /* where the '.' must be */
    if (mid < blen || name[mid] != '.' || !eq_nocase(name + mid + 1, ext, elen)) {
        return 0;
    }
    if (mid == blen) {
        return 1;
    }
    /* "-k" between */
    if (name[blen] != '-' || mid - blen - 1 < 1 || mid - blen - 1 > 2) {
        return 0;
    }
    unsigned k = 0;
    for (size_t i = blen + 1; i < mid; i++) {
        if (name[i] < '0' || name[i] > '9') {
            return 0;
        }
        k = k * 10 + (unsigned)(name[i] - '0');
    }
    return (k >= 2 && k <= DUP_MAX && !(mid - blen - 1 == 2 && name[blen + 1] == '0')) ? k : 0;
}

/* --- the root directory --------------------------------------------------------------------------- */

typedef struct dir_scan {
    /* what the scan collects */
    uint8_t taken[DUP_MAX / 8 + 1];      /* bit k: base[-k].ext exists */
    uint8_t tails[TAIL_MAX / 8 + 1];     /* bit N: an 8.3 name PREFIX~N.EXT with our prefix exists */
    uint32_t run_start, run_len;         /* the longest-so-far run of free entries ending at the end marker, or any run long enough */
    bool run_open;                       /* the run reaches the end marker (so it extends to the end of the chain) */
    uint32_t end_idx;                    /* entries before the end marker, or the total when there is none */
    uint32_t entries;                    /* entries in the chain (clusters × entries per cluster) */
    uint32_t last_clus;                  /* the chain's last cluster */
    uint32_t nclus_dir;
    /* the long name being assembled */
    char lfn[LFN_MAX * LFN_CHARS + 1];
    bool lfn_valid, lfn_ascii;
    uint8_t lfn_next, lfn_sum;
} dir_scan_t;

static void bit_set(uint8_t *bm, unsigned i)
{
    bm[i / 8] |= (uint8_t)(1u << (i % 8));
}

static bool bit_get(const uint8_t *bm, unsigned i)
{
    return (bm[i / 8] >> (i % 8)) & 1;
}

/* the 11 bytes of the 8.3 name we would give base.ext with tail N (prefix of the upper-cased base, '~', digits, ext) */
static void make_sfn(const char *base, size_t blen, const char *ext, unsigned tail, uint8_t out[11])
{
    char digits[8];
    int nd = 0;
    unsigned t = tail;
    do {
        digits[nd++] = (char)('0' + t % 10);
        t /= 10;
    } while (t);
    size_t plen = 8 - 1 - (size_t)nd;
    if (plen > blen) {
        plen = blen;
    }
    memset(out, ' ', 11);
    for (size_t i = 0; i < plen; i++) {
        out[i] = (uint8_t)upper(base[i]);
    }
    out[plen] = '~';
    for (int i = 0; i < nd; i++) {
        out[plen + 1 + i] = (uint8_t)digits[nd - 1 - i];
    }
    for (size_t i = 0; i < 3 && ext[i]; i++) {
        out[8 + i] = (uint8_t)upper(ext[i]);
    }
}

/* an existing 8.3 name: if it is "<prefix of our upper base>~N.<our ext>", mark tail N */
static void note_tail(dir_scan_t *sc, const uint8_t e[11], const char *base, size_t blen, const char *ext)
{
    uint8_t ours[11];
    make_sfn(base, blen, ext, 1, ours);
    if (memcmp(e + 8, ours + 8, 3) != 0) {
        return;
    }
    int tilde = -1;
    for (int i = 0; i < 8; i++) {
        if (e[i] == '~') {
            tilde = i;
            break;
        }
    }
    if (tilde < 1) {
        return;
    }
    for (int i = 0; i < tilde; i++) {
        if ((size_t)i >= blen || e[i] != (uint8_t)upper(base[i])) {
            return;
        }
    }
    unsigned n = 0;
    int i = tilde + 1;
    for (; i < 8 && e[i] != ' '; i++) {
        if (e[i] < '0' || e[i] > '9' || n > TAIL_MAX) {
            return;
        }
        n = n * 10 + (unsigned)(e[i] - '0');
    }
    for (; i < 8; i++) {
        if (e[i] != ' ') {
            return;
        }
    }
    if (n >= 1 && n <= TAIL_MAX) {
        bit_set(sc->tails, n);
    }
}

static void lfn_reset(dir_scan_t *sc)
{
    sc->lfn_valid = false;
    sc->lfn_next = 0;
}

/* one long-name entry (§7): collect its 13 UCS-2 characters */
static void lfn_take(dir_scan_t *sc, const uint8_t *e)
{
    uint8_t ord = e[0] & 0x3F;
    if (ord == 0 || ord > LFN_MAX) {
        lfn_reset(sc);
        return; /* longer than any name of ours: no match possible, but not an error */
    }
    if (e[0] & 0x40) {
        memset(sc->lfn, 0, sizeof sc->lfn);
        sc->lfn_valid = true;
        sc->lfn_ascii = true;
        sc->lfn_sum = e[13];
        sc->lfn_next = ord;
    } else if (!sc->lfn_valid || ord != sc->lfn_next || e[13] != sc->lfn_sum) {
        lfn_reset(sc);
        return;
    }
    static const uint8_t at[LFN_CHARS] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
    for (int i = 0; i < LFN_CHARS; i++) {
        uint16_t c = rd16(e + at[i]);
        char *dst = &sc->lfn[(ord - 1) * LFN_CHARS + i];
        if (c == 0 || c == 0xFFFF) {
            *dst = 0;
        } else if (c > 0x7E || c < 0x20) {
            *dst = '?';
            sc->lfn_ascii = false;
        } else {
            *dst = (char)c;
        }
    }
    sc->lfn_next = (uint8_t)(ord - 1);
}

/* a short entry: the name it stands for (the long one when valid, else the 8.3 one) against our candidates */
static void sfn_take(dir_scan_t *sc, const uint8_t *e, const char *base, size_t blen, const char *ext, size_t elen)
{
    if ((e[11] & ATTR_VOLUME) == 0) {
        note_tail(sc, e, base, blen, ext);
        char name[LFN_MAX * LFN_CHARS + 1];
        size_t n = 0;
        if (sc->lfn_valid && sc->lfn_next == 0 && sc->lfn_ascii && sfn_checksum(e) == sc->lfn_sum) {
            n = strlen(sc->lfn);
            memcpy(name, sc->lfn, n);
        } else {
            for (int i = 0; i < 8 && e[i] != ' '; i++) {
                name[n++] = (char)(i == 0 && e[0] == 0x05 ? 0xE5 : e[i]);
            }
            if (e[8] != ' ') {
                name[n++] = '.';
                for (int i = 8; i < 11 && e[i] != ' '; i++) {
                    name[n++] = (char)e[i];
                }
            }
        }
        unsigned k = match_candidate(name, n, base, blen, ext, elen);
        if (k) {
            bit_set(sc->taken, k);
        }
    }
    lfn_reset(sc);
}

/* walk the root directory once */
static int dir_scan(fat32w_t *fs, dir_scan_t *sc, const char *base, size_t blen, const char *ext, size_t elen)
{
    memset(sc, 0, sizeof *sc);
    uint32_t c = fs->root_clus, idx = 0, steps = 0;
    bool ended = false;
    uint32_t epc = fs->spc * EPS;
    while (true) {
        sc->last_clus = c;
        sc->nclus_dir++;
        if (!ended) {
            for (uint32_t s = 0; s < fs->spc && !ended; s++) {
                int rc = rd(fs, cluster_sector(fs, c) + s, 1, fs->sec);
                if (rc != BLKDEV_OK) {
                    return dev_err(fs, rc, "root directory: read failed");
                }
                for (uint32_t i = 0; i < EPS; i++, idx++) {
                    const uint8_t *e = fs->sec + i * ENT;
                    if (e[0] == 0x00) {
                        if (sc->run_len == 0) {
                            sc->run_start = idx;
                        }
                        sc->run_open = true;
                        sc->end_idx = idx;
                        ended = true;
                        break;
                    }
                    if (e[0] == 0xE5) {
                        if (sc->run_len == 0) {
                            sc->run_start = idx;
                        }
                        sc->run_len++;
                        lfn_reset(sc);
                        continue;
                    }
                    if ((e[11] & ATTR_LFN) == ATTR_LFN) {
                        lfn_take(sc, e);
                    } else {
                        sfn_take(sc, e, base, blen, ext, elen);
                    }
                    if (sc->run_len < LFN_MAX + 1) {
                        sc->run_len = 0; /* a run too short for us is forgotten; a long enough one is kept */
                    }
                }
            }
        }
        sc->entries += epc;
        if (sc->entries > ROOT_ENT_MAX) {
            why(fs, "root directory: longer than 65536 entries");
            return FAT32W_EDIR;
        }
        uint32_t next;
        int rc = fat_get(fs, c, &next);
        if (rc != FAT32W_OK) {
            return rc;
        }
        if (is_eoc(next)) {
            break;
        }
        if (!cluster_ok(fs, next) || ++steps > fs->nclus) {
            why(fs, "root directory: the cluster chain is broken");
            return FAT32W_EFS;
        }
        c = next;
    }
    if (!ended) {
        sc->end_idx = idx; /* no end marker: full to the last entry */
        if (sc->run_len == 0 || sc->run_start + sc->run_len != idx) {
            /* the free run (if any) does not reach the end; new entries go after the last cluster */
        }
    }
    return FAT32W_OK;
}

/* the sector (relative) and entry offset of root directory entry idx; extends the chain with zeroed clusters when idx
 * lies beyond it (the caller accounts for the clusters: *grown) */
static int dir_locate(fat32w_t *fs, uint32_t idx, uint32_t *sector, uint32_t *off, uint32_t *grown, uint32_t *last_clus)
{
    uint32_t epc = fs->spc * EPS;
    uint32_t want = idx / epc, steps = 0;
    uint32_t c = fs->root_clus;
    for (uint32_t k = 0; k < want; k++) {
        uint32_t next;
        int rc = fat_get(fs, c, &next);
        if (rc != FAT32W_OK) {
            return rc;
        }
        if (is_eoc(next)) {
            /* grow: one zeroed cluster after c */
            uint32_t n = 0;
            bool found = false;
            uint32_t start = cluster_ok(fs, fs->next_free) ? fs->next_free : 2;
            for (uint32_t tries = 0; tries < fs->nclus; tries++) {
                n = start + tries;
                if (n > fs->nclus + 1) {
                    n -= fs->nclus;
                }
                uint32_t v;
                rc = fat_get(fs, n, &v);
                if (rc != FAT32W_OK) {
                    return rc;
                }
                if (v == 0) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                why(fs, "root directory: no free cluster to grow into");
                return FAT32W_EFULL;
            }
            memset(fs->buf, 0, sizeof fs->buf);
            uint32_t per = sizeof fs->buf / BLKDEV_SECTOR;
            for (uint32_t s = 0; s < fs->spc; s += per) {
                uint32_t cnt = fs->spc - s < per ? fs->spc - s : per;
                rc = wr(fs, cluster_sector(fs, n) + s, cnt, fs->buf);
                if (rc != BLKDEV_OK) {
                    return dev_err(fs, rc, "root directory: zeroing a new cluster failed");
                }
            }
            rc = fat_set(fs, n, FAT_EOC);
            if (rc == FAT32W_OK) {
                rc = fat_set(fs, c, n);
            }
            if (rc != FAT32W_OK) {
                return rc;
            }
            fs->free_count--;
            fs->next_free = n + 1 <= fs->nclus + 1 ? n + 1 : 2;
            (*grown)++;
            next = n;
        } else if (!cluster_ok(fs, next) || ++steps > fs->nclus) {
            why(fs, "root directory: the cluster chain is broken");
            return FAT32W_EFS;
        }
        c = next;
    }
    *last_clus = c;
    uint32_t in = idx % epc;
    *sector = cluster_sector(fs, c) + in / EPS;
    *off = (in % EPS) * ENT;
    return FAT32W_OK;
}

/* --- the data --------------------------------------------------------------------------------------- */

/* a run of n contiguous clusters from c, filled from data[off..] (zero padded to the cluster end) */
static int write_run(fat32w_t *fs, uint32_t c, uint32_t n, const uint8_t *data, uint32_t len, uint32_t off)
{
    uint32_t sec = cluster_sector(fs, c);
    uint32_t sectors = n * fs->spc;
    uint32_t avail = len > off ? len - off : 0;
    uint32_t full = avail / BLKDEV_SECTOR;
    if (full > sectors) {
        full = sectors;
    }
    int rc;
    if (full) {
        rc = wr(fs, sec, full, data + off);
        if (rc != BLKDEV_OK) {
            return dev_err(fs, rc, "data: write failed");
        }
    }
    uint32_t done = full;
    uint32_t rest = avail - full * BLKDEV_SECTOR; /* < 512 */
    if (done < sectors) {
        memset(fs->buf, 0, sizeof fs->buf);
        if (rest) {
            memcpy(fs->buf, data + off + full * BLKDEV_SECTOR, rest);
            rc = wr(fs, sec + done, 1, fs->buf);
            if (rc != BLKDEV_OK) {
                return dev_err(fs, rc, "data: write failed (tail)");
            }
            done++;
            memset(fs->buf, 0, rest);
        }
        uint32_t per = sizeof fs->buf / BLKDEV_SECTOR;
        while (done < sectors) {
            uint32_t cnt = sectors - done < per ? sectors - done : per;
            rc = wr(fs, sec + done, cnt, fs->buf);
            if (rc != BLKDEV_OK) {
                return dev_err(fs, rc, "data: write failed (slack)");
            }
            done += cnt;
        }
    }
    return FAT32W_OK;
}

/* give a chain back (an error midway): entries to 0, the free count restored */
static void rollback(fat32w_t *fs, uint32_t first, uint32_t count)
{
    uint32_t c = first;
    for (uint32_t i = 0; i < count && cluster_ok(fs, c); i++) {
        uint32_t next;
        if (fat_get(fs, c, &next) != FAT32W_OK) {
            break;
        }
        if (fat_set(fs, c, 0) != FAT32W_OK) {
            break;
        }
        fs->free_count++;
        c = next;
    }
    (void)fat_flush(fs);
}

/* --- create ---------------------------------------------------------------------------------------- */

uint16_t fat32w_dos_date(unsigned year, unsigned month, unsigned day)
{
    if (year < 1980) {
        year = 1980;
    }
    if (year > 2107) {
        year = 2107;
    }
    return (uint16_t)(((year - 1980) << 9) | ((month & 15) << 5) | (day & 31));
}

uint16_t fat32w_dos_time(unsigned hour, unsigned minute, unsigned second)
{
    return (uint16_t)(((hour & 31) << 11) | ((minute & 63) << 5) | ((second / 2) & 31));
}

int fat32w_create(fat32w_t *fs, const char *base, const char *ext, const uint8_t *data, uint32_t len,
                  uint16_t dos_date, uint16_t dos_time, char final_name[FAT32W_FINAL_LEN])
{
    if (fs == NULL || !fs->mounted || final_name == NULL || (data == NULL && len != 0)) {
        return FAT32W_EARG;
    }
    final_name[0] = 0;
    if (!fat32w_name_ok(base) || !ext_ok(ext)) {
        why(fs, "name: not [A-Za-z0-9_-]{1,40} with txt, html or png");
        return FAT32W_ENAME;
    }
    if (len > FAT32W_FILE_MAX) {
        why(fs, "file: more than 4 MiB");
        return FAT32W_ETOOBIG;
    }
    size_t blen = strlen(base), elen = strlen(ext);
    uint32_t cb = cluster_bytes(fs);
    uint32_t needed = (len + cb - 1) / cb;
    if (needed > fs->free_count) {
        why(fs, "file: not enough free clusters");
        return FAT32W_EFULL;
    }

    /* 1. the root directory: which name is free, which 8.3 tail, where the entries go */
    dir_scan_t sc;
    int rc = dir_scan(fs, &sc, base, blen, ext, elen);
    if (rc != FAT32W_OK) {
        return rc;
    }
    unsigned k = 0;
    for (unsigned i = 1; i <= DUP_MAX; i++) {
        if (!bit_get(sc.taken, i)) {
            k = i;
            break;
        }
    }
    if (k == 0) {
        why(fs, "name: 99 files of that name exist already");
        return FAT32W_EDIR;
    }
    unsigned tail = 0;
    for (unsigned i = 1; i <= TAIL_MAX; i++) {
        if (!bit_get(sc.tails, i)) {
            tail = i;
            break;
        }
    }
    if (tail == 0) {
        why(fs, "name: no free 8.3 tail");
        return FAT32W_EDIR;
    }
    /* the final name */
    size_t n = 0;
    memcpy(final_name, base, blen);
    n = blen;
    if (k > 1) {
        final_name[n++] = '-';
        if (k >= 10) {
            final_name[n++] = (char)('0' + k / 10);
        }
        final_name[n++] = (char)('0' + k % 10);
    }
    final_name[n++] = '.';
    memcpy(final_name + n, ext, elen);
    n += elen;
    final_name[n] = 0;
    uint32_t nlfn = (uint32_t)((n + LFN_CHARS - 1) / LFN_CHARS);
    uint32_t need_ent = nlfn + 1;
    uint32_t slot = sc.run_open || sc.run_len >= need_ent ? sc.run_start : sc.end_idx;
    if (!sc.run_open && sc.run_len < need_ent) {
        slot = sc.entries; /* full to the last entry: after the chain, in a new cluster */
    }
    if (slot + need_ent > ROOT_ENT_MAX) {
        why(fs, "root directory: 65536 entries, no room for another name");
        return FAT32W_EDIR;
    }
    /* entries that would need a new directory cluster: is there room for them and the data? */
    uint32_t epc = fs->spc * EPS;
    uint32_t dir_clusters_needed = slot + need_ent > sc.entries ? (slot + need_ent - sc.entries + epc - 1) / epc : 0;
    if (needed + dir_clusters_needed > fs->free_count) {
        why(fs, "file: not enough free clusters (with the directory)");
        return FAT32W_EFULL;
    }

    /* 2. data clusters: allocate, link, write */
    uint32_t first_clus = 0, prev = 0, allocated = 0;
    uint32_t run_c = 0, run_n = 0, run_off = 0, off = 0;
    uint32_t c = cluster_ok(fs, fs->next_free) ? fs->next_free : 2;
    uint32_t tries = 0;
    while (allocated < needed) {
        if (tries++ > fs->nclus) {
            rollback(fs, first_clus, allocated);
            why(fs, "file: the FAT has fewer free clusters than counted");
            return FAT32W_EFULL;
        }
        if (c > fs->nclus + 1) {
            c = 2;
        }
        uint32_t v;
        rc = fat_get(fs, c, &v);
        if (rc != FAT32W_OK) {
            rollback(fs, first_clus, allocated);
            return rc;
        }
        if (v != 0) {
            c++;
            continue;
        }
        if (run_n && c == run_c + run_n) {
            run_n++;
        } else {
            if (run_n) {
                rc = write_run(fs, run_c, run_n, data, len, run_off);
                if (rc != FAT32W_OK) {
                    rollback(fs, first_clus, allocated);
                    return rc;
                }
                off += run_n * cb;
            }
            run_c = c;
            run_n = 1;
            run_off = off;
        }
        rc = fat_set(fs, c, FAT_EOC);
        if (rc == FAT32W_OK && prev) {
            rc = fat_set(fs, prev, c);
        }
        if (rc != FAT32W_OK) {
            rollback(fs, first_clus, allocated);
            return rc;
        }
        if (!first_clus) {
            first_clus = c;
        }
        prev = c;
        allocated++;
        fs->free_count--;
        c++;
    }
    if (run_n) {
        rc = write_run(fs, run_c, run_n, data, len, run_off);
        if (rc != FAT32W_OK) {
            rollback(fs, first_clus, allocated);
            return rc;
        }
    }
    if (allocated) {
        fs->next_free = prev + 1 <= fs->nclus + 1 ? prev + 1 : 2;
    }

    /* 3. the directory entries: nlfn long entries (highest ordinal first), then the short one */
    uint8_t sfn[11];
    make_sfn(base, blen, ext, tail, sfn);
    uint8_t sum = sfn_checksum(sfn);
    uint8_t ent[(LFN_MAX + 1) * ENT];
    memset(ent, 0, sizeof ent);
    for (uint32_t i = 0; i < nlfn; i++) {
        uint8_t *e = ent + i * ENT;
        uint32_t ord = nlfn - i;
        e[0] = (uint8_t)(ord | (i == 0 ? 0x40 : 0));
        e[11] = ATTR_LFN;
        e[12] = 0;
        e[13] = sum;
        wr16(e + 26, 0);
        static const uint8_t at[LFN_CHARS] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
        bool past = false;
        for (int j = 0; j < LFN_CHARS; j++) {
            size_t pos = (ord - 1) * LFN_CHARS + (size_t)j;
            uint16_t ch;
            if (past) {
                ch = 0xFFFF;
            } else if (pos < n) {
                ch = (uint8_t)final_name[pos];
            } else {
                ch = 0;
                past = true;
            }
            wr16(e + at[j], ch);
        }
    }
    uint8_t *s = ent + nlfn * ENT;
    memcpy(s, sfn, 11);
    s[11] = ATTR_ARCHIVE;
    s[12] = 0;
    s[13] = 0;
    wr16(s + 14, dos_time);
    wr16(s + 16, dos_date);
    wr16(s + 18, dos_date);
    wr16(s + 20, (uint16_t)(first_clus >> 16));
    wr16(s + 22, dos_time);
    wr16(s + 24, dos_date);
    wr16(s + 26, (uint16_t)first_clus);
    wr32(s + 28, len);

    uint32_t grown = 0, last_clus = 0;
    /* our entries, and a 0x00 after them when we took the end marker's place */
    uint32_t total = need_ent + (slot + need_ent >= sc.end_idx && sc.run_open ? 1 : 0);
    if (!sc.run_open && slot == sc.entries) {
        total = need_ent + 1; /* a fresh cluster: the marker after us */
    }
    /* a. where every entry goes (the chain grows here, before anything of the directory is written) */
    uint32_t e_sector[LFN_MAX + 2];               /* the distinct sectors, in order of the entries */
    uint32_t ent_sector[LFN_MAX + 2], ent_off[LFN_MAX + 2];
    uint32_t nsec = 0;
    for (uint32_t i = 0; i < total; i++) {
        uint32_t idx = slot + i, sector, eoff;
        if (i == need_ent && (idx % epc) == 0) {
            total = i; /* the marker would start a new cluster: the chain's end says it */
            break;
        }
        rc = dir_locate(fs, idx, &sector, &eoff, &grown, &last_clus);
        if (rc != FAT32W_OK) {
            rollback(fs, first_clus, allocated);
            return rc;
        }
        ent_sector[i] = sector;
        ent_off[i] = eoff;
        bool known = false;
        for (uint32_t k = 0; k < nsec; k++) {
            known = known || e_sector[k] == sector;
        }
        if (!known) {
            e_sector[nsec++] = sector;
        }
    }
    /* b. the FAT first: the chain is complete on the medium before any directory entry points at it */
    rc = fat_flush(fs);
    if (rc != FAT32W_OK) {
        rollback(fs, first_clus, allocated);
        return rc;
    }
    /* c. the directory sectors: a sector holding only the end marker first, then the entries in order, the one with the
     * short entry last. Up to the write of the short entry's sector an error rolls the clusters back (at worst orphan
     * long entries remain, fsck removes them); from that write on the file may be on the medium, so the clusters stay
     * (at worst a lost chain, fsck repairable) — never an entry pointing at freed clusters. */
    uint32_t sfn_sector = ent_sector[need_ent - 1];
    for (uint32_t pass = 0; pass < 2; pass++) {
        for (uint32_t k = 0; k < nsec; k++) {
            uint32_t sector = e_sector[k];
            bool has_entry = false;
            for (uint32_t i = 0; i < need_ent; i++) {
                has_entry = has_entry || ent_sector[i] == sector;
            }
            /* pass 0: the sector with only the marker (if any); pass 1: the sectors with entries, in order */
            if ((pass == 0) != !has_entry) {
                continue;
            }
            bool committed = sector == sfn_sector;
            rc = rd(fs, sector, 1, fs->sec);
            if (rc != BLKDEV_OK) {
                rollback(fs, first_clus, allocated);
                return dev_err(fs, rc, "root directory: read failed");
            }
            for (uint32_t i = 0; i < total; i++) {
                if (ent_sector[i] != sector) {
                    continue;
                }
                if (i < need_ent) {
                    memcpy(fs->sec + ent_off[i], ent + i * ENT, ENT);
                } else {
                    memset(fs->sec + ent_off[i], 0, ENT);
                }
            }
            rc = wr(fs, sector, 1, fs->sec);
            if (rc != BLKDEV_OK) {
                if (!committed) {
                    rollback(fs, first_clus, allocated);
                    return dev_err(fs, rc, "root directory: write failed");
                }
                return dev_err(fs, rc, "root directory: write of the short entry failed (the clusters are kept)");
            }
        }
    }

    /* 4. FSInfo: the free count and the hint */
    rc = rd(fs, fs->fsinfo_sec, 1, fs->sec);
    if (rc != BLKDEV_OK) {
        return dev_err(fs, rc, "FSInfo: read failed");
    }
    wr32(fs->sec + 488, fs->free_count);
    wr32(fs->sec + 492, fs->next_free);
    rc = wr(fs, fs->fsinfo_sec, 1, fs->sec);
    if (rc != BLKDEV_OK) {
        return dev_err(fs, rc, "FSInfo: write failed");
    }
    rc = blkdev_flush(fs->dev);
    if (rc != BLKDEV_OK) {
        return dev_err(fs, rc, "flush failed");
    }
    fs->files_written++;
    fs->bytes_written += len;
    why(fs, "ok");
    return FAT32W_OK;
}
