/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * lba_guard.h — the LBA guard of docs/V4_USB_FILES.md step 3. The device the usb PD writes files to is the boot stick
 * itself (its ESP carries the loader, shim, the signed image and the device key), so before the first write the guard
 * reads the GPT (UEFI 2.10 §5.3: primary header in LBA 1, header CRC-32, the entry array's CRC-32, the backup header
 * at AlternateLBA agreeing with it) and looks for exactly one partition that
 *   (1) has the unique partition GUID baked into the system (variant.conf UNO_FILES_GUID, the usb PD's config),
 *   (2) is of type Basic Data (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7),
 *   (3) is named UNO-FILES in the GPT, and
 *   (4) begins with a FAT32 boot sector whose volume label is UNO-FILES.
 * Then [first, last] of that partition is the only range a write may touch: lba_guard_t.dev refuses (and counts)
 * everything else, so the GPT, the ESP and the backup GPT are never written. Anything short of a full match → not
 * armed: the feature is off for this boot (why[] says what was wrong), every write is refused.
 * Reads pass through: the guard itself reads the GPT and the FAT32 writer reads the file system.
 * Pure C, no allocation, no I/O of its own beyond the blkdev given: host tests in usb/test/test_usb_files.c.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "blkdev.h"

#define LBA_GUARD_WHY_LEN 128

typedef struct lba_guard {
    blkdev_t dev;      /* the guarded device: hand this one to the FAT32 writer; .ctx points back here */
    blkdev_t *raw;     /* the real device */
    bool armed;
    uint64_t first, last;  /* absolute LBAs of the UNO-FILES partition, inclusive */
    uint32_t refused;      /* writes refused since arming (or since init, when not armed) */
    uint32_t allowed;      /* writes passed through */
    uint8_t guid[16];      /* the partition's unique GUID, as on disk */
    char why[LBA_GUARD_WHY_LEN]; /* why not armed, or the last refusal */
} lba_guard_t;

/* The GUID of type Basic Data as its 16 bytes on disk (mixed endian, UEFI 2.10 Appendix A). */
extern const uint8_t LBA_GUARD_TYPE_BASIC_DATA[16];
extern const uint8_t LBA_GUARD_TYPE_ESP[16];

/* Not armed, every write refused, reads pass through. */
void lba_guard_init(lba_guard_t *g, blkdev_t *raw);

/* Reads the GPT and the partition's boot sector; 0 when armed (g->first, g->last set), -1 when not (g->why).
 * want_guid: the partition's unique GUID as its 16 bytes on disk (lba_guard_parse_guid). sector: 512 bytes of scratch
 * the caller owns (in the usb PD a DMA buffer; the guard reads one sector at a time). */
int lba_guard_arm(lba_guard_t *g, const uint8_t want_guid[16], uint8_t *sector);

/* The rule every write goes through (also used by lba_guard_t.dev.write): true only when armed and
 * [lba, lba + n - 1] lies inside [first, last]. */
bool lba_guard_write_ok(const lba_guard_t *g, uint64_t lba, uint32_t n);

/* --- helpers shared with the tests and the FAT32 writer -------------------------------------------- */

/* CRC-32 as zlib / UEFI compute it (reflected 0xEDB88320); incremental: state starts at 0 and the result of one call
 * is the state of the next. */
uint32_t lba_guard_crc32(uint32_t state, const uint8_t *p, size_t n);

/* "8-4-4-4-12" (any case) to the 16 bytes on disk (groups 1-3 little endian, 4-5 as written); 0 ok, -1 bad text. */
int lba_guard_parse_guid(const char *text, uint8_t out[16]);

/* The 16 bytes on disk as "8-4-4-4-12" lower case into out[37]. */
void lba_guard_format_guid(const uint8_t guid[16], char out[37]);
