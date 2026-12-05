/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * files.h — "files on the stick" inside the usb PD (docs/V4_USB_FILES.md): the glue between the mass storage class
 * driver (usb/msc.h), the LBA guard (usb/lba_guard.h) and the FAT32 writer (usb/fat32w.h). The PD gives it the
 * .usb_files_config section (usb/files_config.h: the UNO-FILES partition GUID of this stick) and calls files_tick()
 * from its timer at the top level; the layer brings the stick up, arms the guard on the partition, mounts the file
 * system and then takes write requests (step 5: the UFL1 ring from Spark's broker, usb/files_ring.h) through
 * files_write(). States, off reasons and result codes carry the numbers of Spark's ufl1.h, so the ring glue copies them.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "files_config.h"
#include "fat32w.h"
#include "lba_guard.h"

/* state bits (ufl1.h UFL1_ST_*) */
#define FILES_ST_READY 0x1u
#define FILES_ST_FULL 0x2u     /* ready, but no room for another file of any size worth writing */
#define FILES_ST_BUDGET 0x4u   /* ready, but the 32 MiB of this boot are used up */

/* why it is off (ufl1.h UFL1_OFF_*) */
enum files_off {
    FILES_OFF_NONE = 0,     /* it is on */
    FILES_OFF_NO_STICK = 1, /* no mass storage device (yet), or it was pulled */
    FILES_OFF_BAD_FS = 2,   /* the guard did not arm (GPT / GUID / name / label) or the FAT32 did not mount */
    FILES_OFF_UAS_4K = 3,   /* a device we do not drive: UAS only, or sectors other than 512 bytes */
    FILES_OFF_OTHER = 4,    /* no configuration (a system built without --files), the class driver gave up, no polled host */
};

/* result of files_write (ufl1.h UFL1_*) */
enum files_result {
    FILES_OK = 0,
    FILES_E_OFF = 1,
    FILES_E_FULL = 2,
    FILES_E_TOO_BIG = 3,
    FILES_E_NAME = 4,
    FILES_E_IO = 5,
    FILES_E_BUDGET = 6,
    FILES_E_BUSY = 7,
};

#define FILES_BOOT_BUDGET (32u << 20)   /* bytes per boot, every file counted in whole clusters (at least one) */
#define FILES_BOOT_MAX_FILES 1000u      /* files per boot */
#define FILES_FILE_MAX FAT32W_FILE_MAX
#define FILES_NAME_MAX FAT32W_NAME_MAX
#define FILES_FINAL_LEN FAT32W_FINAL_LEN

/* Before usbh_init(): registers the class driver when cfg carries the magic (else the feature stays off with
 * FILES_OFF_OTHER and nothing is looked for). now_ns: the PD's monotonic clock (0 until the timer is known). */
void files_init(const usb_files_config_t *cfg, uint64_t (*now_ns)(void));

/* True when the configuration had the magic (the system was built with --files). */
bool files_enabled(void);

/* Top level only (the PD's timer tick, after usbh_poll): brings a new stick up, arms, mounts; notices a pulled one.
 * Returns true when the state or the reason changed since the last call (the ring glue then tells the broker). */
bool files_tick(void);

/* One file: base [A-Za-z0-9_-]{1,40}, ext "txt" | "html" | "png", len bytes. Top level only. final: the name as created.
 * FILES_OK or a files_result; files_why() has the detail for the log. Counts against the boot budget on success. */
int files_write(const char *base, const char *ext, const uint8_t *data, uint32_t len, char final[FILES_FINAL_LEN]);

uint32_t files_state(void);        /* FILES_ST_* bits, 0 when off */
uint32_t files_off_reason(void);   /* enum files_off */
uint32_t files_free_kib(void);     /* free space of the partition, KiB (0 when off) */
uint32_t files_budget_left(void);  /* bytes left of FILES_BOOT_BUDGET */
uint32_t files_written(void);      /* files written this boot (of FILES_BOOT_MAX_FILES) */
const char *files_why(void);       /* the last reason / error, one line */
const lba_guard_t *files_guard(void); /* for the stand test: the guard (NULL when not armed) */

/* --- the UFL1 ring to Spark's broker (usb/files_ring.h) ------------------------------------------- */

/* After files_init(): region is the shared memory (header + data; size at least UFL1_HDR_SIZE, the data part is what is
 * left, at most UFL1_DATA_MAX), notify signals the broker's channel (may be a flag the PD flushes later). Writes the
 * stick's state, then magic/version; a request found in the ring (from before our restart) is answered with UFL1_E_IO.
 * Requests are served from files_tick() (and files_tick() also publishes state changes and notifies). */
void files_ring_attach(void *region, uint32_t size, void (*notify)(void));
bool files_ring_attached(void);
uint32_t files_ring_served(void);   /* requests answered so far */
