/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * msc.h — the USB mass storage class driver of docs/V4_USB_FILES.md step 2: the boot stick as a block device
 * (usb/blkdev.h) for the LBA guard and the FAT32 writer. Written from the specifications only: USB Mass Storage Class
 * Bulk-Only Transport 1.0 (CBW/CSW, the reset recovery of §5.3.4) and SCSI Block Commands SBC-3 / SPC-4 for the six
 * commands used (INQUIRY, TEST UNIT READY, REQUEST SENSE, READ CAPACITY(10), READ(10), WRITE(10), SYNCHRONIZE
 * CACHE(10)). No code from any other implementation.
 *
 * Shape: a usbh.h class driver (probe takes the first interface 08/06/50 — SCSI transparent over Bulk-Only; a device
 * offering UAS as well is taken through its BOT alternate setting; a UAS-only device is refused with a reason), plus
 * a SYNCHRONOUS block device: read/write/flush run a BOT command to completion by spinning on usbh_poll() with a
 * timeout from the PD's timer. That works only
 *   - on a polled host (usbh_polling(): USB_IRQ=none, as in v-live where the usb PD has no PCI configuration space),
 *   - at the TOP LEVEL of the PD (from init()/notified(), never from a usbh callback or from probe(): the host queues
 *     completions and runs them only when no callback is running — a spin from inside one would wait forever).
 * So probe() only records the device and asks for its configuration; the PD calls msc_bring_up() from its timer tick
 * once msc_attach_pending() says so. While a command spins, the PD's other work (network, keyboard) waits: a 4 MiB file
 * is ~0.3 s on a USB 2.0 stick, and files are written rarely.
 *
 * Failure policy: a stalled data or status phase → Clear Feature HALT and the CSW, as BOT 1.0 §6.7 says; a phase error
 * or an unusable CSW → the reset recovery once; a timeout, a failed recovery or a disconnect → MSC_DEAD, every later
 * call BLKDEV_EIO, one line in the log at the moment of giving up. The bytes a command moved are min(data phase, CSW
 * residue): a short data phase with a CSW that claims none fails the piece. No timer (now_ns() == 0): refused, since
 * no timeout could ever fire. Commands are accepted only while MSC_READY (plus the bring-up's own while ATTACHING). A CHECK CONDITION → REQUEST SENSE, the key/ASC/ASCQ
 * in msc_why(), BLKDEV_EIO (the FAT32 writer does not retry; the files feature reports it). One device at a time.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "blkdev.h"

typedef enum msc_state {
    MSC_NONE = 0,      /* no device */
    MSC_ATTACHING,     /* probed, configuration requested: msc_bring_up() when msc_attach_pending() */
    MSC_READY,         /* INQUIRY, TEST UNIT READY and READ CAPACITY done: msc_blkdev() is usable */
    MSC_REFUSED,       /* a device is there but not for us: UAS only, not 512-byte sectors, > 2 TiB, no medium */
    MSC_DEAD,          /* gave up on it (timeout, failed recovery); msc_why() says why; a replug starts over */
} msc_state_t;

#define MSC_WHY_LEN 128
#define MSC_INQ_LEN 36
#define MSC_MAX_SECTORS_PER_CMD 32   /* 16 KiB: one usbh_dma_alloc() buffer per data phase */

/* Register the class driver with the host (before usbh_init()). now_ns: the PD's monotonic clock (the sDDF timer),
 * used for the timeouts while spinning. */
void msc_register(uint64_t (*now_ns)(void));

msc_state_t msc_state(void);
const char *msc_why(void);       /* MSC_REFUSED / MSC_DEAD: one line; else "" */

/* True once a probed device has its configuration set and waits for msc_bring_up() (top level only). */
bool msc_attach_pending(void);

/* The device generation: +1 whenever a device is taken (probe) and whenever one goes (disconnected). A user of
 * msc_blkdev() remembers it and treats a change as "not the same stick" (read/write check it for every piece too). */
uint32_t msc_generation(void);

/* The user gives up on the device (e.g. a deadline of its own ran out): MSC_DEAD until a replug, one line in the log. */
void msc_give_up(const char *why);

/* INQUIRY, TEST UNIT READY (up to ~10 s for a medium that is still coming up), READ CAPACITY(10). Returns the new
 * state: MSC_READY, MSC_REFUSED or MSC_DEAD. Top level only. */
msc_state_t msc_bring_up(void);

/* The device while MSC_READY (NULL otherwise). nblocks is the capacity in 512-byte sectors; read/write any count
 * (split into commands of MSC_MAX_SECTORS_PER_CMD), flush = SYNCHRONIZE CACHE(10). */
blkdev_t *msc_blkdev(void);

/* For the log: INQUIRY vendor (8) and product (16) as printable ASCII, NUL-terminated; the device's speed. */
const char *msc_vendor(void);
const char *msc_product(void);
uint8_t msc_speed(void);

/* Counters, for the log and the tests. */
typedef struct msc_stats {
    uint32_t commands, reads, writes, flushes, sectors_read, sectors_written;
    uint32_t stalls, resets, check_conditions, timeouts;
} msc_stats_t;
const msc_stats_t *msc_stats(void);
