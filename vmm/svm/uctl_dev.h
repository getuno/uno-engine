/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm 2.2: the uno-ctl device of the service VM (docs/UNO_CTL_DRIVER.md §2).
 *
 * One source of truth for the guest-visible contract, included by
 *   svm/svm_vmm.c          the VMM of the service VM (traps the register page, rings, injects)
 *   svm/guest/uno_ctl.c    the Linux driver (/dev/uno-ctl)
 *   svm/svm_dsdt.dsl       the DSDT (iasl preprocessor: only #define/#ifndef here, no C)
 * and checked against the manager (manager/sel4/mgr/src/svm.rs, scripts/m1/check-consts.py: UCTL_DEV_GPA,
 * UCTL_DEV_*_OFF, UCTL_RING_*), which maps the window pages, the boards and the ring windows. Keep it to plain numeric #defines.
 *
 * Layout of the device's memory resource (ACPI _HID "UNOC0001", one Memory32Fixed + one GSI):
 *   +0x0000  page 0  request page  (uno-ctl window page 0)  guest RW, manager RO  -- shared memory
 *   +0x1000  page 1  response page (uno-ctl window page 1)  guest RO, manager RW  -- shared memory
 *   +0x2000  page 2  registers, trapped by the VMM (32-bit accesses)
 *   +0x3000  page 3  R5: the headers of the snapshot slots          guest RO, manager RW  -- shared memory
 *   +0x4000  page 4  F-SINK: the ring board (one word per window)   guest RO, manager RW  -- shared memory
 */
#ifndef UNO_UCTL_DEV_H
#define UNO_UCTL_DEV_H

#define UCTL_DEV_GPA 0xFE000000
#define UCTL_DEV_SIZE 0x5000
#define UCTL_DEV_REQ_OFF 0x0000
#define UCTL_DEV_RSP_OFF 0x1000
#define UCTL_DEV_REG_OFF 0x2000
#define UCTL_DEV_PAGE 0x1000
/* I/O APIC input (GSI) of the device's interrupt: edge, active high */
#define UCTL_DEV_GSI 21

/* Registers (offsets in page 2) */
#define UCTL_REG_ID 0x00       /* RO  UCTL_DEV_ID */
#define UCTL_REG_VERSION 0x04  /* RO  UCTL_DEV_VERSION */
#define UCTL_REG_CHANNEL 0x08  /* RO  uno-ctl channel number this window is (0 today, UNO_CTL.md §2) */
#define UCTL_REG_STATUS 0x0C   /* RO  bit 0: the manager has signalled since the VMM started */
#define UCTL_REG_DOORBELL 0x10 /* WO  any value: seL4_Signal to the manager (reads 0) */
#define UCTL_REG_ISR 0x14      /* RC  bit 0: a manager signal arrived since the last read; reading clears */
#define UCTL_REG_SIGNALS 0x18  /* RO  manager -> client signals seen by the VMM (wraps) */
#define UCTL_REG_RINGS 0x1C    /* RO  doorbells the VMM forwarded to the manager (wraps) */

/* R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§3): ring windows of the VMs. Window w (0..1023) is at
 * UCTL_RING_GPA + w * UCTL_RING_WINDOW, mapped by the manager (plain shared memory, write-back) while the
 * VM that has it exists; unmapped otherwise (the VMM then reads 0 there and drops writes). Its layout:
 * manager/ring (crate uno-ring). Whether window w is a VM's is said by the ring board, never by the window:
 * UCTL_RING_BOARD_WORD bytes at UCTL_RING_BOARD_OFF + w * UCTL_RING_BOARD_WORD of the device, written only by the
 * manager -- the generation of the window's attach (never 0) while it has a VM, 0 from before DESTROY unmaps it
 * (crate uno-ring, ring_owner/ring_live; finding F-SINK: the sink can carry any bytes). Doorbells: the cell of window w rings group w % UCTL_RING_GROUPS
 * (UCTL_REG_RING_GROUPS, UCTL_ISR_RING); the guest rings window w's cell by writing w to UCTL_REG_RING_BELL. */
#define UCTL_RING_GPA 0x100000000
#define UCTL_RING_WINDOW 0x400000
#define UCTL_RING_WINDOWS 1024
#define UCTL_RING_GROUPS 16
#define UCTL_RING_BOARD_OFF 0x4000
#define UCTL_RING_BOARD_WORD 4
#define UCTL_REG_RING_BELL 0x20   /* WO  window number: seL4 signal to that window's cell (nothing if it has none) */
#define UCTL_REG_RING_GROUPS 0x24 /* RC  bit g: a cell of a window in group g rang since the last read */
#define UCTL_REG_RING_BELLS 0x28  /* RO  doorbells of the guest to cells (wraps) */
#define UCTL_REG_RING_CALLS 0x2C  /* RO  doorbells of cells to the guest (wraps) */
/* R3: the driver holds window w from the first open of /dev/uno-ring<w> until its last user is gone; the
 * manager gives a held window to no new VM (E_RING_BUSY). */
#define UCTL_REG_RING_HOLD 0x30   /* WO  window number: the guest holds it */
#define UCTL_REG_RING_FREE 0x34   /* WO  window number: the guest let go of it */

/* R5 of gap 2.3 (docs/RING_CONTRACT_1110.md §4): snapshot slots. Slot w (0..UCTL_SNAP_SLOTS-1) is where the
 * manager maps the snapshot window w (C5.1) into the guest: chunk j (2 MiB) at UCTL_SNAP_GPA + w * UCTL_SNAP_STRIDE
 * + j * 2 MiB, j < UCTL_SNAP_CHUNKS; read-only after a SNAPSHOT (the backend writes the pair's file), writable for
 * a RESTORE from a file (the backend fills it). Where no window is, the sink (R3), as in the ring range. Slot w's
 * header: UCTL_SNAP_HDR_SIZE bytes at UCTL_SNAP_BOARD_OFF + w * UCTL_SNAP_HDR_SIZE of the device (layout: crate
 * uno-ring, SNAP_HDR_*). The guest holds slot w as ring "window" UCTL_RING_WINDOWS + w (UCTL_REG_RING_HOLD/FREE)
 * from the first open of /dev/uno-snap<w> to the last release; it answers with UCTL_REG_SNAP_DONE. */
#define UCTL_SNAP_BOARD_OFF 0x3000
#define UCTL_SNAP_HDR_SIZE 0x200
#define UCTL_SNAP_GPA 0x400000000
#define UCTL_SNAP_STRIDE 0x80000000
#define UCTL_SNAP_SLOTS 8
#define UCTL_SNAP_CHUNKS 513
/* UCTL_REG_SNAP_DONE (WO): slot | ok << 7 | generation << 8 (24 bits): the file is written / the window filled
 * (ok = 1), or the backend could not (ok = 0). (iasl's preprocessor reads this header: one-line comments after a
 * #define only.) */
#define UCTL_REG_SNAP_DONE 0x38

#define UCTL_DEV_ID 0x44544355 /* "UCTD", little-endian */
#define UCTL_DEV_VERSION 1
#define UCTL_STATUS_MGR_SEEN 0x1
#define UCTL_ISR_SIGNAL 0x1
#define UCTL_ISR_RING 0x2 /* R2: UCTL_REG_RING_GROUPS has bits */

#endif
