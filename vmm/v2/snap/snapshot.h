/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm V2: memory snapshot / restore of a running Linux guest (aarch64, one vCPU).
 *
 * The VMM stops the guest at a quiescent point (a VM exit that was handled, no block request in
 * flight), reads the whole vCPU state (TCB registers, EL1 system registers, FPU/SIMD and vGIC list
 * registers via our kernel patch), the VMM-side device state (vGIC distributor, virtio-mmio
 * devices) and the guest RAM, and writes it to a snapshot file. Restore is the reverse, into the
 * same VMM after its guest was destroyed, or into a freshly booted system.
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <sddf/serial/queue.h>

#define SNAP_PAGE_SIZE 0x1000ul

struct snap_devices {
    struct virtio_console_device *console;
    struct virtio_blk_device *blk;
    struct virtio_net_device *net;
    serial_queue_handle_t *serial_tx; /* to detect the first guest output after a wake */
};

enum snap_restore_mode {
    SNAP_RESTORE_EAGER = 0,      /* from the file: every saved page read before the guest runs */
    SNAP_RESTORE_EAGER_WARM = 1, /* from the RAM store: every saved page copied before the guest runs */
    SNAP_RESTORE_LAZY = 2,       /* from the RAM store: a page is copied and mapped on first touch */
};

/* Timings of the last operation, in counter ticks (CNTPCT; QEMU TCG: host time, not hardware). */
struct snap_stats {
    uint64_t t_request, t_stopped, t_captured, t_saved, t_destroyed;
    uint64_t t_restore_start, t_state_loaded, t_ram_loaded, t_resumed, t_first_output;
    uint64_t pages_total, pages_saved, bytes_written, bytes_read;
    uint64_t pages_faulted_at_first_output, pages_faulted;   /* guest stage-2 faults (lazy) */
    uint64_t pages_touched_at_first_output, pages_touched;   /* loaded because the VMM touched them */
    uint64_t t_store_start, t_store_loaded, store_bytes;     /* snapshot file -> RAM store */
    uint64_t t_unmap_start, t_unmapped;                       /* lazy: guest RAM unmapped from stage-2 */
    uint64_t t_counter_wait;
    uint64_t frq;
};

extern struct snap_stats snap_stats;
/* QEMU TCG: wait until CNTPCT passes the guest's counter before restoring (see apply_state). */
extern bool snap_wait_for_counter;
/* Negative controls (spike report only): restore without the guest FPU / vGIC state. */
extern bool snap_debug_skip_fpu, snap_debug_skip_vgic;

void snap_init(const struct snap_devices *devs, uintptr_t ram_vaddr, uint64_t ram_gpa, uint64_t ram_size);

/* True if the guest can be snapshotted now (no block request in flight to the sDDF side). */
bool snap_quiescent(void);

/* Guest must be suspended. Reads all guest state and writes the snapshot file. */
bool snap_save(const char *path);

/* Wipe the guest: RAM poisoned, vCPU/FPU/vGIC registers zeroed, VMM device state poisoned. */
void snap_destroy(void);

/* Read a snapshot file into the VMM's RAM store (stands for the node's page cache holding it). */
bool snap_store_load(const char *path);

/* Load a snapshot into the (suspended or never started) guest. ram_is_zero: RAM is known to be
 * all zero (fresh system), so zero pages need not be cleared. Does not resume the guest. */
bool snap_restore(const char *path, enum snap_restore_mode mode, bool ram_is_zero);

/* Resume the guest after snap_restore (TCB_Resume). */
void snap_resume(void);

/* Call after each handled VM exit: records the first guest console output after a wake. */
void snap_after_exit(void);

/* Lazy restore in progress: some guest pages are not loaded (and not mapped) yet. */
extern bool snap_lazy_active;

/* The VMM is about to access [gpa, gpa + size) of guest RAM: load what is not there yet. */
void snap_lazy_touch(uint64_t gpa, uint64_t size);

/* Load every page that is still missing (before saving again). */
void snap_lazy_finish(void);

/* Lazy restore: handle a stage-2 fault on guest RAM. Returns true if the fault was a not-yet-
 * loaded page (now loaded and mapped; the faulting access must be retried, no PC advance). */
bool snap_lazy_fault(uint64_t gpa);

void snap_print_stats(const char *what);
