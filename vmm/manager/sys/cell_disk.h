/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm R2 of gap 2.3: the VM's disk on the disk ring window (cell_disk.c; -DCELL_DISK).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>

struct virtio_device;

/* Before the guest starts: virtio-blk on the window at `hva` (cell_config.disk_ring_hva) of VM `vm_id`
 * (`incarnation`), as cell_config says. */
bool cell_disk_init(uint64_t hva, uint64_t vm_id, uint64_t incarnation);
/* The device is up. */
bool cell_disk_active(void);
/* R5: the device for the snapshot's virtio records (NULL: no disk), and libvmm's virtio-blk state for
 * s1_quiescent(). */
struct virtio_device *cell_disk_virtio(void);
void *cell_disk_blk(void);
/* R5: no request of the guest is in flight here or in the window (the fence of a snapshot: contract §4), and
 * how many are. */
bool cell_disk_idle(void);
uint32_t cell_disk_in_flight(void);
/* A notification: true if it was the disk's channel (served). */
bool cell_disk_notified(microkit_channel ch);
/* R3, the fence on pause (docs/RING_CONTRACT_1110.md §4): PAUSE plugs (the header word `plugged` is set
 * and no new virtio request is taken), RESUME unplugs; the backend is rung both times. */
void cell_disk_plug(bool on);
