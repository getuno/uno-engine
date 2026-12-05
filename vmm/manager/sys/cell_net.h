/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm R4 of gap 2.3: the VM's network on the network ring window (cell_net.c; -DCELL_NET).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>

struct virtio_device;

/* Before the guest starts: virtio-net on the window at `hva` (cell_config.net_ring_hva) of VM `vm_id`
 * (`incarnation`) with MAC `mac` (cell_config.guest_mac's bytes; all zero: one made from vm_id). */
bool cell_net_init(uint64_t hva, uint64_t vm_id, uint64_t incarnation, const uint8_t mac[6]);
/* The device is up. */
bool cell_net_active(void);
/* R5: the device for the snapshot's virtio records (NULL: no network). Its sDDF side needs no drain: libvmm
 * copies a frame and answers the guest in the same pass, both ways, so nothing of the guest's is owed. */
struct virtio_device *cell_net_virtio(void);
/* A notification: true if it was the network's channel (served). */
bool cell_net_notified(microkit_channel ch);
/* The fence on pause (docs/RING_CONTRACT_1110.md §4): PAUSE plugs (the header word `plugged` is set, no
 * frame is taken from the guest or given to it), RESUME unplugs; the backend is rung both times. */
void cell_net_plug(bool on);
/* SET_GUEST_ADDR with a MAC: the device shows it (libvmm I1, virtio_net_set_mac). */
void cell_net_set_mac(const uint8_t mac[6]);
/* The V13 filter dropped a frame (`why` = FF_* of v13/frame_filter.h): counted in the window's header. */
void cell_net_dropped(int why);
/* X1_G1_HW day 2 (CELL_WAKE_TRACE): frames from the backend are waiting in rx active (not yet given to the guest). */
bool cell_net_rx_waiting(void);
