/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* uno-vmm D1: what the VMM core (client_vmm.c) and the D1 devices (devices.c) share. */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>
#include "../s1/snapshot.h" /* struct s1_ext_rec (U1) */

struct virtio_device;

struct d1_stats {
    uint64_t boots, poweroffs, reboots, resets, last_reset_ms;
};
extern struct d1_stats d1_stats;

/* The D1 devices (vsock, virtio-mem, ...): created once at start */
bool d1_devices_init(void);
/* Machine reset (reboot, power-off): the devices as at power-on; the VCPU is stopped */
void d1_devices_reset(void);
void d1_devices_print_stats(void);
/* Ctrl-] + c on the console, for the D1 devices; false: not theirs. A command may take the rest
 * of the line as its argument: then the VMM passes every character to d1_command_line_char()
 * while d1_command_line_active(), up to and including the '\n'. */
bool d1_command(char c);
bool d1_command_line_active(void);
void d1_command_line_char(char c);
/* I1 (docs/CLONE_IDENTITY.md §6): ask the guest agent over vsock for a new identity — `mask` and `mac` as
 * RESTORE's identity_mask / guest_mac (UNO_CTL §5.5), `vmm_applied` the bits the VMM applied itself before
 * calling (UNO_IDENTITY_MAC after s1_set_guest_mac). Call after the guest runs again (the vsock driver must
 * serve its queues). Ends with one "UNO_ID DONE code=… applied=…" line (identity_args.h: the code's rule).
 * false: bad arguments or an identity change is already under way. */
bool d1_identity_start(uint32_t mask, const uint8_t mac[6], uint32_t vmm_applied);
/* UXI2 (CLONE_IDENTITY §6.4, the cell VMM after a FORK): the same with mask bit 4 allowed — a static IPv4 address
 * ip4/prefix (network order) the agent sets after the MAC; rule uno_identity_args2_ok (identity_args.h) */
bool d1_identity_start2(uint32_t mask, const uint8_t mac[6], const uint8_t ip4[4], uint8_t prefix,
                        uint32_t vmm_applied);
/* CLONE_IDENTITY §6.4: when set (NULL: nobody listens), called once at the end of every identity session the two calls
 * above started (true returned), right after its UNO_ID DONE line, with that line's code and applied bits. The seL4
 * cell VMM sets it: VMM_REPORT_IDENTITY_DONE to the manager (manager/sys/cell.h). */
extern void (*d1_identity_done)(uint16_t code, uint32_t applied);
/* A notification on a channel the core does not know; false: not theirs either */
bool d1_notified(microkit_channel ch);
/* uno-vmm U1 (docs/U1_UNIFIED_VMM.md): the D1 devices in a memory snapshot. The virtio devices (vsock, mem, rng if
 * offered) for s1_vmm_devices.virtio after console/blk/net, in a fixed order; the records S1_REC_VSOCK and
 * S1_REC_VIRTIO_MEM (libvmm d1/0004) for s1_vmm_devices.ext. Both return how many were written. */
int d1_virtio_devices(struct virtio_device **out, int max);
int d1_snapshot_records(struct s1_ext_rec *out, int max);
/* U1: the vsock device has no TRANSPORT_RESET event waiting for the guest (after a restore the guest resets its
 * connected sockets when it gets the event: a connection the VMM opens before that would be reset with them) */
bool d1_vsock_quiet(void);
/* U1: for s1_hotplug.plugged — block b of the hot-plug region is mapped into the guest */
bool d1_hotplug_plugged(uint32_t block);
/* End of every event while the guest runs */
void d1_after_event(void);
