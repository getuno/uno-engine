/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * kbd_ring.h — the keyboard PD's events for the VM manager (docs/INSTALLER_KEYBOARD.md step 2): one 4 KiB page,
 * the PD (usb/kbd_pd.c) writes, the manager (manager/sel4/mgr/src/kbd.rs, the same layout) reads.
 *
 *   0   u32 magic   KBD_RING_MAGIC ("KBD1"), written by the PD at init
 *   4   u32 head    events written (the PD; monotonic, wraps)
 *   8   u32 tail    events read (the manager)
 *   12  u32 kbds    keyboards attached now (the manager's "connect a keyboard")
 *   16  KBD_RING_N events of 16 bytes
 *
 * Writing: ev[head % N] = e; release fence; head + 1. When head - tail would exceed N the oldest events are lost
 * (the PD counts them in its log); the manager reads from max(tail, head - N).
 */
#pragma once

#include <stdint.h>

#define KBD_RING_MAGIC 0x3144424bu /* "KBD1" little-endian */
#define KBD_RING_N 255u
#define KBD_RING_SIZE 0x1000u

/* kind: the hid_kbd_event_kind_t values (usb/hid_kbd.h) */
typedef struct kbd_ring_event {
    uint8_t kind;
    uint8_t kbd;
    uint8_t usage;
    uint8_t modifiers;
    uint8_t pressed;
    uint8_t caps_lock;
    uint8_t ascii;
    uint8_t rsvd;
    uint64_t t_ns;
} kbd_ring_event_t;

typedef struct kbd_ring {
    uint32_t magic;
    uint32_t head;
    uint32_t tail;
    uint32_t kbds;
    kbd_ring_event_t ev[KBD_RING_N];
} kbd_ring_t;

_Static_assert(sizeof(kbd_ring_event_t) == 16, "kbd_ring_event_t is 16 bytes (kbd.rs)");
_Static_assert(sizeof(kbd_ring_t) == KBD_RING_SIZE, "kbd_ring_t is one page (kbd.rs)");
