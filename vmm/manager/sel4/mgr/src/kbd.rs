// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The installer's keyboard (docs/INSTALLER_KEYBOARD.md step 4): the event page the keyboard PD writes (usb/kbd_pd.c,
//! layout usb/kbd_ring.h — the constants below are checked against it by scripts/m1/check-consts.py), read here.
//!
//!   0 magic u32, 4 head u32 (the PD's count of events), 8 tail u32 (ours), 12 kbds u32 (keyboards attached),
//!   16 KBD_RING_N events of 16 bytes: kind, kbd, usage, modifiers, pressed, caps_lock, ascii, rsvd; t_ns u64.
//!
//! The PD stores an event, then (release) head + 1; we read head (acquire), the events from tail, then store tail.
//! Events the PD overwrote before we read them (head - tail > N) are skipped.
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use crate::cfg::{MgrConfig, NO_CHANNEL};

pub const KBD_RING_MAGIC: u32 = 0x3144_424b;
pub const KBD_RING_N: u32 = 255;
pub const KBD_RING_SIZE: u32 = 0x1000;
/// hid_kbd_event_kind_t HID_KBD_KEY (usb/hid_kbd.h)
const KIND_KEY: u8 = 3;
const OFF_MAGIC: u64 = 0;
const OFF_HEAD: u64 = 4;
const OFF_TAIL: u64 = 8;
const OFF_KBDS: u64 = 12;
const OFF_EV: u64 = 16;
const EV_SIZE: u64 = 16;
const _: () = assert!(OFF_EV + EV_SIZE * KBD_RING_N as u64 == KBD_RING_SIZE as u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub usage: u8,
    pub modifiers: u8,
    pub ascii: u8,
}

pub struct Kbd {
    ring: u64,
    /// The manager's channel to the keyboard PD (its notification bit is `1 << ch`).
    pub ch: u64,
}

impl Kbd {
    /// The keyboard of this system, if it has one (meta.py --kbd); `None`: the stand without a keyboard.
    pub fn new(c: &MgrConfig) -> Option<Kbd> {
        (c.kbd_ch != NO_CHANNEL && c.kbd_ring_vaddr != 0).then_some(Kbd { ring: c.kbd_ring_vaddr, ch: c.kbd_ch })
    }

    fn u32_at(&self, off: u64) -> u32 {
        // SAFETY: `ring` is the page meta.py maps rw at kbd_ring_vaddr (cfg.rs checks it is page-aligned); every
        // offset used is inside it and 4-aligned.
        unsafe { read_volatile((self.ring + off) as *const u32) }
    }

    /// The PD is up (it wrote the magic).
    pub fn ready(&self) -> bool {
        self.u32_at(OFF_MAGIC) == KBD_RING_MAGIC
    }

    /// Keyboards attached now (0 until the PD is up).
    pub fn keyboards(&self) -> u32 {
        if self.ready() {
            self.u32_at(OFF_KBDS)
        } else {
            0
        }
    }

    /// Forget whatever was typed before the question.
    pub fn drain(&mut self) {
        while self.next().is_some() {}
    }

    /// The next key press, oldest first.
    pub fn next(&mut self) -> Option<Key> {
        if !self.ready() {
            return None;
        }
        loop {
            let head = self.u32_at(OFF_HEAD);
            fence(Ordering::Acquire);
            let mut tail = self.u32_at(OFF_TAIL);
            if head == tail {
                return None;
            }
            if head.wrapping_sub(tail) > KBD_RING_N {
                tail = head.wrapping_sub(KBD_RING_N);
            }
            let e = self.ring + OFF_EV + u64::from(tail % KBD_RING_N) * EV_SIZE;
            // SAFETY: inside the page (tail % N < N), 8-aligned
            let w = unsafe { read_volatile(e as *const u64) };
            fence(Ordering::Release);
            // SAFETY: as u32_at
            unsafe { write_volatile((self.ring + OFF_TAIL) as *mut u32, tail.wrapping_add(1)) };
            let b = w.to_le_bytes();
            // kind, kbd, usage, modifiers, pressed, caps_lock, ascii
            if b[0] == KIND_KEY && b[4] != 0 {
                return Some(Key { usage: b[2], modifiers: b[3], ascii: b[6] });
            }
        }
    }
}
