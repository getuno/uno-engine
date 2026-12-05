// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! netlog/pktring.h in Rust: a ring of IPv4 packets shared with the netlog PD. Same layout, same
//! distrust: our index is private, the peer's is read once and checked, a packet is copied out
//! before anyone looks at it.

const SLOTS: u32 = 256;
const SLOT: usize = 2048;
const DATA_OFF: usize = 8;
pub const MAX_PKT: usize = 1500;
const MIN_PKT: usize = 20;
const HDR: usize = 0x1000;
const PROD: usize = 0; // struct pkr_hdr: prod at 0, cons at 64
const CONS: usize = 64;

pub struct End {
    base: usize,
    idx: u32,
    pub peer_bad: u64,
}

fn rd(a: usize) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}
fn wr(a: usize, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}

impl End {
    /// The edge starts after netlog may already have queued packets: as pkr_*_resume.
    pub fn producer(base: usize) -> End {
        End { base, idx: rd(base + PROD), peer_bad: 0 }
    }
    pub fn consumer(base: usize) -> End {
        let idx = rd(base + PROD);
        wr(base + CONS, idx);
        End { base, idx, peer_bad: 0 }
    }
    fn slot(&self, i: u32) -> usize {
        self.base + HDR + ((i & (SLOTS - 1)) as usize) * SLOT
    }

    pub fn room(&mut self) -> u32 {
        let used = self.idx.wrapping_sub(rd(self.base + CONS));
        if used > SLOTS {
            self.peer_bad += 1;
            return 0;
        }
        SLOTS - used
    }

    pub fn put(&mut self, p: &[u8], stamp: u32) -> bool {
        if p.len() < MIN_PKT || p.len() > MAX_PKT || self.room() == 0 {
            return false;
        }
        let s = self.slot(self.idx);
        unsafe { core::ptr::copy_nonoverlapping(p.as_ptr(), (s + DATA_OFF) as *mut u8, p.len()) };
        wr(s + 4, stamp);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        wr(s, p.len() as u32);
        self.idx = self.idx.wrapping_add(1);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        wr(self.base + PROD, self.idx);
        true
    }

    /// The next packet into `dst` (MAX_PKT bytes), its length; 0 if the ring is empty.
    pub fn get(&mut self, dst: &mut [u8; MAX_PKT]) -> usize {
        loop {
            let avail = rd(self.base + PROD).wrapping_sub(self.idx);
            if avail == 0 {
                return 0;
            }
            if avail > SLOTS {
                self.peer_bad += 1;
                self.idx = rd(self.base + PROD);
                wr(self.base + CONS, self.idx);
                return 0;
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
            let s = self.slot(self.idx);
            let len = rd(s) as usize;
            let ok = (MIN_PKT..=MAX_PKT).contains(&len);
            if ok {
                unsafe { core::ptr::copy_nonoverlapping((s + DATA_OFF) as *const u8, dst.as_mut_ptr(), len) };
            } else {
                self.peer_bad += 1;
            }
            self.idx = self.idx.wrapping_add(1);
            wr(self.base + CONS, self.idx);
            if ok {
                return len;
            }
        }
    }
}
