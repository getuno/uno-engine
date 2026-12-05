// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! NVMe (docs/NVME_STAND.md): the sDDF block protocol towards the stand's NVMe driver PD (sDDF's
//! drivers/blk/nvme with m1v/patches/sddf/0001), the manager in the place of sDDF's blk virtualiser
//! as the driver's only client. meta.py maps the driver's storage_info page (read-only here), its
//! request and response queues and a data window of the manager whose physical address is what a
//! request carries in io_or_offset (the driver's DMA goes straight there).
//!
//! Layout as sddf/blk/queue.h and storage_info.h (the words of manager/ring's `BLK_*`/`INFO_*` for
//! the guest-facing ring are the same): a request is 32 bytes (code u32 at 0, io_or_offset u64 at
//! 8, block u64 at 16, count u16 at 24, id u32 at 28), a response 12 (status u32 at 0,
//! success_count u16 at 4, id u32 at 8). The request queue is head, tail, plugged (u32 each) and
//! its entries from byte 16; the response queue head, tail and its entries from byte 8. An entry
//! goes to `entries[tail % capacity]`, then a release fence, then tail + 1; the counters wrap, head
//! != tail means an entry is there. Blocks are `BLOCK` bytes (BLK_TRANSFER_SIZE), whatever the
//! disk's sector.
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{fence, Ordering};

use crate::backend::MK_BASE_NTFN;
use crate::cfg::{MgrConfig, NO_CHANNEL};
use crate::k;

pub const REQ_READ: u32 = 0;
pub const REQ_WRITE: u32 = 1;
pub const REQ_FLUSH: u32 = 2;
pub const RESP_OK: u32 = 0;
/// BLK_TRANSFER_SIZE: the unit of `block`, `count` and `Info::capacity`.
pub const BLOCK: u64 = 4096;

const REQ_SIZE: u64 = 32;
const RESP_SIZE: u64 = 12;
const REQ_ENTRIES: u64 = 16;
const RESP_ENTRIES: u64 = 8;
const Q_HEAD: u64 = 0;
const Q_TAIL: u64 = 4;

/// What the driver wrote into storage_info (blk_storage_info_t).
#[derive(Clone, Copy)]
pub struct Info {
    pub serial: [u8; 64],
    pub read_only: bool,
    pub ready: bool,
    /// The disk's sector, bytes.
    pub sector_size: u16,
    /// The disk's block, in units of `BLOCK`.
    pub block_size: u16,
    pub queue_depth: u16,
    /// Blocks of `BLOCK` bytes.
    pub capacity: u64,
    /// The model (NVMe Identify Controller MN, trimmed, NUL-padded) the driver of m1v/patches/sddf/0002 puts after
    /// sDDF's struct at `MODEL_OFF`; all zeros from a driver without it.
    pub model: [u8; MODEL_LEN],
}

/// Where m1v/patches/sddf/0002 (NVME_STORAGE_INFO_MODEL) puts the model in the storage_info page, and its room.
const MODEL_OFF: u64 = 0x100;
const MODEL_LEN: usize = 41;

impl Info {
    /// The serial without its padding (NUL, spaces), as text; "?" when it is not.
    pub fn serial_str(&self) -> &str {
        let end = self.serial.iter().rposition(|&b| b != 0 && b != b' ').map_or(0, |i| i + 1);
        core::str::from_utf8(&self.serial[..end]).unwrap_or("?")
    }

    /// The model as text without its padding; "" when the driver gave none or it is not printable ASCII.
    pub fn model_str(&self) -> &str {
        let end = self.model.iter().position(|&b| b == 0).unwrap_or(MODEL_LEN - 1);
        let m = &self.model[..end];
        let m = &m[..m.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1)];
        if m.iter().all(|&b| (0x20..0x7f).contains(&b)) {
            core::str::from_utf8(m).unwrap_or("")
        } else {
            ""
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resp {
    pub id: u32,
    pub status: u32,
    pub success_count: u16,
}

pub struct Blk {
    info: u64,
    req: u64,
    resp: u64,
    cap: u32,
    data: u64,
    data_paddr: u64,
    pub data_size: u64,
    /// The manager's channel to the driver (its notification bit is `1 << ch`).
    pub ch: u64,
    next_id: u32,
    /// Requests enqueued and not yet answered (the request queue holds `cap` at most).
    in_flight: u32,
}

impl Blk {
    /// The client of the configuration's block driver; `None` when the stand has none.
    pub fn new(c: &MgrConfig) -> Option<Blk> {
        (c.blk_ch != NO_CHANNEL).then_some(Blk {
            info: c.blk_info_vaddr,
            req: c.blk_req_vaddr,
            resp: c.blk_resp_vaddr,
            cap: c.blk_queue_cap as u32,
            data: c.blk_data_vaddr,
            data_paddr: c.blk_data_paddr,
            data_size: c.blk_data_size,
            ch: c.blk_ch,
            next_id: 1,
            in_flight: 0,
        })
    }

    fn u8_at(&self, base: u64, off: u64) -> u8 {
        // SAFETY: base is one of the pages meta.py mapped into the manager, off within it (callers)
        unsafe { read_volatile((base + off) as *const u8) }
    }
    fn u16_at(&self, base: u64, off: u64) -> u16 {
        // SAFETY: as u8_at; the offsets are the structure's, 2-aligned
        unsafe { read_volatile((base + off) as *const u16) }
    }
    fn u32_at(&self, base: u64, off: u64) -> u32 {
        // SAFETY: as u8_at; 4-aligned
        unsafe { read_volatile((base + off) as *const u32) }
    }
    fn u64_at(&self, base: u64, off: u64) -> u64 {
        // SAFETY: as u8_at; 8-aligned
        unsafe { read_volatile((base + off) as *const u64) }
    }
    fn put_u32(&self, base: u64, off: u64, v: u32) {
        // SAFETY: base is a page mapped read-write (the queues, the data window), off within it
        unsafe { write_volatile((base + off) as *mut u32, v) }
    }
    fn put_u64(&self, base: u64, off: u64, v: u64) {
        // SAFETY: as put_u32
        unsafe { write_volatile((base + off) as *mut u64, v) }
    }
    fn put_u16(&self, base: u64, off: u64, v: u16) {
        // SAFETY: as put_u32
        unsafe { write_volatile((base + off) as *mut u16, v) }
    }

    pub fn ready(&self) -> bool {
        fence(Ordering::Acquire);
        self.u8_at(self.info, 65) != 0
    }

    pub fn info(&self) -> Info {
        fence(Ordering::Acquire);
        let mut serial = [0u8; 64];
        for (i, b) in serial.iter_mut().enumerate() {
            *b = self.u8_at(self.info, i as u64);
        }
        Info {
            serial,
            read_only: self.u8_at(self.info, 64) != 0,
            ready: self.u8_at(self.info, 65) != 0,
            sector_size: self.u16_at(self.info, 66),
            block_size: self.u16_at(self.info, 68),
            queue_depth: self.u16_at(self.info, 70),
            capacity: self.u64_at(self.info, 80),
            model: core::array::from_fn(|i| self.u8_at(self.info, MODEL_OFF + i as u64)),
        }
    }

    /// Requests in the queue the driver has not answered.
    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// One request: `code` for `count` blocks from `block`, the data at `off` of the window. Its id,
    /// or `None` when the queue is full or the transfer does not fit the window. The driver is
    /// notified; its answer comes by `response` after its notification.
    pub fn request(&mut self, code: u32, off: u64, block: u64, count: u16) -> Option<u32> {
        let len = u64::from(count) * BLOCK;
        if code != REQ_FLUSH && (off % BLOCK != 0 || off.checked_add(len)? > self.data_size || count == 0) {
            return None;
        }
        let head = self.u32_at(self.req, Q_HEAD);
        let tail = self.u32_at(self.req, Q_TAIL);
        if tail.wrapping_sub(head) >= self.cap {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let e = REQ_ENTRIES + u64::from(tail % self.cap) * REQ_SIZE;
        self.put_u32(self.req, e, code);
        self.put_u64(self.req, e + 8, if code == REQ_FLUSH { 0 } else { self.data_paddr + off });
        self.put_u64(self.req, e + 16, block);
        self.put_u16(self.req, e + 24, count);
        self.put_u32(self.req, e + 28, id);
        fence(Ordering::Release);
        self.put_u32(self.req, Q_TAIL, tail.wrapping_add(1));
        self.in_flight += 1;
        k::signal(MK_BASE_NTFN + self.ch);
        Some(id)
    }

    /// The next answer, if the driver has put one.
    pub fn response(&mut self) -> Option<Resp> {
        let head = self.u32_at(self.resp, Q_HEAD);
        let tail = self.u32_at(self.resp, Q_TAIL);
        if head == tail {
            return None;
        }
        fence(Ordering::Acquire);
        let e = RESP_ENTRIES + u64::from(head % self.cap) * RESP_SIZE;
        let r = Resp { status: self.u32_at(self.resp, e), success_count: self.u16_at(self.resp, e + 4), id: self.u32_at(self.resp, e + 8) };
        fence(Ordering::Release);
        self.put_u32(self.resp, Q_HEAD, head.wrapping_add(1));
        self.in_flight = self.in_flight.saturating_sub(1);
        Some(r)
    }

    /// Writes `f(i)` into bytes `off..off+len` of the window.
    pub fn fill(&self, off: u64, len: u64, f: impl Fn(u64) -> u8) {
        assert!(off.checked_add(len).is_some_and(|e| e <= self.data_size));
        for i in 0..len {
            // SAFETY: within the window (checked above)
            unsafe { write_volatile((self.data + off + i) as *mut u8, f(i)) }
        }
    }

    /// `bytes` into the window at `off`.
    pub fn put(&self, off: u64, bytes: &[u8]) {
        assert!(off.checked_add(bytes.len() as u64).is_some_and(|e| e <= self.data_size));
        for (i, &v) in bytes.iter().enumerate() {
            // SAFETY: within the window (checked above)
            unsafe { write_volatile((self.data + off + i as u64) as *mut u8, v) }
        }
    }

    /// The window's bytes at `off` into `out`.
    pub fn get(&self, off: u64, out: &mut [u8]) {
        assert!(off.checked_add(out.len() as u64).is_some_and(|e| e <= self.data_size));
        fence(Ordering::Acquire);
        for (i, v) in out.iter_mut().enumerate() {
            *v = self.u8_at(self.data, off + i as u64);
        }
    }

    /// The first byte of `off..off+len` of the window that is not `f(i)`.
    pub fn mismatch(&self, off: u64, len: u64, f: impl Fn(u64) -> u8) -> Option<u64> {
        assert!(off.checked_add(len).is_some_and(|e| e <= self.data_size));
        fence(Ordering::Acquire);
        (0..len).find(|&i| self.u8_at(self.data, off + i) != f(i))
    }
}
