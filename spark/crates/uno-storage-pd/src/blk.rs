// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The sDDF block queue protocol, byte-compatible with `include/sddf/blk/queue.h` and
//! `storage_info.h` of sDDF at 1fb88897e84f3634e701c6e4a9fc9fe689ac7fbd:
//!
//! - request ring: `{u32 head, u32 tail, bool plugged, blk_req_t buffers[capacity]}`,
//!   `blk_req_t = {u32 code, u64 io_or_offset, u64 block_number, u16 count, u32 id}` (32 bytes);
//! - response ring: `{u32 head, u32 tail, blk_resp_t buffers[capacity]}`,
//!   `blk_resp_t = {u32 status, u16 success_count, u32 id}` (12 bytes);
//! - free-running `head`/`tail`, slot = index % capacity; the producer writes the slot, then a
//!   release fence, then `tail++`; the consumer reads, release fence, `head++` (sDDF's
//!   `THREAD_MEMORY_RELEASE`). Here head/tail are accessed as atomics (acquire on the other
//!   side's index), which is the same memory layout and at least as strong.
//! - data: `io_or_offset` is an offset into the client's data region (blk_virt translates it to
//!   the driver's I/O address); transfers are `count` blocks of [`BLK_TRANSFER_SIZE`], the
//!   offset 4 KiB-aligned; block numbers are relative to the client's partition.
//!
//! Semantics the Storage PD relies on (checked in the sDDF tree): responses may come in any
//! order; `FLUSH` makes durable what *completed* before it (NVMe FLUSH), so the PD waits for
//! every write's response before sending FLUSH; `BARRIER` is refused by the NVMe driver
//! (`BLK_RESP_ERR_INVALID_PARAM`) and is never used.

use core::sync::atomic::{AtomicU32, Ordering, fence};

pub const BLK_TRANSFER_SIZE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ReqCode {
    Read = 0,
    Write = 1,
    Flush = 2,
    Barrier = 3,
}

impl ReqCode {
    pub fn from_u32(v: u32) -> Option<ReqCode> {
        Some(match v {
            0 => ReqCode::Read,
            1 => ReqCode::Write,
            2 => ReqCode::Flush,
            3 => ReqCode::Barrier,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RespStatus {
    Ok = 0,
    ErrUnspec = 1,
    ErrInvalidParam = 2,
    ErrIo = 3,
    ErrNoDevice = 4,
}

impl RespStatus {
    pub fn from_u32(v: u32) -> RespStatus {
        match v {
            0 => RespStatus::Ok,
            2 => RespStatus::ErrInvalidParam,
            3 => RespStatus::ErrIo,
            4 => RespStatus::ErrNoDevice,
            _ => RespStatus::ErrUnspec,
        }
    }
}

/// `blk_req_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct BlkReq {
    pub code: u32,
    pub io_or_offset: u64,
    pub block_number: u64,
    pub count: u16,
    pub id: u32,
}

/// `blk_resp_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct BlkResp {
    pub status: u32,
    pub success_count: u16,
    pub id: u32,
}

/// Header of `blk_req_queue_t` (the ring follows at offset 16: `blk_req_t` is 8-aligned).
#[repr(C)]
pub struct ReqQueueHeader {
    pub head: AtomicU32,
    pub tail: AtomicU32,
    pub plugged: bool,
}

/// Header of `blk_resp_queue_t` (the ring follows at offset 8).
#[repr(C)]
pub struct RespQueueHeader {
    pub head: AtomicU32,
    pub tail: AtomicU32,
}

pub const REQ_RING_OFFSET: usize = 16;
pub const RESP_RING_OFFSET: usize = 8;

const _: () = assert!(core::mem::size_of::<BlkReq>() == 32);
const _: () = assert!(core::mem::size_of::<BlkResp>() == 12);
const _: () = assert!(core::mem::offset_of!(BlkReq, count) == 24 && core::mem::offset_of!(BlkReq, id) == 28);
const _: () = assert!(core::mem::offset_of!(BlkResp, id) == 8);

/// Bytes a request queue region needs for `capacity` entries.
pub const fn req_queue_size(capacity: u32) -> usize {
    REQ_RING_OFFSET + capacity as usize * core::mem::size_of::<BlkReq>()
}
/// Bytes a response queue region needs for `capacity` entries.
pub const fn resp_queue_size(capacity: u32) -> usize {
    RESP_RING_OFFSET + capacity as usize * core::mem::size_of::<BlkResp>()
}

/// `blk_storage_info_t` (88 bytes, in its own 4 KiB region).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct StorageInfo {
    pub serial_number: [u8; 64],
    pub read_only: bool,
    pub ready: bool,
    pub sector_size: u16,
    /// Optimal block size in 4 KiB units.
    pub block_size: u16,
    pub queue_depth: u16,
    pub cylinders: u16,
    pub heads: u16,
    pub blocks: u16,
    /// Capacity in 4 KiB units.
    pub capacity: u64,
}

const _: () = assert!(core::mem::size_of::<StorageInfo>() == 88);
const _: () = assert!(core::mem::offset_of!(StorageInfo, capacity) == 80);

impl StorageInfo {
    /// `blk_storage_is_ready` + a copy of the rest (acquire on `ready`).
    ///
    /// # Safety
    /// `p` points at a mapped `blk_storage_info_t`.
    pub unsafe fn load(p: *const StorageInfo) -> Option<StorageInfo> {
        let ready = unsafe { (*(core::ptr::addr_of!((*p).ready) as *const core::sync::atomic::AtomicBool)).load(Ordering::Acquire) };
        if !ready {
            return None;
        }
        Some(unsafe { core::ptr::read_volatile(p) })
    }
}

/// One end of an sDDF blk queue pair. The client enqueues requests and dequeues responses; the
/// driver (blk_virt, or the harness's mock driver) the other way round.
#[derive(Clone, Copy)]
pub struct BlkQueue {
    req: *mut u8,
    resp: *mut u8,
    capacity: u32,
}

// The handle is plain pointers into shared memory; the PD is single-threaded.
unsafe impl Send for BlkQueue {}

impl BlkQueue {
    /// # Safety
    /// `req` / `resp` point at regions of at least [`req_queue_size`] / [`resp_queue_size`]
    /// bytes, 8-aligned, shared with the other end, alive as long as the handle.
    pub unsafe fn new(req: *mut u8, resp: *mut u8, capacity: u32) -> BlkQueue {
        assert!(capacity > 0 && req as usize % 8 == 0 && resp as usize % 8 == 0);
        BlkQueue { req, resp, capacity }
    }

    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    fn rq(&self) -> &ReqQueueHeader {
        unsafe { &*(self.req as *const ReqQueueHeader) }
    }
    fn sq(&self) -> &RespQueueHeader {
        unsafe { &*(self.resp as *const RespQueueHeader) }
    }
    fn req_slot(&self, i: u32) -> *mut BlkReq {
        unsafe { (self.req.add(REQ_RING_OFFSET) as *mut BlkReq).add((i % self.capacity) as usize) }
    }
    fn resp_slot(&self, i: u32) -> *mut BlkResp {
        unsafe { (self.resp.add(RESP_RING_OFFSET) as *mut BlkResp).add((i % self.capacity) as usize) }
    }

    pub fn req_len(&self) -> u32 {
        self.rq().tail.load(Ordering::Acquire).wrapping_sub(self.rq().head.load(Ordering::Acquire))
    }
    pub fn resp_len(&self) -> u32 {
        self.sq().tail.load(Ordering::Acquire).wrapping_sub(self.sq().head.load(Ordering::Acquire))
    }
    pub fn req_full(&self) -> bool {
        self.req_len() == self.capacity
    }

    /// Client: `blk_enqueue_req`. `false` when full.
    pub fn enqueue_req(&self, r: BlkReq) -> bool {
        let q = self.rq();
        let tail = q.tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(q.head.load(Ordering::Acquire)) == self.capacity {
            return false;
        }
        unsafe { core::ptr::write_volatile(self.req_slot(tail), r) };
        fence(Ordering::Release);
        q.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Client: `blk_dequeue_resp`.
    pub fn dequeue_resp(&self) -> Option<BlkResp> {
        let q = self.sq();
        let head = q.head.load(Ordering::Relaxed);
        if q.tail.load(Ordering::Acquire) == head {
            return None;
        }
        let r = unsafe { core::ptr::read_volatile(self.resp_slot(head)) };
        fence(Ordering::Release);
        q.head.store(head.wrapping_add(1), Ordering::Release);
        Some(r)
    }

    /// Driver: `blk_dequeue_req` (respects `plugged`).
    pub fn dequeue_req(&self) -> Option<BlkReq> {
        let q = self.rq();
        if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(q.plugged)) } {
            return None;
        }
        let head = q.head.load(Ordering::Relaxed);
        if q.tail.load(Ordering::Acquire) == head {
            return None;
        }
        let r = unsafe { core::ptr::read_volatile(self.req_slot(head)) };
        fence(Ordering::Release);
        q.head.store(head.wrapping_add(1), Ordering::Release);
        Some(r)
    }

    /// Driver: `blk_enqueue_resp`. `false` when full.
    pub fn enqueue_resp(&self, r: BlkResp) -> bool {
        let q = self.sq();
        let tail = q.tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(q.head.load(Ordering::Acquire)) == self.capacity {
            return false;
        }
        unsafe { core::ptr::write_volatile(self.resp_slot(tail), r) };
        fence(Ordering::Release);
        q.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }
}
