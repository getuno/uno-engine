// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `fnd-log`: the channel between the Guardian PD and the Storage PD (M1_SPEC §13.3), two
//! single-producer single-consumer byte rings in shared memory (one each way) plus a Microkit
//! notification each way. Specified in `PROTOCOL.md`.
//!
//! Ring region: a 64-byte header `{u32 head, u32 tail, u32 size, u32 magic "FNDR"}` (head and tail
//! free-running byte counters, `size` a power of two), then `size` bytes of data. A frame is
//! `u32 len · u8 type · payload (len - 1 bytes)`, written contiguously modulo `size` (it may
//! wrap). The producer writes the frame, then a release store of `tail`; the consumer reads after
//! an acquire load of `tail`, then a release store of `head`. A frame is at most `size / 2`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const RING_HEADER: usize = 64;
pub const RING_MAGIC: u32 = u32::from_le_bytes(*b"FNDR");

#[repr(C)]
struct RingHeader {
    head: AtomicU32,
    tail: AtomicU32,
    size: u32,
    magic: u32,
}

/// One end of a byte ring.
pub struct Ring {
    base: *mut u8,
    size: u32,
}

unsafe impl Send for Ring {}

impl Ring {
    /// Formats a ring in `region` (the producer side does this once, before the consumer looks).
    ///
    /// # Safety
    /// `region` is mapped for `RING_HEADER + size` bytes, 8-aligned, shared with the other end.
    pub unsafe fn init(region: *mut u8, size: u32) -> Ring {
        assert!(size.is_power_of_two() && size >= 4096 && region as usize % 8 == 0);
        let h = region as *mut RingHeader;
        unsafe {
            (*h).head.store(0, Ordering::Relaxed);
            (*h).tail.store(0, Ordering::Relaxed);
            core::ptr::addr_of_mut!((*h).size).write_volatile(size);
            core::ptr::addr_of_mut!((*h).magic).write_volatile(RING_MAGIC);
        }
        core::sync::atomic::fence(Ordering::Release);
        Ring { base: region, size }
    }

    /// Attaches to a ring formatted by [`Ring::init`].
    ///
    /// # Safety
    /// As for [`Ring::init`]; the ring was initialised.
    pub unsafe fn attach(region: *mut u8) -> Option<Ring> {
        let h = region as *const RingHeader;
        let (size, magic) = unsafe { (core::ptr::addr_of!((*h).size).read_volatile(), core::ptr::addr_of!((*h).magic).read_volatile()) };
        (magic == RING_MAGIC && size.is_power_of_two()).then_some(Ring { base: region, size })
    }

    fn h(&self) -> &RingHeader {
        unsafe { &*(self.base as *const RingHeader) }
    }

    pub fn max_frame(&self) -> usize {
        self.size as usize / 2
    }

    fn copy_in(&self, at: u32, src: &[u8]) {
        let off = (at % self.size) as usize;
        let first = src.len().min(self.size as usize - off);
        unsafe {
            let d = self.base.add(RING_HEADER);
            core::ptr::copy_nonoverlapping(src.as_ptr(), d.add(off), first);
            core::ptr::copy_nonoverlapping(src.as_ptr().add(first), d, src.len() - first);
        }
    }

    fn copy_out(&self, at: u32, dst: &mut [u8]) {
        let off = (at % self.size) as usize;
        let first = dst.len().min(self.size as usize - off);
        unsafe {
            let s = self.base.add(RING_HEADER);
            core::ptr::copy_nonoverlapping(s.add(off), dst.as_mut_ptr(), first);
            core::ptr::copy_nonoverlapping(s, dst.as_mut_ptr().add(first), dst.len() - first);
        }
    }

    /// Producer: writes one frame (`typ` + `parts`). `false` if there is no room now.
    pub fn send(&self, typ: u8, parts: &[&[u8]]) -> bool {
        let len = 1 + parts.iter().map(|p| p.len()).sum::<usize>();
        assert!(4 + len <= self.max_frame(), "fnd-log frame too large");
        let h = self.h();
        let tail = h.tail.load(Ordering::Relaxed);
        let free = self.size - tail.wrapping_sub(h.head.load(Ordering::Acquire));
        if (4 + len) as u32 > free {
            return false;
        }
        self.copy_in(tail, &(len as u32).to_le_bytes());
        self.copy_in(tail.wrapping_add(4), &[typ]);
        let mut at = tail.wrapping_add(5);
        for p in parts {
            self.copy_in(at, p);
            at = at.wrapping_add(p.len() as u32);
        }
        h.tail.store(at, Ordering::Release);
        true
    }

    /// Room for a frame of `payload` bytes now?
    pub fn has_room(&self, payload: usize) -> bool {
        let h = self.h();
        let used = h.tail.load(Ordering::Relaxed).wrapping_sub(h.head.load(Ordering::Acquire));
        5 + payload <= (self.size - used) as usize
    }

    /// Consumer: the next frame, if any. A malformed length (a confused peer) is an error.
    pub fn recv(&self) -> Result<Option<(u8, Vec<u8>)>, ProtoError> {
        let h = self.h();
        let head = h.head.load(Ordering::Relaxed);
        let avail = h.tail.load(Ordering::Acquire).wrapping_sub(head);
        if avail == 0 {
            return Ok(None);
        }
        if avail < 5 || avail > self.size {
            return Err(ProtoError::Ring);
        }
        let mut lb = [0u8; 4];
        self.copy_out(head, &mut lb);
        let len = u32::from_le_bytes(lb);
        if len == 0 || 4 + len as usize > self.max_frame() || 4 + len > avail {
            return Err(ProtoError::Ring);
        }
        let mut t = [0u8; 1];
        self.copy_out(head.wrapping_add(4), &mut t);
        let mut p = alloc::vec![0u8; len as usize - 1];
        self.copy_out(head.wrapping_add(5), &mut p);
        h.head.store(head.wrapping_add(4 + len), Ordering::Release);
        Ok(Some((t[0], p)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// The ring's indices or a frame length are impossible.
    Ring,
    /// A frame of a known type with a bad payload, or an unknown type.
    Frame(u8),
}

// ---- messages ----

/// Guardian → Storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Down {
    /// Start: the Storage answers with the replay (`SnapBegin`/`SnapData`/`Batch`…/`ReplayEnd`).
    Hello,
    /// One commit, `lsn` = the last batch LSN + 1 (dense; the Guardian numbers them).
    Append { lsn: u64, batch: Vec<u8> },
    /// Answer `Durable` once every batch `<= lsn` is durable.
    Flush { lsn: u64 },
    /// A view snapshot as of batch `upto`, `total` bytes in `CkptData` frames, then `CkptEnd`.
    CkptBegin { upto: u64, total: u64 },
    CkptData { bytes: Vec<u8> },
    CkptEnd { crc32c: u32 },
    /// Batch `lsn` of the journal, read back from the device (the copy keeper's
    /// catch-up from the node's journal instead of a re-seed): answered with `ReadBatch`.
    Read { lsn: u64 },
    /// Up to `max` bytes at `offset` of the view written by the checkpoint as of batch `upto`,
    /// read back from the device (review 11.11, HIGH-1 (d): the copy's seed streamed from the
    /// journal instead of a second copy of the view in the Guardian's heap): answered with
    /// `SnapPiece`.
    ReadSnap { upto: u64, offset: u64, max: u32 },
}

/// What [`Up::ReadBatch`] or [`Up::SnapPiece`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadStatus {
    Found = 0,
    /// Past what is on the device now (not appended, or not written yet).
    NotYet = 1,
    /// Older than every batch the journal still holds (a checkpoint freed it).
    Gone = 2,
}

impl ReadStatus {
    pub fn from_u8(b: u8) -> Option<ReadStatus> {
        Some(match b {
            0 => ReadStatus::Found,
            1 => ReadStatus::NotYet,
            2 => ReadStatus::Gone,
            _ => return None,
        })
    }
}

/// Storage → Guardian.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Up {
    SnapBegin { upto: u64, total: u64 },
    SnapData { bytes: Vec<u8> },
    Batch { lsn: u64, batch: Vec<u8> },
    /// Replay done: the last batch LSN and the durable one (equal after recovery); `max_batch`
    /// the largest batch the journal takes in one record (0: not reported — an older
    /// Storage PD; the payload is then 16 bytes). A larger `Append` fails the Storage for good.
    /// `journal`: the journal ring's bytes (segments × segment size; 0 from a Storage PD before
    /// 11.11) — the guardian bounds its view by it (a checkpoint must fit, `uno-store-log`
    /// FORMAT.md «Room for a checkpoint»).
    ReplayEnd { last: u64, durable: u64, max_batch: u64, journal: u64 },
    /// Every batch `<= lsn` is durable. `want_checkpoint`: the journal grew past its threshold.
    Durable { lsn: u64, want_checkpoint: bool },
    Checkpointed { upto: u64 },
    /// The snapshot as of `upto` was not written: the journal has no room for it (nothing changed on
    /// the device; the tail replays). The Guardian goes on appending (before this frame a
    /// refusal came as a bare `Durable`, and `LinkSink` waited for `Checkpointed` forever).
    CkptRefused { upto: u64 },
    /// The Storage failed (`code`, see PROTOCOL.md) and accepts no more writes.
    Error { code: u16, lsn: u64, msg: Vec<u8> },
    /// The answer to `Read { lsn }`: the batch (`Found`), or why not; `oldest` = the first batch
    /// the journal still holds when `Gone` (0 otherwise). A device error is an `Error` instead.
    ReadBatch { lsn: u64, status: ReadStatus, oldest: u64, batch: Vec<u8> },
    /// The answer to `ReadSnap { upto, offset, .. }`: `Found` with the view's length and its
    /// bytes at `offset` (empty at or past the end; a piece may be shorter than asked — ask again
    /// from where it ends); `NotYet`: inside a checkpoint or the replay, ask again; `Gone`: the
    /// journal no longer holds a snapshot as of `upto` (or the read failed on the device).
    SnapPiece { upto: u64, offset: u64, status: ReadStatus, total: u64, bytes: Vec<u8> },
}

/// The bytes around the view's bytes in [`Up::SnapPiece`]: the frame's length word and type, then
/// `upto`, `offset`, status and `total`.
pub const SNAP_PIECE_FRAME: usize = 4 + 1 + 25;

/// The bytes around a batch in the largest frame that carries one, `Up::ReadBatch`: the frame's
/// length word and type, then LSN, status and oldest. A batch is at most `max_frame()` less this.
pub const READ_BATCH_FRAME: usize = 4 + 1 + 17;

pub const D_HELLO: u8 = 1;
pub const D_APPEND: u8 = 2;
pub const D_FLUSH: u8 = 3;
pub const D_CKPT_BEGIN: u8 = 4;
pub const D_CKPT_DATA: u8 = 5;
pub const D_CKPT_END: u8 = 6;
pub const D_READ: u8 = 7;
pub const D_READ_SNAP: u8 = 8;
pub const U_SNAP_BEGIN: u8 = 0x81;
pub const U_SNAP_DATA: u8 = 0x82;
pub const U_BATCH: u8 = 0x83;
pub const U_REPLAY_END: u8 = 0x84;
pub const U_DURABLE: u8 = 0x85;
pub const U_CHECKPOINTED: u8 = 0x86;
pub const U_ERROR: u8 = 0x87;
pub const U_CKPT_REFUSED: u8 = 0x88;
pub const U_READ_BATCH: u8 = 0x89;
pub const U_SNAP_PIECE: u8 = 0x8A;

/// Error codes of [`Up::Error`].
pub const E_STORAGE_FAILED: u16 = 1;
pub const E_PROTOCOL: u16 = 2;
pub const E_CORRUPT: u16 = 3;
pub const E_FULL: u16 = 4;

fn u64_at(p: &[u8], at: usize) -> Option<u64> {
    p.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

impl Down {
    /// Sends the message; `false` if the ring has no room now (nothing written).
    pub fn send(&self, r: &Ring) -> bool {
        match self {
            Down::Hello => r.send(D_HELLO, &[]),
            Down::Append { lsn, batch } => r.send(D_APPEND, &[&lsn.to_le_bytes(), batch]),
            Down::Flush { lsn } => r.send(D_FLUSH, &[&lsn.to_le_bytes()]),
            Down::CkptBegin { upto, total } => r.send(D_CKPT_BEGIN, &[&upto.to_le_bytes(), &total.to_le_bytes()]),
            Down::CkptData { bytes } => r.send(D_CKPT_DATA, &[bytes]),
            Down::CkptEnd { crc32c } => r.send(D_CKPT_END, &[&crc32c.to_le_bytes()]),
            Down::Read { lsn } => r.send(D_READ, &[&lsn.to_le_bytes()]),
            Down::ReadSnap { upto, offset, max } => r.send(D_READ_SNAP, &[&upto.to_le_bytes(), &offset.to_le_bytes(), &max.to_le_bytes()]),
        }
    }

    pub fn decode(t: u8, p: Vec<u8>) -> Result<Down, ProtoError> {
        let bad = ProtoError::Frame(t);
        Ok(match t {
            D_HELLO if p.is_empty() => Down::Hello,
            D_APPEND if p.len() >= 8 => Down::Append { lsn: u64_at(&p, 0).ok_or(bad)?, batch: p[8..].to_vec() },
            D_FLUSH if p.len() == 8 => Down::Flush { lsn: u64_at(&p, 0).ok_or(bad)? },
            D_CKPT_BEGIN if p.len() == 16 => Down::CkptBegin { upto: u64_at(&p, 0).ok_or(bad)?, total: u64_at(&p, 8).ok_or(bad)? },
            D_CKPT_DATA => Down::CkptData { bytes: p },
            D_CKPT_END if p.len() == 4 => Down::CkptEnd { crc32c: u32::from_le_bytes(p[..4].try_into().unwrap()) },
            D_READ if p.len() == 8 => Down::Read { lsn: u64_at(&p, 0).ok_or(bad)? },
            D_READ_SNAP if p.len() == 20 => Down::ReadSnap { upto: u64_at(&p, 0).ok_or(bad)?, offset: u64_at(&p, 8).ok_or(bad)?, max: u32::from_le_bytes(p[16..20].try_into().unwrap()) },
            _ => return Err(bad),
        })
    }

    pub fn recv(r: &Ring) -> Result<Option<Down>, ProtoError> {
        match r.recv()? {
            Some((t, p)) => Down::decode(t, p).map(Some),
            None => Ok(None),
        }
    }
}

impl Up {
    pub fn send(&self, r: &Ring) -> bool {
        match self {
            Up::SnapBegin { upto, total } => r.send(U_SNAP_BEGIN, &[&upto.to_le_bytes(), &total.to_le_bytes()]),
            Up::SnapData { bytes } => r.send(U_SNAP_DATA, &[bytes]),
            Up::Batch { lsn, batch } => r.send(U_BATCH, &[&lsn.to_le_bytes(), batch]),
            Up::ReplayEnd { last, durable, max_batch, journal } => r.send(U_REPLAY_END, &[&last.to_le_bytes(), &durable.to_le_bytes(), &max_batch.to_le_bytes(), &journal.to_le_bytes()]),
            Up::Durable { lsn, want_checkpoint } => r.send(U_DURABLE, &[&lsn.to_le_bytes(), &[*want_checkpoint as u8]]),
            Up::Checkpointed { upto } => r.send(U_CHECKPOINTED, &[&upto.to_le_bytes()]),
            Up::CkptRefused { upto } => r.send(U_CKPT_REFUSED, &[&upto.to_le_bytes()]),
            Up::Error { code, lsn, msg } => r.send(U_ERROR, &[&code.to_le_bytes(), &lsn.to_le_bytes(), msg]),
            Up::ReadBatch { lsn, status, oldest, batch } => r.send(U_READ_BATCH, &[&lsn.to_le_bytes(), &[*status as u8], &oldest.to_le_bytes(), batch]),
            Up::SnapPiece { upto, offset, status, total, bytes } => r.send(U_SNAP_PIECE, &[&upto.to_le_bytes(), &offset.to_le_bytes(), &[*status as u8], &total.to_le_bytes(), bytes]),
        }
    }

    /// Encoded payload size (for flow control).
    pub fn payload_len(&self) -> usize {
        match self {
            Up::SnapBegin { .. } => 16,
            Up::ReplayEnd { .. } => 32,
            Up::SnapData { bytes } => bytes.len(),
            Up::Batch { batch, .. } => 8 + batch.len(),
            Up::Durable { .. } => 9,
            Up::Checkpointed { .. } | Up::CkptRefused { .. } => 8,
            Up::Error { msg, .. } => 10 + msg.len(),
            Up::ReadBatch { batch, .. } => 17 + batch.len(),
            Up::SnapPiece { bytes, .. } => 25 + bytes.len(),
        }
    }

    pub fn decode(t: u8, p: Vec<u8>) -> Result<Up, ProtoError> {
        let bad = ProtoError::Frame(t);
        Ok(match t {
            U_SNAP_BEGIN if p.len() == 16 => Up::SnapBegin { upto: u64_at(&p, 0).ok_or(bad)?, total: u64_at(&p, 8).ok_or(bad)? },
            U_SNAP_DATA => Up::SnapData { bytes: p },
            U_BATCH if p.len() >= 8 => Up::Batch { lsn: u64_at(&p, 0).ok_or(bad)?, batch: p[8..].to_vec() },
            U_REPLAY_END if matches!(p.len(), 16 | 24 | 32) => Up::ReplayEnd {
                last: u64_at(&p, 0).ok_or(bad)?,
                durable: u64_at(&p, 8).ok_or(bad)?,
                max_batch: u64_at(&p, 16).unwrap_or(0),
                journal: u64_at(&p, 24).unwrap_or(0),
            },
            U_DURABLE if p.len() == 9 => Up::Durable { lsn: u64_at(&p, 0).ok_or(bad)?, want_checkpoint: p[8] != 0 },
            U_CHECKPOINTED if p.len() == 8 => Up::Checkpointed { upto: u64_at(&p, 0).ok_or(bad)? },
            U_CKPT_REFUSED if p.len() == 8 => Up::CkptRefused { upto: u64_at(&p, 0).ok_or(bad)? },
            U_READ_BATCH if p.len() >= 17 => {
                let status = ReadStatus::from_u8(p[8]).ok_or(bad)?;
                Up::ReadBatch { lsn: u64_at(&p, 0).ok_or(bad)?, status, oldest: u64_at(&p, 9).ok_or(bad)?, batch: p[17..].to_vec() }
            }
            U_SNAP_PIECE if p.len() >= 25 => {
                let status = ReadStatus::from_u8(p[16]).ok_or(bad)?;
                Up::SnapPiece { upto: u64_at(&p, 0).ok_or(bad)?, offset: u64_at(&p, 8).ok_or(bad)?, status, total: u64_at(&p, 17).ok_or(bad)?, bytes: p[25..].to_vec() }
            }
            U_ERROR if p.len() >= 10 => Up::Error { code: u16::from_le_bytes([p[0], p[1]]), lsn: u64_at(&p, 2).ok_or(bad)?, msg: p[10..].to_vec() },
            _ => return Err(bad),
        })
    }

    pub fn recv(r: &Ring) -> Result<Option<Up>, ProtoError> {
        match r.recv()? {
            Some((t, p)) => Up::decode(t, p).map(Some),
            None => Ok(None),
        }
    }
}
