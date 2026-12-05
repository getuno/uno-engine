// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Storage PD's side of the sDDF blk queues: request ids, a block allocator over the data
//! region, completions by id (responses come in any order), and [`SddfBlockDevice`] — the
//! [`BlockDevice`] `uno-store-log` runs over.
//!
//! Two ways to use it:
//! - synchronously (recovery at init, checkpoints, the log's own flush of an oversized batch):
//!   [`SddfBlockDevice`] submits, then calls [`BlkPlatform::wait`] until its responses are in.
//!   In the PD `wait` spins (the driver and blk_virt run at higher priority and preempt it);
//!   in the harness it runs the mock driver.
//! - asynchronously (the group-commit hot path, `pd.rs`): submit, return to the event loop,
//!   collect completions when blk_virt notifies.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use uno_store_log::{BLOCK, BlockDevice, DevError};

use crate::blk::{BLK_TRANSFER_SIZE, BlkQueue, BlkReq, BlkResp, ReqCode, RespStatus};

const _: () = assert!(BLOCK == BLK_TRANSFER_SIZE);

/// What the client needs from its surroundings.
pub trait BlkPlatform {
    /// Tell blk_virt there are new requests (`microkit_notify(BLK_CH)`).
    fn notify(&mut self);
    /// A synchronous operation waits for responses: spin / yield in the PD, run the driver in
    /// the harness. Called in a loop until the responses are there.
    fn wait(&mut self);
}

/// The data region: where request payloads live, shared with blk_virt.
pub struct DataRegion {
    base: *mut u8,
    blocks: usize,
}

unsafe impl Send for DataRegion {}

impl DataRegion {
    /// # Safety
    /// `base` is mapped for `size` bytes, 4 KiB-aligned, shared with blk_virt as this client's
    /// data region.
    pub unsafe fn new(base: *mut u8, size: usize) -> DataRegion {
        assert!(base as usize % BLOCK == 0);
        DataRegion { base, blocks: size / BLOCK }
    }
    fn slice(&mut self, block: usize, n: usize) -> &mut [u8] {
        assert!(block + n <= self.blocks);
        unsafe { core::slice::from_raw_parts_mut(self.base.add(block * BLOCK), n * BLOCK) }
    }
}

pub struct BlkClient<P: BlkPlatform> {
    q: BlkQueue,
    data: DataRegion,
    used: Vec<bool>,
    next_id: u32,
    /// Submitted, response not yet taken: id → (first data block, blocks).
    inflight: BTreeMap<u32, (usize, usize)>,
    done: BTreeMap<u32, BlkResp>,
    /// Device (partition) size in blocks.
    capacity: u64,
    /// Largest request in blocks (the NVMe driver's PRP limit: 32 = 128 KiB).
    pub max_blocks: u16,
    pub platform: P,
    notify_pending: bool,
}

/// A request that could not be submitted yet (no data blocks or the queue is full).
#[derive(Debug, PartialEq, Eq)]
pub struct WouldBlock;

impl<P: BlkPlatform> BlkClient<P> {
    pub fn new(q: BlkQueue, data: DataRegion, capacity: u64, platform: P) -> BlkClient<P> {
        let blocks = data.blocks;
        BlkClient {
            q,
            data,
            used: vec![false; blocks],
            next_id: 1,
            inflight: BTreeMap::new(),
            done: BTreeMap::new(),
            capacity,
            max_blocks: 32,
            platform,
            notify_pending: false,
        }
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    fn alloc(&mut self, n: usize) -> Option<usize> {
        if n == 0 {
            return Some(0);
        }
        let mut run = 0;
        for i in 0..self.used.len() {
            run = if self.used[i] { 0 } else { run + 1 };
            if run == n {
                let s = i + 1 - n;
                self.used[s..=i].iter_mut().for_each(|u| *u = true);
                return Some(s);
            }
        }
        None
    }

    fn free(&mut self, s: usize, n: usize) {
        self.used[s..s + n].iter_mut().for_each(|u| *u = false);
    }

    /// Submits one request. For a write, `data` is copied into the data region; for a read the
    /// result is fetched with [`BlkClient::take_read`]. Notifies blk_virt lazily
    /// ([`BlkClient::kick`]).
    pub fn submit(&mut self, code: ReqCode, lba: u64, count: u16, data: Option<&[u8]>) -> Result<u32, WouldBlock> {
        if self.q.req_full() {
            return Err(WouldBlock);
        }
        let n = if code == ReqCode::Flush { 0 } else { count as usize };
        let s = self.alloc(n).ok_or(WouldBlock)?;
        if let Some(d) = data {
            self.data.slice(s, n).copy_from_slice(d);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let ok = self.q.enqueue_req(BlkReq { code: code as u32, io_or_offset: (s * BLOCK) as u64, block_number: lba, count, id });
        debug_assert!(ok);
        self.inflight.insert(id, (s, n));
        self.notify_pending = true;
        Ok(id)
    }

    /// Notifies blk_virt once for everything submitted since the last kick.
    pub fn kick(&mut self) {
        if self.notify_pending {
            self.notify_pending = false;
            self.platform.notify();
        }
    }

    /// Moves every response from the ring to the completion table.
    pub fn poll(&mut self) {
        while let Some(r) = self.q.dequeue_resp() {
            self.done.insert(r.id, r);
        }
    }

    pub fn is_done(&self, id: u32) -> bool {
        self.done.contains_key(&id)
    }

    /// Takes the response of a write/flush, freeing its data blocks.
    pub fn take(&mut self, id: u32) -> Option<BlkResp> {
        let r = self.done.remove(&id)?;
        if let Some((s, n)) = self.inflight.remove(&id) {
            self.free(s, n);
        }
        Some(r)
    }

    /// Takes the response of a read, copying the data out first.
    pub fn take_read(&mut self, id: u32, out: &mut [u8]) -> Option<BlkResp> {
        let r = *self.done.get(&id)?;
        if let Some(&(s, n)) = self.inflight.get(&id) {
            if r.status == RespStatus::Ok as u32 {
                out.copy_from_slice(&self.data.slice(s, n)[..out.len()]);
            }
        }
        self.take(id)
    }

    /// Requests submitted and not yet taken.
    pub fn outstanding(&self) -> usize {
        self.inflight.len()
    }

    /// Waits (synchronously) until every id in `ids` has a response.
    fn wait_all(&mut self, ids: &[u32]) {
        loop {
            self.kick();
            self.poll();
            if ids.iter().all(|i| self.done.contains_key(i)) {
                return;
            }
            self.platform.wait();
        }
    }

    /// Largest request the data region can hold at all (the sync path chunks by this and `max_blocks`).
    pub fn region_blocks(&self) -> usize {
        self.data.blocks
    }

    /// Submits, waiting for room (completions of other requests free data blocks and slots). A request
    /// nothing can ever make room for - bigger than the data region, or no request in flight to
    /// complete - is an error, not a wait: the bench hung here on 22.10 (a 10-block mirror write into a
    /// 9-block data region spun forever).
    fn submit_wait(&mut self, code: ReqCode, lba: u64, count: u16, data: Option<&[u8]>) -> Result<u32, DevError> {
        let n = if code == ReqCode::Flush { 0 } else { count as usize };
        if n > self.data.blocks {
            return Err(DevError::Io);
        }
        loop {
            match self.submit(code, lba, count, data) {
                Ok(id) => return Ok(id),
                Err(WouldBlock) => {
                    if self.inflight.is_empty() {
                        return Err(DevError::Io); // nothing will ever free a slot or a block
                    }
                    self.kick();
                    self.platform.wait();
                    self.poll();
                }
            }
        }
    }
}

fn status(r: &BlkResp, want_blocks: u16) -> Result<(), DevError> {
    match RespStatus::from_u32(r.status) {
        RespStatus::Ok if r.success_count >= want_blocks => Ok(()),
        RespStatus::Ok => Err(DevError::Io),
        RespStatus::ErrInvalidParam => Err(DevError::OutOfRange),
        RespStatus::ErrNoDevice => Err(DevError::Dead),
        _ => Err(DevError::Io),
    }
}

/// `uno-store-log`'s block device over the sDDF queues (synchronous: waits for its responses).
pub struct SddfBlockDevice<P: BlkPlatform> {
    pub client: BlkClient<P>,
    /// Reads started by [`BlockDevice::prefetch`] and not taken yet, in LBA order and contiguous.
    ahead: alloc::collections::VecDeque<AheadPart>,
    /// Blocks reads got from a prefetch (the rest came by a read of their own).
    pub prefetch_served: u64,
}

/// One prefetched request: `n` blocks at `lba`, the first `used` of them already handed to a read.
#[derive(Clone, Copy)]
struct AheadPart {
    id: u32,
    lba: u64,
    n: usize,
    used: usize,
}

impl<P: BlkPlatform> SddfBlockDevice<P> {
    pub fn new(client: BlkClient<P>) -> SddfBlockDevice<P> {
        SddfBlockDevice { client, ahead: alloc::collections::VecDeque::new(), prefetch_served: 0 }
    }

    /// Blocks prefetched and not handed out yet.
    pub fn prefetched(&self) -> usize {
        self.ahead.iter().map(|a| a.n - a.used).sum()
    }

    /// Waits for every prefetched request and drops it (frees its data blocks).
    fn drop_ahead(&mut self) {
        while let Some(a) = self.ahead.pop_front() {
            self.client.wait_all(&[a.id]);
            self.client.take(a.id);
        }
    }

    /// Serves the front of a read from the prefetched requests: the blocks of `buf` from `lba` on
    /// that are there, in order. Returns how many blocks were served; anything not used by this read
    /// is dropped unless it continues right after it.
    fn read_ahead(&mut self, lba: u64, buf: &mut [u8]) -> usize {
        let total = buf.len() / BLOCK;
        let mut at = 0;
        while at < total {
            let Some(&a) = self.ahead.front() else { break };
            if a.lba + a.used as u64 != lba + at as u64 {
                break;
            }
            self.client.wait_all(&[a.id]);
            let r = self.client.done.get(&a.id).copied();
            if r.is_none_or(|r| status(&r, a.n as u16).is_err()) {
                // A failed prefetch: the plain read below asks again and reports what the device says.
                break;
            }
            let k = (a.n - a.used).min(total - at);
            let (s, _) = self.client.inflight[&a.id];
            buf[at * BLOCK..(at + k) * BLOCK].copy_from_slice(self.client.data.slice(s + a.used, k));
            at += k;
            if a.used + k == a.n {
                self.ahead.pop_front();
                self.client.take(a.id);
            } else {
                self.ahead[0].used += k;
            }
        }
        if self.ahead.front().is_some_and(|a| a.lba + a.used as u64 != lba + at as u64) {
            self.drop_ahead();
        }
        at
    }

    fn chunks(&self, len: usize) -> impl Iterator<Item = (usize, usize)> {
        let per = (self.client.max_blocks as usize).min(self.client.region_blocks()).max(1);
        let blocks = len / BLOCK;
        (0..blocks.div_ceil(per)).map(move |i| (i * per, (blocks - i * per).min(per)))
    }

    /// A transfer in chunks through a data region that may be smaller than the transfer: chunks are
    /// submitted while there is room; when there is none, the oldest chunk in flight is waited for and
    /// taken (which frees its blocks) before the next one goes. Submitting everything first and taking
    /// afterwards - the first version - spun forever as soon as a transfer was bigger than the region:
    /// blocks are freed only by `take`, so the later chunks waited for room that never came (pdbench,
    /// seed 2: a 34-block segment scan through a 9-block region).
    fn transfer(&mut self, code: ReqCode, lba: u64, buf_len: usize, mut data: impl FnMut(&mut BlkClient<P>, u32, usize, usize, Option<&BlkResp>) -> Result<(), DevError>, src: Option<&[u8]>) -> Result<(), DevError> {
        check(self.client.capacity, lba, buf_len)?;
        let parts: Vec<_> = self.chunks(buf_len).collect();
        let mut pending: alloc::collections::VecDeque<(u32, usize, usize)> = alloc::collections::VecDeque::new();
        let mut res = Ok(());
        let mut finish = |c: &mut BlkClient<P>, id: u32, b: usize, n: usize, res: &mut Result<(), DevError>| -> Result<(), DevError> {
            c.wait_all(&[id]);
            let r = c.done.get(&id).copied().ok_or(DevError::Io)?;
            data(c, id, b, n, Some(&r))?;
            if res.is_ok() {
                *res = status(&r, n as u16);
                #[cfg(feature = "std")]
                if res.is_err() && std::env::var_os("PDBENCH_TRACE").is_some() {
                    std::eprintln!("[blk client] chunk {:?} lba={} b={} n={} -> status {} count {} => {:?}", code, lba + b as u64, b, n, r.status, r.success_count, res);
                }
            }
            Ok(())
        };
        for &(b, n) in &parts {
            if n > self.client.data.blocks {
                return Err(DevError::Io);
            }
            loop {
                let d = src.map(|s| &s[b * BLOCK..(b + n) * BLOCK]);
                match self.client.submit(code, lba + b as u64, n as u16, d) {
                    Ok(id) => {
                        pending.push_back((id, b, n));
                        break;
                    }
                    Err(WouldBlock) => {
                        let Some((id, pb, pn)) = pending.pop_front() else {
                            return Err(DevError::Io); // nothing in flight could ever make room
                        };
                        finish(&mut self.client, id, pb, pn, &mut res)?;
                    }
                }
            }
        }
        while let Some((id, pb, pn)) = pending.pop_front() {
            finish(&mut self.client, id, pb, pn, &mut res)?;
        }
        res
    }

}

fn check(blocks: u64, lba: u64, len: usize) -> Result<(), DevError> {
    if len % BLOCK != 0 || lba.checked_add((len / BLOCK) as u64).is_none_or(|e| e > blocks) {
        return Err(DevError::OutOfRange);
    }
    Ok(())
}

impl<P: BlkPlatform> BlockDevice for SddfBlockDevice<P> {
    fn blocks(&self) -> u64 {
        self.client.capacity
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        check(self.client.capacity, lba, buf.len())?;
        let done = if self.ahead.is_empty() { 0 } else { self.read_ahead(lba, buf) };
        self.prefetch_served += done as u64;
        let buf = &mut buf[done * BLOCK..];
        if buf.is_empty() {
            return Ok(());
        }
        // The rest is read on its own; what is still prefetched (a failed prefetch) would only hold
        // data blocks the read needs.
        self.drop_ahead();
        let len = buf.len();
        self.transfer(ReqCode::Read, lba + done as u64, len, |c, id, b, n, _| c.take_read(id, &mut buf[b * BLOCK..(b + n) * BLOCK]).map(|_| ()).ok_or(DevError::Io), None)
    }

    /// Starts reading `blocks` at `lba` (up to the data region less one request, at least half of it:
    /// the rest stays for a read of its own), in requests of `max_blocks`, without waiting. What is already
    /// prefetched there stays; a prefetch elsewhere is dropped first. `blocks == 0`: drop it all.
    fn prefetch(&mut self, lba: u64, blocks: u64) {
        let end = self.ahead.back().map(|a| a.lba + a.n as u64);
        let next = self.ahead.front().map(|a| a.lba + a.used as u64);
        if blocks == 0 || next.is_some_and(|n| n > lba) || end.is_some_and(|e| e < lba) {
            self.drop_ahead();
        }
        if blocks == 0 || lba.checked_add(blocks).is_none_or(|e| e > self.client.capacity) {
            return;
        }
        let per = (self.client.max_blocks as usize).min(self.client.region_blocks()).max(1);
        let region = self.client.region_blocks();
        let cap = region.saturating_sub(per).max(region / 2);
        let mut at = self.ahead.back().map(|a| a.lba + a.n as u64).unwrap_or(lba).max(lba);
        while at < lba + blocks && self.prefetched() < cap {
            let n = ((lba + blocks - at) as usize).min(per).min(cap - self.prefetched());
            match self.client.submit(ReqCode::Read, at, n as u16, None) {
                Ok(id) => self.ahead.push_back(AheadPart { id, lba: at, n, used: 0 }),
                Err(WouldBlock) => break,
            }
            at += n as u64;
        }
        self.client.kick();
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        self.drop_ahead();
        self.transfer(ReqCode::Write, lba, buf.len(), |c, id, _, _, _| c.take(id).map(|_| ()).ok_or(DevError::Io), Some(buf))
    }

    /// FLUSH covers writes that completed before it: every write above waited for its response.
    fn flush(&mut self) -> Result<(), DevError> {
        self.drop_ahead();
        let id = self.client.submit_wait(ReqCode::Flush, 0, 0, None)?;
        self.client.wait_all(&[id]);
        let r = self.client.take(id).ok_or(DevError::Io)?;
        status(&r, 0)
    }
}
