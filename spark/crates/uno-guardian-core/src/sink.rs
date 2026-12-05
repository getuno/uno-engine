// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Where committed batches go to become durable (M1_SPEC §13.3–13.5, §15).
//!
//! The guardian keeps its spaces in memory ([`crate::MemStore`]); every commit is one encoded
//! [`crate::Batch`] (format: [`crate::batch`]) handed to a [`JournalSink`]:
//! - host N — a file in the state directory (`uno-foundation-serve`, later `uno-store-log`);
//! - the guardian PD — the Storage PD over the `fnd-log` rings (`APPEND` / `DURABLE{lsn}`);
//! - host S — KV of the gateway (later; today host S runs the commit protocol over KV directly).
//!
//! Contract:
//! - [`JournalSink::append`] takes one batch and returns its LSN: 1, 2, 3, … strictly increasing
//!   without gaps, continuing after the last replayed batch. The batch need not be durable yet.
//!   The guardian calls it under its store lock, so appends never race each other.
//! - [`JournalSink::flush`] returns when every batch up to `lsn` is durable (fsync / NVMe FLUSH
//!   / `REPL_ACK`). It may be called from several threads at once and concurrently with
//!   `append`: an implementation should return at once if `lsn` is already durable, and let one
//!   flush cover every batch appended before it started (group commit — many commits, one
//!   FLUSH). An error is final: the guardian stops accepting writes (`503 storage_failed`).
//! - [`JournalSink::snapshot`] (once, at start, before `replay`): the newest durable view
//!   snapshot `(upto, bytes)`, if the sink keeps checkpoints. [`JournalSink::replay`] then yields
//!   only the batches after `upto` — together: "the latest snapshot, then the batches after it".
//! - [`JournalSink::checkpoint`]`(snapshot, upto)`: the store's view after batch `upto` (encoded
//!   by [`crate::MemStore`]); once it returns, the snapshot and everything appended before the
//!   call are durable and the sink may drop what only an older replay needed (`uno-store-log`
//!   reuses its segments). [`JournalSink::wants_checkpoint`] — the sink's policy (bytes or
//!   batches since the last one); `MemStore` asks it after each `sync` and checkpoints itself.
//!   Sinks without checkpoints keep the defaults (never asked, no snapshot).
//! - Streamed forms (the guardian PD's heap previously held 3–4 copies of its view at a
//!   checkpoint): a sink that says [`JournalSink::streams_checkpoints`] gets
//!   [`JournalSink::checkpoint_stream`] — the view encoded straight into the sink in pieces,
//!   under the store lock, never whole in memory — and [`JournalSink::snapshot_stream`] hands the
//!   snapshot back in pieces at start (the store decodes them as they come). The defaults go
//!   through the whole-buffer forms, so a sink only implements what it can do better.
//! - [`JournalSink::replay`] yields the durable batches oldest first, once, at start (before any
//!   append). A torn or unconfirmed tail is the sink's to cut off: replay must end at the last
//!   batch that was durable, never yield half a batch.
//!
//! The guardian answers a request only after `flush` covered everything the answer depends on
//! (§12 visibility rule): an op after its own batch, a read after every batch it could see.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::store::StoreResult;

/// Log sequence number of a batch in a sink. 0 = none.
pub type Lsn = u64;

/// Batches in replay order: `(lsn, encoded batch)`.
pub type Replay<'a> = Box<dyn Iterator<Item = StoreResult<(Lsn, Vec<u8>)>> + 'a>;

/// A snapshot handed over in pieces (a streamed checkpoint): its length is known before the
/// first byte, the bytes are produced on demand.
pub trait SnapSource {
    /// The snapshot's length in bytes.
    fn len(&self) -> u64;
    /// Hands the whole snapshot to `out`, in order, in pieces of any size. An error from `out`
    /// stops it and is returned.
    fn write_to(&self, out: &mut dyn FnMut(&[u8]) -> StoreResult<()>) -> StoreResult<()>;
}

/// A snapshot already in one buffer.
pub struct SnapBytes<'a>(pub &'a [u8]);

impl SnapSource for SnapBytes<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn write_to(&self, out: &mut dyn FnMut(&[u8]) -> StoreResult<()>) -> StoreResult<()> {
        out(self.0)
    }
}

/// Collects a [`SnapSource`] into one buffer (sinks that write snapshots whole).
pub fn snap_to_vec(snap: &dyn SnapSource) -> StoreResult<Vec<u8>> {
    let mut buf = Vec::with_capacity(snap.len() as usize);
    snap.write_to(&mut |b| {
        buf.extend_from_slice(b);
        Ok(())
    })?;
    Ok(buf)
}

/// A batch of the journal read back by its LSN ([`JournalSink::read_batch`]: the copy keeper's
/// catch-up from the node's own journal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalRead {
    /// The encoded batch.
    Found(Vec<u8>),
    /// Not on the device yet (not appended, or not written yet): ask again later.
    NotYet,
    /// Older than every batch the journal still holds (a checkpoint freed it); `oldest`: the
    /// first one it holds (0: not known).
    Gone { oldest: Lsn },
    /// This sink cannot read its journal back.
    Unsupported,
}

/// A piece of a snapshot this sink wrote, read back ([`JournalSink::read_snapshot`]: the copy's
/// seed streamed from the journal, review 11.11 HIGH-1 (d)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotRead {
    /// The snapshot's bytes at the offset asked (at most `max`; empty at or past its end) and
    /// its whole length.
    Found { total: u64, data: Vec<u8> },
    /// The journal is busy (a checkpoint being written): ask again later.
    NotYet,
    /// The journal no longer holds a snapshot as of that batch (newer checkpoints replaced it).
    Gone,
    /// This sink cannot read its snapshots back.
    Unsupported,
}

pub trait JournalSink {
    /// Appends one encoded batch ([`crate::batch`]); returns its LSN (not durable yet).
    fn append(&self, batch: &[u8]) -> StoreResult<Lsn>;
    /// Returns when every batch up to and including `lsn` is durable.
    fn flush(&self, lsn: Lsn) -> StoreResult<()>;
    /// The largest batch (encoded bytes) this sink can make durable, if it has a bound (the
    /// Storage PD: one record of its journal, one frame of its ring). The store refuses a larger
    /// one before handing it over (`413 too_large`, nothing written, the store stays open): handed
    /// over, it would fail the device path, and that is final (a 100 KiB
    /// KV value stopped every write of the node).
    /// Batch `lsn` of the durable journal, read back (default: [`JournalRead::Unsupported`]).
    fn read_batch(&self, _lsn: Lsn) -> StoreResult<JournalRead> {
        Ok(JournalRead::Unsupported)
    }
    fn max_batch(&self) -> Option<usize> {
        None
    }
    /// The sink reads the snapshots it wrote back in pieces ([`JournalSink::read_snapshot`]): a
    /// re-seed of the copy's keeper is then streamed from the journal and holds no second copy of
    /// the view in the heap.
    fn reads_snapshots(&self) -> bool {
        false
    }
    /// Up to `max` bytes at `offset` of the snapshot written by the checkpoint as of batch `upto`
    /// (the bytes [`JournalSink::checkpoint`] was given). Default: [`SnapshotRead::Unsupported`].
    fn read_snapshot(&self, _upto: Lsn, _offset: u64, _max: usize) -> StoreResult<SnapshotRead> {
        Ok(SnapshotRead::Unsupported)
    }
    /// The journal's capacity in bytes, if it is a ring of a known size (the Storage PD's): the
    /// node's view must stay small enough for a checkpoint to fit ([`crate::Limits::for_node`]).
    /// 0: not known / not bounded.
    fn journal_bytes(&self) -> u64 {
        0
    }
    /// The durable batches after the snapshot (all of them without one), oldest first.
    fn replay(&self) -> StoreResult<Replay<'_>>;
    /// The newest durable view snapshot `(upto, bytes)`: every batch `<= upto` is in it. Called
    /// once at start, before `replay`.
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        Ok(None)
    }
    /// The sink would like a checkpoint now (its journal grew past its threshold).
    fn wants_checkpoint(&self) -> bool {
        false
    }
    /// Stores `snapshot` = the view after batch `upto` (appended, `upto` may be older than the
    /// last appended batch) durably, and makes every batch appended so far durable.
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        let _ = (snapshot, upto);
        Ok(())
    }
    /// The sink takes [`JournalSink::checkpoint_stream`] without assembling the snapshot: the
    /// store then encodes its view straight into it, holding the store lock for the whole write
    /// (fine for a one-thread guardian PD; a host sink that writes slowly keeps `false`, and the
    /// store encodes a buffer under the lock and writes it without).
    fn streams_checkpoints(&self) -> bool {
        false
    }
    /// [`JournalSink::checkpoint`] with the snapshot in pieces. Default: assembled, then
    /// `checkpoint`.
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        let buf = snap_to_vec(snap)?;
        self.checkpoint(&buf, upto)
    }
    /// [`JournalSink::snapshot`] in pieces: `each(upto, piece)` for every piece in order, then
    /// `Some(upto)`; `None`: no snapshot. Default: `snapshot` whole, as one piece.
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        match self.snapshot()? {
            Some((upto, bytes)) => {
                each(upto, &bytes)?;
                Ok(Some(upto))
            }
            None => Ok(None),
        }
    }
}

/// No journal: memory only (tests, warm-up snapshots). `append` answers LSN 0 = nothing to flush.
#[derive(Default, Clone, Copy, Debug)]
pub struct NoSink;

impl JournalSink for NoSink {
    fn append(&self, _: &[u8]) -> StoreResult<Lsn> {
        Ok(0)
    }
    fn flush(&self, _: Lsn) -> StoreResult<()> {
        Ok(())
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        Ok(Box::new(core::iter::empty()))
    }
}

impl<T: JournalSink + ?Sized> JournalSink for Box<T> {
    fn read_batch(&self, lsn: Lsn) -> StoreResult<JournalRead> {
        (**self).read_batch(lsn)
    }
    fn reads_snapshots(&self) -> bool {
        (**self).reads_snapshots()
    }
    fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<SnapshotRead> {
        (**self).read_snapshot(upto, offset, max)
    }
    fn journal_bytes(&self) -> u64 {
        (**self).journal_bytes()
    }
    fn append(&self, batch: &[u8]) -> StoreResult<Lsn> {
        (**self).append(batch)
    }
    fn max_batch(&self) -> Option<usize> {
        (**self).max_batch()
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        (**self).flush(lsn)
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        (**self).replay()
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        (**self).snapshot()
    }
    fn wants_checkpoint(&self) -> bool {
        (**self).wants_checkpoint()
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        (**self).checkpoint(snapshot, upto)
    }
    fn streams_checkpoints(&self) -> bool {
        (**self).streams_checkpoints()
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        (**self).checkpoint_stream(snap, upto)
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        (**self).snapshot_stream(each)
    }
}

impl<T: JournalSink + ?Sized> JournalSink for alloc::sync::Arc<T> {
    fn read_batch(&self, lsn: Lsn) -> StoreResult<JournalRead> {
        (**self).read_batch(lsn)
    }
    fn reads_snapshots(&self) -> bool {
        (**self).reads_snapshots()
    }
    fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<SnapshotRead> {
        (**self).read_snapshot(upto, offset, max)
    }
    fn journal_bytes(&self) -> u64 {
        (**self).journal_bytes()
    }
    fn append(&self, batch: &[u8]) -> StoreResult<Lsn> {
        (**self).append(batch)
    }
    fn max_batch(&self) -> Option<usize> {
        (**self).max_batch()
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        (**self).flush(lsn)
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        (**self).replay()
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        (**self).snapshot()
    }
    fn wants_checkpoint(&self) -> bool {
        (**self).wants_checkpoint()
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        (**self).checkpoint(snapshot, upto)
    }
    fn streams_checkpoints(&self) -> bool {
        (**self).streams_checkpoints()
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        (**self).checkpoint_stream(snap, upto)
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        (**self).snapshot_stream(each)
    }
}

/// A sink in memory: keeps every batch, counts flushes (tests, benchmarks; a model of the
/// Storage PD without a disk).
#[derive(Default)]
pub struct MemSink {
    inner: crate::sync::Mutex<MemSinkInner>,
}

#[derive(Default)]
struct MemSinkInner {
    /// LSN before the first batch held (a seed: the snapshot came from elsewhere).
    base: Lsn,
    batches: Vec<Vec<u8>>,
    /// Batches (count) durable.
    durable: Lsn,
    flushes: u64,
    /// Ask for a checkpoint every this many batches (0: never).
    every: u64,
    snapshot: Option<(Lsn, Vec<u8>)>,
    checkpoints: u64,
    /// Streamed checkpoints and snapshots (tests of the streamed forms: the snapshot comes back
    /// in 7-byte pieces).
    stream: bool,
    /// [`JournalSink::read_batch`] answers (tests of the copy's catch-up); off: `Unsupported`.
    reads: bool,
    /// This many checkpoints are refused (no room) before one goes in (tests of a retry).
    refuse_checkpoints: u64,
    /// [`JournalSink::read_snapshot`] answers for the newest snapshot (tests of the streamed
    /// seed); off: `Unsupported`.
    snap_reads: bool,
    /// Pieces of a snapshot read back.
    snap_pieces: u64,
    /// The most a read of a snapshot returns (0: what was asked).
    snap_piece_max: usize,
    /// The read of a snapshot after this many more finds it gone.
    snap_gone_after: Option<u64>,
}

impl MemSink {
    pub fn new() -> MemSink {
        MemSink::default()
    }
    /// A sink holding `batches` as already durable (a restart).
    pub fn from_batches(batches: Vec<Vec<u8>>) -> MemSink {
        let durable = batches.len() as Lsn;
        MemSink { inner: crate::sync::Mutex::new(MemSinkInner { batches, durable, ..Default::default() }) }
    }
    /// A sink that asks for a checkpoint every `every` batches (tests of snapshots).
    pub fn with_checkpoints(every: u64) -> MemSink {
        MemSink { inner: crate::sync::Mutex::new(MemSinkInner { every, ..Default::default() }) }
    }
    /// [`MemSink::with_checkpoints`] that takes checkpoints streamed and hands the snapshot back
    /// in small pieces.
    pub fn streamed(every: u64) -> MemSink {
        MemSink { inner: crate::sync::Mutex::new(MemSinkInner { every, stream: true, ..Default::default() }) }
    }
    /// `self` reading its journal back ([`JournalSink::read_batch`]).
    pub fn with_reads(self) -> MemSink {
        self.inner.lock().reads = true;
        self
    }
    /// `self` reading its newest snapshot back ([`JournalSink::read_snapshot`]), as the node's
    /// journal does; an older one is `Gone`.
    pub fn with_snapshot_reads(self) -> MemSink {
        self.inner.lock().snap_reads = true;
        self
    }
    /// The same in pieces of at most `max` bytes (a journal's frame).
    pub fn with_snapshot_pieces(self, max: usize) -> MemSink {
        {
            let mut g = self.inner.lock();
            g.snap_reads = true;
            g.snap_piece_max = max;
        }
        self
    }
    /// After `n` more reads of a snapshot, one finds it gone (newer checkpoints replaced it).
    pub fn lose_snapshot_read_after(&self, n: u64) {
        self.inner.lock().snap_gone_after = Some(n);
    }
    /// Pieces of a snapshot read back so far.
    pub fn snapshot_pieces_read(&self) -> u64 {
        self.inner.lock().snap_pieces
    }
    /// A restart of `self`: the durable batches and the snapshot, the same checkpoint policy.
    pub fn restarted(&self) -> MemSink {
        let g = self.inner.lock();
        let batches = g.batches[..g.durable as usize].to_vec();
        MemSink {
            inner: crate::sync::Mutex::new(MemSinkInner {
                durable: batches.len() as Lsn,
                batches,
                base: g.base,
                every: g.every,
                stream: g.stream,
                reads: g.reads,
                snap_reads: g.snap_reads,
                snap_piece_max: g.snap_piece_max,
                snapshot: g.snapshot.clone(),
                ..Default::default()
            }),
        }
    }
    /// Checkpoints taken.
    /// The next `n` checkpoints are refused as a full journal refuses them.
    pub fn refuse_checkpoints(&self, n: u64) {
        self.inner.lock().refuse_checkpoints = n;
    }
    pub fn checkpoints(&self) -> u64 {
        self.inner.lock().checkpoints
    }
    /// Every appended batch (durable or not), oldest first.
    pub fn batches(&self) -> Vec<Vec<u8>> {
        self.inner.lock().batches.clone()
    }
    /// Changes batch `lsn` as it lies in the journal (tests of what a restart makes of a forged
    /// or damaged journal).
    pub fn tamper(&self, lsn: Lsn, f: impl FnOnce(&mut Vec<u8>)) {
        let mut g = self.inner.lock();
        let i = (lsn - g.base - 1) as usize;
        f(&mut g.batches[i]);
    }
    /// How many flushes actually had something to make durable.
    pub fn flushes(&self) -> u64 {
        self.inner.lock().flushes
    }
    pub fn durable(&self) -> Lsn {
        let g = self.inner.lock();
        g.base + g.durable
    }
}

impl JournalSink for MemSink {
    fn append(&self, batch: &[u8]) -> StoreResult<Lsn> {
        let mut g = self.inner.lock_checked().map_err(crate::store::reentrant)?;
        g.batches.push(batch.to_vec());
        Ok(g.base + g.batches.len() as Lsn)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        let mut g = self.inner.lock_checked().map_err(crate::store::reentrant)?;
        if g.base + g.durable < lsn {
            g.durable = g.batches.len() as Lsn;
            g.flushes += 1;
        }
        Ok(())
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        let g = self.inner.lock_checked().map_err(crate::store::reentrant)?;
        let from = g.snapshot.as_ref().map(|(u, _)| *u).unwrap_or(0);
        let base = g.base;
        let v: Vec<_> =
            g.batches[..g.durable as usize].iter().cloned().enumerate().map(|(i, b)| (base + i as Lsn + 1, b)).filter(|(l, _)| *l > from).map(Ok).collect();
        Ok(Box::new(v.into_iter()))
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        Ok(self.inner.lock_checked().map_err(crate::store::reentrant)?.snapshot.clone())
    }
    fn read_batch(&self, lsn: Lsn) -> StoreResult<JournalRead> {
        let g = self.inner.lock_checked().map_err(crate::store::reentrant)?;
        if !g.reads {
            return Ok(JournalRead::Unsupported);
        }
        Ok(if lsn <= g.base {
            JournalRead::Gone { oldest: g.base + 1 }
        } else if lsn > g.base + g.durable {
            JournalRead::NotYet
        } else {
            JournalRead::Found(g.batches[(lsn - g.base - 1) as usize].clone())
        })
    }
    fn reads_snapshots(&self) -> bool {
        self.inner.lock().snap_reads
    }
    fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<SnapshotRead> {
        let mut g = self.inner.lock_checked().map_err(crate::store::reentrant)?;
        if !g.snap_reads {
            return Ok(SnapshotRead::Unsupported);
        }
        match g.snap_gone_after {
            Some(0) => {
                g.snap_gone_after = None;
                return Ok(SnapshotRead::Gone);
            }
            Some(n) => g.snap_gone_after = Some(n - 1),
            None => {}
        }
        let max = if g.snap_piece_max > 0 { max.min(g.snap_piece_max) } else { max };
        let Some((_, bytes)) = g.snapshot.as_ref().filter(|(u, _)| *u == upto) else { return Ok(SnapshotRead::Gone) };
        let at = (offset.min(bytes.len() as u64)) as usize;
        let r = SnapshotRead::Found { total: bytes.len() as u64, data: bytes[at..(at + max.min(bytes.len() - at))].to_vec() };
        g.snap_pieces += 1;
        Ok(r)
    }
    fn wants_checkpoint(&self) -> bool {
        let g = self.inner.lock();
        g.every > 0 && g.base + g.batches.len() as Lsn >= g.snapshot.as_ref().map(|(u, _)| *u).unwrap_or(0) + g.every
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        let mut g = self.inner.lock_checked().map_err(crate::store::reentrant)?;
        if g.refuse_checkpoints > 0 {
            g.refuse_checkpoints -= 1;
            return Err(crate::store::StoreError::full("the test's journal has no room for a checkpoint"));
        }
        if g.batches.is_empty() && g.snapshot.is_none() && g.base == 0 {
            g.base = upto; // seeded: the next batch is upto + 1 (as `uno-store-log` does)
        }
        g.durable = g.batches.len() as Lsn;
        g.snapshot = Some((upto, snapshot.to_vec()));
        g.checkpoints += 1;
        Ok(())
    }
    fn streams_checkpoints(&self) -> bool {
        self.inner.lock().stream
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        let buf = snap_to_vec(snap)?;
        if buf.len() as u64 != snap.len() {
            return Err(crate::store::StoreError(alloc::format!("snapshot of {} bytes, {} announced", buf.len(), snap.len())));
        }
        self.checkpoint(&buf, upto)
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        let Some((upto, bytes)) = self.snapshot()? else { return Ok(None) };
        let piece = if self.inner.lock().stream { 7 } else { bytes.len().max(1) };
        if bytes.is_empty() {
            each(upto, &[])?;
        }
        for p in bytes.chunks(piece) {
            each(upto, p)?;
        }
        Ok(Some(upto))
    }
}
