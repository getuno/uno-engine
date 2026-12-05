// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Guardian's end of `fnd-log` ([`GuardianLink`]: non-blocking, for an event-driven Guardian
//! PD) and, with the `guardian` feature, [`LinkSink`]: `uno-guardian-core`'s `JournalSink` over
//! it for hosts that may wait (the native harness; host N's `FND_STORE=pdsim:`). Waiting =
//! [`Pump::pump`]: in the harness it runs the Storage PD and the mock driver.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use uno_store_log::crc;

use crate::proto::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkError {
    pub code: u16,
    pub lsn: u64,
    pub msg: Vec<u8>,
}

impl core::fmt::Display for LinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "storage error {} at lsn {}: {}", self.code, self.lsn, core::str::from_utf8(&self.msg).unwrap_or("?"))
    }
}

struct CkptOut {
    upto: u64,
    bytes: Vec<u8>,
    sent: usize,
    begun: bool,
}

pub struct GuardianLink {
    down: Ring,
    up: Ring,
    /// The last batch LSN handed out, and the durable one.
    pub last: u64,
    pub durable: u64,
    pub want_checkpoint: bool,
    pub checkpointed: u64,
    /// The last checkpoint the Storage PD refused for lack of room (`CkptRefused`).
    pub ckpt_refused: Option<u64>,
    pub error: Option<LinkError>,
    /// Replay: done once `ReplayEnd` arrived.
    pub ready: bool,
    /// The largest batch an `Append` may carry: the Storage PD's journal record (`ReplayEnd`)
    /// and this link's ring frame, whichever is smaller (a larger one would fail the Storage
    /// for good, or not fit the ring at all).
    pub max_batch: usize,
    /// The journal ring's bytes, from `ReplayEnd` (0: not said — a Storage PD before 11.11).
    pub journal: u64,
    /// The replayed snapshot, collected whole (unless [`GuardianLink::streaming`]).
    pub snapshot: Option<(u64, Vec<u8>)>,
    /// The replayed snapshot's `upto`, once its `SnapBegin` arrived.
    pub snap_upto: Option<u64>,
    snap_total: u64,
    snap_got: u64,
    /// The replay is taken one item at a time (the heap never holds the snapshot or
    /// the whole tail): the snapshot's pieces go to [`GuardianLink::snap_pieces`] instead of
    /// [`GuardianLink::snapshot`], and [`GuardianLink::poll`] reads no further while a piece or
    /// a batch waits to be taken.
    pub streaming: bool,
    pub snap_pieces: VecDeque<Vec<u8>>,
    pub batches: VecDeque<(u64, Vec<u8>)>,
    ckpt: Option<CkptOut>,
    chunk: usize,
    /// The answer to the last `Read` ([`GuardianLink::try_read`]): `(lsn, status, oldest, batch)`.
    pub read: Option<(u64, ReadStatus, u64, Vec<u8>)>,
    /// The answer to the last `ReadSnap` ([`GuardianLink::try_read_snap`]):
    /// `(upto, offset, status, total, bytes)`.
    pub snap_read: Option<(u64, u64, ReadStatus, u64, Vec<u8>)>,
}

impl GuardianLink {
    pub fn new(down: Ring, up: Ring) -> GuardianLink {
        let chunk = (down.max_frame() - 64).min(256 << 10);
        // A batch travels in three frames: `Down::Append` and the replay's `Up::Batch` (the frame's
        // length word, its type, the LSN) and `Up::ReadBatch` of the copy's catch-up (LSN, status,
        // oldest: 17 bytes). The largest of the three bounds it, so that a batch the journal took is
        // always replayed and read back too (`READ_BATCH_FRAME`; previously the bound was the
        // Append's alone, and a batch just under it would have been `Gone` to a catch-up).
        let max_batch = down.max_frame().min(up.max_frame()) - READ_BATCH_FRAME;
        GuardianLink {
            down,
            up,
            last: 0,
            durable: 0,
            want_checkpoint: false,
            checkpointed: 0,
            ckpt_refused: None,
            error: None,
            ready: false,
            max_batch,
            journal: 0,
            snapshot: None,
            snap_upto: None,
            snap_total: 0,
            snap_got: 0,
            streaming: false,
            snap_pieces: VecDeque::new(),
            batches: VecDeque::new(),
            ckpt: None,
            chunk,
            read: None,
            snap_read: None,
        }
    }

    /// The rings `(down, up)`: tests that drive the protocol frame by frame.
    pub fn rings(&self) -> (&Ring, &Ring) {
        (&self.down, &self.up)
    }

    pub fn hello(&mut self) -> bool {
        Down::Hello.send(&self.down)
    }

    fn proto_err(&mut self, what: &str) {
        self.error.get_or_insert(LinkError { code: E_PROTOCOL, lsn: 0, msg: what.as_bytes().to_vec() });
    }

    /// Reads every frame from the Storage. Returns whether any arrived.
    pub fn poll(&mut self) -> bool {
        let mut any = false;
        loop {
            if self.streaming && !self.ready && (!self.snap_pieces.is_empty() || !self.batches.is_empty()) {
                break; // one replay item at a time: the rest waits in the ring
            }
            let m = match Up::recv(&self.up) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(_) => {
                    self.proto_err("malformed frame from storage");
                    break;
                }
            };
            any = true;
            match m {
                Up::SnapBegin { upto, total } if !self.ready && self.snap_upto.is_none() => {
                    if !self.streaming {
                        self.snapshot = Some((upto, Vec::new()));
                    }
                    self.snap_upto = Some(upto);
                    self.snap_total = total;
                }
                Up::SnapBegin { .. } => self.proto_err("snapshot begin out of place"),
                Up::SnapData { bytes } => {
                    if self.ready || self.snap_upto.is_none() || !self.batches.is_empty() || self.snap_got + bytes.len() as u64 > self.snap_total {
                        self.proto_err("snapshot data out of place");
                        continue;
                    }
                    self.snap_got += bytes.len() as u64;
                    match &mut self.snapshot {
                        Some((_, b)) => b.extend_from_slice(&bytes),
                        None => self.snap_pieces.push_back(bytes),
                    }
                }
                Up::Batch { lsn, batch } if !self.ready => self.batches.push_back((lsn, batch)),
                Up::ReplayEnd { last, durable, max_batch, journal } => {
                    self.journal = journal;
                    if max_batch > 0 {
                        self.max_batch = self.max_batch.min(usize::try_from(max_batch).unwrap_or(usize::MAX));
                    }
                    if self.snap_upto.is_some() && self.snap_got != self.snap_total {
                        self.proto_err("snapshot incomplete");
                    }
                    self.last = last;
                    self.durable = durable;
                    self.checkpointed = self.snap_upto.unwrap_or(0);
                    self.ready = true;
                }
                Up::Durable { lsn, want_checkpoint } => {
                    self.durable = self.durable.max(lsn);
                    self.want_checkpoint = want_checkpoint;
                }
                Up::Checkpointed { upto } => {
                    self.checkpointed = self.checkpointed.max(upto);
                    self.want_checkpoint = false;
                    // A fresh journal seeded with a snapshot from elsewhere (the PD takes a
                    // checkpoint past its last batch only then): the numbering continues after it.
                    if upto > self.last {
                        self.last = upto;
                        self.durable = self.durable.max(upto);
                    }
                }
                Up::CkptRefused { upto } => {
                    self.ckpt_refused = Some(upto);
                    self.want_checkpoint = false;
                }
                Up::Error { code, lsn, msg } => {
                    self.error.get_or_insert(LinkError { code, lsn, msg });
                }
                Up::Batch { .. } => self.proto_err("batch after replay"),
                Up::ReadBatch { lsn, status, oldest, batch } => self.read = Some((lsn, status, oldest, batch)),
                Up::SnapPiece { upto, offset, status, total, bytes } => self.snap_read = Some((upto, offset, status, total, bytes)),
            }
        }
        any
    }

    /// Appends the next batch if there is room; its LSN.
    pub fn try_append(&mut self, batch: &[u8]) -> Option<u64> {
        let lsn = self.last + 1;
        if !(Down::Append { lsn, batch: batch.to_vec() }).send(&self.down) {
            return None;
        }
        self.last = lsn;
        Some(lsn)
    }

    /// Asks for batch `lsn` of the journal (the answer lands in [`GuardianLink::read`]).
    pub fn try_read(&mut self, lsn: u64) -> bool {
        self.read = None;
        Down::Read { lsn }.send(&self.down)
    }

    /// Asks for up to `max` bytes at `offset` of the view of the checkpoint as of `upto` (the
    /// answer lands in [`GuardianLink::snap_read`]).
    pub fn try_read_snap(&mut self, upto: u64, offset: u64, max: usize) -> bool {
        self.snap_read = None;
        let max = max.min(self.up.max_frame().saturating_sub(SNAP_PIECE_FRAME)).min(u32::MAX as usize) as u32;
        Down::ReadSnap { upto, offset, max }.send(&self.down)
    }

    pub fn try_flush(&mut self, lsn: u64) -> bool {
        Down::Flush { lsn }.send(&self.down)
    }

    /// The largest `CkptData` payload this link sends.
    pub fn chunk(&self) -> usize {
        self.chunk
    }

    /// A streamed checkpoint, frame by frame (each `false`: no room in the ring now): `CkptBegin`.
    pub fn try_ckpt_begin(&mut self, upto: u64, total: u64) -> bool {
        Down::CkptBegin { upto, total }.send(&self.down)
    }

    /// `CkptData` of at most [`GuardianLink::chunk`] bytes, sent from the caller's buffer.
    pub fn try_ckpt_data(&mut self, bytes: &[u8]) -> bool {
        self.down.send(D_CKPT_DATA, &[bytes])
    }

    pub fn try_ckpt_end(&mut self, crc32c: u32) -> bool {
        Down::CkptEnd { crc32c }.send(&self.down)
    }

    /// Starts sending a checkpoint held whole (continued by [`GuardianLink::push_checkpoint`]).
    pub fn start_checkpoint(&mut self, upto: u64, bytes: Vec<u8>) {
        self.ckpt = Some(CkptOut { upto, bytes, sent: 0, begun: false });
    }

    /// Sends what fits of the checkpoint in progress. `true` once it is all sent.
    pub fn push_checkpoint(&mut self) -> bool {
        let Some(c) = &mut self.ckpt else { return true };
        if !c.begun {
            if !(Down::CkptBegin { upto: c.upto, total: c.bytes.len() as u64 }).send(&self.down) {
                return false;
            }
            c.begun = true;
        }
        while c.sent < c.bytes.len() {
            let n = (c.bytes.len() - c.sent).min(self.chunk);
            if !self.down.send(D_CKPT_DATA, &[&c.bytes[c.sent..c.sent + n]]) {
                return false;
            }
            c.sent += n;
        }
        if !(Down::CkptEnd { crc32c: crc::crc32c(&c.bytes) }).send(&self.down) {
            return false;
        }
        self.ckpt = None;
        true
    }
}

/// Lets a waiting Guardian make the other side progress (the harness runs the Storage PD).
pub trait Pump {
    fn pump(&mut self);
}

#[cfg(feature = "guardian")]
pub use sink::LinkSink;

#[cfg(feature = "guardian")]
mod sink {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::vec::Vec;

    use uno_guardian_core::sink::{Replay, SnapSource};
    use uno_guardian_core::sync::Mutex;
    use uno_guardian_core::{JournalSink, Lsn, StoreError, StoreResult};
    use crate::proto::{E_FULL, ReadStatus};
    use uno_store_log::crc;

    use super::{GuardianLink, Pump};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase {
        /// The replay's snapshot (if any) is still to be taken.
        Snapshot,
        /// Its batches.
        Batches,
        Done,
    }

    struct Inner<P> {
        link: GuardianLink,
        pump: P,
        phase: Phase,
    }

    /// `JournalSink` over `fnd-log`, waiting by pumping. The replay is taken from the ring one
    /// item at a time as the store asks for it, a checkpoint goes out frame by frame as the store
    /// encodes it: the heap never holds the snapshot.
    pub struct LinkSink<P: Pump> {
        inner: Mutex<Inner<P>>,
    }

    /// The Storage PD's error as the store sees it. `E_FULL` (every segment live, no checkpoint
    /// fits) is a «no room» refusal: the Storage PD takes no more writes, but the device is fine
    /// and the view in memory is whole — the store answers reads and `507` for writes instead of
    /// `503` for everything (review 11.11, HIGH-1; the node's ceiling keeps it from getting here).
    fn err(e: &super::LinkError) -> StoreError {
        if e.code == E_FULL {
            return StoreError::full(format!("storage pd: {e}"));
        }
        StoreError(format!("storage pd: {e}"))
    }

    #[cfg(test)]
    #[test]
    fn a_full_journal_is_no_room_and_a_failure_is_a_failure() {
        let full = super::LinkError { code: E_FULL, lsn: 9, msg: b"journal full".to_vec() };
        assert!(err(&full).is_full(), "507 and reads go on, not 503 for everything");
        let failed = super::LinkError { code: crate::proto::E_STORAGE_FAILED, lsn: 9, msg: b"device".to_vec() };
        assert!(!err(&failed).is_full());
    }

    fn locked(e: uno_guardian_core::sync::Reentrant) -> StoreError {
        StoreError(format!("{e}"))
    }

    impl<P: Pump> Inner<P> {
        fn wait_until(&mut self, mut done: impl FnMut(&GuardianLink) -> bool) -> StoreResult<()> {
            loop {
                self.link.poll();
                if let Some(e) = &self.link.error {
                    return Err(err(e));
                }
                if done(&self.link) {
                    return Ok(());
                }
                self.pump.pump();
            }
        }

        /// Sends one frame, pumping while the ring is full.
        fn send(&mut self, mut f: impl FnMut(&mut GuardianLink) -> bool) -> StoreResult<()> {
            loop {
                if let Some(e) = &self.link.error {
                    return Err(err(e));
                }
                if f(&mut self.link) {
                    return Ok(());
                }
                self.pump.pump();
                self.link.poll();
            }
        }

        /// The replay's snapshot, piece by piece to `each` (`None`: skipped), until it ends.
        /// Its `upto`, if there is one.
        fn snapshot_pieces(&mut self, mut each: Option<&mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>>) -> StoreResult<Option<Lsn>> {
            if self.phase != Phase::Snapshot {
                return Ok(None);
            }
            loop {
                self.link.poll();
                if let Some(e) = &self.link.error {
                    return Err(err(e));
                }
                let mut moved = false;
                while let Some(p) = self.link.snap_pieces.pop_front() {
                    if let (Some(f), Some(upto)) = (each.as_mut(), self.link.snap_upto) {
                        f(upto, &p)?;
                    }
                    moved = true;
                }
                if self.link.ready || !self.link.batches.is_empty() {
                    break;
                }
                if !moved {
                    self.pump.pump();
                }
            }
            self.phase = Phase::Batches;
            Ok(self.link.snap_upto)
        }

        /// The next replayed batch (a snapshot nobody took is skipped first).
        fn next_batch(&mut self) -> StoreResult<Option<(u64, Vec<u8>)>> {
            self.snapshot_pieces(None)?;
            while self.phase == Phase::Batches {
                if let Some(b) = self.link.batches.pop_front() {
                    return Ok(Some(b));
                }
                if self.link.ready {
                    self.phase = Phase::Done;
                    break;
                }
                self.link.poll();
                if let Some(e) = &self.link.error {
                    return Err(err(e));
                }
                if self.link.batches.is_empty() && !self.link.ready {
                    self.pump.pump();
                }
            }
            Ok(None)
        }

        /// The rest of the replay, dropped (a store that did not take it; appends need its end).
        fn finish_replay(&mut self) -> StoreResult<()> {
            while self.next_batch()?.is_some() {}
            self.link.streaming = false;
            Ok(())
        }
    }

    impl<P: Pump> LinkSink<P> {
        /// Says hello and waits for the replay's first item (or an error); the replay itself is
        /// taken by `snapshot_stream` / `replay`.
        pub fn open(mut link: GuardianLink, mut pump: P) -> StoreResult<LinkSink<P>> {
            while !link.hello() {
                pump.pump();
            }
            link.streaming = true;
            let mut i = Inner { link, pump, phase: Phase::Snapshot };
            i.wait_until(|l| l.ready || l.snap_upto.is_some() || !l.batches.is_empty())?;
            Ok(LinkSink { inner: Mutex::new(i) })
        }

        pub fn with_pump<R>(&self, f: impl FnOnce(&mut P) -> R) -> R {
            f(&mut self.inner.lock().pump)
        }
    }

    impl<P: Pump> JournalSink for LinkSink<P> {
        fn journal_bytes(&self) -> u64 {
            // known once the replay ended, as `max_batch`
            let Ok(mut g) = self.inner.lock_checked() else { return 0 };
            if g.finish_replay().is_err() {
                return 0;
            }
            g.link.journal
        }
        fn max_batch(&self) -> Option<usize> {
            // known once the replay ended (the store asks only after it, on its first commit)
            let mut g = self.inner.lock_checked().ok()?;
            g.finish_replay().ok()?;
            Some(g.link.max_batch)
        }
        fn append(&self, batch: &[u8]) -> StoreResult<Lsn> {
            let mut g = self.inner.lock_checked().map_err(locked)?;
            g.finish_replay()?;
            loop {
                if let Some(e) = &g.link.error {
                    return Err(err(e));
                }
                if let Some(l) = g.link.try_append(batch) {
                    return Ok(l);
                }
                g.pump.pump();
                g.link.poll();
            }
        }

        /// One `Read` and its answer (the Storage PD finishes its writes in flight first).
        fn read_batch(&self, lsn: Lsn) -> StoreResult<uno_guardian_core::JournalRead> {
            use uno_guardian_core::JournalRead;
            let mut g = self.inner.lock_checked().map_err(locked)?;
            g.finish_replay()?;
            g.send(|l| l.try_read(lsn))?;
            g.wait_until(|l| l.read.as_ref().is_some_and(|r| r.0 == lsn))?;
            let (_, status, oldest, batch) = g.link.read.take().unwrap();
            Ok(match status {
                ReadStatus::Found => JournalRead::Found(batch),
                ReadStatus::NotYet => JournalRead::NotYet,
                ReadStatus::Gone => JournalRead::Gone { oldest },
            })
        }

        fn reads_snapshots(&self) -> bool {
            true
        }

        /// One `ReadSnap` and its answer: a piece of a live checkpoint's view from the device.
        fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<uno_guardian_core::SnapshotRead> {
            use uno_guardian_core::SnapshotRead;
            let mut g = self.inner.lock_checked().map_err(locked)?;
            g.finish_replay()?;
            g.send(|l| l.try_read_snap(upto, offset, max))?;
            g.wait_until(|l| l.snap_read.as_ref().is_some_and(|r| r.0 == upto && r.1 == offset))?;
            let (_, _, status, total, data) = g.link.snap_read.take().unwrap();
            Ok(match status {
                ReadStatus::Found => SnapshotRead::Found { total, data },
                ReadStatus::NotYet => SnapshotRead::NotYet,
                ReadStatus::Gone => SnapshotRead::Gone,
            })
        }

        fn flush(&self, lsn: Lsn) -> StoreResult<()> {
            let mut g = self.inner.lock_checked().map_err(locked)?;
            g.finish_replay()?;
            if g.link.durable >= lsn {
                return Ok(());
            }
            while !g.link.try_flush(lsn) {
                g.pump.pump();
            }
            g.wait_until(|l| l.durable >= lsn)
        }

        /// The batches after the snapshot, taken from the ring as the iterator is advanced.
        fn replay(&self) -> StoreResult<Replay<'_>> {
            let mut over = false;
            Ok(Box::new(core::iter::from_fn(move || {
                if over {
                    return None;
                }
                let r = self.inner.lock_checked().map_err(locked).and_then(|mut g| g.next_batch());
                over = !matches!(r, Ok(Some(_)));
                r.transpose()
            })))
        }

        /// The snapshot whole (tests, hosts); the store takes it in pieces (`snapshot_stream`).
        fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
            let mut buf = Vec::new();
            let upto = self.inner.lock_checked().map_err(locked)?.snapshot_pieces(Some(&mut |_, p| {
                buf.extend_from_slice(p);
                Ok(())
            }))?;
            Ok(upto.map(|u| (u, buf)))
        }

        fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
            self.inner.lock_checked().map_err(locked)?.snapshot_pieces(Some(each))
        }

        fn wants_checkpoint(&self) -> bool {
            self.inner.lock().link.want_checkpoint
        }

        fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
            self.checkpoint_stream(&uno_guardian_core::SnapBytes(snapshot), upto)
        }

        fn streams_checkpoints(&self) -> bool {
            true
        }

        /// `CkptBegin`, the snapshot in `CkptData` frames as `snap` produces it (CRC computed on
        /// the way), `CkptEnd`, then the wait for `Checkpointed`. Nothing else is sent meanwhile:
        /// the sink's lock is held throughout, so no `Append` comes between `CkptBegin` and
        /// `Checkpointed` (the Storage PD would have to keep it in memory).
        fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
            let mut g = self.inner.lock_checked().map_err(locked)?;
            g.finish_replay()?;
            let g = &mut *g;
            let total = snap.len();
            g.send(|l| l.try_ckpt_begin(upto, total))?;
            let chunk = g.link.chunk();
            let (mut state, mut got) = (crc::INIT, 0u64);
            snap.write_to(&mut |piece| {
                state = crc::update(state, piece);
                got += piece.len() as u64;
                for c in piece.chunks(chunk) {
                    g.send(|l| l.try_ckpt_data(c))?;
                }
                Ok(())
            })?;
            if got != total {
                // The Storage PD refuses a checkpoint shorter than announced (its chunks are
                // orphans recovery ignores); this store stops writing either way.
                return Err(StoreError(format!("checkpoint: {got} bytes produced, {total} announced")));
            }
            g.send(|l| l.try_ckpt_end(crc::finish(state)))?;
            // A refusal (no room in the journal) is no failure: nothing was written, the tail
            // replays, the store goes on until the journal is full (`E_FULL`).
            g.wait_until(|l| l.checkpointed >= upto || l.ckpt_refused == Some(upto))
        }
    }
}
