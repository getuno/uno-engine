// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Storage PD's event loop (M1_SPEC §11, §13): `uno-store-log` over the sDDF blk queues,
//! serving the Guardian over `fnd-log` (PROTOCOL.md).
//!
//! - **init** (Microkit `init`): recovery through the blk queues (synchronous: nothing else to
//!   do yet). The replay (snapshot, then batches) is read from the disk after the Guardian's
//!   `Hello`, one frame at a time as the up ring has room: the heap never holds the snapshot.
//! - **notified** (any channel): one [`StoragePd::step`] — collect blk completions, read the
//!   Guardian's frames, advance the flush in flight, start the next one, send what is ready.
//! - **group commit**: appends only go into the log's in-memory batch. A `Flush` starts a
//!   *flight*: the pending batch is taken out of the log (`prepare_flush`), its blocks are
//!   submitted as WRITE requests, and once *every* write has completed a FLUSH is submitted (NVMe
//!   FLUSH covers completed writes only; no BARRIER). When the FLUSH completes the batch is
//!   durable: `complete_flush`, then `Durable{lsn}` to the Guardian. Appends and flush requests
//!   that arrive meanwhile go into the next flight — one FLUSH for all of them.
//! - **checkpoints**: streamed to the disk as the `CkptData` frames arrive (the flight out, if
//!   any, is finished first; no flight starts until `CkptEnd`; `Append`s that arrive meanwhile
//!   wait in memory), answered with `Checkpointed`. Memory: one chunk, whatever the snapshot's
//!   size. `Durable.want_checkpoint` carries the policy.
//! - **failure**: a failed request, a device error or a protocol error makes the PD read-only:
//!   one `Error` frame, then only errors (§13.5: no silent retry).

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use uno_store_log::{BLOCK, BatchEntry, BatchLog, BatchRead, BatchReader, BlockDevice, Error as LogError, FormatOptions, SnapRead, crc};

use crate::blk::{ReqCode, RespStatus};
use crate::client::{BlkClient, BlkPlatform, SddfBlockDevice, WouldBlock};
use crate::proto::*;

/// Notifying the Guardian (`microkit_notify(GUARDIAN_CH)`).
pub trait GuardianPlatform {
    fn notify_guardian(&mut self);
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Format the disk on first boot — only if both superblock blocks are all zeros (a blank
    /// partition). A damaged journal is never re-formatted.
    pub format_blank: Option<FormatOptions>,
    /// Checkpoint policy: ask after this many bytes appended since the last checkpoint (and no
    /// sooner than the last snapshot's size), this many batches, or half the ring live.
    pub ckpt_bytes: u64,
    pub ckpt_batches: u64,
    /// Largest `SnapData` frame.
    pub snap_chunk: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config { format_blank: None, ckpt_bytes: 64 << 20, ckpt_batches: 100_000, snap_chunk: 64 << 10 }
    }
}

struct Flight {
    last_lsn: u64,
    target: u64,
    /// Writes not yet submitted: `(lba, blocks)`, at most `max_blocks` each.
    queue: VecDeque<(u64, Vec<u8>)>,
    /// Submitted writes waiting for their response.
    writes: Vec<u32>,
    flush: Option<u32>,
}

/// Bytes of `Append`s a checkpoint in progress may hold back (PROTOCOL.md §3).
pub const DEFERRED_MAX: usize = 4 << 20;

/// A checkpoint being received (and written as it comes).
struct CkptIn {
    upto: u64,
    total: u64,
    got: u64,
    /// CRC-32C state of what arrived (checked against `CkptEnd`).
    crc: u32,
    /// No room in the ring: the frames are read and checked, nothing is written.
    refused: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Replay queued, waiting for `Hello`.
    Init,
    Ready,
    Failed,
}

pub struct StoragePd<P: BlkPlatform, G: GuardianPlatform> {
    log: Option<BatchLog<SddfBlockDevice<P>>>,
    down: Ring,
    up: Ring,
    pub guardian: G,
    cfg: Config,
    state: State,
    /// After `Hello` until `ReplayEnd` is queued: the replay is being sent.
    replaying: bool,
    snap_begun: bool,
    /// Set when the replay ends: blocks the reads got from a prefetch ([`StoragePd::take_replay_report`]).
    replay_report: Option<u64>,
    outbox: VecDeque<Up>,
    sent: bool,
    want: u64,
    flight: Option<Flight>,
    ckpt: Option<CkptIn>,
    /// `Append`s that arrived while a checkpoint was open: appended after its end.
    deferred: VecDeque<(u64, Vec<u8>)>,
    since_bytes: u64,
    since_batches: u64,
    last_snap: u64,
    /// Checkpoints refused for lack of room (tests, stats).
    pub checkpoints_refused: u64,
    error: Option<(u16, u64, &'static str)>,
    /// Counters (tests, benchmarks).
    pub flights: u64,
    pub checkpoints: u64,
    /// The journal read back by batch LSN (`Down::Read`): its own walk over the device.
    reader: BatchReader,
    /// `Read`s answered, and those that hit a device error (answered `Gone`: the copy is re-seeded,
    /// the journal's writes go on).
    pub reads: u64,
    pub read_errors: u64,
    /// `ReadSnap`s answered from the device (a failed one counts in `read_errors` too).
    pub snap_reads: u64,
}

fn log_code(e: &LogError) -> u16 {
    match e {
        LogError::Corrupt { .. } | LogError::NoSuperblock | LogError::Geometry(_) => E_CORRUPT,
        LogError::Full => E_FULL,
        LogError::BadArgument(_) | LogError::BadState(_) => E_PROTOCOL,
        _ => E_STORAGE_FAILED,
    }
}

impl<P: BlkPlatform, G: GuardianPlatform> StoragePd<P, G> {
    /// Microkit `init`: recovers the journal through `client`, queues the replay.
    /// `down` / `up`: the fnd-log rings (Guardian → Storage, Storage → Guardian).
    pub fn init(client: BlkClient<P>, down: Ring, up: Ring, guardian: G, cfg: Config) -> StoragePd<P, G> {
        let mut pd = StoragePd {
            log: None,
            down,
            up,
            guardian,
            cfg,
            state: State::Init,
            replaying: false,
            snap_begun: false,
            replay_report: None,
            outbox: VecDeque::new(),
            sent: false,
            want: 0,
            flight: None,
            ckpt: None,
            deferred: VecDeque::new(),
            since_bytes: 0,
            since_batches: 0,
            last_snap: 0,
            checkpoints_refused: 0,
            error: None,
            flights: 0,
            checkpoints: 0,
            reader: BatchReader::new(),
            reads: 0,
            read_errors: 0,
            snap_reads: 0,
        };
        #[cfg(feature = "std")]
        macro_rules! tr { ($($t:tt)*) => { if std::env::var_os("PDBENCH_TRACE").is_some() { std::eprintln!("[pd init] {}", format_args!($($t)*)); } } }
        #[cfg(not(feature = "std"))]
        macro_rules! tr { ($($t:tt)*) => {} }
        let mut dev = SddfBlockDevice::new(client);
        tr!("reading blocks 0-1");
        let blank = {
            let mut b = alloc::vec![0u8; 2 * BLOCK];
            dev.read(0, &mut b).map(|_| b.iter().all(|x| *x == 0))
        };
        tr!("blank={:?} format_blank={}", blank, cfg.format_blank.is_some());
        let opened = match (blank, cfg.format_blank) {
            (Err(e), _) => Err(LogError::Io(e)),
            (Ok(true), Some(o)) => BatchLog::format(dev, o),
            (Ok(_), _) => BatchLog::open(dev),
        };
        tr!("opened: {:?}", opened.as_ref().err());
        let log = match opened {
            Ok(l) => l,
            Err(e) => {
                pd.fail(log_code(&e), 0, "journal cannot be opened");
                return pd;
            }
        };
        // The replay is read from the disk after Hello (`pump_replay`).
        // The checkpoint policy continues where the journal stands: counters restarting from
        // zero let a tight ring fill up before the policy fires (acceptance finding wgm3).
        let (since_bytes, since_batches) = log.log().since_checkpoint();
        tr!("since checkpoint: {since_bytes} bytes, {since_batches} records");
        pd.since_bytes = since_bytes;
        pd.since_batches = since_batches;
        pd.last_snap = log.log().last_snapshot_len().unwrap_or(0);
        pd.log = Some(log);
        pd
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn log(&self) -> Option<&BatchLog<SddfBlockDevice<P>>> {
        self.log.as_ref()
    }

    /// The blk client (the harness reaches its mock driver through it; teardown).
    pub fn client_mut(&mut self) -> Option<&mut BlkClient<P>> {
        self.log.as_mut().map(|l| &mut l.log_mut().device_mut().client)
    }

    /// Takes the log out (teardown: the harness gives the device back).
    pub fn into_log(self) -> Option<BatchLog<SddfBlockDevice<P>>> {
        self.log
    }

    fn fail(&mut self, code: u16, lsn: u64, what: &'static str) {
        if self.state == State::Failed {
            return;
        }
        self.state = State::Failed;
        self.error = Some((code, lsn, what));
        self.flight = None;
        self.replaying = false;
        self.ckpt = None;
        self.deferred.clear();
        self.outbox.clear();
        self.outbox.push_back(Up::Error { code, lsn, msg: what.as_bytes().to_vec() });
    }

    /// Microkit `notified(ch)`: whichever channel it was, do everything that can be done.
    /// Once, after the replay ended: how many blocks its reads got from a prefetch.
    pub fn take_replay_report(&mut self) -> Option<u64> {
        self.replay_report.take()
    }

    pub fn notified(&mut self, _ch: u32) {
        self.step();
    }

    /// One pass of the event loop. Returns whether anything moved.
    pub fn step(&mut self) -> bool {
        let mut moved = false;
        if let Some(c) = self.client_mut() {
            c.poll();
        }
        moved |= self.advance_flight();
        let consumed = self.read_guardian();
        moved |= consumed;
        if consumed {
            // Flow control: a Guardian that found the down ring full waits for exactly this (fnd_guardian_test.c
            // stalled at 1266 batches without it). One notification per pass, however many frames.
            self.sent = true;
        }
        moved |= self.start_flight();
        moved |= self.advance_flight();
        if let Some(c) = self.client_mut() {
            c.kick();
        }
        moved |= self.pump_replay();
        moved |= self.send_outbox();
        if self.sent {
            self.sent = false;
            self.guardian.notify_guardian();
        }
        moved
    }

    fn read_guardian(&mut self) -> bool {
        let mut moved = false;
        loop {
            if self.replaying {
                // Nothing the Guardian sends now can be answered before the replay ends (its
                // `last` comes with `ReplayEnd`): the frames wait in the ring.
                break;
            }
            let m = match Down::recv(&self.down) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(_) => {
                    self.fail(E_PROTOCOL, 0, "malformed fnd-log frame");
                    break;
                }
            };
            moved = true;
            self.handle(m);
        }
        moved
    }

    fn handle(&mut self, m: Down) {
        if self.state == State::Failed {
            // Every request after a failure gets the error again (it may have been missed).
            if let (Down::Flush { .. } | Down::Hello, Some((c, l, w))) = (&m, self.error) {
                if self.outbox.is_empty() {
                    self.outbox.push_back(Up::Error { code: c, lsn: l, msg: w.as_bytes().to_vec() });
                }
            }
            return;
        }
        match m {
            Down::Hello => {
                if self.state != State::Init {
                    self.fail(E_PROTOCOL, 0, "second hello");
                    return;
                }
                self.state = State::Ready;
                self.replaying = true;
            }
            _ if self.state != State::Ready => self.fail(E_PROTOCOL, 0, "request before hello"),
            Down::Append { lsn, batch } => {
                if lsn != self.last_lsn() + 1 {
                    self.fail(E_PROTOCOL, lsn, "append lsn not the next one");
                    return;
                }
                if self.ckpt.is_some() {
                    // The checkpoint's records must follow each other on the disk. Bounded: the
                    // Guardians in the tree send none (LinkSink holds its lock throughout).
                    let held: usize = self.deferred.iter().map(|d| d.1.len()).sum();
                    if held + batch.len() > DEFERRED_MAX {
                        self.abort_checkpoint();
                        self.fail(E_PROTOCOL, lsn, "too many appends inside a checkpoint");
                        return;
                    }
                    self.deferred.push_back((lsn, batch));
                    return;
                }
                self.append(lsn, &batch);
            }
            Down::Flush { lsn } => {
                if lsn > self.last_lsn() {
                    self.fail(E_PROTOCOL, lsn, "flush past the last batch");
                    return;
                }
                if lsn <= self.log.as_ref().unwrap().durable() {
                    self.outbox.push_back(self.durable_msg());
                } else {
                    self.want = self.want.max(lsn);
                }
            }
            Down::CkptBegin { upto, total } => {
                let log = self.log.as_ref().unwrap();
                // A fresh journal may start from a snapshot taken elsewhere (a seeded restore).
                if (upto > log.last() && !log.seedable()) || self.ckpt.is_some() {
                    self.fail(E_PROTOCOL, upto, "bad checkpoint begin");
                    return;
                }
                self.finish_flight();
                if self.state == State::Failed {
                    return;
                }
                let refused = match self.log.as_mut().unwrap().checkpoint_begin(upto, total) {
                    Ok(()) => false,
                    // No room for this snapshot: nothing is written; the frames are still read.
                    Err(LogError::Full) => true,
                    Err(e) => {
                        self.fail(log_code(&e), upto, "checkpoint failed");
                        return;
                    }
                };
                self.ckpt = Some(CkptIn { upto, total, got: 0, crc: crc::INIT, refused });
            }
            Down::CkptData { bytes } => {
                let Some(c) = self.ckpt.as_mut().filter(|c| c.got + bytes.len() as u64 <= c.total) else {
                    self.abort_checkpoint();
                    self.fail(E_PROTOCOL, 0, "checkpoint data out of place");
                    return;
                };
                c.got += bytes.len() as u64;
                c.crc = crc::update(c.crc, &bytes);
                if !c.refused {
                    let upto = c.upto;
                    if let Err(e) = self.log.as_mut().unwrap().checkpoint_data(&bytes) {
                        self.abort_checkpoint();
                        self.fail(log_code(&e), upto, "checkpoint failed");
                    }
                }
            }
            Down::CkptEnd { crc32c } => {
                match self.ckpt.as_ref() {
                    Some(c) if c.got == c.total && crc::finish(c.crc) == crc32c => {}
                    _ => {
                        // What was written of it has no CHECKPOINT record: recovery ignores it.
                        self.abort_checkpoint();
                        self.fail(E_PROTOCOL, 0, "checkpoint incomplete or corrupt in transit");
                        return;
                    }
                }
                let c = self.ckpt.take().unwrap();
                self.end_checkpoint(c);
                while let Some((lsn, batch)) = self.deferred.pop_front() {
                    if self.state == State::Failed {
                        break;
                    }
                    self.append(lsn, &batch);
                }
            }
            Down::Read { lsn } => self.read(lsn),
            Down::ReadSnap { upto, offset, max } => self.read_snap(upto, offset, max),
        }
    }

    /// `ReadSnap`: a piece of a live checkpoint's view from the device, after the writes in flight
    /// (`uno-store-log` FORMAT.md «Reading a snapshot back»; memory: one chunk record and the
    /// piece). Inside a checkpoint or the replay: `NotYet`. A snapshot the journal no longer
    /// holds, or a device error (it does not fail the journal): `Gone` — the Guardian starts the
    /// seed over from a fresh checkpoint.
    fn read_snap(&mut self, upto: u64, offset: u64, max: u32) {
        let answer = |status, total, bytes| Up::SnapPiece { upto, offset, status, total, bytes };
        if self.ckpt.is_some() || self.replaying {
            self.outbox.push_back(answer(ReadStatus::NotYet, 0, Vec::new()));
            return;
        }
        self.finish_flight();
        if self.state == State::Failed {
            return;
        }
        self.snap_reads += 1;
        let room = self.up.max_frame().saturating_sub(SNAP_PIECE_FRAME);
        let log = self.log.as_mut().unwrap();
        let up = match log.snapshot_read(upto, offset, (max as usize).min(room)) {
            Ok(SnapRead::Found { total, data }) => answer(ReadStatus::Found, total, data.to_vec()),
            Ok(SnapRead::Gone) => answer(ReadStatus::Gone, 0, Vec::new()),
            Err(_) => {
                self.read_errors += 1;
                answer(ReadStatus::Gone, 0, Vec::new())
            }
        };
        self.outbox.push_back(up);
    }

    /// `Read { lsn }`: the batch from the device, after the writes in flight (from the nearest
    /// known COMMIT, then one walk: reads in increasing order cost one record each). Inside a checkpoint or the replay: `NotYet` (the
    /// Guardian asks again). A device error does not fail the journal: `Gone`, so the copy is
    /// re-seeded instead.
    fn read(&mut self, lsn: u64) {
        let answer = |status, oldest, batch| Up::ReadBatch { lsn, status, oldest, batch };
        if self.ckpt.is_some() || self.replaying || lsn == 0 {
            self.outbox.push_back(answer(ReadStatus::NotYet, 0, Vec::new()));
            return;
        }
        self.finish_flight();
        if self.state == State::Failed {
            return;
        }
        self.reads += 1;
        // the frame's length word and type around the 17 bytes before the batch (was `- 17`: a
        // batch within 5 bytes of the frame would have tripped `Ring::send`'s assert)
        let room = self.up.max_frame().saturating_sub(READ_BATCH_FRAME);
        let log = self.log.as_mut().unwrap();
        if lsn > log.last() {
            // Not appended yet: nothing on the media to look for.
            self.outbox.push_back(answer(ReadStatus::NotYet, 0, Vec::new()));
            return;
        }
        // From the last known COMMIT at or before it (about one read right after a
        // restart, not a walk of the live tail); a hint that does not match falls back to the walk.
        let hint = log.hint(lsn);
        let up = match self.reader.read_hinted(log.log_mut().device_mut(), lsn, hint) {
            Ok(BatchRead::Found(b)) if b.len() <= room => answer(ReadStatus::Found, 0, b),
            Ok(BatchRead::Found(_)) => answer(ReadStatus::Gone, 0, Vec::new()), // cannot be carried up
            Ok(BatchRead::NotYet) => answer(ReadStatus::NotYet, 0, Vec::new()),
            Ok(BatchRead::Gone { oldest }) => answer(ReadStatus::Gone, oldest, Vec::new()),
            Err(_) => {
                self.read_errors += 1;
                self.reader = BatchReader::new();
                answer(ReadStatus::Gone, 0, Vec::new())
            }
        };
        self.outbox.push_back(up);
    }

    /// The last batch LSN accepted (appended or waiting for a checkpoint to end).
    fn last_lsn(&self) -> u64 {
        self.deferred.back().map(|d| d.0).unwrap_or_else(|| self.log.as_ref().map(|l| l.last()).unwrap_or(0))
    }

    fn append(&mut self, lsn: u64, batch: &[u8]) {
        let log = self.log.as_mut().unwrap();
        match log.append(batch) {
            Ok(_) => {
                self.since_bytes += batch.len() as u64 + 48;
                self.since_batches += 1;
            }
            Err(LogError::Full) => self.fail(E_FULL, lsn, "journal full: every segment is live and a checkpoint of the views does not fit (a larger journal is needed)"),
            Err(e) => self.fail(log_code(&e), lsn, "append failed"),
        }
    }

    fn abort_checkpoint(&mut self) {
        if let Some(c) = self.ckpt.take() {
            if !c.refused {
                self.log.as_mut().unwrap().checkpoint_abort();
            }
        }
    }

    /// Finishes a flight synchronously (a checkpoint is about to start; it is written
    /// synchronously too).
    fn finish_flight(&mut self) {
        while self.flight.is_some() && self.state != State::Failed {
            if let Some(c) = self.client_mut() {
                c.poll();
            }
            if !self.advance_flight() && self.flight.is_some() {
                let c = self.client_mut().unwrap();
                c.kick();
                c.platform.wait();
            }
        }
    }

    /// Sends the replay as the up ring has room: one item read from the disk at a time.
    fn pump_replay(&mut self) -> bool {
        if !self.replaying || self.state != State::Ready {
            return false;
        }
        let chunk = self.cfg.snap_chunk.min(self.up.max_frame() - 64).max(16);
        let mut moved = false;
        // About one chunk record of the snapshot per pass: then, if the next one is coming in from the
        // disk (a prefetch), the PD returns and the guardian works on what it has until the read's
        // completion wakes the PD again. Filling the whole ring at once would read the
        // chunks after it synchronously, spinning above the guardian's priority.
        let budget = self.log.as_ref().map(|l| l.log().chunk_size() as u64).unwrap_or(u64::MAX);
        let mut given = 0u64;
        while self.replaying && self.outbox.is_empty() {
            let log = self.log.as_mut().unwrap();
            if given >= budget {
                log.log_mut().replay_prefetch();
                if log.log().device().prefetched() > 0 {
                    break;
                }
                given = 0;
            }
            let item = if log.replay_pending() { log.replay_next(chunk) } else { Ok(None) };
            match item {
                Ok(Some(BatchEntry::Snapshot { batch_lsn, total, data, .. })) => {
                    given += data.len() as u64;
                    if !self.snap_begun {
                        self.outbox.push_back(Up::SnapBegin { upto: batch_lsn, total });
                        self.snap_begun = true;
                    }
                    if !data.is_empty() {
                        self.outbox.push_back(Up::SnapData { bytes: data.to_vec() });
                    }
                }
                Ok(Some(BatchEntry::Batch { lsn, data })) => self.outbox.push_back(Up::Batch { lsn, batch: data.to_vec() }),
                Ok(None) => {
                    self.outbox.push_back(Up::ReplayEnd { last: log.last(), durable: log.durable(), max_batch: log.max_batch() as u64, journal: { let g = log.log().geometry(); g.seg_count as u64 * g.seg_bytes() } });
                    self.replaying = false;
                    self.replay_report = Some(log.log().device().prefetch_served);
                }
                Err(e) => {
                    self.fail(log_code(&e), 0, "replay failed");
                    return true;
                }
            }
            moved = true;
            self.send_outbox();
        }
        // The ring is full (or the replay is over): the guardian works through it now. Let the disk
        // bring in the next snapshot chunk meanwhile instead of after (the Storage PD waits
        // for a synchronous read by spinning at a higher priority than the guardian).
        if let Some(log) = self.log.as_mut() {
            log.log_mut().replay_prefetch();
        }
        moved
    }

    /// Same policy as the host sink (`uno-foundation-serve/src/logsink.rs`, `policy_wants`):
    /// nothing is asked for when nothing was appended, nor when the estimated snapshot (the last
    /// one plus what was appended since, with a margin) would not fit the ring — the tail stays
    /// in the journal and appends end in an explicit `E_FULL` once the ring is full, not in a
    /// checkpoint that fails. Asked early when the ring gets tight, while it still fits.
    fn want_checkpoint(&self) -> bool {
        let Some(log) = self.log.as_ref() else { return false };
        if self.ckpt.is_some() {
            return false;
        }
        let l = log.log();
        let (used, total) = l.segments_used();
        let est = self.last_snap + self.since_bytes + self.since_bytes / 4;
        if self.since_batches == 0 || !l.checkpoint_fits(est) {
            return false;
        }
        let need = l.checkpoint_segments(est);
        let free = total.saturating_sub(used) as u64;
        self.since_bytes >= self.cfg.ckpt_bytes.max(self.last_snap)
            || self.since_batches >= self.cfg.ckpt_batches
            || (used * 2 > total && self.since_bytes >= self.last_snap / 2)
            || free <= need + need / 2 + 1
    }

    fn durable_msg(&self) -> Up {
        Up::Durable { lsn: self.log.as_ref().map(|l| l.durable()).unwrap_or(0), want_checkpoint: self.want_checkpoint() }
    }

    fn end_checkpoint(&mut self, c: CkptIn) {
        if c.refused {
            // No room for this snapshot: nothing was written, the journal is intact and the
            // tail replays; the Guardian learns it (`CkptRefused`, then `want_checkpoint` false)
            // and keeps appending until the ring is full (an explicit `E_FULL` then).
            self.checkpoints_refused += 1;
            self.outbox.push_back(Up::CkptRefused { upto: c.upto });
            self.outbox.push_back(self.durable_msg());
            return;
        }
        let log = self.log.as_mut().unwrap();
        match log.checkpoint_end() {
            Ok(()) => {
                self.checkpoints += 1;
                self.since_bytes = 0;
                self.since_batches = 0;
                self.last_snap = c.total;
                self.outbox.push_back(Up::Checkpointed { upto: c.upto });
                self.outbox.push_back(self.durable_msg());
            }
            Err(e) => {
                log.checkpoint_abort();
                self.fail(log_code(&e), c.upto, "checkpoint failed");
            }
        }
    }

    fn start_flight(&mut self) -> bool {
        if self.state != State::Ready || self.flight.is_some() || self.ckpt.is_some() {
            return false;
        }
        let log = self.log.as_mut().unwrap();
        if self.want <= log.durable() {
            return false;
        }
        match log.prepare_flush() {
            Err(e) => {
                self.fail(log_code(&e), self.want, "flush failed");
                true
            }
            Ok(None) => {
                // Already written and flushed by the log itself (an oversized batch).
                self.outbox.push_back(self.durable_msg());
                true
            }
            Ok(Some((p, target))) => {
                // A chunk must fit the data region, not only the driver's limit: with a 10-block region a 32-block
                // chunk never found room and the flight stood still for ever (pdbench seed 87).
                let c = &log.log_mut().device_mut().client;
                let per = (c.max_blocks as usize).min(c.region_blocks()).max(1) * BLOCK;
                let mut queue = VecDeque::new();
                for (lba, buf) in p.writes {
                    for (i, c) in buf.chunks(per).enumerate() {
                        queue.push_back((lba + (i * per / BLOCK) as u64, c.to_vec()));
                    }
                }
                self.flight = Some(Flight { last_lsn: p.last_lsn, target, queue, writes: Vec::new(), flush: None });
                self.flights += 1;
                true
            }
        }
    }

    /// Moves the flight on: submit what fits, collect completions, FLUSH after the last write,
    /// finish after the FLUSH.
    fn advance_flight(&mut self) -> bool {
        let Some(mut f) = self.flight.take() else { return false };
        let log = self.log.as_mut().unwrap();
        let client = &mut log.log_mut().device_mut().client;
        let mut moved = false;
        let mut failed = false;
        // Completions.
        f.writes.retain(|&id| match client.take(id) {
            Some(r) => {
                moved = true;
                if r.status != RespStatus::Ok as u32 || r.success_count == 0 {
                    failed = true;
                }
                false
            }
            None => true,
        });
        // Submissions.
        while !failed {
            let Some((lba, data)) = f.queue.front() else { break };
            if data.len() / BLOCK > client.region_blocks() {
                failed = true; // could never be submitted: an error, not a wait
                break;
            }
            match client.submit(ReqCode::Write, *lba, (data.len() / BLOCK) as u16, Some(data)) {
                Ok(id) => {
                    f.writes.push(id);
                    f.queue.pop_front();
                    moved = true;
                }
                Err(WouldBlock) => break,
            }
        }
        if !failed && f.queue.is_empty() && f.writes.is_empty() {
            match f.flush {
                None => {
                    if let Ok(id) = client.submit(ReqCode::Flush, 0, 0, None) {
                        f.flush = Some(id);
                        moved = true;
                    }
                }
                Some(id) => {
                    if let Some(r) = client.take(id) {
                        moved = true;
                        if r.status == RespStatus::Ok as u32 {
                            match log.complete_flush(f.last_lsn, f.target, true) {
                                Ok(()) => {
                                    self.outbox.push_back(self.durable_msg());
                                    return true;
                                }
                                Err(e) => {
                                    self.fail(log_code(&e), f.target, "flush failed");
                                    return true;
                                }
                            }
                        }
                        failed = true;
                    }
                }
            }
        }
        if failed {
            let _ = log.complete_flush(f.last_lsn, f.target, false);
            self.fail(E_STORAGE_FAILED, f.target, "device write or flush failed");
            return true;
        }
        self.flight = Some(f);
        moved
    }

    fn send_outbox(&mut self) -> bool {
        let mut moved = false;
        while let Some(m) = self.outbox.front() {
            if !self.up.has_room(m.payload_len()) || !m.send(&self.up) {
                break;
            }
            self.outbox.pop_front();
            self.sent = true;
            moved = true;
        }
        moved
    }
}
