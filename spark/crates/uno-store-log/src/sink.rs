// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The guardian-facing adapter: the `JournalSink` contract of `uno-guardian-core`
//! (`crates/uno-guardian-core/src/sink.rs` on `foundation/m1-core`) over a [`Log`]:
//!
//! - `append(batch) -> lsn`: batch LSNs are **dense** (1, 2, 3, …, continuing after the last
//!   replayed batch), unlike record LSNs (checkpoint records take record LSNs too). Each COMMIT
//!   payload is `u64 batch_lsn (LE)` followed by the batch.
//! - `flush(lsn)`: returns at once if `lsn` is already durable, otherwise one device FLUSH covers
//!   every batch appended so far (group commit). An error is final.
//! - `replay()`: the durable batches oldest first, once, before any append.
//!
//! `BatchLog` takes `&mut self` (the Storage PD is one event loop). Hosts with threads wrap it in
//! a mutex to implement the trait (`&self`); see `uno-foundation-serve`. Checkpoints are here too
//! ([`BatchLog::checkpoint`]); the guardian trait has no snapshot call yet, so a journal with a
//! checkpoint is replayed through [`BatchLog::replay_with_snapshot`].

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::dev::BlockDevice;
use crate::log::{CommitReader, Entry, Error, FormatOptions, Log, Pos, Prepared};

/// One replayed item of a [`BatchLog`].
pub enum BatchEntry<'a> {
    /// The view snapshot (chunks in order); `batch_lsn` = the last batch it includes.
    Snapshot { batch_lsn: u64, offset: u64, total: u64, data: &'a [u8] },
    Batch { lsn: u64, data: &'a [u8] },
}

pub struct BatchLog<D: BlockDevice> {
    log: Log<D>,
    /// The last batch LSN handed out.
    appended: u64,
    durable: u64,
    replayed: bool,
    /// `(batch lsn, record lsn)` of every batch since the last checkpoint: a checkpoint "as of
    /// batch N" needs N's record LSN.
    recs: VecDeque<(u64, u64)>,
    /// Batch LSN the newest snapshot includes (replay skips batches up to it).
    snap_batch: u64,
    /// A streamed checkpoint: `(upto, appended before it)` — a seeding one moves `appended`.
    open: Option<(u64, u64)>,
    /// A replay in progress ([`BatchLog::replay_next`]).
    rp: Option<ReplayState>,
    /// `(upto, checkpoint lsn)` of the newest snapshot and of the one before it (if this run
    /// wrote both): what [`BatchLog::snapshot_read`] reads back.
    snaps: [Option<(u64, u64)>; 2],
    /// Where some COMMITs lie: what [`BatchLog::hint`] gives the catch-up reader.
    marks: Marks,
}

/// Where the COMMIT of a batch lies, as the writer placed or replayed it: where a
/// [`BatchReader::read_hinted`] starts its walk instead of the journal's tail. A hint is only a
/// starting point: the reader checks the record there (seeded CRC, record LSN, epoch, the batch
/// LSN inside) and falls back to the walk from the tail when it does not match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHint {
    batch: u64,
    rec: u64,
    pos: Pos,
    epoch: u32,
}

impl BatchHint {
    /// The batch whose COMMIT this marks.
    pub fn batch(&self) -> u64 {
        self.batch
    }
    #[cfg(test)]
    pub(crate) fn rec_for_test(&self) -> u64 {
        self.rec
    }
    #[cfg(test)]
    pub(crate) fn pos_off_for_test(&self) -> u64 {
        self.pos.offset()
    }
    #[cfg(test)]
    pub(crate) fn forged(self, batch: u64, rec: u64, off: i64) -> BatchHint {
        BatchHint { batch, rec, pos: Pos::moved(self.pos, off), ..self }
    }
}

/// The first mark is kept every [`MARK_STRIDE`] bytes of journal (and at each segment's first
/// COMMIT): a read from a mark walks at most about one read window. At [`MAX_MARKS`] every other
/// mark goes and the stride doubles: memory stays bounded whatever the journal's size.
const MARK_STRIDE: u64 = 256 * 1024;
const MAX_MARKS: usize = 4096;

#[derive(Default)]
struct Marks {
    v: VecDeque<BatchHint>,
    stride: u64,
}

impl Marks {
    fn add(&mut self, batch: u64, (rec, pos, epoch): (u64, Pos, u32)) {
        if self.stride == 0 {
            self.stride = MARK_STRIDE;
        }
        if let Some(l) = self.v.back() {
            if batch <= l.batch || rec <= l.rec {
                return;
            }
            if l.pos.same_segment(&pos) && pos.offset() < l.pos.offset() + self.stride {
                return;
            }
        }
        self.v.push_back(BatchHint { batch, rec, pos, epoch });
        if self.v.len() > MAX_MARKS {
            let mut i = 0;
            self.v.retain(|_| {
                i += 1;
                i % 2 == 1
            });
            self.stride *= 2;
        }
    }

    /// Drops the marks of records older than `rec` (their segments are freed).
    fn prune(&mut self, rec: u64) {
        while self.v.front().is_some_and(|m| m.rec < rec) {
            self.v.pop_front();
        }
    }

    /// The last mark at or before batch `lsn`, of a batch at most `durable`.
    fn find(&self, lsn: u64, durable: u64) -> Option<BatchHint> {
        let n = self.v.partition_point(|m| m.batch <= lsn.min(durable));
        n.checked_sub(1).map(|i| self.v[i])
    }
}

/// What [`BatchLog::snapshot_read`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum SnapRead<'a> {
    /// `data`: the view's bytes at the offset asked (empty at or past its end; they end at a
    /// chunk's end: ask again from there); `total`: the view's length.
    Found { total: u64, data: &'a [u8] },
    /// The journal holds no snapshot as of that batch any more (two newer ones were written), or
    /// never did.
    Gone,
}

#[derive(Default)]
struct ReplayState {
    last: u64,
    snap: u64,
    recs: VecDeque<(u64, u64)>,
}

impl<D: BlockDevice> BatchLog<D> {
    pub fn format(dev: D, o: FormatOptions) -> Result<BatchLog<D>, Error> {
        Ok(BatchLog { log: Log::format(dev, o)?, appended: 0, durable: 0, replayed: true, recs: VecDeque::new(), snap_batch: 0, open: None, rp: None, snaps: [None; 2], marks: Marks::default() })
    }

    /// Opens the journal. Call [`BatchLog::replay`] (or `replay_with_snapshot`) next, before
    /// any append: it also learns where batch numbering continues.
    pub fn open(dev: D) -> Result<BatchLog<D>, Error> {
        Ok(BatchLog { log: Log::open(dev)?, appended: 0, durable: 0, replayed: false, recs: VecDeque::new(), snap_batch: 0, open: None, rp: None, snaps: [None; 2], marks: Marks::default() })
    }

    pub fn log(&self) -> &Log<D> {
        &self.log
    }
    pub fn log_mut(&mut self) -> &mut Log<D> {
        &mut self.log
    }
    pub fn durable(&self) -> u64 {
        self.durable
    }
    pub fn last(&self) -> u64 {
        self.appended
    }
    /// A fresh journal: nothing appended, no snapshot — [`BatchLog::checkpoint_upto`] may start
    /// it from a snapshot taken elsewhere.
    pub fn seedable(&self) -> bool {
        self.appended == 0 && self.snap_batch == 0 && self.replayed && self.open.is_none()
    }
    /// Has the replay still to be done (a journal opened, not formatted, and not replayed yet)?
    pub fn replay_pending(&self) -> bool {
        !self.replayed
    }

    /// The largest batch [`BatchLog::append`] takes: one record of the journal, less the batch
    /// LSN it carries. A larger one is `Error::TooLarge`.
    pub fn max_batch(&self) -> usize {
        self.log.max_record() - 8
    }

    pub fn append(&mut self, batch: &[u8]) -> Result<u64, Error> {
        if !self.replayed {
            return Err(Error::BadState("replay before the first append"));
        }
        let lsn = self.appended + 1;
        let rec = self.log.append_parts(&[&lsn.to_le_bytes(), batch])?;
        self.appended = lsn;
        self.recs.push_back((lsn, rec));
        self.marks.add(lsn, self.log.last_append_mark());
        Ok(lsn)
    }

    /// Where the catch-up read of batch `lsn` starts ([`BatchReader::read_hinted`]): the last
    /// known COMMIT at or before it, of a durable batch (its record is on the media). `None`: no
    /// mark (a batch older than this run's replay, or none yet) — the reader walks from the tail.
    pub fn hint(&self, lsn: u64) -> Option<BatchHint> {
        self.marks.find(lsn, self.durable)
    }

    /// Marks held now (tests, stats).
    pub fn marks(&self) -> usize {
        self.marks.v.len()
    }

    pub fn flush(&mut self, lsn: u64) -> Result<(), Error> {
        if lsn <= self.durable {
            return Ok(());
        }
        if lsn > self.appended {
            return Err(Error::BadArgument("flush past the last appended batch"));
        }
        let target = self.appended;
        self.log.flush(self.log.last_lsn())?;
        self.durable = target;
        Ok(())
    }

    /// Writes a snapshot of the views as of the last appended batch and frees old segments.
    pub fn checkpoint(&mut self, view: &[u8]) -> Result<(), Error> {
        self.checkpoint_upto(view, self.appended)
    }

    /// Writes `view` = the state after batch `upto` (`<= last`; later batches may already be
    /// appended: replay brings them on top). Makes everything appended durable, frees old
    /// segments. The whole-buffer form of [`BatchLog::checkpoint_begin`].
    pub fn checkpoint_upto(&mut self, view: &[u8], upto: u64) -> Result<(), Error> {
        self.checkpoint_begin(upto, view.len() as u64)?;
        let r = self.checkpoint_data(view).and_then(|_| self.checkpoint_end());
        if r.is_err() {
            self.checkpoint_abort();
        }
        r
    }

    /// Starts a streamed checkpoint of a `total`-byte view as of batch `upto` (see
    /// [`BatchLog::checkpoint_upto`] for `upto`, [`Log::checkpoint_begin`] for the rules: [`Error::Full`]
    /// before anything is written, no appends or flushes until the end). The view follows in
    /// pieces of any size ([`BatchLog::checkpoint_data`]); [`BatchLog::checkpoint_end`] writes it.
    pub fn checkpoint_begin(&mut self, upto: u64, total: u64) -> Result<(), Error> {
        if self.open.is_some() {
            return Err(Error::BadState("a checkpoint is being written"));
        }
        // A fresh journal (nothing appended, no snapshot yet) may start from a snapshot taken
        // elsewhere — a node restored from a seeded copy: the view is as of batch `upto`, the
        // next append is `upto + 1`.
        let seeding = self.seedable() && upto > 0;
        if !seeding && (upto > self.appended || upto < self.snap_batch) {
            return Err(Error::BadArgument("checkpoint upto outside (previous snapshot, last batch]"));
        }
        let before = self.appended;
        // The record LSN of batch `upto`, or a lower bound (replay skips batches <= upto).
        let floor = self.log.last_checkpoint().map(|c| c.1).unwrap_or(0);
        let rec = self.recs.iter().rev().find(|(b, _)| *b <= upto).map(|(_, r)| *r).unwrap_or(floor).max(floor);
        // The snapshot on disk is the batch LSN (8 bytes) followed by the view.
        self.log.checkpoint_begin(rec, 8 + total)?;
        if let Err(e) = self.log.checkpoint_data(&upto.to_le_bytes()) {
            self.log.checkpoint_abort();
            return Err(e);
        }
        if seeding {
            self.appended = upto;
        }
        self.open = Some((upto, before));
        Ok(())
    }

    /// The next piece of the view of the open checkpoint.
    pub fn checkpoint_data(&mut self, piece: &[u8]) -> Result<(), Error> {
        if self.open.is_none() {
            return Err(Error::BadState("no checkpoint is being written"));
        }
        self.log.checkpoint_data(piece)
    }

    /// Writes the rest of the open checkpoint and makes everything appended durable.
    pub fn checkpoint_end(&mut self) -> Result<(), Error> {
        let Some((upto, _)) = self.open else { return Err(Error::BadState("no checkpoint is being written")) };
        let ckpt = self.log.checkpoint_end()?;
        self.snaps = [Some((upto, ckpt)), self.snaps[0]];
        self.open = None;
        self.durable = self.appended;
        self.snap_batch = upto;
        while self.recs.front().is_some_and(|(b, _)| *b <= upto) {
            self.recs.pop_front();
        }
        self.marks.prune(self.log.oldest_live_lsn());
        Ok(())
    }

    /// Drops the open checkpoint (see [`Log::checkpoint_abort`]: what was written of it is ignored
    /// by recovery). Appends may go on.
    pub fn checkpoint_abort(&mut self) {
        if let Some((_, before)) = self.open.take() {
            self.appended = before;
        }
        self.log.checkpoint_abort();
    }

    /// Up to `max` bytes at `offset` of the view written by the checkpoint as of batch `upto`,
    /// read back from the media ([`Log::snapshot_read`]): the newest checkpoint or the one before
    /// it. The view is what the guardian gave ([`BatchLog::checkpoint_data`]), without the batch
    /// LSN the journal keeps in front of it. What a re-seed of the copy's keeper streams instead
    /// of holding the view a second time in the guardian's heap (review 11.11, HIGH-1 (d)).
    pub fn snapshot_read(&mut self, upto: u64, offset: u64, max: usize) -> Result<SnapRead<'_>, Error> {
        let Some((_, ckpt)) = self.snaps.iter().flatten().find(|s| s.0 == upto).copied() else { return Ok(SnapRead::Gone) };
        let Some(at) = offset.checked_add(8) else { return Err(Error::BadArgument("snapshot offset")) };
        Ok(match self.log.snapshot_read(ckpt, at, max)? {
            Some((total, data)) if total >= 8 => SnapRead::Found { total: total - 8, data },
            _ => SnapRead::Gone,
        })
    }

    /// See [`Log::prepare_flush`]; also returns the batch LSN durable once it completes.
    pub fn prepare_flush(&mut self) -> Result<Option<(Prepared, u64)>, Error> {
        match self.log.prepare_flush()? {
            Some(p) => Ok(Some((p, self.appended))),
            None => {
                // Nothing pending and nothing in flight: every appended batch is on the disk and
                // flushed (a batch that outgrew the mirror slot was flushed by the log itself).
                self.durable = self.appended;
                Ok(None)
            }
        }
    }

    /// See [`Log::complete_flush`]; `target` from [`BatchLog::prepare_flush`].
    pub fn complete_flush(&mut self, last_lsn: u64, target: u64, ok: bool) -> Result<(), Error> {
        self.log.complete_flush(last_lsn, ok)?;
        self.durable = self.durable.max(target);
        Ok(())
    }

    /// Every durable batch, oldest first (the guardian's `replay`). A journal with a checkpoint
    /// cannot be replayed batch-only: [`Error::BadState`].
    pub fn replay(&mut self) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let mut out = Vec::new();
        self.replay_with_snapshot(|e| match e {
            BatchEntry::Batch { lsn, data } => {
                out.push((lsn, data.to_vec()));
                Ok(())
            }
            BatchEntry::Snapshot { .. } => Err(Error::BadState("journal has a checkpoint: replay with the snapshot")),
        })?;
        Ok(out)
    }

    /// The snapshot (if any) and the batches after it.
    pub fn replay_with_snapshot(&mut self, mut f: impl FnMut(BatchEntry<'_>) -> Result<(), Error>) -> Result<(), Error> {
        while let Some(e) = self.replay_next(usize::MAX)? {
            f(e)?;
        }
        Ok(())
    }

    /// The replay one item at a time (resumable): the snapshot in pieces of at most `max` bytes,
    /// then the batches after it; `None` at the end, and from then on appends are allowed. Memory:
    /// one record, whatever the snapshot's size.
    pub fn replay_next(&mut self, max: usize) -> Result<Option<BatchEntry<'_>>, Error> {
        if self.replayed {
            return Err(Error::BadState("replay only once, right after open"));
        }
        let max = max.max(16);
        let rp = self.rp.get_or_insert_with(ReplayState::default);
        // Batches already in the snapshot are skipped: look at each item, keep the first one to
        // hand out, then take it again from the log's cache (no borrow across the loop).
        loop {
            let Some(e) = self.log.replay_next(max)? else {
                let rp = self.rp.take().unwrap_or_default();
                self.appended = rp.last;
                self.durable = rp.last;
                self.snap_batch = rp.snap;
                self.recs = rp.recs;
                self.replayed = true;
                // the snapshot just replayed can be read back; the one before it is not tracked
                // across a restart (a reader starts over from a checkpoint of this run)
                self.snaps = [self.log.last_checkpoint().filter(|_| rp.snap > 0).map(|c| (rp.snap, c.0)), None];
                return Ok(None);
            };
            match e {
                Entry::Snapshot { offset: 0, total, data, .. } => {
                    // The first 8 bytes of the view are the batch LSN.
                    if data.len() < 8 || total < 8 {
                        return Err(Error::Corrupt { lsn: 0, what: "snapshot without its batch lsn" });
                    }
                    let bl = u64::from_le_bytes(data[..8].try_into().unwrap());
                    rp.last = bl;
                    rp.snap = bl;
                }
                Entry::Snapshot { .. } => {}
                Entry::Commit { lsn, data } => {
                    if data.len() < 8 {
                        return Err(Error::Corrupt { lsn, what: "commit without its batch lsn" });
                    }
                    let bl = u64::from_le_bytes(data[..8].try_into().unwrap());
                    // Batches inside the snapshot too: the copy's catch-up may still read them.
                    if let Some(m) = self.log.replay_commit_mark() {
                        self.marks.add(bl, m);
                    }
                    if bl <= rp.snap {
                        // Appended before the snapshot was taken, already in it.
                        continue;
                    }
                    if bl != rp.last + 1 {
                        return Err(Error::Corrupt { lsn, what: "batch lsn not dense" });
                    }
                    rp.last = bl;
                    rp.recs.push_back((bl, lsn));
                }
            }
            break;
        }
        let bl = self.rp.as_ref().map(|r| r.last).unwrap_or(0);
        Ok(Some(match self.log.replay_current()? {
            // Strip the batch LSN for the caller.
            Entry::Snapshot { offset, total, data, .. } => {
                let skip = if offset == 0 { 8 } else { 0 };
                BatchEntry::Snapshot { batch_lsn: bl, offset: offset.saturating_sub(8), total: total - 8, data: &data[skip..] }
            }
            Entry::Commit { data, .. } => BatchEntry::Batch { lsn: bl, data: &data[8..] },
        }))
    }
}

/// What [`BatchReader::read`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchRead {
    /// The guardian's encoded batch.
    Found(Vec<u8>),
    /// Past the end of what is on the media now (not appended, or not written yet).
    NotYet,
    /// Older than every batch the journal still holds: a checkpoint freed it. `oldest` is the
    /// first batch the walk found.
    Gone { oldest: u64 },
}

/// Batches by batch LSN, read from the device of a live [`BatchLog`] through a second handle
/// (the writer keeps appending): what the copy keeper's catch-up streams (M1_SPEC §14). Reads in
/// increasing order cost one step of the walk each; a read at or behind the last one starts a
/// new walk from the oldest live segment. Holds no state of the writer; never writes.
#[derive(Default)]
pub struct BatchReader {
    r: Option<CommitReader>,
    /// Batch LSN of the last COMMIT walked (0: none).
    last: u64,
    /// The first batch LSN this walk found.
    first: u64,
    /// Reads answered from a hint, and hints that did not match (the walk from the tail answered).
    pub hint_hits: u64,
    pub hint_misses: u64,
}

impl BatchReader {
    pub fn new() -> BatchReader {
        BatchReader::default()
    }

    fn reopen<D: BlockDevice>(&mut self, dev: &mut D) -> Result<(), Error> {
        self.r = Some(CommitReader::open(dev)?);
        self.last = 0;
        self.first = 0;
        Ok(())
    }

    /// [`BatchReader::read`] starting from `hint` ([`BatchLog::hint`]) when the walk would
    /// otherwise start over from the tail or stand further back: a read of a recent batch right
    /// after a restart costs about one read window, not a walk of the live tail. The
    /// hint is checked, not trusted: the record at it must be the COMMIT of the hinted batch
    /// (seeded CRC, record LSN, epoch, batch LSN) and the batches after it dense; on any mismatch
    /// the walk from the tail answers, as [`BatchReader::read`] does. Never a wrong batch.
    pub fn read_hinted<D: BlockDevice>(&mut self, dev: &mut D, lsn: u64, hint: Option<BatchHint>) -> Result<BatchRead, Error> {
        if lsn == 0 {
            return Err(Error::BadArgument("batch lsn 0"));
        }
        if let Some(h) = hint {
            let restart = self.r.is_none() || lsn <= self.last;
            if h.batch <= lsn && (restart || h.batch > self.last) {
                if let Some(r) = self.read_from(dev, lsn, h)? {
                    self.hint_hits += 1;
                    return Ok(r);
                }
                self.hint_misses += 1;
                self.r = None;
            }
        }
        self.read(dev, lsn)
    }

    /// The walk from `h`; `None`: the hint does not match what is on the media.
    fn read_from<D: BlockDevice>(&mut self, dev: &mut D, lsn: u64, h: BatchHint) -> Result<Option<BatchRead>, Error> {
        let Some(mut r) = CommitReader::open_at(dev, h.rec, h.pos, h.epoch)? else { return Ok(None) };
        let mut last = 0u64;
        let mut retried = false;
        loop {
            match r.next_commit(dev)? {
                Some((rec, p)) => {
                    if p.len() < 8 {
                        return Ok(None);
                    }
                    let bl = u64::from_le_bytes(p[..8].try_into().unwrap());
                    let ok = if last == 0 { rec == h.rec && bl == h.batch } else { bl == last + 1 };
                    if !ok || bl > lsn {
                        return Ok(None);
                    }
                    last = bl;
                    if bl == lsn {
                        self.r = Some(r);
                        self.last = bl;
                        self.first = h.batch;
                        return Ok(Some(BatchRead::Found(p[8..].to_vec())));
                    }
                }
                // The hinted record is not there (its segment freed and reused, or a forged hint).
                None if last == 0 => return Ok(None),
                None if retried => {
                    // Past the end of what is on the media: go on from here next time.
                    self.r = Some(r);
                    self.last = last;
                    self.first = h.batch;
                    return Ok(Some(BatchRead::NotYet));
                }
                None => {
                    retried = true;
                    if r.tail_moved(dev)? {
                        return Ok(None);
                    }
                    r.refresh();
                }
            }
        }
    }

    /// Batch `lsn` (1-based, the guardian's numbering).
    pub fn read<D: BlockDevice>(&mut self, dev: &mut D, lsn: u64) -> Result<BatchRead, Error> {
        if lsn == 0 {
            return Err(Error::BadArgument("batch lsn 0"));
        }
        if self.r.is_none() || lsn <= self.last {
            self.reopen(dev)?;
        }
        let mut retried = false;
        loop {
            let r = self.r.as_mut().ok_or(Error::BadState("reader not open"))?;
            match r.next_commit(dev)? {
                Some((rec, p)) => {
                    if p.len() < 8 {
                        return Err(Error::Corrupt { lsn: rec, what: "commit without its batch lsn" });
                    }
                    let bl = u64::from_le_bytes(p[..8].try_into().unwrap());
                    if self.last != 0 && bl != self.last + 1 {
                        return Err(Error::Corrupt { lsn: rec, what: "batch lsn not dense" });
                    }
                    if self.first == 0 {
                        self.first = bl;
                    }
                    self.last = bl;
                    if bl < lsn {
                        continue;
                    }
                    if bl == lsn {
                        return Ok(BatchRead::Found(p[8..].to_vec()));
                    }
                    return Ok(BatchRead::Gone { oldest: self.first });
                }
                None if retried => return Ok(BatchRead::NotYet),
                None => {
                    // The end, or blocks cached before the writer filled them; a checkpoint may
                    // also have freed the segment under the cursor. One more look.
                    retried = true;
                    if r.tail_moved(dev)? {
                        self.reopen(dev)?;
                    } else {
                        r.refresh();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod marks_tests {
    use super::*;

    #[test]
    fn marks_stay_bounded_sorted_and_pruned() {
        let mut m = Marks::default();
        // 64 Ki COMMITs of 64 KiB over 4 MiB segments: 4 GiB of journal.
        let per_seg = 64u64;
        for i in 1..=65536u64 {
            let seg = (i - 1) / per_seg;
            let pos = Pos::at((seg % 1000) as u32, seg + 1, 4096 + ((i - 1) % per_seg) * 65536);
            m.add(i, (i * 2, pos, 1));
        }
        assert!(m.v.len() <= MAX_MARKS, "{} marks", m.v.len());
        assert!(m.v.len() > MAX_MARKS / 4, "{} marks", m.v.len());
        assert!(m.v.iter().zip(m.v.iter().skip(1)).all(|(a, b)| a.batch < b.batch && a.rec < b.rec));
        // the nearest mark at or before, and never past what is durable
        let h = m.find(40000, u64::MAX).unwrap();
        assert!(h.batch <= 40000 && 40000 - h.batch < 65536 / (MAX_MARKS as u64 / 4));
        assert!(m.find(40000, 100).unwrap().batch <= 100);
        assert_eq!(m.find(0, u64::MAX), None);
        // a duplicate or an older batch is not marked again
        let n = m.v.len();
        let lb = m.v.back().unwrap().batch;
        m.add(lb, (1 << 40, Pos::at(1, 1 << 30, 4096), 1));
        m.add(10, (1 << 40, Pos::at(1, 1 << 30, 4096), 1));
        assert_eq!(m.v.len(), n);
        m.prune(2 * 30000);
        assert!(m.v.front().unwrap().rec >= 60000);
        assert!(m.find(29999, u64::MAX).is_none());
    }
}
