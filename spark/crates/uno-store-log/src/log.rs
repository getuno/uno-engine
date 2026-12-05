// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The journal: format, open (recovery), append, group-commit flush, checkpoint, replay.
//! The on-disk layout and the recovery rules are in FORMAT.md; this file follows it.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::crc::{self, Seed};
use crate::dev::{BLOCK, BlockDevice, DevError};
use crate::format::*;

/// Why an operation failed. Nothing is ever returned silently damaged: unreadable acknowledged
/// data is [`Error::Corrupt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The device failed. The log is now read-only ([`Error::Failed`] from then on).
    Io(DevError),
    /// An earlier write or flush failed: no more writes (M1_SPEC §13.5, no silent retry).
    Failed,
    /// Neither superblock copy is valid (not formatted, or both copies damaged).
    NoSuperblock,
    /// The superblock does not fit the device, or bad format options.
    Geometry(&'static str),
    /// Acknowledged data is damaged or missing. `lsn` is the first LSN that cannot be read.
    Corrupt { lsn: u64, what: &'static str },
    /// Every segment is live: write a checkpoint so older segments can be reused.
    Full,
    /// A record larger than a segment.
    TooLarge,
    BadArgument(&'static str),
    BadState(&'static str),
}

impl From<DevError> for Error {
    fn from(e: DevError) -> Error {
        Error::Io(e)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "device error: {e:?}"),
            Error::Failed => f.write_str("the log failed earlier and is read-only"),
            Error::NoSuperblock => f.write_str("no valid superblock"),
            Error::Geometry(w) => write!(f, "bad geometry: {w}"),
            Error::Corrupt { lsn, what } => write!(f, "corrupt journal at lsn {lsn}: {what}"),
            Error::Full => f.write_str("journal full: every segment is live (a checkpoint is needed, or the ring cannot hold one: a larger journal)"),
            Error::TooLarge => f.write_str("record larger than a segment"),
            Error::BadArgument(w) => write!(f, "bad argument: {w}"),
            Error::BadState(w) => write!(f, "bad state: {w}"),
        }
    }
}

/// Format-time choices.
#[derive(Clone, Copy, Debug)]
pub struct FormatOptions {
    /// Random per format. Seeds every record checksum: data of an older format never parses.
    pub disk_uuid: [u8; 16],
    pub node_uuid: [u8; 16],
    /// Segment size in blocks (M1_SPEC: 64 MiB = 16384).
    pub seg_blocks: u32,
    /// Size of one tail-mirror slot in blocks (header + images). Also caps one write batch.
    pub mirror_blocks: u32,
}

impl FormatOptions {
    pub fn new(disk_uuid: [u8; 16]) -> FormatOptions {
        // 64 MiB segments; 2 MiB + 1 block mirror slots, so a COMMIT up to 2 MiB - 4 KiB fits
        // (the API caps request bodies at 1 MB).
        FormatOptions { disk_uuid, node_uuid: [0; 16], seg_blocks: 16384, mirror_blocks: 513 }
    }
}

/// What recovery found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// The last LSN on disk (everything up to it is now durable).
    pub end_lsn: u64,
    /// The epoch this open writes with.
    pub epoch: u32,
    /// `(checkpoint lsn, snapshot lsn)` replay starts from, if any.
    pub checkpoint: Option<(u64, u64)>,
    /// A newer checkpoint was damaged and an older one is used.
    pub fell_back: bool,
    /// The last flushed batch was rewritten from the tail mirror.
    pub mirror_repaired: bool,
    /// Segment headers that were unreadable and were rewritten from the segment's first record.
    pub headers_repaired: u32,
    /// Records walked (all types) and their bytes.
    pub records: u64,
    pub bytes: u64,
    /// Live segments.
    pub segments: u32,
    /// Snapshot bytes whose payload CRCs and snapshot CRC open checked (the chosen checkpoint's,
    /// plus any newer one that failed): open walks every other snapshot chunk by its header only
    /// (FORMAT.md «Recovery», step 5).
    pub snapshot_checked: u64,
}

/// One replayed item: first the snapshot of the chosen checkpoint (in chunks, in order), then
/// every COMMIT after the snapshot's LSN.
#[derive(Debug, PartialEq, Eq)]
pub enum Entry<'a> {
    Snapshot { lsn: u64, offset: u64, total: u64, data: &'a [u8] },
    Commit { lsn: u64, data: &'a [u8] },
}

#[derive(Debug)]
pub enum ReplayError<E> {
    Log(Error),
    Visitor(E),
}

impl<E> From<Error> for ReplayError<E> {
    fn from(e: Error) -> Self {
        ReplayError::Log(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pos {
    idx: u32,
    seq: u64,
    off: u64,
}

impl Pos {
    pub(crate) fn same_segment(&self, o: &Pos) -> bool {
        self.idx == o.idx && self.seq == o.seq
    }
    pub(crate) fn offset(&self) -> u64 {
        self.off
    }
    #[cfg(test)]
    pub(crate) fn at(idx: u32, seq: u64, off: u64) -> Pos {
        Pos { idx, seq, off }
    }
    #[cfg(test)]
    pub(crate) fn moved(p: Pos, by: i64) -> Pos {
        Pos { off: p.off.wrapping_add_signed(by), ..p }
    }
}

#[derive(Clone, Copy, Debug)]
struct SegInfo {
    idx: u32,
    seq: u64,
    first_lsn: u64,
    epoch: u32,
}

#[derive(Clone, Copy, Debug)]
struct Ckpt {
    lsn: u64,
    snap_lsn: u64,
    first_chunk_lsn: u64,
    chunk_count: u32,
    total: u64,
    snap_crc: u32,
    chunk_pos: Pos,
    chunk_epoch: u32,
    rec_pos: Pos,
}

struct Ext {
    idx: u32,
    start_off: u64,
    lba: u64,
    data: Vec<u8>,
}

/// Reads a window of one segment.
struct Reader {
    idx: u32,
    start: u64,
    buf: Vec<u8>,
    /// The last record probed was a snapshot chunk walked by its header only: the next header is
    /// most likely another chunk's, a chunk length further on, so read only a small window there
    /// instead of [`WINDOW`] bytes of payload nobody looks at.
    skipping: bool,
}

const WINDOW: u64 = 256 * 1024;
/// What a header-only probe reads after a skipped chunk: the record header and the chunk header.
const SMALL_WINDOW: u64 = 2 * BLOCK as u64;

impl Reader {
    fn new() -> Reader {
        Reader { idx: u32::MAX, start: 0, buf: Vec::new(), skipping: false }
    }

    /// `[off, off+len)` of segment `idx` (caller keeps it inside the segment).
    fn get<D: BlockDevice>(&mut self, dev: &mut D, g: &Geometry, idx: u32, off: u64, len: u64) -> Result<&[u8], DevError> {
        self.get_w(dev, g, idx, off, len, WINDOW)
    }

    /// [`Reader::get`] reading at least `window` bytes on a miss.
    fn get_w<D: BlockDevice>(&mut self, dev: &mut D, g: &Geometry, idx: u32, off: u64, len: u64, window: u64) -> Result<&[u8], DevError> {
        let have = self.idx == idx && off >= self.start && off + len <= self.start + self.buf.len() as u64;
        if !have {
            let start = off / BLOCK as u64 * BLOCK as u64;
            let end = align_block(off + len).max(start + window).min(g.seg_bytes());
            let buf_end = self.start + self.buf.len() as u64;
            let keep = self.idx == idx && start >= self.start && start < buf_end && buf_end < end;
            self.idx = u32::MAX;
            if keep {
                // The window holds a prefix (a record header read with the window, its payload
                // going further): keep it and read only the rest, not those blocks again.
                self.buf.drain(..(start - self.start) as usize);
                let have_len = self.buf.len();
                self.buf.resize((end - start) as usize, 0);
                dev.read(g.seg_lba(idx) + buf_end / BLOCK as u64, &mut self.buf[have_len..])?;
            } else {
                self.buf.resize((end - start) as usize, 0);
                dev.read(g.seg_lba(idx) + start / BLOCK as u64, &mut self.buf)?;
            }
            self.idx = idx;
            self.start = start;
        }
        let a = (off - self.start) as usize;
        Ok(&self.buf[a..a + len as usize])
    }

    fn forget(&mut self) {
        self.idx = u32::MAX;
    }
}

enum Probe {
    Bad,
    /// A valid record; `payload_ok == false` only for a snapshot chunk whose payload is damaged.
    /// A chunk walked by its header only ([`Ctx::skip_chunks`]) comes as `true`: its payload was
    /// not read, the walk accepts it either way.
    Rec(RecHeader, bool),
}

enum Event {
    /// A segment entered; `true` = its header block is unreadable and the header was inferred from the
    /// segment's first record (FORMAT.md §Recovery 2.3): open rewrites it.
    Segment(SegHeader, bool),
    Record(RecHeader, Pos, bool),
    End,
}

/// Walks the chain of records by the rules of FORMAT.md §Recovery. Deterministic: the same bytes
/// give the same walk, which is what lets the writer resume exactly where the reader stops.
struct Cursor {
    pos: Pos,
    expect: u64,
    floor: u32,
    max_epoch: u32,
    entered: bool,
}

struct Ctx<'a, D> {
    dev: &'a mut D,
    g: &'a Geometry,
    seed: Seed,
    /// Walk snapshot chunks by their header only (the payload is not read), except those with an
    /// LSN in `verify`. The walk is the same either way: a chunk with a good header is accepted
    /// whatever its payload (FORMAT.md «Recovery» 2). Whoever needs a chunk's bytes walks with
    /// `false` and checks them.
    skip_chunks: bool,
    verify: (u64, u64),
}

/// An empty LSN range for [`Ctx::verify`].
const NO_LSNS: (u64, u64) = (1, 0);

impl<'a, D: BlockDevice> Ctx<'a, D> {
    /// A walk that reads and checks every payload.
    fn full(dev: &'a mut D, g: &'a Geometry, seed: Seed) -> Ctx<'a, D> {
        Ctx { dev, g, seed, skip_chunks: false, verify: NO_LSNS }
    }

    /// A walk that reads snapshot chunks by their header only, except those in `verify`.
    fn headers(dev: &'a mut D, g: &'a Geometry, seed: Seed, verify: (u64, u64)) -> Ctx<'a, D> {
        Ctx { dev, g, seed, skip_chunks: true, verify }
    }

    fn probe(&mut self, rd: &mut Reader, p: Pos, expect: u64, floor: u32, max_epoch: u32) -> Result<Probe, DevError> {
        let seg = self.g.seg_bytes();
        if p.off < BLOCK as u64 || p.off + REC_HEADER as u64 > seg {
            return Ok(Probe::Bad);
        }
        let window = if rd.skipping { SMALL_WINDOW } else { WINDOW };
        let hb = rd.get_w(self.dev, self.g, p.idx, p.off, REC_HEADER as u64, window)?;
        let Some(h) = decode_rec(self.seed, hb) else { return Ok(Probe::Bad) };
        if h.lsn != expect || h.epoch < floor || h.epoch > max_epoch || p.off + h.size() > seg || h.ack_lsn >= h.lsn {
            return Ok(Probe::Bad);
        }
        if h.typ == T_SNAP_CHUNK && self.skip_chunks && !(self.verify.0..=self.verify.1).contains(&h.lsn) {
            rd.skipping = true;
            return Ok(Probe::Rec(h, true));
        }
        rd.skipping = false;
        let pl = rd.get(self.dev, self.g, p.idx, p.off + REC_HEADER as u64, h.len as u64)?;
        let ok = self.seed.crc(pl) == h.pcrc;
        if ok {
            Ok(Probe::Rec(h, true))
        } else if h.typ == T_SNAP_CHUNK {
            Ok(Probe::Rec(h, false))
        } else {
            Ok(Probe::Bad)
        }
    }

    fn seg_header(&mut self, idx: u32) -> Result<Option<SegHeader>, DevError> {
        let mut b = vec![0u8; BLOCK];
        self.dev.read(self.g.seg_lba(idx), &mut b)?;
        Ok(decode_seg(&self.g.disk_uuid, &b).filter(|h| h.idx == idx))
    }

    fn next(&mut self, rd: &mut Reader, c: &mut Cursor) -> Result<Event, DevError> {
        let mut cands = [Some(c.pos), None];
        if c.pos.off % BLOCK as u64 != 0 {
            cands[1] = Some(Pos { off: align_block(c.pos.off), ..c.pos });
        }
        for p in cands.into_iter().flatten() {
            if let Probe::Rec(h, ok) = self.probe(rd, p, c.expect, c.floor, c.max_epoch)? {
                c.pos = Pos { off: p.off + h.size(), ..p };
                c.expect += 1;
                c.floor = h.epoch;
                c.entered = false;
                return Ok(Event::Record(h, p, ok));
            }
        }
        if !c.entered {
            let nidx = (c.pos.idx + 1) % self.g.seg_count;
            let seq = c.pos.seq + 1;
            if let Some(h) = self.seg_header(nidx)? {
                if h.seq == seq && h.first_lsn == c.expect && h.epoch >= c.floor && h.epoch <= c.max_epoch && h.ack_lsn < h.first_lsn {
                    c.pos = Pos { idx: nidx, seq: h.seq, off: BLOCK as u64 };
                    c.floor = h.epoch;
                    c.entered = true;
                    return Ok(Event::Segment(h, false));
                }
            }
            // The header block is unreadable or stale (a flipped bit, a lost write of the header while
            // the records persisted): the segment's first record decides. It passes the same checks a
            // header-led entry would apply to it (our seeded CRC, `lsn == expect`, the epoch bounds), and
            // a header is fully determined by it, so the chain goes on and open rewrites the header.
            let first = Pos { idx: nidx, seq, off: BLOCK as u64 };
            if let Probe::Rec(h, _) = self.probe(rd, first, c.expect, c.floor, c.max_epoch)? {
                let inferred = SegHeader { seq, idx: nidx, epoch: h.epoch, first_lsn: c.expect, ack_lsn: h.ack_lsn };
                c.pos = first;
                c.floor = h.epoch;
                c.entered = true;
                return Ok(Event::Segment(inferred, true));
            }
        }
        Ok(Event::End)
    }

    /// Largest `ack_lsn` of any of our records at or after `from` in segment `idx` with
    /// `lsn >= expect`: evidence that LSNs up to it were acknowledged.
    fn max_ack_in(&mut self, rd: &mut Reader, idx: u32, from: u64, expect: u64) -> Result<u64, DevError> {
        let seg = self.g.seg_bytes();
        let mut best = 0;
        let mut off = align8(from.max(BLOCK as u64));
        while off + REC_HEADER as u64 <= seg {
            let hb = rd.get(self.dev, self.g, idx, off, REC_HEADER as u64)?;
            if hb[0] == (REC_MAGIC & 0xFF) as u8 && hb[1] == (REC_MAGIC >> 8) as u8 {
                if let Some(h) = decode_rec(self.seed, hb) {
                    if h.lsn >= expect && h.ack_lsn < h.lsn {
                        best = best.max(h.ack_lsn);
                    }
                }
            }
            off += 8;
        }
        Ok(best)
    }
}

/// A checkpoint's chunks as the scan sees them: by their headers (FORMAT.md «Recovery» 2, 5).
struct Building {
    snap_lsn: u64,
    first_chunk_lsn: u64,
    pos: Pos,
    epoch: u32,
    next_off: u64,
    total: u64,
    count: u32,
    damaged: bool,
    next_lsn: u64,
}

struct Scan {
    end: Pos,
    end_lsn: u64,
    floor: u32,
    segs: Vec<SegInfo>,
    ckpts: Vec<(Ckpt, bool)>,
    damaged_chunks: Vec<u64>,
    /// Segment headers inferred from their first record: open rewrites these blocks.
    inferred: Vec<SegHeader>,
    records: u64,
    bytes: u64,
}

/// The journal over a block device.
pub struct Log<D: BlockDevice> {
    dev: D,
    g: Geometry,
    seed: Seed,
    sb: SbState,
    epoch: u32,
    cur: Pos,
    next_lsn: u64,
    durable: u64,
    segs: VecDeque<SegInfo>,
    last_ckpt: Option<Ckpt>,
    /// The checkpoint before `last_ckpt`, if this run wrote both: its chunks stay live until the
    /// next checkpoint ends ([`Log::snapshot_read`] reads either). `None` after an open.
    prev_ckpt: Option<Ckpt>,
    /// Where [`Log::snapshot_read`] stands.
    snap_cur: Option<SnapCur>,
    pending: Vec<Ext>,
    pending_first: u64,
    mirror_counter: u64,
    failed: bool,
    in_flight: Option<u64>,
    internal_done: u64,
    rec: Recovery,
    replay_plan: Option<ReplayPlan>,
    replay_cur: Option<ReplayCur>,
    last_rec_pos: Pos,
    /// A checkpoint being written ([`Log::checkpoint_begin`] .. [`Log::checkpoint_end`]).
    open_ckpt: Option<OpenCkpt>,
}

/// A streamed checkpoint in progress: the snapshot arrives in pieces of any size and goes out
/// in chunk records of [`Log::chunk_size`] bytes, the same records [`Log::checkpoint`] writes.
struct OpenCkpt {
    snap_lsn: u64,
    total: u64,
    /// Bytes taken so far (written or in `buf`).
    got: u64,
    /// Seeded CRC state over the snapshot bytes so far.
    crc: u32,
    first_chunk_lsn: u64,
    chunk_pos: Option<Pos>,
    count: u32,
    /// The chunk being filled (less than one chunk).
    buf: Vec<u8>,
}

/// A walk over one checkpoint's chunk records ([`Log::snapshot_read`]).
struct SnapCur {
    /// The CHECKPOINT record's LSN.
    ckpt: u64,
    rd: Reader,
    cur: Cursor,
    /// Chunk records walked so far; `rec` is chunk `chunks - 1`.
    chunks: u32,
    /// The chunk under the walk: its record, payload length (chunk header included).
    rec: Option<(Pos, u64)>,
}

/// Where a resumable replay stands ([`Log::replay_next`]).
struct ReplayCur {
    plan: ReplayPlan,
    rd: Reader,
    cur: Cursor,
    /// Chunk records of the snapshot taken so far; `None` once in the COMMIT part.
    chunks: Option<u32>,
    /// The snapshot chunk being handed out in pieces.
    rec: Option<PieceRec>,
    done: bool,
    /// The item handed out last: `(segment, offset, length, entry)`.
    last: Option<(u32, u64, u64, Out)>,
}

#[derive(Clone, Copy)]
struct PieceRec {
    pos: Pos,
    /// Payload length (chunk header included).
    len: u64,
    /// The chunk's offset in the snapshot.
    chunk_off: u64,
    /// Snapshot bytes of this chunk handed out so far.
    given: u64,
}

#[derive(Clone, Copy)]
enum Out {
    Snap { lsn: u64, offset: u64, total: u64 },
    Commit { lsn: u64 },
}

#[derive(Clone)]
struct ReplayPlan {
    ckpt: Option<Ckpt>,
    from_lsn: u64,
    end_lsn: u64,
    segs: Vec<SegInfo>,
    max_epoch: u32,
}

impl<D: BlockDevice> Log<D> {
    /// Formats the device (destroys the old journal) and opens it.
    pub fn format(mut dev: D, o: FormatOptions) -> Result<Log<D>, Error> {
        if o.seg_blocks < 4 || o.mirror_blocks < 4 {
            return Err(Error::Geometry("segment >= 4 blocks, mirror slot >= 4 blocks"));
        }
        let area_start = 2 + 2 * o.mirror_blocks as u64;
        let blocks = dev.blocks();
        let seg_count = blocks.saturating_sub(area_start) / o.seg_blocks as u64;
        if seg_count < 3 || seg_count > u32::MAX as u64 {
            return Err(Error::Geometry("device too small for 3 segments"));
        }
        let g = Geometry {
            disk_uuid: o.disk_uuid,
            node_uuid: o.node_uuid,
            seg_blocks: o.seg_blocks,
            seg_count: seg_count as u32,
            mirror_blocks: o.mirror_blocks,
            area_start,
        };
        let zero = [0u8; BLOCK];
        dev.write(g.mirror_lba(0), &zero)?;
        dev.write(g.mirror_lba(1), &zero)?;
        let h = SegHeader { seq: 1, idx: 0, epoch: 0, first_lsn: 1, ack_lsn: 0 };
        dev.write(g.seg_lba(0), &encode_seg(&g.disk_uuid, &h))?;
        dev.flush()?;
        let mut sb = SbState { generation: 0, epoch: 0, tail_idx: 0, tail_seq: 1, tail_first_lsn: 1, durable_lsn: 0, ckpt_lsn: 0, prev_ckpt_lsn: 0 };
        write_sb(&mut dev, &g, &mut sb)?;
        Log::open(dev)
    }

    /// Opens the journal: finds the last valid LSN, repairs the last batch from the tail mirror
    /// if needed, checks that nothing acknowledged is missing, starts a new epoch.
    pub fn open(mut dev: D) -> Result<Log<D>, Error> {
        let (g, sb) = read_sb(&mut dev)?;
        let seed = Seed::new(&g.disk_uuid);
        let max_epoch = sb.epoch;
        let mirror = read_mirror(&mut dev, &g, seed)?;
        // Snapshot chunks are walked by their header only, except in the mirror's range: a damaged
        // chunk there is repaired from the mirror (step 3), so its payload is checked during the walk.
        let verify = mirror.as_ref().map(|(m, _)| (m.first_lsn, m.last_lsn)).unwrap_or(NO_LSNS);

        let mut scan = scan(&mut dev, &g, seed, &sb, max_epoch, verify)?;
        #[cfg(feature = "std")]
        if std::env::var_os("UNO_STORE_TRACE").is_some() {
            std::eprintln!("[open] sb: epoch {} tail idx {} seq {} first {} durable {} ckpt {}; scan end lsn {} at {:?}; mirror {:?}", sb.epoch, sb.tail_idx, sb.tail_seq, sb.tail_first_lsn, sb.durable_lsn, sb.ckpt_lsn, scan.end_lsn, scan.end, mirror.as_ref().map(|(m, _)| (m.epoch, m.counter, m.first_lsn, m.last_lsn, m.ack_lsn)));
        }
        let mut repaired = false;
        if let Some((m, images)) = &mirror {
            let next = scan.end_lsn + 1;
            let hits = (m.first_lsn <= next && next <= m.last_lsn) || scan.damaged_chunks.iter().any(|l| (m.first_lsn..=m.last_lsn).contains(l));
            if hits {
                let mut at = 0usize;
                for e in &m.extents[..m.n_extents as usize] {
                    let n = e.count as usize * BLOCK;
                    dev.write(e.lba, &images[at..at + n])?;
                    at += n;
                }
                dev.flush()?;
                repaired = true;
                scan = scan_again(&mut dev, &g, seed, &sb, max_epoch, verify)?;
            }
        }

        // Segment headers the walk inferred from their first record (FORMAT.md §Recovery 2.3): write
        // them back, so the disk is canonical again and the next open needs no inference.
        let headers_repaired = scan.inferred.len() as u32;
        if !scan.inferred.is_empty() {
            for h in &scan.inferred {
                dev.write(g.seg_lba(h.idx), &encode_seg(&g.disk_uuid, h))?;
            }
            if dev.volatile_cache() {
                dev.flush()?;
            }
        }

        // Evidence that something past the end was acknowledged (FORMAT.md §Recovery 4).
        let expect = scan.end_lsn + 1;
        let mut ack = sb.durable_lsn;
        if let Some((m, _)) = &mirror {
            ack = ack.max(m.ack_lsn);
        }
        {
            let mut ctx = Ctx::full(&mut dev, &g, seed);
            let mut rd = Reader::new();
            ack = ack.max(ctx.max_ack_in(&mut rd, scan.end.idx, scan.end.off, expect)?);
            for idx in 0..g.seg_count {
                if let Some(h) = ctx.seg_header(idx)? {
                    if h.seq > scan.end.seq && h.ack_lsn < h.first_lsn {
                        ack = ack.max(h.ack_lsn);
                        ack = ack.max(ctx.max_ack_in(&mut rd, idx, BLOCK as u64, expect)?);
                    }
                }
            }
            // The segment the chain would enter next, when its header is unreadable and its first record
            // did not let the walk in: records further inside may still prove that LSNs past the end were
            // acknowledged (a flipped header plus a torn first batch, with later batches in the segment).
            let nidx = (scan.end.idx + 1) % g.seg_count;
            if ctx.seg_header(nidx)?.is_none() {
                ack = ack.max(ctx.max_ack_in(&mut rd, nidx, BLOCK as u64, expect)?);
            }
        }
        if ack >= expect {
            return Err(Error::Corrupt { lsn: expect, what: "an acknowledged record is unreadable" });
        }

        // The checkpoint to replay from: the newest valid one whose replay range is still live.
        let start_lsn = sb.tail_first_lsn;
        let newest = scan.ckpts.iter().map(|(c, _)| c.lsn).max().unwrap_or(0).max(sb.ckpt_lsn);
        // The walk saw the chunks by their headers: a candidate's snapshot is read whole and checked
        // here, newest first, before it is chosen (FORMAT.md «Recovery» 5). Only the chosen one and
        // any newer damaged one are read; older snapshots are never read at open.
        let mut chosen = None;
        let mut snapshot_checked = 0u64;
        for (c, _) in scan.ckpts.iter().rev().filter(|(c, ok)| *ok && c.snap_lsn + 1 >= start_lsn) {
            let r = verify_snapshot(&mut dev, &g, seed, c, max_epoch)?;
            snapshot_checked += r.unwrap_or(c.total);
            if r.is_some() {
                chosen = Some(*c);
                break;
            }
        }
        if chosen.is_none() && start_lsn != 1 {
            return Err(Error::Corrupt { lsn: start_lsn, what: "no usable checkpoint for the live journal" });
        }
        let fell_back = newest != chosen.map(|c| c.lsn).unwrap_or(0);

        // Everything found is on the media; make it durable before acknowledging it.
        if dev.volatile_cache() {
            dev.flush()?;
        }
        let epoch = sb.epoch.max(scan.floor).checked_add(1).ok_or(Error::Geometry("epoch overflow"))?;
        let mut sb2 = sb;
        sb2.epoch = epoch;
        sb2.durable_lsn = scan.end_lsn;
        if let Some(c) = chosen {
            sb2.ckpt_lsn = c.lsn;
        }
        write_sb(&mut dev, &g, &mut sb2)?;

        let mut cur = scan.end;
        cur.off = align_block(cur.off).min(g.seg_bytes());
        let segs: VecDeque<SegInfo> = scan.segs.iter().copied().collect();
        let rec = Recovery {
            end_lsn: scan.end_lsn,
            epoch,
            checkpoint: chosen.map(|c| (c.lsn, c.snap_lsn)),
            fell_back,
            mirror_repaired: repaired,
            headers_repaired,
            records: scan.records,
            bytes: scan.bytes,
            segments: segs.len() as u32,
            snapshot_checked,
        };
        let plan = ReplayPlan {
            ckpt: chosen,
            from_lsn: chosen.map(|c| c.snap_lsn + 1).unwrap_or(start_lsn),
            end_lsn: scan.end_lsn,
            segs: scan.segs.clone(),
            max_epoch,
        };
        Ok(Log {
            dev,
            g,
            seed,
            sb: sb2,
            epoch,
            cur,
            next_lsn: scan.end_lsn + 1,
            durable: scan.end_lsn,
            segs,
            last_ckpt: chosen,
            prev_ckpt: None,
            snap_cur: None,
            pending: Vec::new(),
            pending_first: 0,
            mirror_counter: mirror.as_ref().map(|(m, _)| m.counter + 1).unwrap_or(0),
            failed: false,
            in_flight: None,
            internal_done: 0,
            rec,
            replay_plan: Some(plan),
            replay_cur: None,
            last_rec_pos: cur,
            open_ckpt: None,
        })
    }

    pub fn recovery(&self) -> &Recovery {
        &self.rec
    }
    pub fn durable_lsn(&self) -> u64 {
        self.durable
    }
    /// The last LSN handed out (may not be durable yet).
    pub fn last_lsn(&self) -> u64 {
        self.next_lsn - 1
    }
    pub fn is_failed(&self) -> bool {
        self.failed
    }
    pub fn geometry(&self) -> Geometry {
        self.g
    }
    pub fn device(&self) -> &D {
        &self.dev
    }
    /// The device (tests: arm faults). Writing to it behind the log's back breaks the journal.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }
    /// Where the next record goes: `(segment index, byte offset in the segment)`.
    pub fn position(&self) -> (u32, u64) {
        (self.cur.idx, self.cur.off)
    }
    /// `(checkpoint lsn, snapshot lsn)` of the newest valid checkpoint.
    pub fn last_checkpoint(&self) -> Option<(u64, u64)> {
        self.last_ckpt.map(|c| (c.lsn, c.snap_lsn))
    }
    /// Gives the device back (pending, un-flushed appends are dropped).
    pub fn into_device(self) -> D {
        self.dev
    }
    /// LBA ranges of the live segments (tests: where to flip bits).
    pub fn live_lbas(&self) -> Vec<(u64, u64)> {
        self.segs.iter().map(|s| (self.g.seg_lba(s.idx), self.g.seg_blocks as u64)).collect()
    }
    /// LBA of the block holding the newest checkpoint record (tests).
    pub fn checkpoint_lba(&self) -> Option<u64> {
        self.last_ckpt.map(|c| self.g.seg_lba(c.rec_pos.idx) + c.rec_pos.off / BLOCK as u64)
    }
    /// The largest record payload: every batch must fit one mirror slot (so the last
    /// acknowledged batch always has a second copy) and a record must fit one segment.
    pub fn max_record(&self) -> usize {
        let by_mirror = (self.g.mirror_blocks as usize - 2) * BLOCK;
        let by_seg = self.g.seg_bytes() as usize - BLOCK;
        by_mirror.min(by_seg) - REC_HEADER
    }

    /// The largest snapshot payload per chunk record.
    pub fn chunk_size(&self) -> usize {
        let by_mirror = (self.g.mirror_blocks as usize).saturating_sub(3) * BLOCK;
        let by_seg = (self.g.seg_bytes() as usize - BLOCK) / 2;
        by_mirror.min(by_seg).min(1 << 20).saturating_sub(REC_HEADER + CHUNK_HEADER + 8).max(64)
    }

    /// Appends one COMMIT (the guardian's batch, opaque). Not durable until [`Log::flush`].
    pub fn append(&mut self, batch: &[u8]) -> Result<u64, Error> {
        self.append_parts(&[batch])
    }

    /// [`Log::append`] of a payload given in pieces (no copy into one buffer first).
    pub fn append_parts(&mut self, parts: &[&[u8]]) -> Result<u64, Error> {
        if self.open_ckpt.is_some() {
            return Err(Error::BadState("a checkpoint is being written"));
        }
        self.end_replay();
        self.append_rec(T_COMMIT, parts)
    }

    fn end_replay(&mut self) {
        if self.replay_cur.is_some() {
            self.dev.prefetch(0, 0);
        }
        self.replay_plan = None;
        self.replay_cur = None;
    }

    /// Makes every LSN `<= lsn` durable (one device FLUSH for everything appended so far: group
    /// commit). Returns the durable LSN.
    pub fn flush(&mut self, lsn: u64) -> Result<u64, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        if lsn > self.last_lsn() {
            return Err(Error::BadArgument("flush past the last appended lsn"));
        }
        if self.in_flight.is_some() {
            return Err(Error::BadState("a prepared flush is in flight"));
        }
        if self.open_ckpt.is_some() && lsn > self.durable {
            return Err(Error::BadState("a checkpoint is being written"));
        }
        if lsn > self.durable {
            self.flush_batch()?;
        }
        Ok(self.durable)
    }

    /// Writes a snapshot of the views at `snap_lsn` (`<= last_lsn`), makes it durable, records it
    /// in the superblock and frees the segments only the checkpoint before the previous one needed.
    /// Returns the CHECKPOINT record's LSN. The whole-buffer form of [`Log::checkpoint_begin`].
    pub fn checkpoint(&mut self, snap_lsn: u64, view: &[u8]) -> Result<u64, Error> {
        self.checkpoint_begin(snap_lsn, view.len() as u64)?;
        let r = self.checkpoint_data(view).and_then(|_| self.checkpoint_end());
        if r.is_err() {
            self.checkpoint_abort();
        }
        r
    }

    /// Starts a checkpoint of a `total`-byte snapshot at `snap_lsn` (`<= last_lsn`), given in
    /// pieces by [`Log::checkpoint_data`] and finished by [`Log::checkpoint_end`]. All or nothing:
    /// [`Error::Full`] here, before anything is written, if the ring cannot hold it. Until the end
    /// (or [`Log::checkpoint_abort`]) appends and flushes are refused, so the records stay
    /// consecutive and the room checked here stays enough. Memory: one chunk, whatever `total`.
    pub fn checkpoint_begin(&mut self, snap_lsn: u64, total: u64) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        if self.open_ckpt.is_some() {
            return Err(Error::BadState("a checkpoint is being written"));
        }
        if snap_lsn > self.last_lsn() {
            return Err(Error::BadArgument("snapshot lsn past the last appended lsn"));
        }
        if self.in_flight.is_some() {
            return Err(Error::BadState("a prepared flush is in flight"));
        }
        if let Some(c) = self.last_ckpt {
            if snap_lsn < c.snap_lsn {
                return Err(Error::BadArgument("snapshot older than the previous checkpoint"));
            }
        }
        if !self.checkpoint_fits(total) {
            return Err(Error::Full);
        }
        self.end_replay();
        self.open_ckpt = Some(OpenCkpt {
            snap_lsn,
            total,
            got: 0,
            crc: self.seed.state(),
            first_chunk_lsn: self.next_lsn,
            chunk_pos: None,
            count: 0,
            buf: Vec::new(),
        });
        Ok(())
    }

    /// The next piece of the snapshot (any size; all pieces together are `total` bytes).
    /// Full chunks are appended as they fill up (and written once a batch fills a mirror slot).
    pub fn checkpoint_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let chunk = self.chunk_size();
        let Some(o) = self.open_ckpt.as_mut() else { return Err(Error::BadState("no checkpoint is being written")) };
        if o.got + data.len() as u64 > o.total {
            return Err(Error::BadArgument("snapshot longer than announced"));
        }
        o.got += data.len() as u64;
        o.crc = crc::update(o.crc, data);
        let mut rest = data;
        while !rest.is_empty() {
            let o = self.open_ckpt.as_mut().unwrap();
            if o.buf.is_empty() && rest.len() >= chunk {
                // A whole chunk straight from the caller's buffer.
                let (c, r) = rest.split_at(chunk);
                self.put_chunk(Some(c))?;
                rest = r;
                continue;
            }
            if o.buf.capacity() == 0 {
                o.buf.reserve_exact(chunk);
            }
            let n = (chunk - o.buf.len()).min(rest.len());
            o.buf.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            if o.buf.len() == chunk {
                self.put_chunk(None)?;
            }
        }
        Ok(())
    }

    /// Appends one chunk record: `data`, or the open checkpoint's buffer when `None`.
    fn put_chunk(&mut self, data: Option<&[u8]>) -> Result<(), Error> {
        let chunk = self.chunk_size() as u64;
        let mut o = self.open_ckpt.take().unwrap();
        let mut hdr = [0u8; CHUNK_HEADER];
        w64(&mut hdr, 0, o.snap_lsn);
        w64(&mut hdr, 8, o.count as u64 * chunk);
        w64(&mut hdr, 16, o.total);
        let r = self.append_rec(T_SNAP_CHUNK, &[&hdr, data.unwrap_or(&o.buf)]);
        if r.is_ok() {
            if o.count == 0 {
                o.chunk_pos = Some(self.last_rec_pos);
            }
            o.count += 1;
            o.buf.clear();
            self.open_ckpt = Some(o);
        }
        r.map(|_| ())
    }

    /// Finishes the checkpoint: the last chunk, the CHECKPOINT record, a FLUSH, the superblock.
    /// Returns the CHECKPOINT record's LSN. Fewer bytes than announced: [`Error::BadArgument`]
    /// (the checkpoint stays open; [`Log::checkpoint_abort`] drops it).
    pub fn checkpoint_end(&mut self) -> Result<u64, Error> {
        let Some(o) = self.open_ckpt.as_ref() else { return Err(Error::BadState("no checkpoint is being written")) };
        if o.got != o.total {
            return Err(Error::BadArgument("snapshot shorter than announced"));
        }
        if o.count == 0 || !o.buf.is_empty() {
            // The tail of the snapshot, or the one empty chunk of an empty snapshot.
            self.put_chunk(None)?;
        }
        let o = self.open_ckpt.take().unwrap();
        let (snap_lsn, total, first_chunk_lsn, n) = (o.snap_lsn, o.total, o.first_chunk_lsn, o.count);
        drop(o.buf);
        let p = CkptPayload {
            snap_lsn,
            first_chunk_lsn,
            chunk_count: n,
            snap_crc: crc::finish(o.crc),
            total_len: total,
            prev_ckpt_lsn: self.last_ckpt.map(|c| c.lsn).unwrap_or(0),
        };
        let lsn = self.append_rec(T_CHECKPOINT, &[&encode_ckpt(&p)])?;
        let rec_pos = self.last_rec_pos;
        self.flush_batch()?;

        // Keep everything the previous checkpoint needs (fallback if this one rots), free the rest.
        let mut sb = self.sb;
        if let Some(prev) = self.last_ckpt {
            let need = prev.snap_lsn + 1;
            if let Some(s) = self.segs.iter().rev().find(|s| s.first_lsn <= need) {
                sb.tail_idx = s.idx;
                sb.tail_seq = s.seq;
                sb.tail_first_lsn = s.first_lsn;
            }
        }
        sb.durable_lsn = self.durable;
        sb.prev_ckpt_lsn = sb.ckpt_lsn;
        sb.ckpt_lsn = lsn;
        if let Err(e) = write_sb(&mut self.dev, &self.g, &mut sb) {
            self.failed = true;
            return Err(e);
        }
        self.sb = sb;
        while self.segs.front().is_some_and(|s| s.seq < sb.tail_seq) {
            self.segs.pop_front();
        }
        let chunk_pos = o.chunk_pos.unwrap_or(rec_pos);
        self.prev_ckpt = self.last_ckpt;
        self.last_ckpt = Some(Ckpt {
            lsn,
            snap_lsn,
            first_chunk_lsn,
            chunk_count: n,
            total,
            snap_crc: p.snap_crc,
            chunk_pos,
            chunk_epoch: self.epoch,
            rec_pos,
        });
        Ok(lsn)
    }

    /// The checkpoint this run wrote before the newest one: `(checkpoint lsn, snapshot lsn)`.
    /// Its snapshot is still on the media ([`Log::snapshot_read`]) until the next checkpoint ends.
    pub fn prev_checkpoint(&self) -> Option<(u64, u64)> {
        self.prev_ckpt.map(|c| (c.lsn, c.snap_lsn))
    }

    /// Up to `max` bytes at `offset` of the snapshot of checkpoint `ckpt_lsn` (the CHECKPOINT
    /// record's LSN: the newest, [`Log::last_checkpoint`], or the one before it,
    /// [`Log::prev_checkpoint`]), read back from the media: `(the snapshot's length, bytes)`. The
    /// bytes end at the chunk's end (ask again from there) and are empty at or past the
    /// snapshot's end. `None`: the journal no longer holds that checkpoint (two newer ones were
    /// written, or it was never this journal's). FORMAT.md «Reading a snapshot back».
    ///
    /// Reads in increasing order cost one record each; a read behind the last one walks again from
    /// the snapshot's first chunk. Memory: one record, whatever the snapshot's size. Never writes;
    /// the chunks of a complete checkpoint are on the media and are not rewritten while it is live,
    /// so appends and flushes may go on between reads.
    pub fn snapshot_read(&mut self, ckpt_lsn: u64, offset: u64, max: usize) -> Result<Option<(u64, &[u8])>, Error> {
        let Some(c) = [self.last_ckpt, self.prev_ckpt].into_iter().flatten().find(|c| c.lsn == ckpt_lsn) else { return Ok(None) };
        if self.segs.front().is_none_or(|s| s.seq > c.chunk_pos.seq) {
            return Ok(None);
        }
        if offset >= c.total || max == 0 {
            return Ok(Some((c.total, &[])));
        }
        let chunk = self.chunk_size() as u64;
        let want = (offset / chunk) as u32;
        if self.snap_cur.as_ref().is_none_or(|s| s.ckpt != c.lsn || s.rec.is_none() || s.chunks > want + 1) {
            let cur = Cursor { pos: c.chunk_pos, expect: c.first_chunk_lsn, floor: c.chunk_epoch, max_epoch: self.epoch, entered: false };
            self.snap_cur = Some(SnapCur { ckpt: c.lsn, rd: Reader::new(), cur, chunks: 0, rec: None });
        }
        let r = self.snapshot_walk(&c, want, offset, max as u64);
        if r.is_err() {
            self.snap_cur = None;
        }
        let (idx, at, n) = r?;
        let sc = self.snap_cur.as_mut().ok_or(Error::BadState("no snapshot read in progress"))?;
        let data = sc.rd.get(&mut self.dev, &self.g, idx, at, n).map_err(Error::Io)?;
        Ok(Some((c.total, data)))
    }

    /// Moves the snapshot walk to chunk `want` of `c`; `(segment, offset, length)` of the bytes
    /// at `offset` of the snapshot, at most `max`.
    fn snapshot_walk(&mut self, c: &Ckpt, want: u32, offset: u64, max: u64) -> Result<(u32, u64, u64), Error> {
        let chunk = self.chunk_size() as u64;
        let mut ctx = Ctx::full(&mut self.dev, &self.g, self.seed);
        let sc = self.snap_cur.as_mut().ok_or(Error::BadState("no snapshot read in progress"))?;
        let gone = |lsn| Error::Corrupt { lsn, what: "snapshot chunk changed under a read" };
        while sc.chunks < want + 1 {
            if sc.chunks >= c.chunk_count {
                return Err(gone(sc.cur.expect));
            }
            match ctx.next(&mut sc.rd, &mut sc.cur).map_err(Error::Io)? {
                Event::Segment(..) => {}
                Event::Record(h, p, true) if h.typ == T_SNAP_CHUNK && h.len as usize >= CHUNK_HEADER => {
                    // The walk just read the whole record: a cache hit.
                    let hdr = sc.rd.get(ctx.dev, ctx.g, p.idx, p.off + REC_HEADER as u64, CHUNK_HEADER as u64).map_err(Error::Io)?;
                    if r64(hdr, 0) != c.snap_lsn || r64(hdr, 8) != sc.chunks as u64 * chunk || r64(hdr, 16) != c.total {
                        return Err(gone(h.lsn));
                    }
                    sc.rec = Some((p, h.len as u64));
                    sc.chunks += 1;
                }
                _ => return Err(gone(sc.cur.expect)),
            }
        }
        let (p, len) = sc.rec.ok_or(Error::BadState("no snapshot chunk under the read"))?;
        let within = offset - want as u64 * chunk;
        let data_len = len - CHUNK_HEADER as u64;
        if within >= data_len {
            return Err(gone(c.first_chunk_lsn + want as u64));
        }
        Ok((p.idx, p.off + (REC_HEADER + CHUNK_HEADER) as u64 + within, (data_len - within).min(max)))
    }

    /// Drops an open checkpoint (a snapshot damaged in transit, a caller giving up). Chunks
    /// already appended stay in the journal without a CHECKPOINT record: recovery ignores them,
    /// exactly as after a crash in the middle of a checkpoint. Appends may go on.
    pub fn checkpoint_abort(&mut self) {
        self.open_ckpt = None;
    }

    /// Is a checkpoint open ([`Log::checkpoint_begin`] without its end)?
    pub fn checkpoint_open(&self) -> bool {
        self.open_ckpt.is_some()
    }

    /// Replays what recovery found: the chosen checkpoint's snapshot (chunks in order), then every
    /// COMMIT after it. Only valid right after [`Log::open`], before any append or checkpoint.
    pub fn replay<E>(&mut self, mut f: impl FnMut(Entry<'_>) -> Result<(), E>) -> Result<(), ReplayError<E>> {
        self.replay_cur = None;
        while let Some(e) = self.replay_next(usize::MAX)? {
            f(e).map_err(ReplayError::Visitor)?;
        }
        Ok(())
    }

    /// The replay one item at a time, resumable: what [`Log::replay`] gives, with snapshot chunks
    /// cut into pieces of at most `max` bytes (COMMITs whole). `None` at the end. Memory: one
    /// record, whatever the snapshot's size. Right after [`Log::open`], before any append.
    pub fn replay_next(&mut self, max: usize) -> Result<Option<Entry<'_>>, Error> {
        if !self.replay_advance(max)? {
            return Ok(None);
        }
        self.replay_current().map(Some)
    }

    /// Tells the device where the replay reads next ([`BlockDevice::prefetch`]): in the snapshot
    /// part, the blocks of the next chunk record after what the replay holds now; otherwise nothing
    /// (and any earlier hint is dropped). A caller that hands the replay on to a slower consumer (the
    /// Storage PD to the guardian) calls it before it waits, so the next chunk comes in from the disk
    /// while the consumer works. Reads nothing itself.
    pub fn replay_prefetch(&mut self) {
        let chunk = self.chunk_size() as u64;
        let seg = self.g.seg_bytes();
        let hint = self.replay_cur.as_ref().and_then(|rc| {
            let c = rc.plan.ckpt?;
            let got = rc.chunks? + rc.rec.is_some() as u32;
            if rc.done || got >= c.chunk_count || rc.rd.idx == u32::MAX || rc.cur.pos.idx != rc.rd.idx {
                return None;
            }
            // The next chunk record starts at the cursor; the replay reads it from where its buffer ends.
            let want = align_block(rc.cur.pos.off + (REC_HEADER + CHUNK_HEADER) as u64 + chunk);
            let end = rc.rd.start + rc.rd.buf.len() as u64;
            (want <= seg && want > end && rc.cur.pos.off <= end).then(|| (self.g.seg_lba(rc.rd.idx) + end / BLOCK as u64, (want - end) / BLOCK as u64))
        });
        let (lba, n) = hint.unwrap_or((0, 0));
        self.dev.prefetch(lba, n);
    }

    /// The item [`Log::replay_next`] returned last, again (from the cache: no device read).
    pub fn replay_current(&mut self) -> Result<Entry<'_>, Error> {
        let rc = self.replay_cur.as_mut().ok_or(Error::BadState("no replay in progress"))?;
        let (idx, off, len, out) = rc.last.ok_or(Error::BadState("no replay item yet"))?;
        let data = rc.rd.get(&mut self.dev, &self.g, idx, off, len).map_err(Error::Io)?;
        Ok(match out {
            Out::Snap { lsn, offset, total } => Entry::Snapshot { lsn, offset, total, data },
            Out::Commit { lsn } => Entry::Commit { lsn, data },
        })
    }

    /// Where the COMMIT the replay handed out last lies: `(record lsn, position, epoch)` — a mark
    /// for [`CommitReader::open_at`] (the catch-up read seeks instead of walking the
    /// tail). `None` for a snapshot piece or with no replay item.
    pub(crate) fn replay_commit_mark(&self) -> Option<(u64, Pos, u32)> {
        let rc = self.replay_cur.as_ref()?;
        let (idx, off, _, Out::Commit { lsn }) = rc.last? else { return None };
        // The walk just accepted that record: the cursor is still in its segment, its floor is the
        // record's epoch.
        (rc.cur.pos.idx == idx).then(|| (lsn, Pos { idx, seq: rc.cur.pos.seq, off: off - REC_HEADER as u64 }, rc.cur.floor))
    }

    /// The record [`Log::append`] placed last: `(record lsn, position, epoch)` (see
    /// [`Log::replay_commit_mark`]).
    pub(crate) fn last_append_mark(&self) -> (u64, Pos, u32) {
        (self.next_lsn - 1, self.last_rec_pos, self.epoch)
    }

    /// The first record LSN of the oldest live segment: records before it may be gone.
    pub(crate) fn oldest_live_lsn(&self) -> u64 {
        self.segs.front().map(|s| s.first_lsn).unwrap_or(self.next_lsn)
    }

    /// Moves the replay to its next item; `false` at the end.
    fn replay_advance(&mut self, max: usize) -> Result<bool, Error> {
        let max = max.max(1) as u64;
        if self.replay_cur.is_none() {
            let plan = self.replay_plan.clone().ok_or(Error::BadState("replay only right after open"))?;
            let (cur, chunks) = match plan.ckpt {
                Some(c) => (Cursor { pos: c.chunk_pos, expect: c.first_chunk_lsn, floor: c.chunk_epoch, max_epoch: plan.max_epoch, entered: false }, Some(0)),
                None => (commits_cursor(&plan)?, None),
            };
            self.replay_cur = Some(ReplayCur { plan, rd: Reader::new(), cur, chunks, rec: None, done: false, last: None });
        }
        let mut ctx = Ctx::full(&mut self.dev, &self.g, self.seed);
        let rc = self.replay_cur.as_mut().unwrap();
        // What to hand out: (segment, offset, length) of the bytes and the entry they make.
        let item = loop {
            if rc.done {
                rc.last = None;
                return Ok(false);
            }
            // The COMMIT part walks snapshot chunks (this one's and any later one's) by header only.
            ctx.skip_chunks = rc.chunks.is_none();
            if let Some(r) = rc.rec {
                let c = rc.plan.ckpt.unwrap();
                let data_len = r.len - CHUNK_HEADER as u64;
                let n = (data_len - r.given).min(max);
                let at = r.pos.off + (REC_HEADER + CHUNK_HEADER) as u64 + r.given;
                let out = Out::Snap { lsn: c.snap_lsn, offset: r.chunk_off + r.given, total: c.total };
                if r.given + n == data_len {
                    rc.rec = None;
                    *rc.chunks.as_mut().unwrap() += 1;
                } else {
                    rc.rec = Some(PieceRec { given: r.given + n, ..r });
                }
                break (r.pos.idx, at, n, out);
            }
            match rc.chunks {
                Some(got) if got < rc.plan.ckpt.unwrap().chunk_count => match ctx.next(&mut rc.rd, &mut rc.cur).map_err(Error::Io)? {
                    Event::Segment(..) => {}
                    Event::Record(h, p, true) if h.typ == T_SNAP_CHUNK => {
                        if (h.len as usize) < CHUNK_HEADER {
                            return Err(Error::Corrupt { lsn: h.lsn, what: "snapshot chunk" });
                        }
                        // The walk just read the whole record: this is a cache hit, and so are the pieces.
                        let hdr = rc.rd.get(ctx.dev, ctx.g, p.idx, p.off + REC_HEADER as u64, CHUNK_HEADER as u64).map_err(Error::Io)?;
                        rc.rec = Some(PieceRec { pos: p, len: h.len as u64, chunk_off: r64(hdr, 8), given: 0 });
                    }
                    _ => return Err(Error::Corrupt { lsn: rc.cur.expect, what: "snapshot changed since open" }),
                },
                Some(_) => {
                    rc.chunks = None;
                    rc.cur = commits_cursor(&rc.plan)?;
                    rc.rd.forget();
                }
                None => {
                    if rc.cur.expect > rc.plan.end_lsn {
                        rc.done = true;
                        continue;
                    }
                    match ctx.next(&mut rc.rd, &mut rc.cur).map_err(Error::Io)? {
                        Event::Segment(..) => {}
                        Event::Record(h, p, ok) => {
                            if h.typ == T_COMMIT && h.lsn >= rc.plan.from_lsn {
                                debug_assert!(ok);
                                break (p.idx, p.off + REC_HEADER as u64, h.len as u64, Out::Commit { lsn: h.lsn });
                            }
                        }
                        Event::End => return Err(Error::Corrupt { lsn: rc.cur.expect, what: "journal changed since open" }),
                    }
                }
            }
        };
        rc.last = Some(item);
        Ok(true)
    }

    // ---- writer ----

    fn append_rec(&mut self, typ: u8, parts: &[&[u8]]) -> Result<u64, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        let len: usize = parts.iter().map(|p| p.len()).sum();
        if len > u32::MAX as usize {
            return Err(Error::TooLarge);
        }
        if len > self.max_record() {
            return Err(Error::TooLarge);
        }
        let size = align8(REC_HEADER as u64 + len as u64);
        let seg = self.g.seg_bytes();
        // Keep one batch inside a mirror slot (blocks and extents): flush first if this record
        // could overflow it.
        let cap = self.g.mirror_blocks as u64 - 1;
        if !self.pending.is_empty() && (self.pending_blocks() + size.div_ceil(BLOCK as u64) + 2 > cap || self.pending.len() + 2 > MAX_EXTENTS) {
            self.flush_batch()?;
        }
        if self.cur.off + size > seg {
            self.new_segment()?;
        }
        let ext_ok = self.pending.last().is_some_and(|e| e.idx == self.cur.idx && e.start_off + e.data.len() as u64 == self.cur.off);
        if !ext_ok {
            debug_assert!(self.cur.off % BLOCK as u64 == 0);
            self.pending.push(Ext {
                idx: self.cur.idx,
                start_off: self.cur.off,
                lba: self.g.seg_lba(self.cur.idx) + self.cur.off / BLOCK as u64,
                data: Vec::new(),
            });
        }
        let lsn = self.next_lsn;
        let mut st = self.seed.state();
        for p in parts {
            st = crc::update(st, p);
        }
        let h = RecHeader { typ, flags: 0, len: len as u32, lsn, ack_lsn: self.durable, epoch: self.epoch, pcrc: crc::finish(st) };
        let mut hb = [0u8; REC_HEADER];
        encode_rec(self.seed, &h, &mut hb);
        if self.pending_first == 0 {
            self.pending_first = lsn;
        }
        let e = self.pending.last_mut().unwrap();
        e.data.extend_from_slice(&hb);
        for p in parts {
            e.data.extend_from_slice(p);
        }
        e.data.resize(e.data.len() + (size as usize - REC_HEADER - len), 0);
        self.last_rec_pos = self.cur;
        self.cur.off += size;
        self.next_lsn += 1;
        Ok(lsn)
    }

    /// New segments the given record sizes would take, placed by the same rules as
    /// [`Log::append_rec`] (pending blocks over-estimated: never under-counts).
    fn segments_needed(&self, sizes: impl Iterator<Item = u64>) -> u64 {
        let seg = self.g.seg_bytes();
        let cap = self.g.mirror_blocks as u64 - 1;
        let (mut off, mut pend, mut new) = (self.cur.off, self.pending_blocks(), 0);
        for size in sizes {
            if pend > 0 && pend + size.div_ceil(BLOCK as u64) + 2 > cap {
                off = align_block(off).min(seg);
                pend = 0;
            }
            if off + size > seg {
                new += 1;
                off = BLOCK as u64;
                pend += 1;
            }
            off += size;
            pend += size.div_ceil(BLOCK as u64) + 1;
        }
        new
    }

    /// Record sizes a checkpoint of a `view_len`-byte snapshot writes (chunks, then the CHECKPOINT).
    fn checkpoint_sizes(&self, view_len: u64) -> impl Iterator<Item = u64> + '_ {
        let chunk = self.chunk_size() as u64;
        let n = view_len.div_ceil(chunk).max(1);
        (0..n)
            .map(move |i| {
                let len = view_len.saturating_sub(i * chunk).min(chunk);
                align8(REC_HEADER as u64 + CHUNK_HEADER as u64 + len)
            })
            .chain(core::iter::once(align8((REC_HEADER + CKPT_PAYLOAD) as u64)))
    }

    /// New segments a checkpoint of a `view_len`-byte snapshot would take from where the log
    /// stands now (never under-counts). The sink's policy plans with it: a checkpoint is asked
    /// for while [`Log::checkpoint_fits`] still holds, and a tail that leaves no room for one is
    /// refused with [`Error::Full`] instead of being written.
    pub fn checkpoint_segments(&self, view_len: u64) -> u64 {
        self.segments_needed(self.checkpoint_sizes(view_len))
    }

    /// Whether [`Log::checkpoint`] with a `view_len`-byte snapshot would fit the ring now
    /// (the segments the previous checkpoint still needs stay live until the new one is durable:
    /// the ring must hold two snapshots plus the tail between them, see FORMAT.md «Limits»).
    pub fn checkpoint_fits(&self, view_len: u64) -> bool {
        self.segs.len() as u64 + self.checkpoint_segments(view_len) <= self.g.seg_count as u64
    }

    /// Segments not live (free for new records or a checkpoint).
    pub fn free_segments(&self) -> u32 {
        self.g.seg_count.saturating_sub(self.segs.len() as u32)
    }

    /// `(bytes, records)` appended after the newest checkpoint record (after the first live
    /// record when there is none): the sink's checkpoint policy continues from here after a
    /// restart instead of starting from zero. Bytes are counted by ring position (segments
    /// fully passed since the checkpoint plus the offset in the current one).
    pub fn since_checkpoint(&self) -> (u64, u64) {
        let seg = self.g.seg_bytes();
        let passed = |from_seq: u64| self.segs.iter().filter(|s| s.seq > from_seq && s.seq < self.cur.seq).count() as u64 * seg;
        match self.last_ckpt {
            Some(c) if c.rec_pos.seq == self.cur.seq => (self.cur.off.saturating_sub(c.rec_pos.off), self.next_lsn.saturating_sub(c.lsn + 1)),
            Some(c) => ((seg - c.rec_pos.off) + passed(c.rec_pos.seq) + self.cur.off, self.next_lsn.saturating_sub(c.lsn + 1)),
            None => {
                let first = self.segs.front().map(|s| s.first_lsn).unwrap_or(self.next_lsn);
                let whole = self.segs.iter().filter(|s| s.seq < self.cur.seq).count() as u64 * seg;
                (whole + self.cur.off, self.next_lsn.saturating_sub(first))
            }
        }
    }

    /// Size of the newest checkpoint's snapshot, if any.
    pub fn last_snapshot_len(&self) -> Option<u64> {
        self.last_ckpt.map(|c| c.total)
    }

    /// Sequence number of the segment being written: above the ring size once the ring wrapped.
    pub fn segment_seq(&self) -> u64 {
        self.cur.seq
    }

    /// Live segments and the ring size: the guardian checkpoints well before they meet.
    pub fn segments_used(&self) -> (u32, u32) {
        (self.segs.len() as u32, self.g.seg_count)
    }

    fn pending_blocks(&self) -> u64 {
        self.pending.iter().map(|e| (e.data.len() as u64).div_ceil(BLOCK as u64)).sum()
    }

    fn new_segment(&mut self) -> Result<(), Error> {
        if self.segs.len() as u64 >= self.g.seg_count as u64 {
            return Err(Error::Full);
        }
        let idx = (self.cur.idx + 1) % self.g.seg_count;
        let seq = self.cur.seq + 1;
        let h = SegHeader { seq, idx, epoch: self.epoch, first_lsn: self.next_lsn, ack_lsn: self.durable };
        let b = encode_seg(&self.g.disk_uuid, &h);
        self.pending.push(Ext { idx, start_off: 0, lba: self.g.seg_lba(idx), data: b.to_vec() });
        self.segs.push_back(SegInfo { idx, seq, first_lsn: self.next_lsn, epoch: self.epoch });
        self.cur = Pos { idx, seq, off: BLOCK as u64 };
        Ok(())
    }

    fn flush_batch(&mut self) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let r = self.write_batch();
        if r.is_err() {
            self.failed = true;
        }
        r
    }

    fn write_batch(&mut self) -> Result<(), Error> {
        let (writes, last) = self.build_batch();
        for (lba, buf) in &writes {
            self.dev.write(*lba, buf)?;
        }
        if self.dev.volatile_cache() {
            self.dev.flush()?;
        }
        if self.in_flight.is_some() {
            // An earlier batch is still being written by someone else: this one is on the media,
            // but nothing past the in-flight batch counts as durable until it completes.
            self.internal_done = self.internal_done.max(last);
        } else {
            self.durable = self.durable.max(last);
        }
        Ok(())
    }

    /// Turns the pending batch into block writes (data extents, then the mirror slot) and starts
    /// a fresh block for the next record. Returns the writes and the batch's last LSN.
    fn build_batch(&mut self) -> (Vec<(u64, Vec<u8>)>, u64) {
        for e in &mut self.pending {
            let n = align_block(e.data.len() as u64) as usize;
            e.data.resize(n, 0);
        }
        let blocks = self.pending_blocks();
        let mut mirror = None;
        if blocks <= self.g.mirror_blocks as u64 - 1 && self.pending.len() <= MAX_EXTENTS {
            let mut buf = vec![0u8; BLOCK];
            let mut extents = [Extent::default(); MAX_EXTENTS];
            for (i, e) in self.pending.iter().enumerate() {
                extents[i] = Extent { lba: e.lba, count: (e.data.len() / BLOCK) as u32 };
                buf.extend_from_slice(&e.data);
            }
            let m = MirrorHeader {
                epoch: self.epoch,
                counter: self.mirror_counter,
                first_lsn: self.pending_first,
                last_lsn: self.next_lsn - 1,
                ack_lsn: self.durable,
                n_blocks: blocks as u32,
                images_crc: self.seed.crc(&buf[BLOCK..]),
                n_extents: self.pending.len() as u32,
                extents,
            };
            buf[..BLOCK].copy_from_slice(&encode_mirror(&self.g.disk_uuid, &m));
            mirror = Some((self.g.mirror_lba(self.mirror_counter), buf));
            self.mirror_counter += 1;
        }
        let mut writes: Vec<(u64, Vec<u8>)> = self.pending.drain(..).map(|e| (e.lba, e.data)).collect();
        writes.extend(mirror);
        self.pending_first = 0;
        self.cur.off = align_block(self.cur.off).min(self.g.seg_bytes());
        (writes, self.next_lsn - 1)
    }

    /// Group commit without holding the log while the disk works (host N): takes the pending
    /// batch as block writes. The caller writes them in order, issues FLUSH, then calls
    /// [`Log::complete_flush`]. Appends may continue meanwhile; one batch in flight at a time.
    /// `None`: nothing to write.
    pub fn prepare_flush(&mut self) -> Result<Option<Prepared>, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        if self.in_flight.is_some() {
            return Err(Error::BadState("a flush is already in flight"));
        }
        if self.open_ckpt.is_some() {
            return Err(Error::BadState("a checkpoint is being written"));
        }
        if self.pending.is_empty() {
            return Ok(None);
        }
        let (writes, last_lsn) = self.build_batch();
        self.in_flight = Some(last_lsn);
        Ok(Some(Prepared { writes, last_lsn }))
    }

    /// Ends a [`Log::prepare_flush`]: `ok` = every write and the FLUSH succeeded. A failure is
    /// final, as for [`Log::flush`]. Returns the durable LSN.
    pub fn complete_flush(&mut self, last_lsn: u64, ok: bool) -> Result<u64, Error> {
        if self.in_flight != Some(last_lsn) {
            return Err(Error::BadState("no such flush in flight"));
        }
        self.in_flight = None;
        if !ok {
            self.failed = true;
            return Err(Error::Failed);
        }
        self.durable = self.durable.max(last_lsn).max(self.internal_done);
        Ok(self.durable)
    }
}

/// Reads the COMMIT records of a journal in LSN order without the writer's state: the
/// superblock gives the oldest live segment, the walk follows FORMAT.md §Recovery (the same
/// [`Cursor`] rules, so it accepts exactly the records recovery would). Read-only: it can run
/// over a second handle on the same device while the writer appends (host N's catch-up of the
/// copy keeper, M1_SPEC §14). Two things the writer does underneath are seen as an early end,
/// never as wrong data: a record still being written fails its CRC; a segment freed by a
/// checkpoint and reused fails the LSN / sequence checks. [`CommitReader::refresh`] drops the
/// cached blocks before a retry.
pub struct CommitReader {
    g: Geometry,
    seed: Seed,
    cur: Cursor,
    rd: Reader,
    /// The superblock's tail segment `seq` when the reader was opened.
    tail_seq: u64,
}

impl CommitReader {
    /// Positions at the oldest live record (the superblock's tail segment).
    pub fn open<D: BlockDevice>(dev: &mut D) -> Result<CommitReader, Error> {
        let (g, sb) = read_sb(dev)?;
        let seed = Seed::new(&g.disk_uuid);
        let mut ctx = Ctx::full(dev, &g, seed);
        let tail = ctx.seg_header(sb.tail_idx)?;
        let Some(tail) = tail.filter(|h| h.seq == sb.tail_seq && h.first_lsn == sb.tail_first_lsn && h.epoch <= sb.epoch) else {
            return Err(Error::Corrupt { lsn: sb.tail_first_lsn, what: "the oldest live segment header is unreadable" });
        };
        let cur = Cursor { pos: Pos { idx: tail.idx, seq: tail.seq, off: BLOCK as u64 }, expect: tail.first_lsn, floor: tail.epoch, max_epoch: sb.epoch, entered: true };
        Ok(CommitReader { g, seed, cur, rd: Reader::new(), tail_seq: sb.tail_seq })
    }

    /// Positions at the record `lsn` the writer placed at `pos` with `epoch` (a mark of
    /// [`Log::replay_commit_mark`] / [`Log::last_append_mark`]): the walk from there is the walk
    /// from the tail, minus what lies before. Nothing is trusted: the record must pass the same
    /// checks as on the walk from the tail (seeded CRC, `lsn`, epoch bounds), or the reader ends at
    /// once (`next_commit` gives `None`). `None`: the position is outside the journal.
    pub(crate) fn open_at<D: BlockDevice>(dev: &mut D, lsn: u64, pos: Pos, epoch: u32) -> Result<Option<CommitReader>, Error> {
        let (g, sb) = read_sb(dev)?;
        if pos.idx >= g.seg_count || pos.off < BLOCK as u64 || pos.off >= g.seg_bytes() || epoch > sb.epoch || lsn == 0 {
            return Ok(None);
        }
        let seed = Seed::new(&g.disk_uuid);
        // `entered`: a failed first probe is the end, not a step into the next segment.
        let cur = Cursor { pos, expect: lsn, floor: epoch, max_epoch: sb.epoch, entered: true };
        Ok(Some(CommitReader { g, seed, cur, rd: Reader::new(), tail_seq: sb.tail_seq }))
    }

    /// The next COMMIT on the media: `(record lsn, payload)`. `None`: the walk found no further
    /// record (the end of the journal as written so far, or a block cached before the writer
    /// filled it — [`CommitReader::refresh`] and ask again).
    pub fn next_commit<D: BlockDevice>(&mut self, dev: &mut D) -> Result<Option<(u64, Vec<u8>)>, Error> {
        // Snapshot chunks by header only: the reader wants COMMITs, and the walk is the same.
        let mut ctx = Ctx::headers(dev, &self.g, self.seed, NO_LSNS);
        loop {
            match ctx.next(&mut self.rd, &mut self.cur)? {
                Event::Segment(..) => {}
                Event::Record(h, p, _) if h.typ == T_COMMIT => {
                    let pl = self.rd.get(ctx.dev, ctx.g, p.idx, p.off + REC_HEADER as u64, h.len as u64)?;
                    return Ok(Some((h.lsn, pl.to_vec())));
                }
                Event::Record(..) => {}
                Event::End => return Ok(None),
            }
        }
    }

    /// The next record LSN the walk expects.
    pub fn expect(&self) -> u64 {
        self.cur.expect
    }

    /// Forgets the cached blocks: the next read sees what the writer has added since.
    pub fn refresh(&mut self) {
        self.rd.forget();
    }

    /// Has a checkpoint moved the journal's tail since this reader was opened? (Then the
    /// segment under the cursor may have been reused: reopen.)
    pub fn tail_moved<D: BlockDevice>(&self, dev: &mut D) -> Result<bool, Error> {
        Ok(read_sb(dev)?.1.tail_seq != self.tail_seq)
    }
}

/// A batch handed out by [`Log::prepare_flush`]: `(lba, blocks)` to write in order, then FLUSH.
pub struct Prepared {
    pub writes: Vec<(u64, Vec<u8>)>,
    pub last_lsn: u64,
}

/// The cursor at the start of the segment holding `plan.from_lsn` (the COMMIT part of a replay).
fn commits_cursor(plan: &ReplayPlan) -> Result<Cursor, Error> {
    if plan.from_lsn > plan.end_lsn {
        // Nothing after the snapshot: a cursor that is already past the end.
        return Ok(Cursor { pos: Pos { idx: 0, seq: 0, off: 0 }, expect: plan.end_lsn + 1, floor: 0, max_epoch: plan.max_epoch, entered: true });
    }
    let s = plan.segs.iter().rev().find(|s| s.first_lsn <= plan.from_lsn).copied().ok_or(Error::BadState("no segment"))?;
    Ok(Cursor { pos: Pos { idx: s.idx, seq: s.seq, off: BLOCK as u64 }, expect: s.first_lsn, floor: s.epoch, max_epoch: plan.max_epoch, entered: true })
}

// ---- superblock, mirror, scan ----

fn write_sb<D: BlockDevice>(dev: &mut D, g: &Geometry, sb: &mut SbState) -> Result<(), Error> {
    // Two copies, one at a time, each made durable before the next: a torn write can only hit
    // the copy being written, the other one is intact (old or new state, both consistent).
    for _ in 0..2 {
        sb.generation += 1;
        dev.write(sb.generation % 2, &encode_sb(g, sb))?;
        if dev.volatile_cache() {
            dev.flush()?;
        }
    }
    Ok(())
}

fn read_sb<D: BlockDevice>(dev: &mut D) -> Result<(Geometry, SbState), Error> {
    let mut best: Option<(Geometry, SbState)> = None;
    let mut b = vec![0u8; BLOCK];
    for lba in 0..2 {
        if dev.blocks() <= lba {
            break;
        }
        dev.read(lba, &mut b)?;
        if let Some((g, s)) = decode_sb(&b) {
            if best.as_ref().is_none_or(|(_, bs)| s.generation > bs.generation) {
                best = Some((g, s));
            }
        }
    }
    let (g, s) = best.ok_or(Error::NoSuperblock)?;
    if g.seg_blocks < 4 || g.seg_count < 3 || g.mirror_blocks < 4 || g.area_start != 2 + 2 * g.mirror_blocks as u64 {
        return Err(Error::Geometry("superblock geometry"));
    }
    let need = g.area_start.checked_add((g.seg_count as u64).checked_mul(g.seg_blocks as u64).ok_or(Error::Geometry("size"))?).ok_or(Error::Geometry("size"))?;
    if need > dev.blocks() || s.tail_idx >= g.seg_count || s.tail_first_lsn == 0 {
        return Err(Error::Geometry("superblock does not fit the device"));
    }
    Ok((g, s))
}

fn read_mirror<D: BlockDevice>(dev: &mut D, g: &Geometry, seed: Seed) -> Result<Option<(MirrorHeader, Vec<u8>)>, Error> {
    let mut best: Option<(MirrorHeader, Vec<u8>)> = None;
    let mut hb = vec![0u8; BLOCK];
    for slot in 0..2u64 {
        let lba = g.mirror_lba(slot);
        dev.read(lba, &mut hb)?;
        let Some(m) = decode_mirror(&g.disk_uuid, &hb) else { continue };
        if m.n_blocks as u64 > g.mirror_blocks as u64 - 1 {
            continue;
        }
        let area_end = g.blocks_needed();
        if m.extents[..m.n_extents as usize].iter().any(|e| e.lba < g.area_start || e.lba.saturating_add(e.count as u64) > area_end) {
            continue;
        }
        let mut images = vec![0u8; m.n_blocks as usize * BLOCK];
        dev.read(lba + 1, &mut images)?;
        if seed.crc(&images) != m.images_crc {
            continue;
        }
        if best.as_ref().is_none_or(|(b, _)| m.newer_than(b)) {
            best = Some((m, images));
        }
    }
    Ok(best)
}

fn scan_again<D: BlockDevice>(dev: &mut D, g: &Geometry, seed: Seed, sb: &SbState, max_epoch: u32, verify: (u64, u64)) -> Result<Scan, Error> {
    scan(dev, g, seed, sb, max_epoch, verify)
}

/// The walk of open (FORMAT.md «Recovery» 2): every record, snapshot chunks by their header only
/// except those in `verify` (the tail mirror's LSN range: a damaged chunk there is repaired from
/// the mirror, step 3). Whether a checkpoint's snapshot is intact is decided later, for the
/// checkpoint open would replay from only ([`verify_snapshot`]).
fn scan<D: BlockDevice>(dev: &mut D, g: &Geometry, seed: Seed, sb: &SbState, max_epoch: u32, verify: (u64, u64)) -> Result<Scan, Error> {
    let mut ctx = Ctx::headers(dev, g, seed, verify);
    let tail = ctx.seg_header(sb.tail_idx)?;
    let Some(tail) = tail.filter(|h| h.seq == sb.tail_seq && h.first_lsn == sb.tail_first_lsn && h.epoch <= max_epoch) else {
        return Err(Error::Corrupt { lsn: sb.tail_first_lsn, what: "the oldest live segment header is unreadable" });
    };
    let mut cur = Cursor {
        pos: Pos { idx: tail.idx, seq: tail.seq, off: BLOCK as u64 },
        expect: tail.first_lsn,
        floor: tail.epoch,
        max_epoch,
        entered: true,
    };
    let mut rd = Reader::new();
    let mut s = Scan {
        end: cur.pos,
        end_lsn: tail.first_lsn - 1,
        floor: tail.epoch,
        segs: vec![SegInfo { idx: tail.idx, seq: tail.seq, first_lsn: tail.first_lsn, epoch: tail.epoch }],
        ckpts: Vec::new(),
        damaged_chunks: Vec::new(),
        inferred: Vec::new(),
        records: 0,
        bytes: 0,
    };
    let mut building: Option<Building> = None;
    loop {
        match ctx.next(&mut rd, &mut cur)? {
            Event::End => break,
            Event::Segment(h, inferred) => {
                s.segs.push(SegInfo { idx: h.idx, seq: h.seq, first_lsn: h.first_lsn, epoch: h.epoch });
                if inferred {
                    s.inferred.push(h);
                }
            }
            Event::Record(h, p, ok) => {
                s.records += 1;
                s.bytes += h.size();
                match h.typ {
                    T_SNAP_CHUNK if ok => {
                        if (h.len as usize) < CHUNK_HEADER {
                            building = None;
                        } else {
                            // The chunk header only (its payload CRC may not have been checked: the
                            // snapshot is verified as a whole before it is chosen).
                            let pl = rd.get_w(ctx.dev, ctx.g, p.idx, p.off + REC_HEADER as u64, CHUNK_HEADER as u64, SMALL_WINDOW)?;
                            let (sl, off, total) = (r64(pl, 0), r64(pl, 8), r64(pl, 16));
                            let data_len = h.len as u64 - CHUNK_HEADER as u64;
                            if off == 0 {
                                building = Some(Building {
                                    snap_lsn: sl,
                                    first_chunk_lsn: h.lsn,
                                    pos: p,
                                    epoch: h.epoch,
                                    next_off: 0,
                                    total,
                                    count: 0,
                                    damaged: false,
                                    next_lsn: h.lsn,
                                });
                            }
                            match &mut building {
                                Some(b) if b.snap_lsn == sl && b.next_off == off && b.total == total && b.next_lsn == h.lsn => {
                                    b.next_off += data_len;
                                    b.count += 1;
                                    b.next_lsn += 1;
                                }
                                _ => building = None,
                            }
                        }
                    }
                    T_SNAP_CHUNK => {
                        s.damaged_chunks.push(h.lsn);
                        if let Some(b) = &mut building {
                            b.damaged = true;
                            b.next_lsn += 1;
                            b.count += 1;
                        }
                    }
                    T_CHECKPOINT => {
                        let pl = rd.get(ctx.dev, ctx.g, p.idx, p.off + REC_HEADER as u64, h.len as u64)?;
                        if let Some(c) = decode_ckpt(pl) {
                            let valid = building.as_ref().is_some_and(|b| {
                                !b.damaged
                                    && b.snap_lsn == c.snap_lsn
                                    && b.first_chunk_lsn == c.first_chunk_lsn
                                    && b.count == c.chunk_count
                                    && b.total == c.total_len
                                    && b.next_off == c.total_len
                                    && b.next_lsn == h.lsn
                                    && c.snap_lsn < c.first_chunk_lsn
                            });
                            let (pos, epoch) = building.as_ref().map(|b| (b.pos, b.epoch)).unwrap_or((p, h.epoch));
                            s.ckpts.push((
                                Ckpt {
                                    lsn: h.lsn,
                                    snap_lsn: c.snap_lsn,
                                    first_chunk_lsn: c.first_chunk_lsn,
                                    chunk_count: c.chunk_count,
                                    total: c.total_len,
                                    snap_crc: c.snap_crc,
                                    chunk_pos: pos,
                                    chunk_epoch: epoch,
                                    rec_pos: p,
                                },
                                valid,
                            ));
                        }
                        building = None;
                    }
                    _ => {}
                }
                s.end_lsn = h.lsn;
            }
        }
        s.end = cur.pos;
        s.floor = cur.floor;
    }
    Ok(s)
}

/// Reads a checkpoint's snapshot whole and checks it: every chunk record in order with a good
/// payload CRC, chunk headers for this snapshot at contiguous offsets, `chunk_count` chunks, the
/// announced length and the seeded CRC over the whole snapshot (FORMAT.md «Recovery» 5). `Ok(None)`:
/// the snapshot is damaged (open falls back to an older checkpoint); `Ok(Some(bytes))`: intact.
fn verify_snapshot<D: BlockDevice>(dev: &mut D, g: &Geometry, seed: Seed, c: &Ckpt, max_epoch: u32) -> Result<Option<u64>, Error> {
    let mut ctx = Ctx::full(dev, g, seed);
    let mut rd = Reader::new();
    let mut cur = Cursor { pos: c.chunk_pos, expect: c.first_chunk_lsn, floor: c.chunk_epoch, max_epoch, entered: false };
    let mut crc = seed.state();
    let mut got = 0u64;
    let mut n = 0u32;
    while n < c.chunk_count {
        match ctx.next(&mut rd, &mut cur)? {
            Event::Segment(..) => {}
            Event::Record(h, p, true) if h.typ == T_SNAP_CHUNK && h.len as usize >= CHUNK_HEADER => {
                let pl = rd.get(ctx.dev, ctx.g, p.idx, p.off + REC_HEADER as u64, h.len as u64)?;
                if r64(pl, 0) != c.snap_lsn || r64(pl, 8) != got || r64(pl, 16) != c.total {
                    return Ok(None);
                }
                let data = &pl[CHUNK_HEADER..];
                crc = crc::update(crc, data);
                got += data.len() as u64;
                n += 1;
            }
            _ => return Ok(None),
        }
    }
    // The CHECKPOINT record directly follows its chunks.
    let ok = got == c.total && crc::finish(crc) == c.snap_crc && cur.expect == c.lsn;
    Ok(ok.then_some(got))
}
