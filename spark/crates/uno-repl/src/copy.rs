// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The copy on the keeper's disk: append-only segment files per stream (`copy.000000.log`,
//! `copy.000001.log`, …, a new one every [`SEGMENT_BYTES`]), every record carrying the batch,
//! its chain hash and the node's signature, so the files alone prove what the node wrote and in
//! what order. A closed segment never changes again: that is what an archiver ships to R2
//! (M1_SPEC §14) — [`Copy::closed`] lists them.
//!
//! ```text
//! record = "UC" · ver u8 (= 1) · 0 · lsn u64 · prev [32] · space_len u16 · batch_len u32
//!          · space · batch · sig [64] · crc32 u32 (IEEE, over everything before it)
//! seed   = "US" · ver u8 (= 1) · 0 · lsn u64 · hash [32] · total u64 · digest [32] · sig [64]
//!          · crc32 u32 (over the header) · snapshot (total bytes, SHA-256 = digest)
//! ```
//!
//! A seed may only be the first record of segment 0: the store's snapshot as of chain
//! `(lsn, hash)`, signed by the node (SEED, [`crate::frame`]); the records after it continue
//! from `lsn + 1`. A copy gets one when the node re-seeds a keeper that fell behind its
//! checkpoints ([`Copy::reseed`]); the old segments are kept aside in `stale-<time>/` (the keeper
//! keeps the newest [`crate::recv::Config::keep_stale`] of them, [`prune_stale`]).
//!
//! A keeper that takes checkpoint marks (docs/M6.md, M6b) replaces the copy the same way with a
//! seed it built itself and the node signed without sending ([`crate::mark`],
//! [`Copy::replace_with`]): segment 0 = that seed and the records after it; the files it
//! replaces are kept aside in `trimmed-<time>/` ([`crate::recv::Config::keep_trimmed`]).
//!
//! `open` scans the segments in order: it recomputes the chain across them, checks every CRC and
//! stops at the first bad or incomplete record, truncating there (and dropping later segments) —
//! the keeper acknowledged nothing past its last fdatasync, so a torn tail was never confirmed.
//! Signatures are not re-checked at open (they were when the record arrived); [`verify`]
//! re-checks everything, for an audit.
//!
//! A segment has a sidecar `copy.NNNNNN.end` (0600, written whole — a temporary file fsynced
//! and renamed): what a scan of a prefix of it found — that prefix's length, the chain state the
//! segment continues from, its last LSN and head, its records, the offset of its last record, its
//! seed. It is written when the segment is closed (all of it), while the open segment grows
//! (after an fdatasync, every [`CHECKPOINT_BYTES`]), after a re-seed or a trim (the new segment
//! 0, so its seed is never read again), and by `open` for whatever it had to read. [`Copy::open`]
//! takes the prefix from the sidecar and reads only what follows it: a keeper's open time does
//! not grow with the copy. A sidecar is trusted only when its own CRC holds, the file is at least
//! as long, it continues the chain where the segment before it ended, and the records it names
//! as the prefix's first and last — read back, CRC-checked — are there; anything else, or no
//! sidecar (an older copy, a crash before it was written), and the segment is read as before.
//! What is cut at open is cut exactly as before; damage *inside* a prefix a sidecar vouches for
//! is not looked for at open — [`verify`] (and [`scan`], `status`) never use sidecars and read
//! everything. The sidecar is not part of the copy: [`segments`] and [`source_files`] never list
//! it; it moves to `stale-*/` / `trimmed-*/` with its segment and is removed with it.
//!
//! ```text
//! sidecar = "UE" · ver u8 (= 1) · 0 · seg u64 · len u64 · from_lsn u64 · from_head [32]
//!           · last u64 · head [32] · records u64 · last_off u64 · has_seed u8 · seed_lsn u64
//!           · seed_hash [32] · crc32 u32 (over everything before it)
//! ```

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{format, vec};

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::chain::{GENESIS, Hash, Lsn, batch_hash};
use crate::sign::{NodePub, SIG_LEN, Sig, verify_append, verify_seed};
use sha2::Digest as _;

const MAGIC: &[u8; 2] = b"UC";
const SEED_MAGIC: &[u8; 2] = b"US";
const VERSION: u8 = 1;
const HEAD_LEN: usize = 2 + 1 + 1 + 8 + 32 + 2 + 4;
/// Bytes of a seed record before its snapshot.
pub const SEED_HEAD_LEN: usize = 2 + 1 + 1 + 8 + 32 + 8 + 32 + SIG_LEN + 4;
/// Largest snapshot a seed may carry.
pub const MAX_SEED: u64 = 1 << 30;
/// A segment is closed and a new one opened once it holds at least this many bytes.
pub const SEGMENT_BYTES: u64 = 64 << 20;
/// The open segment's sidecar is written again once this many bytes were synced past it: an
/// open reads at most about this much of it.
pub const CHECKPOINT_BYTES: u64 = 4 << 20;

/// The segment files of a stream directory, in order (`copy.000000.log`, …). An old single
/// `copy.log` is renamed to segment 0 on the way.
pub fn segments(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let legacy = dir.join("copy.log");
    if legacy.exists() {
        std::fs::rename(&legacy, dir.join(segment_name(0)))?;
    }
    let mut v: Vec<(u64, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(n) = name.strip_prefix("copy.").and_then(|r| r.strip_suffix(".log")).and_then(|n| n.parse::<u64>().ok()) {
            v.push((n, e.path()));
        }
    }
    v.sort();
    Ok(v.into_iter().map(|(_, p)| p).collect())
}

fn segment_name(n: u64) -> String {
    format!("copy.{n:06}.log")
}

/// One record as read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub lsn: Lsn,
    pub prev: Hash,
    pub hash: Hash,
    pub space: String,
    pub batch: Vec<u8>,
    pub sig: Sig,
}

/// The seed at the start of a copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    pub lsn: Lsn,
    pub hash: Hash,
    pub total: u64,
    pub digest: Hash,
    pub sig: Sig,
    /// The snapshot itself, when asked for ([`seed_in`]); empty when only scanned.
    pub snapshot: Vec<u8>,
}

pub struct Copy {
    dir: PathBuf,
    /// The open segment.
    path: PathBuf,
    seg_no: u64,
    seg_bytes: u64,
    file: BufWriter<File>,
    sync: File,
    last: Lsn,
    head: Hash,
    records: u64,
    bytes: u64,
    /// Roll to a new segment at this size ([`SEGMENT_BYTES`]; smaller in tests).
    pub segment_bytes: u64,
    /// fdatasync count (for the log and the benchmarks).
    pub syncs: u64,
    /// [`Copy::replace_with`] failed half way: the files are a valid, shorter copy, this handle
    /// is not theirs any more — the stream must be opened again.
    broken: bool,
    /// What the open segment holds, for its sidecar when it is closed.
    open_seg: OpenSeg,
    /// Sidecars that could not be written (the segment is scanned at the next open instead).
    pub sidecar_errors: u64,
    /// Checkpoint the open segment every this many synced bytes ([`CHECKPOINT_BYTES`]).
    pub checkpoint_bytes: u64,
}

/// What a scan found.
#[derive(Debug)]
pub struct Scan {
    pub last: Lsn,
    pub head: Hash,
    pub records: u64,
    /// Bytes of good records, all segments.
    pub good_bytes: u64,
    /// Why scanning stopped before the end, if it did.
    pub cut: Option<String>,
    /// Segments seen, and in the last one, the good bytes (where a cut truncates).
    pub segments: usize,
    pub last_good_bytes: u64,
    /// The seed the copy starts from, if any.
    pub seed: Option<(Lsn, Hash)>,
    /// Segments whose summary came from their sidecar ([`Copy::open`]; 0 for a full scan) and
    /// segments read record by record.
    pub sidecars: usize,
    pub scanned: usize,
    /// Bytes read record by record (the rest came from sidecars).
    pub read_bytes: u64,
    /// How long the scan took.
    pub took: Duration,
}

impl Scan {
    fn empty() -> Scan {
        Scan { last: 0, head: GENESIS, records: 0, good_bytes: 0, cut: None, segments: 0, last_good_bytes: 0, seed: None, sidecars: 0, scanned: 0, read_bytes: 0, took: Duration::ZERO }
    }
}

pub(crate) fn encode(out: &mut Vec<u8>, lsn: Lsn, prev: &Hash, space: &str, batch: &[u8], sig: &Sig) {
    let start = out.len();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(0);
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(prev);
    out.extend_from_slice(&(space.len() as u16).to_le_bytes());
    out.extend_from_slice(&(batch.len() as u32).to_le_bytes());
    out.extend_from_slice(space.as_bytes());
    out.extend_from_slice(batch);
    out.extend_from_slice(sig);
    let crc = crc32fast::hash(&out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
}

/// The bytes of a seed record before its snapshot.
pub(crate) fn seed_head(lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEED_HEAD_LEN);
    seed_header(&mut out, lsn, hash, total, digest, sig);
    out
}

/// A new file 0600, truncated if it was there.
pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let f = open_segment(path)?;
    f.set_len(0)?;
    Ok(f)
}

fn seed_header(out: &mut Vec<u8>, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig) {
    let start = out.len();
    out.extend_from_slice(SEED_MAGIC);
    out.push(VERSION);
    out.push(0);
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(hash);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(digest);
    out.extend_from_slice(sig);
    let crc = crc32fast::hash(&out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
}

enum Item {
    Batch(Record, usize),
    Seed(Seed, usize),
}

/// Reads one record at the reader's position. `Ok(None)` at a clean end of file; `Err` with a
/// description for a torn or bad record. A seed's snapshot is kept only when `keep_snapshot`
/// (it is digested either way).
fn read_item(r: &mut impl Read, keep_snapshot: bool) -> Result<Option<Item>, String> {
    let mut head = [0u8; HEAD_LEN];
    // A clean end has no bytes at all; a partial header is a torn record.
    let mut got = 0;
    while got < HEAD_LEN {
        match r.read(&mut head[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err("torn record header".into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    if &head[..2] == SEED_MAGIC && head[2] == VERSION {
        return read_seed(r, &head, keep_snapshot).map(Some);
    }
    if &head[..2] != MAGIC || head[2] != VERSION {
        return Err("not a copy record (magic)".into());
    }
    let lsn = u64::from_le_bytes(head[4..12].try_into().unwrap());
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&head[12..44]);
    let sl = u16::from_le_bytes([head[44], head[45]]) as usize;
    let bl = u32::from_le_bytes(head[46..50].try_into().unwrap()) as usize;
    if bl > crate::frame::MAX_BATCH || sl > crate::frame::MAX_SPACE {
        return Err("record too large".into());
    }
    let mut rest = vec![0u8; sl + bl + SIG_LEN + 4];
    r.read_exact(&mut rest).map_err(|_| "torn record body".to_string())?;
    let mut all = head.to_vec();
    all.extend_from_slice(&rest[..sl + bl + SIG_LEN]);
    let crc = u32::from_le_bytes(rest[sl + bl + SIG_LEN..].try_into().unwrap());
    if crc32fast::hash(&all) != crc {
        return Err(format!("bad crc at lsn {lsn}"));
    }
    let space = std::str::from_utf8(&rest[..sl]).map_err(|_| "space is not UTF-8".to_string())?.to_string();
    let batch = rest[sl..sl + bl].to_vec();
    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(&rest[sl + bl..sl + bl + SIG_LEN]);
    let hash = batch_hash(&prev, lsn, &space, &batch);
    Ok(Some(Item::Batch(Record { lsn, prev, hash, space, batch, sig }, HEAD_LEN + rest.len())))
}

fn read_seed(r: &mut impl Read, first: &[u8; HEAD_LEN], keep_snapshot: bool) -> Result<Item, String> {
    let mut head = [0u8; SEED_HEAD_LEN];
    head[..HEAD_LEN].copy_from_slice(first);
    r.read_exact(&mut head[HEAD_LEN..]).map_err(|_| "torn seed header".to_string())?;
    let crc = u32::from_le_bytes(head[SEED_HEAD_LEN - 4..].try_into().unwrap());
    if crc32fast::hash(&head[..SEED_HEAD_LEN - 4]) != crc {
        return Err("bad crc in the seed header".into());
    }
    let lsn = u64::from_le_bytes(head[4..12].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&head[12..44]);
    let total = u64::from_le_bytes(head[44..52].try_into().unwrap());
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&head[52..84]);
    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(&head[84..84 + SIG_LEN]);
    if total > MAX_SEED {
        return Err("seed too large".into());
    }
    let mut hasher = sha2::Sha256::new();
    let mut snapshot = Vec::with_capacity(if keep_snapshot { total as usize } else { 0 });
    let mut left = total;
    let mut buf = vec![0u8; (1 << 20).min(total.max(1)) as usize];
    while left > 0 {
        let n = buf.len().min(left as usize);
        r.read_exact(&mut buf[..n]).map_err(|_| "torn seed snapshot".to_string())?;
        hasher.update(&buf[..n]);
        if keep_snapshot {
            snapshot.extend_from_slice(&buf[..n]);
        }
        left -= n as u64;
    }
    if <[u8; 32]>::from(hasher.finalize()) != digest {
        return Err(format!("seed snapshot does not match its digest (lsn {lsn})"));
    }
    Ok(Item::Seed(Seed { lsn, hash, total, digest, sig, snapshot }, SEED_HEAD_LEN + total as usize))
}

/// The seed at the start of the given files (the first record of the first file), with its
/// snapshot; `None` for a copy that starts from batch 1.
pub fn seed_in(files: &[PathBuf]) -> io::Result<Option<Seed>> {
    let Some(first) = files.first() else { return Ok(None) };
    let mut r = BufReader::with_capacity(1 << 20, File::open(first)?);
    match read_item(&mut r, true) {
        Ok(Some(Item::Seed(seed, _))) => Ok(Some(seed)),
        Ok(_) => Ok(None),
        Err(why) => Err(io::Error::new(io::ErrorKind::InvalidData, why)),
    }
}

/// Scans a stream directory: chain across the segments, CRCs, and (with `verify`) the node
/// signatures. Stops at the first bad record; what follows (in that segment and later ones) is
/// not counted.
pub fn scan(dir: &Path, verify: Option<(&str, &NodePub)>) -> io::Result<Scan> {
    if !dir.is_dir() {
        return scan_files(&[], verify);
    }
    scan_files(&segments(dir)?, verify)
}

/// [`scan`] over the given files in order, as one stream (segments of a copy, or one file of
/// records — [`export_records`]).
pub fn scan_files(files: &[PathBuf], verify: Option<(&str, &NodePub)>) -> io::Result<Scan> {
    let t0 = Instant::now();
    let mut s = Scan::empty();
    for path in files {
        s.segments += 1;
        s.last_good_bytes = 0;
        scan_file(path, verify, &mut s, 0, &mut 0)?;
        s.scanned += 1;
        s.read_bytes += s.last_good_bytes;
        if s.cut.is_some() {
            break;
        }
    }
    s.took = t0.elapsed();
    Ok(s)
}

/// Scans one segment on top of `s`. `last_off`: the offset of the last good item in it.
/// Reading starts at `start` (where `s.last_good_bytes` already is: a sidecar covers the rest).
fn scan_file(path: &Path, verify: Option<(&str, &NodePub)>, s: &mut Scan, start: u64, last_off: &mut u64) -> io::Result<()> {
    let mut f = File::open(path)?;
    let total = f.metadata()?.len();
    debug_assert_eq!(s.last_good_bytes, start);
    if start > 0 {
        f.seek(SeekFrom::Start(start))?;
    }
    scan_reader(&mut BufReader::with_capacity(1 << 20, f), path, total, verify, s, last_off);
    Ok(())
}

/// [`scan_file`] over a reader at the segment's offset `s.last_good_bytes`, `total` bytes long.
fn scan_reader(r: &mut impl Read, path: &Path, total: u64, verify: Option<(&str, &NodePub)>, s: &mut Scan, last_off: &mut u64) {
    let mut r = r;
    loop {
        if s.last_good_bytes == total {
            break;
        }
        match read_item(&mut r, false) {
            Ok(None) => break,
            Ok(Some(Item::Seed(seed, n))) => {
                if s.segments != 1 || s.good_bytes != 0 {
                    s.cut = Some(format!("seed record (lsn {}) not at the start of the copy", seed.lsn));
                    break;
                }
                if let Some((stream, pk)) = verify {
                    if !verify_seed(pk, stream, seed.lsn, &seed.hash, seed.total, &seed.digest, &seed.sig) {
                        s.cut = Some(format!("bad node signature on the seed (lsn {})", seed.lsn));
                        break;
                    }
                }
                s.last = seed.lsn;
                s.head = seed.hash;
                s.seed = Some((seed.lsn, seed.hash));
                *last_off = s.last_good_bytes;
                s.good_bytes += n as u64;
                s.last_good_bytes += n as u64;
            }
            Ok(Some(Item::Batch(rec, n))) => {
                if rec.lsn != s.last + 1 {
                    s.cut = Some(format!("lsn {} after {}", rec.lsn, s.last));
                    break;
                }
                if rec.prev != s.head {
                    s.cut = Some(format!("chain broken at lsn {}", rec.lsn));
                    break;
                }
                if let Some((stream, pk)) = verify {
                    if !verify_append(pk, stream, &rec.hash, &rec.sig) {
                        s.cut = Some(format!("bad node signature at lsn {}", rec.lsn));
                        break;
                    }
                }
                s.last = rec.lsn;
                s.head = rec.hash;
                s.records += 1;
                *last_off = s.last_good_bytes;
                s.good_bytes += n as u64;
                s.last_good_bytes += n as u64;
            }
            Err(why) => {
                s.cut = Some(format!("{}: {why}", path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
                break;
            }
        }
    }
}

/// Reads through to `pace` after every read: it may sleep (a rate limit) or say stop (`false`).
struct Paced<'a, R> {
    inner: R,
    pace: &'a mut dyn FnMut(u64) -> bool,
    stopped: bool,
}

impl<R: Read> Read for Paced<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stopped {
            return Err(io::Error::other("scrub stopped")); // not Interrupted: readers retry that
        }
        let n = self.inner.read(buf)?;
        if !(self.pace)(n as u64) {
            self.stopped = true;
        }
        Ok(n)
    }
}

/// The scrub (`uno-repl-recv serve`): [`scan_files`] — CRCs, LSN order, the chain, and with
/// `verify` the node's signatures — over the segments of a live copy as they were at a moment:
/// `files` in order, the last of them (the open segment, still growing) read up to `last_len`
/// only. Every read goes through `pace` (bytes just read; `false`: stop now). Sidecars are not
/// used. `Ok(None)`: stopped by `pace`.
pub fn scrub_files(files: &[PathBuf], last_len: u64, verify: Option<(&str, &NodePub)>, pace: &mut dyn FnMut(u64) -> bool) -> io::Result<Option<Scan>> {
    let t0 = Instant::now();
    let mut s = Scan::empty();
    for (i, path) in files.iter().enumerate() {
        s.segments += 1;
        s.last_good_bytes = 0;
        let f = File::open(path)?;
        let len = f.metadata()?.len();
        let total = if i + 1 == files.len() { last_len.min(len) } else { len };
        let mut r = BufReader::with_capacity(1 << 20, Paced { inner: f.take(total), pace: &mut *pace, stopped: false });
        scan_reader(&mut r, path, total, verify, &mut s, &mut 0);
        if r.get_ref().stopped {
            return Ok(None);
        }
        s.scanned += 1;
        s.read_bytes += s.last_good_bytes;
        if s.cut.is_some() {
            break;
        }
    }
    s.took = t0.elapsed();
    Ok(Some(s))
}

/// Every record of a stream, oldest first, across the segments, up to the first bad one.
pub fn records(dir: &Path) -> io::Result<impl Iterator<Item = Record>> {
    Ok(records_in(segments(dir)?))
}

/// [`records`] over the given files in order. Stops at the first record that does not continue
/// the LSNs or fails its CRC (the chain and signatures are [`scan_files`]' job). A seed at the
/// start is skipped: the records then start from its `lsn + 1` ([`seed_in`] reads the seed).
pub fn records_in(files: Vec<PathBuf>) -> impl Iterator<Item = Record> {
    let mut it = files.into_iter();
    let mut cur: Option<BufReader<File>> = None;
    let mut expect: Lsn = 1;
    let mut first = true;
    std::iter::from_fn(move || {
        loop {
            if cur.is_none() {
                let p = it.next()?;
                cur = Some(BufReader::with_capacity(1 << 20, File::open(p).ok()?));
            }
            let at_start = core::mem::replace(&mut first, false);
            match read_item(cur.as_mut().unwrap(), false) {
                Ok(Some(Item::Batch(rec, _))) if rec.lsn == expect => {
                    expect += 1;
                    return Some(rec);
                }
                Ok(Some(Item::Seed(seed, _))) if at_start => expect = seed.lsn + 1,
                Ok(Some(_)) | Err(_) => return None,
                Ok(None) => cur = None,
            }
        }
    })
}

/// The seed a copy starts from, without its snapshot (only the header is read and its CRC
/// checked): `None` for a copy that starts from batch 1 or holds nothing yet.
pub fn seed_head_in(files: &[PathBuf]) -> io::Result<Option<Seed>> {
    let Some(first) = files.first() else { return Ok(None) };
    read_seed_head(&mut File::open(first)?)
}

/// The seed header at the reader's position (its CRC checked; the snapshot is not read).
fn read_seed_head(f: &mut impl Read) -> io::Result<Option<Seed>> {
    let mut head = [0u8; SEED_HEAD_LEN];
    let mut got = 0;
    while got < SEED_HEAD_LEN {
        match f.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if got < 3 || &head[..2] != SEED_MAGIC || head[2] != VERSION {
        return Ok(None);
    }
    if got < SEED_HEAD_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "torn seed header"));
    }
    let crc = u32::from_le_bytes(head[SEED_HEAD_LEN - 4..].try_into().unwrap());
    if crc32fast::hash(&head[..SEED_HEAD_LEN - 4]) != crc {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad crc in the seed header"));
    }
    let lsn = u64::from_le_bytes(head[4..12].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&head[12..44]);
    let total = u64::from_le_bytes(head[44..52].try_into().unwrap());
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&head[52..84]);
    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(&head[84..84 + SIG_LEN]);
    if total > MAX_SEED {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "seed too large"));
    }
    Ok(Some(Seed { lsn, hash, total, digest, sig, snapshot: Vec::new() }))
}

/// The LSN of the first record of a segment file (a seed counts as the record before its
/// `lsn + 1`); `None`: empty, or not readable as a record.
fn first_lsn(path: &Path) -> Option<Lsn> {
    let mut f = File::open(path).ok()?;
    let mut head = [0u8; 12];
    f.read_exact(&mut head).ok()?;
    let lsn = u64::from_le_bytes(head[4..12].try_into().unwrap());
    if &head[..2] == MAGIC && head[2] == VERSION {
        Some(lsn)
    } else if &head[..2] == SEED_MAGIC && head[2] == VERSION {
        Some(lsn + 1)
    } else {
        None
    }
}

/// The records after `after` in the given files (the segments of one copy, in order), oldest
/// first. Files that end at or before `after` are not read (the next file's first LSN says so);
/// a seed is stepped over without reading its snapshot. Stops at the first record that fails its
/// CRC, is torn, or does not continue the LSNs — the live writer may be appending to the last
/// file. The chain and the signatures are [`scan_files`]' job.
pub fn records_after(files: Vec<PathBuf>, after: Lsn) -> impl Iterator<Item = Record> {
    // The first file worth opening: the last one whose first LSN is at or before `after + 1`.
    let mut start = 0;
    for (i, p) in files.iter().enumerate().skip(1) {
        match first_lsn(p) {
            Some(l) if l <= after.saturating_add(1) => start = i,
            _ => break,
        }
    }
    let mut it = files.into_iter().skip(start);
    let mut cur: Option<BufReader<File>> = None;
    let mut expect: Option<Lsn> = None;
    std::iter::from_fn(move || {
        loop {
            if cur.is_none() {
                let p = it.next()?;
                let mut f = File::open(&p).ok()?;
                // A seed at the start: step over it.
                let mut head = [0u8; SEED_HEAD_LEN];
                let mut pos = 0u64;
                if f.read_exact(&mut head).is_ok() && &head[..2] == SEED_MAGIC && head[2] == VERSION {
                    let lsn = u64::from_le_bytes(head[4..12].try_into().unwrap());
                    let total = u64::from_le_bytes(head[44..52].try_into().unwrap());
                    if total > MAX_SEED {
                        return None;
                    }
                    pos = SEED_HEAD_LEN as u64 + total;
                    expect = Some(lsn + 1);
                }
                f.seek(SeekFrom::Start(pos)).ok()?;
                cur = Some(BufReader::with_capacity(1 << 20, f));
            }
            match read_item(cur.as_mut().unwrap(), false) {
                Ok(Some(Item::Batch(rec, _))) if expect.is_none_or(|e| rec.lsn == e) => {
                    expect = Some(rec.lsn + 1);
                    if rec.lsn > after {
                        return Some(rec);
                    }
                }
                Ok(Some(_)) | Err(_) => return None,
                Ok(None) => cur = None,
            }
        }
    })
}

/// The files of a copy given as a path: a stream directory (its segments, in order, read only —
/// an old `copy.log` is taken as is, not renamed) or one file of records ([`export_records`],
/// or the segments concatenated).
pub fn source_files(path: &Path) -> io::Result<Vec<PathBuf>> {
    if !path.is_dir() {
        std::fs::metadata(path)?;
        return Ok(vec![path.to_path_buf()]);
    }
    let mut v: Vec<(u64, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(path)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "copy.log" {
            v.push((0, e.path()));
        } else if let Some(n) = name.strip_prefix("copy.").and_then(|r| r.strip_suffix(".log")).and_then(|n| n.parse::<u64>().ok()) {
            v.push((n, e.path()));
        }
    }
    v.sort();
    if v.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{}: no copy segments (copy.NNNNNN.log)", path.display())));
    }
    Ok(v.into_iter().map(|(_, p)| p).collect())
}

const END_MAGIC: &[u8; 2] = b"UE";
const END_VERSION: u8 = 1;
/// Bytes of a sidecar.
const END_LEN: usize = 2 + 1 + 1 + 8 + 8 + 8 + 32 + 8 + 32 + 8 + 8 + 1 + 8 + 32 + 4;

/// The number of a segment file (`copy.NNNNNN.log`).
fn segment_no(path: &Path) -> Option<u64> {
    path.file_name()?.to_str()?.strip_prefix("copy.")?.strip_suffix(".log")?.parse().ok()
}

/// The sidecar of a segment file: `copy.NNNNNN.log` → `copy.NNNNNN.end`.
pub fn sidecar_path(segment: &Path) -> PathBuf {
    segment.with_extension("end")
}

/// What a closed segment holds (its sidecar, [`Copy::open`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegSummary {
    pub seg: u64,
    /// The file's length: all of it good records.
    pub len: u64,
    /// The chain state the segment continues from: `(0, GENESIS)` for segment 0.
    pub from: (Lsn, Hash),
    pub last: Lsn,
    pub head: Hash,
    /// Batch records in it (a seed is not counted).
    pub records: u64,
    /// The offset of its last item (the seed's, 0, when it holds nothing else).
    pub last_off: u64,
    /// The seed it starts with (segment 0 only).
    pub seed: Option<(Lsn, Hash)>,
}

impl SegSummary {
    fn encode(&self) -> [u8; END_LEN] {
        let mut out = Vec::with_capacity(END_LEN);
        out.extend_from_slice(END_MAGIC);
        out.push(END_VERSION);
        out.push(0);
        out.extend_from_slice(&self.seg.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.from.0.to_le_bytes());
        out.extend_from_slice(&self.from.1);
        out.extend_from_slice(&self.last.to_le_bytes());
        out.extend_from_slice(&self.head);
        out.extend_from_slice(&self.records.to_le_bytes());
        out.extend_from_slice(&self.last_off.to_le_bytes());
        let (has, sl, sh) = match self.seed {
            Some((l, h)) => (1u8, l, h),
            None => (0, 0, [0; 32]),
        };
        out.push(has);
        out.extend_from_slice(&sl.to_le_bytes());
        out.extend_from_slice(&sh);
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out.try_into().unwrap()
    }

    fn decode(b: &[u8]) -> Option<SegSummary> {
        if b.len() != END_LEN || &b[..2] != END_MAGIC || b[2] != END_VERSION || b[3] != 0 {
            return None;
        }
        if crc32fast::hash(&b[..END_LEN - 4]) != u32::from_le_bytes(b[END_LEN - 4..].try_into().unwrap()) {
            return None;
        }
        let u = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let h = |at: usize| -> Hash { b[at..at + 32].try_into().unwrap() };
        let seed = match b[116] {
            0 => None,
            1 => Some((u(117), h(125))),
            _ => return None,
        };
        Some(SegSummary { seg: u(4), len: u(12), from: (u(20), h(28)), last: u(60), head: h(68), records: u(100), last_off: u(108), seed })
    }

    /// The sidecar of `segment`, if there is one and it reads back whole.
    pub fn read(segment: &Path) -> Option<SegSummary> {
        let b = std::fs::read(sidecar_path(segment)).ok()?;
        SegSummary::decode(&b)
    }

    /// Writes the sidecar of `segment`, whole or not at all: a temporary file (0600, fsynced)
    /// renamed over the old one. The caller syncs the directory where the new name must survive a
    /// crash (the old sidecar, if that is what is left, still describes a prefix of the segment).
    fn write(&self, segment: &Path) -> io::Result<()> {
        let path = sidecar_path(segment);
        let tmp = path.with_extension("end.tmp");
        let r = (|| {
            let mut f = create_private(&tmp)?;
            f.write_all(&self.encode())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    /// Whether this summary is the segment `path` as found continuing the chain at `from`
    /// (`first`: nothing comes before it in the copy). The sidecar's numbers must agree with one
    /// another, its length with the file's, and the segment's first and last items — read back
    /// and CRC-checked, a seed's snapshot not read — must be the ones it names.
    /// It may describe a prefix of the file (`file_len` is the file's length now): the open
    /// segment's checkpoint; what follows is read.
    fn fits(&self, path: &Path, from: (Lsn, Hash), first: bool, file_len: u64) -> bool {
        self.fits_inner(path, from, first, file_len).unwrap_or(false)
    }

    fn fits_inner(&self, path: &Path, from: (Lsn, Hash), first: bool, file_len: u64) -> io::Result<bool> {
        if segment_no(path) != Some(self.seg) || self.len == 0 || self.last_off >= self.len || self.from != from || file_len < self.len {
            return Ok(false);
        }
        let mut f = File::open(path)?;
        // The first item, and where the records start.
        let start = match self.seed {
            Some((sl, sh)) => {
                if !first || from != (0, GENESIS) || self.last != sl + self.records {
                    return Ok(false);
                }
                let Some(seed) = read_seed_head(&mut f)? else { return Ok(false) };
                let end = SEED_HEAD_LEN as u64 + seed.total;
                if seed.lsn != sl || seed.hash != sh || end > self.len {
                    return Ok(false);
                }
                if self.records == 0 {
                    return Ok(self.last_off == 0 && end == self.len && self.head == sh);
                }
                if end > self.last_off {
                    return Ok(false);
                }
                end
            }
            None => {
                if self.records == 0 || self.last != from.0 + self.records {
                    return Ok(false);
                }
                0
            }
        };
        let (prev_lsn, prev_head) = match self.seed {
            Some(s) => s,
            None => from,
        };
        match batch_at(&mut f, start) {
            Some((r, n)) if r.lsn == prev_lsn + 1 && r.prev == prev_head && start + n as u64 <= self.len => {}
            _ => return Ok(false),
        }
        Ok(match batch_at(&mut f, self.last_off) {
            Some((r, n)) => r.lsn == self.last && r.hash == self.head && self.last_off + n as u64 == self.len,
            None => false,
        })
    }
}

/// The batch record at `off` in `f` (CRC-checked); `None`: torn, bad, or not a batch record
/// (a seed's snapshot is never read here).
fn batch_at(f: &mut File, off: u64) -> Option<(Record, usize)> {
    f.seek(SeekFrom::Start(off)).ok()?;
    let mut head = [0u8; HEAD_LEN];
    f.read_exact(&mut head).ok()?;
    if &head[..2] != MAGIC {
        return None;
    }
    match read_item(&mut (&head[..]).chain(&mut *f), false) {
        Ok(Some(Item::Batch(r, n))) => Some((r, n)),
        _ => None,
    }
}

/// The summary of segment 0 when it starts with a seed: the seed's header is read, its snapshot
/// stepped over (not digested), the records after it read and chained. `None`: not such a file.
fn summarize_seeded(path: &Path) -> io::Result<Option<SegSummary>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let Some(seed) = read_seed_head(&mut f)? else { return Ok(None) };
    let mut pos = SEED_HEAD_LEN as u64 + seed.total;
    if pos > len {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(pos))?;
    let mut r = BufReader::with_capacity(1 << 20, f);
    let (mut last, mut head, mut records, mut last_off) = (seed.lsn, seed.hash, 0u64, 0u64);
    while pos < len {
        match read_item(&mut r, false) {
            Ok(Some(Item::Batch(rec, n))) if rec.lsn == last + 1 && rec.prev == head => {
                last = rec.lsn;
                head = rec.hash;
                records += 1;
                last_off = pos;
                pos += n as u64;
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(SegSummary { seg: segment_no(path).unwrap_or(0), len, from: (0, GENESIS), last, head, records, last_off, seed: Some((seed.lsn, seed.hash)) }))
}

/// The open segment as the writer knows it: enough to write its sidecar when it is closed.
#[derive(Clone, Debug)]
struct OpenSeg {
    from: (Lsn, Hash),
    records: u64,
    last_off: u64,
    seed: Option<(Lsn, Hash)>,
    /// `false`: not known for sure (no sidecar is written for it; the next open scans it).
    known: bool,
    /// The length its sidecar on the disk describes (0: none).
    checkpointed: u64,
}

impl OpenSeg {
    fn new(from: (Lsn, Hash)) -> OpenSeg {
        OpenSeg { from, records: 0, last_off: 0, seed: None, known: true, checkpointed: 0 }
    }
}

/// Removes the sidecars in `dir` whose segment is not in `keep` (those of segments gone), and
/// any half-written one. Returns whether anything was removed.
fn remove_sidecars_except(dir: &Path, keep: &[u64]) -> io::Result<bool> {
    let mut removed = false;
    for e in std::fs::read_dir(dir)?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("copy.") else { continue };
        if rest.ends_with(".end.tmp") {
            std::fs::remove_file(e.path())?; // a sidecar write cut short
            continue;
        }
        let Some(n) = rest.strip_suffix(".end").and_then(|n| n.parse::<u64>().ok()) else { continue };
        if !keep.contains(&n) {
            std::fs::remove_file(e.path())?;
            removed = true;
        }
    }
    Ok(removed)
}

impl Copy {
    /// Opens (creating) the stream directory 0700 and its segments 0600. A torn or bad tail is cut
    /// off (the reason goes to `cut`): the segment is truncated and any later segment removed.
    /// Closed segments with a sidecar that fits are not read ([`SegSummary`]); those without one
    /// are scanned and get one. `Scan::sidecars` / `Scan::scanned` say which was which.
    pub fn open(dir: &Path) -> io::Result<(Copy, Scan)> {
        Copy::open_with(dir, true)
    }

    /// [`Copy::open`] reading every segment whole, sidecars or not (they are written all the same).
    pub fn open_full(dir: &Path) -> io::Result<(Copy, Scan)> {
        Copy::open_with(dir, false)
    }

    fn open_with(dir: &Path, sidecars: bool) -> io::Result<(Copy, Scan)> {
        let t0 = Instant::now();
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut segs = segments(dir)?;
        let mut s = Scan::empty();
        let mut open_seg = OpenSeg::new((0, GENESIS));
        // Segments read here (all or past their sidecar): their sidecars are written below.
        let mut fresh: Vec<(PathBuf, SegSummary)> = Vec::new();
        let mut stale = false;
        for (i, path) in segs.iter().enumerate() {
            let is_last = i + 1 == segs.len();
            s.segments += 1;
            s.last_good_bytes = 0;
            let from = (s.last, s.head);
            let file_len = std::fs::metadata(path)?.len();
            let mut seg = OpenSeg::new(from);
            if let Some(sum) = sidecars.then(|| SegSummary::read(path)).flatten().filter(|m| m.fits(path, from, i == 0, file_len)) {
                s.last = sum.last;
                s.head = sum.head;
                s.records += sum.records;
                s.good_bytes += sum.len;
                s.last_good_bytes = sum.len;
                if sum.seed.is_some() {
                    s.seed = sum.seed;
                }
                s.sidecars += 1;
                seg = OpenSeg { from, records: sum.records, last_off: sum.last_off, seed: sum.seed, known: true, checkpointed: sum.len };
            }
            let start = s.last_good_bytes;
            if start < file_len || seg.checkpointed == 0 {
                let records = s.records;
                scan_file(path, None, &mut s, start, &mut seg.last_off)?;
                s.scanned += 1;
                s.read_bytes += s.last_good_bytes - start;
                seg.records += s.records - records;
                if i == 0 && seg.seed.is_none() {
                    seg.seed = s.seed;
                }
            }
            let sum = SegSummary { seg: segment_no(path).unwrap_or(0), len: s.last_good_bytes, from, last: s.last, head: s.head, records: seg.records, last_off: seg.last_off, seed: seg.seed };
            // A sidecar for what was read: the whole of a closed segment, the good part of the
            // open one (the open segment's is a checkpoint: the next open reads only past it).
            if sum.len > seg.checkpointed && segment_no(path).is_some() {
                fresh.push((path.clone(), sum));
            } else if seg.checkpointed == 0 && std::fs::remove_file(sidecar_path(path)).is_ok() {
                stale = true; // one that did not fit, of a segment with nothing good in it
            }
            if s.cut.is_some() || is_last {
                open_seg = seg;
                break;
            }
        }
        if s.cut.is_some() {
            // Keep the segments up to the cut, truncate the last of them, drop the rest.
            for p in segs.drain(s.segments..) {
                let _ = std::fs::remove_file(sidecar_path(&p));
                std::fs::remove_file(&p)?;
            }
            if let Some(p) = segs.last() {
                let f = OpenOptions::new().write(true).open(p)?;
                f.set_len(s.last_good_bytes)?;
                f.sync_all()?;
                // Its sidecar may describe more than is left: written again below.
                if open_seg.checkpointed > s.last_good_bytes {
                    let _ = std::fs::remove_file(sidecar_path(p));
                    open_seg.checkpointed = 0;
                }
            }
            sync_dir(dir)?;
        }
        // Sidecars for what was read (best effort: without one, the next open reads it again).
        // What they describe is made durable first: a crashed keeper may have left it unsynced.
        let mut sidecar_errors = 0;
        let mut dirty = stale || !fresh.is_empty();
        for (p, sum) in &fresh {
            let ok = File::open(p).and_then(|f| f.sync_data()).and_then(|_| sum.write(p));
            match ok {
                Ok(()) if segs.last() == Some(p) => open_seg.checkpointed = sum.len,
                Ok(()) => {}
                Err(_) => sidecar_errors += 1,
            }
        }
        let present: Vec<u64> = segs.iter().filter_map(|p| segment_no(p)).collect();
        dirty |= remove_sidecars_except(dir, &present)?;
        if dirty {
            sync_dir(dir)?;
        }
        let (seg_no, path) = match segs.last() {
            Some(p) => (segment_no(p).unwrap_or(0), p.clone()),
            None => (0, dir.join(segment_name(0))),
        };
        let mut f = open_segment(&path)?;
        let seg_bytes = f.metadata()?.len();
        f.seek(SeekFrom::End(0))?;
        if segs.is_empty() {
            sync_dir(dir)?;
        }
        let sync = f.try_clone()?;
        s.took = t0.elapsed();
        let c = Copy {
            dir: dir.to_path_buf(),
            path,
            seg_no,
            seg_bytes,
            file: BufWriter::with_capacity(1 << 20, f),
            sync,
            last: s.last,
            head: s.head,
            records: s.records,
            bytes: s.good_bytes,
            segment_bytes: SEGMENT_BYTES,
            syncs: 0,
            broken: false,
            open_seg,
            sidecar_errors,
            checkpoint_bytes: CHECKPOINT_BYTES,
        };
        Ok((c, s))
    }

    /// The closed segments (never written again): what an archiver ships.
    pub fn closed(&self) -> io::Result<Vec<PathBuf>> {
        let mut v = segments(&self.dir)?;
        v.retain(|p| *p != self.path);
        Ok(v)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn segment(&self) -> u64 {
        self.seg_no
    }

    /// Closes the open segment and starts the next one (durable: the directory is synced).
    fn roll(&mut self) -> io::Result<()> {
        self.file.flush()?;
        self.sync.sync_all()?;
        // Its sidecar, now that all of it is on the disk (made durable by the directory sync
        // below); without one the next open reads the segment.
        self.checkpoint();
        self.open_seg = OpenSeg::new((self.last, self.head));
        self.seg_no += 1;
        self.path = self.dir.join(segment_name(self.seg_no));
        let f = open_segment(&self.path)?;
        self.sync = f.try_clone()?;
        self.file = BufWriter::with_capacity(1 << 20, f);
        self.seg_bytes = 0;
        sync_dir(&self.dir)
    }

    /// Replaces the copy with a seed: the snapshot of the store as of chain `(lsn, hash)`
    /// (`total` bytes from `snapshot`, SHA-256 `digest`, node signature `sig` — all already
    /// checked by the caller). The present segments move to `stale-<time>/`; segment 0 starts
    /// again with the seed record, durable when this returns. On an error the copy is left as it
    /// was or, past the move, empty (the next open sees an empty stream; the node seeds again).
    pub fn reseed(&mut self, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig, snapshot: &mut impl Read) -> io::Result<()> {
        self.file.flush()?;
        self.sync.sync_all()?;
        let segs = segments(&self.dir)?;
        if !segs.is_empty() {
            let stale = stale_dir(&self.dir)?;
            for p in &segs {
                // The sidecar first: a segment left behind by a crash has none (it is read).
                let end = sidecar_path(p);
                if end.exists() {
                    std::fs::rename(&end, stale.join(end.file_name().unwrap()))?;
                }
                std::fs::rename(p, stale.join(p.file_name().unwrap()))?;
            }
            sync_dir(&self.dir)?;
        }
        // Not known until the seed is all written (an error from here leaves no sidecar behind).
        self.open_seg.known = false;
        remove_sidecars_except(&self.dir, &[])?;
        self.seg_no = 0;
        self.path = self.dir.join(segment_name(0));
        let f = open_segment(&self.path)?;
        self.sync = f.try_clone()?;
        self.file = BufWriter::with_capacity(1 << 20, f);
        let mut head = Vec::with_capacity(SEED_HEAD_LEN);
        seed_header(&mut head, lsn, hash, total, digest, sig);
        self.file.write_all(&head)?;
        let mut left = total;
        let mut buf = vec![0u8; (1 << 20).min(total.max(1)) as usize];
        while left > 0 {
            let n = buf.len().min(left as usize);
            snapshot.read_exact(&mut buf[..n])?;
            self.file.write_all(&buf[..n])?;
            left -= n as u64;
        }
        self.file.flush()?;
        self.sync.sync_all()?;
        sync_dir(&self.dir)?;
        self.syncs += 1;
        self.last = lsn;
        self.head = *hash;
        self.records = 0;
        self.bytes = SEED_HEAD_LEN as u64 + total;
        self.seg_bytes = self.bytes;
        self.open_seg = OpenSeg { seed: Some((lsn, *hash)), ..OpenSeg::new((0, GENESIS)) };
        // The next open steps over the seed instead of reading (and digesting) it.
        self.checkpoint();
        let _ = sync_dir(&self.dir); // the sidecar's name: without it the next open reads more
        Ok(())
    }

    /// Replaces the copy's files with `tmp`: a seed record as of `seed_lsn` — the view this
    /// copy's own seed and records up to `seed_lsn` come to, which the node signed in a MARK —
    /// followed by this copy's records after it up to `tmp_last` ([`crate::mark::build`]). The
    /// records that arrived since are added first; then every present segment is linked into a
    /// fresh `trimmed-<time>/`, the segments above 0 are removed, newest first, and `tmp` is
    /// renamed over segment 0. What the copy says — its last LSN and chain head — does not change.
    ///
    /// Crash safety: whatever is on the disk in between is a copy an older keeper reads too —
    /// the old one, a prefix of it (the node catches such a keeper up or re-seeds it; the records
    /// are in `trimmed-*/` meanwhile), or the new one. On an error before anything was removed
    /// the copy is as it was; after that this handle is [`Copy::broken`].
    pub fn replace_with(&mut self, tmp: &Path, seed_lsn: Lsn, tmp_last: Lsn) -> io::Result<()> {
        self.file.flush()?;
        self.sync.sync_all()?;
        let segs = segments(&self.dir)?;
        let seg0 = self.dir.join(segment_name(0));
        if segs.first() != Some(&seg0) || tmp_last > self.last || seed_lsn > tmp_last {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the copy is not the one the trimmed file was built from"));
        }
        let mut out = OpenOptions::new().append(true).open(tmp)?;
        let (mut last, mut buf) = (tmp_last, Vec::new());
        for r in records_after(segs.clone(), tmp_last) {
            buf.clear();
            encode(&mut buf, r.lsn, &r.prev, &r.space, &r.batch, &r.sig);
            out.write_all(&buf)?;
            last = r.lsn;
        }
        if last != self.last {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the copy's records read back up to lsn {last} of {}", self.last)));
        }
        out.sync_all()?;
        drop(out);
        let aside = aside_dir(&self.dir, TRIMMED)?;
        for p in &segs {
            if let Err(e) = std::fs::hard_link(p, aside.join(p.file_name().unwrap())) {
                let _ = std::fs::remove_dir_all(&aside);
                return Err(e);
            }
            let end = sidecar_path(p);
            if end.exists() {
                let _ = std::fs::hard_link(&end, aside.join(end.file_name().unwrap()));
            }
        }
        sync_dir(&aside)?;
        // No sidecar outlives the files it describes: they go before any segment does.
        remove_sidecars_except(&self.dir, &[])?;
        sync_dir(&self.dir)?;
        self.broken = true;
        self.open_seg.known = false;
        for p in segs[1..].iter().rev() {
            std::fs::remove_file(p)?;
        }
        std::fs::rename(tmp, &seg0)?;
        sync_dir(&self.dir)?;
        self.seg_no = 0;
        self.path = seg0;
        let mut f = open_segment(&self.path)?;
        let len = f.seek(SeekFrom::End(0))?;
        self.sync = f.try_clone()?;
        self.file = BufWriter::with_capacity(1 << 20, f);
        self.seg_bytes = len;
        self.bytes = len;
        self.records = self.last - seed_lsn;
        self.syncs += 1;
        // Segment 0 is open again: what it holds, for its sidecar when it is closed (the seed's
        // snapshot is stepped over; the records after it are read).
        self.open_seg = match summarize_seeded(&self.path) {
            Ok(Some(sum)) if sum.len == len && sum.last == self.last && sum.head == self.head && sum.seed.is_some_and(|(l, _)| l == seed_lsn) => {
                OpenSeg { from: sum.from, records: sum.records, last_off: sum.last_off, seed: sum.seed, known: true, checkpointed: 0 }
            }
            _ => OpenSeg { known: false, ..OpenSeg::new((0, GENESIS)) },
        };
        self.broken = false;
        self.checkpoint();
        let _ = sync_dir(&self.dir); // the sidecar's name: without it the next open reads more
        Ok(())
    }

    /// [`Copy::replace_with`] stopped half way: open the stream again.
    pub fn broken(&self) -> bool {
        self.broken
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Bytes in the open segment (all of it on the disk after [`Copy::sync`]).
    pub fn segment_len(&self) -> u64 {
        self.seg_bytes
    }
    pub fn last(&self) -> Lsn {
        self.last
    }
    pub fn head(&self) -> Hash {
        self.head
    }
    pub fn records(&self) -> u64 {
        self.records
    }
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Appends a record the acceptor accepted (buffered; durable after [`Copy::sync`]). Rolls
    /// to a new segment first when the open one is full.
    pub fn append(&mut self, lsn: Lsn, prev: &Hash, hash: &Hash, space: &str, batch: &[u8], sig: &Sig) -> io::Result<()> {
        debug_assert_eq!(lsn, self.last + 1);
        if self.seg_bytes >= self.segment_bytes {
            self.roll()?;
        }
        let mut out = Vec::with_capacity(HEAD_LEN + space.len() + batch.len() + SIG_LEN + 4);
        encode(&mut out, lsn, prev, space, batch, sig);
        if let Err(e) = self.file.write_all(&out) {
            // What reached the file is not known: no sidecar for this segment.
            self.open_seg.known = false;
            return Err(e);
        }
        self.open_seg.last_off = self.seg_bytes;
        self.open_seg.records += 1;
        self.last = lsn;
        self.head = *hash;
        self.records += 1;
        self.bytes += out.len() as u64;
        self.seg_bytes += out.len() as u64;
        Ok(())
    }

    /// Everything appended so far is on the disk when this returns.
    pub fn sync(&mut self) -> io::Result<()> {
        self.file.flush()?;
        self.sync.sync_data()?;
        self.syncs += 1;
        if self.seg_bytes >= self.open_seg.checkpointed.saturating_add(self.checkpoint_bytes) {
            self.checkpoint();
        }
        Ok(())
    }

    /// Writes the open segment's sidecar for what it holds now — all of it on the disk (the
    /// caller synced it). Best effort: a failure only means the next open reads more.
    fn checkpoint(&mut self) {
        let o = &self.open_seg;
        if !o.known || self.seg_bytes == 0 || self.seg_bytes <= o.checkpointed {
            return;
        }
        let sum = SegSummary { seg: self.seg_no, len: self.seg_bytes, from: o.from, last: self.last, head: self.head, records: o.records, last_off: o.last_off, seed: o.seed };
        match sum.write(&self.path) {
            Ok(()) => self.open_seg.checkpointed = self.seg_bytes,
            Err(_) => self.sidecar_errors += 1,
        }
    }
}

/// Writes the batches of a stream, oldest first, back to back — for host N that is its `store.log`.
/// A seeded copy cannot be exported this way (its first batches live in the snapshot): use
/// [`export_records`].
pub fn export(dir: &Path, out: &mut impl Write) -> io::Result<u64> {
    if seed_in(&segments(dir)?)?.is_some() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "a seeded copy: the batches alone do not rebuild the store; use export-records"));
    }
    let mut n = 0;
    for r in records(dir)? {
        out.write_all(&r.batch)?;
        n += 1;
    }
    Ok(n)
}

/// Writes the records of a stream (up to the first bad one), oldest first, in the segment
/// format: one self-contained, verifiable file — what a fresh node restores from (host N
/// `FND_RESTORE`), unlike [`export`], which drops the chain and the signatures.
pub fn export_records(dir: &Path, out: &mut impl Write) -> io::Result<u64> {
    let mut n = 0;
    let mut buf = Vec::new();
    if let Some(seed) = seed_in(&segments(dir)?)? {
        seed_header(&mut buf, seed.lsn, &seed.hash, seed.total, &seed.digest, &seed.sig);
        out.write_all(&buf)?;
        out.write_all(&seed.snapshot)?;
        n += 1;
    }
    for r in records(dir)? {
        buf.clear();
        encode(&mut buf, r.lsn, &r.prev, &r.space, &r.batch, &r.sig);
        out.write_all(&buf)?;
        n += 1;
    }
    Ok(n)
}

/// A seed record in the segment format (header + snapshot): what [`seed_in`] reads back.
pub fn encode_seed(out: &mut Vec<u8>, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig, snapshot: &[u8]) {
    debug_assert_eq!(total as usize, snapshot.len());
    seed_header(out, lsn, hash, total, digest, sig);
    out.extend_from_slice(snapshot);
}

/// One record in the segment format (tests: build a forged copy).
pub fn encode_record(lsn: Lsn, prev: &Hash, space: &str, batch: &[u8], sig: &Sig) -> Vec<u8> {
    let mut out = Vec::new();
    encode(&mut out, lsn, prev, space, batch, sig);
    out
}

/// The full audit: chain, CRCs and every node signature. Returns the scan; `cut` says what failed.
pub fn verify(dir: &Path, stream: &str, node_pub: &NodePub) -> io::Result<Scan> {
    scan(dir, Some((stream, node_pub)))
}

fn open_segment(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(f)
}

/// Removes all but the newest `keep` of the `stale-*/` directories a re-seed set aside in `dir`
/// (the copy each one replaced). Returns the bytes freed.
pub fn prune_stale(dir: &Path, keep: usize) -> io::Result<u64> {
    prune_aside(dir, STALE, keep)
}

/// The same for the `trimmed-*/` directories ([`Copy::replace_with`]).
pub fn prune_trimmed(dir: &Path, keep: usize) -> io::Result<u64> {
    prune_aside(dir, TRIMMED, keep)
}

const STALE: &str = "stale";
const TRIMMED: &str = "trimmed";

fn prune_aside(dir: &Path, kind: &str, keep: usize) -> io::Result<u64> {
    let prefix = format!("{kind}-");
    let mut stale: Vec<(u64, u32, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(dir)?.flatten() {
        let name = e.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(prefix.as_str())) else { continue };
        if !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        // `<unix time>[-n]`: ordered by time, then n.
        let (ts, n) = rest.split_once('-').unwrap_or((rest, "0"));
        let (Ok(ts), Ok(n)) = (ts.parse::<u64>(), n.parse::<u32>()) else { continue };
        stale.push((ts, n, e.path()));
    }
    stale.sort();
    let mut freed = 0;
    let drop_n = stale.len().saturating_sub(keep);
    for (_, _, p) in stale.into_iter().take(drop_n) {
        for f in std::fs::read_dir(&p)?.flatten() {
            freed += f.metadata().map(|m| m.len()).unwrap_or(0);
        }
        std::fs::remove_dir_all(&p)?;
    }
    if drop_n > 0 {
        sync_dir(dir)?;
    }
    Ok(freed)
}

/// A fresh `stale-<unix time>[-n]/` under the stream directory.
fn stale_dir(dir: &Path) -> io::Result<PathBuf> {
    aside_dir(dir, STALE)
}

/// A fresh `<kind>-<unix time>[-n]/` under the stream directory.
fn aside_dir(dir: &Path, kind: &str) -> io::Result<PathBuf> {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for n in 0u32.. {
        let p = if n == 0 { dir.join(format!("{kind}-{ts}")) } else { dir.join(format!("{kind}-{ts}-{n}")) };
        match std::fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// Makes a new or removed file name durable.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}
