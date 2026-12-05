// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The key-value store the guardian runs over (M1_SPEC §3, §15).
//!
//! Every value has a version (> 0) that changes on every write; `cas` compares it. A commit is
//! one [`Batch`]: [`Store::batch`] applies it — atomically in [`MemStore`] (one record for its
//! [`JournalSink`]), or as the demo's sequence of single writes over a KV with CAS (the default
//! method; host S), which stays safe through roll-forward (`engine.rs`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::batch;
use crate::sink::{JournalSink, Lsn, NoSink, SnapSource};
use crate::sync::Mutex;

/// A store failure (I/O, the KV service, the journal). Mapped to `503`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

/// Prefix of a [`StoreError`] that means «the journal has no room»: nothing was written and the
/// device is fine, so the store stays open (reads and, once space is made, writes) instead of
/// stopping as after a device failure.
pub const FULL_PREFIX: &str = "journal full";

/// Prefix of a [`StoreError`] that means «the node's data is at its ceiling» ([`Limits`]): the
/// batch would grow the view past it; nothing was written, the store stays open. A «no room»
/// refusal as [`FULL_PREFIX`] is ([`StoreError::is_full`]).
pub const AT_LIMIT_PREFIX: &str = "node data at its limit";

/// Prefix of a [`StoreError`] that means «this batch is larger than the journal takes»: refused
/// before anything was handed to the sink, the store stays open.
pub const TOO_LARGE_PREFIX: &str = "batch too large";

impl StoreError {
    /// A «no room» error (see [`FULL_PREFIX`]).
    pub fn full(detail: impl core::fmt::Display) -> StoreError {
        StoreError(alloc::format!("{FULL_PREFIX}: {detail}"))
    }
    /// The view would grow past the node's [`Limits`] (a «no room» refusal too).
    pub fn at_limit(detail: impl core::fmt::Display) -> StoreError {
        StoreError(alloc::format!("{AT_LIMIT_PREFIX}: {detail}"))
    }
    /// Whether this is a «no room» refusal rather than a failure.
    pub fn is_full(&self) -> bool {
        self.0.starts_with(FULL_PREFIX) || self.0.starts_with(AT_LIMIT_PREFIX)
    }
    /// A «too large» refusal (see [`TOO_LARGE_PREFIX`]).
    pub fn too_large(detail: impl core::fmt::Display) -> StoreError {
        StoreError(alloc::format!("{TOO_LARGE_PREFIX}: {detail}"))
    }
    /// Whether this is a «too large» refusal rather than a failure.
    pub fn is_too_large(&self) -> bool {
        self.0.starts_with(TOO_LARGE_PREFIX)
    }
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for StoreError {}

pub type StoreResult<T> = Result<T, StoreError>;

pub(crate) fn reentrant(e: crate::sync::Reentrant) -> StoreError {
    StoreError(e.to_string())
}

/// One write, as a host would log it to replay later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    Put { key: String, value: Vec<u8> },
    Delete { key: String },
}

impl Write {
    pub fn key(&self) -> &str {
        match self {
            Write::Put { key, .. } | Write::Delete { key } => key,
        }
    }
}

/// One commit of one space, all or nothing (M1_SPEC §15 `Store::batch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub space: String,
    /// The journal position this batch commits.
    pub pos: u64,
    /// `(j/{pos} key, canonical entry)`, written only if the key is absent. `None`: rolling an
    /// already written entry forward.
    pub entry: Option<(String, Vec<u8>)>,
    /// Rows, meta, the retry-id record — in this order, unconditionally.
    pub writes: Vec<Write>,
    /// `(head key, expected version (0 = absent), new head)`: CAS.
    pub head: (String, u64, Vec<u8>),
}

/// What [`Store::batch`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchResult {
    /// All of it; `lsn` is the batch's place in the journal sink (0: no sink).
    Applied { lsn: Lsn },
    /// Nothing: the entry existed or the head had moved. Settle and compute again.
    Taken,
    /// The entry and the writes are in, the head CAS lost (stores without atomic batches: a
    /// second writer or a reader rolled the entry forward first).
    HeadMoved,
}

pub trait Store {
    /// The value and its version, or `None`.
    fn get(&self, key: &str) -> StoreResult<Option<(Vec<u8>, u64)>>;
    /// Writes only if the key is absent; `false` if it was there.
    fn put_if_absent(&self, key: &str, value: &[u8]) -> StoreResult<bool>;
    /// Writes unconditionally; returns the new version.
    fn put(&self, key: &str, value: &[u8]) -> StoreResult<u64>;
    /// Writes if the current version is `expected` (0 = the key must be absent).
    fn cas(&self, key: &str, expected: u64, value: &[u8]) -> StoreResult<bool>;
    /// Removes the key (absent is fine).
    fn delete(&self, key: &str) -> StoreResult<()>;
    /// Keys starting with `prefix`, sorted.
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>>;
    /// The first key at or after `from`, in order (walking the spaces without listing every
    /// key). Hosts with a sorted map override it.
    fn next_key(&self, from: &str) -> StoreResult<Option<String>> {
        Ok(self.list("")?.into_iter().find(|k| k.as_str() >= from))
    }
    /// Keys and values under `prefix`, sorted. Hosts with a cheaper scan override it.
    fn scan(&self, prefix: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        for k in self.list(prefix)? {
            if let Some((v, _)) = self.get(&k)? {
                out.push((k, v));
            }
        }
        Ok(out)
    }
    /// One page of [`Store::scan`]: the keys under `prefix` strictly after `after` (`None`: from
    /// the first), sorted, with their values, as many as fit in `max_bytes` of key + value (at
    /// least one, whatever its size). Empty: nothing more. A walk passes the last key it got as
    /// the next `after`, so it holds a page, not the table. Hosts with a sorted map override it;
    /// the default lists the keys under `prefix` (keys only, not their values).
    fn scan_page(&self, prefix: &str, after: Option<&str>, max_bytes: usize) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for k in self.list(prefix)? {
            if after.is_some_and(|a| k.as_str() <= a) {
                continue;
            }
            if let Some((v, _)) = self.get(&k)? {
                let n = k.len() + v.len();
                if !out.is_empty() && bytes + n > max_bytes {
                    break;
                }
                bytes += n;
                out.push((k, v));
            }
        }
        Ok(out)
    }
    /// How many keys are under `prefix`, without holding them: a query's bound is checked against
    /// the table's rows before it reads one. The default walks [`Store::scan_page`]s; hosts with a
    /// sorted map override it.
    fn count(&self, prefix: &str) -> StoreResult<usize> {
        let (mut n, mut after) = (0usize, None::<String>);
        loop {
            let page = self.scan_page(prefix, after.as_deref(), 64 << 10)?;
            let Some((last, _)) = page.last() else { return Ok(n) };
            n += page.len();
            after = Some(last.clone());
        }
    }

    /// Keys under `prefix` and their key + value bytes, without holding them (the history budget,
    /// docs/DATA_MEMORY.md). The default walks [`Store::scan_page`]s; hosts with a sorted map
    /// override it.
    fn footprint(&self, prefix: &str) -> StoreResult<Footprint> {
        let (mut f, mut after) = (Footprint::default(), None::<String>);
        loop {
            let page = self.scan_page(prefix, after.as_deref(), 64 << 10)?;
            let Some((last, _)) = page.last() else { return Ok(f) };
            for (k, v) in &page {
                f.keys += 1;
                f.bytes += (k.len() + v.len()) as u64;
            }
            after = Some(last.clone());
        }
    }

    /// Applies one commit. The default is the demo protocol over single writes (not atomic,
    /// crash-safe by roll-forward): `put_if_absent` entry → each write → `cas` head.
    fn batch(&self, b: &Batch) -> StoreResult<BatchResult> {
        if let Some((k, v)) = &b.entry {
            if !self.put_if_absent(k, v)? {
                return Ok(BatchResult::Taken);
            }
        }
        for w in &b.writes {
            match w {
                Write::Put { key, value } => {
                    self.put(key, value)?;
                }
                Write::Delete { key } => self.delete(key)?,
            }
        }
        let (k, ver, v) = &b.head;
        Ok(if self.cas(k, *ver, v)? { BatchResult::Applied { lsn: 0 } } else { BatchResult::HeadMoved })
    }

    /// [`Store::batch`] of a commit that frees the clients' data (a delete, a row or value made
    /// smaller): on a node at its ceiling it may grow the view by its bookkeeping (its journal
    /// entry, its retry id) into [`Limits::room_to_free`], so that a full node can always be
    /// emptied (docs/M6_LITE.md «Deletes on a full node»). Stores without bounds: [`Store::batch`].
    fn batch_freeing(&self, b: &Batch) -> StoreResult<BatchResult> {
        self.batch(b)
    }

    /// The length of the value of `key` (`None`: absent), without copying it out. Hosts with a
    /// map override it.
    fn len_of(&self, key: &str) -> StoreResult<Option<u64>> {
        Ok(self.get(key)?.map(|(v, _)| v.len() as u64))
    }

    /// The LSN of the last batch handed to the journal (0: none / no journal). An answer computed
    /// now depends on nothing later than this.
    fn watermark(&self) -> Lsn {
        0
    }

    /// Returns when everything up to `lsn` is durable (group commit: one flush covers many).
    fn sync(&self, _lsn: Lsn) -> StoreResult<()> {
        Ok(())
    }

    /// How full the view is against the node's bounds (`None`: a store without them).
    fn fill(&self) -> Option<Fill> {
        None
    }
}

impl<T: Store + ?Sized> Store for &T {
    fn get(&self, key: &str) -> StoreResult<Option<(Vec<u8>, u64)>> {
        (**self).get(key)
    }
    fn put_if_absent(&self, key: &str, value: &[u8]) -> StoreResult<bool> {
        (**self).put_if_absent(key, value)
    }
    fn put(&self, key: &str, value: &[u8]) -> StoreResult<u64> {
        (**self).put(key, value)
    }
    fn cas(&self, key: &str, expected: u64, value: &[u8]) -> StoreResult<bool> {
        (**self).cas(key, expected, value)
    }
    fn delete(&self, key: &str) -> StoreResult<()> {
        (**self).delete(key)
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        (**self).list(prefix)
    }
    fn next_key(&self, from: &str) -> StoreResult<Option<String>> {
        (**self).next_key(from)
    }
    fn scan(&self, prefix: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        (**self).scan(prefix)
    }
    fn scan_page(&self, prefix: &str, after: Option<&str>, max_bytes: usize) -> StoreResult<Vec<(String, Vec<u8>)>> {
        (**self).scan_page(prefix, after, max_bytes)
    }
    fn count(&self, prefix: &str) -> StoreResult<usize> {
        (**self).count(prefix)
    }
    fn footprint(&self, prefix: &str) -> StoreResult<Footprint> {
        (**self).footprint(prefix)
    }
    fn batch(&self, b: &Batch) -> StoreResult<BatchResult> {
        (**self).batch(b)
    }
    fn batch_freeing(&self, b: &Batch) -> StoreResult<BatchResult> {
        (**self).batch_freeing(b)
    }
    fn len_of(&self, key: &str) -> StoreResult<Option<u64>> {
        (**self).len_of(key)
    }
    fn watermark(&self) -> Lsn {
        (**self).watermark()
    }
    fn sync(&self, lsn: Lsn) -> StoreResult<()> {
        (**self).sync(lsn)
    }
    fn fill(&self) -> Option<Fill> {
        (**self).fill()
    }
}

type OnWrite = Box<dyn Fn(&Write) -> StoreResult<()> + Send + Sync>;

/// Heap a key of the view takes beyond its key and value bytes, at most (the map's node share,
/// the key's and the value's allocations with their headers and rounding). Measured on the host
/// (`tests/view_cost.rs`: 127–146 bytes over journal entries, retry ids, rows and KV keys, with
/// the allocator's rounding; the most when the map is refilled in key order, as a restart does)
/// and rounded up; docs/M6_LITE.md «The node's ceiling».
pub const KEY_COST: u64 = 160;

/// What the view holds: keys, and their key + value bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Footprint {
    pub keys: u64,
    pub bytes: u64,
}

impl Footprint {
    /// The view snapshot's length (format v1): what a checkpoint writes to the journal and what
    /// a seed of the copy holds.
    pub fn snapshot(&self) -> u64 {
        VIEW_HEAD as u64 + 16 * self.keys + self.bytes
    }
    /// The heap the view takes, estimated ([`KEY_COST`]); with `seed_copy`, plus the snapshot a
    /// re-seed of the copy holds while it is sent.
    pub fn heap(&self, seed_copy: bool) -> u64 {
        self.bytes + KEY_COST * self.keys + if seed_copy { self.snapshot() } else { 0 }
    }
}

/// The node's ceiling on its view (HIGH-1 of the review of 11.11): a batch that would grow the
/// view past either bound is refused before the sink sees it — `507 storage_full`, nothing
/// written, reads and the writes that do not grow the view go on — long before the heap runs
/// out (the PD panics, and the same replay panics at every start) or the journal cannot take a
/// checkpoint (`E_FULL`, final). 0: no bound. docs/M6_LITE.md «The node's ceiling».
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// [`Footprint::heap`] at most.
    pub heap: u64,
    /// The heap estimate counts a re-seed's copy of the snapshot (a copy is configured).
    pub seed_copy: bool,
    /// [`Footprint::snapshot`] at most.
    pub snapshot: u64,
}

impl Limits {
    /// The bounds of a node from what it has (formulas and numbers: docs/M6_LITE.md «The node's
    /// ceiling»): `heap` bytes of heap of which `reserve` go to everything that is not the view
    /// (the policy module's instances, the copy's window, the outbox, requests in flight); a
    /// fifth of the rest stays free for the allocator's fragmentation. `journal`: the journal
    /// ring's bytes (0: not known) — a checkpoint needs two snapshots plus the tail between
    /// them live at once (`uno-store-log/FORMAT.md` «Room for a checkpoint»), and the Storage PD
    /// asks for one before the tail outgrows the last snapshot: a view of a quarter of the ring.
    pub fn for_node(heap: u64, reserve: u64, seed_copy: bool, journal: u64) -> Limits {
        // a heap smaller than the reserve bounds the view at nothing (every growth refused), not
        // at «no bound»
        let room = if heap == 0 { 0 } else { (heap.saturating_sub(reserve) / 5 * 4).max(1) };
        Limits { heap: room, seed_copy, snapshot: journal / 4 }
    }

    /// The bounds a commit that frees the clients' data is held to ([`Store::batch_freeing`]):
    /// each a [`FREE_ROOM`]th higher. What such a commit adds is bookkeeping — its journal entry
    /// and retry id, ~1 KB for a KV delete (`tests/full_node.rs`) — and the guardian first moves
    /// out of the store as much of the space's oldest history as that ([`crate::Guardian`]
    /// commit), so the room is taken only by a space with (nearly) no history left to drop. At the
    /// ceiling of a 256 MiB guardian (a view of ~102 MiB) it is ~1.6 MiB, about 1500 such deletes
    /// one after another; it comes out of the fifth left for the allocator's fragmentation (20 % →
    /// 18.75 % of the room) and keeps the snapshot at R/4 · 65/64 ≈ 0.254 R of the journal, far
    /// from the R/3 at which a checkpoint no longer fits.
    pub fn room_to_free(&self) -> Limits {
        let up = |b: u64| if b == 0 { 0 } else { b.saturating_add(b / FREE_ROOM) };
        Limits { heap: up(self.heap), seed_copy: self.seed_copy, snapshot: up(self.snapshot) }
    }

    /// Whether going from `now` to `next` is refused: it grows past a bound.
    fn refuses(&self, now: Footprint, next: Footprint) -> Option<alloc::string::String> {
        let (h0, h1) = (now.heap(self.seed_copy), next.heap(self.seed_copy));
        if self.heap > 0 && h1 > self.heap && h1 > h0 {
            return Some(alloc::format!("the node's data would take about {} KiB of the guardian's memory, {} KiB at most", h1 >> 10, self.heap >> 10));
        }
        let (s0, s1) = (now.snapshot(), next.snapshot());
        if self.snapshot > 0 && s1 > self.snapshot && s1 > s0 {
            return Some(alloc::format!("the node's data would be a {} KiB snapshot, {} KiB at most for the journal to take checkpoints", s1 >> 10, self.snapshot >> 10));
        }
        None
    }
}

/// [`Limits::room_to_free`]: a commit that frees the clients' data may go this fraction (1/64)
/// past either bound.
pub const FREE_ROOM: u64 = 64;

/// What a batch does to the view: keys and key + value bytes added (negative: removed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Growth {
    pub keys: i64,
    pub bytes: i64,
}

impl Growth {
    /// The heap it takes or gives back ([`Footprint::heap`], without the seed's copy).
    pub fn heap(&self) -> i64 {
        self.bytes + KEY_COST as i64 * self.keys
    }
    /// What it does to the snapshot ([`Footprint::snapshot`]).
    pub fn snapshot(&self) -> i64 {
        self.bytes + 16 * self.keys
    }
    /// Neither the heap nor the snapshot grows.
    pub fn shrinks_or_keeps(&self) -> bool {
        self.heap() <= 0 && self.snapshot() <= 0
    }
    /// One key of `len` bytes (key + value) added (`sign` 1) or removed (-1).
    pub fn key(&mut self, sign: i64, len: u64) {
        self.keys += sign;
        self.bytes += sign * len as i64;
    }
}

/// How full the view is against its [`Limits`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fill {
    pub now: Footprint,
    pub limits: Limits,
}

impl Fill {
    /// The tighter of the two bounds, in thousandths (0 without bounds).
    pub fn permille(&self) -> u64 {
        let of = |used: u64, max: u64| if max == 0 { 0 } else { used.saturating_mul(1000) / max };
        of(self.now.heap(self.limits.seed_copy), self.limits.heap).max(of(self.now.snapshot(), self.limits.snapshot))
    }
    /// Whether a batch of growth `g` would be refused at the plain bounds now.
    pub fn refuses(&self, g: Growth) -> bool {
        let next = Footprint { keys: (self.now.keys as i64 + g.keys).max(0) as u64, bytes: (self.now.bytes as i64 + g.bytes).max(0) as u64 };
        self.limits != Limits::default() && self.limits.refuses(self.now, next).is_some()
    }
}

/// The guardian's store in memory (M1_SPEC §12: heads, rows, retry ids, meta live in RAM), every
/// change also handed to a [`JournalSink`] as one batch. Reads never touch the sink.
pub struct MemStore<J: JournalSink = NoSink> {
    inner: Mutex<MemInner>,
    sink: J,
    /// Set by the first failed append or flush: from then on writes and syncs fail.
    failed: AtomicBool,
    on_write: Option<OnWrite>,
    /// A checkpoint is being written (one at a time).
    checkpointing: AtomicBool,
    limits: Limits,
}

#[derive(Default)]
struct MemInner {
    map: BTreeMap<String, (Vec<u8>, u64)>,
    next_version: u64,
    /// LSN of the last batch appended to the sink.
    appended: Lsn,
    /// Σ (key + value) bytes over `map`, kept as it changes ([`Footprint`]).
    bytes: u64,
}

impl MemInner {
    fn apply(&mut self, w: &Write) -> u64 {
        match w {
            Write::Put { key, value } => {
                self.next_version += 1;
                let v = self.next_version;
                self.insert(key.clone(), value.clone(), v);
                v
            }
            Write::Delete { key } => {
                if let Some((old, _)) = self.map.remove(key) {
                    self.bytes -= (key.len() + old.len()) as u64;
                }
                0
            }
        }
    }
    fn insert(&mut self, key: String, value: Vec<u8>, ver: u64) {
        self.bytes += (key.len() + value.len()) as u64;
        let kl = key.len();
        if let Some((old, _)) = self.map.insert(key, (value, ver)) {
            self.bytes -= (kl + old.len()) as u64;
        }
    }
    fn footprint(&self) -> Footprint {
        Footprint { keys: self.map.len() as u64, bytes: self.bytes }
    }
    /// The footprint after `writes`, applied in order (nothing is changed).
    fn footprint_after<'a>(&self, writes: impl Iterator<Item = &'a Write>) -> Footprint {
        let mut seen: BTreeMap<&str, Option<usize>> = BTreeMap::new();
        let (mut keys, mut bytes) = (self.map.len() as i64, self.bytes as i64);
        for w in writes {
            let k = w.key();
            let before = match seen.get(k) {
                Some(v) => *v,
                None => self.map.get(k).map(|(v, _)| v.len()),
            };
            let after = match w {
                Write::Put { value, .. } => Some(value.len()),
                Write::Delete { .. } => None,
            };
            if let Some(b) = before {
                keys -= 1;
                bytes -= (k.len() + b) as i64;
            }
            if let Some(a) = after {
                keys += 1;
                bytes += (k.len() + a) as i64;
            }
            seen.insert(k, after);
        }
        Footprint { keys: keys.max(0) as u64, bytes: bytes.max(0) as u64 }
    }
    fn version(&self, key: &str) -> u64 {
        self.map.get(key).map(|(_, v)| *v).unwrap_or(0)
    }

    /// The view snapshot (format v1, little-endian): `"UNOV" · version u8 (1) · next_version u64
    /// · count u64 · (key_len u32 · key · version u64 · value_len u32 · value) × count`, keys
    /// sorted. Every key: rows, retry ids, heads, journal entries, meta — and their versions, so
    /// CAS after a restart sees exactly what it would have seen. Whole, in one buffer: a seed and
    /// tests; a checkpoint streams it ([`ViewEncoder`]).
    fn encode_view(&self) -> Vec<u8> {
        let enc = ViewEncoder::new(self);
        let mut out = Vec::with_capacity(enc.len as usize);
        let _ = enc.write_to(&mut |b| {
            out.extend_from_slice(b);
            Ok(())
        });
        out
    }

    fn decode_view(b: &[u8]) -> Result<MemInner, &'static str> {
        let mut d = ViewDecoder::new();
        d.feed(b)?;
        d.finish()
    }
}

const VIEW_HEAD: usize = 4 + 1 + 8 + 8;
/// Pieces a [`ViewEncoder`] hands out: entries are gathered up to this size (a value larger
/// than it goes out as it is, from the map).
pub const VIEW_PIECE: usize = 64 << 10;

/// The view snapshot (format v1, see `MemInner::encode_view`) produced in pieces of about
/// [`VIEW_PIECE`] bytes straight from the map: memory one piece, whatever the view's size.
struct ViewEncoder<'a> {
    inner: &'a MemInner,
    len: u64,
}

impl<'a> ViewEncoder<'a> {
    fn new(inner: &'a MemInner) -> ViewEncoder<'a> {
        let body: u64 = inner.map.iter().map(|(k, (v, _))| 16 + k.len() as u64 + v.len() as u64).sum();
        ViewEncoder { inner, len: VIEW_HEAD as u64 + body }
    }
}

impl SnapSource for ViewEncoder<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn write_to(&self, out: &mut dyn FnMut(&[u8]) -> StoreResult<()>) -> StoreResult<()> {
        let mut buf: Vec<u8> = Vec::with_capacity((self.len as usize).min(VIEW_PIECE));
        let mut sent = 0u64;
        let mut put = |buf: &mut Vec<u8>, b: &[u8], out: &mut dyn FnMut(&[u8]) -> StoreResult<()>| -> StoreResult<()> {
            if buf.len() + b.len() > VIEW_PIECE && !buf.is_empty() {
                sent += buf.len() as u64;
                out(buf)?;
                buf.clear();
            }
            if b.len() >= VIEW_PIECE {
                sent += b.len() as u64;
                out(b)
            } else {
                buf.extend_from_slice(b);
                Ok(())
            }
        };
        let m = self.inner;
        let mut head = [0u8; VIEW_HEAD];
        head[..4].copy_from_slice(VIEW_MAGIC);
        head[4] = 1;
        head[5..13].copy_from_slice(&m.next_version.to_le_bytes());
        head[13..21].copy_from_slice(&(m.map.len() as u64).to_le_bytes());
        put(&mut buf, &head, out)?;
        for (k, (v, ver)) in &m.map {
            put(&mut buf, &(k.len() as u32).to_le_bytes(), out)?;
            put(&mut buf, k.as_bytes(), out)?;
            let mut mid = [0u8; 12];
            mid[..8].copy_from_slice(&ver.to_le_bytes());
            mid[8..].copy_from_slice(&(v.len() as u32).to_le_bytes());
            put(&mut buf, &mid, out)?;
            put(&mut buf, v, out)?;
        }
        if !buf.is_empty() {
            sent += buf.len() as u64;
            out(&buf)?;
        }
        if sent != self.len {
            return Err(StoreError(alloc::format!("view snapshot: {sent} bytes encoded, {} announced", self.len)));
        }
        Ok(())
    }
}

/// Decodes a view snapshot (format v1) from pieces cut anywhere: memory the map being built and
/// at most one entry carried over between pieces.
struct ViewDecoder {
    m: MemInner,
    /// Entries still to come; `None` until the header is read.
    left: Option<u64>,
    /// An item (the header or one entry) split across pieces.
    pend: Vec<u8>,
}

impl ViewDecoder {
    fn new() -> ViewDecoder {
        ViewDecoder { m: MemInner::default(), left: None, pend: Vec::new() }
    }

    /// Bytes the next item needs, as far as `b` (its start) tells; at least `b.len() + 1` while
    /// it is incomplete.
    fn need(&self, b: &[u8]) -> usize {
        if self.left.is_none() {
            return VIEW_HEAD;
        }
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as usize;
        if b.len() < 4 {
            return 4;
        }
        let kl = u32_at(0);
        let fixed = kl.saturating_add(16);
        if b.len() < fixed {
            return fixed;
        }
        fixed.saturating_add(u32_at(fixed - 4))
    }

    /// Takes one whole item from the start of `b`: the bytes it used, `None` if `b` is too short.
    fn item(&mut self, b: &[u8]) -> Result<Option<usize>, &'static str> {
        let n = self.need(b);
        if b.len() < n {
            return Ok(None);
        }
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        match self.left {
            None => {
                if &b[..4] != VIEW_MAGIC || b[4] != 1 {
                    return Err("not a view snapshot (v1)");
                }
                self.m.next_version = u64_at(5);
                self.left = Some(u64_at(13));
            }
            Some(0) => return Err("trailing bytes after the view snapshot"),
            Some(left) => {
                let kl = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
                let k = core::str::from_utf8(&b[4..4 + kl]).map_err(|_| "view key not UTF-8")?.to_string();
                let ver = u64_at(4 + kl);
                if ver == 0 || ver > self.m.next_version {
                    return Err("view version out of range");
                }
                self.m.insert(k, b[4 + kl + 12..n].to_vec(), ver);
                self.left = Some(left - 1);
            }
        }
        Ok(Some(n))
    }

    fn feed(&mut self, mut p: &[u8]) -> Result<(), &'static str> {
        while !p.is_empty() {
            if self.left == Some(0) {
                return Err("trailing bytes after the view snapshot");
            }
            if self.pend.is_empty() {
                match self.item(p)? {
                    Some(n) => p = &p[n..],
                    None => {
                        self.pend.extend_from_slice(p);
                        return Ok(());
                    }
                }
            } else {
                let want = self.need(&self.pend);
                let take = (want - self.pend.len()).min(p.len());
                self.pend.extend_from_slice(&p[..take]);
                p = &p[take..];
                let pend = core::mem::take(&mut self.pend);
                match self.item(&pend)? {
                    Some(_) => {} // `pend` held exactly the item
                    None => self.pend = pend,
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<MemInner, &'static str> {
        if self.left != Some(0) || !self.pend.is_empty() {
            return Err("view snapshot truncated");
        }
        Ok(self.m)
    }
}

const VIEW_MAGIC: &[u8; 4] = b"UNOV";

impl Default for MemStore<NoSink> {
    fn default() -> Self {
        MemStore::new()
    }
}

impl MemStore<NoSink> {
    pub fn new() -> MemStore<NoSink> {
        MemStore::with_sink_empty(NoSink)
    }

    /// A store that reports every write to `f` (under the store's lock, so in order; a commit's
    /// writes one by one: entry, rows, meta, id, head).
    pub fn with_log(f: impl Fn(&Write) -> StoreResult<()> + Send + Sync + 'static) -> MemStore<NoSink> {
        let mut s = MemStore::new();
        s.on_write = Some(Box::new(f));
        s
    }
}

impl<J: JournalSink> MemStore<J> {
    /// A store over `sink` without replaying it.
    pub fn with_sink_empty(sink: J) -> MemStore<J> {
        MemStore { inner: Mutex::new(MemInner::default()), sink, failed: AtomicBool::new(false), on_write: None, checkpointing: AtomicBool::new(false), limits: Limits::default() }
    }

    /// A store over `sink`, first replaying its durable batches. Returns the store and the
    /// number of batches replayed.
    pub fn with_sink(sink: J) -> StoreResult<(MemStore<J>, usize)> {
        let s = MemStore::with_sink_empty(sink);
        let mut n = 0;
        let mut last = 0;
        {
            let mut g = s.inner.lock_checked().map_err(reentrant)?;
            // The snapshot is decoded as its pieces come: never whole in memory next to the map.
            let mut d = ViewDecoder::new();
            let at = |upto: Lsn, e: &str| StoreError(alloc::format!("view snapshot at batch {upto}: {e}"));
            if let Some(upto) = s.sink.snapshot_stream(&mut |upto, piece| d.feed(piece).map_err(|e| at(upto, e)))? {
                *g = d.finish().map_err(|e| at(upto, e))?;
                last = upto;
            }
            for b in s.sink.replay()? {
                let (lsn, bytes) = b?;
                if lsn <= last {
                    return Err(StoreError(alloc::format!("journal batch {lsn} replayed after batch {last}")));
                }
                let d = batch::decode(&bytes).map_err(|e| StoreError(alloc::format!("journal batch {lsn}: {e}")))?;
                for w in &d.writes {
                    g.apply(w);
                }
                last = lsn;
                n += 1;
            }
            g.appended = last;
        }
        Ok((s, n))
    }

    pub fn sink(&self) -> &J {
        &self.sink
    }

    /// Bounds the view from now on ([`Limits`]): commits that would grow it past them are
    /// refused (`507 storage_full`). Replay, a seed and a restore are not bounded — they bring
    /// back what is.
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Writes a checkpoint now: the view as of the last appended batch, handed to the sink
    /// (which makes it and everything before durable). A sink that streams
    /// ([`JournalSink::streams_checkpoints`]) gets the view encoded straight into it, in pieces,
    /// under the store lock (memory: one piece, not a copy of the view); otherwise the view is
    /// encoded into a buffer under the lock and the write does not hold it. `None`: nothing
    /// appended yet, or a checkpoint is already being written.
    pub fn checkpoint(&self) -> StoreResult<Option<Lsn>> {
        self.check_ok()?;
        if self.checkpointing.swap(true, Ordering::AcqRel) {
            return Ok(None);
        }
        let r = (|| {
            // No room for the snapshot: the data is safe in the journal's tail, the sink will
            // not ask again until it fits; only a device failure stops the store.
            let failed = |e: &StoreError| {
                if !e.is_full() {
                    self.failed.store(true, Ordering::Release)
                }
            };
            if self.sink.streams_checkpoints() {
                let g = self.inner.lock_checked().map_err(reentrant)?;
                if g.appended == 0 {
                    return Ok(None);
                }
                self.sink.checkpoint_stream(&ViewEncoder::new(&g), g.appended).inspect_err(failed)?;
                return Ok(Some(g.appended));
            }
            let (bytes, upto) = {
                let g = self.inner.lock_checked().map_err(reentrant)?;
                if g.appended == 0 {
                    return Ok(None);
                }
                (g.encode_view(), g.appended)
            };
            self.sink.checkpoint(&bytes, upto).inspect_err(failed)?;
            Ok(Some(upto))
        })();
        self.checkpointing.store(false, Ordering::Release);
        r
    }

    /// Starts an EMPTY store (nothing replayed, nothing appended) from a view snapshot taken
    /// elsewhere — a node restored from a seeded copy (`uno-repl` SEED): the view is as of batch
    /// `upto`, the sink stores it as its first checkpoint, and the next batch is `upto + 1`.
    pub fn seed(&self, view: &[u8], upto: Lsn) -> StoreResult<()> {
        self.check_ok()?;
        if upto == 0 {
            return Err(StoreError("seed: a snapshot as of batch 0 is no snapshot".into()));
        }
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        if g.appended != 0 || !g.map.is_empty() {
            return Err(StoreError(alloc::format!("seed: the store is not empty ({} keys, {} batches)", g.map.len(), g.appended)));
        }
        let inner = MemInner::decode_view(view).map_err(|e| StoreError(alloc::format!("seed: view snapshot at batch {upto}: {e}")))?;
        self.sink.checkpoint(view, upto).inspect_err(|_| self.failed.store(true, Ordering::Release))?;
        *g = inner;
        g.appended = upto;
        Ok(())
    }

    /// Applies a logged write without reporting it (replay at start).
    pub fn replay(&self, w: &Write) {
        self.inner.lock().apply(w);
    }

    /// Applies an encoded batch without reporting it (replay at start).
    pub fn replay_batch(&self, bytes: &[u8]) -> StoreResult<()> {
        let d = batch::decode(bytes).map_err(|e| StoreError(e.to_string()))?;
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        for w in &d.writes {
            g.apply(w);
        }
        Ok(())
    }

    /// Commits an already encoded batch as it stands — appended to the sink and applied, as the
    /// commit that first wrote it did — and returns its LSN. For rebuilding a node from a copy
    /// of its journal (host N's restore, M1_SPEC §14): the batches go through the same sink, so
    /// the journal, its checkpoints ([`Store::sync`]) and the views come out as the lost node's.
    pub fn restore_batch(&self, bytes: &[u8]) -> StoreResult<Lsn> {
        let d = batch::decode(bytes).map_err(|e| StoreError(e.to_string()))?;
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        let all: Vec<&Write> = d.writes.iter().collect();
        Ok(self.commit_locked(&mut g, bytes, &all)?.0)
    }

    /// Changes a value behind the guardian's back (tests: corrupt a journal entry).
    pub fn tamper(&self, key: &str, value: &[u8]) {
        self.replay(&Write::Put { key: key.into(), value: value.into() });
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn check_ok(&self) -> StoreResult<()> {
        if self.failed.load(Ordering::Acquire) {
            return Err(StoreError("storage failed earlier: read-only until restart".into()));
        }
        Ok(())
    }

    /// Hands `bytes` to the sink and reports `writes` to the legacy hook, then applies them.
    /// Under the store lock.
    fn commit_locked(&self, g: &mut MemInner, bytes: &[u8], writes: &[&Write]) -> StoreResult<(Lsn, u64)> {
        self.check_ok()?;
        if let Some(max) = self.sink.max_batch().filter(|&m| bytes.len() > m) {
            return Err(StoreError::too_large(alloc::format!("{} bytes, the node's journal takes at most {max} in one write", bytes.len())));
        }
        let lsn = match self.sink.append(bytes) {
            Ok(l) => l,
            Err(e) => {
                // A full journal refused the batch before writing anything: the store stays
                // open (reads work, the next write is refused the same way). A device failure
                // is final (M1_SPEC §13.5).
                if !e.is_full() {
                    self.failed.store(true, Ordering::Release);
                }
                return Err(e);
            }
        };
        if let Some(f) = &self.on_write {
            for w in writes {
                f(w)?;
            }
        }
        let mut ver = 0;
        for w in writes {
            ver = g.apply(w);
        }
        if lsn > g.appended {
            g.appended = lsn;
        }
        Ok((lsn, ver))
    }

    /// One write outside a commit: its own batch, durable before it returns (as before batches).
    fn single(&self, g: &mut MemInner, w: Write) -> StoreResult<u64> {
        let bytes = batch::encode_writes("", batch::NO_POS, core::slice::from_ref(&w));
        let (lsn, ver) = self.commit_locked(g, &bytes, &[&w])?;
        if lsn > 0 {
            self.flush(lsn)?;
        }
        Ok(ver)
    }

    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.check_ok()?;
        self.sink.flush(lsn).inspect_err(|_| self.failed.store(true, Ordering::Release))
    }
}

impl<J: JournalSink> Store for MemStore<J> {
    fn get(&self, key: &str) -> StoreResult<Option<(Vec<u8>, u64)>> {
        Ok(self.inner.lock_checked().map_err(reentrant)?.map.get(key).cloned())
    }

    fn put_if_absent(&self, key: &str, value: &[u8]) -> StoreResult<bool> {
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        if g.map.contains_key(key) {
            return Ok(false);
        }
        self.single(&mut g, Write::Put { key: key.into(), value: value.into() })?;
        Ok(true)
    }

    fn put(&self, key: &str, value: &[u8]) -> StoreResult<u64> {
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        self.single(&mut g, Write::Put { key: key.into(), value: value.into() })
    }

    fn cas(&self, key: &str, expected: u64, value: &[u8]) -> StoreResult<bool> {
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        if g.version(key) != expected {
            return Ok(false);
        }
        self.single(&mut g, Write::Put { key: key.into(), value: value.into() })?;
        Ok(true)
    }

    fn delete(&self, key: &str) -> StoreResult<()> {
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        if g.map.contains_key(key) {
            self.single(&mut g, Write::Delete { key: key.into() })?;
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        let g = self.inner.lock_checked().map_err(reentrant)?;
        Ok(g.map.range(prefix.to_string()..).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, _)| k.clone()).collect())
    }

    fn next_key(&self, from: &str) -> StoreResult<Option<String>> {
        let g = self.inner.lock_checked().map_err(reentrant)?;
        Ok(g.map.range(from.to_string()..).next().map(|(k, _)| k.clone()))
    }

    fn scan(&self, prefix: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let g = self.inner.lock_checked().map_err(reentrant)?;
        Ok(g.map
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect())
    }

    fn scan_page(&self, prefix: &str, after: Option<&str>, max_bytes: usize) -> StoreResult<Vec<(String, Vec<u8>)>> {
        use core::ops::Bound;
        let g = self.inner.lock_checked().map_err(reentrant)?;
        let from = match after {
            Some(a) if a >= prefix => Bound::Excluded(a),
            _ => Bound::Included(prefix),
        };
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for (k, (v, _)) in g.map.range::<str, _>((from, Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)) {
            let n = k.len() + v.len();
            if !out.is_empty() && bytes + n > max_bytes {
                break;
            }
            bytes += n;
            out.push((k.clone(), v.clone()));
        }
        Ok(out)
    }

    fn count(&self, prefix: &str) -> StoreResult<usize> {
        let g = self.inner.lock_checked().map_err(reentrant)?;
        Ok(g.map.range::<str, _>((core::ops::Bound::Included(prefix), core::ops::Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)).count())
    }

    fn footprint(&self, prefix: &str) -> StoreResult<Footprint> {
        let g = self.inner.lock_checked().map_err(reentrant)?;
        let mut f = Footprint::default();
        for (k, (v, _)) in g.map.range::<str, _>((core::ops::Bound::Included(prefix), core::ops::Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)) {
            f.keys += 1;
            f.bytes += (k.len() + v.len()) as u64;
        }
        Ok(f)
    }

    /// Atomic: checks the entry is absent and the head version, then appends one batch to the
    /// sink and applies it — or does nothing.
    fn batch(&self, b: &Batch) -> StoreResult<BatchResult> {
        self.batch_within(b, self.limits)
    }

    fn batch_freeing(&self, b: &Batch) -> StoreResult<BatchResult> {
        self.batch_within(b, self.limits.room_to_free())
    }

    fn len_of(&self, key: &str) -> StoreResult<Option<u64>> {
        let g = self.inner.lock_checked().map_err(reentrant)?;
        Ok(g.map.get(key).map(|(v, _)| v.len() as u64))
    }

    fn watermark(&self) -> Lsn {
        self.inner.lock().appended
    }

    fn fill(&self) -> Option<Fill> {
        Some(Fill { now: self.inner.lock().footprint(), limits: self.limits })
    }

    fn sync(&self, lsn: Lsn) -> StoreResult<()> {
        if lsn == 0 {
            return Ok(());
        }
        self.flush(lsn)?;
        // The sink's policy says the journal grew enough: snapshot the view so replay stays
        // short and the journal's space is reused. This caller's data is already durable; a
        // failed checkpoint fails the store for the next writes, not this answer.
        if self.sink.wants_checkpoint() {
            let _ = self.checkpoint();
        }
        Ok(())
    }
}

impl<J: JournalSink> MemStore<J> {
    /// [`Store::batch`] held to `limits`.
    fn batch_within(&self, b: &Batch, limits: Limits) -> StoreResult<BatchResult> {
        self.check_ok()?;
        let mut g = self.inner.lock_checked().map_err(reentrant)?;
        if b.entry.as_ref().is_some_and(|(k, _)| g.map.contains_key(k)) || g.version(&b.head.0) != b.head.1 {
            return Ok(BatchResult::Taken);
        }
        let entry = b.entry.as_ref().map(|(k, v)| Write::Put { key: k.clone(), value: v.clone() });
        let head = Write::Put { key: b.head.0.clone(), value: b.head.2.clone() };
        let mut all: Vec<&Write> = Vec::with_capacity(b.writes.len() + 2);
        all.extend(entry.as_ref());
        all.extend(b.writes.iter());
        all.push(&head);
        if limits != Limits::default() {
            if let Some(why) = limits.refuses(g.footprint(), g.footprint_after(all.iter().copied())) {
                return Err(StoreError::at_limit(why));
            }
        }
        let bytes = batch::encode(b);
        let (lsn, _) = self.commit_locked(&mut g, &bytes, &all)?;
        Ok(BatchResult::Applied { lsn })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::MemSink;
    use alloc::vec;

    #[test]
    fn versions_cas_list() {
        let s = MemStore::new();
        assert!(s.put_if_absent("a/1", b"x").unwrap());
        assert!(!s.put_if_absent("a/1", b"y").unwrap());
        let (_, v) = s.get("a/1").unwrap().unwrap();
        assert!(!s.cas("a/1", v + 1, b"z").unwrap());
        assert!(s.cas("a/1", v, b"z").unwrap());
        assert!(s.cas("a/2", 0, b"new").unwrap());
        assert!(!s.cas("a/3", 5, b"new").unwrap());
        s.put("b", b"").unwrap();
        assert_eq!(s.list("a/").unwrap(), vec!["a/1", "a/2"]);
        assert_eq!(s.scan("a/").unwrap()[0], ("a/1".to_string(), b"z".to_vec()));
        s.delete("a/1").unwrap();
        assert_eq!(s.get("a/1").unwrap(), None);
    }

    fn commit(pos: u64, head_ver: u64) -> Batch {
        Batch {
            space: "a:b".into(),
            pos,
            entry: Some((alloc::format!("s/a:b/j/{pos:016}"), b"e".to_vec())),
            writes: vec![Write::Put { key: "s/a:b/r/t/1".into(), value: alloc::format!("{pos}").into_bytes() }],
            head: ("s/a:b/head".into(), head_ver, alloc::format!("{pos}").into_bytes()),
        }
    }

    #[test]
    fn batch_is_atomic_and_replays() {
        let s = MemStore::with_sink_empty(MemSink::new());
        assert_eq!(s.batch(&commit(0, 0)).unwrap(), BatchResult::Applied { lsn: 1 });
        let hv = s.get("s/a:b/head").unwrap().unwrap().1;
        // Same position again, or a stale head version: nothing written.
        assert_eq!(s.batch(&commit(0, hv)).unwrap(), BatchResult::Taken);
        assert_eq!(s.batch(&commit(1, hv + 7)).unwrap(), BatchResult::Taken);
        assert_eq!(s.len(), 3);
        assert_eq!(s.batch(&commit(1, hv)).unwrap(), BatchResult::Applied { lsn: 2 });
        assert_eq!(s.watermark(), 2);
        assert_eq!(s.sink().durable(), 0, "not durable before sync");
        s.sync(2).unwrap();
        s.sync(1).unwrap();
        assert_eq!((s.sink().durable(), s.sink().flushes()), (2, 1), "one flush for both");
        // A restart from the sink: the same keys and values.
        let (r, n) = MemStore::with_sink(MemSink::from_batches(s.sink().batches())).unwrap();
        assert_eq!(n, 2);
        assert_eq!(r.scan("").unwrap(), s.scan("").unwrap());
        assert_eq!(r.watermark(), 2);
    }

    struct Broken;
    impl JournalSink for Broken {
        fn append(&self, _: &[u8]) -> StoreResult<Lsn> {
            Ok(1)
        }
        fn flush(&self, _: Lsn) -> StoreResult<()> {
            Err(StoreError("disk".into()))
        }
        fn replay(&self) -> StoreResult<crate::sink::Replay<'_>> {
            Ok(Box::new(core::iter::empty()))
        }
    }

    #[test]
    fn a_failed_flush_is_final() {
        let s = MemStore::with_sink_empty(Broken);
        assert!(matches!(s.batch(&commit(0, 0)).unwrap(), BatchResult::Applied { .. }));
        assert!(s.sync(1).is_err());
        assert!(s.sync(0).is_ok(), "nothing to wait for");
        assert!(s.batch(&commit(1, 1)).is_err());
        assert!(s.put("x", b"1").is_err());
    }

    /// A journal with no room refuses the batch (nothing was written) and says so; the store
    /// stays open: reads work, and the next write is tried again instead of «failed earlier».
    struct FullSink {
        full: core::sync::atomic::AtomicBool,
        appended: core::sync::atomic::AtomicU64,
        ckpt_full: bool,
    }
    impl JournalSink for FullSink {
        fn append(&self, _: &[u8]) -> StoreResult<Lsn> {
            if self.full.load(Ordering::Relaxed) {
                return Err(StoreError::full("test"));
            }
            Ok(self.appended.fetch_add(1, Ordering::Relaxed) + 1)
        }
        fn flush(&self, _: Lsn) -> StoreResult<()> {
            Ok(())
        }
        fn replay(&self) -> StoreResult<crate::sink::Replay<'_>> {
            Ok(Box::new(core::iter::empty()))
        }
        fn wants_checkpoint(&self) -> bool {
            self.ckpt_full
        }
        fn checkpoint(&self, _: &[u8], _: Lsn) -> StoreResult<()> {
            Err(StoreError::full("test checkpoint"))
        }
    }

    #[test]
    fn a_full_journal_refuses_the_write_but_does_not_stop_the_store() {
        let s = MemStore::with_sink_empty(FullSink { full: true.into(), appended: 0.into(), ckpt_full: false });
        let e = s.put("x", b"1").unwrap_err();
        assert!(e.is_full(), "{e}");
        assert!(s.get("x").unwrap().is_none(), "nothing was applied");
        let e = s.put("x", b"1").unwrap_err();
        assert!(e.is_full(), "the same refusal again, not «failed earlier»: {e}");
        s.sink().full.store(false, Ordering::Relaxed);
        s.put("x", b"1").unwrap();
        assert_eq!(s.get("x").unwrap().unwrap().0, b"1");
    }

    /// A sink whose journal takes batches of at most 200 bytes; counts what reached it.
    struct BoundSink {
        appended: core::sync::atomic::AtomicU64,
        largest: core::sync::atomic::AtomicU64,
    }

    impl JournalSink for BoundSink {
        fn append(&self, batch: &[u8]) -> StoreResult<Lsn> {
            self.largest.fetch_max(batch.len() as u64, Ordering::Relaxed);
            Ok(self.appended.fetch_add(1, Ordering::Relaxed) + 1)
        }
        fn max_batch(&self) -> Option<usize> {
            Some(200)
        }
        fn flush(&self, _: Lsn) -> StoreResult<()> {
            Ok(())
        }
        fn replay(&self) -> StoreResult<crate::sink::Replay<'_>> {
            Ok(Box::new(core::iter::empty()))
        }
    }

    #[test]
    fn a_batch_over_the_sinks_bound_is_refused_before_the_sink_and_the_store_goes_on() {
        let s = MemStore::with_sink_empty(BoundSink { appended: 0.into(), largest: 0.into() });
        s.put("a", b"small").unwrap();
        let e = s.put("big", &[7u8; 300]).unwrap_err();
        assert!(e.is_too_large() && !e.is_full(), "{e}");
        assert!(s.get("big").unwrap().is_none(), "nothing was applied");
        assert_eq!(s.sink().appended.load(Ordering::Relaxed), 1, "the large batch never reached the sink");
        assert!(s.sink().largest.load(Ordering::Relaxed) <= 200);
        // not «failed earlier»: the next write that fits goes in
        s.put("b", b"fits").unwrap();
        assert_eq!(s.get("b").unwrap().unwrap().0, b"fits");
        let api: crate::api::ApiError = s.put("big", &[7u8; 300]).unwrap_err().into();
        assert_eq!((api.status, api.code.as_str()), (413, "too_large"));
    }

    #[test]
    fn a_checkpoint_without_room_does_not_stop_the_store() {
        let s = MemStore::with_sink_empty(FullSink { full: false.into(), appended: 0.into(), ckpt_full: true });
        s.put("x", b"1").unwrap();
        s.sync(s.watermark()).unwrap();
        assert!(s.checkpoint().unwrap_err().is_full());
        s.put("y", b"2").unwrap();
        assert_eq!(s.get("y").unwrap().unwrap().0, b"2");
    }

    #[test]
    fn checkpoints_restore_the_same_view_and_versions() {
        let s = MemStore::with_sink_empty(MemSink::with_checkpoints(5));
        let mut hv = 0;
        for pos in 0..23u64 {
            assert!(matches!(s.batch(&commit(pos, hv)).unwrap(), BatchResult::Applied { .. }));
            s.put(&alloc::format!("x/{}", pos % 3), b"v").unwrap();
            if pos % 7 == 0 {
                s.delete("x/0").unwrap();
            }
            hv = s.get("s/a:b/head").unwrap().unwrap().1;
            s.sync(s.watermark()).unwrap();
        }
        assert!(s.sink().checkpoints() >= 5, "{}", s.sink().checkpoints());
        let mut all: Vec<_> = s.list("").unwrap().into_iter().map(|k| (s.get(&k).unwrap().unwrap(), k)).collect();
        let (r, n) = MemStore::with_sink(s.sink().restarted()).unwrap();
        assert!(n < 10, "only the batches after the snapshot replay: {n}");
        let mut again: Vec<_> = r.list("").unwrap().into_iter().map(|k| (r.get(&k).unwrap().unwrap(), k)).collect();
        all.sort();
        again.sort();
        assert_eq!(all, again, "same keys, values and versions");
        assert_eq!(r.watermark(), s.watermark());
        // CAS continues exactly: the next commit applies with the same LSN numbering.
        assert_eq!(r.batch(&commit(23, hv)).unwrap(), BatchResult::Applied { lsn: s.watermark() + 1 });
        assert!(MemInner::decode_view(b"UNOV\x01").is_err());
    }

    fn recount(m: &MemInner) -> Footprint {
        Footprint { keys: m.map.len() as u64, bytes: m.map.iter().map(|(k, (v, _))| (k.len() + v.len()) as u64).sum() }
    }

    /// The footprint kept along the writes is the one counted from the map — after puts over
    /// existing keys, deletes, a replay, a restart from a snapshot and a seed — and the
    /// snapshot's length is the encoder's.
    #[test]
    fn the_footprint_follows_the_view() {
        let s = MemStore::with_sink_empty(MemSink::with_checkpoints(4));
        let mut hv = 0;
        for pos in 0..30u64 {
            let mut b = commit(pos, hv);
            b.writes.push(Write::Put { key: alloc::format!("x/{}", pos % 5), value: vec![1; (pos * 13 % 70) as usize] });
            if pos % 4 == 3 {
                b.writes.push(Write::Delete { key: alloc::format!("x/{}", pos % 3) });
                b.writes.push(Write::Delete { key: "never/there".into() });
            }
            let want = s.inner.lock().footprint_after(b.writes.iter().chain(core::iter::once(&Write::Put { key: b.head.0.clone(), value: b.head.2.clone() })).chain(b.entry.as_ref().map(|(k, v)| Write::Put { key: k.clone(), value: v.clone() }).as_ref()));
            assert!(matches!(s.batch(&b).unwrap(), BatchResult::Applied { .. }));
            let g = s.inner.lock();
            assert_eq!(g.footprint(), recount(&g), "pos {pos}");
            assert_eq!(g.footprint(), want, "pos {pos}: predicted before the batch");
            assert_eq!(g.footprint().snapshot(), ViewEncoder::new(&g).len);
            drop(g);
            hv = s.get("s/a:b/head").unwrap().unwrap().1;
            s.sync(s.watermark()).unwrap();
        }
        let fp = s.inner.lock().footprint();
        let (r, _) = MemStore::with_sink(s.sink().restarted()).unwrap();
        let g = r.inner.lock();
        assert_eq!((g.footprint(), recount(&g)), (fp, fp), "after a restart from a snapshot and a replay");
        drop(g);
        let t = MemStore::with_sink_empty(MemSink::with_checkpoints(1000));
        let view = s.inner.lock().encode_view();
        t.seed(&view, s.watermark()).unwrap();
        assert_eq!(t.inner.lock().footprint(), fp, "after a seed");
    }

    /// A batch that would grow the view past the node's ceiling is refused as «no room» — before
    /// the sink, nothing applied, the store open: reads go on, a batch that does not grow the
    /// view goes in; replay and a seed are not bounded.
    #[test]
    fn the_ceiling_refuses_growth_and_nothing_else() {
        let mut s = MemStore::with_sink_empty(MemSink::new());
        let big = |pos: u64, hv: u64, n: usize| {
            let mut b = commit(pos, hv);
            b.writes.push(Write::Put { key: alloc::format!("v/{pos}"), value: vec![7; n] });
            b
        };
        assert!(matches!(s.batch(&big(0, 0, 1000)).unwrap(), BatchResult::Applied { .. }));
        let now = s.fill().unwrap().now;
        s.set_limits(Limits { heap: 0, seed_copy: false, snapshot: now.snapshot() + 1500 });
        assert!(s.fill().unwrap().permille() > 400);
        let hv = s.get("s/a:b/head").unwrap().unwrap().1;
        assert!(matches!(s.batch(&big(1, hv, 500)).unwrap(), BatchResult::Applied { .. }), "within the ceiling");
        let hv = s.get("s/a:b/head").unwrap().unwrap().1;
        let sent = s.sink().batches().len();
        let e = s.batch(&big(2, hv, 2000)).unwrap_err();
        assert!(e.is_full() && e.0.starts_with(AT_LIMIT_PREFIX), "{e}");
        let api: crate::api::ApiError = e.into();
        assert_eq!((api.status, api.code.as_str()), (507, "storage_full"));
        assert_eq!(s.sink().batches().len(), sent, "the sink never saw it");
        assert!(s.get("v/2").unwrap().is_none() && s.get("v/1").unwrap().is_some(), "nothing applied, reads go on");
        // a batch that frees more than it adds goes in, past the ceiling or not
        let mut shrink = commit(2, hv);
        shrink.writes.push(Write::Delete { key: "v/0".into() });
        assert!(matches!(s.batch(&shrink).unwrap(), BatchResult::Applied { .. }));
        let hv = s.get("s/a:b/head").unwrap().unwrap().1;
        assert!(matches!(s.batch(&big(3, hv, 900)).unwrap(), BatchResult::Applied { .. }), "room again");
        s.sync(s.watermark()).unwrap();
        // the heap bound the same way, the seed's copy counted
        let mut h = MemStore::with_sink_empty(MemSink::new());
        let fp = Footprint { keys: 3, bytes: 3000 };
        assert_eq!(fp.heap(true), fp.heap(false) + fp.snapshot());
        h.set_limits(Limits { heap: 4000 + 3 * KEY_COST, seed_copy: true, snapshot: 0 });
        assert!(h.batch(&big(0, 0, 3000)).unwrap_err().is_full(), "3 KB of view + its seed copy over 4 KB");
        h.set_limits(Limits { heap: 4000 + 3 * KEY_COST, seed_copy: false, snapshot: 0 });
        assert!(matches!(h.batch(&big(0, 0, 3000)).unwrap(), BatchResult::Applied { .. }));
        // a restart of a view over the ceiling replays it whole
        let (r, n) = MemStore::with_sink(MemSink::from_batches(s.sink().batches())).unwrap();
        assert_eq!((n, r.get("v/3").unwrap().is_some()), (4, true));
    }

    /// A commit that frees the clients' data ([`Store::batch_freeing`]) may grow the view by its
    /// bookkeeping into the room above the ceiling — a 64th of each bound — and not past it.
    #[test]
    fn a_freeing_batch_has_a_64th_more_room_and_no_more() {
        let mut s = MemStore::with_sink_empty(MemSink::new());
        let grow = |pos: u64, hv: u64, n: usize| {
            let mut b = commit(pos, hv);
            b.writes.push(Write::Put { key: alloc::format!("j/{pos}"), value: vec![1; n] });
            b
        };
        assert!(matches!(s.batch(&grow(0, 0, 64 << 10)).unwrap(), BatchResult::Applied { .. }));
        let now = s.fill().unwrap().now;
        s.set_limits(Limits { heap: now.heap(false), seed_copy: false, snapshot: now.snapshot() });
        let l = s.limits().room_to_free();
        assert_eq!((l.heap, l.snapshot), (now.heap(false) + now.heap(false) / FREE_ROOM, now.snapshot() + now.snapshot() / FREE_ROOM));
        assert_eq!(Limits::default().room_to_free(), Limits::default(), "no bound stays no bound");
        let hv = s.get("s/a:b/head").unwrap().unwrap().1;
        assert!(s.batch(&grow(1, hv, 600)).unwrap_err().is_full(), "a plain batch: refused at the ceiling");
        assert!(matches!(s.batch_freeing(&grow(1, hv, 600)).unwrap(), BatchResult::Applied { .. }), "a freeing one: within the room");
        let hv = s.get("s/a:b/head").unwrap().unwrap().1;
        let e = s.batch_freeing(&grow(2, hv, 2 << 10)).unwrap_err();
        assert!(e.is_full() && e.0.starts_with(AT_LIMIT_PREFIX), "past the room: refused too: {e}");
        assert_eq!(s.len_of("j/1").unwrap(), Some(600));
        assert_eq!(s.len_of("j/2").unwrap(), None);
    }

    #[test]
    fn the_nodes_ceiling_from_its_heap_and_journal() {
        let l = Limits::for_node(256 << 20, 124 << 20, true, 1 << 30);
        assert_eq!((l.heap, l.snapshot), ((132u64 << 20) / 5 * 4, 256 << 20));
        assert_eq!(Limits::for_node(64 << 20, 124 << 20, false, 0), Limits { heap: 1, seed_copy: false, snapshot: 0 }, "a heap under the reserve: every growth refused, not «no bound»");
        assert_eq!(Limits::for_node(0, 124 << 20, false, 0), Limits::default(), "nothing known: no bound");
    }

    /// The unstreamed encoder, kept as the reference: the streamed snapshot must be the
    /// same bytes (old disks and keepers recover from it).
    fn encode_view_reference(m: &MemInner) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(VIEW_MAGIC);
        out.push(1);
        out.extend_from_slice(&m.next_version.to_le_bytes());
        out.extend_from_slice(&(m.map.len() as u64).to_le_bytes());
        for (k, (v, ver)) in &m.map {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&ver.to_le_bytes());
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(v);
        }
        out
    }

    fn big_view() -> MemInner {
        let mut m = MemInner::default();
        for i in 0..3000u32 {
            let len = match i % 500 {
                0 => VIEW_PIECE + 17,  // bigger than a piece: goes out as it is
                1 => VIEW_PIECE - 3,   // nearly a piece
                2 => 0,
                _ => (i % 90) as usize,
            };
            let v: Vec<u8> = (0..len).map(|j| (i as usize * 7 + j) as u8).collect();
            m.apply(&Write::Put { key: alloc::format!("s/x/{i:05}/{}", "k".repeat((i % 40) as usize)), value: v });
        }
        m.apply(&Write::Delete { key: "s/x/00003/kkk".into() });
        m
    }

    #[test]
    fn the_streamed_view_is_the_old_bytes_and_decodes_from_any_cut() {
        for m in [MemInner::default(), big_view()] {
            let want = encode_view_reference(&m);
            assert_eq!(m.encode_view(), want);
            let enc = ViewEncoder::new(&m);
            assert_eq!(enc.len, want.len() as u64, "the length is known before the first byte");
            let mut pieces = Vec::new();
            enc.write_to(&mut |b| {
                pieces.push(b.len());
                Ok(())
            })
            .unwrap();
            assert!(pieces.iter().all(|&n| n <= VIEW_PIECE + 17), "pieces of about a piece: {:?}", pieces.iter().max());
            for cut in [1usize, 2, 3, 5, 7, 20, 21, 22, 4096, 65_536, 1 << 20, usize::MAX] {
                let mut d = ViewDecoder::new();
                for p in want.chunks(cut.min(want.len()).max(1)) {
                    d.feed(p).unwrap();
                }
                let got = d.finish().unwrap();
                assert_eq!((got.map == m.map, got.next_version), (true, m.next_version), "cut {cut}");
            }
        }
        let want = encode_view_reference(&big_view());
        let mut d = ViewDecoder::new();
        d.feed(&want[..want.len() - 1]).unwrap();
        assert_eq!(d.finish().err(), Some("view snapshot truncated"));
        let mut d = ViewDecoder::new();
        d.feed(&want).unwrap();
        assert_eq!(d.feed(b"x").err(), Some("trailing bytes after the view snapshot"));
        let mut bad = want.clone();
        bad[0] = b'X';
        assert_eq!(MemInner::decode_view(&bad).err(), Some("not a view snapshot (v1)"));
    }

    /// The same store over a sink that takes checkpoints streamed and hands the snapshot back in
    /// 7-byte pieces: the same view, versions and numbering after a restart.
    #[test]
    fn streamed_checkpoints_restore_the_same_view() {
        let s = MemStore::with_sink_empty(MemSink::streamed(5));
        let mut hv = 0;
        for pos in 0..23u64 {
            assert!(matches!(s.batch(&commit(pos, hv)).unwrap(), BatchResult::Applied { .. }));
            s.put(&alloc::format!("x/{}", pos % 3), &alloc::vec![pos as u8; (pos * 9) as usize]).unwrap();
            hv = s.get("s/a:b/head").unwrap().unwrap().1;
            s.sync(s.watermark()).unwrap();
        }
        assert!(s.sink().checkpoints() >= 4);
        let view = s.inner.lock().encode_view();
        let (r, n) = MemStore::with_sink(s.sink().restarted()).unwrap();
        assert!(n < 10, "{n}");
        assert_eq!(r.inner.lock().encode_view(), view, "same keys, values, versions");
        assert_eq!(r.batch(&commit(23, hv)).unwrap(), BatchResult::Applied { lsn: s.watermark() + 1 });
    }

    /// A store seeded from another node's snapshot: same view and versions, LSNs continue after
    /// the seed, a restart replays the seed as its first checkpoint; a non-empty store refuses.
    #[test]
    fn a_seeded_store_continues_the_other_nodes_numbering() {
        let s = MemStore::with_sink_empty(MemSink::with_checkpoints(1000));
        let mut hv = 0;
        for pos in 0..12u64 {
            assert!(matches!(s.batch(&commit(pos, hv)).unwrap(), BatchResult::Applied { .. }));
            s.put(&alloc::format!("x/{pos}"), b"v").unwrap();
            hv = s.get("s/a:b/head").unwrap().unwrap().1;
        }
        s.sync(s.watermark()).unwrap();
        let upto = s.watermark();
        let view = s.inner.lock().encode_view();
        let t = MemStore::with_sink_empty(MemSink::with_checkpoints(1000));
        t.seed(&view, upto).unwrap();
        assert_eq!(t.watermark(), upto);
        assert_eq!(t.sink().checkpoints(), 1);
        let mut a: Vec<_> = s.list("").unwrap().into_iter().map(|k| (s.get(&k).unwrap().unwrap(), k)).collect();
        let mut b: Vec<_> = t.list("").unwrap().into_iter().map(|k| (t.get(&k).unwrap().unwrap(), k)).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert_eq!(t.batch(&commit(12, hv)).unwrap(), BatchResult::Applied { lsn: upto + 1 });
        t.sync(t.watermark()).unwrap();
        assert!(t.seed(&view, upto).is_err(), "not empty any more");
        assert!(MemStore::with_sink_empty(MemSink::with_checkpoints(1000)).seed(&view, 0).is_err());
        assert!(MemStore::with_sink_empty(MemSink::with_checkpoints(1000)).seed(b"junk", 3).is_err());
        let (r, n) = MemStore::with_sink(t.sink().restarted()).unwrap();
        assert_eq!(n, 1, "the seed is the snapshot, one batch after it");
        assert_eq!(r.watermark(), upto + 1);
        assert_eq!(r.get("x/3").unwrap().unwrap().0, b"v");
    }
}
