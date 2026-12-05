// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's copy (docs/DATA_LINK.md §5.2 (2); M1_SPEC §14): every journal batch also goes to
//! the copy keeper, through the gateway. The sender is [`uno_repl::engine::Engine`] — a state
//! machine without threads or sockets; its connection is a tunnel of `Frame::Repl { conn, data }`
//! segments on the data link (the gateway opens the TCP connection to its keeper on the first
//! segment of a new `conn`; an empty segment closes it, either way). This module is the glue:
//!
//! - [`ReplSink`] wraps the journal sink ([`uno_storage_pd::link::LinkSink`] on the node) and
//!   hands every appended batch to the engine's window, tracking the hash chain. The chain head
//!   at a checkpoint is kept **inside the checkpoint blob** (a 40-byte header, [`HEAD_MAGIC`] +
//!   hash) — host N keeps it in a `repl.head` file; the node has no files, and the Storage PD's
//!   checkpoint is already the one durable thing written before older batches may go. A replay
//!   folds the batches after the checkpoint onto it. A checkpoint without the header (made before
//!   the copy existed, or while it was off) leaves the chain unknown: [`Copy::start`] then begins
//!   a new chain at the journal's end ([`new_chain_head`]) — the keeper is re-seeded from it, and
//!   the node writes a checkpoint at once so the new head is on the disk (review 11.11, MEDIUM-2).
//!   A batch reaches the engine only once the journal has it on the disk ([`ReplSink`]'s `flush`
//!   or a checkpoint): a keeper never holds what a crash of the node takes back (MEDIUM-4).
//!   **Head stamps:** the tail after a checkpoint may be as large as the view, and a
//!   restart that folded it all spent SHA-256 over every byte (3.9 s of 6.9 s for 665 MiB on the
//!   host, ~45 s on 8 GiB). So every [`STAMP_EVERY`] bytes of batches the sink puts a 48-byte
//!   stamp in front of the batch it appends — [`STAMP_MAGIC`], the LSN before it and the chain
//!   head there — and a replay holds the batches since the last stamp unhashed (at most
//!   [`LAZY_MAX`] bytes; past that it folds them, which is how a journal without stamps is read:
//!   as before, all hashed) and drops them at the next stamp, taking its head. What is left is
//!   folded when the head is first needed ([`Copy::start`]): ≤ ~1 MiB, not the tail. The stamp
//!   is trusted as the checkpoint's header is: the journal's CRCs cover it; a wrong one (a bug, a
//!   forged journal) is never a silent other chain — the keeper refuses the first APPEND (`prev`
//!   ≠ its head: a fork) and a catch-up from the journal re-folds the batches onto the anchor and
//!   must meet the head (`Catchup::finish`). The stamp is not part of the chain (the batch is
//!   hashed and sent without it) and only the node's own sinks read it (both strip it: replay and
//!   `read_batch`; [`Unheaded`] too). docs/DATA_LINK.md §5.2 (2) «Head stamps».
//! - [`Unheaded`] is the journal sink of a node without a copy: it reads a checkpoint with the
//!   header as well (the header is dropped; the next checkpoint is plain).
//! - [`Copy`] is what the sink and the [`crate::DataLoop`] share: the engine, the policy, the LSN
//!   the current request wrote, the view snapshot for a re-seed.
//! - The loop (in `lib.rs`) drives the tunnel, answers the engine's needs and holds back the
//!   answers that depend on the copy ("deferred responses"): under `strict`, an answer waits for
//!   the keeper's ACK of what it rests on (the request's batch, or for a read everything appended
//!   when it was computed) and becomes `503 copy_unavailable` at the deadline — host N's
//!   `confirm_copy`, without a thread to wait in. Under `degrade` the answer goes out at the
//!   deadline with `x-uno-durability: node` — and at once while the keeper is known away
//!   ([`crate::DataLoop::copy_down`]).
//!
//! A keeper behind the window (a crash of the node left it a few batches behind; it lost its
//! disk; or `degrade` let the window drop batches while it was away) is caught up from the
//! node's own journal: the anchor is the newest point of the chain at or before the
//! keeper's position that the journal still holds batches after — the keeper's own position when
//! the chain remembers its hash ([`RECENT`] batches), else the newest checkpoint or the one
//! before — and the loop reads the batches back from the Storage PD (`Down::Read`) as the engine
//! asks for them. Only when the journal no longer reaches back (the keeper is older than the
//! checkpoint before the newest, or a read says `Gone`) is it re-seeded with the view as of now —
//! the loop asks the store for a checkpoint and the seed is that checkpoint's view. Over a journal
//! that reads its snapshots back ([`JournalSink::reads_snapshots`]: the node's Storage PD) the
//! sink only hashes the view as the checkpoint streams down, and the loop then reads it back from
//! the journal piece by piece as the tunnel drains ([`SeedSnap::Journal`], `Need::SeedData`): the
//! heap holds no second copy of the view (review 11.11, HIGH-1 (d)). Over any other journal the
//! sink keeps that one snapshot for the engine ([`SeedSnap::Bytes`]: collected as the
//! checkpoint streams, sealed piece by piece).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use uno_guardian_core::sync::Mutex;
use alloc::collections::VecDeque;

use sha2::Digest as _;
use uno_guardian_core::{JournalRead, JournalSink, Lsn, Replay, SnapBytes, SnapSource, SnapshotRead, StoreError, StoreResult};
use uno_repl::chain::{self, GENESIS, Hash};
pub use uno_repl::engine::{Config as EngineConfig, Engine, Need, Out, Status};
pub use uno_repl::outbox::{Overflow, Window};
pub use uno_repl::sign::NodeKey;
pub use uno_repl::valid_stream;

/// Checkpoint blob header: magic, then the chain head (32 bytes) as of the checkpoint's `upto`.
pub const HEAD_MAGIC: &[u8; 8] = b"UREPHEAD";
pub const HEAD_LEN: usize = 8 + 32;

/// The copy's policy and the engine's config, from the PD's `.fnd_repl_config` (or a test).
pub struct CopyConfig {
    pub engine: EngineConfig,
    /// `strict`: an answer waits for the keeper's ACK, `503 copy_unavailable` otherwise;
    /// `degrade` (false): answers go out, the copy follows when it can.
    pub strict: bool,
    /// How long an answer may wait for the copy.
    pub timeout_ms: u64,
    /// 32 random bytes for a handshake (RDRAND on the node).
    pub random: fn() -> [u8; 32],
}

/// The head of a new chain begun at `last` on a journal whose checkpoint carries none (MEDIUM-2):
/// the same for the same point, so a restart before the head reached the disk begins it again
/// alike.
pub fn new_chain_head(last: Lsn) -> Hash {
    chain::batch_hash(&GENESIS, last, "", b"uno-repl: a new chain on a journal without a head")
}

/// Recent `(lsn, hash)` of the chain kept for an anchor at the keeper's own position:
/// 40 bytes each. Older positions anchor at a stamp or a checkpoint ([`Chain::base`]).
const RECENT: usize = 2048;

/// A head stamp in front of a journal batch: magic, the LSN before the batch (u64 LE),
/// the chain head there.
pub const STAMP_MAGIC: &[u8; 8] = b"UREPSTMP";
pub const STAMP_LEN: usize = 8 + 8 + 32;
/// Bytes of batches between two stamps (default; [`Copy::stamp_every`]). A restart hashes at
/// most about this much (plus one batch) of the tail.
pub const STAMP_EVERY: u64 = 1 << 20;
/// A replay holds at most this many bytes of batches unhashed (waiting for a stamp); past it they
/// are folded — a journal without stamps costs what it always did, in bounded memory.
pub const LAZY_MAX: usize = 8 << 20;
/// Stamps remembered as anchors for a catch-up (40 bytes each; 2 GiB of tail at the default).
const STAMPS_KEPT: usize = 2048;

/// What a replay did with the stamps it met (tests, the restart measurements).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StampStats {
    /// Stamps whose head was taken (the batches before them not hashed).
    pub taken: u64,
    /// Stamps met with the chain folded up to them: compared, equal.
    pub checked: u64,
    /// A stamp that disagreed with the fold (or was malformed): the fold wins, stamps are not
    /// trusted for the rest of this replay.
    pub mismatched: u64,
    /// Bytes of replayed batches hashed, and not hashed (a stamp covered them).
    pub hashed_bytes: u64,
    pub skipped_bytes: u64,
}

/// The stamp in front of a journal batch, if any, and the batch.
pub fn split_stamp(b: &[u8]) -> (Option<(Lsn, Hash)>, &[u8]) {
    if b.len() < STAMP_LEN || &b[..8] != STAMP_MAGIC {
        return (None, b);
    }
    let lsn = u64::from_le_bytes(b[8..16].try_into().unwrap_or([0; 8]));
    let mut h = [0u8; 32];
    h.copy_from_slice(&b[16..STAMP_LEN]);
    (Some((lsn, h)), &b[STAMP_LEN..])
}

/// [`split_stamp`] on an owned batch: the stamp is taken off in place.
pub fn take_stamp(b: &mut Vec<u8>) -> Option<(Lsn, Hash)> {
    let (stamp, _) = split_stamp(b);
    if stamp.is_some() {
        b.drain(..STAMP_LEN);
    }
    stamp
}

/// `batch` with the stamp `(lsn, head)` in front.
pub fn stamped(lsn: Lsn, head: &Hash, batch: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(STAMP_LEN + batch.len());
    v.extend_from_slice(STAMP_MAGIC);
    v.extend_from_slice(&lsn.to_le_bytes());
    v.extend_from_slice(head);
    v.extend_from_slice(batch);
    v
}

fn strip_read(r: JournalRead) -> JournalRead {
    match r {
        JournalRead::Found(mut b) => {
            take_stamp(&mut b);
            JournalRead::Found(b)
        }
        other => other,
    }
}

struct Chain {
    last: Lsn,
    head: Hash,
    /// `false`: the replayed checkpoint carried no head — the chain cannot be continued.
    known: bool,
    /// The newest checkpoint's point (the journal holds every batch after it) and the one
    /// before (`uno-store-log` frees only what the checkpoint before the previous one needed, so
    /// mostly held too); `(0, GENESIS)` for a journal without a checkpoint.
    base: Option<(Lsn, Hash)>,
    prev: Option<(Lsn, Hash)>,
    recent: VecDeque<(Lsn, Hash)>,
    /// Batches below this are known gone from the journal (a read said so).
    gone_below: Lsn,
    /// Replayed batches not hashed yet (waiting for a stamp): `head` is the chain at
    /// the first one's LSN − 1, `last` the newest one's. [`Chain::settle`] folds them.
    lazy: VecDeque<(Lsn, String, Vec<u8>)>,
    lazy_bytes: usize,
    /// Stamps met in the replay or written since (anchors for a catch-up), oldest first.
    stamps: VecDeque<(Lsn, Hash)>,
    /// Bytes of batches since the last stamp or checkpoint.
    since_stamp: u64,
    /// `false` once a stamp disagreed with the fold: the rest of the replay is hashed.
    trust_stamps: bool,
    stats: StampStats,
}

impl Chain {
    fn at(last: Lsn, head: Hash, known: bool) -> Chain {
        Chain {
            last,
            head,
            known,
            base: known.then_some((last, head)),
            prev: None,
            recent: VecDeque::new(),
            gone_below: 0,
            lazy: VecDeque::new(),
            lazy_bytes: 0,
            stamps: VecDeque::new(),
            since_stamp: 0,
            trust_stamps: true,
            stats: StampStats::default(),
        }
    }

    /// Folds the replayed batches held unhashed onto the head.
    fn settle(&mut self) {
        while let Some((lsn, space, b)) = self.lazy.pop_front() {
            self.head = chain::batch_hash(&self.head, lsn, &space, &b);
            self.stats.hashed_bytes += b.len() as u64;
            self.remember(lsn);
        }
        self.lazy_bytes = 0;
    }

    fn remember(&mut self, lsn: Lsn) {
        if self.recent.len() == RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back((lsn, self.head));
    }

    fn note_stamp(&mut self, at: Lsn, head: Hash) {
        if self.stamps.len() == STAMPS_KEPT {
            self.stamps.pop_front();
        }
        self.stamps.push_back((at, head));
    }

    /// The stamp to put in front of the next batch (`len` bytes; `max`: the journal's bound),
    /// if one is due: `(the LSN before it, the head there)`.
    fn stamp_due(&mut self, len: usize, every: u64, max: Option<usize>) -> Option<(Lsn, Hash)> {
        self.settle();
        let fits = max.is_none_or(|m| len + STAMP_LEN <= m);
        (self.known && self.since_stamp >= every && fits).then_some((self.last, self.head))
    }

    /// A batch of the replay, after the checkpoint's point (its stamp taken off).
    fn replayed(&mut self, lsn: Lsn, stamp: Option<(Lsn, Hash)>, space: &str, batch: &[u8], lazy_max: usize) -> StoreResult<()> {
        if !self.known {
            // a chain begun later ([`Copy::start`]); its stamps are not taken (MEDIUM-2 as before)
            self.last = lsn;
            return Ok(());
        }
        if lsn != self.last + 1 {
            return Err(StoreError(alloc::format!("copy: journal batch {lsn} after the chain head {} — the batches between are gone", self.last)));
        }
        if let Some((at, h)) = stamp.filter(|_| self.trust_stamps) {
            if at + 1 != lsn {
                self.stats.mismatched += 1;
                self.trust_stamps = false;
            } else if self.lazy.is_empty() {
                // folded up to here already: the stamp is checked, not taken
                if self.head == h {
                    self.stats.checked += 1;
                    self.note_stamp(at, h);
                } else {
                    self.stats.mismatched += 1;
                    self.trust_stamps = false;
                }
            } else {
                self.stats.taken += 1;
                self.stats.skipped_bytes += self.lazy_bytes as u64;
                self.lazy.clear();
                self.lazy_bytes = 0;
                self.head = h;
                self.note_stamp(at, h);
            }
            self.since_stamp = 0;
        }
        self.since_stamp += batch.len() as u64;
        if self.trust_stamps && self.lazy_bytes + batch.len() <= lazy_max {
            self.lazy.push_back((lsn, space.into(), batch.to_vec()));
            self.lazy_bytes += batch.len();
            self.last = lsn;
        } else {
            // past the bound (a journal without stamps, or stamps not trusted): fold as it comes
            self.settle();
            self.stats.hashed_bytes += batch.len() as u64;
            self.push(lsn, space, batch)?;
        }
        Ok(())
    }

    /// Where a catch-up of a keeper at `keeper` reads the journal from (`uno_repl::engine::Need::Anchor`):
    /// the newest point of this chain at or before `keeper` whose next batch the journal holds.
    fn anchor(&mut self, keeper: Lsn) -> Option<(Lsn, Hash)> {
        self.settle();
        if !self.known || keeper > self.last {
            return None;
        }
        let exact = if keeper == self.last { Some(self.head) } else { self.recent.iter().find(|(l, _)| *l == keeper).map(|(_, h)| *h) };
        let stamp = self.stamps.iter().rev().find(|(l, _)| *l <= keeper).copied();
        [exact.map(|h| (keeper, h)), stamp, self.base, self.prev]
            .into_iter()
            .flatten()
            .filter(|(l, _)| *l <= keeper && *l + 1 >= self.gone_below)
            .max_by_key(|(l, _)| *l)
    }

    fn push(&mut self, lsn: Lsn, space: &str, batch: &[u8]) -> StoreResult<Hash> {
        if !self.known {
            return Err(StoreError("copy: the chain head is unknown (the journal's checkpoint predates the copy)".into()));
        }
        self.settle();
        if lsn != self.last + 1 {
            return Err(StoreError(alloc::format!("copy: journal batch {lsn} after the chain head {} — the batches between are gone", self.last)));
        }
        let h = chain::batch_hash(&self.head, lsn, space, batch);
        self.last = lsn;
        self.head = h;
        self.remember(lsn);
        Ok(h)
    }
}

/// Shared between the sink and the data loop.
pub struct Copy {
    strict: bool,
    timeout_ms: u64,
    random: fn() -> [u8; 32],
    engine_cfg: Mutex<Option<EngineConfig>>,
    chain: Mutex<Chain>,
    engine: Mutex<Option<Engine>>,
    /// The LSN the request being answered appended (0: none); taken by the loop after the answer.
    wrote: Mutex<Lsn>,
    /// The loop wants the next checkpoint's snapshot kept for a SEED.
    seed_wanted: Mutex<bool>,
    seed: Mutex<Option<(Lsn, Hash, SeedSnap)>>,
    /// The checkpoint the last streamed seed is read back from ([`ReplSink`]'s `read_snapshot`
    /// answers for this one only: a blob it wrote with the chain head in front).
    seed_upto: Mutex<Option<Lsn>>,
    /// The keeper takes checkpoint marks (docs/M6.md, M6b): every checkpoint's view is hashed on
    /// its way to the journal and described in `mark` for the engine.
    marks_wanted: Mutex<bool>,
    /// The newest checkpoint not yet handed to the engine: `(upto, chain head, total, digest)`.
    mark: Mutex<Option<(Lsn, Hash, u64, Hash)>>,
    /// [`Copy::start`] began a new chain: the owner checkpoints at once to keep its head.
    new_chain: Mutex<bool>,
    /// Bytes of batches between head stamps ([`STAMP_EVERY`]; `u64::MAX`: none written).
    stamp_every: Mutex<u64>,
    /// [`LAZY_MAX`] (tests).
    lazy_max: Mutex<usize>,
}

impl Copy {
    pub fn new(cfg: CopyConfig) -> Arc<Copy> {
        Arc::new(Copy {
            strict: cfg.strict,
            timeout_ms: cfg.timeout_ms,
            random: cfg.random,
            engine_cfg: Mutex::new(Some(cfg.engine)),
            chain: Mutex::new(Chain::at(0, GENESIS, true)),
            engine: Mutex::new(None),
            wrote: Mutex::new(0),
            seed_wanted: Mutex::new(false),
            seed: Mutex::new(None),
            seed_upto: Mutex::new(None),
            marks_wanted: Mutex::new(false),
            mark: Mutex::new(None),
            new_chain: Mutex::new(false),
            stamp_every: Mutex::new(STAMP_EVERY),
            lazy_max: Mutex::new(LAZY_MAX),
        })
    }

    /// After the store replayed its journal through the [`ReplSink`]: the engine starts from the
    /// chain head. A journal whose checkpoint carries no head (made before the copy, or while it
    /// was off) begins a new chain at its end ([`new_chain_head`]; [`Copy::new_chain`] says so —
    /// checkpoint then, so the head is on the disk): a keeper behind it is re-seeded, one at
    /// exactly that point with another history is a fork, one past it is ahead — both left for
    /// the operator, as before. `Err`: started already.
    pub fn start(&self) -> Result<(Lsn, Hash), String> {
        let mut c = self.chain.lock();
        let Some(cfg) = self.engine_cfg.lock().take() else { return Err("the copy was started already".into()) };
        c.settle();
        if !c.known {
            *c = Chain::at(c.last, new_chain_head(c.last), true);
            *self.new_chain.lock() = true;
        }
        *self.engine.lock() = Some(Engine::new(cfg, c.last, c.head));
        Ok((c.last, c.head))
    }

    /// [`Copy::start`] began a new chain (the journal's checkpoint had no head).
    pub fn new_chain(&self) -> bool {
        *self.new_chain.lock()
    }

    pub fn active(&self) -> bool {
        self.engine.lock().is_some()
    }
    pub fn strict(&self) -> bool {
        self.strict
    }
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
    pub fn random(&self) -> [u8; 32] {
        (self.random)()
    }
    /// The chain as the sink tracks it.
    pub fn chain_head(&self) -> (Lsn, Hash) {
        let mut c = self.chain.lock();
        c.settle();
        (c.last, c.head)
    }
    /// Head stamps every `bytes` of batches from now on (`u64::MAX`: none; tests, measurements).
    pub fn stamp_every(&self, bytes: u64) {
        *self.stamp_every.lock() = bytes.max(1);
    }
    /// How many bytes of replayed batches may wait unhashed for a stamp ([`LAZY_MAX`]; tests).
    #[doc(hidden)]
    pub fn lazy_max(&self, bytes: usize) {
        *self.lazy_max.lock() = bytes;
    }
    /// What the replay did with the stamps (before the head was first needed: also how much of
    /// the tail is still held unhashed — `hashed_bytes` grows at [`Copy::start`]).
    pub fn stamp_stats(&self) -> StampStats {
        self.chain.lock().stats
    }
    /// The LSN appended since the last call (0: nothing).
    pub fn take_wrote(&self) -> Lsn {
        core::mem::take(&mut *self.wrote.lock())
    }
    /// Room in the window for a batch of `len` bytes (false too when the copy failed).
    pub fn has_room(&self, len: usize) -> bool {
        self.engine.lock().as_ref().is_some_and(|e| e.has_room(len))
    }
    pub fn acked(&self) -> Lsn {
        self.engine.lock().as_ref().map(|e| e.acked()).unwrap_or(0)
    }
    pub fn last(&self) -> Lsn {
        self.engine.lock().as_ref().map(|e| e.last()).unwrap_or(0)
    }
    pub fn failed(&self) -> Option<String> {
        match self.engine.lock().as_ref().map(|e| e.status().clone()) {
            Some(Status::Failed(s)) => Some(s),
            _ => None,
        }
    }
    pub fn status(&self) -> Option<Status> {
        self.engine.lock().as_ref().map(|e| e.status().clone())
    }
    /// Runs `f` on the engine (never call back into the store from `f`).
    pub fn with_engine<R>(&self, f: impl FnOnce(&mut Engine) -> R) -> Option<R> {
        self.engine.lock().as_mut().map(f)
    }
    /// Answers `Need::Anchor`: a point to read the journal from, `None` (a re-seed)
    /// when the journal no longer reaches back to the keeper.
    pub fn anchor(&self, keeper: Lsn) -> Option<(Lsn, Hash)> {
        self.chain.lock().anchor(keeper)
    }
    /// A read found the journal no longer holds the batches below `lsn`.
    pub fn journal_gone_below(&self, lsn: Lsn) {
        let mut c = self.chain.lock();
        c.gone_below = c.gone_below.max(lsn);
    }
    /// The next checkpoint's snapshot is to be kept for a SEED (see [`Copy::take_seed`]).
    pub fn want_seed(&self) {
        *self.seed_wanted.lock() = true;
    }
    pub fn take_seed(&self) -> Option<(Lsn, Hash, SeedSnap)> {
        *self.seed_wanted.lock() = false;
        self.seed.lock().take()
    }
    /// Whether checkpoints are to be described for the keeper ([`Copy::take_mark`]): on while
    /// the keeper on the line takes marks. Costs a SHA-256 over each checkpoint's view.
    pub fn want_marks(&self, on: bool) {
        *self.marks_wanted.lock() = on;
    }
    /// The newest checkpoint written while marks were wanted, once: `(upto, the chain head
    /// there, the view's length, its SHA-256)` — what a SEED of that view would say.
    pub fn take_mark(&self) -> Option<(Lsn, Hash, u64, Hash)> {
        self.mark.lock().take()
    }
}

/// The view a re-seed sends, as the sink has it after the checkpoint asked for with
/// [`Copy::want_seed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedSnap {
    /// Held whole (a journal that cannot read its snapshots back).
    Bytes(Vec<u8>),
    /// On the journal: its length and SHA-256, hashed while the checkpoint was written. The bytes
    /// are read back with [`Checkpoints::read_seed`] as the engine asks for them.
    Journal { total: u64, digest: Hash },
}

/// The space a batch is for (`UNOB` header: the space name at 8.., its length at 6..8).
pub fn space_of_batch(b: &[u8]) -> String {
    if b.len() < 8 || &b[..4] != b"UNOB" {
        return String::new();
    }
    let n = u16::from_le_bytes([b[6], b[7]]) as usize;
    b.get(8..8 + n).and_then(|s| core::str::from_utf8(s).ok()).unwrap_or("").into()
}

/// A [`JournalSink`] that also hands every batch to the copy (see the module doc).
pub struct ReplSink<J> {
    inner: J,
    copy: Arc<Copy>,
    /// Batches appended but not yet on the disk: the engine gets them at the flush that covers
    /// them (or a checkpoint), not before — what the keeper holds the node's journal holds.
    held: Mutex<VecDeque<(Lsn, String, Vec<u8>)>>,
}

impl<J: JournalSink> ReplSink<J> {
    pub fn new(inner: J, copy: Arc<Copy>) -> ReplSink<J> {
        ReplSink { inner, copy, held: Mutex::new(VecDeque::new()) }
    }

    /// The held batches up to `upto` (now on the disk) to the engine, in order.
    fn release(&self, upto: Lsn) -> StoreResult<()> {
        let mut held = self.held.lock();
        while held.front().is_some_and(|(l, _, _)| *l <= upto) {
            let Some((lsn, space, b)) = held.pop_front() else { break };
            if let Some(e) = self.copy.engine.lock().as_mut() {
                // No waiting here: room in the window was checked before the request reached the
                // store (the loop's admit); a batch past it only makes the window a little longer.
                let copy_lsn = e.push(&space, &b);
                if copy_lsn != lsn {
                    return Err(StoreError(alloc::format!("copy lsn {copy_lsn} != journal lsn {lsn}: the copy's numbering diverged")));
                }
            }
        }
        Ok(())
    }

    /// Batches appended and not yet handed to the engine (waiting for the disk).
    pub fn held(&self) -> usize {
        self.held.lock().len()
    }
    pub fn inner(&self) -> &J {
        &self.inner
    }
    pub fn copy(&self) -> &Arc<Copy> {
        &self.copy
    }
}

impl<J: JournalSink> JournalSink for ReplSink<J> {
    fn max_batch(&self) -> Option<usize> {
        self.inner.max_batch()
    }
    fn journal_bytes(&self) -> u64 {
        self.inner.journal_bytes()
    }
    /// The batch as it was appended (its head stamp, if any, taken off).
    fn read_batch(&self, lsn: Lsn) -> StoreResult<JournalRead> {
        Ok(strip_read(self.inner.read_batch(lsn)?))
    }
    fn reads_snapshots(&self) -> bool {
        self.inner.reads_snapshots()
    }
    /// The view of the seed's checkpoint (the blob less its chain head): only the checkpoint the
    /// last streamed seed was hashed from, anything else is `Gone`.
    fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<SnapshotRead> {
        if *self.copy.seed_upto.lock() != Some(upto) {
            return Ok(SnapshotRead::Gone);
        }
        let Some(at) = offset.checked_add(HEAD_LEN as u64) else { return Ok(SnapshotRead::Gone) };
        Ok(match self.inner.read_snapshot(upto, at, max)? {
            SnapshotRead::Found { total, data } if total >= HEAD_LEN as u64 => SnapshotRead::Found { total: total - HEAD_LEN as u64, data },
            SnapshotRead::Found { .. } => SnapshotRead::Gone,
            other => other,
        })
    }
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        let every = *self.copy.stamp_every.lock();
        let stamp = self.copy.chain.lock().stamp_due(b.len(), every, self.inner.max_batch());
        let lsn = match stamp {
            Some((at, head)) => self.inner.append(&stamped(at, &head, b))?,
            None => self.inner.append(b)?,
        };
        let space = space_of_batch(b);
        {
            // An unknown chain (a checkpoint from before the copy) is left alone: the copy cannot
            // start on it ([`Copy::start`] says so), the journal goes on.
            let mut c = self.copy.chain.lock();
            if c.known {
                if stamp.is_some_and(|(at, _)| at + 1 != lsn) {
                    return Err(StoreError(alloc::format!("copy: a head stamp as of {} went to journal batch {lsn}", c.last)));
                }
                c.push(lsn, &space, b)?;
                if let Some((at, head)) = stamp {
                    c.note_stamp(at, head);
                    c.since_stamp = 0;
                }
                c.since_stamp += b.len() as u64;
            } else {
                c.last = lsn;
            }
        }
        if self.copy.active() {
            // To the engine once on the disk (review 11.11, MEDIUM-4): a batch the node loses in a
            // crash before its flush would leave the keeper ahead of it — the copy broken for good.
            self.held.lock().push_back((lsn, space, b.to_vec()));
        }
        *self.copy.wrote.lock() = lsn;
        Ok(lsn)
    }

    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.inner.flush(lsn)?;
        self.release(lsn)
    }

    fn replay(&self) -> StoreResult<Replay<'_>> {
        let it = self.inner.replay()?;
        // Fold the replayed batches onto the checkpoint's head (batches at or before it are in
        // it) — lazily: only what the last head stamp does not cover is hashed.
        Ok(alloc::boxed::Box::new(it.map(move |item| {
            let (lsn, mut bytes) = item?;
            let stamp = take_stamp(&mut bytes);
            let lazy_max = *self.copy.lazy_max.lock();
            let mut c = self.copy.chain.lock();
            if lsn > c.last {
                c.replayed(lsn, stamp, &space_of_batch(&bytes), &bytes, lazy_max)?;
            }
            Ok((lsn, bytes))
        })))
    }

    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        let Some((upto, mut bytes)) = self.inner.snapshot()? else { return Ok(None) };
        let head = strip_head(&mut bytes);
        *self.copy.chain.lock() = chain_from(upto, head);
        Ok(Some((upto, bytes)))
    }

    /// The inner sink's policy as is: a checkpoint may cut a keeper off its catch-up (then it is
    /// re-seeded); the journal keeps the batches after the checkpoint before the newest, which
    /// covers a keeper a few batches behind after a crash.
    fn wants_checkpoint(&self) -> bool {
        self.inner.wants_checkpoint()
    }

    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        self.checkpoint_stream(&SnapBytes(snapshot), upto)
    }

    fn streams_checkpoints(&self) -> bool {
        self.inner.streams_checkpoints()
    }

    /// The view with the chain head in front ([`HEAD_MAGIC`] + hash: one 40-byte piece, then
    /// the view's pieces as they come). A seed asked for: over a journal that reads its snapshots
    /// back only the view's SHA-256 is taken on the way (the seed is read from the journal later);
    /// otherwise it is the one copy of the view this keeps (the engine sends it to the keeper at
    /// the tunnel's pace while the view moves on).
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        let hash = {
            let mut c = self.copy.chain.lock();
            c.settle();
            if !c.known {
                // No head to write: the blob stays plain (and the chain unknown at the next start).
                drop(c);
                return self.inner.checkpoint_stream(snap, upto);
            }
            if upto != c.last {
                return Err(StoreError(alloc::format!("copy: a checkpoint as of batch {upto} while the chain head is at {}", c.last)));
            }
            c.head
        };
        let seed_wanted = *self.copy.seed_wanted.lock();
        // A mark for the keeper (M6b): the same hash a streamed seed takes, without a seed.
        let mark_wanted = !seed_wanted && *self.copy.marks_wanted.lock();
        let seed = (seed_wanted || mark_wanted).then(|| {
            core::cell::RefCell::new(if mark_wanted || self.inner.reads_snapshots() { SeedAcc::Digest(sha2::Sha256::new(), 0) } else { SeedAcc::Bytes(Vec::new()) })
        });
        self.inner.checkpoint_stream(&Headed { hash, snap, seed: seed.as_ref() }, upto)?;
        // Everything up to the checkpoint is on the disk now.
        self.release(upto)?;
        {
            let mut c = self.copy.chain.lock();
            c.prev = c.base.replace((upto, hash));
            // the head is on the disk; stamps before the checkpoint before it anchor nothing held
            let floor = c.prev.map_or(0, |(l, _)| l);
            c.stamps.retain(|(l, _)| *l >= floor);
            c.since_stamp = 0;
        }
        match seed.map(|s| s.into_inner()) {
            Some(SeedAcc::Digest(h, total)) if mark_wanted => *self.copy.mark.lock() = Some((upto, hash, total, h.finalize().into())),
            Some(SeedAcc::Bytes(b)) => *self.copy.seed.lock() = Some((upto, hash, SeedSnap::Bytes(b))),
            Some(SeedAcc::Digest(h, total)) => {
                *self.copy.seed_upto.lock() = Some(upto);
                *self.copy.seed.lock() = Some((upto, hash, SeedSnap::Journal { total, digest: h.finalize().into() }));
            }
            None => {}
        }
        Ok(())
    }

    /// The snapshot without the head (the head goes to the chain), piece by piece.
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        let Some((upto, head)) = stream_unheaded(&self.inner, each)? else { return Ok(None) };
        *self.copy.chain.lock() = chain_from(upto, head);
        Ok(Some(upto))
    }
}

/// The chain as of a checkpoint at `upto` with `head` (`None`: a plain blob — the chain is
/// unknown unless the journal starts there).
fn chain_from(upto: Lsn, head: Option<Hash>) -> Chain {
    match head {
        Some(h) => Chain::at(upto, h, true),
        None => Chain::at(upto, GENESIS, upto == 0),
    }
}

/// Takes a leading chain head ([`HEAD_MAGIC`] + hash) off a checkpoint blob.
fn strip_head(bytes: &mut Vec<u8>) -> Option<Hash> {
    if bytes.len() < HEAD_LEN || &bytes[..8] != HEAD_MAGIC {
        return None;
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&bytes[8..HEAD_LEN]);
    bytes.drain(..HEAD_LEN);
    Some(h)
}

/// `inner`'s snapshot piece by piece without a leading chain head: `(upto, the head if there
/// was one)`. The first [`HEAD_LEN`] bytes decide: a head (kept off the view) or a plain view.
fn stream_unheaded<J: JournalSink + ?Sized>(inner: &J, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<(Lsn, Option<Hash>)>> {
    let mut head: Vec<u8> = Vec::new();
    let mut headed: Option<bool> = None;
    let upto = inner.snapshot_stream(&mut |upto, mut piece| {
        if headed.is_none() {
            let n = (HEAD_LEN - head.len()).min(piece.len());
            head.extend_from_slice(&piece[..n]);
            piece = &piece[n..];
            if head.len() < HEAD_LEN {
                return Ok(());
            }
            let h = &head[..8] == HEAD_MAGIC;
            headed = Some(h);
            if !h {
                each(upto, &head)?;
            }
        }
        if piece.is_empty() { Ok(()) } else { each(upto, piece) }
    })?;
    let Some(upto) = upto else { return Ok(None) };
    if headed.is_none() && !head.is_empty() {
        each(upto, &head)?; // shorter than a head: a plain view, whatever it holds
    }
    let hash = (headed == Some(true)).then(|| {
        let mut h = [0u8; 32];
        h.copy_from_slice(&head[8..HEAD_LEN]);
        h
    });
    Ok(Some((upto, hash)))
}

/// The journal sink of a node without a copy (review 11.11, MEDIUM-2): `inner` as is, except
/// that a checkpoint written while a copy was configured (its blob starts with the chain head)
/// is read without the head and batches without their head stamps — the store sees the view. Its next checkpoint is plain; a copy
/// configured again later begins a new chain ([`Copy::start`]).
pub struct Unheaded<J>(pub J);

impl<J: JournalSink> JournalSink for Unheaded<J> {
    fn max_batch(&self) -> Option<usize> {
        self.0.max_batch()
    }
    fn journal_bytes(&self) -> u64 {
        self.0.journal_bytes()
    }
    fn read_batch(&self, lsn: Lsn) -> StoreResult<JournalRead> {
        Ok(strip_read(self.0.read_batch(lsn)?))
    }
    fn reads_snapshots(&self) -> bool {
        self.0.reads_snapshots()
    }
    fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<SnapshotRead> {
        self.0.read_snapshot(upto, offset, max)
    }
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        self.0.append(b)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.0.flush(lsn)
    }
    /// The batches without the head stamps a copy put in front of some of them.
    fn replay(&self) -> StoreResult<Replay<'_>> {
        let it = self.0.replay()?;
        Ok(alloc::boxed::Box::new(it.map(|item| {
            let (lsn, mut bytes) = item?;
            take_stamp(&mut bytes);
            Ok((lsn, bytes))
        })))
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        let Some((upto, mut bytes)) = self.0.snapshot()? else { return Ok(None) };
        strip_head(&mut bytes);
        Ok(Some((upto, bytes)))
    }
    fn wants_checkpoint(&self) -> bool {
        self.0.wants_checkpoint()
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        self.0.checkpoint(snapshot, upto)
    }
    fn streams_checkpoints(&self) -> bool {
        self.0.streams_checkpoints()
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        self.0.checkpoint_stream(snap, upto)
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        Ok(stream_unheaded(&self.0, each)?.map(|(upto, _)| upto))
    }
}

/// A checkpoint blob of the copy: the head (40 bytes), then the view — written once, the seed
/// (if asked) collected or hashed on the way.
struct Headed<'a> {
    hash: Hash,
    snap: &'a dyn SnapSource,
    seed: Option<&'a core::cell::RefCell<SeedAcc>>,
}

/// What a checkpoint gathers for a seed as the view streams by.
enum SeedAcc {
    Bytes(Vec<u8>),
    /// SHA-256 state and the bytes hashed.
    Digest(sha2::Sha256, u64),
}

impl SeedAcc {
    fn start(&mut self, len: usize) {
        match self {
            SeedAcc::Bytes(b) => {
                b.clear();
                b.reserve_exact(len);
            }
            SeedAcc::Digest(h, n) => {
                *h = sha2::Sha256::new();
                *n = 0;
            }
        }
    }
    fn take(&mut self, piece: &[u8]) {
        match self {
            SeedAcc::Bytes(b) => b.extend_from_slice(piece),
            SeedAcc::Digest(h, n) => {
                h.update(piece);
                *n += piece.len() as u64;
            }
        }
    }
}

impl SnapSource for Headed<'_> {
    fn len(&self) -> u64 {
        HEAD_LEN as u64 + self.snap.len()
    }
    fn write_to(&self, out: &mut dyn FnMut(&[u8]) -> StoreResult<()>) -> StoreResult<()> {
        let mut head = [0u8; HEAD_LEN];
        head[..8].copy_from_slice(HEAD_MAGIC);
        head[8..].copy_from_slice(&self.hash);
        if let Some(s) = self.seed {
            s.borrow_mut().start(self.snap.len() as usize);
        }
        out(&head)?;
        self.snap.write_to(&mut |piece| {
            if let Some(s) = self.seed {
                s.borrow_mut().take(piece);
            }
            out(piece)
        })
    }
}

/// What the loop needs from the store for a re-seed: a checkpoint now (the [`ReplSink`] keeps
/// its snapshot when asked). Every `MemStore` has it.
pub trait Checkpoints {
    /// `Ok(None)`: nothing appended yet.
    fn checkpoint_now(&self) -> Result<Option<Lsn>, String>;
    /// Batch `lsn` of the journal, read back for a catch-up.
    fn read_batch(&self, _lsn: Lsn) -> JournalRead {
        JournalRead::Unsupported
    }
    /// Up to `max` bytes at `offset` of the view of the seed taken at the checkpoint as of `upto`
    /// ([`SeedSnap::Journal`]), read back from the journal.
    fn read_seed(&self, _upto: Lsn, _offset: u64, _max: usize) -> SnapshotRead {
        SnapshotRead::Unsupported
    }
}

impl<J: JournalSink> Checkpoints for uno_guardian_core::MemStore<J> {
    fn checkpoint_now(&self) -> Result<Option<Lsn>, String> {
        self.checkpoint().map_err(|e| e.0)
    }
    fn read_batch(&self, lsn: Lsn) -> JournalRead {
        self.sink().read_batch(lsn).unwrap_or(JournalRead::Unsupported)
    }
    fn read_seed(&self, upto: Lsn, offset: u64, max: usize) -> SnapshotRead {
        // a failed read is a seed to start over, not the journal's failure (its own writes say that)
        self.sink().read_snapshot(upto, offset, max).unwrap_or(SnapshotRead::Gone)
    }
}
