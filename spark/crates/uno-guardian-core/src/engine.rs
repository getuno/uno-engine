// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The commit protocol over [`Store`] (M1_SPEC §3).
//!
//! Keys of a space `S`:
//! - `s/S/meta` — schema, policy, ops (with the wrapped cell and its hash);
//! - `s/S/head` — `{pos, hash}`, moved only by CAS on its version;
//! - `s/S/j/{pos:016}` — journal entry, written only if absent;
//! - `s/S/r/{table}/{id}` — row (the main view);
//! - `s/S/i/{sha256(id)}` — `{fp, pos, hash}` for a retry id (hashed: ids are any 1–128 chars);
//! - `s/S/base` — `{pos, prev}`: the first journal entry still held and the hash it continues
//!   (absent: from genesis). Each commit's batch also moves out of the store up to [`TRIM_STEP`]
//!   entries older than the last [`crate::Config::history`], with their id records
//!   (docs/M6_LITE.md): a retry id is recognised while its entry is held.
//!
//! Commit: read the head → compute → one [`Batch`]: `put_if_absent j/{pos+1}` → rows → meta /
//! id → CAS head, handed to [`Store::batch`]. [`crate::MemStore`] applies it atomically (one
//! record for its journal sink); a KV store applies it write by write, and then an entry
//! `j/{head+1}` found at the start of any request is a commit cut short: its diff is applied
//! again (idempotent), the head moved, then the request goes on. The journal is the truth.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uno_space::{Entry, GENESIS_PREV, TableSchema, apply_change, fingerprint};

use crate::api::ApiError;
use crate::ops::OpDef;
use crate::store::{Batch, BatchResult, Growth, Limits, Write};
use crate::{Clock, Guardian, OpRunner, Policy, Store, Upstream};

/// A space's definition (`PUT /v1/spaces/{space}` body, stored at `meta`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    #[serde(default)]
    pub tables: BTreeMap<String, TableSchema>,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub ops: BTreeMap<String, OpDef>,
    /// The account the space belongs to: the account of the function that created it (`PUT
    /// /internal/space/{space}` under `space:create:<kind>`), or the one the definition names
    /// (`PUT /v1/spaces/{space}` with an `admin` ticket). Part of the `genesis`/`schema` entry's
    /// args, so copies, replay and `verify` carry it. A call vouched for a function (a service
    /// ticket, or a user's ticket through a function) reaches only its own account's spaces
    /// ([`owner_of`]); `None` — a space made before owners were recorded, or by an admin who named
    /// none — is reached by no function, only by tickets on the public API. Not written when
    /// `None`: the entries of such spaces hash as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<u64>,
}

/// The account a space belongs to: `kv:<n>` is account `n`'s by its id; any other space, the
/// account its definition records ([`Meta::owner`]).
pub fn owner_of(space: &str, meta: &Meta) -> Option<u64> {
    if crate::kv::is_kv_space(space) {
        return space.strip_prefix("kv:").and_then(|a| a.parse().ok());
    }
    meta.owner
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub pos: u64,
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRecord {
    pub fp: String,
    pub pos: u64,
    pub hash: String,
}

/// Where the journal held in the store starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Base {
    pub pos: u64,
    pub prev: String,
}

/// Default of [`crate::Config::history`]: entries (and retry ids) kept per space, at most.
pub const HISTORY: u64 = 4096;
/// Default of [`crate::Config::history_total`]: entries held over all the node's spaces.
pub const HISTORY_TOTAL: u64 = 32_768;
/// Default of [`crate::Config::history_min`].
pub const HISTORY_MIN: u64 = 256;
/// Default of [`crate::Config::history_kv`]: the last 64 writes of an account's KV (with 1000
/// accounts ~25 MB of view at ~0.4 KB an entry, against ~100 MB at the shared floor of 256). A
/// node's own default goes by its heap: [`history_kv_for_heap`].
pub const HISTORY_KV: u64 = 64;
/// Default of [`crate::Config::history_kv_min`].
pub const HISTORY_KV_MIN: u64 = 16;
/// The KV window of a node whose guardian heap is under [`HISTORY_KV_LARGE_HEAP`] (16 at 256 MiB).
pub const HISTORY_KV_SMALL: u64 = 16;
/// From this guardian heap on a node's KV window is [`HISTORY_KV`] (64 at 8 GiB): at 1 GiB the
/// budget of 1/8 (~94 MB of the ~752 MB room with a copy) holds 64 writes of ~2.4 KB for ~600
/// accounts; at 256 MiB (13.4 MB) it would hold them for ~85 — under 1 GiB the window is
/// [`HISTORY_KV_SMALL`] (~340 accounts at 16). docs/DATA_MEMORY.md §5.
pub const HISTORY_KV_LARGE_HEAP: u64 = 1 << 30;
/// The history budget of a node: 1/8 of the room its
/// ceiling leaves the view; `SPARK_GUARDIAN_HISTORY_BUDGET=0` (or `off`) — none, the windows in
/// entries only.
pub const HISTORY_BUDGET: HistoryBudget = HistoryBudget::Share(1, 8);

/// A node's KV window by its guardian heap in bytes ([`HISTORY_KV_LARGE_HEAP`]); 0 (no heap
/// known, no ceiling): [`HISTORY_KV`].
pub const fn history_kv_for_heap(heap: u64) -> u64 {
    if heap > 0 && heap < HISTORY_KV_LARGE_HEAP { HISTORY_KV_SMALL } else { HISTORY_KV }
}

/// The history budget in bytes as a node is configured (`SPARK_GUARDIAN_HISTORY_BUDGET` of the
/// guardian PD's build, docs/DATA_MEMORY.md): a share of the room its ceiling leaves the view, or
/// MiB. [`Self::bytes`] makes it [`crate::Config::history_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryBudget {
    /// No budget in bytes: the windows in entries only (`0`, `off`; a node's default is
    /// [`HISTORY_BUDGET`]).
    Off,
    /// `n/d` of the room for the view ([`crate::Limits::heap`]), `0 < n <= d`.
    Share(u64, u64),
    /// This many MiB.
    Mib(u64),
}

impl HistoryBudget {
    /// `""`, `"0"`, `"off"`: [`Self::Off`]; `"n/d"` (`1/8`): a share; `"n"`: MiB. Const: the PD
    /// refuses a bad value at build time.
    pub const fn parse(s: &str) -> Result<HistoryBudget, &'static str> {
        const fn num(b: &[u8], from: usize, to: usize) -> Option<u64> {
            if from >= to || to - from > 12 {
                return None;
            }
            let (mut i, mut n) = (from, 0u64);
            while i < to {
                if !b[i].is_ascii_digit() {
                    return None;
                }
                n = n * 10 + (b[i] - b'0') as u64;
                i += 1;
            }
            Some(n)
        }
        let b = s.as_bytes();
        if b.is_empty() || (b.len() == 3 && b[0] == b'o' && b[1] == b'f' && b[2] == b'f') {
            return Ok(HistoryBudget::Off);
        }
        let mut slash = 0;
        while slash < b.len() && b[slash] != b'/' {
            slash += 1;
        }
        if slash == b.len() {
            return match num(b, 0, b.len()) {
                Some(0) => Ok(HistoryBudget::Off),
                Some(m) if m <= 1 << 20 => Ok(HistoryBudget::Mib(m)),
                _ => Err("want n/d (a share of the room for the view, e.g. 1/8), MiB, or 0"),
            };
        }
        match (num(b, 0, slash), num(b, slash + 1, b.len())) {
            (Some(n), Some(d)) if n > 0 && n <= d => Ok(HistoryBudget::Share(n, d)),
            (Some(0), Some(d)) if d > 0 => Ok(HistoryBudget::Off),
            _ => Err("a share n/d wants 0 <= n <= d, d > 0"),
        }
    }

    /// The budget of a node's build (`option_env!("SPARK_GUARDIAN_HISTORY_BUDGET")`): unset or
    /// empty — [`HISTORY_BUDGET`]; otherwise [`Self::parse`] (`0`/`off` — none).
    pub const fn of_build(v: Option<&str>) -> Result<HistoryBudget, &'static str> {
        match v {
            None => Ok(HISTORY_BUDGET),
            Some(s) if s.is_empty() => Ok(HISTORY_BUDGET),
            Some(s) => HistoryBudget::parse(s),
        }
    }

    /// The budget in bytes for a node whose view may take `room` bytes ([`crate::Limits::heap`];
    /// 0 — no ceiling — gives a share no budget). 0: none.
    pub fn bytes(self, room: u64) -> u64 {
        match self {
            HistoryBudget::Off => 0,
            HistoryBudget::Share(n, d) => room / d * n,
            HistoryBudget::Mib(m) => m << 20,
        }
    }
}

/// What a batch does to the history its space holds ([`crate::Config::history_bytes`]): bytes it
/// adds (its entry, its retry id) and moves out (trimmed entries and their retry ids).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HeldDelta {
    add: u64,
    sub: u64,
}
/// Stored bytes (key + value) one page of [`Guardian::table_walk`] holds.
pub const TABLE_PAGE_BYTES: usize = 64 << 10;
/// [`Guardian`]'s count of spaces before it is taken.
pub(crate) const SPACES_UNKNOWN: u64 = u64::MAX;

/// Most entries one commit moves out of the store: one per commit keeps the window, the rest
/// catches up a space with more history than the window (written before it, or a smaller one).
pub const TRIM_STEP: u64 = 8;
/// Most entries a commit that frees the clients' data on a node at its ceiling moves out beyond
/// [`TRIM_STEP`] to pay for its own entry and retry id (~1 KB for a KV delete; an entry is at least
/// ~0.4 KB as the ceiling counts it, so a handful do).
pub const FREE_TRIM_STEP: u64 = 64;
/// Rounds of [`FREE_TRIM_STEP`] such a commit tries before it settles for the room above the
/// ceiling ([`crate::Limits::room_to_free`]).
const FREE_TRIM_ROUNDS: usize = 3;
/// From this fill of the ceiling (‰, [`crate::Fill::permille`]) on, a commit that frees the clients'
/// data moves out history to pay for its own entry and retry id — the same mark above which the
/// node takes no KV moved to it (`kv::IMPORT_FILL_MAX`): the top tenth is for the apps already
/// here.
pub const FREE_TRIM_FILL: u64 = 900;

/// What a request wants written, before it gets a position.
pub struct Draft {
    pub id: String,
    pub by: String,
    pub op: String,
    pub args: Value,
    pub diff: Vec<uno_space::Change>,
    /// Values kept outside their rows (`docs/KV_LARGE_VALUES.md`): `(table, row id,
    /// bytes)`, written raw under [`k_blob`] at the entry's position, in the same batch as the
    /// entry. The row refers to it by `"blob": pos` and carries its hash (`"h"`), so the journal's
    /// chain covers the value without holding it.
    pub blobs: Vec<(String, String, Vec<u8>)>,
}

/// One round of a commit: write a draft, or answer without writing (a retried id).
pub enum Step {
    Write(Draft),
    Reply(IdRecord),
}

/// Ops whose args carry the space definition: their roll-forward rewrites `meta`.
pub const SCHEMA_OPS: [&str; 2] = ["genesis", "schema"];

pub fn k_meta(s: &str) -> String {
    format!("s/{s}/meta")
}
pub fn k_head(s: &str) -> String {
    format!("s/{s}/head")
}
pub fn k_entry(s: &str, pos: u64) -> String {
    format!("s/{s}/j/{pos:016}")
}
pub fn k_journal(s: &str) -> String {
    format!("s/{s}/j/")
}
pub fn k_row(s: &str, t: &str, id: &str) -> String {
    format!("s/{s}/r/{t}/{id}")
}
pub fn k_table(s: &str, t: &str) -> String {
    format!("s/{s}/r/{t}/")
}
pub fn k_base(s: &str) -> String {
    format!("s/{s}/base")
}
/// A value kept outside its row, by the position that wrote it (see [`Draft::blobs`]).
pub fn k_blob(s: &str, t: &str, id: &str, pos: u64) -> String {
    format!("s/{s}/b/{t}/{id}/{pos:016}")
}
/// The position of the value a row keeps outside itself, if it does.
pub fn row_blob(row: &Map<String, Value>) -> Option<u64> {
    row.get("blob").and_then(Value::as_u64)
}
/// The retry ids of a space.
pub fn k_ids(s: &str) -> String {
    format!("s/{s}/i/")
}
pub fn k_id(s: &str, id: &str) -> String {
    format!("s/{s}/i/{}", uno_space::sha256_hex(id.as_bytes()))
}

fn decode_unbounded<T: for<'de> Deserialize<'de>>(key: &str, bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|e| ApiError::internal("store_corrupt", format!("{key}: {e}")))
}

/// What the commit and the compaction need of an entry: its `args` and `diff` are skipped
/// unbuilt (serde_json skips a value without recursion or heap), so the start's compaction and
/// the next commit read any old entry, however deep or heavy ([`Guardian::entry_mark`]).
#[derive(Deserialize)]
pub(crate) struct EntryMark {
    pos: u64,
    id: String,
    op: String,
    #[serde(default)]
    at: u64,
    #[serde(default)]
    hash: String,
}

fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    uno_space::canonical(&serde_json::to_value(v).unwrap_or(Value::Null)).into_bytes()
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// A stored record, read back only within [`crate::api::stored_fits`]: a record written
    /// before the request bounds (10.11) or damaged could otherwise take the PD's stack or heap —
    /// at the start's compaction, with every restart (the node would never come up), or on every
    /// request that reads it. Over the bounds: `500 store_unreadable` for the requests that meet
    /// it, counted ([`Guardian::unreadable`]); the rest of the store is served as before.
    fn decode<T: for<'de> Deserialize<'de>>(&self, key: &str, bytes: &[u8]) -> Result<T, ApiError> {
        if !crate::api::stored_fits(bytes) {
            self.unreadable.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return Err(ApiError::internal(
                "store_unreadable",
                format!(
                    "{key}: a stored record of {} bytes nests {} levels or would take more than {} MiB to read ({} levels, {} MiB at most); written before the guardian's bounds or damaged",
                    bytes.len(),
                    spark_proto::json::json_depth(bytes),
                    crate::api::STORED_COST_MAX >> 20,
                    crate::api::STORED_DEPTH_MAX,
                    crate::api::STORED_COST_MAX >> 20
                ),
            ));
        }
        decode_unbounded(key, bytes)
    }

    pub fn meta(&self, space: &str) -> Result<Option<Meta>, ApiError> {
        let k = k_meta(space);
        match self.store.get(&k)? {
            Some((b, _)) => Ok(Some(self.decode(&k, &b)?)),
            None => Ok(None),
        }
    }

    pub(crate) fn head_raw(&self, space: &str) -> Result<Option<(Head, u64)>, ApiError> {
        let k = k_head(space);
        match self.store.get(&k)? {
            Some((b, v)) => Ok(Some((self.decode(&k, &b)?, v))),
            None => Ok(None),
        }
    }

    pub fn entry(&self, space: &str, pos: u64) -> Result<Option<Entry>, ApiError> {
        let k = k_entry(space, pos);
        match self.store.get(&k)? {
            Some((b, _)) => Ok(Some(self.decode(&k, &b)?)),
            None => Ok(None),
        }
    }

    /// The entry at `pos` without its `args` and `diff` ([`EntryMark`]): no bound needed.
    fn entry_mark(&self, space: &str, pos: u64) -> Result<Option<EntryMark>, ApiError> {
        let k = k_entry(space, pos);
        match self.store.get(&k)? {
            Some((b, _)) => Ok(Some(decode_unbounded(&k, &b)?)),
            None => Ok(None),
        }
    }

    /// Where the journal held for `space` starts.
    pub fn base(&self, space: &str) -> Result<Base, ApiError> {
        let k = k_base(space);
        match self.store.get(&k)? {
            Some((b, _)) => self.decode(&k, &b),
            None => Ok(Base { pos: 0, prev: GENESIS_PREV.to_string() }),
        }
    }

    /// The writes that move out of the store the entries before the last `history` as of entry
    /// `pos` (at most [`TRIM_STEP`] of them), with the id records that point at them, and the new
    /// base. They go first in the batch: the entry's own id record, written after, wins.
    /// With `need` > 0 (a commit that frees the clients' data on a node at its ceiling), more: the
    /// oldest entries — past the floor and the window, never the new one — until `need` bytes, as
    /// the ceiling counts them, are moved out, at most [`FREE_TRIM_STEP`] more.
    fn trim(&self, space: &str, pos: u64, adding: u64, need: u64, writes: &mut Vec<Write>) -> Result<u64, ApiError> {
        self.trim_upto(space, pos, if need > 0 { TRIM_STEP + FREE_TRIM_STEP } else { TRIM_STEP }, adding, need, writes)
    }

    /// The window of each space now: the budget shared by the spaces, within `history_min` ..=
    /// `history`. 0: everything is kept.
    pub fn window(&self) -> u64 {
        let c = &self.config;
        if c.history == 0 || c.history_total == 0 {
            return c.history;
        }
        let n = self.shared_spaces().max(1);
        (c.history_total / n).clamp(c.history_min.min(c.history).max(1), c.history)
    }

    /// The window of `space` in entries: a KV space's own ([`crate::Config::history_kv`]), never
    /// wider than the shared one; any other, [`Self::window`]. With
    /// [`crate::Config::history_bytes`] the space may hold fewer ([`Self::history_share`]).
    pub fn window_of(&self, space: &str) -> u64 {
        let w = self.window();
        let kv = self.config.history_kv;
        if kv == 0 || !crate::kv::is_kv_space(space) {
            return w;
        }
        if w == 0 { kv } else { w.min(kv) }
    }

    /// The bytes of history ([`crate::Config::history_bytes`]) each space holds at most now: the
    /// budget divided by all the node's spaces, KV ones included. `None`: no budget in bytes.
    pub fn history_share(&self) -> Option<u64> {
        let c = &self.config;
        if c.history == 0 || c.history_bytes == 0 {
            return None;
        }
        Some(c.history_bytes / self.all_spaces().max(1))
    }

    /// The fewest entries `space` keeps under the budget in bytes (within its window `w`).
    fn floor_of(&self, space: &str, w: u64) -> u64 {
        let c = &self.config;
        let f = if crate::kv::is_kv_space(space) { c.history_kv_min } else { c.history_min };
        f.min(w).max(1)
    }

    /// The spaces that share the budget (not KV spaces), counted once if nobody has yet (host N
    /// does not compact at start: its window followed a count of 0 after every restart).
    fn shared_spaces(&self) -> u64 {
        self.counted(&self.spaces, false)
    }

    /// All spaces, KV ones included ([`Self::history_share`]), counted as [`Self::shared_spaces`].
    fn all_spaces(&self) -> u64 {
        self.counted(&self.all_spaces, true)
    }

    fn counted(&self, at: &core::sync::atomic::AtomicU64, kv: bool) -> u64 {
        use core::sync::atomic::Ordering::Relaxed;
        let n = at.load(Relaxed);
        if n != SPACES_UNKNOWN {
            return n;
        }
        let n = self.space_ids().map(|v| v.iter().filter(|s| kv || !crate::kv::is_kv_space(s)).count() as u64).unwrap_or(0);
        let _ = at.compare_exchange(SPACES_UNKNOWN, n, Relaxed, Relaxed);
        at.load(Relaxed)
    }

    /// One more space, if counted already (not counted yet: the count, when taken, sees it).
    fn count_one(at: &core::sync::atomic::AtomicU64) {
        use core::sync::atomic::Ordering::Relaxed;
        let mut n = at.load(Relaxed);
        while n != SPACES_UNKNOWN {
            match at.compare_exchange_weak(n, n + 1, Relaxed, Relaxed) {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
    }

    /// The history `space` holds in the store now, in bytes as the ceiling counts them (its
    /// journal entries and retry ids): measured once, then moved by [`Self::held_after`].
    pub fn history_held(&self, space: &str) -> Result<u64, ApiError> {
        if let Some(&b) = self.held.lock().get(space) {
            return Ok(b);
        }
        let mut b = 0;
        for p in [k_journal(space), k_ids(space)] {
            let f = self.store.footprint(&p)?;
            b += f.bytes + crate::store::KEY_COST * f.keys;
        }
        self.held.lock().insert(space.to_string(), b);
        Ok(b)
    }

    /// Moves the measure of [`Self::history_held`] by a batch's `delta`, if it was applied; else
    /// forgets it (part of a batch may be there: measured again on the next need).
    fn held_after(&self, space: &str, applied: bool, delta: HeldDelta) {
        if self.history_share().is_none() {
            return;
        }
        let mut g = self.held.lock();
        if !applied {
            g.remove(space);
        } else if let Some(b) = g.get_mut(space) {
            *b = (*b + delta.add).saturating_sub(delta.sub);
        }
    }

    /// The writes that move out of the store the entries of `space` before the last of its window
    /// as of entry `pos`, and — with a budget in bytes — the oldest ones while its history (with
    /// the `adding` bytes of this batch) is over its share and more than its floor of entries are
    /// held: at most `step` entries, with the id records that point at them, and the new base.
    /// Returns the bytes moved out (counted only with a budget in bytes).
    fn trim_upto(&self, space: &str, pos: u64, step: u64, adding: u64, need: u64, writes: &mut Vec<Write>) -> Result<u64, ApiError> {
        let w = self.window_of(space);
        let share = self.history_share();
        if w == 0 || (share.is_none() && pos < w && need == 0) {
            return Ok(0);
        }
        let keep_from = (pos + 1).saturating_sub(w);
        let mut base = self.base(space)?;
        let limit = base.pos.saturating_add(step);
        let (floor, mut held) = match share {
            Some(_) => (self.floor_of(space, w), self.history_held(space)?.saturating_add(adding)),
            None => (0, 0),
        };
        let start = base.pos;
        let mut moved = 0;
        while base.pos < limit && base.pos <= pos {
            let by_count = base.pos < keep_from;
            let by_bytes = share.is_some_and(|s| held > s && pos + 1 - base.pos > floor);
            let by_need = moved < need && base.pos < pos;
            if !by_count && !by_bytes && !by_need {
                break;
            }
            let p = base.pos;
            let k = k_entry(space, p);
            if let Some((b, _)) = self.store.get(&k)? {
                let e: EntryMark = decode_unbounded(&k, &b)?;
                let mut cost = crate::store::KEY_COST + (k.len() + b.len()) as u64;
                writes.push(Write::Delete { key: k });
                if !SCHEMA_OPS.contains(&e.op.as_str()) && e.id != format!("_{}-{}", e.op, e.pos) {
                    let ki = k_id(space, &e.id);
                    if let Some((rb, _)) = self.store.get(&ki)? {
                        let r: IdRecord = self.decode(&ki, &rb)?;
                        if r.pos == p {
                            cost += crate::store::KEY_COST + (ki.len() + rb.len()) as u64;
                            writes.push(Write::Delete { key: ki });
                        }
                    }
                }
                base.prev = e.hash;
                held = held.saturating_sub(cost);
                moved += cost;
            }
            base.pos += 1;
        }
        if base.pos != start {
            writes.push(Write::Put { key: k_base(space), value: encode(&base) });
        }
        Ok(moved)
    }

    /// Moves out of the store the history of `space` beyond the window, `step` entries a batch
    /// (no new entry: the head is written back as it is). A commit trims only its own space, so a
    /// space nobody writes any more — or one that had a long history before the window — keeps it
    /// until this runs (at start, docs/M6_LITE.md). Returns the entries moved out.
    pub fn compact(&self, space: &str, step: u64) -> Result<u64, ApiError> {
        let lock = self.space_lock(space);
        let _g = lock.lock_checked().map_err(|e| ApiError::internal("reentrant_lock", e.to_string()))?;
        let mut moved = 0;
        loop {
            let Some((head, ver)) = self.settle(space)? else { return Ok(moved) };
            let from = self.base(space)?.pos;
            let mut writes = Vec::new();
            let sub = self.trim_upto(space, head.pos, step.max(1), 0, 0, &mut writes)?;
            if writes.is_empty() {
                return Ok(moved);
            }
            let b = Batch { space: space.to_string(), pos: head.pos, entry: None, writes, head: (k_head(space), ver, encode(&head)) };
            let r = self.store.batch(&b);
            self.held_after(space, matches!(r, Ok(BatchResult::Applied { .. })), HeldDelta { add: 0, sub });
            match r? {
                BatchResult::Applied { .. } => {}
                _ => return Err(ApiError::conflict("the head moved during compaction")),
            }
            moved += self.base(space)?.pos - from;
        }
    }

    /// [`Self::compact`] over every space in the store: `(spaces, entries moved out)`.
    pub fn compact_all(&self, step: u64) -> Result<(u64, u64), ApiError> {
        let spaces = self.space_ids()?;
        let shared = spaces.iter().filter(|s| !crate::kv::is_kv_space(s)).count() as u64;
        self.spaces.store(shared, core::sync::atomic::Ordering::Relaxed);
        self.all_spaces.store(spaces.len() as u64, core::sync::atomic::Ordering::Relaxed);
        if self.config.history == 0 {
            return Ok((spaces.len() as u64, 0));
        }
        // One space that cannot be compacted (a damaged record) does not hold the others back:
        // its history stays, the start goes on.
        let (mut moved, mut failed, mut first) = (0, 0, None);
        for s in &spaces {
            match self.compact(s, step) {
                Ok(n) => moved += n,
                Err(e) => {
                    failed += 1;
                    first.get_or_insert((s.clone(), e));
                }
            }
        }
        match first {
            None => Ok((spaces.len() as u64, moved)),
            Some((s, e)) => Err(ApiError::internal(&e.code, format!("{failed} of {} spaces keep their history ({moved} entries moved out of the others); {s}: {}", spaces.len(), e.message))),
        }
    }

    /// The row `table/id` as stored (without the injected `id`).
    /// A value a row keeps outside itself (`None`: not there — a row read with no lock held may
    /// have moved on).
    pub fn blob(&self, space: &str, table: &str, id: &str, pos: u64) -> Result<Option<Vec<u8>>, ApiError> {
        Ok(self.store.get(&k_blob(space, table, id, pos))?.map(|(b, _)| b))
    }

    pub fn row(&self, space: &str, table: &str, id: &str) -> Result<Option<Map<String, Value>>, ApiError> {
        let k = k_row(space, table, id);
        match self.store.get(&k)? {
            Some((b, _)) => Ok(Some(self.decode(&k, &b)?)),
            None => Ok(None),
        }
    }

    /// Finishes any commit cut short and returns the head (`None`: the space has no journal).
    pub fn settle(&self, space: &str) -> Result<Option<(Head, u64)>, ApiError> {
        for _ in 0..1000 {
            let head = self.head_raw(space)?;
            let next = head.as_ref().map(|(h, _)| h.pos + 1).unwrap_or(0);
            let Some(e) = self.entry(space, next)? else { return Ok(head) };
            let prev = head.as_ref().map(|(h, _)| h.hash.as_str()).unwrap_or(GENESIS_PREV);
            if e.pos != next || e.prev != prev || e.compute_hash() != e.hash {
                return Err(ApiError::internal("journal_corrupt", format!("entry {next} does not continue the head")));
            }
            self.finish(space, &e, head.map(|(_, v)| v).unwrap_or(0))?;
        }
        Err(ApiError::internal("journal_corrupt", "too many unfinished entries".into()))
    }

    /// The batch that applies entry `e` over the stored rows: each change on the row as the
    /// previous one left it, then `meta` (schema ops) or the id record (other ops), then the head
    /// by CAS on `head_version`. With `with_entry`, the entry itself goes first (if absent).
    fn batch_for(&self, space: &str, e: &Entry, head_version: u64, with_entry: bool, blobs: &[(String, String, Vec<u8>)]) -> Result<(Batch, HeldDelta), ApiError> {
        self.batch_trimming(space, e, head_version, with_entry, blobs, 0)
    }

    /// The batch of a new commit of `e` ([`Self::batch_for`] with its entry), and whether it frees
    /// the clients' data: none of its rows, values and meta together grows, and some shrink (a
    /// delete, a value made smaller). Such a batch goes in on a node at its ceiling (docs/M6_LITE.md
    /// «Deletes on a full node»): what it adds is its own bookkeeping (its entry and retry id), so
    /// it first moves out of the store as much of the space's oldest history — past the window and
    /// the floor, never the new entry — and the view shrinks; a space with too little history left
    /// to pay for it goes into the room above the ceiling ([`Limits::room_to_free`]).
    fn batch_to_commit(&self, space: &str, e: &Entry, head_version: u64, blobs: &[(String, String, Vec<u8>)]) -> Result<(Batch, HeldDelta, bool), ApiError> {
        let (mut b, mut d) = self.batch_trimming(space, e, head_version, true, blobs, 0)?;
        let Some(fill) = self.store.fill().filter(|f| f.limits != Limits::default()) else { return Ok((b, d, false)) };
        let (mut all, data) = self.growth_of(&b)?;
        let frees = data.keys <= 0 && data.bytes <= 0 && (data.keys < 0 || data.bytes < 0);
        // below the top of the ceiling a delete's bookkeeping takes room as any write's; from
        // there on it pays for itself — or the room deletes free would go to the next delete's
        // entry, and a write would never fit again
        if !frees || (fill.permille() < FREE_TRIM_FILL && !fill.refuses(all)) {
            return Ok((b, d, frees));
        }
        let mut need = d.sub;
        for _ in 0..FREE_TRIM_ROUNDS {
            if all.shrinks_or_keeps() {
                break;
            }
            need += all.heap().max(all.snapshot()).max(1) as u64;
            let (b2, d2) = self.batch_trimming(space, e, head_version, true, blobs, need)?;
            let (all2, _) = self.growth_of(&b2)?;
            let stuck = all2 == all;
            (b, d, all) = (b2, d2, all2);
            if stuck {
                break; // nothing more to move out
            }
        }
        Ok((b, d, true))
    }

    /// What `b` would do to the view now: all of it, and the clients' data alone (rows, values kept
    /// outside them, meta — not the journal entries, retry ids, head and base).
    fn growth_of(&self, b: &Batch) -> Result<(Growth, Growth), ApiError> {
        let (journal, ids, head, base) = (k_journal(&b.space), k_ids(&b.space), k_head(&b.space), k_base(&b.space));
        let is_data = |k: &str| !k.starts_with(&journal) && !k.starts_with(&ids) && k != head && k != base;
        let writes = b.entry.iter().map(|(k, v)| (k.as_str(), Some(v.len() as u64))).chain(b.writes.iter().map(|w| match w {
            Write::Put { key, value } => (key.as_str(), Some(value.len() as u64)),
            Write::Delete { key } => (key.as_str(), None),
        }));
        let writes = writes.chain(core::iter::once((b.head.0.as_str(), Some(b.head.2.len() as u64))));
        let mut seen: BTreeMap<&str, Option<u64>> = BTreeMap::new();
        let (mut all, mut data) = (Growth::default(), Growth::default());
        for (k, after) in writes {
            let before = match seen.get(k) {
                Some(v) => *v,
                None => self.store.len_of(k)?,
            };
            let mut g = Growth::default();
            if let Some(n) = before {
                g.key(-1, k.len() as u64 + n);
            }
            if let Some(n) = after {
                g.key(1, k.len() as u64 + n);
            }
            all = Growth { keys: all.keys + g.keys, bytes: all.bytes + g.bytes };
            if is_data(k) {
                data = Growth { keys: data.keys + g.keys, bytes: data.bytes + g.bytes };
            }
            seen.insert(k, after);
        }
        Ok((all, data))
    }

    /// [`Self::batch_for`], moving out `need` bytes of the space's oldest history too ([`Self::trim`]).
    fn batch_trimming(&self, space: &str, e: &Entry, head_version: u64, with_entry: bool, blobs: &[(String, String, Vec<u8>)], need: u64) -> Result<(Batch, HeldDelta), ApiError> {
        let mut writes = Vec::with_capacity(e.diff.len() + blobs.len() + 1);
        let entry = with_entry.then(|| (k_entry(space, e.pos), e.to_canonical().into_bytes()));
        // An id the guardian made up (`_<op>-<pos>`, no retry id given: KV writes of the
        // internal path) is never asked for again: no record for it.
        let id_rec = (!SCHEMA_OPS.contains(&e.op.as_str()) && e.id != format!("_{}-{}", e.op, e.pos)).then(|| {
            let rec = IdRecord { fp: fingerprint(&e.by, &e.op, &e.args), pos: e.pos, hash: e.hash.clone() };
            Write::Put { key: k_id(space, &e.id), value: encode(&rec) }
        });
        let cost = |k: &str, v: &[u8]| crate::store::KEY_COST + (k.len() + v.len()) as u64;
        let mut add = entry.as_ref().map_or(0, |(k, v)| cost(k, v));
        if let Some(Write::Put { key, value }) = &id_rec {
            add += cost(key, value);
        }
        let sub = self.trim(space, e.pos, add, need, &mut writes)?;
        // Before the rows: a row of this batch that drops the value again deletes it after.
        for (t, id, bytes) in blobs {
            writes.push(Write::Put { key: k_blob(space, t, id, e.pos), value: bytes.clone() });
        }
        let mut touched: BTreeMap<String, Option<Map<String, Value>>> = BTreeMap::new();
        for c in &e.diff {
            let k = k_row(space, &c.t, &c.id);
            let cur = match touched.remove(&k) {
                Some(r) => r,
                None => match self.store.get(&k)? {
                    Some((b, _)) => Some(self.decode::<Map<String, Value>>(&k, &b)?),
                    None => None,
                },
            };
            let next = apply_change(cur.clone(), c);
            // A value outside the row goes when the row stops referring to it.
            if let Some(old) = cur.as_ref().and_then(row_blob) {
                if next.as_ref().and_then(row_blob) != Some(old) {
                    writes.push(Write::Delete { key: k_blob(space, &c.t, &c.id, old) });
                }
            }
            writes.push(match &next {
                Some(row) => Write::Put { key: k.clone(), value: encode(row) },
                None => Write::Delete { key: k.clone() },
            });
            touched.insert(k, next);
        }
        if SCHEMA_OPS.contains(&e.op.as_str()) {
            writes.push(Write::Put { key: k_meta(space), value: encode(&e.args) });
        } else if let Some(w) = id_rec {
            writes.push(w);
        }
        let head = Head { pos: e.pos, hash: e.hash.clone() };
        if let Some((_, b)) = &entry {
            // A new commit writes nothing the guardian could not read back ([`Self::decode`]): a
            // change on a row stored before the request bounds could nest the entry deeper.
            let blobs = format!("s/{space}/b/");
            let row_or_meta = |w: &Write| matches!(w, Write::Put { key, value } if !key.starts_with(&blobs) && !crate::api::stored_fits(value));
            if !crate::api::stored_fits(b) || writes.iter().any(row_or_meta) {
                return Err(ApiError::new(
                    413,
                    "too_large",
                    format!("this write would store a record the guardian cannot read back ({} levels of nesting, about {} MiB of its memory at most)", crate::api::STORED_DEPTH_MAX, crate::api::STORED_COST_MAX >> 20),
                ));
            }
        }
        Ok((Batch { space: space.to_string(), pos: e.pos, entry, writes, head: (k_head(space), head_version, encode(&head)) }, HeldDelta { add, sub }))
    }

    /// Rolls a written entry forward: rows, id record / meta, then the head by CAS.
    ///
    /// It writes no blobs (`&[]`): sound because a [`Store::batch`] is applied whole or not at all
    /// (`MemStore`: one batch, one journal record), so an entry is never seen without the blobs its
    /// rows point to. A store that could apply part of a batch would need the entry's blobs
    /// rolled forward too, or the entry dropped (review 11.11, LOW-13).
    fn finish(&self, space: &str, e: &Entry, head_version: u64) -> Result<(), ApiError> {
        let (b, d) = self.batch_for(space, e, head_version, false, &[])?;
        let r = self.store.batch(&b);
        self.held_after(space, matches!(r, Ok(BatchResult::Applied { .. })), d);
        match r? {
            BatchResult::Applied { .. } => Ok(()),
            BatchResult::Taken | BatchResult::HeadMoved => self.moved_past(space, e),
        }
    }

    /// After a lost head CAS: fine if someone (a reader settling, a second writer) moved the
    /// head past this very entry already.
    fn moved_past(&self, space: &str, e: &Entry) -> Result<(), ApiError> {
        match self.head_raw(space)? {
            Some((h, _)) if h.pos >= e.pos && self.entry_mark(space, e.pos)?.is_some_and(|x| x.hash == e.hash) => Ok(()),
            _ => Err(ApiError::conflict("the head moved during the commit")),
        }
    }

    /// The idempotency record for `id`, if any.
    pub fn id_record(&self, space: &str, id: &str) -> Result<Option<IdRecord>, ApiError> {
        let k = k_id(space, id);
        match self.store.get(&k)? {
            Some((b, _)) => Ok(Some(self.decode(&k, &b)?)),
            None => Ok(None),
        }
    }

    /// Runs the commit loop: `step` sees the settled head (`None` before genesis) and decides.
    /// Returns the record of the written (or retried) entry.
    pub fn commit<F>(&self, space: &str, mut step: F) -> Result<(IdRecord, bool), ApiError>
    where
        F: FnMut(Option<&Head>) -> Result<Step, ApiError>,
    {
        for _ in 0..8 {
            let head = self.settle(space)?;
            let draft = match step(head.as_ref().map(|(h, _)| h))? {
                Step::Reply(rec) => return Ok((rec, true)),
                Step::Write(d) => d,
            };
            let (pos, prev, ver) = match &head {
                Some((h, v)) => (h.pos + 1, h.hash.clone(), *v),
                None => (0, GENESIS_PREV.to_string(), 0),
            };
            let id = if draft.id.is_empty() { format!("_{}-{pos}", draft.op) } else { draft.id };
            // `at` never goes back along the journal: a clock stepped back (the node's follows the
            // gateway's, DATA_LINK §5.2 (4)) stamps the previous entry's time until it catches up.
            let floor = match &head {
                Some((h, _)) => self.entry_mark(space, h.pos)?.map(|e| e.at).unwrap_or(0),
                None => 0,
            };
            let at = self.clock.now_ms().max(floor);
            let e = Entry { pos, prev, id, by: draft.by, op: draft.op, args: draft.args, diff: draft.diff, at, hash: String::new() }
                .sealed();
            let (b, d, frees) = self.batch_to_commit(space, &e, ver, &draft.blobs)?;
            let r = if frees { self.store.batch_freeing(&b) } else { self.store.batch(&b) };
            self.held_after(space, matches!(r, Ok(BatchResult::Applied { .. })), d);
            match r? {
                BatchResult::Applied { .. } if pos == 0 => {
                    if !crate::kv::is_kv_space(space) {
                        Self::count_one(&self.spaces);
                    }
                    Self::count_one(&self.all_spaces);
                }
                BatchResult::Applied { .. } => {}
                // Another writer took this position (or moved the head): settle, compute again.
                BatchResult::Taken => continue,
                BatchResult::HeadMoved => self.moved_past(space, &e)?,
            }
            return Ok((IdRecord { fp: String::new(), pos, hash: e.hash }, false));
        }
        Err(ApiError::conflict("too much contention on the space head"))
    }

    /// The journal entries held (from [`Self::base`]), in order.
    pub fn journal(&self, space: &str) -> Result<Vec<Entry>, ApiError> {
        let mut out = Vec::new();
        for (k, b) in self.store.scan(&k_journal(space))? {
            out.push(self.decode::<Entry>(&k, &b)?);
        }
        Ok(out)
    }

    /// Rows of a table, as stored.
    pub fn table_rows(&self, space: &str, table: &str) -> Result<Vec<(String, Map<String, Value>)>, ApiError> {
        let prefix = k_table(space, table);
        let mut out = Vec::new();
        for (k, b) in self.store.scan(&prefix)? {
            let id = k[prefix.len()..].to_string();
            out.push((id, self.decode(&k, &b)?));
        }
        Ok(out)
    }

    /// Rows of a table a page at a time ([`TABLE_PAGE_BYTES`] of stored bytes, not the whole
    /// table, in the heap at once — a large account's KV next to the node's ceiling would not
    /// fit twice): `f` gets each row in id order. Run it under the space's lock for one state.
    pub fn table_walk(&self, space: &str, table: &str, mut f: impl FnMut(&str, Map<String, Value>) -> Result<(), ApiError>) -> Result<(), ApiError> {
        let prefix = k_table(space, table);
        let mut after: Option<String> = None;
        loop {
            let page = self.store.scan_page(&prefix, after.as_deref(), TABLE_PAGE_BYTES)?;
            let Some((last, _)) = page.last() else { return Ok(()) };
            let last = last.clone();
            for (k, b) in page {
                let row = self.decode(&k, &b)?;
                f(&k[prefix.len()..], row)?;
            }
            after = Some(last);
        }
    }

    /// Rows of a table, counted without reading them.
    pub fn table_len(&self, space: &str, table: &str) -> Result<usize, ApiError> {
        Ok(self.store.count(&k_table(space, table))?)
    }

    /// One page of [`Self::table_walk`]: the rows after the cursor `after` (`None`: from the
    /// first) in id order, each with the guardian's memory its decoded fields take (`json_cost` of
    /// what is stored), and the cursor of the next page (`None`: this was the last). A query takes
    /// the table this way, a page in its own frame: the stack is as deep as a read of the table.
    #[allow(clippy::type_complexity)]
    pub fn table_page(&self, space: &str, table: &str, after: Option<&str>) -> Result<(Vec<(String, Map<String, Value>, usize)>, Option<String>), ApiError> {
        let prefix = k_table(space, table);
        let page = self.store.scan_page(&prefix, after, TABLE_PAGE_BYTES)?;
        let next = page.last().map(|(k, _)| k.clone());
        let mut rows = Vec::with_capacity(page.len());
        for (k, b) in page {
            let cost = spark_proto::json::json_cost_for(&b, core::mem::size_of::<Value>()) + k.len();
            let row = self.decode(&k, &b)?;
            rows.push((k[prefix.len()..].to_string(), row, cost));
        }
        Ok((rows, next))
    }

    /// Recomputes the hash chain of the entries held (from the base) and, when they go back to
    /// genesis, compares the rows with a replay. Neither the journal nor the rows are read whole
    /// (a space's history and its rows can each be far more than the guardian's heap): the chain
    /// is checked a page of entries at a time, and the replay is cut by key into parts of
    /// [`VERIFY_ROWS_COST`] each, a walk over the journal per part (the first along with the
    /// chain), each part compared with the stored rows of its keys. The answers are those of the
    /// whole replay.
    pub fn verify(&self, space: &str) -> Result<Value, ApiError> {
        self.verify_within(space, VERIFY_ROWS_COST)
    }

    /// [`Self::verify`] with the replayed rows of a part held within `budget` (estimated heap; at
    /// least one row a part, whatever its size).
    pub fn verify_within(&self, space: &str, budget: usize) -> Result<Value, ApiError> {
        let head = self.settle(space)?;
        let base = self.base(space)?;
        let mut chain = uno_space::Chain::from(base.pos, &base.prev);
        let mut entries = 0u64;
        // Rows are checked only for a history from genesis: replay its first part on the way.
        let mut part = (base.pos == 0).then(|| Replayed::new(None, budget));
        let prefix = k_journal(space);
        let mut after: Option<String> = None;
        loop {
            let page = self.store.scan_page(&prefix, after.as_deref(), TABLE_PAGE_BYTES)?;
            let Some((last, _)) = page.last() else { break };
            let last = last.clone();
            for (k, b) in page {
                let e: Entry = self.decode(&k, &b)?;
                if let Err(e) = chain.push(&e) {
                    return Ok(json!({"ok": false, "error": "chain_broken", "pos": e.pos, "message": e.reason}));
                }
                entries += 1;
                if let Some(p) = part.as_mut() {
                    p.apply(&e.diff);
                }
            }
            after = Some(last);
        }
        let (pos, hash) = match chain.head() {
            Ok(h) => h,
            Err(e) => return Ok(json!({"ok": false, "error": "chain_broken", "pos": e.pos, "message": e.reason})),
        };
        if let Some((h, _)) = &head {
            if h.pos != pos || h.hash != hash {
                return Ok(json!({"ok": false, "error": "head_mismatch", "pos": h.pos,
                    "message": format!("the head says {} but the journal ends at {pos}", h.pos)}));
            }
        }
        let Some(mut part) = part else {
            // The rows are the sum of the whole history: the entries before the base are on the
            // copy, not here. `"older": "copy"` says where the rest is checked (docs/M6.md: the
            // keeper's `history verify`, given this `pos` and `hash`).
            return Ok(json!({"ok": true, "pos": pos, "hash": hash, "entries": entries, "base": base.pos, "rows": "not checked", "older": "copy"}));
        };
        loop {
            if !self.rows_match(space, &mut part)? {
                return Ok(json!({"ok": false, "error": "rows_mismatch", "pos": pos, "hash": hash,
                    "message": "the rows differ from a replay of the journal"}));
            }
            // The keys after this part: one more walk over the journal, its diffs only.
            let Some(hi) = part.hi.take() else { break };
            drop(part);
            part = Replayed::new(Some(hi), budget);
            let mut after: Option<String> = None;
            loop {
                let page = self.store.scan_page(&prefix, after.as_deref(), TABLE_PAGE_BYTES)?;
                let Some((last, _)) = page.last() else { break };
                let last = last.clone();
                for (k, b) in page {
                    let e: EntryDiff = self.decode(&k, &b)?;
                    part.apply(&e.diff);
                }
                after = Some(last);
            }
        }
        Ok(json!({"ok": true, "pos": pos, "hash": hash, "entries": entries, "base": 0, "rows": "checked"}))
    }

    /// Whether the stored rows with keys in `part`'s range are its replayed rows, a page of them
    /// at a time (rows not under `table/id` are not rows: skipped, as the whole replay did).
    fn rows_match(&self, space: &str, part: &mut Replayed) -> Result<bool, ApiError> {
        let prefix = format!("s/{space}/r/");
        let mut after = part.lo.as_ref().map(|lo| format!("{prefix}{lo}"));
        'pages: loop {
            let page = self.store.scan_page(&prefix, after.as_deref(), TABLE_PAGE_BYTES)?;
            let Some((last, _)) = page.last() else { break };
            let last = last.clone();
            for (k, b) in page {
                let key = &k[prefix.len()..];
                if part.hi.as_deref().is_some_and(|hi| key > hi) {
                    break 'pages;
                }
                if !key.contains('/') {
                    continue;
                }
                let Some((want, _)) = part.rows.remove(key) else { return Ok(false) };
                let got: Map<String, Value> = self.decode(&k, &b)?;
                if got != want {
                    return Ok(false);
                }
            }
            after = Some(last);
        }
        Ok(part.rows.is_empty())
    }
}

/// Heap the replayed rows of one part of [`Guardian::verify`] may take (estimated): one request's
/// bound. A space whose rows take more is replayed in several parts, a walk over its journal each.
pub const VERIFY_ROWS_COST: usize = crate::api::JSON_COST_MAX;

/// A journal entry's diff, the rest skipped unbuilt (a later part of [`Guardian::verify`]: the
/// chain is already checked).
#[derive(Deserialize)]
struct EntryDiff {
    diff: Vec<uno_space::Change>,
}

/// The rows a replay gives for the keys (`table/id`, in the store's order) after `lo` and up to
/// `hi`: `hi` comes down as the rows outgrow the budget (the last ones are dropped, for the next
/// part), so every key at or below the final `hi` got every change of the journal.
struct Replayed {
    lo: Option<String>,
    hi: Option<String>,
    rows: BTreeMap<String, (Map<String, Value>, usize)>,
    cost: usize,
    budget: usize,
}

impl Replayed {
    fn new(lo: Option<String>, budget: usize) -> Replayed {
        Replayed { lo, hi: None, rows: BTreeMap::new(), cost: 0, budget }
    }

    fn apply(&mut self, diff: &[uno_space::Change]) {
        for c in diff {
            let key = format!("{}/{}", c.t, c.id);
            if self.lo.as_ref().is_some_and(|lo| key <= *lo) || self.hi.as_ref().is_some_and(|hi| key > *hi) {
                continue;
            }
            let old = match self.rows.remove(&key) {
                Some((row, n)) => {
                    self.cost -= n;
                    Some(row)
                }
                None => None,
            };
            if let Some(row) = apply_change(old, c) {
                let n = row_cost(&key, &row);
                self.cost += n;
                self.rows.insert(key, (row, n));
            }
            while self.cost > self.budget && self.rows.len() > 1 {
                if let Some((_, (_, n))) = self.rows.pop_last() {
                    self.cost -= n;
                }
                self.hi = self.rows.last_key_value().map(|(k, _)| k.clone());
            }
        }
    }
}

/// The heap a replayed row takes, about: its key and the map's node, then each field.
fn row_cost(key: &str, row: &Map<String, Value>) -> usize {
    crate::store::KEY_COST as usize + key.len() + map_cost(row)
}

fn map_cost(m: &Map<String, Value>) -> usize {
    m.iter().map(|(k, v)| 48 + k.len() + value_cost(v)).sum()
}

fn value_cost(v: &Value) -> usize {
    core::mem::size_of::<Value>()
        + match v {
            Value::String(s) => s.len(),
            Value::Array(a) => a.iter().map(value_cost).sum(),
            Value::Object(m) => map_cost(m),
            _ => 0,
        }
}

/// A row as clients see it: the stored fields plus `id`.
pub fn with_id(id: &str, mut row: Map<String, Value>) -> Value {
    row.insert("id".into(), Value::String(id.into()));
    Value::Object(row)
}
