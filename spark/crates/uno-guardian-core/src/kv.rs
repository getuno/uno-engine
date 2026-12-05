// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! KV as a view of a space (M1_SPEC §15 "KV as a view").
//!
//! An account's KV is the space `kv:<account>`: table `kv` holds the keys, `ns` the namespaces,
//! `usage/bytes` the bytes the account stores. Every write is one journal entry (`put`, `cas`,
//! `delete`, `incr`, `ns`), so the KV gets the journal's guarantees for free: a hash chain,
//! `verify`, replay, and copies (Repl) later.
//!
//! The version of a key is the journal position of the entry that last wrote it plus the account's
//! version base ([`VBASE_ROW`], 0 until the account's KV was moved here from the gateway). Positions
//! only grow and are never given twice, which is exactly what the KV promises today
//! (`spark-serve/src/kv.rs`: a version is never given twice, not even after a delete, so a
//! compare-and-swap holding a version from before the delete fails). A key carried over from the
//! gateway ([`Guardian::kv_import`], docs/KV_MIGRATION.md) keeps the gateway's version; the base is
//! then raised above every version the gateway gave, so the promise holds across the move.
//!
//! Semantics are those of the Uno KV service as the gateway's contract reads it
//! (`spark-gw/src/kv_http/wire.rs`, the mock in `kv_http/mock.rs`): `if_version = 0` means «only
//! if absent»; TTL from 60 s, `incr` keeps it; a key costs `key + value + 64` bytes of the quota;
//! a namespace is created explicitly, a write into one that is not there is
//! `404 KV_NAMESPACE_NOT_FOUND`. Errors are [`ApiError`]s whose `code` is the service's code, so the
//! HTTP adapter ([`Guardian::kv_http`]: host N's `uno_guardian::internal`, the guardian PD's data link) passes
//! them on as they are; the PD's node-local route (`uno_guardian_link::kv`) maps them to host-call codes.
//!
//! In the core (not the std facade) because `POST /v1/spaces/kv:<n>/op` is routed by the core's
//! API (`api.rs`): the KV builtins are part of what every host (N, S, the guardian PD) answers.
//! The public `kv_*` methods take the space's lock and return only when what they answer is
//! durable, as [`Guardian::handle`] does (§12 visibility rule).
//!
//! A row's id is `sha256(ns \0 key)`: keys are up to 512 bytes of anything, row ids 1–128 of
//! `[A-Za-z0-9_.:@-]`. So listing is a scan of the table (M1: an ordered index, see
//! results/fnd-space-wit-*.md). Expired keys read as absent and are dropped by the next write of
//! the key; until then they count in the quota (as in the service).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};
use uno_space::{Change, sha256_hex};

use crate::api::{ApiError, Request, Response, pct_decode};
use crate::engine::{Draft, Meta, Step};
use crate::{Clock, Guardian, OpRunner, Policy, Store, Upstream};

pub const KV_TABLE: &str = "kv";
pub const NS_TABLE: &str = "ns";
pub const USAGE_TABLE: &str = "usage";
const USAGE_ROW: &str = "bytes";

/// Bytes a key costs in the quota on top of its key and value (as the KV service counts).
pub const ENTRY_OVERHEAD: u64 = 64;
pub const KEY_MAX: usize = 512;
pub const TTL_MIN: u64 = 60;
pub const LIST_MAX: usize = 1000;

/// Codes of the KV service (`wire.rs`), so a client of today's KV reads ours the same way.
pub mod code {
    pub const KEY_NOT_FOUND: &str = "KV_KEY_NOT_FOUND";
    pub const NS_NOT_FOUND: &str = "KV_NAMESPACE_NOT_FOUND";
    pub const VERSION_CONFLICT: &str = "KV_VERSION_CONFLICT";
    pub const QUOTA: &str = "KV_QUOTA_EXCEEDED";
    pub const NS_LIMIT: &str = "KV_NAMESPACE_LIMIT";
    pub const TOO_LARGE: &str = "KV_VALUE_TOO_LARGE";
    pub const NOT_A_NUMBER: &str = "KV_NOT_A_NUMBER";
    pub const OVERFLOW: &str = "KV_OVERFLOW";
    pub const BAD_KEY: &str = "KV_BAD_KEY";
    pub const BAD_NS: &str = "KV_BAD_NAMESPACE";
    pub const BAD_TTL: &str = "KV_BAD_TTL";
    pub const BAD_CURSOR: &str = "KV_BAD_CURSOR";
}

/// The tariff's limits as the caller passes them (the gateway knows the account's plan).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvLimits {
    /// Bytes stored, all namespaces together.
    pub bytes: u64,
    pub value_max: usize,
    pub namespaces: usize,
    /// The node-local route (a cell called by the node's entry, not by the gateway): refused while
    /// the account's KV is fenced off for a move ([`FENCE_ROW`]).
    pub local: bool,
}

impl Default for KvLimits {
    /// Free: 100 MB, 64 KiB a value, 10 namespaces (what the KV service gives Free today).
    fn default() -> Self {
        KvLimits { bytes: 100 << 20, value_max: 64 << 10, namespaces: 10, local: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvValue {
    pub value: Vec<u8>,
    pub version: u64,
    pub expires_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvListed {
    pub key: String,
    pub version: u64,
    pub expires_at: Option<u64>,
    pub size: usize,
}

/// The space of an account's KV.
pub fn kv_space(account: u64) -> String {
    format!("kv:{account}")
}

/// `kv:<account>` with a decimal account > 0.
pub fn is_kv_space(space: &str) -> bool {
    space.strip_prefix("kv:").and_then(|a| a.parse::<u64>().ok()).is_some_and(|a| a > 0)
}

/// Same rule as the gateway (`backends::valid_ns`).
/// Namespaces the node keeps for itself in an account's KV (`_uno_timers`): not the
/// account's — they do not count against its namespaces, and the gateway's KV API never reaches
/// them (`uno_guardian_link::kv`).
pub const RESERVED_NS: &str = "_uno";

pub fn is_reserved_ns(ns: &str) -> bool {
    ns.starts_with(RESERVED_NS)
}

pub fn valid_ns(ns: &str) -> bool {
    !ns.is_empty() && ns.len() <= 64 && ns.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn err(status: u16, code: &str, message: impl Into<String>) -> ApiError {
    ApiError::new(status, code, message)
}

fn check_ns(ns: &str) -> Result<(), ApiError> {
    if valid_ns(ns) { Ok(()) } else { Err(err(400, code::BAD_NS, "a namespace is 1-64 of [a-z0-9_-]")) }
}

/// `.` and `..` are not keys: in a REST path they are dot-segments every URL library resolves.
fn check_key(ns: &str, key: &str) -> Result<(), ApiError> {
    check_ns(ns)?;
    if key.is_empty() || key.len() > KEY_MAX || key == "." || key == ".." {
        return Err(err(400, code::BAD_KEY, format!("a key is 1-{KEY_MAX} bytes, not . or ..")));
    }
    Ok(())
}

fn row_id(ns: &str, key: &str) -> String {
    sha256_hex(format!("{ns}\0{key}").as_bytes())
}

fn cost(key: &str, size: u64) -> u64 {
    key.len() as u64 + size + ENTRY_OVERHEAD
}

/// The space definition of a KV space: no ops, no invariants; the policy lets a ticket that names
/// the space read it (`POST /query` on table `kv`); writes go through the KV builtins only.
pub fn kv_meta() -> Meta {
    let mut m = Meta::default();
    for t in [KV_TABLE, NS_TABLE, USAGE_TABLE] {
        m.tables.insert(t.into(), Default::default());
    }
    m.policy = "permit(principal, action == Action::\"read\", resource);".into();
    m
}

/// A stored key as read from its row.
struct Stored {
    key: String,
    version: u64,
    expires_at: Option<u64>,
    size: u64,
    /// The value in the row (small values, and legacy inline rows)…
    b64: Option<String>,
    /// …or outside it, by the position that wrote it ([`crate::engine::k_blob`]).
    blob: Option<u64>,
    /// sha256 (hex) of a value kept outside its row.
    h: Option<String>,
    row: String,
}

impl Stored {
    fn from_row(row: &Map<String, Value>) -> Option<Stored> {
        Some(Stored {
            key: row.get("key")?.as_str()?.to_string(),
            version: row.get("v")?.as_u64()?,
            expires_at: row.get("exp").and_then(Value::as_u64),
            size: row.get("size").and_then(Value::as_u64).unwrap_or(0),
            b64: row.get("b64").and_then(Value::as_str).map(str::to_string),
            blob: crate::engine::row_blob(row),
            h: row.get("h").and_then(Value::as_str).map(str::to_string),
            row: row_id(row.get("ns")?.as_str()?, row.get("key")?.as_str()?),
        })
        .filter(|s| s.b64.is_some() || s.blob.is_some())
    }
    fn live(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|t| t > now)
    }
}

/// Values up to this many bytes stay in their row (base64, in the row and in the journal entry's
/// diff); larger ones are kept once and raw outside it (`docs/KV_LARGE_VALUES.md`).
/// Counters (`incr`) are always far below.
pub const INLINE_MAX: usize = 1024;

/// A key's row: `version` is what readers see (`v`), `pos` the entry that writes it (a value outside
/// the row is kept by it). The two differ by the account's version base ([`VBASE_ROW`]), and for a
/// key carried over from the gateway ([`Guardian::kv_import`]) the version is the gateway's.
#[allow(clippy::too_many_arguments)]
fn key_row(ns: &str, key: &str, pos: u64, version: u64, exp: Option<u64>, value: &[u8], blobs: &mut Vec<(String, String, Vec<u8>)>) -> Change {
    let mut m = Map::new();
    m.insert("ns".into(), json!(ns));
    m.insert("key".into(), json!(key));
    m.insert("v".into(), json!(version));
    // Written every time (null too): `set` merges, and a put without a TTL drops the old one.
    m.insert("exp".into(), json!(exp));
    m.insert("size".into(), json!(value.len()));
    let id = row_id(ns, key);
    if value.len() <= INLINE_MAX {
        m.insert("b64".into(), json!(B64.encode(value)));
        // `set` merges: a value that was outside the row is no longer.
        m.insert("blob".into(), Value::Null);
        m.insert("h".into(), Value::Null);
    } else {
        m.insert("b64".into(), Value::Null);
        m.insert("blob".into(), json!(pos));
        m.insert("h".into(), json!(sha256_hex(value)));
        blobs.push((KV_TABLE.to_string(), id.clone(), value.to_vec()));
    }
    Change::set(KV_TABLE, &id, m)
}

fn usage_row(bytes: u64) -> Change {
    let mut m = Map::new();
    m.insert("n".into(), json!(bytes));
    Change::set(USAGE_TABLE, USAGE_ROW, m)
}

/// The account's version base (row `usage/vbase`, `n`; absent: 0): a write at journal position
/// `pos` gives its keys version `pos + base`. Raised by [`Guardian::kv_import`] to the gateway's
/// highest version when an account's KV moves here (docs/KV_MIGRATION.md): from then on every
/// version this node gives is above every version the gateway ever gave, so a compare-and-swap
/// holding a version from before the move never matches a different value. Never lowered.
pub const VBASE_ROW: &str = "vbase";

/// The account's fence (row `usage/fence`, `on`; absent: off). Set by the gateway over the data
/// link ([`Guardian::kv_mark`]) when a move of the account's KV starts, either way, and cleared
/// only when the node becomes the account's home (docs/KV_MIGRATION.md): while it is on, the
/// node-local route ([`KvLimits::local`], the node's entry) gets `503 KV_MOVING` for every call —
/// a write there would not pass through the gateway that moves the keys and could be lost. The
/// gateway's own route (`/internal/kv`, whose writes the mover sees) is not fenced.
pub const FENCE_ROW: &str = "fence";

/// The bytes of values kept outside their rows that one [`Guardian::kv_digest`] reads and hashes;
/// past it, a value is compared by the hash its row keeps (written with it).
pub const DIGEST_READ_MAX: u64 = 256 << 20;

/// Bytes of keys one walk of [`Guardian::kv_digest`] holds (key, its row's id and hash, and the
/// rest of [`Stored`], roughly): a key of the account's KV costs that, not its value.
pub const DIGEST_CHUNK_BYTES: usize = 1 << 20;

fn chunk_cost(s: &Stored) -> usize {
    s.key.len() + s.row.len() + s.h.as_ref().map_or(0, String::len) + 160
}

/// The refusal of the node-local route while the account's KV is fenced off.
pub const KV_MOVING: &str = "KV_MOVING";

fn fence_row(on: bool) -> Change {
    let mut m = Map::new();
    m.insert("on".into(), json!(on));
    Change::set(USAGE_TABLE, FENCE_ROW, m)
}

fn vbase_row(n: u64) -> Change {
    let mut m = Map::new();
    m.insert("n".into(), json!(n));
    Change::set(USAGE_TABLE, VBASE_ROW, m)
}

/// Cursor of a list: `c1.` + hex of the last key given (opaque to clients).
fn cursor_of(key: &str) -> String {
    let mut s = String::from("c1.");
    for b in key.as_bytes() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn cursor_key(c: &str) -> Option<String> {
    let h = c.strip_prefix("c1.")?;
    if h.len() % 2 != 0 {
        return None;
    }
    let b: Option<Vec<u8>> = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok()).collect();
    String::from_utf8(b?).ok()
}

/// How full the node may be ([`crate::Fill::permille`]) for a KV import that writes keys to go
/// in (node capacity limit for KV migration).
pub const IMPORT_FILL_MAX: u64 = 900;

/// What a KV write asks for.
pub enum KvWrite<'a> {
    Put { value: &'a [u8], ttl: Option<u64>, if_version: Option<u64> },
    Delete,
    Incr { delta: i64 },
}

/// The result of a write: the key's version (the entry's position plus the version base; 0 for a delete that found
/// nothing), the counter for `incr`, and whether it was a retry answered from the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvWritten {
    pub version: u64,
    pub value: Option<i64>,
    pub pos: u64,
    pub hash: String,
    pub replayed: bool,
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    fn now_secs(&self) -> u64 {
        self.clock.now_ms() / 1000
    }

    /// Runs `f` under the space's lock, then waits for the durability of what it wrote or saw
    /// (the watermark is taken under the lock, as in `handle`) — on an error too: `f` may have
    /// committed before it failed (the space's genesis, then a `404`), and a batch left unflushed
    /// could reach the copy keeper and then be lost here at a crash (review 11.11, MEDIUM-4).
    fn kv_locked<T>(&self, space: &str, f: impl FnOnce() -> Result<T, ApiError>) -> Result<T, ApiError> {
        let lock = self.space_lock(space);
        let guard = lock.lock_checked().map_err(|e| ApiError::internal("reentrant_lock", e.to_string()))?;
        let r = f();
        let mark = self.store.watermark();
        drop(guard);
        self.store.sync(mark).map_err(crate::api::storage_error)?;
        r
    }

    /// Creates the KV space on its first write (genesis with [`kv_meta`]).
    fn kv_ensure(&self, space: &str) -> Result<(), ApiError> {
        if self.meta(space)?.is_some() {
            return Ok(());
        }
        let args = serde_json::to_value(kv_meta()).unwrap_or(Value::Null);
        self.commit(space, |head| {
            if head.is_some() {
                // Created meanwhile (a second writer): nothing to write. The genesis reply is
                // never looked at.
                return Ok(Step::Reply(crate::engine::IdRecord { fp: String::new(), pos: 0, hash: String::new() }));
            }
            Ok(Step::Write(Draft { id: String::new(), by: "kv".into(), op: "genesis".into(), args: args.clone(), diff: vec![], blobs: vec![] }))
        })?;
        Ok(())
    }

    /// A stored key's value: from its row, or the one kept outside it.
    fn kv_value(&self, space: &str, s: &Stored) -> Result<Vec<u8>, ApiError> {
        match (&s.b64, s.blob) {
            (Some(b), _) => Ok(B64.decode(b).unwrap_or_default()),
            (None, Some(pos)) => self
                .blob(space, KV_TABLE, &s.row, pos)?
                .ok_or_else(|| ApiError::internal("journal_corrupt", format!("the value of a key (row {}, version {pos}) is missing", s.row))),
            (None, None) => Ok(Vec::new()),
        }
    }

    fn kv_stored(&self, space: &str, ns: &str, key: &str) -> Result<Option<Stored>, ApiError> {
        Ok(self.row(space, KV_TABLE, &row_id(ns, key))?.as_ref().and_then(Stored::from_row))
    }

    fn kv_used(&self, space: &str) -> Result<u64, ApiError> {
        Ok(self.row(space, USAGE_TABLE, USAGE_ROW)?.and_then(|r| r.get("n").and_then(Value::as_u64)).unwrap_or(0))
    }

    fn kv_fence_on(&self, space: &str) -> Result<bool, ApiError> {
        Ok(self.row(space, USAGE_TABLE, FENCE_ROW)?.and_then(|r| r.get("on").and_then(Value::as_bool)).unwrap_or(false))
    }

    /// Inside a commit: the node-local route refused while the account is fenced off.
    fn kv_fence_check(&self, space: &str, lim: &KvLimits) -> Result<(), ApiError> {
        if lim.local && self.kv_fence_on(space)? {
            return Err(err(503, KV_MOVING, "this account's KV is being moved; try again in a few seconds"));
        }
        Ok(())
    }

    /// Whether the account's KV is fenced off from the node-local route ([`FENCE_ROW`]).
    pub fn kv_fenced(&self, account: u64) -> Result<bool, ApiError> {
        let space = kv_space(account);
        self.kv_locked(&space, || {
            if self.settle(&space)?.is_none() {
                return Ok(false);
            }
            self.kv_fence_on(&space)
        })
    }

    fn kv_vbase(&self, space: &str) -> Result<u64, ApiError> {
        Ok(self.row(space, USAGE_TABLE, VBASE_ROW)?.and_then(|r| r.get("n").and_then(Value::as_u64)).unwrap_or(0))
    }

    /// The version the entry at `pos` gave the key it wrote (a retried write answers it again).
    fn kv_entry_version(&self, space: &str, pos: u64) -> Result<u64, ApiError> {
        let e = self.entry(space, pos)?;
        Ok(e.as_ref().and_then(|e| e.diff.iter().find(|c| c.t == KV_TABLE)).and_then(|c| c.set.as_ref()).and_then(|s| s.get("v")?.as_u64()).unwrap_or(pos))
    }

    fn kv_ns_exists(&self, space: &str, ns: &str) -> Result<bool, ApiError> {
        Ok(self.row(space, NS_TABLE, ns)?.is_some())
    }

    /// Whether the namespace exists (the space may not exist yet).
    pub(crate) fn kv_ns_present(&self, space: &str, ns: &str) -> Result<bool, ApiError> {
        check_ns(ns)?;
        if self.meta(space)?.is_none() {
            return Ok(false);
        }
        self.kv_ns_exists(space, ns)
    }

    /// Reads a key (`None`: absent, expired, or the account has no KV yet).
    pub fn kv_get(&self, account: u64, ns: &str, key: &str) -> Result<Option<KvValue>, ApiError> {
        check_key(ns, key)?;
        let space = kv_space(account);
        self.kv_locked(&space, || {
            if self.meta(&space)?.is_none() {
                return Ok(None);
            }
            self.settle(&space)?;
            let now = self.now_secs();
            match self.kv_stored(&space, ns, key)?.filter(|s| s.live(now)) {
                Some(s) => Ok(Some(KvValue { value: self.kv_value(&space, &s)?, version: s.version, expires_at: s.expires_at })),
                None => Ok(None),
            }
        })
    }

    /// Keys of `ns` starting with `prefix`, after `cursor`, sorted, at most `limit` (1–1000).
    /// The cursor is set only when more keys follow.
    pub fn kv_list(&self, account: u64, ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<(Vec<KvListed>, Option<String>), ApiError> {
        check_ns(ns)?;
        let after = match cursor {
            None => None,
            Some(c) => Some(cursor_key(c).ok_or_else(|| err(400, code::BAD_CURSOR, "not a cursor of this list"))?),
        };
        let limit = limit.clamp(1, LIST_MAX);
        let space = kv_space(account);
        // The rows are kept by a hash of the key, not in key order: the table is walked a page at
        // a time ([`Guardian::table_walk`]) keeping only the `limit + 1` smallest keys after the
        // cursor — the heap holds a page and the answer, never the account's whole table.
        let mut keys: BTreeMap<String, KvListed> = BTreeMap::new();
        self.kv_locked(&space, || {
            if self.meta(&space)?.is_none() {
                return Ok(());
            }
            self.settle(&space)?;
            // Every row of a namespace is written with the namespace there (a write without it is
            // 404), and a namespace is never removed: none here, nothing to list — and no walk of
            // the account's whole table. The node's index of timers asks every account for
            // `_uno_timers` once the store is up: on K4b [KVM] that walk decoded 1.5 M rows for
            // ~10 s and held the gateway's session back.
            if !self.kv_ns_exists(&space, ns)? {
                return Ok(());
            }
            let now = self.now_secs();
            self.table_walk(&space, KV_TABLE, |_, r| {
                if r.get("ns").and_then(Value::as_str) != Some(ns) {
                    return Ok(());
                }
                let Some(s) = Stored::from_row(&r) else { return Ok(()) };
                if !s.live(now) || !s.key.starts_with(prefix) || after.as_ref().is_some_and(|a| s.key <= *a) {
                    return Ok(());
                }
                if keys.len() > limit && keys.last_key_value().is_some_and(|(k, _)| *k <= s.key) {
                    return Ok(());
                }
                keys.insert(s.key.clone(), KvListed { key: s.key, version: s.version, expires_at: s.expires_at, size: s.size as usize });
                if keys.len() > limit + 1 {
                    keys.pop_last();
                }
                Ok(())
            })
        })?;
        let more = keys.len() > limit;
        if more {
            keys.pop_last();
        }
        let next = if more { keys.keys().next_back().map(|k| cursor_of(k)) } else { None };
        Ok((keys.into_values().collect(), next))
    }

    /// Creates a namespace; `false` if it was there.
    pub fn kv_create_ns(&self, account: u64, ns: &str, by: &str, lim: &KvLimits) -> Result<bool, ApiError> {
        let space = kv_space(account);
        self.kv_locked(&space, || self.kv_create_ns_locked(&space, ns, by, lim))
    }

    pub(crate) fn kv_create_ns_locked(&self, space: &str, ns: &str, by: &str, lim: &KvLimits) -> Result<bool, ApiError> {
        if lim.local && self.meta(space)?.is_some() {
            self.settle(space)?;
            self.kv_fence_check(space, lim)?;
        }
        check_ns(ns)?;
        self.kv_ensure(space)?;
        let mut created = false;
        self.commit(space, |head| {
            if self.kv_ns_exists(space, ns)? {
                created = false;
                let h = head.cloned().unwrap_or(crate::engine::Head { pos: 0, hash: String::new() });
                return Ok(Step::Reply(crate::engine::IdRecord { fp: String::new(), pos: h.pos, hash: h.hash }));
            }
            if self.table_rows(space, NS_TABLE)?.iter().filter(|(n, _)| !is_reserved_ns(n)).count() >= lim.namespaces {
                return Err(err(429, code::NS_LIMIT, format!("at most {} namespaces on this plan", lim.namespaces)));
            }
            created = true;
            Ok(Step::Write(Draft { id: String::new(), by: by.into(), op: "ns".into(), args: json!({"ns": ns}), diff: vec![Change::set(NS_TABLE, ns, Map::new())], blobs: vec![] }))
        })?;
        Ok(created)
    }

    /// One write. `id`: a retry id (empty: none — the internal KV path, like today's KV, has
    /// none). `by`: who, for the journal.
    #[allow(clippy::too_many_arguments)]
    pub fn kv_write(&self, account: u64, ns: &str, key: &str, w: KvWrite<'_>, id: &str, by: &str, lim: &KvLimits) -> Result<KvWritten, ApiError> {
        let space = kv_space(account);
        self.kv_locked(&space, || self.kv_write_locked(&space, ns, key, w, id, by, lim))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn kv_write_locked(&self, space: &str, ns: &str, key: &str, w: KvWrite<'_>, id: &str, by: &str, lim: &KvLimits) -> Result<KvWritten, ApiError> {
        check_key(ns, key)?;
        let (op, args) = match &w {
            KvWrite::Put { value, ttl, if_version } => {
                if value.len() > lim.value_max {
                    return Err(err(413, code::TOO_LARGE, format!("a value is at most {} bytes on this plan", lim.value_max)));
                }
                if ttl.is_some_and(|t| t < TTL_MIN) {
                    return Err(err(400, code::BAD_TTL, format!("a TTL is at least {TTL_MIN} s")));
                }
                // The value is in the diff; args say what was asked, and its hash (for a retry id).
                let a = json!({"ns": ns, "key": key, "ttl": ttl, "if_version": if_version, "sha256": sha256_hex(value)});
                (if if_version.is_some() { "cas" } else { "put" }, a)
            }
            KvWrite::Delete => ("delete", json!({"ns": ns, "key": key})),
            KvWrite::Incr { delta } => ("incr", json!({"ns": ns, "key": key, "delta": delta})),
        };
        if matches!(w, KvWrite::Delete) && self.meta(space)?.is_none() {
            return Ok(KvWritten { version: 0, value: None, pos: 0, hash: String::new(), replayed: false });
        }
        self.kv_ensure(space)?;
        let fp = uno_space::fingerprint(by, op, &args);
        let now = self.now_secs();
        let mut counter: Option<i64> = None;
        let mut noop = false;
        let mut written = 0u64;
        let (rec, replayed) = self.commit(space, |head| {
            if !id.is_empty() {
                if let Some(rec) = self.id_record(space, id)? {
                    if rec.fp != fp {
                        return Err(ApiError::new(409, "id_reused", "this id was used for a different call").with("pos", json!(rec.pos)));
                    }
                    return Ok(Step::Reply(rec));
                }
            }
            self.kv_fence_check(space, lim)?;
            let head = head.ok_or_else(|| ApiError::internal("journal_corrupt", "a KV space without genesis".into()))?;
            let pos = head.pos + 1;
            let version = pos + self.kv_vbase(space)?;
            written = version;
            let cur = self.kv_stored(space, ns, key)?;
            let live = cur.as_ref().filter(|s| s.live(now));
            let old_cost = cur.as_ref().map(|s| cost(key, s.size)).unwrap_or(0);
            let used = self.kv_used(space)?;
            let mut diff = Vec::new();
            let mut blobs = Vec::new();
            match &w {
                KvWrite::Delete => {
                    if cur.is_none() {
                        noop = true;
                        return Ok(Step::Reply(crate::engine::IdRecord { fp: String::new(), pos: head.pos, hash: head.hash.clone() }));
                    }
                    diff.push(Change::del(KV_TABLE, &row_id(ns, key)));
                    diff.push(usage_row(used.saturating_sub(old_cost)));
                }
                KvWrite::Put { value, ttl, if_version } => {
                    if !self.kv_ns_exists(space, ns)? {
                        return Err(err(404, code::NS_NOT_FOUND, format!("no namespace {ns}: create it first")));
                    }
                    let have = live.map(|s| s.version).unwrap_or(0);
                    if if_version.is_some_and(|want| want != have) {
                        return Err(err(409, code::VERSION_CONFLICT, format!("the key is at version {have}")));
                    }
                    let new_used = used.saturating_sub(old_cost) + cost(key, value.len() as u64);
                    if new_used > lim.bytes && new_used > used {
                        return Err(err(429, code::QUOTA, format!("the account's KV is over {} bytes", lim.bytes)));
                    }
                    diff.push(key_row(ns, key, pos, version, ttl.map(|t| now + t), value, &mut blobs));
                    diff.push(usage_row(new_used));
                }
                KvWrite::Incr { delta } => {
                    if !self.kv_ns_exists(space, ns)? {
                        return Err(err(404, code::NS_NOT_FOUND, format!("no namespace {ns}: create it first")));
                    }
                    let (n, exp) = match live {
                        Some(s) => match core::str::from_utf8(&self.kv_value(space, s)?).ok().and_then(|t| t.trim().parse::<i64>().ok()) {
                            Some(n) => (n, s.expires_at),
                            None => return Err(err(400, code::NOT_A_NUMBER, "the value is not a decimal integer")),
                        },
                        None => (0, None),
                    };
                    let new = n.checked_add(*delta).ok_or_else(|| err(400, code::OVERFLOW, "the counter would overflow"))?;
                    let text = new.to_string();
                    let new_used = used.saturating_sub(old_cost) + cost(key, text.len() as u64);
                    if new_used > lim.bytes && new_used > used {
                        return Err(err(429, code::QUOTA, format!("the account's KV is over {} bytes", lim.bytes)));
                    }
                    counter = Some(new);
                    diff.push(key_row(ns, key, pos, version, exp, text.as_bytes(), &mut blobs));
                    diff.push(usage_row(new_used));
                }
            }
            Ok(Step::Write(Draft { id: id.to_string(), by: by.into(), op: op.into(), args: args.clone(), diff, blobs }))
        })?;
        if noop {
            return Ok(KvWritten { version: 0, value: None, pos: rec.pos, hash: rec.hash, replayed: false });
        }
        if replayed && matches!(w, KvWrite::Incr { .. }) {
            // A retried incr answers the value it gave the first time: it is in that entry's diff.
            let e = self.entry(space, rec.pos)?;
            counter = e.as_ref().and_then(|e| e.diff.iter().find(|c| c.t == KV_TABLE)).and_then(|c| c.set.as_ref()).and_then(|s| {
                let b = B64.decode(s.get("b64")?.as_str()?).ok()?;
                core::str::from_utf8(&b).ok()?.parse().ok()
            });
        }
        let version = match w {
            KvWrite::Delete => 0,
            _ if replayed => self.kv_entry_version(space, rec.pos)?,
            _ => written,
        };
        Ok(KvWritten { version, value: counter, pos: rec.pos, hash: rec.hash, replayed })
    }
}

/// Most operations in one [`Guardian::kv_batch`] (the gateway's `KV_BATCH_MAX`).
pub const BATCH_MAX: usize = 128;

/// One key of [`Guardian::kv_import`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvImportItem {
    Put { key: String, value: Vec<u8>, version: u64, expires_at: Option<u64> },
    Delete { key: String },
}

impl KvImportItem {
    pub fn key(&self) -> &str {
        match self {
            KvImportItem::Put { key, .. } | KvImportItem::Delete { key } => key,
        }
    }
}

/// [`Guardian::kv_namespaces`]: the account's namespaces, and `vhigh` — no version this node gave
/// one of its keys (or carried over) is above it (where a move back to the gateway starts its
/// versions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvMoveInfo {
    pub namespaces: Vec<String>,
    pub vhigh: u64,
    /// [`FENCE_ROW`].
    pub fence: bool,
}

/// [`Guardian::kv_digest`]. spark-gw `kv_move` computes the same of the gateway's KV.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct KvDigest {
    pub keys: u64,
    /// key + value of every key (not the node's quota count, which adds [`ENTRY_OVERHEAD`]).
    pub bytes: u64,
    /// sha256 (hex) of, key after key in byte order: the key's length (u32 LE), the key, its
    /// version (u64 LE), its expiry (u64 LE unix s, 0: none), the sha256 hex of its value
    /// (64 ASCII bytes).
    pub hash: String,
}

/// Builds a [`KvDigest`]: keys in byte order.
#[derive(Default)]
pub struct DigestBuilder {
    h: sha2::Sha256,
    keys: u64,
    bytes: u64,
}

impl DigestBuilder {
    pub fn add(&mut self, key: &str, version: u64, expires_at: Option<u64>, size: u64, value_sha256_hex: &str) {
        use sha2::Digest as _;
        self.h.update((key.len() as u32).to_le_bytes());
        self.h.update(key.as_bytes());
        self.h.update(version.to_le_bytes());
        self.h.update(expires_at.unwrap_or(0).to_le_bytes());
        self.h.update(value_sha256_hex.as_bytes());
        self.keys += 1;
        self.bytes += key.len() as u64 + size;
    }
    pub fn finish(self) -> KvDigest {
        use sha2::Digest as _;
        let d = self.h.finalize();
        let mut hash = String::with_capacity(64);
        for b in d {
            hash.push_str(&format!("{b:02x}"));
        }
        KvDigest { keys: self.keys, bytes: self.bytes, hash }
    }
}

/// One operation of [`Guardian::kv_batch`]. `if_version`: the key's live version must be this one
/// (0: the key must not exist); a `Check` writes nothing, it only holds the batch to a version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvBatchOp {
    Put { key: String, value: Vec<u8>, ttl: Option<u64>, if_version: Option<u64> },
    Delete { key: String, if_version: Option<u64> },
    Check { key: String, if_version: u64 },
}

impl KvBatchOp {
    pub fn key(&self) -> &str {
        match self {
            KvBatchOp::Put { key, .. } | KvBatchOp::Delete { key, .. } | KvBatchOp::Check { key, .. } => key,
        }
    }
    fn if_version(&self) -> Option<u64> {
        match self {
            KvBatchOp::Put { if_version, .. } | KvBatchOp::Delete { if_version, .. } => *if_version,
            KvBatchOp::Check { if_version, .. } => Some(*if_version),
        }
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// All of `ops` or none (`env.KV.batch`): every condition is checked against the live versions
    /// and the quota under the space's lock, then everything is one journal entry (`batch`). The
    /// answer: the version each put got — the entry's position plus the version base, the same for
    /// every put of the batch (still never given twice to one key) — and 0 for a delete or a check. Nothing to
    /// write (only checks, deletes of absent keys): nothing is written.
    pub fn kv_batch(&self, account: u64, ns: &str, ops: &[KvBatchOp], by: &str, lim: &KvLimits) -> Result<Vec<u64>, ApiError> {
        check_ns(ns)?;
        if ops.is_empty() || ops.len() > BATCH_MAX {
            return Err(err(400, "KV_BAD_BATCH", format!("a batch is 1-{BATCH_MAX} operations")));
        }
        let mut args = Vec::with_capacity(ops.len());
        for (i, op) in ops.iter().enumerate() {
            check_key(ns, op.key())?;
            if ops[..i].iter().any(|o| o.key() == op.key()) {
                return Err(err(400, "KV_BAD_BATCH", "a key appears twice in the batch"));
            }
            args.push(match op {
                KvBatchOp::Put { key, value, ttl, if_version } => {
                    if value.len() > lim.value_max {
                        return Err(err(413, code::TOO_LARGE, format!("a value is at most {} bytes on this plan", lim.value_max)));
                    }
                    if ttl.is_some_and(|t| t < TTL_MIN) {
                        return Err(err(400, code::BAD_TTL, format!("a TTL is at least {TTL_MIN} s")));
                    }
                    json!({"op": "put", "key": key, "ttl": ttl, "if_version": if_version, "sha256": sha256_hex(value)})
                }
                KvBatchOp::Delete { key, if_version } => json!({"op": "delete", "key": key, "if_version": if_version}),
                KvBatchOp::Check { key, if_version } => json!({"op": "check", "key": key, "if_version": if_version}),
            });
        }
        let space = kv_space(account);
        self.kv_locked(&space, || {
            if !self.kv_ns_present(&space, ns)? {
                return Err(err(404, code::NS_NOT_FOUND, format!("no namespace {ns}: create it first")));
            }
            let now = self.now_secs();
            let mut versions = vec![0u64; ops.len()];
            self.commit(&space, |head| {
                let head = head.ok_or_else(|| ApiError::internal("journal_corrupt", "a KV space without genesis".into()))?;
                self.kv_fence_check(&space, lim)?;
                let pos = head.pos + 1;
                let version = pos + self.kv_vbase(&space)?;
                let before = self.kv_used(&space)?;
                let mut used = before;
                let mut diff = Vec::new();
                let mut blobs = Vec::new();
                for (i, op) in ops.iter().enumerate() {
                    let cur = self.kv_stored(&space, ns, op.key())?;
                    let have = cur.as_ref().filter(|s| s.live(now)).map(|s| s.version).unwrap_or(0);
                    if op.if_version().is_some_and(|want| want != have) {
                        return Err(err(409, code::VERSION_CONFLICT, "a version condition of the batch does not hold; nothing was written"));
                    }
                    let old_cost = cur.as_ref().map(|s| cost(op.key(), s.size)).unwrap_or(0);
                    match op {
                        KvBatchOp::Put { key, value, ttl, .. } => {
                            used = used.saturating_sub(old_cost) + cost(key, value.len() as u64);
                            diff.push(key_row(ns, key, pos, version, ttl.map(|t| now + t), value, &mut blobs));
                            versions[i] = version;
                        }
                        KvBatchOp::Delete { key, .. } if cur.is_some() => {
                            used = used.saturating_sub(old_cost);
                            diff.push(Change::del(KV_TABLE, &row_id(ns, key)));
                        }
                        KvBatchOp::Delete { .. } | KvBatchOp::Check { .. } => {}
                    }
                }
                if diff.is_empty() {
                    return Ok(Step::Reply(crate::engine::IdRecord { fp: String::new(), pos: head.pos, hash: head.hash.clone() }));
                }
                if used > lim.bytes && used > before {
                    return Err(err(429, code::QUOTA, format!("the account's KV is over {} bytes", lim.bytes)));
                }
                diff.push(usage_row(used));
                Ok(Step::Write(Draft { id: String::new(), by: by.into(), op: "batch".into(), args: json!({"ns": ns, "ops": args.clone()}), diff, blobs }))
            })?;
            Ok(versions)
        })
    }

    /// The account's namespaces (not the node's own, [`RESERVED_NS`]) and [`KvMoveInfo::vhigh`].
    pub fn kv_namespaces(&self, account: u64) -> Result<KvMoveInfo, ApiError> {
        let space = kv_space(account);
        self.kv_locked(&space, || {
            let Some((head, _)) = self.settle(&space)? else { return Ok(KvMoveInfo { namespaces: vec![], vhigh: 0, fence: false }) };
            let namespaces = self.table_rows(&space, NS_TABLE)?.into_iter().map(|(n, _)| n).filter(|n| !is_reserved_ns(n)).collect();
            let top = self.kv_top_version(&space)?;
            let vbase = self.kv_vbase(&space)?;
            Ok(KvMoveInfo { namespaces, vhigh: (head.pos + vbase).max(top).max(vbase), fence: self.kv_fence_on(&space)? })
        })
    }

    /// The highest version a key of the account holds (0: none), a page of rows at a time.
    fn kv_top_version(&self, space: &str) -> Result<u64, ApiError> {
        let mut top = 0;
        self.table_walk(space, KV_TABLE, |_, r| {
            top = top.max(r.get("v").and_then(Value::as_u64).unwrap_or(0));
            Ok(())
        })?;
        Ok(top)
    }

    /// Keys carried over from another KV as they are there (docs/KV_MIGRATION.md): each `Put`
    /// keeps its value, its version and its absolute expiry; a `Delete` drops the key. One journal
    /// entry (`import`), all or nothing. Neither the plan's quota nor its namespace limit applies —
    /// the data was taken under the plan where it was; the account's bytes are counted the node's
    /// way (key + value + [`ENTRY_OVERHEAD`]). The namespace is created if it is not there. A key
    /// whose expiry has passed is dropped, not written. `floor`: every version this node gives the
    /// account from now on is above it ([`VBASE_ROW`]). Only the gateway, over the data link,
    /// reaches this; an app never does. Answers how many keys were written and dropped.
    pub fn kv_import(&self, account: u64, ns: &str, items: &[KvImportItem], floor: Option<u64>, by: &str) -> Result<(u64, u64), ApiError> {
        check_ns(ns)?;
        if is_reserved_ns(ns) {
            return Err(err(400, code::BAD_NS, "a namespace of the node"));
        }
        let mut args = Vec::with_capacity(items.len());
        for (i, it) in items.iter().enumerate() {
            check_key(ns, it.key())?;
            if items[..i].iter().any(|o| o.key() == it.key()) {
                return Err(err(400, "KV_BAD_BATCH", "a key appears twice in the import"));
            }
            args.push(match it {
                KvImportItem::Put { key, value, version, expires_at } => {
                    if *version == 0 {
                        return Err(err(400, "KV_BAD_VERSION", "an imported key has a version"));
                    }
                    json!({"key": key, "version": version, "exp": expires_at, "sha256": sha256_hex(value)})
                }
                KvImportItem::Delete { key } => json!({"key": key, "delete": true}),
            });
        }
        // A move fills the node only so far (review 11.11, HIGH-1): past [`IMPORT_FILL_MAX`] of
        // the node's ceiling the move is refused — the account stays on the gateway — and the
        // room left is for the writes of the apps already here. Deletes still go.
        if items.iter().any(|i| matches!(i, KvImportItem::Put { .. })) {
            if let Some(f) = self.store.fill().filter(|f| f.permille() >= IMPORT_FILL_MAX) {
                return Err(ApiError::new(507, "storage_full", format!("the node's data is at {}‰ of its ceiling; KV is moved here only below {}‰", f.permille(), IMPORT_FILL_MAX)));
            }
        }
        let space = kv_space(account);
        self.kv_locked(&space, || {
            self.kv_ensure(&space)?;
            let now = self.now_secs();
            let (mut put, mut dropped) = (0u64, 0u64);
            self.commit(&space, |head| {
                let head = head.ok_or_else(|| ApiError::internal("journal_corrupt", "a KV space without genesis".into()))?;
                let pos = head.pos + 1;
                let mut used = self.kv_used(&space)?;
                let mut diff = Vec::new();
                let mut blobs = Vec::new();
                (put, dropped) = (0, 0);
                if !items.is_empty() && !self.kv_ns_exists(&space, ns)? {
                    diff.push(Change::set(NS_TABLE, ns, Map::new()));
                }
                for it in items {
                    let cur = self.kv_stored(&space, ns, it.key())?;
                    let old_cost = cur.as_ref().map(|s| cost(it.key(), s.size)).unwrap_or(0);
                    match it {
                        KvImportItem::Put { key, value, version, expires_at } if expires_at.is_none_or(|t| t > now) => {
                            used = used.saturating_sub(old_cost) + cost(key, value.len() as u64);
                            diff.push(key_row(ns, key, pos, *version, *expires_at, value, &mut blobs));
                            put += 1;
                        }
                        _ if cur.is_some() => {
                            used = used.saturating_sub(old_cost);
                            diff.push(Change::del(KV_TABLE, &row_id(ns, it.key())));
                            dropped += 1;
                        }
                        _ => {}
                    }
                }
                if let Some(f) = floor.filter(|&f| f > 0) {
                    if f > self.kv_vbase(&space)? {
                        diff.push(vbase_row(f));
                    }
                }
                if diff.is_empty() {
                    return Ok(Step::Reply(crate::engine::IdRecord { fp: String::new(), pos: head.pos, hash: head.hash.clone() }));
                }
                diff.push(usage_row(used));
                Ok(Step::Write(Draft { id: String::new(), by: by.into(), op: "import".into(), args: json!({"ns": ns, "floor": floor, "items": args.clone()}), diff, blobs }))
            })?;
            Ok((put, dropped))
        })
    }

    /// The gateway's marks on the account's KV for a move (docs/KV_MIGRATION.md), one journal
    /// entry (`mark`) if anything changes: `fence` sets or clears [`FENCE_ROW`]; `floor` raises
    /// [`VBASE_ROW`] (never lowers it). Sent again by the gateway whenever its data link comes up,
    /// so a node brought back from a copy that lacks them gets them again. Answers the fence and
    /// the version base as they are now.
    pub fn kv_mark(&self, account: u64, fence: Option<bool>, floor: Option<u64>, by: &str) -> Result<(bool, u64), ApiError> {
        let space = kv_space(account);
        self.kv_locked(&space, || {
            self.kv_ensure(&space)?;
            let (mut on, mut base) = (false, 0);
            self.commit(&space, |head| {
                let head = head.ok_or_else(|| ApiError::internal("journal_corrupt", "a KV space without genesis".into()))?;
                (on, base) = (self.kv_fence_on(&space)?, self.kv_vbase(&space)?);
                let mut diff = Vec::new();
                if let Some(f) = fence.filter(|&f| f != on) {
                    diff.push(fence_row(f));
                    on = f;
                }
                if let Some(f) = floor.filter(|&f| f > base) {
                    diff.push(vbase_row(f));
                    base = f;
                }
                if diff.is_empty() {
                    return Ok(Step::Reply(crate::engine::IdRecord { fp: String::new(), pos: head.pos, hash: head.hash.clone() }));
                }
                Ok(Step::Write(Draft { id: String::new(), by: by.into(), op: "mark".into(), args: json!({"fence": fence, "floor": floor}), diff, blobs: vec![] }))
            })?;
            Ok((on, base))
        })
    }

    /// What a namespace holds, to compare with the KV it was copied from (migration
    /// verification): the keys live after `at` (unix s; a key with no expiry, or one later than `at`),
    /// their count, bytes (key + value) and [`KvDigest::hash`]. A value kept outside its row is read
    /// and hashed, up to [`DIGEST_READ_MAX`] bytes of them; past that, by the hash its row keeps.
    pub fn kv_digest(&self, account: u64, ns: &str, at: u64) -> Result<KvDigest, ApiError> {
        check_ns(ns)?;
        let space = kv_space(account);
        self.kv_locked(&space, || {
            if self.meta(&space)?.is_none() {
                return Ok(DigestBuilder::default().finish());
            }
            self.settle(&space)?;
            self.digest_of(&space, ns, at, &mut 0)
        })
    }

    /// [`Guardian::kv_digest`] of every namespace of the account (not the node's own) with
    /// [`KvMoveInfo`] — what the switch of a move asks the node, in one request
    /// (migration verification). The budget of values read is for all of them together.
    pub fn kv_digests(&self, account: u64, at: u64) -> Result<(BTreeMap<String, KvDigest>, KvMoveInfo), ApiError> {
        let space = kv_space(account);
        self.kv_locked(&space, || {
            let Some((head, _)) = self.settle(&space)? else { return Ok((BTreeMap::new(), KvMoveInfo { namespaces: vec![], vhigh: 0, fence: false })) };
            let namespaces: Vec<String> = self.table_rows(&space, NS_TABLE)?.into_iter().map(|(n, _)| n).filter(|n| !is_reserved_ns(n)).collect();
            // The namespaces keys are in (a key may be in one without its row) and the highest
            // version, in one walk of the rows.
            let mut all: BTreeMap<String, ()> = namespaces.iter().map(|n| (n.clone(), ())).collect();
            let mut top = 0;
            self.table_walk(&space, KV_TABLE, |_, r| {
                top = top.max(r.get("v").and_then(Value::as_u64).unwrap_or(0));
                if let Some(ns) = r.get("ns").and_then(Value::as_str).filter(|n| !is_reserved_ns(n) && !all.contains_key(*n)) {
                    all.insert(ns.to_string(), ());
                }
                Ok(())
            })?;
            let vbase = self.kv_vbase(&space)?;
            let mut read = 0u64;
            let mut out = BTreeMap::new();
            for ns in all.into_keys() {
                let d = self.digest_of(&space, &ns, at, &mut read)?;
                out.insert(ns, d);
            }
            Ok((out, KvMoveInfo { namespaces, vhigh: (head.pos + vbase).max(top).max(vbase), fence: self.kv_fence_on(&space)? }))
        })
    }

    /// The digest of the keys of `ns` live after `at`, in key order; `read`: the bytes of values
    /// kept outside their rows read so far (against [`DIGEST_READ_MAX`]). The rows are not in key
    /// order (kept by a hash of the key): each walk of the table ([`Guardian::table_walk`]) takes
    /// the smallest keys after the last one hashed, as many as fit in [`DIGEST_CHUNK_BYTES`] —
    /// a chunk of keys and a page of rows in the heap, never the whole table. Called under the
    /// space's lock.
    fn digest_of(&self, space: &str, ns: &str, at: u64, read: &mut u64) -> Result<KvDigest, ApiError> {
        let mut d = DigestBuilder::default();
        let mut after: Option<String> = None;
        loop {
            let mut chunk: BTreeMap<String, Stored> = BTreeMap::new();
            let (mut bytes, mut cut) = (0usize, false);
            self.table_walk(space, KV_TABLE, |_, r| {
                if r.get("ns").and_then(Value::as_str) != Some(ns) {
                    return Ok(());
                }
                let Some(mut s) = Stored::from_row(&r) else { return Ok(()) };
                if s.expires_at.is_some_and(|t| t <= at) || after.as_ref().is_some_and(|a| s.key <= *a) {
                    return Ok(());
                }
                if cut && chunk.last_key_value().is_some_and(|(k, _)| *k < s.key) {
                    return Ok(());
                }
                // A value in the row is hashed now: the chunk keeps its hash, not the value.
                if let Some(b) = s.b64.take() {
                    s.h = Some(sha256_hex(&B64.decode(b).unwrap_or_default()));
                    s.blob = None;
                }
                bytes += chunk_cost(&s);
                chunk.insert(s.key.clone(), s);
                while bytes > DIGEST_CHUNK_BYTES && chunk.len() > 1 {
                    let (_, s) = chunk.pop_last().expect("more than one");
                    bytes -= chunk_cost(&s);
                    cut = true;
                }
                Ok(())
            })?;
            for s in chunk.values() {
                let h = match (&s.h, s.blob) {
                    // in the row (hashed above); or outside it, past the budget: the hash it keeps
                    (Some(h), None) => h.clone(),
                    (Some(h), Some(_)) if *read + s.size > DIGEST_READ_MAX => h.clone(),
                    // outside the row, in the budget: the bytes themselves are compared
                    _ => {
                        *read += s.size;
                        sha256_hex(&self.kv_value(space, s)?)
                    }
                };
                d.add(&s.key, s.version, s.expires_at, s.size, &h);
            }
            match chunk.into_keys().next_back() {
                Some(last) if cut => after = Some(last),
                _ => return Ok(d.finish()),
            }
        }
    }

    /// `/internal/kv/...` — the KV service's contract as the gateway reads it (spark-gw
    /// `kv_http/wire.rs`), for an `account` the caller has already vouched for: host N behind its
    /// service token (`uno_guardian::internal`), the guardian PD behind the broker's authenticated
    /// line (`uno-guardian-link`). `by` goes into the journal; `lim` is the plan's.
    ///
    /// Beyond the service's contract: `POST /internal/kv/{ns}` `{"ops": [{op: put|delete|check,
    /// key, value_b64?, ttl?, if_version?}]}` → `{"versions": [..]}`, all or nothing
    /// ([`Guardian::kv_batch`]; the KV service has no batch, `HttpKv` never sends it).
    pub fn kv_http(&self, req: &Request, account: u64, by: &str, lim: &KvLimits) -> Response {
        let rest = req.path.strip_prefix(KV_PATH).unwrap_or("");
        let segs: Vec<String> = rest.split('/').skip(1).map(pct_decode).collect();
        let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let q = query_pairs(&req.query);
        let param = |k: &str| q.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str());
        let body_json = || serde_json::from_slice::<Value>(&req.body).ok();
        // Every POST body here is JSON: bounded before a `Value` of it is built.
        if req.method == "POST" && !crate::api::json_fits(&req.body) {
            return kv_error(413, code::TOO_LARGE);
        }
        let r = match (req.method.as_str(), segs.as_slice()) {
            ("POST", []) if param("mark").is_some() => {
                let Some(v) = body_json() else { return kv_error(400, "KV_BAD_BODY") };
                let (fence, floor) = (v.get("fence").and_then(Value::as_bool), v.get("floor").and_then(Value::as_u64));
                self.kv_mark(account, fence, floor, by).map(|(on, base)| Response::json(200, &json!({"fence": on, "vbase": base})))
            }
            ("POST", []) => {
                let Some(name) = body_json().and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string)) else { return kv_error(400, "KV_BAD_BODY") };
                self.kv_create_ns(account, &name, by, lim).map(|created| Response::json(if created { 201 } else { 200 }, &json!({"name": name, "created": created})))
            }
            // A move of the account's KV (docs/KV_MIGRATION.md): the gateway carries keys over
            // with their versions and expiries, and asks what a namespace holds to compare.
            ("POST", [ns]) if param("import").is_some() => match body_json().as_ref().and_then(import_items) {
                Some((items, floor)) => self.kv_import(account, ns, &items, floor, by).map(|(put, dropped)| Response::json(200, &json!({"put": put, "dropped": dropped}))),
                None => return kv_error(400, "KV_BAD_BODY"),
            },
            ("GET", []) if param("digests").is_some() => {
                let Some(at) = param("at").and_then(|a| a.parse::<u64>().ok()) else { return kv_error(400, "KV_BAD_BODY") };
                self.kv_digests(account, at).map(|(d, i)| {
                    let d: Map<String, Value> = d.into_iter().map(|(n, d)| (n, json!({"keys": d.keys, "bytes": d.bytes, "hash": d.hash}))).collect();
                    Response::json(200, &json!({"digests": d, "namespaces": i.namespaces, "vhigh": i.vhigh, "fence": i.fence}))
                })
            }
            ("GET", [ns]) if param("digest").is_some() => {
                let Some(at) = param("at").and_then(|a| a.parse::<u64>().ok()) else { return kv_error(400, "KV_BAD_BODY") };
                self.kv_digest(account, ns, at).map(|d| Response::json(200, &json!({"keys": d.keys, "bytes": d.bytes, "hash": d.hash})))
            }
            ("GET", []) => self.kv_namespaces(account).map(|i| Response::json(200, &json!({"namespaces": i.namespaces, "vhigh": i.vhigh, "fence": i.fence}))),
            ("POST", [ns]) => match body_json().as_ref().and_then(batch_ops) {
                Some(ops) => self.kv_batch(account, ns, &ops, by, lim).map(|v| Response::json(200, &json!({"versions": v}))),
                None => return kv_error(400, "KV_BAD_BODY"),
            },
            ("GET", [ns]) => {
                let limit = param("limit").and_then(|l| l.parse::<usize>().ok()).unwrap_or(100);
                self.kv_list(account, ns, param("prefix").unwrap_or(""), param("cursor"), limit).map(|(keys, cursor)| {
                    let keys: Vec<Value> = keys.into_iter().map(|k| json!({"key": k.key, "version": k.version, "expires_at": k.expires_at.map(crate::time::rfc3339), "size": k.size})).collect();
                    Response::json(200, &json!({"keys": keys, "cursor": cursor}))
                })
            }
            ("GET", [ns, key]) => self.kv_get(account, ns, key).map(|v| match v {
                Some(v) => Response {
                    status: 200,
                    headers: vec![
                        ("content-type".into(), "application/octet-stream".into()),
                        (VERSION_HEADER.into(), v.version.to_string()),
                        // the move of an account (KV_MIGRATION.md) reads a key whole in one request
                        (EXPIRES_HEADER.into(), v.expires_at.unwrap_or(0).to_string()),
                    ],
                    body: v.value,
                },
                None => kv_error(404, code::KEY_NOT_FOUND),
            }),
            ("DELETE", [ns, key]) => self.kv_write(account, ns, key, KvWrite::Delete, "", by, lim).map(|_| Response { status: 204, headers: vec![], body: vec![] }),
            ("PUT", [ns, key]) => {
                let num = |k: &str| param(k).map(|v| v.parse::<u64>());
                let ttl = match num("ttl") {
                    None => None,
                    Some(Ok(t)) => Some(t),
                    Some(Err(_)) => return kv_error(400, code::BAD_TTL),
                };
                let if_version = match num("if_version") {
                    None => None,
                    Some(Ok(v)) => Some(v),
                    Some(Err(_)) => return kv_error(400, "KV_BAD_VERSION"),
                };
                self.kv_write(account, ns, key, KvWrite::Put { value: &req.body, ttl, if_version }, "", by, lim).map(|w| Response::json(200, &json!({"version": w.version})))
            }
            ("POST", [ns, key, "incr"]) => {
                let Some(delta) = body_json().and_then(|v| v.get("delta").and_then(Value::as_i64)) else { return kv_error(400, "KV_BAD_BODY") };
                self.kv_write(account, ns, key, KvWrite::Incr { delta }, "", by, lim).map(|w| Response::json(200, &json!({"value": w.value, "version": w.version})))
            }
            _ => return Response { status: 404, headers: vec![("content-type".into(), "text/plain".into())], body: b"404 page not found".to_vec() },
        };
        r.unwrap_or_else(|e| e.response())
    }
}

/// Where the KV contract is served (`spark-gw` `kv_http::wire::PREFIX`).
pub const KV_PATH: &str = "/internal/kv";
/// The version of a read value (`spark-gw` `wire::VERSION_HEADER`; header names are case-blind).
pub const VERSION_HEADER: &str = "x-kv-version";
/// The absolute expiry of a read value, unix seconds (`0`: none).
pub const EXPIRES_HEADER: &str = "x-kv-expires-at";

fn kv_error(status: u16, code: &str) -> Response {
    Response::json(status, &json!({"error": code, "message": code}))
}

fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|x| !x.is_empty()).map(|kv| kv.split_once('=').unwrap_or((kv, ""))).map(|(k, v)| (pct_decode(k), pct_decode(v))).collect()
}

/// `{"floor"?, "items": [{key, value_b64, version, exp?} | {key, delete: true}]}` of an import.
fn import_items(v: &Value) -> Option<(Vec<KvImportItem>, Option<u64>)> {
    let floor = match v.get("floor") {
        None | Some(Value::Null) => None,
        Some(f) => Some(f.as_u64()?),
    };
    let mut out = Vec::new();
    for o in v.get("items")?.as_array()? {
        let key = o.get("key")?.as_str()?.to_string();
        if o.get("delete").and_then(Value::as_bool) == Some(true) {
            out.push(KvImportItem::Delete { key });
            continue;
        }
        let value = B64.decode(o.get("value_b64")?.as_str()?).ok()?;
        let expires_at = match o.get("exp") {
            None | Some(Value::Null) => None,
            Some(x) => Some(x.as_u64()?),
        };
        out.push(KvImportItem::Put { key, value, version: o.get("version")?.as_u64()?, expires_at });
    }
    Some((out, floor))
}

/// `{"ops": [..]}` of a batch; `None` if it does not read (a missing key, a value that is not base64).
fn batch_ops(v: &Value) -> Option<Vec<KvBatchOp>> {
    let mut out = Vec::new();
    for o in v.get("ops")?.as_array()? {
        let key = o.get("key")?.as_str()?.to_string();
        let ver = |k: &str| -> Option<Option<u64>> {
            match o.get(k) {
                None | Some(Value::Null) => Some(None),
                Some(x) => x.as_u64().map(Some),
            }
        };
        out.push(match o.get("op")?.as_str()? {
            "put" => {
                let value = match (o.get("value_b64"), o.get("value")) {
                    (Some(Value::String(b)), None) => B64.decode(b).ok()?,
                    (None, Some(Value::String(s))) => s.as_bytes().to_vec(),
                    _ => return None,
                };
                KvBatchOp::Put { key, value, ttl: ver("ttl")?, if_version: ver("if_version")? }
            }
            "delete" => KvBatchOp::Delete { key, if_version: ver("if_version")? },
            "check" => KvBatchOp::Check { key, if_version: ver("if_version")?? },
            _ => return None,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip() {
        for k in ["a", "p/4", "ключ", ""] {
            assert_eq!(cursor_key(&cursor_of(k)).as_deref(), Some(k));
        }
        assert_eq!(cursor_key("c1.4"), None);
        assert_eq!(cursor_key("x"), None);
        assert_eq!(cursor_key("c1.zz"), None);
    }

    #[test]
    fn spaces_and_rows() {
        assert!(is_kv_space("kv:7"));
        assert!(!is_kv_space("kv:0") && !is_kv_space("kv:x") && !is_kv_space("bank:main"));
        assert_eq!(row_id("a", "b/c").len(), 64);
        assert_ne!(row_id("a", "bc"), row_id("ab", "c"), "ns and key are separated (a namespace has no \\0)");
    }
}
