// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Moving an account's env.KV between the gateway's KV and the node's, with the apps running
//! (GAPS D1b, docs/KV_MIGRATION.md).
//!
//! [`MovingKv`] is the `Kv` the gateway's apps see while accounts move: every account has a home
//! (the gateway's KV, `SPARK_KV_FROM`, or the node's guardian, `LinkKv`) and its reads and writes go
//! there. A move of one account ([`MovingKv::move_account`]):
//!
//! 1. **tracking** — from now on every write of the account, once done at its home, names its keys
//!    in the move's dirty set; writes already under way are waited for;
//! 2. **copy** — namespace by namespace, the keys of both sides are listed in key order and merged:
//!    a key the other side lacks, or holds at another version or expiry, is read from home and
//!    carried over with its version and absolute expiry (`import`, one journal entry a batch on the
//!    node); a key only the other side has is dropped there. Versions are carried, so «same version
//!    and expiry» is «same value»: a move cut short (a restart, an error) starts again with this
//!    pass, and it copies only what is not there yet;
//! 3. **catch-up** — the keys written meanwhile (the dirty set) are copied again, a few rounds,
//!    until few are left;
//! 4. **switch** — the account's writes wait (reads go on, at home), the last dirty keys are
//!    copied, both sides are compared namespace by namespace (count, bytes, a hash of every key,
//!    version, expiry and value), the other side's versions are lifted above every version home
//!    ever gave (`floor`), and the account's home becomes the other side. The waiting writes go
//!    there. A comparison that does not hold, or a switch longer than `pause_max`: the writes are let
//!    go at home and the move tries again from 2, `attempts` times, then gives up (home unchanged).
//!
//! The same move the other way is the rollback (node → gateway). What was copied stays on the side
//! the account left (frozen: nothing writes it any more), so a move back copies only what changed.

use crate::backends::{Kv, KvOp, KvQuota, ListedKey, R};
use serde_json::{Value, json};
use spark_proto::ErrCode;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A key as it is stored: value, version, absolute expiry (unix s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvRecord {
    pub key: String,
    pub value: Vec<u8>,
    pub version: u64,
    pub expires_at: Option<u64>,
}

/// One key of an import: carried over as it is, or dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvItem {
    Put(KvRecord),
    Delete(String),
}

impl KvItem {
    pub fn key(&self) -> &str {
        match self {
            KvItem::Put(r) => &r.key,
            KvItem::Delete(k) => k,
        }
    }
    /// Bytes this item takes in an import's JSON at most (a key's character escaped as `\u00XX`).
    fn wire_len(&self) -> usize {
        match self {
            KvItem::Put(r) => r.key.len() * 6 + r.value.len().div_ceil(3) * 4 + 96,
            KvItem::Delete(k) => k.len() * 6 + 32,
        }
    }
}

/// What a namespace holds (`uno_guardian_core::kv::KvDigest`, the same computation): the keys
/// live after a moment, their count, bytes (key + value) and a hash of every key, its version, its
/// expiry and its value.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NsDigest {
    pub keys: u64,
    pub bytes: u64,
    pub hash: String,
}

/// Builds an [`NsDigest`]; keys in byte order. sha256 of, key after key: the key's length (u32 LE),
/// the key, its version (u64 LE), its expiry (u64 LE, 0: none), the sha256 hex of its value.
#[derive(Default)]
pub struct DigestBuilder {
    h: sha2::Sha256,
    keys: u64,
    bytes: u64,
}

impl DigestBuilder {
    pub fn add(&mut self, key: &str, version: u64, expires_at: Option<u64>, value: &[u8]) {
        use sha2::Digest as _;
        self.h.update((key.len() as u32).to_le_bytes());
        self.h.update(key.as_bytes());
        self.h.update(version.to_le_bytes());
        self.h.update(expires_at.unwrap_or(0).to_le_bytes());
        self.h.update(hex(&sha2::Sha256::digest(value)).as_bytes());
        self.keys += 1;
        self.bytes += (key.len() + value.len()) as u64;
    }
    pub fn finish(self) -> NsDigest {
        use sha2::Digest as _;
        NsDigest { keys: self.keys, bytes: self.bytes, hash: hex(&self.h.finalize()) }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Keys live after `at` (unix s): no expiry, or a later one.
pub fn live_after(expires_at: Option<u64>, at: u64) -> bool {
    expires_at.is_none_or(|t| t > at)
}

/// [`KvStore::record`] of any KV: a list of the key and a read, which must agree on the version.
pub fn record_by_list<K: Kv + ?Sized>(kv: &K, account: u64, ns: &str, key: &str) -> R<Option<KvRecord>> {
    for _ in 0..4 {
        let (keys, _) = kv.list(account, ns, key, None, 1)?;
        let Some(l) = keys.into_iter().next().filter(|l| l.key == key) else { return Ok(None) };
        match kv.get(account, ns, key)? {
            None => return Ok(None),
            Some((value, version)) if version == l.version => return Ok(Some(KvRecord { key: key.to_string(), value, version, expires_at: l.expires_at })),
            Some(_) => continue,
        }
    }
    Err(ErrCode::Conflict)
}

/// [`KvStore::digests`]: what each namespace holds, and no version above `vhigh`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Digests {
    pub namespaces: BTreeMap<String, NsDigest>,
    pub vhigh: u64,
}

/// A KV an account's keys move out of and into.
pub trait KvStore: Kv {
    /// The account's namespaces that hold or held keys.
    fn namespaces(&self, account: u64) -> R<Vec<String>>;
    /// No version this KV gave a key of the account (or carried over) is above it.
    fn version_high(&self, account: u64) -> R<u64>;
    /// Keys carried over as they are, all or nothing; `floor`: every version given to the account
    /// from now on is above it. Neither the plan's quota nor its value maximum applies (the data
    /// was taken under the plan where it was).
    fn import(&self, account: u64, ns: &str, items: &[KvItem], floor: Option<u64>) -> R<()>;
    /// The node's marks on the account's KV (`uno_guardian_core::kv::Guardian::kv_mark`): `fence`
    /// on: the node's own route (its HTTPS entry) gets no KV of the account — set when a move starts,
    /// either way, cleared once the node is the account's home; `floor`: every version given from
    /// now on is above it. A KV without a node-local route has no fence; its floor is an import of
    /// nothing.
    fn mark(&self, account: u64, _fence: Option<bool>, floor: Option<u64>) -> R<()> {
        match floor {
            Some(f) => self.import(account, "default", &[], Some(f)),
            None => Ok(()),
        }
    }
    /// What this KV holds of the account is on disk before the account's home says it is here.
    fn sync(&self, _account: u64) -> R<()> {
        Ok(())
    }
    /// The connection to this KV: another number once it came up again (0: down). The marks are
    /// sent again for each new one — a node brought back from a copy that lacks them. A KV with no
    /// connection: always the same one (1).
    fn epoch(&self) -> u64 {
        1
    }
    /// Whether the account has any key here (a move of nothing is no move).
    fn holds(&self, account: u64) -> R<bool> {
        Ok(!self.namespaces(account)?.is_empty())
    }
    /// The accounts that hold keys here, if this KV knows them.
    fn accounts(&self) -> Vec<u64> {
        Vec::new()
    }
    /// A key with its expiry. By a list of the key and a read, which must agree on the version
    /// (`Conflict` if it keeps changing).
    fn record(&self, account: u64, ns: &str, key: &str) -> R<Option<KvRecord>> {
        record_by_list(self, account, ns, key)
    }
    /// Keys of one namespace with their expiry, as [`KvStore::record`] each (a KV over a network:
    /// several in flight at once).
    fn records(&self, account: u64, ns: &str, keys: &[String]) -> Vec<R<Option<KvRecord>>> {
        keys.iter().map(|k| self.record(account, ns, k)).collect()
    }
    /// [`NsDigest`] of every namespace of the account and [`KvStore::version_high`] — what the
    /// switch compares, at one moment (a KV over a network: in one request).
    fn digests(&self, account: u64, at: u64) -> R<Digests> {
        let mut namespaces = BTreeMap::new();
        for ns in self.namespaces(account)? {
            let d = self.digest(account, &ns, at)?;
            namespaces.insert(ns, d);
        }
        Ok(Digests { namespaces, vhigh: self.version_high(account)? })
    }
    /// [`NsDigest`] of the keys of `ns` live after `at`.
    fn digest(&self, account: u64, ns: &str, at: u64) -> R<NsDigest> {
        let mut d = DigestBuilder::default();
        let mut p = Pager::new(self, account, ns);
        while let Some(l) = p.next()? {
            if !live_after(l.expires_at, at) {
                continue;
            }
            match self.record(account, ns, &l.key)? {
                Some(r) => d.add(&r.key, r.version, r.expires_at, &r.value),
                None => continue,
            }
        }
        Ok(d.finish())
    }
}

/// The keys of a namespace in order, a page at a time.
struct Pager<'a, K: ?Sized> {
    kv: &'a K,
    account: u64,
    ns: &'a str,
    buf: VecDeque<ListedKey>,
    cursor: Option<String>,
    done: bool,
}

impl<'a, K: Kv + ?Sized> Pager<'a, K> {
    fn new(kv: &'a K, account: u64, ns: &'a str) -> Self {
        Pager { kv, account, ns, buf: VecDeque::new(), cursor: None, done: false }
    }
    fn fill(&mut self) -> R<()> {
        while self.buf.is_empty() && !self.done {
            let (keys, next) = self.kv.list(self.account, self.ns, "", self.cursor.as_deref(), 1000)?;
            self.buf.extend(keys);
            self.done = next.is_none();
            self.cursor = next;
        }
        Ok(())
    }
    fn peek(&mut self) -> R<Option<&ListedKey>> {
        self.fill()?;
        Ok(self.buf.front())
    }
    fn next(&mut self) -> R<Option<ListedKey>> {
        self.fill()?;
        Ok(self.buf.pop_front())
    }
}

/// Most keys in one import (the batch bound of the node: `KV_BATCH_MAX`).
pub const IMPORT_ITEMS_MAX: usize = crate::backends::KV_BATCH_MAX;
/// An import's JSON at most: what the node gathers for a batch (base64 of its largest value +
/// 64 KiB, `data_link::PARTS_REQ_MAX`), less room for the wrapping. One 1 MiB value fits, with
/// small keys beside it.
pub const IMPORT_BODY_MAX: usize = crate::data_link::PARTS_REQ_MAX - (8 << 10);

/// Imports of one namespace, filled up to [`IMPORT_ITEMS_MAX`] / [`IMPORT_BODY_MAX`].
struct Packer<'a> {
    to: &'a dyn KvStore,
    account: u64,
    ns: String,
    items: Vec<KvItem>,
    len: usize,
    sent: Counts,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub put: u64,
    pub dropped: u64,
    pub bytes: u64,
    pub imports: u64,
    /// Of the copy (not the catch-up): keys the destination had that differ from the source's
    /// (`replaced`) or that the source does not have (`removed`, among `dropped`).
    pub replaced: u64,
    pub removed: u64,
}

impl<'a> Packer<'a> {
    fn new(to: &'a dyn KvStore, account: u64, ns: &str) -> Self {
        Packer { to, account, ns: ns.to_string(), items: Vec::new(), len: 0, sent: Counts::default() }
    }
    fn push(&mut self, it: KvItem) -> R<()> {
        let l = it.wire_len();
        if !self.items.is_empty() && (self.items.len() >= IMPORT_ITEMS_MAX || self.len + l > IMPORT_BODY_MAX) {
            self.flush()?;
        }
        self.len += l;
        self.items.push(it);
        Ok(())
    }
    fn flush(&mut self) -> R<()> {
        let items = std::mem::take(&mut self.items);
        self.len = 0;
        if !items.is_empty() {
            self.send(&items)?;
        }
        Ok(())
    }
    /// A batch the node finds too large (its journal's entry, the data link without parts) goes
    /// again in halves; one key that never fits is the move's end.
    fn send(&mut self, items: &[KvItem]) -> R<()> {
        match self.to.import(self.account, &self.ns, items, None) {
            Ok(()) => {
                self.sent.imports += 1;
                for i in items {
                    match i {
                        KvItem::Put(r) => {
                            self.sent.put += 1;
                            self.sent.bytes += (r.key.len() + r.value.len()) as u64;
                        }
                        KvItem::Delete(_) => self.sent.dropped += 1,
                    }
                }
                Ok(())
            }
            Err(ErrCode::TooLarge) if items.len() > 1 => {
                let (a, b) = items.split_at(items.len() / 2);
                self.send(a)?;
                self.send(b)
            }
            Err(e) => Err(e),
        }
    }
}

/// Where an account's KV lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    Gateway,
    Node,
}

impl Home {
    pub fn name(self) -> &'static str {
        match self {
            Home::Gateway => "gateway",
            Home::Node => "node",
        }
    }
    fn parse(s: &str) -> Option<Home> {
        match s {
            "gateway" => Some(Home::Gateway),
            "node" => Some(Home::Node),
            _ => None,
        }
    }
}

/// Which accounts should live where (`SPARK_KV_MOVE`, `SPARK_KV_MOVE_BACK`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MovePlan {
    /// Every account to the node (`SPARK_KV_MOVE=all`), or only these.
    pub all: bool,
    pub to_node: BTreeSet<u64>,
    /// Back to the gateway (wins over the two above).
    pub to_gateway: BTreeSet<u64>,
}

impl MovePlan {
    /// `all`, `none` or a list of account numbers (`,` or spaces).
    pub fn parse(moving: &str, back: &str) -> Result<MovePlan, String> {
        let list = |s: &str, what: &str| -> Result<BTreeSet<u64>, String> {
            s.split([',', ' ']).filter(|x| !x.is_empty()).map(|x| x.parse::<u64>().ok().filter(|&a| a > 0).ok_or(format!("{what}: {x:?} is not an account number"))).collect()
        };
        let m = moving.trim();
        let (all, to_node) = match m {
            "all" => (true, BTreeSet::new()),
            "" | "none" => (false, BTreeSet::new()),
            _ => (false, list(m, "SPARK_KV_MOVE")?),
        };
        Ok(MovePlan { all, to_node, to_gateway: list(back, "SPARK_KV_MOVE_BACK")? })
    }
    /// Where the plan wants the account (`None`: wherever it is).
    pub fn wants(&self, account: u64) -> Option<Home> {
        if self.to_gateway.contains(&account) {
            Some(Home::Gateway)
        } else if self.all || self.to_node.contains(&account) {
            Some(Home::Node)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
pub struct MoveConfig {
    /// The longest the account's writes wait at the switch; a switch that takes longer is undone.
    pub pause_max: Duration,
    /// Catch-up rounds before the switch at most…
    pub rounds: u32,
    /// …or fewer, once a round has at most this many keys to copy.
    pub switch_at: usize,
    /// Copy + switch tried this many times before the move gives up.
    pub attempts: u32,
    /// Keys expiring this soon after the comparison are left out of it (both sides drop them
    /// at the same moment, but not at the same instant the comparison reads them).
    pub expiry_margin_s: u64,
    /// A move that gave up is not tried again for this long.
    pub retry_after: Duration,
}

impl Default for MoveConfig {
    fn default() -> Self {
        MoveConfig { pause_max: Duration::from_secs(3), rounds: 8, switch_at: 200, attempts: 3, expiry_margin_s: 120, retry_after: Duration::from_secs(600) }
    }
}

/// What a move did (the operator's log, `/healthz`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MoveReport {
    pub account: u64,
    pub to: Option<Home>,
    pub ok: bool,
    pub error: Option<String>,
    pub attempts: u32,
    /// Keys and bytes (key + value) the account holds, as both sides agreed at the switch.
    pub keys: u64,
    pub bytes: u64,
    /// What was carried over in the copy and the catch-up.
    pub copied: Counts,
    pub rounds: u32,
    /// How long the account's writes waited at the (last) switch.
    pub pause_ms: u64,
    /// Of the pause: the comparison of both sides (the part that grows with the account's keys).
    pub verify_ms: u64,
    /// The (last) switch step by step, ms each: `drain`, `last keys` (and how many), `compare`,
    /// `floor`, `sync`, `homes`.
    pub phases: Vec<(&'static str, u64)>,
    /// Keys copied in the (last) switch.
    pub last_keys: u64,
    pub ms: u64,
    pub namespaces: Vec<(String, NsDigest)>,
}

impl MoveReport {
    pub fn json(&self) -> Value {
        json!({
            "account": self.account, "to": self.to.map(Home::name), "ok": self.ok, "error": self.error, "attempts": self.attempts,
            "keys": self.keys, "bytes": self.bytes, "copied": {"put": self.copied.put, "dropped": self.copied.dropped, "bytes": self.copied.bytes, "imports": self.copied.imports, "replaced": self.copied.replaced, "removed": self.copied.removed},
            "rounds": self.rounds, "pause_ms": self.pause_ms, "verify_ms": self.verify_ms, "ms": self.ms,
            "last_keys": self.last_keys, "phases": self.phases.iter().map(|(n, ms)| json!([n, ms])).collect::<Vec<_>>(),
            "namespaces": self.namespaces.iter().map(|(n, d)| json!({"ns": n, "keys": d.keys, "bytes": d.bytes, "hash": d.hash})).collect::<Vec<_>>(),
        })
    }
}

struct Move {
    dirty: HashSet<(String, String)>,
    paused: bool,
    /// The home is the other side now (the node's marks follow the home from here on).
    switched: bool,
}

#[derive(Default)]
struct Book {
    /// Accounts whose home is known (kept in the file); any other: the gateway.
    homes: BTreeMap<u64, Home>,
    /// Writes under way per account.
    inflight: HashMap<u64, u32>,
    moves: HashMap<u64, Move>,
    /// Moves that gave up, and when (not tried again before `retry_after`).
    failed: HashMap<u64, Instant>,
    last: Option<MoveReport>,
    moved: u64,
    /// The node's version floor of each account moved there (kept in the file, sent again).
    floors: BTreeMap<u64, u64>,
    /// Per account: the [`KvStore::epoch`] of the node its marks were last sent to.
    sent: HashMap<u64, u64>,
    /// When [`MovingKv::remark`] last said it could not send (said at most every 30 s).
    remark_said: Option<Instant>,
}

impl Book {
    /// The node's marks the account should have now: fence and version floor (`None`: nothing to
    /// say — an account that never moved). While it moves: fenced; after: fenced unless the node
    /// is its home.
    fn want(&self, account: u64) -> Option<(bool, Option<u64>)> {
        let home = self.homes.get(&account).copied();
        let floor = if home == Some(Home::Node) { self.floors.get(&account).copied() } else { None };
        if self.moves.get(&account).is_some_and(|m| !m.switched) {
            return Some((true, floor));
        }
        home.map(|h| (h != Home::Node, floor))
    }
}

/// The apps' KV while accounts move between the gateway's KV and the node's (module docs).
pub struct MovingKv {
    gateway: Arc<dyn KvStore>,
    node: Arc<dyn KvStore>,
    plan: MovePlan,
    cfg: MoveConfig,
    path: Option<PathBuf>,
    book: Mutex<Book>,
    cv: Condvar,
    /// One move at a time.
    running: Mutex<()>,
    /// One sending of the node's marks at a time: what is sent is what [`Book::want`] says then.
    marking: Mutex<()>,
}

impl std::fmt::Debug for MovingKv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MovingKv").field("plan", &self.plan).finish()
    }
}

type Homes = (BTreeMap<u64, Home>, BTreeMap<u64, u64>);

/// The file of homes: `{"v": 1, "homes": {"<account>": "node" | "gateway"}, "floors": {"<account>": n}}`
/// (`floors`: the node's version floor of an account moved there).
fn read_homes(p: &Path) -> Result<Homes, String> {
    let b = match std::fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let v: Value = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut out = BTreeMap::new();
    for (a, h) in v.get("homes").and_then(Value::as_object).ok_or_else(|| format!("{}: no homes", p.display()))? {
        let a = a.parse::<u64>().map_err(|_| format!("{}: {a:?} is not an account", p.display()))?;
        out.insert(a, h.as_str().and_then(Home::parse).ok_or_else(|| format!("{}: account {a}: {h}", p.display()))?);
    }
    let mut floors = BTreeMap::new();
    for (a, f) in v.get("floors").and_then(Value::as_object).into_iter().flatten() {
        let a = a.parse::<u64>().map_err(|_| format!("{}: {a:?} is not an account", p.display()))?;
        floors.insert(a, f.as_u64().ok_or_else(|| format!("{}: floor of {a}: {f}", p.display()))?);
    }
    Ok((out, floors))
}

fn write_homes(p: &Path, homes: &BTreeMap<u64, Home>, floors: &BTreeMap<u64, u64>) -> Result<(), String> {
    use std::io::Write as _;
    let m: serde_json::Map<String, Value> = homes.iter().map(|(a, h)| (a.to_string(), json!(h.name()))).collect();
    let f: serde_json::Map<String, Value> = floors.iter().map(|(a, n)| (a.to_string(), json!(n))).collect();
    let body = serde_json::to_vec(&json!({"v": 1, "homes": m, "floors": f})).map_err(|e| e.to_string())?;
    let tmp = p.with_extension("tmp");
    let w = || -> std::io::Result<()> {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)?;
        if let Some(d) = p.parent() {
            std::fs::File::open(d)?.sync_all()?;
        }
        Ok(())
    };
    w().map_err(|e| format!("{}: {e}", p.display()))
}

/// Ends a move however it ends: the account's writes are let go, the move forgotten.
struct MoveEnd<'a> {
    kv: &'a MovingKv,
    account: u64,
}

impl Drop for MoveEnd<'_> {
    fn drop(&mut self) {
        let mut b = self.kv.lock();
        b.moves.remove(&self.account);
        drop(b);
        self.kv.cv.notify_all();
    }
}

impl MovingKv {
    /// `path`: the file of homes (`None`: in memory only, tests).
    pub fn new(gateway: Arc<dyn KvStore>, node: Arc<dyn KvStore>, plan: MovePlan, cfg: MoveConfig, path: Option<&Path>) -> Result<MovingKv, String> {
        let (homes, floors) = match path {
            Some(p) => read_homes(p)?,
            None => Default::default(),
        };
        Ok(MovingKv { gateway, node, plan, cfg, path: path.map(Path::to_path_buf), book: Mutex::new(Book { homes, floors, ..Default::default() }), cv: Condvar::new(), running: Mutex::new(()), marking: Mutex::new(()) })
    }

    fn lock(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn store(&self, h: Home) -> &dyn KvStore {
        match h {
            Home::Gateway => &*self.gateway,
            Home::Node => &*self.node,
        }
    }

    /// The account's home. An account the file does not know is the gateway's — unless the plan
    /// wants it on the node and the gateway holds nothing of it: then it is the node's from its
    /// first use (nothing to move), and the file says so before anything is written there.
    fn home_locked(&self, b: &mut Book, account: u64) -> R<Home> {
        if let Some(h) = b.homes.get(&account) {
            return Ok(*h);
        }
        if self.plan.wants(account) == Some(Home::Node) && !self.gateway.holds(account)? {
            let mut homes = b.homes.clone();
            homes.insert(account, Home::Node);
            if let Some(p) = &self.path {
                write_homes(p, &homes, &b.floors).map_err(|e| {
                    eprintln!("[spark-gw] KV move: {e}");
                    ErrCode::Unavailable
                })?;
            }
            b.homes = homes;
            // a fence left from a move that did not happen goes (the next write, or `remark`)
            b.sent.remove(&account);
            return Ok(Home::Node);
        }
        Ok(Home::Gateway)
    }

    pub fn home(&self, account: u64) -> R<Home> {
        let mut b = self.lock();
        self.home_locked(&mut b, account)
    }

    fn read<T>(&self, account: u64, f: impl FnOnce(&dyn KvStore) -> R<T>) -> R<T> {
        let h = self.home(account)?;
        f(self.store(h))
    }

    /// A write at the account's home: waits while the account's move switches; once done, its keys
    /// go into the move's dirty set (whatever the answer: a write that timed out may have been made).
    fn write<T>(&self, account: u64, keys: impl FnOnce() -> Vec<(String, String)>, f: impl FnOnce(&dyn KvStore) -> R<T>) -> R<T> {
        let home = {
            let mut b = self.lock();
            let t = Instant::now();
            let wait_max = self.cfg.pause_max + Duration::from_secs(5);
            while b.moves.get(&account).is_some_and(|m| m.paused) {
                let left = wait_max.checked_sub(t.elapsed()).ok_or(ErrCode::Unavailable)?;
                b = self.cv.wait_timeout(b, left).unwrap_or_else(|e| e.into_inner()).0;
            }
            let h = self.home_locked(&mut b, account)?;
            *b.inflight.entry(account).or_default() += 1;
            h
        };
        // a node that came back since its marks were sent (from a copy without them, maybe): the
        // account's floor first, or no write — its versions must stay above the gateway's
        let r = if home == Home::Node { self.ensure_marked(account) } else { Ok(()) };
        let r = r.and_then(|()| f(self.store(home)));
        let mut b = self.lock();
        if let Some(m) = b.moves.get_mut(&account) {
            m.dirty.extend(keys());
        }
        if let Some(n) = b.inflight.get_mut(&account) {
            *n -= 1;
            if *n == 0 {
                b.inflight.remove(&account);
            }
        }
        drop(b);
        self.cv.notify_all();
        r
    }

    /// The node's marks of the account as [`Book::want`] says, sent; remembered for this connection
    /// to the node if it did not change meanwhile.
    fn mark_now(&self, account: u64) -> R<()> {
        let _one = self.marking.lock().unwrap_or_else(|e| e.into_inner());
        let e = self.node.epoch();
        let want = self.lock().want(account);
        if let Some((fence, floor)) = want {
            if let Err(c) = self.node.mark(account, Some(fence), floor) {
                self.lock().sent.remove(&account);
                return Err(c);
            }
        }
        if e != 0 && self.node.epoch() == e {
            self.lock().sent.insert(account, e);
        }
        Ok(())
    }

    /// The account's marks on this connection to the node, sent if they are not yet
    /// (`Unavailable`: the connection keeps changing).
    fn ensure_marked(&self, account: u64) -> R<()> {
        for _ in 0..3 {
            let e = self.node.epoch();
            if e != 0 && self.lock().sent.get(&account) == Some(&e) {
                return Ok(());
            }
            self.mark_now(account)?;
        }
        Err(ErrCode::Unavailable)
    }

    /// Waits until no write of the account is under way (`false`: not within `max`).
    fn drain(&self, account: u64, max: Duration) -> bool {
        let t = Instant::now();
        let mut b = self.lock();
        while b.inflight.contains_key(&account) {
            let Some(left) = max.checked_sub(t.elapsed()) else { return false };
            b = self.cv.wait_timeout(b, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }

    fn take_dirty(&self, account: u64) -> Vec<(String, String)> {
        let mut b = self.lock();
        let mut v: Vec<_> = b.moves.get_mut(&account).map(|m| m.dirty.drain().collect()).unwrap_or_default();
        v.sort();
        v
    }

    fn mark_dirty(&self, account: u64, ns: &str, key: &str) {
        if let Some(m) = self.lock().moves.get_mut(&account) {
            m.dirty.insert((ns.to_string(), key.to_string()));
        }
    }

    fn set_paused(&self, account: u64, paused: bool) {
        if let Some(m) = self.lock().moves.get_mut(&account) {
            m.paused = paused;
        }
        self.cv.notify_all();
    }

    /// The account's namespaces on both sides.
    fn namespaces(&self, account: u64) -> R<Vec<String>> {
        let mut ns: BTreeSet<String> = self.gateway.namespaces(account)?.into_iter().collect();
        ns.extend(self.node.namespaces(account)?);
        Ok(ns.into_iter().collect())
    }

    /// Step 2: one namespace merged in key order, what differs carried over. A key with the same
    /// version and expiry on both sides is taken to be the same — unless `deep` (a comparison that
    /// failed): then the values are read and compared too (one version may have been given twice:
    /// a gateway that restarted from an older snapshot, keys the node's entry wrote).
    fn copy_ns(&self, account: u64, from: &dyn KvStore, to: &dyn KvStore, ns: &str, deep: bool, sent: &mut Counts) -> R<()> {
        let mut a = Pager::new(from, account, ns);
        let mut b = Pager::new(to, account, ns);
        let mut p = Packer::new(to, account, ns);
        // what went over counts even when the copy breaks off (a move resumed copies the rest)
        let r = self.merge(account, from, to, ns, deep, &mut a, &mut b, &mut p).and_then(|()| p.flush());
        add(sent, p.sent);
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn merge<A: KvStore + ?Sized, B: KvStore + ?Sized>(&self, account: u64, from: &dyn KvStore, to: &dyn KvStore, ns: &str, deep: bool, a: &mut Pager<'_, A>, b: &mut Pager<'_, B>, p: &mut Packer) -> R<()> {
        loop {
            let x = a.peek()?.map(|l| (l.key.clone(), l.version, l.expires_at));
            let y = b.peek()?.map(|l| (l.key.clone(), l.version, l.expires_at));
            match (x, y) {
                (None, None) => break,
                (None, Some((ky, ..))) => {
                    p.sent.removed += 1;
                    p.push(KvItem::Delete(ky))?;
                    b.next()?;
                }
                (Some((kx, ..)), Some((ky, ..))) if ky < kx => {
                    p.sent.removed += 1;
                    p.push(KvItem::Delete(ky))?;
                    b.next()?;
                }
                (Some((kx, vx, ex)), y) => {
                    let there = y.as_ref().is_some_and(|(ky, ..)| *ky == kx);
                    let mut same = there && y.as_ref().is_some_and(|(_, vy, ey)| *vy == vx && *ey == ex);
                    if same && deep {
                        same = match (from.record(account, ns, &kx), to.record(account, ns, &kx)) {
                            (Ok(Some(r)), Ok(Some(t))) => r.value == t.value && r.version == t.version && r.expires_at == t.expires_at,
                            _ => false,
                        };
                    }
                    if there {
                        b.next()?;
                    }
                    a.next()?;
                    if !same {
                        if there {
                            p.sent.replaced += 1;
                        }
                        self.carry(account, from, ns, &kx, p)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// One key from `from` into the packer: as it is there now, or dropped if it is gone.
    fn carry(&self, account: u64, from: &dyn KvStore, ns: &str, key: &str, p: &mut Packer) -> R<()> {
        match from.record(account, ns, key) {
            Ok(Some(r)) => p.push(KvItem::Put(r)),
            Ok(None) => p.push(KvItem::Delete(key.to_string())),
            // written again and again while read: it is in the dirty set, the next round has it
            Err(ErrCode::Conflict) => {
                self.mark_dirty(account, ns, key);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Step 3: the dirty keys copied again.
    /// The keys read from `from` together ([`KvStore::records`]), carried over in imports.
    fn copy_keys(&self, account: u64, from: &dyn KvStore, to: &dyn KvStore, keys: &[(String, String)], sent: &mut Counts) -> R<()> {
        let mut i = 0;
        while i < keys.len() {
            let ns = &keys[i].0;
            let n = keys[i..].iter().take_while(|(n, _)| n == ns).count();
            let names: Vec<String> = keys[i..i + n].iter().map(|(_, k)| k.clone()).collect();
            i += n;
            let mut p = Packer::new(to, account, ns);
            let mut r = Ok(());
            // a few dozen read at a time: values up to 1 MiB each are held until packed
            let got = names.chunks(32).flat_map(|c| from.records(account, ns, c));
            for (key, got) in names.iter().zip(got) {
                r = match got {
                    Ok(Some(rec)) => p.push(KvItem::Put(rec)),
                    Ok(None) => p.push(KvItem::Delete(key.clone())),
                    // written again and again while read: it is in the dirty set, the next round has it
                    Err(ErrCode::Conflict) => {
                        self.mark_dirty(account, ns, key);
                        Ok(())
                    }
                    Err(e) => Err(e),
                };
                if r.is_err() {
                    break;
                }
            }
            let r = r.and_then(|()| p.flush());
            add(sent, p.sent);
            r?;
        }
        Ok(())
    }

    /// Moves the account's KV to `to` (module docs). Runs on the caller's thread; one move at a time.
    pub fn move_account(&self, account: u64, to: Home) -> MoveReport {
        let _one = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let t = Instant::now();
        let mut rep = MoveReport { account, to: Some(to), ..Default::default() };
        let r = self.move_inner(account, to, &mut rep);
        // a move back that did not happen: the node is still the account's home, its entry may
        // serve the account's KV again
        if r.is_err() && self.home(account) == Ok(Home::Node) {
            if let Err(c) = self.mark_now(account) {
                eprintln!("[spark-gw] KV move of account {account}: the node's fence stays up ({c:?}); it is sent again");
            }
        }
        rep.ms = t.elapsed().as_millis() as u64;
        match r {
            Ok(()) => rep.ok = true,
            Err(e) => rep.error = Some(e),
        }
        let mut b = self.lock();
        if rep.ok {
            b.failed.remove(&account);
            b.moved += 1;
        } else {
            b.failed.insert(account, Instant::now());
        }
        b.last = Some(rep.clone());
        rep
    }

    fn move_inner(&self, account: u64, to: Home, rep: &mut MoveReport) -> Result<(), String> {
        let from = self.home(account).map_err(|e| format!("home: {e:?}"))?;
        if from == to {
            return Ok(());
        }
        let (src, dst) = (self.store(from), self.store(to));
        {
            let mut b = self.lock();
            if b.moves.contains_key(&account) {
                return Err("a move of this account is under way".into());
            }
            b.moves.insert(account, Move { dirty: HashSet::new(), paused: false, switched: false });
        }
        let _end = MoveEnd { kv: self, account };
        // 0. the node's own route (its HTTPS entry) writes the node's KV without this gateway: shut
        // for the account first, either way — whatever it wrote is in before the copy reads, and
        // nothing after (the guardian refuses it in the same commit order). The caller has taken
        // the entry's KV grant back already ([`MovingKv::tick_with`]).
        self.mark_now(account).map_err(|c| format!("the node's fence: {c:?}"))?;
        // 1. writes begun before the tracking: done before the copy reads anything
        if !self.drain(account, Duration::from_secs(60)) {
            return Err("the account's writes did not settle in 60 s".into());
        }
        let mut why = String::new();
        for attempt in 1..=self.cfg.attempts.max(1) {
            rep.attempts = attempt;
            // 2. the copy: whatever differs (after a failed attempt, values compared too)
            let before = rep.copied;
            for ns in self.namespaces(account).map_err(|c| format!("namespaces: {c:?}"))? {
                self.copy_ns(account, src, dst, &ns, attempt > 1, &mut rep.copied).map_err(|c| format!("copy of {ns}: {c:?}"))?;
            }
            let (removed, replaced) = (rep.copied.removed - before.removed, rep.copied.replaced - before.replaced);
            if attempt == 1 && to == Home::Node && removed + replaced > 0 {
                // keys the node had before the move that the gateway's copy replaces: written at the
                // node's entry before the move (the gateway never read them) — gone now
                eprintln!("[spark-gw] KV move of account {account} to the node: {removed} keys only on the node removed, {replaced} keys on the node replaced by the gateway's");
            }
            // 3. catch-up
            for _ in 0..self.cfg.rounds {
                let d = self.take_dirty(account);
                if d.is_empty() {
                    break;
                }
                rep.rounds += 1;
                self.copy_keys(account, src, dst, &d, &mut rep.copied).map_err(|c| format!("catch-up: {c:?}"))?;
                if d.len() <= self.cfg.switch_at {
                    break;
                }
            }
            // 4. the switch
            self.set_paused(account, true);
            let t = Instant::now();
            let r = self.switch(account, from, to, src, dst, t, rep);
            rep.pause_ms = t.elapsed().as_millis() as u64;
            self.set_paused(account, false);
            match r {
                Ok(()) => {
                    // the node is the home now: its own route may serve the account's KV again —
                    // once the writes go on (a move back leaves the fence up: the node's copy is
                    // no longer the account's)
                    if to == Home::Node {
                        if let Err(c) = self.mark_now(account) {
                            eprintln!("[spark-gw] KV move of account {account}: the node's fence stays up ({c:?}); it is sent again");
                        }
                    }
                    return Ok(());
                }
                Err(w) => {
                    eprintln!("[spark-gw] KV move of account {account} to the {}: attempt {attempt}: {w}", to.name());
                    why = w;
                }
            }
        }
        Err(format!("gave up after {} attempts: {why}", rep.attempts))
    }

    /// Step 4, the account's writes held: last keys, comparison, versions, home.
    #[allow(clippy::too_many_arguments)]
    fn switch(&self, account: u64, from: Home, to: Home, src: &dyn KvStore, dst: &dyn KvStore, t: Instant, rep: &mut MoveReport) -> Result<(), String> {
        let over = |what: &str| -> Result<(), String> {
            if t.elapsed() > self.cfg.pause_max { Err(format!("the switch took over {} ms ({what})", self.cfg.pause_max.as_millis())) } else { Ok(()) }
        };
        let mut step = Instant::now();
        rep.phases.clear();
        let mut phase = |rep: &mut MoveReport, name: &'static str| {
            rep.phases.push((name, step.elapsed().as_millis() as u64));
            step = Instant::now();
        };
        if !self.drain(account, self.cfg.pause_max) {
            return Err("writes under way did not end within the pause".into());
        }
        phase(rep, "drain");
        let d = self.take_dirty(account);
        rep.last_keys = d.len() as u64;
        self.copy_keys(account, src, dst, &d, &mut rep.copied).map_err(|c| format!("last keys: {c:?}"))?;
        phase(rep, "last keys");
        over("last keys")?;
        let at = now_s() + self.cfg.expiry_margin_s;
        let v = Instant::now();
        // both sides at once, one request each (the node: one read of the account's keys)
        let (da, db) = std::thread::scope(|s| {
            let b = s.spawn(|| dst.digests(account, at));
            (src.digests(account, at), b.join().unwrap_or(Err(ErrCode::Internal)))
        });
        let da = da.map_err(|c| format!("digests at the {}: {c:?}", from.name()))?;
        let db = db.map_err(|c| format!("digests at the {}: {c:?}", to.name()))?;
        let none = DigestBuilder::default().finish();
        let all: BTreeSet<&String> = da.namespaces.keys().chain(db.namespaces.keys()).collect();
        let (mut keys, mut bytes, mut seen) = (0, 0, Vec::new());
        for ns in all {
            let (a, b) = (da.namespaces.get(ns).unwrap_or(&none).clone(), db.namespaces.get(ns).unwrap_or(&none));
            if a != *b {
                return Err(format!("{ns} differs: the {} has {} keys / {} bytes / {}, the {} {} / {} / {}", from.name(), a.keys, a.bytes, a.hash, to.name(), b.keys, b.bytes, b.hash));
            }
            keys += a.keys;
            bytes += a.bytes;
            seen.push((ns.clone(), a));
        }
        rep.verify_ms = v.elapsed().as_millis() as u64;
        phase(rep, "compare");
        over("comparison")?;
        let floor = da.vhigh;
        dst.mark(account, None, Some(floor)).map_err(|c| format!("versions above {floor}: {c:?}"))?;
        phase(rep, "floor");
        // what came over is on disk before the file says it is here (the gateway's KV keeps it in
        // memory with a snapshot every few seconds: a crash right after the switch must not take
        // the account back to an older copy, nor its versions below the node's)
        dst.sync(account).map_err(|c| format!("the {}'s KV to disk: {c:?}", to.name()))?;
        phase(rep, "sync");
        over("versions")?;
        let mut b = self.lock();
        let mut homes = b.homes.clone();
        homes.insert(account, to);
        let mut floors = b.floors.clone();
        if to == Home::Node {
            floors.insert(account, floor);
        }
        if let Some(p) = &self.path {
            write_homes(p, &homes, &floors)?;
        }
        (b.homes, b.floors) = (homes, floors);
        if let Some(m) = b.moves.get_mut(&account) {
            m.switched = true;
        }
        drop(b);
        phase(rep, "homes");
        (rep.keys, rep.bytes, rep.namespaces) = (keys, bytes, seen);
        eprintln!(
            "[spark-gw] KV of account {account} moved to the {}: {keys} keys, {bytes} bytes, {} carried over in {} imports, writes held {} ms",
            to.name(),
            rep.copied.put,
            rep.copied.imports,
            t.elapsed().as_millis()
        );
        Ok(())
    }

    /// The next account the plan wants elsewhere, moved (`None`: nothing to do). For a background
    /// thread: it runs one move to its end.
    pub fn tick(&self) -> Option<MoveReport> {
        self.tick_with(|_| {})
    }

    /// [`MovingKv::tick`]; `revoke(account)` before the move starts: the node's entry loses the
    /// account's KV grant at once (not at the next renewal).
    pub fn tick_with(&self, revoke: impl Fn(u64)) -> Option<MoveReport> {
        self.remark();
        let (account, to) = self.next_due()?;
        revoke(account);
        Some(self.move_account(account, to))
    }

    /// The node's marks of every account this gateway knows (moved, moving, or made the node's)
    /// that this connection to the node has not had yet — all of them when the link is a new one
    /// (a node that restarted may come back from a copy without the last of them). An account at
    /// home on the node gets its version floor and no fence; one moved back, or moving, the fence.
    /// The guardian takes the higher floor; nothing is written if nothing changes. Cheap when
    /// nothing is due: for a thread of its own, every fraction of a second, not the moves' thread
    /// (a move holds that for its whole length).
    pub fn remark(&self) {
        let e = self.node.epoch();
        if e == 0 {
            return;
        }
        let due: Vec<u64> = {
            let b = self.lock();
            b.homes.keys().chain(b.moves.keys()).copied().collect::<BTreeSet<u64>>().into_iter().filter(|a| b.sent.get(a) != Some(&e)).collect()
        };
        for a in due {
            if let Err(c) = self.mark_now(a) {
                let mut b = self.lock();
                if b.remark_said.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                    b.remark_said = Some(Instant::now());
                    eprintln!("[spark-gw] KV move: the node's marks of account {a} not sent ({c:?}); again shortly");
                }
                return;
            }
        }
    }

    /// The next account the plan wants elsewhere and is due.
    pub fn next_due(&self) -> Option<(u64, Home)> {
        let next = {
            let b = self.lock();
            let due = |a: &u64| b.failed.get(a).is_none_or(|t| t.elapsed() >= self.cfg.retry_after);
            let mut want: Vec<(u64, Home)> = b.homes.iter().filter_map(|(a, h)| self.plan.wants(*a).filter(|w| w != h).map(|w| (*a, w))).collect();
            for a in self.plan.to_node.iter().copied().chain(if self.plan.all { self.gateway.accounts() } else { Vec::new() }) {
                if !b.homes.contains_key(&a) && self.plan.wants(a) == Some(Home::Node) {
                    want.push((a, Home::Node));
                }
            }
            want.into_iter().find(|(a, _)| due(a))
        };
        next
    }

    /// For `/healthz` (public: counts only, no account; the journal names them).
    pub fn status(&self) -> Value {
        let b = self.lock();
        let on_node = b.homes.values().filter(|h| **h == Home::Node).count();
        let last = b.last.as_ref().map(|r| json!({"ok": r.ok, "to": r.to.map(Home::name), "keys": r.keys, "pause_ms": r.pause_ms, "ms": r.ms}));
        json!({
            "accounts_on_node": on_node,
            "accounts_back_on_gateway": b.homes.len() - on_node,
            "moving": b.moves.len(),
            "moved": b.moved,
            "gave_up": b.failed.len(),
            "last": last,
        })
    }

    /// The last move's report (tests, servecheck).
    pub fn last(&self) -> Option<MoveReport> {
        self.lock().last.clone()
    }
}

fn add(a: &mut Counts, b: Counts) {
    a.put += b.put;
    a.dropped += b.dropped;
    a.bytes += b.bytes;
    a.imports += b.imports;
    a.replaced += b.replaced;
    a.removed += b.removed;
}

fn op_keys(ns: &str, ops: &[KvOp]) -> Vec<(String, String)> {
    ops.iter().filter(|o| !matches!(o, KvOp::Check { .. })).map(|o| (ns.to_string(), o.key().to_string())).collect()
}

impl Kv for MovingKv {
    fn get(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64)>> {
        self.read(account, |s| s.get(account, ns, key))
    }
    fn put(&self, account: u64, ns: &str, key: &str, value: &[u8], ttl_s: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64> {
        self.write(account, || vec![(ns.into(), key.into())], |s| s.put(account, ns, key, value, ttl_s, if_version, q))
    }
    fn delete(&self, account: u64, ns: &str, key: &str) -> R<()> {
        self.write(account, || vec![(ns.into(), key.into())], |s| s.delete(account, ns, key))
    }
    fn list(&self, account: u64, ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> R<(Vec<ListedKey>, Option<String>)> {
        self.read(account, |s| s.list(account, ns, prefix, cursor, limit))
    }
    fn incr(&self, account: u64, ns: &str, key: &str, delta: i64, q: &KvQuota) -> R<i64> {
        self.write(account, || vec![(ns.into(), key.into())], |s| s.incr(account, ns, key, delta, q))
    }
    fn batch(&self, account: u64, ns: &str, ops: &[KvOp], q: &KvQuota) -> R<Vec<u64>> {
        self.write(account, || op_keys(ns, ops), |s| s.batch(account, ns, ops, q))
    }
    fn batch_atomic(&self) -> bool {
        true
    }
    /// The node's entry may serve the account's KV only once its home is the node and no move
    /// (back) is under way: its writes there would not pass through this gateway's dirty set.
    fn node_holds(&self, account: u64) -> bool {
        let mut b = self.lock();
        !b.moves.contains_key(&account) && self.home_locked(&mut b, account) == Ok(Home::Node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::MemKv;

    const Q: KvQuota = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };

    fn pair() -> (Arc<MemKv>, Arc<MemKv>, MovingKv) {
        let (g, n) = (Arc::new(MemKv::default()), Arc::new(MemKv::default()));
        let plan = MovePlan::parse("7", "").unwrap();
        let kv = MovingKv::new(g.clone(), n.clone(), plan, MoveConfig::default(), None).unwrap();
        (g, n, kv)
    }

    #[test]
    fn plans_read_as_written() {
        let p = MovePlan::parse("all", "7, 9").unwrap();
        assert!(p.all && p.wants(7) == Some(Home::Gateway) && p.wants(8) == Some(Home::Node));
        let p = MovePlan::parse("3,4", "").unwrap();
        assert_eq!((p.wants(3), p.wants(5)), (Some(Home::Node), None));
        assert_eq!(MovePlan::parse("none", "").unwrap(), MovePlan::default());
        assert!(MovePlan::parse("x", "").is_err() && MovePlan::parse("0", "").is_err());
    }

    #[test]
    fn a_move_carries_keys_versions_and_expiry_and_lifts_the_versions() {
        let (g, n, kv) = pair();
        // what the gateway held before the move was planned
        let v1 = g.put(7, "default", "a", b"1", None, None, &Q).unwrap();
        let v2 = kv.put(7, "default", "t", b"ttl", Some(3600), None, &Q).unwrap();
        kv.put(7, "_run", "r", b"run", None, None, &Q).unwrap();
        kv.put(7, "default", "gone", b"x", None, None, &Q).unwrap();
        kv.delete(7, "default", "gone").unwrap();
        // the node holds a stale key of a run cut short: dropped by the copy
        n.put(7, "default", "stale", b"s", None, None, &Q).unwrap();
        assert!(!kv.node_holds(7));
        let rep = kv.move_account(7, Home::Node);
        assert!(rep.ok, "{rep:?}");
        assert_eq!((rep.keys, rep.namespaces.len()), (3, 2), "{rep:?}");
        assert_eq!(kv.home(7), Ok(Home::Node));
        assert!(kv.node_holds(7));
        assert_eq!(kv.get(7, "default", "a").unwrap(), Some((b"1".to_vec(), v1)));
        assert_eq!(n.record(7, "default", "t").unwrap().unwrap().version, v2);
        assert_eq!(g.record(7, "default", "t").unwrap().unwrap().expires_at, n.record(7, "default", "t").unwrap().unwrap().expires_at);
        assert_eq!(kv.get(7, "default", "stale").unwrap(), None);
        // a compare-and-swap of a running app holds across the move
        let v3 = kv.put(7, "default", "a", b"2", None, Some(v1), &Q).unwrap();
        assert!(v3 > g.version_high(7).unwrap(), "the node's versions are above the gateway's");
        // the gateway's copy is frozen
        assert_eq!(g.get(7, "default", "a").unwrap(), Some((b"1".to_vec(), v1)));
        // and back: only what changed is carried
        let rep = kv.move_account(7, Home::Gateway);
        assert!(rep.ok && rep.copied.put == 1, "{rep:?}");
        assert_eq!(kv.get(7, "default", "a").unwrap(), Some((b"2".to_vec(), v3)));
        let v4 = kv.put(7, "default", "a", b"3", None, Some(v3), &Q).unwrap();
        assert!(v4 > v3);
    }

    #[test]
    fn an_account_with_nothing_on_the_gateway_is_the_nodes_from_its_first_write() {
        let (g, n, kv) = pair();
        kv.put(7, "default", "a", b"1", None, None, &Q).unwrap();
        assert_eq!(g.get(7, "default", "a").unwrap(), None);
        assert!(n.get(7, "default", "a").unwrap().is_some());
        // an account the plan does not name stays where it is
        kv.put(8, "default", "a", b"1", None, None, &Q).unwrap();
        assert!(g.get(8, "default", "a").unwrap().is_some());
        assert!(kv.tick().is_none());
    }
}
