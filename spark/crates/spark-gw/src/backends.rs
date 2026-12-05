// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Data services behind the host functions (docs/S1_DESIGN.md §9).
//!
//! Each service is a trait so the gateway code is the same in dev and production:
//! - KV: `MemKv` (dev, the semantics of the Uno KV service's `internal/kv`); `kv_http::HttpKv` is
//!   the client of the service itself (`/internal/kv/...`, docs/S1_DESIGN.md §9.1).
//! - Cloud storage: `DirStorage` (dev, a folder); production uses console presign → S3 (S2).
//! - Postgres over HTTP: `HttpDb` speaks the planned db-proxy protocol; `MockDb` for dev.
//! - Uno AI: `HttpAi` speaks the model gateway (`/v1/chat/completions`, `unollm_` key); `MockAi` for dev.

use serde_json::{Value, json};
use spark_proto::{ErrCode, RespHead};
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type R<T> = Result<T, ErrCode>;

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------- KV

pub struct KvQuota {
    pub bytes: u64,
    pub value_max: usize,
}

pub struct ListedKey {
    pub key: String,
    pub version: u64,
    pub expires_at: Option<u64>,
}

pub trait Kv: Send + Sync {
    fn get(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64)>>;
    fn put(&self, account: u64, ns: &str, key: &str, value: &[u8], ttl_s: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64>;
    fn delete(&self, account: u64, ns: &str, key: &str) -> R<()>;
    fn list(&self, account: u64, ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> R<(Vec<ListedKey>, Option<String>)>;
    fn incr(&self, account: u64, ns: &str, key: &str, delta: i64, q: &KvQuota) -> R<i64>;
    /// All of `ops` or none of them ([`plan_batch`]): the versions given to the puts, in order
    /// (0 for a delete or a check). A store that cannot do it atomically refuses.
    fn batch(&self, _account: u64, _ns: &str, _ops: &[KvOp], _q: &KvQuota) -> R<Vec<u64>> {
        Err(ErrCode::Unavailable)
    }
    /// This store has [`Kv::batch`]: its `UNAVAILABLE` is a moment's (retry), not «no batch here».
    fn batch_atomic(&self) -> bool {
        false
    }
    /// Whether the node's own KV holds the account's keys, so that the node's HTTPS entry may serve
    /// them (`EdgeKv`). Only a KV whose accounts move between the gateway and the node says no
    /// (`kv_move::MovingKv`: not before the account's keys are there).
    fn node_holds(&self, _account: u64) -> bool {
        true
    }
}

/// One operation of [`Kv::batch`]. `if_version`: the key's current version must be this one
/// (0: the key must not exist); a `Check` writes nothing, it only holds the batch to a version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvOp {
    Put { key: String, value: Vec<u8>, ttl_s: Option<u64>, if_version: Option<u64> },
    Delete { key: String, if_version: Option<u64> },
    Check { key: String, if_version: u64 },
}

impl KvOp {
    pub fn key(&self) -> &str {
        match self {
            KvOp::Put { key, .. } | KvOp::Delete { key, .. } | KvOp::Check { key, .. } => key,
        }
    }
    fn if_version(&self) -> Option<u64> {
        match self {
            KvOp::Put { if_version, .. } | KvOp::Delete { if_version, .. } => *if_version,
            KvOp::Check { if_version, .. } => Some(*if_version),
        }
    }
}

/// Most operations in one [`Kv::batch`].
pub const KV_BATCH_MAX: usize = 128;

/// The checks of a batch before anything is written, under the store's lock: the arguments, every
/// condition (`cur(key)` = the live version or 0, and the bytes the key takes now, live or not) and
/// the account's quota. Answers how the account's bytes change; `Conflict` names no key, the
/// caller learns it by reading.
pub fn plan_batch(ns: &str, ops: &[KvOp], q: &KvQuota, used: u64, cur: impl Fn(&str) -> (u64, u64)) -> R<i64> {
    if ops.is_empty() || ops.len() > KV_BATCH_MAX {
        return Err(ErrCode::BadArg);
    }
    let mut seen = std::collections::HashSet::new();
    for op in ops {
        check_key(ns, op.key())?;
        if !seen.insert(op.key()) {
            return Err(ErrCode::BadArg);
        }
        if let KvOp::Put { value, ttl_s, .. } = op {
            if ttl_s.is_some_and(|t| t < KV_TTL_MIN) {
                return Err(ErrCode::BadArg);
            }
            if value.len() > q.value_max {
                return Err(ErrCode::TooLarge);
            }
        }
    }
    let mut delta: i64 = 0;
    for op in ops {
        let (version, old) = cur(op.key());
        if op.if_version().is_some_and(|want| want != version) {
            return Err(ErrCode::Conflict);
        }
        match op {
            KvOp::Put { key, value, .. } => delta += entry_bytes(key, value) as i64 - old as i64,
            KvOp::Delete { .. } => delta -= old as i64,
            KvOp::Check { .. } => {}
        }
    }
    if delta > 0 && used + delta as u64 > q.bytes {
        return Err(ErrCode::Limit);
    }
    Ok(delta)
}

pub const KV_KEY_MAX: usize = 512;
pub const KV_TTL_MIN: u64 = 60;

pub fn valid_ns(ns: &str) -> bool {
    !ns.is_empty() && ns.len() <= 64 && ns.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A namespace and a key the KV takes. `.` and `..` are not keys: in the service's REST path
/// (`/{ns}/{key}`) they are dot-segments that every URL library resolves, even percent-encoded.
pub fn check_key(ns: &str, key: &str) -> R<()> {
    if !valid_ns(ns) || key.is_empty() || key.len() > KV_KEY_MAX || key == "." || key == ".." {
        return Err(ErrCode::BadArg);
    }
    Ok(())
}

struct Entry {
    value: Vec<u8>,
    version: u64,
    expires_at: Option<u64>,
}

/// In-memory KV with the production semantics: versions (compare-and-swap), TTL, prefix list
/// with cursor, atomic counters, per-account byte quota.
///
/// Versions are those of the service: one sequence for the whole store, so a version is never
/// given twice — not even to a key written again after a delete (a compare-and-swap that holds a
/// version from before the delete fails). `incr` keeps the key's TTL.
#[derive(Default)]
pub struct MemKv {
    inner: Mutex<MemInner>,
}

#[derive(Default)]
struct MemInner {
    map: BTreeMap<(u64, String, String), Entry>,
    used: HashMap<u64, u64>,
    seq: u64,
}

impl MemKv {
    fn live(e: &Entry) -> bool {
        e.expires_at.is_none_or(|t| t > now_s())
    }
}

fn entry_bytes(key: &str, v: &[u8]) -> u64 {
    (key.len() + v.len()) as u64
}

impl Kv for MemKv {
    fn get(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64)>> {
        check_key(ns, key)?;
        let g = self.inner.lock().unwrap();
        Ok(g.map.get(&(account, ns.into(), key.into())).filter(|e| Self::live(e)).map(|e| (e.value.clone(), e.version)))
    }

    fn put(&self, account: u64, ns: &str, key: &str, value: &[u8], ttl_s: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64> {
        if ttl_s.is_some_and(|t| t < KV_TTL_MIN) {
            return Err(ErrCode::BadArg);
        }
        self.write(account, ns, key, value, ttl_s.map(|t| now_s() + t), if_version, q)
    }

    fn delete(&self, account: u64, ns: &str, key: &str) -> R<()> {
        check_key(ns, key)?;
        let mut g = self.inner.lock().unwrap();
        let g = &mut *g;
        if let Some(e) = g.map.remove(&(account, ns.to_string(), key.to_string())) {
            *g.used.entry(account).or_default() -= entry_bytes(key, &e.value);
        }
        Ok(())
    }

    fn list(&self, account: u64, ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> R<(Vec<ListedKey>, Option<String>)> {
        if !valid_ns(ns) {
            return Err(ErrCode::BadArg);
        }
        let limit = limit.clamp(1, 1000);
        let g = self.inner.lock().unwrap();
        let start = cursor.unwrap_or(prefix).to_string();
        let mut out = Vec::new();
        let mut next = None;
        for ((a, n, k), e) in g.map.range((account, ns.to_string(), start)..) {
            if *a != account || n != ns || !k.starts_with(prefix) {
                break;
            }
            if cursor.is_some_and(|c| k.as_str() <= c) || !Self::live(e) {
                continue;
            }
            if out.len() == limit {
                next = out.last().map(|l: &ListedKey| l.key.clone());
                break;
            }
            out.push(ListedKey { key: k.clone(), version: e.version, expires_at: e.expires_at });
        }
        Ok((out, next))
    }

    fn incr(&self, account: u64, ns: &str, key: &str, delta: i64, q: &KvQuota) -> R<i64> {
        // Counters are stored as decimal text so REST readers see "5", not 8 raw bytes. The key
        // keeps its TTL (a counter "per hour" stays one), as in the service.
        loop {
            let (cur, ver, exp) = match self.get_entry(account, ns, key)? {
                Some((v, ver, exp)) => (parse_counter(&v)?, ver, exp),
                None => (0, 0, None),
            };
            let new = cur.checked_add(delta).ok_or(ErrCode::BadArg)?;
            match self.write(account, ns, key, new.to_string().as_bytes(), exp, Some(ver), q) {
                Ok(_) => return Ok(new),
                Err(ErrCode::Conflict) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn batch(&self, account: u64, ns: &str, ops: &[KvOp], q: &KvQuota) -> R<Vec<u64>> {
        self.batch_impl(account, ns, ops, q)
    }
    fn batch_atomic(&self) -> bool {
        true
    }
}

/// The value of a counter: decimal text of an `i64` (surrounding whitespace allowed).
pub fn parse_counter(v: &[u8]) -> R<i64> {
    std::str::from_utf8(v).map_err(|_| ErrCode::BadArg)?.trim().parse::<i64>().map_err(|_| ErrCode::BadArg)
}

impl MemKv {
    pub fn batch_impl(&self, account: u64, ns: &str, ops: &[KvOp], q: &KvQuota) -> R<Vec<u64>> {
        let mut g = self.inner.lock().unwrap();
        let g = &mut *g;
        let used = g.used.get(&account).copied().unwrap_or(0);
        let delta = plan_batch(ns, ops, q, used, |k| match g.map.get(&(account, ns.to_string(), k.to_string())) {
            Some(e) => (if Self::live(e) { e.version } else { 0 }, entry_bytes(k, &e.value)),
            None => (0, 0),
        })?;
        g.used.insert(account, (used as i64 + delta) as u64);
        let now = now_s();
        Ok(ops
            .iter()
            .map(|op| match op {
                KvOp::Put { key, value, ttl_s, .. } => {
                    g.seq += 1;
                    let e = Entry { value: value.clone(), version: g.seq, expires_at: ttl_s.map(|t| now + t) };
                    g.map.insert((account, ns.to_string(), key.clone()), e);
                    g.seq
                }
                KvOp::Delete { key, .. } => {
                    g.map.remove(&(account, ns.to_string(), key.clone()));
                    0
                }
                KvOp::Check { .. } => 0,
            })
            .collect())
    }

    fn get_entry(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64, Option<u64>)>> {
        check_key(ns, key)?;
        let g = self.inner.lock().unwrap();
        Ok(g.map.get(&(account, ns.into(), key.into())).filter(|e| Self::live(e)).map(|e| (e.value.clone(), e.version, e.expires_at)))
    }

    /// Write with an absolute expiry. `if_version`: the current version must be this one (0: the
    /// key must not exist).
    #[allow(clippy::too_many_arguments)]
    fn write(&self, account: u64, ns: &str, key: &str, value: &[u8], expires_at: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64> {
        check_key(ns, key)?;
        if value.len() > q.value_max {
            return Err(ErrCode::TooLarge);
        }
        let mut g = self.inner.lock().unwrap();
        let g = &mut *g;
        let k = (account, ns.to_string(), key.to_string());
        let cur_version = g.map.get(&k).filter(|e| Self::live(e)).map(|e| e.version).unwrap_or(0);
        if if_version.is_some_and(|want| want != cur_version) {
            return Err(ErrCode::Conflict);
        }
        let old_bytes = g.map.get(&k).map(|e| entry_bytes(key, &e.value)).unwrap_or(0);
        let u = g.used.entry(account).or_default();
        let new_used = *u - old_bytes + entry_bytes(key, value);
        if new_used > q.bytes {
            return Err(ErrCode::Limit);
        }
        *u = new_used;
        g.seq += 1;
        let version = g.seq;
        g.map.insert(k, Entry { value: value.to_vec(), version, expires_at });
        Ok(version)
    }
}

/// A move of an account's KV out of or into this one (`kv_move`; in tests, and the shape of
/// spark-serve's `SnapKv`).
impl crate::kv_move::KvStore for MemKv {
    fn namespaces(&self, account: u64) -> R<Vec<String>> {
        let g = self.inner.lock().unwrap();
        let mut ns: Vec<String> = g.map.range((account, String::new(), String::new())..).take_while(|((a, ..), _)| *a == account).map(|((_, n, _), _)| n.clone()).collect();
        ns.dedup();
        Ok(ns)
    }
    fn version_high(&self, _account: u64) -> R<u64> {
        Ok(self.inner.lock().unwrap().seq)
    }
    fn holds(&self, account: u64) -> R<bool> {
        Ok(self.inner.lock().unwrap().used.get(&account).is_some_and(|&b| b > 0))
    }
    fn accounts(&self) -> Vec<u64> {
        self.inner.lock().unwrap().used.iter().filter(|(_, b)| **b > 0).map(|(a, _)| *a).collect()
    }
    fn record(&self, account: u64, ns: &str, key: &str) -> R<Option<crate::kv_move::KvRecord>> {
        Ok(self.get_entry(account, ns, key)?.map(|(value, version, expires_at)| crate::kv_move::KvRecord { key: key.to_string(), value, version, expires_at }))
    }
    fn import(&self, account: u64, ns: &str, items: &[crate::kv_move::KvItem], floor: Option<u64>) -> R<()> {
        use crate::kv_move::KvItem;
        for i in items {
            check_key(ns, i.key())?;
        }
        let mut g = self.inner.lock().unwrap();
        let g = &mut *g;
        let now = now_s();
        for i in items {
            let k = (account, ns.to_string(), i.key().to_string());
            if let Some(old) = g.map.remove(&k) {
                *g.used.entry(account).or_default() -= entry_bytes(i.key(), &old.value);
            }
            if let KvItem::Put(r) = i {
                if r.expires_at.is_none_or(|t| t > now) {
                    *g.used.entry(account).or_default() += entry_bytes(&r.key, &r.value);
                    g.seq = g.seq.max(r.version);
                    g.map.insert(k, Entry { value: r.value.clone(), version: r.version, expires_at: r.expires_at });
                }
            }
        }
        if let Some(f) = floor {
            g.seq = g.seq.max(f);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- Cloud storage

pub trait Storage: Send + Sync {
    fn get(&self, account: u64, spark: &str, path: &str) -> R<Vec<u8>>;
    fn put(&self, account: u64, spark: &str, path: &str, data: &[u8], content_type: &str) -> R<()>;
    fn delete(&self, account: u64, spark: &str, path: &str) -> R<()>;
    fn list(&self, account: u64, spark: &str, prefix: &str, limit: usize) -> R<Vec<(String, u64)>>;
    fn signed_url(&self, account: u64, spark: &str, path: &str, method: &str, ttl_s: u64) -> R<String>;
}

/// Object path inside the Spark's prefix: relative, no `..`, printable.
pub fn clean_path(path: &str) -> R<PathBuf> {
    if path.is_empty() || path.len() > 1024 || path.starts_with('/') || path.contains('\\') || path.chars().any(|c| c.is_control()) {
        return Err(ErrCode::BadArg);
    }
    // `Path::components` silently drops interior `.`, so check the raw segments too.
    if path.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return Err(ErrCode::BadArg);
    }
    let p = Path::new(path);
    if p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(ErrCode::BadArg);
    }
    Ok(p.to_path_buf())
}

/// Dev storage: `<root>/<account>/sparks/<spark>/<path>` (the bucket layout of production).
pub struct DirStorage {
    pub root: PathBuf,
}

impl DirStorage {
    fn base(&self, account: u64, spark: &str) -> PathBuf {
        self.root.join(account.to_string()).join("sparks").join(spark)
    }
}

impl Storage for DirStorage {
    fn get(&self, account: u64, spark: &str, path: &str) -> R<Vec<u8>> {
        let p = self.base(account, spark).join(clean_path(path)?);
        std::fs::read(p).map_err(|_| ErrCode::NotFound)
    }
    fn put(&self, account: u64, spark: &str, path: &str, data: &[u8], _ct: &str) -> R<()> {
        let p = self.base(account, spark).join(clean_path(path)?);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|_| ErrCode::Unavailable)?;
        }
        std::fs::write(p, data).map_err(|_| ErrCode::Unavailable)
    }
    fn delete(&self, account: u64, spark: &str, path: &str) -> R<()> {
        let p = self.base(account, spark).join(clean_path(path)?);
        match std::fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(ErrCode::Unavailable),
        }
    }
    fn list(&self, account: u64, spark: &str, prefix: &str, limit: usize) -> R<Vec<(String, u64)>> {
        let base = self.base(account, spark);
        let mut out = Vec::new();
        let mut stack = vec![base.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(rel) = p.strip_prefix(&base) {
                    let rel = rel.to_string_lossy().replace('\\', "/");
                    if rel.starts_with(prefix) {
                        out.push((rel, e.metadata().map(|m| m.len()).unwrap_or(0)));
                    }
                }
            }
        }
        out.sort();
        out.truncate(limit.clamp(1, 1000));
        Ok(out)
    }
    fn signed_url(&self, account: u64, spark: &str, path: &str, method: &str, ttl_s: u64) -> R<String> {
        clean_path(path)?;
        if !matches!(method, "GET" | "PUT") || ttl_s == 0 || ttl_s > 7 * 24 * 3600 {
            return Err(ErrCode::BadArg);
        }
        // Dev only: production returns an S3 presigned URL from the console.
        Ok(format!("http://dev-storage.invalid/{account}/sparks/{spark}/{path}?method={method}&expires={}", now_s() + ttl_s))
    }
}

// ---------------------------------------------------------------- Postgres over HTTP

pub trait Db: Send + Sync {
    /// Returns JSON `{"columns": [...], "rows": [[...]], "rowCount": n}`.
    fn query(&self, account: u64, db: &str, sql: &str, params: &Value, timeout: Duration) -> R<Vec<u8>>;
    /// `stmts`: `[{"sql", "params"}]`, one transaction. Returns JSON array of query results.
    fn batch(&self, account: u64, db: &str, stmts: &Value, timeout: Duration) -> R<Vec<u8>>;
}

/// Dev stand-in: echoes the statement; enough to test the host-function path end to end.
pub struct MockDb;

impl Db for MockDb {
    fn query(&self, _a: u64, db: &str, sql: &str, params: &Value, _t: Duration) -> R<Vec<u8>> {
        Ok(json!({"columns": ["db", "sql", "params"], "rows": [[db, sql, params]], "rowCount": 1}).to_string().into_bytes())
    }
    fn batch(&self, a: u64, db: &str, stmts: &Value, t: Duration) -> R<Vec<u8>> {
        let arr = stmts.as_array().ok_or(ErrCode::BadArg)?;
        let mut out = Vec::new();
        for s in arr {
            let sql = s.get("sql").and_then(|v| v.as_str()).ok_or(ErrCode::BadArg)?;
            let r = self.query(a, db, sql, s.get("params").unwrap_or(&Value::Null), t)?;
            out.push(serde_json::from_slice::<Value>(&r).map_err(|_| ErrCode::Internal)?);
        }
        Ok(Value::Array(out).to_string().into_bytes())
    }
}

/// Client for the planned db-proxy (S2, runs next to the databases): `POST {base}/v1/query`
/// and `/v1/batch` with a short-lived pass `{account, db}` signed by the console.
pub struct HttpDb {
    pub base: String,
    pub pass_for: Box<dyn Fn(u64, &str) -> String + Send + Sync>,
    pub agent: ureq::Agent,
}

fn http_err(e: ureq::Error) -> ErrCode {
    match e {
        ureq::Error::Status(400, _) => ErrCode::BadArg,
        ureq::Error::Status(401 | 403, _) => ErrCode::Denied,
        ureq::Error::Status(402 | 429, _) => ErrCode::Limit,
        ureq::Error::Status(404, _) => ErrCode::NotFound,
        ureq::Error::Status(408 | 504, _) => ErrCode::Timeout,
        ureq::Error::Status(..) => ErrCode::Unavailable,
        ureq::Error::Transport(_) => ErrCode::Unavailable,
    }
}

fn read_body(r: ureq::Response, max: u64) -> R<Vec<u8>> {
    use std::io::Read;
    let mut v = Vec::new();
    r.into_reader().take(max).read_to_end(&mut v).map_err(|_| ErrCode::Unavailable)?;
    Ok(v)
}

impl Db for HttpDb {
    fn query(&self, account: u64, db: &str, sql: &str, params: &Value, timeout: Duration) -> R<Vec<u8>> {
        let r = self
            .agent
            .post(&format!("{}/v1/query", self.base))
            .timeout(timeout)
            .set("Authorization", &format!("Bearer {}", (self.pass_for)(account, db)))
            .set("Content-Type", "application/json")
            .send_string(&json!({"sql": sql, "params": params}).to_string())
            .map_err(http_err)?;
        read_body(r, 10 << 20)
    }
    fn batch(&self, account: u64, db: &str, stmts: &Value, timeout: Duration) -> R<Vec<u8>> {
        let r = self
            .agent
            .post(&format!("{}/v1/batch", self.base))
            .timeout(timeout)
            .set("Authorization", &format!("Bearer {}", (self.pass_for)(account, db)))
            .set("Content-Type", "application/json")
            .send_string(&json!({"stmts": stmts}).to_string())
            .map_err(http_err)?;
        read_body(r, 10 << 20)
    }
}

// ---------------------------------------------------------------- Uno AI

pub trait Ai: Send + Sync {
    /// OpenAI chat-completions request JSON in, response JSON out.
    fn chat(&self, account: u64, spark: &str, req: &Value, timeout: Duration) -> R<Vec<u8>>;

    /// The same with `"stream": true`: the head within `wait`, the body (server-sent events) as a
    /// reader that lasts up to `stream_max` (docs/STREAMING.md).
    fn chat_stream(&self, _account: u64, _spark: &str, _req: &Value, _wait: Duration, _stream_max: Duration) -> R<(RespHead, Box<dyn std::io::Read + Send>)> {
        Err(ErrCode::BadArg)
    }

    /// What a node needs to make Spark `spark`'s `env.AI` calls itself (GAPS S5, docs/AI_NODE.md):
    /// the model gateway's base URL, the default model and the Spark's key. `None`: this backend
    /// cannot be reached from a node (the mock, no key) — the node refuses the call.
    fn node_route(&self, _account: u64, _spark: &str) -> Option<NodeAi> {
        None
    }
}

/// `env.AI` of one Spark for a node (`Ai::node_route`): sealed to the node with its secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeAi {
    pub base: String,
    pub default_model: String,
    pub key: String,
}

pub struct MockAi;

impl Ai for MockAi {
    fn chat(&self, _a: u64, _s: &str, req: &Value, _t: Duration) -> R<Vec<u8>> {
        let last = req
            .get("messages")
            .and_then(|m| m.as_array())
            .and_then(|m| m.last())
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
            .ok_or(ErrCode::BadArg)?;
        Ok(json!({
            "id": "mock", "object": "chat.completion", "model": "mock",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": format!("echo: {last}")}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        })
        .to_string()
        .into_bytes())
    }
}

/// Model gateway client. The key is the Spark's own `unollm_` child key (limit in $), held by the
/// gateway only; `default` resolves to `default_model` (App SDK semantics).
pub struct HttpAi {
    pub base: String,
    pub key_for: Box<dyn Fn(u64, &str) -> Option<String> + Send + Sync>,
    pub default_model: String,
    pub agent: ureq::Agent,
}

impl HttpAi {
    /// The request as the model gateway gets it (`default` resolved), and the account's key.
    fn prepare(&self, account: u64, spark: &str, req: &Value, stream: bool) -> R<(ureq::Request, String)> {
        let key = (self.key_for)(account, spark).ok_or(ErrCode::Denied)?;
        let mut req = req.clone();
        let obj = req.as_object_mut().ok_or(ErrCode::BadArg)?;
        if obj.get("stream").and_then(|v| v.as_bool()).unwrap_or(false) != stream {
            return Err(ErrCode::BadArg);
        }
        match obj.get("model").and_then(|m| m.as_str()) {
            None | Some("default") => {
                obj.insert("model".into(), Value::String(self.default_model.clone()));
            }
            _ => {}
        }
        let r = self
            .agent
            .post(&format!("{}/v1/chat/completions", self.base))
            .set("Authorization", &format!("Bearer {key}"))
            .set("X-Uno-App", &format!("spark:{spark}"))
            .set("Content-Type", "application/json");
        Ok((r, req.to_string()))
    }
}

impl Ai for HttpAi {
    fn chat(&self, account: u64, spark: &str, req: &Value, timeout: Duration) -> R<Vec<u8>> {
        let (r, body) = self.prepare(account, spark, req, false)?;
        let r = r.timeout(timeout).send_string(&body).map_err(http_err)?;
        read_body(r, 10 << 20)
    }

    fn chat_stream(&self, account: u64, spark: &str, req: &Value, wait: Duration, stream_max: Duration) -> R<(RespHead, Box<dyn std::io::Read + Send>)> {
        let (r, body) = self.prepare(account, spark, req, true)?;
        // As `Fetcher::fetch_stream`: the request's deadline is the stream's, the guest waits for
        // the head within its own budget.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("spark-ai-stream".into())
            .spawn(move || {
                let _ = tx.send(r.timeout(stream_max).send_string(&body).map_err(http_err));
            })
            .map_err(|_| ErrCode::Internal)?;
        let resp = rx.recv_timeout(wait).map_err(|_| ErrCode::Timeout)??;
        let mut headers = Vec::new();
        for name in resp.headers_names() {
            if name.eq_ignore_ascii_case("content-type") {
                headers.push((name.clone(), resp.header(&name).unwrap_or_default().to_string()));
            }
        }
        Ok((RespHead { status: resp.status(), headers }, Box::new(resp.into_reader())))
    }

    fn node_route(&self, account: u64, spark: &str) -> Option<NodeAi> {
        let key = (self.key_for)(account, spark)?;
        Some(NodeAi { base: self.base.trim_end_matches('/').to_string(), default_model: self.default_model.clone(), key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: KvQuota = KvQuota { bytes: 1000, value_max: 100 };

    #[test]
    fn kv_versions_cas_list_incr_quota() {
        let kv = MemKv::default();
        assert_eq!(kv.put(1, "default", "a", b"1", None, None, &Q), Ok(1));
        assert_eq!(kv.put(1, "default", "a", b"2", None, Some(1), &Q), Ok(2));
        assert_eq!(kv.put(1, "default", "a", b"3", None, Some(1), &Q), Err(ErrCode::Conflict));
        assert_eq!(kv.get(1, "default", "a").unwrap(), Some((b"2".to_vec(), 2)));
        assert_eq!(kv.get(2, "default", "a").unwrap(), None, "accounts are separate");
        assert_eq!(kv.incr(1, "default", "n", 5, &Q), Ok(5));
        assert_eq!(kv.incr(1, "default", "n", -7, &Q), Ok(-2));
        for k in ["p/1", "p/2", "p/3", "q/1"] {
            kv.put(1, "default", k, b"x", None, None, &Q).unwrap();
        }
        let (page, cur) = kv.list(1, "default", "p/", None, 2).unwrap();
        assert_eq!(page.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(), ["p/1", "p/2"]);
        let (page2, cur2) = kv.list(1, "default", "p/", cur.as_deref(), 2).unwrap();
        assert_eq!(page2.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(), ["p/3"]);
        assert!(cur2.is_none());
        assert_eq!(kv.put(1, "default", "big", &[0; 101], None, None, &Q), Err(ErrCode::TooLarge));
        let mut i = 0;
        let err = loop {
            match kv.put(1, "default", &format!("fill{i}"), &[0; 90], None, None, &Q) {
                Ok(_) => i += 1,
                Err(e) => break e,
            }
        };
        assert_eq!((err, i), (ErrCode::Limit, 10), "quota of 1000 bytes");
        assert_eq!(kv.put(1, "Bad NS", "a", b"1", None, None, &Q), Err(ErrCode::BadArg));
        assert_eq!(kv.put(1, "default", "t", b"1", Some(5), None, &Q), Err(ErrCode::BadArg), "ttl >= 60 s");
        kv.delete(1, "default", "a").unwrap();
        assert_eq!(kv.get(1, "default", "a").unwrap(), None);
    }

    #[test]
    fn storage_paths_cannot_escape() {
        for bad in ["", "/etc/passwd", "../x", "a/../../x", "a\\b", "./a", "a/./b", "a\nb"] {
            assert_eq!(clean_path(bad).err(), Some(ErrCode::BadArg), "{bad:?}");
        }
        assert!(clean_path("img/cat.png").is_ok());
    }
}

// ---------------------------------------------------------------- Uno Foundation spaces

/// Who makes a `space.*` call: what the gateway knows for sure about the invocation it issued,
/// plus the function's ceiling (the `ticket` line of its manifest) and the user's ticket of the
/// request that started it, if any. The Guardian decides with these (uno-guardian `service.rs`).
#[derive(Clone, Copy, Debug)]
pub struct SpaceCaller<'a> {
    pub account: u64,
    pub app: &'a str,
    pub invocation: &'a str,
    pub ceiling: &'a str,
    pub ticket: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceAction {
    Query,
    Op,
    Head,
}

impl SpaceAction {
    pub fn path(self) -> &'static str {
        match self {
            SpaceAction::Query => "query",
            SpaceAction::Op => "op",
            SpaceAction::Head => "head",
        }
    }
}

pub trait Space: Send + Sync {
    /// The Guardian's answer JSON — its refusals too (`{"error", "message", "status"}`): those
    /// are answers for the app. `Err` is about the call itself (the Guardian is down: `UNAVAILABLE`).
    fn call(&self, who: &SpaceCaller<'_>, space: &str, action: SpaceAction, req: &[u8], timeout: Duration) -> R<Vec<u8>>;
}

/// No Guardian configured: every call is `UNAVAILABLE`.
pub struct NoSpace;

impl Space for NoSpace {
    fn call(&self, _: &SpaceCaller<'_>, _: &str, _: SpaceAction, _: &[u8], _: Duration) -> R<Vec<u8>> {
        Err(ErrCode::Unavailable)
    }
}
