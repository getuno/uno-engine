// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! KV of the preview (docs/S1_DESIGN.md §9.1 semantics, the same as `spark_gw::backends::MemKv`
//! and the KV service: versions from one sequence — never given twice, not even after a delete —,
//! compare-and-swap, TTL kept by `incr`, prefix list with cursor, counters, per-account byte
//! quota). `spark_gw::kv_http::suite` holds all three to the same behaviour.
//!
//! `SPARK_KV=memory`: [`SnapKv`] — in memory, with a snapshot on disk every few seconds and at
//! shutdown, so a restart keeps the data (a crash loses at most the last interval). On top of the
//! tariff's per-account quota there is one cap for all accounts together (`SPARK_KV_TOTAL_MAX_MB`):
//! memory is the node's.
//!
//! `SPARK_KV=service`: [`service_kv`] — `spark_gw::kv_http::HttpKv`, the client of the KV service
//! (`internal/kv`); the data lives there, nothing of it on this node.
//!
//! `SPARK_KV=cell`: `spark_gw::kv_link::LinkKv` — the guardian PD of the cell system over the data
//! link (`SPARK_CELL_DATA`); the data lives in the node's journal, where the node's own edge
//! requests read and write it too.

use spark_gw::backends::{KV_TTL_MIN, Kv, KvOp, KvQuota, ListedKey, R, check_key, parse_counter, plan_batch, valid_ns};
use spark_gw::kv_http::{HttpKv, HttpKvConfig};
use spark_gw::kv_move::{DigestBuilder, KvItem, KvRecord, KvStore, NsDigest, live_after};
use spark_proto::ErrCode;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

fn now_s() -> u64 {
    crate::util::now_ms() / 1000
}

struct Entry {
    value: Vec<u8>,
    version: u64,
    expires_at: Option<u64>,
}

#[derive(Default)]
struct Inner {
    map: BTreeMap<(u64, String, String), Entry>,
    used: HashMap<u64, u64>,
    total: u64,
    /// The last version given.
    seq: u64,
    /// The last account snapshot's number ([`SnapKv::sync`]); a full snapshot says the number it
    /// was taken at, and holds every account snapshot up to it.
    part: u64,
}

pub struct SnapKv {
    inner: Mutex<Inner>,
    total_max: u64,
    dirty: AtomicBool,
    path: Option<PathBuf>,
    /// One snapshot written at a time: a save that finds nothing to do knows the last one is on disk.
    saving: Mutex<()>,
    /// Account snapshots on disk, by number: gone once a full snapshot holds them.
    parts: Mutex<Vec<(u64, PathBuf)>>,
}

fn live(e: &Entry) -> bool {
    e.expires_at.is_none_or(|t| t > now_s())
}

fn entry_bytes(key: &str, v: &[u8]) -> u64 {
    (key.len() + v.len()) as u64
}

const MAGIC: &[u8; 8] = b"SPKVSNP1";
/// After the entries: the version sequence. A version given to a key that was deleted since is
/// not in any entry, and must not be given again after a restart. A binary from before reads
/// the entries and ignores this tail, so the snapshot stays readable both ways (runbook §9).
const SEQ_TAIL: &[u8; 8] = b"SPKVSEQ1";
/// After the sequence: the number of the last account snapshot this one holds (both tails are
/// skipped by a binary from before).
const PART_TAIL: &[u8; 8] = b"SPKVPRT1";
/// One account's keys on disk next to the full snapshot (`<snapshot>.acct-<number>`): a move back
/// is durable without writing every account ([`SnapKv::sync`]). Read after the full snapshot, if
/// newer than it, in place of what it has of the account.
const PART_MAGIC: &[u8; 8] = b"SPKVACC1";

fn put_entry(out: &mut Vec<u8>, a: u64, ns: &str, key: &str, e: &Entry) {
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&e.version.to_le_bytes());
    out.extend_from_slice(&e.expires_at.unwrap_or(0).to_le_bytes());
    for part in [ns.as_bytes(), key.as_bytes(), &e.value] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
}

/// A reader of a snapshot's bytes.
struct Take<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Take<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("truncated snapshot")?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
    }
    fn part(&mut self) -> Result<Vec<u8>, String> {
        let l = u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()) as usize;
        Ok(self.bytes(l)?.to_vec())
    }
    fn entry(&mut self) -> Result<((u64, String, String), Entry), String> {
        let account = self.u64()?;
        let version = self.u64()?;
        let exp = self.u64()?;
        let ns = String::from_utf8(self.part()?).map_err(|_| "bad namespace")?;
        let key = String::from_utf8(self.part()?).map_err(|_| "bad key")?;
        let value = self.part()?;
        Ok(((account, ns, key), Entry { value, version, expires_at: (exp != 0).then_some(exp) }))
    }
    /// `tag` and a number next, if they are.
    fn tail(&mut self, tag: &[u8; 8]) -> Option<u64> {
        if self.b.len() >= self.at + 16 && &self.b[self.at..self.at + 8] == tag {
            self.at += 8;
            return self.u64().ok();
        }
        None
    }
}

impl SnapKv {
    /// Empty, or what the snapshot at `path` holds. A snapshot that does not read is an error:
    /// starting empty over it would lose the data at the next save.
    pub fn open(path: Option<&Path>, total_max: u64) -> Result<SnapKv, String> {
        let kv = SnapKv { inner: Mutex::new(Inner::default()), total_max, dirty: AtomicBool::new(false), path: path.map(Path::to_path_buf), saving: Mutex::new(()), parts: Mutex::new(Vec::new()) };
        if let Some(p) = path {
            match std::fs::read(p) {
                Ok(b) => kv.restore(&b).map_err(|e| format!("{}: {e} (move the file away to start with an empty KV)", p.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
            kv.restore_parts(p)?;
        }
        Ok(kv)
    }

    /// The account snapshots next to the full one at `p`: those newer than it, in their order, in
    /// place of what it has of their accounts. The next full snapshot holds them, and they go.
    fn restore_parts(&self, p: &Path) -> Result<(), String> {
        let (Some(dir), Some(name)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) else { return Ok(()) };
        let prefix = format!("{name}.acct-");
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
            let file = e.file_name();
            if let Some(n) = file.to_str().and_then(|f| f.strip_prefix(&prefix)).and_then(|n| n.parse::<u64>().ok()) {
                found.push((n, e.path()));
            }
        }
        found.sort();
        let mut g = self.inner.lock().unwrap();
        let held = g.part;
        for (n, path) in &found {
            g.part = g.part.max(*n);
            if *n <= held {
                continue;
            }
            let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let bad = |e: String| format!("{}: {e} (move the file away to start without what it holds)", path.display());
            let mut t = Take { b: &b, at: 0 };
            if t.bytes(8).map_err(bad)? != PART_MAGIC {
                return Err(bad("not an account snapshot".into()));
            }
            let (account, seq, count) = (t.u64().map_err(bad)?, t.u64().map_err(bad)?, t.u64().map_err(bad)?);
            let old: Vec<_> = g.map.range((account, String::new(), String::new())..).take_while(|((a, ..), _)| *a == account).map(|(k, _)| k.clone()).collect();
            for k in old {
                if let Some(e) = g.map.remove(&k) {
                    let bytes = entry_bytes(&k.2, &e.value);
                    *g.used.entry(account).or_default() -= bytes;
                    g.total -= bytes;
                }
            }
            for _ in 0..count {
                let (k, e) = t.entry().map_err(bad)?;
                if k.0 != account {
                    return Err(bad(format!("a key of account {} in the snapshot of account {account}", k.0)));
                }
                let bytes = entry_bytes(&k.2, &e.value);
                *g.used.entry(account).or_default() += bytes;
                g.total += bytes;
                g.seq = g.seq.max(e.version);
                g.map.insert(k, e);
            }
            g.seq = g.seq.max(seq);
            self.dirty.store(true, Ordering::Release);
        }
        *self.parts.lock().unwrap() = found;
        Ok(())
    }

    fn restore(&self, b: &[u8]) -> Result<(), String> {
        let mut t = Take { b, at: 0 };
        if t.bytes(8)? != MAGIC {
            return Err("not a KV snapshot".into());
        }
        let n = t.u64()?;
        let mut g = self.inner.lock().unwrap();
        for _ in 0..n {
            let (k, e) = t.entry()?;
            let bytes = entry_bytes(&k.2, &e.value);
            *g.used.entry(k.0).or_default() += bytes;
            g.total += bytes;
            g.seq = g.seq.max(e.version);
            g.map.insert(k, e);
        }
        if let Some(seq) = t.tail(SEQ_TAIL) {
            g.seq = g.seq.max(seq);
            if let Some(part) = t.tail(PART_TAIL) {
                g.part = part;
            }
        }
        Ok(())
    }

    /// The full snapshot and the number of the last account snapshot it holds.
    fn encode(&self) -> (Vec<u8>, u64) {
        let g = self.inner.lock().unwrap();
        let mut out = Vec::with_capacity(32 + g.total as usize + g.map.len() * 40);
        out.extend_from_slice(MAGIC);
        let alive: Vec<_> = g.map.iter().filter(|(_, e)| live(e)).collect();
        out.extend_from_slice(&(alive.len() as u64).to_le_bytes());
        for ((a, ns, key), e) in alive {
            put_entry(&mut out, *a, ns, key, e);
        }
        out.extend_from_slice(SEQ_TAIL);
        out.extend_from_slice(&g.seq.to_le_bytes());
        out.extend_from_slice(PART_TAIL);
        out.extend_from_slice(&g.part.to_le_bytes());
        (out, g.part)
    }

    /// One account's keys and the version sequence, on disk now (fsync) next to the full snapshot:
    /// as much work as the account has, not the whole KV — the full snapshot is taken later, by
    /// the period, and holds it. `None`: no snapshot file (in memory only).
    pub fn save_account(&self, account: u64) -> Result<Option<usize>, String> {
        let Some(p) = &self.path else { return Ok(None) };
        let (data, n) = {
            let mut g = self.inner.lock().unwrap();
            g.part += 1;
            let mut out = Vec::new();
            out.extend_from_slice(PART_MAGIC);
            out.extend_from_slice(&account.to_le_bytes());
            out.extend_from_slice(&g.seq.to_le_bytes());
            let alive: Vec<_> = g.map.range((account, String::new(), String::new())..).take_while(|((a, ..), _)| *a == account).filter(|(_, e)| live(e)).collect();
            out.extend_from_slice(&(alive.len() as u64).to_le_bytes());
            for ((a, ns, key), e) in alive {
                put_entry(&mut out, *a, ns, key, e);
            }
            (out, g.part)
        };
        let path = PathBuf::from(format!("{}.acct-{n}", p.display()));
        crate::store::write_atomic(&path, &data, 0o600).map_err(|e| format!("{}: {e}", path.display()))?;
        self.parts.lock().unwrap().push((n, path));
        // a full snapshot taken before this one's number does not hold it: the next one must
        self.dirty.store(true, Ordering::Release);
        Ok(Some(data.len()))
    }

    /// Write the snapshot if anything changed since the last one. Returns the bytes written.
    pub fn save(&self) -> Result<Option<usize>, String> {
        let Some(p) = &self.path else { return Ok(None) };
        let _one = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(None);
        }
        let (data, held) = self.encode();
        match crate::store::write_atomic(p, &data, 0o600) {
            Ok(()) => {
                let gone: Vec<PathBuf> = {
                    let mut parts = self.parts.lock().unwrap();
                    let (gone, keep) = std::mem::take(&mut *parts).into_iter().partition(|(n, _)| *n <= held);
                    *parts = keep;
                    gone.into_iter().map(|(_, p)| p).collect()
                };
                for g in gone {
                    let _ = std::fs::remove_file(g);
                }
                Ok(Some(data.len()))
            }
            Err(e) => {
                self.dirty.store(true, Ordering::Release);
                Err(format!("{}: {e}", p.display()))
            }
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().unwrap().total
    }

    pub fn keys(&self) -> usize {
        self.inner.lock().unwrap().map.len()
    }
}

impl Kv for SnapKv {
    /// The keys are here, not on the node: the node's entry must not serve them (it would write
    /// into a KV of its own that the gateway's path never reads — docs/KV_MIGRATION.md).
    fn node_holds(&self, _account: u64) -> bool {
        false
    }
    fn get(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64)>> {
        check_key(ns, key)?;
        let g = self.inner.lock().unwrap();
        Ok(g.map.get(&(account, ns.into(), key.into())).filter(|e| live(e)).map(|e| (e.value.clone(), e.version)))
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
        if let Some(e) = g.map.remove(&(account, ns.to_string(), key.to_string())) {
            let b = entry_bytes(key, &e.value);
            *g.used.entry(account).or_default() -= b;
            g.total -= b;
            self.dirty.store(true, Ordering::Release);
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
        let mut out: Vec<ListedKey> = Vec::new();
        let mut next = None;
        for ((a, n, k), e) in g.map.range((account, ns.to_string(), start)..) {
            if *a != account || n != ns || !k.starts_with(prefix) {
                break;
            }
            if cursor.is_some_and(|c| k.as_str() <= c) || !live(e) {
                continue;
            }
            if out.len() == limit {
                next = out.last().map(|l| l.key.clone());
                break;
            }
            out.push(ListedKey { key: k.clone(), version: e.version, expires_at: e.expires_at });
        }
        Ok((out, next))
    }

    fn incr(&self, account: u64, ns: &str, key: &str, delta: i64, q: &KvQuota) -> R<i64> {
        // Decimal text; the key keeps its TTL (as in the service).
        loop {
            let (cur, ver, exp) = {
                check_key(ns, key)?;
                let g = self.inner.lock().unwrap();
                match g.map.get(&(account, ns.into(), key.into())).filter(|e| live(e)) {
                    Some(e) => (parse_counter(&e.value)?, e.version, e.expires_at),
                    None => (0, 0, None),
                }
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

impl SnapKv {
    /// [`Kv::batch`] under the one lock: a snapshot holds all of it or none of it.
    fn batch_impl(&self, account: u64, ns: &str, ops: &[KvOp], q: &KvQuota) -> R<Vec<u64>> {
        let mut g = self.inner.lock().unwrap();
        let g = &mut *g;
        let used = g.used.get(&account).copied().unwrap_or(0);
        let delta = plan_batch(ns, ops, q, used, |k| match g.map.get(&(account, ns.to_string(), k.to_string())) {
            Some(e) => (if live(e) { e.version } else { 0 }, entry_bytes(k, &e.value)),
            None => (0, 0),
        })?;
        if delta > 0 && g.total + delta as u64 > self.total_max {
            return Err(ErrCode::Limit);
        }
        g.used.insert(account, (used as i64 + delta) as u64);
        g.total = (g.total as i64 + delta) as u64;
        let now = now_s();
        let versions = ops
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
            .collect();
        self.dirty.store(true, Ordering::Release);
        Ok(versions)
    }

    /// Write with an absolute expiry; `if_version` 0: only if absent.
    #[allow(clippy::too_many_arguments)]
    fn write(&self, account: u64, ns: &str, key: &str, value: &[u8], expires_at: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64> {
        check_key(ns, key)?;
        if value.len() > q.value_max {
            return Err(ErrCode::TooLarge);
        }
        let mut g = self.inner.lock().unwrap();
        let k = (account, ns.to_string(), key.to_string());
        let old = g.map.get(&k);
        let cur_version = old.filter(|e| live(e)).map(|e| e.version).unwrap_or(0);
        if if_version.is_some_and(|want| want != cur_version) {
            return Err(ErrCode::Conflict);
        }
        let old_bytes = old.map(|e| entry_bytes(key, &e.value)).unwrap_or(0);
        let new_bytes = entry_bytes(key, value);
        let used = g.used.get(&account).copied().unwrap_or(0) - old_bytes + new_bytes;
        let total = g.total - old_bytes + new_bytes;
        if used > q.bytes || (new_bytes > old_bytes && total > self.total_max) {
            return Err(ErrCode::Limit);
        }
        g.used.insert(account, used);
        g.total = total;
        g.seq += 1;
        let version = g.seq;
        g.map.insert(k, Entry { value: value.to_vec(), version, expires_at });
        self.dirty.store(true, Ordering::Release);
        Ok(version)
    }
}

/// A move of an account's KV to the node and back (`SPARK_KV=cell` with `SPARK_KV_FROM=memory`,
/// `spark_gw::kv_move`, docs/KV_MIGRATION.md): this KV is where the keys come from, and where a
/// move back puts them. The version sequence is the whole store's, so it is every account's
/// highest version.
impl KvStore for SnapKv {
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
    fn record(&self, account: u64, ns: &str, key: &str) -> R<Option<KvRecord>> {
        check_key(ns, key)?;
        let g = self.inner.lock().unwrap();
        Ok(g.map.get(&(account, ns.into(), key.into())).filter(|e| live(e)).map(|e| KvRecord { key: key.to_string(), value: e.value.clone(), version: e.version, expires_at: e.expires_at }))
    }
    /// Under the one lock, so a snapshot has all of an import or none of it. The node-wide cap is
    /// not applied: the keys were this node's before.
    fn import(&self, account: u64, ns: &str, items: &[KvItem], floor: Option<u64>) -> R<()> {
        for i in items {
            check_key(ns, i.key())?;
        }
        let mut g = self.inner.lock().unwrap();
        let g = &mut *g;
        let now = now_s();
        for i in items {
            let k = (account, ns.to_string(), i.key().to_string());
            if let Some(old) = g.map.remove(&k) {
                let b = entry_bytes(i.key(), &old.value);
                *g.used.entry(account).or_default() -= b;
                g.total -= b;
            }
            if let KvItem::Put(r) = i {
                if r.expires_at.is_none_or(|t| t > now) {
                    let b = entry_bytes(&r.key, &r.value);
                    *g.used.entry(account).or_default() += b;
                    g.total += b;
                    g.seq = g.seq.max(r.version);
                    g.map.insert(k, Entry { value: r.value.clone(), version: r.version, expires_at: r.expires_at });
                }
            }
        }
        if let Some(f) = floor {
            g.seq = g.seq.max(f);
        }
        self.dirty.store(true, Ordering::Release);
        Ok(())
    }
    /// The account's keys on disk now (fsync, [`SnapKv::save_account`]): a move back to the gateway
    /// is durable before the account's home says so (docs/KV_MIGRATION.md).
    fn sync(&self, account: u64) -> R<()> {
        self.save_account(account).map(|_| ()).map_err(|e| {
            eprintln!("[spark-serve] KV snapshot: {e}");
            ErrCode::Unavailable
        })
    }
    /// Under the one lock: the whole namespace at one moment.
    fn digest(&self, account: u64, ns: &str, at: u64) -> R<NsDigest> {
        let g = self.inner.lock().unwrap();
        let mut d = DigestBuilder::default();
        for ((a, n, k), e) in g.map.range((account, ns.to_string(), String::new())..) {
            if *a != account || n != ns {
                break;
            }
            if live(e) && live_after(e.expires_at, at) {
                d.add(k, e.version, e.expires_at, &e.value);
            }
        }
        Ok(d.finish())
    }
}

/// `SPARK_KV=service`: the client of the KV service (docs/S1_DESIGN.md §9.1; the contract in
/// `spark_gw::kv_http::wire`). `url`: where the service answers (`https://`); the token comes
/// from `token_file` (0600, owner only). The service is looked at once for the log; if it does not
/// answer, the front still starts and apps get `UNAVAILABLE` until it does.
pub fn service_kv(url: Option<&str>, token_file: &Path, cfg: HttpKvConfig) -> Result<Arc<HttpKv>, String> {
    let url = url.ok_or("SPARK_KV=service needs SPARK_KV_URL (where the KV service answers, https://)")?;
    let token = spark_gw::kv_http::token_from_file(token_file).map_err(|e| format!("SPARK_KV_TOKEN_FILE: {e}"))?;
    let kv = HttpKv::new(url, token, cfg)?;
    eprintln!("[spark-serve] KV service {}: {}", kv.base(), kv.probe());
    Ok(Arc::new(kv))
}

/// Periodic snapshot: every `every`, if anything changed.
pub fn snapshot_loop(kv: Arc<SnapKv>, every: std::time::Duration, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Acquire) {
        let t = std::time::Instant::now();
        while t.elapsed() < every && !stop.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if let Err(e) = kv.save() {
            let _ = writeln!(std::io::stderr(), "[spark-serve] KV snapshot: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: KvQuota = KvQuota { bytes: 1000, value_max: 100 };

    #[test]
    fn a_batch_is_all_or_nothing_and_a_snapshot_holds_all_of_it() {
        use spark_gw::backends::KvOp::{Check, Delete, Put};
        let dir = std::env::temp_dir().join(format!("spark-serve-kvb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("kv.snapshot");
        let _ = std::fs::remove_file(&p);
        let kv = SnapKv::open(Some(&p), 1 << 20).unwrap();
        let put = |k: &str, v: &str, c: Option<u64>| Put { key: k.into(), value: v.as_bytes().to_vec(), ttl_s: None, if_version: c };
        let vs = kv.batch(1, "default", &[put("state", "s1", Some(0)), put("old", "o", None)], &Q).unwrap();
        assert_eq!(vs, [1, 2]);
        // A condition that does not hold, a quota that would be passed: nothing changes.
        let before = (kv.total_bytes(), kv.keys());
        assert_eq!(kv.batch(1, "default", &[put("log/1", "e", None), put("state", "s2", Some(7))], &Q), Err(ErrCode::Conflict));
        let over: Vec<_> = std::iter::once(put("log/1", "e", None)).chain((0..12).map(|i| put(&format!("f{i}"), &"x".repeat(90), None))).collect();
        assert_eq!(kv.batch(1, "default", &over, &Q), Err(ErrCode::Limit));
        assert_eq!((kv.total_bytes(), kv.keys()), before);
        assert_eq!(kv.get(1, "default", "log/1").unwrap(), None);
        // put + delete + check together; then the snapshot has all of it.
        let vs = kv.batch(1, "default", &[put("state", "s2", Some(1)), Delete { key: "old".into(), if_version: Some(2) }, Check { key: "none".into(), if_version: 0 }], &Q).unwrap();
        assert_eq!(vs, [3, 0, 0]);
        assert_eq!(kv.batch(1, "default", &[put("a", "1", None), Delete { key: "a".into(), if_version: None }], &Q), Err(ErrCode::BadArg));
        kv.save().unwrap();
        let again = SnapKv::open(Some(&p), 1 << 20).unwrap();
        assert_eq!(again.get(1, "default", "state").unwrap(), Some((b"s2".to_vec(), 3)));
        assert_eq!(again.get(1, "default", "old").unwrap(), None);
        assert_eq!(again.total_bytes(), kv.total_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_semantics_as_memkv_and_a_snapshot_survives() {
        let dir = std::env::temp_dir().join(format!("spark-serve-kv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("kv.snapshot");
        let _ = std::fs::remove_file(&p);
        let kv = SnapKv::open(Some(&p), 1 << 20).unwrap();
        assert_eq!(kv.put(1, "default", "a", b"1", None, None, &Q), Ok(1));
        assert_eq!(kv.put(1, "default", "a", b"2", None, Some(1), &Q), Ok(2));
        assert_eq!(kv.put(1, "default", "a", b"3", None, Some(1), &Q), Err(ErrCode::Conflict));
        assert_eq!(kv.get(2, "default", "a").unwrap(), None, "accounts are separate");
        assert_eq!(kv.incr(1, "default", "n", 5, &Q), Ok(5));
        for k in ["p/1", "p/2", "p/3"] {
            kv.put(1, "default", k, b"x", None, None, &Q).unwrap();
        }
        let (page, cur) = kv.list(1, "default", "p/", None, 2).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(kv.list(1, "default", "p/", cur.as_deref(), 2).unwrap().0.len(), 1);
        kv.put(1, "default", "gone", b"x", None, None, &Q).unwrap();
        kv.delete(1, "default", "gone").unwrap();
        assert!(kv.save().unwrap().is_some());
        assert!(kv.save().unwrap().is_none(), "nothing changed, nothing written");

        let again = SnapKv::open(Some(&p), 1 << 20).unwrap();
        assert_eq!(again.get(1, "default", "a").unwrap(), Some((b"2".to_vec(), 2)));
        let n_version = kv.get(1, "default", "n").unwrap().unwrap().1;
        assert_eq!(again.get(1, "default", "n").unwrap(), Some((b"5".to_vec(), n_version)));
        assert_eq!(again.get(1, "default", "gone").unwrap(), None);
        assert_eq!(again.total_bytes(), kv.total_bytes());
        // The key written last was deleted; its version is still not given again after a restart.
        let last = again.inner.lock().unwrap().seq;
        assert_eq!(last, kv.inner.lock().unwrap().seq);
        assert!(again.put(1, "default", "gone", b"y", None, None, &Q).unwrap() > last);
        // The quota counts what was restored.
        let mut i = 0;
        while again.put(1, "default", &format!("f{i}"), &[0; 90], None, None, &Q).is_ok() {
            i += 1;
        }
        assert!(i < 11, "per-account quota of 1000 bytes holds after a restart ({i} more fitted)");
        std::fs::write(&p, b"garbage").unwrap();
        assert!(SnapKv::open(Some(&p), 1 << 20).is_err(), "a bad snapshot is not silently replaced");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_shared_behaviour_suite() {
        let q = KvQuota { bytes: 4000, value_max: 100 };
        spark_gw::kv_http::suite::run(&SnapKv::open(None, 1 << 20).unwrap(), 1, 2, &q);
        spark_gw::kv_http::suite::run_batch(&SnapKv::open(None, 1 << 20).unwrap(), 3, &q);
    }

    #[test]
    fn a_snapshot_without_the_sequence_tail_still_reads() {
        let kv = SnapKv::open(None, 1 << 20).unwrap();
        kv.put(1, "default", "a", b"1", None, None, &Q).unwrap();
        let v = kv.put(1, "default", "a", b"2", None, None, &Q).unwrap();
        let mut b = kv.encode().0;
        b.truncate(b.len() - 32); // what a binary from before writes
        let again = SnapKv::open(None, 1 << 20).unwrap();
        again.restore(&b).unwrap();
        assert_eq!(again.get(1, "default", "a").unwrap(), Some((b"2".to_vec(), v)));
        assert!(again.put(1, "default", "b", b"x", None, None, &Q).unwrap() > v);
    }

    /// A move back is on disk by the account's own snapshot: what it holds after a restart, in
    /// place of an older full one; the next full snapshot holds it and it goes.
    #[test]
    fn an_account_snapshot_is_read_over_the_full_one_until_the_next() {
        let dir = std::env::temp_dir().join(format!("snapkv-part-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("kv.snapshot");
        let kv = SnapKv::open(Some(&p), 1 << 20).unwrap();
        kv.put(1, "default", "a", b"old", None, None, &Q).unwrap();
        kv.put(2, "default", "x", b"2", None, None, &Q).unwrap();
        kv.save().unwrap();
        kv.put(1, "default", "a", b"new", None, None, &Q).unwrap();
        let vb = kv.put(1, "default", "b", b"b", None, None, &Q).unwrap();
        kv.put(2, "default", "x", b"not synced", None, None, &Q).unwrap();
        KvStore::sync(&kv, 1).unwrap();
        let parts = || std::fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".acct-")).count();
        assert_eq!(parts(), 1);
        drop(kv); // a crash: no full snapshot after the account's
        let kv = SnapKv::open(Some(&p), 1 << 20).unwrap();
        assert_eq!(kv.get(1, "default", "a").unwrap().map(|v| v.0), Some(b"new".to_vec()));
        assert_eq!(kv.get(1, "default", "b").unwrap(), Some((b"b".to_vec(), vb)));
        assert_eq!(kv.get(2, "default", "x").unwrap().map(|v| v.0), Some(b"2".to_vec()), "other accounts: the full snapshot");
        assert!(kv.put(3, "default", "c", b"c", None, None, &Q).unwrap() > vb + 1, "no version given again");
        kv.delete(1, "default", "b").unwrap();
        kv.save().unwrap();
        assert_eq!(parts(), 0, "the full snapshot holds it now");
        let kv = SnapKv::open(Some(&p), 1 << 20).unwrap();
        assert_eq!(kv.get(1, "default", "b").unwrap(), None, "an older account snapshot is not read over a newer full one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Numbers for docs/KV_MIGRATION.md: a gateway KV of 1 GiB on disk, the full snapshot against
    /// one account's. `SNAPKV_DIR=<a directory on the disk> cargo test --release -p spark-serve
    /// --lib -- --ignored --nocapture snapshot_numbers`.
    #[test]
    #[ignore = "writes 1 GiB; prints numbers"]
    fn snapshot_numbers() {
        let base = std::env::var("SNAPKV_DIR").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
        let dir = base.join(format!("snapkv-numbers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("kv.snapshot");
        let kv = SnapKv::open(Some(&p), 2 << 30).unwrap();
        let big = KvQuota { bytes: 1 << 31, value_max: 1 << 20 };
        let v: Vec<u8> = (0..64 << 10).map(|i| (i * 7 % 251) as u8).collect();
        for a in 0..64u64 {
            for k in 0..256 {
                kv.put(a, "default", &format!("k/{k:05}"), &v, None, None, &big).unwrap();
            }
        }
        for k in 0..1000 {
            kv.put(999, "default", &format!("k/{k:05}"), &v[..1024], None, None, &big).unwrap();
        }
        println!("[snapkv] {} keys, {} MiB", kv.keys(), kv.total_bytes() >> 20);
        let t = std::time::Instant::now();
        let (d, _) = kv.encode();
        let enc = t.elapsed();
        drop(d);
        kv.dirty.store(true, Ordering::Release);
        let t = std::time::Instant::now();
        let n = kv.save().unwrap().unwrap();
        println!("[snapkv] full snapshot: {} MiB in {} ms (of it the encode, all accounts' KV held: {} ms)", n >> 20, t.elapsed().as_millis(), enc.as_millis());
        for (a, what) in [(999u64, "1000 keys / 1 MiB"), (5, "256 keys / 16 MiB")] {
            let t = std::time::Instant::now();
            let n = kv.save_account(a).unwrap().unwrap();
            println!("[snapkv] account snapshot ({what}): {} KiB in {} ms", n >> 10, t.elapsed().as_millis());
        }
        drop(kv);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_node_wide_cap_holds_for_all_accounts_together() {
        let kv = SnapKv::open(None, 250).unwrap();
        assert!(kv.put(1, "default", "a", &[0; 99], None, None, &Q).is_ok());
        assert!(kv.put(2, "default", "a", &[0; 99], None, None, &Q).is_ok());
        assert_eq!(kv.put(3, "default", "a", &[0; 99], None, None, &Q), Err(ErrCode::Limit));
        assert!(kv.put(1, "default", "a", &[0; 10], None, None, &Q).is_ok(), "shrinking is always allowed");
        assert!(kv.put(3, "default", "a", &[0; 99], None, None, &Q).is_ok());
    }
}
