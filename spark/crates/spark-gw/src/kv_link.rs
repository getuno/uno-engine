// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! env.KV on the node's guardian over the data link (`SPARK_KV=cell`, GAPS D1): the same
//! `/internal/kv/...` contract [`crate::kv_http::HttpKv`] speaks to the Uno KV service (built and
//! read by [`crate::kv_http::wire`] only), inside a `Frame::GuardianReq` — no token: the link is
//! the gateway's credential, as for [`crate::data_link::LinkSpace`].
//!
//! The node keeps the app's keys in its journal (the space `kv:<account>`), so a request that
//! came in through the node's edge and one that came through this gateway read and write the same
//! keys. The gateway keeps doing what only it knows: the binding and `_run` mapping of the
//! namespace, per-call and plan metering (`exec.rs`), the plan's quota — sent along on writes
//! ([`KV_BYTES_HEADER`], [`KV_VALUE_MAX_HEADER`]) because the node does not know the plan.
//! Batches are all or nothing on the node (`POST {ns}`), so `env.KV.batch` works here, unlike
//! with the KV service.

use crate::backends::{KV_TTL_MIN, Kv, KvOp, KvQuota, ListedKey, R, check_key, valid_ns};
use crate::console::http::error_code;
use crate::data_link::DataLink;
use crate::kv_http::wire::{self, Body, Request, Verdict};
use serde_json::{Value, json};
use spark_proto::ErrCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The plan's quota on a write (the node's guardian: `uno_guardian_link::kv`).
pub const KV_BYTES_HEADER: &str = "x-uno-kv-bytes";
pub const KV_VALUE_MAX_HEADER: &str = "x-uno-kv-value-max";
/// [`LinkKv`]'s reads of keys for a move in flight at once over the link.
pub const RECORDS_IN_FLIGHT: usize = 16;

pub struct LinkKv {
    link: Arc<DataLink>,
    /// Deadline of one exchange.
    request: Duration,
    t0: Instant,
    logged_ms: AtomicU64,
}

impl std::fmt::Debug for LinkKv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkKv").field("link", &self.link).finish()
    }
}

struct Answer {
    verdict: Verdict,
    version: Option<u64>,
    /// [`wire::EXPIRES_HEADER`]: `Some(None)` no expiry, `None` the node did not say.
    expires: Option<Option<u64>>,
    body: Vec<u8>,
}

impl LinkKv {
    pub fn new(link: Arc<DataLink>, request: Duration) -> LinkKv {
        LinkKv { link, request, t0: Instant::now(), logged_ms: AtomicU64::new(0) }
    }

    /// The node does not answer as it should: `UNAVAILABLE` to the app, the reason to the
    /// operator's log at most once every 10 s (the operation and the status, never the key).
    fn down(&self, op: wire::Op, why: String) -> ErrCode {
        self.log(|| format!("node KV unavailable over the data link ({}: {why})", op.name()));
        ErrCode::Unavailable
    }

    /// A line of the operator's log, at most one every 10 s whatever it says.
    fn log(&self, line: impl FnOnce() -> String) {
        let now = self.t0.elapsed().as_millis() as u64;
        let last = self.logged_ms.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 10_000) && self.logged_ms.compare_exchange(last, now.max(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            eprintln!("[spark-gw] {}", line());
        }
    }

    fn exchange(&self, account: u64, r: &Request, q: Option<&KvQuota>) -> R<Answer> {
        if account == 0 {
            return Err(ErrCode::Denied);
        }
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let mut headers = vec![
            ("x-uno-account".to_string(), account.to_string()),
            // The node has no wall clock of its own (DATA_LINK.md §5.2 (4)): it learns it here.
            ("x-uno-now".to_string(), now_ms.to_string()),
        ];
        if let Some(q) = q {
            headers.push((KV_BYTES_HEADER.into(), q.bytes.to_string()));
            headers.push((KV_VALUE_MAX_HEADER.into(), q.value_max.to_string()));
        }
        let body = match &r.body {
            Body::None => Vec::new(),
            Body::Bytes(b) => {
                headers.push(("content-type".into(), "application/octet-stream".into()));
                b.clone()
            }
            Body::Json(j) => {
                headers.push(("content-type".into(), "application/json".into()));
                j.to_string().into_bytes()
            }
        };
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        let head = json!({ "method": r.method, "path": path, "query": query, "headers": headers }).to_string().into_bytes();
        // The answer's body up to what this request takes (`r.cap`): over one message of the
        // guardian's ring it comes in parts from a node with `caps=parts` (a 1 MiB value).
        let (rhead, rbody) = match self.link.guardian_room(head, body, self.request, r.cap) {
            Ok(x) => x,
            Err(ErrCode::Timeout) => return Err(ErrCode::Timeout),
            Err(ErrCode::TooLarge) => return Err(ErrCode::TooLarge),
            Err(e) => return Err(self.down(r.op, format!("{e:?}"))),
        };
        let h: Value = serde_json::from_slice(&rhead).unwrap_or(Value::Null);
        let status = h["status"].as_u64().unwrap_or(0) as u16;
        let header = |name: &str| h["headers"].as_array().and_then(|a| a.iter().find(|p| p[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case(name))).and_then(|p| p[1].as_str().map(str::to_string)));
        let version = wire::version_header(header(wire::VERSION_HEADER).as_deref());
        let expires = header(wire::EXPIRES_HEADER).and_then(|e| e.parse::<u64>().ok()).map(|e| (e > 0).then_some(e));
        if rbody.len() > r.cap {
            return Err(self.down(r.op, format!("status {status}: the answer is over {} bytes", r.cap)));
        }
        let code = if (200..300).contains(&status) { String::new() } else { error_code(&rbody) };
        // The node's own refusals that are not the KV's (`no_clock`, `copy_unavailable`): down —
        // `UNAVAILABLE`, retry. Its data at the ceiling (`507 storage_full`): `LIMIT`, as the
        // plan's quota (`wire::verdict`) — retrying would not help; the operator sees why.
        if status == 507 {
            self.log(|| format!("node KV full: {} refused, the node's data is at its ceiling (507 {code}); the app gets LIMIT", r.op.name()));
        }
        match wire::verdict(r.op, status, &code) {
            Verdict::Down(why) => Err(self.down(r.op, why)),
            Verdict::Fail(e) => Err(e),
            verdict => Ok(Answer { verdict, version, expires, body: rbody }),
        }
    }

    /// A write: if the namespace is not there yet, create it and write once more.
    fn write(&self, account: u64, ns: &str, r: &Request, q: &KvQuota) -> R<Answer> {
        let a = self.exchange(account, r, Some(q))?;
        if a.verdict != Verdict::NsMissing {
            return Ok(a);
        }
        self.exchange(account, &wire::create_ns(ns), Some(q))?;
        let a = self.exchange(account, r, Some(q))?;
        if a.verdict == Verdict::NsMissing {
            return Err(self.down(r.op, "the namespace is still missing after it was created".into()));
        }
        Ok(a)
    }
}

impl Kv for LinkKv {
    fn get(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64)>> {
        check_key(ns, key)?;
        let a = self.exchange(account, &wire::get(ns, key), None)?;
        Ok(match a.verdict {
            Verdict::Done => Some((a.body, a.version.unwrap_or(0))),
            _ => None,
        })
    }

    fn put(&self, account: u64, ns: &str, key: &str, value: &[u8], ttl_s: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64> {
        check_key(ns, key)?;
        if value.len() > q.value_max {
            return Err(ErrCode::TooLarge);
        }
        if ttl_s.is_some_and(|t| t < KV_TTL_MIN) {
            return Err(ErrCode::BadArg);
        }
        let a = self.write(account, ns, &wire::put(ns, key, value, ttl_s, if_version), q)?;
        wire::put_answer(&a.body).ok_or_else(|| self.down(wire::Op::Put, "no version in the answer".into()))
    }

    fn delete(&self, account: u64, ns: &str, key: &str) -> R<()> {
        check_key(ns, key)?;
        self.exchange(account, &wire::delete(ns, key), None).map(|_| ())
    }

    fn list(&self, account: u64, ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> R<(Vec<ListedKey>, Option<String>)> {
        if !valid_ns(ns) || cursor.is_some_and(|c| c.len() > 4096) {
            return Err(ErrCode::BadArg);
        }
        let a = self.exchange(account, &wire::list(ns, prefix, cursor, limit), None)?;
        match a.verdict {
            Verdict::Done => wire::list_answer(&a.body).ok_or_else(|| self.down(wire::Op::List, "the key list does not read".into())),
            _ => Ok((Vec::new(), None)),
        }
    }

    fn incr(&self, account: u64, ns: &str, key: &str, delta: i64, q: &KvQuota) -> R<i64> {
        check_key(ns, key)?;
        let a = self.write(account, ns, &wire::incr(ns, key, delta), q)?;
        wire::incr_answer(&a.body).ok_or_else(|| self.down(wire::Op::Incr, "no value in the answer".into()))
    }

    fn batch(&self, account: u64, ns: &str, ops: &[KvOp], q: &KvQuota) -> R<Vec<u64>> {
        // The node checks it all again under its lock; these refuse early what can never pass.
        if ops.is_empty() || ops.len() > crate::backends::KV_BATCH_MAX {
            return Err(ErrCode::BadArg);
        }
        for op in ops {
            check_key(ns, op.key())?;
            if let KvOp::Put { value, .. } = op {
                if value.len() > q.value_max {
                    return Err(ErrCode::TooLarge);
                }
            }
        }
        let a = self.write(account, ns, &wire::batch(ns, ops), q)?;
        wire::batch_answer(&a.body, ops.len()).ok_or_else(|| self.down(wire::Op::Batch, "no versions in the answer".into()))
    }
    fn batch_atomic(&self) -> bool {
        true
    }
}

/// What a move of the account's KV sends with its requests: the node's largest value (an import
/// carries what the gateway took under the plan; the node bounds what it gathers by this).
const MOVE_QUOTA: KvQuota = KvQuota { bytes: u64::MAX, value_max: 1 << 20 };

/// A move of an account's KV to or from the node (docs/KV_MIGRATION.md): the node's guardian
/// carries keys over with their versions and expiries (`POST {ns}?import=1`, one journal entry an
/// import) and says what a namespace holds (`GET {ns}?digest=1`) from its rows alone.
impl crate::kv_move::KvStore for LinkKv {
    fn namespaces(&self, account: u64) -> R<Vec<String>> {
        let a = self.exchange(account, &wire::namespaces(), None)?;
        wire::namespaces_answer(&a.body).map(|(ns, _)| ns).ok_or_else(|| self.down(wire::Op::Namespaces, "the namespaces do not read".into()))
    }
    fn version_high(&self, account: u64) -> R<u64> {
        let a = self.exchange(account, &wire::namespaces(), None)?;
        wire::namespaces_answer(&a.body).map(|(_, v)| v).ok_or_else(|| self.down(wire::Op::Namespaces, "the namespaces do not read".into()))
    }
    fn import(&self, account: u64, ns: &str, items: &[crate::kv_move::KvItem], floor: Option<u64>) -> R<()> {
        if !valid_ns(ns) {
            return Err(ErrCode::BadArg);
        }
        self.exchange(account, &wire::import(ns, items, floor), Some(&MOVE_QUOTA)).map(|_| ())
    }
    /// One read: the node says the expiry with the value (a node from before the move: by a list).
    fn record(&self, account: u64, ns: &str, key: &str) -> R<Option<crate::kv_move::KvRecord>> {
        check_key(ns, key)?;
        let a = self.exchange(account, &wire::get(ns, key), None)?;
        match (a.verdict, a.version, a.expires) {
            (Verdict::Done, Some(version), Some(expires_at)) => Ok(Some(crate::kv_move::KvRecord { key: key.to_string(), value: a.body, version, expires_at })),
            (Verdict::Done, ..) => crate::kv_move::record_by_list(self, account, ns, key),
            _ => Ok(None),
        }
    }
    fn mark(&self, account: u64, fence: Option<bool>, floor: Option<u64>) -> R<()> {
        self.exchange(account, &wire::mark(fence, floor), Some(&MOVE_QUOTA)).map(|_| ())
    }
    fn epoch(&self) -> u64 {
        if self.link.up() { self.link.generation() } else { 0 }
    }
    /// Up to [`RECORDS_IN_FLIGHT`] reads in flight at once over the link (the switch of a move
    /// back reads its last keys from the node: one round trip for a handful, not one each).
    fn records(&self, account: u64, ns: &str, keys: &[String]) -> Vec<R<Option<crate::kv_move::KvRecord>>> {
        if keys.len() <= 1 {
            return keys.iter().map(|k| self.record(account, ns, k)).collect();
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let got: Vec<std::sync::Mutex<Option<R<Option<crate::kv_move::KvRecord>>>>> = keys.iter().map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|s| {
            for _ in 0..RECORDS_IN_FLIGHT.min(keys.len()) {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(k) = keys.get(i) else { break };
                        *got[i].lock().unwrap() = Some(self.record(account, ns, k));
                    }
                });
            }
        });
        got.into_iter().map(|m| m.into_inner().unwrap().unwrap_or(Err(ErrCode::Internal))).collect()
    }
    fn digests(&self, account: u64, at: u64) -> R<crate::kv_move::Digests> {
        let a = self.exchange(account, &wire::digests(at), None)?;
        if let Some(d) = (a.verdict == Verdict::Done).then(|| wire::digests_answer(&a.body)).flatten() {
            return Ok(d);
        }
        // a node from before: namespace by namespace
        let mut namespaces = std::collections::BTreeMap::new();
        for ns in self.namespaces(account)? {
            let d = self.digest(account, &ns, at)?;
            namespaces.insert(ns, d);
        }
        Ok(crate::kv_move::Digests { namespaces, vhigh: self.version_high(account)? })
    }
    fn digest(&self, account: u64, ns: &str, at: u64) -> R<crate::kv_move::NsDigest> {
        let a = self.exchange(account, &wire::digest(ns, at), None)?;
        match a.verdict {
            Verdict::Done => wire::digest_answer(&a.body).ok_or_else(|| self.down(wire::Op::Digest, "the digest does not read".into())),
            _ => Ok(crate::kv_move::DigestBuilder::default().finish()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_proto::Frame;
    use spark_proto::io::{read_frame, write_frame};
    use std::io::Write;
    use std::net::TcpListener;

    /// A node whose guardian refuses every KV request as `answer` says (status, code, headers).
    fn node(answer: fn(&str) -> (u16, &'static str)) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: format!("test node; {}", spark_proto::CAP_GUARDIAN).into_bytes(), max_cells: 0 }).unwrap();
            while let Ok((id, f)) = read_frame(&mut s) {
                if let Frame::GuardianReq { head, .. } = f {
                    let h: Value = serde_json::from_slice(&head).unwrap();
                    let (status, code) = answer(h["path"].as_str().unwrap_or(""));
                    // as the guardian answers them (`uno_guardian_link`: `copy_unavailable`, `api::storage_error`)
                    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
                    if code == "copy_unavailable" {
                        headers.push(("retry-after".into(), "1".into()));
                    }
                    let body = json!({"error": code, "message": "test"}).to_string().into_bytes();
                    write_frame(&mut s, id, &Frame::GuardianResp { head: crate::data_link::resp_head(status, &headers), body }).unwrap();
                }
            }
        });
        addr
    }

    const Q: KvQuota = KvQuota { bytes: 1 << 20, value_max: 1 << 10 };

    /// Run 103: the app writing env.KV on a node at its data ceiling gets `LIMIT` (as over the
    /// plan's quota), not `UNAVAILABLE` it would retry forever; a strict copy behind
    /// (`503 copy_unavailable`) stays `UNAVAILABLE` — a retry goes through once it caught up.
    #[test]
    fn a_full_node_is_a_limit_and_a_copy_behind_is_unavailable() {
        let full = LinkKv::new(DataLink::new(&node(|_| (507, "storage_full")), None).unwrap(), Duration::from_secs(5));
        let put = || KvOp::Put { key: "k".into(), value: b"v".to_vec(), ttl_s: None, if_version: None };
        assert_eq!(full.put(7, "default", "k", b"v", None, None, &Q), Err(ErrCode::Limit));
        assert_eq!(full.incr(7, "default", "n", 1, &Q), Err(ErrCode::Limit));
        assert_eq!(full.batch(7, "default", &[put()], &Q), Err(ErrCode::Limit));
        assert_eq!(full.delete(7, "default", "k"), Err(ErrCode::Limit));
        // what `env.KV.batch` / `getWithVersion` say to the app for it: the plan's words and code
        assert_eq!(crate::kv_batch::refusal(ErrCode::Limit, "env.KV.batch").0, 429);
        assert_eq!(crate::kv_batch::refusal(ErrCode::Limit, "env.KV.batch").1["code"], "limit");

        let behind = LinkKv::new(DataLink::new(&node(|_| (503, "copy_unavailable")), None).unwrap(), Duration::from_secs(5));
        assert_eq!(behind.put(7, "default", "k", b"v", None, None, &Q), Err(ErrCode::Unavailable));
        assert_eq!(behind.incr(7, "default", "n", 1, &Q), Err(ErrCode::Unavailable));
        assert_eq!(behind.batch(7, "default", &[put()], &Q), Err(ErrCode::Unavailable));
        assert_eq!(behind.get(7, "default", "k"), Err(ErrCode::Unavailable));
    }
}
