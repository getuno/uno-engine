// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! THE CONTRACT with the KV service, in one place: paths, headers, query parameters, bodies,
//! statuses and error codes → [`ErrCode`]. A correction of the service's contract is a change in
//! this file only; `HttpKv` (mod.rs) does not know a path or a status.
//!
//! What it is built from: the service's notes and a smoke test of its public API. Every point
//! marked **[assumed]** is not written in the service's contract and is still to be checked:
//!
//! - the gateway's entry is `/internal/kv/...`, the same shapes as the public `/api/v1/kv/...`
//!   **[assumed: same shapes]**;
//! - `Authorization: Bearer <KV_SERVICE_TOKEN>` **[assumed: Bearer]** and `X-Uno-Account: <users.id>`
//!   in decimal;
//! - `GET {ns}/{key}` → 200, the value as the body, version in `X-Kv-Version`; 404
//!   `KV_KEY_NOT_FOUND` or `KV_NAMESPACE_NOT_FOUND`;
//! - `PUT {ns}/{key}?ttl=&if_version=` with the value as the body → 200 `{"version": n}`, 409
//!   `KV_VERSION_CONFLICT`; `if_version=0` means «only if absent» **[assumed: the SDK promises it]**;
//! - `DELETE {ns}/{key}` → 204;
//! - `GET {ns}?prefix=&cursor=&limit=` → `{"keys": [{"key", "version", "expires_at", "size"}],
//!   "cursor": null | "..."}`; `expires_at` is a timestamp (RFC 3339 from Go's `time.Time`)
//!   **[assumed; Unix seconds are accepted too]**; the cursor is opaque;
//! - `POST {ns}/{key}/incr` `{"delta": n}` → `{"value": n, "version": v}`;
//! - a namespace is created explicitly: `POST /internal/kv` `{"name": ns}` → 201 (200 or 409 if it
//!   exists) **[assumed: as the public `POST /api/v1/kv`]**; writes into a namespace that does not
//!   exist answer 404 `KV_NAMESPACE_NOT_FOUND` **[assumed: no auto-create]**;
//! - errors are JSON with a code in one of the shapes `console::http::error_code` reads; 403
//!   `KV_NOT_ENABLED` for an account outside the `KV_SERVICE` flag; 429 over a limit (rate, month,
//!   bytes, namespaces); 413 for a value over the tariff's maximum **[assumed: 413]**; 503
//!   `KV_UNAVAILABLE` when the service's database is down;
//! - path segments: everything but `A-Z a-z 0-9 - . _ ~` percent-encoded, including `/`, `?`, `#`,
//!   `%`; the service unescapes a segment after routing (Go 1.22 `ServeMux` does) **[assumed]**.

use crate::backends::ListedKey;
use serde_json::{Value, json};
use spark_proto::ErrCode;

pub const PREFIX: &str = "/internal/kv";
pub const ACCOUNT_HEADER: &str = "X-Uno-Account";
pub const VERSION_HEADER: &str = "X-Kv-Version";
/// The node's read answer: the key's absolute expiry, unix seconds (`0`: none). Nodes from before
/// the KV move (docs/KV_MIGRATION.md) do not send it.
pub const EXPIRES_HEADER: &str = "X-Kv-Expires-At";

pub fn auth_header(token: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {token}"))
}

/// `users.id` the service accepts. Outside: the gateway does not ask.
pub const ACCOUNT_MAX: u64 = i32::MAX as u64;

pub mod code {
    pub const KEY_NOT_FOUND: &str = "KV_KEY_NOT_FOUND";
    pub const NS_NOT_FOUND: &str = "KV_NAMESPACE_NOT_FOUND";
    pub const VERSION_CONFLICT: &str = "KV_VERSION_CONFLICT";
    pub const NOT_ENABLED: &str = "KV_NOT_ENABLED";
    pub const UNAVAILABLE: &str = "KV_UNAVAILABLE";
}

/// Largest value body read (the largest value of any tariff: 1 MiB).
pub const VALUE_CAP: usize = 1 << 20;
/// Largest list body read: 1000 keys of up to 512 bytes, escaped in JSON, with their fields.
pub const LIST_CAP: usize = 4 << 20;
/// Any other answer.
pub const SMALL_CAP: usize = 64 << 10;
/// Most keys one list asks for.
pub const LIST_MAX: usize = 1000;

/// Percent-encoding of a path segment or a query value: only unreserved characters stay.
pub fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3);
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Get,
    Put,
    Delete,
    List,
    Incr,
    CreateNs,
    /// All or nothing (`env.KV.batch`): the node's guardian has it (`POST {ns}`), the KV service
    /// has not — `HttpKv` never sends it.
    Batch,
    /// A move of an account's KV to or from the node (docs/KV_MIGRATION.md; the node's guardian
    /// only, like `Batch`): keys with their versions and expiries carried over, …
    Import,
    /// … what a namespace holds, to compare after the copy, …
    Digest,
    /// … and the account's namespaces with the highest version given.
    Namespaces,
    Mark,
}

impl Op {
    /// For the operator's log: which operation, never which key.
    pub fn name(self) -> &'static str {
        match self {
            Op::Get => "get",
            Op::Put => "put",
            Op::Delete => "delete",
            Op::List => "list",
            Op::Incr => "incr",
            Op::CreateNs => "create namespace",
            Op::Batch => "batch",
            Op::Import => "import",
            Op::Digest => "digest",
            Op::Namespaces => "namespaces",
            Op::Mark => "mark",
        }
    }
}

/// One request: method, path with query, body.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub op: Op,
    pub method: &'static str,
    pub path: String,
    pub body: Body,
    pub cap: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    None,
    Bytes(Vec<u8>),
    Json(Value),
}

fn key_path(ns: &str, key: &str) -> String {
    // `.` and `..` never get here (`backends::check_key`): no encoding keeps them from being
    // dot-segments.
    format!("{PREFIX}/{}/{}", enc(ns), enc(key))
}

pub fn get(ns: &str, key: &str) -> Request {
    Request { op: Op::Get, method: "GET", path: key_path(ns, key), body: Body::None, cap: VALUE_CAP }
}

pub fn put(ns: &str, key: &str, value: &[u8], ttl_s: Option<u64>, if_version: Option<u64>) -> Request {
    let mut q = Vec::new();
    if let Some(t) = ttl_s {
        q.push(format!("ttl={t}"));
    }
    if let Some(v) = if_version {
        q.push(format!("if_version={v}"));
    }
    let path = if q.is_empty() { key_path(ns, key) } else { format!("{}?{}", key_path(ns, key), q.join("&")) };
    Request { op: Op::Put, method: "PUT", path, body: Body::Bytes(value.to_vec()), cap: SMALL_CAP }
}

pub fn delete(ns: &str, key: &str) -> Request {
    Request { op: Op::Delete, method: "DELETE", path: key_path(ns, key), body: Body::None, cap: SMALL_CAP }
}

pub fn list(ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> Request {
    let mut q = vec![format!("limit={}", limit.clamp(1, LIST_MAX))];
    if !prefix.is_empty() {
        q.push(format!("prefix={}", enc(prefix)));
    }
    if let Some(c) = cursor {
        q.push(format!("cursor={}", enc(c)));
    }
    Request { op: Op::List, method: "GET", path: format!("{PREFIX}/{}?{}", enc(ns), q.join("&")), body: Body::None, cap: LIST_CAP }
}

pub fn incr(ns: &str, key: &str, delta: i64) -> Request {
    Request { op: Op::Incr, method: "POST", path: format!("{}/incr", key_path(ns, key)), body: Body::Json(json!({ "delta": delta })), cap: SMALL_CAP }
}

pub fn create_ns(ns: &str) -> Request {
    Request { op: Op::CreateNs, method: "POST", path: PREFIX.to_string(), body: Body::Json(json!({ "name": ns })), cap: SMALL_CAP }
}

/// `POST {ns}` `{"ops": [{op: put|delete|check, key, value_b64?, ttl?, if_version?}]}` →
/// `{"versions": [..]}` (the node's guardian: `uno_guardian_core::kv::Guardian::kv_http`).
pub fn batch(ns: &str, ops: &[crate::backends::KvOp]) -> Request {
    use crate::backends::KvOp;
    use base64::Engine as _;
    let ops: Vec<Value> = ops
        .iter()
        .map(|o| match o {
            KvOp::Put { key, value, ttl_s, if_version } => {
                json!({"op": "put", "key": key, "value_b64": base64::engine::general_purpose::STANDARD.encode(value), "ttl": ttl_s, "if_version": if_version})
            }
            KvOp::Delete { key, if_version } => json!({"op": "delete", "key": key, "if_version": if_version}),
            KvOp::Check { key, if_version } => json!({"op": "check", "key": key, "if_version": if_version}),
        })
        .collect();
    Request { op: Op::Batch, method: "POST", path: format!("{PREFIX}/{}", enc(ns)), body: Body::Json(json!({ "ops": ops })), cap: SMALL_CAP }
}

/// `POST {ns}?import=1` `{"floor"?, "items": [{key, value_b64, version, exp?} | {key, delete: true}]}`
/// → `{"put", "dropped"}` (the node's guardian: `uno_guardian_core::kv::Guardian::kv_import`).
pub fn import(ns: &str, items: &[crate::kv_move::KvItem], floor: Option<u64>) -> Request {
    Request { op: Op::Import, method: "POST", path: format!("{PREFIX}/{}?import=1", enc(ns)), body: Body::Json(import_body(items, floor)), cap: SMALL_CAP }
}

pub fn import_body(items: &[crate::kv_move::KvItem], floor: Option<u64>) -> Value {
    use crate::kv_move::KvItem;
    use base64::Engine as _;
    let items: Vec<Value> = items
        .iter()
        .map(|i| match i {
            KvItem::Put(r) => json!({"key": r.key, "value_b64": base64::engine::general_purpose::STANDARD.encode(&r.value), "version": r.version, "exp": r.expires_at}),
            KvItem::Delete(key) => json!({"key": key, "delete": true}),
        })
        .collect();
    json!({ "floor": floor, "items": items })
}

/// `GET {ns}?digest=1&at=` → `{"keys", "bytes", "hash"}` of the keys live after `at` (unix s).
pub fn digest(ns: &str, at: u64) -> Request {
    Request { op: Op::Digest, method: "GET", path: format!("{PREFIX}/{}?digest=1&at={at}", enc(ns)), body: Body::None, cap: SMALL_CAP }
}

/// `GET /internal/kv?namespaces=1` → `{"namespaces": [..], "vhigh": n}`.
/// The node's marks on an account's KV for a move (`uno_guardian_core::kv::Guardian::kv_mark`):
/// the fence of the node's own route, the floor of its versions.
pub fn mark(fence: Option<bool>, floor: Option<u64>) -> Request {
    Request { op: Op::Mark, method: "POST", path: format!("{PREFIX}?mark=1"), body: Body::Json(json!({"fence": fence, "floor": floor})), cap: SMALL_CAP }
}

pub fn namespaces() -> Request {
    Request { op: Op::Namespaces, method: "GET", path: format!("{PREFIX}?namespaces=1"), body: Body::None, cap: LIST_CAP }
}

pub fn digest_answer(body: &[u8]) -> Option<crate::kv_move::NsDigest> {
    ns_digest(&obj(body)?)
}

fn ns_digest(o: &serde_json::Map<String, Value>) -> Option<crate::kv_move::NsDigest> {
    Some(crate::kv_move::NsDigest { keys: o.get("keys")?.as_u64()?, bytes: o.get("bytes")?.as_u64()?, hash: o.get("hash")?.as_str()?.to_string() })
}

/// `GET /internal/kv?digests=1&at=` → `{"digests": {ns: {keys, bytes, hash}}, "vhigh": n, ...}`:
/// every namespace in one request. A node from before answers its namespaces only (no
/// `digests`): `None`, ask namespace by namespace.
pub fn digests(at: u64) -> Request {
    Request { op: Op::Digest, method: "GET", path: format!("{PREFIX}?digests=1&at={at}"), body: Body::None, cap: LIST_CAP }
}

pub fn digests_answer(body: &[u8]) -> Option<crate::kv_move::Digests> {
    let o = obj(body)?;
    let namespaces = o.get("digests")?.as_object()?.iter().map(|(n, d)| Some((n.clone(), ns_digest(d.as_object()?)?))).collect::<Option<_>>()?;
    Some(crate::kv_move::Digests { namespaces, vhigh: o.get("vhigh")?.as_u64()? })
}

pub fn namespaces_answer(body: &[u8]) -> Option<(Vec<String>, u64)> {
    let o = obj(body)?;
    let ns = o.get("namespaces")?.as_array()?.iter().map(|n| n.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
    Some((ns, o.get("vhigh")?.as_u64()?))
}

/// `{"versions": [n, ...]}`, as many as the batch had operations.
pub fn batch_answer(body: &[u8], n: usize) -> Option<Vec<u64>> {
    let v: Vec<u64> = obj(body)?.get("versions")?.as_array()?.iter().map(Value::as_u64).collect::<Option<_>>()?;
    (v.len() == n).then_some(v)
}

/// What an answer means, before its body is read.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Done; for `get` the body is the value.
    Done,
    /// No such key (or no such namespace) where that is an answer: `get` → none, `list` → empty,
    /// `delete` → done.
    Missing,
    /// A write into a namespace that is not there: create it, then repeat once.
    NsMissing,
    /// A definite answer about this request: the app gets this code.
    Fail(ErrCode),
    /// The service is not answering as it should (down, misconfigured, not this contract): the
    /// app gets `UNAVAILABLE`, the operator the reason; counts towards the circuit breaker.
    Down(String),
}

pub fn verdict(op: Op, status: u16, code: &str) -> Verdict {
    let missing_key = status == 404 && code == code::KEY_NOT_FOUND;
    let missing_ns = status == 404 && code == code::NS_NOT_FOUND;
    match op {
        _ if (200..=299).contains(&status) => Verdict::Done,
        Op::Get | Op::List | Op::Digest if missing_key || missing_ns => Verdict::Missing,
        Op::Delete if missing_key || missing_ns => Verdict::Done,
        Op::Put | Op::Incr | Op::Batch if missing_ns => Verdict::NsMissing,
        // `if_version` for a key that is not there: the version does not match.
        Op::Put if missing_key => Verdict::Fail(ErrCode::Conflict),
        Op::CreateNs if status == 409 => Verdict::Done,
        // A 404 without a KV code is a route that is not there (the internal entry is off without
        // KV_SERVICE_TOKEN, or a wrong SPARK_KV_URL), not a missing key: never «not found».
        _ if status == 404 => Verdict::Down(format!("HTTP 404 {code}: no KV entry at this URL (is KV_SERVICE_TOKEN set on the service?)")),
        _ => match status {
            400 | 422 => Verdict::Fail(ErrCode::BadArg),
            401 => Verdict::Down(format!("HTTP 401 {code}: the service refused the gateway's token")),
            // The account is not in the KV_SERVICE flag, a read-only namespace (`forms:`), …
            403 if code.starts_with("KV_") => Verdict::Fail(ErrCode::Denied),
            403 => Verdict::Down(format!("HTTP 403 {code}: refused before KV (KV_SERVICE_ALLOWED_IPS?)")),
            409 => Verdict::Fail(ErrCode::Conflict),
            413 => Verdict::Fail(ErrCode::TooLarge),
            402 | 429 => Verdict::Fail(ErrCode::Limit),
            // The node's data at its ceiling (the guardian's `507 storage_full`, nothing written):
            // a limit, as the plan's quota — not `UNAVAILABLE`, which an app retries forever.
            // `503 copy_unavailable` (strict, the copy behind) stays down: retry helps there.
            507 => Verdict::Fail(ErrCode::Limit),
            _ => Verdict::Down(format!("HTTP {status} {code}")),
        },
    }
}

pub fn version_header(v: Option<&str>) -> Option<u64> {
    v?.trim().parse().ok()
}

fn obj(body: &[u8]) -> Option<serde_json::Map<String, Value>> {
    match serde_json::from_slice::<Value>(body).ok()? {
        Value::Object(o) => Some(o),
        _ => None,
    }
}

/// `{"version": n}`.
pub fn put_answer(body: &[u8]) -> Option<u64> {
    obj(body)?.get("version")?.as_u64()
}

/// `{"value": n, ...}`.
pub fn incr_answer(body: &[u8]) -> Option<i64> {
    obj(body)?.get("value")?.as_i64()
}

/// `{"keys": [{"key", "version", "expires_at"}], "cursor"}`.
pub fn list_answer(body: &[u8]) -> Option<(Vec<ListedKey>, Option<String>)> {
    let o = obj(body)?;
    let mut keys = Vec::new();
    for k in o.get("keys")?.as_array()? {
        keys.push(ListedKey {
            key: k.get("key")?.as_str()?.to_string(),
            version: k.get("version").and_then(Value::as_u64).unwrap_or(0),
            expires_at: time_field(k.get("expires_at").unwrap_or(&Value::Null))?,
        });
    }
    let cursor = match o.get("cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    Some((keys, cursor))
}

/// `null` → no expiry; Unix seconds; or RFC 3339 (`2026-10-15T20:00:00.123Z`, `…+03:00`).
/// `None`: not a time.
pub fn time_field(v: &Value) -> Option<Option<u64>> {
    match v {
        Value::Null => Some(None),
        Value::Number(n) => Some(Some(n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))?)),
        Value::String(s) => Some(Some(rfc3339(s)?)),
        _ => None,
    }
}

pub fn rfc3339(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let day = crate::console::time::parse_day(&s[..10])? as i64;
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r).filter(|x| x.bytes().all(|c| c.is_ascii_digit()))?.parse().ok() };
    let (h, m, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = &r[n..];
    }
    let off = match rest {
        "Z" | "z" => 0,
        _ => {
            let rb = rest.as_bytes();
            if rb.len() != 6 || !matches!(rb[0], b'+' | b'-') || rb[3] != b':' {
                return None;
            }
            let v = rest[1..3].parse::<i64>().ok()? * 3600 + rest[4..6].parse::<i64>().ok()? * 60;
            if rb[0] == b'+' { v } else { -v }
        }
    };
    u64::try_from(day * 86_400 + h * 3600 + m * 60 + sec - off).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_one_path_segment_whatever_they_hold() {
        assert_eq!(enc("a/b?c#d%e f"), "a%2Fb%3Fc%23d%25e%20f");
        assert_eq!(enc("Az09-._~"), "Az09-._~");
        assert_eq!(enc("clé"), "cl%C3%A9");
        assert_eq!(get("default", "users/1").path, "/internal/kv/default/users%2F1");
        assert_eq!(get("default", "a..b").path, "/internal/kv/default/a..b");
        assert_eq!(incr("default", "a/incr", 1).path, "/internal/kv/default/a%2Fincr/incr");
        assert_eq!(put("default", "k", b"v", Some(60), Some(0)).path, "/internal/kv/default/k?ttl=60&if_version=0");
        assert_eq!(put("default", "k", b"v", None, None).path, "/internal/kv/default/k");
        assert_eq!(list("default", "a&b=c", Some("x/y"), 5000).path, "/internal/kv/default?limit=1000&prefix=a%26b%3Dc&cursor=x%2Fy");
    }

    #[test]
    fn statuses_and_codes() {
        use Op::*;
        assert_eq!(verdict(Delete, 204, ""), Verdict::Done);
        assert_eq!(verdict(Get, 404, code::KEY_NOT_FOUND), Verdict::Missing);
        assert_eq!(verdict(Get, 404, code::NS_NOT_FOUND), Verdict::Missing);
        assert_eq!(verdict(List, 404, code::NS_NOT_FOUND), Verdict::Missing);
        assert_eq!(verdict(Delete, 404, code::KEY_NOT_FOUND), Verdict::Done);
        assert_eq!(verdict(Put, 404, code::NS_NOT_FOUND), Verdict::NsMissing);
        assert_eq!(verdict(Incr, 404, code::NS_NOT_FOUND), Verdict::NsMissing);
        assert_eq!(verdict(Put, 404, code::KEY_NOT_FOUND), Verdict::Fail(ErrCode::Conflict));
        assert_eq!(verdict(CreateNs, 409, "KV_NAMESPACE_EXISTS"), Verdict::Done);
        for op in [Get, Put, Delete, List, Incr, CreateNs] {
            assert!(matches!(verdict(op, 404, ""), Verdict::Down(_)), "a missing route is not a missing key ({op:?})");
        }
        assert!(matches!(verdict(Incr, 404, code::KEY_NOT_FOUND), Verdict::Down(_)));
        assert_eq!(verdict(Put, 409, code::VERSION_CONFLICT), Verdict::Fail(ErrCode::Conflict));
        assert_eq!(verdict(Get, 429, "KV_RATE_LIMITED"), Verdict::Fail(ErrCode::Limit));
        assert_eq!(verdict(Put, 413, ""), Verdict::Fail(ErrCode::TooLarge));
        assert_eq!(verdict(Incr, 400, "KV_NOT_A_NUMBER"), Verdict::Fail(ErrCode::BadArg));
        assert_eq!(verdict(Get, 403, code::NOT_ENABLED), Verdict::Fail(ErrCode::Denied));
        assert!(matches!(verdict(Get, 403, "FORBIDDEN"), Verdict::Down(_)));
        assert!(matches!(verdict(Get, 401, ""), Verdict::Down(_)));
        for s in [301, 302, 307, 500, 502, 503, 504] {
            assert!(matches!(verdict(Get, s, ""), Verdict::Down(_)), "{s}");
        }
        // run 103: the node's data ceiling is a limit; a strict copy behind is unavailable (retry)
        for op in [Put, Incr, Batch, Delete, CreateNs] {
            assert_eq!(verdict(op, 507, "storage_full"), Verdict::Fail(ErrCode::Limit), "{op:?}");
            assert!(matches!(verdict(op, 503, "copy_unavailable"), Verdict::Down(_)), "{op:?}");
        }
    }

    #[test]
    fn answers() {
        assert_eq!(put_answer(br#"{"version": 17}"#), Some(17));
        assert_eq!(put_answer(br#"{"version": "17"}"#), None);
        assert_eq!(incr_answer(br#"{"value": -3, "version": 9}"#), Some(-3));
        let (k, c) = list_answer(br#"{"keys":[{"key":"a","version":3,"expires_at":null,"size":1},{"key":"b","version":4,"expires_at":"2026-10-15T20:00:00.5Z"}],"cursor":"b"}"#).unwrap();
        assert_eq!((k.len(), k[0].expires_at, k[1].expires_at, c.as_deref()), (2, None, Some(1_792_094_400), Some("b")));
        assert_eq!(list_answer(br#"{"keys":[],"cursor":null}"#).map(|(k, c)| (k.len(), c)), Some((0, None)));
        assert!(list_answer(b"<html>").is_none());
        assert_eq!(rfc3339("2026-10-15T23:00:00+03:00"), Some(1_792_094_400));
        assert_eq!(rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339("2026-10-15T20:00:00.123456789Z"), Some(1_792_094_400));
        for bad in ["2026-10-15", "2026-10-15T25:00:00Z", "2026-13-01T00:00:00Z", "2026-10-15T20:00:00", "2026-10-15T20:00:00.Z"] {
            assert_eq!(rfc3339(bad), None, "{bad}");
        }
    }
}
