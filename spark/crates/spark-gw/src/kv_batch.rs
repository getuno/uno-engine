// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `env.KV.batch`: several KV writes all or none, each under an optional version condition — the
//! «save, then act» of an agent (its state, its log entry and a check of what it read) without a
//! window where only half of it is written.
//!
//! Transport as `env.UNO` (`uno_machines`): the SDKs send an ordinary `fetch` to the reserved
//! origin [`HOST`]; the gateway answers it with its own KV ([`Kv::batch`]), so it needs no new
//! host call, WIT import or cell image. Every operation counts as a KV write (a check as a read)
//! against the call's and the plan's KV limits, like the host calls.
//!
//! Routes (path of the reserved origin), every answer JSON:
//! - `POST /v1/batch` — `{ns?, ops: [{op: "put"|"delete"|"check", key, value? | value_b64?, ttl?,
//!   if_version?}]}` → `{versions: [n, …]}` (in the order of `ops`; 0 for a delete or a check),
//!   409 `conflict` if a condition does not hold (nothing is written);
//! - `POST /v1/get` — `{ns?, key}` → `{value | value_b64, version}` (404 if there is none): the
//!   version a later condition is held to (`env.KV.get` gives only the value).
//!
//! `if_version`: the key's current version (from `get` or an earlier batch); 0 = the key must not
//! exist. `ns`: the KV binding of the app, `default` = `env.KV`.

use crate::backends::{KvOp, KvQuota};
use serde_json::{Value, json};
use spark_proto::ErrCode;

/// The reserved origin the SDKs call (`https://kv.uno.invalid/...`).
pub const HOST: &str = "kv.uno.invalid";

/// The path of a request to [`HOST`], if it is one.
pub fn binding_path(url: &str) -> Option<String> {
    crate::uno_machines::origin_path(url, HOST)
}

/// A request to [`HOST`].
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Batch { ns: String, ops: Vec<KvOp> },
    Get { ns: String, key: String },
}

pub fn err(status: u16, code: &str, message: impl Into<String>) -> (u16, Value) {
    (status, json!({"error": code, "code": code, "message": message.into()}))
}

/// What a KV refusal says to the app.
pub fn refusal(e: ErrCode, what: &str) -> (u16, Value) {
    match e {
        ErrCode::Conflict => err(409, "conflict", format!("{what}: a version condition does not hold, nothing was written")),
        ErrCode::BadArg => err(400, "bad-arg", format!("{what}: a key twice, a bad key, a ttl under 60 s or more than 128 operations")),
        ErrCode::TooLarge => err(413, "too-large", format!("{what}: a value over the plan's size")),
        ErrCode::Limit => err(429, "limit", format!("{what}: a KV limit — the plan's, or the node's storage is full; nothing was written")),
        ErrCode::Denied => err(403, "denied", format!("{what}: this app has no such KV")),
        ErrCode::NotFound => err(404, "not-found", format!("{what}: no such key")),
        // A moment's: the node's strict copy catching up (`503 copy_unavailable`), the link or the
        // KV service down. `retry_after` → the answer's `Retry-After: 1` (`exec.rs`). A KV with no
        // batch at all says [`no_batch`] instead.
        ErrCode::Unavailable => {
            let (s, mut v) = err(503, "unavailable", format!("{what}: the KV is unavailable for a moment (on a node: its data copy is catching up); retry in 1 s — a batch refused at once wrote nothing, one refused after waiting for the copy may already be on the node (a retry with if_version then gets conflict: read the version again)"));
            v["retry_after"] = 1.into();
            (s, v)
        }
        ErrCode::Timeout => err(504, "timeout", format!("{what}: the KV did not answer in time; it may or may not have written, try again")),
        _ => err(500, "internal", format!("{what}: KV error")),
    }
}

/// `env.KV.batch` on a KV that has no batch ([`crate::backends::Kv::batch_atomic`] false: the KV
/// service): not a moment's, a retry does not help.
pub fn no_batch(what: &str) -> (u16, Value) {
    err(503, "unavailable", format!("{what}: this Spark's KV cannot do it atomically"))
}

/// The answer's headers for a refusal from [`refusal`] (`Retry-After` for a moment's one).
pub fn headers(v: &Value) -> Vec<(String, String)> {
    let mut h = vec![("content-type".to_string(), "application/json".to_string())];
    if let Some(s) = v.get("retry_after").and_then(Value::as_u64) {
        h.push(("retry-after".into(), s.to_string()));
    }
    h
}

pub fn parse(method: &str, path: &str, body: &[u8]) -> Result<Request, (u16, Value)> {
    let path = path.split('?').next().unwrap_or("");
    if !method.eq_ignore_ascii_case("POST") || !(path == "/v1/batch" || path == "/v1/get") {
        return Err(err(404, "not-found", "env.KV: POST /v1/batch or /v1/get"));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| err(400, "bad-arg", "env.KV: the body is not JSON"))?;
    let ns = match v.get("ns") {
        None | Some(Value::Null) => "default".to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => return Err(err(400, "bad-arg", "env.KV: ns is a string")),
    };
    let key = |o: &Value| o.get("key").and_then(Value::as_str).map(str::to_string).ok_or_else(|| err(400, "bad-arg", "env.KV: every operation needs a key"));
    if path == "/v1/get" {
        return Ok(Request::Get { ns, key: key(&v)? });
    }
    let list = v.get("ops").and_then(Value::as_array).ok_or_else(|| err(400, "bad-arg", "env.KV.batch: ops is a list"))?;
    let mut ops = Vec::with_capacity(list.len());
    for o in list {
        let key = key(o)?;
        let if_version = match o.get("if_version") {
            None | Some(Value::Null) => None,
            Some(n) => Some(n.as_u64().ok_or_else(|| err(400, "bad-arg", "env.KV.batch: if_version is a version number (0: absent)"))?),
        };
        ops.push(match o.get("op").and_then(Value::as_str) {
            Some("put") => {
                let value = match (o.get("value"), o.get("value_b64")) {
                    (Some(Value::String(s)), None) => s.clone().into_bytes(),
                    (None, Some(Value::String(b))) => b64_decode(b).ok_or_else(|| err(400, "bad-arg", "env.KV.batch: value_b64 is not base64"))?,
                    _ => return Err(err(400, "bad-arg", "env.KV.batch: a put has value (text) or value_b64")),
                };
                let ttl_s = match o.get("ttl") {
                    None | Some(Value::Null) => None,
                    Some(n) => Some(n.as_u64().ok_or_else(|| err(400, "bad-arg", "env.KV.batch: ttl is seconds"))?),
                };
                KvOp::Put { key, value, ttl_s, if_version }
            }
            Some("delete") => KvOp::Delete { key, if_version },
            Some("check") => KvOp::Check { key, if_version: if_version.ok_or_else(|| err(400, "bad-arg", "env.KV.batch: a check needs if_version"))? },
            _ => return Err(err(400, "bad-arg", "env.KV.batch: op is put, delete or check")),
        });
    }
    Ok(Request::Batch { ns, ops })
}

/// The answer to a read: text as `value`, anything else as `value_b64`.
pub fn got(value: Vec<u8>, version: u64) -> Value {
    match String::from_utf8(value) {
        Ok(s) => json!({"value": s, "version": version}),
        Err(e) => json!({"value_b64": b64_encode(e.as_bytes()), "version": version}),
    }
}

/// Sizes are checked by the store; this only keeps a body from asking for more than the plan's
/// KV could ever take in one batch.
pub fn too_big(body: &[u8], q: &KvQuota) -> bool {
    body.len() > q.value_max.saturating_mul(4).saturating_add(64 << 10).min(64 << 20)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for ch in s.bytes() {
        let v = B64.iter().position(|&x| x == ch)? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_and_bytes_go_both_ways() {
        let r = parse(
            "POST",
            "/v1/batch",
            br#"{"ops":[{"op":"put","key":"a","value":"x","if_version":3},{"op":"put","key":"b","value_b64":"AP8=","ttl":60},{"op":"delete","key":"c","if_version":0},{"op":"check","key":"d","if_version":7}]}"#,
        )
        .unwrap();
        assert_eq!(
            r,
            Request::Batch {
                ns: "default".into(),
                ops: vec![
                    KvOp::Put { key: "a".into(), value: b"x".to_vec(), ttl_s: None, if_version: Some(3) },
                    KvOp::Put { key: "b".into(), value: vec![0, 255], ttl_s: Some(60), if_version: None },
                    KvOp::Delete { key: "c".into(), if_version: Some(0) },
                    KvOp::Check { key: "d".into(), if_version: 7 },
                ]
            }
        );
        assert_eq!(parse("POST", "/v1/get", br#"{"ns":"jobs","key":"k"}"#).unwrap(), Request::Get { ns: "jobs".into(), key: "k".into() });
        for (m, p, b) in [("GET", "/v1/batch", "{}"), ("POST", "/v1/batch", r#"{"ops":[{"op":"check","key":"d"}]}"#), ("POST", "/v1/batch", r#"{"ops":[{"op":"put","key":"d"}]}"#), ("POST", "/v1/x", "{}")] {
            assert!(parse(m, p, b.as_bytes()).is_err(), "{m} {p} {b}");
        }
        for b in [&b""[..], b"a", b"ab", b"abc", &[0, 255, 1, 2, 254][..]] {
            assert_eq!(b64_decode(&b64_encode(b)).unwrap(), b);
        }
        assert_eq!(got(vec![0, 255], 4), json!({"value_b64": "AP8=", "version": 4}));
        assert_eq!(binding_path("https://kv.uno.invalid/v1/batch").as_deref(), Some("/v1/batch"));
        assert_eq!(binding_path("https://kv.uno.invalid.evil/v1/batch"), None);
    }
}
