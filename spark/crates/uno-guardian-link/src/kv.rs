// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! env.KV of the node's apps in the guardian: the KV is the view of the space
//! `kv:<account>` (`uno_guardian_core::kv`), so it lives in the node's journal, on its disk and its
//! copy, like every space.
//!
//! Two ways in, both vouched by who carries them, neither by a token:
//!
//! - over the data link, `/internal/kv/...`: the KV service's contract as the gateway reads it
//!   (`spark-gw` `kv_http/wire.rs`; the gateway's `LinkKv`), the account in `x-uno-account` — the
//!   broker's authenticated line stands for host N's service token;
//! - over the manager's ring (the node-local route, a request from the edge), `/internal/kv-call`:
//!   the body is the cell's `HostCall` itself (postcard) and the answer is its `HostResult`
//!   (postcard, content type [`HOST_RESULT_TYPE`]) — the manager reads no JSON. The manager vouches
//!   for `x-uno-account` / `x-uno-app` from the signed manifest, as for `space.*`.
//!
//! The local route gives an app the namespace every app is bound to, `default` (the gateway's
//! `spark.kv` binding is `["default"]` for every deploy today); another one is `Denied`, as the
//! gateway answers a namespace outside the binding. Writes create it on first use, as the gateway
//! does with `HttpKv`.
//!
//! Limits: the plan's, when the caller says them (`x-uno-kv-bytes`, `x-uno-kv-value-max`); the
//! node's default (Free) when it does not — the manager does not know the plan yet. A value is at
//! most [`VALUE_MAX`] (1 MiB) here whatever the plan says. Before multi-part ring transfers
//! a value also comes and goes in one ring message with its key and frame; one that does not fit is
//! refused before it gets here (the manager's or the gateway's `TooLarge`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde_json::{Value, json};
use spark_proto::{ErrCode, HostCall, HostReply, HostResult};
use uno_guardian_core::kv::{KV_PATH, KvLimits, KvWrite, KvWritten, code};
use uno_guardian_core::policy::Policy;
use uno_guardian_core::{ApiError, Clock, OpRunner, Request, Response, Store, Upstream};

use crate::Service;

/// The node-local route of a cell's `Kv*` host call.
pub const KV_CALL_PATH: &str = "/internal/kv-call";
/// The body of a [`KV_CALL_PATH`] answer: postcard `HostResult`.
pub const HOST_RESULT_TYPE: &str = "application/x-uno-host-result";
/// The plan's limits, when the caller knows them (bytes stored; largest value).
pub const KV_BYTES_HEADER: &str = "x-uno-kv-bytes";
pub const KV_VALUE_MAX_HEADER: &str = "x-uno-kv-value-max";
/// The largest value the node takes: 1 MiB, the KV service's largest plan value (paid plans; Free
/// is 64 KiB, the gateway's grant says which). The node's journal (the M1_SPEC
/// mirror slot: a batch of 2 093 008 bytes), its rings to the Storage PD (4 MiB, a 2 MiB frame) and
/// the copy carry the batch of such a value (`docs/KV_LARGE_VALUES.md`; was half a ring message,
/// 512 KiB). On the way in and out a value is still one ring message with its key and frame
/// (`CELL_MSG_MAX`; the data link's `DATA_MSG_MAX` is the same): until step 3 the largest that
/// arrives is a little under 1 MiB, and a larger one is refused before it reaches the guardian —
/// `TooLarge` at the manager (`kv_local`) or at the gateway's data link. A write that came in one
/// message is read back in one: its answer carries the value with less around it than the write.
pub const VALUE_MAX: usize = 1 << 20;
/// The only namespace of the local route (the binding every app has).
pub const LOCAL_NS: &str = "default";
/// The node's record of one app's timers (docs/TIMERS_NODE.md), over the manager's ring
/// only: `GET` / `PUT` / `DELETE` of the record of `x-uno-app` in the account's KV namespace
/// [`TIMERS_NS`], answered like [`KV_CALL_PATH`] with a `HostResult` (`GET`: `Bytes`, or `NotFound`).
/// The manager forms this path itself; no cell's call becomes it.
pub const TIMERS_REC_PATH: &str = "/internal/timers-rec";
/// The namespace of the apps' timers in `kv:<account>`: reserved (`uno_guardian_core::kv::RESERVED_NS`),
/// so neither an app (its route has `default` only) nor the gateway's KV API reaches it.
pub const TIMERS_NS: &str = "_uno_timers";
/// `LIST` of [`TIMERS_REC_PATH`]: where the page starts (`<account>/<app>`), and a page at most.
pub const TIMERS_AFTER_HEADER: &str = "x-uno-after";
pub const TIMERS_LIST_PAGE: usize = 256;
/// A record at most (`spark_proto::TIMERS_REC_MAX`).
pub const TIMERS_REC_MAX: usize = 256 << 10;
const _: () = assert!(TIMERS_REC_MAX == spark_proto::TIMERS_REC_MAX && TIMERS_REC_MAX <= VALUE_MAX);

/// The limits a request asks for: the plan's from its headers, the node's default otherwise.
pub fn limits(req: &Request) -> KvLimits {
    let mut lim = KvLimits::default();
    let num = |h: &str| req.header(h).and_then(|v| v.trim().parse::<u64>().ok());
    if let Some(b) = num(KV_BYTES_HEADER) {
        lim.bytes = b;
    }
    if let Some(v) = num(KV_VALUE_MAX_HEADER) {
        lim.value_max = v as usize;
    }
    lim.value_max = lim.value_max.min(VALUE_MAX);
    lim
}

/// An answer of the guardian's KV as the gateway's `HttpKv` / `LinkKv` read it (`wire::verdict`).
pub fn err_code(e: &ApiError) -> ErrCode {
    match e.status {
        400 | 422 => ErrCode::BadArg,
        403 => ErrCode::Denied,
        404 => ErrCode::NotFound,
        409 => ErrCode::Conflict,
        413 => ErrCode::TooLarge,
        402 | 429 => ErrCode::Limit,
        // the node's data at its ceiling (`storage_full`, nothing written): a limit, as the plan's
        // quota — the app's retry would not help (run 103); `503` (the copy behind) is a retry
        507 => ErrCode::Limit,
        503 => ErrCode::Unavailable,
        _ => ErrCode::Internal,
    }
}

/// The HTTP status a host call's answer goes out with: only so that the copy rule (an answer
/// that is not a success and wrote nothing goes out at once) reads it like any other.
fn status_of(r: &HostResult) -> u16 {
    match r {
        Ok(_) => 200,
        Err(ErrCode::NotFound) => 404,
        Err(ErrCode::BadArg) => 400,
        Err(ErrCode::Denied) => 403,
        Err(ErrCode::Limit) => 429,
        Err(ErrCode::TooLarge) => 413,
        Err(ErrCode::Conflict) => 409,
        Err(ErrCode::Timeout) => 504,
        Err(ErrCode::Unavailable) => 503,
        Err(ErrCode::Internal) => 500,
    }
}

/// A request of the gateway's KV API about a reserved namespace (`_uno…`): its path's namespace,
/// or the name it asks to create.
fn reserved_ns(req: &Request) -> bool {
    use uno_guardian_core::kv::is_reserved_ns;
    let rest = req.path.strip_prefix(KV_PATH).unwrap_or("");
    let first = rest.split('/').nth(1).unwrap_or("");
    let decoded = uno_guardian_core::api::pct_decode(first);
    if !first.is_empty() && is_reserved_ns(&decoded) {
        return true;
    }
    // too heavy a body is not read here: `kv_http` refuses it (413)
    first.is_empty() && req.method == "POST" && uno_guardian_core::api::json_fits(&req.body) && serde_json::from_slice::<Value>(&req.body).ok().and_then(|v| v.get("name").and_then(Value::as_str).map(is_reserved_ns)).unwrap_or(false)
}

/// A [`KV_CALL_PATH`] answer's body, if `headers` say it is one.
pub fn host_result(headers: &[(String, String)], body: &[u8]) -> Option<HostResult> {
    headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == HOST_RESULT_TYPE).then(|| spark_proto::head_from_bytes(body).unwrap_or(Err(ErrCode::Internal)))
}

fn text(b: &[u8]) -> Result<&str, ErrCode> {
    core::str::from_utf8(b).map_err(|_| ErrCode::BadArg)
}

/// `{"ttl"?, "if_version"?}` / `{"prefix"?, "cursor"?, "limit"?}` of a host call; empty: none.
fn opts(b: &[u8]) -> Result<Value, ErrCode> {
    if b.is_empty() {
        return Ok(json!({}));
    }
    if !uno_guardian_core::api::json_fits(b) {
        return Err(ErrCode::TooLarge);
    }
    match serde_json::from_slice::<Value>(b) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(ErrCode::BadArg),
    }
}

/// An optional number of `opts`: absent or `null` → none, anything but a non-negative integer → `BadArg`.
fn opt_u64(o: &Value, k: &str) -> Result<Option<u64>, ErrCode> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or(ErrCode::BadArg),
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Service<S, R, U, C, P> {
    /// `/internal/kv/...` over the data link: the gateway vouches for the account.
    pub(crate) fn kv_route(&self, req: &Request) -> Response {
        // The gateway's probe: «is there a KV here» (with `?namespaces` or `?digests`: the
        // account's, for a move of its KV, docs/KV_MIGRATION.md).
        let move_query = |p: &str| ["namespaces", "digests"].iter().any(|q| p == *q || p.strip_prefix(q).is_some_and(|r| r.starts_with('=')));
        if req.path.trim_end_matches('/') == KV_PATH && req.method == "GET" && !req.query.split('&').any(move_query) {
            return Response::json(200, &json!({"kv": "guardian"}));
        }
        let Some(account) = req.header(uno_guardian_core::vouch::ACCOUNT_HEADER).and_then(|a| a.trim().parse::<u64>().ok()).filter(|&a| a > 0) else {
            return Response::json(400, &json!({"error": "KV_BAD_ACCOUNT", "message": "x-uno-account is required"}));
        };
        if reserved_ns(req) {
            return Response::json(404, &json!({"error": code::NS_NOT_FOUND, "message": "no such namespace"}));
        }
        self.guardian.kv_http(req, account, &format!("gw:{account}"), &limits(req))
    }

    /// [`TIMERS_REC_PATH`] from the manager's ring.
    pub(crate) fn timers_rec(&self, req: &Request) -> Response {
        let r = self.timers_rec_result(req);
        Response { status: status_of(&r), headers: vec![("content-type".into(), HOST_RESULT_TYPE.into())], body: spark_proto::head_to_bytes(&r) }
    }

    fn timers_rec_result(&self, req: &Request) -> HostResult {
        use uno_guardian_core::vouch::{ACCOUNT_HEADER, APP_HEADER};
        if req.method == "LIST" {
            return self.timers_list(req.header(TIMERS_AFTER_HEADER));
        }
        let account = req.header(ACCOUNT_HEADER).and_then(|a| a.trim().parse::<u64>().ok()).filter(|&a| a > 0).ok_or(ErrCode::Denied)?;
        let app = req.header(APP_HEADER).map(str::trim).filter(|a| uno_space::valid_name(a)).ok_or(ErrCode::Denied)?;
        let g = &self.guardian;
        let by = format!("node:timers:{account}:{app}");
        // The plan's ceilings bound the timers (how many, a record at most TIMERS_REC_MAX), not
        // the account's KV: they neither count as its namespace nor stop at its bytes.
        let lim = KvLimits { bytes: u64::MAX, value_max: TIMERS_REC_MAX, namespaces: usize::MAX, local: false };
        match req.method.as_str() {
            "GET" => match g.kv_get(account, TIMERS_NS, app) {
                Ok(Some(v)) => Ok(HostReply::Bytes(v.value)),
                Ok(None) => Err(ErrCode::NotFound),
                Err(e) if e.status == 404 => Err(ErrCode::NotFound),
                Err(e) => Err(err_code(&e)),
            },
            "PUT" => {
                if req.body.is_empty() || req.body.len() > TIMERS_REC_MAX {
                    return Err(ErrCode::TooLarge);
                }
                let put = || KvWrite::Put { value: &req.body, ttl: None, if_version: None };
                match g.kv_write(account, TIMERS_NS, app, put(), "", &by, &lim) {
                    Err(e) if e.status == 404 && e.code == code::NS_NOT_FOUND => {
                        g.kv_create_ns(account, TIMERS_NS, &by, &lim).map_err(|e| err_code(&e))?;
                        g.kv_write(account, TIMERS_NS, app, put(), "", &by, &lim).map_err(|e| err_code(&e))?;
                    }
                    r => {
                        r.map_err(|e| err_code(&e))?;
                    }
                }
                Ok(HostReply::Unit)
            }
            "DELETE" => match g.kv_write(account, TIMERS_NS, app, KvWrite::Delete, "", &by, &lim) {
                Ok(_) => Ok(HostReply::Unit),
                Err(e) if e.status == 404 => Ok(HostReply::Unit),
                Err(e) => Err(err_code(&e)),
            },
            _ => Err(ErrCode::BadArg),
        }
    }

    /// `LIST` of [`TIMERS_REC_PATH`]: the records of all accounts, in order of (account, app), after
    /// `after` (`<account>/<app>`; none: from the first), at most [`TIMERS_LIST_PAGE`] — each with
    /// its soonest timer (unix ms; `u64::MAX` if it has none that reads). JSON
    /// `{"items":[[account,"app",next_ms],…],"after":"<account>/<app>"|null}`: `after` set — ask
    /// again from there. The node's index of the timers of apps it does not have deployed.
    fn timers_list(&self, after: Option<&str>) -> HostResult {
        let g = &self.guardian;
        let (from_acc, from_app) = match after.map(str::trim).filter(|a| !a.is_empty()) {
            Some(a) => {
                let (acc, app) = a.split_once('/').ok_or(ErrCode::BadArg)?;
                (acc.parse::<u64>().map_err(|_| ErrCode::BadArg)?, Some(app))
            }
            None => (0, None),
        };
        let mut accounts: Vec<u64> = g.space_ids().map_err(|e| err_code(&e))?.iter().filter_map(|s| s.strip_prefix("kv:")?.parse::<u64>().ok()).filter(|&a| a > 0 && a >= from_acc).collect();
        accounts.sort_unstable();
        let mut items: Vec<serde_json::Value> = Vec::new();
        let mut last = None;
        'all: for acc in accounts {
            let mut cursor: Option<String> = None;
            loop {
                let (keys, next) = g.kv_list(acc, TIMERS_NS, "", cursor.as_deref(), 1000).map_err(|e| err_code(&e))?;
                for k in keys {
                    if acc == from_acc && from_app.is_some_and(|f| k.key.as_str() <= f) {
                        continue;
                    }
                    if items.len() >= TIMERS_LIST_PAGE {
                        break 'all;
                    }
                    let soonest = g
                        .kv_get(acc, TIMERS_NS, &k.key)
                        .ok()
                        .flatten()
                        .and_then(|v| serde_json::from_slice::<serde_json::Value>(&v.value).ok())
                        .and_then(|v| v["timers"].as_array().and_then(|t| t.iter().filter_map(|t| t["next_ms"].as_u64()).min()))
                        .unwrap_or(u64::MAX);
                    items.push(serde_json::json!([acc, k.key, soonest]));
                    last = Some(format!("{acc}/{}", k.key));
                }
                match next {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
        }
        let more = items.len() >= TIMERS_LIST_PAGE;
        let body = serde_json::json!({"items": items, "after": if more { last } else { None }});
        Ok(HostReply::Bytes(serde_json::to_vec(&body).unwrap_or_default()))
    }

    /// [`KV_CALL_PATH`] from the manager's ring: one `Kv*` host call of a cell of `x-uno-app`.
    pub(crate) fn kv_call(&self, req: &Request) -> Response {
        let r = self.kv_host(req);
        let mut a = Response { status: status_of(&r), headers: vec![("content-type".into(), HOST_RESULT_TYPE.into())], body: spark_proto::head_to_bytes(&r) };
        // a cell's call at most: over one ring message it goes to the manager in parts (port.rs)
        if a.body.len() > spark_bmsg::CALL_MSG_MAX - 64 {
            let r: HostResult = Err(ErrCode::TooLarge);
            a = Response { status: status_of(&r), headers: a.headers, body: spark_proto::head_to_bytes(&r) };
        }
        a
    }

    /// A write of the local route; into the namespace before its first use: it is created, then
    /// the write is made once more (as the gateway's `HttpKv` does).
    fn kv_write_local<'a>(&self, account: u64, key: &str, w: impl Fn() -> KvWrite<'a>, by: &str, lim: &KvLimits) -> Result<KvWritten, ErrCode> {
        let g = &self.guardian;
        match g.kv_write(account, LOCAL_NS, key, w(), "", by, lim) {
            Err(e) if e.status == 404 && e.code == code::NS_NOT_FOUND => {
                g.kv_create_ns(account, LOCAL_NS, by, lim).map_err(|e| err_code(&e))?;
                g.kv_write(account, LOCAL_NS, key, w(), "", by, lim).map_err(|e| err_code(&e))
            }
            r => r.map_err(|e| err_code(&e)),
        }
    }

    fn kv_host(&self, req: &Request) -> HostResult {
        use uno_guardian_core::vouch::{ACCOUNT_HEADER, APP_HEADER};
        let account = req.header(ACCOUNT_HEADER).and_then(|a| a.trim().parse::<u64>().ok()).filter(|&a| a > 0).ok_or(ErrCode::Denied)?;
        let app = req.header(APP_HEADER).map(str::trim).filter(|a| uno_space::valid_name(a)).ok_or(ErrCode::Denied)?;
        let call: HostCall = spark_proto::head_from_bytes(&req.body).ok_or(ErrCode::BadArg)?;
        let by = format!("fn:{account}:{app}");
        // the node's own route: none of it while the account's KV is fenced off for a move (its
        // writes again inside the guardian's commit, so none lands after the fence)
        let lim = KvLimits { local: true, ..limits(req) };
        if self.guardian.kv_fenced(account).map_err(|e| err_code(&e))? {
            return Err(ErrCode::Unavailable);
        }
        let ns = |ns: &[u8]| -> Result<(), ErrCode> {
            if text(ns)? != LOCAL_NS {
                return Err(ErrCode::Denied);
            }
            Ok(())
        };
        let g = &self.guardian;
        let code = |e: ApiError| err_code(&e);
        match call {
            HostCall::KvGet { ns: n, key } => {
                ns(&n)?;
                match g.kv_get(account, LOCAL_NS, text(&key)?).map_err(code)? {
                    Some(v) => Ok(HostReply::Bytes(v.value)),
                    None => Err(ErrCode::NotFound),
                }
            }
            HostCall::KvPut { ns: n, key, value, opts: o } => {
                ns(&n)?;
                let o = opts(&o)?;
                let (ttl, if_version) = (opt_u64(&o, "ttl")?, opt_u64(&o, "if_version")?);
                let w = self.kv_write_local(account, text(&key)?, || KvWrite::Put { value: &value, ttl, if_version }, &by, &lim)?;
                Ok(HostReply::Int(w.version as i64))
            }
            HostCall::KvDelete { ns: n, key } => {
                ns(&n)?;
                g.kv_write(account, LOCAL_NS, text(&key)?, KvWrite::Delete, "", &by, &lim).map_err(code)?;
                Ok(HostReply::Unit)
            }
            HostCall::KvList { ns: n, opts: o } => {
                ns(&n)?;
                let o = opts(&o)?;
                let prefix = match o.get("prefix") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(p)) => p.as_str(),
                    Some(_) => return Err(ErrCode::BadArg),
                };
                let cursor = match o.get("cursor") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(c)) => Some(c.as_str()),
                    Some(_) => return Err(ErrCode::BadArg),
                };
                let limit = opt_u64(&o, "limit")?.unwrap_or(100) as usize;
                let (keys, cursor) = g.kv_list(account, LOCAL_NS, prefix, cursor, limit).map_err(code)?;
                // As the gateway answers it (`exec.rs`): `expires_at` in unix seconds.
                let keys: Vec<Value> = keys.into_iter().map(|k| json!({"key": k.key, "version": k.version, "expires_at": k.expires_at})).collect();
                Ok(HostReply::Bytes(json!({"keys": keys, "cursor": cursor}).to_string().into_bytes()))
            }
            HostCall::KvIncr { ns: n, key, delta } => {
                ns(&n)?;
                let w = self.kv_write_local(account, text(&key)?, || KvWrite::Incr { delta }, &by, &lim)?;
                w.value.map(HostReply::Int).ok_or(ErrCode::Internal)
            }
            _ => Err(ErrCode::BadArg),
        }
    }
}

/// `env.KV.batch` and `env.KV.getWithVersion` of a cell of `x-uno-app`, over the manager's ring:
/// the app's `fetch` to the reserved origin `kv.uno.invalid` (the SDKs' transport, spark-gw
/// `kv_batch.rs`), its path after this prefix (`/v1/batch`, `/v1/get`) and its JSON body as it
/// sent them. The answer is the app's HTTP answer in a `HostResult`
/// (`HostReply::HttpResp`, JSON, the gateway's statuses and words); the guardian's own status is
/// that answer's, so a refusal goes out at once (nothing written, no copy to wait for).
pub const KV_BATCH_PATH: &str = "/internal/kv-batch";
/// What a batch's refusal names.
const BATCH_WHAT: &str = "env.KV.batch";

/// A JSON answer of [`KV_BATCH_PATH`].
pub(crate) fn batch_answer(status: u16, v: Value) -> Response {
    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
    if let Some(s) = v.get("retry_after").and_then(Value::as_u64) {
        headers.push(("retry-after".into(), s.to_string()));
    }
    let head = spark_proto::RespHead { status, headers };
    let r: HostResult = Ok(HostReply::HttpResp { head, body: v.to_string().into_bytes() });
    Response { status, headers: vec![("content-type".into(), HOST_RESULT_TYPE.into())], body: spark_proto::head_to_bytes(&r) }
}

fn batch_err(status: u16, code: &str, message: String) -> (u16, Value) {
    (status, json!({"error": code, "code": code, "message": message}))
}

/// What a KV refusal says to the app — the gateway's words (spark-gw `kv_batch::refusal`).
pub fn batch_refusal(e: ErrCode, what: &str) -> (u16, Value) {
    match e {
        ErrCode::Conflict => batch_err(409, "conflict", format!("{what}: a version condition does not hold, nothing was written")),
        ErrCode::BadArg => batch_err(400, "bad-arg", format!("{what}: a key twice, a bad key, a ttl under 60 s or more than 128 operations")),
        ErrCode::TooLarge => batch_err(413, "too-large", format!("{what}: a value over the plan's size")),
        ErrCode::Limit => batch_err(429, "limit", format!("{what}: a KV limit — the plan's, or the node's storage is full; nothing was written")),
        ErrCode::Denied => batch_err(403, "denied", format!("{what}: this app has no such KV")),
        ErrCode::NotFound => batch_err(404, "not-found", format!("{what}: no such key")),
        // a moment's (the store, a move's fence): `Retry-After: 1` ([`batch_answer`]); the node's
        // KV always has the batch, so never «cannot do it atomically» here
        ErrCode::Unavailable => {
            let (s, mut v) = batch_err(503, "unavailable", format!("{what}: the KV is unavailable for a moment (on a node: its data copy is catching up); retry in 1 s — a batch refused at once wrote nothing, one refused after waiting for the copy may already be on the node (a retry with if_version then gets conflict: read the version again)"));
            v["retry_after"] = 1.into();
            (s, v)
        }
        ErrCode::Timeout => batch_err(504, "timeout", format!("{what}: the KV did not answer in time; it may or may not have written, try again")),
        _ => batch_err(500, "internal", format!("{what}: KV error")),
    }
}

/// A request to `kv.uno.invalid`, as spark-gw `kv_batch::parse` reads it.
#[derive(Debug, PartialEq, Eq)]
pub enum BatchRequest {
    Batch { ns: String, ops: Vec<uno_guardian_core::kv::KvBatchOp> },
    Get { ns: String, key: String },
}

pub fn parse_batch(method: &str, path: &str, body: &[u8]) -> Result<BatchRequest, (u16, Value)> {
    use base64::Engine as _;
    use uno_guardian_core::kv::KvBatchOp;
    let bad = |m: &str| batch_err(400, "bad-arg", m.to_string());
    let path = path.split('?').next().unwrap_or("");
    if !method.eq_ignore_ascii_case("POST") || !(path == "/v1/batch" || path == "/v1/get") {
        return Err(batch_err(404, "not-found", "env.KV: POST /v1/batch or /v1/get".into()));
    }
    if !uno_guardian_core::api::json_fits(body) {
        return Err(batch_refusal(ErrCode::TooLarge, "env.KV"));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| bad("env.KV: the body is not JSON"))?;
    let ns = match v.get("ns") {
        None | Some(Value::Null) => LOCAL_NS.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => return Err(bad("env.KV: ns is a string")),
    };
    let key = |o: &Value| o.get("key").and_then(Value::as_str).map(str::to_string).ok_or_else(|| bad("env.KV: every operation needs a key"));
    if path == "/v1/get" {
        return Ok(BatchRequest::Get { ns, key: key(&v)? });
    }
    let list = v.get("ops").and_then(Value::as_array).ok_or_else(|| bad("env.KV.batch: ops is a list"))?;
    let mut ops = Vec::with_capacity(list.len());
    for o in list {
        let key = key(o)?;
        let if_version = match o.get("if_version") {
            None | Some(Value::Null) => None,
            Some(n) => Some(n.as_u64().ok_or_else(|| bad("env.KV.batch: if_version is a version number (0: absent)"))?),
        };
        ops.push(match o.get("op").and_then(Value::as_str) {
            Some("put") => {
                let value = match (o.get("value"), o.get("value_b64")) {
                    (Some(Value::String(s)), None) => s.clone().into_bytes(),
                    (None, Some(Value::String(b))) => base64::engine::general_purpose::STANDARD.decode(b.as_bytes()).map_err(|_| bad("env.KV.batch: value_b64 is not base64"))?,
                    _ => return Err(bad("env.KV.batch: a put has value (text) or value_b64")),
                };
                let ttl = match o.get("ttl") {
                    None | Some(Value::Null) => None,
                    Some(n) => Some(n.as_u64().ok_or_else(|| bad("env.KV.batch: ttl is seconds"))?),
                };
                KvBatchOp::Put { key, value, ttl, if_version }
            }
            Some("delete") => KvBatchOp::Delete { key, if_version },
            Some("check") => KvBatchOp::Check { key, if_version: if_version.ok_or_else(|| bad("env.KV.batch: a check needs if_version"))? },
            _ => return Err(bad("env.KV.batch: op is put, delete or check")),
        });
    }
    Ok(BatchRequest::Batch { ns, ops })
}

/// The answer to a read: text as `value`, anything else as `value_b64` (spark-gw `kv_batch::got`).
fn got(value: Vec<u8>, version: u64) -> Value {
    use base64::Engine as _;
    match String::from_utf8(value) {
        Ok(s) => json!({"value": s, "version": version}),
        Err(e) => json!({"value_b64": base64::engine::general_purpose::STANDARD.encode(e.as_bytes()), "version": version}),
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Service<S, R, U, C, P> {
    /// [`KV_BATCH_PATH`] from the manager's ring; `route`: the path after it.
    pub(crate) fn kv_batch_call(&self, req: &Request, route: &str) -> Response {
        let (status, v) = self.kv_batch_answer(req, route);
        batch_answer(status, v)
    }

    fn kv_batch_answer(&self, req: &Request, route: &str) -> (u16, Value) {
        use uno_guardian_core::vouch::{ACCOUNT_HEADER, APP_HEADER};
        let account = req.header(ACCOUNT_HEADER).and_then(|a| a.trim().parse::<u64>().ok()).filter(|&a| a > 0);
        let app = req.header(APP_HEADER).map(str::trim).filter(|a| uno_space::valid_name(a));
        let (Some(account), Some(app)) = (account, app) else { return batch_refusal(ErrCode::Denied, "env.KV") };
        let lim = KvLimits { local: true, ..limits(req) };
        match self.guardian.kv_fenced(account) {
            Ok(false) => {}
            Ok(true) => return batch_err(503, "unavailable", "env.KV: this account's KV is being moved; try again in a few seconds".into()),
            Err(e) => return batch_refusal(err_code(&e), "env.KV"),
        }
        // As the gateway: a body larger than the plan's KV could ever take in one batch.
        if req.body.len() > lim.value_max.saturating_mul(4).saturating_add(64 << 10).min(64 << 20) {
            return batch_refusal(ErrCode::TooLarge, BATCH_WHAT);
        }
        let r = match parse_batch(&req.method, route, &req.body) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let by = format!("fn:{account}:{app}");
        let g = &self.guardian;
        match r {
            BatchRequest::Get { ns, key } => {
                let what = "env.KV.getWithVersion";
                if ns != LOCAL_NS {
                    return batch_refusal(ErrCode::Denied, what);
                }
                match g.kv_get(account, LOCAL_NS, &key) {
                    Ok(Some(v)) => (200, got(v.value, v.version)),
                    Ok(None) => batch_refusal(ErrCode::NotFound, what),
                    Err(e) if e.status == 404 => batch_refusal(ErrCode::NotFound, what),
                    Err(e) => batch_refusal(err_code(&e), what),
                }
            }
            BatchRequest::Batch { ns, ops } => {
                if ns != LOCAL_NS {
                    return batch_refusal(ErrCode::Denied, BATCH_WHAT);
                }
                let r = match g.kv_batch(account, LOCAL_NS, &ops, &by, &lim) {
                    Err(e) if e.status == 404 && e.code == code::NS_NOT_FOUND => match g.kv_create_ns(account, LOCAL_NS, &by, &lim) {
                        Ok(_) => g.kv_batch(account, LOCAL_NS, &ops, &by, &lim),
                        Err(e) => Err(e),
                    },
                    r => r,
                };
                match r {
                    Ok(versions) => (200, json!({ "versions": versions })),
                    Err(e) => batch_refusal(err_code(&e), BATCH_WHAT),
                }
            }
        }
    }
}
