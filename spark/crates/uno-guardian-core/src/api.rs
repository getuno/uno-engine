// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The HTTP API as a function (M1_SPEC §6): [`Guardian::handle`] takes a transport-agnostic
//! [`Request`] and returns a [`Response`]. Hosts only move bytes.
//!
//! Errors are JSON `{"error": "<code>", "message": "…"}`; CORS is open (`*`, preflight answered).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde_json::{Map, Value, json};
use uno_space::{Change, Violation, check_rows, json_eq, valid_name, valid_space};

use crate::engine::{Draft, IdRecord, Meta, Step, owner_of, with_id};
use crate::ops::{SetError, cell_input};
use crate::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use crate::sink::Lsn;
use crate::store::StoreError;
use crate::time::rfc3339;
use crate::{Clock, Guardian, OpRunner, RunError, Store, Upstream};

/// Request bodies above this are refused (413).
pub const MAX_BODY: usize = 1 << 20;
/// What a `serde_json::Value` of an untrusted text may cost at most
/// ([`spark_proto::json::json_cost`], an upper bound): 8 MiB of the guardian PD's 256 MiB heap,
/// a few copies of it per request and a few requests parked beside it
/// (results/guardian-json-heap-20261110.md). A `Value` of `[{"":0},…]` is 70–95 times its bytes:
/// without the bound one request of 1 MiB wanted 230–270 MiB. Text, numbers and a few thousand
/// objects are far below it; a KV batch of four 1 MiB values is about 4 MiB.
pub const JSON_COST_MAX: usize = 8 << 20;

/// How deep an untrusted text may nest ([`spark_proto::json::json_depth`]). serde_json's own
/// limit is 128, but a `Value` that deep, built, walked (policy, invariants, the journal's
/// encoding) and dropped, wants more than the guardian PD's 64 KiB stack (`gen_system.py`
/// `stack_size="0x10000"`). On the host (release, `tests/json_heap.rs` of uno-guardian-link) an
/// insert of 125 levels overflowed 64 KiB, one of 64 levels needed 48–56 KiB, one of 32 levels
/// 24–32 KiB: half the PD's stack, the rest for the event loop above it.
pub const JSON_DEPTH_MAX: usize = 32;

/// A `Value` of `b` stays within [`JSON_COST_MAX`] and [`JSON_DEPTH_MAX`].
pub fn json_fits(b: &[u8]) -> bool {
    spark_proto::json::json_cost_for(b, core::mem::size_of::<serde_json::Value>()) <= JSON_COST_MAX && spark_proto::json::json_depth(b) <= JSON_DEPTH_MAX
}

/// What the guardian reads back of its own store ([`stored_fits`]): a record (a row, a journal
/// entry, a space's meta) is JSON it wrote itself, from requests within [`JSON_COST_MAX`] and
/// [`JSON_DEPTH_MAX`] since 10.11 — an entry carries the op's args and the rows before and after,
/// a few times one request's bound. A record over this was written before the bounds, or is
/// damaged; reading it would cost the PD more heap than any request may.
pub const STORED_COST_MAX: usize = 8 * JSON_COST_MAX;
/// How deep a stored record may nest to be read back: what a request may plus the envelope of an
/// entry (`diff` → change → row → column: a few levels), and room for records written before
/// [`JSON_DEPTH_MAX`] (10.11) by a PD whose 64 KiB stack could not take much more anyway. The
/// read paths at this depth (a query of the table, the journal's verify, an update of the row)
/// run on 128 KiB, half the PD's 256 KiB (`tests/stored_json.rs` of uno-guardian-link, release).
pub const STORED_DEPTH_MAX: usize = 64;

/// A stored record `b` can be read back within [`STORED_COST_MAX`] and [`STORED_DEPTH_MAX`].
pub fn stored_fits(b: &[u8]) -> bool {
    spark_proto::json::json_cost_for(b, core::mem::size_of::<serde_json::Value>()) <= STORED_COST_MAX && spark_proto::json::json_depth(b) <= STORED_DEPTH_MAX
}

/// `413 too_large`: a JSON text whose `Value` would cost more than [`JSON_COST_MAX`] or nest
/// deeper than [`JSON_DEPTH_MAX`].
pub fn json_too_large() -> ApiError {
    ApiError::new(413, "too_large", format!("the JSON body is too heavy to read: about {} MiB of the guardian's memory at most (very many objects or values), {JSON_DEPTH_MAX} levels of nesting at most", JSON_COST_MAX >> 20))
}
/// `limit` of query and log when not given, and its ceiling.
pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 1000;

/// What one query may make the guardian do (results/node-fuzz-z1-20261110.md, 11.11). The PD
/// answers one request at a time and there are no indexes: `where` is checked on every row, and
/// before these bounds one body of under 1 MiB made every row cost thousands of comparisons — a
/// 20 000-value `in` or 4000 conditions held the loop 0.5 s on a table of 10 000 rows, a
/// 20 000-field `order` 4.5 s (host), and longer the larger the table. Over a bound:
/// `400 query_too_complex`, before a row is compared. The same on host N (the same code).
///
/// Conditions in `where` (`{field: value}` is one, each operator of `{field: {op: value}}` one).
pub const WHERE_TERMS_MAX: usize = 64;
/// Values in the `in` lists of one `where`, all together: a page of ids ([`MAX_LIMIT`]).
pub const WHERE_IN_MAX: usize = MAX_LIMIT;
/// Fields in `order`.
pub const ORDER_MAX: usize = 8;
/// Steps of one query: for every row of the table, each condition (one per value it compares
/// with — a list's, an object's or array's every value, a long string's every 64 bytes), and the
/// sort's `rows × log2(rows) × fields`. About 0.1–0.4 s of the guardian's time (host); the most
/// `where` allows ([`WHERE_TERMS_MAX`] and [`WHERE_IN_MAX`]) goes over about 30 000 rows.
pub const QUERY_STEPS_MAX: u64 = 1 << 25;

fn too_complex(message: String) -> ApiError {
    ApiError::bad("query_too_complex", message)
}
/// Lifetime of the read-only ticket `/v1/run` gives the code.
pub const RUN_TICKET_TTL_S: u64 = 60;

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    /// Path without the query (`/v1/spaces/bank:main/op`), percent-encoded or not.
    pub path: String,
    /// Raw query string without `?`.
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub(crate) fn query_param(&self, name: &str) -> Option<String> {
        self.query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| pct_decode(v))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, v: &Value) -> Response {
        Response { status, headers: vec![("content-type".into(), "application/json".into())], body: serde_json::to_vec(v).unwrap_or_default() }
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    /// The body as JSON (`Null` if it is not JSON).
    pub fn json_body(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

/// An error answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    /// Extra fields merged into the error JSON.
    pub extra: Vec<(String, Value)>,
}

impl ApiError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> ApiError {
        ApiError { status, code: code.into(), message: message.into(), extra: vec![] }
    }
    pub fn bad(code: &str, message: impl Into<String>) -> ApiError {
        ApiError::new(400, code, message)
    }
    pub fn internal(code: &str, message: String) -> ApiError {
        ApiError::new(500, code, message)
    }
    pub fn conflict(message: &str) -> ApiError {
        ApiError::new(409, "conflict", message)
    }
    pub fn with(mut self, k: &str, v: Value) -> ApiError {
        self.extra.push((k.into(), v));
        self
    }
    /// The error as the API answers it (no CORS headers: `handle` adds those).
    pub fn response(&self) -> Response {
        let mut m = Map::new();
        m.insert("error".into(), json!(self.code));
        m.insert("message".into(), json!(self.message));
        for (k, v) in &self.extra {
            m.insert(k.clone(), v.clone());
        }
        Response::json(self.status, &Value::Object(m))
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> ApiError {
        if e.is_full() || e.is_too_large() {
            return storage_error(e);
        }
        ApiError::new(503, "unavailable", format!("storage: {}", e.0))
    }
}

impl From<TicketError> for ApiError {
    fn from(e: TicketError) -> ApiError {
        ApiError::new(e.status(), e.code(), e.message())
    }
}

/// A store error as the client sees it: `413 too_large` when the write is larger than the journal
/// takes in one record (nothing written, the store open); `507 storage_full` when the journal has no room (nothing
/// was written; reads keep working; writes resume once the journal has room, e.g. the node is
/// restored onto a larger one), `503 storage_failed` for everything else — the journal could not
/// be made durable and the guardian stops (M1_SPEC §13.5), no silent retry.
pub(crate) fn storage_error(e: StoreError) -> ApiError {
    if e.is_full() {
        ApiError::new(507, "storage_full", format!("storage: {}", e.0))
    } else if e.is_too_large() {
        // nothing was written, the store is open: the client's write is too big for this node
        ApiError::new(413, "too_large", format!("storage: {}", e.0))
    } else {
        ApiError::new(503, "storage_failed", format!("storage: {}", e.0))
    }
}

fn durability_failed(e: StoreError) -> Response {
    cors(storage_error(e).response())
}

fn invariant_error(v: Violation) -> ApiError {
    ApiError::new(422, "invariant_failed", format!("{}/{}: {}", v.table, v.id, v.invariant))
        .with("row", json!(format!("{}/{}", v.table, v.id)))
        .with("invariant", json!(v.invariant))
}

/// Decodes `%XX` escapes (and `+` is kept as is).
pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(core::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The space a request addresses, for the host's per-space lock.
pub fn space_of(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/v1/spaces/")?;
    let seg = rest.split('/').next()?;
    let s = pct_decode(seg);
    valid_space(&s).then_some(s)
}

/// Headers a browser page may read besides the simple ones.
pub const EXPOSED_HEADERS: &str = "x-run-console, x-uno-replay";

fn cors(mut r: Response) -> Response {
    r.headers.push(("access-control-allow-origin".into(), "*".into()));
    r.headers.push(("access-control-expose-headers".into(), EXPOSED_HEADERS.into()));
    r
}

fn parse_body(req: &Request) -> Result<Value, ApiError> {
    if req.body.is_empty() {
        return Ok(json!({}));
    }
    if !json_fits(&req.body) {
        return Err(json_too_large());
    }
    serde_json::from_slice(&req.body).map_err(|e| ApiError::bad("bad_request", format!("the body is not JSON: {e}")))
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, ApiError> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| ApiError::bad("bad_request", format!("\"{k}\" (string) is required")))
}

fn need_name(kind: &str, s: &str) -> Result<(), ApiError> {
    if valid_name(s) { Ok(()) } else { Err(ApiError::bad("bad_request", format!("bad {kind} {s:?}: 1-128 of [A-Za-z0-9_.:@-]"))) }
}

/// A retry id: 1–128 characters (stored under its hash, so any characters work).
fn need_retry_id(id: &str) -> Result<(), ApiError> {
    let n = id.chars().count();
    if (1..=128).contains(&n) { Ok(()) } else { Err(ApiError::bad("bad_request", "\"id\" must be 1-128 characters")) }
}

/// A call vouched for a function of `account` reaches only `account`'s spaces (see
/// [`Guardian::handle_vouched`]): `403 ticket_invalid` otherwise, whatever the function's ceiling.
fn need_owner(space: &str, meta: &Meta, account: u64) -> Result<(), ApiError> {
    match owner_of(space, meta) {
        Some(o) if o == account => Ok(()),
        Some(_) => Err(TicketError::Denied(format!("the space {space} belongs to another account: a function reaches only its own account's spaces")).into()),
        None => Err(TicketError::Denied(format!(
            "the space {space} has no owning account (made before owners were recorded, or by an admin who named none): no function reaches it; its admin names one with PUT /v1/spaces/{space} {{\"owner\": <account>, …}}"
        ))
        .into()),
    }
}

fn run_error(e: RunError) -> ApiError {
    match e {
        RunError::Unavailable(m) => ApiError::new(503, "unavailable", m),
        RunError::Failed(m) => ApiError::new(422, "op_failed", m),
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// Answers one request. Never panics on input; every answer carries CORS headers. Returns
    /// when what the answer shows is durable (an op: its own commit).
    pub fn handle(&self, req: &Request) -> Response {
        self.handle_as(req, None)
    }

    /// [`Self::handle`] for a call vouched for a function of `account` — host N's
    /// `/internal/space/…` (`uno-guardian` `service.rs`), the node's data link and its node-local
    /// route (`uno-guardian-link`), whatever ticket the call carries (a service ticket, a vouch
    /// ticket, or a user's ticket through the function): it reaches only `account`'s spaces
    /// ([`owner_of`]), and a space it defines is `account`'s. The public API (`handle`) is not
    /// bound to an account: a user's ticket names its spaces itself.
    pub fn handle_vouched(&self, req: &Request, account: u64) -> Response {
        self.handle_as(req, Some(account))
    }

    fn handle_as(&self, req: &Request, vouched: Option<u64>) -> Response {
        let (r, mark) = self.handle_unsynced(req, vouched);
        match self.store.sync(mark) {
            Ok(()) => r,
            Err(e) => durability_failed(e),
        }
    }

    /// Group commit (M1_SPEC §12–13.5): answers queued requests in order, then waits once for
    /// the durability of everything they wrote or saw. With a sink whose flush costs a disk
    /// FLUSH, N queued ops cost one. If that wait fails, every answer is `503 storage_failed`.
    pub fn handle_queue(&self, reqs: &[Request]) -> Vec<Response> {
        let mut out = Vec::with_capacity(reqs.len());
        let mut mark = 0;
        for r in reqs {
            let (a, m) = self.handle_unsynced(r, None);
            mark = mark.max(m);
            out.push(a);
        }
        if let Err(e) = self.store.sync(mark) {
            return reqs.iter().map(|_| durability_failed(e.clone())).collect();
        }
        out
    }

    /// The answer and the journal LSN it depends on; not yet durable.
    fn handle_unsynced(&self, req: &Request, vouched: Option<u64>) -> (Response, Lsn) {
        if req.method == "OPTIONS" {
            return (cors(Response {
                status: 204,
                headers: vec![
                    ("access-control-allow-methods".into(), "GET, POST, PUT, OPTIONS".into()),
                    ("access-control-allow-headers".into(), "authorization, content-type".into()),
                    ("access-control-max-age".into(), "86400".into()),
                ],
                body: vec![],
            }), 0);
        }
        // One request per space at a time (see `Guardian::locks`).
        let lock = space_of(&req.path).map(|s| self.space_lock(&s));
        let guard = match lock.as_ref().map(|l| l.lock_checked()).transpose() {
            Ok(g) => g,
            // no_std (one event loop): the space is locked further up this very call stack.
            Err(e) => return (cors(ApiError::internal("reentrant_lock", e.to_string()).response()), 0),
        };
        let r = match self.route(req, vouched) {
            Ok(r) => r,
            Err(e) => e.response(),
        };
        // Taken under the lock: covers every commit this answer could have seen.
        let mark = self.store.watermark();
        drop(guard);
        (cors(r), mark)
    }

    fn route(&self, req: &Request, vouched: Option<u64>) -> Result<Response, ApiError> {
        if req.body.len() > MAX_BODY {
            return Err(ApiError::new(413, "too_large", format!("the body is over {MAX_BODY} bytes")));
        }
        let path = req.path.trim_end_matches('/');
        let m = req.method.as_str();
        match path {
            "/v1/whoami" => return self.only(m, "GET", || self.whoami(req)),
            "/v1/run" => return self.only(m, "POST", || self.run_code(req)),
            _ => {}
        }
        let Some(rest) = path.strip_prefix("/v1/spaces/") else {
            return Err(ApiError::new(404, "not_found", format!("no route {path}")));
        };
        let (seg, action) = rest.split_once('/').unwrap_or((rest, ""));
        let space = pct_decode(seg);
        if !valid_space(&space) {
            return Err(ApiError::bad("bad_request", format!("bad space {space:?}: want <app>:<name> of [a-z0-9_-]")));
        }
        if let Some(account) = vouched {
            // Under the space's lock (taken in `handle_unsynced`): the owner read here is the one
            // the action sees. A space not there yet: `PUT` creates it as the caller's (and checks
            // again in its commit), the other actions answer `404`. Settled first: a definition
            // cut short (its entry written, `meta` not yet) is the one in force.
            self.settle(&space)?;
            // A KV space belongs to its account by its name, there or not yet: a function of
            // another account does not create it by its first write (review 11.11, LOW-7).
            let meta = self.meta(&space)?;
            if meta.is_some() || crate::kv::is_kv_space(&space) {
                need_owner(&space, &meta.unwrap_or_default(), account)?;
            }
        }
        match action {
            "" => self.only(m, "PUT", || self.put_space(req, &space, vouched)),
            "query" => self.only(m, "POST", || self.query(req, &space)),
            "op" => self.only(m, "POST", || self.op(req, &space)),
            "head" => self.only(m, "GET", || self.head(req, &space)),
            "log" => self.only(m, "GET", || self.log(req, &space)),
            "verify" => self.only(m, "GET", || self.verify_route(req, &space)),
            _ => Err(ApiError::new(404, "not_found", format!("no route {path}"))),
        }
    }

    fn only(&self, got: &str, want: &str, f: impl FnOnce() -> Result<Response, ApiError>) -> Result<Response, ApiError> {
        if got == want { f() } else { Err(ApiError::new(405, "method_not_allowed", format!("use {want}"))) }
    }

    fn now_s(&self) -> u64 {
        self.clock.now_ms() / 1000
    }

    fn bearer<'a>(&self, req: &'a Request) -> Result<&'a str, ApiError> {
        let h = req.header("authorization").ok_or(TicketError::Missing)?;
        let t = h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")).ok_or(TicketError::Missing)?;
        Ok(t.trim())
    }

    /// Verifies the ticket for `operation` on `space`.
    fn auth(&self, req: &Request, operation: &str, space: Option<&str>) -> Result<Ticket, ApiError> {
        let b64 = self.bearer(req)?;
        Ok(self.policy.verify_ticket(b64, Some(TicketCheck { now_s: self.now_s(), operation, space }))?)
    }

    fn need_meta(&self, space: &str) -> Result<Meta, ApiError> {
        self.meta(space)?.ok_or_else(|| ApiError::new(404, "unknown_space", format!("space {space} does not exist: PUT it first")))
    }

    /// The space's compiled policy (a stored bad one is the guardian's error; an engine that
    /// cannot be asked is `503`, like a ticket it cannot verify).
    fn policy_of(&self, space: &str, meta: &Meta) -> Result<PolicyId, ApiError> {
        self.policy.compile(space, &meta.policy).map_err(|e| match e {
            CompileError::Policy(m) => ApiError::internal("bad_policy", m),
            CompileError::Unavailable(_) => ApiError::new(503, "unavailable", e.message()),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn allows(&self, space: &str, policy: &str, me: &Map<String, Value>, action: &str, table: &str, id: &str, row: Option<&Map<String, Value>>, context: Value) -> bool {
        self.policy.allow(space, policy, me, action, Resource { table, id, row }, &context)
    }

    /// The Cedar principal and the op's `me`: `members/<user>` (if the table has it) plus `id`.
    fn principal(&self, space: &str, meta: &Meta, t: &Ticket) -> Result<Map<String, Value>, ApiError> {
        let mut p = if meta.tables.contains_key("members") && valid_name(&t.user) {
            self.row(space, "members", &t.user)?.unwrap_or_default()
        } else {
            Map::new()
        };
        p.insert("id".into(), json!(t.user));
        Ok(p)
    }

    // ---- routes ----

    fn whoami(&self, req: &Request) -> Result<Response, ApiError> {
        let t = self.space_less_ticket(req, "*")?;
        let space = if t.spaces.len() == 1 { json!(t.spaces[0]) } else { json!(t.spaces) };
        let e = &t.effective;
        let mut effective = json!({"read_only": e.read_only, "expires": e.expires.map(rfc3339)});
        if !e.spaces.is_empty() {
            effective["spaces"] = json!(e.spaces);
        }
        Ok(Response::json(200, &json!({"user": t.user, "app": t.app, "space": space, "spaces": t.spaces, "rights": t.rights,
            "expires": t.expires.map(rfc3339), "effective": effective, "blocks": t.blocks})))
    }

    /// `PUT /v1/spaces/{space}`: create or redefine. The owner ([`Meta::owner`]): a vouched call
    /// (a function's `space:create:<kind>`) makes the space its own account's and may redefine only
    /// a space of that account; on the public API an `admin` ticket may name one (`"owner": <n>`),
    /// and a redefinition that names none keeps the one recorded.
    fn put_space(&self, req: &Request, space: &str, vouched: Option<u64>) -> Result<Response, ApiError> {
        let t = self.auth(req, "admin", Some(space))?;
        let body = parse_body(req)?;
        let mut meta: Meta = serde_json::from_value(body).map_err(|e| ApiError::bad("bad_request", format!("bad space definition: {e}")))?;
        if meta.owner == Some(0) {
            return Err(ApiError::bad("bad_request", "\"owner\" is an account: a positive number"));
        }
        if let Some(account) = vouched {
            if crate::kv::is_kv_space(space) {
                return Err(TicketError::Denied("a KV space is defined by the guardian, not through a function".into()).into());
            }
            if meta.owner.is_some_and(|o| o != account) {
                return Err(TicketError::Denied(format!("a function defines spaces of its own account only (\"owner\": {account} or none)")).into());
            }
            meta.owner = Some(account);
        }
        for table in meta.tables.keys() {
            need_name("table", table)?;
        }
        let schema = uno_space::Schema { tables: meta.tables.clone() };
        schema.compile().map_err(|e| ApiError::bad("bad_invariant", e))?;
        self.policy.compile(space, &meta.policy).map_err(|e| match e {
            CompileError::Policy(m) => ApiError::bad("bad_policy", m),
            CompileError::Unavailable(_) => ApiError::new(503, "unavailable", e.message()),
        })?;
        let ops = core::mem::take(&mut meta.ops);
        for (name, op) in ops {
            let op = op.prepare(&name).map_err(|e| ApiError::bad("bad_request", e))?;
            meta.ops.insert(name, op);
        }
        // A deploy's manifest (`crate::names`): create only; an existing space is left as
        // it is. Decided in the commit, against the head it would write over.
        let only_absent = req.header(crate::names::CREATE_HEADER).is_some_and(|v| v.trim() == "absent");
        let mut existed = false;
        let (rec, _) = self.commit(space, |head| {
            let mut m = meta.clone();
            if let (true, Some(h)) = (only_absent, head) {
                existed = true;
                return Ok(Step::Reply(IdRecord { fp: String::new(), pos: h.pos, hash: h.hash.clone() }));
            }
            if head.is_some() {
                // Settled: `meta` is the definition at the head. Checked here, in the commit, and
                // not only in `route`: a second writer may have created the space meanwhile.
                let cur = self.meta(space)?.unwrap_or_default();
                if let Some(account) = vouched {
                    need_owner(space, &cur, account)?;
                }
                if m.owner.is_none() {
                    m.owner = cur.owner;
                }
            }
            Ok(Step::Write(Draft {
                id: String::new(),
                by: t.user.clone(),
                op: if head.is_none() { "genesis" } else { "schema" }.into(),
                args: serde_json::to_value(&m).unwrap_or(Value::Null),
                diff: vec![],
                blobs: vec![],
            }))
        })?;
        let hashes: Map<String, Value> = meta.ops.iter().map(|(k, o)| (k.clone(), json!(o.code_hash))).collect();
        if only_absent {
            return Ok(Response::json(200, &json!({"ok": true, "pos": rec.pos, "hash": rec.hash, "space": space, "created": !existed})));
        }
        Ok(Response::json(200, &json!({"ok": true, "pos": rec.pos, "hash": rec.hash, "ops": hashes})))
    }

    fn head(&self, req: &Request, space: &str) -> Result<Response, ApiError> {
        self.auth(req, "read", Some(space))?;
        self.need_meta(space)?;
        let (h, _) = self.settle(space)?.ok_or_else(|| ApiError::new(404, "unknown_space", "no journal"))?;
        Ok(Response::json(200, &json!({"pos": h.pos, "hash": h.hash})))
    }

    /// The journal. Full with `admin`; `?mine=1` with `read`: only the caller's own entries
    /// (`by` = the ticket's user), and in their diffs only rows the read policy lets the caller
    /// see now (others are dropped and counted in `"hidden"`; such an entry's `hash` no longer
    /// matches its shown content).
    fn log(&self, req: &Request, space: &str) -> Result<Response, ApiError> {
        let mine = matches!(req.query_param("mine").as_deref(), Some("1" | "true"));
        let t = self.auth(req, if mine { "read" } else { "admin" }, Some(space))?;
        let meta = self.need_meta(space)?;
        let head = self.settle(space)?;
        let from: u64 = req.query_param("from").and_then(|s| s.parse().ok()).unwrap_or(0);
        let limit = req.query_param("limit").and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
        let (policy, me) = if mine { (Some(self.policy_of(space, &meta)?), self.principal(space, &meta, &t)?) } else { (None, Map::new()) };
        let mut entries = Vec::new();
        let last = head.as_ref().map(|(h, _)| h.pos).unwrap_or(0);
        // History before the base is no longer held (docs/M6_LITE.md): the log starts there.
        let base = self.base(space)?.pos;
        let mut p = from.max(base);
        while p <= last && entries.len() < limit {
            let Some(mut e) = self.entry(space, p)? else { break };
            p += 1;
            if let Some(policy) = &policy {
                if e.by != t.user || crate::engine::SCHEMA_OPS.contains(&e.op.as_str()) {
                    continue;
                }
                let before = e.diff.len();
                let mut kept = Vec::new();
                for c in core::mem::take(&mut e.diff) {
                    let row = self.row(space, &c.t, &c.id)?;
                    if row.is_some() && self.allows(space, policy, &me, "read", &c.t, &c.id, row.as_ref(), json!({})) {
                        kept.push(c);
                    }
                }
                e.diff = kept;
                let mut v = serde_json::to_value(&e).unwrap_or(Value::Null);
                if e.diff.len() < before {
                    v["hidden"] = json!(before - e.diff.len());
                }
                entries.push(v);
            } else {
                entries.push(serde_json::to_value(&e).unwrap_or(Value::Null));
            }
        }
        let mut answer = json!({"entries": entries, "pos": last, "base": base});
        if from < base {
            // Asked for entries that are no longer here: they are in the copy keeper's history
            // (docs/M6.md), which this node cannot read back.
            answer["older"] = json!("copy");
        }
        Ok(Response::json(200, &answer))
    }

    fn verify_route(&self, req: &Request, space: &str) -> Result<Response, ApiError> {
        self.auth(req, "read", Some(space))?;
        self.need_meta(space)?;
        Ok(Response::json(200, &self.verify(space)?))
    }

    fn query(&self, req: &Request, space: &str) -> Result<Response, ApiError> {
        let t = self.auth(req, "read", Some(space))?;
        let meta = self.need_meta(space)?;
        let head = self.settle(space)?;
        let body = parse_body(req)?;
        let table = field(&body, "table")?;
        if !meta.tables.contains_key(table) {
            return Err(ApiError::new(404, "unknown_table", format!("no table {table:?} in {space}")));
        }
        let filter = Where::parse(body.get("where"))?;
        let order = parse_order(body.get("order"))?;
        if order.len() > ORDER_MAX {
            return Err(too_complex(format!("\"order\" names {} fields, at most {ORDER_MAX}", order.len())));
        }
        let limit = match body.get("limit") {
            None | Some(Value::Null) => DEFAULT_LIMIT,
            Some(v) => v.as_u64().ok_or_else(|| ApiError::bad("bad_request", "\"limit\" must be a number"))? as usize,
        }
        .min(MAX_LIMIT);
        let policy = self.policy_of(space, &meta)?;
        let me = self.principal(space, &meta, &t)?;
        // The whole query's steps, before a row is read: every row against every condition, and
        // the sort as if every row were left. The rows are counted, not read.
        let n = self.table_len(space, table)? as u64;
        let sort = if order.is_empty() || n < 2 { 0 } else { n * (64 - (n - 1).leading_zeros()) as u64 * order.len() as u64 };
        let steps = n.saturating_mul(filter.weight).saturating_add(sort);
        if steps > QUERY_STEPS_MAX {
            return Err(too_complex(format!(
                "this query would take {steps} steps over the {n} rows of {table} (rows × the values `where` compares, and the sort), at most {QUERY_STEPS_MAX}: compare with fewer values, or split the table"
            )));
        }
        // The table a page at a time, never whole (a large account's KV, a table near the node's
        // ceiling: a second copy of it, decoded, would not fit the guardian's heap): `where`, then
        // the policy on what is left of the page, in one call; kept are only the rows the answer
        // can still hold — the first `limit` without `order`, the `limit` first in its order with.
        let mut kept = Kept { rows: Vec::new(), cost: 0, limit, order: &order };
        let mut after: Option<String> = None;
        while limit > 0 && !kept.done() {
            let (page, next) = self.table_page(space, table, after.as_deref())?;
            if page.is_empty() {
                break;
            }
            let mut candidates: Vec<(String, Map<String, Value>, Value, usize)> = Vec::new();
            for (id, row, cost) in page {
                let full = with_id(&id, row.clone());
                if filter.matches(&full) {
                    candidates.push((id, row, full, cost));
                }
            }
            if !candidates.is_empty() {
                let refs: Vec<(&str, &Map<String, Value>)> = candidates.iter().map(|(id, row, _, _)| (id.as_str(), row)).collect();
                let mask = self.policy.filter_rows(space, &policy, &me, "read", table, &refs);
                // a mask shorter than the page leaves the rest out (as `zip` did with the table)
                for ((_, _, full, cost), ok) in candidates.into_iter().zip(mask) {
                    if ok {
                        kept.add(full, cost)?;
                    }
                }
            }
            after = next;
        }
        let rows = kept.rows.into_iter().map(|(v, _)| v).collect::<Vec<_>>();
        let pos = head.map(|(h, _)| h.pos).unwrap_or(0);
        Ok(Response::json(200, &json!({"rows": rows, "pos": pos})))
    }

    fn op(&self, req: &Request, space: &str) -> Result<Response, ApiError> {
        let t = self.auth(req, "op", Some(space))?;
        // A KV space is created by its first write.
        let meta = if crate::kv::is_kv_space(space) { Meta::default() } else { self.need_meta(space)? };
        let mut body = parse_body(req)?;
        let name = field(&body, "op")?.to_string();
        // A journal entry under these names rewrites `meta` with its args (`engine::batch_for`):
        // only `PUT` writes them, never an op (even one registered under the name before).
        if crate::engine::SCHEMA_OPS.contains(&name.as_str()) {
            return Err(ApiError::bad("bad_request", format!("{name:?} is not an op: PUT the space to change its schema")));
        }
        // taken, not cloned: one tree of the args fewer at a time
        let args = body.get_mut("args").map(Value::take).unwrap_or(json!({}));
        if !args.is_object() {
            return Err(ApiError::bad("bad_request", "\"args\" must be an object"));
        }
        let id = match body.get("id") {
            Some(Value::String(s)) => {
                need_retry_id(s)?;
                s.clone()
            }
            None | Some(Value::Null) => {
                return Err(ApiError::bad("bad_request", "\"id\" is required: a retry id you choose per action, e.g. crypto.randomUUID()"));
            }
            Some(_) => return Err(ApiError::bad("bad_request", "\"id\" must be a string")),
        };
        let if_pos = match body.get("if") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.get("pos").and_then(Value::as_u64).ok_or_else(|| ApiError::bad("bad_request", "\"if\" must be {\"pos\": N}"))?),
        };
        if crate::kv::is_kv_space(space) {
            return self.kv_op(space, &t, &name, &args, &id);
        }
        let fp = uno_space::fingerprint(&t.user, &name, &args);
        let policy = self.policy_of(space, &meta)?;
        let invariants = uno_space::Schema { tables: meta.tables.clone() }.compile().map_err(|e| ApiError::internal("bad_schema", e))?;
        let (rec, replayed) = self.commit(space, |head| {
            if let Some(rec) = self.id_record(space, &id)? {
                if rec.fp != fp {
                    return Err(ApiError::new(409, "id_reused", "this id was used for a different call").with("pos", json!(rec.pos)));
                }
                return Ok(Step::Reply(rec));
            }
            let cur = head.map(|h| h.pos).unwrap_or(0);
            if let Some(want) = if_pos {
                if want != cur {
                    return Err(ApiError::conflict(&format!("the head is at {cur}, not {want}")).with("pos", json!(cur)));
                }
            }
            // Principal re-read each round: a retried round sees the settled members row.
            let me = self.principal(space, &meta, &t)?;
            let diff = match name.as_str() {
                "insert" | "update" | "delete" => self.builtin(space, &meta, &policy, &me, &name, &args)?,
                _ => self.custom_op(space, &meta, &policy, &me, &name, &args)?,
            };
            // Invariants on every touched row, after the diff.
            let mut after: Vec<(String, String, Option<Map<String, Value>>)> = Vec::new();
            for c in &diff {
                let prev = match after.iter().position(|(t, i, _)| *t == c.t && *i == c.id) {
                    Some(i) => after.remove(i).2,
                    None => self.row(space, &c.t, &c.id)?,
                };
                after.push((c.t.clone(), c.id.clone(), uno_space::apply_change(prev, c)));
            }
            check_rows(&invariants, after.iter().map(|(t, i, r)| (t.as_str(), i.as_str(), r.as_ref()))).map_err(invariant_error)?;
            Ok(Step::Write(Draft { id: id.clone(), by: t.user.clone(), op: name.clone(), args: args.clone(), diff, blobs: vec![] }))
        })?;
        let IdRecord { pos, hash, .. } = rec;
        let mut r = Response::json(200, &json!({"ok": true, "pos": pos, "hash": hash}));
        if replayed {
            r.headers.push(("x-uno-replay".into(), "1".into()));
        }
        Ok(r)
    }

    /// The KV builtins of a space `kv:<account>` (`kv.rs`): `put {ns, key, value | value_b64, ttl?,
    /// if_version?}` (`cas` is a put with `if_version`), `delete {ns, key}`, `incr {ns, key,
    /// delta}`, `ns {ns}`. The ticket's `right("op")` on the space is the right; a namespace is
    /// created on its first write here. Answers `{ok, pos, hash, version, value?}`.
    fn kv_op(&self, space: &str, t: &Ticket, name: &str, args: &Value, id: &str) -> Result<Response, ApiError> {
        use crate::kv::{KvLimits, KvWrite};
        // a ticket's route is the node's own (whoever holds `op` on the space, not the gateway,
        // which writes by `/internal/kv`): fenced off like the entry's while the account's KV moves
        let lim = KvLimits { local: true, ..KvLimits::default() };
        let ns = field(args, "ns")?;
        // The node's own namespaces (the apps' timers) are written by the node only, as on the
        // gateway's route (review 11.11, LOW-8).
        if crate::kv::is_reserved_ns(ns) {
            return Err(ApiError::bad(crate::kv::code::BAD_NS, "a namespace of the node"));
        }
        if name == "ns" {
            self.kv_create_ns_locked(space, ns, &t.user, &lim)?;
            let (h, _) = self.settle(space)?.ok_or_else(|| ApiError::internal("journal_corrupt", "no head".into()))?;
            return Ok(Response::json(200, &json!({"ok": true, "pos": h.pos, "hash": h.hash})));
        }
        let key = field(args, "key")?;
        let value: Vec<u8>;
        let w = match name {
            "put" | "cas" => {
                value = match (args.get("value"), args.get("value_b64")) {
                    (Some(Value::String(s)), None) => s.as_bytes().to_vec(),
                    (None, Some(Value::String(b))) => {
                        use base64::Engine as _;
                        base64::engine::general_purpose::STANDARD.decode(b).map_err(|_| ApiError::bad("bad_request", "args.value_b64 is not base64"))?
                    }
                    _ => return Err(ApiError::bad("bad_request", "args.value (string) or args.value_b64 is required")),
                };
                let if_version = args.get("if_version").and_then(Value::as_u64);
                if name == "cas" && if_version.is_none() {
                    return Err(ApiError::bad("bad_request", "cas needs args.if_version (0: only if absent)"));
                }
                KvWrite::Put { value: &value, ttl: args.get("ttl").and_then(Value::as_u64), if_version }
            }
            "delete" => KvWrite::Delete,
            "incr" => KvWrite::Incr { delta: args.get("delta").and_then(Value::as_i64).unwrap_or(1) },
            _ => return Err(ApiError::new(404, "unknown_op", format!("a KV space has put, cas, delete, incr and ns, not {name:?}"))),
        };
        if !matches!(w, KvWrite::Delete) && !self.kv_ns_present(space, ns)? {
            self.kv_create_ns_locked(space, ns, &t.user, &lim)?;
        }
        let r = self.kv_write_locked(space, ns, key, w, id, &t.user, &lim)?;
        let mut v = json!({"ok": true, "pos": r.pos, "hash": r.hash, "version": r.version});
        if let Some(n) = r.value {
            v["value"] = json!(n);
        }
        let mut resp = Response::json(200, &v);
        if r.replayed {
            resp.headers.push(("x-uno-replay".into(), "1".into()));
        }
        Ok(resp)
    }

    /// `insert {table,id,row}`, `update {table,id,set}`, `delete {table,id}`. Rights come from the
    /// policy only (actions `insert`/`update`/`delete`, context `{args}`); `admin` does not skip it.
    /// The policy is asked first, whether the row exists or not (`update`/`delete` on a missing
    /// row: a resource with only `table` and `id`); `409 exists` / `404 not_found` come after
    /// it, so whoever may not touch `table/id` learns nothing about it — `403` either way.
    fn builtin(&self, space: &str, meta: &Meta, policy: &str, me: &Map<String, Value>, name: &str, args: &Value) -> Result<Vec<Change>, ApiError> {
        let table = field(args, "table")?;
        let id = field(args, "id")?;
        need_name("table", table)?;
        need_name("id", id)?;
        if !meta.tables.contains_key(table) {
            return Err(ApiError::new(404, "unknown_table", format!("no table {table:?} in {space}")));
        }
        let cur = self.row(space, table, id)?;
        let obj = |k: &str| -> Result<Map<String, Value>, ApiError> {
            args.get(k).and_then(Value::as_object).cloned().ok_or_else(|| ApiError::bad("bad_request", format!("args.{k} (object) is required")))
        };
        let (diff, resource) = match name {
            "insert" => {
                let mut row = obj("row")?;
                row.remove("id");
                (Change::set(table, id, row.clone()), Some(row))
            }
            "update" => {
                let mut set = obj("set")?;
                set.remove("id");
                (Change::set(table, id, set), cur.clone())
            }
            _ => (Change::del(table, id), cur.clone()),
        };
        if !self.allows(space, policy, me, name, table, id, resource.as_ref(), json!({"args": args})) {
            return Err(ApiError::new(403, "denied_by_policy", format!("{name} on {table}/{id} is not allowed")));
        }
        match name {
            "insert" if cur.is_some() => Err(ApiError::new(409, "exists", format!("{table}/{id} exists: use update"))),
            "update" | "delete" if cur.is_none() => Err(ApiError::new(404, "not_found", format!("no row {table}/{id}"))),
            _ => Ok(vec![diff]),
        }
    }

    fn custom_op(&self, space: &str, meta: &Meta, policy: &str, me: &Map<String, Value>, name: &str, args: &Value) -> Result<Vec<Change>, ApiError> {
        let op = meta.ops.get(name).ok_or_else(|| ApiError::new(404, "unknown_op", format!("no op {name:?} in {space}")))?;
        let reads = op.resolve_reads(args).map_err(|e| ApiError::bad("bad_request", e))?;
        let mut rows = Map::new();
        let mut first: Option<Option<Map<String, Value>>> = None;
        for (t, id) in &reads {
            let row = self.row(space, t, id)?;
            if first.is_none() {
                first = Some(row.clone());
            }
            rows.insert(format!("{t}/{id}"), row.map(|r| with_id(id, r)).unwrap_or(Value::Null));
        }
        let (rt, rid) = &reads[0];
        let resource = first.flatten();
        if !self.allows(space, policy, me, &format!("op:{name}"), rt, rid, resource.as_ref(), json!({"args": args})) {
            return Err(ApiError::new(403, "denied_by_policy", format!("op {name} on {rt}/{rid} is not allowed")));
        }
        let input = cell_input(args, rows, me);
        let out = self.runner.run(&op.lang, &op.code_hash, &op.cell, &input).map_err(run_error)?;
        let message = || out.get("message").and_then(Value::as_str).unwrap_or_default().to_string();
        match (out.get("ok"), out.get("error").and_then(Value::as_str)) {
            (Some(Value::Bool(true)), _) => {}
            (Some(Value::Bool(false)), Some("check_failed")) => return Err(ApiError::new(422, "check_failed", message())),
            (Some(Value::Bool(false)), _) => return Err(ApiError::new(422, "op_failed", message())),
            _ => return Err(ApiError::new(422, "op_failed", "the op cell answered the wrong shape")),
        }
        let set = out.get("set").cloned().unwrap_or(json!({}));
        op.diff_from_set(args, &set).map_err(|e| match e {
            SetError::Shape(m) => ApiError::new(422, "op_failed", m),
            SetError::Outside(m) => ApiError::new(422, "outside_writes", m),
        })
    }

    /// For calls that address no space (`whoami` with `operation` = `*`, `/v1/run` with
    /// `read`): the ticket's checks run in Biscuit with no space (expiry, not-before, operation;
    /// a `req_space` narrowing is met for the spaces it names — see `uno_policy::ticket::authorize`).
    /// `/v1/run` hands the ticket on narrowed further, so every request its code makes is checked
    /// again in full.
    fn space_less_ticket(&self, req: &Request, operation: &str) -> Result<Ticket, ApiError> {
        Ok(self.policy.verify_ticket(self.bearer(req)?, Some(TicketCheck { now_s: self.now_s(), operation, space: None }))?)
    }

    fn run_code(&self, req: &Request) -> Result<Response, ApiError> {
        let b64 = self.bearer(req)?;
        let t = self.space_less_ticket(req, "read")?;
        if !t.has_right("read") {
            return Err(TicketError::Denied("the ticket has no right(\"read\")".into()).into());
        }
        let body = parse_body(req)?;
        let lang = field(&body, "lang")?;
        let code = field(&body, "code")?;
        let narrowed = self.policy.attenuate(b64, true, Some(self.now_s() + RUN_TICKET_TTL_S))?;
        let base = match &self.config.public_url {
            Some(u) => u.trim_end_matches('/').trim_end_matches("/v1").to_string(),
            None => {
                let host = req.header("host").unwrap_or("localhost");
                let proto = req.header("x-forwarded-proto").unwrap_or("http");
                format!("{proto}://{host}")
            }
        };
        let api = format!("{base}/v1");
        let input = body.get("input").cloned().unwrap_or(Value::Null);
        let fn_body = serde_json::to_vec(&json!({"input": input, "ticket": narrowed, "api": api})).unwrap_or_default();
        let loopback = |r: &Request| self.handle(r);
        let reply = self.upstream.run(lang, code, &fn_body, &loopback).map_err(run_error)?;
        let mut headers: Vec<(String, String)> = reply
            .headers
            .into_iter()
            .filter(|(k, _)| {
                let k = k.to_ascii_lowercase();
                !k.starts_with("access-control-") && !["content-length", "transfer-encoding", "connection", "keep-alive", "upgrade"].contains(&k.as_str())
            })
            .collect();
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
            headers.push(("content-type".into(), reply.content_type.unwrap_or_else(|| "text/plain;charset=UTF-8".into())));
        }
        Ok(Response { status: reply.status, headers, body: reply.body })
    }
}

// ---- query helpers ----

/// `where`: `{field: value}` (equality) or `{field: {ne|gt|gte|lt|lte|in: value}}`; `weight`:
/// the steps one row takes ([`QUERY_STEPS_MAX`]).
struct Where {
    terms: Vec<(String, String, Value)>,
    weight: u64,
}

/// The steps of comparing with `v`: one per value in it, one per 64 bytes of a string.
fn steps_of(v: &Value) -> u64 {
    match v {
        Value::String(s) => 1 + s.len() as u64 / 64,
        Value::Array(a) => 1 + a.iter().map(steps_of).sum::<u64>(),
        Value::Object(m) => 1 + m.iter().map(|(k, v)| 1 + k.len() as u64 / 64 + steps_of(v)).sum::<u64>(),
        _ => 1,
    }
}

impl Where {
    fn parse(v: Option<&Value>) -> Result<Where, ApiError> {
        let w = Where::parse_terms(v)?;
        if w.terms.len() > WHERE_TERMS_MAX {
            return Err(too_complex(format!("\"where\" has {} conditions, at most {WHERE_TERMS_MAX}", w.terms.len())));
        }
        let listed: usize = w.terms.iter().filter(|(_, op, _)| op == "in").map(|(_, _, v)| v.as_array().map_or(0, |a| a.len())).sum();
        if listed > WHERE_IN_MAX {
            return Err(too_complex(format!("the \"in\" lists of \"where\" hold {listed} values, at most {WHERE_IN_MAX} in all: page by id")));
        }
        Ok(w)
    }

    fn parse_terms(v: Option<&Value>) -> Result<Where, ApiError> {
        let mut out = Vec::new();
        let Some(v) = v.filter(|v| !v.is_null()) else { return Ok(Where { terms: out, weight: 0 }) };
        let obj = v.as_object().ok_or_else(|| ApiError::bad("bad_request", "\"where\" must be an object"))?;
        for (f, cond) in obj {
            match cond {
                Value::Object(ops) => {
                    for (op, val) in ops {
                        if !["eq", "ne", "gt", "gte", "lt", "lte", "in"].contains(&op.as_str()) {
                            return Err(ApiError::bad("bad_request", format!("unknown operator {op:?} on {f}")));
                        }
                        if op == "in" && !val.is_array() {
                            return Err(ApiError::bad("bad_request", format!("\"in\" on {f} needs a list")));
                        }
                        out.push((f.clone(), op.clone(), val.clone()));
                    }
                }
                _ => out.push((f.clone(), "eq".into(), cond.clone())),
            }
            if out.len() > WHERE_TERMS_MAX {
                break;
            }
        }
        let weight = out.iter().map(|(f, _, v)| 1 + f.len() as u64 / 64 + steps_of(v)).sum();
        Ok(Where { terms: out, weight })
    }

    fn matches(&self, row: &Value) -> bool {
        use uno_space::invariant::{Cmp, compare};
        self.terms.iter().all(|(f, op, val)| {
            let got = row.get(f).filter(|v| !v.is_null());
            match (op.as_str(), got) {
                ("ne", None) => true,
                (_, None) => false,
                ("eq", Some(g)) => json_eq(g, val),
                ("ne", Some(g)) => !json_eq(g, val),
                ("in", Some(g)) => val.as_array().is_some_and(|a| a.iter().any(|x| json_eq(g, x))),
                ("gt", Some(g)) => compare(g, Cmp::Gt, val),
                ("gte", Some(g)) => compare(g, Cmp::Ge, val),
                ("lt", Some(g)) => compare(g, Cmp::Lt, val),
                ("lte", Some(g)) => compare(g, Cmp::Le, val),
                _ => false,
            }
        })
    }
}

/// `order`: `["due", "-prio"]` (a leading `-` sorts descending). Missing values go last.
fn parse_order(v: Option<&Value>) -> Result<Vec<(String, bool)>, ApiError> {
    let Some(v) = v.filter(|v| !v.is_null()) else { return Ok(vec![]) };
    let list: Vec<&Value> = match v {
        Value::String(_) => vec![v],
        Value::Array(a) => a.iter().collect(),
        _ => return Err(ApiError::bad("bad_request", "\"order\" must be a list of field names")),
    };
    list.into_iter()
        .map(|x| {
            let s = x.as_str().ok_or_else(|| ApiError::bad("bad_request", "\"order\" must be a list of field names"))?;
            Ok(match s.strip_prefix('-') {
                Some(f) => (f.to_string(), true),
                None => (s.to_string(), false),
            })
        })
        .collect()
}

/// Rows by `order` (`[(field, descending)]`): missing values last in both directions; numbers,
/// strings and booleans compare among their own kind, anything else is equal.
fn cmp_rows(a: &Value, b: &Value, order: &[(String, bool)]) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    fn rank(v: Option<&Value>) -> u8 {
        match v {
            Some(Value::Bool(_)) => 0,
            Some(Value::Number(_)) => 1,
            Some(Value::String(_)) => 2,
            Some(Value::Array(_)) | Some(Value::Object(_)) => 3,
            None | Some(Value::Null) => 4,
        }
    }
    for (f, desc) in order {
        let (x, y) = (a.get(f), b.get(f));
        let (rx, ry) = (rank(x), rank(y));
        let o = if rx != ry {
            // Missing last in both directions.
            return rx.cmp(&ry);
        } else {
            match (x, y) {
                (Some(Value::Number(p)), Some(Value::Number(q))) => p.as_f64().partial_cmp(&q.as_f64()).unwrap_or(Ordering::Equal),
                (Some(Value::String(p)), Some(Value::String(q))) => p.cmp(q),
                (Some(Value::Bool(p)), Some(Value::Bool(q))) => p.cmp(q),
                _ => Ordering::Equal,
            }
        };
        let o = if *desc { o.reverse() } else { o };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// What a query's rows may take of the guardian's memory while it walks the table, and in its
/// answer (the `json_cost` of the rows it keeps): `413 too_large` past it. 1000 rows of a KV
/// table (a value of up to [`crate::kv::INLINE_MAX`] in the row) take ~3 MiB.
pub const QUERY_ROWS_COST_MAX: usize = JSON_COST_MAX;

/// The rows a query keeps while it walks the table in id order: without `order`, the first
/// `limit`; with it, the `limit` first by `order` (ties in id order — the stable sort of the whole
/// table, cut at `limit`), sorted as they come in. At most `limit` rows, never the table.
struct Kept<'a> {
    rows: Vec<(Value, usize)>,
    cost: usize,
    limit: usize,
    order: &'a [(String, bool)],
}

impl Kept<'_> {
    fn done(&self) -> bool {
        self.order.is_empty() && self.rows.len() >= self.limit
    }

    // not inlined: the query's frame (under which a stored row's depth is read) stays as it was
    #[inline(never)]
    fn add(&mut self, row: Value, cost: usize) -> Result<(), ApiError> {
        if self.limit == 0 || self.done() {
            return Ok(());
        }
        if self.order.is_empty() {
            self.rows.push((row, cost));
        } else {
            // after every row it does not sort before: a later row of the walk (a larger id) after
            // the equal ones, as the stable sort puts it
            if self.rows.len() == self.limit && self.rows.last().is_some_and(|(last, _)| cmp_rows(&row, last, self.order) != core::cmp::Ordering::Less) {
                return Ok(());
            }
            let at = self.rows.partition_point(|(x, _)| cmp_rows(&row, x, self.order) != core::cmp::Ordering::Less);
            self.rows.insert(at, (row, cost));
            if self.rows.len() > self.limit
                && let Some((_, c)) = self.rows.pop()
            {
                self.cost -= c;
            }
        }
        self.cost += cost;
        if self.cost > QUERY_ROWS_COST_MAX {
            return Err(ApiError::new(
                413,
                "too_large",
                format!(
                    "the rows of this answer would take over {} MiB of the guardian's memory: ask for fewer (\"limit\") or page by id",
                    QUERY_ROWS_COST_MAX >> 20
                ),
            ));
        }
        Ok(())
    }
}
