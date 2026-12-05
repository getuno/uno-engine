// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The guardian PD's end of the Spark data link (`docs/DATA_LINK.md` §5).
//!
//! The broker PD authenticates the gateway's second TCP connection and turns its frames into
//! fixed-format messages on a ring pair shared with the guardian PD (`spark-bmsg`:
//! `K_SESSION` / `K_LINK_DOWN` / `K_GUARDIAN_REQ` / `K_REPL` in, `K_SESSION_ACK` / `K_FRAME`
//! out). This crate is everything the guardian PD does with them, with no seL4 in it, so that
//! the host runs it over rings in memory ([`DataLoop`]):
//!
//! - a session: on `K_SESSION` whatever was pending is dropped, `K_SESSION_ACK { a = session }`
//!   is answered and `Frame::Hello { system: "… caps=guardian", max_cells: 0 }` is the first
//!   frame of the data link (the gateway's `DataLink` waits for exactly that);
//! - `K_GUARDIAN_REQ`: the encoded `Frame::GuardianReq { head, body }` → [`Service::answer`] →
//!   `Frame::GuardianResp` of the same id (at most `DATA_MSG_MAX` on the ring: a larger page is
//!   `503 unavailable` "ask for less", never a dead link); with `caps=parts` a request or an
//!   answer over one message travels in `Frame::GuardianPart`s ([`parts`]);
//! - `K_REPL`: with a copy configured ([`repl`]), `Repl { conn, data }` segments are the node's
//!   own connection to the copy keeper through the gateway (the loop opens it, the engine in
//!   [`repl::Copy`] speaks on it; the `Hello` claims `caps=repl`); without one every tunnelled
//!   connection is closed at once (`Repl { conn, data: [] }`) and the `Hello` does not claim it.
//!   With a copy under `strict`, an answer waits for the keeper's ACK of what it rests on and is
//!   `503 copy_unavailable` at the deadline (deferred responses — see [`repl`]). Under `degrade`
//!   it waits the same way while the keeper is there. While the keeper is known away (
//!   [`DataLoop::copy_down`]) nothing waits for it: `degrade` answers at once with
//!   `x-uno-durability: node`; `strict` refuses a write before it is made and an answer the keeper
//!   has not confirmed, at once (`503 copy_unavailable`).
//!
//! [`Service`] is the request side: the gateway's `space.*` calls of this node's cells arrive as
//! `/internal/space/{space}/{query|op|head}` with the vouching headers (`uno_guardian_core::vouch`);
//! here the broker's authenticated line vouches instead of host N's service token. With the
//! policy module ([`wasm`], feature `wasm`: `uno-policy` in Wasmtime, M1_SPEC §12 variant (c))
//! the node's policy is [`NodePolicy`]: Biscuit tickets and Cedar decisions are the module's, the
//! guardian's own vouch tickets stay [`VouchPolicy`]'s, and a user's ticket that came with the
//! call is used (the user's rights ∩ the ceiling, as host N does it; the node mints no service
//! tickets — it has no signing key — so a call without a usable user ticket runs under a vouch
//! ticket, which is the ceiling). Without the module, [`VouchPolicy`] alone stands in and **fails
//! closed**: a call runs under the function's ceiling only; a user's ticket (a Biscuit) cannot be
//! verified here and is refused; a space with a Cedar policy refuses every row-level decision
//! (`allow` is `false`), so `head` works, `query` answers no rows and an `op` on such a space is
//! `403`. Said plainly in the answers.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub mod repl;
use repl::{Checkpoints, Copy, Need, Out};
pub use ops::{DeferredOps, OpJob};
use ops::Parked;
pub mod clock;
pub mod copy_notes;
pub mod kv;
pub mod ops;
pub mod parts;
pub mod port;
pub use port::OpPort;
pub use spark_bmsg::OPRUN_DEPLOY;
#[cfg(feature = "wasm")]
pub mod wasm;

use serde_json::{Map, Value, json};
use spark_bmsg::{DATA_MSG_MAX, K_FRAME, K_GUARDIAN_REQ, K_LINK_DOWN, K_REPL, K_SESSION, K_SESSION_ACK, MsgHdr, Reader, RingError, Writer};
use spark_proto::{Frame, Outcome, Usage};
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError, policy_id};
use uno_guardian_core::vouch::{Caller, Ceiling, SpaceCall};
use uno_guardian_core::{ApiError, Clock, Guardian, JournalRead, Lsn as JLsn, SnapshotRead, OpRunner, Request, Response, RunError, Store, Upstream, UpstreamReply};

/// The gateway's wall clock on every `GuardianReq` head, unix milliseconds (§5.2 (4)): the node
/// has no clock of its own and learns it here (`Clock::learn_unix_ms`); without it, a node that
/// does not know the time answers `503 no_clock`.
pub const NOW_HEADER: &str = "x-uno-now";
/// What `x-uno-now` may say: unix ms from 2020 to 2100 — nanoseconds (a classic slip) or a broken
/// clock are not a time and are ignored (`engine-3mtf`).
pub const NOW_RANGE: core::ops::Range<u64> = 1_600_000_000_000..4_102_444_800_000;

/// `caps=guardian`: the node answers `GuardianReq`. [`system_label`] adds `caps=parts` (requests
/// and answers over one message in parts, [`parts`]); with a copy, `caps=repl`; with the policy
/// module, `caps=tickets` (user tickets are verified on the node).
pub const SYSTEM_LABEL: &str = "uno guardian PD (seL4, x86_64; data link); caps=guardian";

/// The `Hello`'s system label: the gateway looks for `caps=guardian` / `caps=parts` / `caps=repl`
/// in it.
pub fn system_label(repl: bool, tickets: bool) -> String {
    let mut s = String::from(SYSTEM_LABEL);
    s.push(' ');
    s.push_str(spark_proto::CAP_PARTS);
    if repl {
        s.push_str(" caps=repl");
    }
    if tickets {
        s.push_str(" caps=tickets");
    }
    s
}

/// A segment of the copy's tunnel (`spark-gw`'s `TUNNEL_CHUNK`; under `DATA_SEGMENT_MAX`).
pub const TUNNEL_CHUNK: usize = 64 << 10;
/// The data loop keeps at most this much of the copy's output queued for the broker at a time.
const TUNNEL_QUEUED_MAX: usize = OUTBOX_MAX / 2;

// ---------------------------------------------------------------- stand-ins of the node

/// No op cells and no `/v1/run` on the node yet (STATE (d): the op runner inside the guardian
/// PD is open): `503 unavailable`, the gateway falls back to nothing — the caller retries.
pub struct NoRunner;
impl OpRunner for NoRunner {
    fn run(&self, _: &str, _: &str, _: &str, _: &Value) -> Result<Value, RunError> {
        Err(RunError::Unavailable("ops run in cells; the op runner is not on this node yet".into()))
    }
}
impl Upstream for NoRunner {
    fn run(&self, _: &str, _: &str, _: &[u8], _: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        Err(RunError::Unavailable("/v1/run is not on this node yet".into()))
    }
}

/// Tickets the guardian PD mints for itself from what the gateway (data link) or the manager (the
/// node-local route) vouched: `vouch:<account>:<app>:<space>:<operation>:<exp>:<seal>`. Never
/// issued to anyone; a Biscuit is refused.
///
/// The seal is HMAC-SHA256 under [`VouchPolicy`]'s key — random at every start of
/// the guardian PD, never written anywhere, never sent — over everything before it, and `exp` is
/// unix seconds ([`VOUCH_TTL_S`] after the minting, like host N's service tickets). Before the
/// seal a `vouch:` string was a ticket by its looks alone: whoever reached the node's public API
/// (`/v1/spaces/…` over the data link) with `Bearer vouch:1:x:todo:main:admin` was the admin of
/// `todo:main`, and a user's bearer `vouch:<account>:<app>:…` sent through an app (`x-uno-ticket`)
/// passed as the principal `fn:<account>:<app>` of another app. Now only this PD's own mint
/// verifies, and a `vouch:` string arriving as a user's ticket is refused outright.
pub const VOUCH_PREFIX: &str = "vouch:";

/// How long a minted vouch ticket is valid: host N's service ticket's 5 minutes
/// (`uno-guardian` `SERVICE_TICKET_TTL_S`). It is used within the call that minted it (an op's
/// rounds, [`OP_TIMEOUT_MS`], included) and never leaves the PD; the bound is for a copy that
/// would leak anyway.
pub const VOUCH_TTL_S: u64 = 300;

/// What the seal is computed over starts with this (a key used for nothing else, but a domain
/// costs nothing).
const VOUCH_DOMAIN: &[u8] = b"uno-guardian vouch v1\0";

/// The node's policy until the policy module (Biscuit + Cedar in wasm) runs on it, and the
/// guardian's own vouch tickets beside it ([`NodePolicy`]). Fails closed.
#[derive(Clone, Copy)]
pub struct VouchPolicy {
    key: [u8; 32],
}

impl core::fmt::Debug for VouchPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VouchPolicy { key: <secret> }")
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

impl VouchPolicy {
    /// `key`: 32 random bytes of this run (the PD: RDRAND at start). The same key must be the
    /// [`Service`]'s, which mints, and the policy's, which verifies.
    pub fn new(key: [u8; 32]) -> VouchPolicy {
        VouchPolicy { key }
    }

    fn seal(&self, unsealed: &str) -> String {
        use hmac::{Hmac, Mac};
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.key).expect("HMAC takes any key length");
        m.update(VOUCH_DOMAIN);
        m.update(unsealed.as_bytes());
        hex_lower(&m.finalize().into_bytes())
    }

    /// A vouch ticket for one call: `operation` on `space` for the function `app` of `account`,
    /// valid until `exp_s` (unix seconds; see [`VOUCH_TTL_S`]).
    pub fn ticket(&self, account: u64, app: &str, space: &str, operation: &str, exp_s: u64) -> String {
        let unsealed = format!("{VOUCH_PREFIX}{account}:{app}:{space}:{operation}:{exp_s}");
        let seal = self.seal(&unsealed);
        format!("{unsealed}:{seal}")
    }
}

impl Policy for VouchPolicy {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        if !ticket.starts_with(VOUCH_PREFIX) {
            return Err(TicketError::Invalid("a Biscuit ticket is verified by the policy module, which is not on this node yet".into()));
        }
        // The seal first: nothing of an unsealed string is read.
        let (unsealed, seal) = ticket.rsplit_once(':').ok_or_else(|| TicketError::Invalid("malformed vouch".into()))?;
        let want = self.seal(unsealed);
        let same = seal.len() == want.len() && seal.bytes().zip(want.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
        if !same {
            return Err(TicketError::Invalid("a vouch ticket is the node's own: this one is not (no valid seal)".into()));
        }
        let rest = &unsealed[VOUCH_PREFIX.len()..];
        // account : app : space (kind:name, one ':') : operation : exp — from the right, so that
        // nothing in the app's name can shift the fields.
        let malformed = || TicketError::Invalid("malformed vouch".into());
        let (rest, exp) = rest.rsplit_once(':').ok_or_else(malformed)?;
        let (rest, operation) = rest.rsplit_once(':').ok_or_else(malformed)?;
        let (account, rest) = rest.split_once(':').ok_or_else(malformed)?;
        let mut it = rest.rsplitn(3, ':');
        let (Some(name), Some(kind), Some(app)) = (it.next(), it.next(), it.next()) else {
            return Err(malformed());
        };
        let space = &rest[app.len() + 1..];
        debug_assert_eq!(space, format!("{kind}:{name}"));
        let account: u64 = account.parse().map_err(|_| malformed())?;
        let exp: u64 = exp.parse().map_err(|_| malformed())?;
        if account == 0 || !uno_space::valid_name(app) || !uno_space::valid_space(space) || !matches!(operation, "read" | "op" | "admin") {
            return Err(malformed());
        }
        if let Some(c) = check {
            if c.now_s > exp {
                return Err(TicketError::Expired);
            }
            if c.space.is_some_and(|s| s != space) {
                return Err(TicketError::WrongSpace);
            }
            if c.operation != operation && c.operation != "*" {
                return Err(TicketError::Denied(format!("the call is vouched for {operation}, not {}", c.operation)));
            }
        }
        Ok(Ticket {
            user: format!("fn:{account}:{app}"),
            app: app.to_string(),
            spaces: vec![space.to_string()],
            rights: vec![operation.to_string()],
            blocks: 1,
            expires: Some(exp),
            effective: Default::default(),
            // One per call (its expiry is in it): not worth a place in the ticket cache.
            stable_until: None,
        })
    }
    fn attenuate(&self, _: &str, _: bool, _: Option<u64>) -> Result<String, TicketError> {
        Err(TicketError::Unavailable("tickets are not attenuated on the node: no policy module yet".into()))
    }
    fn compile(&self, _space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        // Accepted so that a space with a policy can be read (`head`); every decision under it
        // fails closed in `allow`.
        Ok(policy_id(policy))
    }
    fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        false
    }
}

/// The node's policy: the guardian's own vouch tickets ([`VouchPolicy`]) in front of the policy
/// module (`M`: Biscuit tickets, attenuation, Cedar). Without a module (`None`: the image has
/// none, or it did not start and the image allows that) everything else is [`VouchPolicy`]'s —
/// fail closed.
pub struct NodePolicy<M> {
    pub module: Option<M>,
    /// The guardian's own tickets: the key the [`Service`] mints them with.
    pub vouch: VouchPolicy,
}

impl<M> NodePolicy<M> {
    pub fn new(module: M, vouch: VouchPolicy) -> NodePolicy<M> {
        NodePolicy { module: Some(module), vouch }
    }

    pub fn vouch_only(vouch: VouchPolicy) -> NodePolicy<M> {
        NodePolicy { module: None, vouch }
    }

    pub fn has_module(&self) -> bool {
        self.module.is_some()
    }
}

impl<M: Policy> Policy for NodePolicy<M> {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        match &self.module {
            Some(m) if !ticket.starts_with(VOUCH_PREFIX) => m.verify_ticket(ticket, check),
            _ => self.vouch.verify_ticket(ticket, check),
        }
    }
    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        if ticket.starts_with(VOUCH_PREFIX) {
            return Err(TicketError::Invalid("a vouch ticket is the guardian's own and is not attenuated".into()));
        }
        match &self.module {
            Some(m) => m.attenuate(ticket, read_only, until_s),
            None => self.vouch.attenuate(ticket, read_only, until_s),
        }
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        match &self.module {
            Some(m) => m.compile(space, policy),
            None => self.vouch.compile(space, policy),
        }
    }
    fn allow(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, resource: Resource<'_>, context: &Value) -> bool {
        match &self.module {
            Some(m) => m.allow(space, policy, principal, action, resource, context),
            None => false,
        }
    }
    fn filter_rows(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        match &self.module {
            Some(m) => m.filter_rows(space, policy, principal, action, table, rows),
            None => vec![false; rows.len()],
        }
    }
    fn row_rule(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str) -> Result<Option<uno_guardian_core::RowRule>, String> {
        match &self.module {
            Some(m) => m.row_rule(space, policy, principal, action),
            None => Ok(None),
        }
    }
}

// ---------------------------------------------------------------- the request side

/// The guardian with the data link's routing in front of it.
pub struct Service<S, R, U, C, P> {
    pub guardian: Guardian<S, R, U, C, P>,
    /// The policy verifies Biscuit tickets (the policy module is there): a user's ticket that
    /// came with a vouched call is used. `false`: such a call is refused (fail closed).
    pub user_tickets: bool,
    /// The apps' ceilings the gateway registered this session (`PUT /internal/apps/{account}/{app}`,
    /// DATA_LINK §5.2 (6b)): a vouched call without `x-uno-ceiling` (the node-local route — the
    /// manager has no manifest) gets the app's registered one; none registered → the empty ceiling,
    /// which allows nothing. In memory, cleared with every new session of the link.
    pub ceilings: core::cell::RefCell<BTreeMap<(u64, String), Ceiling>>,
    /// Mints the vouch tickets of the calls the gateway or the manager vouched for; the key is the
    /// one the guardian's policy verifies them with ([`VouchPolicy`], [`NodePolicy::vouch`]).
    vouch: VouchPolicy,
    /// [`Service::take_audit`]'s lines, at most [`AUDIT_MAX`] (the oldest dropped).
    audit: core::cell::RefCell<VecDeque<String>>,
}

/// Console lines kept for the PD between two polls.
const AUDIT_MAX: usize = 64;

/// `/internal/apps/{account}/{app}` → `(account, app)`.
fn app_path(rest: &str) -> Result<(u64, String), ApiError> {
    let bad = |m: &str| ApiError::bad("bad_request", m.to_string());
    let (a, app) = rest.split_once('/').ok_or_else(|| bad("the path is /internal/apps/{account}/{app}"))?;
    let account = a.parse::<u64>().ok().filter(|&a| a > 0).ok_or_else(|| bad("the account is a positive number"))?;
    if !uno_space::valid_name(app) || app.contains('/') {
        return Err(bad("bad app name"));
    }
    Ok((account, app.to_string()))
}

/// What a request head's `Value` may cost ([`spark_proto::json::json_cost`]): a head is a few
/// headers and a ticket (the manager's is at most `SPACE_TICKET_MAX`), well under 64 KiB of text.
pub const HEAD_COST_MAX: usize = 1 << 20;

pub(crate) fn head_fits(head: &[u8]) -> bool {
    spark_proto::json::json_cost_for(head, core::mem::size_of::<serde_json::Value>()) <= HEAD_COST_MAX && spark_proto::json::json_depth(head) <= uno_guardian_core::api::JSON_DEPTH_MAX
}

/// The gateway's request head: JSON `{method, path, query, headers: [[name, value], …]}`; `None`
/// also for one heavier than [`HEAD_COST_MAX`].
pub fn request_from_head(head: &[u8], body: Vec<u8>) -> Option<Request> {
    if !head_fits(head) {
        return None;
    }
    let h: Value = serde_json::from_slice(head).ok()?;
    let headers = h["headers"].as_array().map(|a| a.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string()))).collect()).unwrap_or_default();
    Some(Request { method: h["method"].as_str()?.to_string(), path: h["path"].as_str()?.to_string(), query: h["query"].as_str().unwrap_or("").to_string(), headers, body })
}

/// Whether a request may write (`strict` refuses those before they reach the store while
/// the copy keeper is away). Reads: `GET`/`HEAD`/`OPTIONS`; the session's ceiling registry
/// (`/internal/apps/…`, not the store); a space's `query`/`head`; a cell's `KvGet`/`KvList`/
/// `StorageGet`/`StorageList`/`StorageUrl`/`EnvGet`/`Secret*` host calls. Anything else may.
/// A write that passes for a read is still caught after it: refused at once, not held.
pub fn may_write(head: &[u8], body: &[u8]) -> bool {
    let Some(r) = request_from_head(head, Vec::new()) else { return true };
    if matches!(r.method.as_str(), "GET" | "HEAD" | "OPTIONS") || r.path.starts_with("/internal/apps/") {
        return false;
    }
    if let Some(rest) = r.path.strip_prefix("/internal/space/").or_else(|| r.path.strip_prefix("/v1/spaces/")) {
        if rest.ends_with("/query") || rest.ends_with("/head") {
            return false;
        }
    }
    if r.path == kv::KV_CALL_PATH {
        use spark_proto::HostCall as H;
        return !matches!(
            spark_proto::head_from_bytes::<H>(body),
            Some(H::KvGet { .. } | H::KvList { .. } | H::StorageGet { .. } | H::StorageList { .. } | H::StorageUrl { .. } | H::EnvGet { .. } | H::SecretEq { .. } | H::SecretHmac { .. })
        );
    }
    true
}

/// A `GuardianResp` head: JSON `{status, headers: [[name, value], …]}`.
pub fn resp_head(status: u16, headers: &[(String, String)]) -> Vec<u8> {
    json!({ "status": status, "headers": headers }).to_string().into_bytes()
}

fn error_frame(status: u16, code: &str, message: &str) -> Frame {
    Frame::GuardianResp { head: resp_head(status, &[("content-type".into(), "application/json".into())]), body: json!({"error": code, "message": message}).to_string().into_bytes() }
}

/// `503 copy_unavailable`, as host N's `admit` / `confirm_copy` answer it (`retry-after: 1`).
fn copy_unavailable(message: &str) -> Frame {
    let headers = [("content-type".to_string(), "application/json".to_string()), ("retry-after".to_string(), "1".to_string()), ("x-uno-durability".to_string(), "node".to_string())];
    Frame::GuardianResp { head: resp_head(503, &headers), body: json!({"error": "copy_unavailable", "message": format!("{message}; retry (the same id is safe)")}).to_string().into_bytes() }
}

/// The status of a `GuardianResp` (0 for anything else).
fn frame_status(f: &Frame) -> u16 {
    match f {
        Frame::GuardianResp { head, .. } => serde_json::from_slice::<Value>(head).ok().and_then(|h| h["status"].as_u64()).unwrap_or(0) as u16,
        _ => 0,
    }
}

/// Adds a header to a `GuardianResp`'s head (anything else is returned as is).
fn with_header(f: Frame, name: &str, value: &str) -> Frame {
    match f {
        Frame::GuardianResp { head, body } => {
            let mut h: Value = serde_json::from_slice(&head).unwrap_or(Value::Null);
            if let Some(a) = h["headers"].as_array_mut() {
                a.push(json!([name, value]));
            }
            Frame::GuardianResp { head: h.to_string().into_bytes(), body }
        }
        other => other,
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Service<S, R, U, C, P> {
    /// `vouch`: the key the guardian's policy verifies vouch tickets with (the same
    /// [`VouchPolicy`] value; another key and every vouched call is `403 ticket_invalid`).
    pub fn new(guardian: Guardian<S, R, U, C, P>, vouch: VouchPolicy) -> Self {
        Service { guardian, user_tickets: false, ceilings: Default::default(), vouch, audit: Default::default() }
    }

    /// With the policy module: user tickets are verified on the node and used for vouched calls.
    pub fn with_user_tickets(guardian: Guardian<S, R, U, C, P>, vouch: VouchPolicy) -> Self {
        Service { guardian, user_tickets: true, ceilings: Default::default(), vouch, audit: Default::default() }
    }

    /// Lines for the PD's console since the last call: owner assignments (the journal's
    /// `schema` entry is the record, this is what the operator sees on the node).
    pub fn take_audit(&self) -> Vec<String> {
        self.audit.borrow_mut().drain(..).collect()
    }

    fn audit_owner(&self, req: &Request, r: &Response) {
        if req.method != "POST" {
            return;
        }
        let b = r.json_body();
        let line = if r.status == 200 && b["already"] == false {
            let by = serde_json::from_slice::<Value>(&req.body).ok().and_then(|v| v["by"].as_str().map(String::from)).unwrap_or_else(|| "owners".into());
            format!("owners: {} → account {} (journal pos {}, by {by})", b["space"].as_str().unwrap_or("?"), b["owner"], b["pos"])
        } else if r.status != 200 {
            format!("owners: refused {} {}", r.status, b["error"].as_str().unwrap_or("?"))
        } else {
            return;
        };
        let mut a = self.audit.borrow_mut();
        if a.len() >= AUDIT_MAX {
            a.pop_front();
        }
        a.push_back(line);
    }

    /// The vouch ticket of one call (valid [`VOUCH_TTL_S`]).
    fn mint(&self, caller: &Caller, call: &SpaceCall) -> String {
        let exp = self.guardian.clock.now_ms() / 1000 + VOUCH_TTL_S;
        self.vouch.ticket(caller.account, &caller.app, &call.space, call.operation, exp)
    }

    /// Answers one request as it came over the data link (the gateway's).
    pub fn handle(&self, req: &Request) -> Response {
        if let Some(rest) = req.path.strip_prefix("/internal/space/") {
            return self.space_route(req, rest);
        }
        if let Some(rest) = req.path.strip_prefix("/internal/apps/") {
            return match self.app_route(req, rest) {
                Ok(a) => a,
                Err(e) => e.response(),
            };
        }
        if req.path == uno_guardian_core::kv::KV_PATH || req.path.starts_with("/internal/kv/") {
            return self.kv_route(req);
        }
        if req.path.trim_end_matches('/') == uno_guardian_core::owners::OWNERS_PATH {
            let r = self.guardian.owners_route(req);
            self.audit_owner(req, &r);
            return r;
        }
        if req.path.starts_with("/internal/") {
            return ApiError::new(404, "not_found", "only /internal/space/…, /internal/apps/…, /internal/kv/… and /internal/owners are served over the data link").response();
        }
        self.guardian.handle(req)
    }

    /// Answers one request as it came over the manager's ring from a cell of this node (6b): only
    /// `space.*` calls and the cell's `Kv*` host calls ([`kv::KV_CALL_PATH`]) — the registry and
    /// the public API are the gateway's to reach.
    pub fn handle_local(&self, req: &Request) -> Response {
        if req.path == kv::KV_CALL_PATH && req.method == "POST" {
            return self.kv_call(req);
        }
        if req.path == kv::TIMERS_REC_PATH {
            return self.timers_rec(req);
        }
        if let Some(route) = req.path.strip_prefix(kv::KV_BATCH_PATH).filter(|r| r.starts_with('/')) {
            return self.kv_batch_call(req, route);
        }
        match req.path.strip_prefix("/internal/space/") {
            Some(rest) => self.space_route(req, rest),
            None => ApiError::new(404, "not_found", "only /internal/space/…, /internal/kv-call and /internal/kv-batch/… are served over the node-local route").response(),
        }
    }

    fn space_route(&self, req: &Request, rest: &str) -> Response {
        let mut a = match self.space_call(req, rest) {
            Ok(a) => a,
            Err(e) => e.response(),
        };
        // CORS is for browsers; a cell gets the answer itself.
        a.headers.retain(|(k, _)| !k.starts_with("access-control-"));
        a
    }

    /// `PUT /internal/apps/{account}/{app}` `{"space_ticket": "<ceiling>"}` registers the app's
    /// ceiling for this session (idempotent; the gateway does it before the app is deployed to the
    /// manager, and again on every new session); `DELETE` forgets it; `GET` shows it.
    fn app_route(&self, req: &Request, rest: &str) -> Result<Response, ApiError> {
        let key = app_path(rest)?;
        match req.method.as_str() {
            "PUT" => {
                if !uno_guardian_core::api::json_fits(&req.body) {
                    return Err(uno_guardian_core::api::json_too_large());
                }
                let body: Value = serde_json::from_slice(&req.body).map_err(|e| ApiError::bad("bad_request", format!("the body is not JSON: {e}")))?;
                let line = body.get("space_ticket").and_then(Value::as_str).ok_or_else(|| ApiError::bad("bad_request", "\"space_ticket\" (string) is required"))?;
                let ceiling = Ceiling::parse(line).map_err(|e| ApiError::bad("bad_ticket", e))?;
                let grants = ceiling.0.len();
                self.ceilings.borrow_mut().insert(key, ceiling);
                Ok(Response::json(200, &json!({"ok": true, "grants": grants})))
            }
            "DELETE" => {
                let had = self.ceilings.borrow_mut().remove(&key).is_some();
                Ok(Response::json(200, &json!({"ok": true, "had": had})))
            }
            "GET" => match self.ceilings.borrow().get(&key) {
                Some(c) => Ok(Response::json(200, &json!({"grants": c.0.len()}))),
                None => Err(ApiError::new(404, "not_found", "no ceiling registered for the app this session")),
            },
            _ => Err(ApiError::new(405, "method_not_allowed", "PUT, DELETE or GET")),
        }
    }

    /// `/internal/space/{space}/{query|op|head}` with the vouching headers, as host N's
    /// `uno-guardian` does it, minus what needs Biscuit: the ceiling is the whole right.
    fn space_call(&self, req: &Request, rest: &str) -> Result<Response, ApiError> {
        let call = SpaceCall::parse(rest, &req.body)?;
        let mut caller = Caller::from_headers(req)?;
        if req.header(uno_guardian_core::vouch::CEILING_HEADER).is_none() {
            // The node-local route: the manager vouches for account and app, the ceiling is the
            // one the gateway registered for the app — or nothing.
            if let Some(c) = self.ceilings.borrow().get(&(caller.account, caller.app.clone())) {
                caller.ceiling = c.clone();
            }
        }
        if uno_guardian_core::kv::is_kv_space(&call.space) && call.space != uno_guardian_core::kv::kv_space(caller.account) {
            return Err(TicketError::Denied("the KV of another account".into()).into());
        }
        if !caller.ceiling.allows(call.operation, &call.space, call.op_name.as_deref()) {
            let need = Ceiling::needed(call.operation, &call.space, call.op_name.as_deref());
            return Err(TicketError::Denied(format!("outside the function's ceiling: the manifest's ticket line needs {need}")).into());
        }
        // The name the function uses → the space's id (names per account), as host N.
        let mut call = call;
        call.space = self.guardian.resolve_vouched(caller.account, &call.space, uno_guardian_core::names::names_of(req, call.operation))?;
        let bearer = match caller.ticket.as_deref() {
            // The guardian's own kind of ticket never comes with a call: a user's bearer
            // `vouch:…` would name another function as the principal.
            Some(t) if t.trim_start().starts_with(VOUCH_PREFIX) => {
                return Err(TicketError::Invalid("a vouch ticket is the node's own and never comes with a call".into()).into());
            }
            // The user's ticket: the call has the user's rights ∩ the ceiling, and the policy sees
            // the user (host N: service.rs). Not a ticket of ours at all (an app's own JWT, a
            // webhook's secret — the module cannot read it as a Biscuit) → a service call, as
            // host N's `is_biscuit`; a Biscuit that is refused (expired, wrong space, no right)
            // is refused here too, not downgraded.
            Some(t) if self.user_tickets => match self.guardian.policy.verify_ticket(t, Some(TicketCheck { now_s: self.guardian.clock.now_ms() / 1000, operation: call.operation, space: Some(&call.space) })) {
                Ok(_) => t.to_string(),
                Err(TicketError::Invalid(_)) => self.mint(&caller, &call),
                Err(e) => return Err(e.into()),
            },
            // Fail closed: the user's rights ∩ the ceiling cannot be computed without Biscuit.
            Some(_) => return Err(TicketError::Invalid("the user's ticket cannot be verified on this node (no policy module); the call is refused rather than run under the function's ceiling alone".into()).into()),
            None => self.mint(&caller, &call),
        };
        let r = Request {
            method: call.method.into(),
            path: format!("/v1/spaces/{}/{}", call.space, call.action),
            query: String::new(),
            headers: uno_guardian_core::names::vouched_headers(req, call.operation, format!("Bearer {bearer}")),
            body: req.body.clone(),
        };
        // Only the caller's account's spaces, whatever the ceiling and whichever ticket — as host N
        // (`Guardian::handle_vouched`).
        Ok(self.guardian.handle_vouched(&r, caller.account))
    }

    /// One `GuardianReq` of the data link → the frame to send back with the same id. Never
    /// panics on input; the answer always fits one ring message.
    pub fn answer(&self, id: u64, head: &[u8], body: Vec<u8>) -> (u64, Frame) {
        self.answer_with(id, head, body, DATA_MSG_MAX, true, |s, r| s.handle(r))
    }

    /// [`Service::answer`] for a request from the manager's ring ([`Service::handle_local`]).
    ///
    /// The answer goes to a cell over the manager's ring, in parts if it must (multi-part
    /// transfer): its bound is a cell's call (`spark_bmsg::CALL_MSG_MAX`), not the data link's frame.
    pub fn answer_local(&self, id: u64, head: &[u8], body: Vec<u8>) -> (u64, Frame) {
        self.answer_with(id, head, body, spark_bmsg::CALL_MSG_MAX, false, |s, r| s.handle_local(r))
    }

    /// `parts`: the data link — an answer over `max` may go in parts if the request lets it
    /// (`x-uno-parts`, [`parts::answer_room`]; [`parts::link_frames`] cuts it).
    fn answer_with(&self, id: u64, head: &[u8], body: Vec<u8>, max: usize, parts: bool, route: impl FnOnce(&Self, &Request) -> Response) -> (u64, Frame) {
        if !head_fits(head) {
            return (id, error_frame(413, "too_large", "the request head is too heavy to read (a few headers are expected)"));
        }
        let Some(req) = request_from_head(head, body) else {
            return (id, error_frame(400, "bad_request", "the request head is not JSON {method, path, query, headers}"));
        };
        // The gateway's clock rides on every request (§5.2 (4)): the node learns wall time from it.
        if let Some(ms) = req.header(NOW_HEADER).and_then(|v| v.trim().parse::<u64>().ok()).filter(|ms| NOW_RANGE.contains(ms)) {
            self.guardian.clock.learn_unix_ms(ms);
        }
        // The ceiling registry needs no clock (nothing it does is timed); it is the first request of a
        // session, before the app is deployed — refusing it for the clock would hold the deploy.
        if !self.guardian.clock.wall_known() && !req.path.starts_with("/internal/apps/") {
            return (id, error_frame(503, "no_clock", "the node has no wall clock yet: the gateway must send x-uno-now (unix ms) with the request"));
        }
        let a = route(self, &req);
        let body_len = a.body.len();
        let frame = Frame::GuardianResp { head: resp_head(a.status, &a.headers), body: a.body };
        let in_parts = parts && parts::answer_room(&req).is_some_and(|room| body_len <= room);
        if spark_proto::encode(id, &frame).len() > max && !in_parts {
            // A write that went in keeps its status (review 11.11, LOW-11): a `503` would have the
            // client retry it — without an id, applied twice. Its body is cut to a note; the
            // headers (`x-uno-version`, the durability) stay if they fit.
            if (200..300).contains(&a.status) && may_write(head, &req.body) {
                let body = json!({"ok": true, "truncated": true, "message": format!("the write is done; its answer did not fit the data link ({max} bytes at most)")}).to_string().into_bytes();
                let cut = Frame::GuardianResp { head: resp_head(a.status, &a.headers), body: body.clone() };
                if spark_proto::encode(id, &cut).len() <= max {
                    return (id, cut);
                }
                return (id, Frame::GuardianResp { head: resp_head(a.status, &[("content-type".into(), "application/json".into()), ("x-uno-truncated".into(), "1".into())]), body });
            }
            return (id, error_frame(503, "unavailable", &format!("the answer does not fit the data link ({max} bytes at most): ask for less")));
        }
        (id, frame)
    }
}

// ---------------------------------------------------------------- the ring side

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub sessions: u64,
    pub link_downs: u64,
    pub requests: u64,
    pub repl_closed: u64,
    /// Messages skipped unread: a kind or a length the guardian does not take, a payload that is
    /// not the frame the kind promises.
    pub bad_msgs: u64,
    /// Frames the broker had room for.
    pub frames_out: u64,
    /// The broker started again (the manager restarted it): positions began at zero.
    pub broker_restarts: u64,
    /// Connections the copy opened to its keeper (tunnels).
    pub repl_conns: u64,
    /// Catch-ups of a keeper behind the window: anchors asked, of them with no point
    /// in the journal (a re-seed); batches read back from the journal, reads that found none.
    pub repl_anchors: u64,
    pub repl_anchor_none: u64,
    pub repl_reads: u64,
    pub repl_read_misses: u64,
    /// Answers held back for the keeper's ACK.
    pub copy_waits: u64,
    /// Keeper availability: the keeper became known away ([`DataLoop::copy_down`]) / came back caught up; and
    /// the answers that did not wait because it was away (those that would have waited — the ones
    /// the keeper had already confirmed are not counted): `degrade` sent them with durability
    /// `node`, `strict` refused them (also in `copy_unavailable`, with the writes refused before
    /// they were made).
    pub copy_downs: u64,
    pub copy_ups: u64,
    pub copy_unheld: u64,
    /// Answers turned into (or refused with) `503 copy_unavailable`.
    pub copy_unavailable: u64,
    /// Requests parked for an op's cell (§5.2 (6)); run again with its result; refused after
    /// [`OP_ROUNDS_MAX`] rounds; refused at [`OP_TIMEOUT_MS`].
    pub ops_deferred: u64,
    pub ops_rerun: u64,
    pub ops_conflicts: u64,
    pub ops_timed_out: u64,
    /// Ops refused because [`PARKED_MAX`] requests already waited for their cells.
    pub ops_refused: u64,
    /// Requests of this node's cells over the local `Space*` route (6b), and those of them
    /// answered `503` because the session ended while they waited (for an op's cell or the copy).
    pub local_calls: u64,
    pub local_dropped: u64,
    /// `GuardianPart`s of the gateway's requests taken; requests refused while they were being
    /// gathered (over the bound, out of order, too many at once); parts of answers sent.
    pub parts_in: u64,
    pub parts_refused: u64,
    pub parts_out: u64,
    /// Seeds put off because the checkpoint for them failed (tried again with a backoff).
    pub seed_retries: u64,
    /// Seeds handed to the engine; pieces of a streamed seed read back from the journal; streamed
    /// seeds given up half way (the journal no longer held the checkpoint) and started again.
    /// Checkpoints described to the engine for a keeper that takes marks.
    pub marks: u64,
    pub seeds_begun: u64,
    pub seed_pieces: u64,
    pub seed_restarts: u64,
    /// Polls that left the broker's messages unread because [`OUTBOX_MAX`] waited for it.
    pub held_back: u64,
}

/// An answer waiting for the copy (`strict`: until `need` is acknowledged or the deadline).
struct Pending {
    id: u64,
    need: u64,
    /// The request wrote (its own batch is `need`), or it only shows what was there.
    wrote: bool,
    frame: Frame,
    deadline: u64,
}

/// The guardian PD's event loop over the broker's ring pair. `poll` on every notification from
/// the broker; what it returns says whether the broker must be notified back.
pub struct DataLoop<S, R, U, C, P> {
    rx_base: *mut u8,
    cap: usize,
    rx: Reader,
    tx: Writer,
    pub service: Service<S, R, U, C, P>,
    session: Option<u64>,
    /// `(header, payload)` the broker had no room for yet, in order.
    outbox: VecDeque<(MsgHdr, Vec<u8>)>,
    outbox_bytes: usize,
    /// The broker's ring generation as it last wrote it into its ring's aux word.
    generation_seen: u64,
    pub stats: Stats,
    /// A ring position that cannot be: nothing more is read or written until the broker starts
    /// again (it resets both rings and bumps the aux word).
    pub broken: bool,
    /// The copy, if the node keeps one ([`DataLoop::attach_copy`]).
    copy: Option<Arc<Copy>>,
    /// The copy's tunnel: the current connection's id (ours to choose) and the next one.
    conn: Option<u32>,
    next_conn: u32,
    pending: VecDeque<Pending>,
    /// Whether the keeper is known away (see [`DataLoop::copy_down`]).
    away: uno_repl::away::Away,
    /// The console's lines about it ([`copy_notes`]; [`DataLoop::take_copy_notes`]).
    notes: copy_notes::CopyNotes,
    /// The node's op runner, if ops run outside the PD ([`DataLoop::attach_ops`]).
    ops: Option<Arc<DeferredOps>>,
    parked: Vec<Parked>,
    /// Jobs for the manager, not taken yet.
    op_out: VecDeque<(u64, OpJob)>,
    next_job: u64,
    /// Answers for the local route's requests (6b), for the manager's ring; the next such id.
    local_out: VecDeque<(u64, Frame)>,
    next_local: u64,
    /// The gateway's requests being gathered from their parts ([`parts`]).
    gather: parts::Gather,
    /// A seed's checkpoint failed: the next try not before this ([`SEED_RETRY_MIN_MS`] doubling
    /// up to [`SEED_RETRY_MAX_MS`]).
    seed_retry_at: u64,
    seed_backoff: u64,
}

/// The first pause after a failed checkpoint for a seed, and the longest.
pub const SEED_RETRY_MIN_MS: u64 = 1_000;
pub const SEED_RETRY_MAX_MS: u64 = 60_000;

/// This much waiting for the broker: the loop reads no more of the broker's messages until the
/// broker has taken some (back-pressure; the gateway's requests wait in the ring, then in the
/// gateway). Nothing queued is ever dropped while the session lives — not an answer (one to a
/// write already applied, lost, would be applied twice by a retry without an id), not a part of
/// one, not the tunnel's bytes to the keeper (a hole in its stream breaks the copy). Review
/// 11.11, MEDIUM-3: until then the oldest were dropped past this. What can still come on top
/// while nothing is read is bounded: the answer of the request being handled, the copy's output
/// (it stops at [`TUNNEL_QUEUED_MAX`]), and answers held for the keeper's ACK or for an op's cell
/// (already in memory, at most [`PARKED_MAX`] of the latter).
pub const OUTBOX_MAX: usize = 8 << 20;

/// A parked request waits this long for its op's cell (DATA_LINK §5.2 (6)); then `503 unavailable`.
pub const OP_TIMEOUT_MS: u64 = 20_000;
/// Requests parked for their ops' cells at most at a time; one more is `503 unavailable` (retry).
/// Each keeps its head, its body and the op's input (the args a second time while the job waits
/// for the port): at the JSON bound (`uno_guardian_core::api::JSON_COST_MAX`) up to ~6 MiB, so 16
/// of them stay under 100 MiB of the PD's 256 (results/guardian-json-heap-20261110.md). Without
/// the cap nothing but [`OP_TIMEOUT_MS`] bounded how many wait.
pub const PARKED_MAX: usize = 16;
/// Journal batches read back for a keeper's catch-up per turn of the loop: one
/// ring round trip and one device read each; the rest on the next turn (the broker wakes this
/// PD every 500 ms while a session is up, the keeper's ACKs sooner).
pub const CATCHUP_READS_PER_TURN: usize = 128;
/// Rounds of «a piece of the seed read from the journal, then into the tunnel» per turn of the
/// loop (each ends when the tunnel's queue is full, [`TUNNEL_QUEUED_MAX`]): requests go on between
/// turns while a large seed is sent.
const SEED_ROUNDS_PER_TURN: usize = 16;
/// Rounds a request's op is run while its rows keep changing under it; then `409 conflict`.
pub const OP_ROUNDS_MAX: u8 = 3;

/// Ids of the local route's requests (6b) carry this bit: the gateway's ids count from 1, so the
/// two never meet; an answer with it goes to [`DataLoop::take_local`], not to the broker.
pub const LOCAL_ID: u64 = 1 << 63;

fn is_local(id: u64) -> bool {
    id & LOCAL_ID != 0
}

impl<S: Store + Checkpoints, R: OpRunner, U: Upstream, C: Clock, P: Policy> DataLoop<S, R, U, C, P> {
    /// `from_broker` / `to_broker`: the two ring regions (`RING_HDR` + `cap` bytes each).
    ///
    /// # Safety
    /// As for [`Reader::new`] / [`Writer::new`]: both regions mapped read-write for the life of
    /// the loop, 8-byte aligned, `cap` a power of two. Only the broker writes `from_broker`
    /// messages and reads `to_broker` ones.
    pub unsafe fn new(from_broker: *mut u8, to_broker: *mut u8, cap: usize, service: Service<S, R, U, C, P>) -> Self {
        let (rx, tx) = unsafe { (Reader::new(from_broker, cap), Writer::new(to_broker, cap)) };
        DataLoop { rx_base: from_broker, cap, rx, tx, service, session: None, outbox: VecDeque::new(), outbox_bytes: 0, generation_seen: 0, stats: Stats::default(), broken: false, copy: None, conn: None, next_conn: 1, pending: VecDeque::new(), away: Default::default(), notes: Default::default(), ops: None, parked: Vec::new(), op_out: VecDeque::new(), next_job: 1, local_out: VecDeque::new(), next_local: 1, gather: parts::Gather::new(), seed_retry_at: 0, seed_backoff: 0 }
    }

    /// The node keeps a copy: the same [`Copy`] the store's [`repl::ReplSink`] pushes to. Call
    /// once, before the first `poll` (the `Hello` of every session then claims `caps=repl`).
    pub fn attach_copy(&mut self, copy: Arc<Copy>) {
        self.copy = Some(copy);
    }

    /// Ops run outside the PD (§5.2 (6)): `ops` must be the guardian's runner
    /// (`Guardian { runner: ops.clone(), .. }`); the loop parks a request whose op it asks for.
    pub fn attach_ops(&mut self, ops: Arc<DeferredOps>) {
        self.ops = Some(ops);
    }

    /// Jobs for the manager's cells, in order, once each: `(job id, job)`.
    pub fn take_op_jobs(&mut self) -> Vec<(u64, OpJob)> {
        self.op_out.drain(..).collect()
    }

    /// Requests waiting for a cell.
    pub fn parked_ops(&self) -> usize {
        self.parked.len()
    }

    /// The cell's answer for job `job_id`: the parked request runs again with it. Returns whether
    /// the broker must be notified (an answer was queued). Unknown ids (the session went) are nothing.
    pub fn op_result(&mut self, job_id: u64, out: Result<Value, RunError>) -> bool {
        let Some(i) = self.parked.iter().position(|p| p.job_id == job_id) else { return false };
        let p = self.parked.swap_remove(i);
        let Some(ops) = self.ops.clone() else { return false };
        ops.give(p.job, out);
        self.stats.ops_rerun += 1;
        let now = self.service.guardian.clock.mono_ms();
        self.try_request(now, p.id, &p.head, p.body, p.rounds + 1);
        ops.clear();
        self.flush()
    }

    /// A `space.*` call of this node's own cell, come over the manager's ring (DATA_LINK §5.2 (6b)):
    /// served as one from the gateway is — the vouching headers are the manager's to stamp (without
    /// them the guardian refuses), a custom op parks for its cell, a write waits for the copy as the
    /// policy says. Returns the request's id (with [`LOCAL_ID`]); its answer comes out of
    /// [`DataLoop::take_local`], now or after an op's result / the keeper's acknowledgement.
    pub fn local_call(&mut self, head: &[u8], body: Vec<u8>) -> u64 {
        let id = LOCAL_ID | self.next_local;
        self.next_local = (self.next_local + 1) & !LOCAL_ID;
        self.stats.local_calls += 1;
        let now = self.service.guardian.clock.mono_ms();
        self.try_request(now, id, head, body, 0);
        id
    }

    /// Answers to the local route's requests, in order: `(id from local_call, frame)`.
    pub fn take_local(&mut self) -> Vec<(u64, Frame)> {
        self.local_out.drain(..).collect()
    }

    /// `service.answer` by the route the request came by.
    fn answer_routed(&self, id: u64, head: &[u8], body: Vec<u8>) -> (u64, Frame) {
        if is_local(id) { self.service.answer_local(id, head, body) } else { self.service.answer(id, head, body) }
    }

    /// Whether a parked request still waits for job `job_id`.
    pub fn waits_for(&self, job_id: u64) -> bool {
        self.parked.iter().any(|p| p.job_id == job_id)
    }

    /// Parked requests whose cell did not answer in time: `503 unavailable`.
    fn expire_ops(&mut self, now: u64) {
        let mut i = 0;
        while i < self.parked.len() {
            if now >= self.parked[i].deadline {
                let p = self.parked.swap_remove(i);
                self.stats.ops_timed_out += 1;
                self.queue_frame(p.id, &error_frame(503, "unavailable", &format!("the op's cell did not answer in {OP_TIMEOUT_MS} ms; nothing was written")));
            } else {
                i += 1;
            }
        }
    }

    /// `service.answer`, unless the request's op must run in a cell first: then the request is
    /// parked (or, past [`OP_ROUNDS_MAX`] rounds of changing rows, refused) and `None` comes back.
    fn answered(&mut self, now: u64, id: u64, head: &[u8], body: Vec<u8>, rounds: u8) -> Option<(u64, Frame)> {
        let Some(ops) = self.ops.clone() else { return Some(self.answer_routed(id, head, body)) };
        let kept = body.clone();
        let (id, f) = self.answer_routed(id, head, body);
        let Some(job) = ops.take_asked() else {
            ops.clear(); // a result the request did not get to (it ended earlier) is not kept
            return Some((id, f));
        };
        if rounds >= OP_ROUNDS_MAX {
            self.stats.ops_conflicts += 1;
            return Some((id, error_frame(409, "conflict", &format!("the rows the op reads changed under it {rounds} times; nothing was written: retry"))));
        }
        if self.parked.len() >= PARKED_MAX {
            ops.clear();
            self.stats.ops_refused += 1;
            return Some((id, error_frame(503, "unavailable", &format!("{PARKED_MAX} ops already wait for their cells on this node; nothing was written: retry"))));
        }
        let job_id = self.next_job;
        self.next_job += 1;
        self.stats.ops_deferred += 1;
        self.op_out.push_back((job_id, job.clone()));
        self.parked.push(Parked { job_id, id, head: head.to_vec(), body: kept, job, rounds, deadline: now + OP_TIMEOUT_MS });
        None
    }

    pub fn copy(&self) -> Option<&Arc<Copy>> {
        self.copy.as_ref()
    }

    /// The copy's keeper is known away ([`uno_repl::away`], the same rule as host N's).
    /// Then no answer waits for it: `degrade` sends it at once with `x-uno-durability: node`
    /// (reads too); `strict` refuses a request that may write before it reaches the store and an
    /// answer that rests on what the keeper has not confirmed, at once — `503 copy_unavailable`,
    /// `Retry-After: 1` — instead of holding each one to the timeout.
    ///
    /// Known away, while the data link is up (its session going is not news of the keeper, and a
    /// new session keeps what was known):
    /// - the tunnel closed: the gateway closed it (it could not reach the keeper, or it lost the
    ///   keeper's connection), or the engine gave it up (no handshake/STATE in its read timeout,
    ///   a silent link past twice that, a NACK) — at once;
    /// - the tunnel is open but the keeper is silent: an answer waited the whole copy timeout
    ///   for its ACK — the timeout is the policy's own word for "too long", so one answer per
    ///   outage pays it (with those that came in meanwhile), not every one.
    ///
    /// Back (answers wait again) once the engine is synced on a connection **and** the keeper
    /// confirmed everything appended when it synced: a catch-up from the journal goes first, and
    /// while it runs a write would wait behind it until its timeout. A link that flaps is away
    /// from its first close until it has stayed long enough to catch up, so it costs no timeouts.
    /// Without a session there is no tunnel at all: answers (the local route's) are not held.
    pub fn copy_down(&self) -> bool {
        self.away.is_away()
    }

    /// The console's lines about the keeper going away and coming back since the last call
    /// ([`copy_notes`]: at most a pair every 10 s, the rest counted).
    pub fn take_copy_notes(&mut self) -> Vec<String> {
        self.notes.take()
    }

    fn copy_at(&self, copy: &Copy) -> copy_notes::CopyAt {
        copy_notes::CopyAt { strict: copy.strict(), acked: copy.acked(), last: copy.last(), refused: self.stats.copy_unavailable, unheld: self.stats.copy_unheld }
    }

    /// The keeper is known away (see [`DataLoop::copy_down`]): what waits for it is answered now.
    /// `why`: for the console's line, if this is news.
    fn copy_went_down(&mut self, why: impl FnOnce() -> String) {
        if !self.away.went() {
            return;
        }
        self.stats.copy_downs = self.away.downs;
        let Some(copy) = self.copy.clone() else { return };
        let now = self.service.guardian.clock.mono_ms();
        let at = self.copy_at(&copy);
        self.notes.away(now, why(), at);
        let acked = copy.acked();
        for p in core::mem::take(&mut self.pending) {
            if acked >= p.need {
                self.queue_frame(p.id, &with_header(p.frame, "x-uno-durability", "node+copy"));
            } else {
                self.stats.copy_unheld += 1;
                let f = self.unheld(&copy, p.frame, p.need, p.wrote);
                self.queue_frame(p.id, &f);
            }
        }
    }

    /// The answer to a request the keeper has not confirmed, while it is away: `degrade` — as is,
    /// with durability `node`; `strict` — `503 copy_unavailable` (the write, if any, is on this node).
    fn unheld(&mut self, copy: &Copy, f: Frame, need: u64, wrote: bool) -> Frame {
        if !copy.strict() {
            return with_header(f, "x-uno-durability", "node");
        }
        self.stats.copy_unavailable += 1;
        let what = if wrote { "the write is on this node but the copy keeper is away" } else { "the copy keeper is away and has not confirmed what this answer shows" };
        copy_unavailable(&format!("{what} (the keeper has lsn {}, this answer needs {need}); nothing waits for it until it is back and caught up", copy.acked()))
    }

    /// The keeper back and caught up: answers wait for it again.
    fn check_copy_back(&mut self) {
        let Some(copy) = self.copy.clone() else { return };
        let synced = self.session.is_some() && self.conn.is_some() && copy.status() == Some(repl::Status::Synced);
        let now = self.service.guardian.clock.mono_ms();
        if self.away.check(synced, copy.last(), copy.acked()) {
            self.stats.copy_ups = self.away.ups;
            let at = self.copy_at(&copy);
            self.notes.back(now, at);
        }
        let at = self.copy_at(&copy);
        self.notes.tick(now, at);
    }

    pub fn session(&self) -> Option<u64> {
        self.session
    }

    /// The broker's start count, as it writes it at every start into the aux word of the ring
    /// it writes (`OFF_AUX`; the manager's rings use the same word for the heartbeat).
    fn broker_generation(&self) -> u64 {
        // SAFETY: the region is mapped and RING_HDR long (constructor contract); the word is
        // 8-byte aligned inside it.
        unsafe { core::ptr::read_volatile(self.rx_base.add(spark_bmsg::OFF_AUX) as *const u64) }
    }

    fn drop_session(&mut self) {
        self.session = None;
        self.outbox.clear();
        self.outbox_bytes = 0;
        // The tunnel went with the link; the answers it owed are dropped with the session, and so
        // are the requests waiting for a cell (their results, if they come, are nobody's). A cell
        // of this node still waits for its own: `503`, the cell's call fails (its op id makes a
        // retry safe).
        let local: Vec<u64> = self.pending.iter().map(|p| p.id).chain(self.parked.iter().map(|p| p.id)).filter(|&id| is_local(id)).collect();
        for id in local {
            self.stats.local_dropped += 1;
            self.local_out.push_back((id, error_frame(503, "unavailable", "the data link's session ended while the call waited; retry it with the same op id")));
        }
        self.pending.clear();
        self.parked.clear();
        self.op_out.clear();
        self.gather.clear();
        if let Some(o) = &self.ops {
            o.clear();
        }
        if self.conn.take().is_some() {
            let now = self.service.guardian.clock.mono_ms();
            if let Some(c) = &self.copy {
                c.with_engine(|e| e.on_closed(now));
            }
        }
    }

    fn queue(&mut self, h: MsgHdr, p: Vec<u8>) {
        self.outbox_bytes += spark_bmsg::MSG_HDR + p.len();
        self.outbox.push_back((h, p));
    }

    fn queue_frame(&mut self, id: u64, f: &Frame) {
        if is_local(id) {
            self.local_out.push_back((id, f.clone()));
            return;
        }
        let bytes = spark_proto::encode(id, f);
        if bytes.len() <= DATA_MSG_MAX {
            self.queue(MsgHdr::new(K_FRAME, bytes.len()), bytes);
            return;
        }
        // Over one message: an answer the gateway takes in parts (`answer_with` let it be this
        // large only then); anything else is dropped, as before.
        for p in parts::link_frames(id, f) {
            let bytes = spark_proto::encode(id, &p);
            self.stats.parts_out += 1;
            self.queue(MsgHdr::new(K_FRAME, bytes.len()), bytes);
        }
    }

    /// Requests of the gateway half-gathered from their parts, and the bytes held for them.
    pub fn gathering(&self) -> (usize, usize) {
        (self.gather.open(), self.gather.held())
    }

    /// Everything the broker wrote, then everything it has room for. `true`: notify the broker
    /// (a message for it, or room it waited for).
    pub fn poll(&mut self) -> bool {
        let mut notify = false;
        let generation = self.broker_generation();
        if generation != self.generation_seen {
            // The broker's side started over (a new life of the broker, or a new core over the
            // rings): it reset the ring it writes and wrote the word. Our reader starts over
            // with it; our writer is left alone — the positions of a ring are its writer's (the
            // broker joined our ring at its tail; what we wrote before is skipped, not read).
            // The session is over (K_LINK_DOWN of our own making).
            if self.generation_seen != 0 {
                self.stats.broker_restarts += 1;
                self.stats.link_downs += 1;
            }
            self.generation_seen = generation;
            // SAFETY: the same region as at construction.
            self.rx = unsafe { Reader::new(self.rx_base, self.cap) };
            self.broken = false;
            self.drop_session();
        }
        if self.broken {
            return false;
        }
        loop {
            // Back-pressure ([`OUTBOX_MAX`]): what the broker has not taken yet first.
            if self.outbox_bytes >= OUTBOX_MAX {
                notify |= self.flush();
                if self.outbox_bytes >= OUTBOX_MAX {
                    self.stats.held_back += 1;
                    break;
                }
            }
            let h = match self.rx.peek() {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(_) => {
                    self.broken = true;
                    self.drop_session();
                    return notify;
                }
            };
            if !h.valid_for_guardian() {
                self.stats.bad_msgs += 1;
                notify |= self.rx.consume(&h);
                continue;
            }
            match h.kind {
                K_SESSION => {
                    self.drop_session();
                    self.session = Some(h.a);
                    self.stats.sessions += 1;
                    self.service.ceilings.borrow_mut().clear();
                    let mut ack = MsgHdr::new(K_SESSION_ACK, 0);
                    ack.a = h.a;
                    self.queue(ack, Vec::new());
                    let label = system_label(self.copy.as_ref().is_some_and(|c| c.active()), self.service.user_tickets);
                    self.queue_frame(0, &Frame::Hello { system: label.into_bytes(), max_cells: 0 });
                }
                K_LINK_DOWN => {
                    self.drop_session();
                    self.stats.link_downs += 1;
                }
                K_GUARDIAN_REQ | K_REPL => {
                    let mut p = vec![0u8; h.len as usize];
                    if !self.rx.payload(&h, 0, &mut p) {
                        self.stats.bad_msgs += 1;
                    } else if self.session.is_some() {
                        self.on_frame(h.kind, &p);
                    }
                }
                _ => self.stats.bad_msgs += 1,
            }
            notify |= self.rx.consume(&h);
        }
        if self.copy.is_some() {
            let now = self.service.guardian.clock.mono_ms();
            self.drive_copy(now);
            self.release_pending(now);
        }
        if !self.parked.is_empty() {
            let now = self.service.guardian.clock.mono_ms();
            self.expire_ops(now);
        }
        notify | self.flush()
    }

    /// The copy's engine: its needs answered, its output into the tunnel.
    fn drive_copy(&mut self, now: u64) {
        let Some(copy) = self.copy.clone() else { return };
        if !copy.active() {
            return;
        }
        // Checkpoint marks (docs/M6.md, M6b): only for a keeper that takes them is a checkpoint's
        // view hashed; the newest one goes to the engine, which sends it once the keeper has
        // acknowledged that far.
        copy.want_marks(copy.with_engine(|e| e.takes_marks()).unwrap_or(false));
        if let Some((lsn, hash, total, digest)) = copy.take_mark() {
            self.stats.marks += 1;
            copy.with_engine(|e| e.set_mark(lsn, hash, total, digest));
        }
        let mut reads = 0;
        for _round in 0..SEED_ROUNDS_PER_TURN {
        let mut more_seed = false;
        for _ in 0..1024 {
            let Some(need) = copy.with_engine(|e| e.poll(now)).flatten() else { break };
            match need {
                Need::Connect => {
                    if self.session.is_none() {
                        break; // no tunnel without the data link; the engine waits
                    }
                    let id = self.next_conn;
                    self.next_conn = self.next_conn.wrapping_add(1).max(1);
                    self.conn = Some(id);
                    self.stats.repl_conns += 1;
                    let eph = copy.random();
                    copy.with_engine(|e| e.connect(now, eph));
                }
                // A keeper behind the window is caught up from the journal while it holds the
                // batches, else re-seeded (`Need::Seed`).
                Need::Anchor { keeper } => {
                    let a = copy.anchor(keeper);
                    self.stats.repl_anchors += 1;
                    if a.is_none() {
                        self.stats.repl_anchor_none += 1;
                    }
                    copy.with_engine(|e| e.give_anchor(now, a));
                }
                Need::Batch(l) => {
                    if reads >= CATCHUP_READS_PER_TURN {
                        break; // the rest on the next turn: requests go on meanwhile
                    }
                    reads += 1;
                    self.stats.repl_reads += 1;
                    match self.service.guardian.store.read_batch(l) {
                        JournalRead::Found(b) => {
                            let space = repl::space_of_batch(&b);
                            copy.with_engine(|e| e.give_batch(now, l, Some((&space, &b))));
                        }
                        other => {
                            // the connection drops and the catch-up starts again after the next
                            // STATE; a batch the journal no longer holds makes that a seed
                            match other {
                                JournalRead::Gone { oldest } => copy.journal_gone_below(oldest.max(l + 1)),
                                JournalRead::Unsupported => copy.journal_gone_below(JLsn::MAX),
                                _ => {}
                            }
                            self.stats.repl_read_misses += 1;
                            copy.with_engine(|e| e.give_batch(now, l, None));
                            break;
                        }
                    }
                }
                Need::Seed => {
                    if now < self.seed_retry_at {
                        break; // a checkpoint failed a moment ago: the seed waits (LOW-5)
                    }
                    copy.want_seed();
                    let seed = match self.service.guardian.store.checkpoint_now() {
                        Ok(Some(_)) => copy.take_seed(),
                        _ => {
                            // No checkpoint for now (one is under way, the journal has no room
                            // yet): asked again later, the copy is not given up for it (review
                            // 11.11, LOW-5). The engine keeps asking for the seed meanwhile. (A
                            // journal with nothing appended has no keeper to seed: its floor is 0.)
                            copy.take_seed();
                            self.stats.seed_retries += 1;
                            self.seed_backoff = (self.seed_backoff * 2).clamp(SEED_RETRY_MIN_MS, SEED_RETRY_MAX_MS);
                            self.seed_retry_at = now + self.seed_backoff;
                            break;
                        }
                    };
                    self.seed_backoff = 0;
                    self.stats.seeds_begun += 1;
                    match seed {
                        // On the journal: only its length and digest are here; the engine asks
                        // for the bytes as the tunnel drains (`Need::SeedData`).
                        Some((l, h, repl::SeedSnap::Journal { total, digest })) => {
                            copy.with_engine(|e| e.give_seed_stream(now, Some((l, h, total, digest))));
                        }
                        // The engine takes the one copy and seals it piece by piece as the tunnel drains.
                        Some((l, h, repl::SeedSnap::Bytes(b))) => {
                            copy.with_engine(|e| e.give_seed_owned(now, Some((l, h, b))));
                        }
                        None => {
                            copy.with_engine(|e| e.give_seed_owned(now, None));
                        }
                    }
                }
                // A piece of the seed, read back from the journal (review 11.11, HIGH-1 (d)).
                Need::SeedData { lsn, offset, max } => {
                    match self.service.guardian.store.read_seed(lsn, offset, max) {
                        SnapshotRead::Found { data, .. } if !data.is_empty() => {
                            self.stats.seed_pieces += 1;
                            copy.with_engine(|e| e.give_seed_data(now, lsn, offset, Some(&data)));
                            more_seed = true;
                        }
                        // the journal is busy: asked again on the next turn (the engine's seed
                        // timeout bounds it)
                        SnapshotRead::NotYet => break,
                        // two newer checkpoints replaced the seed's, or the read failed: the
                        // connection drops, and after the next STATE the keeper is seeded from a
                        // fresh checkpoint
                        _ => {
                            self.stats.seed_restarts += 1;
                            copy.with_engine(|e| e.give_seed_data(now, lsn, offset, None));
                            break;
                        }
                    }
                }
            }
        }
        while self.outbox_bytes < TUNNEL_QUEUED_MAX {
            let Some(out) = copy.with_engine(|e| e.take_output(TUNNEL_CHUNK)).flatten() else { break };
            let Some(conn) = self.conn else { break };
            match out {
                Out::Data(data) => self.queue_frame(0, &Frame::Repl { conn, data }),
                Out::Close => {
                    self.queue_frame(0, &Frame::Repl { conn, data: Vec::new() });
                    self.conn = None;
                    // The engine gave the connection up (no handshake or STATE in time, a silent
                    // link, a NACK): the keeper is away until it is back and caught up.
                    self.copy_went_down(|| "the copy's connection gave up (no handshake or STATE in time, a silent link, or a NACK)".into());
                }
            }
        }
        // A streamed seed: the engine asks for the next piece only once its output is taken, so
        // go round while the tunnel's queue has room (each round reads at most a piece or two).
        if !(more_seed && self.outbox_bytes < TUNNEL_QUEUED_MAX) {
            break;
        }
        }
        self.check_copy_back();
    }

    /// Answers whose copy confirmed go out with `x-uno-durability: node+copy`; at the deadline
    /// (or once the copy failed) `strict` turns them into `503 copy_unavailable`, `degrade`
    /// lets them go with `x-uno-durability: node`.
    fn release_pending(&mut self, now: u64) {
        let Some(copy) = self.copy.clone() else { return };
        if self.pending.is_empty() {
            return;
        }
        let acked = copy.acked();
        let failed = copy.failed();
        let mut keep = VecDeque::new();
        let mut timed_out = false;
        // the first answer that waited the whole timeout: the lsn it needed, how long it waited
        let mut late: Option<(u64, u64)> = None;
        while let Some(p) = self.pending.pop_front() {
            if acked >= p.need {
                self.queue_frame(p.id, &with_header(p.frame, "x-uno-durability", "node+copy"));
            } else if failed.is_some() || now >= p.deadline {
                timed_out |= failed.is_none();
                if failed.is_none() && late.is_none() {
                    late = Some((p.need, now.saturating_sub(p.deadline.saturating_sub(copy.timeout_ms()))));
                }
                if copy.strict() {
                    self.stats.copy_unavailable += 1;
                    let why = match &failed {
                        Some(e) => format!("the write is on this node but the copy failed: {e}"),
                        None => format!("the write is on this node but its copy did not confirm in {} ms (the keeper has lsn {acked}, this answer needs {})", copy.timeout_ms(), p.need),
                    };
                    self.queue_frame(p.id, &copy_unavailable(&why));
                } else {
                    self.queue_frame(p.id, &with_header(p.frame, "x-uno-durability", "node"));
                }
            } else {
                keep.push_back(p);
            }
        }
        self.pending = keep;
        if timed_out && self.session.is_some() {
            // The tunnel may be open, but the keeper did not confirm in the whole timeout.
            let (need, waited) = late.unwrap_or((0, copy.timeout_ms()));
            self.copy_went_down(|| format!("no ACK for lsn {need} in {waited} ms (the copy's timeout {} ms)", copy.timeout_ms()));
        }
    }

    /// One request: admitted (room in the copy's window under `strict`), answered, and the
    /// answer sent or held back for the copy.
    fn handle_request(&mut self, now: u64, id: u64, head: &[u8], body: Vec<u8>) {
        self.try_request(now, id, head, body, 0);
    }

    /// One round of a request (`rounds` > 0: run again with its op's result, §5.2 (6)).
    fn try_request(&mut self, now: u64, id: u64, head: &[u8], body: Vec<u8>, rounds: u8) {
        let Some(copy) = self.copy.clone().filter(|c| c.active()) else {
            let Some((id, f)) = self.answered(now, id, head, body, rounds) else { return };
            self.queue_frame(id, &f);
            return;
        };
        self.check_copy_back();
        let away = self.away.is_away() || self.session.is_none();
        if copy.strict() && (!copy.has_room(body.len() + 4096) || (away && may_write(head, &body))) {
            self.stats.copy_unavailable += 1;
            let why = match copy.failed() {
                Some(e) => format!("the copy failed: {e}; nothing was written"),
                None if away => format!("the copy keeper is away (it has lsn {}, this node {}): a write is refused before it is made until the keeper is back and caught up; nothing was written", copy.acked(), copy.last()),
                None => format!("the copy keeper has not confirmed the last {} writes (its window is full); nothing was written", copy.last() - copy.acked()),
            };
            self.queue_frame(id, &copy_unavailable(&why));
            return;
        }
        let before = copy.last();
        copy.take_wrote();
        let Some((id, f)) = self.answered(now, id, head, body, rounds) else { return };
        let wrote = copy.take_wrote();
        if wrote == 0 && frame_status(&f) >= 300 {
            self.queue_frame(id, &f); // nothing was written and nothing is shown
            return;
        }
        let need = if wrote > 0 { wrote } else { before };
        if copy.acked() >= need {
            self.queue_frame(id, &with_header(f, "x-uno-durability", "node+copy"));
            return;
        }
        // The keeper known away (or no data link to reach it by): nothing waits for it.
        if away {
            self.stats.copy_unheld += 1;
            let f = self.unheld(&copy, f, need, wrote > 0);
            self.queue_frame(id, &f);
            return;
        }
        self.stats.copy_waits += 1;
        self.pending.push_back(Pending { id, need, wrote: wrote > 0, frame: f, deadline: now + copy.timeout_ms() });
    }

    fn on_frame(&mut self, kind: u32, payload: &[u8]) {
        match (kind, spark_proto::decode(payload)) {
            (K_GUARDIAN_REQ, Ok((id, Frame::GuardianReq { head, body }, _))) => {
                self.stats.requests += 1;
                let now = self.service.guardian.clock.mono_ms();
                self.handle_request(now, id, &head, body);
            }
            (K_GUARDIAN_REQ, Ok((id, Frame::GuardianPart { head, total, offset, data }, _))) => {
                self.stats.parts_in += 1;
                match self.gather.part(id, head, total, offset, &data) {
                    parts::Gathered::Whole { head, body } => {
                        self.stats.requests += 1;
                        let now = self.service.guardian.clock.mono_ms();
                        self.handle_request(now, id, &head, body);
                    }
                    parts::Gathered::Refused(f) => {
                        self.stats.parts_refused += 1;
                        self.queue_frame(id, &f);
                    }
                    parts::Gathered::More | parts::Gathered::Quiet => {}
                }
            }
            (K_REPL, Ok((_, Frame::Repl { conn, data }, _))) => {
                if self.conn == Some(conn) {
                    // The copy's own tunnel: bytes from the keeper, or the gateway closing it.
                    let now = self.service.guardian.clock.mono_ms();
                    if let Some(c) = self.copy.clone() {
                        if data.is_empty() {
                            self.conn = None;
                            c.with_engine(|e| e.on_closed(now));
                            // The gateway could not reach the keeper, or lost its connection.
                            self.copy_went_down(|| "the gateway closed the copy's tunnel (it could not reach the keeper, or lost its connection)".into());
                        } else {
                            c.with_engine(|e| e.on_bytes(now, &data));
                        }
                    }
                } else if !data.is_empty() {
                    // Not a connection of ours (none, or an old one): closed as soon as it speaks.
                    // (An empty segment is the gateway closing it: nothing to answer.)
                    self.stats.repl_closed += 1;
                    self.queue_frame(0, &Frame::Repl { conn, data: Vec::new() });
                }
            }
            _ => self.stats.bad_msgs += 1,
        }
    }

    /// Hands the broker what fits. `true`: something was written.
    fn flush(&mut self) -> bool {
        let mut wrote = false;
        while let Some((h, p)) = self.outbox.front() {
            match self.tx.put(h, &[p]) {
                Ok(true) => {
                    self.outbox_bytes -= spark_bmsg::MSG_HDR + p.len();
                    self.outbox.pop_front();
                    self.stats.frames_out += 1;
                    wrote = true;
                }
                Ok(false) => break,
                Err(RingError::TooBig) => {
                    self.outbox_bytes -= spark_bmsg::MSG_HDR + p.len();
                    self.outbox.pop_front();
                }
                Err(RingError::PeerBroken) => {
                    self.broken = true;
                    self.drop_session();
                    break;
                }
            }
        }
        wrote
    }

    /// `Done { Unavailable }` for an id: what the broker itself answers on the invocation link
    /// — here only for symmetry in tests.
    pub fn unavailable(id: u64) -> (u64, Frame) {
        (id, Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() })
    }
}

#[cfg(test)]
mod tests;
