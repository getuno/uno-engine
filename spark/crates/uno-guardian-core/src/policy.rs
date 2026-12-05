// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Tickets and policies as the core sees them (M1_SPEC §4, §12 variant (c)): a [`Policy`]
//! verifies Biscuit tickets and evaluates Cedar; the core never links either. `uno-policy`
//! implements it natively and as a wasm module the guardian PD hosts in Wasmtime; the
//! [`wire`] messages are the module's narrow, versioned interface.
//!
//! What the guardian asks:
//! - [`Policy::verify_ticket`] — signature + authority facts (`user`, `app`, `space`, `right`),
//!   and with a [`TicketCheck`] the ticket's own checks for this request (`time(now)`,
//!   `operation(..)`, `req_space(..)`) plus «covers the space» and «has `right(<operation>)`»;
//! - [`Policy::attenuate`] — the read-only, short-lived ticket `/v1/run` hands to code;
//! - [`Policy::compile`] — is this Cedar text valid (`PUT` refuses a bad one);
//! - [`Policy::allow`] / [`Policy::filter_rows`] — principal × action × row × context.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::rules::RowRule;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Why a ticket was refused. Codes are the machine-readable `error` of the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketError {
    /// No `Authorization: Bearer …`.
    Missing,
    /// Not a Biscuit, bad signature, unknown root key, no `user` fact.
    Invalid(String),
    /// A `time` check failed.
    Expired,
    /// The ticket is for another space.
    WrongSpace,
    /// The ticket lacks the right, or a check (other than the expiry) refused this request.
    Denied(String),
    /// The policy engine could not be asked (a wasm instance trapped, a transport failed):
    /// `503 unavailable`, never a refusal of the ticket.
    Unavailable(String),
}

impl TicketError {
    pub fn code(&self) -> &'static str {
        match self {
            TicketError::Missing | TicketError::Invalid(_) | TicketError::Denied(_) => "ticket_invalid",
            TicketError::Expired => "ticket_expired",
            TicketError::WrongSpace => "wrong_space",
            TicketError::Unavailable(_) => "unavailable",
        }
    }
    pub fn status(&self) -> u16 {
        if matches!(self, TicketError::Unavailable(_)) { 503 } else { 403 }
    }
    pub fn message(&self) -> String {
        match self {
            TicketError::Missing => "no ticket: send Authorization: Bearer <ticket>".into(),
            TicketError::Invalid(m) => alloc::format!("the ticket is not valid: {m}"),
            TicketError::Expired => "the ticket has expired".into(),
            TicketError::WrongSpace => "the ticket is for another space".into(),
            TicketError::Denied(m) => m.clone(),
            TicketError::Unavailable(m) => alloc::format!("the policy engine is unavailable: {m}"),
        }
    }
}

/// What a verified ticket says (authority block).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    pub user: String,
    pub app: String,
    pub spaces: Vec<String>,
    pub rights: Vec<String>,
    /// Number of blocks (1 = not attenuated).
    pub blocks: usize,
    /// The expiry of the authority block (as issued), Unix seconds.
    pub expires: Option<u64>,
    /// What all blocks together allow, attenuation included.
    pub effective: Effective,
    /// Until when (Unix seconds, inclusive) a successful check of this ticket for a given
    /// `(operation, space)` stays successful: the earliest expiry, if the ticket's Datalog uses
    /// the time only as `check if time($t), $t <= <date>` (`u64::MAX`: no time at all). `None`:
    /// the ticket uses time otherwise — never cached. Feeds [`TicketCache`].
    #[serde(default)]
    pub stable_until: Option<u64>,
}

/// The effect of a ticket's checks, as far as the guardian can read them from the blocks'
/// Datalog: what `whoami` shows under `effective`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Effective {
    /// Some block has `check if operation("read")`.
    pub read_only: bool,
    /// The earliest `$t <= <date>` of any block.
    pub expires: Option<u64>,
    /// Spaces named by `check if req_space("…")` in any block (empty: no such check).
    pub spaces: Vec<String>,
}

impl Ticket {
    pub fn has_right(&self, r: &str) -> bool {
        self.rights.iter().any(|x| x == r)
    }
    pub fn covers_space(&self, s: &str) -> bool {
        self.spaces.iter().any(|x| x == s || x == "*")
    }
}

/// The request a ticket is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TicketCheck<'a> {
    pub now_s: u64,
    /// `read`, `op` or `admin`; `*` (any operation) only without a space: `whoami`.
    pub operation: &'a str,
    /// The space in the URL (`None`: a call that addresses no space).
    pub space: Option<&'a str>,
}

/// The Cedar resource `Row::"<table>/<id>"`: the row's fields plus `table` and `id`.
#[derive(Debug, Clone, Copy)]
pub struct Resource<'a> {
    pub table: &'a str,
    pub id: &'a str,
    /// `None`: the row does not exist (attributes are only `table` and `id`).
    pub row: Option<&'a Map<String, Value>>,
}

/// A compiled policy: hex sha256 of its Cedar text ([`policy_id`]).
pub type PolicyId = String;

/// The id of a policy text: hex sha256 of its bytes.
pub fn policy_id(text: &str) -> PolicyId {
    uno_space::sha256_hex(text.as_bytes())
}

/// Why a policy text did not compile: the text itself ([`CompileError::Policy`], the parser's
/// message — the caller's fault, `400` at `PUT`, a stored one is the guardian's `500`) or the
/// engine ([`CompileError::Unavailable`]: a dead transport, a trapped instance — `503`, try
/// again later; nothing is wrong with the policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    Policy(String),
    Unavailable(String),
}

impl CompileError {
    pub fn message(&self) -> String {
        match self {
            CompileError::Policy(m) => m.clone(),
            CompileError::Unavailable(m) => alloc::format!("the policy engine is unavailable: {m}"),
        }
    }
}

impl core::fmt::Display for CompileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message())
    }
}

/// Policies belong to a space: an engine may keep one instance per space (the guardian PD keeps
/// a wasm instance per space, M1_SPEC §12), so policy calls name it. Tickets are not per space.
pub trait Policy {
    /// Verifies the ticket (base64url Biscuit) and reads its authority block. With `check`,
    /// also runs its checks for the request, and for a space request requires that the ticket
    /// covers the space and has `right(<operation>)`.
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError>;
    /// Appends a block: `check if operation("read")` if `read_only`, and an expiry at `until_s`.
    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError>;
    /// Compiles `policy` (Cedar text; empty allows nothing) for `space` and returns its id —
    /// cheap when it is already compiled. `Err`: the parser's message, or the engine is down.
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError>;
    /// Whether `principal` (`members/<user>` fields plus `id`) may do `action` on `resource`
    /// under the compiled policy `policy`. Fails closed: anything that cannot be evaluated is
    /// `false`.
    fn allow(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, resource: Resource<'_>, context: &Value) -> bool;
    /// [`Policy::allow`] for each row `(id, fields)` of `table` with an empty context: one call
    /// for a whole query.
    fn filter_rows(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        let ctx = Value::Object(Map::new());
        rows.iter().map(|(id, row)| self.allow(space, policy, principal, action, Resource { table, id, row: Some(row) }, &ctx)).collect()
    }
    /// The policy's decision for every row (resource unknown, empty context) for this
    /// `(principal, action)` as a [`RowRule`] the core evaluates itself. `Ok(None)`: not
    /// representable — use [`Policy::filter_rows`]. `Err`: could not ask (do not cache).
    fn row_rule(&self, _space: &str, _policy: &str, _principal: &Map<String, Value>, _action: &str) -> Result<Option<RowRule>, String> {
        Ok(None)
    }
}

impl<T: Policy + ?Sized> Policy for alloc::boxed::Box<T> {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        (**self).verify_ticket(ticket, check)
    }
    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        (**self).attenuate(ticket, read_only, until_s)
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        (**self).compile(space, policy)
    }
    fn allow(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, resource: Resource<'_>, context: &Value) -> bool {
        (**self).allow(space, policy, principal, action, resource, context)
    }
    fn filter_rows(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        (**self).filter_rows(space, policy, principal, action, table, rows)
    }
    fn row_rule(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str) -> Result<Option<RowRule>, String> {
        (**self).row_rule(space, policy, principal, action)
    }
}

/// The policy module's interface as messages (version [`wire::VERSION`]): JSON, one request →
/// one reply. JSON rather than postcard: rows and contexts are arbitrary JSON values, which
/// postcard (no `deserialize_any`) cannot carry without a second encoding inside.
///
/// ```text
/// → {"v":2,"m":"verify_ticket","ticket":"<b64>","check":{"now_s":…,"operation":"read","space":"bank:main"}|null}
/// → {"v":2,"m":"attenuate","ticket":"<b64>","read_only":true,"until_s":…|null}
/// → {"v":2,"m":"compile","policy":"<cedar text>"}                       ← the only call with the text
/// → {"v":2,"m":"authorize","policy":"<id>","principal":{…},"action":"read","table":"t","id":"x","row":{…}|null,"context":{…}}
/// → {"v":2,"m":"filter_rows","policy":"<id>","principal":{…},"action":"read","table":"t","rows":[["id",{…}],…]}
/// → {"v":2,"m":"row_rule","policy":"<id>","principal":{…},"action":"read"}   (added in round 3, compatible)
/// ← {"r":"ticket","ticket":{…}} | {"r":"token","token":"…"} | {"r":"compiled","id":"<sha256 hex>"}
///   | {"r":"allow","allow":true} | {"r":"mask","mask":[true,false,…]} | {"r":"unknown_policy","id":"…"}
///   | {"r":"row_rule","rule":{"permits":[…],"forbids":[…]}|null}
///   | {"r":"ticket_error","error":…} | {"r":"policy_error","message":"…"} | {"r":"bad_call","message":"…"}
/// ```
/// A policy is compiled once per text and then named by its id (hex sha256 of the text);
/// `unknown_policy` (a fresh or evicted instance) asks the caller to `compile` again.
/// Version 1 (22.10, never deployed) sent the text with every call.
pub mod wire {
    use super::*;

    pub const VERSION: u32 = 2;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Check {
        pub now_s: u64,
        pub operation: String,
        pub space: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "m", rename_all = "snake_case")]
    pub enum Call {
        VerifyTicket { ticket: String, check: Option<Check> },
        Attenuate { ticket: String, read_only: bool, until_s: Option<u64> },
        Compile { policy: String },
        Authorize { policy: PolicyId, principal: Map<String, Value>, action: String, table: String, id: String, row: Option<Map<String, Value>>, context: Value },
        FilterRows { policy: PolicyId, principal: Map<String, Value>, action: String, table: String, rows: Vec<(String, Map<String, Value>)> },
        RowRule { policy: PolicyId, principal: Map<String, Value>, action: String },
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Envelope {
        pub v: u32,
        #[serde(flatten)]
        pub call: Call,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "r", rename_all = "snake_case")]
    pub enum Reply {
        Ticket { ticket: Ticket },
        Token { token: String },
        Compiled { id: PolicyId },
        Allow { allow: bool },
        Mask { mask: Vec<bool> },
        UnknownPolicy { id: PolicyId },
        RowRule { rule: Option<RowRule> },
        TicketError { error: TicketError },
        PolicyError { message: String },
        BadCall { message: String },
    }

    pub fn encode_call(call: &Call) -> Vec<u8> {
        #[derive(Serialize)]
        struct E<'a> {
            v: u32,
            #[serde(flatten)]
            call: &'a Call,
        }
        serde_json::to_vec(&E { v: VERSION, call }).unwrap_or_default()
    }

    pub fn decode_call(bytes: &[u8]) -> Result<Call, String> {
        // The version first, so another caller gets a clear answer rather than a parse error.
        #[derive(Deserialize)]
        struct V {
            v: u32,
        }
        let v: V = serde_json::from_slice(bytes).map_err(|e| alloc::format!("bad call: {e}"))?;
        if v.v != VERSION {
            return Err(alloc::format!("wire version {} is not supported (this module speaks {VERSION})", v.v));
        }
        serde_json::from_slice::<Envelope>(bytes).map(|e| e.call).map_err(|e| alloc::format!("bad call: {e}"))
    }

    pub fn encode_reply(r: &Reply) -> Vec<u8> {
        serde_json::to_vec(r).unwrap_or_default()
    }

    pub fn decode_reply(bytes: &[u8]) -> Result<Reply, String> {
        serde_json::from_slice(bytes).map_err(|e| alloc::format!("bad reply: {e}"))
    }
}

/// A [`Policy`] that speaks [`wire`] messages to a transport: `call(space, request) -> reply`
/// (`space` is `None` for ticket calls; a wasm host picks the instance by it). It sends a
/// policy's text once per space (`compile`), then only its id; an `unknown_policy` answer (a
/// fresh instance) is met with one `compile` and a retry. Transport failures are `503` for
/// tickets and «deny» for decisions.
///
/// What it remembers is bounded (LRU, [`MsgPolicy::DEFAULT_TEXTS`] texts): a text forgotten
/// between a request's `compile` and its decision (that many other policies compiled in
/// between) makes that decision «deny»; the next request compiles it again.
pub struct MsgPolicy<F> {
    pub call: F,
    /// Policy text → its id and the spaces whose instance has compiled it.
    known: crate::sync::Mutex<crate::lru::Lru<String, Known>>,
}

struct Known {
    id: PolicyId,
    spaces: alloc::collections::BTreeSet<String>,
}

impl<F: Fn(Option<&str>, &[u8]) -> Result<Vec<u8>, String>> MsgPolicy<F> {
    pub const DEFAULT_TEXTS: usize = 1024;

    pub fn new(call: F) -> MsgPolicy<F> {
        MsgPolicy::with_capacity(call, Self::DEFAULT_TEXTS)
    }

    pub fn with_capacity(call: F, texts: usize) -> MsgPolicy<F> {
        MsgPolicy { call, known: crate::sync::Mutex::new(crate::lru::Lru::new(texts)) }
    }

    /// Policy texts remembered.
    pub fn known_texts(&self) -> usize {
        self.known.lock().len()
    }

    fn ask(&self, space: Option<&str>, call: &wire::Call) -> Result<wire::Reply, String> {
        let out = (self.call)(space, &wire::encode_call(call))?;
        wire::decode_reply(&out)
    }

    fn compile_text(&self, space: &str, text: &str) -> Result<PolicyId, CompileError> {
        match self.ask(Some(space), &wire::Call::Compile { policy: text.into() }) {
            Ok(wire::Reply::Compiled { id }) => {
                if let Ok(mut k) = self.known.lock_checked() {
                    match k.get(text) {
                        Some(e) if e.id == id => {
                            e.spaces.insert(space.into());
                        }
                        _ => {
                            let mut spaces = alloc::collections::BTreeSet::new();
                            spaces.insert(String::from(space));
                            k.insert(text.into(), Known { id: id.clone(), spaces });
                        }
                    }
                }
                Ok(id)
            }
            Ok(wire::Reply::PolicyError { message }) => Err(CompileError::Policy(message)),
            Ok(other) => Err(CompileError::Unavailable(alloc::format!("unexpected reply {other:?}"))),
            Err(e) => Err(CompileError::Unavailable(e)),
        }
    }

    /// A decision call; on `unknown_policy`, compiles the text again (once) and retries.
    fn decide(&self, space: &str, call: &wire::Call, policy: &str) -> Option<wire::Reply> {
        match self.ask(Some(space), call) {
            Ok(wire::Reply::UnknownPolicy { .. }) => {
                let text = {
                    let mut k = self.known.lock_checked().ok()?;
                    let text = k.iter().find(|(_, e)| e.id == policy).map(|(t, _)| t.clone())?;
                    // That instance lost it: no space has it for sure any more.
                    if let Some(e) = k.get(text.as_str()) {
                        e.spaces.remove(space);
                    }
                    text
                };
                self.compile_text(space, &text).ok()?;
                self.ask(Some(space), call).ok()
            }
            Ok(r) => Some(r),
            Err(_) => None,
        }
    }
}

impl<F: Fn(Option<&str>, &[u8]) -> Result<Vec<u8>, String>> Policy for MsgPolicy<F> {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        let check = check.map(|c| wire::Check { now_s: c.now_s, operation: c.operation.into(), space: c.space.map(String::from) });
        match self.ask(None, &wire::Call::VerifyTicket { ticket: ticket.into(), check }) {
            Ok(wire::Reply::Ticket { ticket }) => Ok(ticket),
            Ok(wire::Reply::TicketError { error }) => Err(error),
            Ok(other) => Err(TicketError::Unavailable(alloc::format!("unexpected reply {other:?}"))),
            Err(e) => Err(TicketError::Unavailable(e)),
        }
    }

    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        match self.ask(None, &wire::Call::Attenuate { ticket: ticket.into(), read_only, until_s }) {
            Ok(wire::Reply::Token { token }) => Ok(token),
            Ok(wire::Reply::TicketError { error }) => Err(error),
            Ok(other) => Err(TicketError::Unavailable(alloc::format!("unexpected reply {other:?}"))),
            Err(e) => Err(TicketError::Unavailable(e)),
        }
    }

    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        if let Ok(mut k) = self.known.lock_checked() {
            // A lookup by text: comparing it is cheaper than hashing it.
            if let Some(e) = k.get(policy) {
                if e.spaces.contains(space) {
                    return Ok(e.id.clone());
                }
            }
        }
        self.compile_text(space, policy)
    }

    fn allow(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, r: Resource<'_>, context: &Value) -> bool {
        let call = wire::Call::Authorize {
            policy: policy.into(),
            principal: principal.clone(),
            action: action.into(),
            table: r.table.into(),
            id: r.id.into(),
            row: r.row.cloned(),
            context: context.clone(),
        };
        matches!(self.decide(space, &call, policy), Some(wire::Reply::Allow { allow: true }))
    }

    fn filter_rows(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        let call = wire::Call::FilterRows {
            policy: policy.into(),
            principal: principal.clone(),
            action: action.into(),
            table: table.into(),
            rows: rows.iter().map(|(id, r)| (String::from(*id), (*r).clone())).collect(),
        };
        match self.decide(space, &call, policy) {
            Some(wire::Reply::Mask { mask }) if mask.len() == rows.len() => mask,
            _ => alloc::vec![false; rows.len()],
        }
    }

    fn row_rule(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str) -> Result<Option<RowRule>, String> {
        let call = wire::Call::RowRule { policy: policy.into(), principal: principal.clone(), action: action.into() };
        match self.decide(space, &call, policy) {
            Some(wire::Reply::RowRule { rule }) => Ok(rule),
            Some(other) => Err(alloc::format!("policy engine: unexpected reply {other:?}")),
            None => Err("policy engine unavailable".into()),
        }
    }
}

/// Row filtering by [`RowRule`]s: [`Policy::filter_rows`] asks the engine once per
/// `(policy, action, principal)` for the rule (cached, LRU) and evaluates every row in the core;
/// a rule the engine cannot express (`Ok(None)`, cached too) or a failed ask falls back to the
/// engine's own `filter_rows`. Same answers as full Cedar (differential tests in `uno-policy`).
pub struct RowRules<P> {
    pub inner: P,
    rules: crate::sync::Mutex<crate::lru::Lru<[u8; 32], Option<alloc::sync::Arc<RowRule>>>>,
}

impl<P> RowRules<P> {
    pub const DEFAULT_CAPACITY: usize = 4096;

    pub fn new(inner: P) -> RowRules<P> {
        RowRules { inner, rules: crate::sync::Mutex::new(crate::lru::Lru::new(Self::DEFAULT_CAPACITY)) }
    }

    /// `(rules cached, of which not representable)`.
    pub fn stats(&self) -> (usize, usize) {
        let g = self.rules.lock();
        (g.len(), g.iter().filter(|(_, r)| r.is_none()).count())
    }

    fn key(policy: &str, principal: &Map<String, Value>, action: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(policy.as_bytes());
        h.update([0]);
        h.update(action.as_bytes());
        h.update([0]);
        h.update(uno_space::canonical(&Value::Object(principal.clone())).as_bytes());
        h.finalize().into()
    }
}

impl<P: Policy> Policy for RowRules<P> {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        self.inner.verify_ticket(ticket, check)
    }
    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        self.inner.attenuate(ticket, read_only, until_s)
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        self.inner.compile(space, policy)
    }
    fn allow(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, resource: Resource<'_>, context: &Value) -> bool {
        self.inner.allow(space, policy, principal, action, resource, context)
    }
    fn filter_rows(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        let key = Self::key(policy, principal, action);
        let cached = self.rules.lock_checked().ok().and_then(|mut g| g.get(&key).cloned());
        let rule = match cached {
            Some(r) => r,
            None => match self.inner.row_rule(space, policy, principal, action) {
                Ok(r) => {
                    let r = r.map(alloc::sync::Arc::new);
                    if let Ok(mut g) = self.rules.lock_checked() {
                        g.insert(key, r.clone());
                    }
                    r
                }
                Err(_) => None,
            },
        };
        match rule {
            Some(r) if r.denies_all() => alloc::vec![false; rows.len()],
            Some(r) => rows.iter().map(|(id, row)| r.allows(table, id, row)).collect(),
            None => self.inner.filter_rows(space, policy, principal, action, table, rows),
        }
    }
    fn row_rule(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str) -> Result<Option<RowRule>, String> {
        self.inner.row_rule(space, policy, principal, action)
    }
}

/// Verified tickets, so a request with a ticket seen before skips Biscuit (signature, Datalog)
/// — or, in the PD, the trip into the policy module. Key: sha256 of the ticket bytes, the
/// operation and the space (an attenuated ticket is other bytes, so another key). Only
/// successes are kept, only for tickets whose outcome cannot change before
/// [`Ticket::stable_until`] (their earliest expiry), and only until then; LRU-bounded.
/// `verify_ticket` without a check (`whoami`, `/v1/run`) is not cached: it has no clock.
pub struct TicketCache<P> {
    pub inner: P,
    cap: usize,
    lru: crate::sync::Mutex<Lru>,
}

#[derive(Default)]
struct Lru {
    map: BTreeMap<[u8; 32], (Ticket, u64, u64)>,
    order: BTreeMap<u64, [u8; 32]>,
    tick: u64,
    hits: u64,
    misses: u64,
}

impl<P> TicketCache<P> {
    pub const DEFAULT_CAPACITY: usize = 4096;

    pub fn new(inner: P) -> TicketCache<P> {
        TicketCache::with_capacity(inner, Self::DEFAULT_CAPACITY)
    }

    pub fn with_capacity(inner: P, cap: usize) -> TicketCache<P> {
        TicketCache { inner, cap: cap.max(1), lru: crate::sync::Mutex::default() }
    }

    /// `(entries, hits, misses)`.
    pub fn stats(&self) -> (usize, u64, u64) {
        let g = self.lru.lock();
        (g.map.len(), g.hits, g.misses)
    }

    fn key(ticket: &str, c: &TicketCheck<'_>) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update((ticket.len() as u64).to_le_bytes());
        h.update(ticket.as_bytes());
        h.update([0]);
        h.update(c.operation.as_bytes());
        match c.space {
            Some(s) => {
                h.update([1]);
                h.update(s.as_bytes());
            }
            None => h.update([2]),
        }
        h.finalize().into()
    }
}

impl<P: Policy> Policy for TicketCache<P> {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        let Some(c) = check else { return self.inner.verify_ticket(ticket, None) };
        let key = Self::key(ticket, &c);
        if let Ok(mut g) = self.lru.lock_checked() {
            g.tick += 1;
            let tick = g.tick;
            let hit = match g.map.get_mut(&key) {
                Some((t, until, stamp)) if c.now_s <= *until => {
                    let old = core::mem::replace(stamp, tick);
                    Some((t.clone(), old))
                }
                _ => None,
            };
            if let Some((t, old)) = hit {
                g.order.remove(&old);
                g.order.insert(tick, key);
                g.hits += 1;
                return Ok(t);
            }
            // Expired (or absent): drop it, ask the engine.
            if let Some((_, _, stamp)) = g.map.remove(&key) {
                g.order.remove(&stamp);
            }
            g.misses += 1;
        }
        let r = self.inner.verify_ticket(ticket, Some(c));
        if let Ok(t) = &r {
            if let Some(until) = t.stable_until.filter(|u| c.now_s <= *u) {
                if let Ok(mut g) = self.lru.lock_checked() {
                    while g.map.len() >= self.cap {
                        let Some((_, old)) = g.order.pop_first() else { break };
                        g.map.remove(&old);
                    }
                    g.tick += 1;
                    let tick = g.tick;
                    g.order.insert(tick, key);
                    g.map.insert(key, (t.clone(), until, tick));
                }
            }
        }
        r
    }

    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        self.inner.attenuate(ticket, read_only, until_s)
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        self.inner.compile(space, policy)
    }
    fn allow(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, resource: Resource<'_>, context: &Value) -> bool {
        self.inner.allow(space, policy, principal, action, resource, context)
    }
    fn filter_rows(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        self.inner.filter_rows(space, policy, principal, action, table, rows)
    }
    fn row_rule(&self, space: &str, policy: &str, principal: &Map<String, Value>, action: &str) -> Result<Option<RowRule>, String> {
        self.inner.row_rule(space, policy, principal, action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// An engine that counts verifications and says a ticket is stable until `until`.
    struct Counting {
        calls: Cell<u32>,
        until: Option<u64>,
    }
    impl Policy for Counting {
        fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
            self.calls.set(self.calls.get() + 1);
            if check.is_some_and(|c| c.now_s > self.until.unwrap_or(u64::MAX)) {
                return Err(TicketError::Expired);
            }
            if ticket == "bad" {
                return Err(TicketError::Invalid("bad".into()));
            }
            Ok(Ticket {
                user: ticket.into(),
                app: String::new(),
                spaces: alloc::vec![],
                rights: alloc::vec![],
                blocks: 1,
                expires: self.until,
                effective: Effective::default(),
                stable_until: self.until,
            })
        }
        fn attenuate(&self, _: &str, _: bool, _: Option<u64>) -> Result<String, TicketError> {
            unimplemented!()
        }
        fn compile(&self, _: &str, p: &str) -> Result<PolicyId, CompileError> {
            Ok(policy_id(p))
        }
        fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
            false
        }
    }

    fn check(now_s: u64, operation: &str) -> Option<TicketCheck<'_>> {
        Some(TicketCheck { now_s, operation, space: Some("a:b") })
    }

    #[test]
    fn caches_until_expiry_per_ticket_operation_and_space() {
        let c = TicketCache::with_capacity(Counting { calls: Cell::new(0), until: Some(100) }, 2);
        assert_eq!(c.verify_ticket("t1", check(10, "read")).unwrap().user, "t1");
        assert_eq!(c.verify_ticket("t1", check(100, "read")).unwrap().user, "t1");
        assert_eq!(c.inner.calls.get(), 1, "second one from the cache");
        c.verify_ticket("t1", check(10, "op")).unwrap();
        c.verify_ticket("t1", Some(TicketCheck { now_s: 10, operation: "read", space: None })).unwrap();
        assert_eq!(c.inner.calls.get(), 3, "operation and space are part of the key");
        // Past the expiry the engine decides again (and says expired).
        assert_eq!(c.verify_ticket("t1", check(101, "read")).unwrap_err(), TicketError::Expired);
        assert_eq!(c.inner.calls.get(), 4);
        // Failures are not kept; no check, no cache.
        assert!(c.verify_ticket("bad", check(10, "read")).is_err());
        assert!(c.verify_ticket("bad", check(10, "read")).is_err());
        c.verify_ticket("t2", None).unwrap();
        c.verify_ticket("t2", None).unwrap();
        assert_eq!(c.inner.calls.get(), 8);
        assert!(c.stats().0 <= 2, "bounded");
    }

    #[test]
    fn tickets_with_other_uses_of_time_are_not_cached() {
        let c = TicketCache::new(Counting { calls: Cell::new(0), until: None });
        c.verify_ticket("t", check(10, "read")).unwrap();
        c.verify_ticket("t", check(10, "read")).unwrap();
        assert_eq!(c.inner.calls.get(), 2);
    }

    #[test]
    fn lru_evicts_the_least_recent() {
        let c = TicketCache::with_capacity(Counting { calls: Cell::new(0), until: Some(1000) }, 2);
        c.verify_ticket("a", check(1, "read")).unwrap();
        c.verify_ticket("b", check(1, "read")).unwrap();
        c.verify_ticket("a", check(1, "read")).unwrap(); // a is now the most recent
        c.verify_ticket("c", check(1, "read")).unwrap(); // evicts b
        let n = c.inner.calls.get();
        c.verify_ticket("a", check(1, "read")).unwrap();
        assert_eq!(c.inner.calls.get(), n);
        c.verify_ticket("b", check(1, "read")).unwrap();
        assert_eq!(c.inner.calls.get(), n + 1);
    }
}
