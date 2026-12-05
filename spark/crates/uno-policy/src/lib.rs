// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation policy engine (M1_SPEC §4, §12 variant (c)): Biscuit
//! tickets ([`ticket`]) and Cedar policies ([`cedar`]) behind `uno-guardian-core`'s
//! [`Policy`] trait, so the guardian core never links either.
//!
//! Two ways to use it:
//! - natively, in-process: [`NativePolicy`] (hosts N and S);
//! - as a wasm module the guardian PD hosts in Wasmtime: build with
//!   `cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module --crate-type cdylib`;
//!   the module speaks the versioned messages of `uno_guardian_core::policy::wire` through
//!   [`dispatch`] (exports in `module.rs`), and the core talks to it with
//!   `uno_guardian_core::MsgPolicy`.

pub mod cedar;
#[cfg(feature = "predicates")]
mod residual;
pub mod ticket;

#[cfg(feature = "module")]
mod module;

pub use biscuit_auth;

use std::sync::{Arc, Mutex};

use biscuit_auth::PublicKey;
use serde_json::{Map, Value};
use uno_guardian_core::policy::wire::{self, Call, Reply};
use uno_guardian_core::RowRule;
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError, policy_id};

/// Compiled policies kept (M1_SPEC §12: a policy is parsed once per version). A decision names
/// its policy by id right after `compile`; an id evicted in between (more than this many other
/// policies compiled meanwhile) answers «deny» (native) or `unknown_policy` (wire).
const CACHE: usize = 1024;

/// Biscuit + Cedar, in-process. Ignores the space: one cache for all.
pub struct NativePolicy {
    root: PublicKey,
    cache: Mutex<Vec<Cached>>,
}

struct Cached {
    text: String,
    id: PolicyId,
    compiled: Arc<cedar::Compiled>,
}

impl NativePolicy {
    /// Tickets must be signed with `root`.
    pub fn new(root: PublicKey) -> NativePolicy {
        NativePolicy { root, cache: Mutex::new(Vec::new()) }
    }

    pub fn root(&self) -> &PublicKey {
        &self.root
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Vec<Cached>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Compiles `text` (or finds it compiled) → its id. A parse error is not cached.
    pub fn compile_text(&self, text: &str) -> Result<PolicyId, String> {
        {
            let mut c = self.cache();
            if let Some(i) = c.iter().rposition(|e| e.text == text) {
                let id = c[i].id.clone();
                let e = c.remove(i);
                c.push(e); // most recent last
                return Ok(id);
            }
        }
        let compiled = Arc::new(cedar::Compiled::parse(text)?);
        let id = policy_id(text);
        let mut c = self.cache();
        if c.len() >= CACHE {
            c.remove(0);
        }
        c.push(Cached { text: text.to_string(), id: id.clone(), compiled });
        Ok(id)
    }

    /// The compiled policy `id`, if it is still kept.
    pub fn by_id(&self, id: &str) -> Option<Arc<cedar::Compiled>> {
        self.cache().iter().rev().find(|e| e.id == id).map(|e| e.compiled.clone())
    }
}

impl Policy for NativePolicy {
    fn verify_ticket(&self, b64: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        match check {
            None => Ok(ticket::inspect(b64, &self.root)?.1),
            Some(c) => ticket::authorize(b64, &self.root, c.now_s, c.operation, c.space),
        }
    }

    fn attenuate(&self, b64: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        ticket::attenuate(b64, &self.root, read_only, until_s)
    }

    fn compile(&self, _space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        self.compile_text(policy).map_err(CompileError::Policy)
    }

    fn allow(&self, _space: &str, policy: &str, principal: &Map<String, Value>, action: &str, r: Resource<'_>, context: &Value) -> bool {
        match self.by_id(policy) {
            Some(p) => p.allows(principal, action, r.table, r.id, r.row, context.clone()),
            None => false,
        }
    }

    fn filter_rows(&self, _space: &str, policy: &str, principal: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        let Some(p) = self.by_id(policy) else { return vec![false; rows.len()] };
        rows.iter().map(|(id, row)| p.allows(principal, action, table, id, Some(row), Value::Object(Map::new()))).collect()
    }

    fn row_rule(&self, _space: &str, policy: &str, principal: &Map<String, Value>, action: &str) -> Result<Option<RowRule>, String> {
        let p = self.by_id(policy).ok_or_else(|| format!("unknown policy {policy}"))?;
        Ok(row_rule_of(&p, principal, action))
    }
}

#[cfg(feature = "predicates")]
fn row_rule_of(p: &cedar::Compiled, principal: &Map<String, Value>, action: &str) -> Option<RowRule> {
    p.row_rule(principal, action)
}

#[cfg(not(feature = "predicates"))]
fn row_rule_of(_: &cedar::Compiled, _: &Map<String, Value>, _: &str) -> Option<RowRule> {
    None
}

/// Answers one [`wire`] message (the wasm module's whole interface; also usable natively).
pub fn dispatch(p: &NativePolicy, request: &[u8]) -> Vec<u8> {
    let reply = match wire::decode_call(request) {
        Err(message) => Reply::BadCall { message },
        Ok(Call::VerifyTicket { ticket, check }) => {
            let check = check.as_ref().map(|c| TicketCheck { now_s: c.now_s, operation: &c.operation, space: c.space.as_deref() });
            match p.verify_ticket(&ticket, check) {
                Ok(ticket) => Reply::Ticket { ticket },
                Err(error) => Reply::TicketError { error },
            }
        }
        Ok(Call::Attenuate { ticket, read_only, until_s }) => match p.attenuate(&ticket, read_only, until_s) {
            Ok(token) => Reply::Token { token },
            Err(error) => Reply::TicketError { error },
        },
        Ok(Call::Compile { policy }) => match p.compile_text(&policy) {
            Ok(id) => Reply::Compiled { id },
            Err(message) => Reply::PolicyError { message },
        },
        Ok(Call::Authorize { policy, principal, action, table, id, row, context }) => match p.by_id(&policy) {
            Some(c) => Reply::Allow { allow: c.allows(&principal, &action, &table, &id, row.as_ref(), context) },
            None => Reply::UnknownPolicy { id: policy },
        },
        Ok(Call::RowRule { policy, principal, action }) => match p.by_id(&policy) {
            Some(c) => Reply::RowRule { rule: row_rule_of(&c, &principal, &action) },
            None => Reply::UnknownPolicy { id: policy },
        },
        Ok(Call::FilterRows { policy, principal, action, table, rows }) => match p.by_id(&policy) {
            Some(c) => Reply::Mask {
                mask: rows.iter().map(|(id, row)| c.allows(&principal, &action, &table, id, Some(row), Value::Object(Map::new()))).collect(),
            },
            None => Reply::UnknownPolicy { id: policy },
        },
    };
    wire::encode_reply(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use biscuit_auth::KeyPair;
    use serde_json::json;
    use uno_guardian_core::MsgPolicy;

    const NOW: u64 = 1_792_000_000;
    const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    /// The same answers natively and through the wire messages.
    #[test]
    fn native_and_messages_agree() {
        let k = KeyPair::new();
        let native = NativePolicy::new(k.public());
        let far = NativePolicy::new(k.public());
        let msg = MsgPolicy::new(|_: Option<&str>, b: &[u8]| Ok(dispatch(&far, b)));
        let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read", "op"], "2026-10-31T00:00:00Z").unwrap();
        let check = |op, space| Some(TicketCheck { now_s: NOW, operation: op, space });
        for p in [&native as &dyn Policy, &msg] {
            let ok = p.verify_ticket(&t, check("read", Some("tracker:acme"))).unwrap();
            assert_eq!((ok.user.as_str(), ok.rights.clone()), ("bob", vec!["op".to_string(), "read".to_string()]));
            assert_eq!(p.verify_ticket(&t, check("read", Some("bank:main"))).unwrap_err(), TicketError::WrongSpace);
            assert_eq!(p.verify_ticket(&t, Some(TicketCheck { now_s: NOW + 40 * 86400, operation: "read", space: None })).unwrap_err(), TicketError::Expired);
            assert_eq!(p.verify_ticket("garbage", None).unwrap_err().code(), "ticket_invalid");
            let ro = p.attenuate(&t, true, Some(NOW + 60)).unwrap();
            assert_eq!(p.verify_ticket(&ro, check("op", Some("tracker:acme"))).unwrap_err().code(), "ticket_invalid");
            assert!(p.verify_ticket(&ro, None).unwrap().effective.read_only);
            let pid = p.compile("tracker:acme", TRACKER).unwrap();
            assert_eq!(pid, policy_id(TRACKER));
            assert!(p.compile("tracker:acme", "permit(principal, action, resource) when {").is_err());
            let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
            let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
            let t3 = m(json!({"project": "P2", "assignee": "alice", "status": "todo"}));
            let sp = "tracker:acme";
            assert!(p.allow(sp, &pid, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({"args": {}})));
            assert!(!p.allow(sp, &pid, &bob, "op:set_status", Resource { table: "tasks", id: "T-3", row: Some(&t3) }, &json!({"args": {}})));
            assert!(!p.allow(sp, "no-such-id", &bob, "read", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({})));
            assert_eq!(p.filter_rows(sp, &pid, &bob, "read", "tasks", &[("T-1", &t1), ("T-3", &t3)]), vec![true, false]);
        }
    }

    #[test]
    fn wire_refuses_other_versions_and_garbage() {
        let native = NativePolicy::new(KeyPair::new().public());
        let r = wire::decode_reply(&dispatch(&native, br#"{"v":1,"m":"compile","policy":""}"#)).unwrap();
        assert!(matches!(r, Reply::BadCall { message } if message.contains("version 1")));
        assert!(matches!(wire::decode_reply(&dispatch(&native, b"{")).unwrap(), Reply::BadCall { .. }));
        assert!(matches!(wire::decode_reply(&dispatch(&native, br#"{"v":2,"m":"nope"}"#)).unwrap(), Reply::BadCall { .. }));
        // A transport failure: tickets are 503, decisions deny.
        let down = MsgPolicy::new(|_: Option<&str>, _: &[u8]| Err("trap".to_string()));
        assert_eq!(down.verify_ticket("x", None).unwrap_err().code(), "unavailable");
        assert!(!down.allow("a:b", "id", &Map::new(), "read", Resource { table: "t", id: "1", row: None }, &json!({})));
    }

    /// The text crosses the wire once per space; a far side that lost it gets it again.
    #[test]
    fn text_only_on_compile_and_unknown_policy_recompiles() {
        use std::cell::RefCell;
        let far = RefCell::new(NativePolicy::new(KeyPair::new().public()));
        let sent: RefCell<Vec<String>> = RefCell::default();
        let msg = MsgPolicy::new(|_: Option<&str>, b: &[u8]| {
            sent.borrow_mut().push(String::from_utf8_lossy(b).into_owned());
            Ok(dispatch(&far.borrow(), b))
        });
        let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
        let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
        let r = Resource { table: "tasks", id: "T-1", row: Some(&t1) };
        for _ in 0..3 {
            let id = msg.compile("tracker:acme", TRACKER).unwrap();
            assert!(msg.allow("tracker:acme", &id, &bob, "read", r, &json!({})));
        }
        let with_text = |v: &Vec<String>| v.iter().filter(|c| c.contains("permit(")).count();
        assert_eq!((sent.borrow().len(), with_text(&sent.borrow())), (4, 1), "one compile, three decisions by id");
        // The far side restarts (a fresh instance): the next decision recompiles once.
        *far.borrow_mut() = NativePolicy::new(KeyPair::new().public());
        let id = msg.compile("tracker:acme", TRACKER).unwrap();
        assert!(msg.allow("tracker:acme", &id, &bob, "read", r, &json!({})));
        assert_eq!(with_text(&sent.borrow()), 2);
    }

    #[test]
    fn cache_parses_once_per_text() {
        let native = NativePolicy::new(KeyPair::new().public());
        let id = native.compile_text(TRACKER).unwrap();
        let a = native.by_id(&id).unwrap();
        assert_eq!(native.compile_text(TRACKER).unwrap(), id);
        assert!(Arc::ptr_eq(&a, &native.by_id(&id).unwrap()));
        for i in 0..CACHE + 3 {
            native.compile_text(&format!("// {i}\n{TRACKER}")).unwrap();
        }
        assert_eq!(native.cache.lock().unwrap().len(), CACHE);
        assert!(native.by_id(&id).is_none(), "the oldest went first");
    }
}
