// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Pass — tickets and policies fail closed (fnd7; M1_SPEC §4, §12). Every way a ticket or the
//! policy engine can be wrong ends in a refusal: no 2xx, no rows, nothing forwarded to code, the
//! journal unchanged.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use biscuit_auth::{Biscuit, BlockBuilder, KeyPair};
use serde_json::{Map, Value, json};

use super::tests::*;
use crate::policy::{CompileError, Resource, Ticket, TicketCheck, TicketError};
use crate::*;

const NOW_S: u64 = NOW_MS / 1000;

fn raw(key: &KeyPair, code: &str) -> String {
    Biscuit::builder().code(code).unwrap().build(key).unwrap().to_base64().unwrap()
}

fn append(key: &KeyPair, b64: &str, code: &str) -> String {
    Biscuit::from_base64(b64, key.public()).unwrap().append(BlockBuilder::new().code(code).unwrap()).unwrap().to_base64().unwrap()
}

/// Alice's authority block without an expiry: each test adds the time checks it needs.
const ALICE: &str = r#"user("alice"); app("bank"); space("bank:main"); right("read"); right("op");"#;

/// Every route, with a body where it takes one.
fn routes() -> Vec<(&'static str, &'static str, Option<Value>)> {
    vec![
        ("GET", "/v1/whoami", None),
        ("POST", "/v1/run", Some(json!({"lang": "js", "code": "// QUERY"}))),
        ("PUT", "/v1/spaces/bank:main", Some(bank_space())),
        ("POST", "/v1/spaces/bank:main/query", Some(json!({"table": "accounts"}))),
        ("POST", "/v1/spaces/bank:main/op", Some(pay("alice", "bob", 1, "deny-1"))),
        ("GET", "/v1/spaces/bank:main/head", None),
        ("GET", "/v1/spaces/bank:main/log", None),
        ("GET", "/v1/spaces/bank:main/verify", None),
    ]
}

fn pos(t: &T<MemStore>, admin: &str) -> Value {
    t.call("GET", "/v1/spaces/bank:main/head", Some(admin), None).json_body()["pos"].clone()
}

/// `ticket` gets nothing from any route; returns the error codes seen.
fn refused_everywhere(t: &T<MemStore>, admin: &str, ticket: Option<&str>, what: &str) -> Vec<String> {
    let before = pos(t, admin);
    *t.g.upstream.last.lock().unwrap() = None;
    let mut codes = Vec::new();
    for (m, path, body) in routes() {
        let r = t.call(m, path, ticket, body);
        assert!(r.status >= 400, "{what}: {m} {path} answered {} {}", r.status, String::from_utf8_lossy(&r.body));
        codes.push(err(&r));
    }
    assert!(t.g.upstream.last.lock().unwrap().is_none(), "{what}: /v1/run forwarded code");
    assert_eq!(pos(t, admin), before, "{what}: the journal moved");
    codes
}

/// An expiry (or a not-before) is enforced however the ticket spells it, on every route —
/// `whoami` and `/v1/run` included, which address no space. (Before fnd7 these two read the
/// expiry from the printed source: `$t < …`, another variable name or a not-before passed.)
#[test]
fn expiry_in_any_spelling_is_enforced_everywhere() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    let good = raw(&t.key, &format!("{ALICE} check if time($t), $t <= {EXPIRES};"));
    let cases = [
        ("strict <", raw(&t.key, &format!("{ALICE} check if time($t), $t < 2026-10-01T00:00:00Z;"))),
        ("another variable", raw(&t.key, &format!("{ALICE} check if time($x), $x <= 2026-10-01T00:00:00Z;"))),
        ("not yet valid", raw(&t.key, &format!("{ALICE} check if time($t), $t >= 2026-11-01T00:00:00Z;"))),
        ("expired in a later block", append(&t.key, &good, "check if time($t), $t < 2026-10-01T00:00:00Z;")),
        ("as issued, expired", raw(&t.key, &format!("{ALICE} check if time($t), $t <= 2026-10-01T00:00:00Z;"))),
    ];
    for (what, tk) in &cases {
        let codes = refused_everywhere(&t, &admin, Some(tk), what);
        assert_eq!(codes[0], "ticket_expired", "{what}: whoami");
        assert_eq!(codes[1], "ticket_expired", "{what}: /v1/run");
    }
    // The same ticket without the bad block works: the refusals above are the time's.
    assert_eq!(t.call("GET", "/v1/whoami", Some(&good), None).status, 200);
    assert_eq!(t.query("bank:main", &good, json!({"table": "accounts"})).status, 200);
}

/// Missing, malformed, foreign, for another space, without a user: refused on every route.
#[test]
fn bad_tickets_are_refused_on_every_route() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    let other = KeyPair::new();
    let cases: Vec<(&str, Option<String>)> = vec![
        ("no ticket", None),
        ("empty", Some(String::new())),
        ("garbage", Some("garbage".into())),
        ("base64 of nothing", Some("AAAA".into())),
        ("another root key", Some(ticket::issue(&other, "alice", "bank", &["bank:main", "*"], &["read", "op", "admin"], EXPIRES).unwrap())),
        ("no user", Some(raw(&t.key, &format!(r#"app("bank"); space("bank:main"); right("read"); right("op"); check if time($t), $t <= {EXPIRES};"#)))),
        ("two users", Some(raw(&t.key, &format!(r#"user("alice"); user("bob"); app("bank"); space("bank:main"); right("read"); right("op"); check if time($t), $t <= {EXPIRES};"#)))),
        ("a later block names the user", Some(append(&t.key, &raw(&t.key, &format!(r#"app("bank"); space("bank:main"); right("read"); check if time($t), $t <= {EXPIRES};"#)), r#"user("alice");"#))),
    ];
    for (what, tk) in &cases {
        let codes = refused_everywhere(&t, &admin, tk.as_deref(), what);
        assert!(codes.iter().all(|c| c == "ticket_invalid"), "{what}: {codes:?}");
    }
    // Another space: every space route says so; `whoami` describes it, `/v1/run` runs nothing
    // that could reach bank:main (its ticket stays tracker's).
    let tracker = t.ticket("alice", "tracker", "tracker:acme", &["read", "op", "admin"]);
    for (m, path, body) in routes().into_iter().skip(2) {
        let r = t.call(m, path, Some(&tracker), body);
        assert_eq!((r.status, err(&r).as_str()), (403, "wrong_space"), "{m} {path}");
    }
    // Not `Bearer`: no ticket at all.
    for h in ["Basic YWxpY2U6eA==", "Bearer", "bearer  ", "Token abc"] {
        let req = Request {
            method: "POST".into(),
            path: "/v1/spaces/bank:main/query".into(),
            headers: vec![("authorization".into(), h.into()), ("content-type".into(), "application/json".into())],
            body: br#"{"table":"accounts"}"#.to_vec(),
            ..Default::default()
        };
        let r = t.g.handle(&req);
        assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "{h:?}");
    }
}

/// Holder-appended blocks never widen: rights, users and spaces asserted later are not trusted,
/// on any route.
#[test]
fn appended_blocks_never_widen() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    let reader = t.ticket("mallory", "bank", "bank:main", &["read"]);
    let widened = append(&t.key, &reader, r#"right("op"); right("admin"); user("alice"); space("*"); space("tracker:acme");"#);
    let before = pos(&t, &admin);
    let w = t.call("GET", "/v1/whoami", Some(&widened), None).json_body();
    assert_eq!((w["user"].clone(), w["rights"].clone(), w["spaces"].clone()), (json!("mallory"), json!(["read"]), json!(["bank:main"])));
    let r = t.op("bank:main", &widened, pay("alice", "bob", 1, "widen-1"));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let r = t.call("PUT", "/v1/spaces/bank:main", Some(&widened), Some(bank_space()));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let r = t.call("GET", "/v1/spaces/tracker:acme/head", Some(&widened), None);
    assert_eq!((r.status, err(&r).as_str()), (403, "wrong_space"));
    assert_eq!(pos(&t, &admin), before);
}

/// `/v1/run` hands code a ticket no wider than the caller's: read only, at most 60 s, never
/// longer than the caller's own expiry, the same user, rights and spaces; and run with it again
/// narrows further.
#[test]
fn run_hands_on_a_narrower_ticket() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let root = t.key.public();
    let forwarded = |tk: &str| -> String {
        let r = t.call("POST", "/v1/run", Some(tk), Some(json!({"lang": "js", "code": "// x"})));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        t.g.upstream.last.lock().unwrap().as_ref().unwrap().2["ticket"].as_str().unwrap().to_string()
    };
    let parent_of = |secs: u64| raw(&t.key, &format!("{ALICE} check if time($t), $t <= {};", ticket::rfc3339(NOW_S + secs)));
    for (secs, want) in [(3600, NOW_S + api::RUN_TICKET_TTL_S), (30, NOW_S + 30)] {
        let parent = parent_of(secs);
        let p = ticket::inspect(&parent, &root).unwrap().1;
        let n1 = forwarded(&parent);
        let n = ticket::inspect(&n1, &root).unwrap().1;
        assert_eq!((n.user.clone(), n.app.clone(), n.spaces.clone(), n.rights.clone()), (p.user.clone(), p.app.clone(), p.spaces.clone(), p.rights.clone()));
        assert!(n.effective.read_only);
        assert_eq!(n.effective.expires, Some(want), "parent for {secs} s");
        assert_eq!(n.blocks, p.blocks + 1);
        // Read yes, write no, other space no.
        assert_eq!(ticket::authorize(&n1, &root, NOW_S, "read", Some("bank:main")).map(|t| t.user), Ok("alice".into()));
        assert_eq!(ticket::authorize(&n1, &root, NOW_S, "op", Some("bank:main")).unwrap_err().code(), "ticket_invalid");
        assert_eq!(ticket::authorize(&n1, &root, NOW_S, "read", Some("tracker:acme")).unwrap_err(), TicketError::WrongSpace);
        assert_eq!(ticket::authorize(&n1, &root, want + 1, "read", Some("bank:main")).unwrap_err(), TicketError::Expired);
        // Run again with the narrowed one: narrower still (or equal), never wider.
        let n2 = ticket::inspect(&forwarded(&n1), &root).unwrap().1;
        assert!(n2.effective.read_only && n2.effective.expires <= Some(want) && n2.rights == n.rights && n2.blocks == n.blocks + 1);
    }
    // A ticket narrowed to writes only cannot run code (the code would get a read-only one).
    let op_only = append(&t.key, &parent_of(3600), r#"check if operation("op");"#);
    let r = t.call("POST", "/v1/run", Some(&op_only), Some(json!({"lang": "js", "code": "// x"})));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    // …but `whoami` still describes it.
    let w = t.call("GET", "/v1/whoami", Some(&op_only), None);
    assert_eq!(w.status, 200, "{}", String::from_utf8_lossy(&w.body));
    // After the parent's 30 s the forwarded ticket is dead in the guardian too.
    let n = forwarded(&parent_of(30));
    t.g.clock.0.fetch_add(31_000, Ordering::SeqCst);
    let r = t.query("bank:main", &n, json!({"table": "accounts"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_expired"));
}

// ---- a policy engine that breaks on demand ----

/// The native engine with switches: tickets unavailable (a trapped wasm instance, a dead
/// transport), decisions down (what `MsgPolicy` turns a failed call into: `allow` false, an
/// all-false mask, no rule), compile failing.
struct Breakable {
    inner: NativePolicy,
    tickets: AtomicBool,
    decisions: AtomicBool,
    compile: AtomicBool,
}

impl crate::Policy for Breakable {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        if self.tickets.load(Ordering::SeqCst) {
            return Err(TicketError::Unavailable("instance trapped".into()));
        }
        self.inner.verify_ticket(ticket, check)
    }
    fn attenuate(&self, ticket: &str, read_only: bool, until_s: Option<u64>) -> Result<String, TicketError> {
        if self.tickets.load(Ordering::SeqCst) {
            return Err(TicketError::Unavailable("instance trapped".into()));
        }
        self.inner.attenuate(ticket, read_only, until_s)
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        if self.compile.load(Ordering::SeqCst) {
            return Err(CompileError::Unavailable("instance trapped".into()));
        }
        self.inner.compile(space, policy)
    }
    fn allow(&self, space: &str, policy: &str, p: &Map<String, Value>, action: &str, r: Resource<'_>, ctx: &Value) -> bool {
        !self.decisions.load(Ordering::SeqCst) && self.inner.allow(space, policy, p, action, r, ctx)
    }
    fn filter_rows(&self, space: &str, policy: &str, p: &Map<String, Value>, action: &str, table: &str, rows: &[(&str, &Map<String, Value>)]) -> Vec<bool> {
        if self.decisions.load(Ordering::SeqCst) {
            return vec![false; rows.len()];
        }
        self.inner.filter_rows(space, policy, p, action, table, rows)
    }
    fn row_rule(&self, space: &str, policy: &str, p: &Map<String, Value>, action: &str) -> Result<Option<RowRule>, String> {
        if self.decisions.load(Ordering::SeqCst) {
            return Err("policy engine unavailable".into());
        }
        self.inner.row_rule(space, policy, p, action)
    }
}

type BG = uno_guardian_core::Guardian<MemStore, MockRunner, MockUpstream, TestClock, RowRules<Breakable>>;

fn call(g: &BG, method: &str, path: &str, ticket: Option<&str>, body: Option<Value>) -> Response {
    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
    if let Some(t) = ticket {
        headers.push(("authorization".into(), format!("Bearer {t}")));
    }
    g.handle(&Request { method: method.into(), path: path.into(), headers, body: body.map(|b| serde_json::to_vec(&b).unwrap()).unwrap_or_default(), ..Default::default() })
}

/// Whatever part of the engine fails, the guardian refuses: tickets → 503 everywhere, decisions →
/// no rows and no writes, compile → 503 and no writes. Never an answer that lets more through.
#[test]
fn a_failing_engine_denies() {
    let key = KeyPair::new();
    let engine = Breakable { inner: NativePolicy::new(key.public()), tickets: false.into(), decisions: false.into(), compile: false.into() };
    let g: BG = uno_guardian_core::Guardian::new(
        MemStore::new(),
        MockRunner::default(),
        MockUpstream::default(),
        TestClock(AtomicU64::new(NOW_MS)),
        RowRules::new(engine),
        uno_guardian_core::Config { public_url: Some("https://fnd.example".into()), ..Default::default() },
    );
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXPIRES).unwrap();
    assert_eq!(call(&g, "PUT", "/v1/spaces/bank:main", Some(&admin), Some(bank_space())).status, 200);
    for s in serde_json::from_str::<Vec<Value>>(BANK_SEED).unwrap() {
        assert_eq!(call(&g, "POST", "/v1/spaces/bank:main/op", Some(&admin), Some(s)).status, 200);
    }
    let alice = ticket::issue(&key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let head = || call(&g, "GET", "/v1/spaces/bank:main/head", Some(&admin), None).json_body()["pos"].clone();
    let rows = |tk: &str| call(&g, "POST", "/v1/spaces/bank:main/query", Some(tk), Some(json!({"table": "accounts"}))).json_body()["rows"].clone();
    assert_eq!(rows(&alice).as_array().map(Vec::len), Some(1), "alice sees her account");
    let start = head();

    let sw = &g.policy.inner;
    sw.tickets.store(true, Ordering::SeqCst);
    for (m, path, body) in routes() {
        let r = call(&g, m, path, Some(&alice), body);
        assert_eq!((r.status, err(&r).as_str()), (503, "unavailable"), "tickets down: {m} {path}");
    }
    sw.tickets.store(false, Ordering::SeqCst);
    assert_eq!(head(), start);

    sw.decisions.store(true, Ordering::SeqCst);
    // Nobody asked before gets nothing. (Alice's row rule, made while the engine was healthy,
    // stays cached: it is a pure function of the policy and her `members` row, so it is the
    // same answer the engine would give — not a way around it.)
    let bob = ticket::issue(&key, "bob", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    assert_eq!(rows(&bob), json!([]), "decisions down: no rows");
    assert_eq!(rows(&admin), json!([]), "decisions down: not even the admin's");
    assert_eq!(rows(&alice).as_array().map(Vec::len), Some(1), "a cached rule answers as the engine did");
    let r = call(&g, "POST", "/v1/spaces/bank:main/op", Some(&alice), Some(pay("alice", "bob", 1, "down-1")));
    assert!(r.status >= 400, "decisions down: op answered {}", r.status);
    sw.decisions.store(false, Ordering::SeqCst);
    assert_eq!(head(), start);

    sw.compile.store(true, Ordering::SeqCst);
    for (m, path, body) in [("POST", "/v1/spaces/bank:main/query", json!({"table": "accounts"})), ("POST", "/v1/spaces/bank:main/op", pay("alice", "bob", 1, "down-2"))] {
        let r = call(&g, m, path, Some(&alice), Some(body));
        assert_eq!((r.status, err(&r).as_str()), (503, "unavailable"), "compile down: {path}");
        assert!(r.json_body().get("rows").is_none(), "compile down: {path} answered rows");
    }
    sw.compile.store(false, Ordering::SeqCst);
    assert_eq!(head(), start);

    // Healthy again: the same calls work.
    assert_eq!(rows(&alice).as_array().map(Vec::len), Some(1));
    assert_eq!(call(&g, "POST", "/v1/spaces/bank:main/op", Some(&alice), Some(pay("alice", "bob", 1, "up-1"))).status, 200);
}
