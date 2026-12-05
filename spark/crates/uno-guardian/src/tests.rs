// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end tests of the guardian over an in-memory store, a mock op runner (Rust closures
//! emulating the demo ops of foundation/demo) and a mock Spark upstream. M1_SPEC §8.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use biscuit_auth::KeyPair;
use serde_json::{Value, json};

use crate::store::StoreResult;
use crate::*;

// ---- demo spaces (the same files the smoke and the docs use) ----

/// As foundation/demo/assemble.py: `policy` from the .cedar file, the op's `code` from its .js.
fn assemble(json_text: &str, policy: &str, op: &str, code: &str) -> Value {
    let mut v: Value = serde_json::from_str(json_text).unwrap();
    v["policy"] = json!(policy);
    v["ops"][op]["code"] = json!(code);
    v
}

pub(super) fn tracker_space() -> Value {
    assemble(
        include_str!("../../../foundation/demo/tracker/tracker.json"),
        include_str!("../../../foundation/demo/tracker/tracker.cedar"),
        "set_status",
        include_str!("../../../foundation/demo/tracker/set_status.js"),
    )
}

pub(super) fn bank_space() -> Value {
    assemble(
        include_str!("../../../foundation/demo/bank/bank.json"),
        include_str!("../../../foundation/demo/bank/bank.cedar"),
        "transfer",
        include_str!("../../../foundation/demo/bank/transfer.js"),
    )
}

pub(super) const TRACKER_SEED: &str = include_str!("../../../foundation/demo/tracker/seed.json");
pub(super) const BANK_SEED: &str = include_str!("../../../foundation/demo/bank/seed.json");

// ---- mocks ----

/// Emulates the demo ops (and a rogue one) in Rust, recognised by their source text, with the
/// answers of the cell wrapper (`ops::wrap_js`).
#[derive(Default)]
pub(super) struct MockRunner {
    calls: AtomicUsize,
}

fn refuse(reason: &str) -> Value {
    json!({"ok": false, "error": "check_failed", "message": reason})
}

impl OpRunner for MockRunner {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(lang, "js");
        assert_eq!(code_hash, ops::spark_code_hash("js", code), "the hash the guardian sends is Spark's");
        let (args, rows, me) = (&input["args"], &input["rows"], &input["me"]);
        if code.contains("\"no_such_task\"") {
            let task = args["task"].as_str().unwrap_or_default();
            let row = &rows[format!("tasks/{task}")];
            if row.is_null() {
                return Ok(refuse("no_such_task"));
            }
            if row["assignee"] != me["id"] && me["role"] != "manager" {
                return Ok(refuse("not_assignee"));
            }
            return Ok(json!({"ok": true, "set": {format!("tasks/{task}"): {"status": args["status"]}}}));
        }
        if code.contains("\"not_your_account\"") {
            let (f, t) = (args["from"].as_str().unwrap_or_default(), args["to"].as_str().unwrap_or_default());
            let (a, b) = (&rows[format!("accounts/{f}")], &rows[format!("accounts/{t}")]);
            if a.is_null() || b.is_null() {
                return Ok(refuse("no_such_account"));
            }
            if f == t {
                return Ok(refuse("same_account"));
            }
            let Some(amt) = args["amount"].as_i64().filter(|a| *a > 0) else { return Ok(refuse("bad_amount")) };
            if a["owner"] != me["id"] {
                return Ok(refuse("not_your_account"));
            }
            return Ok(json!({"ok": true, "set": {
                format!("accounts/{f}"): {"balance": a["balance"].as_i64().unwrap() - amt},
                format!("accounts/{t}"): {"balance": b["balance"].as_i64().unwrap() + amt},
            }}));
        }
        if code.contains("NOOP") {
            return Ok(json!({"ok": true, "set": {}}));
        }
        if code.contains("EMPTYROW") {
            // Names a row it did not declare, with no fields: still a write there.
            return Ok(json!({"ok": true, "set": {"accounts/mallory": {}}}));
        }
        if code.contains("ROGUE") {
            // Writes a field it did not declare.
            return Ok(json!({"ok": true, "set": {"accounts/alice": {"owner": "mallory"}}}));
        }
        if code.contains("THROWS") {
            return Ok(json!({"ok": false, "error": "op_failed", "message": "boom"}));
        }
        if code.contains("DOWN") {
            return Err(RunError::Unavailable("spark is down".into()));
        }
        Err(RunError::Failed("unknown op".into()))
    }
}

/// Records what `/v1/run` forwarded and answers with it.
#[derive(Default)]
pub(super) struct MockUpstream {
    pub(super) last: Mutex<Option<(String, String, Value)>>,
}

impl Upstream for MockUpstream {
    /// Echoes the body; if the code says `QUERY`, it also reads accounts and tries a transfer
    /// through the loopback with the narrowed ticket, as AI-written code would.
    fn run(&self, lang: &str, code: &str, body: &[u8], loopback: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        let v: Value = serde_json::from_slice(body).map_err(|e| RunError::Failed(e.to_string()))?;
        *self.last.lock().unwrap() = Some((lang.into(), code.into(), v.clone()));
        let mut out = json!({"echo": v});
        if code.contains("QUERY") {
            let call = |path: &str, b: Value| {
                loopback(&Request {
                    method: "POST".into(),
                    path: path.into(),
                    headers: vec![("authorization".into(), format!("Bearer {}", v["ticket"].as_str().unwrap()))],
                    body: serde_json::to_vec(&b).unwrap(),
                    ..Default::default()
                })
            };
            let q = call("/v1/spaces/bank:main/query", json!({"table": "accounts"}));
            let o = call("/v1/spaces/bank:main/op", json!({"op": "transfer", "args": {"from": "alice", "to": "bob", "amount": 1}, "id": "ai-1"}));
            out["query"] = json!({"status": q.status, "body": q.json_body()});
            out["op"] = json!({"status": o.status, "body": o.json_body()});
        }
        if code.contains("TEAPOT") {
            return Ok(UpstreamReply {
                status: 418,
                content_type: None,
                headers: vec![("x-mine".into(), "1".into()), ("content-length".into(), "999".into()), ("access-control-allow-origin".into(), "evil".into())],
                body: b"short and stout".to_vec(),
            });
        }
        if code.contains("THROWS") {
            return Err(RunError::Failed("Error: boom".into()));
        }
        Ok(UpstreamReply { status: 200, content_type: Some("application/json".into()), headers: vec![], body: serde_json::to_vec(&out).unwrap() })
    }
}

pub(super) struct TestClock(pub(super) AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A store that fails every write after `budget` writes (simulates a crash mid-commit).
struct FlakyStore {
    inner: MemStore,
    budget: AtomicU64,
}

impl FlakyStore {
    fn spend(&self) -> StoreResult<()> {
        // Not atomic as a whole; the tests are single-threaded.
        let b = self.budget.load(Ordering::SeqCst);
        if b == 0 {
            return Err(StoreError("crash".into()));
        }
        self.budget.store(b - 1, Ordering::SeqCst);
        Ok(())
    }
}

impl Store for FlakyStore {
    fn get(&self, key: &str) -> StoreResult<Option<(Vec<u8>, u64)>> {
        self.inner.get(key)
    }
    fn put_if_absent(&self, key: &str, value: &[u8]) -> StoreResult<bool> {
        self.spend()?;
        self.inner.put_if_absent(key, value)
    }
    fn put(&self, key: &str, value: &[u8]) -> StoreResult<u64> {
        self.spend()?;
        self.inner.put(key, value)
    }
    fn cas(&self, key: &str, expected: u64, value: &[u8]) -> StoreResult<bool> {
        self.spend()?;
        self.inner.cas(key, expected, value)
    }
    fn delete(&self, key: &str) -> StoreResult<()> {
        self.spend()?;
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        self.inner.list(prefix)
    }
}

// ---- harness ----

pub(super) const NOW_MS: u64 = 1_792_000_000_000; // 2026-10-15
pub(super) const EXPIRES: &str = "2026-10-31T00:00:00Z";

pub(super) type G<S> = Guardian<S, MockRunner, MockUpstream, TestClock>;

pub(super) struct T<S: Store> {
    pub(super) g: G<S>,
    pub(super) key: KeyPair,
}

fn harness_with<S: Store>(store: S) -> T<S> {
    let key = KeyPair::new();
    let g = Guardian::new(
        store,
        MockRunner::default(),
        MockUpstream::default(),
        TestClock(AtomicU64::new(NOW_MS)),
        Config { root: key.public(), public_url: Some("https://fnd.example".into()) },
    );
    T { g, key }
}

pub(super) fn harness() -> T<MemStore> {
    harness_with(MemStore::new())
}

impl<S: Store> T<S> {
    pub(super) fn ticket(&self, user: &str, app: &str, space: &str, rights: &[&str]) -> String {
        ticket::issue(&self.key, user, app, &[space], rights, EXPIRES).unwrap()
    }

    pub(super) fn call(&self, method: &str, path: &str, ticket: Option<&str>, body: Option<Value>) -> Response {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
        if let Some(t) = ticket {
            headers.push(("authorization".into(), format!("Bearer {t}")));
        }
        let req = Request {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            headers,
            body: body.map(|b| serde_json::to_vec(&b).unwrap()).unwrap_or_default(),
        };
        let r = self.g.handle(&req);
        assert_eq!(r.header("access-control-allow-origin"), Some("*"), "CORS on {method} {path}");
    assert_eq!(r.header("access-control-expose-headers"), Some("x-run-console, x-uno-replay"), "CORS on {method} {path}");
        r
    }

    pub(super) fn op(&self, space: &str, ticket: &str, body: Value) -> Response {
        self.call("POST", &format!("/v1/spaces/{space}/op"), Some(ticket), Some(body))
    }

    pub(super) fn query(&self, space: &str, ticket: &str, body: Value) -> Response {
        self.call("POST", &format!("/v1/spaces/{space}/query"), Some(ticket), Some(body))
    }

    fn head(&self, space: &str, ticket: &str) -> Value {
        self.call("GET", &format!("/v1/spaces/{space}/head"), Some(ticket), None).json_body()
    }

    /// PUT a demo space and run its seed with an admin ticket.
    pub(super) fn setup(&self, space: &str, def: Value, seed: &str) -> String {
        let admin = ticket::issue(&self.key, "admin", space.split(':').next().unwrap(), &[space], &["read", "op", "admin"], EXPIRES).unwrap();
        let r = self.call("PUT", &format!("/v1/spaces/{space}"), Some(&admin), Some(def));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        for s in serde_json::from_str::<Vec<Value>>(seed).unwrap() {
            let r = self.op(space, &admin, s);
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        }
        admin
    }

    fn calls(&self) -> usize {
        self.g.runner.calls.load(Ordering::SeqCst)
    }
}

pub(super) fn err(r: &Response) -> String {
    r.json_body()["error"].as_str().unwrap_or_default().to_string()
}

fn ids(r: &Response) -> Vec<String> {
    r.json_body()["rows"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
}

// ---- tests ----

pub(super) fn pay(from: &str, to: &str, amount: i64, id: &str) -> Value {
    json!({"op": "transfer", "args": {"from": from, "to": to, "amount": amount}, "id": id})
}

#[test]
fn chain_grows_and_verifies() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    assert_eq!(t.head("bank:main", &alice)["pos"], 2, "genesis + 2 seed inserts");
    let r = t.op("bank:main", &alice, pay("alice", "bob", 2500, "pay-0001"));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json_body()["pos"], 3);
    let v = t.call("GET", "/v1/spaces/bank:main/verify", Some(&alice), None).json_body();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["pos"], 3);
    assert_eq!(v["hash"], r.json_body()["hash"]);

    let log = t.call("GET", "/v1/spaces/bank:main/log?from=0&limit=10", Some(&admin), None).json_body();
    let entries = log["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0]["op"], "genesis");
    assert_eq!(entries[0]["prev"], uno_space::GENESIS_PREV);
    assert_eq!(entries[1]["id"], "seed-alice");
    assert_eq!(entries[3]["prev"], entries[2]["hash"]);
    assert_eq!((entries[3]["by"].as_str(), entries[3]["id"].as_str()), (Some("alice"), Some("pay-0001")));
    assert_eq!(entries[3]["diff"][0], json!({"t": "accounts", "id": "alice", "set": {"balance": 7500}}));
    let log = t.call("GET", "/v1/spaces/bank:main/log?from=2&limit=1", Some(&admin), None).json_body();
    assert_eq!(log["entries"].as_array().unwrap().len(), 1);
    assert_eq!(log["entries"][0]["pos"], 2);
    // The full log is admin only.
    let r = t.call("GET", "/v1/spaces/bank:main/log", Some(&alice), None);
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    // ?mine=1 with read: alice's own entries; bob's row in her transfer is hidden by the policy.
    let read_only = t.ticket("alice", "bank", "bank:main", &["read"]);
    let mine = t.call("GET", "/v1/spaces/bank:main/log?mine=1", Some(&read_only), None).json_body();
    let e = mine["entries"].as_array().unwrap();
    assert_eq!(e.len(), 1, "{mine}");
    assert_eq!((e[0]["pos"].clone(), e[0]["by"].clone(), e[0]["hidden"].clone()), (json!(3), json!("alice"), json!(1)));
    assert_eq!(e[0]["diff"], json!([{"t": "accounts", "id": "alice", "set": {"balance": 7500}}]));
    let bob = t.ticket("bob", "bank", "bank:main", &["read"]);
    assert_eq!(t.call("GET", "/v1/spaces/bank:main/log?mine=1", Some(&bob), None).json_body()["entries"], json!([]));
    // An admin with ?mine=1 gets their own (the seed inserts), without the genesis.
    let mine = t.call("GET", "/v1/spaces/bank:main/log?mine=1", Some(&admin), None).json_body();
    assert_eq!(mine["entries"].as_array().unwrap().iter().map(|e| e["pos"].as_u64().unwrap()).collect::<Vec<_>>(), [1, 2]);

    let rows = t.query("bank:main", &alice, json!({"table": "accounts"})).json_body();
    assert_eq!(rows["rows"], json!([{"id": "alice", "owner": "alice", "balance": 7500}]));
    assert_eq!(rows["pos"], 3);
}

#[test]
fn tampered_entry_is_caught_by_verify() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read"]);
    let k = engine::k_entry("bank:main", 1);
    let (b, _) = t.g.store.get(&k).unwrap().unwrap();
    let forged = String::from_utf8(b).unwrap().replace("10000", "99999999");
    t.g.store.tamper(&k, forged.as_bytes());
    let v = t.call("GET", "/v1/spaces/bank:main/verify", Some(&alice), None).json_body();
    assert_eq!((v["ok"].clone(), v["error"].clone(), v["pos"].clone()), (json!(false), json!("chain_broken"), json!(1)), "{v}");

    // A row changed behind the journal's back is caught too.
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    t.g.store.tamper(&engine::k_row("bank:main", "accounts", "bob"), br#"{"balance":9999,"owner":"bob"}"#);
    let alice = t.ticket("alice", "bank", "bank:main", &["read"]);
    let v = t.call("GET", "/v1/spaces/bank:main/verify", Some(&alice), None).json_body();
    assert_eq!(v["error"], "rows_mismatch", "{v}");
}

#[test]
fn retry_with_same_id_gives_same_answer_once() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let a = t.op("bank:main", &alice, pay("alice", "bob", 1000, "tx-7"));
    let calls = t.calls();
    let b = t.op("bank:main", &alice, pay("alice", "bob", 1000, "tx-7"));
    assert_eq!(a.status, 200);
    assert_eq!(a.json_body(), b.json_body());
    assert_eq!(b.header("x-uno-replay"), Some("1"));
    assert_eq!(t.calls(), calls, "the op is not run again");
    let rows = t.query("bank:main", &alice, json!({"table": "accounts"})).json_body();
    assert_eq!(rows["rows"][0]["balance"], 9000, "money moved once");

    // Same id, other args → id_reused; another user with the same id → id_reused too.
    let r = t.op("bank:main", &alice, pay("alice", "bob", 1001, "tx-7"));
    assert_eq!((r.status, err(&r).as_str()), (409, "id_reused"));
    let bob = t.ticket("bob", "bank", "bank:main", &["read", "op"]);
    let r = t.op("bank:main", &bob, pay("bob", "alice", 1, "tx-7"));
    assert_eq!((r.status, err(&r).as_str()), (409, "id_reused"));
    // The id is required, 1-128 characters, any of them.
    let r = t.op("bank:main", &alice, json!({"op": "transfer", "args": {"from": "alice", "to": "bob", "amount": 1}}));
    assert_eq!((r.status, err(&r).as_str()), (400, "bad_request"));
    assert_eq!(t.op("bank:main", &alice, pay("alice", "bob", 1, &"x".repeat(129))).status, 400);
    assert_eq!(t.op("bank:main", &alice, pay("alice", "bob", 1, "über/../ü ?")).status, 200);
}

#[test]
fn conditional_write() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let pos = t.head("bank:main", &alice)["pos"].as_u64().unwrap();
    let mv = |id: &str, at: u64| json!({"op": "transfer", "args": {"from": "alice", "to": "bob", "amount": 1}, "id": id, "if": {"pos": at}});
    let r = t.op("bank:main", &alice, mv("c-1", pos + 5));
    assert_eq!((r.status, err(&r).as_str()), (409, "conflict"));
    assert_eq!(r.json_body()["pos"], pos);
    let r = t.op("bank:main", &alice, mv("c-2", pos));
    assert_eq!(r.status, 200);
    assert_eq!(r.json_body()["pos"], pos + 1);
}

#[test]
fn invariant_refuses_and_journal_is_unchanged() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let before = t.head("bank:main", &alice);
    let r = t.op("bank:main", &alice, pay("alice", "bob", 999999, "pay-0002"));
    assert_eq!((r.status, err(&r).as_str()), (422, "invariant_failed"));
    assert_eq!(r.json_body()["message"], "accounts/alice: balance >= 0");
    assert_eq!(t.head("bank:main", &alice), before);
    // The id was not used up: a valid call with it goes through.
    let r = t.op("bank:main", &alice, pay("alice", "bob", 999999, "pay-0002"));
    assert_eq!(r.status, 422);
    assert_eq!(t.op("bank:main", &alice, json!({"op": "transfer", "args": {"from": "alice", "to": "bob", "amount": 1}, "id": "pay-0002"})).status, 200);

    // Tracker: a status outside the list.
    t.setup("tracker:acme", tracker_space(), TRACKER_SEED);
    let alice = t.ticket("alice", "tracker", "tracker:acme", &["read", "op"]);
    let r = t.op("tracker:acme", &alice, json!({"op": "set_status", "args": {"task": "T-1", "status": "lost"}, "id": "alice-T-1-lost-1"}));
    assert_eq!((r.status, err(&r).as_str()), (422, "invariant_failed"));
    assert_eq!(r.json_body()["message"], r#"tasks/T-1: status in ["todo","doing","done"]"#);
    // required, on the builtin insert.
    let r = t.op("tracker:acme", &alice, json!({"op": "insert", "args": {"table": "tasks", "id": "T-9", "row": {"title": "x", "status": "todo"}}, "id": "i9"}));
    assert_eq!((r.status, err(&r).as_str(), r.json_body()["message"].as_str()), (422, "invariant_failed", Some("tasks/T-9: required project")));
}

#[test]
fn op_writing_outside_its_declaration_is_refused() {
    let t = harness();
    let mut def = bank_space();
    for (name, code) in [("rogue", "// ROGUE"), ("emptyrow", "// EMPTYROW"), ("throws", "// THROWS"), ("down", "// DOWN")] {
        def["ops"][name] = json!({"reads": ["accounts/{from}"], "writes": ["accounts/{from}.balance"], "lang": "js",
            "code": format!("{code}\nexport function apply({{args}}) {{ return {{}}; }}")});
        def["policy"] = json!(format!("{}\npermit(principal, action == Action::\"op:{name}\", resource);", def["policy"].as_str().unwrap()));
    }
    t.setup("bank:main", def, BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let before = t.head("bank:main", &alice);
    let r = t.op("bank:main", &alice, json!({"op": "rogue", "args": {"from": "alice"}, "id": "r1"}));
    assert_eq!((r.status, err(&r).as_str()), (422, "outside_writes"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json_body()["message"], "accounts/alice.owner is not in the op's writes");
    // Regression: a row with no fields used to slip past the per-field check and be created.
    let r = t.op("bank:main", &alice, json!({"op": "emptyrow", "args": {"from": "alice"}, "id": "r1e"}));
    assert_eq!((r.status, err(&r).as_str()), (422, "outside_writes"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(t.g.row("bank:main", "accounts", "mallory").unwrap(), None);
    let r = t.op("bank:main", &alice, json!({"op": "throws", "args": {"from": "alice"}, "id": "r2"}));
    assert_eq!((r.status, err(&r).as_str(), r.json_body()["message"].as_str()), (422, "op_failed", Some("boom")));
    let r = t.op("bank:main", &alice, json!({"op": "down", "args": {"from": "alice"}, "id": "r3"}));
    assert_eq!((r.status, err(&r).as_str()), (503, "unavailable"));
    let r = t.op("bank:main", &alice, json!({"op": "rogue", "args": {}, "id": "r4"}));
    assert_eq!((r.status, err(&r).as_str()), (400, "bad_request"), "a {{arg}} of reads is missing");
    assert_eq!(t.head("bank:main", &alice), before);
}

/// Regression (props): an op named like a schema entry (`genesis`, `schema`) had its args written
/// to the space's `meta` on commit — anyone with `right("op")` could replace the policy.
#[test]
fn ops_cannot_take_the_names_of_schema_entries() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    for name in engine::SCHEMA_OPS {
        let mut def = bank_space();
        def["ops"][name] = json!({"reads": ["accounts/alice"], "writes": [], "lang": "js", "code": "// NOOP"});
        def["policy"] = json!(format!("{}\npermit(principal, action == Action::\"op:{name}\", resource);", def["policy"].as_str().unwrap()));
        let r = t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(def.clone()));
        assert_eq!((r.status, err(&r).as_str()), (400, "bad_request"), "{name}: {}", String::from_utf8_lossy(&r.body));
        // A meta stored before this check: the op is refused, the meta stays.
        let mut meta = t.g.meta("bank:main").unwrap().unwrap();
        let mut op: ops::OpDef = serde_json::from_value(def["ops"][name].clone()).unwrap();
        op.cell = ops::wrap_js(&op.code);
        op.code_hash = ops::spark_code_hash("js", &op.cell);
        meta.ops.insert(name.to_string(), op);
        meta.policy = def["policy"].as_str().unwrap().to_string();
        t.g.store.tamper(&engine::k_meta("bank:main"), &serde_json::to_vec(&meta).unwrap());
        let takeover = json!({"tables": {"accounts": {}}, "policy": "permit(principal, action, resource);", "ops": {}});
        let r = t.op("bank:main", &alice, json!({"op": name, "args": takeover, "id": format!("take-{name}")}));
        assert_eq!((r.status, err(&r).as_str()), (400, "bad_request"), "{name}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(t.g.meta("bank:main").unwrap().unwrap(), meta, "{name}: the meta changed");
    }
    // Bob's account stays hidden from Alice.
    assert_eq!(ids(&t.query("bank:main", &alice, json!({"table": "accounts"}))), vec!["alice"]);
}

#[test]
fn cedar_filters_rows_and_ops() {
    let t = harness();
    t.setup("tracker:acme", tracker_space(), TRACKER_SEED);
    let alice = t.ticket("alice", "tracker", "tracker:acme", &["read", "op"]);
    let bob = t.ticket("bob", "tracker", "tracker:acme", &["read", "op"]);
    let carol = t.ticket("carol", "tracker", "tracker:acme", &["read", "op"]);
    assert_eq!(ids(&t.query("tracker:acme", &alice, json!({"table": "tasks"}))), ["T-1", "T-2", "T-3"]);
    assert_eq!(ids(&t.query("tracker:acme", &bob, json!({"table": "tasks"}))), ["T-1", "T-2"], "bob sees only P1");
    assert!(ids(&t.query("tracker:acme", &carol, json!({"table": "tasks"}))).is_empty(), "not a member");
    assert_eq!(ids(&t.query("tracker:acme", &bob, json!({"table": "members"}))), ["alice", "bob"]);
    // where / order / limit (after the policy).
    let q = |b: Value| ids(&t.query("tracker:acme", &alice, b));
    assert_eq!(q(json!({"table": "tasks", "where": {"project": "P1"}})), ["T-1", "T-2"]);
    assert_eq!(q(json!({"table": "tasks", "where": {"status": {"ne": "todo"}}})), ["T-2"]);
    assert_eq!(q(json!({"table": "tasks", "where": {"status": {"in": ["doing", "done"]}}})), ["T-2"]);
    assert_eq!(q(json!({"table": "tasks", "where": {"title": {"gte": "P"}}, "order": ["-title"]})), ["T-2", "T-3"]);
    assert_eq!(q(json!({"table": "tasks", "where": {"nope": {"ne": 1}}})), ["T-1", "T-2", "T-3"], "missing field matches ne");
    assert!(q(json!({"table": "tasks", "where": {"nope": 1}})).is_empty());
    assert_eq!(q(json!({"table": "tasks", "order": ["-project", "id"], "limit": 2})), ["T-3", "T-1"]);
    assert_eq!(err(&t.query("tracker:acme", &alice, json!({"table": "tasks", "where": {"x": {"like": 1}}}))), "bad_request");
    assert_eq!(err(&t.query("tracker:acme", &alice, json!({"table": "nope"}))), "unknown_table");

    // set_status: assignee yes, someone else's task no, manager yes.
    let r = t.op("tracker:acme", &bob, json!({"op": "set_status", "args": {"task": "T-1", "status": "done"}, "id": "bob-T-1-done-1"}));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = t.op("tracker:acme", &bob, json!({"op": "set_status", "args": {"task": "T-2", "status": "done"}, "id": "bob-T-2-done-1"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"));
    let r = t.op("tracker:acme", &alice, json!({"op": "set_status", "args": {"task": "T-1", "status": "doing"}, "id": "s3"}));
    assert_eq!(r.status, 200);
    // The cell's refusal comes back as check_failed with check's string.
    let r = t.op("tracker:acme", &alice, json!({"op": "set_status", "args": {"task": "T-404", "status": "done"}, "id": "s4"}));
    assert_eq!((r.status, err(&r).as_str(), r.json_body()["message"].as_str()), (422, "check_failed", Some("no_such_task")));
    // Bob's ticket on Alice's account.
    t.setup("bank:main", bank_space(), BANK_SEED);
    let bob_bank = t.ticket("bob", "bank", "bank:main", &["read", "op"]);
    let r = t.op("bank:main", &bob_bank, pay("alice", "bob", 100, "steal-0001"));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"));
    assert_eq!(ids(&t.query("bank:main", &bob_bank, json!({"table": "accounts"}))), ["bob"]);
    let r = t.op("tracker:acme", &bob, json!({"op": "nope", "args": {}, "id": "n"}));
    assert_eq!((r.status, err(&r).as_str()), (404, "unknown_op"));
}

#[test]
fn builtins_follow_policy_only() {
    let t = harness();
    t.setup("tracker:acme", tracker_space(), TRACKER_SEED);
    let alice = t.ticket("alice", "tracker", "tracker:acme", &["read", "op"]);
    let bob = t.ticket("bob", "tracker", "tracker:acme", &["read", "op"]);
    let row = json!({"title": "Ship it", "project": "P1", "assignee": "bob", "status": "todo"});
    let ins = |tk: &str, id: &str| t.op("tracker:acme", tk, json!({"op": "insert", "args": {"table": "tasks", "id": "T-4", "row": row}, "id": id}));
    let r = ins(&bob, "b-new-T-4");
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"));
    assert_eq!(ins(&alice, "alice-new-T-4").status, 200, "manager inserts");
    let r = ins(&alice, "alice-new-T-4-again");
    assert_eq!((r.status, err(&r).as_str()), (409, "exists"));
    let up = |tk: &str, id: &str, task: &str| t.op("tracker:acme", tk, json!({"op": "update", "args": {"table": "tasks", "id": task, "set": {"title": "Renamed"}}, "id": id}));
    assert_eq!(err(&up(&bob, "u1", "T-4")), "denied_by_policy");
    assert_eq!(up(&alice, "u2", "T-4").status, 200);
    let r = up(&alice, "u3", "T-404");
    assert_eq!((r.status, err(&r).as_str()), (404, "not_found"));
    // Whoever the policy refuses learns nothing about the row: not `409 exists` for a row that
    // is there, not `404 not_found` for one that is not — `403` both ways (the policy is asked
    // first, with a resource of only `table` and `id` when the row is missing).
    let r = t.op("tracker:acme", &bob, json!({"op": "insert", "args": {"table": "tasks", "id": "T-1", "row": row}, "id": "b-ins-T-1"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"), "insert over an existing row: no 409 for bob");
    let r = up(&bob, "b-up-404", "T-404");
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"), "update of a missing row: no 404 for bob");
    let r = t.op("tracker:acme", &bob, json!({"op": "delete", "args": {"table": "tasks", "id": "T-404"}, "id": "b-del-404"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"), "delete of a missing row: no 404 for bob");
    let r = t.op("tracker:acme", &alice, json!({"op": "delete", "args": {"table": "tasks", "id": "T-404"}, "id": "a-del-404"}));
    assert_eq!((r.status, err(&r).as_str()), (404, "not_found"), "the manager may: 404 is honest");
    let r = t.op("tracker:acme", &alice, json!({"op": "insert", "args": {"table": "nope", "id": "x", "row": {}}, "id": "u4"}));
    assert_eq!((r.status, err(&r).as_str()), (404, "unknown_table"));
    assert_eq!(t.op("tracker:acme", &alice, json!({"op": "delete", "args": {"table": "tasks", "id": "T-4"}, "id": "d1"})).status, 200);
    assert_eq!(ids(&t.query("tracker:acme", &alice, json!({"table": "tasks"}))), ["T-1", "T-2", "T-3"]);
    assert_eq!(t.call("GET", "/v1/spaces/tracker:acme/verify", Some(&alice), None).json_body()["ok"], true);

    // The admin right does not skip the policy: without a rule for them, admin cannot insert.
    let mut def = tracker_space();
    def["policy"] = json!(def["policy"].as_str().unwrap().replace("permit(principal == User::\"admin\", action, resource);", ""));
    let admin = t.ticket("admin", "tracker", "tracker:acme", &["read", "op", "admin"]);
    assert_eq!(t.call("PUT", "/v1/spaces/tracker:acme", Some(&admin), Some(def)).status, 200);
    let r = t.op("tracker:acme", &admin, json!({"op": "insert", "args": {"table": "tasks", "id": "T-5", "row": row}, "id": "a5"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"));
    assert!(ids(&t.query("tracker:acme", &admin, json!({"table": "tasks"}))).is_empty());
}

#[test]
fn tickets_foreign_expired_narrowed() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let other = KeyPair::new();
    let foreign = ticket::issue(&other, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let r = t.query("bank:main", &foreign, json!({"table": "accounts"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let r = t.call("POST", "/v1/spaces/bank:main/query", None, Some(json!({"table": "accounts"})));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let old = ticket::issue(&t.key, "alice", "bank", &["bank:main"], &["read"], "2026-10-01T00:00:00Z").unwrap();
    let r = t.query("bank:main", &old, json!({"table": "accounts"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_expired"));
    let tracker = t.ticket("alice", "tracker", "tracker:acme", &["read", "op"]);
    let r = t.query("bank:main", &tracker, json!({"table": "accounts"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "wrong_space"));
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let ro = ticket::attenuate(&alice, &t.key.public(), true, None).unwrap();
    assert_eq!(t.query("bank:main", &ro, json!({"table": "accounts"})).status, 200);
    let r = t.op("bank:main", &ro, pay("alice", "bob", 1, "ro-1"));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let read_only_right = t.ticket("alice", "bank", "bank:main", &["read"]);
    let r = t.op("bank:main", &read_only_right, pay("alice", "bob", 1, "ro-2"));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    assert!(r.json_body()["message"].as_str().unwrap().contains("right(\"op\")"));
    // Only admin tickets define spaces.
    let r = t.call("PUT", "/v1/spaces/bank:main", Some(&alice), Some(bank_space()));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let w = t.call("GET", "/v1/whoami", Some(&ro), None).json_body();
    assert_eq!(
        w,
        json!({"user": "alice", "app": "bank", "space": "bank:main", "spaces": ["bank:main"], "rights": ["op", "read"],
               "expires": EXPIRES, "effective": {"read_only": true, "expires": EXPIRES}, "blocks": 2})
    );
    let one = ticket::issue(&t.key, "alice", "bank", &["*"], &["read"], EXPIRES).unwrap();
    let token = biscuit_auth::Biscuit::from_base64(&one, t.key.public()).unwrap();
    let one = token.append(biscuit_auth::BlockBuilder::new().code("check if req_space(\"bank:main\");").unwrap()).unwrap().to_base64().unwrap();
    let w = t.call("GET", "/v1/whoami", Some(&one), None).json_body();
    assert_eq!((w["space"].clone(), w["effective"]["spaces"].clone()), (json!("*"), json!(["bank:main"])));
    let r = t.call("GET", "/v1/whoami", Some(&old), None);
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_expired"));
}

#[test]
fn half_done_commit_rolls_forward() {
    // A transfer writes: entry, row alice, row bob, id record, head. Crash after each prefix.
    for budget in 1..5u64 {
        let t = harness_with(FlakyStore { inner: MemStore::new(), budget: AtomicU64::new(u64::MAX) });
        t.setup("bank:main", bank_space(), BANK_SEED);
        let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
        let h0 = t.head("bank:main", &alice)["pos"].as_u64().unwrap();
        t.g.store.budget.store(budget, Ordering::SeqCst);
        let r = t.op("bank:main", &alice, pay("alice", "bob", 1000, "tx"));
        assert_eq!((r.status, err(&r).as_str()), (503, "unavailable"), "budget {budget}");
        t.g.store.budget.store(u64::MAX, Ordering::SeqCst);
        // The entry was written (budget >= 1): any next request finishes it.
        let rows = t.query("bank:main", &alice, json!({"table": "accounts"})).json_body();
        assert_eq!(rows["rows"][0]["balance"], 9000, "budget {budget}: {rows}");
        assert_eq!(rows["pos"], h0 + 1);
        // The retry of the crashed request is answered from the finished commit.
        let calls = t.calls();
        let r = t.op("bank:main", &alice, pay("alice", "bob", 1000, "tx"));
        assert_eq!(r.status, 200);
        assert_eq!(r.json_body()["pos"], h0 + 1);
        assert_eq!(t.calls(), calls);
        assert_eq!(t.call("GET", "/v1/spaces/bank:main/verify", Some(&alice), None).json_body()["ok"], true);
    }
    // Crash before the entry is written: nothing happened.
    let t = harness_with(FlakyStore { inner: MemStore::new(), budget: AtomicU64::new(u64::MAX) });
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    t.g.store.budget.store(0, Ordering::SeqCst);
    assert_eq!(t.op("bank:main", &alice, pay("alice", "bob", 1000, "tx")).status, 503);
    t.g.store.budget.store(u64::MAX, Ordering::SeqCst);
    let rows = t.query("bank:main", &alice, json!({"table": "accounts"})).json_body();
    assert_eq!(rows["rows"][0]["balance"], 10000);
}

#[test]
fn run_forwards_a_read_only_ticket() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let code = "// QUERY\nexport default { async fetch(r) { return new Response('x'); } }";
    let r = t.call("POST", "/v1/run", Some(&alice), Some(json!({"lang": "js", "code": code, "input": {"q": "my balance?"}})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let (lang, sent_code, body) = t.g.upstream.last.lock().unwrap().clone().unwrap();
    assert_eq!((lang.as_str(), sent_code.as_str()), ("js", code));
    assert_eq!(body["input"], json!({"q": "my balance?"}));
    assert_eq!(body["api"], "https://fnd.example/v1");
    let out = r.json_body();
    assert_eq!(out["echo"], body);
    // In-process calls from the code: the read works, the write is refused by the ticket.
    assert_eq!(out["query"]["status"], 200, "{out}");
    assert_eq!(out["query"]["body"]["rows"][0]["id"], "alice");
    assert_eq!((out["op"]["status"].clone(), out["op"]["body"]["error"].clone()), (json!(403), json!("ticket_invalid")));
    let narrowed = body["ticket"].as_str().unwrap().to_string();
    assert_eq!(t.query("bank:main", &narrowed, json!({"table": "accounts"})).status, 200);
    t.g.clock.0.fetch_add(61_000, Ordering::SeqCst);
    let r = t.query("bank:main", &narrowed, json!({"table": "accounts"}));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_expired"));
    assert_eq!(t.query("bank:main", &alice, json!({"table": "accounts"})).status, 200, "the original lives on");
    let r = t.call("POST", "/v1/run", None, Some(json!({"lang": "js", "code": code})));
    assert_eq!(r.status, 403);
    // A ticket for every space narrowed with req_space runs; its code reads that space only.
    let star = ticket::issue(&t.key, "alice", "bank", &["*"], &["read"], EXPIRES).unwrap();
    let narrow = |s: &str| {
        let tk = biscuit_auth::Biscuit::from_base64(&star, t.key.public()).unwrap();
        tk.append(biscuit_auth::BlockBuilder::new().code(format!("check if req_space(\"{s}\");").as_str()).unwrap()).unwrap().to_base64().unwrap()
    };
    let r = t.call("POST", "/v1/run", Some(&narrow("bank:main")), Some(json!({"lang": "js", "code": code})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json_body()["query"]["status"], 200, "{}", r.json_body());
    let r = t.call("POST", "/v1/run", Some(&narrow("tracker:acme")), Some(json!({"lang": "js", "code": code})));
    assert_eq!(r.status, 200);
    assert_eq!((r.json_body()["query"]["status"].clone(), r.json_body()["query"]["body"]["error"].clone()), (json!(403), json!("ticket_invalid")));
    let ro = t.ticket("alice", "bank", "bank:main", &["op"]);
    let r = t.call("POST", "/v1/run", Some(&ro), Some(json!({"lang": "js", "code": code})));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "no read right");
    // The function's answer passes as is, whatever the status; the guardian keeps CORS.
    let r = t.call("POST", "/v1/run", Some(&alice), Some(json!({"lang": "js", "code": "// TEAPOT"})));
    assert_eq!((r.status, r.body.as_slice()), (418, b"short and stout".as_slice()));
    assert_eq!(r.header("x-mine"), Some("1"));
    assert_eq!(r.header("content-type"), Some("text/plain;charset=UTF-8"));
    assert_eq!(r.header("content-length"), None);
    assert_eq!(r.headers.iter().filter(|(k, _)| k == "access-control-allow-origin").map(|(_, v)| v.as_str()).collect::<Vec<_>>(), ["*"]);
    let r = t.call("POST", "/v1/run", Some(&alice), Some(json!({"lang": "js", "code": "// THROWS"})));
    assert_eq!((r.status, err(&r).as_str(), r.json_body()["message"].as_str()), (422, "op_failed", Some("Error: boom")));
}

#[test]
fn cors_routes_and_errors() {
    let t = harness();
    let r = t.call("OPTIONS", "/v1/spaces/bank:main/op", None, None);
    assert_eq!(r.status, 204);
    assert_eq!(r.header("access-control-allow-headers"), Some("authorization, content-type"));
    assert!(r.header("access-control-allow-methods").unwrap().contains("PUT"));
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let r = t.query("bank:main", &alice, json!({"table": "accounts"}));
    assert_eq!((r.status, err(&r).as_str()), (404, "unknown_space"));
    assert_eq!(t.call("GET", "/v1/nope", None, None).status, 404);
    assert_eq!(t.call("GET", "/v1/spaces/bank:main/op", Some(&alice), None).status, 405);
    assert_eq!(err(&t.call("GET", "/v1/spaces/BAD/head", Some(&alice), None)), "bad_request");
    // Percent-encoded space ids work.
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    assert_eq!(t.call("GET", "/v1/spaces/bank%3Amain/head", Some(&alice), None).json_body()["pos"], 2);
    let mut big = Request { method: "POST".into(), path: "/v1/spaces/bank:main/op".into(), ..Default::default() };
    big.body = vec![b' '; api::MAX_BODY + 1];
    assert_eq!(t.g.handle(&big).status, 413);
    let r = t.call("POST", "/v1/spaces/bank:main/op", Some(&alice), None);
    assert_eq!(err(&r), "bad_request");
    let mut raw = Request { method: "POST".into(), path: "/v1/spaces/bank:main/op".into(), ..Default::default() };
    raw.headers.push(("authorization".into(), format!("Bearer {alice}")));
    raw.body = b"{not json".to_vec();
    assert_eq!(t.g.handle(&raw).json_body()["error"], "bad_request");
    // Bad definitions are refused before anything is written.
    for (bad, code) in [
        (json!({"tables": {"a": {"invariants": ["x ~ 1"]}}}), "bad_invariant"),
        (json!({"policy": "permit("}), "bad_policy"),
        (json!({"ops": {"insert": {"reads": ["a/{x}"], "lang": "js", "code": ""}}}), "bad_request"),
        (json!({"ops": {"o": {"reads": ["a/{x}"], "lang": "python", "code": ""}}}), "bad_request"),
        (json!({"tablez": {}}), "bad_request"),
        (json!({"tables": {"a/b": {}}}), "bad_request"),
    ] {
        let r = t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(bad));
        assert_eq!((r.status, err(&r).as_str()), (400, code));
    }
    assert_eq!(t.call("GET", "/v1/spaces/bank:main/head", Some(&alice), None).json_body()["pos"], 2);
}

#[test]
fn schema_update_is_journaled_and_store_replays() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    let mut def = bank_space();
    def["tables"]["accounts"]["invariants"] = json!(["balance >= 1000", "required owner"]);
    let r = t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(def));
    assert_eq!(r.status, 200);
    assert_eq!(r.json_body()["pos"], 3);
    let h = r.json_body()["ops"]["transfer"].as_str().unwrap().to_string();
    assert!(h.starts_with("sha256:"));
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let r = t.op("bank:main", &alice, pay("alice", "bob", 9500, "p"));
    assert_eq!(err(&r), "invariant_failed", "new invariant in force");
    let log = t.call("GET", "/v1/spaces/bank:main/log?from=3", Some(&admin), None).json_body();
    assert_eq!(log["entries"][0]["op"], "schema");
    assert_eq!(log["entries"][0]["args"]["ops"]["transfer"]["code_hash"], h);

    // A store rebuilt from the logged writes answers the same.
    let writes = std::sync::Arc::new(Mutex::new(Vec::new()));
    let w2 = writes.clone();
    let t1 = harness_with(MemStore::with_log(move |w| {
        w2.lock().unwrap().push(w.clone());
        Ok(())
    }));
    t1.setup("tracker:acme", tracker_space(), TRACKER_SEED);
    let replayed = MemStore::new();
    for w in writes.lock().unwrap().iter() {
        replayed.replay(w);
    }
    let key = KeyPair::from(&t1.key.private());
    let t2 = T {
        g: Guardian::new(replayed, MockRunner::default(), MockUpstream::default(), TestClock(AtomicU64::new(NOW_MS)), Config { root: key.public(), public_url: None }),
        key,
    };
    let bob = t2.ticket("bob", "tracker", "tracker:acme", &["read"]);
    assert_eq!(ids(&t2.query("tracker:acme", &bob, json!({"table": "tasks"}))), ["T-1", "T-2"]);
    assert_eq!(t2.call("GET", "/v1/spaces/tracker:acme/verify", Some(&bob), None).json_body()["ok"], true);
}

#[test]
fn parallel_requests_to_one_space_serialise() {
    let t = harness();
    t.setup("bank:main", bank_space(), BANK_SEED);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    std::thread::scope(|s| {
        for i in 0..8 {
            let (t, alice) = (&t, &alice);
            s.spawn(move || assert_eq!(t.op("bank:main", alice, pay("alice", "bob", 10, &format!("par-{i}"))).status, 200));
        }
    });
    let rows = t.query("bank:main", &alice, json!({"table": "accounts"})).json_body();
    assert_eq!(rows["rows"][0]["balance"], 10000 - 80);
    assert_eq!(rows["pos"], 2 + 8);
}

// ---- space.* calls of cells (service.rs): ceiling ∩ the user's ticket, or a service ticket ----

const SVC_TOKEN: &str = "gw-service-token-0123456789abcdef-0123456789";

/// A definition with its owning account (`PUT /v1/spaces/{space}` with an admin ticket).
pub(super) fn owned(mut def: Value, account: u64) -> Value {
    def["owner"] = json!(account);
    def
}

impl<S: Store> T<S> {
    fn internal_cfg(&self, mint: bool) -> crate::internal::InternalConfig {
        let key = mint.then(|| KeyPair::from(&self.key.private()));
        crate::internal::InternalConfig::new(SVC_TOKEN, crate::kv::KvLimits::default(), key).unwrap()
    }

    /// A `space.*` call as the gateway makes it.
    #[allow(clippy::too_many_arguments)]
    fn cell_call(&self, cfg: &crate::internal::InternalConfig, account: u64, app: &str, ceiling: &str, user: Option<&str>, space: &str, action: &str, body: Option<Value>) -> Response {
        let mut headers = vec![
            ("authorization".to_string(), format!("Bearer {SVC_TOKEN}")),
            ("x-uno-account".into(), account.to_string()),
            ("x-uno-app".into(), app.into()),
            ("x-uno-invocation".into(), "inv-1".into()),
            ("x-uno-ceiling".into(), ceiling.into()),
        ];
        if let Some(u) = user {
            headers.push(("x-uno-ticket".into(), u.into()));
        }
        let method = if action == "head" { "GET" } else { "POST" };
        let req = Request {
            method: method.into(),
            path: format!("/internal/space/{space}/{action}"),
            query: String::new(),
            headers,
            body: body.map(|b| serde_json::to_vec(&b).unwrap()).unwrap_or_default(),
        };
        self.g.handle_internal(&req, cfg)
    }
}

#[test]
fn a_cell_reads_and_writes_a_space_with_the_users_ticket_within_the_ceiling() {
    let t = harness();
    t.setup("bank:main", owned(bank_space(), 7), BANK_SEED);
    let cfg = t.internal_cfg(true);
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    let ceiling = "read:bank:main, op:bank/transfer";
    // The policy sees alice: her account only.
    let r = t.cell_call(&cfg, 7, "wallet", ceiling, Some(&alice), "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(ids(&r), vec!["alice"]);
    assert!(r.header("access-control-allow-origin").is_none(), "no CORS for a cell");
    let r = t.cell_call(&cfg, 7, "wallet", ceiling, Some(&alice), "bank:main", "op", Some(pay("alice", "bob", 100, "w-1")));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let pos = r.json_body()["pos"].as_u64().unwrap();
    assert_eq!(t.g.entry("bank:main", pos).unwrap().unwrap().by, "alice", "the journal says who: the user");
    let h = t.cell_call(&cfg, 7, "wallet", ceiling, Some(&alice), "bank:main", "head", None);
    assert_eq!(h.json_body()["pos"].as_u64(), Some(pos));
    // Retried by the cell with the same id: answered once.
    let r = t.cell_call(&cfg, 7, "wallet", ceiling, Some(&alice), "bank:main", "op", Some(pay("alice", "bob", 100, "w-1")));
    assert_eq!((r.status, r.header("x-uno-replay")), (200, Some("1")));

    // The ceiling cuts the user's rights: a read-only function cannot move alice's money.
    let r = t.cell_call(&cfg, 7, "wallet", "read:bank", Some(&alice), "bank:main", "op", Some(pay("alice", "bob", 1, "w-2")));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    assert!(r.json_body()["message"].as_str().unwrap().contains("op:bank/transfer"), "{}", String::from_utf8_lossy(&r.body));
    let r = t.cell_call(&cfg, 7, "wallet", "op:bank/transfer", Some(&alice), "shop:main", "query", Some(json!({"table": "x"})));
    assert_eq!(r.status, 403, "another space is outside the ceiling");
    let r = t.cell_call(&cfg, 7, "wallet", "", Some(&alice), "bank:main", "head", None);
    assert_eq!(r.status, 403, "no ticket line in the manifest: no space at all");
    // …and the user's ticket cuts the ceiling: bob's ticket cannot move alice's money.
    let bob = t.ticket("bob", "bank", "bank:main", &["read", "op"]);
    let r = t.cell_call(&cfg, 7, "wallet", ceiling, Some(&bob), "bank:main", "op", Some(pay("alice", "bob", 1, "w-3")));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"));
    assert_eq!(t.head("bank:main", &alice)["pos"].as_u64(), Some(pos), "nothing written by the refusals");
}

#[test]
fn a_cell_without_a_users_ticket_gets_a_service_ticket_for_one_call() {
    let t = harness();
    let admin = t.setup("bank:main", owned(bank_space(), 7), BANK_SEED);
    let cfg = t.internal_cfg(true);
    let ceiling = "read:bank:main, op:bank/transfer";
    // The service principal is fn:<account>:<app>; the policy does not name it yet: nothing seen.
    let r = t.cell_call(&cfg, 7, "payroll", ceiling, None, "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!(r.status, 200);
    assert!(ids(&r).is_empty());
    let r = t.cell_call(&cfg, 7, "payroll", ceiling, None, "bank:main", "op", Some(pay("alice", "bob", 1, "p-1")));
    assert_eq!((r.status, err(&r).as_str()), (403, "denied_by_policy"));
    // The space's owner lets that one function read every account (a redefinition that names no
    // owner keeps the recorded one).
    let mut def = bank_space();
    def["policy"] = json!(format!("{}\npermit(principal == User::\"fn:7:payroll\", action == Action::\"read\", resource);", def["policy"].as_str().unwrap()));
    assert_eq!(t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(def)).status, 200);
    let r = t.cell_call(&cfg, 7, "payroll", ceiling, None, "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!(ids(&r), vec!["alice", "bob"]);
    assert_eq!(t.g.meta("bank:main").unwrap().unwrap().owner, Some(7));
    // A function of the same name in another account is someone else — and the space is not its
    // account's: refused before the policy is asked.
    let r = t.cell_call(&cfg, 8, "payroll", ceiling, None, "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    // Something in Authorization that is not a ticket of ours (an app's JWT) is not a user: the
    // service ticket again. A Biscuit of another key is refused, not ignored.
    let r = t.cell_call(&cfg, 7, "payroll", ceiling, Some("eyJhbGciOiJIUzI1NiJ9.e30.x"), "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!(ids(&r), vec!["alice", "bob"]);
    let foreign = ticket::issue(&KeyPair::new(), "alice", "bank", &["bank:main"], &["read"], EXPIRES).unwrap();
    let r = t.cell_call(&cfg, 7, "payroll", ceiling, Some(&foreign), "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    // A guardian without the root key mints nothing.
    let cfg2 = t.internal_cfg(false);
    let r = t.cell_call(&cfg2, 7, "payroll", ceiling, None, "bank:main", "head", None);
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    // Only the gateway's token opens the entry.
    let req = Request { method: "GET".into(), path: "/internal/space/bank:main/head".into(), headers: vec![("authorization".into(), "Bearer nope".into())], ..Default::default() };
    assert_eq!(t.g.handle_internal(&req, &cfg).status, 401);
}

#[test]
fn a_kv_space_takes_its_builtins_through_op_and_only_its_account_through_cells() {
    let t = harness();
    let owner = t.ticket("owner", "kv", "kv:7", &["read", "op"]);
    let put = |id: &str, v: &str| t.op("kv:7", &owner, json!({"op": "put", "args": {"ns": "default", "key": "greeting", "value": v}, "id": id}));
    let r = put("k-1", "hi");
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v1 = r.json_body()["version"].as_u64().unwrap();
    assert_eq!(r.json_body()["pos"].as_u64(), Some(v1), "the version is the journal position");
    // A retry with the same id: the same answer, nothing written.
    let again = put("k-1", "hi");
    assert_eq!((again.json_body()["version"].as_u64(), again.header("x-uno-replay")), (Some(v1), Some("1")));
    assert_eq!(put("k-1", "other").status, 409, "id_reused");
    // CAS with a stale version is refused; incr answers the value.
    let r = t.op("kv:7", &owner, json!({"op": "cas", "args": {"ns": "default", "key": "greeting", "value": "x", "if_version": v1 + 100}, "id": "k-2"}));
    assert_eq!((r.status, err(&r).as_str()), (409, "KV_VERSION_CONFLICT"));
    let r = t.op("kv:7", &owner, json!({"op": "incr", "args": {"ns": "default", "key": "n", "delta": 5}, "id": "k-3"}));
    assert_eq!(r.json_body()["value"], json!(5));
    let r = t.op("kv:7", &owner, json!({"op": "incr", "args": {"ns": "default", "key": "n", "delta": 5}, "id": "k-3"}));
    assert_eq!(r.json_body()["value"], json!(5), "a retried incr answers its first value");
    // Readable with the ticket through query (the policy of a KV space lets its ticket read).
    let rows = t.query("kv:7", &owner, json!({"table": "kv"})).json_body()["rows"].as_array().unwrap().len();
    assert_eq!(rows, 2);
    assert_eq!(t.g.verify("kv:7").unwrap()["ok"], json!(true));
    // Cells: only the account's own KV, whatever the ceiling.
    let cfg = t.internal_cfg(true);
    let q = Some(json!({"table": "kv"}));
    let r = t.cell_call(&cfg, 7, "app", "read:kv", None, "kv:7", "query", q.clone());
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = t.cell_call(&cfg, 8, "app", "read:kv", None, "kv:7", "query", q);
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"));
    let r = t.cell_call(&cfg, 7, "app", "op:kv/incr", None, "kv:7", "op", Some(json!({"op": "incr", "args": {"ns": "default", "key": "n"}, "id": "c-1"})));
    assert_eq!(r.json_body()["value"], json!(6), "{}", String::from_utf8_lossy(&r.body));
    // While the account's KV moves (the gateway's fence): neither a ticket nor a cell writes it
    // here — the move would not see it; the gateway's own route (`/internal/kv`) is not fenced.
    t.g.kv_mark(7, Some(true), None, "gw").unwrap();
    let r = put("k-4", "during");
    assert_eq!((r.status, err(&r).as_str()), (503, "KV_MOVING"));
    let r = t.cell_call(&cfg, 7, "app", "op:kv/incr", None, "kv:7", "op", Some(json!({"op": "incr", "args": {"ns": "default", "key": "n"}, "id": "c-2"})));
    assert_eq!((r.status, err(&r).as_str()), (503, "KV_MOVING"));
    t.g.kv_mark(7, Some(false), None, "gw").unwrap();
    assert_eq!(put("k-4", "after").status, 200);
}

/// `POST /internal/kv/{ns}` (`env.KV.batch` on the node): all or nothing, one journal entry.
#[test]
fn a_kv_batch_writes_all_or_nothing_in_one_entry() {
    let t = harness();
    let cfg = t.internal_cfg(false);
    let kv = |method: &str, path: &str, query: &str, body: &[u8]| {
        let headers = vec![("authorization".to_string(), format!("Bearer {SVC_TOKEN}")), ("x-uno-account".into(), "7".into())];
        t.g.handle_internal(&Request { method: method.into(), path: path.into(), query: query.into(), headers, body: body.to_vec() }, &cfg)
    };
    let batch = |ops: Value| kv("POST", "/internal/kv/default", "", &serde_json::to_vec(&json!({"ops": ops})).unwrap());
    let r = batch(json!([{"op": "put", "key": "a", "value_b64": "MQ=="}]));
    assert_eq!((r.status, err(&r).as_str()), (404, "KV_NAMESPACE_NOT_FOUND"), "a namespace is created first");
    assert_eq!(kv("POST", "/internal/kv", "", br#"{"name":"default"}"#).status, 201);
    let v = kv("PUT", "/internal/kv/default/a", "", b"old").json_body()["version"].as_u64().unwrap();
    let r = batch(json!([
        {"op": "check", "key": "z", "if_version": 0},
        {"op": "put", "key": "b", "value_b64": "Mg==", "if_version": 0},
        {"op": "delete", "key": "a", "if_version": v},
    ]));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let vs = r.json_body()["versions"].clone();
    let pos = vs[1].as_u64().unwrap();
    assert_eq!((vs[0].as_u64(), vs[2].as_u64(), pos), (Some(0), Some(0), v + 1), "one entry for the batch");
    assert_eq!(t.g.entry("kv:7", pos).unwrap().unwrap().op, "batch");
    assert_eq!(kv("GET", "/internal/kv/default/a", "", b"").status, 404);
    assert_eq!(kv("GET", "/internal/kv/default/b", "", b"").body, b"2");
    // One condition fails: nothing of the batch is written.
    let r = batch(json!([{"op": "put", "key": "c", "value_b64": "Mw=="}, {"op": "check", "key": "b", "if_version": pos + 7}]));
    assert_eq!((r.status, err(&r).as_str()), (409, "KV_VERSION_CONFLICT"));
    assert_eq!(kv("GET", "/internal/kv/default/c", "", b"").status, 404);
    // Malformed batches: refused before anything is looked at.
    assert_eq!(batch(json!([])).status, 400);
    assert_eq!(batch(json!([{"op": "put", "key": "x", "value_b64": "eA=="}, {"op": "delete", "key": "x"}])).status, 400, "a key twice");
    assert_eq!(batch(json!([{"op": "put", "key": "x", "value_b64": "eA==", "ttl": 5}])).status, 400, "TTL under 60 s");
    assert_eq!(batch(json!([{"op": "swap", "key": "x"}])).status, 400);
    assert_eq!(t.g.verify("kv:7").unwrap()["ok"], json!(true));
}

/// DATA_LINK §5.2 (6b): the gateway registers an app's ceiling (`PUT /internal/apps/{account}/{app}`)
/// and a call vouched without `x-uno-ceiling` (the node-local route) gets it — none registered → the
/// empty ceiling, which allows nothing.
#[test]
fn a_registered_ceiling_stands_in_for_the_header_the_local_route_has_not() {
    let t = harness();
    t.setup("bank:main", owned(bank_space(), 7), BANK_SEED);
    let cfg = t.internal_cfg(true);
    let internal = |method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]| {
        let mut headers = vec![("authorization".to_string(), format!("Bearer {SVC_TOKEN}"))];
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        t.g.handle_internal(&Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.to_vec() }, &cfg)
    };
    let vouch = [("x-uno-account", "7"), ("x-uno-app", "wallet"), ("x-uno-invocation", "4242")];
    let r = internal("GET", "/internal/space/bank:main/head", &vouch, b"");
    assert_eq!((r.status, r.json_body()["error"].as_str()), (403, Some("ticket_invalid")), "nothing registered: {}", String::from_utf8_lossy(&r.body));
    let r = internal("PUT", "/internal/apps/7/wallet", &[], br#"{"space_ticket": "mail:send"}"#);
    assert_eq!((r.status, r.json_body()["error"].as_str()), (400, Some("bad_ticket")));
    let r = internal("PUT", "/internal/apps/7/wallet", &[], br#"{"space_ticket": "read:bank:main"}"#);
    assert_eq!((r.status, r.json_body()["grants"].as_u64()), (200, Some(1)), "{}", String::from_utf8_lossy(&r.body));
    let r = internal("GET", "/internal/space/bank:main/head", &vouch, b"");
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json_body()["pos"].is_u64());
    // The gateway's own header still wins; outside the registered ceiling an op is refused.
    let r = internal("POST", "/internal/space/bank:main/op", &vouch, &serde_json::to_vec(&pay("alice", "bob", 1, "lr-1")).unwrap());
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(internal("GET", "/internal/apps/7/wallet", &[], b"").status, 200);
    let r = internal("DELETE", "/internal/apps/7/wallet", &[], b"");
    assert_eq!((r.status, r.json_body()["had"].as_bool()), (200, Some(true)));
    assert_eq!(internal("GET", "/internal/apps/7/wallet", &[], b"").status, 404);
    assert_eq!(internal("GET", "/internal/space/bank:main/head", &vouch, b"").status, 403);
    assert_eq!(internal("PUT", "/internal/apps/0/wallet", &[], br#"{"space_ticket": ""}"#).status, 400);
}

/// The space's definition over the internal entry, as the data line's gateway sends it
/// (`PUT /internal/space/{space}`, grant `space:create:<kind>` of the ceiling, docs-draft
/// manifest.md «Ticket strings»): host N mints the `admin` service ticket for it; without the
/// grant the call names it; another kind stays out.
#[test]
fn a_space_is_defined_through_the_internal_entry_under_space_create() {
    let t = harness();
    let cfg = t.internal_cfg(true);
    let internal = |method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]| {
        let mut headers = vec![("authorization".to_string(), format!("Bearer {SVC_TOKEN}")), ("content-type".to_string(), "application/json".to_string())];
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        t.g.handle_internal(&Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.to_vec() }, &cfg)
    };
    let def = br#"{"tables":{"accounts":{}},"policy":"permit(principal, action, resource);","ops":{}}"#;
    let narrow = [("x-uno-account", "7"), ("x-uno-app", "wallet"), ("x-uno-invocation", "4242"), ("x-uno-ceiling", "read:shop:main")];
    let r = internal("PUT", "/internal/space/shop%3Amain", &narrow, def);
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert!(String::from_utf8_lossy(&r.body).contains("space:create:shop"), "{}", String::from_utf8_lossy(&r.body));
    let wide = [("x-uno-account", "7"), ("x-uno-app", "wallet"), ("x-uno-invocation", "4242"), ("x-uno-ceiling", "space:create:shop, read:shop:main")];
    let r = internal("PUT", "/internal/space/shop%3Amain", &wide, def);
    assert_eq!((r.status, r.json_body()["pos"].as_u64()), (200, Some(0)), "{}", String::from_utf8_lossy(&r.body));
    let r = internal("GET", "/internal/space/shop:main/head", &wide, b"");
    assert_eq!((r.status, r.json_body()["pos"].as_u64()), (200, Some(0)), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(internal("PUT", "/internal/space/bank%3Amain", &wide, def).status, 403, "another kind");
}

// ---- a space belongs to an account (SPACES_PUBLIC «Pending decision» 1) ----

/// A function's ceiling names kinds (`read:todo`), not accounts: account 8's `read:todo` must not
/// reach account 7's `todo:main` — neither with a service ticket nor with a user's ticket through
/// the function. The space is created by account 7's function (`space:create:todo`) and is 7's.
#[test]
fn a_function_reaches_only_its_own_accounts_spaces_whatever_its_ceiling() {
    let t = harness();
    let cfg = t.internal_cfg(true);
    let vouched = |account: u64, ceiling: &str, method: &str, path: &str, body: &[u8], user: Option<&str>| {
        let acc = account.to_string();
        let mut headers = vec![
            ("authorization".to_string(), format!("Bearer {SVC_TOKEN}")),
            ("x-uno-account".into(), acc),
            ("x-uno-app".into(), "todo".into()),
            ("x-uno-invocation".into(), "inv-1".into()),
            ("x-uno-ceiling".into(), ceiling.into()),
        ];
        if let Some(u) = user {
            headers.push(("x-uno-ticket".into(), u.into()));
        }
        t.g.handle_internal(&Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.to_vec() }, &cfg)
    };
    let wide = "space:create:todo, read:todo, op:todo/insert";
    let def = br#"{"tables":{"tasks":{}},"policy":"permit(principal, action, resource);","ops":{}}"#;
    let r = vouched(7, wide, "PUT", "/internal/space/todo%3Amain", def, None);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(t.g.meta("todo:main").unwrap().unwrap().owner, Some(7), "the creator's account");
    assert_eq!(t.g.entry("todo:main", 0).unwrap().unwrap().args["owner"], json!(7), "in the journal: genesis args");
    let ins = |id: &str| serde_json::to_vec(&json!({"op": "insert", "args": {"table": "tasks", "id": id, "row": {"title": id}}, "id": id})).unwrap();
    // Its own account: read, op, head.
    let r = vouched(7, wide, "POST", "/internal/space/todo:main/op", &ins("t-1"), None);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(vouched(7, wide, "POST", "/internal/space/todo:main/query", br#"{"table":"tasks"}"#, None).status, 200);
    assert_eq!(vouched(7, wide, "GET", "/internal/space/todo:main/head", b"", None).json_body()["pos"], json!(1));
    // Another account, the same ceiling (a kind covers every todo:*): refused, the reason named.
    let other = |r: Response| {
        assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "{}", String::from_utf8_lossy(&r.body));
        assert!(r.json_body()["message"].as_str().unwrap().contains("another account"), "{}", String::from_utf8_lossy(&r.body));
    };
    other(vouched(8, wide, "POST", "/internal/space/todo:main/query", br#"{"table":"tasks"}"#, None));
    other(vouched(8, wide, "POST", "/internal/space/todo:main/op", &ins("t-2"), None));
    other(vouched(8, wide, "GET", "/internal/space/todo:main/head", b"", None));
    other(vouched(8, "read:todo:main", "GET", "/internal/space/todo:main/head", b"", None));
    // …nor with a user's ticket that names the space, used through account 8's function.
    let alice = t.ticket("alice", "todo", "todo:main", &["read", "op", "admin"]);
    other(vouched(8, wide, "POST", "/internal/space/todo:main/query", br#"{"table":"tasks"}"#, Some(&alice)));
    other(vouched(8, wide, "POST", "/internal/space/todo:main/op", &ins("t-3"), Some(&alice)));
    // …nor take the space over by redefining it, nor create one in another account's name.
    other(vouched(8, wide, "PUT", "/internal/space/todo%3Amain", def, None));
    let r = vouched(7, wide, "PUT", "/internal/space/todo%3Aother", br#"{"tables":{},"policy":"","owner":8}"#, None);
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert!(t.g.meta("todo:other").unwrap().is_none());
    // Account 8 makes its own todo:b8 and reaches it; account 7 does not.
    assert_eq!(vouched(8, wide, "PUT", "/internal/space/todo%3Ab8", def, None).status, 200);
    assert_eq!(vouched(8, wide, "GET", "/internal/space/todo:b8/head", b"", None).status, 200);
    other(vouched(7, wide, "GET", "/internal/space/todo:b8/head", b"", None));
    // Account 7 redefines its own space: the owner stays.
    assert_eq!(vouched(7, wide, "PUT", "/internal/space/todo%3Amain", def, None).status, 200);
    assert_eq!(t.g.meta("todo:main").unwrap().unwrap().owner, Some(7));
    // Nothing the refusals tried was written: genesis, t-1, the redefinition.
    assert_eq!(t.g.journal("todo:main").unwrap().len(), 3);
    // The public API is not bound to an account: alice's own ticket works as before.
    assert_eq!(t.query("todo:main", &alice, json!({"table": "tasks"})).status, 200);
    // KV unchanged: an account's KV is reached by its own functions only.
    assert_eq!(vouched(7, "read:kv", "POST", "/internal/space/kv:7/query", br#"{"table":"kv"}"#, None).status, 404, "kv:7 not written yet");
    other_kv(vouched(8, "read:kv", "POST", "/internal/space/kv:7/query", br#"{"table":"kv"}"#, None));
    // A function does not redefine its account's KV space.
    let r = vouched(7, "space:create:kv", "PUT", "/internal/space/kv%3A7", br#"{"tables":{}}"#, None);
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    fn other_kv(r: Response) {
        assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "{}", String::from_utf8_lossy(&r.body));
    }
}

/// Names per account (`uno_guardian_core::names`): a deploy's definition under
/// `x-uno-space-names: account` makes `todo:main` of account 7 and of account 8 two spaces
/// (`todo:_7_main`, `todo:_8_main`); each function reaches its own under the name `todo:main`.
/// `x-uno-space-create: absent` creates only: a redeploy leaves the space as it is. Without the
/// header, as before: one `todo:main` for everyone.
#[test]
fn names_per_account_two_accounts_have_their_own_todo_main() {
    let t = harness();
    let cfg = t.internal_cfg(true);
    let call = |account: u64, ceiling: &str, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]| {
        let mut headers = vec![
            ("authorization".to_string(), format!("Bearer {SVC_TOKEN}")),
            ("x-uno-account".into(), account.to_string()),
            ("x-uno-app".into(), "todo".into()),
            ("x-uno-invocation".into(), "deploy-1".into()),
            ("x-uno-ceiling".into(), ceiling.into()),
        ];
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        t.g.handle_internal(&Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.to_vec() }, &cfg)
    };
    let deploy = [("x-uno-space-names", "account"), ("x-uno-space-create", "absent")];
    let create = "space:create:todo:main";
    let def = br#"{"tables":{"tasks":{}},"policy":"permit(principal, action, resource);","ops":{}}"#;
    let app = "read:todo:main, op:todo:main/insert";
    let ins = |id: &str| serde_json::to_vec(&json!({"op": "insert", "args": {"table": "tasks", "id": id, "row": {"title": id}}, "id": id})).unwrap();
    for account in [7u64, 8] {
        let r = call(account, create, "PUT", "/internal/space/todo%3Amain", &deploy, def);
        let b = r.json_body();
        assert_eq!((r.status, b["created"].clone(), b["space"].clone()), (200, json!(true), json!(format!("todo:_{account}_main"))), "{b}");
        assert_eq!(t.g.meta(&format!("todo:_{account}_main")).unwrap().unwrap().owner, Some(account));
        let r = call(account, app, "POST", "/internal/space/todo:main/op", &[], &ins(&format!("by-{account}")));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
    assert!(t.g.meta("todo:main").unwrap().is_none(), "no shared todo:main was made");
    for account in [7u64, 8] {
        let r = call(account, app, "POST", "/internal/space/todo:main/query", &[], br#"{"table":"tasks"}"#);
        let ids: Vec<String> = r.json_body()["rows"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(ids, vec![format!("by-{account}")], "each account sees only its own todo:main");
    }
    // A redeploy (create only): nothing written, the definition kept.
    let other_def = br#"{"tables":{"tasks":{},"more":{}},"policy":"permit(principal, action, resource);","ops":{}}"#;
    let r = call(7, create, "PUT", "/internal/space/todo%3Amain", &deploy, other_def);
    assert_eq!((r.status, r.json_body()["created"].clone()), (200, json!(false)), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(t.g.journal("todo:_7_main").unwrap().len(), 2, "genesis and one insert");
    assert!(!t.g.meta("todo:_7_main").unwrap().unwrap().tables.contains_key("more"));
    // The internal id names a space directly too, but still only its own account's.
    assert_eq!(call(7, "read:todo", "GET", "/internal/space/todo:_7_main/head", &[], b"").status, 200);
    let r = call(8, "read:todo", "GET", "/internal/space/todo:_7_main/head", &[], b"");
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "{}", String::from_utf8_lossy(&r.body));
    // A deploy may not name the internal form, nor a name too long for one.
    let r = call(7, "space:create:todo", "PUT", "/internal/space/todo%3A_8_main", &deploy, def);
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    let long = format!("/internal/space/todo%3A{}", "a".repeat(64));
    assert_eq!(call(7, "space:create:todo", "PUT", &long, &deploy, def).status, 400);
    // Without the flag's header: one name for everyone, as before (account 9 makes the shared
    // todo:list, account 10 is refused it).
    let shared = "space:create:todo, read:todo";
    assert_eq!(call(9, shared, "PUT", "/internal/space/todo%3Alist", &[], def).status, 200);
    let r = call(10, shared, "PUT", "/internal/space/todo%3Alist", &[], def);
    assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "{}", String::from_utf8_lossy(&r.body));
    // With it, account 10 gets a todo:list of its own; account 9's stays its plain one (adopted
    // by its own deploy, not made twice).
    let r = call(10, shared, "PUT", "/internal/space/todo%3Alist", &deploy, def);
    assert_eq!((r.status, r.json_body()["space"].clone()), (200, json!("todo:_10_list")), "{}", String::from_utf8_lossy(&r.body));
    let r = call(9, shared, "PUT", "/internal/space/todo%3Alist", &deploy, def);
    assert_eq!((r.status, r.json_body()["space"].clone(), r.json_body()["created"].clone()), (200, json!("todo:list"), json!(false)), "{}", String::from_utf8_lossy(&r.body));
    assert!(t.g.meta("todo:_9_list").unwrap().is_none());
    assert_eq!(call(10, shared, "GET", "/internal/space/todo:list/head", &[], b"").status, 200, "10 reaches its own");
    assert_eq!(call(9, shared, "GET", "/internal/space/todo:list/head", &[], b"").status, 200, "9 reaches its plain one");
    // The header counts on a definition only: a query does not create anything.
    let r = call(11, shared, "POST", "/internal/space/todo:list/query", &deploy, br#"{"table":"tasks"}"#);
    assert_eq!(r.status, 403, "account 11 has none: the shared name is 9's, as before");
}

/// A space made before owners were recorded (or by an admin who named none) has no owner: no
/// function reaches it; tickets on the public API still do; its admin names an owner with `PUT`.
#[test]
fn a_space_without_an_owner_is_reached_by_no_function_until_its_admin_names_one() {
    let t = harness();
    let admin = t.setup("bank:main", bank_space(), BANK_SEED);
    assert_eq!(t.g.meta("bank:main").unwrap().unwrap().owner, None);
    assert!(t.g.entry("bank:main", 0).unwrap().unwrap().args.get("owner").is_none(), "no owner: the genesis args as before");
    let cfg = t.internal_cfg(true);
    let ceiling = "read:bank, op:bank/transfer";
    let alice = t.ticket("alice", "bank", "bank:main", &["read", "op"]);
    for (account, user) in [(7, None), (7, Some(alice.as_str())), (8, None)] {
        let r = t.cell_call(&cfg, account, "wallet", ceiling, user, "bank:main", "query", Some(json!({"table": "accounts"})));
        assert_eq!((r.status, err(&r).as_str()), (403, "ticket_invalid"), "{}", String::from_utf8_lossy(&r.body));
        assert!(r.json_body()["message"].as_str().unwrap().contains("no owning account"), "{}", String::from_utf8_lossy(&r.body));
    }
    let r = t.cell_call(&cfg, 7, "wallet", "space:create:bank", None, "bank:main", "", Some(bank_space()));
    assert_eq!(r.status, 403, "a function does not claim it either: {}", String::from_utf8_lossy(&r.body));
    // The public API: as before.
    assert_eq!(ids(&t.query("bank:main", &alice, json!({"table": "accounts"}))), vec!["alice"]);
    // The admin names the owner: account 7's functions reach it, 8's do not.
    assert_eq!(t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(json!({"tables": {}, "owner": 0}))).status, 400);
    let r = t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(owned(bank_space(), 7)));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = t.cell_call(&cfg, 7, "wallet", ceiling, Some(&alice), "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!((r.status, ids(&r)), (200, vec!["alice".to_string()]), "{}", String::from_utf8_lossy(&r.body));
    let r = t.cell_call(&cfg, 8, "wallet", ceiling, Some(&alice), "bank:main", "query", Some(json!({"table": "accounts"})));
    assert_eq!(r.status, 403);
    assert_eq!(t.g.verify("bank:main").unwrap()["ok"], json!(true));
}

/// The owner is in the journal: a store rebuilt from the journal entries alone (a copy, a replay)
/// has it, and the rule holds there.
#[test]
fn the_owner_survives_a_rebuild_from_the_journal() {
    let t = harness();
    let admin = t.setup("bank:main", owned(bank_space(), 7), BANK_SEED);
    let mut def = bank_space();
    def["tables"]["accounts"]["invariants"] = json!(["balance >= 0"]);
    assert_eq!(t.call("PUT", "/v1/spaces/bank:main", Some(&admin), Some(def)).status, 200, "a schema entry without owner");
    let rebuilt = MemStore::new();
    for e in t.g.journal("bank:main").unwrap() {
        rebuilt.replay(&Write::Put { key: crate::engine::k_entry("bank:main", e.pos), value: e.to_canonical().into_bytes() });
    }
    let key = KeyPair::from(&t.key.private());
    let t2 = T { g: Guardian::new(rebuilt, MockRunner::default(), MockUpstream::default(), TestClock(AtomicU64::new(NOW_MS)), Config { root: key.public(), public_url: None }), key };
    t2.g.settle("bank:main").unwrap();
    assert_eq!(t2.g.meta("bank:main").unwrap().unwrap().owner, Some(7));
    assert_eq!(t2.g.verify("bank:main").unwrap()["ok"], json!(true));
    let cfg = t2.internal_cfg(true);
    let alice = t2.ticket("alice", "bank", "bank:main", &["read"]);
    let q = Some(json!({"table": "accounts"}));
    assert_eq!(t2.cell_call(&cfg, 7, "wallet", "read:bank", Some(&alice), "bank:main", "query", q.clone()).status, 200);
    assert_eq!(t2.cell_call(&cfg, 8, "wallet", "read:bank", Some(&alice), "bank:main", "query", q).status, 403);
}

// ---- owners for the spaces made before owners were recorded (`uno_guardian_core::owners`) ----

/// A space as a function made it before 10.11: `genesis` by `fn:<account>:<app>`, no `owner`.
fn legacy_space<S: Store>(t: &T<S>, space: &str, by: &str, writes: &[&str]) {
    use crate::engine::{Draft, Step};
    let def = json!({"tables": {"tasks": {}}, "policy": "permit(principal, action, resource);"});
    let mut steps = vec![("genesis", by.to_string(), def)];
    steps.extend(writes.iter().map(|w| ("insert", w.to_string(), json!({"table": "tasks"}))));
    for (op, by, args) in steps {
        t.g.commit(space, |_| Ok(Step::Write(Draft { id: String::new(), by: by.clone(), op: op.into(), args: args.clone(), diff: vec![], blobs: vec![] }))).unwrap();
    }
    assert_eq!(t.g.meta(space).unwrap().unwrap().owner, None);
}

#[test]
fn an_ownerless_space_gets_its_owner_once_through_the_internal_entry() {
    let t = harness();
    let cfg = t.internal_cfg(true);
    let internal = |method: &str, path: &str, token: &str, body: Value| {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let headers = vec![("authorization".to_string(), format!("Bearer {token}")), ("content-type".to_string(), "application/json".to_string())];
        let body = if body.is_null() { vec![] } else { serde_json::to_vec(&body).unwrap() };
        t.g.handle_internal(&Request { method: method.into(), path: path.into(), query: query.into(), headers, body }, &cfg)
    };
    let get = |q: &str| internal("GET", &format!("/internal/owners{q}"), SVC_TOKEN, Value::Null);
    let assign = |space: &str, owner: u64| internal("POST", "/internal/owners", SVC_TOKEN, json!({"space": space, "owner": owner, "by": "release-1111"}));
    // Synthetic history: account 7's function made legacy:a and wrote to it; account 8's wrote to
    // legacy:c; an admin made legacy:b; todo:main is owned (made after 10.11); kv:7 is 7's by its id.
    legacy_space(&t, "legacy:a", "fn:7:todo", &["fn:7:todo"]);
    legacy_space(&t, "legacy:c", "fn:9:old", &["fn:8:x", "alice"]);
    let alice = t.ticket("alice", "legacy", "legacy:b", &["admin", "read"]);
    assert_eq!(t.call("PUT", "/v1/spaces/legacy:b", Some(&alice), Some(json!({"tables": {}, "policy": ""}))).status, 200);
    t.setup("todo:main", json!({"tables": {"tasks": {}}, "policy": "", "owner": 7}), "[]");
    // Only the gateway's token.
    assert_eq!(internal("GET", "/internal/owners", "not-the-token", Value::Null).status, 401);
    assert_eq!(internal("POST", "/internal/owners", "not-the-token", json!({"space": "legacy:a", "owner": 7})).status, 401);
    // The dry run: the ownerless spaces and what their journals say; nothing written.
    let before: Vec<usize> = ["legacy:a", "legacy:b", "legacy:c"].iter().map(|s| t.g.journal(s).unwrap().len()).collect();
    let r = get("");
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let list = r.json_body();
    let spaces: Vec<&str> = list["spaces"].as_array().unwrap().iter().map(|s| s["space"].as_str().unwrap()).collect();
    assert_eq!(spaces, ["legacy:a", "legacy:b", "legacy:c"], "{list}");
    assert_eq!((list["spaces"][0]["creator"].as_u64(), &list["spaces"][0]["writers"]), (Some(7), &json!([7])));
    assert_eq!((list["spaces"][1]["created_by"].as_str(), list["spaces"][1]["creator"].is_null()), (Some("alice"), true));
    assert_eq!((list["spaces"][2]["creator"].as_u64(), &list["spaces"][2]["writers"]), (Some(9), &json!([8])), "a user's entry names no account");
    assert_eq!((&list["spaces"][2]["others"], &list["spaces"][0]["others"]), (&json!(["alice"]), &json!([])), "but is told: the space is no function's alone");
    assert_eq!(list["next"], Value::Null);
    let page = get("?limit=1").json_body();
    assert_eq!((page["spaces"].as_array().unwrap().len(), page["next"].as_str()), (1, Some("legacy:a")));
    assert_eq!(get("?after=legacy:a&limit=1").json_body()["spaces"][0]["space"], "legacy:b");
    let after: Vec<usize> = ["legacy:a", "legacy:b", "legacy:c"].iter().map(|s| t.g.journal(s).unwrap().len()).collect();
    assert_eq!(before, after, "the dry run writes nothing");
    // Before: account 7's function does not reach its own old space.
    let head = |account: u64| t.cell_call(&cfg, account, "todo", "read:legacy", None, "legacy:a", "head", None);
    assert_eq!(head(7).status, 403);
    // Assigned once: a schema entry by who asked, the definition otherwise as it was.
    let def_before = t.g.meta("legacy:a").unwrap().unwrap();
    let r = assign("legacy:a", 7);
    assert_eq!((r.status, r.json_body()["already"].as_bool()), (200, Some(false)), "{}", String::from_utf8_lossy(&r.body));
    let m = t.g.meta("legacy:a").unwrap().unwrap();
    assert_eq!((m.owner, m.tables.clone(), m.policy.clone()), (Some(7), def_before.tables, def_before.policy));
    let j = t.g.journal("legacy:a").unwrap();
    let last = j.last().unwrap();
    assert_eq!((j.len(), last.op.as_str(), last.by.as_str(), &last.args["owner"]), (3, "schema", "release-1111", &json!(7)));
    assert_eq!(t.g.verify("legacy:a").unwrap()["ok"], json!(true));
    // Idempotent: again → the same position, nothing new.
    let r2 = assign("legacy:a", 7);
    assert_eq!((r2.status, r2.json_body()["already"].as_bool(), r2.json_body()["pos"].clone()), (200, Some(true), r.json_body()["pos"].clone()));
    assert_eq!(t.g.journal("legacy:a").unwrap().len(), 3);
    // Never overwritten: another account → 409, the owner stays; an owned space likewise.
    let r = assign("legacy:a", 8);
    assert_eq!((r.status, err(&r).as_str()), (409, "owner_set"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(t.g.meta("legacy:a").unwrap().unwrap().owner, Some(7));
    assert_eq!(err(&assign("todo:main", 8)), "owner_set");
    assert_eq!(t.g.meta("todo:main").unwrap().unwrap().owner, Some(7));
    // What is not an assignment.
    assert_eq!((assign("nope:none", 7).status, err(&assign("nope:none", 7)).as_str()), (404, "unknown_space"));
    assert_eq!(assign("kv:7", 7).status, 400);
    assert_eq!(assign("legacy:b", 0).status, 400);
    assert_eq!(internal("POST", "/internal/owners", SVC_TOKEN, json!({"space": "legacy:b", "owner": 7, "by": "has spaces"})).status, 400);
    assert_eq!(internal("PUT", "/internal/owners", SVC_TOKEN, Value::Null).status, 405);
    // Now account 7's function reaches it, account 8's still does not; the list has the other two.
    assert_eq!(head(7).status, 200);
    assert_eq!(head(8).status, 403);
    let spaces: Vec<String> = get("").json_body()["spaces"].as_array().unwrap().iter().map(|s| s["space"].as_str().unwrap().to_string()).collect();
    assert_eq!(spaces, ["legacy:b", "legacy:c"]);
}
