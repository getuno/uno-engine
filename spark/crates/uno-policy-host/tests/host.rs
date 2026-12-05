// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy module in Wasmtime against the native engine. Needs the module built first:
//!
//!   cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module,predicates --crate-type cdylib
//!   cargo test -p uno-policy-host -- --ignored
//!
//! (`UNO_POLICY_WASM` overrides the path; see `uno_policy_host::default_wasm_path`.)

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value, json};
use uno_guardian_core::policy::{Policy, Resource, TicketCheck, TicketError};
use uno_guardian_core::{Clock, Config, Guardian, MemSink, MemStore, OpRunner, Request, Response, RowRules, RunError, TicketCache, Upstream, UpstreamReply};
use uno_policy::biscuit_auth::KeyPair;
use uno_policy::{NativePolicy, ticket};
use uno_policy_host::{Options, PolicyHost, default_wasm_path, precompile};

const NOW: u64 = 1_792_000_000;
const EXP: &str = "2026-10-31T00:00:00Z";
const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");

fn wasm() -> Vec<u8> {
    let p = default_wasm_path();
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e} — build it: cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module,predicates --crate-type cdylib", p.display()))
}

fn m(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn host(key: &KeyPair, opts: Options) -> Arc<PolicyHost> {
    PolicyHost::from_wasm(&wasm(), &key.public().to_bytes_hex(), opts).unwrap()
}

#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn same_answers_as_native() {
    let k = KeyPair::new();
    let h = host(&k, Options::default());
    let wasm = h.policy();
    let native = NativePolicy::new(k.public());
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read", "op"], EXP).unwrap();
    let chk = |op, space| Some(TicketCheck { now_s: NOW, operation: op, space });
    for p in [&native as &dyn Policy, &wasm] {
        assert_eq!(p.verify_ticket(&t, chk("read", Some("tracker:acme"))).unwrap(), native.verify_ticket(&t, chk("read", Some("tracker:acme"))).unwrap());
        assert_eq!(p.verify_ticket(&t, chk("read", Some("bank:main"))).unwrap_err(), TicketError::WrongSpace);
        assert_eq!(p.verify_ticket(&t, Some(TicketCheck { now_s: NOW + 40 * 86400, operation: "read", space: None })).unwrap_err(), TicketError::Expired);
        let ro = p.attenuate(&t, true, Some(NOW + 60)).unwrap();
        assert_eq!(native.verify_ticket(&ro, chk("op", Some("tracker:acme"))).unwrap_err().code(), "ticket_invalid", "attenuated in wasm, refused natively");
        let id = p.compile("tracker:acme", TRACKER).unwrap();
        assert!(p.compile("tracker:acme", "permit(principal, action, resource) when {").is_err());
        let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
        let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
        let t3 = m(json!({"project": "P2", "assignee": "alice", "status": "todo"}));
        assert!(p.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({"args": {}})));
        assert!(!p.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-3", row: Some(&t3) }, &json!({"args": {}})));
        assert_eq!(p.filter_rows("tracker:acme", &id, &bob, "read", "tasks", &[("T-1", &t1), ("T-3", &t3)]), vec![true, false]);
    }
    // Row rules come out of the module too (built with `predicates`) and filter the same.
    let id = wasm.compile("tracker:acme", TRACKER).unwrap();
    let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
    let rule = wasm.row_rule("tracker:acme", &id, &bob, "read").unwrap();
    assert_eq!(rule, native.row_rule("tracker:acme", &id, &bob, "read").unwrap());
    assert!(rule.is_some(), "the module was built without --features predicates?");
    let ruled = RowRules::new(h.policy());
    let rows: Vec<(String, Map<String, Value>)> = (0..50)
        .map(|i| (format!("T-{i}"), m(json!({"project": (["P1", "P2", "P3"][i % 3]), "assignee": (["bob", "alice"][i % 2]), "status": "todo"}))))
        .collect();
    let refs: Vec<(&str, &Map<String, Value>)> = rows.iter().map(|(i, r)| (i.as_str(), r)).collect();
    for table in ["tasks", "members", "other"] {
        assert_eq!(ruled.filter_rows("tracker:acme", &id, &bob, "read", table, &refs), native.filter_rows("tracker:acme", &id, &bob, "read", table, &refs));
    }
    assert_eq!(ruled.stats(), (1, 0));
}

#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn an_instance_per_space_and_recovery_from_a_trap() {
    let k = KeyPair::new();
    let h = host(&k, Options { max_spaces: 2, ..Options::default() });
    let p = h.policy();
    let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
    let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
    let r = Resource { table: "tasks", id: "T-1", row: Some(&t1) };
    for sp in ["a:one", "b:two", "c:three"] {
        let id = p.compile(sp, TRACKER).unwrap();
        assert!(p.allow(sp, &id, &bob, "read", r, &json!({})));
        assert!(h.memory_bytes(Some(sp)).unwrap() > 0);
    }
    assert_eq!(h.live_spaces(), 2, "LRU: a:one was dropped");
    let made = h.instantiated.load(Ordering::Relaxed);
    // Back to a:one: a fresh instance, the policy compiled again by MsgPolicy on unknown_policy.
    let id = p.compile("a:one", TRACKER).unwrap();
    assert!(p.allow("a:one", &id, &bob, "read", r, &json!({})));
    assert_eq!(h.instantiated.load(Ordering::Relaxed), made + 1);

    // A call that runs out of fuel traps: answered as unavailable / deny, the instance is made anew.
    let h = host(&k, Options { max_spaces: 4, fuel_per_call: Some(2_000), ..Options::default() });
    let p = h.policy();
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read"], EXP).unwrap();
    assert_eq!(p.verify_ticket(&t, None).unwrap_err().code(), "unavailable");
    assert!(h.traps.load(Ordering::Relaxed) >= 1);
    assert!(!p.allow("a:one", "x", &bob, "read", r, &json!({})));
}

#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn aot_artifact_loads_like_the_pd_would() {
    let k = KeyPair::new();
    let h = host(&k, Options::default());
    let cwasm = precompile(h.engine(), &wasm()).unwrap();
    // SAFETY: made just above from our module with the same settings.
    let aot = unsafe { PolicyHost::from_cwasm(&cwasm, &k.public().to_bytes_hex(), Options::default()) }.unwrap();
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read"], EXP).unwrap();
    assert_eq!(aot.policy().verify_ticket(&t, None).unwrap().user, "bob");
}

// ---- the guardian over the wasm policy: the same journal as over the native one ----

struct Fixed(AtomicU64);
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1000, Ordering::SeqCst)
    }
}
struct NoRun;
impl OpRunner for NoRun {
    fn run(&self, _: &str, _: &str, _: &str, _: &Value) -> Result<Value, RunError> {
        Err(RunError::Unavailable("none".into()))
    }
}
impl Upstream for NoRun {
    fn run(&self, _: &str, _: &str, _: &[u8], _: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        Err(RunError::Unavailable("none".into()))
    }
}

fn req(method: &str, path: &str, t: &str, body: Value) -> Request {
    Request { method: method.into(), path: path.into(), query: String::new(), headers: vec![("authorization".into(), format!("Bearer {t}"))], body: serde_json::to_vec(&body).unwrap() }
}

fn story<P: Policy>(p: P, key: &KeyPair) -> (Vec<u16>, Vec<Vec<u8>>) {
    let g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed(AtomicU64::new(NOW * 1000)), TicketCache::new(p), Config::default());
    let mut def: Value = serde_json::from_str(include_str!("../../../foundation/demo/tracker/tracker.json")).unwrap();
    def["policy"] = json!(TRACKER);
    def["ops"]["set_status"]["code"] = json!(include_str!("../../../foundation/demo/tracker/set_status.js"));
    let admin = ticket::issue(key, "admin", "tracker", &["tracker:acme"], &["read", "op", "admin"], EXP).unwrap();
    let bob = ticket::issue(key, "bob", "tracker", &["tracker:acme"], &["read", "op"], EXP).unwrap();
    let mut st = vec![g.handle(&req("PUT", "/v1/spaces/tracker:acme", &admin, def)).status];
    for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/tracker/seed.json")).unwrap() {
        st.push(g.handle(&req("POST", "/v1/spaces/tracker:acme/op", &admin, s)).status);
    }
    for _ in 0..3 {
        let q = g.handle(&req("POST", "/v1/spaces/tracker:acme/query", &bob, json!({"table": "tasks"})));
        st.push(q.status);
        st.push(q.json_body()["rows"].as_array().unwrap().len() as u16);
    }
    let up = json!({"op": "update", "args": {"table": "tasks", "id": "T-1", "set": {"status": "done"}}, "id": "u"});
    st.push(g.handle(&req("POST", "/v1/spaces/tracker:acme/op", &bob, up.clone())).status);
    st.push(g.handle(&req("POST", "/v1/spaces/tracker:acme/op", &admin, up)).status);
    st.push(g.handle(&req("GET", "/v1/spaces/tracker:acme/head", "garbage", Value::Null)).status);
    (st, g.store.sink().batches())
}

#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn the_guardian_over_wasmtime_commits_the_same_journal() {
    let k = KeyPair::new();
    let native = story(NativePolicy::new(k.public()), &k);
    let wasm = story(host(&k, Options::default()).policy(), &k);
    let ruled = story(RowRules::new(host(&k, Options::default()).policy()), &k);
    assert_eq!(native.0, vec![200, 200, 200, 200, 200, 200, 200, 2, 200, 2, 200, 2, 403, 200, 403]);
    assert_eq!(native, wasm);
    assert_eq!(native, ruled);
}

// ---- fnd7: the policy module fails closed and keeps to its own instance ----

fn reply(bytes: &[u8]) -> uno_guardian_core::policy::wire::Reply {
    uno_guardian_core::policy::wire::decode_reply(bytes).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(bytes)))
}

/// A host that cannot be sure of its module or its root does not start: no guardian runs
/// with a policy engine that might answer anything.
#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn a_broken_module_or_root_never_starts() {
    let k = KeyPair::new();
    let good = wasm();
    let hex = k.public().to_bytes_hex();
    let mut flipped = good.clone();
    let mid = flipped.len() / 2;
    for b in &mut flipped[mid..mid + 64] {
        *b ^= 0x5a;
    }
    let cases: Vec<(&str, Vec<u8>, String)> = vec![
        ("garbage", b"not wasm at all".to_vec(), hex.clone()),
        ("empty", vec![], hex.clone()),
        ("truncated", good[..good.len() / 3].to_vec(), hex.clone()),
        ("bytes flipped in the middle", flipped, hex.clone()),
        ("a valid module without the exports", b"\0asm\x01\0\0\0".to_vec(), hex.clone()),
        ("no root", good.clone(), String::new()),
        ("a root that is not a key", good.clone(), "zz".repeat(32)),
        ("the root's private key file", good.clone(), format!("ed25519-private/{}", k.private().to_bytes_hex())),
    ];
    for (what, w, root) in cases {
        assert!(PolicyHost::from_wasm(&w, &root, Options::default()).is_err(), "{what}: started");
    }
    assert!(PolicyHost::from_wasm(&good, &hex, Options::default()).is_ok());
}

/// Noise into an instance — random bytes, mutated calls, 100k-deep nesting (the module has a
/// 256 KiB wasm stack) — is answered, never a trap: a client cannot knock a space's instance over.
#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn noise_never_traps_an_instance() {
    let k = KeyPair::new();
    let h = host(&k, Options::default());
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read", "op"], EXP).unwrap();
    let id = match reply(&h.call(Some("tracker:acme"), format!(r#"{{"v":2,"m":"compile","policy":{}}}"#, serde_json::to_string(TRACKER).unwrap()).as_bytes()).unwrap()) {
        uno_guardian_core::policy::wire::Reply::Compiled { id } => id,
        other => panic!("{other:?}"),
    };
    let calls = [
        json!({"v": 2, "m": "verify_ticket", "ticket": t, "check": {"now_s": NOW, "operation": "read", "space": "tracker:acme"}}),
        json!({"v": 2, "m": "authorize", "policy": id, "principal": {"id": "bob", "role": "member", "projects": ["P1"]}, "action": "read", "table": "tasks", "id": "T-1", "row": {"project": "P1"}, "context": {}}),
        json!({"v": 2, "m": "filter_rows", "policy": id, "principal": {"id": "bob"}, "action": "read", "table": "tasks", "rows": [["T-1", {"project": "P1"}]]}),
    ];
    let deep = format!(r#"{{"v":2,"m":"authorize","policy":"{id}","principal":{}{},"action":"read","table":"t","id":"x","row":null,"context":{{}}}}"#, "[".repeat(100_000), "]".repeat(100_000));
    assert!(matches!(reply(&h.call(Some("tracker:acme"), deep.as_bytes()).unwrap()), uno_guardian_core::policy::wire::Reply::BadCall { .. }));
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = || {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for i in 0..3000u64 {
        let mut s: Vec<u8> = if i % 4 == 0 { (0..rnd() % 300).map(|_| rnd() as u8).collect() } else { serde_json::to_vec(&calls[(rnd() % 3) as usize]).unwrap() };
        for _ in 0..1 + rnd() % 4 {
            if s.is_empty() {
                break;
            }
            let at = (rnd() % s.len() as u64) as usize;
            match rnd() % 3 {
                0 => s[at] = rnd() as u8,
                1 => {
                    s.remove(at);
                }
                _ => s.truncate(at),
            }
        }
        let space = if i % 2 == 0 { Some("tracker:acme") } else { None };
        reply(&h.call(space, &s).unwrap_or_else(|e| panic!("trapped on {}: {e}", String::from_utf8_lossy(&s))));
    }
    assert_eq!(h.traps.load(Ordering::Relaxed), 0);
    assert_eq!(h.instantiated.load(Ordering::Relaxed), 2, "the tickets' instance and tracker's, never remade");
}

/// Instances share nothing: a policy compiled in one space's instance is unknown by id in
/// another's and in the tickets' instance; one space blowing its memory limit traps that one
/// instance only, denies that call, and the others keep their state.
#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn instances_share_nothing_and_fail_alone() {
    use uno_guardian_core::policy::wire::Reply;
    let k = KeyPair::new();
    let h = host(&k, Options { max_memory: 48 << 20, ..Options::default() });
    let compile = format!(r#"{{"v":2,"m":"compile","policy":{}}}"#, serde_json::to_string(TRACKER).unwrap());
    let Reply::Compiled { id } = reply(&h.call(Some("a:one"), compile.as_bytes()).unwrap()) else { panic!() };
    let authorize = format!(r#"{{"v":2,"m":"authorize","policy":"{id}","principal":{{"id":"bob","role":"member","projects":["P1"]}},"action":"read","table":"tasks","id":"T-1","row":{{"project":"P1","assignee":"bob","status":"todo"}},"context":{{}}}}"#);
    assert!(matches!(reply(&h.call(Some("a:one"), authorize.as_bytes()).unwrap()), Reply::Allow { allow: true }));
    assert!(matches!(reply(&h.call(Some("b:two"), authorize.as_bytes()).unwrap()), Reply::UnknownPolicy { .. }), "b:two never compiled it");
    assert!(matches!(reply(&h.call(None, authorize.as_bytes()).unwrap()), Reply::UnknownPolicy { .. }), "nor the tickets' instance");
    let Reply::Compiled { .. } = reply(&h.call(Some("b:two"), compile.as_bytes()).unwrap()) else { panic!() };
    let made = h.instantiated.load(Ordering::Relaxed);

    // 64 MiB of rows to a:one: over its 48 MiB → trap → error (MsgPolicy: an all-false mask).
    let big_row = format!(r#"["r",{{"pad":"{}"}}]"#, "x".repeat(1 << 20));
    let huge = format!(r#"{{"v":2,"m":"filter_rows","policy":"{id}","principal":{{"id":"bob"}},"action":"read","table":"tasks","rows":[{}]}}"#, vec![big_row; 64].join(","));
    assert!(h.call(Some("a:one"), huge.as_bytes()).is_err(), "over the memory limit must fail");
    assert_eq!(h.traps.load(Ordering::Relaxed), 1);
    let p = h.policy();
    let row = m(json!({"pad": "x"}));
    assert_eq!(p.filter_rows("a:one", &id, &m(json!({"id": "bob"})), "read", "tasks", &[("r", &row)]), vec![false], "the denial a caller sees");
    // b:two kept its compiled policy (no recompile, no new instance); a:one is made anew.
    assert!(matches!(reply(&h.call(Some("b:two"), authorize.as_bytes()).unwrap()), Reply::Allow { allow: true }));
    assert!(matches!(reply(&h.call(Some("a:one"), authorize.as_bytes()).unwrap()), Reply::UnknownPolicy { .. }), "a fresh instance knows nothing");
    assert_eq!(h.instantiated.load(Ordering::Relaxed), made + 1);
}
