// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! M1 WP1: group commit, the durability rule, and the policy behind its wire messages.

use std::sync::atomic::{AtomicU64, Ordering};

use biscuit_auth::KeyPair;
use serde_json::{Value, json};

use crate::sink::Replay;
use crate::*;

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

const T0: u64 = 1_792_000_000_000;
const EXP: &str = "2026-10-31T00:00:00Z";

fn req(method: &str, path: &str, t: &str, body: Value) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("authorization".into(), format!("Bearer {t}"))],
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn bank_def() -> Value {
    let mut v: Value = serde_json::from_str(include_str!("../../../foundation/demo/bank/bank.json")).unwrap();
    v["policy"] = json!(include_str!("../../../foundation/demo/bank/bank.cedar"));
    v["ops"]["transfer"]["code"] = json!(include_str!("../../../foundation/demo/bank/transfer.js"));
    v
}

/// PUT bank:main, seed it, and a few more requests; returns (statuses, head) — the journal's
/// content is fixed by the clock, so heads compare across policy engines.
fn story<J: JournalSink, P: Policy>(g: &uno_guardian_core::Guardian<MemStore<J>, NoRun, NoRun, Fixed, P>, key: &KeyPair) -> (Vec<u16>, Value, Vec<String>) {
    let admin = ticket::issue(key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXP).unwrap();
    let alice = ticket::issue(key, "alice", "bank", &["bank:main"], &["read", "op"], EXP).unwrap();
    let mut st = vec![g.handle(&req("PUT", "/v1/spaces/bank:main", &admin, bank_def())).status];
    for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/bank/seed.json")).unwrap() {
        st.push(g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, s)).status);
    }
    let up = |id: &str, n: i64| json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": n}}, "id": id});
    st.push(g.handle(&req("POST", "/v1/spaces/bank:main/op", &alice, up("a-1", 1))).status); // policy: 403
    st.push(g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, up("u-1", 7))).status);
    st.push(g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, up("u-2", -1))).status); // invariant: 422
    let q = g.handle(&req("POST", "/v1/spaces/bank:main/query", &alice, json!({"table": "accounts"}))).json_body();
    let seen = q["rows"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
    st.push(g.handle(&req("GET", "/v1/spaces/bank:main/head", "garbage", Value::Null)).status);
    let head = g.handle(&req("GET", "/v1/spaces/bank:main/head", &alice, Value::Null)).json_body();
    (st, head, seen)
}

#[test]
fn the_policy_behind_wire_messages_commits_the_same_journal() {
    let key = KeyPair::new();
    let native = uno_guardian_core::Guardian::new(
        MemStore::with_sink_empty(MemSink::new()),
        NoRun,
        NoRun,
        Fixed(AtomicU64::new(T0)),
        NativePolicy::new(key.public()),
        uno_guardian_core::Config::default(),
    );
    let engine = NativePolicy::new(key.public());
    let wired = uno_guardian_core::Guardian::new(
        MemStore::with_sink_empty(MemSink::new()),
        NoRun,
        NoRun,
        Fixed(AtomicU64::new(T0)),
        MsgPolicy::new(|_: Option<&str>, b: &[u8]| Ok(uno_policy::dispatch(&engine, b))),
        uno_guardian_core::Config::default(),
    );
    let a = story(&native, &key);
    let b = story(&wired, &key);
    assert_eq!(a.0, vec![200, 200, 200, 403, 200, 422, 403]);
    assert_eq!(a.2, vec!["alice"], "Cedar filters rows");
    assert_eq!(a, b);
    assert_eq!(native.store.sink().batches(), wired.store.sink().batches(), "byte-identical journals");
}

#[test]
fn group_commit_one_flush_for_a_queue_and_answers_wait_for_it() {
    let key = KeyPair::new();
    let g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    let (st, _, _) = story(&g.0, &key);
    assert!(st.iter().all(|s| *s != 503));
    assert_eq!(g.store.sink().durable(), g.store.watermark(), "every answer left after its flush");
    let flushes = g.store.sink().flushes();
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXP).unwrap();
    let queue: Vec<Request> = (0..10)
        .map(|i| req("POST", "/v1/spaces/bank:main/op", &admin, json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": i}}, "id": format!("q-{i}")})))
        .collect();
    let answers = g.handle_queue(&queue);
    assert!(answers.iter().all(|a| a.status == 200));
    let pos: Vec<u64> = answers.iter().map(|a| a.json_body()["pos"].as_u64().unwrap()).collect();
    assert_eq!(pos, (pos[0]..pos[0] + 10).collect::<Vec<_>>(), "in order, one entry each");
    assert_eq!(g.store.sink().flushes(), flushes + 1, "ten commits, one flush");
    assert_eq!(g.store.sink().durable(), g.store.watermark());
    // A restart from the journal: the same chain.
    let (r, _) = MemStore::with_sink(MemSink::from_batches(g.store.sink().batches())).unwrap();
    let g2 = Guardian::new(r, NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    let v = g2.handle(&req("GET", "/v1/spaces/bank:main/verify", &admin, Value::Null)).json_body();
    assert_eq!((v["ok"].clone(), v["pos"].clone()), (json!(true), json!(pos[9])));
}

/// A disk that takes appends and then fails to flush.
#[derive(Default)]
struct FailingFlush {
    mem: MemSink,
    fail: std::sync::atomic::AtomicBool,
}
impl JournalSink for FailingFlush {
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        self.mem.append(b)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError("FLUSH failed".into()));
        }
        self.mem.flush(lsn)
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        self.mem.replay()
    }
}

#[test]
fn a_failed_flush_is_never_answered_as_done() {
    let key = KeyPair::new();
    let g = Guardian::new(MemStore::with_sink_empty(FailingFlush::default()), NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    story(&g.0, &key);
    g.store.sink().fail.store(true, Ordering::SeqCst);
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXP).unwrap();
    let op = json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": 1}}, "id": "lost"});
    let r = g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, op.clone()));
    assert_eq!((r.status, r.json_body()["error"].clone()), (503, json!("storage_failed")));
    assert_eq!(r.header("access-control-allow-origin"), Some("*"));
    // It stays down: reads that could show the unflushed commit, and new writes, are refused.
    let q = g.handle(&req("POST", "/v1/spaces/bank:main/query", &admin, json!({"table": "accounts"})));
    assert_eq!(q.status, 503);
    let again = g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": 2}}, "id": "x"})));
    assert_eq!(again.status, 503);
    // What a restart sees: only what was flushed — the lost op is not in the journal.
    let durable = g.store.sink().mem.durable() as usize;
    let (r, n) = MemStore::with_sink(MemSink::from_batches(g.store.sink().mem.batches()[..durable].to_vec())).unwrap();
    assert_eq!(n, durable);
    let g2 = Guardian::new(r, NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    let r = g2.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, op));
    assert_eq!((r.status, r.header("x-uno-replay")), (200, None), "the retry runs anew");
}

/// Row filtering by rules (Cedar partial evaluation, evaluated in the core) answers the demo's
/// queries exactly as full Cedar does — natively and over wire messages; MsgPolicy's map of
/// policy texts stays bounded and a forgotten text is simply sent again.
#[cfg(feature = "predicates")]
#[test]
fn row_rules_answer_like_full_cedar_and_the_text_map_is_bounded() {
    let key = KeyPair::new();
    let mk = |p| uno_guardian_core::Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed(AtomicU64::new(T0)), p, uno_guardian_core::Config::default());
    let full = mk(NativePolicy::new(key.public()));
    let a = story(&full, &key);
    let ruled = uno_guardian_core::Guardian::new(
        MemStore::with_sink_empty(MemSink::new()),
        NoRun,
        NoRun,
        Fixed(AtomicU64::new(T0)),
        RowRules::new(NativePolicy::new(key.public())),
        uno_guardian_core::Config::default(),
    );
    assert_eq!(story(&ruled, &key), a);
    assert_eq!(ruled.policy.stats(), (1, 0), "alice's read rule, representable");
    let engine = NativePolicy::new(key.public());
    let wired = uno_guardian_core::Guardian::new(
        MemStore::with_sink_empty(MemSink::new()),
        NoRun,
        NoRun,
        Fixed(AtomicU64::new(T0)),
        RowRules::new(MsgPolicy::with_capacity(|_: Option<&str>, b: &[u8]| Ok(uno_policy::dispatch(&engine, b)), 1)),
        uno_guardian_core::Config::default(),
    );
    assert_eq!(story(&wired, &key), a);
    assert_eq!(wired.policy.stats(), (1, 0));
    // Two policy texts through a map of one: it keeps one, decisions stay right.
    let m = &wired.policy.inner;
    let other = m.compile("other:x", "permit(principal, action, resource) when { resource.n > 1 };").unwrap();
    assert_eq!(m.known_texts(), 1);
    let rows = [json!({"n": 1}), json!({"n": 5})];
    let rows: Vec<(&str, &serde_json::Map<String, Value>)> = rows.iter().map(|r| ("r", r.as_object().unwrap())).collect();
    let me = json!({"id": "u"}).as_object().unwrap().clone();
    assert_eq!(wired.policy.filter_rows("other:x", &other, &me, "read", "t", &rows), vec![false, true]);
    let (_, _, seen) = story(&wired, &key);
    assert_eq!(seen, vec!["alice"], "bank's text is sent again after being forgotten");
}

/// M6-lite (docs/M6_LITE.md): the store keeps the last `history` entries of a space and the
/// retry ids of those; `log` and `verify` answer from the base; a restart from the journal gives
/// the same window; a space with a longer history (written before the window) catches up.
#[test]
fn the_store_keeps_a_window_of_history() {
    const W: u64 = 8;
    let key = KeyPair::new();
    let mut g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    g.config.history = 0; // first all of it, as a node before the window
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXP).unwrap();
    let up = |id: &str, n: i64| json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": n}}, "id": id});
    let op = |g: &Guardian<MemStore<MemSink>, NoRun, NoRun, Fixed>, id: &str, n: i64| {
        let r = g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, up(id, n)));
        assert_eq!(r.status, 200, "{id}: {:?}", r.json_body());
        r.json_body()["pos"].as_u64().unwrap()
    };
    let count = |g: &Guardian<MemStore<MemSink>, NoRun, NoRun, Fixed>, what: &str| g.store.scan(&format!("s/bank:main/{what}/")).unwrap().len() as u64;
    let verify = |g: &Guardian<MemStore<MemSink>, NoRun, NoRun, Fixed>| g.handle(&req("GET", "/v1/spaces/bank:main/verify", &admin, Value::Null)).json_body();
    assert_eq!(g.handle(&req("PUT", "/v1/spaces/bank:main", &admin, bank_def())).status, 200);
    for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/bank/seed.json")).unwrap() {
        assert_eq!(g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, s)).status, 200);
    }
    for i in 0..40 {
        op(&g, &format!("u-{i}"), i);
    }
    let head = op(&g, "u-40", 40);
    assert_eq!(count(&g, "j"), head + 1, "without a window every entry stays");
    assert_eq!(verify(&g)["rows"], "checked");

    // The window comes in: each commit moves out at most TRIM_STEP, until W are left.
    g.config.history = W;
    let mut last = head;
    let mut held = vec![count(&g, "j")];
    while count(&g, "j") > W {
        last = op(&g, &format!("c-{last}"), last as i64);
        held.push(count(&g, "j"));
    }
    assert!(held.windows(2).all(|w| w[0] - w[1] <= uno_guardian_core::engine::TRIM_STEP - 1), "catches up step by step: {held:?}");
    for i in 0..20 {
        last = op(&g, &format!("v-{i}"), i);
        assert_eq!(count(&g, "j"), W);
    }
    assert!(count(&g, "i") <= W, "only the ids of the entries held: {}", count(&g, "i"));
    let base = last + 1 - W;
    let v = verify(&g);
    assert_eq!((v["ok"].clone(), v["pos"].clone(), v["base"].clone(), v["rows"].clone()), (json!(true), json!(last), json!(base), json!("not checked")));
    assert_eq!(v["older"], json!("copy"), "the rest of the chain is checked on the copy (M6)");
    let log = g.handle(&req("GET", "/v1/spaces/bank:main/log", &admin, Value::Null)).json_body();
    assert_eq!(log["base"], json!(base));
    assert_eq!(log["older"], json!("copy"), "asked from 0, answered from the base: the rest is on the copy (M6)");
    let ps: Vec<u64> = log["entries"].as_array().unwrap().iter().map(|e| e["pos"].as_u64().unwrap()).collect();
    assert_eq!(ps, (base..=last).collect::<Vec<_>>());

    // A retry inside the window answers its entry; one that left it is a new request.
    assert_eq!(op(&g, "v-19", 19), last, "the latest id: a replay");
    assert_eq!(op(&g, "v-0", 0), last + 1, "v-0 left the window: committed again");
    last += 1;

    // A restart from the journal: the same window, the same answers.
    let (r, _) = MemStore::with_sink(MemSink::from_batches(g.store.sink().batches())).unwrap();
    let mut g2 = Guardian::new(r, NoRun, NoRun, Fixed(AtomicU64::new(T0 + 1_000_000)), Config { root: key.public(), public_url: None });
    g2.config.history = W;
    assert_eq!(verify(&g2), verify(&g));
    assert_eq!((count(&g2, "j"), count(&g2, "i")), (count(&g, "j"), count(&g, "i")));
    assert_eq!(op(&g2, "v-0", 0), last, "the retry recorded before the restart");
    // The rows are what they were: the last update of bob wins.
    let q = g2.handle(&req("POST", "/v1/spaces/bank:main/query", &admin, json!({"table": "accounts"}))).json_body();
    let bob = q["rows"].as_array().unwrap().iter().find(|r| r["id"] == "bob").unwrap().clone();
    assert_eq!(bob["balance"], json!(0));
}

/// A space nobody writes any more keeps its history until `compact_all` (run at start): then it
/// is down to the window too, in batches that the journal and a restart see like any other.
#[test]
fn a_quiet_space_is_compacted_at_start() {
    const W: u64 = 8;
    let key = KeyPair::new();
    let mut g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    g.config.history = 0;
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXP).unwrap();
    assert_eq!(g.handle(&req("PUT", "/v1/spaces/bank:main", &admin, bank_def())).status, 200);
    for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/bank/seed.json")).unwrap() {
        assert_eq!(g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, s)).status, 200);
    }
    for i in 0..40 {
        let up = json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": i}}, "id": format!("u-{i}")});
        assert_eq!(g.handle(&req("POST", "/v1/spaces/bank:main/op", &admin, up)).status, 200);
    }
    let count = |g: &Guardian<MemStore<MemSink>, NoRun, NoRun, Fixed>, what: &str| g.store.scan(&format!("s/bank:main/{what}/")).unwrap().len() as u64;
    let head = g.handle(&req("GET", "/v1/spaces/bank:main/head", &admin, Value::Null)).json_body();
    let (pos, hash) = (head["pos"].as_u64().unwrap(), head["hash"].clone());
    assert_eq!(count(&g, "j"), pos + 1);
    assert_eq!(g.compact_all(5).unwrap(), (1, 0), "no window: nothing to do");
    g.config.history = W;
    assert_eq!(g.compact_all(5).unwrap(), (1, pos + 1 - W));
    assert_eq!(g.compact_all(5).unwrap(), (1, 0), "done once");
    assert_eq!((count(&g, "j"), count(&g, "i") <= W), (W, true));
    let after = g.handle(&req("GET", "/v1/spaces/bank:main/head", &admin, Value::Null)).json_body();
    assert_eq!((after["pos"].as_u64().unwrap(), after["hash"].clone()), (pos, hash), "the head did not move");
    let v = g.handle(&req("GET", "/v1/spaces/bank:main/verify", &admin, Value::Null)).json_body();
    assert_eq!((v["ok"].clone(), v["base"].clone()), (json!(true), json!(pos + 1 - W)));
    let (r, _) = MemStore::with_sink(MemSink::from_batches(g.store.sink().batches())).unwrap();
    let g2 = Guardian::new(r, NoRun, NoRun, Fixed(AtomicU64::new(T0 + 1_000_000)), Config { root: key.public(), public_url: None });
    assert_eq!(g2.handle(&req("GET", "/v1/spaces/bank:main/verify", &admin, Value::Null)).json_body(), v);
    assert_eq!(count(&g2, "j"), W);
}

/// The node's budget: the window of each space is the budget shared by the spaces (within
/// `history_min` ..= `history`), so many spaces do not multiply the memory history takes.
#[test]
fn the_history_budget_is_shared_by_the_spaces() {
    let key = KeyPair::new();
    let mut g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed(AtomicU64::new(T0)), Config { root: key.public(), public_url: None });
    (g.config.history, g.config.history_total, g.config.history_min) = (8, 16, 2);
    let names = ["bank:a", "bank:b", "bank:c", "bank:d"];
    let admin = ticket::issue(&key, "admin", "bank", &names, &["read", "op", "admin"], EXP).unwrap();
    let count = |g: &Guardian<MemStore<MemSink>, NoRun, NoRun, Fixed>, sp: &str| g.store.scan(&format!("s/{sp}/j/")).unwrap().len() as u64;
    for (n, sp) in names.iter().enumerate() {
        assert_eq!(g.handle(&req("PUT", &format!("/v1/spaces/{sp}"), &admin, bank_def())).status, 200);
        for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/bank/seed.json")).unwrap() {
            assert_eq!(g.handle(&req("POST", &format!("/v1/spaces/{sp}/op"), &admin, s)).status, 200);
        }
        for i in 0..20 {
            let up = json!({"op": "update", "args": {"table": "accounts", "id": "bob", "set": {"balance": i}}, "id": format!("u-{i}")});
            assert_eq!(g.handle(&req("POST", &format!("/v1/spaces/{sp}/op"), &admin, up)).status, 200);
        }
        assert_eq!(g.window(), (16 / (n as u64 + 1)).clamp(2, 8), "the window shrinks as spaces come");
    }
    assert_eq!(g.window(), 4);
    // The first spaces were written with a wider window: the start's compaction brings them in.
    assert_eq!(g.compact_all(256).unwrap().0, 4);
    for sp in names {
        assert_eq!(count(&g, sp), 4, "{sp}");
        let v = g.handle(&req("GET", &format!("/v1/spaces/{sp}/verify"), &admin, Value::Null)).json_body();
        assert_eq!(v["ok"], json!(true), "{sp}: {v}");
    }
}
