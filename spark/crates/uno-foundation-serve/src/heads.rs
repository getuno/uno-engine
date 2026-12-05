// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Same ops → same heads (M1_SPEC §18 reconciliation, WP1 item 4): the demo spaces set up and driven
//! through host N's own stack (file store + in-process boa ops) with a fixed clock end at the
//! `(pos, hash)` heads recorded from the demo implementation (foundation/demo b21a27c, before the
//! core/policy split). The journal hashes cover the op, args, diff, author and time of every
//! entry, so any change in what gets committed changes them. The same heads come back after a
//! restart from the state directory.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use uno_guardian::biscuit_auth::KeyPair;
use uno_guardian::{Clock, Config, Guardian, OpRunner, Request, Response, Store, ticket};

use crate::filestore::FileStore;
use uno_jsrun::{JsOps, JsUpstream};

/// Recorded on foundation/demo b21a27c (`cargo test -p uno-foundation-serve heads -- --nocapture`).
pub(crate) const BANK_HEAD: (u64, &str) = (6, "fae0c50466246e9393495a418042c18c916adedd512172ec85895cfb460d75c9");
pub(crate) const TRACKER_HEAD: (u64, &str) = (8, "df7933d12cf3960c96dff2d637c0a6395d3045ea6e21e576f09d475be6714586");
/// sha256 over every entry hash of both spaces, in order: the whole journals, not just the heads.
pub(crate) const ALL_ENTRIES: &str = "c238f81fa29b74e9904a43190337226c2145a24bf4ceb826a3ee077a2e4024b4";

pub(crate) struct FixedClock(pub(crate) AtomicU64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub(crate) const T0: u64 = 1_792_000_000_000; // 2026-10-15
pub(crate) const EXPIRES: &str = "2026-10-31T00:00:00Z";

fn assemble(json_text: &str, policy: &str, op: &str, code: &str) -> Value {
    let mut v: Value = serde_json::from_str(json_text).unwrap();
    v["policy"] = json!(policy);
    v["ops"][op]["code"] = json!(code);
    v
}

/// The guardian of these tests over any op runner (`cell_tests` puts the op cell in).
pub(crate) type GOf<R> = Guardian<FileStore, R, JsUpstream, FixedClock>;
pub(crate) type G = GOf<JsOps>;

pub(crate) fn call<R: OpRunner>(g: &GOf<R>, method: &str, path: &str, t: &str, body: Option<Value>) -> Response {
    // Every request one second later: `at` of each entry differs and is part of its hash.
    g.clock.0.fetch_add(1000, Ordering::SeqCst);
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    g.handle(&Request {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: vec![("content-type".into(), "application/json".into()), ("authorization".into(), format!("Bearer {t}"))],
        body: body.map(|b| serde_json::to_vec(&b).unwrap()).unwrap_or_default(),
    })
}

pub(crate) fn head<R: OpRunner>(g: &GOf<R>, space: &str, t: &str) -> (u64, String) {
    let h = call(g, "GET", &format!("/v1/spaces/{space}/head"), t, None).json_body();
    (h["pos"].as_u64().unwrap(), h["hash"].as_str().unwrap().to_string())
}

fn status(r: &Response) -> (u16, String) {
    (r.status, r.json_body()["error"].as_str().unwrap_or_default().to_string())
}

/// The demo story on both spaces; returns the heads and the digest of all entry hashes.
pub(crate) fn drive<R: OpRunner>(g: &GOf<R>, key: &KeyPair) -> ((u64, String), (u64, String), String) {
    let tk = |user: &str, app: &str, space: &str, rights: &[&str]| ticket::issue(key, user, app, &[space], rights, EXPIRES).unwrap();
    let op = |space: &str, t: &str, body: Value| call(g, "POST", &format!("/v1/spaces/{space}/op"), t, Some(body));

    // bank:main — genesis, seed, transfers, a retry, refusals (nothing journaled), schema update.
    let bank = assemble(
        include_str!("../../../foundation/demo/bank/bank.json"),
        include_str!("../../../foundation/demo/bank/bank.cedar"),
        "transfer",
        include_str!("../../../foundation/demo/bank/transfer.js"),
    );
    let admin = tk("admin", "bank", "bank:main", &["read", "op", "admin"]);
    assert_eq!(call(g, "PUT", "/v1/spaces/bank:main", &admin, Some(bank.clone())).status, 200);
    for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/bank/seed.json")).unwrap() {
        assert_eq!(op("bank:main", &admin, s).status, 200);
    }
    let alice = tk("alice", "bank", "bank:main", &["read", "op"]);
    let bob = tk("bob", "bank", "bank:main", &["read", "op"]);
    let pay = |from: &str, to: &str, amount: i64, id: &str| json!({"op": "transfer", "args": {"from": from, "to": to, "amount": amount}, "id": id});
    assert_eq!(op("bank:main", &alice, pay("alice", "bob", 1000, "tx-1")).status, 200);
    let again = op("bank:main", &alice, pay("alice", "bob", 1000, "tx-1"));
    assert_eq!((again.status, again.header("x-uno-replay")), (200, Some("1")));
    assert_eq!(status(&op("bank:main", &alice, pay("alice", "bob", 7, "tx-1"))), (409, "id_reused".into()));
    assert_eq!(status(&op("bank:main", &bob, pay("alice", "bob", 1, "steal"))), (403, "denied_by_policy".into()));
    assert_eq!(status(&op("bank:main", &alice, pay("alice", "bob", 1_000_000, "big"))), (422, "invariant_failed".into()));
    assert_eq!(op("bank:main", &bob, pay("bob", "alice", 250, "tx-2")).status, 200);
    assert_eq!(status(&op("bank:main", &alice, json!({"op": "transfer", "args": {"from": "alice", "to": "bob", "amount": 1}, "id": "c", "if": {"pos": 1}}))), (409, "conflict".into()));
    let mut bank2 = bank.clone();
    bank2["tables"]["accounts"]["invariants"] = json!(["required owner", "required balance", "balance >= 100"]);
    assert_eq!(call(g, "PUT", "/v1/spaces/bank:main", &admin, Some(bank2)).status, 200);
    assert_eq!(op("bank:main", &admin, json!({"op": "insert", "args": {"table": "accounts", "id": "carol", "row": {"owner": "carol", "balance": 300}}, "id": "seed-carol"})).status, 200);

    // tracker:acme — genesis, seed, status changes by assignee and manager, a refusal, a delete.
    let tracker = assemble(
        include_str!("../../../foundation/demo/tracker/tracker.json"),
        include_str!("../../../foundation/demo/tracker/tracker.cedar"),
        "set_status",
        include_str!("../../../foundation/demo/tracker/set_status.js"),
    );
    let tadmin = tk("admin", "tracker", "tracker:acme", &["read", "op", "admin"]);
    assert_eq!(call(g, "PUT", "/v1/spaces/tracker:acme", &tadmin, Some(tracker)).status, 200);
    for s in serde_json::from_str::<Vec<Value>>(include_str!("../../../foundation/demo/tracker/seed.json")).unwrap() {
        assert_eq!(op("tracker:acme", &tadmin, s).status, 200);
    }
    let talice = tk("alice", "tracker", "tracker:acme", &["read", "op"]);
    let tbob = tk("bob", "tracker", "tracker:acme", &["read", "op"]);
    let set = |task: &str, st: &str, id: &str| json!({"op": "set_status", "args": {"task": task, "status": st}, "id": id});
    assert_eq!(op("tracker:acme", &tbob, set("T-1", "doing", "s-1")).status, 200);
    assert_eq!(status(&op("tracker:acme", &tbob, set("T-3", "done", "s-2"))).0, 403);
    assert_eq!(op("tracker:acme", &talice, set("T-3", "done", "s-3")).status, 200);
    assert_eq!(status(&op("tracker:acme", &talice, set("T-2", "lost", "s-4"))).0, 422);
    let del = op("tracker:acme", &tadmin, json!({"op": "delete", "args": {"table": "tasks", "id": "T-2"}, "id": "d-1"}));
    assert_eq!(del.status, 200, "{}", String::from_utf8_lossy(&del.body));

    let mut all = String::new();
    for space in ["bank:main", "tracker:acme"] {
        let log = call(g, "GET", &format!("/v1/spaces/{space}/log?limit=1000"), if space == "bank:main" { &admin } else { &tadmin }, None).json_body();
        for e in log["entries"].as_array().unwrap() {
            all.push_str(e["hash"].as_str().unwrap());
        }
        let v = call(g, "GET", &format!("/v1/spaces/{space}/verify"), if space == "bank:main" { &admin } else { &tadmin }, None).json_body();
        assert_eq!(v["ok"], true, "{space}: {v}");
    }
    (head(g, "bank:main", &alice), head(g, "tracker:acme", &talice), uno_space::sha256_hex(all.as_bytes()))
}

pub(crate) fn guardian(store: FileStore, key: &KeyPair) -> G {
    // The instruction budget stays the production one (it is what makes the heads
    // deterministic); the 50 ms wall budget is a guard against slow code in production, and in a
    // debug build with every test of the crate running at once it turned ops into 422 by load.
    let ops = JsOps { limits: uno_jsrun::Limits { wall: std::time::Duration::from_secs(10), ..uno_jsrun::Limits::OP } };
    Guardian::new(store, ops, JsUpstream::default(), FixedClock(AtomicU64::new(T0)), Config { root: key.public(), public_url: Some("https://fnd.test".into()) })
}

fn heads_over(store_spec: &dyn Fn(&std::path::Path) -> String, tag: &str) {
    let dir = std::env::temp_dir().join(format!("fnd-heads-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let key = KeyPair::new();
    let (bank, tracker, all) = {
        let (store, _) = crate::filestore::open_sized(&dir, &store_spec(&dir), 64).unwrap();
        drive(&guardian(store, &key), &key)
    };
    println!("BANK_HEAD = ({}, \"{}\")\nTRACKER_HEAD = ({}, \"{}\")\nALL_ENTRIES = \"{}\"", bank.0, bank.1, tracker.0, tracker.1, all);
    assert_eq!((bank.0, bank.1.as_str()), BANK_HEAD);
    assert_eq!((tracker.0, tracker.1.as_str()), TRACKER_HEAD);
    assert_eq!(all, ALL_ENTRIES);
    // Restart from the state directory: the same heads, the chains verify.
    let (store, n) = crate::filestore::open_sized(&dir, &store_spec(&dir), 64).unwrap();
    assert!(n > 0);
    assert!(!store.list("s/").unwrap().is_empty());
    let g = guardian(store, &key);
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXPIRES).unwrap();
    assert_eq!(head(&g, "bank:main", &admin), (BANK_HEAD.0, BANK_HEAD.1.to_string()));
    let tadmin = ticket::issue(&key, "admin", "tracker", &["tracker:acme"], &["read", "op", "admin"], EXPIRES).unwrap();
    assert_eq!(head(&g, "tracker:acme", &tadmin), (TRACKER_HEAD.0, TRACKER_HEAD.1.to_string()));
    assert_eq!(call(&g, "GET", "/v1/spaces/bank:main/verify", &admin, None).json_body()["ok"], true);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn demo_heads_match_the_recorded_ones_and_survive_a_restart() {
    heads_over(&|_| String::new(), "file");
}

/// The same story over `uno-store-log` (FND_STORE=log:…): the same heads, before and after a
/// restart (M1_SPEC §18 reconciliation).
#[test]
fn demo_heads_are_the_same_over_uno_store_log() {
    heads_over(&|d| format!("log:{}", d.join("journal.img").display()), "log");
}

/// The same story over the Storage PD itself (FND_STORE=pdsim:…): the Guardian speaks fnd-log to
/// the PD's real code on the native harness; the same heads before and after a restart.
#[test]
fn demo_heads_are_the_same_over_the_storage_pd() {
    heads_over(&|d| format!("pdsim:{}", d.join("journal.img").display()), "pdsim");
}

/// A journal written by the PD (`pdsim:`) opens as `log:` with the same heads, and the other way
/// round: one format everywhere (M1_SPEC §15).
#[test]
fn journal_written_by_the_storage_pd_opens_as_log_and_back() {
    let dir = std::env::temp_dir().join(format!("fnd-heads-xfmt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let key = KeyPair::new();
    let img = dir.join("journal.img");
    let (bank, tracker, _) = {
        let (store, _) = crate::filestore::open_sized(&dir, &format!("pdsim:{}", img.display()), 64).unwrap();
        drive(&guardian(store, &key), &key)
    };
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXPIRES).unwrap();
    let tadmin = ticket::issue(&key, "admin", "tracker", &["tracker:acme"], &["read", "op", "admin"], EXPIRES).unwrap();
    for (round, kind) in ["log", "pdsim", "log"].iter().enumerate() {
        let (store, n) = crate::filestore::open_sized(&dir, &format!("{kind}:{}", img.display()), 64).unwrap();
        assert!(n > 0, "{kind}: replayed nothing");
        let g = guardian(store, &key);
        println!("xfmt round {round} {kind}: {n} batches replayed, bank head after drive {bank:?}, now {:?}", head(&g, "bank:main", &admin));
        assert_eq!(head(&g, "bank:main", &admin).0, bank.0 + round as u64, "{kind}");
        assert_eq!(head(&g, "tracker:acme", &tadmin), tracker, "{kind}");
        assert_eq!(call(&g, "GET", "/v1/spaces/bank:main/verify", &admin, None).json_body()["ok"], true, "{kind}");
        let body = json!({"op": "insert", "args": {"table": "accounts", "id": format!("erin-{round}"), "row": {"owner": "erin", "balance": 150}}, "id": format!("xfmt-{round}")});
        let r = call(&g, "POST", "/v1/spaces/bank:main/op", &admin, Some(body));
        assert_eq!(r.status, 200, "{kind}: {}", String::from_utf8_lossy(&r.body));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The demo story, then thousands of transfers — more than the journal ring of a 32 MiB file
/// (7 segments of 4 MiB) holds — then a restart: checkpoints kept the ring from filling, and the restart gives the
/// same heads and verifying chains.
#[test]
fn demo_workload_fills_past_the_ring_and_restarts_with_the_same_heads() {
    ring_over("log");
}

/// The same over the Storage PD: the PD asks for the checkpoints (`Durable.want_checkpoint`), the
/// Guardian writes them, the ring wraps and the restarts replay from a snapshot.
#[test]
fn demo_workload_fills_past_the_ring_over_the_storage_pd() {
    ring_over("pdsim");
}

fn ring_over(kind: &str) {
    let dir = std::env::temp_dir().join(format!("fnd-heads-ring-{kind}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let spec = format!("{kind}:{}", dir.join("journal.img").display());
    let policy = crate::logsink::Policy { bytes: 1 << 20, batches: 100_000 };
    let key = KeyPair::new();
    let open = || crate::filestore::open_policy(&dir, &spec, 32, policy).unwrap();
    let tk = |user: &str, space: &str, app: &str, rights: &[&str]| ticket::issue(&key, user, app, &[space], rights, EXPIRES).unwrap();
    let admin = tk("admin", "bank:main", "bank", &["read", "op", "admin"]);
    let tadmin = tk("admin", "tracker:acme", "tracker", &["read", "op", "admin"]);
    let (bank, tracker, checkpoints, ring) = {
        let (store, _) = open();
        let g = guardian(store, &key);
        drive(&g, &key);
        let alice = tk("alice", "bank:main", "bank", &["read", "op"]);
        let bob = tk("bob", "bank:main", "bank", &["read", "op"]);
        for i in 0..7000 {
            let (t, from, to) = if i % 2 == 0 { (&alice, "alice", "bob") } else { (&bob, "bob", "alice") };
            let body = json!({"op": "transfer", "args": {"from": from, "to": to, "amount": 1}, "id": format!("fill-{i}")});
            let r = call(&g, "POST", "/v1/spaces/bank:main/op", t, Some(body));
            assert_eq!(r.status, 200, "op {i}: {}", String::from_utf8_lossy(&r.body));
        }
        let (cps, ring) = match g.store.sink().inner() {
            crate::filestore::HostSink::Log(s) => (s.checkpoints.load(Ordering::Relaxed), s.ring()),
            crate::filestore::HostSink::Pd(s) => (s.checkpoints.load(Ordering::Relaxed), s.ring()),
            crate::filestore::HostSink::File(_) => unreachable!(),
        };
        (head(&g, "bank:main", &admin), head(&g, "tracker:acme", &tadmin), cps, ring)
    };
    assert!(bank.0 > 7000, "{bank:?}");
    println!("ring fill: bank head {}, {checkpoints} checkpoints, segment seq {} of {} segments", bank.0, ring.0, ring.1);
    assert!(checkpoints >= 3, "checkpoints: {checkpoints}");
    assert!(ring.0 > ring.1 as u64, "the ring wrapped: segment seq {} of {} segments", ring.0, ring.1);
    let size = std::fs::metadata(dir.join("journal.img")).unwrap().len();
    assert_eq!(size, 32 << 20, "the file did not grow");
    let mut expect_bank = bank.clone();
    for round in 0..2 {
        let (store, n) = open();
        assert!(n < 7000, "replay starts from a snapshot: {n} batches");
        println!("restart {round}: {n} batches replayed after the snapshot");
        let g = guardian(store, &key);
        assert_eq!(head(&g, "bank:main", &admin), expect_bank, "round {round}");
        assert_eq!(head(&g, "tracker:acme", &tadmin), tracker);
        for (space, t) in [("bank:main", &admin), ("tracker:acme", &tadmin)] {
            assert_eq!(call(&g, "GET", &format!("/v1/spaces/{space}/verify"), t, None).json_body()["ok"], true, "{space}");
        }
        // Still writable after the restart; the next restart sees that too.
        let body = json!({"op": "insert", "args": {"table": "accounts", "id": format!("dave-{round}"), "row": {"owner": "dave", "balance": 500}}, "id": format!("after-restart-{round}")});
        let r = call(&g, "POST", "/v1/spaces/bank:main/op", &admin, Some(body));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        expect_bank = head(&g, "bank:main", &admin);
        assert_eq!(expect_bank.0, bank.0 + 1 + round);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
