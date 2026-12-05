// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A space query's CPU in the guardian PD (results/node-fuzz-z1-20261110.md, 11.11): the PD
//! answers one request at a time, so a query whose `where` or `order` makes every row cost
//! thousands of comparisons holds every other app on the node. A holder of `read` sends one
//! request of under 1 MiB (within `JSON_COST_MAX`); the table is any table it can read. Host
//! only; times are the host's (release), the PD under the emulator is several times slower.

use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};
use spark_proto::Frame;
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use uno_guardian_core::{Config, Guardian, MemStore, NoSink};
use uno_guardian_link::{DeferredOps, NoRunner, Service, VouchPolicy};

struct Fixed;
impl uno_guardian_core::Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

/// The tests' vouch key (vouch tickets are sealed with it; the PD's is random at every start).
const KEY: [u8; 32] = [0x5a; 32];

fn vp() -> VouchPolicy {
    VouchPolicy::new(KEY)
}

struct Open;
impl Policy for Open {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        vp().verify_ticket(ticket, check)
    }
    fn attenuate(&self, t: &str, r: bool, u: Option<u64>) -> Result<String, TicketError> {
        vp().attenuate(t, r, u)
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        vp().compile(space, policy)
    }
    fn allow(&self, _: &str, _: &str, _: &serde_json::Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        true
    }
}

type Svc = Service<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Fixed, Open>;

fn vouched(method: &str, path: &str) -> Vec<u8> {
    let h = [("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "1"), ("x-uno-ceiling", "space:create:shop, read:shop, op:shop/insert"), ("x-uno-now", "1700000000000"), ("content-type", "application/json")];
    json!({ "method": method, "path": path, "query": "", "headers": h.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>() }).to_string().into_bytes()
}

fn status(f: &Frame) -> (u16, Value) {
    let Frame::GuardianResp { head, body } = f else { panic!("{f:?}") };
    let h: Value = serde_json::from_slice(head).unwrap();
    (h["status"].as_u64().unwrap() as u16, serde_json::from_slice(body).unwrap_or(Value::Null))
}

const ROWS: usize = 10_000;

/// `shop:main` with `rows` rows in `accounts` (put straight into the store: the query reads
/// them as any rows).
fn node_of(rows: usize) -> Svc {
    let s = Service::new(Guardian::new(MemStore::new(), Arc::new(DeferredOps::new()), NoRunner, Fixed, Open, Config::default()), vp());
    let def = json!({"policy": "", "tables": {"accounts": {"columns": {"balance": "int"}}}});
    assert_eq!(status(&s.answer(1, &vouched("PUT", "/internal/space/shop%3Amain"), def.to_string().into_bytes()).1).0, 200);
    for i in 0..rows {
        s.guardian.store.tamper(&format!("s/shop:main/r/accounts/a{i:05}"), json!({"balance": i, "owner": format!("user-{i}")}).to_string().as_bytes());
    }
    s
}

fn node() -> Svc {
    node_of(ROWS)
}

fn query(s: &Svc, body: &Value) -> (u16, Value, f64) {
    let b = body.to_string().into_bytes();
    let t = Instant::now();
    let (st, v) = status(&s.answer(2, &vouched("POST", "/internal/space/shop%3Amain/query"), b).1);
    (st, v, t.elapsed().as_secs_f64() * 1000.0)
}

/// The heaviest bodies a reader can send within the guardian's JSON bound, each making every row
/// (or every comparison of the sort) cost thousands of steps.
fn heavy() -> Vec<(&'static str, Value)> {
    let n = 20_000;
    let names: Vec<Value> = (0..n).map(|i| json!(format!("nobody-{i}"))).collect();
    // `ne` on a missing field holds: every term is checked on every row (an object each: fewer)
    let terms: serde_json::Map<String, Value> = (0..4000).map(|i| (format!("f{i}"), json!({"ne": 1}))).collect();
    let order: Vec<Value> = (0..n).map(|i| json!(format!("g{i}"))).collect();
    vec![
        ("a long `in`", json!({"table": "accounts", "where": {"owner": {"in": names}}})),
        ("many terms", json!({"table": "accounts", "where": Value::Object(terms)})),
        ("a long `order`", json!({"table": "accounts", "order": order, "limit": 1})),
    ]
}

/// Before (11.11, host, release, 10 000 rows): each of these held the loop for seconds — see
/// the printed times. Now each is refused before any row is read: `400 query_too_complex`.
#[test]
fn a_heavy_query_is_refused_before_it_runs() {
    let s = node();
    for (name, body) in heavy() {
        assert!(uno_guardian_core::api::json_fits(body.to_string().as_bytes()), "{name}: within the JSON bound");
        let (st, v, ms) = query(&s, &body);
        println!("{name:<16}: {st} {} in {ms:.0} ms", v["error"]);
        assert_eq!((st, v["error"].as_str()), (400, Some("query_too_complex")), "{name}: {v}");
    }
}

/// Ordinary queries answer as before, a whole table of 10 000 rows included.
#[test]
fn ordinary_queries_answer() {
    let s = node();
    let ids: Vec<Value> = (0..1000).map(|i| json!(format!("user-{}", i * 7))).collect();
    for (name, body, rows) in [
        ("the whole table", json!({"table": "accounts", "limit": 1000}), 1000),
        ("an `in` of 1000", json!({"table": "accounts", "where": {"owner": {"in": ids}}, "limit": 1000}), 1000),
        ("terms and order", json!({"table": "accounts", "where": {"balance": {"gte": 100, "lt": 9000}, "owner": {"ne": "x"}}, "order": ["-balance", "owner"], "limit": 10}), 10),
        ("paging by id", json!({"table": "accounts", "where": {"id": {"gt": "a05000"}}, "order": ["id"], "limit": 1000}), 1000),
    ] {
        let (st, v, ms) = query(&s, &body);
        println!("{name:<16}: {st} in {ms:.0} ms");
        assert_eq!((st, v["rows"].as_array().map_or(0, |r| r.len())), (200, rows), "{name}: {v}");
    }
}

/// The most `where` allows ([`WHERE_TERMS_MAX`] conditions, [`WHERE_IN_MAX`] values) answers on
/// 10 000 rows; on a table of 40 000 the same query is over [`QUERY_STEPS_MAX`] — refused before
/// a row is compared — while a plain condition there answers.
#[test]
fn the_step_budget_follows_the_table() {
    use uno_guardian_core::api::{WHERE_IN_MAX, WHERE_TERMS_MAX};
    let most = || {
        let mut w = serde_json::Map::new();
        w.insert("owner".into(), json!({"in": (0..WHERE_IN_MAX).map(|i| json!(format!("user-{}", i * 3))).collect::<Vec<_>>()}));
        for i in 1..WHERE_TERMS_MAX {
            w.insert(format!("f{i}"), json!({"ne": 1}));
        }
        json!({"table": "accounts", "where": Value::Object(w), "order": ["-balance"], "limit": 5})
    };
    let (st, v, ms) = query(&node(), &most());
    println!("the most `where` on {ROWS} rows: {st} in {ms:.0} ms");
    assert_eq!((st, v["rows"].as_array().map_or(0, |r| r.len())), (200, 5), "{v}");
    let big = node_of(40_000);
    let (st, v, ms) = query(&big, &most());
    println!("the same on 40000 rows: {st} {} in {ms:.0} ms", v["error"]);
    assert_eq!((st, v["error"].as_str()), (400, Some("query_too_complex")), "{v}");
    let (st, v, ms) = query(&big, &json!({"table": "accounts", "where": {"owner": "user-39999"}}));
    println!("one condition on 40000 rows: {st} in {ms:.0} ms");
    assert_eq!((st, v["rows"][0]["id"].as_str()), (200, Some("a39999")), "{v}");
}
