// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy engine natively vs in Wasmtime (M1 round 2): per-call cost, instance cost and
//! memory, and a whole `POST …/op` through the guardian with each behind a `TicketCache`.
//!
//!   cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module,predicates --crate-type cdylib
//!   cargo run --release -p uno-policy-host --example bench_host [-- N]

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{Map, Value, json};
use uno_guardian_core::policy::{Policy, Resource, TicketCheck};
use uno_guardian_core::{Clock, Config, Guardian, MemStore, NoSink, OpRunner, Request, Response, RunError, TicketCache, Upstream, UpstreamReply};
use uno_policy::biscuit_auth::KeyPair;
use uno_policy::{NativePolicy, ticket};
use uno_policy_host::{Options, PolicyHost, default_wasm_path, precompile};

const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");
const NOW: u64 = 1_792_000_000;

fn m(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn time(name: &str, n: usize, mut f: impl FnMut()) {
    let mut lat = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f();
        lat.push(t.elapsed());
    }
    lat.sort();
    let q = |p: f64| lat[((lat.len() as f64 * p) as usize).min(lat.len() - 1)].as_secs_f64() * 1e6;
    println!("{name:<52} p50 {:>8.1} µs  p99 {:>8.1} µs", q(0.5), q(0.99));
}

fn engines(p: &dyn Policy, label: &str, n: usize, t: &str) {
    let chk = Some(TicketCheck { now_s: NOW, operation: "read", space: Some("tracker:acme") });
    time(&format!("{label}: verify_ticket (no cache)"), n / 10, || {
        black_box(p.verify_ticket(t, chk).unwrap());
    });
    let id = p.compile("tracker:acme", TRACKER).unwrap();
    time(&format!("{label}: compile (already compiled)"), n, || {
        black_box(p.compile("tracker:acme", TRACKER).unwrap());
    });
    let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
    let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo", "title": "Fix login"}));
    let ctx = json!({"args": {"task": "T-1", "status": "done"}});
    time(&format!("{label}: allow (op:set_status)"), n, || {
        black_box(p.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &ctx));
    });
    let rows: Vec<(String, Map<String, Value>)> =
        (0..20).map(|i| (format!("T-{i}"), m(json!({"project": if i % 2 == 0 { "P1" } else { "P2" }, "assignee": "alice", "status": "todo"})))).collect();
    let refs: Vec<(&str, &Map<String, Value>)> = rows.iter().map(|(i, r)| (i.as_str(), r)).collect();
    time(&format!("{label}: filter_rows (20 rows)"), n / 4, || {
        black_box(p.filter_rows("tracker:acme", &id, &bob, "read", "tasks", &refs));
    });
}

struct Fixed(AtomicU64);
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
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

fn full_op<P: Policy>(label: &str, p: P, key: &KeyPair, n: usize) {
    let g = Guardian::new(MemStore::with_sink_empty(NoSink), NoRun, NoRun, Fixed(AtomicU64::new(NOW * 1000)), TicketCache::new(p), Config::default());
    let admin = ticket::issue(key, "admin", "bench", &["bench:one"], &["read", "op", "admin"], "2099-01-01T00:00:00Z").unwrap();
    let def = json!({"tables": {"kv": {"invariants": ["n >= 0"]}}, "policy": "permit(principal == User::\"admin\", action, resource);"});
    assert_eq!(g.handle(&req("PUT", "/v1/spaces/bench:one", &admin, def)).status, 200);
    assert_eq!(g.handle(&req("POST", "/v1/spaces/bench:one/op", &admin, json!({"op": "insert", "args": {"table": "kv", "id": "k", "row": {"n": 0}}, "id": "s"}))).status, 200);
    let reqs: Vec<Request> = (0..n).map(|i| req("POST", "/v1/spaces/bench:one/op", &admin, json!({"op": "update", "args": {"table": "kv", "id": "k", "set": {"n": i}}, "id": format!("u{i}")}))).collect();
    let mut it = reqs.iter();
    time(&format!("{label}: full op (ticket cached), MemStore"), n, || {
        let r = g.handle(it.next().unwrap());
        debug_assert_eq!(r.status, 200);
        black_box(r);
    });
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10_000);
    let wasm = std::fs::read(default_wasm_path()).expect("build uno_policy.wasm first (see the header)");
    let key = KeyPair::new();
    let hex = key.public().to_bytes_hex();
    let t = ticket::issue(&key, "bob", "tracker", &["tracker:acme"], &["read", "op"], "2099-01-01T00:00:00Z").unwrap();
    println!("module {} bytes; {n} calls each\n", wasm.len());

    let t0 = Instant::now();
    let host = PolicyHost::from_wasm(&wasm, &hex, Options::default()).unwrap();
    println!("compile module (Cranelift) + first instance: {:.0} ms", t0.elapsed().as_secs_f64() * 1e3);
    let cwasm = precompile(host.engine(), &wasm).unwrap();
    let t0 = Instant::now();
    // SAFETY: made just above.
    let aot = unsafe { PolicyHost::from_cwasm(&cwasm, &hex, Options::default()) }.unwrap();
    println!("load AOT artifact ({} bytes) + first instance: {:.1} ms", cwasm.len(), t0.elapsed().as_secs_f64() * 1e3);
    drop(aot);

    // Instances: cost to make one, and its linear memory before / after compiling a policy.
    let p = host.policy();
    let before = host.memory_bytes(None).unwrap();
    let rss_kb = || -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
            .unwrap_or(0)
    };
    let rss0 = rss_kb();
    let t0 = Instant::now();
    const SPACES: usize = 32;
    for i in 0..SPACES {
        p.compile(&format!("s:{i}"), TRACKER).unwrap();
    }
    let per = t0.elapsed() / SPACES as u32;
    println!("new space: instance + init + compile tracker.cedar: {:.2} ms", per.as_secs_f64() * 1e3);
    println!(
        "linear memory per instance: {} KiB after init (tickets instance), {} KiB with one policy compiled",
        before / 1024,
        host.memory_bytes(Some("s:0")).unwrap() / 1024
    );
    println!("process RSS +{} KiB per space instance ({} live)\n", (rss_kb().saturating_sub(rss0)) / SPACES as u64, host.live_spaces());

    let native = NativePolicy::new(key.public());
    engines(&native, "native ", n, &t);
    engines(&p, "wasmtime", n, &t);
    let fuel = PolicyHost::from_wasm(&wasm, &hex, Options { max_spaces: 64, fuel_per_call: Some(10_000_000_000), ..Options::default() }).unwrap();
    engines(&fuel.policy(), "wasmtime+fuel", n, &t);
    println!();
    full_op("native ", NativePolicy::new(key.public()), &key, n);
    full_op("wasmtime", host.policy(), &key, n);
}
