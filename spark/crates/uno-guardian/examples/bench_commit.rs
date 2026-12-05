// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Commit benchmarks of the guardian core (M1 WP1): one space, native, release.
//!
//!   cargo run --release -p uno-guardian --example bench_commit [-- N]
//!
//! - `commit`: the engine alone (`Guardian::commit` of a one-row diff → `Store::batch` → sync);
//! - `op`: a whole `POST …/op` (`update`, builtin): Biscuit verify + Cedar + invariants + commit;
//! - sinks: none (memory only), in-memory journal (`MemSink`), and a modeled disk whose flush
//!   costs `FLUSH_US` (NVMe FLUSH-like) — with one flush per op, and with group commit
//!   (`handle_queue` of `QUEUE` ops: one flush for all).

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uno_guardian::biscuit_auth::KeyPair;
use uno_guardian::engine::{Draft, Step};
use uno_guardian::sink::Replay;
use uno_guardian::{
    Config, Guardian, JournalSink, Lsn, MemSink, MemStore, NoSink, OpRunner, Request, Response, RunError, Store, StoreResult, SystemClock,
    Upstream, UpstreamReply, ticket,
};

const FLUSH_US: u64 = 100;
const QUEUE: usize = 32;
const SPACE: &str = "bench:one";

struct NoRun;
impl OpRunner for NoRun {
    fn run(&self, _: &str, _: &str, _: &str, _: &Value) -> Result<Value, RunError> {
        Err(RunError::Failed("no ops in the bench".into()))
    }
}
impl Upstream for NoRun {
    fn run(&self, _: &str, _: &str, _: &[u8], _: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        Err(RunError::Failed("no /v1/run in the bench".into()))
    }
}

/// A journal whose flush takes `FLUSH_US` (spinning: sleep granularity is too coarse).
#[derive(Default)]
struct SlowFlush {
    mem: MemSink,
    flushes: AtomicU64,
}

impl JournalSink for SlowFlush {
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        self.mem.append(b)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        if self.mem.durable() >= lsn {
            return Ok(());
        }
        let t = Instant::now();
        while t.elapsed() < Duration::from_micros(FLUSH_US) {
            std::hint::spin_loop();
        }
        self.flushes.fetch_add(1, Ordering::Relaxed);
        self.mem.flush(lsn)
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        self.mem.replay()
    }
}

type G<J> = Guardian<MemStore<J>, NoRun, NoRun, SystemClock>;

fn req(method: &str, path: &str, t: &str, body: Value) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("content-type".into(), "application/json".into()), ("authorization".into(), format!("Bearer {t}"))],
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn setup<J: JournalSink>(sink: J, key: &KeyPair) -> (G<J>, String) {
    let g = Guardian::new(MemStore::with_sink_empty(sink), NoRun, NoRun, SystemClock, Config { root: key.public(), public_url: None });
    let admin = ticket::issue(key, "admin", "bench", &[SPACE], &["read", "op", "admin"], "2099-01-01T00:00:00Z").unwrap();
    let def = json!({"tables": {"kv": {"invariants": ["n >= 0", "required n"]}}, "policy": "permit(principal == User::\"admin\", action, resource);"});
    assert_eq!(g.handle(&req("PUT", &format!("/v1/spaces/{SPACE}"), &admin, def)).status, 200);
    let ins = json!({"op": "insert", "args": {"table": "kv", "id": "k1", "row": {"n": 0}}, "id": "seed"});
    assert_eq!(g.handle(&req("POST", &format!("/v1/spaces/{SPACE}/op"), &admin, ins)).status, 200);
    (g, admin)
}

fn update(i: usize) -> Value {
    json!({"op": "update", "args": {"table": "kv", "id": "k1", "set": {"n": i}}, "id": format!("u-{i}")})
}

struct Stats {
    name: String,
    lat: Vec<Duration>,
    total: Duration,
    ops: usize,
}

impl Stats {
    fn print(mut self) {
        self.lat.sort();
        let q = |p: f64| self.lat[((self.lat.len() as f64 * p) as usize).min(self.lat.len() - 1)].as_secs_f64() * 1e6;
        println!(
            "{:<44} p50 {:>8.1} µs  p99 {:>8.1} µs  {:>9.0} ops/s",
            self.name,
            q(0.50),
            q(0.99),
            self.ops as f64 / self.total.as_secs_f64()
        );
    }
}

fn bench_commit<J: JournalSink>(name: &str, sink: J, n: usize, key: &KeyPair) {
    let (g, _) = setup(sink, key);
    let mut lat = Vec::with_capacity(n);
    let t0 = Instant::now();
    for i in 0..n {
        let t = Instant::now();
        let mut set = serde_json::Map::new();
        set.insert("n".into(), json!(i));
        let (rec, _) = g
            .commit(SPACE, |_| {
                Ok(Step::Write(Draft { id: format!("c-{i}"), by: "admin".into(), op: "update".into(), args: json!({"n": i}), diff: vec![uno_space_change(&set)], blobs: vec![] }))
            })
            .unwrap();
        g.store.sync(g.store.watermark()).unwrap();
        black_box(rec);
        lat.push(t.elapsed());
    }
    Stats { name: format!("commit  {name}"), lat, total: t0.elapsed(), ops: n }.print();
}

fn uno_space_change(set: &serde_json::Map<String, Value>) -> uno_space::Change {
    uno_space::Change::set("kv", "k1", set.clone())
}

fn bench_op<J: JournalSink>(name: &str, sink: J, n: usize, key: &KeyPair) {
    let (g, admin) = setup(sink, key);
    let path = format!("/v1/spaces/{SPACE}/op");
    let reqs: Vec<Request> = (0..n).map(|i| req("POST", &path, &admin, update(i + 1))).collect();
    let mut lat = Vec::with_capacity(n);
    let t0 = Instant::now();
    for r in &reqs {
        let t = Instant::now();
        let a = g.handle(r);
        debug_assert_eq!(a.status, 200);
        black_box(a);
        lat.push(t.elapsed());
    }
    Stats { name: format!("op      {name}"), lat, total: t0.elapsed(), ops: n }.print();
}

/// Group commit: `QUEUE` requests answered together; each op's latency is its queue's.
fn bench_op_queue<J: JournalSink>(name: &str, sink: J, n: usize, key: &KeyPair) -> G<J> {
    let (g, admin) = setup(sink, key);
    let path = format!("/v1/spaces/{SPACE}/op");
    let reqs: Vec<Request> = (0..n).map(|i| req("POST", &path, &admin, update(i + 1))).collect();
    let mut lat = Vec::with_capacity(n);
    let t0 = Instant::now();
    for chunk in reqs.chunks(QUEUE) {
        let t = Instant::now();
        let a = g.handle_queue(chunk);
        debug_assert!(a.iter().all(|r| r.status == 200));
        black_box(a);
        let d = t.elapsed();
        lat.extend(std::iter::repeat_n(d, chunk.len()));
    }
    Stats { name: format!("op      {name} + group commit ×{QUEUE}"), lat, total: t0.elapsed(), ops: n }.print();
    g
}

fn bench_commit_queue<J: JournalSink>(name: &str, sink: J, n: usize, key: &KeyPair) {
    let (g, _) = setup(sink, key);
    let mut lat = Vec::with_capacity(n);
    let t0 = Instant::now();
    let mut i = 0;
    while i < n {
        let t = Instant::now();
        let k = QUEUE.min(n - i);
        for j in i..i + k {
            let mut set = serde_json::Map::new();
            set.insert("n".into(), json!(j));
            g.commit(SPACE, |_| {
                Ok(Step::Write(Draft { id: format!("c-{j}"), by: "admin".into(), op: "update".into(), args: json!({"n": j}), diff: vec![uno_space_change(&set)], blobs: vec![] }))
            })
            .unwrap();
        }
        g.store.sync(g.store.watermark()).unwrap();
        lat.extend(std::iter::repeat_n(t.elapsed(), k));
        i += k;
    }
    Stats { name: format!("commit  {name} + group commit ×{QUEUE}"), lat, total: t0.elapsed(), ops: n }.print();
}

/// Where an op's time goes: the policy engine's two calls, alone.
fn bench_policy(n: usize, key: &KeyPair) {
    use uno_guardian::policy::{Resource, TicketCheck};
    use uno_guardian::{NativePolicy, Policy};
    let p = NativePolicy::new(key.public());
    let t = ticket::issue(key, "admin", "bench", &[SPACE], &["read", "op", "admin"], "2099-01-01T00:00:00Z").unwrap();
    let now = 1_792_000_000;
    let mut lat = Vec::with_capacity(n);
    let t0 = Instant::now();
    for _ in 0..n {
        let s = Instant::now();
        black_box(p.verify_ticket(&t, Some(TicketCheck { now_s: now, operation: "op", space: Some(SPACE) })).unwrap());
        lat.push(s.elapsed());
    }
    Stats { name: "policy  verify_ticket (Biscuit, ed25519)".into(), lat, total: t0.elapsed(), ops: n }.print();
    let text = "permit(principal == User::\"admin\", action, resource);";
    let me: serde_json::Map<String, Value> = json!({"id": "admin"}).as_object().unwrap().clone();
    let row: serde_json::Map<String, Value> = json!({"n": 1}).as_object().unwrap().clone();
    let ctx = json!({"args": {"table": "kv", "id": "k1", "set": {"n": 2}}});
    let mut lat = Vec::with_capacity(n);
    let t0 = Instant::now();
    for _ in 0..n {
        let s = Instant::now();
        let id = p.compile(SPACE, text).unwrap();
        black_box(p.allow(SPACE, &id, &me, "update", Resource { table: "kv", id: "k1", row: Some(&row) }, &ctx));
        lat.push(s.elapsed());
    }
    Stats { name: "policy  compile (cached) + allow (Cedar)".into(), lat, total: t0.elapsed(), ops: n }.print();
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let key = KeyPair::new();
    println!("one space, {n} ops each; modeled flush = {FLUSH_US} µs\n");
    bench_commit("MemStore, no journal", NoSink, n, &key);
    bench_commit("MemStore + MemSink", MemSink::new(), n, &key);
    bench_commit("MemStore + flush 100µs", SlowFlush::default(), n / 10, &key);
    bench_commit_queue("MemStore + flush 100µs", SlowFlush::default(), n, &key);
    println!();
    bench_op("MemStore, no journal", NoSink, n, &key);
    bench_op("MemStore + MemSink", MemSink::new(), n, &key);
    bench_op("MemStore + flush 100µs", SlowFlush::default(), n / 4, &key);
    let g = bench_op_queue("MemStore + flush 100µs", SlowFlush::default(), n, &key);
    println!("\n(group commit: {} flushes for {} ops)\n", g.store.sink().flushes.load(Ordering::Relaxed), n);
    bench_policy(n / 4, &key);
    // The journal still verifies after all that.
    let admin = ticket::issue(&key, "admin", "bench", &[SPACE], &["read", "op", "admin"], "2099-01-01T00:00:00Z").unwrap();
    let v = g.handle(&req("GET", &format!("/v1/spaces/{SPACE}/verify"), &admin, Value::Null)).json_body();
    assert_eq!(v["ok"], true, "{v}");
}
