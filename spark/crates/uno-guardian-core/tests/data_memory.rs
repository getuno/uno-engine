// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Where the node's heap goes per byte of clients' data (docs/DATA_MEMORY.md): realistic writes
//! (rows by the builtin `insert` with a retry id, KV puts) into a guardian over a `MemStore`, the
//! view then split by kind of key — rows, KV blobs, journal entries of the history window,
//! retry ids, the rest — with what the node's ceiling counts for it (`bytes + KEY_COST × keys`)
//! and the heap it really takes (a counting allocator). A measurement: it prints the table and
//! checks only that the ceiling's estimate covers the real heap.
//!
//!   cargo test --release -p uno-guardian-core --test data_memory -- --ignored --nocapture
//!
//! Ignored by default: ~100 000 commits, seconds in release, minutes in debug.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Map, Value, json};
use uno_guardian_core::kv::{KvLimits, KvWrite};
use uno_guardian_core::*;

struct Counting;
static LIVE: AtomicI64 = AtomicI64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as i64, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as i64 - l.size() as i64, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

struct Fixed;
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_792_000_000_000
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
struct Open;
impl Policy for Open {
    fn verify_ticket(&self, _: &str, _: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        Ok(Ticket {
            user: "u".into(),
            app: "app".into(),
            spaces: vec!["*".into()],
            rights: vec!["read".into(), "op".into(), "admin".into()],
            blocks: 1,
            expires: None,
            effective: Effective::default(),
            stable_until: None,
        })
    }
    fn attenuate(&self, _: &str, _: bool, _: Option<u64>) -> Result<String, TicketError> {
        Err(TicketError::Missing)
    }
    fn compile(&self, _: &str, policy: &str) -> Result<PolicyId, CompileError> {
        Ok(uno_guardian_core::policy::policy_id(policy))
    }
    fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        true
    }
}

type G = Guardian<MemStore, NoRun, NoRun, Fixed, Open>;

fn req(method: &str, path: &str, body: &Value) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("authorization".into(), "Bearer t".into()), ("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

/// The kind of a key of the view.
fn kind(k: &str) -> &'static str {
    let rest = k.splitn(3, '/').nth(2).unwrap_or("");
    match rest.split('/').next().unwrap_or("") {
        "r" if rest.starts_with("r/kv/") => "KV rows",
        "r" => "rows",
        "b" => "KV blobs (raw)",
        "j" => "journal entries (window)",
        "i" => "retry ids",
        _ => "meta/head/base/usage",
    }
}

/// One run: the view by kind and the heap, against `client` bytes the clients stored.
fn report(name: &str, g: &G, client: u64, heap: i64) -> f64 {
    let mut by: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for (k, v) in g.store.scan("").unwrap() {
        let e = by.entry(kind(&k)).or_default();
        e.0 += 1;
        e.1 += (k.len() + v.len()) as u64;
    }
    let (keys, bytes): (u64, u64) = by.values().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    let counted = bytes + KEY_COST * keys;
    println!("\n== {name}: clients' data {:.2} MB", client as f64 / 1e6);
    println!("  {:<26} {:>8} {:>11} {:>13} {:>8}", "kind", "keys", "key+value", "+KEY_COST", "share");
    for (k, (n, b)) in &by {
        let c = b + KEY_COST * n;
        println!("  {:<26} {:>8} {:>9.2} MB {:>10.2} MB {:>7.1}%", k, n, *b as f64 / 1e6, c as f64 / 1e6, 100.0 * c as f64 / counted as f64);
    }
    println!(
        "  counted by the ceiling {:.2} MB = {:.2}× the clients' data; real heap {:.2} MB = {:.2}×",
        counted as f64 / 1e6,
        counted as f64 / client as f64,
        heap as f64 / 1e6,
        heap as f64 / client as f64
    );
    assert!((counted as f64) * 1.05 >= heap as f64, "{name}: the ceiling counts {counted}, the heap is {heap}");
    counted as f64 / client as f64
}

/// Rows of `size` bytes of JSON (`{"text": "…"}`), `per_space` inserts in each of `spaces` spaces,
/// each with a retry id (as the SDKs send).
fn rows(spaces: usize, per_space: usize, size: usize, cfg: Config) -> (G, u64, i64) {
    let before = LIVE.load(Ordering::Relaxed);
    let g = Guardian::new(MemStore::new(), NoRun, NoRun, Fixed, Open, cfg);
    let def = json!({"policy": "permit(principal, action, resource);", "tables": {"notes": {}}});
    let mut client = 0u64;
    for s in 0..spaces {
        let space = format!("app:s{s}");
        assert_eq!(g.handle(&req("PUT", &format!("/v1/spaces/{space}"), &def)).status, 200);
        for i in 0..per_space {
            let id = format!("n{i:07}");
            let row = json!({"text": "x".repeat(size - 11)});
            client += (id.len() + row.to_string().len()) as u64;
            let body = json!({"op": "insert", "args": {"table": "notes", "id": id, "row": row}, "id": format!("w-{s}-{i}")});
            let r = g.handle(&req("POST", &format!("/v1/spaces/{space}/op"), &body));
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        }
    }
    let heap = LIVE.load(Ordering::Relaxed) - before;
    (g, client, heap)
}

/// KV puts: `accounts` accounts, `per_account` distinct keys each, values of `size` bytes.
fn kv(accounts: u64, per_account: usize, size: usize, id: bool, cfg: Config) -> (G, u64, i64) {
    let before = LIVE.load(Ordering::Relaxed);
    let g = Guardian::new(MemStore::new(), NoRun, NoRun, Fixed, Open, cfg);
    let lim = KvLimits { bytes: 1 << 40, value_max: 1 << 20, ..KvLimits::default() };
    let mut client = 0u64;
    for a in 0..accounts {
        g.kv_create_ns(a + 1, "default", "test", &lim).unwrap();
        for i in 0..per_account {
            let key = format!("user:{i:07}");
            let value = vec![b'a' + (i % 26) as u8; size];
            client += (key.len() + size) as u64;
            let rid = if id { format!("p-{a}-{i}") } else { String::new() };
            g.kv_write(a + 1, "default", &key, KvWrite::Put { value: &value, ttl: None, if_version: None }, &rid, "test", &lim).unwrap();
        }
    }
    let heap = LIVE.load(Ordering::Relaxed) - before;
    (g, client, heap)
}

#[test]
#[ignore = "a measurement: --release -- --ignored --nocapture"]
fn where_the_heap_goes_per_byte_of_data() {
    let mut out = Vec::new();
    // Rows: one space (window 4096), and 8 spaces sharing the budget of 32 768 entries.
    let (g, c, h) = rows(1, 20_000, 1000, Config::default());
    out.push(("rows 1 KB, 1 space × 20 000", report("rows 1 KB, 1 space × 20 000 inserts", &g, c, h)));
    drop(g);
    let (g, c, h) = rows(8, 5_000, 1000, Config::default());
    out.push(("rows 1 KB, 8 spaces × 5 000", report("rows 1 KB, 8 spaces × 5 000 inserts", &g, c, h)));
    drop(g);
    let (g, c, h) = rows(8, 5_000, 1000, Config { history_total: 8 * 256, ..Config::default() });
    out.push(("rows 1 KB, 8 × 5 000, window 256", report("rows 1 KB, 8 spaces × 5 000 inserts, history_total 2048 (256 a space)", &g, c, h)));
    drop(g);
    // KV: values in the row (base64) and outside it (raw), one account and many small ones.
    let (g, c, h) = kv(1, 20_000, 1000, true, Config::default());
    out.push(("KV 1000 B, 1 account", report("KV 1000 B values (inline, base64), 1 account × 20 000", &g, c, h)));
    drop(g);
    let (g, c, h) = kv(1, 20_000, 2000, true, Config::default());
    out.push(("KV 2000 B, 1 account", report("KV 2000 B values (blob, raw), 1 account × 20 000", &g, c, h)));
    drop(g);
    let (g, c, h) = kv(1, 50_000, 60, false, Config::default());
    out.push(("KV 60 B, 1 account", report("KV 60 B values, 1 account × 50 000, no retry id", &g, c, h)));
    drop(g);
    let (g, c, h) = kv(500, 40, 1000, true, Config::default());
    out.push(("KV 1000 B, 500 accounts × 40", report("KV 1000 B values, 500 accounts × 40 (all within the KV window of 64)", &g, c, h)));
    drop(g);
    summary(out);
}

fn summary(out: Vec<(&str, f64)>) {
    println!("\nsummary (counted by the ceiling / clients' data):");
    for (n, r) in out {
        println!("  {n:<34} {r:.2}×");
    }
}

/// The room a 256 MiB guardian with a copy leaves the view (docs/M6_LITE.md «The node's
/// ceiling»: 128 MiB reserve, a fifth of the rest for fragmentation).
fn room_256() -> u64 {
    Limits::for_node(256 << 20, 128 << 20, false, 0).heap
}

/// Variant A of docs/DATA_MEMORY.md: the history budget in bytes, 1/8 of the room at 256 MiB, KV
/// accounts in it; and variant B, the KV window 16 — together the node's default at 256 MiB since
/// the node defaults ([`Config::for_node`]); the test above is the strict
/// image (`SPARK_GUARDIAN_HISTORY_BUDGET=0`, KV window 64).
#[test]
#[ignore = "a measurement: --release -- --ignored --nocapture"]
fn with_the_history_budget() {
    let budget = engine::HistoryBudget::Share(1, 8).bytes(room_256());
    let cfg = Config::for_node(256 << 20, room_256());
    assert_eq!((cfg.history_bytes, cfg.history_kv), (budget, 16), "the node's default at 256 MiB");
    println!("history budget: 1/8 of {:.1} MB = {:.2} MB; KV window {}", room_256() as f64 / 1e6, budget as f64 / 1e6, cfg.history_kv);
    let mut out = Vec::new();
    let (g, c, h) = rows(1, 20_000, 1000, cfg.clone());
    out.push(("rows 1 KB, 1 space, budget 1/8", report("rows 1 KB, 1 space × 20 000 inserts, budget 1/8", &g, c, h)));
    drop(g);
    let (g, c, h) = rows(8, 5_000, 1000, cfg.clone());
    let held: Vec<u64> = (0..8).map(|s| g.store.count(&format!("s/app:s{s}/j/")).unwrap() as u64).collect();
    let r = report("rows 1 KB, 8 spaces × 5 000 inserts, budget 1/8", &g, c, h);
    // The first spaces were written while fewer spaces shared the budget: the start's compaction
    // brings them in, as a restart does.
    let live = LIVE.load(Ordering::Relaxed);
    g.compact_all(256).unwrap();
    let h = h + (LIVE.load(Ordering::Relaxed) - live);
    let after: Vec<u64> = (0..8).map(|s| g.store.count(&format!("s/app:s{s}/j/")).unwrap() as u64).collect();
    println!("  entries held a space: {held:?}; after the start's compaction {after:?}");
    let r2 = report("the same after the start's compaction", &g, c, h);
    assert!(r2 <= 1.6, "8 spaces × 5 000 with the budget: {r2:.2}× > 1.6×");
    out.push(("rows 1 KB, 8 × 5 000, budget 1/8", r));
    out.push(("  … after the start's compaction", r2));
    drop(g);
    let (g, c, h) = kv(500, 40, 1000, true, cfg.clone());
    out.push(("KV 1000 B, 500 × 40, budget 1/8", report("KV 1000 B values, 500 accounts × 40, budget 1/8", &g, c, h)));
    let live = LIVE.load(Ordering::Relaxed);
    g.compact_all(256).unwrap();
    let h = h + (LIVE.load(Ordering::Relaxed) - live);
    out.push(("  … after the start's compaction", report("the same after the start's compaction (the KV floor of 16 wins)", &g, c, h)));
    drop(g);
    let (g, c, h) = kv(500, 40, 1000, true, Config { history_kv: 16, ..Config::default() });
    out.push(("KV 1000 B, 500 × 40, KV 16, no budget", report("KV 1000 B values, 500 accounts × 40, KV window 16, no budget", &g, c, h)));
    drop(g);
    let (g, c, h) = kv(1, 20_000, 1000, true, cfg);
    out.push(("KV 1000 B, 1 account, budget 1/8", report("KV 1000 B values, 1 account × 20 000, budget 1/8", &g, c, h)));
    drop(g);
    summary(out);
}
