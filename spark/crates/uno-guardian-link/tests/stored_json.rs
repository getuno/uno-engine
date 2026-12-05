// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the guardian reads back of its own store (results/node-fuzz-z1-20261110.md, 11.11): a
//! record written before the request bounds of 10.11 (`JSON_DEPTH_MAX`, `JSON_COST_MAX`) — or a
//! damaged one — must not take the PD's stack or heap. Not at the start (the compaction after the
//! journal's replay reads old entries: a crash there repeats at every restart and the node never
//! comes up), and not on the requests that meet it. The journal's replay itself (`MemStore::
//! with_sink`) is binary and parses no JSON. A counting global allocator in this test binary; the
//! tests take a lock. Meaningful in `--release` (the PD's build): stacks are sized for it, a debug
//! build runs on 4 MiB. Host only.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use spark_proto::Frame;
use uno_guardian_core::api::{STORED_COST_MAX, STORED_DEPTH_MAX};
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use uno_guardian_core::{Config, Guardian, MemStore, NoSink, Store};
use uno_guardian_link::{DeferredOps, NoRunner, Service, VouchPolicy};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn grew(n: usize) {
    let c = LIVE.fetch_add(n, SeqCst) + n;
    PEAK.fetch_max(c, SeqCst);
}
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), SeqCst);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            grew(new);
            LIVE.fetch_sub(l.size(), SeqCst);
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

static ONE: Mutex<()> = Mutex::new(());

fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(SeqCst);
    PEAK.store(base, SeqCst);
    let r = f();
    (r, PEAK.load(SeqCst).saturating_sub(base))
}

const MIB: usize = 1 << 20;

/// `f` on a thread of `kib` KiB (release) — 4 MiB in a debug build, whose frames are several times
/// larger. `GH_STACK_KIB` overrides it (to find what a depth needs).
fn on_stack<T: Send>(kib: usize, f: impl FnOnce() -> T + Send) -> T {
    // the whole test runs there: a `Service` is not `Sync`
    let kib = std::env::var("GH_STACK_KIB").ok().and_then(|v| v.parse().ok()).unwrap_or(if cfg!(debug_assertions) { 4096 } else { kib });
    std::thread::scope(|sc| std::thread::Builder::new().stack_size(kib << 10).spawn_scoped(sc, f).unwrap().join().unwrap())
}

fn deep(d: usize) -> String {
    format!("{}1{}", "[".repeat(d), "]".repeat(d))
}

/// `[{"":0},{"":0},…]` of about `n` bytes.
fn objs(n: usize) -> String {
    let mut s = String::from("[");
    while s.len() < n {
        s.push_str("{\"\":0},");
    }
    s.push_str("{\"\":0}]");
    s
}

struct Fixed;
impl uno_guardian_core::Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

/// Vouch tickets, every row-level decision allowed.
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

const CEILING: &str = "space:create:shop, read:shop, op:shop/insert, op:shop/update";

fn vouched(method: &str, path: &str) -> Vec<u8> {
    let h = [("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "1"), ("x-uno-ceiling", CEILING), ("x-uno-now", "1700000000000"), ("content-type", "application/json")];
    json!({ "method": method, "path": path, "query": "", "headers": h.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>() }).to_string().into_bytes()
}

fn status(f: &Frame) -> (u16, Value) {
    let Frame::GuardianResp { head, body } = f else { panic!("{f:?}") };
    let h: Value = serde_json::from_slice(head).unwrap();
    (h["status"].as_u64().unwrap() as u16, serde_json::from_slice(body).unwrap_or(Value::Null))
}

/// The space `shop:main` (table `accounts`) of account 7; `history`: the journal's window.
fn node(history: u64) -> Svc {
    let cfg = Config { history, ..Config::default() };
    let s = Service::new(Guardian::new(MemStore::new(), Arc::new(DeferredOps::new()), NoRunner, Fixed, Open, cfg), vp());
    let def = json!({"policy": "", "tables": {"accounts": {"columns": {"balance": "int"}}}});
    let (_, f) = s.answer(1, &vouched("PUT", "/internal/space/shop%3Amain"), def.to_string().into_bytes());
    assert_eq!(status(&f).0, 200, "{:?}", status(&f));
    s
}

fn op(s: &Svc, body: Value) -> (u16, Value) {
    status(&s.answer(2, &vouched("POST", "/internal/space/shop%3Amain/op"), body.to_string().into_bytes()).1)
}

fn insert(s: &Svc, id: &str) -> u16 {
    op(s, json!({"op": "insert", "id": format!("i-{id}"), "args": {"table": "accounts", "id": id, "row": {"balance": 1}}})).0
}

fn query(s: &Svc) -> (u16, Value) {
    status(&s.answer(3, &vouched("POST", "/internal/space/shop%3Amain/query"), br#"{"table":"accounts","limit":1000}"#.to_vec()).1)
}

const ROW: &str = "s/shop:main/r/accounts/";

/// The entry at `pos` with its `args` replaced by the raw text `args`, as a PD before the bounds
/// could have stored it (the hash is not recomputed: the compaction does not check it).
fn old_entry(s: &Svc, pos: u64, args: &str) {
    let k = format!("s/shop:main/j/{pos:016}");
    let (b, _) = s.guardian.store.get(&k).unwrap().expect("the entry");
    let mut v: Value = serde_json::from_slice(&b).unwrap();
    v["args"] = json!("@ARGS@");
    let text = v.to_string().replace("\"@ARGS@\"", args);
    s.guardian.store.tamper(&k, text.as_bytes());
}

/// The start's compaction (`compact_all`, after the journal's replay, at every boot) moves entries
/// beyond the window out of the store. It read each in full: an old entry with 127 levels of args
/// (the PD stored up to serde_json's 128 before 10.11) or 1 MiB of `[{"":0},…]` (about 100 MiB
/// as a `Value`) went through the parser's recursion and into the heap, at every restart. Now it
/// reads only an entry's position, id, op and hash: on 32 KiB of stack (an eighth of the PD's)
/// and in about the entry's own bytes of heap.
#[test]
fn the_start_compacts_any_old_entry() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    on_stack(32, compacts_any_old_entry);
}

fn compacts_any_old_entry() {
    let mut s = node(0);
    for i in 0..10 {
        assert_eq!(insert(&s, &format!("r{i}")), 200);
    }
    old_entry(&s, 2, &format!(r#"{{"table":"accounts","id":"r1","row":{{"balance":1,"v":{}}}}}"#, deep(127)));
    old_entry(&s, 3, &format!(r#"{{"table":"accounts","id":"r2","row":{{"balance":1,"x":{}}}}}"#, objs(MIB)));
    // The journal's API reads entries in full: over the bounds, refused, not read.
    let before = s.guardian.unreadable();
    let (r, heap) = peak(|| s.guardian.journal("shop:main"));
    assert_eq!(r.map(|_| ()).map_err(|e| e.code), Err("store_unreadable".to_string()));
    assert!(heap < 2 * MIB + MIB, "refusing took {heap}");
    assert!(s.guardian.unreadable() > before);
    // what the compaction did before (11.11: each entry beyond the window read in full)
    let (b, _) = s.guardian.store.get("s/shop:main/j/0000000000000003").unwrap().unwrap();
    let (_, full) = peak(|| serde_json::from_slice::<uno_space::Entry>(&b).map(|_| ()));
    println!("the heavy old entry ({} bytes) read in full: {:.1} MiB of heap", b.len(), full as f64 / MIB as f64);
    drop(b);
    s.guardian.config.history = 4;
    let (r, heap) = peak(|| s.guardian.compact_all(256));
    println!("compaction over the old entries: {r:?}, heap peak {:.1} MiB", heap as f64 / MIB as f64);
    assert_eq!(r.map_err(|e| e.message), Ok((1, 11 - 4)), "genesis + 10 inserts, the last 4 kept");
    assert!(heap < 3 * MIB, "the compaction took {heap} of heap: an old entry was built");
    assert_eq!(s.guardian.store.list("s/shop:main/j/").unwrap().len(), 4);
    // the space goes on
    assert_eq!(insert(&s, "after"), 200);
    assert_eq!(query(&s).0, 200);
}

/// A stored row over the bounds is refused where it is read (`500 store_unreadable`, counted),
/// without building it — the deep one would take the stack, the heavy one about 130 MiB of a
/// 256 MiB heap. What does not read it goes on: the head, writes of other rows; with the record
/// gone (an operator's fix), the table reads again.
#[test]
fn a_stored_row_over_the_bounds_is_refused_not_read() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    on_stack(32, row_over_the_bounds);
}

fn row_over_the_bounds() {
    let s = node(0);
    assert_eq!(insert(&s, "ok"), 200);
    let deep_row = format!(r#"{{"balance":1,"v":{}}}"#, deep(STORED_DEPTH_MAX));
    let heavy_row = format!(r#"{{"balance":1,"v":{}}}"#, objs(700 << 10));
    assert!(spark_proto::json::json_cost_for(heavy_row.as_bytes(), size_of::<Value>()) > STORED_COST_MAX);
    for (id, row) in [("deep", deep_row), ("heavy", heavy_row)] {
        let k = format!("{ROW}{id}");
        s.guardian.store.tamper(&k, row.as_bytes());
        let before = s.guardian.unreadable();
        let ((st, v), heap) = peak(|| query(&s));
        assert_eq!((st, v["error"].as_str()), (500, Some("store_unreadable")), "{id}: {v}");
        assert!(heap < row.len() + MIB, "{id}: refusing took {heap}");
        assert!(s.guardian.unreadable() > before, "{id}: counted");
        let h = status(&s.answer(4, &vouched("GET", "/internal/space/shop%3Amain/head"), vec![]).1);
        assert_eq!(h.0, 200, "{id}: the head reads: {h:?}");
        assert_eq!(insert(&s, &format!("next-{id}")), 200, "{id}: other rows are written");
        // an update of the row itself must read it: refused the same way
        let (st, v) = op(&s, json!({"op": "update", "id": format!("u-{id}"), "args": {"table": "accounts", "id": id, "set": {"balance": 2}}}));
        assert_eq!((st, v["error"].as_str()), (500, Some("store_unreadable")), "{id}: {v}");
        s.guardian.store.delete(&k).unwrap();
        assert_eq!(query(&s).0, 200, "{id}: gone, the table reads");
    }
}

/// A row at the deepest a stored record may be read ([`STORED_DEPTH_MAX`]; deeper only a PD
/// before 10.11 could have stored): the query, an update of it (the row read, changed and written
/// back; the entry carries only the changed field) and the journal's verify run on 128 KiB, half
/// the PD's 256 KiB stack.
#[test]
fn a_row_at_the_stored_depth_reads_on_half_the_pds_stack() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    on_stack(128, row_at_the_stored_depth);
}

fn row_at_the_stored_depth() {
    let s = node(0);
    assert_eq!(insert(&s, "ok"), 200);
    // the row object is one level
    s.guardian.store.tamper(&format!("{ROW}deep"), format!(r#"{{"balance":1,"v":{}}}"#, deep(STORED_DEPTH_MAX - 1)).as_bytes());
    let (st, v) = query(&s);
    assert_eq!((st, v["rows"].as_array().map_or(0, |r| r.len())), (200, 2), "{v}");
    let up = op(&s, json!({"op": "update", "id": "u1", "args": {"table": "accounts", "id": "deep", "set": {"balance": 2}}}));
    assert_eq!(up.0, 200, "{up:?}");
    let (st, v) = query(&s);
    let deep_row = v["rows"].as_array().and_then(|r| r.iter().find(|r| r["id"] == "deep")).cloned().unwrap_or(Value::Null);
    assert_eq!((st, deep_row["balance"].as_u64()), (200, Some(2)), "the updated row reads back");
    assert_eq!(insert(&s, "after"), 200);
    // the row was put behind the journal's back: the verify says so, it does not fall over
    let v = s.guardian.verify("shop:main").expect("verify");
    assert_eq!(v["error"], json!("rows_mismatch"), "{v}");
    assert_eq!(s.guardian.unreadable(), 0, "nothing over the bounds was met");
}
