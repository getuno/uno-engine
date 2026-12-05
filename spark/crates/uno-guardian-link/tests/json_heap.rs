// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Untrusted JSON in the guardian PD's heap (results/guardian-json-heap-20261110.md): what one
//! request of about a megabyte costs to answer, route by route, against the PD's 256 MiB
//! (`cell-system/gen_system.py` `SPARK_GUARDIAN_HEAP_MIB`). A `serde_json::Value` of
//! `[{"":0},{"":0},…]` takes about 95 times the text's bytes (the manager's finding M1,
//! results/node-fuzz-z1-20261110.md). A counting global allocator in this test binary; the tests
//! take a lock, so nothing else allocates while one measures. Host only.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use serde_json::{Value, json};
use spark_proto::{ErrCode, Frame, HostCall, HostReply, HostResult, InvokeLimits, Outcome};
use std::sync::Arc;
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use uno_guardian_core::{Config, Guardian, MemStore, NoSink};
use uno_guardian_link::kv::{KV_BATCH_PATH, KV_CALL_PATH};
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
            // both blocks live for a moment: an upper bound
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
    (r, PEAK.load(SeqCst) - base)
}

const MIB: usize = 1 << 20;
/// The guardian PD's heap (gen_system.py's default).
const PD_HEAP: usize = 256 * MIB;
/// What answering one request may take of it: a quarter, with a few more in flight (parked ops,
/// the copy's window, the store's views) beside it.
const BUDGET: usize = PD_HEAP / 4;
/// The largest text a route gets today: one ring message (`CALL_MSG_MAX` ≈ `DATA_MSG_MAX`) less
/// its head and frame.
const BIG: usize = MIB - (8 << 10);

/// `[{"":0},{"":0},…]` of about `n` bytes: the most heap per byte a `Value` takes.
fn objs(n: usize) -> String {
    let mut s = String::with_capacity(n + 8);
    s.push('[');
    while s.len() < n {
        s.push_str("{\"\":0},");
    }
    s.push_str("{\"\":0}]");
    s
}

/// `<pre>[{"":0},…]<post>` of about `n` bytes.
fn inside(pre: &str, post: &str, n: usize) -> Vec<u8> {
    format!("{pre}{}{post}", objs(n - pre.len() - post.len() - 8)).into_bytes()
}

/// `{<pre>"x":[{"":0},…]}` of about `n` bytes.
fn padded(pre: &str, n: usize) -> Vec<u8> {
    format!("{{{pre}\"x\":{}}}", objs(n - pre.len() - 8)).into_bytes()
}

struct Fixed;
impl uno_guardian_core::Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

/// The tests' vouch key (the PD's is random at every start).
fn vp() -> VouchPolicy {
    VouchPolicy::new([0x5a; 32])
}

/// A vouch ticket of the tests' key, valid long after the tests' clock.
fn vt(account: u64, app: &str, space: &str, operation: &str) -> String {
    vp().ticket(account, app, space, operation, u64::MAX / 2)
}

/// Vouch tickets, and every row-level decision allowed (as a space whose Cedar policy permits):
/// the request goes as deep as it can.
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

fn head(method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    json!({ "method": method, "path": path, "query": "", "headers": headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>() }).to_string().into_bytes()
}

const CEILING: &str = "space:create:shop, read:shop, op:shop/insert, op:shop/credit";

fn vouched(method: &str, path: &str) -> Vec<u8> {
    head(method, path, &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "1"), ("x-uno-ceiling", CEILING), ("x-uno-now", "1700000000000"), ("content-type", "application/json")])
}

fn status(f: &Frame) -> (u16, Value) {
    let Frame::GuardianResp { head, body } = f else { panic!("{f:?}") };
    let h: Value = serde_json::from_slice(head).unwrap();
    (h["status"].as_u64().unwrap() as u16, serde_json::from_slice(body).unwrap_or(Value::Null))
}

/// A node with the space `shop:main` (table `accounts`) of account 7.
/// The custom op `credit` runs in a cell: its job (the input with the args) waits in the runner.
fn node() -> (Svc, Arc<DeferredOps>) {
    let ops = Arc::new(DeferredOps::new());
    let s = Service::new(Guardian::new(MemStore::new(), ops.clone(), NoRunner, Fixed, Open, Config::default()), vp());
    let def = json!({"policy": "", "tables": {"accounts": {"columns": {"balance": "int"}}},
        "ops": {"credit": {"reads": ["accounts/{to}"], "writes": ["accounts/{to}.balance"], "lang": "js", "code": "export function apply() { return {}; }"}}});
    let (_, f) = s.answer(1, &vouched("PUT", "/internal/space/shop%3Amain"), def.to_string().into_bytes());
    assert_eq!(status(&f).0, 200, "{:?}", status(&f));
    (s, ops)
}

/// One route of the PD and its worst text.
struct Case {
    name: &'static str,
    run: Box<dyn Fn(&Svc) -> u16>,
}

fn link(name: &'static str, h: Vec<u8>, body: Vec<u8>) -> Case {
    Case { name, run: Box::new(move |s: &Svc| status(&s.answer(9, &h, body.clone()).1).0) }
}

fn local(name: &'static str, h: Vec<u8>, body: Vec<u8>) -> Case {
    Case { name, run: Box::new(move |s: &Svc| status(&s.answer_local(9, &h, body.clone()).1).0) }
}

/// As the manager sends it, with a paid plan's value cap (1 MiB: a KV batch body up to 4 MiB).
fn local_head(path: &str) -> Vec<u8> {
    head("POST", path, &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "1"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "1048576")])
}

fn cases() -> Vec<Case> {
    let mut h = String::from(r#"{"method":"GET","path":"/internal/kv","query":"","headers":[["x-uno-now","1700000000000"]],"x":"#);
    h.push_str(&objs(BIG - h.len() - 1));
    h.push('}');
    let kv_put = HostCall::KvPut { ns: b"default".to_vec(), key: b"k".to_vec(), value: b"v".to_vec(), opts: padded("", BIG - 64) };
    vec![
        link("data link: request head", h.into_bytes(), vec![]),
        link("data link: space op (args)", vouched("POST", "/internal/space/shop%3Amain/op"), inside(r#"{"op":"insert","id":"r1","args":{"table":"accounts","id":"a","row":{"balance":1},"x":"#, "}}", BIG)),
        link("data link: space custom op (args)", vouched("POST", "/internal/space/shop%3Amain/op"), inside(r#"{"op":"credit","id":"c1","args":{"to":"a","x":"#, "}}", BIG)),
        link("data link: space op (outside args)", vouched("POST", "/internal/space/shop%3Amain/op"), padded(r#""op":"insert","id":"r2","args":{"table":"accounts","id":"b","row":{"balance":1}},"#, BIG)),
        link("data link: space query", vouched("POST", "/internal/space/shop%3Amain/query"), padded(r#""table":"accounts","#, BIG)),
        link("data link: space PUT", vouched("PUT", "/internal/space/shop%3Amain"), padded(r#""tables":{"accounts":{}},"policy":"","ops":{},"#, BIG)),
        link("data link: /internal/kv/{ns} batch", head("POST", "/internal/kv/default", &[("x-uno-account", "7"), ("x-uno-now", "1700000000000")]), format!("{{\"ops\":{}}}", objs(BIG - 10)).into_bytes()),
        link("data link: /internal/kv create", head("POST", "/internal/kv", &[("x-uno-account", "7"), ("x-uno-now", "1700000000000")]), padded(r#""name":"n","#, BIG)),
        link("data link: /internal/apps PUT", head("PUT", "/internal/apps/7/shop", &[("x-uno-now", "1700000000000")]), padded(r#""space_ticket":"read:shop","#, BIG)),
        link("data link: public /v1 op", head("POST", "/v1/spaces/shop%3Amain/op", &[("authorization", &format!("Bearer {}", vt(7, "shop", "shop:main", "op"))), ("x-uno-now", "1700000000000")]), inside(r#"{"op":"insert","id":"r3","args":{"table":"accounts","id":"c","row":{"balance":1},"x":"#, "}}", BIG)),
        local("node-local: space op (args)", head("POST", "/internal/space/shop%3Amain/op", &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-ceiling", CEILING), ("x-uno-now", "1700000000000")]), inside(r#"{"op":"insert","id":"r4","args":{"table":"accounts","id":"d","row":{"balance":1},"x":"#, "}}", BIG)),
        local("node-local: kv-batch /v1/batch 4 MiB", local_head(&format!("{KV_BATCH_PATH}/v1/batch")), format!("{{\"ops\":{}}}", objs(4 * MIB - 10)).into_bytes()),
        local("node-local: kv-batch /v1/batch", local_head(&format!("{KV_BATCH_PATH}/v1/batch")), format!("{{\"ops\":{}}}", objs(BIG - 10)).into_bytes()),
        local("node-local: kv-batch /v1/get", local_head(&format!("{KV_BATCH_PATH}/v1/get")), padded(r#""key":"k","#, BIG)),
        local("node-local: kv-call opts", local_head(KV_CALL_PATH), spark_proto::head_to_bytes(&kv_put)),
    ]
}

/// The op cell's answer (`port::result`): the app's code wrote it.
fn op_answer(n: usize) -> (Result<Value, uno_guardian_core::RunError>, usize) {
    let body = padded(r#""ok":true,"set":{},"#, n);
    let head = br#"{"status":200,"headers":[]}"#.to_vec();
    let lim = InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 };
    peak(|| uno_guardian_link::port::result(Outcome::Ok, Some((head, body)), None, &lim))
}

/// Before (fec83a20, host): 72–75 MiB on every route that reads JSON, 227–269 MiB for an op whose
/// args carry it (the tree, its clone, the policy's context, the journal's draft; over the
/// node-local route more than the PD's 256 MiB), 62 MiB kept per custom op waiting for its cell,
/// 330 MiB for a 4 MiB `env.KV.batch` the guardian's own body limit lets in once messages come in
/// parts. After: every one is `413` (the op cell's answer: `op_failed`) at the price of a scan.
#[test]
fn a_megabyte_of_json_on_every_route() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (s, ops) = node();
    let mut bad = Vec::new();
    for c in cases() {
        let base = LIVE.load(SeqCst);
        let (st, heap) = peak(|| (c.run)(&s));
        // what stays after the answer: a custom op's job (one per parked request)
        let kept = LIVE.load(SeqCst).saturating_sub(base);
        ops.clear();
        println!("{:<40} {:>4}  peak {:>6.1} MiB ({:>5.1}% of the PD's heap), kept {:>5.1} MiB", c.name, st, heap as f64 / MIB as f64, heap as f64 * 100.0 / PD_HEAP as f64, kept as f64 / MIB as f64);
        // the request and its answer, not a tree: a few times the text at most
        if heap > 16 * MIB || st != 413 {
            bad.push(format!("{}: {st}, {} MiB", c.name, heap / MIB));
        }
    }
    let (r, heap) = op_answer(BIG);
    println!("{:<40} {:>4}  peak {:>6.1} MiB ({:>5.1}% of the PD's heap)", "op cell answer (port::result)", "-", heap as f64 / MIB as f64, heap as f64 * 100.0 / PD_HEAP as f64);
    assert!(matches!(&r, Err(uno_guardian_core::RunError::Failed(m)) if m.contains("too heavy")), "{r:?}");
    if heap > 4 * MIB {
        bad.push(format!("op cell answer: {} MiB", heap / MIB));
    }
    assert!(bad.is_empty(), "not refused, or too much heap: {bad:?}");
}

/// The heaviest text the bound lets in, on the routes that hold the most copies of it: an op whose
/// args carry it (the tree, the policy's context, the journal's draft) and a custom op whose job
/// keeps it while the cell runs. What one request may take is a quarter of the PD's heap at most.
#[test]
fn the_heaviest_text_let_in_stays_within_a_quarter() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (s, ops) = node();
    // the largest `[{"":0},…]` whose cost is within the bound
    let fit = |pre: &str| {
        let mut n = 1 << 10;
        while uno_guardian_core::api::json_fits(&inside(pre, "}}", n * 2)) {
            n *= 2;
        }
        let (mut lo, mut hi) = (n, n * 2);
        while hi - lo > 64 {
            let mid = (lo + hi) / 2;
            if uno_guardian_core::api::json_fits(&inside(pre, "}}", mid)) { lo = mid } else { hi = mid }
        }
        inside(pre, "}}", lo)
    };
    for (name, pre, want) in [
        ("op (args)", r#"{"op":"insert","id":"h1","args":{"table":"accounts","id":"h","row":{"balance":1},"x":"#, 200),
        ("custom op (args)", r#"{"op":"credit","id":"h2","args":{"to":"h","x":"#, 503),
    ] {
        let body = fit(pre);
        let len = body.len();
        let base = LIVE.load(SeqCst);
        let (f, heap) = peak(|| s.answer(20, &vouched("POST", "/internal/space/shop%3Amain/op"), body).1);
        let kept = LIVE.load(SeqCst).saturating_sub(base);
        ops.clear();
        let (st, v) = status(&f);
        println!("{name:<20} {len:>7} bytes: {st}, peak {:>5.1} MiB, kept {:>5.1} MiB", heap as f64 / MIB as f64, kept as f64 / MIB as f64);
        assert_eq!(st, want, "{v}");
        assert!(heap <= BUDGET, "{name}: {heap}");
    }
}

/// What a node does every day reads as before, at the sizes the routes allow: a KV batch of four
/// values of 1 MiB (a paid plan), an op with a row of a few hundred fields and args with a thousand
/// objects, a query with a long `where`, a head with a full-size ticket.
#[test]
fn valid_requests_are_answered_as_before() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let (s, _ops) = node();
    // env.KV.batch of four 1 MiB values (text and base64), over the node-local route
    let v = "v".repeat(MIB - 256);
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(vec![7u8; 700 << 10])
    };
    let body = json!({"ops": [{"op": "put", "key": "a", "value": v}, {"op": "put", "key": "b", "value": v}, {"op": "put", "key": "c", "value": v}, {"op": "put", "key": "d", "value_b64": b64}]}).to_string();
    let lim_head = head("POST", &format!("{KV_BATCH_PATH}/v1/batch"), &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "1048576"), ("x-uno-kv-bytes", "1073741824")]);
    assert!(uno_guardian_core::api::json_fits(body.as_bytes()), "{} bytes", body.len());
    let (_, f) = s.answer_local(10, &lim_head, body.into_bytes());
    let Frame::GuardianResp { body, .. } = &f else { panic!() };
    let r: HostResult = spark_proto::head_from_bytes(body).unwrap();
    let Ok(HostReply::HttpResp { head: rh, body: rb }) = r else { panic!("{r:?}") };
    assert_eq!(rh.status, 200, "{}", String::from_utf8_lossy(&rb));
    // an insert with a wide row and args carrying a thousand objects
    let row: serde_json::Map<String, Value> = (0..300).map(|i| (format!("f{i}"), json!(i))).chain([("balance".to_string(), json!(5))]).collect();
    let extra: Vec<Value> = (0..1000).map(|i| json!({"n": i, "tag": "t"})).collect();
    let body = json!({"op": "insert", "id": "v1", "args": {"table": "accounts", "id": "w", "row": row, "extra": extra}}).to_string();
    let (_, f) = s.answer(11, &vouched("POST", "/internal/space/shop%3Amain/op"), body.into_bytes());
    assert_eq!(status(&f).0, 200, "{:?}", status(&f));
    // the custom op: its job carries the args as they came
    let body = json!({"op": "credit", "id": "c9", "args": {"to": "w", "extra": extra}}).to_string();
    let (_, f) = s.answer(12, &vouched("POST", "/internal/space/shop%3Amain/op"), body.into_bytes());
    assert_eq!(status(&f).0, 503, "{:?}", status(&f));
    let job = _ops.take_asked().expect("a job for the cell");
    assert_eq!(job.input["args"]["extra"], json!(extra));
    // a query with a long where
    let body = json!({"table": "accounts", "where": {"balance": 5}, "limit": 10, "pad": extra}).to_string();
    let (_, f) = s.answer(13, &vouched("POST", "/internal/space/shop%3Amain/query"), body.into_bytes());
    let (st, v) = status(&f);
    assert_eq!((st, v["rows"][0]["id"].as_str()), (200, Some("w")), "{v}");
    // a head with a ticket of SPACE_TICKET_MAX (the user's, the manager passes it on)
    let t = "t".repeat(spark_proto::SPACE_TICKET_MAX);
    let h = head("GET", "/internal/space/shop%3Amain/head", &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-ceiling", CEILING), ("x-uno-now", "1700000000000"), ("x-uno-ticket", &t)]);
    let (_, f) = s.answer(14, &h, vec![]);
    assert_ne!(status(&f).0, 413, "{:?}", status(&f));
    // the op cell's ordinary answer
    let body = json!({"ok": true, "set": {"accounts/w": {"balance": 6}}, "extra": extra}).to_string().into_bytes();
    let lim = InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 };
    let r = uno_guardian_link::port::result(Outcome::Ok, Some((br#"{"status":200,"headers":[]}"#.to_vec(), body)), None, &lim).unwrap();
    assert_eq!(r["ok"], json!(true));
}

#[allow(dead_code)]
fn unused(_: ErrCode) {}

/// serde_json's nesting limit (128, not disabled: no `unbounded_depth` anywhere) stops a deeper
/// text, but the PD's stack does not reach it: an insert of 125 levels overflowed a 64 KiB thread
/// here (release; 64 levels needed 48–56 KiB). The guardian PD had 64 KiB then; it has 256 KiB now
/// (`stack_size="0x40000"` in gen_system.py). The guardian lets in `JSON_DEPTH_MAX` (32) levels;
/// the deepest such goes all the way through an insert (policy, invariants, journal, the row read
/// back) on 64 KiB, a quarter of the PD's stack (it needed ~33 KiB on 11.11, after the paged
/// queries; 32 KiB, the old half of 64, no longer held); deeper is `413` before a byte is built. Meaningful in
/// `--release` (the PD's build); a debug build's frames are several times larger, so it runs on
/// 1 MiB there. `GH_STACK_KIB` sets the stack (to find what a depth needs).
#[test]
fn the_deepest_json_fits_the_pds_stack() {
    let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let deep = |d: usize| format!("{}1{}", "[".repeat(d), "]".repeat(d));
    let deep_obj = |d: usize| format!("{}1{}", "{\"a\":".repeat(d), "}".repeat(d));
    let stack = std::env::var("GH_STACK_KIB").ok().and_then(|v| v.parse::<usize>().ok()).map(|k| k << 10).unwrap_or(if cfg!(debug_assertions) { 1 << 20 } else { 64 << 10 });
    // body, args, row: three levels; the value in the row the rest
    let max = uno_guardian_core::api::JSON_DEPTH_MAX - 3;
    let out = std::thread::scope(|sc| {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn_scoped(sc, || {
                let (s, _ops) = node();
                let mut out = Vec::new();
                for (i, v) in [deep(max), deep_obj(max), deep(max + 1), deep(125), deep_obj(125), deep(126), deep(400)].into_iter().enumerate() {
                    let body = format!(r#"{{"op":"insert","id":"deep{i}","args":{{"table":"accounts","id":"deep{i}","row":{{"balance":1,"v":{v}}}}}}}"#);
                    out.push(status(&s.answer(30 + i as u64, &vouched("POST", "/internal/space/shop%3Amain/op"), body.into_bytes()).1).0);
                }
                let q = r#"{"table":"accounts","where":{"balance":1},"limit":1000}"#;
                let (st, v) = status(&s.answer(40, &vouched("POST", "/internal/space/shop%3Amain/query"), q.as_bytes().to_vec()).1);
                out.push(st);
                out.push(v["rows"].as_array().map_or(0, |r| r.len()) as u16);
                out
            })
            .unwrap()
            .join()
            .unwrap()
    });
    println!("stack {} KiB: {out:?}", stack >> 10);
    assert_eq!(out, vec![200, 200, 413, 413, 413, 413, 413, 200, 2], "32 levels in on a quarter of the PD's stack, deeper refused, the two read back");
}
