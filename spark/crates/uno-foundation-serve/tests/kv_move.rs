// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Moving an account's env.KV from the gateway to the node (docs/KV_MIGRATION.md):
//! the gateway's own KV (`spark_serve::kv::SnapKv`, what production runs, `SPARK_KV=memory`) →
//! the node's guardian (`uno_guardian_link::Service`, the code the guardian PD runs, here over
//! plain TCP with the data link's parts), through `spark_gw::kv_move::MovingKv` — with the
//! account's apps writing all along.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spark_gw::backends::{Kv, KvOp, KvQuota, ListedKey, R};
use spark_gw::data_link::DataLink;
use spark_gw::kv_link::LinkKv;
use spark_gw::kv_move::{Home, KvItem, KvStore, MoveConfig, MovePlan, MovingKv, NsDigest};
use spark_proto::{ErrCode, Frame, HostCall, HostResult};
use spark_proto::io::{read_frame, write_frame};
use spark_serve::kv::SnapKv;
use uno_guardian_core::{Clock, Config, Guardian, MemStore, NoSink};
use uno_guardian_link::{NoRunner, Service, VouchPolicy};

const PAID: KvQuota = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };
const NS: &str = "default";
/// The vouch key of the guardian in the test (vouch tickets are sealed with it).
const KEY: [u8; 32] = [0x5a; 32];

struct Wall;
impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
    }
}

type Svc = Service<MemStore<NoSink>, NoRunner, NoRunner, Wall, VouchPolicy>;

fn guardian() -> Arc<Mutex<Svc>> {
    let g = Guardian::new(MemStore::<NoSink>::new(), NoRunner, NoRunner, Wall, VouchPolicy::new(KEY), Config::default());
    Arc::new(Mutex::new(Service::new(g, VouchPolicy::new(KEY))))
}

/// A node whose data link takes and gives parts (`caps=parts`), as `tests/kv_node.rs`, one
/// connection after the other; [`Node::restart`]: a guardian with nothing (brought back from a
/// copy without the last of its journal) and the link dropped.
struct Node {
    addr: String,
    svc: Arc<Mutex<Arc<Mutex<Svc>>>>,
    conn: Arc<Mutex<Option<std::net::TcpStream>>>,
}

impl Node {
    fn start() -> Node {
        use uno_guardian_link::parts::{Gather, Gathered, link_frames};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let n = Node { addr, svc: Arc::new(Mutex::new(guardian())), conn: Arc::new(Mutex::new(None)) };
        let (slot, conn) = (n.svc.clone(), n.conn.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let _ = s.set_nodelay(true);
                *conn.lock().unwrap() = s.try_clone().ok();
                let svc = slot.lock().unwrap().clone();
                std::thread::spawn(move || {
                    let mut gather = Gather::new();
                    s.write_all(&spark_proto::PREAMBLE).unwrap();
                    write_frame(&mut s, 0, &Frame::Hello { system: uno_guardian_link::system_label(false, false).into_bytes(), max_cells: 0 }).unwrap();
                    while let Ok((id, f)) = read_frame(&mut s) {
                        let reply = match f {
                            Frame::GuardianReq { head, body } => Some(svc.lock().unwrap().answer(id, &head, body).1),
                            Frame::GuardianPart { head, total, offset, data } => match gather.part(id, head, total, offset, &data) {
                                Gathered::Whole { head, body } => Some(svc.lock().unwrap().answer(id, &head, body).1),
                                Gathered::Refused(f) => Some(f),
                                Gathered::More | Gathered::Quiet => None,
                            },
                            _ => None,
                        };
                        for f in reply.iter().flat_map(|r| link_frames(id, r)) {
                            if write_frame(&mut s, id, &f).is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        n
    }

    fn restart(&self) -> Arc<Mutex<Svc>> {
        let fresh = guardian();
        *self.svc.lock().unwrap() = fresh.clone();
        if let Some(c) = self.conn.lock().unwrap().take() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
        fresh
    }
}

/// [`Node`]'s address and its guardian's request side, for the node's own route (the edge's:
/// `answer_local`).
fn node() -> (String, Arc<Mutex<Svc>>) {
    let n = Node::start();
    let svc = n.svc.lock().unwrap().clone();
    (n.addr, svc)
}

/// A put of an app called at the node's own HTTPS entry: the cell's `KvPut` over the manager's
/// ring to the guardian, no gateway on the way (`/internal/kv-call`).
fn edge_put(svc: &Mutex<Svc>, account: u64, key: &str, value: &[u8]) -> HostResult {
    let now = Wall.now_ms().to_string();
    let head = serde_json::json!({"method": "POST", "path": uno_guardian_link::kv::KV_CALL_PATH, "query": "", "headers": [["x-uno-account", account.to_string()], ["x-uno-app", "shop"], ["x-uno-now", now]]});
    let call = HostCall::KvPut { ns: NS.as_bytes().to_vec(), key: key.as_bytes().to_vec(), value: value.to_vec(), opts: Vec::new() };
    let answer = svc.lock().unwrap().answer_local(1, head.to_string().as_bytes(), spark_proto::head_to_bytes(&call)).1;
    match answer {
        Frame::GuardianResp { body, .. } => spark_proto::head_from_bytes(&body).expect("a HostResult"),
        f => panic!("not an answer: {f:?}"),
    }
}

/// A KV in the way of a move: it stops taking imports after `imports` of them (a gateway restart,
/// a link that drops: the move is cut short in the middle of its copy), and runs `on_sync` when
/// the move makes it durable — the moment between the comparison and the account's new home.
struct Wrap {
    inner: Arc<dyn KvStore>,
    imports: AtomicU64,
    on_sync: Box<dyn Fn() + Send + Sync>,
    on_import: Box<dyn Fn(u64) + Send + Sync>,
    /// Calls of the move's methods, by name.
    calls: Mutex<BTreeMap<&'static str, u64>>,
}

impl Wrap {
    fn new(inner: Arc<dyn KvStore>) -> Wrap {
        Wrap { inner, imports: AtomicU64::new(u64::MAX), on_sync: Box::new(|| {}), on_import: Box::new(|_| {}), calls: Mutex::new(BTreeMap::new()) }
    }
    fn call(&self, name: &'static str) {
        *self.calls.lock().unwrap().entry(name).or_default() += 1;
    }
    fn calls(&self, name: &str) -> u64 {
        self.calls.lock().unwrap().get(name).copied().unwrap_or(0)
    }
}

impl Kv for Wrap {
    fn get(&self, a: u64, ns: &str, k: &str) -> R<Option<(Vec<u8>, u64)>> {
        self.inner.get(a, ns, k)
    }
    fn put(&self, a: u64, ns: &str, k: &str, v: &[u8], t: Option<u64>, i: Option<u64>, q: &KvQuota) -> R<u64> {
        self.inner.put(a, ns, k, v, t, i, q)
    }
    fn delete(&self, a: u64, ns: &str, k: &str) -> R<()> {
        self.inner.delete(a, ns, k)
    }
    fn list(&self, a: u64, ns: &str, p: &str, c: Option<&str>, l: usize) -> R<(Vec<ListedKey>, Option<String>)> {
        self.inner.list(a, ns, p, c, l)
    }
    fn incr(&self, a: u64, ns: &str, k: &str, d: i64, q: &KvQuota) -> R<i64> {
        self.inner.incr(a, ns, k, d, q)
    }
    fn batch(&self, a: u64, ns: &str, ops: &[KvOp], q: &KvQuota) -> R<Vec<u64>> {
        self.inner.batch(a, ns, ops, q)
    }
}

impl KvStore for Wrap {
    fn namespaces(&self, a: u64) -> R<Vec<String>> {
        self.call("namespaces");
        self.inner.namespaces(a)
    }
    fn version_high(&self, a: u64) -> R<u64> {
        self.call("version_high");
        self.inner.version_high(a)
    }
    fn records(&self, a: u64, ns: &str, keys: &[String]) -> Vec<R<Option<spark_gw::kv_move::KvRecord>>> {
        self.call("records");
        self.inner.records(a, ns, keys)
    }
    fn digests(&self, a: u64, at: u64) -> R<spark_gw::kv_move::Digests> {
        self.call("digests");
        self.inner.digests(a, at)
    }
    fn import(&self, a: u64, ns: &str, items: &[KvItem], floor: Option<u64>) -> R<()> {
        (self.on_import)(a);
        if self.imports.load(Ordering::Acquire) == 0 || self.imports.fetch_sub(1, Ordering::AcqRel) == 0 {
            return Err(ErrCode::Unavailable);
        }
        self.inner.import(a, ns, items, floor)
    }
    fn record(&self, a: u64, ns: &str, k: &str) -> R<Option<spark_gw::kv_move::KvRecord>> {
        self.call("record");
        self.inner.record(a, ns, k)
    }
    fn digest(&self, a: u64, ns: &str, at: u64) -> R<NsDigest> {
        self.call("digest");
        self.inner.digest(a, ns, at)
    }
    fn mark(&self, a: u64, fence: Option<bool>, floor: Option<u64>) -> R<()> {
        self.inner.mark(a, fence, floor)
    }
    fn sync(&self, a: u64) -> R<()> {
        (self.on_sync)();
        self.inner.sync(a)
    }
    fn epoch(&self) -> u64 {
        self.inner.epoch()
    }
    fn holds(&self, a: u64) -> R<bool> {
        self.inner.holds(a)
    }
    fn accounts(&self) -> Vec<u64> {
        self.inner.accounts()
    }
}

fn value(i: usize) -> Vec<u8> {
    format!("value of key {i} — {}", "x".repeat(i % 50)).into_bytes()
}

fn mib(seed: u8) -> Vec<u8> {
    (0..1usize << 20).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

/// What the gateway holds before the move: 10 000 small keys (every tenth with a TTL), five values
/// of 1 MiB, a counter, keys in a second namespace (`_run`, the account's `/v1/run` code). Answers
/// each key's version.
fn fill(g: &SnapKv, account: u64) -> BTreeMap<String, u64> {
    let mut v = BTreeMap::new();
    for i in 0..10_000 {
        let k = format!("k/{i:05}");
        v.insert(k.clone(), g.put(account, NS, &k, &value(i), (i % 10 == 0).then_some(3600 + i as u64), None, &PAID).unwrap());
    }
    for i in 0..5u8 {
        let k = format!("big/{i}");
        v.insert(k.clone(), g.put(account, NS, &k, &mib(i), (i == 0).then_some(7200), None, &PAID).unwrap());
    }
    g.incr(account, NS, "hits", 41, &PAID).unwrap();
    for i in 0..20 {
        g.put(account, "_run", &format!("r{i}"), b"run", None, None, &PAID).unwrap();
    }
    v
}

/// The account's apps while the move runs: each writer owns its keys and remembers what it wrote
/// last; it also counts a compare-and-swap counter of its own up (read the version, write with
/// `if_version`) and a shared counter with `incr`, and rewrites some of the 10 000 keys.
/// Each key a writer wrote: what it wrote last (`None`: it deleted the key).
type Model = BTreeMap<String, Option<Vec<u8>>>;

struct Writers {
    stop: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<(Model, u64, u64)>>,
}

fn writers(kv: Arc<MovingKv>, account: u64, n: usize) -> Writers {
    let stop = Arc::new(AtomicBool::new(false));
    let handles = (0..n)
        .map(|t| {
            let (kv, stop) = (kv.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut last = BTreeMap::new();
                let (mut cas_ok, mut incr_ok, mut j) = (0u64, 0u64, 0usize);
                let cas_key = format!("cas/{t}");
                while !stop.load(Ordering::Acquire) {
                    let k = format!("w{t}/{}", j % 300);
                    let v = format!("{t}:{j}").into_bytes();
                    if kv.put(account, NS, &k, &v, (j % 3 == 0).then_some(600), None, &PAID).is_ok() {
                        last.insert(k, Some(v.clone()));
                    }
                    if j % 64 == 0 {
                        let k = format!("k/{:05}", (t * 2503 + j * 7) % 10_000);
                        if kv.put(account, NS, &k, &v, None, None, &PAID).is_ok() {
                            last.insert(k, Some(v));
                        }
                    }
                    // compare-and-swap across the move: a version read on one side, written on the other
                    let (cur, ver) = match kv.get(account, NS, &cas_key).unwrap() {
                        Some((b, ver)) => (String::from_utf8(b).unwrap().parse::<u64>().unwrap(), ver),
                        None => (0, 0),
                    };
                    match kv.put(account, NS, &cas_key, (cur + 1).to_string().as_bytes(), None, Some(ver), &PAID) {
                        Ok(_) => cas_ok += 1,
                        Err(ErrCode::Conflict) => panic!("writer {t}: nobody else writes {cas_key}, yet its version {ver} did not hold"),
                        Err(_) => {}
                    }
                    if kv.incr(account, NS, "hits", 1, &PAID).is_ok() {
                        incr_ok += 1;
                    }
                    if j % 50 == 0 {
                        let k = format!("w{t}/{}", (j / 50) % 300);
                        if kv.delete(account, NS, &k).is_ok() {
                            last.insert(k, None);
                        }
                    }
                    j += 1;
                    // an app's pace, not a tight loop: ~1 000 rounds a second per writer
                    std::thread::sleep(Duration::from_millis(1));
                }
                (last, cas_ok, incr_ok)
            })
        })
        .collect();
    Writers { stop, handles }
}

impl Writers {
    fn stop(self) -> (Model, BTreeMap<String, u64>, u64) {
        self.stop.store(true, Ordering::Release);
        let (mut last, mut cas, mut incr) = (BTreeMap::new(), BTreeMap::new(), 0);
        for (t, h) in self.handles.into_iter().enumerate() {
            let (l, c, i) = h.join().expect("a writer failed");
            // two writers may rewrite the same one of the 10 000 keys: only their own keys are exact
            last.extend(l.into_iter().filter(|(k, _)| k.starts_with('w')));
            cas.insert(format!("cas/{t}"), c);
            incr += i;
        }
        (last, cas, incr)
    }
}

/// Everything the writers wrote is there, as they wrote it last.
#[track_caller]
fn check_writes(kv: &dyn Kv, account: u64, last: &Model, cas: &BTreeMap<String, u64>, hits: i64) {
    for (k, v) in last {
        assert_eq!(&kv.get(account, NS, k).unwrap().map(|x| x.0), v, "{k}");
    }
    for (k, n) in cas {
        let got = kv.get(account, NS, k).unwrap().map(|(b, _)| String::from_utf8(b).unwrap().parse::<u64>().unwrap());
        assert_eq!(got.unwrap_or(0), *n, "{k}: every compare-and-swap that succeeded counted once");
    }
    assert_eq!(kv.get(account, NS, "hits").unwrap().map(|(b, _)| String::from_utf8(b).unwrap().parse::<i64>().unwrap()), Some(hits), "every incr counted once");
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("kv-move-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn an_account_moves_to_the_node_with_its_apps_writing_and_back_and_nothing_is_lost() {
    let dir = tmp("move");
    let homes = dir.join("homes.json");
    let link = DataLink::new(&node().0, None).unwrap();
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    let node = Arc::new(LinkKv::new(link.clone(), Duration::from_secs(30)));
    let versions = fill(&gw, 7);
    let expiry_before = gw.record(7, NS, "k/00010").unwrap().unwrap().expires_at;
    let high_before = gw.version_high(7).unwrap();
    let cfg = MoveConfig { pause_max: Duration::from_secs(10), ..Default::default() };
    let kv = Arc::new(MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("7", "").unwrap(), cfg.clone(), Some(&homes)).unwrap());
    assert_eq!(kv.home(7), Ok(Home::Gateway));
    assert!(!kv.node_holds(7), "the node's entry gets no KV for the account before its move");

    // the move, while four writers write
    let w = writers(kv.clone(), 7, 4);
    std::thread::sleep(Duration::from_millis(200));
    let t = std::time::Instant::now();
    let rep = kv.tick().expect("the plan wants account 7 on the node");
    println!("[kv_move] {}", rep.json());
    assert!(rep.ok, "{rep:?}");
    std::thread::sleep(Duration::from_millis(300));
    let (last, cas, incr) = w.stop();
    println!("[kv_move] moved in {} ms (host), writes held {} ms, {} keys carried in {} imports, {} catch-up rounds; the writers made {} compare-and-swaps and {} incr", t.elapsed().as_millis(), rep.pause_ms, rep.copied.put, rep.copied.imports, rep.rounds, cas.values().sum::<u64>(), incr);
    assert!(cas.values().all(|&n| n > 0) && incr > 0, "the writers wrote during the move");
    assert_eq!(kv.home(7), Ok(Home::Node));
    assert!(kv.node_holds(7));
    assert!(std::fs::read_to_string(&homes).unwrap().contains("\"7\":\"node\""));

    // nothing lost, read from the node itself
    check_writes(&*node, 7, &last, &cas, 41 + incr as i64);
    // keys nobody wrote kept their versions and expiries; the 1 MiB values whole
    let untouched: Vec<_> = versions.iter().filter(|(k, _)| k.starts_with("big/") || [&*gw as &dyn Kv, &*node].iter().all(|s| s.get(7, NS, k).unwrap().is_some_and(|(v, _)| v.starts_with(b"value of key")))).collect();
    assert!(untouched.len() > 9000, "{}", untouched.len());
    for (k, v) in &untouched {
        let r = node.record(7, NS, k).unwrap().unwrap_or_else(|| panic!("{k} is on the node"));
        assert_eq!(r.version, **v, "{k} keeps its version");
    }
    for i in 0..5u8 {
        assert_eq!(node.get(7, NS, &format!("big/{i}")).unwrap().unwrap().0, mib(i), "big/{i}");
    }
    assert_eq!(node.record(7, NS, "k/00010").unwrap().unwrap().expires_at, expiry_before, "the absolute expiry is kept");
    assert_eq!(node.record(7, "_run", "r3").unwrap().unwrap().value, b"run");
    // both sides agreed at the switch: the gateway's frozen copy and the node, namespace by namespace
    assert_eq!(rep.namespaces.len(), 2);
    assert!(rep.keys > 10_000 && rep.bytes > 5 << 20, "{} keys, {} bytes", rep.keys, rep.bytes);

    // versions after the move are above every version the gateway gave
    let v = kv.put(7, NS, "after", b"1", None, None, &PAID).unwrap();
    assert!(v > gw.version_high(7).unwrap() && gw.version_high(7).unwrap() > high_before, "{v}");
    // a version read before the move still holds for a compare-and-swap after it, and a stale one does not
    let (k, v0) = untouched.iter().find(|(k, _)| k.starts_with("k/")).map(|(k, v)| ((*k).clone(), **v)).unwrap();
    assert_eq!(kv.put(7, NS, &k, b"stale", None, Some(v0 - 1), &PAID), Err(ErrCode::Conflict));
    assert!(kv.put(7, NS, &k, b"cas", None, Some(v0), &PAID).unwrap() > v0);
    // …and the gateway's copy no longer moves
    assert_eq!(gw.get(7, NS, "after").unwrap(), None);
    // the account's quota on the node counts what came over (key + value + 64 a key)
    let small = KvQuota { bytes: 1 << 20, value_max: 1 << 20 };
    assert_eq!(kv.put(7, NS, "over", &[0; 100], None, None, &small), Err(ErrCode::Limit), "over the quota of 1 MiB");

    // the rollback: the account back to the gateway, its apps writing all along
    let w = writers(kv.clone(), 7, 3);
    std::thread::sleep(Duration::from_millis(200));
    drop(kv);
    let back = Arc::new(MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("7", "7").unwrap(), cfg, Some(&homes)).unwrap());
    assert_eq!(back.home(7), Ok(Home::Node), "the home survives a restart of the gateway");
    let (old_last, old_cas, old_incr) = w.stop();
    let hits_now = 41 + (incr + old_incr) as i64;
    let w = writers(back.clone(), 7, 3);
    std::thread::sleep(Duration::from_millis(200));
    let rep = back.tick().expect("the plan wants account 7 back");
    println!("[kv_move] back: {}", rep.json());
    assert!(rep.ok, "{rep:?}");
    assert!(rep.copied.put < 5000, "only what changed on the node is carried back ({})", rep.copied.put);
    std::thread::sleep(Duration::from_millis(200));
    let (last2, cas2, incr2) = w.stop();
    assert_eq!(back.home(7), Ok(Home::Gateway));
    assert!(!back.node_holds(7));
    let mut all = old_last;
    all.extend(last2);
    // the counters restart from what they held: the cas counters of this run count on top
    let cas_total: BTreeMap<String, u64> = cas.keys().map(|k| (k.clone(), cas[k] + old_cas.get(k).copied().unwrap_or(0) + cas2.get(k).copied().unwrap_or(0))).collect();
    check_writes(&*gw, 7, &all, &cas_total, hits_now + incr2 as i64);
    assert_eq!(gw.get(7, NS, "after").unwrap().map(|x| x.0), Some(b"1".to_vec()));
    let v2 = back.put(7, NS, "after", b"2", None, Some(v), &PAID).unwrap();
    assert!(v2 > v, "versions keep growing on the way back too");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_move_cut_short_starts_again_and_copies_only_the_rest() {
    let dir = tmp("resume");
    let homes = dir.join("homes.json");
    let link = DataLink::new(&node().0, None).unwrap();
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    let node = Arc::new(LinkKv::new(link, Duration::from_secs(30)));
    fill(&gw, 9);
    // the copy stops after 30 imports (of ~85)
    let flaky = Arc::new(Wrap { imports: AtomicU64::new(30), ..Wrap::new(node.clone()) });
    let plan = MovePlan::parse("all", "").unwrap();
    let kv = Arc::new(MovingKv::new(gw.clone(), flaky.clone(), plan.clone(), MoveConfig::default(), Some(&homes)).unwrap());
    let w = writers(kv.clone(), 9, 2);
    let rep = kv.move_account(9, Home::Node);
    assert!(!rep.ok && rep.error.as_deref().is_some_and(|e| e.contains("Unavailable")), "{rep:?}");
    assert_eq!(kv.home(9), Ok(Home::Gateway), "a move cut short leaves the account where it was");
    assert!(kv.tick().is_none(), "and is not tried again at once");
    std::thread::sleep(Duration::from_millis(200));
    let (last, cas, incr) = w.stop();
    check_writes(&*gw, 9, &last, &cas, 41 + incr as i64);
    let first = rep.copied.put;
    assert!(first > 1000, "{first}");

    // the gateway restarts: a new MovingKv, the same file; the copy goes on where the node is
    drop(kv);
    let kv = Arc::new(MovingKv::new(gw.clone(), node.clone(), plan.clone(), MoveConfig::default(), Some(&homes)).unwrap());
    let w = writers(kv.clone(), 9, 2);
    std::thread::sleep(Duration::from_millis(100));
    let rep = kv.tick().expect("account 9 is due");
    let (last2, cas2, incr2) = w.stop();
    println!("[kv_move] resumed: {}", rep.json());
    assert!(rep.ok, "{rep:?}");
    assert!(rep.copied.put < 10_000 - first + 3_000, "the second run carried {} after {first}: what was there stayed", rep.copied.put);
    let mut all = last;
    all.extend(last2);
    let cas_total: BTreeMap<String, u64> = cas.keys().map(|k| (k.clone(), cas[k] + cas2.get(k).copied().unwrap_or(0))).collect();
    check_writes(&*node, 9, &all, &cas_total, 41 + (incr + incr2) as i64);

    // a switch that cannot be made within the pause is undone: the writes go on at home
    let gw2 = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    fill(&gw2, 11);
    let tight = MoveConfig { pause_max: Duration::from_millis(1), attempts: 2, ..Default::default() };
    let kv = Arc::new(MovingKv::new(gw2.clone(), node.clone(), MovePlan::parse("11", "").unwrap(), tight, None).unwrap());
    let w = writers(kv.clone(), 11, 2);
    let rep = kv.move_account(11, Home::Node);
    let (last, cas, incr) = w.stop();
    assert!(!rep.ok && rep.attempts == 2 && rep.error.as_deref().is_some_and(|e| e.contains("took over") || e.contains("within the pause")), "{rep:?}");
    assert_eq!(kv.home(11), Ok(Home::Gateway));
    check_writes(&*gw2, 11, &last, &cas, 41 + incr as i64);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_value_over_one_import_is_split_and_an_account_without_keys_is_the_nodes_at_once() {
    let link = DataLink::new(&node().0, None).unwrap();
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    let node = Arc::new(LinkKv::new(link, Duration::from_secs(30)));
    // 1 MiB values next to each other: one import each (the node's batch bound)
    for i in 0..3u8 {
        gw.put(12, NS, &format!("m{i}"), &mib(i), None, None, &PAID).unwrap();
    }
    let kv = MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("all", "").unwrap(), MoveConfig::default(), None).unwrap();
    let rep = kv.move_account(12, Home::Node);
    assert!(rep.ok && rep.copied.imports >= 3, "{:?}", rep.error);
    for i in 0..3u8 {
        assert_eq!(node.get(12, NS, &format!("m{i}")).unwrap().unwrap().0, mib(i));
    }
    // a new account: nothing to move, the node's from its first write
    kv.put(13, NS, "a", b"1", None, None, &PAID).unwrap();
    assert_eq!((kv.home(13), gw.get(13, NS, "a").unwrap()), (Ok(Home::Node), None));
    assert!(node.get(13, NS, "a").unwrap().is_some());
}

fn small(g: &SnapKv, account: u64, n: usize) -> BTreeMap<String, u64> {
    (0..n).map(|i| format!("k/{i:05}")).map(|k| (k.clone(), g.put(account, NS, &k, k.as_bytes(), None, None, &PAID).unwrap())).collect()
}

/// Review of 11.11, (1): while an account moves back to the gateway, the node's own entry keeps
/// its old grant for up to a sync (5 s) and would write the node's copy, which nobody reads after
/// the switch. The node's fence: from the move's start, either way, the node-local route gets
/// `Unavailable` for the account, inside the guardian's commit — an entry write is either in before
/// the copy reads (and comes back with the account) or refused; never answered and then lost.
#[test]
fn the_nodes_entry_writing_during_a_move_back_is_refused_never_lost() {
    let dir = tmp("fence");
    let homes = dir.join("homes.json");
    let (addr, svc) = node();
    let link = DataLink::new(&addr, None).unwrap();
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    let node = Arc::new(LinkKv::new(link, Duration::from_secs(30)));
    small(&gw, 21, 2000);
    let kv = MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("21", "").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    assert!(kv.tick().is_some_and(|r| r.ok));
    // at home on the node: the entry writes there
    assert!(edge_put(&svc, 21, "e/before", b"1").is_ok(), "the fence is down once the node is the home");
    drop(kv);

    // the move back, the entry writing all along; and once more between the comparison and the
    // account's new home (the gateway's KV made durable: the last moment before the switch)
    let stop = Arc::new(AtomicBool::new(false));
    let edge = {
        let (svc, stop) = (svc.clone(), stop.clone());
        std::thread::spawn(move || {
            let (mut ok, mut refused, mut n) = (Vec::new(), 0u64, 0u64);
            while !stop.load(Ordering::Acquire) {
                let k = format!("e/{n}");
                match edge_put(&svc, 21, &k, k.as_bytes()) {
                    Ok(_) => ok.push(k),
                    Err(ErrCode::Unavailable) => refused += 1,
                    Err(e) => panic!("{k}: {e:?}"),
                }
                n += 1;
                std::thread::sleep(Duration::from_micros(500));
            }
            (ok, refused)
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    let at_switch = Arc::new(Mutex::new(None));
    let gw_wrapped = {
        let (svc, at_switch) = (svc.clone(), at_switch.clone());
        Arc::new(Wrap { on_sync: Box::new(move || *at_switch.lock().unwrap() = Some(edge_put(&svc, 21, "e/at-switch", b"x"))), ..Wrap::new(gw.clone()) })
    };
    let back = MovingKv::new(gw_wrapped, node.clone(), MovePlan::parse("21", "21").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    let rep = back.tick().expect("account 21 is due back");
    std::thread::sleep(Duration::from_millis(100));
    stop.store(true, Ordering::Release);
    let (ok, refused) = edge.join().unwrap();
    println!("[kv_move] back with the entry writing: {} written before the fence, {refused} refused; {}", ok.len(), rep.json());
    assert!(rep.ok, "{rep:?}");
    assert_eq!(back.home(21), Ok(Home::Gateway));
    assert_eq!(*at_switch.lock().unwrap(), Some(Err(ErrCode::Unavailable)), "an entry write at the switch is refused");
    assert!(refused > 0, "the entry was refused during the move");
    assert_eq!(gw.get(21, NS, "e/before").unwrap().map(|x| x.0), Some(b"1".to_vec()));
    for k in &ok {
        assert_eq!(gw.get(21, NS, k).unwrap().map(|x| x.0), Some(k.as_bytes().to_vec()), "{k}: answered by the node, came back with the account");
    }
    // the node's copy is not the account's any more: the fence stays up
    assert_eq!(edge_put(&svc, 21, "e/after", b"1"), Err(ErrCode::Unavailable));
    drop(back);

    // and to the node again: the entry writes there once the switch is made, nothing it wrote lost
    let kv = MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("21", "").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    assert!(kv.tick().is_some_and(|r| r.ok));
    assert!(edge_put(&svc, 21, "e/again", b"1").is_ok());
    for k in &ok {
        assert!(node.get(21, NS, k).unwrap().is_some(), "{k}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review of 11.11, (2): the gateway's KV keeps a snapshot every few seconds; a move back is on
/// disk before the file says «gateway», so a crash right after the switch keeps what came back
/// and the versions above the node's.
#[test]
fn a_gateway_that_crashes_right_after_a_move_back_keeps_everything() {
    let dir = tmp("crash");
    let (homes, snap) = (dir.join("homes.json"), dir.join("snapshot"));
    let link = DataLink::new(&node().0, None).unwrap();
    let node = Arc::new(LinkKv::new(link, Duration::from_secs(30)));
    let gw = Arc::new(SnapKv::open(Some(&snap), 1 << 31).unwrap());
    small(&gw, 22, 500);
    gw.save().unwrap();
    let kv = MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("22", "").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    assert!(kv.tick().is_some_and(|r| r.ok));
    // written on the node, after the move
    let mut on_node = BTreeMap::new();
    for i in 0..300 {
        let k = format!("n/{i}");
        on_node.insert(k.clone(), kv.put(22, NS, &k, k.as_bytes(), None, None, &PAID).unwrap());
    }
    kv.delete(22, NS, "k/00007").unwrap();
    let high = node.version_high(22).unwrap();
    drop(kv);
    let back = MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("22", "22").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    assert!(back.tick().is_some_and(|r| r.ok));
    // the crash: no snapshot after the switch's own
    drop(back);
    drop(gw);
    let gw = Arc::new(SnapKv::open(Some(&snap), 1 << 31).unwrap());
    let kv = MovingKv::new(gw.clone(), node.clone(), MovePlan::parse("22", "22").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    assert_eq!(kv.home(22), Ok(Home::Gateway));
    for (k, v) in &on_node {
        assert_eq!(kv.get(22, NS, k).unwrap(), Some((k.as_bytes().to_vec(), *v)), "{k}: written on the node, back on the gateway after its crash");
    }
    assert_eq!(kv.get(22, NS, "k/00007").unwrap(), None);
    // a version the node gave holds for a compare-and-swap; new versions are above all of the node's
    let (k, v) = on_node.iter().next().unwrap();
    let v2 = kv.put(22, NS, k, b"cas", None, Some(*v), &PAID).unwrap();
    assert!(v2 > high, "{v2} > {high}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review of 11.11, (3) and (4): a node brought back from a copy that lacks the move's marks gets
/// them again from the gateway's file when the link comes up (its version floor, its fence); and
/// a key with the same version but another value on the node (written there before, given twice)
/// is found by the comparison and copied on the next attempt, not left to fail forever.
#[test]
fn marks_are_sent_again_to_a_new_node_and_a_twice_given_version_is_copied() {
    let dir = tmp("marks");
    let homes = dir.join("homes.json");
    let link = DataLink::new(&node().0, None).unwrap();
    let node_a = Arc::new(LinkKv::new(link, Duration::from_secs(30)));
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    small(&gw, 23, 200);
    small(&gw, 24, 200);
    // the node already has a key of account 23 at a version the gateway gives another value, and
    // a key the gateway does not have (both written at the node's entry before any move)
    let v = gw.record(23, NS, "k/00005").unwrap().unwrap().version;
    let rec = |key: &str, value: &[u8], version| KvItem::Put(spark_gw::kv_move::KvRecord { key: key.into(), value: value.to_vec(), version, expires_at: None });
    node_a.import(23, NS, &[rec("k/00005", b"another value", v), rec("edge-only", b"1", 1)], None).unwrap();
    let kv = MovingKv::new(gw.clone(), node_a.clone(), MovePlan::parse("23,24", "24").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    let rep = kv.move_account(23, Home::Node);
    println!("[kv_move] same version, another value: {}", rep.json());
    assert!(rep.ok && rep.attempts == 2, "the first comparison finds it, the second attempt copies it: {rep:?}");
    assert_eq!(node_a.get(23, NS, "k/00005").unwrap(), Some((b"k/00005".to_vec(), v)));
    assert_eq!(node_a.get(23, NS, "edge-only").unwrap(), None);
    assert!(rep.copied.removed >= 1, "the keys only on the node are counted (and logged)");
    let floor = gw.version_high(23).unwrap();
    // account 24: to the node and back (its home the gateway, the node fenced)
    assert!(kv.move_account(24, Home::Node).ok);
    assert!(kv.move_account(24, Home::Gateway).ok);
    drop(kv);

    // a node with none of it (brought back from a copy without the move's entries)
    let (addr, svc_b) = node();
    let node_b = Arc::new(LinkKv::new(DataLink::new(&addr, None).unwrap(), Duration::from_secs(30)));
    node_b.get(23, NS, "x").unwrap();
    assert!(edge_put(&svc_b, 24, "e", b"1").is_ok(), "no fence yet on the new node");
    let kv = MovingKv::new(gw.clone(), node_b.clone(), MovePlan::parse("23,24", "24").unwrap(), MoveConfig::default(), Some(&homes)).unwrap();
    kv.remark();
    let v = kv.put(23, NS, "after", b"1", None, None, &PAID).unwrap();
    assert!(v > floor, "the new node's versions are above the gateway's again ({v} > {floor})");
    assert_eq!(edge_put(&svc_b, 24, "e2", b"1"), Err(ErrCode::Unavailable), "an account moved back: fenced on the new node too");
    assert!(edge_put(&svc_b, 23, "e3", b"1").is_ok(), "an account at home there: not fenced");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Re-review of 11.11, (1): a node that comes back (from a copy without the move's marks) while
/// a long move of another account holds the moves' thread: the first write of the gateway's
/// route to an account at home there sends that account's version floor first — its version is
/// above the gateway's, so an old compare-and-swap cannot pass against another value. The
/// node's marks are sent again without waiting for the move, and the moving account is fenced
/// on the new node at once.
#[test]
fn a_node_back_during_a_long_move_gets_the_floor_before_any_write() {
    use std::sync::Condvar;
    let dir = tmp("back-during-move");
    let nd = Node::start();
    let node = Arc::new(LinkKv::new(DataLink::new(&nd.addr, None).unwrap(), Duration::from_secs(30)));
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    small(&gw, 30, 100);
    small(&gw, 31, 100);
    // the move of 31 stops at its first import until let go
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let g2 = gate.clone();
    let held = AtomicBool::new(false);
    let wrapped = Arc::new(Wrap {
        on_import: Box::new(move |a| {
            if a == 31 && !held.swap(true, Ordering::AcqRel) {
                let (m, cv) = &*g2;
                let mut st = m.lock().unwrap();
                st.0 = true;
                cv.notify_all();
                while !st.1 {
                    st = cv.wait(st).unwrap();
                }
            }
        }),
        ..Wrap::new(node.clone())
    });
    let kv = Arc::new(MovingKv::new(gw.clone(), wrapped, MovePlan::parse("30,31", "").unwrap(), MoveConfig::default(), Some(&dir.join("homes.json"))).unwrap());
    assert!(kv.move_account(30, Home::Node).ok);
    let floor = gw.version_high(30).unwrap();
    let k2 = kv.clone();
    let mover = std::thread::spawn(move || k2.move_account(31, Home::Node));
    {
        let (m, cv) = &*gate;
        let mut st = m.lock().unwrap();
        while !st.0 {
            st = cv.wait_timeout(st, Duration::from_secs(10)).unwrap().0;
        }
    }
    let was = node.epoch();
    let svc = nd.restart();
    let t = std::time::Instant::now();
    while node.epoch() == was && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    // the gateway's route, at once (the link comes up again within the write)
    let t = std::time::Instant::now();
    let v = loop {
        match kv.put(30, NS, "after", b"1", None, None, &PAID) {
            Ok(v) => break v,
            Err(ErrCode::Unavailable) if t.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("{e:?}"),
        }
    };
    assert!(v > floor, "a version above the gateway's on the node that came back ({v} > {floor})");
    // the marks again, the move still under way: not held up by it
    let t = std::time::Instant::now();
    kv.remark();
    assert!(t.elapsed() < Duration::from_secs(2), "remark waited {:?}", t.elapsed());
    assert_eq!(edge_put(&svc, 31, "e", b"1"), Err(ErrCode::Unavailable), "the moving account: fenced on the new node");
    assert!(edge_put(&svc, 30, "e", b"1").is_ok(), "an account at home there: not fenced");
    {
        let (m, cv) = &*gate;
        m.lock().unwrap().1 = true;
        cv.notify_all();
    }
    let rep = mover.join().unwrap();
    println!("[kv_move] the move across the node's restart: {}", rep.json());
    assert!(rep.ok, "{rep:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Re-review of 11.11, (3): a move to the node that gave up leaves the node's fence on; an
/// account whose gateway keys are gone since is the node's without a move — and its fence goes.
#[test]
fn an_account_made_the_nodes_without_a_move_loses_a_fence_left_from_one() {
    let (addr, svc) = node();
    let node = Arc::new(LinkKv::new(DataLink::new(&addr, None).unwrap(), Duration::from_secs(30)));
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    let keys = small(&gw, 32, 10);
    let refusing = Arc::new(Wrap { imports: AtomicU64::new(0), ..Wrap::new(node.clone()) });
    let kv = MovingKv::new(gw.clone(), refusing, MovePlan::parse("32", "").unwrap(), MoveConfig::default(), None).unwrap();
    assert!(!kv.move_account(32, Home::Node).ok);
    assert_eq!(edge_put(&svc, 32, "e", b"1"), Err(ErrCode::Unavailable), "the fence of the move that gave up");
    for k in keys.keys() {
        gw.delete(32, NS, k).unwrap();
    }
    assert_eq!(kv.home(32), Ok(Home::Node));
    kv.remark();
    assert!(edge_put(&svc, 32, "e", b"1").is_ok(), "the node's account now: no fence");
}

/// A network between the gateway and the node: every byte arrives `rtt / 2` after it was sent,
/// each way; what is sent meanwhile is not held up by it (requests in flight together).
fn delayed(addr: &str, rtt: Duration) -> String {
    use std::io::Read;
    fn pump(mut from: std::net::TcpStream, mut to: std::net::TcpStream, half: Duration) {
        let (tx, rx) = std::sync::mpsc::channel::<(std::time::Instant, Vec<u8>)>();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 << 10];
            while let Ok(n) = from.read(&mut buf) {
                if n == 0 || tx.send((std::time::Instant::now() + half, buf[..n].to_vec())).is_err() {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            for (due, b) in rx {
                if let Some(w) = due.checked_duration_since(std::time::Instant::now()) {
                    std::thread::sleep(w);
                }
                if to.write_all(&b).is_err() {
                    break;
                }
            }
            let _ = to.shutdown(std::net::Shutdown::Write);
        });
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let me = l.local_addr().unwrap().to_string();
    let addr = addr.to_string();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { return };
            let s = std::net::TcpStream::connect(&addr).unwrap();
            let (_, _) = (c.set_nodelay(true), s.set_nodelay(true));
            pump(c.try_clone().unwrap(), s.try_clone().unwrap(), rtt / 2);
            pump(s, c, rtt / 2);
        }
    });
    me
}

/// Numbers for docs/KV_MIGRATION.md: where the switch's pause goes, an account like servecheck's
/// (N keys of ~10 bytes, every tenth with a TTL, 2 × 1 MiB, `_run`) and one writer every 20 ms,
/// to the node and back over a network of `KV_RTT_MS` (20) round trip. `KV_RTT_MS=0 cargo test
/// --release -p uno-foundation-serve --test kv_move -- --ignored --nocapture switch_numbers`.
#[test]
#[ignore = "prints numbers; run in release"]
fn switch_numbers() {
    let rtt = Duration::from_millis(std::env::var("KV_RTT_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(20));
    for n in [2000usize, 10_000] {
        let (addr, _svc) = node();
        let node = Arc::new(LinkKv::new(DataLink::new(&delayed(&addr, rtt), None).unwrap(), Duration::from_secs(60)));
        let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
        let a = 50_000 + n as u64;
        for i in 0..n {
            gw.put(a, NS, &format!("k/{i:05}"), format!("value {i}").as_bytes(), (i % 10 == 0).then_some(3600 + i as u64), None, &PAID).unwrap();
        }
        for i in 0..2u8 {
            gw.put(a, NS, &format!("big/{i}"), &mib(i), None, None, &PAID).unwrap();
        }
        gw.put(a, "_run", "code", b"run", None, None, &PAID).unwrap();
        let cfg = MoveConfig { pause_max: Duration::from_secs(60), ..Default::default() };
        let kv = Arc::new(MovingKv::new(gw.clone(), node.clone(), MovePlan::default(), cfg, None).unwrap());
        for to in [Home::Node, Home::Gateway] {
            let stop = Arc::new(AtomicBool::new(false));
            let w = {
                let (kv, stop) = (kv.clone(), stop.clone());
                std::thread::spawn(move || {
                    let mut i = 0u64;
                    while !stop.load(Ordering::Acquire) {
                        let _ = kv.put(a, NS, &format!("w/{}", i % 50), i.to_string().as_bytes(), None, None, &PAID);
                        i += 1;
                        std::thread::sleep(Duration::from_millis(20));
                    }
                })
            };
            std::thread::sleep(Duration::from_millis(300));
            let rep = kv.move_account(a, to);
            stop.store(true, Ordering::Release);
            w.join().unwrap();
            assert!(rep.ok, "{rep:?}");
            println!(
                "[switch] rtt {} ms, {n} keys, to the {}: move {} ms, writes held {} ms, last keys {}, phases {:?}",
                rtt.as_millis(),
                to.name(),
                rep.ms,
                rep.pause_ms,
                rep.last_keys,
                rep.phases
            );
        }
    }
}

/// Lead's question of 11.11 (the pause of a move back): the switch asks the node what it holds in
/// one request — every namespace's digest and the highest version, one read of the account's keys
/// there — and reads the last keys from it several at a time, not one round trip each. The
/// answer of one request is the answer namespace by namespace; a node that does not know the
/// request (from before) is asked namespace by namespace.
#[test]
fn the_switch_asks_the_node_in_one_request_and_reads_its_last_keys_together() {
    let (addr, _svc) = node();
    let rtt = Duration::from_millis(200);
    let node = Arc::new(LinkKv::new(DataLink::new(&delayed(&addr, rtt), None).unwrap(), Duration::from_secs(60)));
    let gw = Arc::new(SnapKv::open(None, 1 << 31).unwrap());
    let keys = small(&gw, 60, 300);
    gw.put(60, "_run", "code", b"run", None, None, &PAID).unwrap();
    gw.put(60, "other", "big", &mib(3), None, None, &PAID).unwrap();
    let counted = Arc::new(Wrap::new(node.clone()));
    let kv = MovingKv::new(gw.clone(), counted.clone(), MovePlan::default(), MoveConfig { pause_max: Duration::from_secs(30), ..Default::default() }, None).unwrap();
    let rep = kv.move_account(60, Home::Node);
    assert!(rep.ok, "{rep:?}");
    assert_eq!((counted.calls("digests"), counted.calls("digest"), counted.calls("version_high")), (1, 0, 0), "one request for the comparison");
    // one request = namespace by namespace, empty and reserved namespaces as before
    node.put(60, "empty", "x", b"1", None, None, &PAID).unwrap();
    node.delete(60, "empty", "x").unwrap();
    assert!(node.namespaces(60).unwrap().contains(&"empty".to_string()));
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 120;
    let t = std::time::Instant::now();
    let all = node.digests(60, at).unwrap();
    // one round trip, not the namespaces, each digest and the highest version (5 here)
    assert!(t.elapsed() < rtt * 4, "digests in {:?}", t.elapsed());
    for ns in node.namespaces(60).unwrap() {
        assert_eq!(all.namespaces.get(&ns), Some(&node.digest(60, &ns, at).unwrap()), "{ns}");
    }
    assert_eq!(all.namespaces.len(), node.namespaces(60).unwrap().len());
    assert_eq!(all.vhigh, node.version_high(60).unwrap());
    // the last keys of a move back: 64 read from the node over a 200 ms round trip
    let names: Vec<String> = keys.keys().take(64).cloned().collect();
    let t = std::time::Instant::now();
    let got = node.records(60, NS, &names);
    let together = t.elapsed();
    assert!(together < Duration::from_secs(5), "64 reads in {together:?} (one by one: 12.8 s)");
    for (k, g) in names.iter().zip(got) {
        assert_eq!(g.unwrap().map(|r| (r.key, r.version)), Some((k.clone(), keys[k])));
    }
    println!("[kv_move] 64 reads over a {} ms round trip: {} ms", rtt.as_millis(), together.as_millis());
    // and back: the comparison in one request again, the node's highest version from it
    let rep = kv.move_account(60, Home::Gateway);
    assert!(rep.ok, "{rep:?}");
    assert_eq!((counted.calls("digests"), counted.calls("digest"), counted.calls("version_high")), (2, 0, 0));
    assert!(gw.version_high(60).unwrap() >= all.vhigh);
}
