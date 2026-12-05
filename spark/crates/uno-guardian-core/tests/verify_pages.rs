// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A space's verify (`GET /v1/spaces/{space}/verify`) never holds its journal or its rows whole: the
//! chain is checked a page of entries at a time and the replay is cut by key into parts of a
//! bounded size, a walk over the journal each. A history of many MB from genesis, read whole with
//! its rows and replayed (the verify before), would exhaust the guardian's heap (a `no_std` PD that
//! panics takes the node down). The answers are compared with that whole verify, written out here,
//! on spaces small enough for it: sound, with a broken chain, a head past the journal, rows
//! changed, missing or added, and a history cut by the window (`"older": "copy"`) — with budgets
//! from one row a part to all of them in one.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

use serde_json::{Map, Value, json};
use uno_guardian_core::engine::{Base, Head, TABLE_PAGE_BYTES, VERIFY_ROWS_COST, k_base, k_head, k_journal};
use uno_guardian_core::kv::{KvLimits, KvWrite};
use uno_guardian_core::*;
use uno_space::Entry;

struct Counting;
static LIVE: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicI64 = AtomicI64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let n = LIVE.fetch_add(l.size() as i64, Ordering::Relaxed) + l.size() as i64;
        PEAK.fetch_max(n, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let now = LIVE.fetch_add(n as i64 - l.size() as i64, Ordering::Relaxed) + n as i64 - l.size() as i64;
        PEAK.fetch_max(now, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The tests one at a time: the count is the process's.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The heap `f` takes at its peak, above what was live when it started.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let r = f();
    (r, PEAK.load(Ordering::Relaxed) - before)
}

/// While set, the store refuses a whole read (or list) of a journal or of the rows.
static STRICT: AtomicBool = AtomicBool::new(false);

/// The store, refusing whole reads under [`STRICT`] and keeping the largest page it gave.
struct Paged {
    inner: MemStore,
    page_max: AtomicUsize,
}

fn whole(prefix: &str) -> bool {
    STRICT.load(Ordering::Relaxed) && (prefix.contains("/j/") || prefix.contains("/r/"))
}

impl Store for Paged {
    fn get(&self, key: &str) -> StoreResult<Option<(Vec<u8>, u64)>> {
        self.inner.get(key)
    }
    fn put_if_absent(&self, key: &str, value: &[u8]) -> StoreResult<bool> {
        self.inner.put_if_absent(key, value)
    }
    fn put(&self, key: &str, value: &[u8]) -> StoreResult<u64> {
        self.inner.put(key, value)
    }
    fn cas(&self, key: &str, expected: u64, value: &[u8]) -> StoreResult<bool> {
        self.inner.cas(key, expected, value)
    }
    fn delete(&self, key: &str) -> StoreResult<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        assert!(!whole(prefix), "every key listed at once: {prefix}");
        self.inner.list(prefix)
    }
    fn next_key(&self, from: &str) -> StoreResult<Option<String>> {
        self.inner.next_key(from)
    }
    fn scan(&self, prefix: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        assert!(!whole(prefix), "read whole at once: {prefix}");
        self.inner.scan(prefix)
    }
    fn scan_page(&self, prefix: &str, after: Option<&str>, max: usize) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let page = self.inner.scan_page(prefix, after, max)?;
        if STRICT.load(Ordering::Relaxed) {
            self.page_max.fetch_max(page.iter().map(|(k, v)| k.len() + v.len()).sum(), Ordering::Relaxed);
        }
        Ok(page)
    }
    fn count(&self, prefix: &str) -> StoreResult<usize> {
        self.inner.count(prefix)
    }
    fn batch(&self, b: &Batch) -> StoreResult<BatchResult> {
        self.inner.batch(b)
    }
}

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
            app: "shop".into(),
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

type G = Guardian<Paged, NoRun, NoRun, Fixed, Open>;

const ACC: u64 = 7;
const SPACE: &str = "kv:7";

/// A KV space of `writes` writes over `keys` keys: puts of values of 200–1200 bytes (every 97th
/// over the inline bound, kept outside its row), overwrites, deletes and counters. `cfg`: the
/// history kept.
fn space(writes: usize, keys: usize, cfg: Config) -> G {
    let g = Guardian::new(Paged { inner: MemStore::new(), page_max: AtomicUsize::new(0) }, NoRun, NoRun, Fixed, Open, cfg);
    let lim = KvLimits { bytes: 1 << 40, ..KvLimits::default() };
    for ns in ["default", "other"] {
        g.kv_create_ns(ACC, ns, "test", &lim).unwrap();
    }
    for i in 0..writes {
        let key = format!("k{:05}", (i * 7919) % keys);
        let n = if i % 97 == 3 { 9000 } else { 200 + (i * 37) % 1000 };
        let value = vec![b'a' + (i % 26) as u8; n];
        let w = match i % 13 {
            5 => KvWrite::Delete,
            9 => KvWrite::Incr { delta: i as i64 },
            _ => KvWrite::Put { value: &value, ttl: (i % 7 == 0).then_some(1_000_000), if_version: None },
        };
        let ns = if i % 5 == 0 { "other" } else { "default" };
        match g.kv_write(ACC, ns, &key, w, "", "test", &lim) {
            Ok(_) => {}
            // a counter over a value that is not one
            Err(e) if e.status == 400 || e.status == 409 => {}
            Err(e) => panic!("write {i}: {e:?}"),
        }
    }
    g
}

fn keep_all() -> Config {
    Config { history: 0, history_kv: 0, ..Config::default() }
}

/// The verify before (engine.rs at 7b8b54c9): the journal and the rows read whole, replayed whole.
fn whole_verify(g: &G, space: &str) -> Value {
    let get = |k: &str| g.store.inner.get(k).unwrap().map(|(b, _)| b);
    let head: Option<Head> = get(&k_head(space)).map(|b| serde_json::from_slice(&b).unwrap());
    let base: Base = get(&k_base(space)).map(|b| serde_json::from_slice(&b).unwrap()).unwrap_or(Base { pos: 0, prev: uno_space::GENESIS_PREV.into() });
    let entries: Vec<Entry> = g.store.inner.scan(&k_journal(space)).unwrap().iter().map(|(_, b)| serde_json::from_slice(b).unwrap()).collect();
    let (pos, hash) = match uno_space::verify_chain_from(&entries, base.pos, &base.prev) {
        Ok(h) => h,
        Err(e) => return json!({"ok": false, "error": "chain_broken", "pos": e.pos, "message": e.reason}),
    };
    if let Some(h) = &head {
        if h.pos != pos || h.hash != hash {
            return json!({"ok": false, "error": "head_mismatch", "pos": h.pos, "message": format!("the head says {} but the journal ends at {pos}", h.pos)});
        }
    }
    if base.pos > 0 {
        return json!({"ok": true, "pos": pos, "hash": hash, "entries": entries.len(), "base": base.pos, "rows": "not checked", "older": "copy"});
    }
    let replayed = uno_space::replay(&entries).unwrap_or_default();
    let mut stored = uno_space::Rows::new();
    let prefix = format!("s/{space}/r/");
    for (k, b) in g.store.inner.scan(&prefix).unwrap() {
        if let Some((t, id)) = k[prefix.len()..].split_once('/') {
            stored.insert((t.to_string(), id.to_string()), serde_json::from_slice(&b).unwrap());
        }
    }
    if stored != replayed {
        return json!({"ok": false, "error": "rows_mismatch", "pos": pos, "hash": hash, "message": "the rows differ from a replay of the journal"});
    }
    json!({"ok": true, "pos": pos, "hash": hash, "entries": entries.len(), "base": 0, "rows": "checked"})
}

fn route(g: &G, space: &str) -> (u16, Value) {
    let req = Request {
        method: "GET".into(),
        path: format!("/v1/spaces/{space}/verify"),
        query: String::new(),
        headers: vec![("authorization".into(), "Bearer t".into())],
        body: vec![],
    };
    STRICT.store(true, Ordering::Relaxed);
    let r = g.handle(&req);
    STRICT.store(false, Ordering::Relaxed);
    (r.status, r.json_body())
}

/// The verify of `g` with each budget (one row a part, a few rows, a few pages, the node's), and
/// the route: all the whole verify's answer.
fn same(g: &G, what: &str) -> Value {
    let want = whole_verify(g, SPACE);
    for budget in [0, 2 << 10, 64 << 10, VERIFY_ROWS_COST] {
        STRICT.store(true, Ordering::Relaxed);
        let got = g.verify_within(SPACE, budget).unwrap();
        STRICT.store(false, Ordering::Relaxed);
        assert_eq!(got, want, "{what}, budget {budget}");
    }
    let (st, v) = route(g, SPACE);
    assert_eq!((st, &v), (200, &want), "{what}, the route");
    want
}

fn stored(g: &G, key: &str) -> Map<String, Value> {
    serde_json::from_slice(&g.store.inner.get(key).unwrap().unwrap().0).unwrap()
}

fn row_keys(g: &G) -> Vec<String> {
    g.store.inner.scan(&format!("s/{SPACE}/r/")).unwrap().into_iter().map(|(k, _)| k).collect()
}

#[test]
fn verify_answers_as_the_whole_replay() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // ---- sound, from genesis ----
    let g = space(300, 60, keep_all());
    let v = same(&g, "sound");
    assert_eq!((v["ok"].as_bool(), v["rows"].as_str()), (Some(true), Some("checked")), "{v}");
    let rows = row_keys(&g);
    assert!(rows.len() > 40, "{} rows", rows.len());

    // ---- rows changed, missing, added: first, middle and last keys (first and last parts) ----
    for (i, k) in [0, rows.len() / 2, rows.len() - 1].map(|i| (i, rows[i].clone())) {
        let was = g.store.inner.get(&k).unwrap().unwrap().0;
        let mut row = stored(&g, &k);
        row.insert("v".into(), json!(123_456_789));
        g.store.inner.tamper(&k, serde_json::to_string(&row).unwrap().as_bytes());
        assert_eq!(same(&g, &format!("row {i} changed"))["error"], "rows_mismatch");
        g.store.inner.delete(&k).unwrap();
        assert_eq!(same(&g, &format!("row {i} missing"))["error"], "rows_mismatch");
        g.store.inner.tamper(&k, &was);
        assert_eq!(same(&g, "restored")["ok"], true);
        let extra = format!("{k}x");
        g.store.inner.tamper(&extra, br#"{"v":1}"#);
        assert_eq!(same(&g, &format!("a row after {i} added"))["error"], "rows_mismatch");
        g.store.inner.delete(&extra).unwrap();
    }
    // a key that is not `table/id` is not a row, as before
    g.store.inner.tamper(&format!("s/{SPACE}/r/stray"), br#"{"v":1}"#);
    assert_eq!(same(&g, "a stray key")["ok"], true);

    // ---- a broken chain: an entry's content, a link, a missing entry ----
    let jk = |p: u64| format!("{}{p:016}", k_journal(SPACE));
    let e150 = g.store.inner.get(&jk(150)).unwrap().unwrap().0;
    let mut e: Entry = serde_json::from_slice(&e150).unwrap();
    e.at += 1;
    g.store.inner.tamper(&jk(150), e.to_canonical().as_bytes());
    let v = same(&g, "an entry changed");
    assert_eq!((v["error"].as_str(), v["pos"].as_u64()), (Some("chain_broken"), Some(150)), "{v}");
    let e = e.sealed();
    g.store.inner.tamper(&jk(150), e.to_canonical().as_bytes());
    let v = same(&g, "an entry resealed");
    assert_eq!((v["error"].as_str(), v["pos"].as_u64()), (Some("chain_broken"), Some(151)), "{v}");
    g.store.inner.delete(&jk(150)).unwrap();
    let v = same(&g, "an entry missing");
    assert_eq!((v["error"].as_str(), v["pos"].as_u64()), (Some("chain_broken"), Some(150)), "{v}");
    g.store.inner.tamper(&jk(150), &e150);
    assert_eq!(same(&g, "the entry back")["ok"], true);

    // ---- the head past the journal ----
    let hb = g.store.inner.get(&k_head(SPACE)).unwrap().unwrap().0;
    let mut h: Head = serde_json::from_slice(&hb).unwrap();
    h.hash = "0".repeat(64);
    g.store.inner.tamper(&k_head(SPACE), serde_json::to_string(&h).unwrap().as_bytes());
    assert_eq!(same(&g, "the head")["error"], "head_mismatch");
    g.store.inner.tamper(&k_head(SPACE), &hb);

    // ---- a history cut by the window: the chain from the base, the rows on the copy ----
    let cut = space(400, 60, Config::default());
    let v = same(&cut, "cut by the window");
    assert_eq!((v["older"].as_str(), v["rows"].as_str(), v["entries"].as_u64()), (Some("copy"), Some("not checked"), Some(64)), "{v}");
}

#[test]
fn verify_holds_a_page_and_a_part_not_the_history() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let g = space(12_000, 4000, keep_all());
    let journal: usize = g.store.inner.scan(&k_journal(SPACE)).unwrap().iter().map(|(k, v)| k.len() + v.len()).sum();
    let rows: usize = g.store.inner.scan(&format!("s/{SPACE}/r/")).unwrap().iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(journal > 8 << 20, "a history of many MB: {journal} bytes");
    let (want, whole) = peak_of(|| whole_verify(&g, SPACE));
    println!("history {journal} bytes, rows {rows} bytes stored; the whole verify: {whole} bytes at the peak");
    assert_eq!(want["rows"], "checked", "{want}");
    for budget in [256 << 10, 1 << 20, VERIFY_ROWS_COST] {
        STRICT.store(true, Ordering::Relaxed);
        let (got, peak) = peak_of(|| g.verify_within(SPACE, budget).unwrap());
        STRICT.store(false, Ordering::Relaxed);
        println!("budget {budget}: {peak} bytes at the peak");
        assert_eq!(got, want, "budget {budget}");
        // the replayed part (its estimate is about the heap it takes), a page and an entry: never
        // the whole verify's history and two copies of the rows; a part smaller than the rows
        // holds less than the history itself
        assert!(peak < budget as i64 + (2 << 20), "budget {budget}: held {peak} bytes at its peak");
        assert!(peak * 4 < whole, "budget {budget}: held {peak} bytes, the whole verify {whole}");
        if budget <= 1 << 20 {
            assert!(peak * 4 < journal as i64, "budget {budget}: held {peak} bytes, the history is {journal}");
        }
    }
    assert!(g.store.page_max.load(Ordering::Relaxed) <= TABLE_PAGE_BYTES + (16 << 10), "a page is within its bound");
}
