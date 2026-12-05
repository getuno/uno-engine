// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A space's query (`POST /v1/spaces/{space}/query`) walks its table a page at a time: the heap it
//! takes is a page and the rows its answer keeps (`limit` at most), not the table — an account's
//! KV of hundreds of MB next to the node's ceiling, read whole and decoded, would exhaust the
//! guardian's heap (a `no_std` PD that panics takes the node down). Measured with a counting
//! allocator; the answers are compared with the naive query (the whole table, filtered, sorted
//! stably, cut at `limit`) on tables small enough for it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use serde_json::{Map, Value, json};
use uno_guardian_core::api::QUERY_ROWS_COST_MAX;
use uno_guardian_core::engine::{TABLE_PAGE_BYTES, k_table};
use uno_guardian_core::kv::KvImportItem;
use uno_guardian_core::*;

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

/// The heap `f` takes at its peak, above what was live when it started.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let r = f();
    (r, PEAK.load(Ordering::Relaxed) - before)
}

/// The store, refusing a whole read (or list) of a table's rows and keeping the largest page it gave.
struct Paged {
    inner: MemStore,
    page_max: AtomicUsize,
}

fn whole_table(prefix: &str) -> bool {
    prefix.ends_with("/r/kv/") || prefix.ends_with("/r/items/")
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
        assert!(!whole_table(prefix), "every key of a table listed at once: {prefix}");
        self.inner.list(prefix)
    }
    fn next_key(&self, from: &str) -> StoreResult<Option<String>> {
        self.inner.next_key(from)
    }
    fn scan(&self, prefix: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        assert!(!whole_table(prefix), "a whole table read at once: {prefix}");
        self.inner.scan(prefix)
    }
    fn scan_page(&self, prefix: &str, after: Option<&str>, max: usize) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let page = self.inner.scan_page(prefix, after, max)?;
        self.page_max.fetch_max(page.iter().map(|(k, v)| k.len() + v.len()).sum(), Ordering::Relaxed);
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

/// Any ticket is a reader of everything; a row with `"hidden": true` is not readable (the policy's
/// mask on every page).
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
    fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, r: Resource<'_>, _: &Value) -> bool {
        r.row.is_none_or(|row| row.get("hidden") != Some(&json!(true)))
    }
}

type G = Guardian<Paged, NoRun, NoRun, Fixed, Open>;

fn req(method: &str, path: &str, body: &Value) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("authorization".into(), "Bearer t".into()), ("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

fn query(g: &G, space: &str, body: &Value) -> (u16, Value) {
    let r = g.handle(&req("POST", &format!("/v1/spaces/{space}/query"), body));
    (r.status, r.json_body())
}

// ---- the naive query: the whole table, `where`, the policy, a stable sort, `limit` ----

fn rank(v: Option<&Value>) -> u8 {
    match v {
        Some(Value::Bool(_)) => 0,
        Some(Value::Number(_)) => 1,
        Some(Value::String(_)) => 2,
        Some(Value::Array(_)) | Some(Value::Object(_)) => 3,
        None | Some(Value::Null) => 4,
    }
}

fn naive(g: &G, space: &str, table: &str, body: &Value) -> Vec<Value> {
    use uno_space::invariant::{Cmp, compare};
    let prefix = k_table(space, table);
    let mut rows: Vec<Value> = Vec::new();
    for (k, b) in g.store.inner.scan(&prefix).unwrap() {
        let mut row: Map<String, Value> = serde_json::from_slice(&b).unwrap();
        if row.get("hidden") == Some(&json!(true)) {
            continue;
        }
        row.insert("id".into(), json!(k[prefix.len()..]));
        rows.push(Value::Object(row));
    }
    let empty = Map::new();
    let w = body.get("where").and_then(Value::as_object).unwrap_or(&empty);
    rows.retain(|row| {
        w.iter().all(|(f, cond)| {
            let ops: Vec<(String, Value)> = match cond {
                Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                v => vec![("eq".into(), v.clone())],
            };
            let got = row.get(f).filter(|v| !v.is_null());
            ops.iter().all(|(op, val)| match (op.as_str(), got) {
                ("ne", None) => true,
                (_, None) => false,
                ("eq", Some(g)) => uno_space::json_eq(g, val),
                ("ne", Some(g)) => !uno_space::json_eq(g, val),
                ("in", Some(g)) => val.as_array().unwrap().iter().any(|x| uno_space::json_eq(g, x)),
                ("gt", Some(g)) => compare(g, Cmp::Gt, val),
                ("gte", Some(g)) => compare(g, Cmp::Ge, val),
                ("lt", Some(g)) => compare(g, Cmp::Lt, val),
                ("lte", Some(g)) => compare(g, Cmp::Le, val),
                _ => false,
            })
        })
    });
    let order: Vec<(String, bool)> = match body.get("order") {
        Some(Value::Array(a)) => a.iter().map(|s| s.as_str().unwrap()).map(|s| s.strip_prefix('-').map_or((s.to_string(), false), |f| (f.to_string(), true))).collect(),
        _ => vec![],
    };
    rows.sort_by(|a, b| {
        for (f, desc) in &order {
            let (x, y) = (a.get(f), b.get(f));
            if rank(x) != rank(y) {
                return rank(x).cmp(&rank(y));
            }
            let o = match (x, y) {
                (Some(Value::Number(p)), Some(Value::Number(q))) => p.as_f64().partial_cmp(&q.as_f64()).unwrap(),
                (Some(Value::String(p)), Some(Value::String(q))) => p.cmp(q),
                (Some(Value::Bool(p)), Some(Value::Bool(q))) => p.cmp(q),
                _ => std::cmp::Ordering::Equal,
            };
            let o = if *desc { o.reverse() } else { o };
            if o.is_ne() {
                return o;
            }
        }
        std::cmp::Ordering::Equal
    });
    rows.truncate(body.get("limit").and_then(Value::as_u64).unwrap_or(100).min(1000) as usize);
    rows
}

const ACC: u64 = 7;

fn value(i: usize) -> Vec<u8> {
    // every 500th value is kept outside its row (over INLINE_MAX), the rest in it
    let n = if i % 500 == 3 { 2000 } else { 300 + (i * 37) % 400 };
    vec![(i % 251) as u8; n]
}

/// An account's KV of `keys` keys in two namespaces, carried over in imports (versions from the
/// gateway: every key's own, a few TTLs).
fn kv(keys: usize) -> G {
    let g = Guardian::new(Paged { inner: MemStore::new(), page_max: AtomicUsize::new(0) }, NoRun, NoRun, Fixed, Open, Config::default());
    let key = |i: usize| format!("k{:05}", (i * 7919) % keys);
    for chunk in (0..keys).collect::<Vec<_>>().chunks(500) {
        for ns in ["default", "other"] {
            let items: Vec<KvImportItem> = chunk
                .iter()
                .filter(|&&i| ns == "default" || i % 9 == 0)
                .map(|&i| KvImportItem::Put { key: key(i), value: value(i), version: 1 + (i % 50) as u64, expires_at: (i % 7 == 0).then_some(1_900_000_000_000) })
                .collect();
            g.kv_import(ACC, ns, &items, None, "test").unwrap();
        }
    }
    g
}

/// Queries over a KV table: `where` on the namespace, numbers and strings, `order` with many ties
/// (versions repeat every 50 keys) and with missing values (`exp`), limits from 0 to over the
/// ceiling.
fn kv_queries() -> Vec<Value> {
    vec![
        json!({"table": "kv"}),
        json!({"table": "kv", "limit": 0}),
        json!({"table": "kv", "limit": 7}),
        json!({"table": "kv", "limit": 5000}),
        json!({"table": "kv", "where": {"ns": "other"}, "limit": 1000}),
        json!({"table": "kv", "order": ["key"], "limit": 10}),
        json!({"table": "kv", "order": ["-key"], "limit": 1000}),
        json!({"table": "kv", "order": ["v"], "limit": 25}),
        json!({"table": "kv", "order": ["-v"], "limit": 333}),
        json!({"table": "kv", "order": ["-v", "size"], "limit": 40}),
        json!({"table": "kv", "order": ["exp", "-size"], "limit": 60}),
        json!({"table": "kv", "order": ["-exp"], "limit": 60}),
        json!({"table": "kv", "order": ["blob"], "limit": 10}),
        json!({"table": "kv", "where": {"v": {"gte": 10, "lt": 20}, "ns": {"ne": "other"}}, "order": ["-size", "key"], "limit": 50}),
        json!({"table": "kv", "where": {"key": {"lt": "k00100"}}, "order": ["id"]}),
        json!({"table": "kv", "where": {"v": {"in": [3, 4, 49]}}, "order": ["-v"], "limit": 1000}),
        json!({"table": "kv", "where": {"size": {"gt": 1500}}}),
        json!({"table": "kv", "where": {"key": "k00042", "ns": "default"}}),
        json!({"table": "kv", "where": {"key": "nope"}, "order": ["v"]}),
    ]
}

fn rows(v: &Value) -> Vec<Value> {
    v["rows"].as_array().cloned().unwrap_or_else(|| panic!("no rows: {v}"))
}

#[test]
fn a_query_holds_a_page_and_its_rows_not_the_table() {
    // ---- the answers are the naive query's: a KV table, then a space's own table ----
    let small = kv(1200);
    for q in kv_queries() {
        let (st, v) = query(&small, "kv:7", &q);
        assert_eq!(st, 200, "{q}: {v}");
        assert_eq!(rows(&v), naive(&small, "kv:7", "kv", &q), "{q}");
    }
    let g = Guardian::new(Paged { inner: MemStore::new(), page_max: AtomicUsize::new(0) }, NoRun, NoRun, Fixed, Open, Config::default());
    let def = json!({"policy": "permit(principal, action, resource);", "tables": {"items": {}}});
    assert_eq!(g.handle(&req("PUT", "/v1/spaces/shop:main", &def)).status, 200);
    for i in 0..3000usize {
        // mixed kinds in `group` and `score`, missing values, many ties, a few rows the policy hides
        let group = ["a", "b", "c"][i % 3];
        let mut row = json!({"group": group, "score": (i * 31) % 17, "name": format!("n{}", (i * 13) % 101), "pad": "x".repeat((i * 7) % 300)});
        match i % 11 {
            0 => drop(row.as_object_mut().unwrap().remove("score")),
            1 => row["score"] = json!("high"),
            2 => row["score"] = json!(true),
            3 => row["score"] = json!(2.5),
            4 => row["group"] = json!(null),
            _ => {}
        }
        if i % 23 == 0 {
            row["hidden"] = json!(true);
        }
        g.store.inner.tamper(&format!("s/shop:main/r/items/i{i:05}"), row.to_string().as_bytes());
    }
    for q in [
        json!({"table": "items", "limit": 1000}),
        json!({"table": "items", "order": ["score"], "limit": 1000}),
        json!({"table": "items", "order": ["-score"], "limit": 17}),
        json!({"table": "items", "order": ["group", "-score", "name"], "limit": 250}),
        json!({"table": "items", "order": ["-group"], "limit": 1000}),
        json!({"table": "items", "where": {"group": {"in": ["a", "c"]}, "score": {"gte": 3}}, "order": ["name"], "limit": 99}),
        json!({"table": "items", "where": {"score": {"ne": 4}}, "order": ["-name", "score"]}),
        json!({"table": "items", "where": {"id": {"gt": "i02900"}}, "order": ["id"], "limit": 1000}),
    ] {
        let (st, v) = query(&g, "shop:main", &q);
        assert_eq!(st, 200, "{q}: {v}");
        assert_eq!(rows(&v), naive(&g, "shop:main", "items", &q), "{q}");
    }

    // ---- a KV table of many pages: each query holds a page and its rows ----
    let big = kv(20_000);
    let prefix = k_table("kv:7", "kv");
    let table: usize = big.store.inner.scan(&prefix).unwrap().iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(table > 100 * TABLE_PAGE_BYTES, "the table is many pages: {table} bytes");
    // What reading it whole took (the query before): the rows decoded, at once.
    let (whole, before) = peak_of(|| {
        let page = big.store.inner.scan(&prefix).unwrap();
        page.into_iter().map(|(k, b)| (k, serde_json::from_slice::<Map<String, Value>>(&b).unwrap())).collect::<Vec<_>>()
    });
    assert_eq!(whole.len(), big.store.inner.count(&prefix).unwrap());
    drop(whole);
    println!("the KV table: {} rows, {table} bytes stored; read whole and decoded: {before} bytes at the peak", big.store.inner.count(&prefix).unwrap());
    for q in [
        json!({"table": "kv", "limit": 10}),
        json!({"table": "kv", "order": ["-v", "key"], "limit": 10}),
        json!({"table": "kv", "where": {"ns": "other"}, "order": ["key"], "limit": 100}),
        json!({"table": "kv", "where": {"key": {"gte": "k19990"}}, "order": ["-key"]}),
        json!({"table": "kv", "order": ["-v", "size"], "limit": 500}),
        json!({"table": "kv", "order": ["size"], "limit": 1000}),
    ] {
        let want = naive(&big, "kv:7", "kv", &q);
        let ((st, v), peak) = peak_of(|| query(&big, "kv:7", &q));
        println!("{q}: {st}, {} rows, {peak} bytes at the peak", rows(&v).len());
        assert_eq!(st, 200, "{q}: {v}");
        assert_eq!(rows(&v), want, "{q}");
        // a page and the rows kept: 1 MiB with up to 100 rows, a few with 1000 — not the table
        let held: i64 = if want.len() > 100 { 4 << 20 } else { 1 << 20 };
        assert!(peak < held && peak * 4 < table as i64, "{q}: held {peak} bytes at its peak, the table is {table}");
    }
    assert!(big.store.page_max.load(Ordering::Relaxed) <= TABLE_PAGE_BYTES + 4096, "a page is within its bound");

    // ---- rows too heavy for the guardian's memory: `413 too_large`, not a panic ----
    for i in 0..400usize {
        g.store.inner.tamper(&format!("s/shop:main/r/items/z{i:04}"), json!({"group": "big", "blob": "y".repeat(40 << 10)}).to_string().as_bytes());
    }
    let (st, v) = query(&g, "shop:main", &json!({"table": "items", "where": {"group": "big"}, "limit": 1000}));
    assert_eq!((st, v["error"].as_str()), (413, Some("too_large")), "{v}");
    assert!(400 * (40 << 10) > QUERY_ROWS_COST_MAX);
    let (st, v) = query(&g, "shop:main", &json!({"table": "items", "where": {"group": "big"}, "order": ["-id"], "limit": 1000}));
    assert_eq!((st, v["error"].as_str()), (413, Some("too_large")), "{v}");
    let (st, v) = query(&g, "shop:main", &json!({"table": "items", "where": {"group": "big"}, "order": ["-id"], "limit": 20}));
    assert_eq!((st, rows(&v).len()), (200, 20), "{v}");
    assert_eq!(rows(&v)[0]["id"], json!("z0399"));
}
