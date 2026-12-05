// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A list of an account's keys, and the digests of a move, walk the KV table a page at a time:
//! with a table many pages large, the heap they take is a page and their answer, not the table
//! (an account with tens of MB of KV next to the node's ceiling would exhaust the guardian's heap
//! — a `no_std` PD that panics takes the node down). Measured with a counting allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use serde_json::{Map, Value};
use uno_guardian_core::engine::TABLE_PAGE_BYTES;
use uno_guardian_core::kv::{DigestBuilder, KvImportItem};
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

/// The store, refusing a whole scan of a KV table and keeping the largest page it gave.
struct Paged {
    inner: MemStore,
    page_max: AtomicUsize,
    /// Pages of a KV table read.
    kv_pages: AtomicUsize,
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
        self.inner.list(prefix)
    }
    fn next_key(&self, from: &str) -> StoreResult<Option<String>> {
        self.inner.next_key(from)
    }
    fn scan(&self, prefix: &str) -> StoreResult<Vec<(String, Vec<u8>)>> {
        assert!(!prefix.ends_with("/r/kv/"), "the whole KV table read at once: {prefix}");
        self.inner.scan(prefix)
    }
    fn scan_page(&self, prefix: &str, after: Option<&str>, max: usize) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let page = self.inner.scan_page(prefix, after, max)?;
        if prefix.ends_with("/r/kv/") {
            self.kv_pages.fetch_add(1, Ordering::Relaxed);
        }
        self.page_max.fetch_max(page.iter().map(|(k, v)| k.len() + v.len()).sum(), Ordering::Relaxed);
        Ok(page)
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
struct NoPolicy;
impl Policy for NoPolicy {
    fn verify_ticket(&self, _: &str, _: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        Err(TicketError::Missing)
    }
    fn attenuate(&self, _: &str, _: bool, _: Option<u64>) -> Result<String, TicketError> {
        Err(TicketError::Missing)
    }
    fn compile(&self, _: &str, _: &str) -> Result<PolicyId, CompileError> {
        Err(CompileError::Unavailable("none".into()))
    }
    fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        false
    }
}

const ACC: u64 = 7;
const KEYS: usize = 8000;

fn value(i: usize) -> Vec<u8> {
    // every 500th value is kept outside its row (over INLINE_MAX), the rest in it
    let n = if i % 500 == 3 { 2000 } else { 400 };
    vec![(i % 251) as u8; n]
}

#[test]
fn lists_and_digests_hold_a_page_not_the_table() {
    let g = Guardian::new(Paged { inner: MemStore::new(), page_max: AtomicUsize::new(0), kv_pages: AtomicUsize::new(0) }, NoRun, NoRun, Fixed, NoPolicy, Config::default());
    // Keys in two namespaces, carried over in a few imports.
    let key = |i: usize| format!("k{:05}", (i * 7919) % KEYS);
    for chunk in (0..KEYS).collect::<Vec<_>>().chunks(500) {
        let items: Vec<KvImportItem> = chunk.iter().map(|&i| KvImportItem::Put { key: key(i), value: value(i), version: 1 + i as u64, expires_at: None }).collect();
        g.kv_import(ACC, "default", &items, None, "test").unwrap();
    }
    g.kv_import(ACC, "other", &[KvImportItem::Put { key: "k00001".into(), value: b"x".to_vec(), version: 1, expires_at: None }], None, "test").unwrap();
    let table: usize = g.store.inner.scan(&uno_guardian_core::engine::k_table("kv:7", "kv")).unwrap().iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(table > 40 * TABLE_PAGE_BYTES, "the table is many pages: {table} bytes");

    // Every key once, in order, through the cursor, each call holding a page and its answer.
    let (mut seen, mut cursor, mut peak) = (Vec::new(), None::<String>, 0);
    loop {
        let ((keys, next), p) = peak_of(|| g.kv_list(ACC, "default", "", cursor.as_deref(), 1000).unwrap());
        peak = peak.max(p);
        seen.extend(keys.into_iter().map(|k| k.key));
        match next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    let want: Vec<String> = (0..KEYS).map(|i| format!("k{i:05}")).collect();
    assert_eq!(seen, want);
    assert!(g.store.page_max.load(Ordering::Relaxed) <= TABLE_PAGE_BYTES + 4096, "a page is within its bound");
    assert!(peak < (TABLE_PAGE_BYTES * 8) as i64 && peak * 10 < table as i64, "a list held {peak} bytes at its peak, the table is {table}");
    // A prefix and a limit.
    let (keys, next) = g.kv_list(ACC, "default", "k0012", None, 3).unwrap();
    assert_eq!(keys.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(), ["k00120", "k00121", "k00122"]);
    let (keys, _) = g.kv_list(ACC, "default", "k0012", next.as_deref(), 1000).unwrap();
    assert_eq!(keys.len(), 7);

    // The digest is the one of every key in order; it walks in chunks of keys, not values.
    let of: BTreeMap<String, usize> = (0..KEYS).map(|j| (key(j), j)).collect();
    let mut d = DigestBuilder::default();
    for (k, &j) in &of {
        d.add(k, 1 + j as u64, None, value(j).len() as u64, &uno_space::sha256_hex(&value(j)));
    }
    let want = d.finish();
    let (got, p) = peak_of(|| g.kv_digest(ACC, "default", 0).unwrap());
    assert_eq!(got, want);
    assert!(p < (3 << 20) && p * 2 < table as i64, "a digest held {p} bytes at its peak, the table is {table}");
    let ((all, info), p) = peak_of(|| g.kv_digests(ACC, 0).unwrap());
    assert!(p < (3 << 20), "the digests held {p} bytes at their peak");
    assert_eq!(all.keys().map(String::as_str).collect::<Vec<_>>(), ["default", "other"]);
    assert_eq!(all["default"], want);
    assert_eq!(all["other"].keys, 1);
    assert_eq!(info.vhigh, KEYS as u64);
}

/// A list of a namespace the account does not have answers empty without walking the account's
/// table (the node's index of timers lists `_uno_timers` of every account once the store
/// is up; on K4b [KVM] the walk decoded 1.5 M rows for ~10 s before the gateway's session).
#[test]
fn a_list_of_a_namespace_that_is_not_there_reads_no_page() {
    let g = Guardian::new(Paged { inner: MemStore::new(), page_max: AtomicUsize::new(0), kv_pages: AtomicUsize::new(0) }, NoRun, NoRun, Fixed, NoPolicy, Config::default());
    let items: Vec<KvImportItem> = (0..3000).map(|i| KvImportItem::Put { key: format!("k{i:05}"), value: value(i), version: 1, expires_at: None }).collect();
    g.kv_import(ACC, "default", &items, None, "test").unwrap();
    let pages = |f: &dyn Fn()| {
        let before = g.store.kv_pages.load(Ordering::Relaxed);
        f();
        g.store.kv_pages.load(Ordering::Relaxed) - before
    };
    assert_eq!(pages(&|| assert_eq!(g.kv_list(ACC, "_uno_timers", "", None, 1000).unwrap(), (vec![], None))), 0);
    assert_eq!(pages(&|| assert_eq!(g.kv_list(ACC, "nothere", "k", None, 10).unwrap(), (vec![], None))), 0);
    // an account without KV at all, too
    assert_eq!(g.kv_list(ACC + 1, "default", "", None, 10).unwrap(), (vec![], None));
    // the namespace that is there is walked as before
    let n = std::cell::Cell::new(0);
    assert!(pages(&|| n.set(g.kv_list(ACC, "default", "", None, 1000).unwrap().0.len())) > 1);
    assert_eq!(n.get(), 1000);
    // created, still empty: an empty list (walked: the namespace is there)
    g.kv_create_ns(ACC, "fresh", "test", &uno_guardian_core::kv::KvLimits::default()).unwrap();
    assert_eq!(g.kv_list(ACC, "fresh", "", None, 10).unwrap(), (vec![], None));
}
