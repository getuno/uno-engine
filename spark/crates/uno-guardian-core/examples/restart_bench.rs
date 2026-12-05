// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Where the guardian's start after a crash goes: a node's view of K4b's shape (KV
//! values of 800 B, 6 accounts, the node's history windows), a checkpoint, a tail of batches
//! after it, then the start as the guardian PD does it (`uno-guardian-pd/src/data.rs`
//! `journaled` + `service`): the snapshot streamed in pieces and decoded into the view, the tail
//! replayed, the ceiling set, `Guardian::new`, the compaction of every space, the sync.
//!
//!   cargo run --release -p uno-guardian-core --example restart_bench [-- PUTS [TAIL]]
//!
//! PUTS (default 1 000 000) KV puts before the checkpoint, TAIL (default 3642, K4b) after it. The
//! snapshot is handed over in [`PIECE`]-byte pieces, each copied out first as the Storage PD's
//! link (`uno-storage-pd` `LinkSink`) copies a frame off its ring. The decode is also timed
//! apart: the format's parse alone, the parse with the key and value copied out (the view's
//! allocations), and the whole decode into the map.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{Map, Value};
use uno_guardian_core::kv::{KvLimits, KvWrite};
use uno_guardian_core::sink::Replay;
use uno_guardian_core::*;

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

/// `RESTART_BENCH_ALLOC=dl`: the guardian PD's heap — dlmalloc over one region that only grows
/// (`uno-guardian-pd/src/lib.rs` `Sbrk`), here [`ARENA`] bytes taken from the system once.
/// Otherwise the host's allocator.
static DL: AtomicU64 = AtomicU64::new(2); // 2: not decided yet
const ARENA: usize = 12 << 30;
struct Arena;
static mut BRK: (usize, usize) = (0, 0);
unsafe impl dlmalloc::Allocator for Arena {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        // SAFETY: one thread (the bench)
        let st = unsafe { &mut *(&raw mut BRK) };
        if st.0 == 0 {
            let p = unsafe { System.alloc(Layout::from_size_align(ARENA, 4096).unwrap()) } as usize;
            assert!(p != 0, "no {ARENA} B arena");
            *st = (p, p + ARENA);
        }
        let size = (size + 0xfff) & !0xfff;
        if st.0 + size > st.1 {
            return (std::ptr::null_mut(), 0, 0);
        }
        let p = st.0;
        st.0 += size;
        (p as *mut u8, size, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        std::ptr::null_mut()
    }
    fn free_part(&self, _: *mut u8, _: usize, _: usize) -> bool {
        false
    }
    fn free(&self, _: *mut u8, _: usize) -> bool {
        false
    }
    fn can_release_part(&self, _: u32) -> bool {
        false
    }
    fn allocates_zeros(&self) -> bool {
        false // System.alloc does not zero (the PD's region is zero at boot)
    }
    fn page_size(&self) -> usize {
        0x1000
    }
}
static mut DLHEAP: dlmalloc::Dlmalloc<Arena> = dlmalloc::Dlmalloc::new_with_allocator(Arena);

fn dl() -> bool {
    match DL.load(Ordering::Relaxed) {
        2 => {
            // decided before the first allocation of `main` (env::var_os allocates: System for it)
            DL.store(0, Ordering::Relaxed);
            let on = std::env::var_os("RESTART_BENCH_ALLOC").is_some_and(|v| v == "dl");
            DL.store(on as u64, Ordering::Relaxed);
            on
        }
        v => v == 1,
    }
}

/// Which allocator a block came from: dlmalloc's blocks are inside the arena.
fn in_arena(p: *mut u8) -> bool {
    let (next, end) = unsafe { *(&raw const BRK) };
    let _ = next;
    end != 0 && (p as usize) >= end - ARENA && (p as usize) < end
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        let n = LIVE.fetch_add(l.size() as u64, Ordering::Relaxed) + l.size() as u64;
        PEAK.fetch_max(n, Ordering::Relaxed);
        if dl() { unsafe { (*(&raw mut DLHEAP)).malloc(l.size(), l.align()) } } else { unsafe { System.alloc(l) } }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as u64, Ordering::Relaxed);
        if in_arena(p) { unsafe { (*(&raw mut DLHEAP)).free(p, l.size(), l.align()) } } else { unsafe { System.dealloc(p, l) } }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        if n >= l.size() {
            let v = LIVE.fetch_add((n - l.size()) as u64, Ordering::Relaxed) + (n - l.size()) as u64;
            PEAK.fetch_max(v, Ordering::Relaxed);
        } else {
            LIVE.fetch_sub((l.size() - n) as u64, Ordering::Relaxed);
        }
        if in_arena(p) { unsafe { (*(&raw mut DLHEAP)).realloc(p, l.size(), l.align(), n) } } else { unsafe { System.realloc(p, l, n) } }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// A piece of the snapshot as the guardian takes it off the ring (a frame's payload).
const PIECE: usize = 60 << 10;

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
        Err(TicketError::Missing)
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

/// The node's journal, modelled: batches before the checkpoint are dropped (the Storage PD
/// reuses their segments), the snapshot and the tail after it are kept for the restart.
#[derive(Default)]
struct Journal {
    st: RefCell<JState>,
}
#[derive(Default)]
struct JState {
    lsn: Lsn,
    snapshot: Option<(Lsn, Vec<u8>)>,
    tail: Vec<(Lsn, Vec<u8>)>,
    keep: bool,
}
// one thread
unsafe impl Sync for Journal {}

impl JournalSink for Journal {
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        let mut g = self.st.borrow_mut();
        g.lsn += 1;
        let l = g.lsn;
        if g.keep {
            g.tail.push((l, b.to_vec()));
        }
        Ok(l)
    }
    fn flush(&self, _: Lsn) -> StoreResult<()> {
        Ok(())
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        let mut g = self.st.borrow_mut();
        g.snapshot = Some((upto, snapshot.to_vec()));
        g.tail.retain(|(l, _)| *l > upto);
        Ok(())
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        // as the link hands them over: each batch copied off the ring
        let tail: Vec<_> = self.st.borrow().tail.iter().map(|(l, b)| Ok((*l, b.clone()))).collect();
        Ok(Box::new(tail.into_iter()))
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        let g = self.st.borrow();
        let Some((upto, bytes)) = g.snapshot.as_ref() else { return Ok(None) };
        for p in bytes.chunks(PIECE) {
            let copy = p.to_vec(); // off the ring
            each(*upto, &copy)?;
        }
        Ok(Some(*upto))
    }
}

type G = Guardian<MemStore<Journal>, NoRun, NoRun, Fixed, Open>;

const LIM: KvLimits = KvLimits { bytes: 1 << 50, value_max: 1 << 20, namespaces: 10, local: false };
const ACCOUNTS: u64 = 6;
const HEAP: u64 = 2 << 30; // the h2 image: guardian heap 2 GiB

fn put(g: &G, i: u64, value: &[u8]) {
    let account = 9 + i % ACCOUNTS;
    let key = format!("k4b-{:08}", i / ACCOUNTS);
    g.kv_write(account, "default", &key, KvWrite::Put { value, ttl: None, if_version: None }, &format!("w-{i}"), "app", &LIM)
        .unwrap_or_else(|e| panic!("put {i}: {} {} {}", e.status, e.code, e.message));
}

struct Stage {
    t: Instant,
    a: u64,
}
fn stage() -> Stage {
    Stage { t: Instant::now(), a: ALLOCS.load(Ordering::Relaxed) }
}
impl Stage {
    fn done(&self, name: &str, keys: u64, bytes: u64) -> f64 {
        let s = self.t.elapsed().as_secs_f64();
        let allocs = ALLOCS.load(Ordering::Relaxed) - self.a;
        let per_m = if keys > 0 { s / (keys as f64 / 1e6) } else { 0.0 };
        let per_g = if bytes > 0 { s / (bytes as f64 / (1u64 << 30) as f64) } else { 0.0 };
        println!("  {name:<46} {s:>8.3} s   {per_m:>7.3} s/M keys  {per_g:>7.3} s/GiB  allocs {allocs}");
        s
    }
}

/// The snapshot format v1 walked: `(entries, key bytes, value bytes)`; with `copy`, each key and
/// value copied out as the view holds them (a `String`, a `Vec`), dropped at once.
fn walk(snap: &[u8], copy: bool) -> (u64, u64, u64) {
    let n = u64::from_le_bytes(snap[13..21].try_into().unwrap());
    let (mut at, mut kb, mut vb) = (21usize, 0u64, 0u64);
    for _ in 0..n {
        let kl = u32::from_le_bytes(snap[at..at + 4].try_into().unwrap()) as usize;
        let k = std::str::from_utf8(&snap[at + 4..at + 4 + kl]).unwrap();
        let vl = u32::from_le_bytes(snap[at + 4 + kl + 8..at + 4 + kl + 12].try_into().unwrap()) as usize;
        let v = &snap[at + 16 + kl..at + 16 + kl + vl];
        if copy {
            std::hint::black_box((k.to_string(), v.to_vec()));
        } else {
            std::hint::black_box((k, v));
        }
        kb += kl as u64;
        vb += vl as u64;
        at += 16 + kl + vl;
    }
    assert_eq!(at, snap.len());
    (n, kb, vb)
}

fn main() {
    let args: Vec<u64> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let puts = args.first().copied().unwrap_or(1_000_000);
    let tail = args.get(1).copied().unwrap_or(3642);
    let value: Vec<u8> = (0..800u32).map(|i| b'a' + (i % 26) as u8).collect();
    println!("allocator: {}", if dl() { "dlmalloc over one growing region (the guardian PD's)" } else { "the host's (glibc)" });

    // --- the fill (not timed as the start): a node as K4b left it
    let t = Instant::now();
    let cfg = Config::for_node(HEAP, HEAP / 5 * 4);
    let g: G = Guardian::new(MemStore::with_sink_empty(Journal::default()), NoRun, NoRun, Fixed, Open, cfg.clone());
    for a in 0..ACCOUNTS {
        g.kv_create_ns(9 + a, "default", "app", &LIM).unwrap();
    }
    for i in 0..puts {
        put(&g, i, &value);
    }
    g.store.checkpoint().unwrap();
    g.store.sink().st.borrow_mut().keep = true;
    for i in puts..puts + tail {
        put(&g, i, &value);
    }
    let fp = g.store.fill().map(|f| f.now).unwrap_or_default();
    let fp = if fp.keys == 0 { Footprint { keys: g.store.len() as u64, bytes: 0 } } else { fp };
    let journal = std::mem::take(&mut *g.store.sink().st.borrow_mut());
    drop(g);
    let snap_len = journal.snapshot.as_ref().map(|s| s.1.len()).unwrap_or(0);
    let tail_bytes: usize = journal.tail.iter().map(|(_, b)| b.len()).sum();
    println!(
        "fill [host]: {puts} puts + {tail} after the checkpoint in {:.1} s; snapshot {} keys, {:.3} GiB; tail {} batches, {:.1} MiB",
        t.elapsed().as_secs_f64(),
        u64::from_le_bytes(journal.snapshot.as_ref().unwrap().1[13..21].try_into().unwrap()),
        snap_len as f64 / (1u64 << 30) as f64,
        journal.tail.len(),
        tail_bytes as f64 / (1u64 << 20) as f64
    );
    let _ = fp;

    // --- the snapshot's decode, apart
    let snap = &journal.snapshot.as_ref().unwrap().1;
    let keys = u64::from_le_bytes(snap[13..21].try_into().unwrap());
    let sb = snap.len() as u64;
    println!("start [host], {keys} keys, {:.3} GiB snapshot:", sb as f64 / (1u64 << 30) as f64);
    let s = stage();
    let (_, kb, vb) = walk(snap, false);
    s.done("parse the snapshot only", keys, sb);
    let s = stage();
    walk(snap, true);
    s.done("parse + copy every key and value out", keys, sb);
    let s = stage();
    let mut n = 0usize;
    for p in snap.chunks(PIECE) {
        n += std::hint::black_box(p.to_vec()).len();
    }
    assert_eq!(n, snap.len());
    s.done("pieces copied off the ring (memcpy)", keys, sb);
    println!("  (keys {:.1} MiB, values {:.1} MiB, {:.0} B a key on average)", kb as f64 / 1048576.0, vb as f64 / 1048576.0, (kb + vb) as f64 / keys as f64);

    // --- the start as the guardian PD does it
    let sink = Journal { st: RefCell::new(journal) };
    let live0 = LIVE.load(Ordering::Relaxed);
    PEAK.store(live0, Ordering::Relaxed);
    let total = Instant::now();
    let s = stage();
    let snap_only = {
        // the snapshot alone: a sink with the same snapshot and no tail
        let st = sink.st.borrow();
        Journal { st: RefCell::new(JState { lsn: st.lsn, snapshot: st.snapshot.clone(), tail: Vec::new(), keep: false }) }
    };
    let copy_s = s.t.elapsed().as_secs_f64();
    let s = stage();
    let (st0, _) = MemStore::with_sink(snap_only).unwrap();
    let t_snap = s.done("snapshot → view (MemStore::with_sink, no tail)", keys, sb);
    let s = stage();
    drop(st0);
    s.done("(dropping that view)", keys, sb);
    let _ = copy_s;
    let total = {
        let _ = total;
        Instant::now()
    };
    let live0 = LIVE.load(Ordering::Relaxed);
    PEAK.store(live0, Ordering::Relaxed);
    let s = stage();
    let (mut store, replayed) = MemStore::with_sink(sink).unwrap();
    let t_all = s.done("snapshot + tail (MemStore::with_sink)", keys, sb);
    println!("  → tail of {replayed} batches ≈ {:.3} s (the difference)", t_all - t_snap);
    let peak = PEAK.load(Ordering::Relaxed) - live0;
    let s = stage();
    store.set_limits(Limits::for_node(HEAP, 64 << 20, false, 8 << 30));
    let f = store.fill().unwrap();
    s.done("ceiling (set_limits, fill)", keys, sb);
    let s = stage();
    let g: G = Guardian::new(store, NoRun, NoRun, Fixed, Open, cfg);
    s.done("Guardian::new", keys, sb);
    let s = stage();
    let (spaces, moved) = g.compact_all(256).unwrap();
    s.done(&format!("compact_all ({spaces} spaces, {moved} moved)"), keys, sb);
    let s = stage();
    g.store.sync(g.store.watermark()).unwrap();
    s.done("sync", keys, sb);
    let all = total.elapsed().as_secs_f64();
    println!(
        "  TOTAL start {all:.3} s = {:.3} s/M keys, {:.3} s/GiB of view; view {} keys {:.3} GiB, heap peak over the start {:.3} GiB ({:.0} B a key over key+value)",
        all / (keys as f64 / 1e6),
        all / (f.now.bytes as f64 / (1u64 << 30) as f64),
        f.now.keys,
        f.now.bytes as f64 / (1u64 << 30) as f64,
        peak as f64 / (1u64 << 30) as f64,
        (peak as f64 - f.now.bytes as f64) / f.now.keys as f64,
    );
    let s = stage();
    drop(g);
    s.done("(dropping the guardian)", keys, sb);
}
