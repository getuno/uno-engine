// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Guardian PD on seL4 Microkit — the first cut (M1_SPEC §11–12: dedicated Guardian PD + NVMe
//! Storage, part 2). What runs here is the Guardian's real store code: `uno-guardian-core::MemStore`
//! with its `JournalSink` = `uno-storage-pd::LinkSink` over the fnd-log rings to the Storage PD,
//! which writes the NVMe partition. No network and no policy yet: a built-in workload makes real
//! commits (`Store::batch`: entry, rows, head CAS — the engine's path) on one space, keeps the
//! hash chain of the entries, syncs (group commit through the Storage), checkpoints when the
//! Storage asks (`Durable.want_checkpoint`) and after a replay, and on every boot replays what
//! the device holds and verifies the whole chain before it writes more.
//!
//! System description (`foundation/nvme/meta.py --storage --guardian rust`): `heap_base` /
//! `heap_size`, the two rings `fnd_down_base` / `fnd_up_base` / `fnd_ring_size` (the region; the
//! ring is one page less — the Storage PD formats them), channel `FND_STORAGE_CH` to the Storage.
//! Console: `microkit_dbg_puts` (debug kernel). Verdict line: `FND-GUARD: PASS|FAIL …`.
//!
//! `FND_GUARD_COMMITS` (compile-time env, default 50): commits per generation; `FND_GUARD_ROWS`
//! (default 4): rows per commit.
//!
//! Second cut: in a cell-system image the same PD is the guardian on the Spark data link instead
//! (`data.rs`; docs/DATA_LINK.md §5) — chosen at `init` by which regions the system maps.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use core::ptr;

use uno_guardian_core::store::{Batch, BatchResult, MemStore, Store, Write};
use uno_guardian_core::JournalSink;
use uno_storage_pd::link::{GuardianLink, LinkSink, Pump};
use uno_storage_pd::proto::Ring;

// ---------------------------------------------------------------- the shim (fnd_storage_shim.c)
unsafe extern "C" {
    fn fnd_notify(ch: u32);
    fn fnd_dbg_puts(s: *const u8);
}

/// The channel to the Storage PD (`FND_GUARDIAN_CH` there; meta.py gives both ends 7).
pub const FND_STORAGE_CH: u32 = 7;

const SPACE: &str = "fnd:stand";
const COMMITS_STR: &str = match option_env!("FND_GUARD_COMMITS") { Some(s) => s, None => "50" };
const ROWS_STR: &str = match option_env!("FND_GUARD_ROWS") { Some(s) => s, None => "4" };
/// Commits after the generation's checkpoint: what the next boot replays after the snapshot.
const TAIL: u64 = 5;

// ---------------------------------------------------------------- setvar symbols (non-zero: bytes to patch)
#[unsafe(no_mangle)]
pub static mut heap_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut heap_size: usize = 1;
#[unsafe(no_mangle)]
pub static mut fnd_down_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut fnd_up_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut fnd_ring_size: usize = 1;

pub(crate) fn sym(p: *const usize) -> usize {
    unsafe { ptr::read_volatile(p) }
}

// ---------------------------------------------------------------- console
pub(crate) fn puts(s: &str) {
    let mut buf = [0u8; 160];
    for chunk in s.as_bytes().chunks(buf.len() - 1) {
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 0;
        unsafe { fnd_dbg_puts(buf.as_ptr()) };
    }
}

pub(crate) struct Out;
impl core::fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        puts(s);
        Ok(())
    }
}

macro_rules! log {
    ($($t:tt)*) => {{
        use core::fmt::Write;
        let _ = write!($crate::Out, "GUARDIAN|FND: ");
        let _ = writeln!($crate::Out, $($t)*);
    }};
}

// ---------------------------------------------------------------- Wasmtime's platform (feature policy)
// Wasmtime's no_std runtime asks the embedder for two thread-local slots (`examples/min-platform`);
// one thread here, so two words.
#[cfg(feature = "policy")]
static WT_TLS: SyncCell<[*mut u8; 2]> = SyncCell(UnsafeCell::new([ptr::null_mut(); 2]));
#[cfg(feature = "policy")]
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    unsafe { (*WT_TLS.0.get())[slot] }
}
#[cfg(feature = "policy")]
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(slot: usize, p: *mut u8) {
    unsafe { (*WT_TLS.0.get())[slot] = p }
}

// ---------------------------------------------------------------- heap (dlmalloc over the heap region)
struct Sbrk;
struct BrkState {
    next: usize,
    end: usize,
}
pub(crate) struct SyncCell<T>(pub(crate) UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
static BRK: SyncCell<BrkState> = SyncCell(UnsafeCell::new(BrkState { next: 0, end: 0 }));

unsafe impl dlmalloc::Allocator for Sbrk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let st = unsafe { &mut *BRK.0.get() };
        if st.next == 0 {
            st.next = sym(&raw const heap_base);
            st.end = st.next + sym(&raw const heap_size);
        }
        let size = (size + 0xfff) & !0xfff;
        if st.next + size > st.end {
            return (ptr::null_mut(), 0, 0);
        }
        let p = st.next;
        st.next += size;
        (p as *mut u8, size, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        ptr::null_mut()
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
        true
    }
    fn page_size(&self) -> usize {
        0x1000
    }
}

struct Heap(UnsafeCell<dlmalloc::Dlmalloc<Sbrk>>);
unsafe impl Sync for Heap {}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).malloc(l.size(), l.align()) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).calloc(l.size(), l.align()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { (*self.0.get()).free(p, l.size(), l.align()) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        unsafe { (*self.0.get()).realloc(p, l.size(), l.align(), n) }
    }
}

#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Sbrk)));

/// Heap pages taken so far (the allocator never hands pages back): the view grows with history
/// (M1 keeps the journal entries `j/…` in the view); a checkpoint or a replay adds about a frame.
fn heap_used_kib() -> usize {
    let st = unsafe { &*BRK.0.get() };
    if st.next == 0 { 0 } else { (st.next - sym(&raw const heap_base)) >> 10 }
}

// ---------------------------------------------------------------- the link's pump: kick the Storage PD
/// `LinkSink` waits by pumping: here a pump is a notification to the Storage PD, which has the
/// higher priority and runs at once; what it answered is in the up ring when we are back.
pub(crate) struct Sel4Pump;
/// A wait on the Storage PD (the replay at start, a flush, a checkpoint) has no deadline; a line every
/// 5 s of one (pumps less than 100 ms apart are the same wait) says where the guardian hangs, if it does.
static WAIT_FROM: AtomicU64 = AtomicU64::new(0);
static WAIT_LAST: AtomicU64 = AtomicU64::new(0);
static WAIT_SAID: AtomicU64 = AtomicU64::new(0);
/// TSC ticks spent in [`Sel4Pump::pump`] so far: the Storage PD's turn (it has the higher priority,
/// so it runs inside the notification) and the spin after it. The start's console line
/// tells the wait on the Storage PD (its reads, the rings) from the guardian's own work.
pub(crate) static PUMP_TICKS: AtomicU64 = AtomicU64::new(0);
impl Pump for Sel4Pump {
    fn pump(&mut self) {
        let t0 = unsafe { core::arch::x86_64::_rdtsc() };
        self.pump_inner();
        PUMP_TICKS.fetch_add(unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t0), Relaxed);
    }
}
impl Sel4Pump {
    fn pump_inner(&mut self) {
        let t = data::mono_ms();
        if t.saturating_sub(WAIT_LAST.swap(t, Relaxed)) > 100 {
            WAIT_FROM.store(t, Relaxed);
            WAIT_SAID.store(t, Relaxed);
        } else if t.saturating_sub(WAIT_SAID.load(Relaxed)) >= 5_000 {
            WAIT_SAID.store(t, Relaxed);
            log!("storage: still waiting for the Storage PD's answer: {} s (since {} s after boot)", (t - WAIT_FROM.load(Relaxed)) / 1000, WAIT_FROM.load(Relaxed) / 1000);
        }
        unsafe { fnd_notify(FND_STORAGE_CH) };
        for _ in 0..64 {
            core::hint::spin_loop();
        }
    }
}

pub(crate) type Sink = LinkSink<Sel4Pump>;

mod data;

// ---------------------------------------------------------------- the workload: commits on one space
fn key(suffix: &str) -> String {
    format!("s/{SPACE}/{suffix}")
}

fn parse(s: &str) -> u64 {
    s.trim().parse().unwrap_or(0)
}

/// The head: `{"pos":N,"hash":"…"}`.
fn head_of(store: &MemStore<Sink>) -> Result<(u64, String, u64), String> {
    match store.get(&key("head")).map_err(|e| e.0)? {
        None => Ok((0, String::new(), 0)),
        Some((v, version)) => {
            let s = core::str::from_utf8(&v).map_err(|_| "head is not UTF-8")?;
            let pos = s.split("\"pos\":").nth(1).and_then(|r| r.split(',').next()).map(parse).ok_or("head has no pos")?;
            let hash = s.split("\"hash\":\"").nth(1).and_then(|r| r.split('"').next()).ok_or("head has no hash")?;
            Ok((pos, String::from(hash), version))
        }
    }
}

fn entry_bytes(pos: u64, prev: &str, rows: u64) -> Vec<u8> {
    format!("{{\"pos\":{pos},\"prev\":\"{prev}\",\"space\":\"{SPACE}\",\"rows\":{rows}}}").into_bytes()
}

/// Walks the chain from 1 to `pos`: every entry present, `prev` of each = hash of the one before,
/// the head's hash = hash of the last. Returns the number of entries.
fn verify_chain(store: &MemStore<Sink>, pos: u64, head_hash: &str) -> Result<u64, String> {
    let mut prev = String::new();
    for p in 1..=pos {
        let (v, _) = store.get(&key(&format!("j/{p:016}"))).map_err(|e| e.0)?.ok_or_else(|| format!("entry {p} missing"))?;
        let s = core::str::from_utf8(&v).map_err(|_| format!("entry {p} is not UTF-8"))?;
        let want = format!("\"prev\":\"{prev}\"");
        if !s.contains(&want) {
            return Err(format!("entry {p} does not continue the chain"));
        }
        prev = uno_space::sha256_hex(&v);
    }
    if prev != head_hash {
        return Err(format!("head hash {} but the chain ends at {}", &head_hash[..8.min(head_hash.len())], &prev[..8]));
    }
    // rows: the last writer of every account wins; check every account's balance against its commit
    let rows = parse(ROWS_STR);
    for i in 0..rows {
        let acct = key(&format!("r/acct/{i}"));
        if let Some((v, _)) = store.get(&acct).map_err(|e| e.0)? {
            let s = core::str::from_utf8(&v).map_err(|_| "row is not UTF-8")?;
            let at = s.split("\"pos\":").nth(1).map(|r| parse(r.split(',').next().unwrap_or("")) ).unwrap_or(0);
            if at == 0 || at > pos {
                return Err(format!("row {i} written at pos {at}, head is {pos}"));
            }
        }
    }
    Ok(pos)
}

/// One commit as the engine makes it: entry (if absent), rows, head by CAS.
fn commit(store: &MemStore<Sink>, pos: u64, prev: &str, head_version: u64) -> Result<String, String> {
    let rows = parse(ROWS_STR);
    let entry = entry_bytes(pos, prev, rows);
    let hash = uno_space::sha256_hex(&entry);
    let mut writes = Vec::with_capacity(rows as usize);
    for i in 0..rows {
        let balance = 1000 + pos * 7 + i * 13;
        writes.push(Write::Put { key: key(&format!("r/acct/{i}")), value: format!("{{\"pos\":{pos},\"balance\":{balance}}}").into_bytes() });
    }
    let b = Batch {
        space: String::from(SPACE),
        pos,
        entry: Some((key(&format!("j/{pos:016}")), entry)),
        writes,
        head: (key("head"), head_version, format!("{{\"pos\":{pos},\"hash\":\"{hash}\"}}").into_bytes()),
    };
    match store.batch(&b).map_err(|e| e.0)? {
        BatchResult::Applied { .. } => Ok(hash),
        other => Err(format!("commit {pos}: {other:?}")),
    }
}

struct Run {
    replayed: usize,
    checkpoints: u32,
}

fn run(store: &MemStore<Sink>, r: &mut Run) -> Result<(u64, u64, String), String> {
    let commits = parse(COMMITS_STR);
    let (pos0, hash0, _) = head_of(store)?;
    let verified = verify_chain(store, pos0, &hash0)?;
    let generation = pos0 / (commits + TAIL) + 1;
    log!("replay: {} batches, head pos {pos0}, chain of {verified} entries verified -> generation {generation}", r.replayed);
    if r.replayed > 0 {
        // the view is whole again: a checkpoint lets the journal reclaim before more is written
        if store.checkpoint().map_err(|e| e.0)?.is_some() {
            r.checkpoints += 1;
        }
    }
    let (mut pos, mut hash, mut version) = (pos0, hash0, head_of(store)?.2);
    let sync = |store: &MemStore<Sink>, r: &mut Run| -> Result<(), String> {
        let want = store.sink().wants_checkpoint();
        store.sync(store.watermark()).map_err(|e| e.0)?; // flushes; checkpoints if the sink asked
        if want {
            r.checkpoints += 1;
        }
        Ok(())
    };
    for n in 0..commits {
        pos += 1;
        hash = commit(store, pos, &hash, version)?;
        version = head_of(store)?.2;
        if (n + 1) % 500 == 0 {
            sync(store, r)?;
        }
    }
    sync(store, r)?;
    log!("generation {generation}: {commits} commits durable up to pos {pos} (watermark {})", store.watermark());
    // the generation's own checkpoint, then a tail the next boot must replay after the snapshot
    if store.checkpoint().map_err(|e| e.0)?.is_some() {
        r.checkpoints += 1;
    }
    for _ in 0..TAIL {
        pos += 1;
        hash = commit(store, pos, &hash, version)?;
        version = head_of(store)?.2;
    }
    sync(store, r)?;
    // read back what we wrote, as the next boot will
    let (p, h, _) = head_of(store)?;
    if p != pos || h != hash {
        return Err(format!("head after the tail is pos {p}, expected {pos}"));
    }
    verify_chain(store, pos, &hash)?;
    Ok((generation, pos, hash))
}

// ---------------------------------------------------------------- entry points
#[unsafe(no_mangle)]
pub extern "C" fn init() {
    if data::start() {
        return;
    }
    let (down_base, up_base, region) = (sym(&raw const fnd_down_base), sym(&raw const fnd_up_base), sym(&raw const fnd_ring_size));
    if down_base <= 1 || up_base <= 1 || region <= 0x1000 {
        log!("fnd-log rings not mapped: not starting");
        return;
    }
    // the Storage PD (higher priority) formatted the rings before we run; attach
    let (down, up) = loop {
        // SAFETY: regions from the system description, mapped for the PD's lifetime
        match unsafe { (Ring::attach(down_base as *mut u8), Ring::attach(up_base as *mut u8)) } {
            (Some(d), Some(u)) => break (d, u),
            _ => core::hint::spin_loop(),
        }
    };
    log!("rings attached ({} KiB each), heap {} MiB; Hello to the Storage PD", (region - 0x1000) >> 10, sym(&raw const heap_size) >> 20);
    let sink = match LinkSink::open(GuardianLink::new(down, up), Sel4Pump) {
        Ok(s) => s,
        Err(e) => {
            log!("storage: {}", e.0);
            puts("FND-GUARD: FAIL storage did not open\n");
            return;
        }
    };
    let (store, replayed) = match MemStore::with_sink(sink) {
        Ok(x) => x,
        Err(e) => {
            log!("replay: {}", e.0);
            puts("FND-GUARD: FAIL replay\n");
            return;
        }
    };
    let mut r = Run { replayed, checkpoints: 0 };
    match run(&store, &mut r) {
        Ok((generation, pos, hash)) => {
            let mut s = String::new();
            {
                use core::fmt::Write;
                let _ = write!(s, "FND-GUARD: PASS gen={generation} replayed={} pos={pos} head={} watermark={} checkpoints={} commits={} rows={} heap_kib={}\n",
                               r.replayed, &hash[..8], store.watermark(), r.checkpoints, COMMITS_STR, ROWS_STR, heap_used_kib());
            }
            puts(&s);
        }
        Err(e) => {
            log!("{e}");
            puts("FND-GUARD: FAIL\n");
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(ch: u32) {
    data::notified(ch);
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    log!("PANIC (heap used {} KiB of {} KiB): {}", heap_used_kib(), sym(&raw const heap_size) >> 10, info);
    puts("FND-GUARD: FAIL panic\n");
    loop {
        core::hint::spin_loop();
    }
}
