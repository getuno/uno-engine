// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark cell program (docs/S1D_E2E.md §3): the real `spark-core` runtime inside a
//! dynamically created seL4 PD. One invocation at a time, a fresh Wasmtime instance each time;
//! the engine and the deploy's module/bundle are loaded once (warm cell) and kept.
//!
//! The cell has no network, no secrets, no timer. Its only channel is the shared mailbox at
//! `CELL_VA_MAILBOX` plus a notification (wait) and an endpoint to the manager (signal "ready").
//! Every host call the guest makes is a [`CellOut::HostCall`] to the manager, which forwards it to
//! the gateway and returns a [`CellIn::Result`]; waiting there is not CPU, exactly as in-process.
//!
//! CPU limit (docs/S1D_E2E.md §7): the engine's epoch counter is a word in the mailbox that the
//! manager advances on every expiry of this cell's MCS budget, right after writing the kernel's CPU
//! figure next to it; the deadline callback in `spark-core` compares that figure with the tariff.
//! Memory (§8): everything private here is mapped on first touch by the manager, within the
//! deploy's quota; the heap window handed over at start already leaves room for the rest.
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spark_core::host::{Clock, HostIo, Prepared, Request, Runner};
use spark_core::vfs::Bundle;
use spark_core::wt::CodePlacement;
use spark_proto::cell::{CellIn, CellOut};
use spark_proto::cont::{Assembly, Refusal};
use spark_proto::mbox::{self, CellIo, Got};
use spark_proto::{HostCall, HostResult, InvokeLimits};

// Must match cell-system/include/spark_cell_abi.h.
const VA_MAILBOX: usize = 0x0200_0000;
const VA_MODULE: usize = 0x1_0000_0000;
const VA_HEAP: usize = 0x0400_0000;
const VA_BUNDLE: usize = 0x1_8000_0000;
const BUF_OFF: usize = 64;
const MAILBOX_BYTES: usize = 1 << 20;
const BUF_MAX: usize = MAILBOX_BYTES - BUF_OFF;
const CELL_IN: u64 = 1;
const CELL_OUT: u64 = 2;
const CELL_MARK: u64 = 3;
const MARK_BEGIN: u64 = 0;
const MARK_GUEST: u64 = 1;
const CELL_FATAL: u64 = 1;

unsafe extern "C" {
    fn cell_wait(); // block until the manager signals
    fn cell_signal(); // tell the manager a CellOut is ready
    fn cell_now() -> u64; // CNTVCT / TSC, same counter the manager reads
    fn cell_freq() -> u64; // counter frequency
}

// ---------------------------------------------------------------- mailbox
/// Must match `struct cell_ctrl` (include/spark_cell_abi.h). `cpu_us`, `ticks` and `epoch` are
/// written by the manager while this cell is stopped (a tick, a mark): read them volatile.
#[repr(C)]
struct Ctrl {
    seq: u64,
    status: u64,
    len: u64,
    flags: u64,
    cpu_us: u64,
    ticks: u64,
    rsv: u64,
    epoch: AtomicU64,
}

fn ctrl() -> &'static mut Ctrl {
    unsafe { &mut *(VA_MAILBOX as *mut Ctrl) }
}
fn buf() -> &'static mut [u8] {
    unsafe { core::slice::from_raw_parts_mut((VA_MAILBOX + BUF_OFF) as *mut u8, BUF_MAX) }
}

/// Write one encoded message (it fits the mailbox) and signal the manager. Does not wait.
fn put(bytes: &[u8]) {
    let n = bytes.len().min(BUF_MAX);
    buf()[..n].copy_from_slice(&bytes[..n]);
    let c = ctrl();
    c.len = bytes.len() as u64;
    c.status = CELL_OUT;
    c.seq += 1;
    fence();
    unsafe { cell_signal() };
}

/// The mailbox as `spark_proto::mbox` drives it: a message in parts is the same exchange, a part
/// at a time (docs/KV_LARGE_VALUES.md "step 3").
struct Mbox;
impl CellIo for Mbox {
    fn emit(&mut self, bytes: &[u8]) {
        put(bytes)
    }
    fn wait(&mut self) -> &[u8] {
        loop {
            unsafe { cell_wait() };
            let c = ctrl();
            if c.status == CELL_IN {
                return &buf()[..(c.len as usize).min(BUF_MAX)];
            }
        }
    }
}

/// Send a `CellOut` to the manager: whole if it fits the mailbox, else in parts (the manager
/// answers each but the last with `More`). Does not wait for an answer to the message itself.
/// `Err(answer)`: the manager refused it on a part (over the plan's or the node's bound).
fn send(out: &CellOut) -> Result<(), CellIn> {
    let bytes = postcard::to_allocvec(out).expect("encode CellOut");
    mbox::cell_send(&mut Mbox, &bytes, BUF_MAX, spark_proto::cell::PART_OUT)
}

/// Send a `CellOut` that has no answer (`Done`). A `Done` the manager refuses (a response larger
/// than the node carries) ends as a small one in its place: the manager is always answered.
fn emit(out: &CellOut) {
    if send(out).is_err() {
        if let CellOut::Done { usage, runtime_init_us, heap_bytes, .. } = out {
            let small = CellOut::Done {
                outcome: spark_proto::Outcome::Trap,
                usage: usage.clone(),
                response: None,
                error: Some(String::from("the response is larger than this node carries")),
                runtime_init_us: *runtime_init_us,
                heap_bytes: *heap_bytes,
            };
            put(&postcard::to_allocvec(&small).expect("encode CellOut"));
        }
    }
}

/// Emit a `CellOut` and block for the manager's `CellIn` reply (host call, log). `Done` is one-way
/// and must NOT use this (the manager sends no reply, and the next `Invoke` arrives via the main
/// `cell_wait` loop): a wait here would deadlock the next invocation on a warm cell.
/// A reply larger than the mailbox comes in parts and is gathered in this cell's own heap; one it
/// has no room for is `TooLarge` to the guest. A fetch's large body goes out as the node takes it
/// (asked for once more when the node counts the call's secrets in it), and a large answer's body
/// comes piece by piece (GAPS S4, `mbox::cell_call`).
fn exchange(out: &CellOut) -> CellIn {
    let bytes = postcard::to_allocvec(out).expect("encode CellOut");
    mbox::cell_call(&mut Mbox, &bytes, BUF_MAX, spark_proto::cell::PART_OUT, &mut Assembly::new(spark_proto::cell::IN_MAX), spark_proto::cell::FETCH_BIG_MAX)
}

#[inline]
fn fence() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Exact CPU reading: the manager adds what the kernel says this cell consumed, writes it to the
/// meter and lets us go. `kind`: invocation start or guest start (the manager keeps the latter as
/// the billing baseline).
fn mark(kind: u64) -> u64 {
    let c = ctrl();
    unsafe {
        ptr::write_volatile(&mut c.len, kind);
        ptr::write_volatile(&mut c.status, CELL_MARK);
    }
    fence();
    unsafe {
        cell_signal();
        cell_wait();
    }
    meter()
}
fn meter() -> u64 {
    unsafe { ptr::read_volatile(&ctrl().cpu_us) }
}

// ---------------------------------------------------------------- host I/O
struct MailboxIo {
    next_call: u32,
    marks: u32,
    /// The runtime was built in this invocation (engine, module): the meter's zero (set when the
    /// manager handed over the Invoke) is not the invocation's start, so mark it.
    cold: bool,
}
impl HostIo for MailboxIo {
    fn call(&mut self, call: HostCall, _wall_left_us: u64) -> HostResult {
        let call_id = self.next_call;
        self.next_call += 1;
        match exchange(&CellOut::HostCall { call_id, call }) {
            CellIn::Result { result } => result,
            _ => Err(spark_proto::ErrCode::Internal),
        }
    }
    fn log(&mut self, level: u8, text: &[u8]) {
        // Fire a log and wait for the manager's Continue (keeps the mailbox single-slot).
        let _ = exchange(&CellOut::Log { level, text: text.to_vec() });
    }
    fn wait(&mut self, us: u64) {
        // A cell has no timer: the gateway waits for it.
        let _ = self.call(HostCall::Sleep { us }, 0);
    }
    fn cpu_mark(&mut self) -> Option<u64> {
        self.marks += 1;
        match self.marks {
            // Warm cell: nothing ran since the manager zeroed the meter but decoding the Invoke.
            1 if !self.cold => Some(0),
            1 => Some(mark(MARK_BEGIN)),
            _ => Some(mark(MARK_GUEST)),
        }
    }
    fn cpu_now(&mut self) -> Option<u64> {
        Some(meter())
    }
}

// ---------------------------------------------------------------- heap (sbrk over VA_HEAP)
struct Sbrk;
struct Brk {
    next: usize,
    end: usize,
}
static BRK: SyncCell<Brk> = SyncCell(UnsafeCell::new(Brk { next: 0, end: 0 }));
struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

unsafe impl dlmalloc::Allocator for Sbrk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let st = unsafe { &mut *BRK.0.get() };
        let size = (size + 0xffff) & !0xffff;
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
        0x10000
    }
}
struct Heap(UnsafeCell<dlmalloc::Dlmalloc<Sbrk>>);
unsafe impl Sync for Heap {}
/// The heap window ran out at least once this invocation (a panic after that is `oom`).
static ALLOC_FAILED: AtomicBool = AtomicBool::new(false);
fn note(p: *mut u8) -> *mut u8 {
    if p.is_null() {
        ALLOC_FAILED.store(true, Ordering::Relaxed);
    }
    p
}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(unsafe { (*self.0.get()).malloc(l.size(), l.align()) })
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(unsafe { (*self.0.get()).calloc(l.size(), l.align()) })
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { (*self.0.get()).free(p, l.size(), l.align()) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        note(unsafe { (*self.0.get()).realloc(p, l.size(), l.align(), new) })
    }
}
/// Freed first thing in a panic, so the report (text + encoding) can still be allocated when the
/// panic is the heap running out.
static RESERVE: SyncCell<Option<alloc::vec::Vec<u8>>> = SyncCell(UnsafeCell::new(None));
#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Sbrk)));

// Wasmtime's no_std build needs two pointers of thread-local storage; a cell has one thread.
static TLS: SyncCell<[*mut u8; 2]> = SyncCell(UnsafeCell::new([ptr::null_mut(); 2]));
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    unsafe { (*TLS.0.get())[slot] }
}
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(slot: usize, p: *mut u8) {
    unsafe { (*TLS.0.get())[slot] = p }
}

// ---------------------------------------------------------------- runtime (warm across invocations)
struct Cached {
    runner: Runner,
    prepared: Prepared,
}
static CACHE: SyncCell<Option<Cached>> = SyncCell(UnsafeCell::new(None));

fn mono_now() -> u64 {
    unsafe { cell_now() }
}

/// Build the engine, load the deploy's module read+execute in place, link and check it. Once per
/// cell (its deploy never changes), so later invocations reuse it (a warm cell).
fn prepare(module_size: usize, bundle_size: usize) -> Result<(&'static Cached, u64), String> {
    let slot = unsafe { &mut *CACHE.0.get() };
    let mut init_us = 0;
    if slot.is_none() {
        let t0 = mono_now();
        // The epoch counter lives in the mailbox, where the manager advances it on every tick.
        let epoch = NonNull::new((VA_MAILBOX + core::mem::offset_of!(Ctrl, epoch)) as *mut AtomicU64).unwrap();
        let runner = unsafe { Runner::new_with_epoch_counter(&CodePlacement::PreMappedExecutable, epoch) }
            .map_err(|e| alloc::format!("engine: {e}"))?;
        let code: &'static [u8] = unsafe { core::slice::from_raw_parts(VA_MODULE as *const u8, module_size) };
        // A shared runtime package (docs/SHARED_RUNTIME.md): the cwasm at the start of the code
        // region, the runtime's files (Python stdlib) after it, under the app's own bundle.
        let (code, base) = spark_core::package::split_static(code)?;
        let component = matches!(spark_core::wt::detect_component(code), Some(true));
        let bundle = if bundle_size > 0 {
            let blob: &'static [u8] = unsafe { core::slice::from_raw_parts(VA_BUNDLE as *const u8, bundle_size) };
            Bundle::from_blob(blob)?
        } else {
            Bundle::empty()
        };
        let bundle = spark_core::package::with_base(bundle, base.as_ref())?;
        let artifact = unsafe { runner.load_any_premapped(code, component) }.map_err(|e| alloc::format!("load: {e:#}"))?;
        let prepared = runner.prepare_any(&artifact, bundle)?;
        *slot = Some(Cached { runner, prepared });
        init_us = ((mono_now() - t0) as u128 * 1_000_000 / freq() as u128) as u64;
    }
    Ok((slot.as_ref().unwrap(), init_us))
}

/// Counter frequency handed over by the manager at start (x86: TSC Hz from bootinfo, which a
/// cell cannot read; aarch64: CNTFRQ). 0 → ask the hardware (aarch64 only).
static FREQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn freq() -> u64 {
    match FREQ.load(core::sync::atomic::Ordering::Relaxed) {
        0 => unsafe { cell_freq() },
        f => f,
    }
}

fn clock() -> Clock {
    Clock { now: mono_now, ticks_per_sec: freq() }
}

/// `heap_size`: the heap window the manager reserved within the deploy's memory quota (mapped on
/// touch). Allocation beyond it fails, which Wasmtime and spark-core turn into `oom`.
#[unsafe(no_mangle)]
pub extern "C" fn cell_main(heap_size: usize, module_size: usize, bundle_size: usize, freq_hz: usize) -> ! {
    unsafe { *BRK.0.get() = Brk { next: VA_HEAP, end: VA_HEAP + heap_size } };
    FREQ.store(freq_hz as u64, core::sync::atomic::Ordering::Relaxed);
    unsafe { *RESERVE.0.get() = Some(alloc::vec![0u8; 64 << 10]) };
    // An `Invoke` larger than the mailbox (a request body up to 10 MiB) comes in parts and is
    // gathered here, in this cell's own heap, inside its deploy's memory quota.
    let mut gather = Assembly::new(spark_proto::cell::IN_MAX);
    loop {
        match mbox::cell_recv(&mut Mbox, &mut gather) {
            Got::Msg(CellIn::Invoke { limits, seed, realtime_ns, env, head, body }) => {
                run_invocation(limits, seed, realtime_ns, env, head, body, module_size, bundle_size);
            }
            Got::Msg(_) | Got::Garbled => {}
            // The manager waits for an answer to its part: this request ends here, the cell stays.
            Got::Refused(why) => emit(&CellOut::Done {
                outcome: if why == Refusal::NoMemory { spark_proto::Outcome::Oom } else { spark_proto::Outcome::Trap },
                usage: Default::default(),
                response: None,
                error: Some(String::from(if why == Refusal::NoMemory { "no memory in the cell for the request" } else { "the request is larger than a cell takes" })),
                runtime_init_us: 0,
                heap_bytes: 0,
            }),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_invocation(
    limits: InvokeLimits,
    seed: [u8; 32],
    realtime_ns: u64,
    env: Vec<(Vec<u8>, Vec<u8>)>,
    head: Vec<u8>,
    body: Vec<u8>,
    module_size: usize,
    bundle_size: usize,
) {
    #[cfg(feature = "hwbench")]
    if head.starts_with(b"HWBENCH-SPIN") {
        // The guest-start mark, like a real invocation, then never look at the epoch again: only the
        // manager's backstop (limit + grace by the kernel's count) can stop this cell.
        mark(MARK_BEGIN);
        mark(MARK_GUEST);
        loop {
            core::hint::spin_loop();
        }
    }
    let cold = unsafe { (*CACHE.0.get()).is_none() };
    let (cached, runtime_init_us) = match prepare(module_size, bundle_size) {
        Ok(x) => x,
        Err(e) => {
            emit(&CellOut::Done {
                outcome: spark_proto::Outcome::Trap,
                usage: Default::default(),
                response: None,
                error: Some(e),
                runtime_init_us: 0,
                heap_bytes: 0,
            });
            return;
        }
    };
    let env: Vec<(String, String)> = env
        .into_iter()
        .map(|(k, v)| (String::from_utf8_lossy(&k).into_owned(), String::from_utf8_lossy(&v).into_owned()))
        .collect();
    let req = Request { head, body, seed, realtime_ns, env };
    ALLOC_FAILED.store(false, Ordering::Relaxed);
    let io = Box::new(MailboxIo { next_call: 0, marks: 0, cold });
    let fin = cached.runner.invoke(&cached.prepared, io, clock(), limits, req);
    let mut usage = fin.usage;
    usage.cell_cpu_us = usage.cpu_us;
    let heap_bytes = unsafe { (*BRK.0.get()).next - VA_HEAP } as u64;
    emit(&CellOut::Done {
        outcome: fin.outcome,
        usage,
        response: fin.response,
        error: fin.error,
        runtime_init_us,
        heap_bytes,
    });
}

/// A panic in the runtime: the cell is unusable. Flag it fatal (the manager destroys it after this
/// Done), report, and stay stopped. The manager is always answered — even if reporting itself
/// panics (heap exhausted mid-report), a bare `CellOut` with no message goes out, which the manager
/// rejects as malformed and stops the cell: it never waits forever on a dead cell.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    static PANICKING: AtomicBool = AtomicBool::new(false);
    let c = ctrl();
    unsafe { ptr::write_volatile(&mut c.flags, CELL_FATAL) };
    if !PANICKING.swap(true, Ordering::Relaxed) {
        unsafe { (*RESERVE.0.get()).take() };
        use core::fmt::Write;
        let mut s = String::new();
        let _ = write!(s, "cell panic: {info}");
        let oom = ALLOC_FAILED.load(Ordering::Relaxed);
        emit(&CellOut::Done {
            outcome: if oom { spark_proto::Outcome::Oom } else { spark_proto::Outcome::Trap },
            usage: Default::default(),
            response: None,
            error: Some(s),
            runtime_init_us: 0,
            heap_bytes: 0,
        });
    } else {
        unsafe {
            ptr::write_volatile(&mut c.len, 0);
            ptr::write_volatile(&mut c.status, CELL_OUT);
        }
        fence();
        unsafe { cell_signal() };
    }
    loop {
        unsafe { cell_wait() };
    }
}
