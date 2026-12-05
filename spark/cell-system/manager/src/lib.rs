// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark cell manager (docs/S1D_E2E.md §3, docs/NET_PHASE2.md §4), Rust half.
//!
//! The manager owns the strong rights (untyped memory, SchedControl, every cell) and therefore
//! parses nothing that came from outside. The transport, the channel and the `spark-proto` frames
//! of the gateway are the broker's (a separate PD, `cell-system/broker`); what reaches this PD is
//! a queue of fixed-format messages (`spark-bmsg`): numbers that are range-checked here and opaque
//! bytes that are either hashed (artifact chunks) or handed to a cell unparsed (its request, the
//! results of its host calls). In the other direction the manager encodes complete frames itself
//! and the broker forwards them as bytes.
//!
//! This half owns the deploy registry, artifact staging and the per-invocation cell pump. The seL4
//! capability work — creating/destroying cells, demand paging their memory from the block pool,
//! signalling, CPU ticks (MCS budget expiries that drive the cell's Wasmtime epoch), marks and
//! backstops — is `engine.c`, called through the `eng_*` functions. No secrets live on this side;
//! identity (`invocation_id`) is the number the gateway issued inside its authenticated session,
//! held here for the invocation and stamped on everything the cell answers — never taken from a
//! cell — and so are the CPU figures the gateway bills (the kernel's, not the cell's).
//!
//! Warm cells do not live for ever (docs/EVICTION.md): this half evicts them by its own clock when
//! their deploy's idle time runs out and when the machine needs their memory or slot for a request,
//! by the policy of `spark_proto::evict`. The gateway supplies the idle time with the deploy and may
//! ask for an eviction; memory comes back to the pool, zeroed, whether it asks or not.
#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use spark_bmsg::{MsgHdr, Reader, RingError, Writer};
use spark_proto::cell::{CellIn, CellOut};
use spark_proto::cont::{Assembly, Push};
use spark_proto::mbox::{self, Take};
use uno_timers::later::Answered;
use spark_proto::HostCall;
use spark_proto::deploys::{Deploys, Full};
use spark_proto::evict::{self, Warm, Why};
use spark_proto::store;
use spark_proto::{encode, ArtifactKind, ErrCode, Frame, InvokeLimits, Outcome, Trace, Usage};

mod pack;
mod sign;
mod fetch;
mod machines;
mod timers;
mod cellmsg;
use cellmsg::*;
mod node;
mod nodetime;

// ---------------------------------------------------------------- engine FFI (engine.c)
unsafe extern "C" {
    fn eng_heap(base: *mut usize, size: *mut usize);
    fn eng_wdog_pack_ok();
    fn eng_console(on: bool);
    fn eng_screen_quiet();
    fn tp_write(p: *const u8, n: u64);
    fn eng_broker_rings(from_broker: *mut usize, to_broker: *mut usize, cap: *mut usize);
    fn eng_broker_wait();
    fn eng_broker_wait_until(deadline: u64) -> i32;
    fn eng_broker_notify();
    fn eng_broker_down() -> i32;
    fn eng_broker_stop();
    fn eng_broker_restart();
    fn eng_broker_restarts() -> u64;
    fn eng_edge_rings(from_edge: *mut usize, to_edge: *mut usize, cap: *mut usize) -> i32;
    fn eng_edge_notify();
    fn eng_guardian_rings(from_guardian: *mut usize, to_guardian: *mut usize, cap: *mut usize) -> i32;
    fn eng_guardian_notify();
    fn eng_stage_begin(len: u64, exec: i32) -> i32;
    fn eng_stage_ready(end: u64) -> i32;
    fn eng_stage_buf() -> *mut u8;
    fn eng_stage_end(region: i32, exec: i32, keep: i32);
    fn eng_region_free(region: i32) -> i32;
    fn eng_region_held(region: i32) -> u64;
    fn eng_store_free_bytes() -> u64;
    fn eng_regions_freed() -> u64;
    fn eng_cell_create(code_region: i32, bundle_region: i32, mem_bytes: u64) -> i32;
    fn eng_cell_live(k: i32) -> bool;
    fn eng_cell_serial(k: i32) -> u64;
    fn eng_mailbox(k: i32) -> *mut u8;
    fn eng_mbox_ensure(k: i32, bytes: u64) -> i32;
    fn eng_cell_run(k: i32) -> i32;
    fn eng_cell_begin(k: i32, cpu_limit_us: u64, wall_us: u64);
    fn eng_cell_cpu_us(k: i32) -> u64;
    fn eng_cell_guest_cpu_us(k: i32) -> u64;
    fn eng_cell_death(k: i32, addr: *mut u64) -> i32;
    fn eng_cell_fatal(k: i32) -> bool;
    fn eng_cell_mem(k: i32) -> u64;
    fn eng_now() -> u64;
    fn eng_freq() -> u64;
    fn eng_cell_destroy(k: i32);
    fn eng_cell_kill(k: i32, why: i32);
    fn eng_stat(i: i32) -> u64;
    fn eng_diag(i: i32) -> u64;   // link diagnostics (engine.c, netlog/linkstat.h): see DIAG
    fn eng_diag_reset();
    pub(crate) fn eng_diag_op(op: i32, begin: i32);
}
/// `eng_diag_op` codes (engine.c OP_*): the Rust half's long computations.
pub(crate) const OP_RS_HASH: i32 = 6;
pub(crate) const OP_RS_VERIFY: i32 = 7;

/// Link diagnostics in Stats (layout and meanings in netlog/linkstat.h):
/// `mg_*` the manager (engine.c `dg`), `bk_*` the broker, `nl_*` netlog. `*_max` are the maximum since
/// the previous Stats; the rest are totals since boot. Times in TSC microseconds.
const DIAG: [(&[u8], i32); 70] = [
    (b"mg_busy_max", 0), (b"mg_busy_us", 1), (b"mg_busy_n", 2), (b"mg_busy_op", 3),
    (b"mg_wake_max", 4), (b"mg_wake_n", 5), (b"mg_tick_max", 6), (b"mg_tick_over", 7), (b"mg_epoch", 8),
    (b"mg_con_bytes", 9), (b"mg_con_max", 31), (b"mg_con_us", 32), (b"mg_con_n", 33),
    (b"mg_destroy_max", 10), (b"mg_destroy_us", 11), (b"mg_destroy_n", 12),
    (b"mg_create_max", 13), (b"mg_create_us", 14), (b"mg_create_n", 15),
    (b"mg_map_max", 16), (b"mg_map_us", 17), (b"mg_map_n", 18),
    (b"mg_stage_max", 19), (b"mg_stage_us", 20), (b"mg_stage_n", 21),
    (b"mg_rfree_max", 22), (b"mg_rfree_us", 23), (b"mg_rfree_n", 24),
    (b"mg_hash_max", 25), (b"mg_hash_us", 26), (b"mg_hash_n", 27),
    (b"mg_verify_max", 28), (b"mg_verify_us", 29), (b"mg_verify_n", 30),
    (b"bk_epoch", 65), (b"bk_events", 66), (b"bk_gap_max", 67), (b"bk_gap_n", 68), (b"bk_gap_us", 69),
    (b"bk_ev_max", 70), (b"bk_ev_us", 71), (b"bk_rx_pkts", 72), (b"bk_rx_wait_max", 73), (b"bk_rx_wait_us", 74),
    (b"bk_rx_burst", 75), (b"bk_wake_n", 76), (b"bk_wake_max", 77), (b"bk_wake_us", 78), (b"bk_rx_nobuf", 79),
    (b"bk_tx_full", 80), (b"bk_tx_pkts", 81), (b"bk_tcp_rexmit", 82),
    (b"nl_epoch", 97), (b"nl_iters", 98), (b"nl_gap_max", 99), (b"nl_gap_n", 100), (b"nl_gap_us", 101),
    (b"nl_gap_rx", 102), (b"nl_iter_max", 103), (b"nl_rx_burst", 104), (b"nl_rx_frames", 105), (b"nl_rx_fwd", 106),
    (b"nl_rx_full", 107), (b"nl_tx_pkts", 108), (b"nl_tx_wait_max", 109), (b"nl_tx_wait_us", 110), (b"nl_tx_full", 111),
    (b"nl_tx_room_min", 112), (b"nl_hw_missed", 113), (b"nl_hw_nobuf", 114),
];

/// The start-up allowance engine.c's backstop uses (`START_ALLOWANCE_US` there): the one constant
/// of spark-proto, the same the runtime in the cell checks by itself.
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
pub static spark_start_allowance_us: u64 = spark_proto::START_ALLOWANCE_US;

/// Why the engine stopped a cell (`eng_cell_death`).
const DEATH_CPU: i32 = 1;
const DEATH_VM_DATA: i32 = 2;
const DEATH_VM_IFETCH: i32 = 3;
const DEATH_FAULT: i32 = 4;
const DEATH_MEMLIMIT: i32 = 5;
const DEATH_NOMEM: i32 = 6;
const DEATH_WALL: i32 = 7;
const MAX_CELLS: u32 = 256;

// ---------------------------------------------------------------- allocator over the manager heap
struct Sbrk;
struct Brk {
    next: usize,
    end: usize,
}
struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
static BRK: SyncCell<Brk> = SyncCell(UnsafeCell::new(Brk { next: 0, end: 0 }));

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

// ---------------------------------------------------------------- console (bring-up only)
#[allow(dead_code)]
fn log(s: &str) {
    unsafe { tp_write(s.as_ptr(), s.len() as u64) };
}

/// `ms` milliseconds in `eng_now` ticks.
fn ms_ticks(ms: u64) -> u64 {
    (ms as u128 * unsafe { eng_freq() } as u128 / 1000) as u64
}

fn us_since(t0: u64) -> u64 {
    let (now, f) = unsafe { (eng_now(), eng_freq()) };
    ((now.saturating_sub(t0)) as u128 * 1_000_000 / f.max(1) as u128) as u64
}

// ---------------------------------------------------------------- the broker's rings
/// The two rings shared with the broker PD. The broker can write anything into them at any time:
/// positions and headers are checked by `spark-bmsg`, every header is used from a private copy,
/// and payloads are copied out before they are looked at.
struct Link {
    rx: Reader,
    tx: Writer,
    /// The broker published an impossible ring position: nothing more is read from or written to
    /// it. Where the engine can restart the broker (network builds) it does, see [`revive`].
    broken: bool,
    /// The broker was restarted: whatever session there was is over. [`next_msg`] reports it once,
    /// as a `K_LINK_DOWN` of our own making (`synthetic`: not in the ring, nothing to consume).
    lost: bool,
    synthetic: bool,
    /// The demo's boot pack being replayed (pack.rs): the payload of the message `handle` is on,
    /// read from the image instead of the ring; nothing is sent to the broker meanwhile.
    replay: Option<&'static [u8]>,
    replaying: bool,
    /// Refusals while the boot pack was replayed (artifacts or deploys the manager would not take).
    replay_refused: u64,
    /// Messages skipped because their kind or payload length is not one the manager takes.
    bad_msgs: u64,
}
static LINK: SyncCell<Option<Link>> = SyncCell(UnsafeCell::new(None));

fn link() -> &'static mut Link {
    // One thread, set once at start-up before any use.
    unsafe { (*LINK.0.get()).as_mut().expect("broker rings") }
}

// ---------------------------------------------------------------- the guardian's rings (DATA_LINK.md §5.2 (6))
/// Where frames of an invocation go: to the gateway through the broker (a `K_INVOKE`), or to the
/// guardian PD (a `K_OP_RUN`: an op of the data service running in a cell here). The edge's
/// requests have a path of their own ([`EdgeCall`]): only their end is sent, as one `K_EDGE_DONE`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Broker,
    Guardian,
}

/// Set in the id under which an edge request's space calls go to the guardian: the edge numbers
/// its requests itself, the gateway's invocation ids never reach this bit.
const EDGE_ID_BIT: u64 = 1 << 63;

/// How much longer than the request's wall time an answer in parts may take on its way to the
/// entry (GAPS S3b: past half its room, the entry takes the parts at its client's pace).
const EDGE_OUT_MS: u64 = 300_000;

/// The ring pair to the guardian PD, in images with `guardian=1` (`gm_in` / `gm_out` in
/// gen_system.py). The guardian is trusted no more than the broker: positions are checked by
/// `spark-bmsg`, headers used from a private copy, payloads copied out. The manager never restarts
/// the guardian (it holds the data service's state): a ring that published an impossible position
/// stays unused, said once on the console.
struct GLink {
    rx: Reader,
    tx: Writer,
    broken: bool,
    said: bool,
    /// Jobs taken off the ring while a cell ran (the ring is a FIFO: a later message had to get
    /// past them), run when the manager is back in its loop.
    pending: VecDeque<(MsgHdr, Vec<u8>)>,
    bad_msgs: u64,
    jobs: u64,
    /// A message from the guardian that comes in parts (`K_PART`: a `K_SPACE_RESULT` larger than
    /// one ring message, docs/KV_LARGE_VALUES.md "step 3"): gathered here, one at a time, under
    /// `MSG_HDR + CALL_MSG_MAX`; `gather_xfer` is its transfer number.
    gather: Assembly,
    gather_xfer: u64,
    /// The number of the last message sent to the guardian in parts.
    xfer: u64,
}
static GLINK: SyncCell<Option<GLink>> = SyncCell(UnsafeCell::new(None));

fn glink() -> Option<&'static mut GLink> {
    // One thread, set once at start-up before any use.
    unsafe { (*GLINK.0.get()).as_mut() }
}

/// The next whole message off the guardian's ring, copied out and consumed (the guardian is told
/// when it may have waited for room). A message in parts is gathered and comes back as the message
/// it is, through the same gate as a whole one, when its last part is here; until then, and for
/// anything that is no message, the ring is read on. `Ok(None)`: the ring is empty. `Err`: it
/// published an impossible position.
fn gtake(g: &mut GLink) -> Result<Option<(MsgHdr, Vec<u8>)>, ()> {
    loop {
        let h = match g.rx.peek() {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(None),
            Err(_) => return Err(()),
        };
        let valid = h.valid_for_manager_from_guardian();
        let mut v = vec![0u8; if valid { h.len as usize } else { 0 }];
        let ok = valid && g.rx.payload(&h, 0, &mut v);
        if g.rx.consume(&h) {
            unsafe { eng_guardian_notify() };
        }
        if !ok {
            g.bad_msgs += 1;
            continue;
        }
        if h.kind != spark_bmsg::K_PART {
            g.gather.clear(); // a whole message in the middle of parts: the guardian gave those up
            return Ok(Some((h, v)));
        }
        if h.part_aborts() {
            g.gather.clear();
            continue;
        }
        if h.a != 0 && h.inv != g.gather_xfer {
            g.bad_msgs += 1; // a part of a message that is not the open one: nobody's
            continue;
        }
        g.gather_xfer = h.inv;
        match g.gather.push(h.b as usize, h.a as usize, &v) {
            Push::More => {}
            Push::Whole(mut stream) => match spark_bmsg::whole(&stream) {
                Some((inner, _)) if inner.valid_for_manager_from_guardian_whole() => {
                    stream.drain(..spark_bmsg::MSG_HDR);
                    return Ok(Some((inner, stream)));
                }
                _ => g.bad_msgs += 1,
            },
            Push::Dropped | Push::Refused(_) => g.bad_msgs += 1,
        }
    }
}

/// The next job from the guardian, if one waits: pending first, then the ring.
fn guardian_take() -> Option<(MsgHdr, Vec<u8>)> {
    let g = glink()?;
    if let Some(j) = g.pending.pop_front() {
        return Some(j);
    }
    loop {
        if g.broken {
            return None;
        }
        match gtake(g) {
            Ok(Some((_, v))) if v.is_empty() => g.bad_msgs += 1,
            Ok(Some(j)) => return Some(j),
            Ok(None) => return None,
            Err(()) => {
                g.broken = true;
                if !g.said {
                    g.said = true;
                    log("cellmgr: the guardian's ring published an impossible position; its link is closed\n");
                }
                return None;
            }
        }
    }
}

/// Queue one message for the guardian, waiting for room if its ring is full (the guardian runs
/// below the manager and drains it as soon as the manager waits). Nothing is queued on a broken
/// ring: the job's answer is lost with it, and the guardian times the job out (§5.2 (6a)).
/// A message larger than one ring message (a `KvPut` of 1 MiB with its call around it; at most
/// `CALL_MSG_MAX`, the callers' check) goes as `K_PART`s in a row — its own header and payload,
/// cut into pieces of `PART_MAX` — which the guardian puts together (docs/KV_LARGE_VALUES.md
/// "step 3"). Nothing else is written to this ring in between: the manager is one thread.
fn gsend(hdr: MsgHdr, payload: &[u8]) -> bool {
    if payload.len() <= spark_bmsg::CELL_MSG_MAX {
        return gput(hdr, &[payload]);
    }
    let Some(g) = glink() else { return false };
    g.xfer = g.xfer.wrapping_add(1).max(1);
    let xfer = g.xfer;
    let inner = MsgHdr { len: payload.len() as u32, ..hdr }.to_bytes();
    let total = spark_bmsg::MSG_HDR + payload.len();
    for (off, n) in spark_proto::cont::pieces(total, spark_bmsg::PART_MAX) {
        if !gput(spark_bmsg::part(xfer, total, off, n), &spark_bmsg::stream_piece(&inner, payload, off, n)) {
            return false;
        }
    }
    true
}

/// One ring message for the guardian ([`gsend`]).
fn gput(hdr: MsgHdr, payload: &[&[u8]]) -> bool {
    let Some(g) = glink() else { return false };
    loop {
        if g.broken {
            return false;
        }
        match g.tx.put(&hdr, payload) {
            Ok(true) => break,
            Ok(false) => unsafe { eng_broker_wait() }, // returns on the guardian's notification too
            Err(RingError::TooBig) => return false, // cannot happen: a message or a part is far below the ring
            Err(RingError::PeerBroken) => g.broken = true,
        }
    }
    unsafe { eng_guardian_notify() };
    true
}

// ---------------------------------------------------------------- the local space route (DATA_LINK.md §5.2 (6b))

/// `EnvGet` in a request from the edge: the public variable from the gateway's policy for this
/// cell's deploy; else a secret the node's fetch PD holds for it (`secret`: its placeholder for
/// this call, or a readable value; docs/SECRETS_NODE.md). Neither: `Unavailable`, as for an image
/// without secrets (the gateway would say `NotFound`, but the node may simply not have them yet).
/// Not `EnvGet` → `None`.
fn edge_env(deploys: &Deploys<Deploy, MAX_DEPLOYS>, k: i32, call: &HostCall, secret: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> Option<Waited> {
    let HostCall::EnvGet { name } = call else { return None };
    let v = warm()
        .get(k as usize)
        .and_then(|w| deploys.get(w.deploy))
        .and_then(|d| d.edge.as_ref())
        .and_then(|p| p.env.iter().find(|(n, _)| n == name))
        .map(|(_, v)| v.clone())
        .or_else(|| secret(name))
        .filter(|_| !name.starts_with(fetch::RESERVED)); // the system's (env.AI's URL and model), not the app's
    Some(Waited::Result(match v {
        Some(v) => postcard::to_allocvec(&CellIn::Result { result: Ok(spark_proto::HostReply::Bytes(v)) }).unwrap_or_default(),
        None => result_err(ErrCode::Unavailable),
    }))
}

/// A cell's `Space*` host call goes to the guardian PD on this node when its ring is there, not
/// round-trip through the gateway: the manager vouches for the caller with the identity the
/// signed manifest was verified for, the guardian takes the app's ceiling from its registry (the
/// gateway put it there before the deploy) and the user's ticket from the call. Fail closed: no
/// identity, a bad space name, a ticket over [`spark_proto::SPACE_TICKET_MAX`] → `Denied` to the
/// cell, never a panic. No ring (an image without the guardian) or a broken one → `None`: the call
/// goes to the gateway as before.
fn space_local(deploys: &Deploys<Deploy, MAX_DEPLOYS>, k: i32, inv_id: u64, call_id: u32, call: &HostCall) -> Option<Waited> {
    let (method, action, space, req, ticket) = match call {
        HostCall::SpaceQuery { space, req, ticket } => ("POST", "query", space, req.as_slice(), ticket),
        HostCall::SpaceOp { space, req, ticket } => ("POST", "op", space, req.as_slice(), ticket),
        HostCall::SpaceHead { space, ticket } => ("GET", "head", space, &[][..], ticket),
        _ => return None,
    };
    if !glink().is_some_and(|g| !g.broken) {
        return None;
    }
    let denied = || Some(Waited::Result(result_err(spark_proto::ErrCode::Denied)));
    let Some(d) = warm().get(k as usize).and_then(|w| deploys.get(w.deploy)) else { return denied() };
    if d.tenant == 0 || d.app.is_empty() {
        return denied();
    }
    let Ok(space) = core::str::from_utf8(space) else { return denied() };
    if space.is_empty() || space.len() > 256 {
        return denied();
    }
    let ticket = match ticket {
        Some(t) if t.len() > spark_proto::SPACE_TICKET_MAX => return denied(),
        Some(t) => match core::str::from_utf8(t) {
            Ok(t) if !t.is_empty() => Some(t),
            Ok(_) => None,
            Err(_) => return denied(),
        },
        None => None,
    };
    // The request head the gateway's `LinkSpace::call` builds, without `x-uno-ceiling` (the
    // guardian's registry has it) — JSON `{method, path, query, headers: [[name, value], …]}`.
    let mut head = alloc::string::String::with_capacity(256 + ticket.map_or(0, str::len));
    head.push_str("{\"method\":\"");
    head.push_str(method);
    head.push_str("\",\"path\":\"/internal/space/");
    push_enc(&mut head, space);
    head.push('/');
    head.push_str(action);
    head.push_str("\",\"query\":\"\",\"headers\":[[\"x-uno-account\",\"");
    head.push_str(&alloc::format!("{}", d.tenant));
    head.push_str("\"],[\"x-uno-app\",\"");
    push_json(&mut head, &alloc::string::String::from_utf8_lossy(&d.app));
    head.push_str("\"],[\"x-uno-invocation\",\"");
    head.push_str(&alloc::format!("{inv_id}"));
    head.push_str("\"]");
    if let Some(t) = ticket {
        head.push_str(",[\"x-uno-ticket\",\"");
        push_json(&mut head, t);
        head.push_str("\"]");
    }
    if method == "POST" {
        head.push_str(",[\"content-type\",\"application/json\"]");
    }
    head.push_str("]}");
    let bytes = encode(inv_id, &Frame::GuardianReq { head: head.into_bytes(), body: req.to_vec() });
    if bytes.len() > spark_bmsg::CALL_MSG_MAX {
        return Some(Waited::Result(result_err(spark_proto::ErrCode::TooLarge)));
    }
    let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
    h.inv = inv_id;
    h.a = call_id as u64;
    if !gsend(h, &bytes) {
        return None;
    }
    Some(wait_space_result(inv_id, call_id, unsafe { eng_now() } + SPACE_LOCAL_WAIT_S * unsafe { eng_freq() }))
}

/// A cell's `Kv*` host call in a request from the edge goes to the guardian PD when the image has
/// one (GAPS D1): the app's KV lives in the node's data, the view of the space `kv:<account>`. The
/// manager vouches for account and app from the signed manifest, as for [`space_local`]; the call
/// itself is the body (postcard, `/internal/kv-call` — the guardian answers with the cell's
/// `HostResult`, so nothing here reads JSON). The gateway's clock from the deploy's edge policy
/// rides along (the guardian refuses without a wall clock). No ring → `None`: `Unavailable`, as
/// before. Only the edge's requests come here: the gateway's own keep its KV path (its metering
/// and plan limits; with `SPARK_KV=cell` that path stores on the node too).
fn kv_local(deploys: &Deploys<Deploy, MAX_DEPLOYS>, k: i32, inv_id: u64, call_id: u32, call: &HostCall, gate: Option<Result<Option<(u64, u64)>, ()>>) -> Option<Waited> {
    if !matches!(call, HostCall::KvGet { .. } | HostCall::KvPut { .. } | HostCall::KvDelete { .. } | HostCall::KvList { .. } | HostCall::KvIncr { .. }) {
        return None;
    }
    // the plan's KV limits at the entry ([`kv_gate`])
    let lim = match gate {
        Some(Err(())) => return Some(Waited::Result(result_err(spark_proto::ErrCode::Limit))),
        Some(Ok(lim)) => lim,
        None => None,
    };
    if !glink().is_some_and(|g| !g.broken) {
        return None;
    }
    let denied = || Some(Waited::Result(result_err(spark_proto::ErrCode::Denied)));
    let Some(d) = warm().get(k as usize).and_then(|w| deploys.get(w.deploy)) else { return denied() };
    if d.tenant == 0 || d.app.is_empty() {
        return denied();
    }
    let mut head = alloc::string::String::with_capacity(256);
    head.push_str("{\"method\":\"POST\",\"path\":\"/internal/kv-call\",\"query\":\"\",\"headers\":[[\"x-uno-account\",\"");
    head.push_str(&alloc::format!("{}", d.tenant));
    head.push_str("\"],[\"x-uno-app\",\"");
    push_json(&mut head, &alloc::string::String::from_utf8_lossy(&d.app));
    head.push_str("\"],[\"x-uno-invocation\",\"");
    head.push_str(&alloc::format!("{inv_id}"));
    head.push_str("\"]");
    if let Some(p) = d.edge.as_ref() {
        head.push_str(&alloc::format!(",[\"x-uno-now\",\"{}\"]", p.now_ns() / 1_000_000));
    }
    push_kv_limits(&mut head, lim);
    head.push_str("]}");
    let body = postcard::to_allocvec(call).unwrap_or_default();
    let bytes = encode(inv_id, &Frame::GuardianReq { head: head.into_bytes(), body });
    if bytes.len() > spark_bmsg::CALL_MSG_MAX {
        return Some(Waited::Result(result_err(spark_proto::ErrCode::TooLarge)));
    }
    let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
    h.inv = inv_id;
    h.a = call_id as u64;
    if !gsend(h, &bytes) {
        return None;
    }
    Some(wait_space_result(inv_id, call_id, unsafe { eng_now() } + SPACE_LOCAL_WAIT_S * unsafe { eng_freq() }))
}

/// More than this waiting for the guardian's answer to a space call: `Timeout` to the cell. Past
/// the guardian's own wait for an op's cell (`OP_TIMEOUT_MS`, 20 s), so that its `503` is what the
/// cell gets.
const SPACE_LOCAL_WAIT_S: u64 = 25;

/// The guardian's `K_SPACE_RESULT` for (`inv_id`, `call_id`), until `deadline`. A job that arrives
/// meanwhile comes back as [`Waited::Job`]: the caller runs its cell and waits again (a custom op
/// called from a cell parks on the guardian until that job's answer). The broker's ring is watched
/// for a cancel or the end of the session, nothing else of it is consumed.
fn wait_space_result(inv_id: u64, call_id: u32, deadline: u64) -> Waited {
    loop {
        let Some(g) = glink() else { return Waited::Result(result_err(spark_proto::ErrCode::Unavailable)) };
        while !g.broken {
            match gtake(g) {
                Ok(Some((h, v))) => {
                    if h.kind == spark_bmsg::K_SPACE_RESULT && h.inv == inv_id && h.a == call_id as u64 {
                        return Waited::Result(v);
                    } else if h.kind == spark_bmsg::K_OP_RUN {
                        return Waited::Job(h, v, deadline);
                    } else if h.kind == spark_bmsg::K_SPACE_RESULT && is_timers_later(&h) {
                        // the answer to a record the loop sent without waiting: the loop's
                        g.pending.push_back((h, v));
                    }
                    // a K_SPACE_RESULT of another call: nobody's (a call of ours that timed out)
                }
                Ok(None) => break,
                Err(()) => g.broken = true,
            }
        }
        if g.broken {
            // The route is gone mid-call: this call fails; the next one goes to the gateway.
            return Waited::Result(result_err(spark_proto::ErrCode::Unavailable));
        }
        // The gateway may give up on the invocation, or the session may end, while we wait here.
        let l = link();
        if !l.broken {
            match l.rx.peek() {
                Ok(Some(h)) if h.kind == spark_bmsg::K_CANCEL && h.inv == inv_id => {
                    done(&h);
                    return Waited::Cancelled;
                }
                Ok(Some(h)) if matches!(h.kind, spark_bmsg::K_LINK_DOWN | spark_bmsg::K_SESSION) => return Waited::LinkDown,
                Ok(_) => {}
                Err(_) => l.broken = true,
            }
        }
        if unsafe { eng_now() } >= deadline || unsafe { eng_broker_wait_until(deadline) } != 0 {
            return Waited::Result(result_err(spark_proto::ErrCode::Timeout));
        }
    }
}

/// A broker that died (the engine saw its heartbeat stop) or wrote impossible ring positions is
/// started again from scratch: the engine has stopped its thread; both rings are emptied here, then
/// the thread runs from its entry point. True if that just happened. Where the engine cannot restart
/// the broker (the serial line of the emulator) nothing happens and a broken ring stays unused.
fn revive(l: &mut Link) -> bool {
    if l.broken {
        unsafe { eng_broker_stop() };
    }
    if unsafe { eng_broker_down() } == 0 {
        return false;
    }
    l.rx.reset();
    l.tx.reset();
    l.broken = false;
    l.lost = true;
    unsafe { eng_broker_restart() };
    true
}

/// The next message from the broker (blocking): its header, validated. The payload is still in the
/// ring; the caller copies what it needs and then calls [`done`].
fn next_msg() -> MsgHdr {
    loop {
        if let Some(h) = next_event(u64::MAX) {
            return h;
        }
    }
}

/// [`next_msg`], or `None` once the engine's clock has reached `deadline` and no message came.
fn next_event(deadline: u64) -> Option<MsgHdr> {
    loop {
        if let Some(h) = broker_poll() {
            return Some(h);
        }
        if unsafe { eng_broker_wait_until(deadline) } != 0 {
            return None;
        }
        // The guardian's notification (DATA_LINK.md §5.2 (6a)): its job waits on its ring, not for the
        // broker's next message — back to the main loop, which runs the guardian's jobs first.
        if guardian_waiting() {
            return None;
        }
    }
}

/// The broker's next message if there is one now (messages it may not send are skipped).
fn broker_poll() -> Option<MsgHdr> {
    let l = link();
    loop {
        revive(l);
        if l.lost {
            l.lost = false;
            l.synthetic = true;
            return Some(MsgHdr::new(spark_bmsg::K_LINK_DOWN, 0));
        }
        if l.broken {
            return None;
        }
        match l.rx.peek() {
            Ok(Some(h)) if h.valid_for_manager() => return Some(h),
            Ok(Some(h)) => {
                l.bad_msgs += 1;
                if l.rx.consume(&h) {
                    unsafe { eng_broker_notify() };
                }
            }
            Ok(None) => return None,
            Err(_) => {
                l.broken = true;
                return None;
            }
        }
    }
}

// ---------------------------------------------------------------- the edge's rings (docs/EDGE_CELLS.md)
/// The edge PD takes requests from the internet apart (TCP, TLS, HTTP) and sends each as one
/// `K_EDGE_INVOKE`; it is the PD that faces the internet, so nothing it writes is trusted: positions
/// and headers are checked by `spark-bmsg`, the payload is copied out first, and from it the manager
/// takes only an app name (looked up, never interpreted) and opaque bytes for the cell.
struct EdgeLink {
    rx: Reader,
    tx: Writer,
    /// The edge published an impossible ring position: its rings are not used again.
    broken: bool,
    bad_msgs: u64,
    /// Answers dropped because the edge's ring had no room (the edge times the request out).
    tx_dropped: u64,
}
static EDGE: SyncCell<Option<EdgeLink>> = SyncCell(UnsafeCell::new(None));

fn edge() -> Option<&'static mut EdgeLink> {
    // One thread; set once at start-up (or never: no edge in this image).
    unsafe { (*EDGE.0.get()).as_mut() }
}

/// The edge's next request if there is one now.
fn edge_poll() -> Option<MsgHdr> {
    let e = edge()?;
    loop {
        if e.broken {
            return None;
        }
        match e.rx.peek() {
            Ok(Some(h)) if h.valid_from_edge() => return Some(h),
            Ok(Some(h)) => {
                e.bad_msgs += 1;
                if e.rx.consume(&h) {
                    unsafe { eng_edge_notify() };
                }
            }
            Ok(None) => return None,
            Err(_) => {
                e.broken = true;
                return None;
            }
        }
    }
}

/// One answer for the edge. Never waits: a full ring (an edge that does not read) must not hold up
/// the manager and the gateway's invocations; the answer is dropped and counted.
fn edge_send(hdr: MsgHdr, parts: &[&[u8]]) {
    let Some(e) = edge() else { return };
    if e.broken {
        return;
    }
    match e.tx.put(&hdr, parts) {
        Ok(true) => unsafe { eng_edge_notify() },
        Ok(false) | Err(RingError::TooBig) => e.tx_dropped += 1,
        Err(RingError::PeerBroken) => e.broken = true,
    }
}

/// The last `K_EDGE_DONE` sent: request, outcome, guest CPU µs, µs in the cell, bytes of the
/// answer, the app's status — what the entry's usage and log take right after it was sent
/// (`Manager::edge_over`).
static LAST_EDGE_DONE: SyncCell<(u64, u64, u64, u64, u64, u16)> = SyncCell(UnsafeCell::new((0, 0, 0, 0, 0, 0)));

/// What the entry keeps of the apps' output between two `EdgeUsage` of the gateway: the last
/// requests, at most `MAX_PAIRS` of them and this many bytes of text; older ones are dropped
/// (and counted).
const EDGE_LOG_BYTES: usize = 256 << 10;

/// `K_EDGE_DONE` for request `inv` (a timer's call: only noted).
/// One message for the edge that must not be lost (a part of an answer, the word for the next
/// part of a request): `false` — no room now, the caller keeps it and tries again on its tick.
/// On a broken ring it is "sent": nobody will read it, the request ends by its deadline.
fn edge_try(hdr: &MsgHdr, parts: &[&[u8]]) -> bool {
    let Some(e) = edge() else { return true };
    if e.broken {
        return true;
    }
    match e.tx.put(hdr, parts) {
        Ok(true) => {
            unsafe { eng_edge_notify() };
            true
        }
        Ok(false) => false,
        Err(RingError::TooBig) => true,
        Err(RingError::PeerBroken) => {
            e.broken = true;
            true
        }
    }
}

fn edge_done(inv: u64, outcome: u64, component: bool, response: Option<(&[u8], &[u8])>, cpu_us: u64, cell_us: u64, timer: bool) {
    let (head, body) = response.unwrap_or((&[], &[]));
    // One thread; read back by `handle_edge` right after the invocation.
    let status = if response.is_some() { answer_status(head, component) } else { 0 };
    unsafe { *LAST_EDGE_DONE.0.get() = (inv, outcome, cpu_us, cell_us, (head.len() + body.len()) as u64, status) };
    if timer {
        return;
    }
    let mut h = MsgHdr::new(spark_bmsg::K_EDGE_DONE, head.len() + body.len());
    h.inv = inv;
    h.a = outcome;
    h.b = component as u64;
    h.c = head.len() as u64;
    h.d = cpu_us;
    h.e = cell_us;
    edge_send(h, &[head, body]);
}

/// `Outcome` from its number in `K_EDGE_DONE`.
fn outcome_of(n: u64) -> Outcome {
    [Outcome::Ok, Outcome::Trap, Outcome::CpuLimit, Outcome::WallLimit, Outcome::Oom, Outcome::NoResponse, Outcome::Cancelled, Outcome::Unavailable]
        .into_iter()
        .find(|o| *o as u64 == n)
        .unwrap_or(Outcome::Trap)
}

/// What happens next in the main loop. The two rings take turns, so neither can starve the other.
enum Ev {
    Broker(MsgHdr),
    Edge(MsgHdr),
}

fn next_any(deadline: u64, edge_first: &mut bool) -> Option<Ev> {
    loop {
        if *edge_first {
            if let Some(h) = edge_poll() {
                *edge_first = false;
                return Some(Ev::Edge(h));
            }
        }
        if let Some(h) = broker_poll() {
            *edge_first = true;
            return Some(Ev::Broker(h));
        }
        if let Some(h) = edge_poll() {
            *edge_first = false;
            return Some(Ev::Edge(h));
        }
        if unsafe { eng_broker_wait_until(deadline) } != 0 {
            return None;
        }
        // The guardian's notification (DATA_LINK.md §5.2 (6a)): its job waits on its ring, not for the
        // broker's next message — back to the main loop, which runs the guardian's jobs first. The
        // fetch PD's: an answer a parked edge call waits for (`Manager::edge_tick`).
        if guardian_waiting() || fetch::has_msgs() {
            return None;
        }
    }
}

/// How requests from the edge run on a deploy (`K_EDGE_POLICY`, docs/EDGE_CELLS.md phase 1b): the
/// gateway's, never the edge's to choose.
struct EdgePolicy {
    serve: bool,
    limits: InvokeLimits,
    env: Vec<(Vec<u8>, Vec<u8>)>,
}

impl EdgePolicy {
    /// The node's wall clock (GAPS D5): the same for every deploy.
    fn now_ns(&self) -> u64 {
        clock::now_ns()
    }
}

/// The node's wall clock (GAPS D5, docs/NODE_CLOCK.md "The rule"): one `uno_clock::policy::NodeClock`
/// fed by the server's RTC at boot, the gateway's readings (every policy and grant) and the
/// Roughtime servers' agreement (`nodetime.rs`, through the fetch PD); published on the time page
/// for the guardian and the edge. The offset is over the raw TSC in milliseconds, as every PD reads it.
mod clock {
    use super::{eng_freq, eng_now, log, SyncCell};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU64, Ordering};
    use uno_clock::page;
    use uno_clock::policy::{Gw, NodeClock, Rt, Rule};

    unsafe extern "C" {
        #[cfg(target_arch = "x86_64")]
        fn eng_cmos(reg: u8) -> u8;
        fn eng_clock_page() -> usize;
    }

    // One thread; the policy is told everything that comes, with the manager's monotonic ms.
    static NC: SyncCell<NodeClock> = SyncCell(UnsafeCell::new(NodeClock::new()));
    fn nc() -> &'static mut NodeClock {
        unsafe { &mut *NC.0.get() }
    }
    /// For Stats: what the RTC said at boot (unix s, 0 — nothing), the gateway's steps not taken
    /// (alone, without Roughtime), its readings outside what the time servers proved.
    static RTC_S: AtomicU64 = AtomicU64::new(0);
    static REFUSED: AtomicU64 = AtomicU64::new(0);
    static OUTSIDE: AtomicU64 = AtomicU64::new(0);
    /// What the page says now (offset, source), so that it is written only when it changes.
    static PUBLISHED: SyncCell<(u64, u64)> = SyncCell(UnsafeCell::new((0, 0)));

    /// `clock_rtc_s`, `clock_unix_s` (now, 0 — no time), `clock_refused`, `clock_gw_outside`,
    /// `clock_src` (`page::SRC_*`, 0 — none), `clock_bound_ms` (0 — no live agreement),
    /// `clock_rule` (1 — Roughtime's, 2 — the gateway's: RTC + gateway agreement, as before D5).
    pub fn stats() -> [(&'static [u8], u64); 7] {
        let mono = mono_ms();
        let src = nc().published().map_or(0, |(_, s)| s);
        [
            (b"clock_rtc_s", RTC_S.load(Ordering::Relaxed)),
            (b"clock_unix_s", now_ns() / 1_000_000_000),
            (b"clock_refused", REFUSED.load(Ordering::Relaxed)),
            (b"clock_gw_outside", OUTSIDE.load(Ordering::Relaxed)),
            (b"clock_src", src),
            (b"clock_bound_ms", nc().bound_ms(mono).unwrap_or(0)),
            (b"clock_rule", if rule() == Rule::Roughtime { 1 } else { 2 }),
        ]
    }

    /// Which rule the clock runs on now.
    pub fn rule() -> Rule {
        nc().rule(mono_ms())
    }

    /// The manager's monotonic ms (the raw TSC, as the offset is over).
    pub fn mono_ms() -> u64 {
        let (now, f) = unsafe { (eng_now(), eng_freq()) };
        now / (f / 1000).max(1)
    }

    /// The page follows the policy: written when what readers may see changed.
    fn publish() {
        let b = unsafe { eng_clock_page() };
        let Some((off, src)) = nc().published() else { return };
        let last = unsafe { &mut *PUBLISHED.0.get() };
        if b > 1 && *last != (off, src) {
            unsafe { page::Page::at(b) }.publish(off, src);
            *last = (off, src);
        }
    }

    /// At boot: the RTC, when the image has its port and the chip holds a time — shown at once,
    /// as before Roughtime; the servers correct it when they agree.
    pub fn boot() {
        #[cfg(target_arch = "x86_64")]
        {
            if unsafe { eng_clock_page() } <= 1 {
                return;
            }
            let t = mono_ms();
            match uno_clock::rtc::read(|r| unsafe { eng_cmos(r) }) {
                Some(s) => {
                    RTC_S.store(s, Ordering::Relaxed);
                    nc().rtc(t, s * 1000);
                    publish();
                    log(&alloc::format!("cellmgr: clock: from the RTC: unix {s} s ({} s after power-on)\n", t / 1000));
                }
                None => log("cellmgr: clock: the RTC holds no time (unset or a flat battery): waiting for the time servers or the gateway\n"),
            }
        }
    }

    /// A reading from the gateway (ns since the Unix epoch; 0 — none).
    pub fn learn_gateway_ns(ns: u64) {
        if ns == 0 {
            return;
        }
        let ms = ns / 1_000_000;
        let mono = mono_ms();
        let first = nc().published().is_none();
        match nc().gateway(mono, ms) {
            Gw::Taken { .. } => {
                if first {
                    log(&alloc::format!("cellmgr: clock: from the gateway: unix {} s\n", ms / 1000));
                }
            }
            Gw::Followed { step_ms } => log(&alloc::format!(
                "cellmgr: clock: following the gateway, step {}{} s\n",
                if step_ms < 0 { "-" } else { "+" },
                step_ms.unsigned_abs() / 1000
            )),
            Gw::Refused { step_ms, first } => {
                REFUSED.fetch_add(1, Ordering::Relaxed);
                if first {
                    log(&alloc::format!(
                        "cellmgr: clock: the gateway's time is {} s {} ours; not taken alone ({} agreeing readings in a row would be; said once)\n",
                        step_ms.unsigned_abs() / 1000,
                        if step_ms < 0 { "behind" } else { "ahead of" },
                        uno_clock::AGREE_N
                    ));
                }
            }
            Gw::Outside { step_ms, first } => {
                OUTSIDE.fetch_add(1, Ordering::Relaxed);
                if first {
                    log(&alloc::format!(
                        "cellmgr: clock: the gateway's time is {} ms {} ours, outside what the time servers proved: not taken (said once)\n",
                        step_ms.unsigned_abs(),
                        if step_ms < 0 { "behind" } else { "ahead of" }
                    ));
                }
            }
        }
        publish();
    }

    /// The time servers agreed: the true offset is in `lo..=hi` (ms). What the policy did, and how
    /// far the node's own offset was from the middle of it (ms, + — ahead; `None` — it had none).
    pub fn roughtime(lo: i64, hi: i64) -> (Rt, Option<i64>) {
        let mono = mono_ms();
        let cur = nc().slewing_to().or_else(|| nc().published().map(|(o, _)| o));
        let off = cur.map(|c| c as i64 - (lo + (hi - lo) / 2));
        let rt = nc().roughtime(mono, lo, hi);
        publish();
        (rt, off)
    }

    /// The error bound now (ms; `None` — no live agreement: the gateway's rule).
    pub fn bound_ms() -> Option<u64> {
        nc().bound_ms(mono_ms())
    }

    /// The policy's own time (a slew's next move): the next one, in TSC ticks.
    pub fn tick() -> Option<u64> {
        let mono = mono_ms();
        if nc().tick(mono) {
            publish();
        }
        let next = nc().next_tick(mono)?;
        Some(next.saturating_mul((unsafe { eng_freq() } / 1000).max(1)))
    }

    /// ns since the Unix epoch (0 while the node shows no time).
    pub fn now_ns() -> u64 {
        let (now, f) = unsafe { (eng_now(), eng_freq()) };
        let khz = (f / 1000).max(1);
        let Some((off, _)) = nc().published() else { return 0 };
        // whole ms over the offset, the rest of the tick count as ns
        (now / khz + off) * 1_000_000 + (now % khz) * 1_000_000 / khz
    }
}
/// What a deploy's per-cell memory holds besides the guest's linear memory (spark-gw
/// `CELL_RUNTIME_RESERVE`): the guest limit of an edge invocation is the rest.
const CELL_RUNTIME_RESERVE: u64 = 192 << 20;

/// 32 random bytes for the cell's WASI random (RDRAND; the broker already needs it on this CPU).
fn seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    #[cfg(target_arch = "x86_64")]
    {
        #[target_feature(enable = "rdrand")]
        unsafe fn rd() -> Option<u64> {
            let mut v = 0u64;
            for _ in 0..10 {
                if core::arch::x86_64::_rdrand64_step(&mut v) == 1 {
                    return Some(v);
                }
            }
            None
        }
        for c in s.chunks_mut(8) {
            // No RDRAND (never on the CPUs we run on): the counter, so two calls still differ.
            let v = unsafe { rd() }.unwrap_or_else(|| unsafe { eng_now() });
            c.copy_from_slice(&v.to_le_bytes());
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    s[..8].copy_from_slice(&unsafe { eng_now() }.to_le_bytes());
    s
}

/// A job of the guardian's waits (taken off the ring already, or still on it).
fn guardian_waiting() -> bool {
    let Some(g) = glink() else { return false };
    !g.pending.is_empty() || (!g.broken && matches!(g.rx.peek(), Ok(Some(_))))
}

/// Finished with message `h`: free its room in the ring (and wake the broker if it waits for room).
fn done(h: &MsgHdr) {
    let l = link();
    if l.synthetic {
        l.synthetic = false;
        return;
    }
    if l.replay.take().is_some() {
        return;
    }
    if l.rx.consume(h) {
        unsafe { eng_broker_notify() };
    }
}

/// Private copy of the payload of `h` from `off` to its end.
fn payload_from(h: &MsgHdr, off: usize) -> Vec<u8> {
    let mut v = vec![0u8; (h.len as usize).saturating_sub(off)];
    if !unsafe { payload_raw(h, off, v.as_mut_ptr(), v.len()) } {
        v.clear();
    }
    v
}

fn payload_hash(h: &MsgHdr, off: usize) -> [u8; 32] {
    let mut x = [0u8; 32];
    unsafe { payload_raw(h, off, x.as_mut_ptr(), 32) };
    x
}

/// The payload bytes `off..off + n` of the message `handle` is on: from the ring, or from the boot
/// pack while it is replayed.
///
/// # Safety
/// `dst` is valid for `n` bytes of writes.
unsafe fn payload_raw(h: &MsgHdr, off: usize, dst: *mut u8, n: usize) -> bool {
    let l = link();
    if let Some(p) = l.replay {
        let Some(src) = off.checked_add(n).and_then(|e| p.get(off..e)) else { return false };
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n) };
        return true;
    }
    unsafe { l.rx.payload_raw(h, off, dst, n) }
}

/// Queue one message for the broker, waiting for room if the ring is full.
fn send(hdr: MsgHdr, payload: &[u8]) {
    let l = link();
    if l.replaying {
        return;
    }
    loop {
        // After a restart of the broker nothing of the old session is sent: it is over.
        if revive(l) || l.lost || l.broken {
            return;
        }
        match l.tx.put(&hdr, &[payload]) {
            Ok(true) => break,
            Ok(false) => unsafe { eng_broker_wait() },
            Err(RingError::TooBig) => return, // cannot happen: frames are bounded by [`HOST_CALL_FRAME_MAX`]
            Err(RingError::PeerBroken) => l.broken = true,
        }
    }
    unsafe { eng_broker_notify() };
}

/// Data bytes of each broker ring (`BK_RING_CAP` in engine.c and broker.c, gen_system.py).
const BK_RING_CAP: usize = 2 << 20;
/// `env.TIMERS` of one invocation on the gateway's path ([`Manager::timers_broker`]): the answers
/// started (`FetchStart`) and not collected yet, at most the plan's requests at once; the calls so
/// far, at most its subrequests (`fetch::PLAN_VAR` of the deploy's policy, else Free's).
struct GwTimers {
    bound: BTreeMap<u32, (spark_proto::RespHead, Vec<u8>)>,
    calls: u32,
    sub_max: u32,
    par_max: usize,
    /// `env.TIMERS` changes it may still make ([`timers::CHANGES_MAX`])
    changes: u32,
}

impl GwTimers {
    fn of(d: Option<&Deploy>) -> GwTimers {
        let plan = d.and_then(|d| d.edge.as_ref()).and_then(|p| p.env.iter().find(|(k, _)| k == fetch::PLAN_VAR)).and_then(|(_, v)| fetch::plan_limits(v));
        let (sub_max, par_max) = plan.unwrap_or((fetch::SUBREQUESTS_MAX, fetch::PARALLEL_MAX));
        GwTimers { bound: BTreeMap::new(), calls: 0, sub_max, par_max, changes: timers::CHANGES_MAX }
    }
}

/// The largest frame the manager writes to the broker: a cell's `HostCall` gathered up to
/// `CALL_MSG_MAX` ([`call_bound`]) with its frame around it (length, invocation id, tags, call
/// id). It goes as one ring message, so it must fit the ring with its header.
const HOST_CALL_FRAME_MAX: usize = spark_bmsg::CALL_MSG_MAX + 64;
const _: () = assert!(spark_bmsg::MSG_HDR + HOST_CALL_FRAME_MAX <= BK_RING_CAP);

/// One `spark-proto` frame for the gateway, encoded here (the trusted side).
fn write_frame(id: u64, f: &Frame) {
    if link().replaying {
        // the boot pack has no gateway to answer: what went wrong goes to the log
        let e = match f {
            Frame::ArtifactStored { error: Some(e), .. } => Some(("artifact", e)),
            Frame::Deployed { deploy, error: Some(e) } => {
                log(&alloc::format!("cellmgr: demo pack: deploy {deploy}: "));
                Some(("deploy", e))
            }
            _ => None,
        };
        if let Some((what, e)) = e {
            link().replay_refused += 1;
            log(&alloc::format!("cellmgr: demo pack: {what} refused: {}\n", alloc::string::String::from_utf8_lossy(e)));
        }
        return;
    }
    let bytes = encode(id, f);
    send(MsgHdr::new(spark_bmsg::K_FRAME, bytes.len()), &bytes);
}

/// One frame of invocation `id` to where its answer goes. The guardian takes only what it acts on
/// (`Error`, `Response`, `Done`; `inv` = the job id in the header too): the gateway's bookkeeping
/// frames (`Trace`, `CellInfo`, `Log`, `HostCall`) are not sent to it.
fn reply_frame(to: Reply, id: u64, f: &Frame) {
    match to {
        Reply::Broker => write_frame(id, f),
        Reply::Guardian => {
            if matches!(f, Frame::Error { .. } | Frame::Response { .. } | Frame::Done { .. }) {
                let bytes = encode(id, f);
                let mut h = MsgHdr::new(spark_bmsg::K_FRAME, bytes.len());
                h.inv = id;
                gsend(h, &bytes);
            }
        }
    }
}

// ---------------------------------------------------------------- mailbox codec (engine.c shares the page)
const BUF_OFF: usize = 64;
const MAILBOX_BYTES: usize = 1 << 20;
const BUF_MAX: usize = MAILBOX_BYTES - BUF_OFF;
const _: () = assert!(BUF_MAX == spark_bmsg::CELL_MSG_MAX);
const CELL_IN: u64 = 1;
const CELL_OUT: u64 = 2;

/// Must match `struct cell_ctrl` (include/spark_cell_abi.h).
#[repr(C)]
struct Ctrl {
    seq: u64,
    status: u64,
    len: u64,
    flags: u64,
    cpu_us: u64,
    ticks: u64,
    rsv: u64,
    epoch: u64,
}

/// How a step can fail: the kernel or the engine stopped the cell (fault, CPU backstop, memory
/// quota; it is already destroyed), or the cell answered with something that is not a well-formed
/// `CellOut` (a protocol violation: the manager stops the cell itself).
enum StepErr {
    Killed,
    Protocol,
}

/// How cell `k` ended mid-invocation (`why`; `mem_mb`: its deploy's per-cell memory): the outcome
/// and the line for the gateway.
fn death_of(k: i32, why: StepErr, mem_mb: u64) -> (Outcome, alloc::string::String) {
    let (cpu, guest) = unsafe { (eng_cell_cpu_us(k), eng_cell_guest_cpu_us(k)) };
    let mut addr = 0u64;
    match why {
        StepErr::Protocol => (Outcome::Trap, alloc::string::String::from("cell sent a malformed message; the cell was stopped")),
        StepErr::Killed => match unsafe { eng_cell_death(k, &mut addr) } {
            DEATH_CPU => (Outcome::CpuLimit, alloc::format!("cell stopped by the kernel CPU backstop after {guest} us of guest CPU ({cpu} us in all)")),
            DEATH_VM_DATA => (Outcome::Trap, alloc::format!("cell stopped by the kernel: memory access fault at {addr:#x}")),
            DEATH_VM_IFETCH => (Outcome::Trap, alloc::format!("cell stopped by the kernel: instruction fetch fault at {addr:#x}")),
            DEATH_MEMLIMIT => (Outcome::Oom, alloc::format!("cell stopped at its memory limit ({mem_mb} MiB)")),
            DEATH_NOMEM => (Outcome::Unavailable, alloc::string::String::from("the machine ran out of memory for cells")),
            DEATH_WALL => (Outcome::WallLimit, alloc::string::String::from("cell went silent past the request's wall time; it was stopped")),
            _ => (Outcome::Trap, alloc::string::String::from("cell stopped by the kernel: fault")),
        },
    }
}

/// Write a `CellIn` into cell `k`'s mailbox, run the cell, read back its `CellOut`. The mailbox is
/// writable by the cell at any time: `status` and `len` are read once, bounded, then decoded.
fn step(k: i32, msg: &CellIn) -> Result<CellOut, StepErr> {
    let Ok(bytes) = postcard::to_allocvec(msg) else { return Err(StepErr::Protocol) };
    step_raw(k, &bytes)
}

/// The largest host call each cell may send in parts in its current invocation, by slot
/// ([`set_call_bound`]); 0: none — a call that does not fit the mailbox is `TooLarge`.
static CALL_BOUND: SyncCell<[usize; MAX_CELLS as usize]> = SyncCell(UnsafeCell::new([0; MAX_CELLS as usize]));

/// Room for the call around a KV value (namespace, key, options, the encoding) when the plan's
/// value limit becomes the bound of a host call in parts.
const CALL_AROUND_VALUE: usize = 64 << 10;

/// Before an invocation starts in cell `k`: the largest host call it may send in parts (a `KvPut`
/// of a value larger than the mailbox, docs/KV_LARGE_VALUES.md "step 3"). From the account's plan
/// (`value_max`: its KV value limit as the gateway granted it; none: no call in parts), never
/// over what the guardian's ring takes. The bound is applied to the first part, before a byte of
/// the call is kept: Free's 64 KiB means no call in parts at all.
fn set_call_bound(k: i32, value_max: Option<u64>) {
    let bound = value_max.map_or(0, |v| (v as usize).saturating_add(CALL_AROUND_VALUE).min(spark_bmsg::CALL_MSG_MAX));
    if let Some(b) = unsafe { (*CALL_BOUND.0.get()).get_mut(k as usize) } {
        *b = if bound > BUF_MAX { bound } else { 0 };
    }
}

/// The body the app's plan takes at the entry: the policy's `__UNO_BODY_MAX` (none: the node's
/// bound, `EDGE_BODY_MAX`).
/// The node's services an app's cell may call from an edge request, by its policy's
/// `__UNO_NODE` (`kv,timers,space,uno,ai`; empty: none). The public demo's pack sets it (audit 4.12
/// P0-1: a guest's `fetch("http://kv.uno.invalid/…")` or `timers.uno.invalid` in account 1 reached
/// the Keeper and the node's timers past `SPARK_FETCH=0`, which only keeps the fetch PD out).
/// No such variable: on a node without a gateway (`gatewayless`: its apps come from the image's
/// boot pack, pack.rs) none of them — an app the pack forgot to name gets nothing;
/// on a gateway's node all of them, as before — a gateway's policy never sets it.
fn node_allows(pol: Option<&EdgePolicy>, svc: &[u8], gatewayless: bool) -> bool {
    match pol.and_then(|p| p.env.iter().find(|(k, _)| k == b"__UNO_NODE")) {
        None => !gatewayless,
        Some((_, v)) => v.split(|&b| b == b',').any(|x| x.trim_ascii() == svc),
    }
}

fn edge_body_max(pol: &EdgePolicy) -> usize {
    pol.env.iter().find(|(k, _)| k == b"__UNO_BODY_MAX").and_then(|(_, v)| core::str::from_utf8(v).ok()?.parse::<usize>().ok()).unwrap_or(spark_bmsg::EDGE_BODY_MAX)
}

/// The JSON body of a cell's `env.KV.batch` at most for a plan whose values go up to
/// `value_max`: one such value in base64 with 64 KiB around it — the gateway's batch bound
/// (uno-guardian-link `parts::request_bound`), never over [`spark_bmsg::KV_BATCH_BODY_MAX`].
fn kv_batch_body_max(value_max: u64) -> usize {
    (value_max as usize).min(1 << 20).div_ceil(3).saturating_mul(4).saturating_add(CALL_AROUND_VALUE).min(spark_bmsg::KV_BATCH_BODY_MAX)
}

/// Room for a `fetch`'s head and the call's encoding around a batch's body ([`kv_batch_body_max`]).
const CALL_AROUND_BATCH: usize = 4 << 10;

/// [`set_call_bound`] for a request from the edge: the cell's `env.KV.batch` (its `fetch` to
/// [`KV_BATCH_HOST`], JSON with `value_b64`) goes to the guardian in parts too (GAPS D1b), so
/// the bound is the larger of a `KvPut` and that batch — at most what the guardian's port
/// gathers ([`spark_bmsg::GUARDIAN_CALL_MAX`]). Another call over [`spark_bmsg::CALL_MSG_MAX`]
/// is `TooLarge` where it goes (`kv_local`, `space_local`; a node's fetch is far below).
/// Free's 64 KiB still keeps every call to one message.
fn set_edge_call_bound(k: i32, value_max: Option<u64>) {
    let bound = value_max.map_or(0, |v| {
        let put = (v as usize).saturating_add(CALL_AROUND_VALUE).min(spark_bmsg::CALL_MSG_MAX);
        put.max(kv_batch_body_max(v) + CALL_AROUND_BATCH).min(spark_bmsg::GUARDIAN_CALL_MAX)
    });
    if let Some(b) = unsafe { (*CALL_BOUND.0.get()).get_mut(k as usize) } {
        *b = if bound > BUF_MAX { bound } else { 0 };
    }
}

fn call_bound(k: i32) -> usize {
    unsafe { (*CALL_BOUND.0.get()).get(k as usize).copied().unwrap_or(0) }
}

/// [`step`] with the message already encoded: the broker's `INVOKE` and `RESULT` payloads go to
/// the cell as they came, unparsed here.
///
/// A message larger than the mailbox goes to the cell in parts (an answer to `KvGet` of 1 MiB: the
/// cell gathers it in its own heap), and so does the cell's (a `KvPut`): `spark_proto::mbox`. A
/// host call in parts is gathered here, on the manager's heap, one at a time (this function does
/// not return in between) and at most [`call_bound`]; over it the cell gets `TooLarge` on its
/// first part and goes on. Any other message in parts (a `Done` with a response larger than the
/// mailbox) is refused the same way unless `relay`: then its first part is returned as it is, and
/// the caller passes the message on part by part ([`mbox_once`] with `mbox::MORE`).
fn step_parts(k: i32, bytes: &[u8], relay: bool) -> Result<CellOut, StepErr> {
    let first = mbox::mgr_send(bytes, BUF_MAX, spark_proto::cell::PART_IN_MAX, &mut |b: &[u8]| mbox_once(k, b))?;
    gather_out(k, first, relay)
}

/// The cell's answer `first` as a whole message ([`step_parts`]): gathered if it came in parts.
fn gather_out(k: i32, first: CellOut, relay: bool) -> Result<CellOut, StepErr> {
    if !matches!(first, CellOut::Part { .. } | CellOut::More) {
        return Ok(first);
    }
    // GAPS S4, a request from the entry: a fetch whose body is over the mailbox goes on to the
    // fetch PD part by part, and the cell asks for an answer's next piece — both for
    // [`Manager::edge_drive`] (it refuses what is not the next step of either)
    if relay {
        match &first {
            CellOut::More => return Ok(first),
            CellOut::Part { offset, .. } if *offset != 0 => return Ok(first),
            CellOut::Part { data, .. } if data.first() == Some(&mbox::TAG_HOST_CALL) && fetch::up_relayed(data, &[timers::HOST, uno_machine_rules::HOST, KV_BATCH_HOST]) => return Ok(first),
            _ => {}
        }
    }
    let mut once = |b: &[u8]| mbox_once(k, b);
    let bound = call_bound(k);
    let take = |kind: u8| match kind {
        mbox::TAG_HOST_CALL => Take::Upto(bound),
        mbox::TAG_DONE if relay => Take::Relay,
        _ => Take::Upto(0),
    };
    mbox::mgr_gather(first, &take, &result_err(ErrCode::TooLarge), &mut once).map_err(|e| match e {
        mbox::Fail::Io(e) => e,
        mbox::Fail::Protocol => StepErr::Protocol,
    })
}

fn step_raw(k: i32, bytes: &[u8]) -> Result<CellOut, StepErr> {
    step_parts(k, bytes, false)
}

/// [`step_raw`] for a request from the entry: a `Done` larger than the mailbox comes back as its
/// first part, for [`Manager::edge_drive`] to pass on to the entry as it arrives.
fn step_edge(k: i32, bytes: &[u8]) -> Result<CellOut, StepErr> {
    step_parts(k, bytes, true)
}

/// `CellIn::Continue` encoded: also the manager's "no" to a message in parts that is not a host call.
const CONTINUE: [u8; 1] = [2];

/// One exchange over cell `k`'s mailbox: write an encoded `CellIn` that fits it, run the cell,
/// read back its `CellOut`.
fn mbox_once(k: i32, bytes: &[u8]) -> Result<CellOut, StepErr> {
    if bytes.len() > BUF_MAX {
        return Err(StepErr::Protocol);
    }
    // The mailbox is on demand like the rest of the cell's memory: map what this message needs.
    if unsafe { eng_mbox_ensure(k, (BUF_OFF + bytes.len()) as u64) } != 0 {
        return Err(StepErr::Killed);
    }
    let mbox = unsafe { eng_mailbox(k) };
    if mbox.is_null() {
        return Err(StepErr::Killed);
    }
    unsafe {
        let ctrl = &mut *(mbox as *mut Ctrl);
        ptr::copy_nonoverlapping(bytes.as_ptr(), mbox.add(BUF_OFF), bytes.len());
        ctrl.len = bytes.len() as u64;
        ctrl.status = CELL_IN;
        ctrl.seq += 1;
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    if unsafe { eng_cell_run(k) } != 0 {
        return Err(StepErr::Killed);
    }
    // Copy out first (one read of each field), then decode our private copy.
    let (status, len) = unsafe {
        let ctrl = mbox as *const Ctrl;
        (ptr::read_volatile(&(*ctrl).status), ptr::read_volatile(&(*ctrl).len) as usize)
    };
    if status != CELL_OUT || len > BUF_MAX {
        return Err(StepErr::Protocol);
    }
    if unsafe { eng_mbox_ensure(k, (BUF_OFF + len) as u64) } != 0 {
        return Err(StepErr::Killed);
    }
    let mut copy = vec![0u8; len];
    unsafe { ptr::copy_nonoverlapping(mbox.add(BUF_OFF), copy.as_mut_ptr(), len) };
    postcard::from_bytes(&copy).map_err(|_| StepErr::Protocol)
}

// ---------------------------------------------------------------- warm cells and their eviction
/// Which slot holds a warm cell of which deploy (one invocation at a time per cell; a deploy may
/// have several cells when its requests from the edge wait for their fetches, [`EdgeCall`]), when
/// it last served a request and how long it may sit idle — and the policy that picks
/// the one to evict (`spark_proto::evict`, docs/EVICTION.md). Times are the engine's counter.
///
/// A static, not a field of [`Manager`]: the engine calls [`spark_reclaim`] from inside
/// `eng_cell_create` and `eng_cell_run`, while a method of the manager is running. Nothing here
/// keeps a reference to it across a call into the engine.
static WARM: SyncCell<evict::Table<{ MAX_CELLS as usize }>> = SyncCell(UnsafeCell::new(evict::Table::new()));

fn warm() -> &'static mut evict::Table<{ MAX_CELLS as usize }> {
    // One thread.
    unsafe { &mut *WARM.0.get() }
}

/// The engine stops cells on its own too (a fault, the CPU backstop, the wall clock — also of a
/// cell that is not the one being run), and a freed slot is given to the next cell: an entry
/// counts only while its slot still holds the very cell it was made for.
fn warm_prune() {
    warm().retain(|k, w| unsafe { eng_cell_live(k as i32) && eng_cell_serial(k as i32) == w.serial });
}

/// A live warm cell of `deploy` free for a request now (not in the middle of one).
fn warm_cell(deploy: u64) -> Option<i32> {
    warm_prune();
    warm().free_of(deploy).map(|k| k as i32)
}

/// Evict cell `k`: its memory is revoked and goes back to the pool (the kernel zeroes a block
/// before its next use, the engine reads it back). The deploy stays; its next request is cold.
fn evict_cell(k: usize, why: Why) {
    if warm().evicted(k, why).is_some() {
        unsafe { eng_cell_destroy(k as i32) };
    }
}

/// Evict every cell whose idle time has run out; the counter value at which the next one will.
fn idle_sweep() -> u64 {
    warm_prune();
    let now = unsafe { eng_now() };
    while let Some(k) = warm().expired(now) {
        evict_cell(k, Why::Idle);
    }
    warm().deadline().unwrap_or(u64::MAX)
}

/// engine.c, when the pool has no block for cell `for_cell` (or, `for_cell` < 0, no slot for a new
/// cell): evict one idle warm cell by the policy. 1 if one went, 0 if there is none to take.
#[unsafe(no_mangle)]
pub extern "C" fn spark_reclaim(for_cell: i32) -> i32 {
    warm_prune();
    match warm().victim(usize::try_from(for_cell).ok()) {
        Some(k) => {
            evict_cell(k, Why::Pressure);
            1
        }
        None => 0,
    }
}

/// What one request's log holds of the entry's log room (`EDGE_LOG_BYTES`).
fn edge_log_size(l: &spark_proto::EdgeLog) -> usize {
    64 + l.method.len() + l.path.len() + l.trap.as_ref().map_or(0, |t| t.len()) + l.lines.iter().map(|(_, t)| t.len() + 8).sum::<usize>()
}

// ---------------------------------------------------------------- deploy registry + staging
struct Deploy {
    code_region: i32,
    bundle_region: i32,
    /// Everything one cell of this deploy may hold (the engine's hard quota; its heap window is
    /// sized inside it). From the gateway: the tariff's `mem_mb` plus the runtime's reserve.
    mem_bytes: u64,
    /// How long its warm cell may sit without a request, in counter ticks (`evict::NEVER`:
    /// "Always on"). From the gateway with the deploy; until it is set, no cell is kept warm.
    idle: u64,
    /// The code is a component (its head is a postcard `ReqHead`, else JSON): from the manifest.
    component: bool,
    /// The identity the signed manifest was verified for (`K_DEPLOY_SIGNED`: tenant `b`, the app
    /// name in the payload): what the manager vouches on the local space route (DATA_LINK §5.2
    /// (6b), `x-uno-account` / `x-uno-app`). Zero / empty until set: no local call goes out.
    tenant: u64,
    app: Vec<u8>,
    /// The SHA-256 of the signed manifest it was made under: with the account, the name and the
    /// memory, what the deploy is — a reconciliation keeps a deploy named again with all four
    /// equal (docs/CONTROL_CHANNEL.md §7).
    sig: [u8; 32],
    /// How requests from the edge run on it; none yet: it is not served there.
    edge: Option<EdgePolicy>,
}

/// An artifact being received: chunks are copied straight into its frames (no buffering).
struct Stage {
    hash: [u8; 32],
    kind: ArtifactKind,
    len: u64,
    got: u64,
    region: i32,
    /// SHA-256 of the bytes staged so far, fed chunk by chunk from the staged copy (see
    /// `stage_chunk`); finished in `stage_finish`.
    hasher: sha2::Sha256,
    /// Time spent hashing, summed over the chunks (us).
    hash_us: u64,
}

/// The engine's per-cell quota is in 64 KiB blocks; a deploy asking for less than a cell's bare
/// minimum or more than its windows can hold is refused at deploy.
const MEM_MIN: u64 = 1 << 20;
const MEM_MAX: u64 = 900 << 20;
/// Deploys held at once. Every deploy under a new number is an entry of the table until it is
/// removed or the session ends, and the numbers are the gateway's: without a ceiling the table
/// could be grown until this heap was gone (docs/FUZZING.md, finding 15). 4096 entries of 24 bytes
/// are about a third of a megabyte of the 32 MiB heap. One more is refused at deploy.
const MAX_DEPLOYS: usize = 4096;

struct Manager {
    artifacts: BTreeMap<[u8; 32], (i32, ArtifactKind)>, // hash -> (region id, kind)
    /// Which stored artifact goes when a new one does not fit (docs/SHARED_RUNTIME.md §5): the
    /// least recently used one that no deploy references, whose region holds enough frames.
    lru: store::Lru,
    deploys: Deploys<Deploy, MAX_DEPLOYS>,
    staging: Option<Stage>,
    /// An upload already answered (refused, or the artifact is here already): its remaining chunks
    /// are dropped silently, so the gateway gets exactly one `ArtifactStored` per artifact and the
    /// stream stays in step.
    rejected: Option<[u8; 32]>,
    /// Signature checks of artifacts and deploys (`sign.rs`).
    sign: sign::Signing,
    /// App name (as the signed manifest names it) → the deploy that serves it to the edge. One
    /// name per deploy; the latest deploy of a name has it.
    routes: BTreeMap<Vec<u8>, u64>,
    edge_requests: u64,
    edge_no_app: u64,
    /// The apps the gateway is bringing back after this boot (docs/CONTROL_CHANNEL.md §12): a
    /// miss of one at the entry is 503 with `Retry-After`, not 404.
    coming: spark_proto::coming::Coming,
    edge_bad: u64,
    edge_off: u64,
    /// The edge's TLS identity (docs/EDGE_CELLS.md, certificate): its key's certificate request
    /// (`K_EDGE_CSR`, empty until it comes) for the gateway; the last chain passed on to the edge
    /// (number, first 8 bytes of the SHA-256 of its leaf) and what became of the chains.
    edge_csr: Vec<u8>,
    edge_cert_sent: (u64, u64),
    edge_cert: CertCount,
    /// The gateway's grants per account (`K_EDGE_GRANT`) and what the entry served per deploy
    /// (`Frame::EdgeUsage`) since the gateway last asked.
    grants: BTreeMap<u64, Grant>,
    edge_use: BTreeMap<u64, spark_proto::EdgeUse>,
    /// GAPS D1: the accounts' KV at the entry (`K_EDGE_KV`), and what the entry's requests used of it
    kv_grants: BTreeMap<u64, KvGrant>,
    kv_use: BTreeMap<u64, spark_proto::EdgeKvUse>,
    /// The apps' log of the entry's requests, handed over with the usage; its text bytes, and how
    /// many were dropped for room since the gateway last asked.
    edge_logs: VecDeque<spark_proto::EdgeLog>,
    edge_log_bytes: usize,
    edge_logs_dropped: u64,
    /// The entry's requests whose cell waits for its fetch ([`EdgeCall`]), and those that wait
    /// for a cell of their deploy; how that went.
    parked: Vec<EdgeCall>,
    queue: VecDeque<EdgeReq>,
    ea: EdgeAsync,
    /// The apps' timers (`env.TIMERS`, docs/TIMERS_NODE.md), kept in the guardian's journal.
    timers: timers::Timers,
    /// `env.UNO` of the entry's cells (docs/AI_NODE.md): runs a minute, one-off machines to delete.
    machines: machines::Machines,
    /// What a new session does to what is held (docs/CONTROL_CHANNEL.md §7): nothing, until its
    /// gateway's first frame says whether it reconciles.
    sync: spark_proto::sync::Sync,
    /// What the node says by itself and its policy for accounts without a gateway's grant
    /// (docs/CONTROL_CHANNEL.md §2.2, §9; `node.rs`).
    node: node::Node,
}

/// One account at the entry: a token bucket of `rate` requests a second (bursts up to
/// `EDGE_BURST` × `rate`; tokens counted in millionths) and the calls left of the gateway's lease.
struct Grant {
    rate: u64,
    tokens: u64,
    at: u64,
    calls_left: u64,
    /// When the gateway granted that batch, and the node's own renewals of it (§9, `node.rs`).
    lease: spark_proto::report::Lease,
}

impl Grant {
    /// Take one request now (`eng_now` ticks, `freq` a second). `false`: the bucket is empty.
    fn take(&mut self, now: u64, freq: u64) -> bool {
        let cap = self.rate * spark_bmsg::EDGE_BURST * 1_000_000;
        let add = (now.saturating_sub(self.at) as u128 * self.rate as u128 * 1_000_000 / freq.max(1) as u128).min(cap as u128) as u64;
        self.tokens = (self.tokens + add).min(cap);
        self.at = now;
        if self.tokens < 1_000_000 {
            return false;
        }
        self.tokens -= 1_000_000;
        true
    }
}

#[derive(Default)]
struct CertCount {
    installed: u64,
    refused: u64,
    /// the leaf in use (`edge_cert_sent.1` of the last chain the edge took); 0: none yet
    leaf: u64,
}

/// Edge calls under way at once (running or parked on their fetch): each holds a cell. Past it a
/// request waits in the queue.
const EDGE_CALLS_MAX: usize = 32;
/// Cells of one deploy busy with the entry's requests at once (its warm cell, then cold ones while
/// those wait for their fetch). Past it the deploy's next request waits for one of them.
const EDGE_CELLS_PER_DEPLOY: usize = 4;
/// Requests waiting for a cell; one more is answered `Unavailable` (503) at once.
const EDGE_QUEUE_MAX: usize = 64;
/// How long a request waits for a cell before it is answered `Unavailable`.
const EDGE_QUEUE_MS: u64 = 10_000;
/// While calls are parked the main loop looks into the fetch ring at least this often, the fetch
/// PD's notification or not (`fetch.rs` `RECHECK_MS`).
const EDGE_RECHECK_MS: u64 = 100;

/// A request for an app from the entry (or a call of the app by its timer), ready for its cell.
struct EdgeReq {
    inv: u64,
    deploy: u64,
    tenant: u64,
    component: bool,
    /// A call of the app by its timer (docs/TIMERS_NODE.md), served as one from the entry but
    /// nobody's to answer: its end goes to the timers' book.
    timer: Option<uno_timers::Due>,
    cpu_us: u64,
    wall_us: u64,
    /// the `CellIn::Invoke` for the cell (taken when it starts); of a request that comes in parts
    /// ([`BodyIn`]): its start — everything before the body and the body's first bytes
    invoke: Vec<u8>,
    /// the request comes from the entry in parts: where its transfer stands
    more: Option<BodyIn>,
    /// for the app's log
    at_ns: u64,
    method: alloc::string::String,
    path: alloc::string::String,
    /// when it came (`eng_now`): a queued one waits [`EDGE_QUEUE_MS`] at most
    t_rx: u64,
}

/// A request whose body comes from the entry in parts (docs/KV_LARGE_VALUES.md "step 3", GAPS
/// S3b): the manager keeps none of it — each part goes on to the cell as a part of its `Invoke`,
/// and the entry is asked for the next (`K_MORE`) when the cell has taken it.
#[derive(Clone, Copy)]
struct BodyIn {
    /// the cell's message: bytes in all, bytes the cell has
    cell_total: u32,
    cell_off: u32,
    /// the entry's transfer (`K_PART` `b`, and the offset its next part must have)
    edge_total: u64,
    edge_off: u64,
    /// the `K_MORE` for the next part found no room in the edge's ring yet
    ask: bool,
}

/// An answer on its way from the cell to the entry in parts: the cell's `Done` is passed on as it
/// arrives — its head and body as the parts of a `K_EDGE_DONE`, the few bytes after the body
/// dropped. One part of it is in the edge's ring at most; the cell is asked for the next when the
/// entry has taken that one (`K_MORE`).
struct BodyOut {
    /// the cell's message: bytes in all, bytes received, where the body ends in it
    total: u32,
    got: u32,
    body_end: u32,
    /// the entry's transfer: bytes in all, bytes handed over (or held)
    edge_total: u64,
    edge_off: u64,
    /// a part the edge's ring had no room for yet
    held: Option<(MsgHdr, Vec<u8>)>,
    /// for the usage and the log, when it is over
    cpu_us: u64,
    status: u16,
}

enum Xfer {
    In(BodyIn),
    Out(BodyOut),
}

/// One request from the entry in its cell, between two steps of the cell: everything that was the
/// stack of the old one-call-at-a-time loop. While its host call waits for the fetch PD it is
/// parked here ([`Manager::parked`]) and the manager serves others; the cell is held (no victim,
/// never handed to another request) until the call ends.
struct EdgeCall {
    r: EdgeReq,
    k: i32,
    /// which cell slot `k` held when the call began (slots are reused)
    serial: u64,
    t_cell: u64,
    fetches: fetch::Call,
    /// KV operations of this request so far (the plan's `kv_ops_per_call`, GAPS D1)
    kv_in_call: u64,
    /// what the app printed, its trap
    lines: Vec<(u8, alloc::string::String)>,
    trap: Option<alloc::string::String>,
    /// what it is parked on
    wait: Option<fetch::Pending>,
    /// or: parked in the middle of a body in parts, until this time (`eng_now`) at most
    xfer: Option<(Xfer, u64)>,
    /// `env.UNO`'s call parked on its request to the Uno API (or its pause): where it is, and
    /// the shape of its answer ([`Manager::edge_woke`])
    uno: Option<(alloc::boxed::Box<machines::Cont>, fetch::Binding)>,
    /// `env.TIMERS` changes this call may still make ([`timers::CHANGES_MAX`])
    timer_changes: u32,
    /// its answer claimed a stream ([`Manager::stream_relay`]): the cell is done and freed, the
    /// stream goes on to the entry as it comes
    relay: Option<Relay>,
    /// the cell went back to its deploy before the call was over (a relayed stream's)
    cell_free: bool,
}

/// A streamed answer (`fetch::STREAM_HEADER`, `env.AI` with `stream: true`) the app's answer
/// claimed, on its way to the entry as it comes (GAPS S5): an open transfer
/// (`spark_bmsg::OpenOut`, `PART_OPEN`) — its head first, then each part of the body when the
/// entry asks for it (at its client's pace), at most `OPEN_PART_MAX`; the stream's source is held
/// back meanwhile (`fetch::relay_take`: a window past what went). What the end takes for the usage.
struct Relay {
    id: u64,
    out: spark_bmsg::OpenOut,
    /// a part that had no room in the entry's ring yet
    held: Option<(MsgHdr, Vec<u8>)>,
    cpu_us: u64,
    cell_us: u64,
    status: u16,
    head_len: u64,
    /// body bytes handed to the entry
    body_sent: u64,
    /// past it the relay ends whatever the entry or the stream say ([`RELAY_GRACE_MS`])
    deadline: u64,
}

/// How much longer than the stream's own time ([`fetch::STREAM_MAX_MS`]) a relay waits for the
/// entry: its client reading the last of it (the entry drops one that reads nothing for its
/// `idle_ms`, 30 s, and says stop; this is the backstop).
const RELAY_GRACE_MS: u64 = 30_000;

/// What the app's answer does with a stream ([`Manager::stream_claim`]).
enum Claim {
    /// its token claimed the call's stream: the head without the token, the stream's number
    Stream(u64, Vec<u8>),
    /// a token not its own (or no stream): the head without it, the answer as it is
    Head(Vec<u8>),
    /// over the account's or the node's streams at once: 429 `streams`, head and body
    Refused(Vec<u8>, Vec<u8>),
}

/// Status and header fields of an app's answer head (the edge's `response_head`): a postcard
/// `RespHead` from a component, JSON `{"status","headers"}` from a core module.
fn head_fields(head: &[u8], component: bool) -> Option<(u16, Vec<(alloc::string::String, alloc::string::String)>)> {
    if component {
        let h: spark_proto::RespHead = spark_proto::head_from_bytes(head)?;
        return Some((if (100..=599).contains(&h.status) { h.status } else { 200 }, h.headers));
    }
    let h: serde_json::Value = serde_json::from_slice(head).ok()?;
    let status = h.get("status").and_then(|s| s.as_u64()).filter(|s| (100..=599).contains(s)).unwrap_or(200) as u16;
    let headers = h.get("headers").and_then(|x| serde_json::from_value::<Vec<(alloc::string::String, alloc::string::String)>>(x.clone()).ok()).unwrap_or_default();
    Some((status, headers))
}

/// An answer head in the app's own shape ([`head_fields`]).
fn head_bytes(status: u16, headers: Vec<(alloc::string::String, alloc::string::String)>, component: bool) -> Vec<u8> {
    let h = spark_proto::RespHead { status, headers };
    if component { spark_proto::head_to_bytes(&h) } else { fetch::v1_resp_head(&h) }
}

impl EdgeCall {
    /// Slot `k` still holds this call's cell.
    fn own_cell(&self) -> bool {
        warm().get(self.k as usize).is_some_and(|w| w.serial == self.serial)
    }

    fn line(&mut self, level: u8, text: alloc::string::String) {
        if self.lines.len() < spark_proto::EDGE_LOG_LINES {
            self.lines.push((level, text));
        }
    }
}

/// The counters of the entry's calls that wait for their fetch (`Stats`).
#[derive(Default)]
struct EdgeAsync {
    /// calls under way (running or parked)
    live: usize,
    parks: u64,
    parked_max: u64,
    resumed: u64,
    /// requests that waited for a cell, the most at once, those answered `Unavailable` after
    /// [`EDGE_QUEUE_MS`] or because the queue was full
    queued: u64,
    queue_max: u64,
    queue_expired: u64,
    queue_full: u64,
    /// cold cells started because the deploy's warm ones were all busy
    extra_cells: u64,
    /// parked calls ended because their deploy went (undeploy, redeploy, a new session)
    dropped: u64,
}

/// How waiting for a host call's result ended.
enum Waited {
    /// The message for the cell (`CellIn::Result`), as the broker built it.
    Result(Vec<u8>),
    /// The gateway cancelled the invocation.
    Cancelled,
    /// The session is gone (the message that says so is still in the ring for the main loop).
    LinkDown,
    /// A job of the guardian's came while a cell waits for its space call (6b): run it now — it
    /// may be the very op the call waits for — then wait on until the deadline (`eng_now` ticks).
    Job(MsgHdr, Vec<u8>, u64),
}

impl Manager {
    fn new() -> Manager {
        Manager { artifacts: BTreeMap::new(), lru: store::Lru::new(), deploys: Deploys::new(), staging: None, rejected: None, sign: sign::Signing::new(), routes: BTreeMap::new(), edge_requests: 0, edge_no_app: 0, coming: spark_proto::coming::Coming::new(), edge_bad: 0, edge_off: 0, edge_csr: Vec::new(), edge_cert_sent: (0, 0), edge_cert: CertCount::default(), grants: BTreeMap::new(), edge_use: BTreeMap::new(), kv_grants: BTreeMap::new(), kv_use: BTreeMap::new(), edge_logs: VecDeque::new(), edge_log_bytes: 0, edge_logs_dropped: 0, parked: Vec::new(), queue: VecDeque::new(), ea: EdgeAsync::default(), timers: timers::Timers::new(), machines: machines::Machines::new(), sync: spark_proto::sync::Sync::new(), node: node::Node::new() }
    }

    fn exec(kind: ArtifactKind) -> i32 {
        if matches!(kind, ArtifactKind::Bundle) { 0 } else { 1 }
    }

    fn stage_abort(&mut self) {
        if let Some(st) = self.staging.take() {
            unsafe { eng_stage_end(st.region, Self::exec(st.kind), 0) };
        }
        self.rejected = None;
    }

    /// The demo's boot pack, if the image has one (pack.rs): each message through [`Manager::handle`]
    /// as the broker would pass it, before anything else is read.
    fn replay_pack(&mut self) {
        let p = pack::bytes();
        if p.is_empty() {
            return;
        }
        let t = unsafe { eng_now() };
        link().replaying = true;
        let (mut n, mut bad) = (0u64, 0u64);
        for r in pack::records(p) {
            match r {
                Ok((h, body)) if h.valid_for_manager() => {
                    link().replay = Some(body);
                    self.handle(h);
                    link().replay = None;
                    n += 1;
                }
                _ => bad += 1,
            }
        }
        link().replaying = false;
        let apps: Vec<alloc::string::String> = self.routes.keys().map(|k| alloc::string::String::from_utf8_lossy(k).into_owned()).collect();
        let refused = link().replay_refused;
        log(&alloc::format!("cellmgr: demo pack: {} MiB, {n} messages ({bad} bad, {refused} refused) in {} ms; apps: {}\n", p.len() >> 20, us_since(t) / 1000, apps.join(" ")));
        if bad == 0 && refused == 0 && !self.routes.is_empty() {
            // the node's watchdog may count this boot as healthy once the edge talks (engine.c wdog_tick); a pack with
            // no app at all is a broken build, not a site: never fed
            unsafe { eng_wdog_pack_ok() };
        }
    }

    fn stage_begin(&mut self, hash: [u8; 32], kind: ArtifactKind, len: u64) -> Option<Vec<u8>> {
        if let Some(st) = self.staging.take() {
            unsafe { eng_stage_end(st.region, Self::exec(st.kind), 0) };
        }
        if len == 0 || len > (512 << 20) {
            return Some(b"artifact size out of range".to_vec());
        }
        let region = loop {
            let region = unsafe { eng_stage_begin(len, Self::exec(kind)) };
            if region >= 0 {
                break region;
            }
            // Full: free an artifact no deploy uses (its frames take this one), and try again.
            if !self.free_one(store::frames(len)) {
                return Some(b"no room to stage the artifact".to_vec());
            }
        };
        self.staging = Some(Stage { hash, kind, len, got: 0, region, hasher: <sha2::Sha256 as sha2::Digest>::new(), hash_us: 0 });
        None
    }

    /// Free the least recently used stored artifact that no deploy references and whose region
    /// holds at least `need` frames. False: there is none.
    fn free_one(&mut self, need: u64) -> bool {
        let used: alloc::collections::BTreeSet<i32> = self.deploys.values().flat_map(|d| [d.code_region, d.bundle_region]).collect();
        let arts = &self.artifacts;
        let Some(victim) = self.lru.victim(need, |h| arts.get(h).is_none_or(|(r, _)| used.contains(r))) else { return false };
        self.lru.remove(&victim);
        let Some((region, _)) = self.artifacts.remove(&victim) else { return true };
        // -1 only if a cell still maps it (a cell belongs to a deploy, which would reference it):
        // then the artifact is just forgotten, its frames stay where they are.
        unsafe { eng_region_free(region) };
        true
    }

    /// Copy one chunk (the payload of `h` after its 32-byte hash) from the ring into the staged
    /// frames, and feed it to the hash from there. Chunks must arrive in order, without gaps or
    /// overlap, and inside the announced length; anything else drops the upload.
    ///
    /// The hash is over the staged copy, never the ring: the staging window is mapped in this PD
    /// only (engine.c MGR_LOAD_WIN; the broker has the ring and nothing else), each byte lands there
    /// exactly once (the next chunk starts where this one ended, nothing can write behind it), and
    /// it is hashed right after it landed. So what is hashed is what is published - the same bytes
    /// the one-pass `Sha256::digest` over the whole window checked before, just a chunk at a time
    /// (~1 ms per 256 KiB chunk on hardware instead of hundreds of ms for the artifact, during
    /// which the broker, below this PD's priority, could not run).
    fn stage_chunk(&mut self, h: &MsgHdr, hash: [u8; 32]) -> Result<bool, &'static [u8]> {
        let Some(st) = self.staging.as_mut() else { return Err(b"chunk without an artifact") };
        let (offset, n) = (h.a, (h.len as u64).saturating_sub(32));
        let end = offset.checked_add(n);
        if st.hash != hash || offset != st.got || end.is_none_or(|e| e > st.len) {
            return Err(b"chunk out of order or outside the artifact");
        }
        if unsafe { eng_stage_ready(end.unwrap_or(u64::MAX)) } != 0 {
            return Err(b"no room to stage the artifact");
        }
        let at = unsafe { eng_stage_buf().add(offset as usize) };
        if !unsafe { payload_raw(h, 32, at, n as usize) } {
            return Err(b"chunk out of order or outside the artifact");
        }
        let staged = unsafe { core::slice::from_raw_parts(at, n as usize) };
        let t = unsafe { eng_now() };
        unsafe { eng_diag_op(OP_RS_HASH, 1) };
        <sha2::Sha256 as sha2::Digest>::update(&mut st.hasher, staged);
        unsafe { eng_diag_op(OP_RS_HASH, 0) };
        st.hash_us += us_since(t);
        st.got += n;
        Ok(st.got == st.len)
    }

    /// All bytes in and hashed: compare, publish read-only (+ execute for code) or drop.
    fn stage_finish(&mut self) -> Option<Vec<u8>> {
        let st = self.staging.take()?;
        use sha2::Digest;
        let got: [u8; 32] = st.hasher.finalize().into();
        self.sign.hashed(st.hash_us, st.len);
        let ok = got == st.hash;
        unsafe { eng_stage_end(st.region, Self::exec(st.kind), ok as i32) };
        if !ok {
            return Some(b"artifact hash mismatch".to_vec());
        }
        self.artifacts.insert(st.hash, (st.region, st.kind));
        self.lru.insert(st.hash, unsafe { eng_region_held(st.region) });
        None
    }

    /// Serve the cell's host calls by forwarding them to the gateway, until the cell is done.
    /// `invoke` is the message for the cell exactly as the broker built it.
    fn pump(&mut self, to: Reply, inv_id: u64, k: i32, invoke: &[u8], mut trace: Trace, t_rx: u64, cpu_limit_us: u64, wall_us: u64) {
        unsafe { eng_cell_begin(k, cpu_limit_us, wall_us) };
        // A host call larger than the mailbox (a `KvPut` of 1 MiB, GAPS D1b) on the gateway's
        // path: gathered here as on the edge's ([`set_call_bound`]), then sent to the gateway as
        // one `HostCall` frame (`write_frame`) — the way a 1 MiB `KvGet` result comes back as one
        // `RESULT` (`spark_bmsg::RESULT_MAX`). No parts on this link: a frame of at most
        // `CALL_MSG_MAX` and its encoding fits the broker's ring whole ([`HOST_CALL_FRAME_MAX`]),
        // the broker streams a `K_FRAME` of any length onto the link, and every gateway, old or
        // new, reads frames up to `spark_proto::MAX_FRAME` (16 MiB) — so no cap in the `Hello`
        // is needed and an old manager (one message a call) still works with a new gateway.
        // The bound: the account's plan as the gateway granted it for the entry (`EdgeKv`, a node
        // with `caps=kv`) — Free's 64 KiB keeps a call to one message, as at the entry; no grant
        // (a gateway that sends none, an account not granted yet): `CALL_MSG_MAX`, and the gateway
        // checks the plan itself when it runs the call (`TooLarge` over its `kv_value_max`).
        // A call over the bound is `TooLarge` on its first part: the gateway never sees it. An
        // op's cell (to the guardian) has no host calls: no bound.
        let gw_bound = match to {
            Reply::Broker => {
                let tenant = warm().get(k as usize).and_then(|w| self.deploys.get(w.deploy)).map_or(0, |d| d.tenant);
                Some(self.kv_grants.get(&tenant).map_or(spark_bmsg::CALL_MSG_MAX as u64, |g| g.value_max))
            }
            Reply::Guardian => None,
        };
        set_call_bound(k, gw_bound);
        trace.dispatch_us = us_since(t_rx);
        let t_cell = unsafe { eng_now() };
        let mut out = step_raw(k, invoke);
        // `env.TIMERS` answers started on the gateway's path (`FetchStart`), until collected
        let mut bound = GwTimers::of(warm().get(k as usize).and_then(|w| self.deploys.get(w.deploy)));
        loop {
            // `env.TIMERS` of a node app is the node's on the gateway's path too (docs/TIMERS_NODE.md):
            // the gateway could not ask the node in the middle of this invocation.
            if to == Reply::Broker {
                if let Ok(CellOut::HostCall { call, .. }) = &out {
                    if let Some(blob) = self.timers_broker(k, call, &mut bound) {
                        trace.hostcalls += 1;
                        out = step_raw(k, &blob);
                        continue;
                    }
                }
            }
            match out {
                Ok(CellOut::HostCall { .. }) if to == Reply::Guardian => {
                    // An op of the data service is a pure function of its input (DATA_LINK.md
                    // §5.2 (6a)): its cell has no host. Forwarded to the broker it would reach the
                    // gateway under a job id nobody there knows, and the guardian would wait for
                    // an answer that never comes.
                    trace.hostcalls += 1;
                    out = step(k, &CellIn::Result { result: Err(spark_proto::ErrCode::Denied) });
                }
                Ok(CellOut::HostCall { call_id, call }) => {
                    let t_hc = unsafe { eng_now() };
                    // A space call stays on the node when the guardian's ring is there (§5.2 (6b)).
                    let mut waited = match space_local(&self.deploys, k, inv_id, call_id, &call) {
                        Some(w) => w,
                        None => {
                            write_frame(inv_id, &Frame::HostCall { call_id, call });
                            self.wait_hostcall_result(inv_id, call_id)
                        }
                    };
                    // The guardian's jobs while this cell waits run in cells of their own (an op's
                    // cell has no host calls: no deeper nesting); this cell stays no victim.
                    while let Waited::Job(h, v, deadline) = waited {
                        self.op_run(h, &v);
                        waited = wait_space_result(inv_id, call_id, deadline);
                    }
                    trace.hostcalls += 1;
                    trace.hostcall_broker_us += us_since(t_hc);
                    out = match waited {
                        Waited::Result(blob) => step_raw(k, &blob),
                        Waited::Cancelled | Waited::Job(..) => step(k, &CellIn::Result { result: Err(spark_proto::ErrCode::Timeout) }),
                        Waited::LinkDown => {
                            // Nobody is left to execute this invocation's host calls or to take
                            // its answer: the cell is destroyed, the next request of this deploy
                            // gets a fresh one. Nothing is written — there is no session.
                            unsafe { eng_cell_kill(k, DEATH_FAULT) };
                            self.forget_cell(k);
                            return;
                        }
                    };
                }
                Ok(CellOut::Log { level, text }) => {
                    reply_frame(to, inv_id, &Frame::Log { level, text });
                    out = step(k, &CellIn::Continue);
                }
                Ok(CellOut::Done { outcome, mut usage, response, error, runtime_init_us, heap_bytes }) => {
                    // The kernel's figures, not the cell's: guest CPU since its start mark (what is
                    // billed and what the tariff limit was checked against), and the whole cell.
                    usage.cpu_us = unsafe { eng_cell_guest_cpu_us(k) };
                    usage.cell_cpu_us = unsafe { eng_cell_cpu_us(k) };
                    trace.in_cell_us = us_since(t_cell);
                    trace.cell_mem_bytes = unsafe { eng_cell_mem(k) };
                    reply_frame(to, inv_id, &Frame::Trace(trace));
                    reply_frame(to, inv_id, &Frame::CellInfo { runtime_init_us, heap_bytes });
                    if let Some(e) = error {
                        reply_frame(to, inv_id, &Frame::Error { text: e.into_bytes() });
                    }
                    if outcome == Outcome::Ok {
                        if let Some((head, body)) = response {
                            reply_frame(to, inv_id, &Frame::Response { head, body });
                        }
                    }
                    reply_frame(to, inv_id, &Frame::Done { outcome, usage });
                    // A runtime that panicked is not reused, whatever it answered.
                    if unsafe { eng_cell_fatal(k) } {
                        self.forget_cell(k);
                        unsafe { eng_cell_kill(k, DEATH_FAULT) };
                    }
                    return;
                }
                Err(why) => {
                    // The cell is gone mid-invocation: stopped by the kernel (fault, CPU backstop)
                    // or by us for a malformed message. Report it to this invocation only; the
                    // transport stays in frame sync and the warm-cell slot is freed.
                    if matches!(why, StepErr::Protocol) {
                        unsafe { eng_cell_kill(k, DEATH_FAULT) };
                    }
                    let (cpu, guest) = unsafe { (eng_cell_cpu_us(k), eng_cell_guest_cpu_us(k)) };
                    let mem = warm().get(k as usize).and_then(|w| self.deploys.get(w.deploy)).map_or(0, |d| d.mem_bytes >> 20);
                    let (outcome, text) = death_of(k, why, mem);
                    reply_frame(to, inv_id, &Frame::Error { text: text.into_bytes() });
                    reply_frame(to, inv_id, &Frame::Done { outcome, usage: Usage { cpu_us: guest, cell_cpu_us: cpu, ..Default::default() } });
                    self.forget_cell(k);
                    return;
                }
                // a part outside a message in parts (`step_raw` gathers those): not the protocol
                Ok(CellOut::Part { .. } | CellOut::More) => out = Err(StepErr::Protocol),
            }
        }
    }

    /// The cell is gone (or going): no deploy may hand it out as warm any more.
    fn forget_cell(&mut self, k: i32) {
        warm().forget(k as usize);
    }

    /// Wait for the answer to host call `call_id` of invocation `inv_id`. Only a `RESULT` with
    /// exactly these two numbers is taken: the invocation id is the one this manager holds for the
    /// running cell, the call id the one that cell named.
    fn wait_hostcall_result(&self, inv_id: u64, call_id: u32) -> Waited {
        loop {
            let h = next_msg();
            match h.kind {
                spark_bmsg::K_RESULT if h.inv == inv_id && h.a == call_id as u64 => {
                    let blob = payload_from(&h, 0);
                    done(&h);
                    return Waited::Result(blob);
                }
                spark_bmsg::K_CANCEL if h.inv == inv_id => {
                    done(&h);
                    return Waited::Cancelled;
                }
                spark_bmsg::K_LINK_DOWN | spark_bmsg::K_SESSION => return Waited::LinkDown,
                _ => done(&h), // anything else is not expected on this synchronous path
            }
        }
    }

    /// Everything a gateway gave this system goes: the deploys and their cells, the entry's
    /// routes, the secrets, the timers' plans. Stored artifacts stay (they are named by their
    /// hash). For a gateway that does not reconcile (its session's first frame is not
    /// `SyncBegin`): it numbers its deploys anew and counts on a system that holds nothing.
    fn forget_everything(&mut self) {
        for (deploy, d) in self.deploys.take_all() {
            self.drop_cells(deploy);
            self.node.removed(deploy, d.tenant, d.app);
        }
        // ... and knows nothing of the node's policy (§9): none, as before it.
        self.node.debt_ms = 0;
        self.routes.clear();
        // The gateway numbers its deploys anew: no deploy may keep another's secrets.
        fetch::forget_all_secrets();
        self.timers.session();
    }

    /// The end of a reconciliation: the deploys its gateway did not name go, as an `Undeploy` of
    /// each would. What the entry served of one of them while no gateway knew its number is
    /// counted for the deploy that has its app now (a new version made in the same
    /// reconciliation, or another the gateway named), if any.
    fn drop_unnamed(&mut self, unnamed: Vec<u64>) {
        let mut gone: Vec<(u64, u64, Vec<u8>)> = Vec::new();
        for deploy in unnamed {
            let Some(old) = self.deploys.remove(deploy) else { continue };
            self.drop_cells(deploy);
            fetch::set_secrets(deploy, &[]);
            if self.routes.get(&old.app) == Some(&deploy) {
                self.routes.remove(&old.app);
                self.timers_sleep(old.tenant, &alloc::string::String::from_utf8_lossy(&old.app));
            }
            self.routes.retain(|_, d| *d != deploy);
            gone.push((deploy, old.tenant, old.app));
        }
        for (deploy, tenant, app) in gone {
            let heir = self.routes.get(&app).copied().filter(|h| self.deploys.get(*h).is_some_and(|d| d.tenant == tenant));
            self.node.removed(deploy, tenant, app);
            let Some(heir) = heir else { continue };
            if let Some(u) = self.edge_use.remove(&deploy) {
                use_of(&mut self.edge_use, heir).absorb(&u);
            }
            if let Some(u) = self.kv_use.remove(&deploy) {
                kv_use_of(&mut self.kv_use, heir).absorb(&u);
            }
            for l in self.edge_logs.iter_mut().filter(|l| l.deploy == deploy) {
                l.deploy = heir;
            }
        }
    }

    /// A new session. Nothing held is touched — the deploys, their cells and the entry go on
    /// serving (docs/CONTROL_CHANNEL.md §7); only an unfinished upload is dropped. What becomes
    /// of what is held is decided by the gateway's first frame ([`Manager::handle`]).
    fn session_start(&mut self, session: u64) {
        self.stage_abort();
        self.sync.session();
        self.node.report.session();
        let mut ack = MsgHdr::new(spark_bmsg::K_SESSION_ACK, 0);
        ack.a = session;
        send(ack, &[]);
        unsafe { eng_screen_quiet() }; // the screen (hardware images) stops here: drawing holds the broker up
        let system: &[u8] = if cfg!(target_arch = "x86_64") {
            b"uno-spark cell system (seL4, x86_64 with our patched kernel)"
        } else {
            b"uno-spark cell system (seL4, aarch64)"
        };
        // `caps=offer`: it answers `ArtifactOffer` (spark_proto::CAP_OFFER).
        // `caps=keep`: a new session does not make it forget (spark_proto::CAP_KEEP): `SyncBegin`, `SyncEnd`.
        // `caps=report`: to a gateway that asks (`SyncBegin`) it says by itself what it is and what
        // its entry served (spark_proto::CAP_REPORT): `NodeState`, `NodeUsage`, `NodeCsr`.
        // `caps=usage-ask`: to a gateway that does not read the reports and asks instead
        // (`NodeUsageAsk`), the report as the answer, kept until `NodeUsageAck` (review 11.11, LOW-8).
        // `caps=debt`: it takes the node's policy for accounts without a grant (`NodePolicy`).
        // `caps=edge`: requests also come from this node's own entry; it takes `EdgePolicy`.
        // `caps=coming`: its entry answers 503 for the apps the gateway is bringing back after a
        // reboot (CONTROL_CHANNEL §12): `EdgeComing`, `EdgeComingAsk`.
        // `caps=seal`: its fetch PD holds the apps' secrets (docs/SECRETS_NODE.md): `EdgeSealKey`, `EdgeSecrets`.
        // `caps=timers`: it keeps and fires its apps' timers (docs/TIMERS_NODE.md): `EdgePlan`,
        // `TimersApi`, `TimersImport` — the guardian holds them, the entry's path runs them.
        let caps: &[u8] = match (edge().is_some(), fetch::stats().is_some_and(|(_, broken)| !broken)) {
            (true, true) => b"; caps=offer caps=keep caps=report caps=usage-ask caps=debt caps=edge caps=coming caps=seal",
            (true, false) => b"; caps=offer caps=keep caps=report caps=usage-ask caps=debt caps=edge caps=coming",
            _ => b"; caps=offer caps=keep",
        };
        // `caps=kv`: the apps' KV at the entry is the guardian's (GAPS D1): `EdgeKv`, `EdgeKvUsage`.
        let timers: &[u8] = if edge().is_some() && glink().is_some_and(|g| !g.broken) { b" caps=timers caps=kv caps=timers-due" } else { b"" };
        write_frame(0, &Frame::Hello { system: [system, sign::label(), caps, timers].concat(), max_cells: MAX_CELLS });
    }

    /// One message from the broker. Its payload is copied (or, for a chunk, staged) and the
    /// message released before anything is done with it. An answer carries the number its request
    /// came with (`h.inv`): in a session with streams the gateway numbers every exchange and the
    /// broker finds the answer's stream by that number (docs/CONTROL_CHANNEL.md §5.6); without
    /// streams the number is 0, as it always was.
    fn handle(&mut self, h: MsgHdr) {
        // The first frame of a session's gateway: not `SyncBegin` — a gateway from before the
        // reconciliation (or one told not to reconcile), which counts on a system that holds
        // nothing. The broker's own words are not the gateway's: a session and its end, and what
        // belongs to an invocation (there is none before a frame of the gateway).
        let own = matches!(h.kind, spark_bmsg::K_SESSION | spark_bmsg::K_LINK_DOWN | spark_bmsg::K_RESULT | spark_bmsg::K_CANCEL);
        if !own && self.sync.first(h.kind == spark_bmsg::K_SYNC_BEGIN) {
            log("manager: this session's gateway does not reconcile: everything held is forgotten, as at the start of a session before\n");
            self.forget_everything();
        }
        match h.kind {
            spark_bmsg::K_SYNC_BEGIN => {
                done(&h);
                self.sync.begin();
                // (its reports go on the stream the node opens: in a session with streams only —
                // there every exchange has a number; on one stream of frames they would fall
                // between a request and its answer)
                self.node_begin(h.a == 1 && h.inv != 0);
                // What is held, for a gateway that has just started and knows none of it. As much
                // as one frame takes (`SYNC_HELD_BYTES`): a gateway that made these deploys names
                // them by its own table and needs no list.
                let mut held = Vec::new();
                let mut room = spark_proto::SYNC_HELD_BYTES;
                for (deploy, d) in self.deploys.iter() {
                    let n = spark_proto::SYNC_DEPLOY_BYTES + d.app.len();
                    if n > room {
                        break;
                    }
                    room -= n;
                    held.push(spark_proto::SyncDeploy { deploy, tenant: d.tenant, app: d.app.clone(), sig: d.sig, mem_bytes: d.mem_bytes });
                }
                write_frame(h.inv, &Frame::SyncHeld { held });
            }
            spark_bmsg::K_SYNC_END => {
                done(&h);
                let held: Vec<u64> = self.deploys.iter().map(|(deploy, _)| deploy).collect();
                let (kept, added, dropped) = match self.sync.end(held.into_iter()) {
                    Some((unnamed, counts)) => {
                        self.drop_unnamed(unnamed);
                        counts
                    }
                    None => (0, 0, 0),
                };
                write_frame(h.inv, &Frame::SyncDone { kept, added, dropped });
            }
            spark_bmsg::K_SESSION => {
                done(&h);
                self.session_start(h.a);
            }
            spark_bmsg::K_LINK_DOWN => {
                done(&h);
                self.stage_abort();
                self.node.report.session();
            }
            spark_bmsg::K_NODE_USAGE_ACK => {
                done(&h);
                self.node.report.ack(h.a);
            }
            spark_bmsg::K_NODE_POLICY => {
                done(&h);
                self.node_policy(h.a);
            }
            spark_bmsg::K_EDGE_COMING => {
                let p = payload_from(&h, 0);
                done(&h);
                let mut names = Vec::new();
                let mut rest = &p[..];
                while let Some((&n, tail)) = rest.split_first() {
                    let Some((name, tail)) = tail.split_at_checked(n as usize) else { break };
                    names.push(name);
                    rest = tail;
                }
                self.coming.told(h.a & 1 != 0, h.a & 2 != 0, names.into_iter());
            }
            spark_bmsg::K_EDGE_COMING_ASK => {
                done(&h);
                let asked = self.coming.take_asked();
                let room = MAX_DEPLOYS.saturating_sub(self.deploys.len()) as u32;
                write_frame(h.inv, &Frame::EdgeComingReply { asked, coming: self.coming.len() as u32, room });
            }
            spark_bmsg::K_ARTIFACT => {
                let hash = payload_hash(&h, 0);
                let signed = payload_from(&h, 32);
                done(&h);
                let offer = h.c == 1;
                let kind = match h.b {
                    0 => ArtifactKind::Module,
                    1 => ArtifactKind::Component,
                    _ => ArtifactKind::Bundle,
                };
                self.rejected = None;
                // Nothing is staged, and nothing is said about what is stored, without a signed
                // manifest that names these bytes in this role.
                if let Err(refusal) = self.sign.admit_artifact(&signed, &hash, h.a, kind) {
                    self.stage_abort();
                    self.rejected = Some(hash);
                    write_frame(h.inv, &Frame::ArtifactStored { hash, error: Some(refusal.as_str().as_bytes().to_vec()) });
                } else if self.artifacts.get(&hash).is_some_and(|(_, k)| *k != kind) {
                    self.rejected = Some(hash);
                    write_frame(h.inv, &Frame::ArtifactStored { hash, error: Some(spark_manifest::Refusal::Kind.as_str().as_bytes().to_vec()) });
                } else if self.artifacts.contains_key(&hash) {
                    // Already stored (an earlier session uploaded it): say so once, drop the chunks.
                    self.lru.touch(&hash);
                    self.rejected = Some(hash);
                    write_frame(h.inv, &Frame::ArtifactStored { hash, error: None });
                } else if offer {
                    // Only asked (`ArtifactOffer`, docs/SHARED_RUNTIME.md): the upload follows.
                    write_frame(h.inv, &Frame::ArtifactWanted { hash });
                } else if let Some(error) = self.stage_begin(hash, kind, h.a) {
                    self.rejected = Some(hash);
                    write_frame(h.inv, &Frame::ArtifactStored { hash, error: Some(error) });
                }
            }
            spark_bmsg::K_CHUNK => {
                let hash = payload_hash(&h, 0);
                if self.rejected == Some(hash) {
                    done(&h);
                    return;
                }
                let staged = self.stage_chunk(&h, hash);
                done(&h);
                match staged {
                    Ok(true) => {
                        let error = self.stage_finish();
                        write_frame(h.inv, &Frame::ArtifactStored { hash, error });
                    }
                    Ok(false) => {}
                    Err(e) => {
                        if let Some(st) = self.staging.take() {
                            unsafe { eng_stage_end(st.region, Self::exec(st.kind), 0) };
                        }
                        self.rejected = Some(hash);
                        write_frame(h.inv, &Frame::ArtifactStored { hash, error: Some(e.to_vec()) });
                    }
                }
            }
            spark_bmsg::K_DEPLOY => {
                // The unsigned deploy of the S1-D protocol: answered, never obeyed.
                done(&h);
                self.sign.refuse(spark_manifest::Refusal::Unsigned);
                write_frame(h.inv, &Frame::Deployed { deploy: h.a, error: Some(b"deploy refused: not signed".to_vec()) });
            }
            spark_bmsg::K_DEPLOY_SIGNED => {
                let p = payload_from(&h, 0);
                done(&h);
                let error = self.deploy_signed(h.a, h.b, &p, h.c);
                if let (None, Some(d)) = (&error, self.deploys.get_mut(h.a)) {
                    d.idle = evict::idle_units(h.f, unsafe { eng_freq() } / 1000);
                    // The app name `deploy_signed` verified the manifest for (length byte, then the name).
                    let n = p.first().map_or(0, |n| *n as usize);
                    d.tenant = h.b;
                    d.app = p.get(1..1 + n).map_or(Vec::new(), <[u8]>::to_vec);
                }
                let ok = error.is_none();
                write_frame(h.inv, &Frame::Deployed { deploy: h.a, error });
                // the app's timers, as its node kept them (they fire after a restart too): asked
                // without waiting (review 11.11); no room now — the next round of `timers_tick`
                if let Some(d) = self.deploys.get(h.a).filter(|_| ok) {
                    let (tenant, app) = (d.tenant, alloc::string::String::from_utf8_lossy(&d.app).into_owned());
                    let t = &self.timers;
                    if tenant != 0 && !app.is_empty() && glink().is_some() && !t.is_loaded(tenant, &app) {
                        self.timers.unloaded = true;
                        if !self.timers.later.loading(&app) && self.timers.later.len() < timers::LATER_MAX {
                            self.timers_load_later(tenant, &app);
                        }
                    }
                }
            }
            spark_bmsg::K_UNDEPLOY => {
                done(&h);
                let gone = self.deploys.get(h.a).map(|d| (d.tenant, alloc::string::String::from_utf8_lossy(&d.app).into_owned()));
                if let Some((tenant, app)) = gone {
                    if self.routes.get(app.as_bytes()) == Some(&h.a) {
                        self.routes.remove(app.as_bytes());
                        self.timers_sleep(tenant, &app);
                    }
                    self.node.removed(h.a, tenant, app.into_bytes());
                }
                if self.deploys.remove(h.a).is_some() {
                    self.drop_cells(h.a);
                    fetch::set_secrets(h.a, &[]);
                }
                self.sync.removed(h.a);
                self.routes.retain(|_, d| *d != h.a);
            }
            spark_bmsg::K_EDGE_POLICY => {
                let env = postcard::from_bytes::<Vec<(Vec<u8>, Vec<u8>)>>(&payload_from(&h, 0));
                done(&h);
                if let Some(d) = self.deploys.get_mut(h.a) {
                    // An environment that does not decode switches the app off rather than run it without one.
                    let serve = h.f == 1 && env.is_ok();
                    let limits = InvokeLimits { cpu_us: h.b, wall_us: h.c, mem_bytes: h.d };
                    d.edge = Some(EdgePolicy { serve, limits, env: env.unwrap_or_default() });
                }
                clock::learn_gateway_ns(h.e);
            }
            spark_bmsg::K_EDGE_CSR_GET => {
                done(&h);
                write_frame(h.inv, &Frame::EdgeCsrReply { csr: self.edge_csr.clone() });
            }
            spark_bmsg::K_EDGE_SEAL_KEY_GET => {
                done(&h);
                write_frame(h.inv, &Frame::EdgeSealKeyReply { pk: fetch::seal_key() });
            }
            spark_bmsg::K_EDGE_SECRETS => {
                let sealed = payload_from(&h, 0);
                done(&h);
                // only for a deploy of this session (the fetch PD would open it for anyone)
                if self.deploys.get(h.a).is_some() {
                    fetch::set_secrets(h.a, &sealed);
                }
            }
            spark_bmsg::K_EDGE_PLAN => {
                done(&h);
                self.timers.set_plan(h.a, h.b == 1);
            }
            spark_bmsg::K_TIMERS_API => {
                let p = payload_from(&h, 0);
                done(&h);
                let (c, dl) = (h.c as usize, h.d as usize);
                let (status, json) = match (core::str::from_utf8(&p[..c]), core::str::from_utf8(&p[c..c + dl])) {
                    (Ok(method), Ok(path)) => self.timers_gateway(h.a, h.b == 1, method, path, &p[c + dl..]),
                    _ => timers::error_json(400, "bad_request", "method and path are text"),
                };
                write_frame(h.inv, &Frame::TimersApiReply { status, json });
            }
            spark_bmsg::K_TIMERS_IMPORT => {
                let p = payload_from(&h, 0);
                done(&h);
                let (status, json) = self.timers_import(h.a, &p);
                write_frame(h.inv, &Frame::TimersApiReply { status, json });
            }
            spark_bmsg::K_EDGE_GRANT => {
                done(&h);
                self.coming.granted();
                clock::learn_gateway_ns(h.d);
                let now = unsafe { eng_now() };
                let g = self.grants.entry(h.a).or_insert(Grant { rate: 0, tokens: 0, at: now, calls_left: 0, lease: spark_proto::report::Lease::new() });
                if g.rate != h.b {
                    // a new rate starts with a full bucket, as a new account does
                    g.rate = h.b;
                    g.tokens = h.b * spark_bmsg::EDGE_BURST * 1_000_000;
                    g.at = now;
                }
                g.calls_left = h.c;
                g.lease.granted(h.c, node::mono_ms());
            }
            spark_bmsg::K_EDGE_KV => {
                done(&h);
                self.kv_grants.insert(h.a, KvGrant { bytes: h.b, value_max: h.c, ops_per_call: h.d, reads: h.e, writes: h.f });
            }
            spark_bmsg::K_EDGE_KV_USAGE => {
                done(&h);
                self.node_back();
                // (of a deploy its gateway has not named yet: kept, see `EdgeUsage` below)
                let (items, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.kv_use).into_values().partition(|u| self.sync.hands_over(u.deploy, self.deploys.get(u.deploy).is_some()));
                self.kv_use = kept.into_iter().map(|u| (u.deploy, u)).collect();
                write_frame(h.inv, &Frame::EdgeKvUsageReply { items });
            }
            spark_bmsg::K_EDGE_USAGE if h.a == 1 => {
                done(&h);
                self.node_ask(h.inv);
            }
            spark_bmsg::K_EDGE_USAGE => {
                done(&h);
                self.node_back();
                // Handed over and counted from zero again: the gateway adds them to its meter.
                // Not what was served of a deploy the gateway of an open reconciliation has not
                // named yet — to that gateway its number is nobody's: it waits here until the
                // deploy is named, or goes with the deploy that has its app at the end.
                let mine = |sync: &spark_proto::sync::Sync, deploys: &Deploys<Deploy, MAX_DEPLOYS>, d: u64| sync.hands_over(d, deploys.get(d).is_some());
                let (items, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.edge_use).into_values().partition(|u| mine(&self.sync, &self.deploys, u.deploy));
                self.edge_use = kept.into_iter().map(|u| (u.deploy, u)).collect();
                let (logs, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.edge_logs).into_iter().partition(|l| mine(&self.sync, &self.deploys, l.deploy));
                self.edge_log_bytes = kept.iter().map(edge_log_size).sum();
                self.edge_logs = kept.into();
                let logs_dropped = core::mem::take(&mut self.edge_logs_dropped);
                write_frame(h.inv, &Frame::EdgeUsageReply { items, logs, logs_dropped });
            }
            spark_bmsg::K_EDGE_CERT_SET => {
                let chain = payload_from(&h, 0);
                done(&h);
                let error = self.edge_cert_set(&chain);
                write_frame(h.inv, &Frame::EdgeCertTaken { error: error.map(|e| e.as_bytes().to_vec()) });
            }
            spark_bmsg::K_EVICT => {
                // The gateway's hint. The deploy's idle cells go; one that serves a request (or
                // waits in one for its fetch) stays. The deploy stays.
                done(&h);
                while let Some(k) = warm_cell(h.a) {
                    evict_cell(k as usize, Why::Asked);
                }
            }
            spark_bmsg::K_INVOKE => {
                let blob = payload_from(&h, 0);
                done(&h);
                self.do_invoke(h.inv, h.a, h.b, h.c, &blob);
            }
            spark_bmsg::K_STATS => {
                done(&h);
                const NAMES: [&[u8]; 19] = [
                    b"pool_bytes", b"pool_free_bytes", b"cells_live", b"cells_created", b"cells_destroyed", b"page_faults",
                    b"clusters_mapped", b"blocks_reused", b"audit_frames", b"audit_dirty_frames", b"cpu_ticks", b"cpu_marks",
                    b"kills_cpu", b"kills_mem", b"cluster_map_us", b"audit_us", b"watchdog_wakes", b"kills_silent",
                    b"avg_tick_us",
                ];
                let mut items = vec![(b"deploys".to_vec(), self.deploys.len() as u64)];
                for (i, n) in NAMES.iter().enumerate() {
                    items.push((n.to_vec(), unsafe { eng_stat(i as i32) }));
                }
                // cell faults answered while the manager waited for the rings (engine.c cell_fault)
                items.push((b"cell_faults_waiting".to_vec(), unsafe { eng_stat(21) }));
                warm_prune();
                items.extend(warm().items().map(|(n, v)| (n.as_bytes().to_vec(), v)));
                items.push((b"artifacts".to_vec(), self.artifacts.len() as u64));
                items.push((b"artifacts_freed".to_vec(), unsafe { eng_regions_freed() }));
                items.push((b"store_free_bytes".to_vec(), unsafe { eng_store_free_bytes() }));
                items.push((b"broker_bad_msgs".to_vec(), link().bad_msgs));
                items.push((b"broker_restarts".to_vec(), unsafe { eng_broker_restarts() }));
                items.extend(clock::stats().iter().map(|(n, v)| (n.to_vec(), *v)));
                items.extend(nodetime::stats().iter().map(|(n, v)| (n.to_vec(), *v)));
                if let Some(e) = edge() {
                    items.push((b"edge_requests".to_vec(), self.edge_requests));
                    items.push((b"edge_no_app".to_vec(), self.edge_no_app));
                    items.push((b"edge_coming".to_vec(), self.coming.answered));
                    items.push((b"edge_coming_names".to_vec(), self.coming.len() as u64));
                    items.push((b"edge_bad".to_vec(), self.edge_bad));
                    items.push((b"edge_off".to_vec(), self.edge_off));
                    items.push((b"edge_policies".to_vec(), self.deploys.values().filter(|d| d.edge.as_ref().is_some_and(|p| p.serve)).count() as u64));
                    items.push((b"edge_bad_msgs".to_vec(), e.bad_msgs));
                    items.push((b"edge_tx_dropped".to_vec(), e.tx_dropped));
                    items.push((b"edge_broken".to_vec(), e.broken as u64));
                    items.push((b"edge_routes".to_vec(), self.routes.len() as u64));
                    items.push((b"edge_csr_bytes".to_vec(), self.edge_csr.len() as u64));
                    items.push((b"edge_grants".to_vec(), self.grants.len() as u64));
                    items.push((b"edge_cert_installed".to_vec(), self.edge_cert.installed));
                    items.push((b"edge_cert_refused".to_vec(), self.edge_cert.refused));
                    items.push((b"edge_cert_leaf".to_vec(), self.edge_cert.leaf));
                    // the entry's calls that wait for their fetch without holding the manager up
                    let a = &self.ea;
                    for (n, v) in [
                        (&b"edge_live"[..], a.live as u64),
                        (b"edge_parked", self.parked.len() as u64),
                        (b"edge_parked_max", a.parked_max),
                        (b"edge_parks", a.parks),
                        (b"edge_resumed", a.resumed),
                        (b"edge_queue", self.queue.len() as u64),
                        (b"edge_queued", a.queued),
                        (b"edge_queue_max", a.queue_max),
                        (b"edge_queue_expired", a.queue_expired),
                        (b"edge_queue_full", a.queue_full),
                        (b"edge_extra_cells", a.extra_cells),
                        (b"edge_parked_dropped", a.dropped),
                        (b"cells_held", warm().held_count() as u64),
                    ] {
                        items.push((n.to_vec(), v));
                    }
                }
                if let Some((f, broken)) = fetch::stats() {
                    for (n, v) in [
                        (&b"fetch_calls"[..], f.calls),
                        (b"fetch_ok", f.ok),
                        (b"fetch_errors", f.errors),
                        (b"fetch_timeouts", f.timeouts),
                        (b"fetch_limited", f.limited),
                        (b"fetch_late", f.late),
                        (b"fetch_cancels", f.cancels),
                        (b"fetch_no_answer", f.no_answer),
                        (b"fetch_missed_wakes", f.missed_wakes),
                        (b"fetch_streams", f.streams),
                        (b"fetch_streams_claimed", f.streams_claimed),
                        (b"fetch_streams_refused", f.streams_refused),
                        (b"fetch_streams_cut", f.streams_cut),
                        (b"fetch_big_opened", f.big_opened),
                        (b"fetch_ups", f.ups),
                        (b"fetch_up_parts", f.up_parts),
                        (b"fetch_big_held_max", f.big_held_max),
                        (b"fetch_bad_msgs", f.bad_msgs),
                        (b"fetch_tx_full", f.tx_full),
                        (b"fetch_broken", broken as u64),
                        (b"edge_secrets_sent", f.secrets_sent),
                        (b"edge_secrets_taken", f.secrets_taken),
                        (b"edge_secrets_refused", f.secrets_refused),
                        (b"edge_secret_ops", f.secret_ops),
                        (b"edge_ai_calls", f.ai),
                        (b"edge_uno_calls", self.machines.st.calls),
                        (b"edge_uno_runs", self.machines.st.runs),
                        (b"edge_uno_api", self.machines.st.api_requests),
                        (b"edge_uno_deleted", self.machines.st.deleted),
                        (b"edge_uno_delete_failed", self.machines.st.delete_failed),
                        (b"edge_uno_rate_limited", self.machines.st.rate_limited),
                        (b"edge_secrets_deploys", fetch::secrets_deploys()),
                        (b"edge_seal_key", !fetch::seal_key().is_empty() as u64),
                    ] {
                        items.push((n.to_vec(), v));
                    }
                }
                if glink().is_some() {
                    let t = &self.timers;
                    for (n, v) in [
                        (&b"timers"[..], t.book.count() as u64),
                        (b"timers_bytes", t.book.bytes() as u64),
                        (b"timers_bindings", t.st.bindings),
                        (b"timers_api", t.st.api),
                        (b"timers_imported", t.st.imported),
                        (b"timers_fired", t.st.fired),
                        (b"timers_retried", t.st.retried),
                        (b"timers_loaded", t.st.loaded),
                        (b"timers_stored", t.st.stored),
                        (b"timers_store_errors", t.st.store_errors),
                        (b"timers_store_waiting", t.later.len() as u64),
                        (b"timers_sleeping", t.sleeping.len() as u64),
                        (b"timers_due_asks", t.st.due_asks),
                        (b"timers_dropped", t.st.dropped),
                    ] {
                        items.push((n.to_vec(), v));
                    }
                }
                items.extend(self.sign.items());
                // the reconciliation (docs/CONTROL_CHANNEL.md §7)
                let s = &self.sync.stats;
                for (n, v) in [
                    (&b"sync_open"[..], self.sync.is_open() as u64),
                    (b"sync_wiped", s.wiped),
                    (b"sync_begun", s.begun),
                    (b"sync_ended", s.ended),
                    (b"sync_kept", s.kept),
                    (b"sync_added", s.added),
                    (b"sync_dropped", s.dropped),
                ] {
                    items.push((n.to_vec(), v));
                }
                // the node's own reports and its policy (§2.2, §9)
                let r = &self.node.report;
                for (n, v) in [
                    (&b"node_reports_on"[..], r.is_on() as u64),
                    (b"node_report_waits", r.is_pending() as u64),
                    (b"node_reports_made", r.stats.made),
                    (b"node_reports_again", r.stats.again),
                    (b"node_reports_acked", r.stats.acked),
                    (b"node_reports_taken_back", r.stats.taken_back),
                    (b"node_debt_s", self.node.debt_ms / 1000),
                    (b"node_debt_renewed", self.node.renewed),
                    (b"node_debt_refused", self.node.overdue),
                ] {
                    items.push((n.to_vec(), v));
                }
                for (n, i) in DIAG {
                    items.push((n.to_vec(), unsafe { eng_diag(i) }));
                }
                unsafe { eng_diag_reset() };
                write_frame(h.inv, &Frame::StatsReply { items });
            }
            // A result or a cancel with no invocation waiting for it: late, dropped.
            _ => done(&h),
        }
    }

    /// A chain from the gateway for the edge's key: passed on as it is; the edge checks it (only it
    /// holds the key) and answers `K_EDGE_CERT_DONE`. `Some`: why it did not go.
    fn edge_cert_set(&mut self, chain: &[u8]) -> Option<&'static str> {
        let Some(e) = edge() else { return Some("this system has no edge") };
        if e.broken {
            return Some("the edge's ring is broken");
        }
        let Some(leaf) = spark_bmsg::chain_decode(chain).and_then(|mut c| c.next()) else { return Some("the chain is empty") };
        let d = <sha2::Sha256 as sha2::Digest>::digest(leaf);
        let fp = u64::from_be_bytes(d[..8].try_into().unwrap_or_default());
        let inv = self.edge_cert_sent.0 + 1;
        let mut h = MsgHdr::new(spark_bmsg::K_EDGE_CERT, chain.len());
        h.inv = inv;
        let dropped = e.tx_dropped;
        edge_send(h, &[chain]);
        if e.broken || e.tx_dropped != dropped {
            return Some("no room in the edge's ring");
        }
        self.edge_cert_sent = (inv, fp);
        None
    }

    /// A message from the edge that is not a request: its key's certificate request, or what
    /// became of a chain.
    fn edge_control(&mut self, h: MsgHdr) {
        let Some(e) = edge() else { return };
        let mut p = vec![0u8; h.len as usize];
        let copied = e.rx.payload(&h, 0, &mut p);
        if e.rx.consume(&h) {
            unsafe { eng_edge_notify() };
        }
        match h.kind {
            spark_bmsg::K_EDGE_CSR if copied => self.edge_csr = p,
            spark_bmsg::K_EDGE_CERT_DONE if h.a == spark_bmsg::CERT_OK => {
                self.edge_cert.installed += 1;
                if h.inv == self.edge_cert_sent.0 {
                    self.edge_cert.leaf = self.edge_cert_sent.1;
                }
            }
            spark_bmsg::K_EDGE_CERT_DONE => self.edge_cert.refused += 1,
            spark_bmsg::K_EDGE_CHECK if copied => self.edge_check(h, &p),
            _ => e.bad_msgs += 1,
        }
    }

    /// The head of a request whose large body the entry is still reading (`K_EDGE_CHECK`, GAPS
    /// S3b): the refusals [`Manager::edge_request`] would give it by its app and its length — no
    /// such app, not served at the entry, a body over the plan's, no calls left — answered now
    /// (`K_EDGE_CHECKED`), so the client is not made to upload it first. Nothing is taken (the
    /// call, the second's token): the request is admitted as always once it comes whole. If it may
    /// come, that is said too (`EDGE_PASS`): the edge then lets the body in at full speed (its
    /// large receive window, `100 Continue` to a client that waits for it).
    fn edge_check(&mut self, h: MsgHdr, p: &[u8]) {
        let n = spark_bmsg::EDGE_NAME;
        let name_len = p[..n].iter().position(|b| *b == 0).unwrap_or(n);
        let name = &p[..name_len];
        if name.is_empty() || name_len > spark_bmsg::APP_NAME_MAX || !name.iter().all(|b| (0x21..=0x7e).contains(b)) || p[name_len..n].iter().any(|b| *b != 0) {
            return; // the request itself gets its EDGE_BAD
        }
        let code = match self.routes.get(name).and_then(|&id| Some((id, self.deploys.get(id)?))) {
            // coming back (§12): the request itself gets its 503
            None if self.coming.is_coming(name) => spark_bmsg::EDGE_PASS,
            None => {
                self.edge_no_app += 1;
                spark_bmsg::EDGE_NO_APP
            }
            Some((deploy, d)) => match d.edge.as_ref().filter(|p| p.serve) {
                None => {
                    self.edge_off += 1;
                    use_of(&mut self.edge_use, deploy).off += 1;
                    spark_bmsg::EDGE_OFF
                }
                Some(pol) if h.a as usize > edge_body_max(pol) => {
                    self.edge_bad += 1;
                    spark_bmsg::EDGE_BIG
                }
                // The node's policy (§9), an account past its term: the request itself gets its
                // 503 (an early refusal has no word for it, and the edge takes none it does not
                // know) — not the 429 of a batch that is used up.
                Some(_) if node::is_overdue(&self.node, &self.grants, d.tenant) => spark_bmsg::EDGE_PASS,
                Some(_) if !self.grants.get(&d.tenant).is_some_and(|g| g.calls_left > 0) => {
                    use_of(&mut self.edge_use, deploy).quota += 1;
                    spark_bmsg::EDGE_QUOTA
                }
                Some(_) => spark_bmsg::EDGE_PASS,
            },
        };
        let mut r = MsgHdr::new(spark_bmsg::K_EDGE_CHECKED, 0);
        r.inv = h.inv;
        r.a = code;
        edge_send(r, &[]);
    }

    /// A deploy that passed its signature check serves `app` (the manifest's name) to the edge.
    fn route(&mut self, app: &[u8], deploy: u64, component: bool) {
        if let Some(d) = self.deploys.get_mut(deploy) {
            d.component = component;
            self.routes.retain(|_, d| *d != deploy);
            self.routes.insert(app.to_vec(), deploy);
        }
    }

    /// One request from the edge: copied out and released first, then the app name looked up;
    /// the head for the deploy's kind and the body go to its cell unparsed, inside a `CellIn::Invoke`
    /// whose limits, seed and environment are the manager's.
    /// One request into the apps' log of the entry, the oldest out while there is no room.
    fn edge_log(&mut self, l: spark_proto::EdgeLog) {
        let size = edge_log_size;
        let n = size(&l);
        while !self.edge_logs.is_empty() && (self.edge_logs.len() >= spark_proto::MAX_PAIRS || self.edge_log_bytes + n > EDGE_LOG_BYTES) {
            if let Some(old) = self.edge_logs.pop_front() {
                self.edge_log_bytes -= size(&old);
                self.edge_logs_dropped += 1;
            }
        }
        self.edge_log_bytes += n;
        self.edge_logs.push_back(l);
    }

    fn handle_edge(&mut self, h: MsgHdr) {
        if !matches!(h.kind, spark_bmsg::K_EDGE_INVOKE | spark_bmsg::K_PART | spark_bmsg::K_MORE) {
            return self.edge_control(h);
        }
        let Some(e) = edge() else { return };
        let mut p = vec![0u8; h.len as usize];
        let copied = e.rx.payload(&h, 0, &mut p);
        if e.rx.consume(&h) {
            unsafe { eng_edge_notify() };
        }
        match h.kind {
            spark_bmsg::K_PART => return self.edge_part(h, p, copied),
            spark_bmsg::K_MORE => return self.edge_more(h),
            _ => {}
        }
        self.edge_requests += 1;
        if !copied {
            self.edge_bad += 1;
            return edge_done(h.inv, spark_bmsg::EDGE_BAD, false, None, 0, 0, false);
        }
        self.edge_request(h, p, None)
    }

    /// A part of a request that comes from the entry in parts (docs/KV_LARGE_VALUES.md "step 3",
    /// GAPS S3b). The first one holds the request's own header, the app's name and both heads
    /// whole: the request is admitted by them exactly as one that came whole ([`Manager::
    /// edge_request`]) before anything more is asked for. A later one is the next bytes of the
    /// body: straight on to the cell that is gathering it, nothing kept here.
    fn edge_part(&mut self, h: MsgHdr, mut p: Vec<u8>, copied: bool) {
        if h.part_aborts() || !copied {
            // the entry gave the request up (its client is gone)
            if let Some(i) = self.parked.iter().position(|c| c.r.inv == h.inv && matches!(c.xfer, Some((Xfer::In(_), _)))) {
                let c = self.parked.swap_remove(i);
                self.xfer_abort(c, Outcome::Cancelled);
            } else if let Some(i) = self.queue.iter().position(|r| r.inv == h.inv && r.more.is_some()) {
                if let Some(r) = self.queue.remove(i) {
                    self.edge_refused(r, Outcome::Unavailable);
                }
            }
            return;
        }
        if h.a == 0 {
            self.edge_requests += 1;
            let inner = p.first_chunk::<{ spark_bmsg::MSG_HDR }>().map(MsgHdr::from_bytes);
            return match inner {
                Some(i) if i.inv == h.inv
                    && i.valid_from_edge_whole()
                    && h.b == (spark_bmsg::MSG_HDR + i.len as usize) as u64
                    && p.len() >= spark_bmsg::MSG_HDR + spark_bmsg::EDGE_NAME + i.a as usize + i.b as usize
                    && (p.len() as u64) < h.b =>
                {
                    p.drain(..spark_bmsg::MSG_HDR);
                    self.edge_request(i, p, Some(h.b))
                }
                _ => {
                    self.edge_bad += 1;
                    edge_done(h.inv, spark_bmsg::EDGE_BAD, false, None, 0, 0, false)
                }
            };
        }
        let at = self.parked.iter().position(|c| c.r.inv == h.inv && matches!(&c.xfer, Some((Xfer::In(b), _)) if b.edge_off == h.a && b.edge_total == h.b));
        let Some(i) = at else {
            // not the next part of a body anybody here waits for (a request that has ended)
            if let Some(e) = edge() {
                e.bad_msgs += 1;
            }
            return;
        };
        let mut c = self.parked.swap_remove(i);
        let Some((Xfer::In(mut b), deadline)) = c.xfer.take() else { return self.parked.push(c) };
        let out = if c.own_cell() && unsafe { eng_cell_live(c.k) } {
            mbox_once(c.k, &spark_proto::cell::part_in(b.cell_total, b.cell_off, &p))
        } else {
            Err(StepErr::Killed)
        };
        b.cell_off = b.cell_off.saturating_add(p.len() as u32);
        b.edge_off += p.len() as u64;
        drop(p);
        self.body_in_step(c, b, deadline, out)
    }

    /// A part of a request's body went to its cell, which said `out`: `More` — the entry is asked
    /// for the next part and the call is parked (the manager serves others meanwhile); anything
    /// else is the cell's answer to the whole request, or its word that it does not take it.
    fn body_in_step(&mut self, mut c: EdgeCall, mut b: BodyIn, deadline: u64, out: Result<CellOut, StepErr>) {
        match out {
            Ok(CellOut::More) if b.cell_off < b.cell_total => {
                b.ask = !edge_try(&spark_bmsg::more(c.r.inv, b.edge_off as usize, false), &[]);
                c.xfer = Some((Xfer::In(b), deadline));
                self.park(c);
            }
            out => {
                let k = c.k;
                let out = out.and_then(|o| gather_out(k, o, true));
                self.edge_drive(c, out)
            }
        }
    }

    /// A call parked in the middle of a body in parts, back in the list.
    fn park(&mut self, c: EdgeCall) {
        self.parked.push(c);
        self.ea.parked_max = self.ea.parked_max.max(self.parked.len() as u64);
    }

    /// Until when a body in parts of call `c` may take: the request's wall time.
    fn xfer_deadline(c: &EdgeCall) -> u64 {
        c.t_cell.saturating_add(ms_ticks(if c.r.wall_us == 0 { 60_000 } else { c.r.wall_us / 1000 + 1 }))
    }

    /// Until when an answer in parts of call `c` may take: the request's wall time and
    /// [`EDGE_OUT_MS`] more — the entry asks for its next part at its client's pace once its room
    /// for large bodies is half taken (GAPS S3b), and a 10 MiB answer to a slow client takes
    /// longer than the cell's own time. (The cell waits meanwhile; the entry drops a client that
    /// takes nothing for its `idle_ms`, and says stop.)
    fn out_deadline(c: &EdgeCall) -> u64 {
        Self::xfer_deadline(c).saturating_add(ms_ticks(EDGE_OUT_MS))
    }

    /// A call parked in the middle of a body in parts ends here (`outcome`: the entry gave it up,
    /// or its time is up). The cell stays: one that waits for the word about a part of its answer
    /// is told to stop and says its short `Done`; one that was gathering a request is told to drop
    /// it (a part of total 0: it frees what it has, answers `More` and waits for the next request).
    fn xfer_abort(&mut self, mut c: EdgeCall, outcome: Outcome) {
        let live = c.own_cell() && unsafe { eng_cell_live(c.k) };
        // (a cell whose last part is already here waits for nothing: it is back in its loop; a
        // parked request in parts has always more to come — `body_in_step`)
        let xfer = c.xfer.take();
        let was_out = matches!(&xfer, Some((Xfer::Out(x), _)) if x.got < x.total);
        let was_in = matches!(&xfer, Some((Xfer::In(_), _)));
        drop(xfer);
        if !live {
            return self.edge_drive(c, Err(StepErr::Killed));
        }
        if was_out {
            if let Err(why) = mbox_once(c.k, &CONTINUE) {
                return self.edge_drive(c, Err(why));
            }
        }
        if was_in {
            if let Err(why) = mbox_once(c.k, &spark_proto::cell::part_in(0, 0, &[])) {
                return self.edge_drive(c, Err(why));
            }
        }
        self.ea.dropped += 1;
        edge_done(c.r.inv, outcome as u64, c.r.component, None, unsafe { eng_cell_guest_cpu_us(c.k) }, us_since(c.t_cell), c.r.timer.is_some());
        self.edge_end(c)
    }

    /// The first part of a cell's `Done` larger than the mailbox: the start of its way to the
    /// entry, if it is an answer the node carries (`Ok` with a response, the head whole in this
    /// part, a body of at most `EDGE_BODY_MAX`, little after it). `None`: refused.
    fn body_out_start(c: &EdgeCall, total: u32, data: &[u8]) -> Option<BodyOut> {
        let dh = spark_proto::cell::done_head(data)?;
        if c.r.timer.is_some() || dh.outcome != Outcome::Ok || dh.head.len() > spark_bmsg::EDGE_HEAD_MAX || dh.body_len > spark_bmsg::EDGE_BODY_MAX {
            return None;
        }
        let body_end = dh.body_at.checked_add(dh.body_len)?;
        if data.len() > total as usize || body_end > total as usize || total as usize - body_end > spark_proto::cell::DONE_TAIL_MAX {
            return None;
        }
        let cpu_us = unsafe { eng_cell_guest_cpu_us(c.k) };
        let mut h = MsgHdr::new(spark_bmsg::K_EDGE_DONE, dh.head.len() + dh.body_len);
        h.inv = c.r.inv;
        h.a = Outcome::Ok as u64;
        h.b = c.r.component as u64;
        h.c = dh.head.len() as u64;
        h.d = cpu_us;
        h.e = us_since(c.t_cell);
        let body0 = &data[dh.body_at.min(data.len())..body_end.min(data.len())];
        let mut first = Vec::with_capacity(spark_bmsg::MSG_HDR + dh.head.len() + body0.len());
        first.extend_from_slice(&h.to_bytes());
        first.extend_from_slice(&dh.head);
        first.extend_from_slice(body0);
        if first.len() > spark_bmsg::PART_MAX {
            return None;
        }
        let edge_total = (spark_bmsg::MSG_HDR + dh.head.len() + dh.body_len) as u64;
        let part = spark_bmsg::part(c.r.inv, edge_total as usize, 0, first.len());
        Some(BodyOut { total, got: data.len() as u32, body_end: body_end as u32, edge_total, edge_off: first.len() as u64, held: Some((part, first)), cpu_us, status: answer_status(&dh.head, c.r.component) })
    }

    /// The cell's next part of an answer on its way to the entry: the bytes of the body in it
    /// (`None`: it is all past the body). The cell was waiting for this `More`.
    fn body_out_pull(k: i32, x: &mut BodyOut) -> Result<Option<Vec<u8>>, StepErr> {
        match mbox_once(k, &mbox::MORE)? {
            CellOut::Part { total, offset, mut data } if total == x.total && offset == x.got && !data.is_empty() && data.len() <= spark_bmsg::PART_MAX && data.len() as u64 <= (x.total - x.got) as u64 => {
                let at = x.got;
                x.got += data.len() as u32;
                if at >= x.body_end {
                    return Ok(None);
                }
                data.truncate((x.body_end - at) as usize);
                Ok(Some(data))
            }
            _ => Err(StepErr::Protocol),
        }
    }

    /// An answer in parts goes on: the part in hand is put in the edge's ring (no room: the call
    /// is parked and the tick tries again). While the entry has not the whole answer the call is
    /// parked for its `K_MORE`. Once it has, what the cell still has to say (past the body) is
    /// taken and dropped, and the request is over.
    fn body_out_go(&mut self, mut c: EdgeCall, mut x: BodyOut, deadline: u64) {
        if let Some((h, p)) = x.held.take() {
            if !edge_try(&h, &[&p]) {
                x.held = Some((h, p));
            }
        }
        if x.held.is_some() || x.edge_off < x.edge_total {
            c.xfer = Some((Xfer::Out(x), deadline));
            return self.park(c);
        }
        while x.got < x.total {
            if let Err(why) = Self::body_out_pull(c.k, &mut x) {
                return self.edge_drive(c, Err(why));
            }
        }
        // One thread; read back by `edge_served` right after.
        unsafe { *LAST_EDGE_DONE.0.get() = (c.r.inv, Outcome::Ok as u64, x.cpu_us, us_since(c.t_cell), x.edge_total - spark_bmsg::MSG_HDR as u64, x.status) };
        if c.own_cell() && unsafe { eng_cell_fatal(c.k) } {
            self.forget_cell(c.k);
            unsafe { eng_cell_kill(c.k, DEATH_FAULT) };
        }
        self.edge_end(c)
    }

    /// The entry's word about an answer in parts (`K_MORE`): it has taken everything up to `a` —
    /// the cell is asked for its next part, which goes on to the entry; or (`b` = 1) it does not
    /// want the rest (its client is gone, it has no room): the request ends.
    fn edge_more(&mut self, h: MsgHdr) {
        // a relayed stream's: the next part, or its client went
        if let Some(i) = self.parked.iter().position(|c| c.r.inv == h.inv && c.relay.is_some()) {
            let mut c = self.parked.swap_remove(i);
            let Some(r) = c.relay.as_mut() else { return self.parked.push(c) };
            return match r.out.word(&h) {
                Some(true) => self.relay_go(c),
                Some(false) => {
                    let Some(r) = c.relay.take() else { return };
                    fetch::stream_stop(r.id);
                    c.line(3, log_cut(alloc::format!("stream: its client went after {} bytes", r.body_sent)));
                    self.relay_over(c, r)
                }
                None => {
                    if let Some(e) = edge() {
                        e.bad_msgs += 1;
                    }
                    self.parked.push(c)
                }
            };
        }
        let stop = h.b == 1;
        let at = self.parked.iter().position(|c| c.r.inv == h.inv && matches!(&c.xfer, Some((Xfer::Out(x), _)) if stop || (x.held.is_none() && x.edge_off == h.a)));
        let Some(i) = at else {
            if let Some(e) = edge() {
                e.bad_msgs += 1;
            }
            return;
        };
        let mut c = self.parked.swap_remove(i);
        if stop {
            return self.xfer_abort(c, Outcome::Cancelled);
        }
        let Some((Xfer::Out(mut x), deadline)) = c.xfer.take() else { return self.parked.push(c) };
        if !(c.own_cell() && unsafe { eng_cell_live(c.k) }) {
            return self.edge_drive(c, Err(StepErr::Killed));
        }
        while x.got < x.total {
            match Self::body_out_pull(c.k, &mut x) {
                Err(why) => return self.edge_drive(c, Err(why)),
                Ok(None) => {}
                Ok(Some(piece)) => {
                    let part = spark_bmsg::part(c.r.inv, x.edge_total as usize, x.edge_off as usize, piece.len());
                    x.edge_off += piece.len() as u64;
                    x.held = Some((part, piece));
                    break;
                }
            }
        }
        if x.held.is_none() {
            // the cell's message ended before the body it named did
            return self.edge_drive(c, Err(StepErr::Protocol));
        }
        self.body_out_go(c, x, deadline)
    }

    /// One request from the entry (`h`: its `K_EDGE_INVOKE` header; `p`: its payload — all of it,
    /// or, with `edge_total`, what the first part of a request in parts has of it: the name, both
    /// heads, the body's first bytes).
    fn edge_request(&mut self, h: MsgHdr, p: Vec<u8>, edge_total: Option<u64>) {
        let bad = |m: &mut Manager| {
            m.edge_bad += 1;
            edge_done(h.inv, spark_bmsg::EDGE_BAD, false, None, 0, 0, false);
        };
        let n = spark_bmsg::EDGE_NAME;
        let name_len = p[..n].iter().position(|b| *b == 0).unwrap_or(n);
        let name = &p[..name_len];
        if name.is_empty() || name_len > spark_bmsg::APP_NAME_MAX || !name.iter().all(|b| (0x21..=0x7e).contains(b)) || p[name_len..n].iter().any(|b| *b != 0) {
            return bad(self);
        }
        let (a, b) = (h.a as usize, h.b as usize);
        let Some((deploy, d)) = self.routes.get(name).and_then(|&id| Some((id, self.deploys.get(id)?))) else {
            // The gateway is bringing it back after this boot (docs/CONTROL_CHANNEL.md §12): 503
            // and `Retry-After`, not "no such app".
            if self.coming.miss(name) {
                let mut r = MsgHdr::new(spark_bmsg::K_EDGE_DONE, 0);
                r.inv = h.inv;
                r.a = spark_bmsg::EDGE_COMING;
                r.b = spark_proto::coming::RETRY_S;
                edge_send(r, &[]);
                return;
            }
            self.edge_no_app += 1;
            edge_done(h.inv, spark_bmsg::EDGE_NO_APP, false, None, 0, 0, false);
            return;
        };
        let tenant = d.tenant;
        let Some(pol) = d.edge.as_ref().filter(|p| p.serve) else {
            self.edge_off += 1;
            use_of(&mut self.edge_use, deploy).off += 1;
            edge_done(h.inv, spark_bmsg::EDGE_OFF, false, None, 0, 0, false);
            return;
        };
        // The body the app's plan takes (the policy's `__UNO_BODY_MAX`; none: the node's bound),
        // by the length the request names — before anything of a body in parts is asked for.
        let body_len = h.len as usize - n - a - b;
        if body_len > edge_body_max(pol) {
            self.edge_bad += 1;
            edge_done(h.inv, spark_bmsg::EDGE_BIG, false, None, 0, 0, false);
            return;
        }
        // The node's policy (§9): the gateway has not granted this account for longer than it lets
        // an account run — 503, it is the platform that is not there. Never without a policy.
        if node::overdue(&mut self.node, &self.grants, tenant) {
            use_of(&mut self.edge_use, deploy).unavailable += 1;
            edge_done(h.inv, Outcome::Unavailable as u64, false, None, 0, 0, false);
            return;
        }
        // The account's grant: requests a second, then the calls left of the gateway's lease.
        let Some(g) = self.grants.get_mut(&tenant).filter(|g| g.calls_left > 0) else {
            use_of(&mut self.edge_use, deploy).quota += 1;
            edge_done(h.inv, spark_bmsg::EDGE_QUOTA, false, None, 0, 0, false);
            return;
        };
        if !g.take(unsafe { eng_now() }, unsafe { eng_freq() }) {
            use_of(&mut self.edge_use, deploy).rate_limited += 1;
            let mut r = MsgHdr::new(spark_bmsg::K_EDGE_DONE, 0);
            r.inv = h.inv;
            r.a = spark_bmsg::EDGE_RATE;
            r.b = 1;
            edge_send(r, &[]);
            return;
        }
        g.calls_left -= 1;
        let component = d.component;
        let head = if component { &p[n + a..n + a + b] } else { &p[n..n + a] };
        // The guest's memory: the tariff's, inside what one cell of the deploy may hold.
        let room = if d.mem_bytes > 2 * CELL_RUNTIME_RESERVE { d.mem_bytes - CELL_RUNTIME_RESERVE } else { d.mem_bytes / 2 };
        let (cpu_us, wall_us) = (pol.limits.cpu_us, pol.limits.wall_us);
        // The `CellIn::Invoke` as postcard writes it: everything before the body, then the body as
        // it is (`spark_proto::cell::invoke_prefix`) — of a request in parts, its first bytes.
        let limits = InvokeLimits { cpu_us, wall_us, mem_bytes: pol.limits.mem_bytes.min(room) };
        let mut bytes = spark_proto::cell::invoke_prefix(&limits, &seed(), pol.now_ns(), &pol.env, head, body_len);
        let cell_total = bytes.len() + body_len;
        bytes.extend_from_slice(&p[n + a + b..]);
        let more = match edge_total {
            None => None,
            Some(_) if bytes.len() > spark_proto::cell::PART_IN_MAX || cell_total > spark_proto::cell::IN_MAX => return bad(self),
            Some(t) => Some(BodyIn { cell_total: cell_total as u32, cell_off: bytes.len() as u32, edge_total: t, edge_off: (spark_bmsg::MSG_HDR + p.len()) as u64, ask: false }),
        };
        // for the log: the request line, from the postcard head the entry made
        let (method, path) = match spark_proto::head_from_bytes::<spark_proto::ReqHead>(&p[n + a..n + a + b]) {
            Some(r) => {
                self.timers.learn_domain(name, &r.url);
                (r.method, path_of(r.url))
            }
            None => Default::default(),
        };
        let at_ns = pol.now_ns();
        drop(p);
        let t_rx = unsafe { eng_now() };
        self.edge_start(EdgeReq { inv: h.inv, deploy, tenant, component, timer: None, cpu_us, wall_us, invoke: bytes, more, at_ns, method, path, t_rx });
    }

    /// What the entry served (a request, or a timer's call): into the app's log and the usage, as
    /// the gateway counts calls (`Unavailable` — nothing ran — is not one, and its call goes back
    /// to the lease). The end and the app's status, if `inv` ended.
    #[allow(clippy::too_many_arguments)]
    fn edge_served(&mut self, inv: u64, deploy: u64, tenant: u64, at_ns: u64, method: alloc::string::String, path: alloc::string::String, lines: Vec<(u8, alloc::string::String)>, trap: Option<alloc::string::String>) -> Option<(Outcome, u16)> {
        let (done_inv, outcome, cpu, cell_us, bytes, status) = unsafe { *LAST_EDGE_DONE.0.get() };
        if done_inv != inv {
            return None;
        }
        self.edge_log(spark_proto::EdgeLog { deploy, at_ns, method: log_cut(method), path: log_cut(path), outcome: outcome_of(outcome), status, wall_us: cell_us, cpu_us: cpu, lines, trap });
        let u = use_of(&mut self.edge_use, deploy);
        if outcome == Outcome::Unavailable as u64 {
            u.unavailable += 1;
            if let Some(g) = self.grants.get_mut(&tenant) {
                g.calls_left += 1;
            }
            return Some((Outcome::Unavailable, status));
        }
        u.calls += 1;
        u.cpu_us += cpu;
        u.wall_us += cell_us;
        u.egress_bytes += bytes;
        match outcome {
            o if o == Outcome::Ok as u64 => {
                u.ok += 1;
                u.status_5xx += (status >= 500) as u64;
            }
            o if o == Outcome::CpuLimit as u64 => u.cpu_limit += 1,
            o => {
                u.errors += 1;
                u.wall_limit += (o == Outcome::WallLimit as u64) as u64;
            }
        }
        Some((outcome_of(outcome), status))
    }

    /// The end of an edge request has been sent (`edge_done`): its log and usage, and for a
    /// timer's call the timers' book.
    fn edge_over(&mut self, r: EdgeReq, lines: Vec<(u8, alloc::string::String)>, trap: Option<alloc::string::String>) {
        let end = self.edge_served(r.inv, r.deploy, r.tenant, r.at_ns, r.method, r.path, lines, trap);
        if let Some(d) = r.timer {
            self.timer_end(&d, end.map_or(503, |(outcome, status)| timers::status_of(outcome, status)));
        }
    }

    /// An edge request that ends before its cell ran (no deploy, no cell, no room).
    fn edge_refused(&mut self, r: EdgeReq, outcome: Outcome) {
        edge_done(r.inv, outcome as u64, r.component, None, 0, 0, r.timer.is_some());
        self.edge_over(r, Vec::new(), None);
    }

    /// A request whose deploy's cells are all busy (or the machine has no room for one more call)
    /// waits for one; a full queue answers `Unavailable` at once.
    fn edge_queue(&mut self, r: EdgeReq) {
        if self.queue.len() >= EDGE_QUEUE_MAX {
            self.ea.queue_full += 1;
            return self.edge_refused(r, Outcome::Unavailable);
        }
        self.ea.queued += 1;
        self.queue.push_back(r);
        self.ea.queue_max = self.ea.queue_max.max(self.queue.len() as u64);
    }

    /// A request of `deploy` could have a cell now.
    fn edge_can_start(&self, deploy: u64) -> bool {
        self.ea.live < EDGE_CALLS_MAX && (self.deploys.get(deploy).is_none() || warm().free_of(deploy).is_some() || warm().count_of(deploy) < EDGE_CELLS_PER_DEPLOY)
    }

    /// One request from the entry into a cell of its deploy: the warm one if it is free, else a
    /// cold one while the deploy has fewer than [`EDGE_CELLS_PER_DEPLOY`] (the others wait for
    /// their fetch), else it waits in the queue. Runs until it ends or parks on its fetch.
    fn edge_start(&mut self, mut r: EdgeReq) {
        let Some(d) = self.deploys.get(r.deploy) else { return self.edge_refused(r, Outcome::Unavailable) };
        let (code_region, bundle_region, mem_bytes, idle) = (d.code_region, d.bundle_region, d.mem_bytes, d.idle);
        if self.ea.live >= EDGE_CALLS_MAX {
            return self.edge_queue(r);
        }
        let k = match warm_cell(r.deploy) {
            Some(k) => k,
            None => {
                let busy = warm().count_of(r.deploy);
                if busy >= EDGE_CELLS_PER_DEPLOY {
                    return self.edge_queue(r);
                }
                // If the machine has no slot or no memory for it, the engine has idle cells of
                // other deploys evicted first (`spark_reclaim`); held ones are never taken.
                let k = unsafe { eng_cell_create(code_region, bundle_region, mem_bytes) };
                if k < 0 {
                    if busy > 0 && k != -3 {
                        return self.edge_queue(r); // one of its cells frees soon
                    }
                    return self.edge_refused(r, if k == -3 { Outcome::Oom } else { Outcome::Unavailable });
                }
                if busy > 0 {
                    self.ea.extra_cells += 1;
                }
                warm().put(k as usize, Warm { deploy: r.deploy, serial: unsafe { eng_cell_serial(k) }, idle, last: unsafe { eng_now() } });
                k
            }
        };
        warm().hold(k as usize);
        self.ea.live += 1;
        unsafe { eng_cell_begin(k, r.cpu_us, r.wall_us) };
        // A `KvPut` larger than the mailbox, or an `env.KV.batch` with such a value in base64:
        // only as far as the account's plan has values that large.
        set_edge_call_bound(k, self.kv_grants.get(&r.tenant).map(|g| g.value_max));
        let t_cell = unsafe { eng_now() };
        // An edge request's outgoing fetches (docs/FETCH_NODE.md): what is in flight is cancelled
        // when the request is over. The plan's fetch limits from the deploy's policy (Free's
        // without them), its Clean exit IP.
        let mut fetches = fetch::Call::new(r.wall_us, r.deploy, seed());
        if let Some(p) = self.deploys.get(r.deploy).and_then(|d| d.edge.as_ref()) {
            if let Some((_, v)) = p.env.iter().find(|(n, _)| n == fetch::PLAN_VAR) {
                fetches.set_plan(v);
            }
            if let Some((_, v)) = p.env.iter().find(|(n, _)| n == fetch::EXIT_VAR) {
                fetches.set_exit(v);
            }
            // the plan's body limit, of a fetch's body and of its answer's (the gateway's `body_max`)
            fetches.set_body_max(edge_body_max(p));
            fetches.set_exit_policy(r.tenant, &p.env);
        }
        let invoke = core::mem::take(&mut r.invoke);
        let more = r.more.take();
        if r.timer.is_some() {
            fetches.set_no_streams(); // nobody to stream to
        }
        let c = EdgeCall { r, k, serial: unsafe { eng_cell_serial(k) }, t_cell, fetches, kv_in_call: 0, lines: Vec::new(), trap: None, wait: None, xfer: None, uno: None, timer_changes: timers::CHANGES_MAX, relay: None, cell_free: false };
        if let Some(b) = more {
            // A request in parts: its start is the first part of the cell's `Invoke`; the rest
            // follows from the entry as the cell takes it ([`Manager::edge_part`]).
            let out = mbox_once(k, &spark_proto::cell::part_in(b.cell_total, 0, &invoke));
            drop(invoke);
            let deadline = Self::xfer_deadline(&c);
            return self.body_in_step(c, b, deadline, out);
        }
        let out = step_edge(k, &invoke);
        drop(invoke);
        self.edge_drive(c, out);
    }

    /// Serve the cell's host calls (docs/EDGE_CELLS.md: no gateway takes part) until it is done, or
    /// until one waits for the fetch PD: then the call is parked and the manager goes on with
    /// others; [`Manager::edge_tick`] brings it back here.
    fn edge_drive(&mut self, mut c: EdgeCall, mut out: Result<CellOut, StepErr>) {
        let k = c.k;
        loop {
            // a fetch body in parts, an answer in pieces (GAPS S4): only their next step keeps them
            if c.fetches.up_on() || c.fetches.down_on() {
                let next = match &out {
                    Ok(CellOut::Part { .. }) => c.fetches.up_on(),
                    Ok(CellOut::More) => c.fetches.down_on(),
                    _ => false,
                };
                if !next {
                    c.fetches.stray();
                }
            }
            match out {
                Ok(CellOut::HostCall { call_id, call }) => {
                    let step = self.edge_host_call(&mut c, call_id, call);
                    match self.edge_settle(&mut c, step) {
                        Some(m) => out = step_edge(k, &m),
                        None => {
                            self.ea.parks += 1;
                            self.parked.push(c);
                            self.ea.parked_max = self.ea.parked_max.max(self.parked.len() as u64);
                            return;
                        }
                    }
                }
                Ok(CellOut::Log { level, text }) => {
                    c.line(level, log_text(&text));
                    out = step_edge(k, &CONTINUE);
                }
                Ok(CellOut::Done { outcome, response, error, .. }) => {
                    c.trap = error.map(|e| log_text(e.as_bytes()));
                    let cpu = unsafe { eng_cell_guest_cpu_us(k) };
                    let mut r = if outcome == Outcome::Ok { response.as_ref().map(|(h, b)| (h.as_slice(), b.as_slice())) } else { None };
                    // the token of the stream it opened in its answer: the stream is the body
                    let claim = r.and_then(|(h, _)| self.stream_claim(&mut c, h));
                    match &claim {
                        Some(Claim::Stream(..)) => {
                            let Some(Claim::Stream(id, head)) = claim else { unreachable!() };
                            return self.stream_relay(c, id, head, cpu);
                        }
                        Some(Claim::Head(h)) => r = r.map(|(_, b)| (h.as_slice(), b)),
                        Some(Claim::Refused(h, b)) => r = Some((h.as_slice(), b.as_slice())),
                        None => {}
                    }
                    edge_done(c.r.inv, outcome as u64, c.r.component, r, cpu, us_since(c.t_cell), c.r.timer.is_some());
                    if c.own_cell() && unsafe { eng_cell_fatal(k) } {
                        self.forget_cell(k);
                        unsafe { eng_cell_kill(k, DEATH_FAULT) };
                    }
                    return self.edge_end(c);
                }
                Err(why) => {
                    // The cell is gone mid-request (as on the gateway's path): this request only.
                    let own = c.own_cell();
                    if own && matches!(why, StepErr::Protocol) {
                        unsafe { eng_cell_kill(k, DEATH_FAULT) };
                    }
                    let mem = self.deploys.get(c.r.deploy).map_or(0, |d| d.mem_bytes >> 20);
                    let (outcome, guest) = if own { (death_of(k, why, mem).0, unsafe { eng_cell_guest_cpu_us(k) }) } else { (Outcome::Unavailable, 0) };
                    edge_done(c.r.inv, outcome as u64, c.r.component, None, guest, 0, c.r.timer.is_some());
                    if own {
                        self.forget_cell(k);
                    }
                    return self.edge_end(c);
                }
                // A `Done` larger than the mailbox: its first part. An answer the node carries goes
                // on to the entry part by part; any other is refused, and the cell says a short one.
                // A fetch whose body is over the mailbox (GAPS S4): part by part to the fetch PD.
                Ok(CellOut::Part { total, offset, data }) if offset != 0 || data.first() == Some(&mbox::TAG_HOST_CALL) => {
                    let unix_ms = clock::now_ns() / 1_000_000;
                    let mark: Vec<u8> = self.deploys.get(c.r.deploy).map_or(Vec::new(), |d| d.app.clone());
                    let Some(step) = fetch::up_part(&mut c.fetches, total, offset, data, unix_ms, &mark, &mut c.lines) else {
                        out = Err(StepErr::Protocol);
                        continue;
                    };
                    match self.edge_settle(&mut c, step) {
                        Some(m) => out = step_edge(k, &m),
                        None => return self.edge_wait(c),
                    }
                }
                Ok(CellOut::Part { total, data, .. }) => match Self::body_out_start(&c, total, &data) {
                    Some(x) => {
                        drop(data);
                        let deadline = Self::out_deadline(&c);
                        return self.body_out_go(c, x, deadline);
                    }
                    None => out = mbox_once(k, &CONTINUE).and_then(|o| gather_out(k, o, false)),
                },
                // the next piece of an answer the cell takes in pieces (GAPS S4)
                Ok(CellOut::More) => match fetch::down_more(&mut c.fetches) {
                    Some(step) => match self.edge_settle(&mut c, step) {
                        Some(m) => out = step_edge(k, &m),
                        None => return self.edge_wait(c),
                    },
                    None => out = Err(StepErr::Protocol),
                },
            }
        }
    }

    /// A call whose host call waits (for the fetch PD), parked.
    fn edge_wait(&mut self, c: EdgeCall) {
        self.ea.parks += 1;
        self.parked.push(c);
        self.ea.parked_max = self.ea.parked_max.max(self.parked.len() as u64);
    }

    /// A host call's step until it has the cell's message (`Some`), or must wait: `None`, the call
    /// is to be parked on what it waits for (`c.wait`).
    fn edge_settle(&mut self, c: &mut EdgeCall, mut step: fetch::Step) -> Option<Vec<u8>> {
        loop {
            match step {
                fetch::Step::Reply(m) => return Some(m),
                fetch::Step::Wait(p) => match fetch::wake(&mut c.fetches, &p) {
                    Some(w) => step = self.edge_woke(c, w),
                    None => {
                        c.wait = Some(p);
                        return None;
                    }
                },
            }
        }
    }

    /// The parked host call's wait is over: the cell's message, or — `env.UNO`'s request answered
    /// or its pause done — the binding's next step.
    fn edge_woke(&mut self, c: &mut EdgeCall, w: fetch::Woke) -> fetch::Step {
        let w = match w {
            fetch::Woke::Msg(m) => return fetch::Step::Reply(m),
            fetch::Woke::Wait(p) => return fetch::Step::Wait(p),
            w => w,
        };
        let Some((cont, b)) = c.uno.take() else { return fetch::Step::Reply(result_err(ErrCode::Internal)) };
        let step = self.machines.resume(&mut c.fetches, cont, w);
        self.uno_step(c, b, step)
    }

    /// `env.UNO`'s step for the cell: its answer in the shape asked for, or the wait.
    fn uno_step(&mut self, c: &mut EdgeCall, b: fetch::Binding, step: machines::Step) -> fetch::Step {
        match step {
            machines::Step::Done(status, json) => {
                if status >= 400 {
                    let msg = serde_json::from_slice::<serde_json::Value>(&json).ok().and_then(|v| v.get("message").and_then(|m| m.as_str()).map(alloc::string::String::from));
                    if let Some(msg) = msg {
                        c.line(3, log_cut(msg));
                    }
                }
                let head = spark_proto::RespHead { status, headers: vec![("content-type".into(), "application/json".into())] };
                fetch::Step::Reply(fetch::answer_bound(&mut c.fetches, b, head, json))
            }
            machines::Step::Wait(p, cont) => {
                c.uno = Some((cont, b));
                fetch::Step::Wait(p)
            }
        }
    }

    /// The app's answer `head` and the stream its call opened (docs/STREAMING.md, the gateway's
    /// `invoke`): [`fetch::STREAM_HEADER`] never goes to the client; a token that is the call's
    /// stream's claims it — within the account's streams at once (Free 2, paid 10) and the node's,
    /// else 429 `streams` with `Retry-After: 5`, as `spark-serve` answers. `None`: no token in it.
    fn stream_claim(&mut self, c: &mut EdgeCall, head: &[u8]) -> Option<Claim> {
        if c.r.timer.is_some() {
            return None;
        }
        let (status, mut headers) = head_fields(head, c.r.component)?;
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(fetch::STREAM_HEADER)) {
            return None;
        }
        let tokens: Vec<alloc::string::String> = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(fetch::STREAM_HEADER)).map(|(_, v)| v.clone()).collect();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(fetch::STREAM_HEADER));
        let Some(id) = c.fetches.claim_stream(&tokens) else { return Some(Claim::Head(head_bytes(status, headers, c.r.component))) };
        let cap = if c.fetches.free_plan() { fetch::STREAMS_FREE } else { fetch::STREAMS_PAID };
        let relaying = || self.parked.iter().filter(|p| p.relay.is_some());
        let refused = if relaying().filter(|p| p.r.tenant == c.r.tenant).count() >= cap {
            Some(alloc::format!("{cap} streamed answers of this account are already running, the most at once here"))
        } else if relaying().count() >= fetch::STREAMS_NODE_MAX {
            Some("the server runs as many streamed answers as it can now".into())
        } else {
            None
        };
        if let Some(text) = refused {
            fetch::stream_stop(id);
            c.line(3, log_cut(alloc::format!("stream refused: {text}")));
            let body = serde_json::to_vec(&serde_json::json!({"error": "streams", "message": text})).unwrap_or_default();
            let headers = vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
                ("X-Uno-Spark-Error".into(), "streams".into()),
                ("Retry-After".into(), "5".into()),
            ];
            return Some(Claim::Refused(head_bytes(429, headers, c.r.component), body));
        }
        // the body is the stream's: a length the app set is not its; proxies in front pass it on
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        for (k, v) in [("Cache-Control", "no-cache"), ("X-Accel-Buffering", "no")] {
            if !headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                headers.push((k.into(), v.into()));
            }
        }
        Some(Claim::Stream(id, head_bytes(status, headers, c.r.component)))
    }

    /// The cell is done and its answer claimed stream `id`: the cell goes back to its deploy now
    /// (the stream does not count against the call's time or CPU, as on the gateway) and the
    /// answer goes to the entry as the stream comes ([`Manager::relay_go`]): its head at once.
    fn stream_relay(&mut self, mut c: EdgeCall, id: u64, head: Vec<u8>, cpu_us: u64) {
        if c.own_cell() {
            if unsafe { eng_cell_fatal(c.k) } {
                self.forget_cell(c.k);
                unsafe { eng_cell_kill(c.k, DEATH_FAULT) };
            } else {
                warm().release(c.k as usize);
                warm().touch(c.k as usize, unsafe { eng_now() });
            }
        }
        c.cell_free = true;
        let cell_us = us_since(c.t_cell);
        let mut h = MsgHdr::new(spark_bmsg::K_EDGE_DONE, head.len());
        h.inv = c.r.inv;
        h.a = Outcome::Ok as u64;
        h.b = c.r.component as u64;
        h.c = head.len() as u64;
        h.d = cpu_us;
        h.e = cell_us;
        h.f = spark_bmsg::EDGE_DONE_OPEN;
        if !h.valid_for_edge_open() {
            // a head the entry would not take whole: the answer as it is, without its stream
            fetch::stream_stop(id);
            edge_done(c.r.inv, Outcome::Ok as u64, c.r.component, Some((&head, &[])), cpu_us, cell_us, false);
            return self.edge_end(c);
        }
        let mut first = Vec::with_capacity(spark_bmsg::MSG_HDR + head.len());
        first.extend_from_slice(&h.to_bytes());
        first.extend_from_slice(&head);
        let (out, part) = spark_bmsg::OpenOut::start(c.r.inv, first.len());
        let deadline = unsafe { eng_now() }.saturating_add(ms_ticks(fetch::STREAM_MAX_MS + RELAY_GRACE_MS));
        let status = answer_status(&head, c.r.component);
        c.relay = Some(Relay { id, out, held: Some((part, first)), cpu_us, cell_us, status, head_len: head.len() as u64, body_sent: 0, deadline });
        self.relay_go(c)
    }

    /// A relayed stream goes on: the part in hand into the entry's ring (no room: on the tick),
    /// then — if the entry asked — the next bytes the stream has (none yet: on the tick, or when
    /// the fetch PD's notification comes). Its end goes as the last part: the stream's own end or
    /// its limits (the client's answer ends cleanly, as `spark-serve`'s at 120 s / 64 MiB), or a
    /// break (the entry closes its client's connection without the last chunk).
    fn relay_go(&mut self, mut c: EdgeCall) {
        let Some(mut r) = c.relay.take() else { return self.edge_end(c) };
        loop {
            if let Some((h, p)) = r.held.take() {
                if !edge_try(&h, &[&p]) {
                    r.held = Some((h, p));
                    break;
                }
                if r.out.ended {
                    return self.relay_over(c, r);
                }
                continue;
            }
            if !r.out.asked {
                break;
            }
            let (n, end) = match fetch::relay_take(r.id, spark_bmsg::OPEN_PART_MAX) {
                fetch::Take::Wait => break,
                fetch::Take::Piece(p) => {
                    let n = p.len();
                    r.held = r.out.next(n, spark_bmsg::OPEN_MORE).map(|h| (h, p));
                    (n, spark_bmsg::OPEN_MORE)
                }
                fetch::Take::End(why) => {
                    let end = match why {
                        None => spark_bmsg::OPEN_END,
                        Some(e @ (ErrCode::Timeout | ErrCode::TooLarge)) => {
                            let limit = if e == ErrCode::Timeout { alloc::format!("{} s", fetch::STREAM_MAX_MS / 1000) } else { alloc::format!("{} MiB", spark_bmsg::FETCH_STREAM_BODY_MAX >> 20) };
                            c.line(3, log_cut(alloc::format!("stream: ended at its limit of {limit} after {} bytes", r.body_sent)));
                            spark_bmsg::OPEN_END
                        }
                        Some(e) => {
                            c.line(3, log_cut(alloc::format!("stream: broke off ({e:?}) after {} bytes; the client's connection ends without the answer's end", r.body_sent)));
                            spark_bmsg::OPEN_BROKE
                        }
                    };
                    r.held = r.out.next(0, end).map(|h| (h, Vec::new()));
                    (0, end)
                }
            };
            if r.held.is_none() {
                // not a part that could go (cannot happen: asked, within its bounds)
                c.line(3, log_cut(alloc::format!("stream: a part of {n} bytes (end {end}) did not fit its transfer, cut")));
                fetch::stream_stop(r.id);
                edge_try(&spark_bmsg::part_abort(c.r.inv), &[]);
                return self.relay_over(c, r);
            }
            r.body_sent += n as u64;
        }
        if unsafe { eng_now() } >= r.deadline {
            c.line(3, log_cut(alloc::format!("stream: its client took nothing more for too long, cut after {} bytes", r.body_sent)));
            fetch::stream_stop(r.id);
            edge_try(&spark_bmsg::part_abort(c.r.inv), &[]);
            return self.relay_over(c, r);
        }
        c.relay = Some(r);
        self.park(c)
    }

    /// A relayed stream is over (its last part went, or it was stopped): the usage takes the
    /// answer's head and the body bytes that went, the call ends.
    fn relay_over(&mut self, c: EdgeCall, r: Relay) {
        // One thread; read back by `edge_served` right after.
        unsafe { *LAST_EDGE_DONE.0.get() = (c.r.inv, Outcome::Ok as u64, r.cpu_us, r.cell_us, r.head_len + r.body_sent, r.status) };
        self.edge_end(c)
    }

    /// An edge call is over (its end sent): the cell is free again, its fetches still out are
    /// cancelled, its log and usage taken.
    fn edge_end(&mut self, c: EdgeCall) {
        if !c.cell_free && c.own_cell() {
            warm().release(c.k as usize);
            warm().touch(c.k as usize, unsafe { eng_now() });
        }
        self.ea.live = self.ea.live.saturating_sub(1);
        let EdgeCall { r, fetches, lines, trap, .. } = c;
        drop(fetches);
        self.edge_over(r, lines, trap);
    }

    /// One host call of an edge request's cell: its message now, or the wait for the fetch PD.
    fn edge_host_call(&mut self, c: &mut EdgeCall, call_id: u32, call: HostCall) -> fetch::Step {
        let k = c.k;
        let deploy = c.r.deploy;
        // A space call goes to the guardian on this node when the image has one (under the
        // edge's own id space, so it can never be taken for a gateway invocation), and so does a
        // `Kv*` call (the app's KV is the node's, GAPS D1); `env` is answered from the gateway's
        // policy (public variables only, 1b) and the fetch PD's secrets; fetch goes out through
        // the fetch PD; every other host call is `Unavailable`.
        let id = c.r.inv | EDGE_ID_BIT;
        let d = self.deploys.get(deploy);
        let unix_ms = clock::now_ns() / 1_000_000; // the node's clock (D5); 0 while it knows no time
        let mark: Vec<u8> = d.map_or(Vec::new(), |d| d.app.clone());
        // `env.AI` (GAPS S5): the model gateway's URL and default model, hidden in the policy
        let ai_conf = d.and_then(|d| d.edge.as_ref()).and_then(|p| {
            let var = |n: &[u8]| p.env.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
            Some((var(b"__UNO_AI_BASE")?, var(b"__UNO_AI_MODEL")?))
        });
        let uno_conf = d.and_then(|d| d.edge.as_ref()).and_then(|p| {
            let var = |n: &[u8]| p.env.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
            machines::conf(var(machines::BASE_VAR), var(machines::CAPS_VAR))
        });
        // `env.TIMERS` of the app: the node keeps its timers (docs/TIMERS_NODE.md)
        let (tenant, app) = d.map_or((0, alloc::string::String::new()), |d| (d.tenant, alloc::string::String::from_utf8_lossy(&d.app).into_owned()));
        let json_msg = |json: &[u8]| serde_json::from_slice::<serde_json::Value>(json).ok().and_then(|v| v.get("message").and_then(|m| m.as_str()).map(alloc::string::String::from));
        // the bodies `env.TIMERS` and `env.UNO` read are built as `Value`s: not past what the
        // manager's heap can take (`json::json_fits`), as the gateway's own body limit
        let too_large = |call: &HostCall, c: &mut EdgeCall| {
            let (status, json) = timers::error_json(413, "too_large", "the request's JSON is too large for this node");
            let head = spark_proto::RespHead { status, headers: vec![("content-type".into(), "application/json".into())] };
            fetch::Step::Reply(fetch::answer_binding(Some(&mut c.fetches), call, head, json))
        };
        // A call to a reserved origin is a subrequest like any fetch, and a `FetchStart` of one
        // holds a place among the requests at once (the gateway's; review 11.11)
        let admit = |call: &HostCall, c: &mut EdgeCall| match fetch::Binding::of(call) {
            Some(b) => fetch::binding_admit(&mut c.fetches, b, &mut c.lines).map(|_| b).map_err(|e| fetch::Step::Reply(result_err(e))),
            None => Err(fetch::Step::Reply(result_err(ErrCode::BadArg))),
        };
        // what of the node this app may call at all ([`node_allows`]): refused here, counted
        // nowhere, before any limit or lease is looked at
        let pol = d.and_then(|d| d.edge.as_ref());
        let gatewayless = !pack::bytes().is_empty();
        let off = |svc: &[u8]| !node_allows(pol, svc, gatewayless);
        let (no_kv, no_timers, no_space, no_uno, no_ai) = (off(b"kv"), off(b"timers"), off(b"space"), off(b"uno"), off(b"ai"));
        let refused = |call: &HostCall, c: &mut EdgeCall, what: &str| {
            c.line(3, log_cut(alloc::format!("{what}: not on for this app on this node")));
            if fetch::Binding::of(call).is_some() {
                // a subrequest like any other: its place first, as the calls that go on
                if let Err(step) = admit(call, c) {
                    return step;
                }
                let (status, json) = timers::error_json(403, "off", &alloc::format!("{what} is not on for this app on this node"));
                let head = spark_proto::RespHead { status, headers: vec![("content-type".into(), "application/json".into())] };
                fetch::Step::Reply(fetch::answer_binding(Some(&mut c.fetches), call, head, json))
            } else {
                fetch::Step::Reply(result_err(ErrCode::Denied))
            }
        };
        let off_call = (no_timers && timers::binding_call(&call).is_some()).then_some("env.TIMERS")
            .or_else(|| (no_uno && timers::binding_call_to(&call, uno_machine_rules::HOST).is_some()).then_some("env.UNO"))
            .or_else(|| (no_kv && (timers::binding_call_to(&call, KV_BATCH_HOST).is_some() || kv_call_ops(&call).is_some())).then_some("env.KV"))
            .or_else(|| (no_space && matches!(call, HostCall::SpaceQuery { .. } | HostCall::SpaceOp { .. } | HostCall::SpaceHead { .. })).then_some("spaces"))
            .or_else(|| (no_ai && matches!(call, HostCall::AiChat { .. })).then_some("env.AI"));
        if let Some(what) = off_call {
            return refused(&call, c, what);
        }
        if let Some((m, p, b)) = timers::binding_call(&call) {
            if let Err(step) = admit(&call, c) {
                return step;
            }
            if !json::json_fits(b) {
                return too_large(&call, c);
            }
            let (status, json) = self.timers_api(tenant, &app, None, &m, &p, b, Some(&mut c.timer_changes));
            if status >= 400 {
                if let Some(msg) = json_msg(&json) {
                    c.line(3, log_cut(alloc::format!("timers: {msg}")));
                }
            }
            let head = spark_proto::RespHead { status, headers: vec![("content-type".into(), "application/json".into())] };
            return fetch::Step::Reply(fetch::answer_binding(Some(&mut c.fetches), &call, head, json));
        }
        // `env.UNO` of the app (docs/AI_NODE.md): the manager calls the Uno API itself, through
        // the fetch PD; the call parks on it like a fetch (review 11.11: no wait in place)
        if let Some((m, p, b)) = timers::binding_call_to(&call, uno_machine_rules::HOST) {
            let bind = match admit(&call, c) {
                Ok(bind) => bind,
                Err(step) => return step,
            };
            if !json::json_fits(b) {
                return too_large(&call, c);
            }
            let step = self.machines.handle(&mut c.fetches, uno_conf, tenant, deploy, &mark, &m, &p, b, unix_ms);
            return self.uno_step(c, bind, step);
        }
        // the app's KV (GAPS D1): the plan's limits and the month's lease first
        let kvb_req = timers::binding_call_to(&call, KV_BATCH_HOST);
        if kvb_req.is_some() {
            if let Err(step) = admit(&call, c) {
                return step;
            }
        }
        let kv_ops = match &kvb_req {
            Some((_, p, b)) => Some(kv_batch_ops(p, b)),
            None => kv_call_ops(&call),
        };
        let gate = kv_ops.map(|(r, w)| kv_gate(&mut self.kv_grants, &mut self.kv_use, deploy, tenant, r, w, &mut c.kv_in_call));
        // `env.KV.batch` of the app: the node's KV, in the guardian
        if let Some((m, p, b)) = kvb_req {
            let (head, body) = match gate {
                Some(Err(())) => {
                    let head = spark_proto::RespHead { status: 429, headers: vec![("content-type".into(), "application/json".into())] };
                    (head, br#"{"error":"limit","code":"limit","message":"env.KV.batch: the plan's KV limit"}"#.to_vec())
                }
                _ => kv_batch_local(&self.deploys, k, id, call_id, &m, &p, b, gate.and_then(|g| g.ok().flatten())),
            };
            return fetch::Step::Reply(fetch::answer_binding(Some(&mut c.fetches), &call, head, body));
        }
        if let HostCall::AiChat { req } = &call {
            return fetch::ai_chat(&mut c.fetches, req, ai_conf, &mark, unix_ms);
        }
        if let Some(step) = fetch::host_call(&mut c.fetches, &call, unix_ms, &mark, &mut c.lines) {
            return step;
        }
        let fetches = &c.fetches;
        let mut waited = edge_env(&self.deploys, k, &call, |n| fetches.env_secret(n))
            .or_else(|| space_local(&self.deploys, k, id, call_id, &call))
            .or_else(|| kv_local(&self.deploys, k, id, call_id, &call, gate))
            .unwrap_or_else(|| Waited::Result(result_err(ErrCode::Unavailable)));
        while let Waited::Job(h, v, deadline) = waited {
            self.op_run(h, &v);
            waited = wait_space_result(id, call_id, deadline);
        }
        fetch::Step::Reply(match waited {
            Waited::Result(blob) => blob,
            // the gateway's session ended meanwhile: not this request's business
            Waited::LinkDown => result_err(ErrCode::Unavailable),
            Waited::Cancelled | Waited::Job(..) => result_err(ErrCode::Timeout),
        })
    }

    /// The main loop's turn for the entry's waiting requests: parked calls whose answer came (or
    /// whose time is up) go on, each once; queued requests take the cells that freed.
    fn edge_tick(&mut self) {
        fetch::drain();
        if !self.parked.is_empty() {
            for mut c in core::mem::take(&mut self.parked) {
                // its answer is a stream on its way
                if c.relay.is_some() {
                    self.relay_go(c);
                    continue;
                }
                // parked in the middle of a body in parts: its time, a part or a word still to send
                if let Some((x, deadline)) = c.xfer.take() {
                    let live = c.own_cell() && unsafe { eng_cell_live(c.k) };
                    if !live {
                        self.edge_drive(c, Err(StepErr::Killed));
                    } else if unsafe { eng_now() } >= deadline {
                        c.xfer = Some((x, deadline));
                        self.xfer_abort(c, Outcome::WallLimit);
                    } else {
                        match x {
                            Xfer::Out(x) if x.held.is_some() => self.body_out_go(c, x, deadline),
                            Xfer::In(mut b) if b.ask => {
                                b.ask = !edge_try(&spark_bmsg::more(c.r.inv, b.edge_off as usize, false), &[]);
                                c.xfer = Some((Xfer::In(b), deadline));
                                self.parked.push(c);
                            }
                            x => {
                                c.xfer = Some((x, deadline));
                                self.parked.push(c);
                            }
                        }
                    }
                    continue;
                }
                let w = c.wait.as_ref().and_then(|p| fetch::wake(&mut c.fetches, p));
                let Some(w) = w else {
                    self.parked.push(c);
                    continue;
                };
                c.wait = None;
                let step = self.edge_woke(&mut c, w);
                let Some(m) = self.edge_settle(&mut c, step) else {
                    // `env.UNO` waits again (its next request, a pause)
                    self.parked.push(c);
                    continue;
                };
                self.ea.resumed += 1;
                let out = if c.own_cell() && unsafe { eng_cell_live(c.k) } { step_edge(c.k, &m) } else { Err(StepErr::Killed) };
                self.edge_drive(c, out);
            }
        }
        if !self.queue.is_empty() {
            let (now, limit) = (unsafe { eng_now() }, ms_ticks(EDGE_QUEUE_MS));
            for r in core::mem::take(&mut self.queue) {
                if now.saturating_sub(r.t_rx) >= limit {
                    self.ea.queue_expired += 1;
                    self.edge_refused(r, Outcome::Unavailable);
                } else if self.edge_can_start(r.deploy) {
                    self.edge_start(r);
                } else {
                    self.queue.push_back(r);
                }
            }
        }
    }

    /// When the main loop must look again with no message from anyone (`eng_now` ticks): the
    /// first parked deadline, the fetch ring every [`EDGE_RECHECK_MS`], the oldest queued request.
    fn edge_deadline(&self) -> Option<u64> {
        let now = unsafe { eng_now() };
        let parked = self.parked.iter().filter_map(|c| c.wait.as_ref().map(|p| p.deadline())).min().map(|d| d.min(now + ms_ticks(EDGE_RECHECK_MS)));
        let queued = self.queue.iter().map(|r| r.t_rx.saturating_add(ms_ticks(EDGE_QUEUE_MS))).min();
        // a body in parts: its time; sooner if something waits for room in the edge's ring
        let xfer = self.parked.iter().filter_map(|c| c.xfer.as_ref()).map(|(x, d)| match x {
            Xfer::Out(BodyOut { held: Some(_), .. }) | Xfer::In(BodyIn { ask: true, .. }) => (*d).min(now + ms_ticks(EDGE_RECHECK_MS)),
            _ => *d,
        });
        let relay = self.parked.iter().filter_map(|c| c.relay.as_ref()).map(|r| r.deadline.min(now + ms_ticks(EDGE_RECHECK_MS))).min();
        [parked, queued, xfer.min(), relay].into_iter().flatten().min()
    }

    /// Every cell of `deploy` goes, for a reason that is not an eviction (the deploy is going or
    /// being replaced): a request parked in one ends first — `Unavailable` to the edge (its call
    /// goes back to the lease), its fetches cancelled.
    fn drop_cells(&mut self, deploy: u64) {
        // an answer that only relays its stream has no cell of the deploy's: it goes on
        let (gone, keep): (Vec<EdgeCall>, Vec<EdgeCall>) = core::mem::take(&mut self.parked).into_iter().partition(|c| c.r.deploy == deploy && c.relay.is_none());
        self.parked = keep;
        for c in gone {
            self.ea.dropped += 1;
            edge_done(c.r.inv, Outcome::Unavailable as u64, c.r.component, None, 0, us_since(c.t_cell), c.r.timer.is_some());
            if c.own_cell() {
                self.forget_cell(c.k);
                unsafe { eng_cell_destroy(c.k) };
            }
            self.edge_end(c);
        }
        warm_prune();
        while let Some(k) = warm().of(deploy) {
            warm().forget(k);
            unsafe { eng_cell_destroy(k as i32) };
        }
    }

    fn do_deploy(&mut self, deploy: u64, code: [u8; 32], bundle: Option<[u8; 32]>, mem_bytes: u64, sig: [u8; 32]) -> Option<Vec<u8>> {
        let Some(&(code_region, kind)) = self.artifacts.get(&code) else { return Some(b"code artifact was not uploaded".to_vec()) };
        let bundle_region = match bundle {
            Some(h) => match self.artifacts.get(&h) {
                Some(&(r, _)) => r,
                None => return Some(b"bundle artifact was not uploaded".to_vec()),
            },
            None => -1,
        };
        let _ = kind;
        self.lru.touch(&code);
        if let Some(h) = &bundle {
            self.lru.touch(h);
        }
        if !(MEM_MIN..=MEM_MAX).contains(&mem_bytes) {
            return Some(alloc::format!("per-cell memory {} MiB is outside {}..={} MiB", mem_bytes >> 20, MEM_MIN >> 20, MEM_MAX >> 20).into_bytes());
        }
        // A redeploy under the same id replaces the old one and its warm cell; a new id is one
        // more entry, up to `MAX_DEPLOYS`.
        match self.deploys.put(deploy, Deploy { code_region, bundle_region, mem_bytes, idle: 0, component: false, tenant: 0, app: Vec::new(), sig, edge: None }) {
            Ok(Some(_)) => {
                self.drop_cells(deploy);
                // The number is another deploy's now: no name may go on reaching it as the one
                // before (a deploy that gets no route of its own — a system one — would keep it).
                self.routes.retain(|_, d| *d != deploy);
            }
            Ok(None) => {}
            Err(Full) => return Some(alloc::format!("deploy refused: this system holds {MAX_DEPLOYS} deploys already").into_bytes()),
        }
        None
    }

    /// `invoke`: the message for the cell as the broker built it from the gateway's `Invoke`
    /// (limits, seed, time, public env, head, body). The manager takes the two limits it enforces
    /// itself from the message header and does not look inside.
    fn do_invoke(&mut self, id: u64, deploy: u64, cpu_limit_us: u64, wall_us: u64, invoke: &[u8]) {
        self.do_invoke_to(Reply::Broker, id, deploy, cpu_limit_us, wall_us, invoke)
    }

    /// A job of the data service (`K_OP_RUN` on the guardian's ring, DATA_LINK.md §5.2 (6a)): an
    /// invocation like any other, run on the gateway's `OPRUN_DEPLOY`, whose frames go back to the
    /// guardian. No deploy under that number yet (the session is new, or its gateway has no
    /// `fnd-oprun`) → `Done { Unavailable }`, and the guardian answers its request `503`.
    fn op_run(&mut self, h: MsgHdr, invoke: &[u8]) {
        if let Some(g) = glink() {
            g.jobs += 1;
        }
        self.do_invoke_to(Reply::Guardian, h.inv, h.a, h.b, h.c, invoke)
    }

    fn do_invoke_to(&mut self, to: Reply, id: u64, deploy: u64, cpu_limit_us: u64, wall_us: u64, invoke: &[u8]) {
        let Some(d) = self.deploys.get(deploy) else {
            reply_frame(to, id, &Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() });
            return;
        };
        // One invocation at a time per cell: reuse the warm cell if it is idle and alive (a cell
        // can be stopped or evicted between invocations), else create one — a cold start, with its
        // own CPU allowance, whatever the reason the cell was gone. The CPU limit is armed per
        // invocation: the cell's epoch callback stops the guest at `limits.cpu_us` of kernel CPU,
        // and the engine's backstop kills the cell at that plus a grace.
        let (code_region, bundle_region, mem_bytes, idle) = (d.code_region, d.bundle_region, d.mem_bytes, d.idle);
        let t_rx = unsafe { eng_now() };
        let mut trace = Trace::default();
        let k = match warm_cell(deploy) {
            Some(k) => k,
            None => {
                trace.cold = true;
                let t_acq = unsafe { eng_now() };
                // If the machine has no slot or no memory for it, the engine has idle cells of
                // other deploys evicted first (`spark_reclaim`).
                let k = unsafe { eng_cell_create(code_region, bundle_region, mem_bytes) };
                trace.acquire_us = us_since(t_acq);
                if k < 0 {
                    let (outcome, text) = match k {
                        -3 => (Outcome::Oom, "the deploy's per-cell memory cannot hold a cell"),
                        -2 => (Outcome::Unavailable, "the machine is out of memory for cells"),
                        _ => (Outcome::Unavailable, "no free cell slot"),
                    };
                    reply_frame(to, id, &Frame::Error { text: text.as_bytes().to_vec() });
                    reply_frame(to, id, &Frame::Done { outcome, usage: Usage::default() });
                    return;
                }
                warm().put(k as usize, Warm { deploy, serial: unsafe { eng_cell_serial(k) }, idle, last: t_rx });
                k
            }
        };
        trace.cell = k as u32;
        // While it serves it is no victim; its idle time counts from the end of the request. An op
        // run while an app's cell waits for it (6b) gives the slot back to that cell.
        let outer = warm().serving;
        warm().serving = Some(k as usize);
        self.pump(to, id, k, invoke, trace, t_rx, cpu_limit_us, wall_us);
        warm().serving = outer;
        warm().touch(k as usize, unsafe { eng_now() });
    }
}

#[cfg(feature = "hwbench")]
mod bench;

/// Set in the id of the manager's own calls to the guardian and of its timers' calls (docs/TIMERS_NODE.md):
/// the gateway's invocation ids and the edge's requests never reach this bit.
const TIMERS_ID_BIT: u64 = 1 << 62;

/// One app's timers record in the guardian (`/internal/timers-rec`, docs/TIMERS_NODE.md): `GET`
/// (`Ok(None)`: none there), `PUT` the record, `DELETE`. Waits for the answer as a cell's space
/// call does; the guardian's jobs that come meanwhile are kept for the loop. No guardian, no wall
/// clock, a session that ends meanwhile: `Unavailable`.
fn timers_rec(id: u64, account: u64, app: &str, method: &str, body: &[u8]) -> Result<Option<Vec<u8>>, ErrCode> {
    let head = timers_head(account, app, method).ok_or(ErrCode::Unavailable)?;
    match guardian_local(id, 1, head, body) {
        Ok(spark_proto::HostReply::Bytes(b)) => Ok(Some(b)),
        Ok(_) => Ok(None),
        Err(ErrCode::NotFound) if method == "GET" => Ok(None),
        Err(e) => Err(e),
    }
}

/// The head of a request for `app`'s timers record (`None`: no wall clock yet).
fn timers_head(account: u64, app: &str, method: &str) -> Option<alloc::string::String> {
    let now_ms = clock::now_ns() / 1_000_000;
    if now_ms == 0 {
        return None;
    }
    let mut head = alloc::string::String::with_capacity(192);
    head.push_str(&alloc::format!("{{\"method\":\"{method}\",\"path\":\"/internal/timers-rec\",\"query\":\"\",\"headers\":[[\"x-uno-account\",\"{account}\"],[\"x-uno-app\",\""));
    push_json(&mut head, app);
    head.push_str(&alloc::format!("\"],[\"x-uno-now\",\"{now_ms}\"]]}}"));
    Some(head)
}

/// [`timers_rec`] sent without waiting for its answer (`Timers::later`, `Manager::timers_answer`).
/// False: it did not go (no guardian, no clock).
fn timers_rec_send(id: u64, account: u64, app: &str, method: &str, body: &[u8]) -> bool {
    timers_head(account, app, method).is_some_and(|head| guardian_send(id, 1, head, body).is_ok())
}

/// A page of the list of all apps' records (`LIST`, `uno_guardian_link::kv::timers_list`) sent
/// without waiting, from after `after`. False: it did not go.
fn timers_list_send(id: u64, after: Option<&str>) -> bool {
    let mut head = alloc::string::String::from("{\"method\":\"LIST\",\"path\":\"/internal/timers-rec\",\"query\":\"\",\"headers\":[[\"x-uno-after\",\"");
    push_json(&mut head, after.unwrap_or(""));
    head.push_str("\"]]}");
    guardian_send(id, 1, head, &[]).is_ok()
}

/// The guardian's answer to a record the loop sent without waiting: a manager's own id
/// ([`TIMERS_ID_BIT`]), not one of a cell's calls in a timer's call (those have [`EDGE_ID_BIT`] too).
fn is_timers_later(h: &MsgHdr) -> bool {
    h.inv & (TIMERS_ID_BIT | EDGE_ID_BIT) == TIMERS_ID_BIT && h.a == 1
}

/// One request of the manager's own to the guardian, queued on its ring; the answer is a
/// `K_SPACE_RESULT` with `inv` = `id`, `a` = `call`.
fn guardian_send(id: u64, call: u32, head: alloc::string::String, body: &[u8]) -> Result<(), ErrCode> {
    if !glink().is_some_and(|g| !g.broken) {
        return Err(ErrCode::Unavailable);
    }
    let bytes = encode(id, &Frame::GuardianReq { head: head.into_bytes(), body: body.to_vec() });
    if bytes.len() > spark_bmsg::GUARDIAN_CALL_MAX {
        return Err(ErrCode::TooLarge);
    }
    let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
    h.inv = id;
    h.a = call as u64;
    if !gsend(h, &bytes) {
        return Err(ErrCode::Unavailable);
    }
    Ok(())
}

/// One request of the manager's own to the guardian over its ring (`head`: the request's JSON
/// head), answered with a `HostResult` (`/internal/timers-rec`, `/internal/kv-batch/…`; at most
/// [`spark_bmsg::GUARDIAN_CALL_MAX`], in parts: a batch with a 1 MiB value in base64). Waits for
/// the answer as a cell's space call does; the guardian's jobs that come meanwhile are kept for the
/// loop. No guardian, a session that ends meanwhile: `Unavailable`.
fn guardian_local(id: u64, call: u32, head: alloc::string::String, body: &[u8]) -> spark_proto::HostResult {
    guardian_send(id, call, head, body)?;
    let deadline = unsafe { eng_now() } + SPACE_LOCAL_WAIT_S * unsafe { eng_freq() };
    loop {
        match wait_space_result(id, call, deadline) {
            Waited::Result(v) => {
                return match spark_proto::head_from_bytes::<CellIn>(&v) {
                    Some(CellIn::Result { result }) => result,
                    _ => Err(ErrCode::Internal),
                };
            }
            // a job of the data service: the loop runs it next
            Waited::Job(jh, jv, _) => match glink() {
                Some(g) => g.pending.push_back((jh, jv)),
                None => return Err(ErrCode::Unavailable),
            },
            Waited::Cancelled | Waited::LinkDown => return Err(ErrCode::Unavailable),
        }
    }
}

/// The reserved origin of `env.KV.batch` / `env.KV.getWithVersion` (spark-gw `kv_batch::HOST`).
const KV_BATCH_HOST: &str = "kv.uno.invalid";

/// `env.KV.batch` / `env.KV.getWithVersion` of a cell in a request from the edge (GAPS D1): the
/// app's `fetch` to [`KV_BATCH_HOST`] goes to the guardian (`/internal/kv-batch` + its path, the
/// body as the app sent it), vouched like a `Kv*` call ([`kv_local`]); the guardian answers the
/// app's HTTP answer (JSON, the gateway's statuses). No guardian: 503, as the gateway's KV that
/// cannot do it atomically.
fn kv_batch_local(deploys: &Deploys<Deploy, MAX_DEPLOYS>, k: i32, id: u64, call_id: u32, method: &str, path: &str, body: &[u8], lim: Option<(u64, u64)>) -> (spark_proto::RespHead, Vec<u8>) {
    let json_head = |status| spark_proto::RespHead { status, headers: vec![("content-type".into(), "application/json".into())] };
    let refuse = |status: u16, code: &str, message: &str| (json_head(status), alloc::format!("{{\"error\":\"{code}\",\"code\":\"{code}\",\"message\":\"env.KV.batch: {message}\"}}").into_bytes());
    let Some(d) = warm().get(k as usize).and_then(|w| deploys.get(w.deploy)) else { return refuse(403, "denied", "this app has no such KV") };
    if d.tenant == 0 || d.app.is_empty() {
        return refuse(403, "denied", "this app has no such KV");
    }
    // The gateway's batch bound (GAPS D1b): one value of the plan's largest in base64 and 64 KiB
    // around it; more is 413 here, before a byte goes to the guardian (no grant: the node's 1 MiB).
    if body.len() > kv_batch_body_max(lim.map_or(1 << 20, |(_, v)| v)) {
        return refuse(413, "too-large", "a value over the plan's size");
    }
    let mut head = alloc::string::String::with_capacity(320);
    head.push_str("{\"method\":\"");
    push_json(&mut head, method);
    head.push_str("\",\"path\":\"/internal/kv-batch");
    push_json(&mut head, path.split('?').next().unwrap_or(""));
    head.push_str(&alloc::format!("\",\"query\":\"\",\"headers\":[[\"x-uno-account\",\"{}\"],[\"x-uno-app\",\"", d.tenant));
    push_json(&mut head, &alloc::string::String::from_utf8_lossy(&d.app));
    head.push_str(&alloc::format!("\"],[\"x-uno-invocation\",\"{id}\"]"));
    if let Some(p) = d.edge.as_ref() {
        head.push_str(&alloc::format!(",[\"x-uno-now\",\"{}\"]", p.now_ns() / 1_000_000));
    }
    push_kv_limits(&mut head, lim);
    head.push_str("]}");
    match guardian_local(id, call_id, head, body) {
        Ok(spark_proto::HostReply::HttpResp { head, body }) => (head, body),
        Ok(_) => refuse(500, "internal", "KV error"),
        Err(ErrCode::TooLarge) => refuse(413, "too-large", "a value over the plan's size"),
        Err(ErrCode::Timeout) => refuse(504, "timeout", "the node's KV did not answer in time"),
        Err(_) => refuse(503, "unavailable", "this Spark's KV cannot do it atomically"),
    }
}

impl Manager {
    /// Deployed apps whose timers record may not be read yet ([`timers::Timers::unloaded`]: kept
    /// by deploys and `timers_tick`, not a look through every route on each turn of the loop).
    fn timers_unloaded(&self) -> bool {
        glink().is_some() && self.timers.unloaded
    }

    /// The app's record read from the guardian, once a session. False: it could not be (no clock,
    /// no answer) — tried again.
    fn timers_ensure(&mut self, tenant: u64, app: &str) -> bool {
        if tenant == 0 || app.is_empty() || glink().is_none() {
            return false;
        }
        if self.timers.is_loaded(tenant, app) {
            return true;
        }
        let id = self.timers.next_id();
        match timers_rec(id, tenant, app, "GET", &[]) {
            Ok(rec) => {
                self.timers.loaded_from(tenant, app, rec.as_deref());
                true
            }
            Err(_) => {
                self.timers.st.store_errors += 1;
                false
            }
        }
    }

    /// The app's record written as the book has it now (no timers left: deleted). An error: it did
    /// not go (the guardian's refusal, `Limit` when the node's data is at its ceiling); the app is
    /// read again before its timers are used.
    fn timers_store(&mut self, tenant: u64, app: &str) -> Result<(), ErrCode> {
        let id = self.timers.next_id();
        let r = match self.timers.book.app_json(app) {
            Some(b) => timers_rec(id, tenant, app, "PUT", &b),
            None => timers_rec(id, tenant, app, "DELETE", &[]),
        };
        match r {
            Ok(_) => {
                self.timers.st.stored += 1;
                Ok(())
            }
            Err(e) => {
                self.timers.st.store_errors += 1;
                self.timers.forget(app);
                Err(e)
            }
        }
    }

    /// The app's record asked of the guardian without waiting ([`Manager::timers_answer`] takes it).
    fn timers_load_later(&mut self, tenant: u64, app: &str) {
        let id = self.timers.next_id();
        if timers_rec_send(id, tenant, app, "GET", &[]) {
            let deadline = unsafe { eng_now() } + SPACE_LOCAL_WAIT_S * unsafe { eng_freq() };
            self.timers.later.load(id, tenant, app, deadline);
        } else {
            self.timers.st.store_errors += 1;
        }
    }

    /// [`Manager::timers_store`] without waiting: the record as the book has it now goes to the
    /// guardian; `fire`, the call whose attempt it notes, is made once it is written
    /// ([`Manager::timers_answer`]). Did not go: the app is read again, nothing is called.
    fn timers_store_later(&mut self, tenant: u64, app: &str, fire: Option<uno_timers::Due>) {
        let id = self.timers.next_id();
        let sent = match self.timers.book.app_json(app) {
            Some(b) => timers_rec_send(id, tenant, app, "PUT", &b),
            None => timers_rec_send(id, tenant, app, "DELETE", &[]),
        };
        if sent {
            let deadline = unsafe { eng_now() } + SPACE_LOCAL_WAIT_S * unsafe { eng_freq() };
            self.timers.later.store(id, tenant, app, fire, deadline);
        } else {
            self.timers.st.store_errors += 1;
            self.timers.forget(app);
        }
    }

    /// The guardian's answer to a record sent without waiting ([`is_timers_later`]).
    fn timers_answer(&mut self, h: &MsgHdr, blob: &[u8]) {
        let r = match spark_proto::head_from_bytes::<CellIn>(blob) {
            Some(CellIn::Result { result: Ok(spark_proto::HostReply::Bytes(b)) }) => Ok(Some(b)),
            Some(CellIn::Result { result: Ok(_) | Err(ErrCode::NotFound) }) => Ok(None),
            _ => Err(()),
        };
        match self.timers.later.answer(h.inv, r) {
            None | Some(Answered::Stale) => {}
            Some(Answered::Loaded { account, app, rec }) => {
                if !self.timers_deployed(account, &app) {
                    // gone from here before its record came (review 11.11): the record goes to the
                    // index of apps not deployed, for the gateway to load before its timers
                    let next = rec.as_deref().and_then(|b| serde_json::from_slice::<uno_timers::AppTimers>(b).ok()).and_then(|a| a.timers.iter().map(|t| t.next_ms).min());
                    if let Some(next) = next {
                        self.timers.sleeping.insert(account, &app, next);
                    }
                } else if !self.timers.is_loaded(account, &app) {
                    self.timers.loaded_from(account, &app, rec.as_deref());
                }
            }
            Some(Answered::Listed { page: Some(b) }) => self.timers_listed(&b),
            Some(Answered::Listed { page: None }) => self.timers.st.store_errors += 1, // asked again next round
            Some(Answered::Dropped { ok, .. }) => {
                if ok {
                    self.timers.st.dropped += 1;
                } else {
                    self.timers.st.store_errors += 1;
                }
            }
            Some(Answered::Stored { fire }) => {
                self.timers.st.stored += 1;
                // not ended or dropped meanwhile (the app forgotten, deleted, a new session)
                if let Some(d) = fire.filter(|d| self.timers.book.is_inflight(&d.app, &d.timer.id)) {
                    // a call that waits for its fetch ends later, in its own turn ([`Manager::edge_over`])
                    if let Some(status) = self.timers_fire(&d) {
                        self.timer_end(&d, status);
                    }
                }
            }
            Some(Answered::Failed { app }) => {
                self.timers.st.store_errors += 1;
                self.timers.forget(&app);
            }
        }
    }

    /// Is `app` of `account` deployed here (its name routes to a deploy of that account)?
    fn timers_deployed(&self, account: u64, app: &str) -> bool {
        self.routes.get(app.as_bytes()).and_then(|&d| self.deploys.get(d)).is_some_and(|d| d.tenant == account)
    }

    /// The app's last deploy here is gone (the gateway unloaded it, or it was deleted): its timers
    /// leave the book for the index of records of apps not here, with their soonest moment — the
    /// gateway loads it again before then (`uno_timers::due`). A call of it under way ends without
    /// a mark in the book; its attempt is in the record (at least once).
    fn timers_sleep(&mut self, tenant: u64, app: &str) {
        if !self.timers.is_loaded(tenant, app) {
            // not read yet: in the index from the list if it was not deployed then; else read now
            // (or by the read under way), the answer goes to the index (`timers_answer`; review 11.11)
            if !self.timers.later.loading(app) && self.timers.later.len() < timers::LATER_MAX {
                self.timers_load_later(tenant, app);
            }
            return;
        }
        if let Some(next) = self.timers.book.app(app).filter(|a| a.account == tenant).and_then(|_| self.timers.book.next_due_of(app)) {
            self.timers.sleeping.insert(tenant, app, next);
        }
        self.timers.forget(app);
    }

    /// A page of the list of all apps' records: those not deployed here go into the index.
    fn timers_listed(&mut self, page: &[u8]) {
        #[derive(serde::Deserialize)]
        struct Page {
            items: Vec<(u64, alloc::string::String, u64)>,
            after: Option<alloc::string::String>,
        }
        let Ok(p) = serde_json::from_slice::<Page>(page) else {
            self.timers.st.store_errors += 1;
            return;
        };
        for (account, app, next) in p.items {
            if !self.timers_deployed(account, &app) {
                self.timers.sleeping.insert(account, &app, next);
            }
        }
        match p.after {
            Some(a) => self.timers.list_after = Some(a),
            None => self.timers.listed = true,
        }
    }

    /// The gateway's ask (`TimersApi` of deploy 0 on [`uno_timers::due::PATH`]): which apps to load
    /// before their timers, which to keep, which records to check; its `gone` deleted here.
    fn timers_due(&mut self, body: &[u8]) -> (u16, Vec<u8>) {
        self.timers.st.due_asks += 1;
        let Ok(ask) = serde_json::from_slice::<uno_timers::due::Ask>(body) else { return timers::error_json(400, "bad_request", "the ask does not read") };
        let now = clock::now_ns() / 1_000_000;
        if now == 0 {
            return timers::error_json(503, "unavailable", "the node does not know the time yet; try again in a moment");
        }
        let (routes, deploys) = (&self.routes, &self.deploys);
        let deployed = |account: u64, app: &str| routes.get(app.as_bytes()).and_then(|&d| deploys.get(d)).is_some_and(|d| d.tenant == account);
        let gone = self.timers.sleeping.take_gone(&ask.gone, deployed);
        let until = now.saturating_add(ask.ahead_ms);
        let t = &self.timers;
        let keep: Vec<(u64, alloc::string::String)> = t
            .book
            .apps()
            .filter_map(|a| Some((t.book.app(a)?.account, a, t.book.next_due_of(a)?)))
            .filter(|(acc, a, next)| *next <= until && deployed(*acc, a))
            .map(|(acc, a, _)| (acc, a.into()))
            .collect();
        let listed = t.listed;
        let reply = self.timers.sleeping.reply(now, ask.ahead_ms, deployed, keep, listed);
        let deadline = unsafe { eng_now() } + SPACE_LOCAL_WAIT_S * unsafe { eng_freq() };
        for (account, app) in gone {
            let id = self.timers.next_id();
            if timers_rec_send(id, account, &app, "DELETE", &[]) {
                self.timers.later.drop_rec(id, account, &app, deadline);
            }
        }
        (200, serde_json::to_vec(&reply).unwrap_or_default())
    }

    /// One call of `env.TIMERS` of `app` (account `tenant`): from its cell (`free` as the node heard
    /// the plan) or from the gateway (`free` as it says). What changed is in the journal before the
    /// answer goes.
    /// `changes`: of a cell's call, how many more changes it may make ([`timers::CHANGES_MAX`] a
    /// call: each waits for the guardian's journal); the gateway's `TimersApi` — one a message.
    fn timers_api(&mut self, tenant: u64, app: &str, free: Option<bool>, method: &str, path: &str, body: &[u8], changes: Option<&mut u32>) -> (u16, Vec<u8>) {
        match free {
            None => self.timers.st.bindings += 1,
            Some(_) => self.timers.st.api += 1,
        }
        if tenant == 0 || app.is_empty() || app.starts_with('_') {
            return timers::error_json(403, "off", "timers are for deployed apps");
        }
        if glink().is_none() {
            return timers::error_json(403, "off", "timers are not on for this node");
        }
        // the body is built as a `Value` (`Book::set`): not past what the manager's heap can take,
        // on every path — the entry's, the gateway's, the owner's API (review 11.11)
        if !json::json_fits(body) {
            return timers::error_json(413, "too_large", "the request's JSON is too large for this node");
        }
        let change = matches!(method, "POST" | "PUT" | "DELETE");
        if change && changes.as_deref() == Some(&0) {
            return timers::error_json(429, "limit", &alloc::format!("at most {} timer changes in one call; set the rest in the next", timers::CHANGES_MAX));
        }
        let now = clock::now_ns() / 1_000_000;
        if now == 0 {
            return timers::error_json(503, "unavailable", "the node does not know the time yet; try again in a moment");
        }
        if !self.timers_ensure(tenant, app) {
            return timers::error_json(503, "unavailable", "the node's store did not answer; try again in a moment");
        }
        let free = free.unwrap_or_else(|| self.timers.free(tenant));
        let t = &mut self.timers;
        let a = t.book.api(&t.limits, tenant, app, free, method, path, body, now);
        if let (true, Some(n)) = (a.changed.is_some(), changes) {
            *n -= 1;
        }
        if a.changed.is_some() {
            if let Err(e) = self.timers_store(tenant, app) {
                return timers::store_refused(e, "the node's store did not take it; nothing was changed, try again");
            }
        }
        (a.status, serde_json::to_vec(&a.json).unwrap_or_default())
    }

    /// The app of `deploy` of this session: its account and name.
    fn timers_app(&self, deploy: u64) -> Option<(u64, alloc::string::String)> {
        let d = self.deploys.get(deploy).filter(|d| d.tenant != 0 && !d.app.is_empty())?;
        Some((d.tenant, alloc::string::String::from_utf8_lossy(&d.app).into_owned()))
    }

    /// `TimersApi` of the gateway (the gateway's path, the owner's API). `DELETE /v1/timers`: the
    /// app is gone, its timers go with it.
    fn timers_gateway(&mut self, deploy: u64, free: bool, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        if deploy == 0 && path == uno_timers::due::PATH {
            return self.timers_due(body);
        }
        let Some((tenant, app)) = self.timers_app(deploy) else { return timers::error_json(404, "not_found", "no such deploy on this node") };
        self.timers.set_plan(tenant, free);
        if method == "DELETE" && path.split('?').next() == Some("/v1/timers") {
            self.timers.st.api += 1;
            if !self.timers_ensure(tenant, &app) {
                return timers::error_json(503, "unavailable", "the node's store did not answer; try again in a moment");
            }
            let had = self.timers.book.drop_app(&app);
            if had {
                if let Err(e) = self.timers_store(tenant, &app) {
                    return timers::store_refused(e, "the node's store did not take it; try again");
                }
            }
            return (200, br#"{"deleted":"all"}"#.to_vec());
        }
        self.timers_api(tenant, &app, Some(free), method, path, body, None)
    }

    /// `TimersImport`: the app's timers as the VPS kept them (from before the node, or set by the
    /// app on the spare cells while the node was away), added to the node's own
    /// (`uno_timers::Book::merge_app`: the same id — the VPS's, set later; past the plan's count or
    /// the record's bound, not taken). Before 11.11 the node answered 409 when it had its own and the
    /// VPS dropped its copy: what the app set on the spare cells was lost.
    fn timers_import(&mut self, deploy: u64, json: &[u8]) -> (u16, Vec<u8>) {
        let Some((tenant, app)) = self.timers_app(deploy) else { return timers::error_json(404, "not_found", "no such deploy on this node") };
        if !self.timers_ensure(tenant, &app) {
            return timers::error_json(503, "unavailable", "the node's store did not answer; try again in a moment");
        }
        let Ok(mut rec) = serde_json::from_slice::<uno_timers::AppTimers>(json) else { return timers::error_json(400, "bad_request", "the timers do not read") };
        rec.account = tenant;
        // a call by a timer "later than now" would hold the app's timers back for good (the gap)
        rec.last_ms = rec.last_ms.min(clock::now_ns() / 1_000_000);
        if rec.timers.is_empty() {
            return (200, br#"{"imported":0,"not_taken":0}"#.to_vec());
        }
        let free = self.timers.free(tenant);
        let t = &mut self.timers;
        let (taken, left) = t.book.merge_app(&t.limits, &app, rec, free);
        if taken > 0 {
            if let Err(e) = self.timers_store(tenant, &app) {
                return timers::store_refused(e, "the node's store did not take them; try again");
            }
        }
        self.timers.st.imported += taken as u64;
        if left > 0 {
            log(&alloc::format!("cellmgr: timers: {left} of {app}'s timers from the VPS not taken (the plan's count or the record's size)\n"));
        }
        (200, alloc::format!("{{\"imported\":{taken},\"not_taken\":{left}}}").into_bytes())
    }

    /// Once a second: the apps' records not read yet (every 10 s), then the timers that are due,
    /// each written down as begun before its call goes out (at least once), the end after. Nothing
    /// here waits for the guardian: the reads and writes go, their answers come to the loop
    /// ([`Manager::timers_answer`]); a timer's call goes out once its attempt is written.
    fn timers_tick(&mut self) {
        let (now, f) = unsafe { (eng_now(), eng_freq()) };
        if now < self.timers.next_tick {
            return;
        }
        self.timers.next_tick = now + f;
        // what the guardian did not answer in time: as if it failed (read again)
        for app in self.timers.later.expire(now) {
            self.timers.st.store_errors += 1;
            self.timers.forget(&app);
        }
        if glink().is_none() {
            return;
        }
        if now >= self.timers.next_load {
            let t = &self.timers;
            let mut apps: Vec<(u64, alloc::string::String)> = self
                .routes
                .iter()
                .filter_map(|(a, &dep)| {
                    let d = self.deploys.get(dep)?;
                    let app = alloc::string::String::from_utf8_lossy(a).into_owned();
                    (d.tenant != 0 && !t.is_loaded(d.tenant, &app) && !t.later.loading(&app)).then_some((d.tenant, app))
                })
                .collect();
            let room = timers::LOADS_PER_TICK.min(timers::LATER_MAX.saturating_sub(t.later.len()));
            // none left to read: the loop need not wake for them; a deploy or a forget sets it again
            self.timers.unloaded = !apps.is_empty();
            // all sent: again in 10 s (those that fail); more than a round's: the rest next second
            self.timers.next_load = now + if apps.len() > room { f } else { 10 * f };
            apps.truncate(room);
            for (t, a) in apps {
                self.timers_load_later(t, &a);
            }
        }
        // the records of all apps, a page a round, once a session: those not deployed here are
        // the gateway's to load before their timers (`Manager::timers_due`)
        if !self.timers.listed && !self.timers.later.listing() && self.timers.later.len() < timers::LATER_MAX {
            let id = self.timers.next_id();
            if timers_list_send(id, self.timers.list_after.as_deref()) {
                self.timers.later.list(id, now + SPACE_LOCAL_WAIT_S * f);
            }
        }
        let now_ms = clock::now_ns() / 1_000_000;
        if now_ms == 0 || self.timers.book.count() == 0 || self.timers.later.len() + timers::PER_TICK > timers::LATER_MAX {
            return;
        }
        for d in self.timers.take_due(now_ms) {
            // If this write fails the app is read again and the attempt made once more: at least once.
            self.timers_store_later(d.account, &d.app.clone(), Some(d));
        }
    }

    /// A timer's call is over with `status`: the book takes it (a retry, the next run), the note
    /// goes to the app's log of that call.
    fn timer_end(&mut self, d: &uno_timers::Due, status: u16) {
        let t = &mut self.timers;
        let (changed, note) = t.book.finish(&t.limits, d, status, clock::now_ns() / 1_000_000);
        if let Some(n) = note {
            t.st.retried += n.contains("attempt") as u64;
            if let Some(l) = self.edge_logs.back_mut().filter(|l| l.lines.len() < spark_proto::EDGE_LOG_LINES) {
                l.lines.push((3, log_cut(n)));
            }
        }
        if changed {
            self.timers_store_later(d.account, &d.app, None);
        }
    }

    /// `env.UNO`'s deletions of one-off machines (`machines.rs`): started and looked at, a few out
    /// at once, none waited for.
    fn machines_tick(&mut self) {
        let deploys = &self.deploys;
        let base_of = |dep: u64| {
            let p = deploys.get(dep)?.edge.as_ref()?;
            let b = p.env.iter().find(|(k, _)| k == machines::BASE_VAR)?;
            alloc::string::String::from_utf8(b.1.clone()).ok()
        };
        self.machines.tick(seed, base_of, clock::now_ns() / 1_000_000);
    }

    /// A host call of a cell on the gateway's path that is `env.TIMERS` (or collects one of its
    /// answers): answered here, the message for the cell. Anything else: `None`, to the gateway.
    fn timers_broker(&mut self, k: i32, call: &HostCall, g: &mut GwTimers) -> Option<Vec<u8>> {
        glink()?;
        let msg = |r: Result<spark_proto::HostReply, ErrCode>| postcard::to_allocvec(&CellIn::Result { result: r }).unwrap_or_default();
        let bound = &mut g.bound;
        match call {
            HostCall::FetchWait { ids, .. } => {
                let id = *ids.iter().find(|i| bound.contains_key(i))?;
                let a = bound.remove(&id)?;
                return Some(msg(Ok(spark_proto::HostReply::FetchDone { id, result: Ok(a) })));
            }
            HostCall::FetchDrop { id } => {
                bound.remove(id)?;
                return Some(msg(Ok(spark_proto::HostReply::Unit)));
            }
            _ => {}
        }
        let (method, path, body) = timers::binding_call(call)?;
        // a subrequest like any fetch, and a `FetchStart` of one holds a place among the requests
        // at once until collected (review 11.11): the plan's numbers, counted here — the gateway
        // never sees these calls
        g.calls += 1;
        let start = matches!(call, HostCall::FetchStart { .. });
        if g.calls > g.sub_max || (start && bound.len() >= g.par_max) {
            return Some(msg(Err(ErrCode::Limit)));
        }
        let (tenant, app) = warm().get(k as usize).and_then(|w| self.timers_app(w.deploy)).unwrap_or_default();
        let (status, json) = self.timers_api(tenant, &app, None, &method, &path, body, Some(&mut g.changes));
        let head = spark_proto::RespHead { status, headers: vec![("content-type".into(), "application/json".into())] };
        if let HostCall::FetchStart { .. } = call {
            // numbers of our own, far from the gateway's (from 1 within the invocation)
            let bound = &mut g.bound;
            let id = bound.keys().next_back().map_or(0x4000_0000, |l| l + 1);
            bound.insert(id, (head, json));
            return Some(msg(Ok(spark_proto::HostReply::Int(id as i64))));
        }
        Some(fetch::answer_binding(None, call, head, json))
    }

    /// One call of an app by its timer, served as a request from the entry (the account's grant,
    /// the deploy's limits and environment, the app's log and usage); the status of its answer if
    /// it ended at once, `None` if it ends later ([`Manager::timer_end`] then).
    fn timers_fire(&mut self, d: &uno_timers::Due) -> Option<u16> {
        self.timers.st.fired += 1;
        let Some((deploy, dep)) = self.routes.get(d.app.as_bytes()).and_then(|&id| Some((id, self.deploys.get(id)?))) else { return Some(503) };
        if dep.tenant != d.account {
            // the name is another account's now: theirs are read under their account
            self.timers.forget(&d.app);
            return Some(503);
        }
        let tenant = dep.tenant;
        let component = dep.component;
        let room = if dep.mem_bytes > 2 * CELL_RUNTIME_RESERVE { dep.mem_bytes - CELL_RUNTIME_RESERVE } else { dep.mem_bytes / 2 };
        let Some(pol) = dep.edge.as_ref().filter(|p| p.serve) else {
            use_of(&mut self.edge_use, deploy).off += 1;
            return Some(503);
        };
        let (cpu_us, wall_us) = (pol.limits.cpu_us, pol.limits.wall_us);
        let msg = CellIn::Invoke {
            limits: InvokeLimits { cpu_us, wall_us, mem_bytes: pol.limits.mem_bytes.min(room) },
            seed: seed(),
            realtime_ns: pol.now_ns(),
            env: pol.env.clone(),
            head: timers::request_head(d, self.timers.domain.as_deref(), component),
            body: d.timer.body.as_bytes().to_vec(),
        };
        let at_ns = pol.now_ns();
        if node::overdue(&mut self.node, &self.grants, tenant) {
            use_of(&mut self.edge_use, deploy).unavailable += 1;
            return Some(503);
        }
        let Some(g) = self.grants.get_mut(&tenant).filter(|g| g.calls_left > 0) else {
            use_of(&mut self.edge_use, deploy).quota += 1;
            return Some(429);
        };
        if !g.take(unsafe { eng_now() }, unsafe { eng_freq() }) {
            use_of(&mut self.edge_use, deploy).rate_limited += 1;
            return Some(429);
        }
        g.calls_left -= 1;
        let Ok(bytes) = postcard::to_allocvec(&msg) else { return Some(500) };
        drop(msg);
        let inv = self.timers.next_id();
        let r = EdgeReq { inv, deploy, tenant, component, timer: Some(d.clone()), cpu_us, wall_us, invoke: bytes, more: None, at_ns, method: d.timer.method.clone(), path: d.timer.path.clone(), t_rx: unsafe { eng_now() } };
        self.edge_start(r);
        None
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn manager_main() {
    // Allocator over the heap the engine reserved for us.
    let (mut base, mut size): (usize, usize) = (0, 0);
    unsafe { eng_heap(&mut base, &mut size) };
    unsafe { *BRK.0.get() = Brk { next: base, end: base + size } };
    #[cfg(feature = "hwbench")]
    bench::run();

    // The gateway is behind the broker PD: two rings and a notification each way. Nothing is said
    // until the broker announces a session.
    unsafe { eng_console(false) };
    let (mut from_broker, mut to_broker, mut cap): (usize, usize, usize) = (0, 0, 0);
    unsafe { eng_broker_rings(&mut from_broker, &mut to_broker, &mut cap) };
    unsafe {
        *LINK.0.get() = Some(Link {
            rx: Reader::new(from_broker as *mut u8, cap),
            tx: Writer::new(to_broker as *mut u8, cap),
            broken: false,
            lost: false,
            synthetic: false,
            replay: None,
            replaying: false,
            replay_refused: 0,
            bad_msgs: 0,
        });
    }

    // The edge PD, in images that have one (docs/EDGE_CELLS.md).
    let (mut from_edge, mut to_edge, mut ecap): (usize, usize, usize) = (0, 0, 0);
    if unsafe { eng_edge_rings(&mut from_edge, &mut to_edge, &mut ecap) } == 1 {
        unsafe {
            *EDGE.0.get() = Some(EdgeLink {
                rx: Reader::new(from_edge as *mut u8, ecap),
                tx: Writer::new(to_edge as *mut u8, ecap),
                broken: false,
                bad_msgs: 0,
                tx_dropped: 0,
            });
        }
    }

    // The fetch PD's ring pair, in images that have one (docs/FETCH_NODE.md).
    fetch::init();
    // The node's own time before anything asks for it (GAPS D5): the RTC, as before; the time
    // servers (through the fetch PD), when the image has some, correct it once they agree.
    clock::boot();
    nodetime::init();

    // The guardian PD's ring pair (images with the data service, DATA_LINK.md §5.2 (6)): its ops
    // run in cells here. Absent from the image: no link, nothing changes.
    let (mut from_guardian, mut to_guardian, mut gcap): (usize, usize, usize) = (0, 0, 0);
    if unsafe { eng_guardian_rings(&mut from_guardian, &mut to_guardian, &mut gcap) } != 0 {
        unsafe {
            *GLINK.0.get() = Some(GLink {
                rx: Reader::new(from_guardian as *mut u8, gcap),
                tx: Writer::new(to_guardian as *mut u8, gcap),
                broken: false,
                said: false,
                pending: VecDeque::new(),
                bad_msgs: 0,
                jobs: 0,
                gather: Assembly::new(spark_bmsg::MSG_HDR + spark_bmsg::CALL_MSG_MAX),
                gather_xfer: 0,
                xfer: 0,
            });
        }
    }

    let mut mgr = Manager::new();
    mgr.replay_pack();
    let mut edge_first = false;
    loop {
        // Idle cells go by the manager's own clock, whether or not anyone sends anything: the
        // wait ends at the next idle deadline.
        let mut deadline = idle_sweep();
        if mgr.timers.book.count() > 0 || !mgr.timers.later.is_empty() || mgr.timers_unloaded() || (!mgr.timers.listed && glink().is_some()) {
            deadline = deadline.min(mgr.timers.next_tick.max(unsafe { eng_now() }));
        }
        mgr.timers_tick();
        // The entry's requests parked on their fetch whose answer came (or whose time is up), and
        // those that waited for a cell: before every wait, since a cell's run swallows the fetch
        // PD's notification (its message waits in the ring).
        mgr.edge_tick();
        if let Some(t) = mgr.edge_deadline() {
            deadline = deadline.min(t);
        }
        // The node's clock (GAPS D5): its Roughtime rounds, the boot hold's end, a slew's moves.
        if let Some(t) = nodetime::tick() {
            deadline = deadline.min(t);
        }
        if let Some(t) = clock::tick() {
            deadline = deadline.min(t);
        }
        // The node's own words to its gateway and the accounts' batches without one (`node.rs`).
        if let Some(t) = mgr.node_tick() {
            deadline = deadline.min(t);
        }
        // One-off machines of `env.UNO` whose command ended: their deletions go out with the answer
        // (`machines.rs`); here those queued past the few at once start and the answers of those
        // out are looked at — never waited for. After the entry's turn above, which is where a
        // run's answer comes back (run 123 of 11.11: looked at before it, a deletion queued there
        // waited for whatever woke the manager next).
        if mgr.machines.busy() {
            mgr.machines_tick();
            if let Some(t) = mgr.machines.deadline() {
                deadline = deadline.min(t.min(unsafe { eng_now() } + ms_ticks(EDGE_RECHECK_MS)));
            }
        }
        // The guardian's jobs first: one at a time, between the other messages (every wait returns
        // on the guardian's notification too, so a job never waits for the gateway or the edge).
        if let Some((h, blob)) = guardian_take() {
            match h.kind {
                spark_bmsg::K_OP_RUN => mgr.op_run(h, &blob),
                spark_bmsg::K_SPACE_RESULT if is_timers_later(&h) => mgr.timers_answer(&h, &blob),
                _ => {} // a K_SPACE_RESULT outside a wait for one (6b, reserved): nobody's
            }
            continue;
        }
        match next_any(deadline, &mut edge_first) {
            Some(Ev::Broker(h)) => mgr.handle(h),
            Some(Ev::Edge(h)) => mgr.handle_edge(h),
            None => warm().timer_wakes += 1,
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
