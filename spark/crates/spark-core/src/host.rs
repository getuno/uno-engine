// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark ABI v1 host functions (docs/S1_DESIGN.md §4–§5) on top of Wasmtime, plus per-invocation
//! CPU accounting and limits (§2.3).
//!
//! Platform-independent (`no_std` + `alloc`): the embedding supplies a clock and a [`HostIo`]
//! that executes host calls. In `spark-native` and the dev gateway `HostIo` blocks; inside a seL4
//! PD it will suspend the invocation until the gateway answers (S1, async fibers).
//!
//! CPU accounting: `cpu = (end - start) - time spent inside HostIo::call / HostIo::wait`. Waiting
//! for KV, AI, databases, fetch or a sleep is not CPU. Limits are enforced with Wasmtime epochs:
//! the embedding bumps the engine epoch about every millisecond (a thread natively; in a seL4 cell
//! the cell manager, on every expiry of the cell's 1 ms MCS budget) and the deadline callback below
//! compares the precise CPU and wall time with the limits. A platform that measures CPU itself
//! (seL4: the kernel's scheduling-context consumption) supplies it through [`HostIo::cpu_mark`] /
//! [`HostIo::cpu_now`]; then that figure, not wall-minus-waits, is what the limit is checked against.
//!
//! Besides `spark.*` the linker provides WASI preview 1 ([`crate::wasi`]) so that standard
//! libraries (Rust std, wasi-libc, Go wasip1) work: logs, clocks, random, env, read-only files.
//! With the `component` feature the same `Runner` also runs components (WASI 0.2 + `uno:spark`,
//! `crate::p2`): JS on StarlingMonkey, Python on CPython. Limits and accounting are shared.

use crate::vfs::Bundle;
use crate::wasi::{self, WasiState};
use crate::wt::{CodePlacement, config};
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::NonNull;
use spark_proto::{ErrCode, HostCall, HostReply, HostResult, InvokeLimits, Outcome, START_ALLOWANCE_US, Usage};
use wasmtime::{
    Caller, Engine, Extern, ExternType, InstancePre, Linker, Memory, Module, ResourceLimiter, Store, UpdateDeadline, ValType,
};

/// Executes host calls for one invocation. Implemented by the gateway side.
pub trait HostIo: Send {
    /// Perform `call`. `wall_left_us` is what remains of the invocation's wall budget: use it
    /// as the timeout for network work.
    fn call(&mut self, call: HostCall, wall_left_us: u64) -> HostResult;
    /// Guest log line (already truncated to the per-invocation budget).
    fn log(&mut self, level: u8, text: &[u8]);
    /// Let `us` microseconds pass without running this invocation (WASI `poll_oneoff` on a clock).
    /// Natively the thread sleeps; in a seL4 PD the fiber is parked until the timer fires and other
    /// invocations run meanwhile. Never called with more than the remaining wall budget.
    fn wait(&mut self, us: u64);
    /// Platform CPU meter, exact at this moment (µs this invocation's thread has run, monotonic;
    /// waits do not advance it). It counts from zero at the point where the platform armed the
    /// invocation, so in a cold seL4 cell it includes preparing the runtime, before this code was
    /// reached. Called twice per invocation: when it starts and when guest code starts (the
    /// billing baseline). `None`: the platform has no meter and the runtime measures CPU as wall
    /// time minus waits. In a seL4 cell this is a round trip to the cell manager, which reads the
    /// kernel's figure while the cell is stopped.
    fn cpu_mark(&mut self) -> Option<u64> {
        None
    }
    /// The same meter, cheaply, as of the platform's last tick (it is refreshed on every epoch
    /// tick, i.e. right before the deadline callback runs). Must be `Some` iff `cpu_mark` is.
    fn cpu_now(&mut self) -> Option<u64> {
        None
    }
}

/// Monotonic clock of the platform.
#[derive(Clone, Copy)]
pub struct Clock {
    pub now: fn() -> u64,
    pub ticks_per_sec: u64,
}

impl Clock {
    fn us(&self, ticks: u64) -> u64 {
        (ticks as u128 * 1_000_000 / self.ticks_per_sec as u128) as u64
    }
    pub(crate) fn ns(&self, ticks: u64) -> u64 {
        (ticks as u128 * 1_000_000_000 / self.ticks_per_sec as u128).min(u64::MAX as u128) as u64
    }
    fn ticks(&self, us: u64) -> u64 {
        (us as u128 * self.ticks_per_sec as u128 / 1_000_000).min(u64::MAX as u128) as u64
    }
}

/// Runtime-side safety limits (not tariff limits: those are enforced by the gateway).
pub const MAX_ARG_BYTES: usize = 16 << 20;
pub const MAX_BUFS: usize = 256;
pub const MAX_BUF_BYTES: usize = 64 << 20;
pub const MAX_LOG_BYTES: u32 = 128 << 10;

/// The incoming HTTP request as the gateway serialized it, plus what the platform supplies for
/// this invocation (the cell has no entropy, wall clock or configuration of its own).
pub struct Request {
    /// JSON `{"method","url","headers":[[k,v],...]}`.
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    /// Key of the WASI `random_get` stream; fresh from the gateway's CSPRNG for every invocation.
    pub seed: [u8; 32],
    /// Gateway wall clock (ns since the Unix epoch) when it sent the invocation; WASI realtime
    /// = this + the cell's monotonic time since.
    pub realtime_ns: u64,
    /// Public variables for WASI `environ_*`. Secrets are never here.
    pub env: Vec<(String, String)>,
}

pub struct Finished {
    pub outcome: Outcome,
    pub usage: Usage,
    /// Head JSON `{"status","headers"}` + body, if the guest called `respond`.
    pub response: Option<(Vec<u8>, Vec<u8>)>,
    /// Trap text for the customer's log (never shown to other customers).
    pub error: Option<String>,
}

/// Store data of one invocation.
pub struct Invocation {
    pub(crate) io: Box<dyn HostIo>,
    pub(crate) clock: Clock,
    pub(crate) limits: InvokeLimits,
    pub(crate) req: Request,
    /// The bare bearer of the request's `Authorization`, for `Space*` host calls (the user's
    /// ticket the function acts with; `None` when the request has none).
    pub(crate) bearer: Option<Vec<u8>>,
    /// Head + body for the gateway: the guest's JSON head (`respond`) for core modules, a
    /// postcard [`spark_proto::RespHead`] for components.
    pub(crate) response: Option<(Vec<u8>, Vec<u8>)>,
    /// [`Runner::probe_load`]: stop after the start-up (a shared runtime's `load`), no request.
    pub(crate) probe_only: bool,
    bufs: Vec<Option<Vec<u8>>>,
    buf_bytes: usize,
    /// Invocation start (WASI clocks count from here).
    pub(crate) t_begin: u64,
    /// Start of billed time: guest code after instantiation.
    pub(crate) t_start: u64,
    /// Guest code has started ([`Invocation::begin_guest`]). Before that the invocation is in its
    /// start-up, which is bounded by `START_ALLOWANCE_US` instead of the tariff CPU limit.
    started: bool,
    /// Time spent waiting in host calls and sleeps (not CPU).
    pub(crate) io_ticks: u64,
    hostcalls: u32,
    pub(crate) log_bytes: u32,
    /// Bytes of all linear memories of the instance (a component has several).
    pub(crate) mem_total: usize,
    /// Peak of linear memories + bytes the host holds for the guest (component bodies, fields).
    pub(crate) mem_peak: usize,
    pub(crate) mem_denied: bool,
    pub(crate) stop: Option<Outcome>,
    /// Platform CPU meter (µs) at the invocation's start and when guest code started.
    cpu_begin: Option<u64>,
    cpu_guest: Option<u64>,
    /// CPU charged (µs) when the deadline callback stopped the invocation for its CPU limit.
    stopped_at_us: Option<u64>,
    /// The stop above happened in the start-up (the start allowance), not in guest code.
    stopped_in_start: bool,
    pub(crate) wasi: WasiState,
    #[cfg(feature = "component")]
    pub(crate) p2: crate::p2::State,
}

impl Invocation {
    pub(crate) fn new(mut io: Box<dyn HostIo>, clock: Clock, limits: InvokeLimits, mut req: Request, bundle: Arc<Bundle>) -> Invocation {
        let cpu_begin = io.cpu_mark();
        let t_begin = (clock.now)();
        let env = core::mem::take(&mut req.env);
        let wasi = WasiState::new(bundle, &req.seed, req.realtime_ns, &env);
        let bearer = spark_proto::request_bearer(&req.head);
        Invocation {
            io,
            clock,
            limits,
            req,
            bearer,
            response: None,
            probe_only: false,
            bufs: Vec::new(),
            buf_bytes: 0,
            t_begin,
            t_start: t_begin,
            started: false,
            io_ticks: 0,
            hostcalls: 0,
            log_bytes: 0,
            mem_total: 0,
            mem_peak: 0,
            mem_denied: false,
            stop: None,
            cpu_begin,
            cpu_guest: None,
            stopped_at_us: None,
            stopped_in_start: false,
            wasi,
            #[cfg(feature = "component")]
            p2: crate::p2::State::new(),
        }
    }

    /// Bytes the host holds for the guest outside linear memory (components only).
    pub(crate) fn host_held(&self) -> usize {
        #[cfg(feature = "component")]
        return self.p2.meter.held();
        #[cfg(not(feature = "component"))]
        0
    }

    /// Guest code starts now: the start-up (instance creation, under `START_ALLOWANCE_US`) is
    /// over, billing and the tariff CPU limit begin here. Returns the start-up time (µs, without
    /// host-call waits).
    pub(crate) fn begin_guest(&mut self) -> u64 {
        let now = (self.clock.now)();
        let us = self.clock.us(now.saturating_sub(self.t_begin).saturating_sub(self.io_ticks));
        self.t_start = now;
        self.started = true;
        self.io_ticks = 0;
        self.stop = None;
        self.cpu_guest = self.io.cpu_mark();
        us
    }

    /// The CPU limit in force (µs): the tariff's once guest code runs, the start allowance before.
    fn cpu_limit_us(&self) -> u64 {
        if self.started { self.limits.cpu_us } else { START_ALLOWANCE_US }
    }

    /// CPU (µs) of the current phase so far: guest code since it started — the figure that is
    /// billed and limited by the tariff — or, before that, the start-up since the invocation
    /// began. The platform meter as of its last tick if there is one, else wall time minus
    /// host-call waits.
    ///
    /// With a platform meter the start-up is the meter's whole figure, from its zero, not from our
    /// first mark: the platform's own hard bound (the cell manager's backstop, tariff limit +
    /// `START_ALLOWANCE_US` of the whole invocation) counts from there too, so this soft stop at
    /// `START_ALLOWANCE_US` always comes first, by the tariff limit, also in a cold cell whose
    /// runtime took longer than that to prepare.
    fn cpu_used_us(&mut self, now: u64) -> u64 {
        match self.cpu_guest.or(self.cpu_begin.map(|_| 0)) {
            Some(base) => self.io.cpu_now().unwrap_or(base).saturating_sub(base),
            None => self.clock.us(now.saturating_sub(self.t_start).saturating_sub(self.io_ticks)),
        }
    }

    /// One log entry from the guest (`spark.log`, a stdout/stderr line), cut to what is left of
    /// the per-invocation budget.
    pub(crate) fn log(&mut self, level: u8, text: &[u8]) {
        let room = MAX_LOG_BYTES.saturating_sub(self.log_bytes) as usize;
        let n = text.len().min(room);
        if n > 0 {
            self.log_bytes += n as u32;
            self.io.log(level, &text[..n]);
        }
    }

    fn put_buf(&mut self, b: Vec<u8>) -> i64 {
        if self.buf_bytes + b.len() > MAX_BUF_BYTES {
            return ErrCode::TooLarge.code();
        }
        let free = self.bufs.iter().position(|x| x.is_none());
        let idx = match free {
            Some(i) => i,
            None if self.bufs.len() < MAX_BUFS => {
                self.bufs.push(None);
                self.bufs.len() - 1
            }
            None => return ErrCode::Limit.code(),
        };
        self.buf_bytes += b.len();
        self.bufs[idx] = Some(b);
        idx as i64 + 1 // handle 0 is never valid
    }
    fn buf(&self, h: u32) -> Option<&Vec<u8>> {
        (h as usize).checked_sub(1).and_then(|i| self.bufs.get(i)).and_then(|x| x.as_ref())
    }
    fn drop_buf(&mut self, h: u32) {
        if let Some(i) = (h as usize).checked_sub(1) {
            if let Some(slot) = self.bufs.get_mut(i) {
                if let Some(b) = slot.take() {
                    self.buf_bytes -= b.len();
                }
            }
        }
    }
    /// The ticket a `Space*` call carries: the request's bearer (an explicit per-call ticket, when
    /// the SDK gets one, goes first). Capped at `SPACE_TICKET_MAX`: longer is `None` here and the
    /// host would refuse it anyway.
    pub(crate) fn space_ticket(&self) -> Option<Vec<u8>> {
        self.bearer.clone().filter(|t| t.len() <= spark_proto::SPACE_TICKET_MAX)
    }

    pub(crate) fn hostcall(&mut self, call: HostCall) -> HostResult {
        self.hostcalls += 1;
        let t0 = (self.clock.now)();
        let elapsed = self.clock.us(t0.saturating_sub(self.t_start));
        let left = self.limits.wall_us.saturating_sub(elapsed);
        if left == 0 {
            return Err(ErrCode::Timeout);
        }
        let r = self.io.call(call, left);
        self.io_ticks += (self.clock.now)().saturating_sub(t0);
        r
    }
}

/// Store-wide structural limits. A core module is 1 instance, 1 memory, 1 table; the components
/// of our toolchains (StarlingMonkey, CPython) use well under ten of each.
const MAX_INSTANCES: usize = 64;
const MAX_MEMORIES: usize = 16;
const MAX_TABLES: usize = 64;
const MAX_TABLE_ELEMENTS: usize = 100_000;
/// What the runtime allocates per table slot (a `funcref` / `externref` pointer).
const TABLE_SLOT_BYTES: usize = 8;

impl ResourceLimiter for Invocation {
    /// The tariff's memory limit covers all linear memories of the invocation together, plus
    /// what the host holds for a component (`crate::p2::held`).
    fn memory_growing(&mut self, current: usize, desired: usize, _max: Option<usize>) -> wasmtime::Result<bool> {
        let total = self.mem_total.saturating_sub(current).saturating_add(desired);
        let with_host = total.saturating_add(self.host_held());
        if with_host as u64 > self.limits.mem_bytes {
            self.mem_denied = true;
            return Ok(false);
        }
        self.mem_total = total;
        self.mem_peak = self.mem_peak.max(with_host);
        Ok(true)
    }
    /// The limiter allowed a growth but the platform could not back it (a seL4 cell's own memory
    /// quota is smaller than the tariff's limit plus the runtime): the guest's failure is `oom`.
    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.mem_denied = true;
        Ok(())
    }
    /// A table's slots count toward the same memory limit (a review finding): 64
    /// tables grown to 100,000 slots each were ~51 MiB outside the tariff's limit.
    fn table_growing(&mut self, current: usize, desired: usize, _max: Option<usize>) -> wasmtime::Result<bool> {
        if desired > MAX_TABLE_ELEMENTS {
            return Ok(false);
        }
        let grow = desired.saturating_sub(current).saturating_mul(TABLE_SLOT_BYTES);
        let total = self.mem_total.saturating_add(grow);
        let with_host = total.saturating_add(self.host_held());
        if with_host as u64 > self.limits.mem_bytes {
            self.mem_denied = true;
            return Ok(false);
        }
        self.mem_total = total;
        self.mem_peak = self.mem_peak.max(with_host);
        Ok(true)
    }
    fn instances(&self) -> usize {
        MAX_INSTANCES
    }
    fn memories(&self) -> usize {
        MAX_MEMORIES
    }
    fn tables(&self) -> usize {
        MAX_TABLES
    }
}

type C<'a> = Caller<'a, Invocation>;

fn memory(c: &mut C<'_>) -> Result<Memory, ErrCode> {
    match c.get_export("memory") {
        Some(Extern::Memory(m)) => Ok(m),
        _ => Err(ErrCode::BadArg),
    }
}

fn read(c: &mut C<'_>, ptr: u32, len: u32) -> Result<Vec<u8>, ErrCode> {
    if len as usize > MAX_ARG_BYTES {
        return Err(ErrCode::TooLarge);
    }
    let m = memory(c)?;
    let start = ptr as usize;
    let end = start.checked_add(len as usize).ok_or(ErrCode::BadArg)?;
    m.data(&*c).get(start..end).map(|s| s.to_vec()).ok_or(ErrCode::BadArg)
}

fn write(c: &mut C<'_>, ptr: u32, bytes: &[u8]) -> Result<(), ErrCode> {
    let m = memory(c)?;
    m.write(&mut *c, ptr as usize, bytes).map_err(|_| ErrCode::BadArg)
}

/// Turn a host-call reply into the ABI return value.
fn ret(c: &mut C<'_>, r: HostResult) -> i64 {
    match r {
        Ok(HostReply::Unit) => 0,
        Ok(HostReply::Int(n)) => n,
        Ok(HostReply::Bytes(b)) => c.data_mut().put_buf(b),
        Ok(HostReply::Http { .. } | HostReply::HttpResp { .. } | HostReply::FetchDone { .. }) => ErrCode::Internal.code(),
        Err(e) => e.code(),
    }
}

/// Read arguments, make the call, convert the reply. `build` gets the read byte slices.
macro_rules! args {
    ($c:expr; $($p:expr, $l:expr);+) => {{
        (|| -> Result<_, ErrCode> { Ok(( $( read($c, $p, $l)?, )+ )) })()
    }};
}

fn define(l: &mut Linker<Invocation>) -> wasmtime::Result<()> {
    const M: &str = "spark";

    l.func_wrap(M, "log", |mut c: C<'_>, level: u32, ptr: u32, len: u32| {
        let room = MAX_LOG_BYTES.saturating_sub(c.data().log_bytes);
        let Ok(text) = read(&mut c, ptr, len.min(room)) else { return };
        c.data_mut().log(level.min(255) as u8, &text);
    })?;

    l.func_wrap(M, "buf_len", |c: C<'_>, h: u32| -> i64 {
        c.data().buf(h).map(|b| b.len() as i64).unwrap_or(ErrCode::BadArg.code())
    })?;
    l.func_wrap(M, "buf_read", |mut c: C<'_>, h: u32, off: u32, ptr: u32, len: u32| -> i64 {
        let chunk = match c.data().buf(h) {
            Some(b) => {
                let start = (off as usize).min(b.len());
                let end = start.saturating_add(len as usize).min(b.len());
                b[start..end].to_vec()
            }
            None => return ErrCode::BadArg.code(),
        };
        match write(&mut c, ptr, &chunk) {
            Ok(()) => chunk.len() as i64,
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "buf_drop", |mut c: C<'_>, h: u32| c.data_mut().drop_buf(h))?;

    l.func_wrap(M, "req_head", |mut c: C<'_>| -> i64 {
        let b = c.data().req.head.clone();
        c.data_mut().put_buf(b)
    })?;
    l.func_wrap(M, "req_body", |mut c: C<'_>| -> i64 {
        let b = c.data().req.body.clone();
        c.data_mut().put_buf(b)
    })?;
    l.func_wrap(M, "respond", |mut c: C<'_>, hp: u32, hl: u32, bp: u32, bl: u32| -> i64 {
        if c.data().response.is_some() {
            return ErrCode::BadArg.code();
        }
        match args!(&mut c; hp, hl; bp, bl) {
            Ok((head, body)) => {
                c.data_mut().response = Some((head, body));
                0
            }
            Err(e) => e.code(),
        }
    })?;

    // --- KV ---
    l.func_wrap(M, "kv_get", |mut c: C<'_>, np: u32, nl: u32, kp: u32, kl: u32| -> i64 {
        match args!(&mut c; np, nl; kp, kl) {
            Ok((ns, key)) => {
                let r = c.data_mut().hostcall(HostCall::KvGet { ns, key });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(
        M,
        "kv_put",
        |mut c: C<'_>, np: u32, nl: u32, kp: u32, kl: u32, vp: u32, vl: u32, op: u32, ol: u32| -> i64 {
            match args!(&mut c; np, nl; kp, kl; vp, vl; op, ol) {
                Ok((ns, key, value, opts)) => {
                    let r = c.data_mut().hostcall(HostCall::KvPut { ns, key, value, opts });
                    ret(&mut c, r)
                }
                Err(e) => e.code(),
            }
        },
    )?;
    l.func_wrap(M, "kv_delete", |mut c: C<'_>, np: u32, nl: u32, kp: u32, kl: u32| -> i64 {
        match args!(&mut c; np, nl; kp, kl) {
            Ok((ns, key)) => {
                let r = c.data_mut().hostcall(HostCall::KvDelete { ns, key });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "kv_list", |mut c: C<'_>, np: u32, nl: u32, op: u32, ol: u32| -> i64 {
        match args!(&mut c; np, nl; op, ol) {
            Ok((ns, opts)) => {
                let r = c.data_mut().hostcall(HostCall::KvList { ns, opts });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(
        M,
        "kv_incr",
        |mut c: C<'_>, np: u32, nl: u32, kp: u32, kl: u32, delta: i64, out: u32| -> i64 {
            match args!(&mut c; np, nl; kp, kl) {
                Ok((ns, key)) => match c.data_mut().hostcall(HostCall::KvIncr { ns, key, delta }) {
                    Ok(HostReply::Int(v)) => match write(&mut c, out, &v.to_le_bytes()) {
                        Ok(()) => 0,
                        Err(e) => e.code(),
                    },
                    Ok(_) => ErrCode::Internal.code(),
                    Err(e) => e.code(),
                },
                Err(e) => e.code(),
            }
        },
    )?;

    // --- Spaces (uno:spark/space) ---
    l.func_wrap(M, "space_query", |mut c: C<'_>, sp: u32, sl: u32, rp: u32, rl: u32| -> i64 {
        match args!(&mut c; sp, sl; rp, rl) {
            Ok((space, req)) => {
                let ticket = c.data().space_ticket();
                let r = c.data_mut().hostcall(HostCall::SpaceQuery { space, req, ticket });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "space_op", |mut c: C<'_>, sp: u32, sl: u32, rp: u32, rl: u32| -> i64 {
        match args!(&mut c; sp, sl; rp, rl) {
            Ok((space, req)) => {
                let ticket = c.data().space_ticket();
                let r = c.data_mut().hostcall(HostCall::SpaceOp { space, req, ticket });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "space_head", |mut c: C<'_>, sp: u32, sl: u32| -> i64 {
        match args!(&mut c; sp, sl) {
            Ok((space,)) => {
                let ticket = c.data().space_ticket();
                let r = c.data_mut().hostcall(HostCall::SpaceHead { space, ticket });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;

    // --- Cloud storage ---
    l.func_wrap(M, "storage_get", |mut c: C<'_>, pp: u32, pl: u32| -> i64 {
        match args!(&mut c; pp, pl) {
            Ok((path,)) => {
                let r = c.data_mut().hostcall(HostCall::StorageGet { path });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "storage_put", |mut c: C<'_>, pp: u32, pl: u32, dp: u32, dl: u32, cp: u32, cl: u32| -> i64 {
        match args!(&mut c; pp, pl; dp, dl; cp, cl) {
            Ok((path, data, content_type)) => {
                let r = c.data_mut().hostcall(HostCall::StoragePut { path, data, content_type });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "storage_delete", |mut c: C<'_>, pp: u32, pl: u32| -> i64 {
        match args!(&mut c; pp, pl) {
            Ok((path,)) => {
                let r = c.data_mut().hostcall(HostCall::StorageDelete { path });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "storage_list", |mut c: C<'_>, op: u32, ol: u32| -> i64 {
        match args!(&mut c; op, ol) {
            Ok((opts,)) => {
                let r = c.data_mut().hostcall(HostCall::StorageList { opts });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "storage_url", |mut c: C<'_>, pp: u32, pl: u32, op: u32, ol: u32| -> i64 {
        match args!(&mut c; pp, pl; op, ol) {
            Ok((path, opts)) => {
                let r = c.data_mut().hostcall(HostCall::StorageUrl { path, opts });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;

    // --- Postgres over HTTP ---
    l.func_wrap(M, "db_query", |mut c: C<'_>, dp: u32, dl: u32, sp: u32, sl: u32, pp: u32, pl: u32| -> i64 {
        match args!(&mut c; dp, dl; sp, sl; pp, pl) {
            Ok((db, sql, params)) => {
                let r = c.data_mut().hostcall(HostCall::DbQuery { db, sql, params });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "db_batch", |mut c: C<'_>, dp: u32, dl: u32, sp: u32, sl: u32| -> i64 {
        match args!(&mut c; dp, dl; sp, sl) {
            Ok((db, stmts)) => {
                let r = c.data_mut().hostcall(HostCall::DbBatch { db, stmts });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;

    // --- Uno AI ---
    l.func_wrap(M, "ai_chat", |mut c: C<'_>, rp: u32, rl: u32| -> i64 {
        match args!(&mut c; rp, rl) {
            Ok((req,)) => {
                let r = c.data_mut().hostcall(HostCall::AiChat { req });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;

    // --- fetch: returns the head buffer, writes the body buffer handle (u32 LE) at `out` ---
    l.func_wrap(M, "fetch", |mut c: C<'_>, hp: u32, hl: u32, bp: u32, bl: u32, out: u32| -> i64 {
        let (head, body) = match args!(&mut c; hp, hl; bp, bl) {
            Ok(x) => x,
            Err(e) => return e.code(),
        };
        match c.data_mut().hostcall(HostCall::Fetch { head, body }) {
            Ok(HostReply::Http { head, body }) => {
                let hb = c.data_mut().put_buf(body);
                if hb < 0 {
                    return hb;
                }
                if let Err(e) = write(&mut c, out, &(hb as u32).to_le_bytes()) {
                    c.data_mut().drop_buf(hb as u32);
                    return e.code();
                }
                let hh = c.data_mut().put_buf(head);
                if hh < 0 {
                    c.data_mut().drop_buf(hb as u32);
                }
                hh
            }
            Ok(_) => ErrCode::Internal.code(),
            Err(e) => e.code(),
        }
    })?;

    // --- env and secrets ---
    l.func_wrap(M, "env_get", |mut c: C<'_>, np: u32, nl: u32| -> i64 {
        match args!(&mut c; np, nl) {
            Ok((name,)) => {
                let r = c.data_mut().hostcall(HostCall::EnvGet { name });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(M, "secret_eq", |mut c: C<'_>, np: u32, nl: u32, dp: u32, dl: u32| -> i64 {
        match args!(&mut c; np, nl; dp, dl) {
            Ok((name, data)) => {
                let r = c.data_mut().hostcall(HostCall::SecretEq { name, data });
                ret(&mut c, r)
            }
            Err(e) => e.code(),
        }
    })?;
    l.func_wrap(
        M,
        "secret_hmac",
        |mut c: C<'_>, np: u32, nl: u32, ap: u32, al: u32, dp: u32, dl: u32| -> i64 {
            match args!(&mut c; np, nl; ap, al; dp, dl) {
                Ok((name, alg, data)) => {
                    let r = c.data_mut().hostcall(HostCall::SecretHmac { name, alg, data });
                    ret(&mut c, r)
                }
                Err(e) => e.code(),
            }
        },
    )?;
    Ok(())
}

/// Engine + linkers for Spark modules and components. One per process (or per runtime PD).
pub struct Runner {
    engine: Engine,
    linker: Linker<Invocation>,
    /// Every `(module, name)` the linker provides, for the import check at deploy.
    provided: BTreeSet<(String, String)>,
    /// WASI 0.2 + `uno:spark` for components (docs/COMPONENTS.md).
    #[cfg(feature = "component")]
    clinker: wasmtime::component::Linker<Invocation>,
}

/// A module or component checked and linked at deploy, ready for many invocations.
pub struct Prepared {
    kind: Kind,
    bundle: Arc<Bundle>,
}

enum Kind {
    /// `init`: exports `_initialize` (WASI reactor: C `-mexec-model=reactor`, Go `-buildmode=c-shared`).
    Core { pre: InstancePre<Invocation>, init: bool },
    #[cfg(feature = "component")]
    Component(crate::p2::Prepared),
    /// Bench only, see [`Runner::bench_prepare_command`].
    BenchCommand { pre: InstancePre<Invocation> },
}

impl Prepared {
    /// Components answer with a postcard [`spark_proto::RespHead`] and take a postcard
    /// [`spark_proto::ReqHead`]; core modules use JSON heads (ABI `spark` v1).
    pub fn is_component(&self) -> bool {
        !matches!(self.kind, Kind::Core { .. } | Kind::BenchCommand { .. })
    }
}

/// A precompiled artifact as loaded, before the deploy check. Cloning shares the loaded code
/// (Wasmtime's `Module`/`Component` are reference-counted).
#[derive(Clone)]
pub enum Artifact {
    Module(Module),
    #[cfg(feature = "component")]
    Component(wasmtime::component::Component),
}

struct NullIo;
impl HostIo for NullIo {
    fn call(&mut self, _: HostCall, _: u64) -> HostResult {
        Err(ErrCode::Internal)
    }
    fn log(&mut self, _: u8, _: &[u8]) {}
    fn wait(&mut self, _: u64) {}
}

fn zero() -> u64 {
    0
}

fn func_is(ty: &ExternType, params: &[ValType], results: &[ValType]) -> bool {
    let same = |a: &mut dyn ExactSizeIterator<Item = ValType>, b: &[ValType]| a.len() == b.len() && a.zip(b).all(|(x, y)| ValType::eq(&x, y));
    match ty {
        ExternType::Func(f) => same(&mut f.params(), params) && same(&mut f.results(), results),
        _ => false,
    }
}

/// A bare-metal x86_64 runtime (the seL4 cell) is a soft-float build: it executes only artifacts
/// whose code never calls the engine's float helpers (crate::x86abi). Elsewhere nothing to check.
fn float_abi_check(cwasm: &[u8]) -> wasmtime::Result<()> {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    crate::x86abi::helpers_unused(cwasm).map_err(|e| wasmtime::format_err!("{e}"))?;
    let _ = cwasm;
    Ok(())
}

impl Runner {
    /// Same settings as the S0 engine plus epoch interruption (and the component model when
    /// built with it). Artifacts must be compiled with `WT_FLAGS` + `-W epoch-interruption=y`
    /// (+ `-W component-model=y` for components; see Makefile, targets `s1-guest`, `s1-comp`).
    /// A core module compiled without the component model loads in this engine as well.
    pub fn new(placement: &CodePlacement) -> wasmtime::Result<Runner> {
        Runner::build(config(placement, false))
    }

    /// [`Runner::new`] with the engine's epoch counter at `counter` instead of inside the engine:
    /// in a seL4 cell, a word of the mailbox page that the cell manager advances on every expiry of
    /// the cell's MCS budget, while the cell is stopped (docs/S1D_E2E.md §7). Needs Uno's Wasmtime
    /// patch (`cell-system/patches`), hence the feature; the native paths never enable it.
    ///
    /// # Safety
    /// `counter` must stay valid, aligned and in place for as long as the runner or anything made
    /// with it lives, and others may only access it atomically.
    #[cfg(feature = "external-epoch")]
    pub unsafe fn new_with_epoch_counter(placement: &CodePlacement, counter: NonNull<core::sync::atomic::AtomicU64>) -> wasmtime::Result<Runner> {
        let mut cfg = config(placement, false);
        unsafe { cfg.epoch_counter_external(counter) };
        Runner::build(cfg)
    }

    fn build(mut cfg: wasmtime::Config) -> wasmtime::Result<Runner> {
        cfg.epoch_interruption(true);
        #[cfg(feature = "component")]
        cfg.wasm_component_model(true);
        let engine = Engine::new(&cfg)?;
        let mut linker = Linker::new(&engine);
        define(&mut linker)?;
        wasi::define(&mut linker)?;
        // Listing a linker needs a store; a throwaway one with an inert invocation will do.
        let lim = InvokeLimits { cpu_us: 0, wall_us: 0, mem_bytes: 0 };
        let req = Request { head: Vec::new(), body: Vec::new(), seed: [0; 32], realtime_ns: 0, env: Vec::new() };
        let inv = Invocation::new(Box::new(NullIo), Clock { now: zero, ticks_per_sec: 1 }, lim, req, Arc::new(Bundle::empty()));
        let mut store = Store::new(&engine, inv);
        let provided = linker.iter(&mut store).map(|(m, n, _)| (m.to_string(), n.to_string())).collect();
        #[cfg(feature = "component")]
        let clinker = {
            let mut l = wasmtime::component::Linker::new(&engine);
            crate::p2::define(&mut l)?;
            l
        };
        Ok(Runner {
            engine,
            linker,
            provided,
            #[cfg(feature = "component")]
            clinker,
        })
    }

    /// The engine whose epoch the platform must bump about every millisecond.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Load an artifact on a normal OS (Wasmtime maps it executable itself).
    ///
    /// # Safety
    /// `cwasm` must come from our signed build pipeline: Wasmtime trusts it completely.
    pub unsafe fn load_os(&self, cwasm: &[u8]) -> wasmtime::Result<Module> {
        unsafe { Module::deserialize(&self.engine, cwasm) }
    }

    /// Load an artifact that already sits in executable memory (seL4: an `rx` region).
    ///
    /// # Safety
    /// As for [`Runner::load_os`]; the region must stay mapped while the module lives.
    pub unsafe fn load_premapped(&self, cwasm: &'static [u8]) -> wasmtime::Result<Module> {
        float_abi_check(cwasm)?;
        unsafe { Module::deserialize_raw(&self.engine, NonNull::from(cwasm)) }
    }

    /// Load a module or a component, whichever the artifact is (normal OS).
    ///
    /// # Safety
    /// As for [`Runner::load_os`].
    pub unsafe fn load_any_os(&self, cwasm: &[u8]) -> wasmtime::Result<Artifact> {
        match Engine::detect_precompiled(cwasm) {
            #[cfg(feature = "component")]
            Some(wasmtime::Precompiled::Component) => {
                Ok(Artifact::Component(unsafe { wasmtime::component::Component::deserialize(&self.engine, cwasm) }?))
            }
            Some(wasmtime::Precompiled::Module) => Ok(Artifact::Module(unsafe { self.load_os(cwasm) }?)),
            _ => Err(wasmtime::format_err!("not a precompiled Spark artifact for this engine (components need the `component` build)")),
        }
    }

    /// Load a module or a component that already sits in executable memory (seL4 cell: the
    /// deploy's code frames, mapped read+execute by the cell manager). `component` says which
    /// kind the deploy declared; the artifact header must agree.
    ///
    /// # Safety
    /// As for [`Runner::load_premapped`].
    pub unsafe fn load_any_premapped(&self, cwasm: &'static [u8], component: bool) -> wasmtime::Result<Artifact> {
        float_abi_check(cwasm)?;
        match (Engine::detect_precompiled(cwasm), component) {
            #[cfg(feature = "component")]
            (Some(wasmtime::Precompiled::Component), true) => Ok(Artifact::Component(unsafe {
                wasmtime::component::Component::deserialize_raw(&self.engine, NonNull::from(cwasm))
            }?)),
            (Some(wasmtime::Precompiled::Module), false) => Ok(Artifact::Module(unsafe { self.load_premapped(cwasm) }?)),
            _ => Err(wasmtime::format_err!("artifact is not a precompiled Spark {} for this engine", if component { "component" } else { "module" })),
        }
    }

    /// Deploy-time check and link of whichever kind of artifact (see [`Runner::prepare`] and,
    /// for components, docs/COMPONENTS.md).
    pub fn prepare_any(&self, a: &Artifact, bundle: Bundle) -> Result<Prepared, String> {
        match a {
            Artifact::Module(m) => self.prepare(m, bundle),
            #[cfg(feature = "component")]
            Artifact::Component(c) => {
                let p = crate::p2::prepare(&self.engine, &self.clinker, c)?;
                Ok(Prepared { kind: Kind::Component(p), bundle: Arc::new(bundle) })
            }
        }
    }

    /// Deploy-time check and link (docs/S1_DESIGN.md §4). Refuses, with every reason at once:
    /// imports Spark does not provide (other modules, unknown WASI names, memories/tables/globals),
    /// a missing `spark_handle() -> i32` or `memory` export, and command modules (`_start` without
    /// `_initialize`), whose exports are not meant to be called. The same check runs in the build
    /// service, so a customer sees it at `uno spark deploy`, not at the first request.
    pub fn prepare(&self, module: &Module, bundle: Bundle) -> Result<Prepared, String> {
        let mut problems = Vec::new();
        for imp in module.imports() {
            let (m, n) = (imp.module(), imp.name());
            if !matches!(imp.ty(), ExternType::Func(_)) {
                problems.push(format!("imports `{m}::{n}` which is not a function: a Spark module defines its own memory, tables and globals"));
            } else if !self.provided.contains(&(m.to_string(), n.to_string())) {
                problems.push(wasi::explain_import(m, n));
            }
        }
        match module.get_export("spark_handle") {
            Some(t) if func_is(&t, &[], &[ValType::I32]) => {}
            Some(_) => problems.push("`spark_handle` must be a function `() -> i32`".into()),
            None => problems.push("does not export `spark_handle() -> i32` (the request handler)".into()),
        }
        if !matches!(module.get_export("memory"), Some(ExternType::Memory(_))) {
            problems.push("does not export its linear memory as `memory`".into());
        }
        let init = match module.get_export("_initialize") {
            Some(t) if func_is(&t, &[], &[]) => true,
            Some(_) => {
                problems.push("`_initialize` must be a function `() -> ()`".into());
                false
            }
            None => false,
        };
        if !init && module.get_export("_start").is_some() {
            problems.push(
                "is a command module (exports `_start`): build it as a reactor — C: -mexec-model=reactor, \
                 Go: -buildmode=c-shared, Rust: crate-type = [\"cdylib\"]"
                    .into(),
            );
        }
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        // Names are known to exist here, so a failure means a signature mismatch.
        let pre = self.linker.instantiate_pre(module).map_err(|e| format!("{e:#}"))?;
        Ok(Prepared { kind: Kind::Core { pre, init }, bundle: Arc::new(bundle) })
    }

    /// BENCH ONLY: link a WASI preview 1 *command* — a Javy
    /// script, which runs from `_start` and answers on stdout — without the deploy check, to
    /// measure it under the same engine, limits and accounting as everything else. Deploy never
    /// accepts such a module ([`Runner::prepare`] refuses command modules); the invocation ends
    /// with `NoResponse` and only its [`Usage`] is meaningful.
    #[doc(hidden)]
    pub fn bench_prepare_command(&self, module: &Module) -> Result<Prepared, String> {
        let pre = self.linker.instantiate_pre(module).map_err(|e| format!("{e:#}"))?;
        Ok(Prepared { kind: Kind::BenchCommand { pre }, bundle: Arc::new(Bundle::empty()) })
    }

    /// Build-time check of a shared runtime app (docs/SHARED_RUNTIME.md): instantiate and run the
    /// runtime's `uno:spark/loader.load` with the app's bundle — its top-level code — and stop
    /// there. `Outcome::NoResponse` is a pass; anything else comes with the app's log (its
    /// exception) in [`Finished::error`] and the `io` log lines. No host call is answered.
    pub fn probe_load(&self, p: &Prepared, io: Box<dyn HostIo>, clock: Clock, limits: InvokeLimits) -> Finished {
        let req = Request { head: Vec::new(), body: Vec::new(), seed: [7; 32], realtime_ns: 0, env: Vec::new() };
        self.run_invocation(p, io, clock, limits, req, true)
    }

    /// Run one invocation in a fresh instance. Modules and components share everything here:
    /// limits (CPU and wall by epoch, memory by the limiter), accounting, logs, the outcome rules.
    pub fn invoke(&self, p: &Prepared, io: Box<dyn HostIo>, clock: Clock, limits: InvokeLimits, req: Request) -> Finished {
        self.run_invocation(p, io, clock, limits, req, false)
    }

    fn run_invocation(&self, p: &Prepared, io: Box<dyn HostIo>, clock: Clock, limits: InvokeLimits, req: Request, probe_only: bool) -> Finished {
        let mut inv = Invocation::new(io, clock, limits, req, p.bundle.clone());
        inv.probe_only = probe_only;
        let t_begin = inv.t_begin;
        let mut store = Store::new(&self.engine, inv);
        store.limiter(|inv| inv as &mut dyn ResourceLimiter);
        store.epoch_deadline_callback(|mut ctx| {
            let inv = ctx.data_mut();
            let now = (inv.clock.now)();
            let cpu = inv.cpu_used_us(now);
            if cpu > inv.cpu_limit_us() {
                inv.stop = Some(Outcome::CpuLimit);
                inv.stopped_at_us = Some(cpu);
                inv.stopped_in_start = !inv.started;
                return Ok(UpdateDeadline::Interrupt);
            }
            if now.saturating_sub(inv.t_start) > inv.clock.ticks(inv.limits.wall_us) {
                inv.stop = Some(Outcome::WallLimit);
                return Ok(UpdateDeadline::Interrupt);
            }
            Ok(UpdateDeadline::Continue(1))
        });
        // The start-up (instance creation) is not billed and is not part of the tariff CPU limit:
        // it has its own allowance, START_ALLOWANCE_US, the same in every executor. So a cold start
        // on a slow host cannot fail a tariff, and a start function (which our toolchains do not
        // emit) still cannot run unbounded. The wall limit covers it as before (from t_begin).
        store.set_epoch_deadline(1);

        let mut error = None;
        let (outcome, instantiate_us, init_us) = match &p.kind {
            Kind::Core { pre, init } => run_core(&mut store, pre, *init, &mut error),
            Kind::BenchCommand { pre } => run_command(&mut store, pre, &mut error),
            #[cfg(feature = "component")]
            Kind::Component(c) => {
                let (o, i) = crate::p2::run(&mut store, c, &mut error);
                (o, i, 0)
            }
        };
        // A guest runtime may turn a refused memory.grow into its own error (JS exception, Python
        // MemoryError) before failing: an invocation that failed after hitting the limit is `oom`.
        let outcome = if store.data().mem_denied && matches!(outcome, Outcome::Trap | Outcome::NoResponse) { Outcome::Oom } else { outcome };
        if let Some(code) = store.data().wasi.exit.filter(|&c| c != 0 && outcome == Outcome::Ok) {
            let call = if p.is_component() { "exit" } else { "proc_exit" };
            store.data_mut().log(2, format!("{call}({code}) after the response was sent").as_bytes());
        }
        store.data_mut().flush_stdio();

        let t_end = (clock.now)();
        // The trusted side of a seL4 cell replaces this with the kernel's exact figure.
        let cpu_us = store.data_mut().cpu_used_us(t_end);
        let inv = store.into_data();
        let usage = Usage {
            cpu_us,
            wall_us: clock.us(t_end.saturating_sub(t_begin)),
            io_wait_us: clock.us(inv.io_ticks),
            instantiate_us,
            init_us,
            hostcalls: inv.hostcalls,
            mem_peak_bytes: inv.mem_peak as u64,
            log_bytes: inv.log_bytes,
            cell_cpu_us: 0,
        };
        let response = if outcome == Outcome::Ok { inv.response } else { None };
        // Say what happened in the customer's terms; the trap and its backtrace follow.
        let error = match (outcome, inv.stopped_at_us) {
            (Outcome::CpuLimit, Some(at)) if inv.stopped_in_start => Some(format!(
                "Start-up allowance of {START_ALLOWANCE_US} µs of CPU reached before the handler ran (stopped at {at} µs of CPU): \
                 the module's start code did not finish. {}",
                error.unwrap_or_default()
            )),
            (Outcome::CpuLimit, Some(at)) => Some(format!(
                "CPU limit of {} µs per request reached (stopped at {at} µs of CPU). {}",
                inv.limits.cpu_us,
                error.unwrap_or_default()
            )),
            _ => error,
        };
        Finished { outcome, usage, response, error }
    }
}

/// Bench only: instantiate and run `_start`.
fn run_command(store: &mut Store<Invocation>, pre: &InstancePre<Invocation>, error: &mut Option<String>) -> (Outcome, u64, u64) {
    let instance = pre.instantiate(&mut *store);
    let instantiate_us = store.data_mut().begin_guest();
    let r = instance.and_then(|i| i.get_typed_func::<(), ()>(&mut *store, "_start")).and_then(|f| f.call(&mut *store, ()));
    let outcome = match r {
        Ok(()) => Outcome::NoResponse,
        Err(e) => ended(store.data(), error, format!("{e:?}")),
    };
    (outcome, instantiate_us, 0)
}

/// Core module: instantiate, `_initialize` (if a reactor), `spark_handle`. Returns the outcome,
/// instantiation and initializer times (µs).
fn run_core(store: &mut Store<Invocation>, pre: &InstancePre<Invocation>, init: bool, error: &mut Option<String>) -> (Outcome, u64, u64) {
    let mut outcome = Outcome::Trap;
    let instance = match pre.instantiate(&mut *store) {
        Ok(i) => Some(i),
        Err(e) => {
            outcome = ended(store.data(), error, format!("instantiate: {e:?}"));
            None
        }
    };
    let instantiate_us = store.data_mut().begin_guest();
    let t_run = store.data().t_start;
    let clock = store.data().clock;

    // WASI reactor initializer: language runtime start-up and global constructors. Guest code,
    // so billed and limited; with deploy-time snapshots (S2) it will run once at deploy instead.
    let mut init_us = 0;
    let mut ready = instance.is_some();
    if let (Some(instance), true) = (instance, init) {
        let r = instance.get_typed_func::<(), ()>(&mut *store, "_initialize").and_then(|f| f.call(&mut *store, ()));
        init_us = clock.us((clock.now)().saturating_sub(t_run));
        if let Err(e) = r {
            outcome = ended(store.data(), error, format!("_initialize: {e:?}"));
            ready = false;
        }
    }
    if let (Some(instance), true) = (instance, ready) {
        match instance.get_typed_func::<(), i32>(&mut *store, "spark_handle").and_then(|f| f.call(&mut *store, ())) {
            Ok(0) => outcome = if store.data().response.is_some() { Outcome::Ok } else { Outcome::NoResponse },
            Ok(rc) => *error = Some(format!("spark_handle returned {rc}")),
            Err(e) => outcome = ended(store.data(), error, format!("{e:?}")),
        }
    }
    (outcome, instantiate_us, init_us)
}

/// Classify a call that did not return normally. `proc_exit` (WASI 0.2: `exit`) is a normal end: with the response
/// already given the invocation is a success whatever the code; without one, exit 0 is
/// `NoResponse` and any other code a crash.
pub(crate) fn ended(inv: &Invocation, error: &mut Option<String>, text: String) -> Outcome {
    if let Some(code) = inv.wasi.exit {
        return match (inv.response.is_some(), code) {
            (true, _) => Outcome::Ok,
            (false, 0) => Outcome::NoResponse,
            (false, c) => {
                *error = Some(format!("proc_exit({c}) before a response was sent"));
                Outcome::Trap
            }
        };
    }
    *error = Some(text);
    match inv.stop {
        Some(o) => o,
        None if inv.mem_denied => Outcome::Oom,
        None => Outcome::Trap,
    }
}

#[cfg(all(test, feature = "component"))]
#[path = "host_limits_tests.rs"]
mod host_limits_tests;
