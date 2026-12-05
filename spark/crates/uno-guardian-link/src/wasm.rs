// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy module in the guardian PD (M1_SPEC §12 variant (c); DATA_LINK.md §5.2 (3)): `uno-policy`
//! built as a wasm module (ABI 1, wire v2) runs here in Wasmtime's `no_std` runtime, the way
//! Spark's cells run on seL4 (`spark-core/src/wt.rs`: no signal traps, no reservations or guard
//! pages, explicit bounds checks, 256 KiB wasm stack, no CoW, the artifact used in place from an
//! `rx` mapping — the PD's `.rodata`). `crates/uno-policy-host` is the same host with `std`, for
//! host N and as this one's model: the two share the module, the wire and the WASI surface.
//!
//! - One persistent instance per space (LRU, [`Options::max_spaces`]): a space's policies are
//!   compiled once and stay compiled; a trap in one space's instance touches no other space.
//!   Tickets go to one more instance of their own (they are not per space).
//! - A trapped instance is dropped and made again on the next call (its policies are compiled
//!   again on demand: `unknown_policy` → `MsgPolicy` recompiles).
//! - The module imports six WASI preview1 functions, provided here from a [`Platform`] the PD
//!   gives: `random_get` (attenuation signs a fresh key — RDRAND), `clock_time_get` (Biscuit's
//!   time limit — the TSC; the wall clock is §5.2 (4): until then `CLOCK_REALTIME` is 0 and the
//!   expiry of a ticket is judged by the guardian's own `now_s`, not by the module), `environ_*`
//!   (empty), `fd_write` (the console, panics only), `proc_exit` (a trap).
//! - Linear memory is capped per instance ([`Options::max_memory`]): past it `memory.grow`
//!   fails, the module aborts, the call traps, the instance is dropped and the call denied — a
//!   request cannot take the PD's heap.
//! - Fuel, not epochs ([`Options::fuel`], the engine's condition `engine-fyb1`): the guardian is
//!   the one PD nobody restarts, so a module stuck in a loop (a bug, a pathological policy or
//!   ticket) must not take the node's data service with it. Every call starts with a budget of
//!   instructions; running out is a trap — `503 unavailable`, the instance dropped and made
//!   again, as for any trap. Epochs would not do: inside one PD nobody can bump the counter
//!   while the module runs. The artifact is compiled with fuel on (`uno-policy-aot`); an
//!   artifact without it is refused at `deserialize`.
//!
//! The artifact: `uno-policy-aot` (crates/uno-policy-host) compiles the module for
//! `x86_64-unknown-none` with the cells' settings; [`check_artifact`] refuses one compiled
//! without SSE3…SSE4.2 (`spark_core::x86abi`: a soft-float runtime must never be asked for a
//! float helper).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use spark_core::wt::CodePlacement;
use uno_guardian_core::MsgPolicy;
use uno_guardian_core::sync::Mutex;
use wasmtime::{Caller, Engine, InstancePre, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

/// ABI of the module this host speaks (`uno_policy_abi()`).
pub const ABI: u32 = 1;

/// What the module needs from the machine.
pub trait Platform: Send + Sync + 'static {
    /// Fills `out` with random bytes; `false` if it cannot (the call then fails with `EIO`).
    fn random(&self, out: &mut [u8]) -> bool;
    /// Nanoseconds since the Unix epoch, 0 if the node has no wall clock.
    fn unix_ns(&self) -> u64;
    /// A monotonic clock, nanoseconds.
    fn mono_ns(&self) -> u64;
    /// The console (the module's panic messages, marked).
    fn print(&self, s: &str);
}

/// Settings of a host.
#[derive(Debug, Clone)]
pub struct Options {
    /// Instances kept for spaces (least recently used dropped first).
    pub max_spaces: usize,
    /// Linear memory one instance may grow to, bytes.
    pub max_memory: usize,
    /// Instructions one call (or the instantiation) may run: past it the call traps.
    pub fuel: u64,
}

impl Options {
    /// 10⁸ instructions a call: a compile of a large Cedar policy or a `filter_rows` page of 1 MiB
    /// is well under it (the tests record the most a call used), a loop never ends under it.
    pub const DEFAULT_FUEL: u64 = 100_000_000;
}

impl Default for Options {
    /// For a PD with a 64 MiB heap: 8 spaces × 4 MiB + the tickets' instance, worst case. A
    /// compiled Cedar policy and a Biscuit are kilobytes; a large `filter_rows` page is the
    /// only thing that grows the memory, and the PD's pages are ≤ 1 MiB.
    fn default() -> Options {
        Options { max_spaces: 8, max_memory: 4 << 20, fuel: Options::DEFAULT_FUEL }
    }
}

/// Refuses an artifact the PD's soft-float runtime must not run (x86_64: compiled without
/// SSE3…SSE4.2 — `spark_core::x86abi`), or that is not a Wasmtime artifact at all.
pub fn check_artifact(cwasm: &[u8]) -> Result<(), String> {
    spark_core::x86abi::helpers_unused(cwasm)
}

pub struct HostState<P: 'static> {
    platform: Arc<P>,
    limits: StoreLimits,
}

/// One live instance of the module.
struct Inst<P: 'static> {
    store: Store<HostState<P>>,
    memory: Memory,
    alloc: TypedFunc<u32, u32>,
    free: TypedFunc<(u32, u32), ()>,
    call: TypedFunc<(u32, u32), u64>,
}

impl<P: Platform> Inst<P> {
    fn write(&mut self, bytes: &[u8]) -> wasmtime::Result<u32> {
        let p = self.alloc.call(&mut self.store, bytes.len() as u32)?;
        self.memory.write(&mut self.store, p as usize, bytes)?;
        Ok(p)
    }

    /// One wire message under a budget of `fuel`; also how much of it the call used.
    fn call(&mut self, req: &[u8], fuel: u64) -> wasmtime::Result<(Vec<u8>, u64)> {
        self.store.set_fuel(fuel)?;
        let out = self.message(req)?;
        Ok((out, fuel.saturating_sub(self.store.get_fuel()?)))
    }

    fn message(&mut self, req: &[u8]) -> wasmtime::Result<Vec<u8>> {
        let p = self.write(req)?;
        let r = self.call.call(&mut self.store, (p, req.len() as u32))?;
        self.free.call(&mut self.store, (p, req.len() as u32))?;
        if r == 0 {
            return Err(wasmtime::format_err!("the policy module is not initialised"));
        }
        let (rp, rl) = ((r >> 32) as u32, (r & 0xffff_ffff) as u32);
        let mut out = vec![0u8; rl as usize];
        self.memory.read(&self.store, rp as usize, &mut out)?;
        self.free.call(&mut self.store, (rp, rl))?;
        Ok(out)
    }
}

type Slot<P> = Arc<Mutex<Option<Inst<P>>>>;

/// The policy module, its engine and its live instances.
pub struct Host<P: 'static> {
    engine: Engine,
    pre: InstancePre<HostState<P>>,
    platform: Arc<P>,
    root_hex: String,
    opts: Options,
    tickets: Slot<P>,
    /// Space → instance, most recently used last.
    spaces: Mutex<Vec<(String, Slot<P>)>>,
    /// Instances made (first use, after a trap, after eviction).
    instantiated: AtomicU64,
    /// Calls that trapped (instance dropped).
    traps: AtomicU64,
    /// The most fuel one call used so far.
    fuel_max: AtomicU64,
}

const ERRNO_SUCCESS: i32 = 0;
const ERRNO_BADF: i32 = 8;
const ERRNO_INVAL: i32 = 28;
const ERRNO_IO: i32 = 29;

fn mem<P: 'static>(caller: &mut Caller<'_, HostState<P>>) -> wasmtime::Result<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory()).ok_or_else(|| wasmtime::format_err!("no memory export"))
}

/// The six WASI preview1 imports of the module.
fn define_wasi<P: Platform>(linker: &mut Linker<HostState<P>>) -> wasmtime::Result<()> {
    const W: &str = "wasi_snapshot_preview1";
    linker.func_wrap(W, "random_get", |mut c: Caller<'_, HostState<P>>, ptr: u32, len: u32| -> wasmtime::Result<i32> {
        let m = mem(&mut c)?;
        let mut buf = vec![0u8; len as usize];
        if !c.data().platform.random(&mut buf) {
            return Ok(ERRNO_IO);
        }
        m.write(&mut c, ptr as usize, &buf)?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "clock_time_get", |mut c: Caller<'_, HostState<P>>, id: u32, _precision: u64, out: u32| -> wasmtime::Result<i32> {
        let ns: u64 = match id {
            0 => c.data().platform.unix_ns(),
            1..=3 => c.data().platform.mono_ns(),
            _ => return Ok(ERRNO_INVAL),
        };
        let m = mem(&mut c)?;
        m.write(&mut c, out as usize, &ns.to_le_bytes())?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "environ_sizes_get", |mut c: Caller<'_, HostState<P>>, count: u32, size: u32| -> wasmtime::Result<i32> {
        let m = mem(&mut c)?;
        m.write(&mut c, count as usize, &0u32.to_le_bytes())?;
        m.write(&mut c, size as usize, &0u32.to_le_bytes())?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "environ_get", |_: Caller<'_, HostState<P>>, _: u32, _: u32| -> wasmtime::Result<i32> { Ok(ERRNO_SUCCESS) })?;
    linker.func_wrap(W, "fd_write", |mut c: Caller<'_, HostState<P>>, fd: u32, iovs: u32, n: u32, written: u32| -> wasmtime::Result<i32> {
        if fd != 1 && fd != 2 {
            return Ok(ERRNO_BADF);
        }
        let m = mem(&mut c)?;
        let mut total = 0u32;
        let mut text = Vec::new();
        for i in 0..n.min(64) {
            let mut iov = [0u8; 8];
            m.read(&c, (iovs + i * 8) as usize, &mut iov)?;
            let (p, l) = (u32::from_le_bytes(iov[..4].try_into()?), u32::from_le_bytes(iov[4..].try_into()?));
            let mut b = vec![0u8; l.min(4096) as usize];
            m.read(&c, p as usize, &mut b)?;
            text.extend_from_slice(&b);
            total += l;
        }
        // The module writes only panic messages: to the console, marked.
        c.data().platform.print(&format!("[uno-policy.wasm] {}", String::from_utf8_lossy(&text)));
        m.write(&mut c, written as usize, &total.to_le_bytes())?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "proc_exit", |_: Caller<'_, HostState<P>>, code: u32| -> wasmtime::Result<()> { Err(wasmtime::format_err!("the policy module exited ({code})")) })?;
    Ok(())
}

impl<P: Platform> Host<P> {
    /// From an AOT artifact that is already in executable memory (the PD: a page-aligned static in
    /// `.rodata`, which Microkit maps `rx`) — used in place, never copied.
    ///
    /// # Safety
    /// `cwasm` must be the policy module compiled by `uno-policy-aot` for this machine (the
    /// engine refuses other settings, [`check_artifact`] other CPU features — but Wasmtime runs
    /// the code in a passing artifact as is), and it must stay mapped executable for the
    /// program's life.
    pub unsafe fn from_premapped(cwasm: &'static [u8], root_hex: &str, opts: Options, platform: P) -> Result<Arc<Host<P>>, String> {
        let engine = Engine::new(&spark_core::wt::config(&CodePlacement::PreMappedExecutable, true)).map_err(|e| format!("engine: {e}"))?;
        // SAFETY: the caller's contract.
        let module = unsafe { Module::deserialize_raw(&engine, NonNull::from(cwasm)) }.map_err(|e| format!("deserialize: {e}"))?;
        let mut linker = Linker::new(&engine);
        define_wasi(&mut linker).map_err(|e| format!("linker: {e}"))?;
        let pre = linker.instantiate_pre(&module).map_err(|e| format!("imports: {e}"))?;
        let host = Host {
            engine,
            pre,
            platform: Arc::new(platform),
            root_hex: root_hex.trim().to_string(),
            opts,
            tickets: Slot::default(),
            spaces: Mutex::new(Vec::new()),
            instantiated: AtomicU64::new(0),
            traps: AtomicU64::new(0),
            fuel_max: AtomicU64::new(0),
        };
        // Fail at start, not on the first request: instantiate and initialise once.
        let inst = host.instantiate()?;
        *host.tickets.lock() = Some(inst);
        Ok(Arc::new(host))
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    fn instantiate(&self) -> Result<Inst<P>, String> {
        let limits = StoreLimitsBuilder::new().memory_size(self.opts.max_memory).instances(1).build();
        let mut store = Store::new(&self.engine, HostState { platform: self.platform.clone(), limits });
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.opts.fuel).map_err(|e| format!("fuel: {e}"))?;
        let instance = self.pre.instantiate(&mut store).map_err(|e| format!("instantiate: {e}"))?;
        let e = |n: &str, e: wasmtime::Error| format!("export {n}: {e}");
        let memory = instance.get_memory(&mut store, "memory").ok_or("no memory export")?;
        let abi: TypedFunc<(), u32> = instance.get_typed_func(&mut store, "uno_policy_abi").map_err(|x| e("uno_policy_abi", x))?;
        let got = abi.call(&mut store, ()).map_err(|x| e("uno_policy_abi", x))?;
        if got != ABI {
            return Err(format!("the module speaks ABI {got}, this host {ABI}"));
        }
        let mut inst = Inst {
            alloc: instance.get_typed_func(&mut store, "uno_policy_alloc").map_err(|x| e("uno_policy_alloc", x))?,
            free: instance.get_typed_func(&mut store, "uno_policy_free").map_err(|x| e("uno_policy_free", x))?,
            call: instance.get_typed_func(&mut store, "uno_policy_call").map_err(|x| e("uno_policy_call", x))?,
            memory,
            store,
        };
        let init: TypedFunc<(u32, u32), u32> = instance.get_typed_func(&mut inst.store, "uno_policy_init").map_err(|x| e("uno_policy_init", x))?;
        let p = inst.write(self.root_hex.as_bytes()).map_err(|x| x.to_string())?;
        let rc = init.call(&mut inst.store, (p, self.root_hex.len() as u32)).map_err(|x| x.to_string())?;
        inst.free.call(&mut inst.store, (p, self.root_hex.len() as u32)).map_err(|x| x.to_string())?;
        if rc != 0 {
            return Err("the policy module refused the root key".into());
        }
        self.instantiated.fetch_add(1, Ordering::Relaxed);
        Ok(inst)
    }

    fn slot(&self, space: Option<&str>) -> Slot<P> {
        let Some(space) = space else { return self.tickets.clone() };
        let mut s = self.spaces.lock();
        if let Some(i) = s.iter().position(|(k, _)| k == space) {
            let e = s.remove(i);
            let slot = e.1.clone();
            s.push(e);
            return slot;
        }
        if s.len() >= self.opts.max_spaces.max(1) {
            s.remove(0); // its instance goes when the last caller drops the slot
        }
        let slot = Slot::default();
        s.push((space.to_string(), slot.clone()));
        slot
    }

    /// One wire message to the instance of `space` (`None`: the tickets' instance). A trap
    /// drops the instance; the error goes back to `MsgPolicy` (503 / deny).
    pub fn call(&self, space: Option<&str>, req: &[u8]) -> Result<Vec<u8>, String> {
        let slot = self.slot(space);
        let mut g = slot.lock();
        if g.is_none() {
            *g = Some(self.instantiate()?);
        }
        let inst = g.as_mut().ok_or("no instance")?;
        match inst.call(req, self.opts.fuel) {
            Ok((r, used)) => {
                self.fuel_max.fetch_max(used, Ordering::Relaxed);
                Ok(r)
            }
            Err(e) => {
                *g = None;
                self.traps.fetch_add(1, Ordering::Relaxed);
                if e.downcast_ref::<wasmtime::Trap>() == Some(&wasmtime::Trap::OutOfFuel) {
                    return Err(format!("policy instance trapped: out of fuel ({} instructions a call)", self.opts.fuel));
                }
                Err(format!("policy instance trapped: {e:#}"))
            }
        }
    }

    /// Linear memory of the instance of `space` (`None`: tickets), if it is live.
    pub fn memory_bytes(&self, space: Option<&str>) -> Option<usize> {
        let slot = match space {
            None => self.tickets.clone(),
            Some(sp) => self.spaces.lock().iter().find(|(k, _)| k == sp)?.1.clone(),
        };
        let g = slot.lock();
        g.as_ref().map(|i| i.memory.data_size(&i.store))
    }

    /// Spaces with a live instance.
    pub fn live_spaces(&self) -> usize {
        self.spaces.lock().len()
    }

    /// The most fuel (instructions) one call has used so far — against [`Options::fuel`].
    pub fn fuel_max(&self) -> u64 {
        self.fuel_max.load(Ordering::Relaxed)
    }

    /// Instances made so far / calls that trapped.
    pub fn counts(&self) -> (u64, u64) {
        (self.instantiated.load(Ordering::Relaxed), self.traps.load(Ordering::Relaxed))
    }

    /// This host as the guardian's policy engine (put `TicketCache`/`RowRules`/[`crate::NodePolicy`]
    /// in front of it).
    pub fn policy(self: &Arc<Self>) -> WasmPolicy {
        let h = self.clone();
        MsgPolicy::new(Box::new(move |space: Option<&str>, req: &[u8]| h.call(space, req)))
    }
}

impl<P: Platform> core::fmt::Debug for Host<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (made, traps) = self.counts();
        f.debug_struct("Host").field("spaces", &self.live_spaces()).field("instantiated", &made).field("traps", &traps).finish()
    }
}

/// The guardian's view of a [`Host`].
pub type WasmPolicy = MsgPolicy<Box<dyn Fn(Option<&str>, &[u8]) -> Result<Vec<u8>, String> + Send + Sync>>;
