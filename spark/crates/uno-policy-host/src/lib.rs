// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Prototype of how the guardian PD hosts its policy engine (strategy/foundation/M1_SPEC.md §12
//! variant (c)): `uno-policy` built as a wasm module (`--features module`, ABI 1, wire v2) runs in
//! Wasmtime =49.0.2 with the settings Spark's seL4 cells use (`spark-core/src/wt.rs`: no signal
//! traps, no reservations or guard pages, explicit bounds checks, 256 KiB wasm stack, no CoW).
//!
//! - One persistent instance per space (LRU, `max_spaces`): a space's policies are compiled
//!   once and stay compiled; a trap in one space's instance touches no other space. Tickets go
//!   to one more instance of their own (they are not per space).
//! - A trapped instance is dropped and made again on the next call (its policies are compiled
//!   again on demand: `unknown_policy` → `MsgPolicy` recompiles).
//! - The module's imports are six WASI preview1 functions, provided here directly (no
//!   wasmtime-wasi): `random_get` (attenuation signs a fresh key), `clock_time_get` (Biscuit's
//!   time limit), `environ_*` (empty), `fd_write` (stderr, panics), `proc_exit` (a trap). The PD
//!   provides the same six from seL4 (entropy, timer, the debug console).
//! - [`PolicyHost::policy`] is a `uno_guardian_core::Policy` (the core's `MsgPolicy` over this
//!   host); put a `TicketCache` in front of it.
//! - Code: `Module::new` compiles with Cranelift here; [`PolicyHost::from_cwasm`] takes an AOT
//!   artifact (`precompile` / `wasmtime compile`), as the PD would (no compiler on seL4).

use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use uno_guardian_core::MsgPolicy;
use wasmtime::{Caller, Config, Engine, InstancePre, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

/// ABI of the module this host speaks (`uno_policy_abi()`).
pub const ABI: u32 = 1;

/// Settings of a host.
#[derive(Debug, Clone)]
pub struct Options {
    /// Instances kept for spaces (least recently used dropped first).
    pub max_spaces: usize,
    /// Fuel per call (`None`: no metering — Spark bounds cells by epoch interruption instead).
    pub fuel_per_call: Option<u64>,
    /// Linear memory one instance may grow to, bytes. Past it `memory.grow` fails, the module
    /// aborts, the call traps: that one instance is dropped and the call is denied — a huge
    /// request cannot take the PD's memory.
    pub max_memory: usize,
}

impl Options {
    /// 128 MiB: a space's compiled policies and a large `filter_rows` fit many times over.
    pub const DEFAULT_MAX_MEMORY: usize = 128 << 20;
}

impl Default for Options {
    fn default() -> Options {
        Options { max_spaces: 64, fuel_per_call: None, max_memory: Options::DEFAULT_MAX_MEMORY }
    }
}

/// The PD-style engine configuration (`spark-core::wt::config`, `CodePlacement::Os`).
pub fn engine_config(fuel: bool) -> Config {
    let mut cfg = Config::new();
    cfg.signals_based_traps(false);
    cfg.memory_reservation(0);
    cfg.memory_guard_size(0);
    cfg.memory_reservation_for_growth(0);
    cfg.max_wasm_stack(256 * 1024);
    cfg.consume_fuel(fuel);
    cfg.memory_init_cow(false);
    cfg
}

/// Compiles `wasm` ahead of time for `engine` (what `wasmtime compile` produces for the PD).
pub fn precompile(engine: &Engine, wasm: &[u8]) -> Result<Vec<u8>, String> {
    engine.precompile_module(wasm).map_err(|e| format!("precompile: {e}"))
}

/// The engine settings the guardian PD loads an artifact with (`spark_core::wt::config`, the
/// cells'), as a compiler for `target` (`None`: this host). The wasm features the cells' engine
/// has off are off here too (`spark_deploy::engine_flags`; no epoch interruption — the policy
/// host uses none); `x86_64-unknown-none` gets SSE3…SSE4.2 (`spark_deploy::cpu_flags`): with them
/// the generated code calls no float helper of the soft-float runtime (`spark_core::x86abi`).
pub fn pd_compiler_config(target: Option<&str>) -> Result<Config, String> {
    // Threads, GC, exceptions, stack switching, the component model: not compiled into this
    // Wasmtime (features `runtime`, `std`, `cranelift` only), so off on both sides.
    // Fuel on: the PD meters every call (`uno_guardian_link::wasm::Options::fuel`).
    let mut cfg = spark_core::wt::config(&spark_core::wt::CodePlacement::Os, true);
    if let Some(t) = target {
        cfg.target(t).map_err(|e| format!("target {t}: {e}"))?;
        if t.starts_with("x86_64") {
            for f in ["has_sse3", "has_ssse3", "has_sse41", "has_sse42"] {
                // SAFETY: Cranelift ISA flags that only widen what the generated code may use; the
                // PD's engine checks them against CPUID at load.
                unsafe { cfg.cranelift_flag_enable(f) };
            }
        }
    }
    Ok(cfg)
}

/// The cells' engine settings as a compiler for `target`: [`pd_compiler_config`] without fuel and
/// with epoch interruption — what `spark-deploy build` (the `wasmtime` CLI with
/// `engine_flags`) produces for the cell manager, in process. For the artifacts the gateway
/// itself deploys on the system (`fnd-oprun`, DATA_LINK.md §5.2 (6)) where the CLI is not around.
pub fn cell_compiler_config(target: Option<&str>) -> Result<Config, String> {
    let mut cfg = pd_compiler_config(target)?;
    cfg.consume_fuel(false);
    cfg.epoch_interruption(true);
    Ok(cfg)
}

/// A module compiled for a cell of the system (`uno-policy-aot --cell`): [`cell_compiler_config`],
/// then for an x86_64 target the float-ABI check.
pub fn precompile_cell_for(target: Option<&str>, wasm: &[u8]) -> Result<Vec<u8>, String> {
    let engine = Engine::new(&cell_compiler_config(target)?).map_err(|e| format!("engine: {e}"))?;
    let cwasm = precompile(&engine, wasm)?;
    if target.is_some_and(|t| t.starts_with("x86_64")) {
        spark_core::x86abi::helpers_unused(&cwasm)?;
    }
    Ok(cwasm)
}

/// The module compiled for the guardian PD (`uno-policy-aot`): [`pd_compiler_config`], then for
/// an x86_64 target the float-ABI check (`spark_core::x86abi::helpers_unused`) — an artifact the
/// PD would refuse is refused here, at build time.
pub fn precompile_for(target: Option<&str>, wasm: &[u8]) -> Result<Vec<u8>, String> {
    let engine = Engine::new(&pd_compiler_config(target)?).map_err(|e| format!("engine: {e}"))?;
    let cwasm = precompile(&engine, wasm)?;
    if target.is_some_and(|t| t.starts_with("x86_64")) {
        spark_core::x86abi::helpers_unused(&cwasm)?;
    }
    Ok(cwasm)
}

pub struct HostState {
    urandom: Option<std::fs::File>,
    start: Instant,
    limits: StoreLimits,
}

/// One live instance of the module.
struct Inst {
    store: Store<HostState>,
    memory: Memory,
    alloc: TypedFunc<u32, u32>,
    free: TypedFunc<(u32, u32), ()>,
    call: TypedFunc<(u32, u32), u64>,
}

impl Inst {
    fn write(&mut self, bytes: &[u8]) -> wasmtime::Result<u32> {
        let p = self.alloc.call(&mut self.store, bytes.len() as u32)?;
        self.memory.write(&mut self.store, p as usize, bytes)?;
        Ok(p)
    }

    fn call(&mut self, req: &[u8], fuel: Option<u64>) -> wasmtime::Result<Vec<u8>> {
        if let Some(f) = fuel {
            self.store.set_fuel(f)?;
        }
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

type Slot = Arc<Mutex<Option<Inst>>>;

/// The policy module, its engine and its live instances.
pub struct PolicyHost {
    engine: Engine,
    pre: InstancePre<HostState>,
    root_hex: String,
    opts: Options,
    tickets: Slot,
    /// Space → instance, most recently used last.
    spaces: Mutex<Vec<(String, Slot)>>,
    /// Instances made (first use, after a trap, after eviction).
    pub instantiated: AtomicU64,
    /// Calls that trapped (instance dropped).
    pub traps: AtomicU64,
}

fn wasi_err(code: i32) -> wasmtime::Result<i32> {
    Ok(code)
}

fn mem(caller: &mut Caller<'_, HostState>) -> wasmtime::Result<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory()).ok_or_else(|| wasmtime::format_err!("no memory export"))
}

const ERRNO_SUCCESS: i32 = 0;
const ERRNO_BADF: i32 = 8;
const ERRNO_INVAL: i32 = 28;
const ERRNO_IO: i32 = 29;

/// The six WASI preview1 imports of the module.
fn define_wasi(linker: &mut Linker<HostState>) -> wasmtime::Result<()> {
    const W: &str = "wasi_snapshot_preview1";
    linker.func_wrap(W, "random_get", |mut c: Caller<'_, HostState>, ptr: u32, len: u32| -> wasmtime::Result<i32> {
        let m = mem(&mut c)?;
        let mut buf = vec![0u8; len as usize];
        let Some(f) = c.data_mut().urandom.as_mut() else { return wasi_err(ERRNO_IO) };
        if f.read_exact(&mut buf).is_err() {
            return wasi_err(ERRNO_IO);
        }
        m.write(&mut c, ptr as usize, &buf)?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "clock_time_get", |mut c: Caller<'_, HostState>, id: u32, _precision: u64, out: u32| -> wasmtime::Result<i32> {
        let ns: u64 = match id {
            0 => SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0),
            1..=3 => c.data().start.elapsed().as_nanos() as u64,
            _ => return wasi_err(ERRNO_INVAL),
        };
        let m = mem(&mut c)?;
        m.write(&mut c, out as usize, &ns.to_le_bytes())?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "environ_sizes_get", |mut c: Caller<'_, HostState>, count: u32, size: u32| -> wasmtime::Result<i32> {
        let m = mem(&mut c)?;
        m.write(&mut c, count as usize, &0u32.to_le_bytes())?;
        m.write(&mut c, size as usize, &0u32.to_le_bytes())?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "environ_get", |_: Caller<'_, HostState>, _: u32, _: u32| -> wasmtime::Result<i32> { Ok(ERRNO_SUCCESS) })?;
    linker.func_wrap(W, "fd_write", |mut c: Caller<'_, HostState>, fd: u32, iovs: u32, n: u32, written: u32| -> wasmtime::Result<i32> {
        if fd != 1 && fd != 2 {
            return wasi_err(ERRNO_BADF);
        }
        let m = mem(&mut c)?;
        let mut total = 0u32;
        let mut text = Vec::new();
        for i in 0..n {
            let mut iov = [0u8; 8];
            m.read(&c, (iovs + i * 8) as usize, &mut iov)?;
            let (p, l) = (u32::from_le_bytes(iov[..4].try_into()?), u32::from_le_bytes(iov[4..].try_into()?));
            let mut b = vec![0u8; l as usize];
            m.read(&c, p as usize, &mut b)?;
            text.extend_from_slice(&b);
            total += l;
        }
        // The module writes only panic messages: to the host's stderr, marked.
        let _ = std::io::stderr().write_all(&[b"[uno-policy.wasm] ".as_slice(), &text].concat());
        m.write(&mut c, written as usize, &total.to_le_bytes())?;
        Ok(ERRNO_SUCCESS)
    })?;
    linker.func_wrap(W, "proc_exit", |_: Caller<'_, HostState>, code: u32| -> wasmtime::Result<()> {
        Err(wasmtime::format_err!("the policy module exited ({code})"))
    })?;
    Ok(())
}

impl PolicyHost {
    /// From the module's wasm (compiled here with Cranelift). `root_hex`: the tickets' root
    /// public key (as `FND_ROOT_PUBKEY`).
    pub fn from_wasm(wasm: &[u8], root_hex: &str, opts: Options) -> Result<Arc<PolicyHost>, String> {
        let engine = Engine::new(&engine_config(opts.fuel_per_call.is_some())).map_err(|e| format!("engine: {e}"))?;
        let module = Module::new(&engine, wasm).map_err(|e| format!("compile: {e}"))?;
        PolicyHost::with_module(engine, module, root_hex, opts)
    }

    /// From an AOT artifact made by [`precompile`] with an engine of the same settings.
    ///
    /// # Safety
    /// `cwasm` must come from [`precompile`] (or `wasmtime compile` with matching settings) of a
    /// trusted module: Wasmtime runs the code in it as is.
    pub unsafe fn from_cwasm(cwasm: &[u8], root_hex: &str, opts: Options) -> Result<Arc<PolicyHost>, String> {
        let engine = Engine::new(&engine_config(opts.fuel_per_call.is_some())).map_err(|e| format!("engine: {e}"))?;
        // SAFETY: the caller vouches for the artifact.
        let module = unsafe { Module::deserialize(&engine, cwasm) }.map_err(|e| format!("deserialize: {e}"))?;
        PolicyHost::with_module(engine, module, root_hex, opts)
    }

    fn with_module(engine: Engine, module: Module, root_hex: &str, opts: Options) -> Result<Arc<PolicyHost>, String> {
        let mut linker = Linker::new(&engine);
        define_wasi(&mut linker).map_err(|e| format!("linker: {e}"))?;
        let pre = linker.instantiate_pre(&module).map_err(|e| format!("imports: {e}"))?;
        let host = PolicyHost {
            engine,
            pre,
            root_hex: root_hex.trim().to_string(),
            opts,
            tickets: Slot::default(),
            spaces: Mutex::new(Vec::new()),
            instantiated: AtomicU64::new(0),
            traps: AtomicU64::new(0),
        };
        // Fail at start, not on the first request: instantiate and initialise once.
        let inst = host.instantiate()?;
        *host.tickets.lock().unwrap_or_else(|e| e.into_inner()) = Some(inst);
        Ok(Arc::new(host))
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    fn instantiate(&self) -> Result<Inst, String> {
        let limits = StoreLimitsBuilder::new().memory_size(self.opts.max_memory).instances(1).build();
        let state = HostState { urandom: std::fs::File::open("/dev/urandom").ok(), start: Instant::now(), limits };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        if self.opts.fuel_per_call.is_some() {
            store.set_fuel(u64::MAX / 2).map_err(|e| e.to_string())?;
        }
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

    fn slot(&self, space: Option<&str>) -> Slot {
        let Some(space) = space else { return self.tickets.clone() };
        let mut s = self.spaces.lock().unwrap_or_else(|e| e.into_inner());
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
        let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some(self.instantiate()?);
        }
        let inst = g.as_mut().ok_or("no instance")?;
        match inst.call(req, self.opts.fuel_per_call) {
            Ok(r) => Ok(r),
            Err(e) => {
                *g = None;
                self.traps.fetch_add(1, Ordering::Relaxed);
                Err(format!("policy instance trapped: {e}"))
            }
        }
    }

    /// Linear memory of the instance of `space` (`None`: tickets), if it is live.
    pub fn memory_bytes(&self, space: Option<&str>) -> Option<usize> {
        let slot = match space {
            None => self.tickets.clone(),
            Some(sp) => self.spaces.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(k, _)| k == sp)?.1.clone(),
        };
        let g = slot.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|i| i.memory.data_size(&i.store))
    }

    /// Spaces with a live instance.
    pub fn live_spaces(&self) -> usize {
        self.spaces.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// This host as the guardian's policy engine (put a `TicketCache` in front).
    pub fn policy(self: &Arc<Self>) -> WasmPolicy {
        let h = self.clone();
        MsgPolicy::new(Box::new(move |space: Option<&str>, req: &[u8]| h.call(space, req)))
    }
}

/// The guardian's view of a [`PolicyHost`].
pub type WasmPolicy = MsgPolicy<Box<dyn Fn(Option<&str>, &[u8]) -> Result<Vec<u8>, String> + Send + Sync>>;

/// Where the module is by default: `UNO_POLICY_WASM`, else `$CARGO_TARGET_DIR` (or `target`)
/// `/wasm32-wasip1/release/uno_policy.wasm` — built by
/// `cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module --crate-type cdylib`.
pub fn default_wasm_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("UNO_POLICY_WASM") {
        return p.into();
    }
    let t = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".into());
    std::path::Path::new(&t).join("wasm32-wasip1/release/uno_policy.wasm")
}
