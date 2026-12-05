// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Same S0 suite, but with Wasmtime running ahead-of-time compiled native code.
//!
//! The `.cwasm` artifacts are produced on the build machine with the Wasmtime
//! CLI (`wasmtime compile --target aarch64-unknown-none ...`, see Makefile).
//! Inside seL4 there is no compiler and no virtual-memory API: the artifact is
//! placed by Microkit into a memory region that is already mapped read+execute,
//! and Wasmtime uses it in place (`Module::deserialize_raw`). Linear memories
//! are plain heap allocations with explicit bounds checks (no guard pages, no
//! signal handlers).

use crate::{HostState, Platform, out};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::NonNull;
use wasmtime::{Caller, Config, Engine, Extern, Linker, Module, Store, TypedFunc};

/// How compiled code becomes executable on this platform.
pub enum CodePlacement {
    /// Code bytes are already in an executable mapping (seL4: an `rx` memory
    /// region). Publishing is a no-op apart from cache maintenance.
    PreMappedExecutable,
    /// Normal OS with virtual memory (native comparison): let Wasmtime mmap.
    Os,
}

struct AlreadyExecutable;
impl wasmtime::CustomCodeMemory for AlreadyExecutable {
    fn required_alignment(&self) -> usize {
        1
    }
    fn publish_executable(&self, _ptr: *const u8, _len: usize) -> wasmtime::Result<()> {
        Ok(())
    }
    fn unpublish_executable(&self, _ptr: *const u8, _len: usize) -> wasmtime::Result<()> {
        Ok(())
    }
}

/// Engine settings must match the flags used by `wasmtime compile` (Makefile).
pub fn config(placement: &CodePlacement, fuel: bool) -> Config {
    let mut cfg = Config::new();
    cfg.signals_based_traps(false);
    cfg.memory_reservation(0);
    cfg.memory_guard_size(0);
    cfg.memory_reservation_for_growth(0);
    cfg.max_wasm_stack(256 * 1024);
    cfg.consume_fuel(fuel);
    cfg.memory_init_cow(false);
    if let CodePlacement::PreMappedExecutable = placement {
        cfg.with_custom_code_memory(Some(Arc::new(AlreadyExecutable)));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // Rust's x86_64-unknown-none is soft-float; Wasmtime's generated code uses SSE, and the
        // engine refuses to start on this target unless told that the two never exchange a float
        // in a register. They do in one place: the engine's float and vector helpers, which code
        // compiled without SSE4.1 / SSSE3 calls (floor(2.5) was 2.5 in an x86_64 cell). So this
        // promise holds only for artifacts compiled with those features: `Runner::load_premapped`
        // and `load_any_premapped` refuse any other (crate::x86abi). The S0 spike's `load` below
        // does not check: its guests are ours and use no floats. (That the kernel saves the FPU
        // state — PD fpu="true" — is needed too, but it is not what this switch is about.)
        cfg.x86_float_abi_ok(true);
    }
    // Bare metal only (the seL4 PD and cell): without std Wasmtime cannot probe the CPU, so we do,
    // by CPUID, for the features an artifact compiled for `x86_64-unknown-none` can ask for. On a
    // hosted x86_64 (the gateway, spark-cell-sim and spark-native on a Linux build host) Wasmtime's
    // own std probe stays: it knows every flag a natively compiled artifact carries (`wasmtime
    // compile` without --target infers the host's, e.g. cmpxchg16b) and checks that the OS
    // saves the AVX state. Overriding it there made every native x86_64 artifact fail to load
    // ("compilation settings of module incompatible with native host").
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        cfg.detect_host_feature(|f| {
            use core::arch::x86_64::{__cpuid, __cpuid_count};
            let l1 = __cpuid(1);
            let l7 = __cpuid_count(7, 0);
            Some(match f {
                "sse3" => l1.ecx & (1 << 0) != 0,
                "ssse3" => l1.ecx & (1 << 9) != 0,
                "fma" => l1.ecx & (1 << 12) != 0,
                "sse4.1" => l1.ecx & (1 << 19) != 0,
                "sse4.2" => l1.ecx & (1 << 20) != 0,
                "popcnt" => l1.ecx & (1 << 23) != 0,
                "avx" => l1.ecx & (1 << 28) != 0,
                "bmi1" => l7.ebx & (1 << 3) != 0,
                "avx2" => l7.ebx & (1 << 5) != 0,
                "bmi2" => l7.ebx & (1 << 8) != 0,
                "lzcnt" => __cpuid(0x8000_0001).ecx & (1 << 5) != 0,
                _ => return None,
            })
        });
    }
    cfg
}

/// `Some(true)` if `bytes` is a precompiled component, `Some(false)` if a core module, `None` if
/// neither. Lets an embedding (the seL4 cell) pick the right loader without importing `wasmtime`.
pub fn detect_component(bytes: &[u8]) -> Option<bool> {
    match Engine::detect_precompiled(bytes) {
        Some(wasmtime::Precompiled::Component) => Some(true),
        Some(wasmtime::Precompiled::Module) => Some(false),
        _ => None,
    }
}

pub fn engine(placement: &CodePlacement, fuel: bool) -> Engine {
    Engine::new(&config(placement, fuel)).expect("wasmtime engine")
}

fn load(engine: &Engine, placement: &CodePlacement, cwasm: &'static [u8]) -> Module {
    match placement {
        CodePlacement::PreMappedExecutable => unsafe {
            Module::deserialize_raw(engine, NonNull::from(cwasm)).expect("deserialize_raw")
        },
        CodePlacement::Os => unsafe { Module::deserialize(engine, cwasm).expect("deserialize") },
    }
}

fn linker(engine: &Engine) -> Linker<HostState> {
    let mut l = Linker::<HostState>::new(engine);
    l.func_wrap("spark", "log", |mut caller: Caller<'_, HostState>, ptr: u32, len: u32| {
        caller.data_mut().log_calls += 1;
        let Some(Extern::Memory(mem)) = caller.get_export("memory") else { return };
        let (print, quiet) = (caller.data().print, caller.data().quiet);
        let data = mem.data(&caller);
        if let Some(bytes) = data.get(ptr as usize..ptr as usize + len as usize) {
            if !quiet {
                print("[wasm] ");
                print(core::str::from_utf8(bytes).unwrap_or("<invalid utf-8>"));
                print("\n");
            }
        }
    })
    .expect("define spark.log");
    l
}

struct Live {
    store: Store<HostState>,
    noop: TypedFunc<(), i32>,
    run: TypedFunc<u32, u64>,
    fib: TypedFunc<u32, u64>,
}

fn instantiate(engine: &Engine, l: &Linker<HostState>, m: &Module, print: fn(&str), quiet: bool) -> Live {
    instantiate_f(engine, l, m, print, quiet, false)
}

fn instantiate_f(
    engine: &Engine,
    l: &Linker<HostState>,
    m: &Module,
    print: fn(&str),
    quiet: bool,
    fuel: bool,
) -> Live {
    let mut store = Store::new(engine, HostState { print, log_calls: 0, quiet });
    if fuel {
        store.set_fuel(1_000_000).expect("fuel");
    }
    let inst = l.instantiate(&mut store, m).expect("instantiate");
    let noop = inst.get_typed_func::<(), i32>(&mut store, "noop").expect("noop");
    let run = inst.get_typed_func::<u32, u64>(&mut store, "run").expect("run");
    let fib = inst.get_typed_func::<u32, u64>(&mut store, "fib").expect("fib");
    Live { store, noop, run, fib }
}

fn ns<P: Platform + ?Sized>(p: &P, ticks: u64) -> u64 {
    (ticks as u128 * 1_000_000_000u128 / p.ticks_per_sec() as u128) as u64
}
fn report<P: Platform + ?Sized>(p: &P, name: &str, value: u64, unit: &str) {
    out(p, format_args!("BENCH wt_{name} {value} {unit}\n"));
}

pub fn run_suite<P: Platform + ?Sized>(
    p: &P,
    print: fn(&str),
    placement: CodePlacement,
    cwasm: &'static [u8],
    cwasm_fuel: &'static [u8],
    label: &str,
) {
    out(p, format_args!(
        "SPARK S0 suite on {label}: wasmtime 49.0.2 (AOT native code, no signals, no virtual memory), artifact {} bytes\n",
        cwasm.len()
    ));
    let h0 = p.heap_in_use();
    let t0 = p.now_ticks();
    let engine = engine(&placement, false);
    let t1 = p.now_ticks();
    report(p, "engine_new_ns", ns(p, t1 - t0), "ns");
    let t0 = p.now_ticks();
    let module = load(&engine, &placement, cwasm);
    let t1 = p.now_ticks();
    report(p, "module_load_ns", ns(p, t1 - t0), "ns");
    let l = linker(&engine);
    report(p, "heap_engine_module_linker_bytes", (p.heap_in_use() - h0) as u64, "B");

    let t0 = p.now_ticks();
    let mut live = instantiate(&engine, &l, &module, print, false);
    let t1 = p.now_ticks();
    let r = live.run.call(&mut live.store, 1000).expect("run(1000)");
    let t2 = p.now_ticks();
    report(p, "instantiate_first_ns", ns(p, t1 - t0), "ns");
    report(p, "call_first_run1000_ns", ns(p, t2 - t1), "ns");
    out(p, format_args!("result run(1000) = {r}, host log calls = {}\n", live.store.data().log_calls));

    const N_INST: u64 = 200;
    let t0 = p.now_ticks();
    for _ in 0..N_INST {
        let mut x = instantiate(&engine, &l, &module, print, true);
        let _ = x.noop.call(&mut x.store, ()).expect("noop");
    }
    let t1 = p.now_ticks();
    report(p, "instantiate_plus_call_avg_ns", ns(p, t1 - t0) / N_INST, "ns");

    const N_CALL: u64 = 10_000;
    let t0 = p.now_ticks();
    for _ in 0..N_CALL {
        let _ = live.noop.call(&mut live.store, ()).expect("noop");
    }
    let t1 = p.now_ticks();
    report(p, "call_noop_avg_ns", ns(p, t1 - t0) / N_CALL, "ns");

    live.store.data_mut().quiet = true;
    let t0 = p.now_ticks();
    for _ in 0..1000 {
        let _ = live.run.call(&mut live.store, 2).expect("run(2)");
    }
    let t1 = p.now_ticks();
    report(p, "call_with_hostlog_avg_ns", ns(p, t1 - t0) / 1000, "ns");

    let t0 = p.now_ticks();
    let primes = live.run.call(&mut live.store, 20_000).expect("run");
    let t1 = p.now_ticks();
    report(p, "cpu_primes20000_ns", ns(p, t1 - t0), "ns");
    let t0 = p.now_ticks();
    let f = live.fib.call(&mut live.store, 25).expect("fib");
    let t1 = p.now_ticks();
    report(p, "cpu_fib25_ns", ns(p, t1 - t0), "ns");
    out(p, format_args!("check: primes<20000={primes} fib(25)={f}\n"));

    const N_MEM: usize = 100;
    let before = p.heap_in_use();
    let mut keep: Vec<Live> = Vec::with_capacity(N_MEM);
    for _ in 0..N_MEM {
        let mut x = instantiate(&engine, &l, &module, print, true);
        let _ = x.noop.call(&mut x.store, ()).expect("noop");
        keep.push(x);
    }
    let after = p.heap_in_use();
    report(p, "heap_per_live_instance_bytes", ((after - before) / N_MEM) as u64, "B");
    drop(keep);

    // Fuel: CPU limit inside the sandbox (needs a separately compiled artifact)
    let fe = engine_for_fuel(&placement);
    let fm = load(&fe, &placement, cwasm_fuel);
    let fl = linker(&fe);
    let mut x = instantiate_f(&fe, &fl, &fm, print, true, true);
    x.store.set_fuel(u64::MAX / 2).expect("fuel");
    let t0 = p.now_ticks();
    let _ = x.fib.call(&mut x.store, 25).expect("fib");
    let t1 = p.now_ticks();
    report(p, "cpu_fib25_with_fuel_ns", ns(p, t1 - t0), "ns");
    x.store.set_fuel(100_000).expect("fuel");
    let stopped = x.fib.call(&mut x.store, 40).is_err();
    out(p, format_args!("wasmtime: fuel limit stops fib(40) after 100k fuel: {stopped}\n"));
    // A trap must not take the runtime down: the same store keeps working after it.
    x.store.set_fuel(1_000_000).expect("fuel");
    let again = x.fib.call(&mut x.store, 10).expect("fib after trap");
    out(p, format_args!("wasmtime: after the trap the instance still answers fib(10) = {again}\n"));
    out(p, format_args!("SPARK S0 wasmtime suite done\n"));
}

fn engine_for_fuel(placement: &CodePlacement) -> Engine {
    engine(placement, true)
}

/// A request handler service: one compiled module, a fresh instance per request
/// (every request is a "cold start" of the sandbox; only the code is shared).
pub struct Service {
    engine: Engine,
    module: Module,
    linker: Linker<HostState>,
    print: fn(&str),
}

/// Timings of one request in counter ticks.
pub struct RequestStats {
    pub instantiate_ticks: u64,
    pub handle_ticks: u64,
    pub out_len: usize,
}

impl Service {
    pub fn new(placement: CodePlacement, cwasm: &'static [u8], print: fn(&str)) -> Service {
        let engine = engine(&placement, false);
        let module = load(&engine, &placement, cwasm);
        let linker = linker(&engine);
        Service { engine, module, linker, print }
    }

    /// Run `handle()` of the guest for one HTTP request; the response goes to `out`.
    pub fn handle<P: Platform + ?Sized>(&self, p: &P, req: &[u8], out: &mut [u8]) -> wasmtime::Result<RequestStats> {
        let t0 = p.now_ticks();
        let mut store = Store::new(&self.engine, HostState { print: self.print, log_calls: 0, quiet: false });
        let inst = self.linker.instantiate(&mut store, &self.module)?;
        let input_ptr = inst.get_typed_func::<(), u32>(&mut store, "input_ptr")?;
        let output_ptr = inst.get_typed_func::<(), u32>(&mut store, "output_ptr")?;
        let handle = inst.get_typed_func::<u32, u32>(&mut store, "handle")?;
        let mem = inst.get_memory(&mut store, "memory").ok_or_else(|| wasmtime::format_err!("no memory"))?;
        let t1 = p.now_ticks();
        let ip = input_ptr.call(&mut store, ())? as usize;
        let n = req.len().min(8192);
        mem.write(&mut store, ip, &req[..n])?;
        let out_len = handle.call(&mut store, n as u32)? as usize;
        let op = output_ptr.call(&mut store, ())? as usize;
        let out_len = out_len.min(out.len());
        mem.read(&store, op, &mut out[..out_len])?;
        let t2 = p.now_ticks();
        Ok(RequestStats { instantiate_ticks: t1 - t0, handle_ticks: t2 - t1, out_len })
    }
}
