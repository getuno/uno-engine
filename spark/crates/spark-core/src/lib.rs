// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark S0 core: runs a WASM module with the `wasmi` interpreter and measures
//! the numbers we care about (engine/module/instance creation, call latency,
//! CPU-bound speed, memory per instance).
//!
//! Platform-independent (`no_std` + `alloc`): the same code runs inside a seL4
//! protection domain (crate `spark-pd`) and natively on macOS (`spark-native`).
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Write};
use wasmi::{Caller, Config, Engine, Extern, Linker, Module, Store, TypedFunc};

pub mod chacha;
pub mod package;
pub mod vfs;
pub mod x86abi;
#[cfg(feature = "wasmtime")]
pub mod wt;
#[cfg(feature = "wasmtime")]
pub mod host;
#[cfg(feature = "wasmtime")]
pub mod wasi;
#[cfg(feature = "component")]
pub mod p2;

/// What the embedding (seL4 PD or native process) has to provide.
pub trait Platform {
    /// Monotonic counter.
    fn now_ticks(&self) -> u64;
    /// Counter frequency (ticks per second).
    fn ticks_per_sec(&self) -> u64;
    /// Write raw text to the console.
    fn print(&self, s: &str);
    /// Bytes currently allocated from the heap.
    fn heap_in_use(&self) -> usize;
}

/// Per-instance host state: what host functions can see.
pub struct HostState {
    pub print: fn(&str),
    pub log_calls: u32,
    pub quiet: bool,
}

struct Out<'a, P: Platform + ?Sized>(&'a P);
impl<P: Platform + ?Sized> Write for Out<'_, P> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.print(s);
        Ok(())
    }
}

/// Print with `format_args!` through the platform console.
pub fn out<P: Platform + ?Sized>(p: &P, args: fmt::Arguments) {
    let _ = Out(p).write_fmt(args);
}

fn ns<P: Platform + ?Sized>(p: &P, ticks: u64) -> u64 {
    // ticks -> nanoseconds without overflow for realistic ranges
    (ticks as u128 * 1_000_000_000u128 / p.ticks_per_sec() as u128) as u64
}

fn report<P: Platform + ?Sized>(p: &P, name: &str, value: u64, unit: &str) {
    out(p, format_args!("BENCH {name} {value} {unit}\n"));
}

/// Host function `spark.log(ptr, len)`: copy a string out of guest memory and print it.
fn host_log(caller: Caller<'_, HostState>, ptr: u32, len: u32) {
    let Some(Extern::Memory(mem)) = caller.get_export("memory") else { return };
    let data = mem.data(&caller);
    let (start, end) = (ptr as usize, ptr as usize + len as usize);
    let Some(bytes) = data.get(start..end) else { return };
    let print = caller.data().print;
    let quiet = caller.data().quiet;
    if !quiet {
        print("[wasm] ");
        print(core::str::from_utf8(bytes).unwrap_or("<invalid utf-8>"));
        print("\n");
    }
    // can't mutate through &Caller; count via a second borrow below
    let _ = caller;
}

fn make_linker(engine: &Engine) -> Linker<HostState> {
    let mut linker = Linker::<HostState>::new(engine);
    linker
        .func_wrap("spark", "log", |mut caller: Caller<'_, HostState>, ptr: u32, len: u32| {
            caller.data_mut().log_calls += 1;
            host_log(caller, ptr, len)
        })
        .expect("define spark.log");
    linker
}

struct Live {
    store: Store<HostState>,
    noop: TypedFunc<(), i32>,
    run: TypedFunc<u32, u64>,
    fib: TypedFunc<u32, u64>,
}

fn instantiate(
    engine: &Engine,
    linker: &Linker<HostState>,
    module: &Module,
    print: fn(&str),
    quiet: bool,
) -> Live {
    let mut store = Store::new(engine, HostState { print, log_calls: 0, quiet });
    let instance = linker.instantiate_and_start(&mut store, module).expect("instantiate");
    let noop = instance.get_typed_func::<(), i32>(&store, "noop").expect("noop");
    let run = instance.get_typed_func::<u32, u64>(&store, "run").expect("run");
    let fib = instance.get_typed_func::<u32, u64>(&store, "fib").expect("fib");
    Live { store, noop, run, fib }
}

/// Run the whole S0 benchmark suite. `print` is a plain fn so host functions
/// (which must be `'static`) can print too.
pub fn run_suite<P: Platform + ?Sized>(p: &P, print: fn(&str), wasm: &[u8], label: &str) {
    out(p, format_args!("SPARK S0 suite on {label}: wasmi 2.0.0, module {} bytes\n", wasm.len()));
    let t = |p: &P| p.now_ticks();

    // 1. Engine
    let h0 = p.heap_in_use();
    let t0 = t(p);
    let engine = Engine::new(&Config::default());
    let t1 = t(p);
    report(p, "engine_new_ns", ns(p, t1 - t0), "ns");

    // 2. Module (parse + validate; wasmi translates lazily on first call)
    let t0 = t(p);
    let module = Module::new(&engine, wasm).expect("compile module");
    let t1 = t(p);
    report(p, "module_new_ns", ns(p, t1 - t0), "ns");
    let linker = make_linker(&engine);
    let h_module = p.heap_in_use();
    report(p, "heap_engine_module_linker_bytes", (h_module - h0) as u64, "B");

    // 3. First instance + first call (the "cold start" with a cached module)
    let t0 = t(p);
    let mut live = instantiate(&engine, &linker, &module, print, false);
    let t1 = t(p);
    let r = live.run.call(&mut live.store, 1000).expect("run(1000)");
    let t2 = t(p);
    report(p, "instantiate_first_ns", ns(p, t1 - t0), "ns");
    report(p, "call_first_run1000_ns", ns(p, t2 - t1), "ns");
    out(p, format_args!("result run(1000) = {r}, host log calls = {}\n", live.store.data().log_calls));

    // 4. Warm instantiate: Store + instance + first noop call, averaged
    const N_INST: u64 = 200;
    let t0 = t(p);
    for _ in 0..N_INST {
        let mut l = instantiate(&engine, &linker, &module, print, true);
        let _ = l.noop.call(&mut l.store, ()).expect("noop");
    }
    let t1 = t(p);
    report(p, "instantiate_plus_call_avg_ns", ns(p, t1 - t0) / N_INST, "ns");

    // 5. Call overhead: empty function
    const N_CALL: u64 = 10_000;
    let t0 = t(p);
    for _ in 0..N_CALL {
        let _ = live.noop.call(&mut live.store, ()).expect("noop");
    }
    let t1 = t(p);
    report(p, "call_noop_avg_ns", ns(p, t1 - t0) / N_CALL, "ns");

    // 6. Host-function round trip: run(2) does almost no compute, one spark.log
    live.store.data_mut().quiet = true;
    let t0 = t(p);
    for _ in 0..1000 {
        let _ = live.run.call(&mut live.store, 2).expect("run(2)");
    }
    let t1 = t(p);
    report(p, "call_with_hostlog_avg_ns", ns(p, t1 - t0) / 1000, "ns");

    // 7. CPU-bound
    let t0 = t(p);
    let primes = live.run.call(&mut live.store, 20_000).expect("run");
    let t1 = t(p);
    report(p, "cpu_primes20000_ns", ns(p, t1 - t0), "ns");
    let t0 = t(p);
    let f = live.fib.call(&mut live.store, 25).expect("fib");
    let t1 = t(p);
    report(p, "cpu_fib25_ns", ns(p, t1 - t0), "ns");
    out(p, format_args!("check: primes<20000={primes} fib(25)={f}\n"));

    // 8. Memory per live instance (Store + Instance + 128 KiB linear memory)
    const N_MEM: usize = 100;
    let before = p.heap_in_use();
    let mut keep: Vec<Live> = Vec::with_capacity(N_MEM);
    let t0 = t(p);
    for _ in 0..N_MEM {
        let mut l = instantiate(&engine, &linker, &module, print, true);
        let _ = l.noop.call(&mut l.store, ()).expect("noop");
        keep.push(l);
    }
    let t1 = t(p);
    let after = p.heap_in_use();
    report(p, "live_instances", N_MEM as u64, "count");
    report(p, "heap_per_live_instance_bytes", ((after - before) / N_MEM) as u64, "B");
    report(p, "instantiate_while_growing_avg_ns", ns(p, t1 - t0) / N_MEM as u64, "ns");
    drop(keep);

    // 9. Fuel metering cost (CPU limits): same fib(25) with fuel accounting on
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    let fuel_engine = Engine::new(&cfg);
    let fuel_module = Module::new(&fuel_engine, wasm).expect("compile");
    let fuel_linker = make_linker(&fuel_engine);
    let mut fl = instantiate(&fuel_engine, &fuel_linker, &fuel_module, print, true);
    fl.store.set_fuel(u64::MAX / 2).expect("fuel");
    let t0 = t(p);
    let _ = fl.fib.call(&mut fl.store, 25).expect("fib");
    let t1 = t(p);
    report(p, "cpu_fib25_with_fuel_ns", ns(p, t1 - t0), "ns");
    // Fuel limit actually stops a runaway call
    fl.store.set_fuel(100_000).expect("fuel");
    let stopped = fl.fib.call(&mut fl.store, 40).is_err();
    out(p, format_args!("fuel limit stops fib(40) after 100k fuel: {stopped}\n"));

    out(p, format_args!("SPARK S0 suite done\n"));
}
