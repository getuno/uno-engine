// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark WASM cell: the program that runs inside a dynamically created seL4 PD.
//!
//! The cell holds only the Wasmtime runtime (no compiler) and one customer's AOT module,
//! mapped read+execute at `CELL_VA_MODULE` from frames the cell cannot write. Every
//! request gets a fresh instance; the engine and module are created on the first request
//! and kept for the life of the cell. No keys, no network: the only ways out are the
//! request page (shared with the manager), a notification (wait) and an endpoint (done).
//!
//! seL4 system calls come from a small C shim (`cell/sel4_shim.c`, libsel4 headers);
//! entry is `cell/crt0_*.S`, which copies `.data` and calls `cell_main`.
#![no_std]

extern crate alloc;

use alloc::sync::Arc;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::ptr::{self, NonNull};
use wasmtime::{Caller, Config, Engine, Extern, Linker, Module, Store};

// Must match include/cell_abi.h
const VA_SHARED: usize = 0x0200_0000;
const VA_MODULE: usize = 0x0300_0000;
const VA_HEAP: usize = 0x0400_0000;
const CMD_PING: u64 = 1;
const CMD_WASM_RUN: u64 = 16;
const CMD_WASM_STATS: u64 = 17;
const ST_OK: u64 = 1;
const ST_ERR: u64 = 2;
const LOG_MAX: usize = 512;

#[repr(C)]
struct CellPage {
    seq: u64,
    cmd: u64,
    arg: [u64; 4],
    status: u64,
    result: [u64; 4],
    init_ticks: u64,
    log_len: u64,
    log: [u8; LOG_MAX],
}

unsafe extern "C" {
    fn cell_wait();
    fn cell_done();
    fn cell_now() -> u64;
}

fn page() -> &'static mut CellPage {
    // The page is ours while the manager waits for "done"; it never touches it meanwhile.
    unsafe { &mut *(VA_SHARED as *mut CellPage) }
}

fn log(s: &str) {
    let p = page();
    for &b in s.as_bytes() {
        let n = p.log_len as usize;
        if n < LOG_MAX {
            p.log[n] = b;
            p.log_len += 1;
        }
    }
}

struct PageLog;
impl Write for PageLog {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        log(s);
        Ok(())
    }
}

// ---------------------------------------------------------------- one thread per cell
struct SyncCell<T>(UnsafeCell<T>);
// A cell has exactly one thread.
unsafe impl<T> Sync for SyncCell<T> {}

// Wasmtime's no_std build needs one pointer of thread-local storage (two with async).
static TLS: SyncCell<[*mut u8; 2]> = SyncCell(UnsafeCell::new([ptr::null_mut(); 2]));
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    unsafe { (*TLS.0.get())[slot] }
}
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(slot: usize, p: *mut u8) {
    unsafe { (*TLS.0.get())[slot] = p }
}

// ---------------------------------------------------------------- heap
/// "sbrk" over the heap frames the manager mapped at VA_HEAP; dlmalloc keeps free lists.
struct Sbrk;
struct Brk {
    next: usize,
    end: usize,
}
static BRK: SyncCell<Brk> = SyncCell(UnsafeCell::new(Brk { next: 0, end: 0 }));

unsafe impl dlmalloc::Allocator for Sbrk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let st = unsafe { &mut *BRK.0.get() };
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
        true // fresh frames, zeroed by the kernel
    }
    fn page_size(&self) -> usize {
        0x1000
    }
}

struct Heap {
    dl: UnsafeCell<dlmalloc::Dlmalloc<Sbrk>>,
    in_use: UnsafeCell<usize>,
}
unsafe impl Sync for Heap {}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe {
            *self.in_use.get() += l.size();
            (*self.dl.get()).malloc(l.size(), l.align())
        }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe {
            *self.in_use.get() += l.size();
            (*self.dl.get()).calloc(l.size(), l.align())
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe {
            *self.in_use.get() -= l.size();
            (*self.dl.get()).free(p, l.size(), l.align())
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        unsafe {
            *self.in_use.get() = *self.in_use.get() + new - l.size();
            (*self.dl.get()).realloc(p, l.size(), l.align(), new)
        }
    }
}
#[global_allocator]
static HEAP: Heap = Heap {
    dl: UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Sbrk)),
    in_use: UnsafeCell::new(0),
};

// ---------------------------------------------------------------- runtime
struct AlreadyExecutable;
impl wasmtime::CustomCodeMemory for AlreadyExecutable {
    fn required_alignment(&self) -> usize {
        1
    }
    fn publish_executable(&self, _: *const u8, _: usize) -> wasmtime::Result<()> {
        Ok(()) // the manager mapped the module RX and did the cache maintenance
    }
    fn unpublish_executable(&self, _: *const u8, _: usize) -> wasmtime::Result<()> {
        Ok(())
    }
}

/// Must match WT_FLAGS in cells/Makefile (= crates/spark-core/src/wt.rs::config()).
fn config() -> Config {
    let mut cfg = Config::new();
    cfg.signals_based_traps(false);
    cfg.memory_reservation(0);
    cfg.memory_guard_size(0);
    cfg.memory_reservation_for_growth(0);
    cfg.max_wasm_stack(128 * 1024); // the cell stack is 256 KiB, unmapped page below
    cfg.memory_init_cow(false);
    cfg.with_custom_code_memory(Some(Arc::new(AlreadyExecutable)));
    #[cfg(target_arch = "x86_64")]
    unsafe {
        cfg.x86_float_abi_ok(true);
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

struct Host {
    log_calls: u32,
}

struct Runtime {
    engine: Engine,
    module: Module,
    linker: Linker<Host>,
}

static RT: SyncCell<Option<Runtime>> = SyncCell(UnsafeCell::new(None));

fn runtime(module_size: usize) -> wasmtime::Result<&'static Runtime> {
    let slot = unsafe { &mut *RT.0.get() };
    if slot.is_none() {
        let engine = Engine::new(&config())?;
        let code = NonNull::from(unsafe { core::slice::from_raw_parts(VA_MODULE as *const u8, module_size) });
        let module = unsafe { Module::deserialize_raw(&engine, code)? };
        let mut linker = Linker::<Host>::new(&engine);
        linker.func_wrap("spark", "log", |mut caller: Caller<'_, Host>, ptr: u32, len: u32| {
            caller.data_mut().log_calls += 1;
            let Some(Extern::Memory(mem)) = caller.get_export("memory") else { return };
            if let Some(b) = mem.data(&caller).get(ptr as usize..ptr as usize + len as usize) {
                log("[wasm] ");
                log(core::str::from_utf8(b).unwrap_or("<invalid utf-8>"));
                log("\n");
            }
        })?;
        *slot = Some(Runtime { engine, module, linker });
    }
    Ok(slot.as_ref().unwrap())
}

/// Fresh instance, call one export: arg0 = 0 noop(), 1 run(arg1), 2 fib(arg1).
fn run(rt: &Runtime, which: u64, arg: u32) -> wasmtime::Result<(u64, u64)> {
    let mut store = Store::new(&rt.engine, Host { log_calls: 0 });
    let inst = rt.linker.instantiate(&mut store, &rt.module)?;
    let t0 = unsafe { cell_now() };
    let v = match which {
        0 => inst.get_typed_func::<(), i32>(&mut store, "noop")?.call(&mut store, ())? as u64,
        1 => inst.get_typed_func::<u32, u64>(&mut store, "run")?.call(&mut store, arg)?,
        2 => inst.get_typed_func::<u32, u64>(&mut store, "fib")?.call(&mut store, arg)?,
        _ => wasmtime::bail!("unknown export {which}"),
    };
    Ok((v, unsafe { cell_now() } - t0))
}

#[unsafe(no_mangle)]
pub extern "C" fn cell_main(heap_size: usize, module_size: usize) -> ! {
    unsafe { *BRK.0.get() = Brk { next: VA_HEAP, end: VA_HEAP + heap_size } };
    loop {
        unsafe { cell_wait() };
        let p = page();
        let (cmd, a0, a1) = (p.cmd, p.arg[0], p.arg[1]);
        p.status = ST_ERR;
        match cmd {
            CMD_PING => p.status = ST_OK,
            CMD_WASM_RUN => {
                let first = unsafe { (*RT.0.get()).is_none() };
                let t0 = unsafe { cell_now() };
                match runtime(module_size) {
                    Ok(rt) => {
                        if first {
                            p.init_ticks = unsafe { cell_now() } - t0;
                        }
                        match run(rt, a0, a1 as u32) {
                            Ok((v, ticks)) => {
                                p.result[0] = v;
                                p.result[1] = ticks;
                                p.status = ST_OK;
                            }
                            Err(e) => {
                                let _ = write!(PageLog, "wasm error: {e}\n");
                            }
                        }
                    }
                    Err(e) => {
                        let _ = write!(PageLog, "runtime init error: {e}\n");
                    }
                }
            }
            CMD_WASM_STATS => {
                p.result[0] = unsafe { *HEAP.in_use.get() } as u64;
                p.result[1] = (unsafe { (*BRK.0.get()).next } - VA_HEAP) as u64;
                p.status = ST_OK;
            }
            _ => {}
        }
        unsafe { cell_done() };
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // Report and stop: the manager sees ST_ERR + log; it destroys the cell.
    let p = page();
    let _ = write!(PageLog, "PANIC in cell: {info}\n");
    p.status = ST_ERR;
    loop {
        unsafe { cell_done() };
        unsafe { cell_wait() };
    }
}
