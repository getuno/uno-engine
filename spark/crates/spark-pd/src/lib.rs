// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark S0 runtime protection domain for seL4 Microkit (aarch64).
//!
//! Linked as a static library together with `libmicrokit.a` (which provides
//! `_start` and the event loop and calls our `init` / `notified`).
//!
//! Memory comes from Microkit memory regions patched in via `setvar_vaddr`:
//!   heap_base/heap_size      — RW heap for the allocator (wasm linear memories live here)
//!   module_base/module_size  — RO region prefilled with the guest .wasm at build time
//!   uart_base                — (release config only) PL011 UART MMIO for console output
#![no_std]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
#[cfg(target_arch = "aarch64")]
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr;

// ---------------------------------------------------------------- Microkit FFI
unsafe extern "C" {
    fn microkit_dbg_puts(s: *const u8);
}

// Symbols rewritten by the Microkit tool (setvar_*). Non-zero initialisers keep
// them in .data so the tool always has bytes to patch.
#[unsafe(no_mangle)]
pub static mut heap_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut heap_size: usize = 1;
#[unsafe(no_mangle)]
pub static mut module_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut module_size: usize = 1;
#[unsafe(no_mangle)]
pub static mut uart_base: usize = 1;
// Wasmtime AOT artifacts (plain and fuel-instrumented), mapped read+execute.
#[unsafe(no_mangle)]
pub static mut code_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut code_size: usize = 1;
#[unsafe(no_mangle)]
pub static mut code_fuel_base: usize = 1;
#[unsafe(no_mangle)]
pub static mut code_fuel_size: usize = 1;

// ---------------------------------------------------------------- wasmtime platform symbols
// Wasmtime's no_std build needs "one pointer of thread-local storage" (two slots
// with component-model-async). A PD has exactly one thread, so a static will do.
#[cfg(feature = "wasmtime")]
static TLS: SyncCell<[*mut u8; 2]> = SyncCell(UnsafeCell::new([ptr::null_mut(); 2]));
#[cfg(feature = "wasmtime")]
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get(slot: usize) -> *mut u8 {
    unsafe { (*TLS.0.get())[slot] }
}
#[cfg(feature = "wasmtime")]
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(slot: usize, p: *mut u8) {
    unsafe { (*TLS.0.get())[slot] = p }
}

fn sym(p: *const usize) -> usize {
    unsafe { ptr::read_volatile(p) }
}

// ---------------------------------------------------------------- console
fn putc_uart(base: usize, c: u8) {
    // PL011: wait while TX FIFO full (FR bit 5), then write DR.
    unsafe {
        while ptr::read_volatile((base + 0x18) as *const u32) & (1 << 5) != 0 {}
        ptr::write_volatile(base as *mut u32, c as u32);
    }
}

fn print(s: &str) {
    let ub = sym(&raw const uart_base);
    if ub > 1 {
        for &b in s.as_bytes() {
            if b == b'\n' {
                putc_uart(ub, b'\r');
            }
            putc_uart(ub, b);
        }
        return;
    }
    // Debug kernel: seL4_DebugPutChar via libmicrokit, in NUL-terminated chunks.
    let mut buf = [0u8; 128];
    for chunk in s.as_bytes().chunks(buf.len() - 1) {
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 0;
        unsafe { microkit_dbg_puts(buf.as_ptr()) };
    }
}

// ---------------------------------------------------------------- time
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}
/// x86_64: TSC; frequency comes from the bootinfo blob Microkit prefills
/// (memory region with prefill_bootinfo="x86_tsc_freq": header {id,len} + u32 MHz).
#[unsafe(no_mangle)]
pub static mut tsc_info_base: usize = 1;
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn cntpct() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}
#[cfg(target_arch = "x86_64")]
fn cntfrq() -> u64 {
    let b = sym(&raw const tsc_info_base);
    let mhz = unsafe { ptr::read_volatile((b + 16) as *const u32) } as u64;
    mhz * 1_000_000
}
// ---------------------------------------------------------------- heap
/// Bump "sbrk" over the heap memory region; dlmalloc manages free lists on top.
struct Sbrk;
struct BrkState {
    next: usize,
    end: usize,
}
struct SyncCell<T>(UnsafeCell<T>);
// Microkit PDs are single-threaded.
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
        true // Microkit zero-initialises memory regions; we never hand memory back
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

// ---------------------------------------------------------------- platform
struct Sel4;
impl spark_core::Platform for Sel4 {
    fn now_ticks(&self) -> u64 {
        cntpct()
    }
    fn ticks_per_sec(&self) -> u64 {
        cntfrq()
    }
    fn print(&self, s: &str) {
        print(s)
    }
    fn heap_in_use(&self) -> usize {
        unsafe { *HEAP.in_use.get() }
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
const PLATFORM_LABEL: &str = "seL4 Microkit PD, aarch64 (QEMU virt, TCG)";
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
const PLATFORM_LABEL: &str = "seL4 Microkit PD, x86_64 (QEMU, TCG)";

// ---------------------------------------------------------------- entry points
#[cfg(not(feature = "net-service"))]
#[unsafe(no_mangle)]
pub extern "C" fn init() {
    let t_init = cntpct();
    let p = Sel4;
    let f = cntfrq();
    spark_core::out(
        &p,
        format_args!(
            "SPARK runtime PD: init reached {} us after machine reset (counter {} Hz)\n",
            t_init * 1_000_000 / f,
            f
        ),
    );
    spark_core::out(
        &p,
        format_args!(
            "heap region {:#x} ({} MiB), module region {:#x} ({} bytes)\n",
            sym(&raw const heap_base),
            sym(&raw const heap_size) >> 20,
            sym(&raw const module_base),
            sym(&raw const module_size)
        ),
    );
    let wasm = unsafe {
        core::slice::from_raw_parts(sym(&raw const module_base) as *const u8, sym(&raw const module_size))
    };
    spark_core::run_suite(&p, print, wasm, PLATFORM_LABEL);
    #[cfg(feature = "wasmtime")]
    {
        let code = unsafe {
            core::slice::from_raw_parts(sym(&raw const code_base) as *const u8, sym(&raw const code_size))
        };
        let code_fuel = unsafe {
            core::slice::from_raw_parts(sym(&raw const code_fuel_base) as *const u8, sym(&raw const code_fuel_size))
        };
        spark_core::wt::run_suite(
            &p,
            print,
            spark_core::wt::CodePlacement::PreMappedExecutable,
            code,
            code_fuel,
            PLATFORM_LABEL,
        );
    }
    let t_end = cntpct();
    spark_core::out(&p, format_args!("BENCH total_since_reset_us {} us\n", t_end * 1_000_000 / f));
}

#[unsafe(no_mangle)]
pub extern "C" fn notified(_ch: u32) {}

// ---------------------------------------------------------------- network service mode
#[cfg(feature = "net-service")]
mod service {
    use super::*;
    use spark_core::wt::{CodePlacement, Service};

    #[repr(C, align(4096))]
    struct Aligned<T: ?Sized>(T);
    // Lands in .rodata, i.e. in the PD's read+execute segment: AOT code runs in place.
    static CWASM: &Aligned<[u8]> = &Aligned(*include_bytes!(env!("SPARK_EMBED_CWASM")));

    /// Shared request/response buffer with the network PD (setvar_vaddr).
    #[unsafe(no_mangle)]
    pub static mut spark_io_base: usize = 1;
    #[unsafe(no_mangle)]
    pub static mut spark_io_size: usize = 1;

    static SVC: SyncCell<Option<Service>> = SyncCell(UnsafeCell::new(None));
    static REQS: SyncCell<u64> = SyncCell(UnsafeCell::new(0));

    #[unsafe(no_mangle)]
    pub extern "C" fn init() {
        let p = Sel4;
        let f = cntfrq();
        let t0 = cntpct();
        let svc = Service::new(CodePlacement::PreMappedExecutable, &CWASM.0, print);
        let t1 = cntpct();
        unsafe { *SVC.0.get() = Some(svc) };
        spark_core::out(&p, format_args!(
            "SPARK runtime: HTTP->WASM service ready ({} bytes AOT code, engine+module {} us, {} us after reset)\n",
            CWASM.0.len(), (t1 - t0) * 1_000_000 / f, t1 * 1_000_000 / f
        ));
    }

    /// Protected procedure: label = request length in the shared buffer.
    /// Returns label = response length (written to the same buffer), 0 on error.
    #[unsafe(no_mangle)]
    pub extern "C" fn protected(_ch: u32, msginfo: u64) -> u64 {
        let p = Sel4;
        let req_len = ((msginfo >> 12) as usize).min(8192);
        let io = sym(&raw const spark_io_base);
        let io_size = sym(&raw const spark_io_size);
        let req: alloc::vec::Vec<u8> = unsafe { core::slice::from_raw_parts(io as *const u8, req_len) }.to_vec();
        let out = unsafe { core::slice::from_raw_parts_mut(io as *mut u8, io_size) };
        let svc = unsafe { (*SVC.0.get()).as_ref().unwrap() };
        let n = unsafe { &mut *REQS.0.get() };
        *n += 1;
        match svc.handle(&p, &req, out) {
            Ok(st) => {
                let f = cntfrq();
                spark_core::out(&p, format_args!(
                    "SPARK req #{}: fresh sandbox {} us, guest handle {} us (QEMU TCG), {} bytes out\n",
                    n, st.instantiate_ticks * 1_000_000 / f, st.handle_ticks * 1_000_000 / f, st.out_len
                ));
                (st.out_len as u64) << 12
            }
            Err(e) => {
                spark_core::out(&p, format_args!("SPARK req #{}: error {e}\n", n));
                0
            }
        }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    spark_core::out(&Sel4, format_args!("PANIC in spark runtime PD: {info}\n"));
    loop {
        core::hint::spin_loop();
    }
}
