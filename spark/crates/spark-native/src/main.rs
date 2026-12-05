// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Runs the Spark S0 suite natively (macOS / Linux) for comparison with seL4+QEMU.
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct Counting;
static IN_USE: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        IN_USE.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        IN_USE.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        IN_USE.fetch_add(n, Ordering::Relaxed);
        IN_USE.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static A: Counting = Counting;

struct Native(Instant);
impl spark_core::Platform for Native {
    fn now_ticks(&self) -> u64 { self.0.elapsed().as_nanos() as u64 }
    fn ticks_per_sec(&self) -> u64 { 1_000_000_000 }
    fn print(&self, s: &str) { print_str(s) }
    fn heap_in_use(&self) -> usize { IN_USE.load(Ordering::Relaxed) }
}
fn print_str(s: &str) { let _ = std::io::stdout().write_all(s.as_bytes()); }

fn main() {
    #[cfg(feature = "wasmtime")]
    if std::env::args().nth(1).as_deref() == Some("--http") {
        // spark-native --http <guest.cwasm>: one request through the HTTP guest
        let cw: &'static [u8] = std::fs::read(std::env::args().nth(2).expect("cwasm")).unwrap().leak();
        let p = Native(Instant::now());
        let svc = spark_core::wt::Service::new(spark_core::wt::CodePlacement::Os, cw, print_str);
        let mut out = vec![0u8; 8192];
        for i in 0..5 {
            let st = svc.handle(&p, b"GET /?n=1000 HTTP/1.1\r\nHost: x\r\n\r\n", &mut out).unwrap();
            println!("request {i}: instantiate {} ns, handle {} ns", st.instantiate_ticks, st.handle_ticks);
            if i == 0 { println!("{}", String::from_utf8_lossy(&out[..st.out_len])); }
        }
        return;
    }
    let path = std::env::args().nth(1).expect("usage: spark-native <module.wasm>");
    let wasm = std::fs::read(path).expect("read wasm");
    let p = Native(Instant::now());
    spark_core::run_suite(&p, print_str, &wasm, "macOS native (Apple M3)");
    #[cfg(feature = "wasmtime")]
    {
        // args: <module.wasm> <host.cwasm> <host.fuel.cwasm>, compiled with the same flags as for seL4
        let cw: &'static [u8] = std::fs::read(std::env::args().nth(2).expect("cwasm")).unwrap().leak();
        let cwf: &'static [u8] = std::fs::read(std::env::args().nth(3).expect("fuel cwasm")).unwrap().leak();
        spark_core::wt::run_suite(&p, print_str, spark_core::wt::CodePlacement::Os, cw, cwf, "macOS native (Apple M3)");
    }
}
