// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! An abuse review: what the demo's tables take of the edge's heap when full (four by address, 50 000 each, and
//! the journal, 65 536), and what a page from a new address costs once `page_ips` is full. A measurement (`--ignored`).
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
struct Count;
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { let n = NOW.fetch_add(l.size(), Relaxed) + l.size(); PEAK.fetch_max(n, Relaxed); unsafe { System.alloc(l) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { NOW.fetch_sub(l.size(), Relaxed); unsafe { System.dealloc(p, l) } }
}
#[global_allocator]
static A: Count = Count;

#[test]
#[ignore]
fn abuse3_4_2_the_demos_tables_full() {
    use spark_edge_core::demo::{Demo, Limit, Limits, Shared};
    let mut d = Demo::new(Limits::default(), None);
    let (n, j) = (d.lim.ips_max, d.lim.journal_max);
    let ip = |i: usize| [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
    let base = NOW.load(Relaxed);
    let mut at = 1_000u64;
    for i in 0..n { at += 1; let _ = d.admit(ip(i), at, 100); let _ = d.page_admit(ip(i), at); let _ = d.shared_admit(Shared::Wall, ip(i), at); let _ = d.shared_admit(Shared::Draw, ip(i), at); }
    let tables = NOW.load(Relaxed) - base;
    let code = vec![b'x'; 100];
    for i in 0..j { d.stopped(ip(i % n), at, "python", &code, Limit::CpuLimit, i as u64); }
    let all = NOW.load(Relaxed) - base;
    let t = std::time::Instant::now();
    for i in 0..1000 { at += 1; let _ = d.page_admit(ip(n + i), at); }
    let per = t.elapsed().as_secs_f64() * 1e6 / 1000.0;
    println!("ABUSE3-4.2 four tables x {n}: {:.1} MiB; + journal x {j}: {:.1} MiB; peak {:.1} MiB; page from a new address when full: {per:.0} us",
        tables as f64 / 1048576.0, all as f64 / 1048576.0, (PEAK.load(Relaxed) - base) as f64 / 1048576.0);
}
