// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `json::json_cost` is an upper bound of a `serde_json::Value`'s heap as the guardian PD and the
//! cell manager build one (serde_json `alloc` only: BTreeMap maps, as in their no_std builds), on
//! the shapes that cost the most per byte (results/guardian-json-heap-20261110.md). A counting
//! global allocator in this test binary (one test). Host only.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use serde_json::Value;
use spark_proto::json::json_cost;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn grew(n: usize) {
    let c = LIVE.fetch_add(n, SeqCst) + n;
    PEAK.fetch_max(c, SeqCst);
}
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), SeqCst);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            // both blocks live for a moment: an upper bound
            grew(new);
            LIVE.fetch_sub(l.size(), SeqCst);
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(SeqCst);
    PEAK.store(base, SeqCst);
    let r = f();
    (r, PEAK.load(SeqCst) - base)
}

#[test]
fn the_cost_bounds_a_value() {
    const MIB: f64 = (1 << 20) as f64;
    let n = 256 << 10;
    let objs = format!("[{}{{\"\":0}}]", "{\"\":0},".repeat(n / 7));
    let shapes = [
        objs,
        format!("[{}1]", "1,".repeat(n / 2)),
        format!("[{}[]]", format!("{}{},", "[".repeat(100), "]".repeat(100)).repeat(n / 202)),
        format!("\"{}\"", "a".repeat(n)),
        format!("[{}{{}}]", "{\"a\":{\"b\":[1,2,{}]}},".repeat(n / 22)),
        format!("{{{}\"z\":0}}", (0..n / 12).map(|i| format!("\"k{i}\":0,")).collect::<String>()),
        format!("{{{}\"z\":0}}", (0..n / 40).map(|i| format!("\"{i:0>30}\":0,")).collect::<String>()),
        format!("[{}0]", "\"\",".repeat(n / 3)),
        format!("[{}0]", "\"ab\",".repeat(n / 5)),
        format!("[{}{{}}]", "{\"\":{\"\":{\"\":{}}}},".repeat(n / 24)),
        format!("[{}{{}}]", "{},".repeat(n / 3)),
        format!("[{}[]]", "[],".repeat(n / 3)),
        format!("[{}0]", "1.5e300,".repeat(n / 8)),
        // escaped strings go through the parser's scratch (10.11, fuzz `mgr_cell`)
        format!("\"{}\\\\\"", "a".repeat(n)),
        format!("\"\\\\{}\"", "a".repeat(n)),
        format!("\"{}\"", "\\u0041".repeat(n / 6)),
        format!("{{\"{}\\n\":0}}", "k".repeat(n)),
        format!("[{}0]", (1..=12).map(|i| format!("\"{}\\t\",", "x".repeat(1 << i))).collect::<String>().repeat(n / 8200)),
        format!("[{}0]", (0..n / 1100).map(|i| format!("\"{}\\t\",", "x".repeat(1000 + i))).collect::<String>()),
    ];
    for t in shapes {
        let (v, heap) = peak(|| serde_json::from_slice::<Value>(t.as_bytes()).map(|_| ()));
        let cost = spark_proto::json::json_cost_for(t.as_bytes(), core::mem::size_of::<Value>());
        println!("{:>7} bytes {:<14}: a Value of {:>5.1} MiB ({:>3}x), cost {:>5.1} MiB", t.len(), &t[..14], heap as f64 / MIB, heap / t.len(), cost as f64 / MIB);
        assert!(v.is_ok(), "{}…", &t[..14]);
        assert!(cost >= heap, "{}…: cost {cost} < heap {heap}", &t[..14]);
    }
}

/// The stack serde_json takes to build a `Value` at its nesting limit (128), in this build: the
/// smallest thread stack, in KiB, on which the deepest text it accepts parses.
#[test]
#[ignore = "a measurement: cargo test --release -p spark-proto --test json_cost -- --ignored --nocapture"]
fn stack_of_the_deepest_value() {
    for (name, open, close) in [("arrays", "[", "]"), ("objects", "{\"a\":", "}")] {
        let t = format!("{}1{}", open.repeat(127), close.repeat(127));
        let fits = |kib: usize| {
            let t = t.clone();
            // a child process would be cleaner; an overflow aborts, so probe from large to small
            std::thread::Builder::new().stack_size(kib << 10).spawn(move || serde_json::from_str::<Value>(&t).is_ok()).unwrap().join().unwrap()
        };
        let kib = std::env::var("JC_STACK_KIB").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
        println!("{name}: 127 levels on {kib} KiB: {}", fits(kib));
    }
}
