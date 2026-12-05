// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What a book bounded by [`Book::with_bounds`] takes of the heap, against what it counts
//! ([`uno_timers::cost`]): the node's manager sizes its budget by this (timer book memory budget).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use uno_timers::{Book, Limits};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size(), Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

const T0: u64 = 1_700_000_000_000;

/// Heap taken by a book filled with `apps` apps of `per` timers with `body`-byte bodies, and the
/// bytes it counts.
fn fill(apps: usize, per: usize, body: usize) -> (usize, usize) {
    let l = Limits { max_free: 1000, max_paid: 1000, ..Limits::PRODUCT };
    let before = LIVE.load(Relaxed);
    let mut b = Book::with_bounds(256 << 10, usize::MAX >> 1);
    for a in 0..apps {
        let app = format!("app-{a:04}");
        for i in 0..per {
            let req = format!(r#"{{"cron": "*/5 * * * *", "id": "timer-{i}", "path": "/tick/{i}", "body": "{}"}}"#, "x".repeat(body));
            assert_eq!(b.api(&l, 1 + a as u64, &app, false, "POST", "/v1/timers", req.as_bytes(), T0).status, 201);
        }
    }
    let heap = LIVE.load(Relaxed) - before;
    let bytes = b.bytes();
    drop(b);
    (heap, bytes)
}

#[test]
fn a_books_memory_is_what_it_counts_or_less() {
    for (apps, per, body) in [(1000, 1, 0), (500, 10, 0), (100, 10, 200), (20, 10, 16 << 10), (4, 100, 2000)] {
        let (heap, bytes) = fill(apps, per, body);
        let ratio = heap as f64 / bytes as f64;
        println!("{apps} apps x {per} timers, body {body}: {bytes} counted, {heap} bytes of heap, x{ratio:.2}");
        assert!(heap <= bytes && bytes <= heap * 2, "{apps} {per} {body}: {heap} of heap against {bytes} counted");
    }
}
