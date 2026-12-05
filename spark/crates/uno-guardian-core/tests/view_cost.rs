// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The heap a key of the view takes beyond its key and value bytes, measured with a counting
//! allocator: [`uno_guardian_core::KEY_COST`] (the node's ceiling, docs/M6_LITE.md) must cover
//! it — for the view as commits build it and as a restart rebuilds it (in key order, which
//! leaves the map's nodes about half full). The host's allocator, not the PD's dlmalloc: both
//! round to 16 bytes with a word of header; the map's nodes are the same.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, Ordering};

use uno_guardian_core::{Batch, BatchResult, KEY_COST, MemSink, MemStore, Store, Write};

struct Counting;
static LIVE: AtomicI64 = AtomicI64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as i64, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as i64 - l.size() as i64, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Requested bytes understate what an allocator hands out: each allocation is rounded up to 16
/// bytes and carries an 8-byte header (glibc and dlmalloc alike).
fn rounded(n: usize) -> i64 {
    ((n + 8).div_ceil(16) * 16) as i64
}

struct Kind {
    name: &'static str,
    key: fn(u64) -> String,
    value: usize,
}

#[test]
fn a_key_of_the_view_costs_at_most_key_cost() {
    let kinds = [
        Kind { name: "journal entries ~1 KB", key: |i| format!("s/bank:main/j/{i:016}"), value: 1000 },
        Kind { name: "retry ids", key: |i| format!("s/bank:main/i/{:064x}", i.wrapping_mul(0x9e37_79b9_7f4a_7c15)), value: 140 },
        Kind { name: "KV keys, small values", key: |i| format!("s/kv:{}/r/kv/default\u{1f}key-{i}", 1000 + i % 50), value: 60 },
        Kind { name: "rows", key: |i| format!("s/bank:main/r/accounts/user-{i}"), value: 90 },
    ];
    const N: u64 = 20_000;
    for k in &kinds {
        let s = MemStore::with_sink_empty(MemSink::with_checkpoints(u64::MAX));
        let before = LIVE.load(Ordering::Relaxed);
        let mut hv = 0;
        let (mut bytes, mut extra) = (0i64, 0i64);
        for i in 0..N / 100 {
            // 100 keys a batch, plus the head
            let writes: Vec<Write> = (0..100).map(|j| Write::Put { key: (k.key)(i * 100 + j), value: vec![1; k.value] }).collect();
            for w in &writes {
                bytes += (w.key().len() + k.value) as i64;
                extra += rounded(w.key().len()) - w.key().len() as i64 + rounded(k.value) - k.value as i64;
            }
            let b = Batch { space: "x:y".into(), pos: i, entry: None, writes, head: ("h".into(), hv, vec![0; 8]) };
            assert!(matches!(s.batch(&b).unwrap(), BatchResult::Applied { .. }));
            hv = s.get("h").unwrap().unwrap().1;
        }
        s.sync(s.watermark()).unwrap();
        // the sink keeps every batch: what the map holds is what grew minus the batches' copies
        let sink_bytes: i64 = s.sink().batches().iter().map(|b| b.capacity() as i64).sum::<i64>() + 64 * (N / 100) as i64;
        let live = LIVE.load(Ordering::Relaxed) - before - sink_bytes;
        let per_key = (live - bytes + extra) as f64 / N as f64;
        // a restart: the snapshot decoded in key order
        s.checkpoint().unwrap();
        let sink = s.sink().restarted();
        drop(s);
        let before = LIVE.load(Ordering::Relaxed);
        let (r, _) = MemStore::with_sink(sink).unwrap();
        let live_r = LIVE.load(Ordering::Relaxed) - before;
        let per_key_r = (live_r - bytes + extra) as f64 / N as f64;
        println!("{}: {:.0} bytes a key over key + value (built by commits), {:.0} (rebuilt by a restart); KEY_COST {KEY_COST}", k.name, per_key, per_key_r);
        assert!(per_key <= KEY_COST as f64 && per_key_r <= KEY_COST as f64, "{}: {per_key:.0} / {per_key_r:.0} > {KEY_COST}", k.name);
        assert_eq!(r.fill().unwrap().now.keys, N + 1);
    }
}
