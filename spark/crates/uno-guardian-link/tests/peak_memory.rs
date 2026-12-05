// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Guardian heap bounds for a checkpoint and for a replay of a view much larger than a
//! frame, through the node's sink stack (`MemStore` → `ReplSink` → `LinkSink` → the Storage PD
//! in its harness). The guardian PD panicked at 105 of 128 MiB when its first checkpoint after
//! a boot held 3–4 copies of the view. A counting global allocator in this test binary (one
//! test: nothing else allocates meanwhile); the numbers include the Storage PD's own (~1 MiB).

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use common::*;
use uno_guardian_core::sink::Replay;
use uno_guardian_core::{JournalSink, Lsn, MemStore, SnapshotRead, Store, StoreResult};
use uno_guardian_link::repl::{Checkpoints, ReplSink, SeedSnap};

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(n: usize) {
    let c = CUR.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(c, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            // Counted as if both blocks were live for a moment (an upper bound).
            grew(new);
            CUR.fetch_sub(l.size(), Relaxed);
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

fn mark() -> usize {
    let c = CUR.load(Relaxed);
    PEAK.store(c, Relaxed);
    c
}

fn peak() -> usize {
    PEAK.load(Relaxed)
}

/// `LinkSink` without its streamed forms: the whole-buffer path, for comparison.
struct Whole(Sink);
impl JournalSink for Whole {
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        self.0.append(b)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.0.flush(lsn)
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        self.0.replay()
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        self.0.snapshot()
    }
    fn wants_checkpoint(&self) -> bool {
        self.0.wants_checkpoint()
    }
    fn checkpoint(&self, s: &[u8], upto: Lsn) -> StoreResult<()> {
        self.0.checkpoint(s, upto)
    }
}

#[derive(Debug, Clone, Copy)]
struct Peaks {
    /// Bytes of the snapshot.
    snap: usize,
    /// Above what was live before the checkpoint.
    ckpt: usize,
    /// The same with a seed for the copy asked for (a seed that is held is in this number).
    seed: usize,
    /// Reading the seed back from the journal, 1 MiB at a time as the engine asks (0: held).
    read: usize,
    /// Above what is live once the replay is over (the view itself).
    replay: usize,
}

fn measure<J: JournalSink>(view: usize, wrap: impl Fn(Sink) -> J) -> Peaks {
    let dev = device(96);
    let c = copy();
    let (node, _) = MemStore::with_sink(ReplSink::new(wrap(open(&dev)), c.clone())).unwrap();
    let batches = view / (32 * 4000);
    fill(&node, 0, batches, 32, 4000);

    let base = mark();
    let upto = node.checkpoint().unwrap().unwrap();
    let ckpt = peak() - base;

    c.want_seed();
    let base = mark();
    node.checkpoint().unwrap().unwrap();
    let seed = peak() - base;
    let (l, _, taken) = c.take_seed().unwrap();
    assert_eq!(l, upto);
    let (snap, read) = match taken {
        SeedSnap::Bytes(b) => (b.len(), 0),
        SeedSnap::Journal { total, .. } => {
            let base = mark();
            let mut at = 0u64;
            while at < total {
                match node.read_seed(upto, at, 1 << 20) {
                    SnapshotRead::Found { data, .. } if !data.is_empty() => at += data.len() as u64,
                    other => panic!("at {at} of {total}: {other:?}"),
                }
            }
            (total as usize, peak() - base)
        }
    };
    drop(node);

    let base = mark();
    let c2 = copy();
    let (again, _) = MemStore::with_sink(ReplSink::new(wrap(open(&dev)), c2)).unwrap();
    let replay = peak() - CUR.load(Relaxed);
    assert_eq!((again.watermark(), again.len()), (upto, batches * 32 + 1));
    let _ = base;
    drop(again);
    Peaks { snap, ckpt, seed, read, replay }
}

#[test]
fn a_checkpoint_and_a_replay_need_a_frame_not_a_copy_of_the_view() {
    let kib = |n: usize| n >> 10;
    let mut rows = Vec::new();
    for view in [4usize << 20, 16 << 20] {
        let s = measure(view, |l| l);
        let w = measure(view, Whole);
        eprintln!(
            "snapshot {} KiB — streamed: checkpoint +{} KiB, with seed +{} KiB, seed read back +{} KiB, replay +{} KiB; whole-buffer path: checkpoint +{} KiB, with seed +{} KiB, replay +{} KiB",
            kib(s.snap), kib(s.ckpt), kib(s.seed), kib(s.read), kib(s.replay), kib(w.ckpt), kib(w.seed), kib(w.replay)
        );
        rows.push((s, w));
    }
    let (s4, s16) = (rows[0].0, rows[1].0);
    // Review 11.11, HIGH-1 (d): the seed too — hashed as the checkpoint streams, read back from the
    // journal a piece at a time, never a copy of the view in the heap.
    assert!(s16.read > 0, "the node's sink reads its snapshots back");
    for (what, small, big) in [("checkpoint", s4.ckpt, s16.ckpt), ("checkpoint with a seed", s4.seed, s16.seed), ("seed read back", s4.read, s16.read), ("replay", s4.replay, s16.replay)] {
        assert!(big < 3 << 20, "{what} of a {} KiB view took {} KiB", kib(s16.snap), kib(big));
        assert!(big < small + (512 << 10), "{what}: {} KiB at 4 MiB, {} KiB at 16 MiB: it grows with the view", kib(small), kib(big));
    }
    // The whole-buffer path holds the view at least once more, and its seed whole.
    let w16 = rows[1].1;
    assert!(w16.ckpt > s16.snap && w16.replay > s16.snap && w16.seed > s16.snap && w16.read == 0, "{w16:?}");
}
