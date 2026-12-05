// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Storage PD's heap for a checkpoint and for the replay of a snapshot much larger than a
//! chunk (a 64 MiB heap previously ran out on a 22 MiB snapshot and prevented boot).
//! A counting global allocator in this test binary (one test: nothing else allocates meanwhile);
//! the Guardian side here never holds the snapshot while it is measured.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use uno_store_log::{FormatOptions, MemDevice, crc};
use uno_storage_pd::harness::{Harness, HarnessConfig};
use uno_storage_pd::link::GuardianLink;
use uno_storage_pd::pd::{Config, State};
use uno_storage_pd::proto::{D_CKPT_DATA, Down, Up};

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

/// Starts a measurement: returns the bytes live now.
fn mark() -> usize {
    let c = CUR.load(Relaxed);
    PEAK.store(c, Relaxed);
    c
}

fn peak_since(base: usize) -> usize {
    PEAK.load(Relaxed).saturating_sub(base)
}

const SEG_BLOCKS: u32 = 256; // 1 MiB segments
const MIRROR_BLOCKS: u32 = 66; // ~256 KiB snapshot chunks
const SEGS: u64 = 48;

fn cfg() -> HarnessConfig {
    HarnessConfig {
        queue_capacity: 32,
        data_blocks: 64,
        ring_size: 1 << 20,
        reorder: true,
        seed: 7,
        pd: Config {
            format_blank: Some(FormatOptions { disk_uuid: [5; 16], node_uuid: [6; 16], seg_blocks: SEG_BLOCKS, mirror_blocks: MIRROR_BLOCKS }),
            ckpt_bytes: 1 << 40,
            ckpt_batches: 1 << 40,
            snap_chunk: 64 << 10,
        },
    }
}

fn snap_byte(i: usize) -> u8 {
    (i as u8).wrapping_mul(31) ^ (i >> 12) as u8
}

fn settle(h: &mut Harness<MemDevice>, link: &mut GuardianLink, what: &str, done: impl Fn(&GuardianLink) -> bool) {
    for _ in 0..1_000_000 {
        h.run();
        link.poll();
        assert!(link.error.is_none(), "{what}: {:?}", link.error);
        if done(link) {
            return;
        }
    }
    panic!("{what}: the PD stopped moving");
}

/// `(checkpoint peak, replay peak)` above what was live before, for a `snap`-byte snapshot.
fn measure(snap: usize) -> (usize, usize) {
    let blocks = 2 + 2 * MIRROR_BLOCKS as u64 + SEGS * SEG_BLOCKS as u64;
    let (mut h, mut link) = Harness::boot(MemDevice::new(blocks), cfg());
    while !link.hello() {
        h.run();
    }
    settle(&mut h, &mut link, "boot", |l| l.ready);
    for i in 0..10u8 {
        while link.try_append(&[i; 300]).is_none() {
            h.run();
        }
    }
    let last = link.last;
    while !link.try_flush(last) {
        h.run();
    }
    settle(&mut h, &mut link, "flush", |l| l.durable >= last);

    // The checkpoint, sent frame by frame from a 256 KiB buffer (no whole snapshot on this side,
    // allocated before the mark): everything allocated meanwhile is the PD's.
    let mut frame = vec![0u8; 256 << 10];
    let mut st = crc::INIT;
    let base = mark();
    let mut sent = 0usize;
    let mut begun = false;
    let mut ended = false;
    for _ in 0..1_000_000 {
        let (down, _) = link.rings();
        if !begun {
            begun = (Down::CkptBegin { upto: last, total: snap as u64 }).send(down);
        }
        while begun && sent < snap {
            let n = (snap - sent).min(frame.len());
            for (j, b) in frame[..n].iter_mut().enumerate() {
                *b = snap_byte(sent + j);
            }
            if !down.send(D_CKPT_DATA, &[&frame[..n]]) {
                break;
            }
            st = crc::update(st, &frame[..n]);
            sent += n;
        }
        if sent == snap && !ended {
            ended = (Down::CkptEnd { crc32c: crc::finish(st) }).send(down);
        }
        h.run();
        link.poll();
        assert!(link.error.is_none(), "checkpoint: {:?}", link.error);
        if ended && link.checkpointed >= last {
            break;
        }
    }
    assert_eq!(link.checkpointed, last);
    let want_crc = crc::finish(st);
    let ckpt_peak = peak_since(base);
    let dev = h.into_device();
    drop(link);

    // The replay: boot (recovery, then the replay as the up ring has room); the frames are read
    // here one by one and checked, never kept.
    let base = mark();
    let (mut h, mut link) = Harness::boot(dev, cfg());
    while !link.hello() {
        h.run();
    }
    let (mut got, mut st, mut upto, mut end) = (0usize, crc::INIT, 0u64, None);
    for _ in 0..1_000_000 {
        h.run();
        let (_, up) = link.rings();
        while let Some(m) = Up::recv(up).expect("well-formed frames") {
            match m {
                Up::SnapBegin { upto: u, total } => {
                    assert_eq!(total, snap as u64);
                    upto = u;
                }
                Up::SnapData { bytes } => {
                    assert!(bytes.len() <= 64 << 10, "a SnapData frame of {} bytes", bytes.len());
                    st = crc::update(st, &bytes);
                    got += bytes.len();
                }
                Up::Batch { .. } => panic!("no batch after the checkpoint"),
                Up::ReplayEnd { last, durable, .. } => end = Some((last, durable)),
                m => panic!("unexpected {m:?}"),
            }
        }
        if end.is_some() {
            break;
        }
    }
    let replay_peak = peak_since(base);
    assert_eq!(end, Some((last, last)));
    assert_eq!((upto, got, crc::finish(st)), (last, snap, want_crc), "the snapshot comes back whole");
    assert_eq!(h.pd.state(), State::Ready);
    // The fnd-log rings (2 MiB) and the blk regions are allocated by the harness inside the
    // replay measurement; they are not the PD's heap on seL4.
    let rings = 2 * (1 << 20);
    eprintln!("snapshot {} KiB: checkpoint peak {} KiB, replay peak {} KiB (incl. {} KiB of harness rings)", snap >> 10, ckpt_peak >> 10, replay_peak >> 10, rings >> 10);
    (ckpt_peak, replay_peak - rings)
}

#[test]
fn checkpoint_and_replay_memory_does_not_grow_with_the_snapshot() {
    // Before the streamed checkpoint (f386ca17) a 16 MiB snapshot took 33.5 MiB to checkpoint
    // and 17 MiB to replay; the heap had to hold the largest snapshot several times.
    let (c4, r4) = measure(4 << 20);
    let (c16, r16) = measure(16 << 20);
    for (what, small, big) in [("checkpoint", c4, c16), ("replay", r4, r16)] {
        assert!(big < 2 << 20, "{what} of a 16 MiB snapshot took {} KiB", big >> 10);
        assert!(big < small + (256 << 10), "{what}: {} KiB at 4 MiB, {} KiB at 16 MiB: it grows with the snapshot", small >> 10, big >> 10);
    }
}
