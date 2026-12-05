// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests of the Storage PD with the native harness (`cargo test -p uno-storage-pd --features std,guardian`).
//! Every wait is bounded: a PD that stops moving fails the test instead of hanging it.

use alloc::vec;
use alloc::vec::Vec;

use uno_store_log::{FaultyBlockDevice, FormatOptions, MemDevice};

use crate::blk::{ReqCode, RespStatus};
use crate::harness::{Harness, HarnessConfig};
use crate::link::GuardianLink;
use crate::pd::{Config, State};
use crate::proto::*;

fn fmt() -> FormatOptions {
    FormatOptions { disk_uuid: [7; 16], node_uuid: [3; 16], seg_blocks: 8, mirror_blocks: 6 }
}

/// A journal of 8 segments of 8 blocks behind two 6-block mirror slots and the two superblocks.
const DISK_BLOCKS: u64 = 2 + 2 * 6 + 8 * 8;

fn cfg(data_blocks: usize, queue_capacity: u32) -> HarnessConfig {
    HarnessConfig {
        queue_capacity,
        data_blocks,
        ring_size: 1 << 20,
        reorder: true,
        seed: 42,
        pd: Config { format_blank: Some(fmt()), ckpt_bytes: 1 << 20, ckpt_batches: 1_000_000, snap_chunk: 4096 },
    }
}

/// Runs the harness until `done` holds, or fails after a bounded number of rounds.
fn pump<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, what: &str, done: impl Fn(&GuardianLink) -> bool) {
    for _ in 0..100_000 {
        h.run();
        link.poll();
        if done(link) {
            return;
        }
    }
    panic!("{what}: the PD stopped moving (ready={} error={:?} last={} durable={} checkpointed={})", link.ready, link.error, link.last, link.durable, link.checkpointed);
}

fn boot<D: uno_store_log::BlockDevice>(dev: D, c: HarnessConfig) -> (Harness<D>, GuardianLink) {
    let (mut h, mut link) = Harness::boot(dev, c);
    let mut n = 0;
    while !link.hello() {
        h.run();
        n += 1;
        assert!(n < 1000, "hello never fits");
    }
    pump(&mut h, &mut link, "boot", |l| l.ready || l.error.is_some());
    (h, link)
}

fn append<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, batch: &[u8]) -> u64 {
    for _ in 0..100_000 {
        if let Some(l) = link.try_append(batch) {
            return l;
        }
        h.run();
        link.poll();
        assert!(link.error.is_none(), "append: storage error {:?}", link.error);
    }
    panic!("append never fits");
}

fn flush<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, lsn: u64) {
    while !link.try_flush(lsn) {
        h.run();
        link.poll();
    }
    pump(h, link, "flush", |l| l.durable >= lsn || l.error.is_some());
}

fn checkpoint<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, upto: u64, bytes: Vec<u8>) {
    link.start_checkpoint(upto, bytes);
    for _ in 0..100_000 {
        let sent = link.push_checkpoint();
        h.run();
        link.poll();
        assert!(link.error.is_none(), "checkpoint: storage error {:?}", link.error);
        if sent && link.checkpointed >= upto {
            return;
        }
    }
    panic!("checkpoint never completes");
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

// ---- the protocol ----

#[test]
fn proto_round_trips_through_a_ring() {
    let mut mem = vec![0u64; (RING_HEADER + 4096) / 8 + 1];
    let p = mem.as_mut_ptr() as *mut u8;
    let (prod, cons) = unsafe { (Ring::init(p, 4096), Ring::attach(p).expect("formatted ring")) };
    assert_eq!(Up::recv(&cons).unwrap(), None, "an empty ring has nothing");
    let downs = [
        Down::Hello,
        Down::Append { lsn: 7, batch: pattern(300, 1) },
        Down::Flush { lsn: 9 },
        Down::CkptBegin { upto: 11, total: 5000 },
        Down::CkptData { bytes: pattern(64, 2) },
        Down::CkptEnd { crc32c: 0xDEAD_BEEF },
        Down::Read { lsn: 12 },
        Down::ReadSnap { upto: 11, offset: 1 << 33, max: 65_536 },
    ];
    for d in &downs {
        assert!(d.send(&prod), "{d:?} fits an empty 4 KiB ring");
    }
    for d in &downs {
        assert_eq!(Down::recv(&cons).unwrap().as_ref(), Some(d));
    }
    assert_eq!(Down::recv(&cons).unwrap(), None);
    let ups = [
        Up::SnapBegin { upto: 3, total: 10 },
        Up::SnapData { bytes: pattern(10, 3) },
        Up::Batch { lsn: 4, batch: pattern(100, 4) },
        Up::ReplayEnd { last: 4, durable: 4, max_batch: 9, journal: 1 << 30 },
        Up::Durable { lsn: 5, want_checkpoint: true },
        Up::Checkpointed { upto: 5 },
        Up::Error { code: E_STORAGE_FAILED, lsn: 6, msg: b"device write or flush failed".to_vec() },
        Up::SnapPiece { upto: 11, offset: 1 << 33, status: ReadStatus::Found, total: (1 << 33) + 10, bytes: pattern(10, 6) },
        Up::SnapPiece { upto: 11, offset: 0, status: ReadStatus::Gone, total: 0, bytes: Vec::new() },
    ];
    for u in &ups {
        assert!(u.send(&prod));
        assert_eq!(Up::recv(&cons).unwrap().as_ref(), Some(u));
    }
    // The largest frame (half the ring, the contract of `max_frame`) fits an empty ring and comes back whole;
    // bigger ones are a programming error (`send` asserts), so the senders size their chunks by `max_frame`.
    assert_eq!(prod.max_frame(), 2048);
    let largest = Down::CkptData { bytes: pattern(prod.max_frame() - 4 - 1 - 4, 5) }; // len + type + the u32 of CkptData
    assert!(largest.send(&prod));
    assert_eq!(Down::recv(&cons).unwrap(), Some(largest));
    assert_eq!(Down::recv(&cons).unwrap(), None);
    // Fill it up: `has_room` says no before `send` fails, and the frames come out in order.
    let mut sent = 0;
    while prod.has_room(100) {
        assert!(Down::Append { lsn: sent, batch: vec![9; 100] }.send(&prod));
        sent += 1;
    }
    assert!(sent > 10 && sent < 50, "{sent} frames of 100 bytes in a 4 KiB ring");
    assert!(!Down::Append { lsn: 0, batch: vec![9; 100] }.send(&prod));
    for i in 0..sent {
        assert_eq!(Down::recv(&cons).unwrap(), Some(Down::Append { lsn: i, batch: vec![9; 100] }));
    }
    // Wrap-around: after a full round the ring still frames correctly.
    for i in 0..200u64 {
        assert!(Down::Flush { lsn: i }.send(&prod));
        assert_eq!(Down::recv(&cons).unwrap(), Some(Down::Flush { lsn: i }));
    }
}

// ---- the PD ----

#[test]
fn the_replay_end_says_the_largest_batch_and_one_over_it_would_fail_the_storage() {
    // Large KV batch regression: a 100 KiB KV value exceeded the node's journal record limit;
    // the Storage failed for good and every write of the node with it. The link now knows the
    // bound, the guardian's store refuses a larger batch before sending it (uno-guardian-core).
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(1024, 128));
    let record = (6 - 2) * 4096 - 40 - 8; // a 6-block mirror slot less two blocks, the record header, the batch LSN
    assert_eq!(link.max_batch, record, "the journal's record, smaller than the 1 MiB ring's frame");
    let l = append(&mut h, &mut link, &pattern(record, 1));
    flush(&mut h, &mut link, l);
    assert!(link.error.is_none() && link.durable == l, "a batch of exactly the bound is taken");
    let _ = append(&mut h, &mut link, &pattern(record + 1, 2));
    pump(&mut h, &mut link, "one over the bound", |l| l.error.is_some());
    // An old Storage PD says no bound (16 bytes): the ring's frame is the only one then.
    let old = Up::decode(U_REPLAY_END, [&5u64.to_le_bytes()[..], &5u64.to_le_bytes()[..]].concat()).unwrap();
    assert_eq!(old, Up::ReplayEnd { last: 5, durable: 5, max_batch: 0, journal: 0 });
    // One before 11.11 says the bound but not the journal's size (24 bytes): no ceiling from it.
    let old = Up::decode(U_REPLAY_END, [&5u64.to_le_bytes()[..], &5u64.to_le_bytes()[..], &9u64.to_le_bytes()[..]].concat()).unwrap();
    assert_eq!(old, Up::ReplayEnd { last: 5, durable: 5, max_batch: 9, journal: 0 });
}

#[test]
fn formats_a_blank_disk_and_replays_nothing() {
    let (h, link) = boot(MemDevice::new(DISK_BLOCKS), cfg(1024, 128));
    assert!(link.ready, "{:?}", link.error);
    assert_eq!((link.last, link.durable, link.checkpointed), (0, 0, 0));
    assert!(link.journal > 0 && link.journal < DISK_BLOCKS as u64 * 4096, "the ring's size is said: {}", link.journal);
    assert!(link.snapshot.is_none() && link.batches.is_empty());
    assert_eq!(h.pd.state(), State::Ready);
}

#[test]
fn appends_survive_a_restart_with_a_tiny_data_region_and_out_of_order_completions() {
    // A data region of one block: every segment scan (8 blocks) and every flight bigger than 4 KiB go
    // through the region in pieces - the case that hung the bench (22.10) before the window in client.rs/pd.rs.
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(1, 4));
    assert!(link.ready, "{:?}", link.error);
    let batches: Vec<Vec<u8>> = (0..12).map(|i| pattern(if i % 4 == 3 { 12_000 } else { 100 + i * 37 }, i as u8)).collect();
    let mut last = 0;
    for b in &batches {
        last = append(&mut h, &mut link, b);
    }
    assert_eq!(last, 12);
    flush(&mut h, &mut link, last);
    assert_eq!(link.error, None);
    assert_eq!(link.durable, 12);
    assert!(h.pd.flights >= 1);
    let dev = h.into_device();

    let (h2, mut link2) = boot(dev, cfg(1, 4));
    assert!(link2.ready, "{:?}", link2.error);
    assert!(link2.snapshot.is_none());
    let got: Vec<(u64, Vec<u8>)> = link2.batches.drain(..).collect();
    let want: Vec<(u64, Vec<u8>)> = batches.iter().enumerate().map(|(i, b)| (i as u64 + 1, b.clone())).collect();
    assert_eq!(got, want, "the replay is exactly the appended batches, in order");
    assert_eq!((link2.last, link2.durable), (12, 12));
    assert_eq!(h2.pd.state(), State::Ready);
}

#[test]
fn checkpoint_replaces_the_batches_with_the_snapshot() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    let mut last = 0;
    for i in 0..20u8 {
        last = append(&mut h, &mut link, &pattern(200 + i as usize * 50, i));
    }
    flush(&mut h, &mut link, last);
    let snap = pattern(10_000, 99); // several SnapData frames of snap_chunk 4096 on the way back
    checkpoint(&mut h, &mut link, 15, snap.clone());
    assert_eq!(link.checkpointed, 15);
    // Five more after the checkpoint, unflushed on purpose: the checkpoint made what was appended durable
    // (the PD flushes before it writes the checkpoint), and a clean restart keeps them too.
    let mut tail = Vec::new();
    for i in 20..25u8 {
        let b = pattern(77, i);
        last = append(&mut h, &mut link, &b);
        tail.push((last, b));
    }
    flush(&mut h, &mut link, last);
    let dev = h.into_device();

    let (h2, mut link2) = boot(dev, cfg(16, 16));
    assert!(link2.ready, "{:?}", link2.error);
    assert_eq!(link2.snapshot.take(), Some((15, snap)), "the snapshot as of batch 15 comes back whole");
    let got: Vec<(u64, Vec<u8>)> = link2.batches.drain(..).collect();
    let mut want: Vec<(u64, Vec<u8>)> = (15..20u8).map(|i| (i as u64 + 1, pattern(200 + i as usize * 50, i))).collect();
    want.extend(tail);
    assert_eq!(got, want, "only the batches after the checkpoint are replayed");
    assert_eq!(link2.checkpointed, 15);
    assert_eq!(h2.pd.state(), State::Ready);
}

/// Acceptance finding wgm3 (1): the checkpoint policy continues after a restart — 7 batches before
/// it and 3 after reach the 10-batch threshold; counters restarting from zero would not.
#[test]
fn the_checkpoint_policy_continues_after_a_restart() {
    let mut c = cfg(16, 16);
    c.pd.ckpt_batches = 10;
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), c.clone());
    let mut last = 0;
    for i in 0..7u8 {
        last = append(&mut h, &mut link, &pattern(100, i));
    }
    flush(&mut h, &mut link, last);
    assert!(!link.want_checkpoint, "7 of 10");
    let dev = h.into_device();
    let (mut h, mut link) = boot(dev, c);
    assert!(link.ready, "{:?}", link.error);
    for i in 7..10u8 {
        last = append(&mut h, &mut link, &pattern(100, i));
    }
    flush(&mut h, &mut link, last);
    assert!(link.want_checkpoint, "7 before the restart + 3 after = 10");
    assert_eq!(h.pd.state(), State::Ready);
}

/// Acceptance finding wgm3 (2): a snapshot the ring cannot hold is refused — nothing written,
/// the PD stays ready, appends go on — instead of failing the storage.
#[test]
fn a_checkpoint_that_does_not_fit_is_refused_and_the_pd_stays_ready() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    let mut last = 0;
    for i in 0..5u8 {
        last = append(&mut h, &mut link, &pattern(100, i));
    }
    flush(&mut h, &mut link, last);
    let before = link.durable;
    // 8 segments of 32 KiB: a 300 KiB snapshot cannot fit.
    link.start_checkpoint(last, pattern(300 << 10, 9));
    let mut sent = false;
    for _ in 0..100_000 {
        sent |= link.push_checkpoint();
        h.run();
        link.poll();
        if sent && h.pd.checkpoints_refused > 0 {
            break;
        }
    }
    assert_eq!(h.pd.checkpoints_refused, 1, "refused once: error={:?}", link.error);
    assert!(link.error.is_none(), "{:?}", link.error);
    assert_eq!(h.pd.state(), State::Ready);
    assert_eq!(link.checkpointed, 0, "nothing of it was written");
    assert_eq!(link.ckpt_refused, Some(last), "the refusal is reported (LinkSink waits for it)");
    assert!(!link.want_checkpoint);
    assert_eq!(link.durable, before);
    let l = append(&mut h, &mut link, &pattern(100, 7));
    flush(&mut h, &mut link, l);
    assert_eq!(link.durable, l, "appends go on");
}

#[test]
fn the_driver_refuses_barrier() {
    let (mut h, _link) = boot(MemDevice::new(DISK_BLOCKS), cfg(8, 8));
    let c = h.pd.client_mut().expect("the PD is up");
    let id = c.submit(ReqCode::Barrier, 0, 0, None).expect("room in an idle queue");
    c.kick();
    h.run();
    let c = h.pd.client_mut().unwrap();
    c.poll();
    let r = c.take(id).expect("answered");
    assert_eq!(RespStatus::from_u32(r.status), RespStatus::ErrInvalidParam);
    assert_eq!(c.outstanding(), 0);
}

#[test]
fn a_device_error_becomes_an_explicit_storage_error() {
    let (mut h, mut link) = boot(FaultyBlockDevice::new(DISK_BLOCKS, 5), cfg(8, 8));
    assert!(link.ready, "{:?}", link.error);
    let l1 = append(&mut h, &mut link, &pattern(500, 1));
    flush(&mut h, &mut link, l1);
    assert_eq!(link.durable, 1);
    h.device_mut().io_error_after(0); // the next device operation fails, the device stays alive
    let l2 = append(&mut h, &mut link, &pattern(500, 2));
    while !link.try_flush(l2) {
        h.run();
        link.poll();
    }
    pump(&mut h, &mut link, "flush after a device error", |l| l.error.is_some() || l.durable >= 2);
    let e = link.error.clone().expect("the storage reports the failure instead of acknowledging");
    assert_eq!(e.code, E_STORAGE_FAILED);
    assert_eq!(h.pd.state(), State::Failed);
    assert_eq!(link.durable, 1, "nothing after the error is reported durable");
    // Failed is sticky: later appends are not acknowledged either, and nothing hangs.
    let _ = link.try_append(&pattern(10, 3));
    h.run();
    link.poll();
    assert_eq!(h.pd.state(), State::Failed);
    assert_eq!(link.durable, 1);
}

#[test]
fn a_crash_after_flush_loses_nothing_and_a_crash_before_flush_loses_only_the_tail() {
    let (mut h, mut link) = boot(FaultyBlockDevice::new(DISK_BLOCKS, 9), cfg(4, 8));
    let mut acked = 0;
    for i in 0..6u8 {
        acked = append(&mut h, &mut link, &pattern(300, i));
    }
    flush(&mut h, &mut link, acked);
    assert_eq!(link.durable, 6);
    for i in 6..9u8 {
        append(&mut h, &mut link, &pattern(300, i));
    }
    // No flush for 7..9: a power cut may keep or lose them, never anything before.
    let mut dev = h.into_device();
    dev.power_cut();
    let (h2, mut link2) = boot(dev, cfg(4, 8));
    assert!(link2.ready, "{:?}", link2.error);
    let got: Vec<(u64, Vec<u8>)> = link2.batches.drain(..).collect();
    assert!(got.len() >= 6 && got.len() <= 9, "{} batches replayed", got.len());
    for (i, (lsn, b)) in got.iter().enumerate() {
        assert_eq!(*lsn, i as u64 + 1);
        assert_eq!(*b, pattern(300, i as u8));
    }
    assert_eq!(link2.last, got.len() as u64);
    assert_eq!(h2.pd.state(), State::Ready);
}

// ---- streamed checkpoints, the replay from the disk ----

/// Sends frames until each fits, running the PD in between.
fn send_all<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, frames: &[Down]) {
    for f in frames {
        let mut n = 0;
        while !f.send(link.rings().0) {
            h.run();
            link.poll();
            n += 1;
            assert!(n < 100_000, "{f:?} never fits");
        }
    }
}

fn ckpt_frames(upto: u64, snap: &[u8], piece: usize, crc32c: u32) -> Vec<Down> {
    let mut v = vec![Down::CkptBegin { upto, total: snap.len() as u64 }];
    v.extend(snap.chunks(piece).map(|c| Down::CkptData { bytes: c.to_vec() }));
    v.push(Down::CkptEnd { crc32c });
    v
}

/// A snapshot whose CRC does not match is refused (E_PROTOCOL, as before), though some of its
/// chunks are on the disk already: the next boot ignores them and replays the batches.
#[test]
fn a_checkpoint_corrupt_in_transit_is_refused_and_its_chunks_are_ignored() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    let mut want = Vec::new();
    for i in 0..6u8 {
        let b = pattern(100 + i as usize, i);
        let l = append(&mut h, &mut link, &b);
        want.push((l, b));
    }
    flush(&mut h, &mut link, 6);
    // ~3 chunks of this geometry: the first ones are written before CkptEnd arrives.
    let snap = pattern(40_000, 1);
    let bad = uno_store_log::crc::crc32c(&snap) ^ 1;
    let durable = h.pd.log().unwrap().log().durable_lsn();
    send_all(&mut h, &mut link, &ckpt_frames(6, &snap, 3000, bad));
    pump(&mut h, &mut link, "corrupt checkpoint", |l| l.error.is_some());
    assert!(h.pd.log().unwrap().log().durable_lsn() > durable, "chunks of it reached the disk");
    assert_eq!(link.error.as_ref().unwrap().code, E_PROTOCOL);
    assert_eq!(h.pd.state(), State::Failed);
    assert_eq!(link.checkpointed, 0);
    let dev = h.into_device();

    let (mut h, mut link) = boot(dev, cfg(16, 16));
    assert!(link.ready, "{:?}", link.error);
    assert!(link.snapshot.is_none(), "no checkpoint was completed");
    assert_eq!(link.batches.drain(..).collect::<Vec<_>>(), want);
    // A good one goes through afterwards.
    checkpoint(&mut h, &mut link, 6, snap.clone());
    let dev = h.into_device();
    let (_h, mut link) = boot(dev, cfg(16, 16));
    assert_eq!(link.snapshot.take(), Some((6, snap)));
}

/// `Append`s and `Flush`es between `CkptBegin` and `CkptEnd` (the protocol allows them) wait
/// until the checkpoint is written, then go on.
#[test]
fn appends_inside_a_checkpoint_stream_wait_for_its_end() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    for i in 0..4u8 {
        append(&mut h, &mut link, &pattern(100, i));
    }
    flush(&mut h, &mut link, 4);
    let snap = pattern(30_000, 2);
    let mut frames = ckpt_frames(4, &snap, 5000, uno_store_log::crc::crc32c(&snap));
    let end = frames.pop().unwrap();
    frames.insert(3, Down::Append { lsn: 5, batch: pattern(50, 5) });
    frames.insert(4, Down::Flush { lsn: 5 });
    frames.push(Down::Append { lsn: 6, batch: pattern(50, 6) });
    frames.push(end);
    frames.push(Down::Flush { lsn: 6 });
    send_all(&mut h, &mut link, &frames);
    link.last = 6;
    pump(&mut h, &mut link, "checkpoint with appends inside", |l| (l.checkpointed >= 4 && l.durable >= 6) || l.error.is_some());
    assert_eq!(link.error, None);
    assert_eq!((link.checkpointed, link.durable), (4, 6));
    let dev = h.into_device();
    let (_h, mut link) = boot(dev, cfg(16, 16));
    assert_eq!(link.snapshot.take(), Some((4, snap)));
    assert_eq!(link.batches.drain(..).collect::<Vec<_>>(), vec![(5, pattern(50, 5)), (6, pattern(50, 6))]);
}

/// `Append`s held back inside a checkpoint are bounded: past `DEFERRED_MAX` the PD stops with a
/// protocol error instead of growing its heap; the checkpoint never completes.
#[test]
fn appends_inside_a_checkpoint_are_bounded() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    append(&mut h, &mut link, &pattern(100, 1));
    flush(&mut h, &mut link, 1);
    assert!((Down::CkptBegin { upto: 1, total: 10 }).send(link.rings().0));
    let big = pattern(200_000, 7);
    let n = crate::pd::DEFERRED_MAX / big.len() + 2;
    for i in 0..n as u64 {
        let f = Down::Append { lsn: 2 + i, batch: big.clone() };
        while !f.send(link.rings().0) {
            h.run();
            link.poll();
            if link.error.is_some() {
                break;
            }
        }
    }
    pump(&mut h, &mut link, "appends inside a checkpoint", |l| l.error.is_some());
    let e = link.error.clone().unwrap();
    assert_eq!(e.code, E_PROTOCOL, "{e}");
    assert_eq!(link.checkpointed, 0);
    assert_eq!(h.pd.state(), State::Failed);
}

/// A `CkptBegin` that arrives while a flush is on its way to the disk: the flush completes
/// first (its `Durable` is sent), then the checkpoint is written.
#[test]
fn a_checkpoint_waits_for_the_flight_out() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    for i in 0..5u8 {
        assert!(link.try_append(&pattern(2000, i)).is_some());
    }
    assert!(link.try_flush(5));
    h.pd.step(); // reads, starts the flight; the driver has not run
    let snap = pattern(20_000, 3);
    for f in ckpt_frames(5, &snap, 4000, uno_store_log::crc::crc32c(&snap)) {
        assert!(f.send(link.rings().0));
    }
    let flights = h.pd.flights;
    h.pd.step(); // the flight out is finished synchronously, then the checkpoint is written
    link.poll();
    assert_eq!(link.error, None);
    assert_eq!((link.durable, link.checkpointed, flights), (5, 5, 1));
    pump(&mut h, &mut link, "settle", |_| true);
    let dev = h.into_device();
    let (_h, mut link) = boot(dev, cfg(16, 16));
    assert_eq!(link.snapshot.take(), Some((5, snap)));
    assert!(link.batches.is_empty());
}

/// The replay of a snapshot many times the up ring through the smallest ring: the PD reads it
/// from the disk as the Guardian makes room, and holds the Guardian's frames until it is done.
#[test]
fn a_large_snapshot_replays_through_a_small_ring() {
    let mut c = cfg(16, 16);
    c.ring_size = 4096;
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), c);
    for i in 0..3u8 {
        append(&mut h, &mut link, &pattern(500, i));
    }
    flush(&mut h, &mut link, 3);
    let snap = pattern(70_000, 4);
    checkpoint(&mut h, &mut link, 3, snap.clone());
    let tail: Vec<(u64, Vec<u8>)> = (4..9u8).map(|i| (i as u64, pattern(700, i))).collect();
    for (_, b) in &tail {
        append(&mut h, &mut link, b);
    }
    flush(&mut h, &mut link, 8);
    let dev = h.into_device();
    let (mut h, mut link) = boot(dev, c);
    assert!(link.ready, "{:?}", link.error);
    assert_eq!(link.snapshot.take(), Some((3, snap)));
    assert_eq!(link.batches.drain(..).collect::<Vec<_>>(), tail);
    let l = append(&mut h, &mut link, b"after the replay");
    flush(&mut h, &mut link, l);
    assert_eq!(link.durable, 9);
}

fn read<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, lsn: u64) -> (ReadStatus, u64, Vec<u8>) {
    while !link.try_read(lsn) {
        h.run();
        link.poll();
    }
    pump(h, link, "read", |l| l.read.as_ref().is_some_and(|r| r.0 == lsn) || l.error.is_some());
    assert!(link.error.is_none(), "read: storage error {:?}", link.error);
    let (_, s, oldest, b) = link.read.take().unwrap();
    (s, oldest, b)
}

/// Journal read-back by batch LSN — what the copy keeper's catch-up streams
/// instead of a re-seed. Every batch after the checkpoint comes back, also after a restart and
/// out of order; one the checkpoint freed is `Gone`, one not appended `NotYet`; reads in between
/// appends see the writes in flight (the PD finishes them first) and do not stop the journal.
#[test]
fn the_journal_is_read_back_by_batch_lsn() {
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), cfg(16, 16));
    let mut want = Vec::new();
    for i in 0..12u8 {
        let b = pattern(300 + i as usize * 40, i);
        let l = append(&mut h, &mut link, &b);
        want.push((l, b));
    }
    // appended, no flush asked: not on the device yet
    assert_eq!(read(&mut h, &mut link, 3).0, ReadStatus::NotYet);
    // a flush asked and in flight: the read waits for it
    while !link.try_flush(12) {
        h.run();
        link.poll();
    }
    h.run();
    assert_eq!(read(&mut h, &mut link, 3), (ReadStatus::Found, 0, want[2].1.clone()));
    flush(&mut h, &mut link, 12);
    for (l, b) in &want {
        assert_eq!(read(&mut h, &mut link, *l), (ReadStatus::Found, 0, b.clone()), "batch {l}");
    }
    assert_eq!(read(&mut h, &mut link, 13).0, ReadStatus::NotYet);
    // backwards: a new walk
    assert_eq!(read(&mut h, &mut link, 5).2, want[4].1);
    // the journal goes on between reads
    let b = pattern(99, 200);
    assert_eq!(append(&mut h, &mut link, &b), 13);
    flush(&mut h, &mut link, 13);
    assert_eq!(read(&mut h, &mut link, 13), (ReadStatus::Found, 0, b.clone()));
    want.push((13, b));
    // a checkpoint, then enough appends that its segments are reused
    checkpoint(&mut h, &mut link, 13, pattern(500, 7));
    for i in 0..60u8 {
        let b = pattern(400, i ^ 0x55);
        let l = append(&mut h, &mut link, &b);
        want.push((l, b));
        if i % 10 == 9 {
            flush(&mut h, &mut link, l);
            checkpoint(&mut h, &mut link, l, pattern(500, i));
        }
    }
    let last = want.last().unwrap().0;
    flush(&mut h, &mut link, last);
    let (s, oldest, _) = read(&mut h, &mut link, 2);
    assert_eq!(s, ReadStatus::Gone, "batch 2 went with the checkpoints");
    assert!(oldest > 2 && oldest <= last, "oldest {oldest}");
    assert_eq!(read(&mut h, &mut link, last), (ReadStatus::Found, 0, want[last as usize - 1].1.clone()));
    assert_eq!(h.pd.state(), State::Ready);
    assert!(h.pd.reads > 0 && h.pd.read_errors == 0);
    // after a restart: everything the journal still holds, in order
    let dev = h.into_device();
    let (mut h2, mut link2) = boot(dev, cfg(16, 16));
    while link2.batches.pop_front().is_some() {}
    let (s, oldest2, _) = read(&mut h2, &mut link2, 1);
    assert_eq!(s, ReadStatus::Gone);
    for l in oldest2..=last {
        assert_eq!(read(&mut h2, &mut link2, l), (ReadStatus::Found, 0, want[l as usize - 1].1.clone()), "batch {l} after the restart");
    }
}

/// Cell-system geometry carries a KV value of 1 MiB — 4 MiB rings (a 2 MiB
/// frame), the M1_SPEC mirror slot of 513 blocks (a record of ~2 MiB), the stand's 16 MiB segments,
/// a 2 MiB data region to the driver as `blk_client_storage_data`. One batch of 1 MiB + the KV's
/// rows and one of the largest size the journal takes: appended, durable, read back for the copy's
/// catch-up (`Read`, one frame each), and replayed whole after a restart.
#[test]
fn a_one_mib_value_batch_is_appended_read_back_and_replayed_whole() {
    const SEG: u32 = 4096;
    const MIR: u32 = 513;
    let fmt = FormatOptions { disk_uuid: [9; 16], node_uuid: [3; 16], seg_blocks: SEG, mirror_blocks: MIR };
    let cfg = || HarnessConfig {
        queue_capacity: 128,
        data_blocks: 512,
        ring_size: 4 << 20,
        reorder: true,
        seed: 11,
        pd: Config { format_blank: Some(fmt), ckpt_bytes: 1 << 40, ckpt_batches: 1 << 40, snap_chunk: 64 << 10 },
    };
    let blocks = 2 + 2 * MIR as u64 + 3 * SEG as u64;
    let (mut h, mut link) = boot(MemDevice::new(blocks), cfg());
    assert!(link.ready, "{:?}", link.error);
    let record = (MIR as usize - 2) * 4096 - 40 - 8;
    assert_eq!(record, 2_093_008);
    assert_eq!(link.max_batch, record, "the journal's record, under the 4 MiB ring's frame ({})", (2 << 20) - READ_BATCH_FRAME);
    let kv = pattern((1 << 20) + 1536, 21); // a 1 MiB value and the rows around it (~1.5 KiB overhead)
    let largest = pattern(record, 22);
    let small = pattern(300, 23);
    let mut want = Vec::new();
    for b in [&small, &kv, &largest, &kv] {
        want.push((append(&mut h, &mut link, b), b.clone()));
    }
    let last = want.last().unwrap().0;
    flush(&mut h, &mut link, last);
    assert_eq!((link.durable, link.error.as_ref()), (last, None));
    for (l, b) in &want {
        let (s, _, got) = read(&mut h, &mut link, *l);
        assert!(s == ReadStatus::Found && &got == b, "batch {l} ({} bytes) read back: {s:?}, {} bytes", b.len(), got.len());
    }
    let dev = h.into_device();
    let (mut h2, mut link2) = boot(dev, cfg());
    let got: Vec<(u64, Vec<u8>)> = link2.batches.drain(..).collect();
    assert_eq!(got.len(), want.len());
    assert!(got == want, "the replay is the appended batches, whole and in order");
    let (s, _, got) = read(&mut h2, &mut link2, 2);
    assert!(s == ReadStatus::Found && got == kv, "after the restart: {s:?}");
    let l = append(&mut h2, &mut link2, &kv);
    flush(&mut h2, &mut link2, l);
    assert_eq!((l, link2.durable), (last + 1, last + 1));
    assert_eq!(h2.pd.state(), State::Ready);
}

/// A ring smaller than the journal's record bounds the batch by its `ReadBatch` frame: the largest
/// batch the link lets through is still read back whole (previously the bound was the Append's,
/// 9 bytes more, and such a batch would have been `Gone` to the copy's catch-up).
#[test]
fn the_ring_bound_batch_is_still_read_back() {
    let fmt = FormatOptions { disk_uuid: [8; 16], node_uuid: [3; 16], seg_blocks: 64, mirror_blocks: 34 };
    let cfg = || HarnessConfig {
        queue_capacity: 64,
        data_blocks: 64,
        ring_size: 64 << 10,
        reorder: true,
        seed: 5,
        pd: Config { format_blank: Some(fmt), ckpt_bytes: 1 << 40, ckpt_batches: 1 << 40, snap_chunk: 4096 },
    };
    let (mut h, mut link) = boot(MemDevice::new(2 + 2 * 34 + 4 * 64), cfg());
    assert!((34 - 2) * 4096 - 48 > (32 << 10), "the journal takes more than the ring's frame");
    assert_eq!(link.max_batch, (32 << 10) - READ_BATCH_FRAME);
    let b = pattern(link.max_batch, 3);
    let l = append(&mut h, &mut link, &b);
    flush(&mut h, &mut link, l);
    assert_eq!(read(&mut h, &mut link, l), (ReadStatus::Found, 0, b));
    assert_eq!(h.pd.state(), State::Ready);
}

fn read_snap<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, upto: u64, offset: u64, max: usize) -> (ReadStatus, u64, Vec<u8>) {
    while !link.try_read_snap(upto, offset, max) {
        h.run();
        link.poll();
    }
    pump(h, link, "read snapshot", |l| l.snap_read.as_ref().is_some_and(|r| r.0 == upto && r.1 == offset) || l.error.is_some());
    assert!(link.error.is_none(), "read snapshot: storage error {:?}", link.error);
    let (_, _, s, total, b) = link.snap_read.take().unwrap();
    (s, total, b)
}

/// The whole view of the checkpoint as of `upto` in pieces of at most `max`, appending and
/// flushing a batch every few pieces when `busy`.
fn read_view<D: uno_store_log::BlockDevice>(h: &mut Harness<D>, link: &mut GuardianLink, upto: u64, max: usize, busy: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut n = 0u32;
    loop {
        let (s, total, b) = read_snap(h, link, upto, out.len() as u64, max);
        match s {
            ReadStatus::Gone => return None,
            ReadStatus::NotYet => panic!("no checkpoint or replay is in progress"),
            ReadStatus::Found => {
                assert!(b.len() <= max);
                if b.is_empty() {
                    assert_eq!(out.len() as u64, total);
                    return Some(out);
                }
                out.extend_from_slice(&b);
            }
        }
        n += 1;
        if busy && n % 3 == 0 {
            let l = append(h, link, &pattern(200, n as u8));
            if n % 6 == 0 {
                flush(h, link, l);
            }
        }
    }
}

/// Review 11.11, HIGH-1 (d): the copy's seed is the view of a checkpoint read back from the
/// journal in pieces (`ReadSnap` / `SnapPiece`), not a second copy of the view in the Guardian's
/// heap. Through a ring far smaller than the view; while appends and flushes go on; the newest
/// checkpoint and the one before it; one two behind is `Gone`; inside a checkpoint `NotYet`;
/// after a restart the replayed one reads back; the Storage stays `Ready` throughout.
#[test]
fn a_checkpoints_view_is_read_back_in_pieces() {
    let mut c = cfg(16, 16);
    c.ring_size = 4096;
    let (mut h, mut link) = boot(MemDevice::new(DISK_BLOCKS), c);
    assert_eq!(read_snap(&mut h, &mut link, 1, 0, 100).0, ReadStatus::Gone, "no checkpoint yet");
    for i in 0..3u8 {
        append(&mut h, &mut link, &pattern(500, i));
    }
    flush(&mut h, &mut link, 3);
    let v1 = pattern(40_000, 4);
    checkpoint(&mut h, &mut link, 3, v1.clone());
    // a piece is never larger than the up ring's frame, whatever is asked
    let (s, total, b) = read_snap(&mut h, &mut link, 3, 0, 1 << 20);
    assert_eq!((s, total), (ReadStatus::Found, v1.len() as u64));
    assert!(!b.is_empty() && b.len() <= 2048 - SNAP_PIECE_FRAME && b[..] == v1[..b.len()]);
    assert_eq!(read_view(&mut h, &mut link, 3, 1 << 20, false).as_deref(), Some(&v1[..]));
    assert_eq!(read_view(&mut h, &mut link, 3, 777, true).as_deref(), Some(&v1[..]), "while the journal is written");
    // from the middle, and past the end
    let (s, _, b) = read_snap(&mut h, &mut link, 3, 12_345, 100);
    assert_eq!((s, &b[..]), (ReadStatus::Found, &v1[12_345..12_445]));
    assert_eq!(read_snap(&mut h, &mut link, 3, v1.len() as u64 + 5, 100), (ReadStatus::Found, v1.len() as u64, Vec::new()));
    // a read with a flush in flight waits for it and still answers
    let l = append(&mut h, &mut link, &pattern(300, 9));
    while !link.try_flush(l) {
        h.run();
        link.poll();
    }
    h.run();
    assert_eq!(read_snap(&mut h, &mut link, 3, 0, 64).2, &v1[..64]);
    flush(&mut h, &mut link, l);
    // inside a checkpoint stream: NotYet, and the checkpoint is not disturbed
    let v2 = pattern(9_000, 11);
    let mut frames = ckpt_frames(l, &v2, 1000, uno_store_log::crc::crc32c(&v2));
    let end = frames.pop().unwrap();
    send_all(&mut h, &mut link, &frames);
    assert_eq!(read_snap(&mut h, &mut link, 3, 0, 64).0, ReadStatus::NotYet);
    send_all(&mut h, &mut link, &[end]);
    pump(&mut h, &mut link, "checkpoint", |x| x.checkpointed >= l || x.error.is_some());
    assert!(link.error.is_none(), "{:?}", link.error);
    // both live now
    assert_eq!(read_view(&mut h, &mut link, l, 500, true).as_deref(), Some(&v2[..]));
    assert_eq!(read_view(&mut h, &mut link, 3, 1500, false).as_deref(), Some(&v1[..]));
    // a third: the first is gone
    let l3 = link.last;
    flush(&mut h, &mut link, l3);
    let v3 = pattern(3_000, 12);
    checkpoint(&mut h, &mut link, l3, v3.clone());
    assert_eq!(read_snap(&mut h, &mut link, 3, 0, 64).0, ReadStatus::Gone);
    assert_eq!(read_view(&mut h, &mut link, l, 1500, false).as_deref(), Some(&v2[..]));
    assert_eq!(h.pd.state(), State::Ready);
    assert!(h.pd.snap_reads > 20 && h.pd.read_errors == 0);
    // after a restart: the replayed checkpoint
    let last = link.last;
    flush(&mut h, &mut link, last);
    let dev = h.into_device();
    let (mut h2, mut link2) = boot(dev, c);
    assert_eq!(link2.snapshot.as_ref().map(|s| s.0), Some(l3));
    assert_eq!(read_view(&mut h2, &mut link2, l3, 900, true).as_deref(), Some(&v3[..]));
    assert_eq!(read_snap(&mut h2, &mut link2, l, 0, 64).0, ReadStatus::Gone);
    assert_eq!(h2.pd.state(), State::Ready);
}

// ---- prefetch during the replay ----

use uno_store_log::{BLOCK, BlockDevice};

#[test]
fn prefetched_reads_see_what_plain_reads_see() {
    use crate::harness::LoneDevice;
    use uno_store_log::rng::Rng;
    for seed in 0..40u64 {
        let blocks = 96u64;
        let mut model = MemDevice::new(blocks);
        let mut rng = Rng::new(seed);
        let mut init = vec![0u8; blocks as usize * BLOCK];
        rng.fill(&mut init);
        model.write(0, &init).unwrap();
        let mut backing = MemDevice::new(blocks);
        backing.write(0, &init).unwrap();
        let data_blocks = [9usize, 16, 64][seed as usize % 3];
        let (mut lone, _shared) = LoneDevice::new(backing, data_blocks, 16, seed);
        let d = &mut lone.dev;
        d.client.max_blocks = [1u16, 3, 32][(seed / 3) as usize % 3];
        let mut next = 0u64;
        for _ in 0..300 {
            match rng.below(10) {
                0..=2 => {
                    let lba = if rng.below(2) == 0 { next } else { rng.below(blocks) };
                    let n = rng.below(40).min(blocks - lba);
                    d.prefetch(lba, n);
                }
                3 => {
                    let lba = rng.below(blocks - 4);
                    let n = 1 + rng.below(4);
                    let mut b = vec![0u8; n as usize * BLOCK];
                    rng.fill(&mut b);
                    d.write(lba, &b).unwrap();
                    model.write(lba, &b).unwrap();
                    assert_eq!(d.prefetched(), 0, "a write drops the prefetch");
                }
                _ => {
                    // mostly where the last prefetch or read left off, as the replay reads
                    let lba = if rng.below(3) > 0 { next.min(blocks - 1) } else { rng.below(blocks) };
                    let n = (1 + rng.below(24)).min(blocks - lba);
                    let mut got = vec![0u8; n as usize * BLOCK];
                    let mut want = got.clone();
                    d.read(lba, &mut got).unwrap();
                    model.read(lba, &mut want).unwrap();
                    assert!(got == want, "seed {seed}: read {lba}+{n}");
                    next = lba + n;
                    if next >= blocks {
                        next = 0;
                    }
                }
            }
            assert!(d.prefetched() <= data_blocks.saturating_sub(d.client.max_blocks as usize).max(data_blocks / 2));
        }
        d.prefetch(0, 0);
        assert_eq!(d.prefetched(), 0);
        assert_eq!(d.client.outstanding(), 0, "nothing left in flight");
    }
}

#[test]
fn a_big_snapshot_replays_with_the_next_chunk_prefetched() {
    // Segments of 1 MiB, chunks of about 244 KiB (a read window and a bit), a ring that holds a few
    // frames: the PD comes back to the guardian often, and each time the next chunk is coming in.
    for (seed, data_blocks) in [(1u64, 256usize), (2, 64), (3, 9)] {
        let fmt = FormatOptions { disk_uuid: [7; 16], node_uuid: [3; 16], seg_blocks: 256, mirror_blocks: 64 };
        let mut c = cfg(data_blocks, 16);
        c.seed = seed;
        c.ring_size = 16384;
        c.pd.format_blank = Some(fmt);
        c.pd.snap_chunk = 4096;
        let (mut h, mut link) = boot(MemDevice::new(2 + 128 + 32 * 256), c);
        for i in 0..3u8 {
            append(&mut h, &mut link, &pattern(500, i));
        }
        flush(&mut h, &mut link, 3);
        let snap = pattern(2_000_000, 9);
        checkpoint(&mut h, &mut link, 3, snap.clone());
        let tail: Vec<(u64, Vec<u8>)> = (4..9u8).map(|i| (i as u64, pattern(700, i))).collect();
        for (_, b) in &tail {
            append(&mut h, &mut link, b);
        }
        flush(&mut h, &mut link, 8);
        let dev = h.into_device();
        let (mut h, mut link) = boot(dev, c);
        assert!(link.ready, "{:?}", link.error);
        assert!(link.snapshot.take() == Some((3, snap.clone())), "seed {seed}: the snapshot");
        assert_eq!(link.batches.drain(..).collect::<Vec<_>>(), tail);
        let served = h.pd.log().unwrap().log().device().prefetch_served;
        if data_blocks >= 256 {
            assert!(served * BLOCK as u64 > snap.len() as u64 / 2, "seed {seed}: {served} blocks came from a prefetch");
        }
        std::eprintln!("seed {seed}: region {data_blocks} blocks, {served} blocks of a {} KiB snapshot from a prefetch", snap.len() >> 10);
        assert_eq!(h.pd.log().unwrap().log().device().prefetched(), 0);
        let l = append(&mut h, &mut link, b"after the replay");
        flush(&mut h, &mut link, l);
        assert_eq!(link.durable, 9);
    }
}

// ---- the catch-up read right after a restart ----

/// Counts the bytes read from it.
struct ReadCount {
    d: MemDevice,
    read: u64,
}

impl BlockDevice for ReadCount {
    fn blocks(&self) -> u64 {
        self.d.blocks()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), uno_store_log::DevError> {
        self.read += buf.len() as u64;
        self.d.read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), uno_store_log::DevError> {
        self.d.write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), uno_store_log::DevError> {
        self.d.flush()
    }
    fn volatile_cache(&self) -> bool {
        self.d.volatile_cache()
    }
}

/// The copy's keeper a batch or two behind a node that just restarted: the Storage PD reads the
/// batch from the nearest COMMIT the replay saw — about one read window, not the live tail — and
/// one not appended yet is `NotYet` without reading anything. The same batches as the walk.
#[test]
fn a_catch_up_read_after_a_restart_reads_about_one_window() {
    const SEG: u32 = 1024;
    const MIR: u32 = 260;
    let fmt = FormatOptions { disk_uuid: [6; 16], node_uuid: [3; 16], seg_blocks: SEG, mirror_blocks: MIR };
    let cfg = || HarnessConfig {
        queue_capacity: 64,
        data_blocks: 128,
        ring_size: 1 << 20,
        reorder: true,
        seed: 3,
        pd: Config { format_blank: Some(fmt), ckpt_bytes: 1 << 40, ckpt_batches: 1 << 40, snap_chunk: 64 << 10 },
    };
    let blocks = 2 + 2 * MIR as u64 + 6 * SEG as u64;
    let (mut h, mut link) = boot(ReadCount { d: MemDevice::new(blocks), read: 0 }, cfg());
    let n = 2400u64;
    for i in 1..=n {
        assert_eq!(append(&mut h, &mut link, &pattern(5000 + (i as usize % 7) * 300, i as u8)), i);
        if i % 40 == 0 {
            flush(&mut h, &mut link, i);
        }
    }
    flush(&mut h, &mut link, n);
    let dev = h.into_device();
    let (mut h, mut link) = boot(dev, cfg());
    while link.batches.pop_front().is_some() {}
    h.device_mut().read = 0;
    assert_eq!(read(&mut h, &mut link, n + 1).0, ReadStatus::NotYet);
    assert_eq!(h.device_mut().read, 0, "not appended: nothing to read");
    for l in [n - 1, n, n - 300] {
        h.device_mut().read = 0;
        let (s, _, b) = read(&mut h, &mut link, l);
        assert!(s == ReadStatus::Found && b == pattern(5000 + (l as usize % 7) * 300, l as u8), "batch {l}: {s:?}");
        let cost = h.device_mut().read;
        assert!(cost <= 2 * 4096 + 2 * (256 << 10) + (64 << 10), "batch {l}: {cost} bytes read (the tail is ~13 MiB)");
    }
    assert_eq!(h.pd.read_errors, 0);
    assert_eq!(h.pd.state(), State::Ready);
}
