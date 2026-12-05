// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Guardian checkpoint streamed into fnd-log frames and its replay taken in
//! pieces, through the node's sink stack (`MemStore` → `ReplSink` → `LinkSink` → Storage PD).
//! The bytes on the device and in the copy's seed are the ones the whole-buffer path wrote.

mod common;

use std::sync::Arc;

use common::*;
use uno_guardian_core::{JournalSink, MemSink, MemStore, SnapSource, SnapshotRead, Store, StoreError, StoreResult};
use uno_guardian_link::repl::Checkpoints;
use uno_guardian_link::repl::{HEAD_LEN, HEAD_MAGIC, ReplSink, SeedSnap};

/// The workload: a view of ~2.4 MiB (many 64 KiB frames), a checkpoint, a tail of 5 batches.
fn workload<S: Store>(s: &S) {
    fill(s, 0, 300, 8, 1000);
}

#[test]
fn the_snapshot_on_the_device_is_the_whole_buffer_paths_bytes() {
    let dev = device(48);
    let (node, copy) = boot(&dev);
    // The same commits through the whole-buffer path (a memory sink that does not stream).
    let plain = MemStore::with_sink(ReplSink::new(Arc::new(MemSink::new()), common::copy())).unwrap().0;
    workload(&node);
    workload(&plain);
    assert!(node.sink().inner().streams_checkpoints());
    assert!(!plain.sink().inner().streams_checkpoints());
    copy.want_seed();
    let upto = node.checkpoint().unwrap().unwrap();
    plain.checkpoint().unwrap().unwrap();
    let want = plain.sink().inner().snapshot().unwrap().unwrap();
    assert_eq!(want.0, upto);
    assert!(want.1.len() > 2 << 20, "{} bytes", want.1.len());
    let before = dump(&node);
    // The seed taken on the way: the chain head as of `upto`, the view's length and hash — the
    // bytes stay on the journal and are read back in pieces (review 11.11, HIGH-1 (d)). The
    // whole-buffer sink cannot read back and holds them.
    let (l, h, seed) = copy.take_seed().expect("a seed was asked for");
    let SeedSnap::Journal { total, digest } = seed else { panic!("the seed of a journal that reads back is not held: {seed:?}") };
    let seed = read_seed(&node, upto, total);
    assert_eq!(sha256(&seed), digest, "the hash taken while the checkpoint streamed is the view's");
    // Past its end: nothing, and the length; another checkpoint's view is not the seed's.
    assert_eq!(node.read_seed(upto, total, 4096), SnapshotRead::Found { total, data: Vec::new() });
    assert_eq!(node.read_seed(upto + 1, 0, 4096), SnapshotRead::Gone);
    drop(node);

    // What the Storage PD wrote, read back whole: head + view, the same bytes.
    let got = open(&dev).snapshot().unwrap().unwrap();
    assert_eq!(got.0, upto);
    assert!(got.1 == want.1, "the streamed snapshot differs from the whole-buffer one");
    assert_eq!(&got.1[..8], HEAD_MAGIC);
    assert_eq!((l, &h[..]), (upto, &got.1[8..HEAD_LEN]));
    assert!(seed == got.1[HEAD_LEN..], "the seed is the view as checkpointed");

    // A restart: the view decoded from 64 KiB pieces, the chain head from the blob.
    let (again, copy2) = boot(&dev);
    assert_eq!(dump(&again), before);
    assert_eq!(copy2.chain_head(), (upto, h));
    assert_eq!(again.watermark(), upto);
}

#[test]
fn a_restart_replays_the_snapshot_then_the_tail_and_continues() {
    let dev = device(48);
    let (node, _) = boot(&dev);
    workload(&node);
    node.checkpoint().unwrap().unwrap();
    fill(&node, 1_000_000, 5, 2, 300);
    let (before, wm, head) = (dump(&node), node.watermark(), node.sink().copy().chain_head());
    drop(node);
    let (again, copy) = boot(&dev);
    assert_eq!((dump(&again), again.watermark(), copy.chain_head()), (before, wm, head));
    fill(&again, 2_000_000, 1, 1, 10);
    assert_eq!(again.watermark(), wm + 1, "the numbering continues");
}

/// A snapshot source that fails half way (the encoder or the guardian dies mid-checkpoint).
struct HalfThenFail(Vec<u8>);
impl SnapSource for HalfThenFail {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn write_to(&self, out: &mut dyn FnMut(&[u8]) -> StoreResult<()>) -> StoreResult<()> {
        for c in self.0[..self.0.len() / 2].chunks(64 << 10) {
            out(c)?;
        }
        Err(StoreError("power cut".into()))
    }
}

#[test]
fn an_interrupted_streamed_checkpoint_leaves_the_previous_one_and_the_tail() {
    let dev = device(48);
    let (node, _) = boot(&dev);
    workload(&node);
    let first = node.checkpoint().unwrap().unwrap();
    fill(&node, 1_000_000, 7, 3, 500);
    let (before, wm) = (dump(&node), node.watermark());
    // Half of a 3 MiB checkpoint reaches the device, then the guardian stops (no CkptEnd).
    let r = node.sink().inner().checkpoint_stream(&HalfThenFail(vec![9u8; 3 << 20]), wm);
    assert!(r.is_err());
    drop(node); // the power cut: the PD never saw the end of it

    let (again, copy) = boot(&dev);
    assert_eq!(dump(&again), before, "the previous checkpoint and the tail after it");
    assert_eq!(again.watermark(), wm);
    assert_eq!(copy.chain_head().0, wm);
    assert!(first < wm);
    // And the journal goes on: a checkpoint, a restart.
    let up = again.checkpoint().unwrap().unwrap();
    drop(again);
    let (third, _) = boot(&dev);
    assert_eq!((dump(&third), third.watermark()), (before, up));
}

/// The copy's head is split across the snapshot's pieces (7 bytes each here): it is still
/// taken off the view and restores the chain.
#[test]
fn the_head_split_across_pieces_restores_the_chain() {
    let sink = Arc::new(MemSink::streamed(4));
    let s = MemStore::with_sink(ReplSink::new(sink.clone(), common::copy())).unwrap().0;
    for i in 0..13 {
        fill(&s, i * 10, 1, 3, 40);
    }
    assert!(sink.checkpoints() >= 3);
    let (before, head) = (dump(&s), s.sink().copy().chain_head());
    let restarted = Arc::new(sink.restarted());
    let (again, _) = MemStore::with_sink(ReplSink::new(restarted, common::copy())).unwrap();
    assert_eq!(dump(&again), before);
    assert_eq!(again.sink().copy().chain_head(), head);
}
