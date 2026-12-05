// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Head stamps in the journal. A restart over the node's sink stack (`MemStore` →
//! `ReplSink` → `LinkSink` → Storage PD on a block device) takes the chain head from the last
//! stamp instead of hashing the whole tail after the checkpoint — and ends on the same head as
//! the full fold; a journal without stamps is folded whole as before; the stamps never reach the
//! store, the keeper or a catch-up.

mod common;

use std::sync::Arc;

use common::*;
use uno_guardian_core::{JournalRead, JournalSink, Lsn, MemStore, MemSink, Store};
use uno_guardian_link::repl::{Checkpoints, Copy, ReplSink, STAMP_LEN, Unheaded, space_of_batch, split_stamp};
use uno_repl::chain::{self, Hash};

fn boot_with(dev: &SharedDev, tune: impl FnOnce(&Copy)) -> (Node, Arc<Copy>) {
    let c = copy();
    tune(&c);
    let (s, _) = MemStore::with_sink(ReplSink::new(open(dev), c.clone())).expect("replay");
    (s, c)
}

/// The chain from `from` over the batches read back (through the copy's sink: no stamps).
fn fold(store: &Node, from: (Lsn, Hash), to: Lsn) -> Hash {
    let mut h = from.1;
    for l in from.0 + 1..=to {
        let JournalRead::Found(b) = store.read_batch(l) else { panic!("batch {l} not read back") };
        assert_eq!(&b[..4], b"UNOB", "batch {l} read back with its stamp");
        h = chain::batch_hash(&h, l, &space_of_batch(&b), &b);
    }
    h
}

/// Batches `from..=to` as they lie in the journal: how many carry a stamp, the tail's bytes.
fn on_disk(store: &Node, from: Lsn, to: Lsn) -> (usize, u64) {
    let (mut n, mut bytes) = (0, 0);
    for l in from..=to {
        let JournalRead::Found(b) = store.sink().inner().read_batch(l).unwrap() else { panic!("batch {l}") };
        let (stamp, batch) = split_stamp(&b);
        if let Some((at, _)) = stamp {
            assert_eq!(at + 1, l, "a stamp is the head before its batch");
            assert_eq!(b.len(), batch.len() + STAMP_LEN);
            n += 1;
        }
        bytes += batch.len() as u64;
    }
    (n, bytes)
}

#[test]
fn a_restart_takes_the_head_from_the_last_stamp_and_ends_where_the_full_fold_does() {
    let dev = device(16);
    let (node, c) = boot(&dev);
    c.stamp_every(2_000);
    fill(&node, 0, 5, 3, 200);
    assert_eq!(node.checkpoint().unwrap(), Some(5));
    let at5 = c.chain_head();
    fill(&node, 100, 40, 3, 200);
    let head = c.chain_head();
    assert_eq!(head.0, 45);
    let (stamps, tail) = on_disk(&node, 6, 45);
    assert!(stamps >= 8, "{stamps} stamps in the tail");
    let view = dump(&node);
    drop(node);

    let (node, c) = boot(&dev);
    let s = c.stamp_stats();
    assert_eq!((s.mismatched, s.checked), (0, 0));
    assert_eq!(s.taken as usize, stamps);
    assert_eq!(dump(&node), view, "the store saw the batches without their stamps");
    assert_eq!(c.chain_head(), head, "the same head as the full fold");
    let s = c.stamp_stats();
    assert_eq!(s.hashed_bytes + s.skipped_bytes, tail);
    assert!(s.hashed_bytes < 4_000, "only the batches after the last stamp were hashed: {s:?}");
    // the full fold from the checkpoint over the journal read back agrees
    assert_eq!(c.anchor(5), Some(at5));
    assert_eq!(fold(&node, at5, 45), head.1);
    // a keeper behind anchors at the newest stamp at or before it, and the journal folds onto it
    let a = c.anchor(20).expect("an anchor");
    assert!(a.0 > 5 && a.0 <= 20, "a stamp's point: {a:?}");
    assert_eq!(fold(&node, a, 45), head.1);
    // the journal goes on with stamps, a second restart agrees again
    fill(&node, 1_000, 10, 3, 200);
    let head = c.chain_head();
    let view = dump(&node);
    drop(node);
    let (node, c) = boot(&dev);
    assert_eq!(c.chain_head(), head);
    assert_eq!(dump(&node), view);
    assert_eq!(fold(&node, at5, head.0), head.1);
}

#[test]
fn a_journal_without_stamps_is_folded_whole_and_a_stamped_one_opens_without_a_copy() {
    let dev = device(16);
    let (node, c) = boot(&dev);
    c.stamp_every(u64::MAX);
    fill(&node, 0, 5, 3, 200);
    assert_eq!(node.checkpoint().unwrap(), Some(5));
    fill(&node, 100, 20, 3, 200);
    let head = c.chain_head();
    let (stamps, tail) = on_disk(&node, 6, 25);
    assert_eq!(stamps, 0);
    drop(node);
    let (node, c) = boot(&dev);
    assert_eq!(c.chain_head(), head);
    let s = c.stamp_stats();
    assert_eq!((s.taken, s.checked, s.mismatched, s.skipped_bytes, s.hashed_bytes), (0, 0, 0, 0, tail));

    // now with stamps after the old batches; a node without a copy reads it all as the view
    c.stamp_every(2_000);
    fill(&node, 1_000, 20, 3, 200);
    assert!(on_disk(&node, 26, 45).0 > 0);
    let view = dump(&node);
    drop(node);
    let (plain, _) = MemStore::with_sink(Unheaded(open(&dev))).expect("replay without a copy");
    assert_eq!(dump(&plain), view);
    for l in 26..=45 {
        let JournalRead::Found(b) = plain.sink().read_batch(l).unwrap() else { panic!() };
        assert_eq!(&b[..4], b"UNOB");
    }
}

/// A replay that folds as it goes (past its bound of unhashed bytes — here at once) compares
/// every stamp it meets with its fold instead of taking it.
#[test]
fn a_replay_that_folds_as_it_goes_checks_each_stamp() {
    let dev = device(16);
    let (node, c) = boot(&dev);
    c.stamp_every(4_000);
    fill(&node, 0, 30, 3, 200);
    let head = c.chain_head();
    let (stamps, tail) = on_disk(&node, 1, 30);
    assert!(stamps >= 3);
    drop(node);
    let (_node, c) = boot_with(&dev, |c| c.lazy_max(0));
    assert_eq!(c.chain_head(), head);
    let s = c.stamp_stats();
    assert_eq!((s.checked as usize, s.taken, s.mismatched, s.hashed_bytes), (stamps, 0, 0, tail));
}

/// A forged stamp (the journal's CRCs cannot tell: it was written so): where the replay has
/// folded up to it the fold wins and the rest is hashed; where it has not, the head is wrong —
/// and the keeper refuses it (`src/tests.rs`: `a_forged_head_stamp_*`).
#[test]
fn a_forged_stamp_the_fold_reaches_is_caught_and_the_fold_wins() {
    let sink = Arc::new(MemSink::new().with_reads());
    let c = copy();
    c.stamp_every(1_500);
    let (s, _) = MemStore::with_sink(ReplSink::new(sink.clone(), c.clone())).unwrap();
    fill(&s, 0, 30, 3, 200);
    let head = c.chain_head();
    drop(s);
    let forged = (1..=30).rev().find(|&l| split_stamp(&sink.batches()[l as usize - 1]).0.is_some()).expect("a stamp");
    sink.tamper(forged, |b| b[20] ^= 1);

    // lazily (the default): the forged head is taken — the chain is wrong here, not silently
    // anywhere else (the keeper's check)
    let c2 = copy();
    let (_s2, _) = MemStore::with_sink(ReplSink::new(Arc::new(sink.restarted()), c2.clone())).unwrap();
    assert_eq!(c2.chain_head().0, head.0);
    assert_ne!(c2.chain_head().1, head.1);

    // folded up to it: caught, the fold's head kept
    let c3 = copy();
    c3.lazy_max(0);
    let (_s3, _) = MemStore::with_sink(ReplSink::new(Arc::new(sink.restarted()), c3.clone())).unwrap();
    assert_eq!(c3.chain_head(), head);
    assert_eq!(c3.stamp_stats().mismatched, 1);
}
