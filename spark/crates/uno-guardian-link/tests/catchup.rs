// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Copy keeper catch-up from the node's own journal, through the node's sink
//! stack (`MemStore` → `ReplSink` → `LinkSink` → Storage PD on a block device): after a restart
//! the anchors come from the checkpoint's head and the replayed batches, and the batches read back
//! from the device fold onto the anchor into the chain head the keeper will check.

mod common;

use common::*;
use uno_guardian_core::{JournalRead, Lsn, Store};
use uno_guardian_link::repl::{Checkpoints, space_of_batch};
use uno_repl::chain::{self, Hash};

fn fold(store: &Node, from: (Lsn, Hash), to: Lsn) -> Hash {
    let mut h = from.1;
    for l in from.0 + 1..=to {
        let JournalRead::Found(b) = store.read_batch(l) else { panic!("batch {l} not read back: {:?}", store.read_batch(l)) };
        h = chain::batch_hash(&h, l, &space_of_batch(&b), &b);
    }
    h
}

#[test]
fn after_a_restart_a_keeper_behind_is_caught_up_from_the_device() {
    let dev = device(16);
    let (node, _) = boot(&dev);
    fill(&node, 0, 5, 3, 200);
    assert_eq!(node.checkpoint().unwrap(), Some(5));
    fill(&node, 100, 4, 3, 200);
    let head = node.sink().copy().chain_head();
    assert_eq!(head.0, 9);
    drop(node);

    let (node, copy) = boot(&dev);
    assert_eq!(copy.chain_head(), head);
    // the keeper's own position (replayed batches are remembered), the checkpoint's, none before it
    let at7 = copy.anchor(7).expect("anchor at 7");
    assert_eq!(at7.0, 7);
    let at5 = copy.anchor(5).expect("anchor at the checkpoint");
    assert_eq!(at5.0, 5);
    assert_eq!(copy.anchor(9), Some(head));
    assert_eq!(copy.anchor(3), None, "older than the checkpoint: a re-seed");
    // what the keeper checks: the batches read back from the device fold onto the anchor
    assert_eq!(fold(&node, at5, 9), head.1);
    assert_eq!(fold(&node, at7, 9), head.1);
    assert_eq!(node.read_batch(10), JournalRead::NotYet);
    // the journal goes on after the reads
    fill(&node, 200, 2, 3, 200);
    assert_eq!(copy.chain_head().0, 11);
    assert_eq!(fold(&node, at5, 11), copy.chain_head().1);
    // a checkpoint moves the anchors on; a read that found the journal gone moves them past it
    assert_eq!(node.checkpoint().unwrap(), Some(11));
    assert_eq!(copy.anchor(6).map(|a| a.0), Some(6), "still remembered");
    copy.journal_gone_below(8);
    assert_eq!(copy.anchor(6), None);
    assert_eq!(copy.anchor(9).map(|a| a.0), Some(9));
}
