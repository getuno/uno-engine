// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The hash chain over the replicated journal.
//!
//! `hash(n) = SHA-256(DOMAIN ‖ hash(n−1) ‖ lsn ‖ space_len(u16) ‖ space ‖ batch_len(u32) ‖ batch)`,
//! `hash(0)` = [`GENESIS`] (all zero). The hash binds the position, the space and every byte of
//! the batch to the whole history before it; it is what the node signs and what the receiver
//! compares.

use sha2::{Digest, Sha256};

pub type Lsn = u64;
pub type Hash = [u8; 32];

pub const GENESIS: Hash = [0u8; 32];
const DOMAIN: &[u8] = b"uno-repl/chain/1\0";

/// The chain hash of batch `lsn` with content `(space, batch)` after `prev`.
pub fn batch_hash(prev: &Hash, lsn: Lsn, space: &str, batch: &[u8]) -> Hash {
    let mut d = Sha256::new();
    d.update(DOMAIN);
    d.update(prev);
    d.update(lsn.to_le_bytes());
    d.update((space.len() as u16).to_le_bytes());
    d.update(space.as_bytes());
    d.update((batch.len() as u32).to_le_bytes());
    d.update(batch);
    d.finalize().into()
}

/// Folds a journal (oldest first, numbered 1, 2, 3, …) into its last LSN and chain head.
pub fn fold<'a>(items: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> (Lsn, Hash) {
    let (mut lsn, mut h) = (0, GENESIS);
    for (space, batch) in items {
        lsn += 1;
        h = batch_hash(&h, lsn, space, batch);
    }
    (lsn, h)
}
