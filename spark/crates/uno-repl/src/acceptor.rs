// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The keeper's state for one stream: the last durable `(lsn, hash)` and the node key allowed to
//! write it. Pure: the caller writes and syncs, then calls [`Acceptor::advance`].

use alloc::string::String;

use crate::chain::{GENESIS, Hash, Lsn, batch_hash};
use crate::frame::{Frame, Reason};
use crate::sign::{NodePub, Sig, verify_append, verify_seed};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Write it, sync, then `advance(lsn, hash)` and ACK.
    Accept { hash: Hash },
    /// Already have it (or everything up to and including it): answer the cumulative ACK.
    Duplicate,
    /// Answer NACK and, if final, drop the session.
    Refuse(Reason),
}

pub struct Acceptor {
    stream: String,
    node_pub: NodePub,
    last: Lsn,
    head: Hash,
}

impl Acceptor {
    pub fn new(stream: &str, node_pub: NodePub, last: Lsn, head: Hash) -> Acceptor {
        Acceptor { stream: stream.into(), node_pub, last, head: if last == 0 { GENESIS } else { head } }
    }
    pub fn stream(&self) -> &str {
        &self.stream
    }
    pub fn node_pub(&self) -> &NodePub {
        &self.node_pub
    }
    pub fn last(&self) -> Lsn {
        self.last
    }
    pub fn head(&self) -> Hash {
        self.head
    }
    pub fn state(&self) -> Frame {
        Frame::State { lsn: self.last, hash: self.head }
    }
    pub fn nack(&self, reason: Reason) -> Frame {
        Frame::Nack { expected: self.last + 1, hash: self.head, reason }
    }

    /// Judges an APPEND. The signature is checked before the chain, so a stranger learns nothing
    /// about where the chain is.
    pub fn check(&self, lsn: Lsn, prev: &Hash, space: &str, batch: &[u8], sig: &Sig) -> Verdict {
        let hash = batch_hash(prev, lsn, space, batch);
        if !verify_append(&self.node_pub, &self.stream, &hash, sig) {
            return Verdict::Refuse(Reason::BadSig);
        }
        if lsn <= self.last {
            return Verdict::Duplicate;
        }
        if lsn != self.last + 1 {
            return Verdict::Refuse(Reason::Gap);
        }
        if *prev != self.head {
            return Verdict::Refuse(Reason::Fork);
        }
        Verdict::Accept { hash }
    }

    /// Batch `lsn` is durable.
    pub fn advance(&mut self, lsn: Lsn, hash: Hash) {
        debug_assert_eq!(lsn, self.last + 1);
        self.last = lsn;
        self.head = hash;
    }

    /// Judges a SEED before its data arrives. Only a seed that moves the copy forward is taken:
    /// a node that is behind the keeper, or at the same point, has nothing to seed. The snapshot
    /// digest is checked by the caller once the data is in.
    pub fn check_seed(&self, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig) -> Verdict {
        if !verify_seed(&self.node_pub, &self.stream, lsn, hash, total, digest, sig) {
            return Verdict::Refuse(Reason::BadSig);
        }
        if lsn <= self.last {
            return Verdict::Refuse(Reason::Seed);
        }
        Verdict::Accept { hash: *hash }
    }

    /// A MARK (docs/M6.md, M6b): the node's signature over the checkpoint it describes, at a
    /// position this copy has reached.
    pub fn check_mark(&self, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig) -> bool {
        lsn > 0 && lsn <= self.last && verify_seed(&self.node_pub, &self.stream, lsn, hash, total, digest, sig)
    }

    /// The seed `(lsn, hash)` is durable: the chain continues from here.
    pub fn reseed(&mut self, lsn: Lsn, hash: Hash) {
        debug_assert!(lsn > self.last);
        self.last = lsn;
        self.head = hash;
    }
}
