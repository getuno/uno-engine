// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Journal replication: a synchronous copy of every committed batch on a neighbour before the
//! client is answered (strategy/foundation/M1_SPEC.md §14, §16 p. 5).
//!
//! ```text
//!   node N (sender)                                   copy keeper (receiver)
//!   HELLO{stream, node_pub}          ──────────────▶
//!                                    ◀──────────────  STATE{lsn, hash}        "I have up to here"
//!   APPEND{lsn, prev, space, batch, sig} ──────────▶  verify chain + signature, append, fdatasync
//!                                    ◀──────────────  ACK{lsn, hash, sig}     cumulative, after fsync
//!                                    ◀──────────────  NACK{expected, hash, reason}
//! ```
//!
//! What the protocol guarantees, independent of the transport:
//! - **Order and completeness.** Batches are numbered by the sender's journal (LSN 1, 2, 3, …,
//!   dense). The receiver takes exactly `last + 1`; anything else is a duplicate (answered with
//!   the cumulative ACK, nothing written) or a gap (NACK with the LSN it expects).
//! - **One history.** Every batch carries the hash of the chain before it; the receiver keeps the
//!   hash of its last batch and refuses a batch whose `prev` differs (`Fork`): two nodes that
//!   diverged cannot both write the same copy, and a restored node cannot silently overwrite.
//! - **Origin.** Every APPEND is signed by the node's ed25519 key over the chain hash (which binds
//!   LSN, space and bytes) and the stream name; every ACK is signed by the receiver over the LSN
//!   and hash. The copy on disk keeps the signatures, so it proves which node wrote what, and the
//!   sender cannot be fooled into "durable" by anything but the keeper that holds the receiver key.
//! - **Catch-up.** After a break the sender reconnects, sends HELLO, reads STATE and resends from
//!   `state.lsn + 1` out of its window; if the receiver is behind the window (it lost its disk)
//!   the sender re-reads its own journal ([`outbox::Catchup`]) — from batch 1, or from a point
//!   of its own chain at or below the keeper's position ([`outbox::Outbox::begin_catchup_at`],
//!   for journals with checkpoints).
//! - **Window.** The sender keeps at most `window` unacknowledged batches; past that, appends
//!   wait (back-pressure), so a slow or dead copy cannot grow memory without bound.
//!
//! The transport (`std`) is the Noise channel of `spark-link` (`NNpsk0`, pre-shared key): it
//! gives confidentiality and rejects any replayed, reordered or altered record at the AEAD —
//! which is why the protocol never sees a reordered frame on a live session; the state machines
//! still handle duplicates and gaps, because they do appear across reconnects.
//!
//! The core (`frame`, `chain`, `sign`, `outbox`, `acceptor`) is `no_std` + `alloc`, so the
//! Storage PD on seL4 can run the sender side over the broker channel (§16.1).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod acceptor;
pub mod away;
pub mod chain;
pub mod engine;
pub mod frame;
pub mod outbox;
pub mod sign;

#[cfg(feature = "std")]
pub mod copy;
#[cfg(feature = "std")]
pub mod fetch;
#[cfg(feature = "std")]
pub mod history;
#[cfg(feature = "std")]
pub mod link;
#[cfg(feature = "std")]
pub mod mark;
#[cfg(feature = "std")]
pub mod recv;
#[cfg(feature = "std")]
pub mod replicator;

#[cfg(test)]
mod tests;

pub use acceptor::{Acceptor, Verdict};
pub use chain::{GENESIS, Hash, Lsn, batch_hash};
pub use frame::{Frame, Reason};
pub use outbox::{Catchup, Entry, Fatal, Outbox, Overflow, Resume, Window};
pub use sign::{NodeKey, NodePub};

/// Stream names: the receiver keeps one directory per stream. Lower-case letters, digits, `-`,
/// `_`, `.` (not leading); 1..=64 bytes. Also what the HELLO carries.
pub fn valid_stream(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.starts_with('.') && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_' || c == b'.')
}
