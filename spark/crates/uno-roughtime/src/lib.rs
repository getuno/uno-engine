// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Roughtime for the node's clock (docs/NODE_CLOCK.md, Roughtime).
//!
//! The node asks several public Roughtime servers for the time over UDP (the fetch PD carries the
//! datagrams, netlog lets through only those to and from the pinned servers). Every answer is
//! signed: the server's long-term Ed25519 key (pinned at build time, [`servers`]) signs a
//! delegation to an online key, which signs the time together with the Merkle root of the requests
//! it answered at once — one of which must be ours (our nonce, our whole request). An answer that
//! does not verify is nothing; one that does says «the time was within `MIDP ± RADI` at some moment
//! between your sending and your receiving». Several such answers that agree ([`agree`]) are the
//! node's authenticated time; one server alone is never enough.
//!
//! Wire versions spoken (each server has its own, pinned with its key; observed 12.11.2026):
//! RFC 10049 (version 1), draft 12 (`0x8000000c`: the same wire, the contexts spelt «RoughTime»)
//! and draft 11 (`0x8000000b`: the leaf over the nonce, the version unsigned, the delegation
//! context with two dashes, as Google's Roughtime). The Merkle hash (SHA-512 cut to 32 bytes) is the
//! RFC's in all three.
//!
//! No I/O here: [`request`] builds the datagram, [`verify`] checks the answer, [`window`] turns it
//! into an interval of the node's clock offset, [`agree`] combines servers.
#![no_std]

extern crate alloc;

pub mod agree;
#[path = "time_servers.rs"]
pub mod servers;
pub mod wire;

pub use agree::{Agreement, Interval, agree, window};
pub use servers::{Server, Version, parse_servers};
pub use wire::{Bad, Reply, request, verify};

/// A request is this long (the RFC's minimum against amplification; the answer is never longer).
pub const REQUEST_LEN: usize = 1024;
/// An answer whose radius is over this says too little to be worth agreeing on.
pub const RADI_MAX_S: u32 = 10;
