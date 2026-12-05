// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! `uno-ctl` — the control protocol between the service Linux VM and the VM manager.
//!
//! The specification is `docs/UNO_CTL.md`; this crate is its reference implementation: message
//! types, the parser the manager runs on requests, the serialiser for responses, the mirror
//! halves a client needs (and the tests use), and the access to the shared control window.
//!
//! Threat model: the peer (the service VM) is **not trusted**. It may write the shared page at any
//! moment, including while the manager reads it, and may send garbage. Hence the rules:
//!
//! * the request is copied out of the shared window exactly once ([`shared::snapshot_request`],
//!   one load per 8-byte word) into a private buffer; only that copy is ever parsed;
//! * the parser ([`proto::parse`]) walks the copy with a bounds-checked cursor ([`wire::Rd`]):
//!   no indexing, no `unwrap`, no panic path, no allocation;
//! * every reserved byte and every unknown flag must be zero, so a request is accepted only if
//!   this version understands all of it;
//! * requests and responses have a fixed size and an explicit little-endian layout;
//! * `unsafe` exists in one small module, [`shared::raw`], and nowhere else.
#![no_std]
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

pub mod proto;
pub mod shared;
#[cfg(feature = "testkit")]
pub mod testkit;
#[cfg(all(kani, feature = "testkit"))]
mod kani_proofs;
// uno-ctl 1.6 (`CREATE.wall_clock_ns`, branch rtc): only where the field exists, see the module.
#[cfg(all(kani, feature = "kani-v16"))]
mod kani_proofs_v16;
pub mod wire;

pub use proto::*;
