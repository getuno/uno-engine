// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation Storage PD (M1_SPEC §11, §13): the logic of the seL4 protection domain that
//! owns the journal partition.
//!
//! - [`blk`]: the sDDF blk queue protocol (sDDF 1fb88897), byte-compatible with
//!   `include/sddf/blk/queue.h` / `storage_info.h`.
//! - [`client`]: requests, data-region blocks, completions; [`client::SddfBlockDevice`] — the
//!   `uno-store-log` block device over the queues.
//! - [`proto`]: `fnd-log`, the Guardian ↔ Storage channel (PROTOCOL.md).
//! - [`pd`]: the event loop ([`pd::StoragePd`]: `init`, `notified`) — recovery, replay, group
//!   commit with asynchronous WRITE → FLUSH flights, checkpoints, failure.
//! - [`link`]: the Guardian's end; with `guardian`, a `JournalSink` over it.
//! - [`harness`]: everything above with memory instead of seL4 (mock sDDF driver).
//! - [`pdbench`]: the §18 fault bench through the PD.
//!
//! Microkit glue (entry points, regions, channels) is not here: see GLUE.md.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

extern crate alloc;

pub mod blk;
pub mod client;
pub mod harness;
pub mod link;
pub mod pd;
pub mod pdbench;
pub mod proto;

#[cfg(test)]
mod tests;
