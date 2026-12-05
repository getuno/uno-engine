// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation on-disk journal (`uno-store-log`, M1_SPEC §13.4–13.6): the format the
//! Storage PD writes to NVMe on seL4 and host N writes to a file. Same code in both places:
//! `no_std` + `alloc`, over a [`BlockDevice`] of 4 KiB blocks with FLUSH.
//!
//! - [`Log::append`] a COMMIT (the guardian's batch, opaque bytes) → LSN; [`Log::flush`] makes
//!   everything up to an LSN durable with one device FLUSH (group commit).
//! - [`Log::checkpoint`] writes a snapshot of the views (opaque bytes) so replay is bounded and
//!   old segments are reused.
//! - [`Log::open`] recovers: the last valid LSN, a repair of the last batch from the tail mirror,
//!   and an explicit [`Error::Corrupt`] when acknowledged data is unreadable — never silent.
//! - [`Log::replay`] gives the snapshot and the COMMITs after it.
//!
//! The format is specified in `FORMAT.md` next to this crate.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

extern crate alloc;

pub mod crc;
pub mod dev;
pub mod faulty;
pub mod fuzzing;
pub mod format;
mod log;
pub mod rng;
pub mod sink;
pub mod faultbench;
#[cfg(feature = "std")]
mod file;

pub use dev::{BLOCK, BlockDevice, DevError, MemDevice};
pub use faulty::{CutModel, FaultyBlockDevice};
#[cfg(feature = "std")]
pub use file::FileBlockDevice;
pub use log::{CommitReader, Entry, Error, FormatOptions, Log, Prepared, Recovery, ReplayError};
pub use sink::{BatchEntry, BatchHint, BatchLog, BatchRead, BatchReader, SnapRead};

#[cfg(test)]
mod tests;
