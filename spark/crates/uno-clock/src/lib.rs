// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's wall clock (docs/NODE_CLOCK.md).
//!
//! * [`rtc`] — the server's CMOS real-time clock, read once at boot: the node knows the time
//!   before the gateway says anything (until 10.11 the node had no time until the gateway's).
//! * [`follow`] — the offset over the monotonic counter (the TSC) and the rule for moving it:
//!   later readings (the gateway's) are followed when they drift, a step needs agreement.
//! * [`policy`] — how the owner combines the RTC, the gateway and the Roughtime servers'
//!   agreement (authenticated time policy), and never shows time going back.
//! * [`page`] — one PD (the cell manager, which owns the RTC port) publishes the offset on a
//!   read-only page; the guardian and the edge take their first reading from it.
//!
//! Randomness is not here: every PD takes RDRAND itself and refuses to start without it.
#![no_std]

pub mod follow;
pub mod page;
pub mod policy;
pub mod rtc;

pub use follow::{AGREE_N, Learned, STEP_MS, WallFollow};
