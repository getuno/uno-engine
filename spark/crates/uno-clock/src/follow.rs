// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's wall clock as an offset `unix_ms − mono_ms` over its monotonic counter, and the rule
//! by which it moves (DATA_LINK §5.2 (4)): kept here so the rule is one and tested on
//! the host. The first reading — the server's RTC at boot ([`crate::rtc`]) or, without one, the
//! gateway's `x-uno-now` — is taken.
//!
//! The rule (the engine's `engine-3mtf`): after the first reading, a reading within
//! [`STEP_MS`] of the current offset is followed (drift); a larger step — forward or back — is not
//! taken alone, since a gateway restarted with a wrong clock would drag the node with it and the
//! correction would then look like the error; but [`AGREE_N`] readings in a row that agree with
//! each other on the new offset are taken as one step (an RTC kept in local time, or a gateway
//! that was corrected), said once on the console. The journal's `at` never goes back regardless
//! (`uno-guardian-core` stamps `max(now, the previous entry's at)`).

use core::sync::atomic::{AtomicU64, Ordering};

/// A reading this far from the current offset is drift and followed; beyond it, a step.
pub const STEP_MS: u64 = 5_000;
/// Agreeing readings in a row that make a step the new offset.
pub const AGREE_N: u64 = 10;

/// `unix_ms − mono_ms`, 0 = unknown; shared by every clock of a process (one node, one time).
pub struct WallFollow {
    offset: AtomicU64,
    /// A step's candidate offset and how many readings in a row agreed with it.
    cand: AtomicU64,
    agree: AtomicU64,
    /// A refused step was said on the console (once per episode).
    said: AtomicU64,
}

/// What one reading did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Learned {
    /// The first reading: the clock is known from now on.
    First,
    /// Within [`STEP_MS`] of the current offset: followed quietly.
    Drift,
    /// A step the node did not take; `first` — the first refusal of this episode (say it).
    Refused { step_ms: i64, first: bool },
    /// [`AGREE_N`] agreeing readings: the step is taken.
    Followed { step_ms: i64 },
}

impl Default for WallFollow {
    fn default() -> Self {
        WallFollow::new()
    }
}

impl WallFollow {
    pub const fn new() -> WallFollow {
        WallFollow { offset: AtomicU64::new(0), cand: AtomicU64::new(0), agree: AtomicU64::new(0), said: AtomicU64::new(0) }
    }

    pub fn known(&self) -> bool {
        self.offset.load(Ordering::Relaxed) != 0
    }

    /// `unix_ms − mono_ms`, 0 while unknown (what [`crate::page`] carries to other PDs).
    pub fn offset_ms(&self) -> u64 {
        self.offset.load(Ordering::Relaxed)
    }

    /// Wall time for `mono_ms`, or `mono_ms` itself while unknown.
    pub fn now(&self, mono_ms: u64) -> u64 {
        mono_ms + self.offset.load(Ordering::Relaxed)
    }

    /// The gateway says it is `unix_ms` while the node's monotonic clock says `mono_ms`.
    pub fn learn(&self, mono_ms: u64, unix_ms: u64) -> Learned {
        let off = unix_ms.saturating_sub(mono_ms).max(1);
        let cur = self.offset.load(Ordering::Relaxed);
        if cur == 0 {
            self.offset.store(off, Ordering::Relaxed);
            return Learned::First;
        }
        let step = off as i64 - cur as i64;
        if step.unsigned_abs() <= STEP_MS {
            self.offset.store(off, Ordering::Relaxed);
            self.cand.store(0, Ordering::Relaxed);
            self.agree.store(0, Ordering::Relaxed);
            return Learned::Drift;
        }
        let cand = self.cand.load(Ordering::Relaxed);
        let agree = if cand != 0 && (off as i64 - cand as i64).unsigned_abs() <= STEP_MS {
            self.agree.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.cand.store(off, Ordering::Relaxed);
            self.agree.store(1, Ordering::Relaxed);
            1
        };
        if agree >= AGREE_N {
            self.offset.store(off, Ordering::Relaxed);
            self.cand.store(0, Ordering::Relaxed);
            self.agree.store(0, Ordering::Relaxed);
            self.said.store(0, Ordering::Relaxed);
            return Learned::Followed { step_ms: step };
        }
        Learned::Refused { step_ms: step, first: self.said.swap(1, Ordering::Relaxed) == 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_reading_is_taken_drift_is_followed_and_a_step_needs_agreement() {
        let w = WallFollow::new();
        assert!(!w.known());
        assert_eq!(w.now(10), 10);
        assert_eq!(w.learn(1_000, 1_700_000_000_000), Learned::First);
        assert!(w.known());
        assert_eq!(w.now(2_000), 1_700_000_001_000);
        // 3 s of drift: followed quietly.
        assert_eq!(w.learn(3_000, 1_700_000_005_000), Learned::Drift);
        assert_eq!(w.now(3_000), 1_700_000_005_000);
        // A gateway an hour ahead: refused, said once, the clock stays.
        assert_eq!(w.learn(4_000, 1_700_003_606_000), Learned::Refused { step_ms: 3_600_000, first: true });
        assert_eq!(w.learn(5_000, 1_700_003_607_000), Learned::Refused { step_ms: 3_600_000, first: false });
        assert_eq!(w.now(5_000), 1_700_000_007_000);
        // A reading back at the old offset resets the candidate: the hour never accumulates.
        assert_eq!(w.learn(6_000, 1_700_000_008_000), Learned::Drift);
        for i in 0..AGREE_N - 1 {
            assert!(matches!(w.learn(7_000 + i, 1_700_003_609_000 + i), Learned::Refused { .. }), "{i}");
        }
        assert_eq!(w.learn(20_000, 1_700_003_622_000), Learned::Followed { step_ms: 3_600_000 });
        assert_eq!(w.now(20_000), 1_700_003_622_000);
        // ... and the correction back is taken the same way, said again (the episode is new).
        assert_eq!(w.learn(21_000, 1_700_000_023_000), Learned::Refused { step_ms: -3_600_000, first: true });
        for i in 1..AGREE_N - 1 {
            assert!(matches!(w.learn(21_000 + i, 1_700_000_023_000 + i), Learned::Refused { first: false, .. }), "{i}");
        }
        assert_eq!(w.learn(31_000, 1_700_000_033_000), Learned::Followed { step_ms: -3_600_000 });
        assert_eq!(w.now(31_000), 1_700_000_033_000);
        // Readings that do not agree with each other never add up to a step.
        for i in 0..3 * AGREE_N {
            let r = w.learn(40_000 + i, 1_700_000_142_000 + i + (i % 2) * 60_000 + 20_000 * (i / 2));
            assert!(matches!(r, Learned::Refused { .. }), "{i}: {r:?}");
        }
        assert_eq!(w.now(40_000), 1_700_000_042_000);
    }
}
