// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! From answers to the node's time: each verified answer, with the node's own monotonic clock at
//! the request's sending and the answer's receiving, bounds the node's clock offset
//! (`unix_ms - mono_ms`) to an interval ([`window`]); the servers agree where their intervals
//! overlap ([`agree`], Marzullo's algorithm). A server that is wrong (or lies, or was replayed past
//! the checks) is outvoted, never averaged in.

use crate::Reply;

/// A closed interval of the node's clock offset, ms: the true offset is in `lo..=hi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub lo: i64,
    pub hi: i64,
}

impl Interval {
    pub fn mid(&self) -> i64 {
        self.lo + (self.hi - self.lo) / 2
    }
    pub fn width(&self) -> i64 {
        self.hi - self.lo
    }
}

/// The offset interval one answer proves: the server's time was within `midp ± radi` at a moment
/// between `sent_ms` and `recv_ms` (the node's monotonic ms), so the offset lies within
/// `[midp - radi - recv, midp + radi - sent]` — wider by the round trip, never narrower.
pub fn window(r: &Reply, sent_ms: u64, recv_ms: u64) -> Interval {
    let (mid, rad) = (r.midp_s as i64 * 1000, r.radi_s as i64 * 1000);
    Interval { lo: mid - rad - recv_ms as i64, hi: mid + rad - sent_ms as i64 }
}

/// What the servers agree on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreement {
    /// Where the agreeing servers' intervals all overlap.
    pub at: Interval,
    /// How many agree, of how many answered.
    pub agree: usize,
    pub answered: usize,
}

/// The largest set of intervals that overlap, and their common part — taken only if at least
/// `min` (≥ 2: one server is never enough) agree and they are more than half of those that
/// answered (two against two is no answer). Two different sets as large (a wide interval that
/// overlaps two that do not overlap each other): none is taken. At most 32 intervals.
pub fn agree(ws: &[Interval], min: usize) -> Option<Agreement> {
    let min = min.max(2);
    let n = ws.len();
    if n < min || n > 32 || ws.iter().any(|w| w.lo > w.hi) {
        return None;
    }
    // the most overlap is at some interval's start: for each, the intervals that contain it
    let (mut best, mut best_mask, mut tie) = (0u32, 0u32, false);
    for a in ws {
        let mask = ws.iter().enumerate().filter(|(_, b)| b.lo <= a.lo && a.lo <= b.hi).fold(0u32, |m, (i, _)| m | 1 << i);
        let k = mask.count_ones();
        if k > best {
            (best, best_mask, tie) = (k, mask, false);
        } else if k == best && mask != best_mask {
            tie = true;
        }
    }
    let best = best as usize;
    if best < min || 2 * best <= n || tie {
        return None;
    }
    let sel = || ws.iter().enumerate().filter(|(i, _)| best_mask & 1 << i != 0).map(|(_, w)| w);
    let at = Interval { lo: sel().map(|w| w.lo).max()?, hi: sel().map(|w| w.hi).min()? };
    Some(Agreement { at, agree: best, answered: n })
}
