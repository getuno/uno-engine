// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Flood limiting: one token bucket per source of requests.

/// A token bucket in integer arithmetic. One request costs one token; tokens come back at
/// `rate_per_s` up to `burst`. `strikes` counts refusals in a row: the caller cuts the source off
/// when there are too many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    /// Millionths of a token.
    micro: u64,
    last_us: u64,
    strikes: u32,
}

const TOKEN: u64 = 1_000_000;

impl Bucket {
    /// A full bucket.
    pub const fn full(burst: u32, now_us: u64) -> Self {
        Bucket { micro: (burst as u64) * TOKEN, last_us: now_us, strikes: 0 }
    }

    /// Take one token. `false` if there is none (a strike).
    pub fn take(&mut self, now_us: u64, rate_per_s: u32, burst: u32) -> bool {
        // A clock that goes backwards refills nothing.
        let elapsed = now_us.saturating_sub(self.last_us);
        if now_us > self.last_us {
            self.last_us = now_us;
        }
        // rate_per_s tokens per second = rate_per_s micro-tokens per microsecond.
        let cap = u64::from(burst).saturating_mul(TOKEN);
        self.micro = self.micro.saturating_add(elapsed.saturating_mul(u64::from(rate_per_s))).min(cap);
        if self.micro >= TOKEN {
            self.micro -= TOKEN;
            self.strikes = 0;
            true
        } else {
            self.strikes = self.strikes.saturating_add(1);
            false
        }
    }

    /// Refusals since the last accepted request.
    pub const fn strikes(&self) -> u32 {
        self.strikes
    }

    /// Forget the strikes (after the source has been punished for them).
    pub fn clear_strikes(&mut self) {
        self.strikes = 0;
    }

    /// Microseconds until a token is available (saturating; `u32::MAX` if the rate is 0).
    pub fn retry_after_us(&self, rate_per_s: u32) -> u32 {
        if self.micro >= TOKEN {
            return 0;
        }
        if rate_per_s == 0 {
            return u32::MAX;
        }
        let need = TOKEN - self.micro;
        u32::try_from(need.div_ceil(u64::from(rate_per_s))).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_steady_rate() {
        // 1000 requests per second, burst of 5
        let mut b = Bucket::full(5, 0);
        for _ in 0..5 {
            assert!(b.take(0, 1000, 5));
        }
        assert!(!b.take(0, 1000, 5));
        assert_eq!(b.strikes(), 1);
        assert_eq!(b.retry_after_us(1000), 1000);
        assert!(!b.take(999, 1000, 5));
        assert_eq!(b.strikes(), 2);
        assert_eq!(b.retry_after_us(1000), 1);
        assert!(b.take(1000, 1000, 5));
        assert_eq!(b.strikes(), 0, "an accepted request clears the strikes");
        // a long pause refills to the burst, not beyond
        let t = 10_000_000;
        for _ in 0..5 {
            assert!(b.take(t, 1000, 5));
        }
        assert!(!b.take(t, 1000, 5));
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        let mut b = Bucket::full(u32::MAX, 0);
        assert!(b.take(u64::MAX, u32::MAX, u32::MAX));
        assert!(b.take(0, u32::MAX, u32::MAX), "time going backwards is tolerated");
        let mut z = Bucket::full(0, 5);
        assert!(!z.take(u64::MAX, u32::MAX, 0), "burst 0 never grants");
        assert_eq!(z.retry_after_us(0), u32::MAX);
        let mut s = Bucket::full(1, 0);
        assert!(s.take(0, 0, 1));
        assert!(!s.take(u64::MAX, 0, 1), "rate 0 never refills");
        assert_eq!(s.strikes(), 1);
        s.clear_strikes();
        assert_eq!(s.strikes(), 0);
    }
}
