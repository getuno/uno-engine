// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Limits of the front itself, on top of the tariff's (which the gateway enforces per call and
//! per account: CPU, wall, memory, concurrency, monthly calls): requests a second per account
//! (the tariff's `rps`, a token bucket), an optional ceiling of requests a minute per account,
//! invocations at once for the whole node, builds at once.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Fixed one-minute windows per key.
#[derive(Default)]
pub struct PerMinute {
    windows: Mutex<HashMap<u64, (Instant, u32)>>,
}

impl PerMinute {
    /// Count one; `Err(seconds to wait)` when `limit` is used up in this minute.
    pub fn take(&self, key: u64, limit: u32) -> Result<(), u64> {
        let now = Instant::now();
        let mut w = self.windows.lock().unwrap();
        if w.len() > 100_000 {
            w.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(60));
        }
        let e = w.entry(key).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(60) {
            *e = (now, 0);
        }
        if e.1 >= limit {
            return Err(60u64.saturating_sub(now.duration_since(e.0).as_secs()).max(1));
        }
        e.1 += 1;
        Ok(())
    }
}

/// The burst a token bucket allows: twice the rate a second (the tariff scale, `spark_gw::plan`).
pub const BURST: u32 = 2;

/// Token buckets per key: `rate` requests a second, at most `BURST × rate` at once. A key not
/// seen before starts full; one idle for `BURST` seconds is full again, whatever the rate, so
/// such keys are dropped when the table grows.
#[derive(Default)]
pub struct Buckets {
    buckets: Mutex<HashMap<u64, (Instant, f64)>>,
}

impl Buckets {
    /// Take one; `Err(seconds to wait)` (at least 1, for `Retry-After`) when the bucket is empty.
    /// `rate` may change between calls (the plan changed): the bucket is cut to the new size.
    pub fn take(&self, key: u64, rate: u32) -> Result<(), u64> {
        self.take_at(key, rate, Instant::now())
    }

    fn take_at(&self, key: u64, rate: u32, now: Instant) -> Result<(), u64> {
        let rate = rate.max(1) as f64;
        let cap = rate * BURST as f64;
        let mut b = self.buckets.lock().unwrap();
        if b.len() > 100_000 {
            b.retain(|_, (t, _)| now.saturating_duration_since(*t) < Duration::from_secs(BURST as u64));
        }
        let e = b.entry(key).or_insert((now, cap));
        let refill = now.saturating_duration_since(e.0).as_secs_f64() * rate;
        e.0 = now;
        e.1 = (e.1 + refill).min(cap);
        if e.1 < 1.0 {
            return Err((((1.0 - e.1) / rate).ceil() as u64).max(1));
        }
        e.1 -= 1.0;
        Ok(())
    }
}

/// A counting semaphore with a bounded wait.
pub struct Slots {
    max: usize,
    used: Mutex<usize>,
    freed: Condvar,
}

pub struct Slot {
    slots: Arc<Slots>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        *self.slots.used.lock().unwrap() -= 1;
        self.slots.freed.notify_one();
    }
}

impl Slots {
    pub fn new(max: usize) -> Arc<Slots> {
        Arc::new(Slots { max, used: Mutex::new(0), freed: Condvar::new() })
    }

    /// A slot, waiting up to `wait` for one.
    pub fn take(self: &Arc<Self>, wait: Duration) -> Option<Slot> {
        let deadline = Instant::now() + wait;
        let mut used = self.used.lock().unwrap();
        while *used >= self.max {
            let left = deadline.checked_duration_since(Instant::now())?;
            used = self.freed.wait_timeout(used, left).unwrap().0;
        }
        *used += 1;
        Some(Slot { slots: self.clone() })
    }

    pub fn in_use(&self) -> usize {
        *self.used.lock().unwrap()
    }

    /// Wait until nothing is in use, up to `wait`. True if it got there.
    pub fn wait_idle(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut used = self.used.lock().unwrap();
        while *used > 0 {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else { return false };
            used = self.freed.wait_timeout(used, left.min(Duration::from_millis(50))).unwrap().0;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh account may send `2 × rps` at once, then gets `Err(1)` (Retry-After 1 s) until
    /// the bucket refills at `rps` a second; never more than the burst after a long pause.
    #[test]
    fn bucket_burst_refill_and_refusal() {
        let b = Buckets::default();
        let t0 = Instant::now();
        for i in 0..10 {
            assert!(b.take_at(1, 5, t0).is_ok(), "burst: request {i} of 2 x 5");
        }
        assert_eq!(b.take_at(1, 5, t0), Err(1), "the 11th at once is refused, retry in a second");
        assert!(b.take_at(2, 5, t0).is_ok(), "accounts are separate");
        // 200 ms at 5 a second: one more request.
        assert!(b.take_at(1, 5, t0 + Duration::from_millis(200)).is_ok());
        assert!(b.take_at(1, 5, t0 + Duration::from_millis(200)).is_err());
        // A steady 5 a second goes through for as long as it lasts.
        for i in 1..=50u64 {
            assert!(b.take_at(1, 5, t0 + Duration::from_millis(200 + 200 * i)).is_ok(), "steady request {i}");
        }
        // After a long pause: the burst again, not more.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..10 {
            assert!(b.take_at(1, 5, later).is_ok());
        }
        assert!(b.take_at(1, 5, later).is_err());
        // A slow rate: Retry-After covers the time to the next token.
        let s = Buckets::default();
        assert!(s.take_at(9, 1, t0).is_ok() && s.take_at(9, 1, t0).is_ok());
        assert_eq!(s.take_at(9, 1, t0), Err(1));
    }

    /// The plan changes under a full bucket: it is cut to the new burst at once, and grows to the
    /// new one only by refilling.
    #[test]
    fn bucket_follows_a_plan_change() {
        let b = Buckets::default();
        let t0 = Instant::now();
        assert!(b.take_at(1, 300, t0).is_ok()); // Max: 599 left
        for _ in 0..10 {
            assert!(b.take_at(1, 5, t0).is_ok(), "down to Free: its burst of 10");
        }
        assert!(b.take_at(1, 5, t0).is_err());
        let t1 = t0 + Duration::from_secs(1);
        let ok = (0..1000).take_while(|_| b.take_at(1, 300, t1).is_ok()).count();
        assert_eq!(ok, 300, "up to Max: a second refills 300, the burst of 600 needs two");
    }

    #[test]
    fn per_minute_and_slots() {
        let p = PerMinute::default();
        assert!(p.take(1, 2).is_ok() && p.take(1, 2).is_ok());
        assert!(matches!(p.take(1, 2), Err(s) if (1..=60).contains(&s)));
        assert!(p.take(2, 2).is_ok(), "accounts are separate");

        let s = Slots::new(2);
        let a = s.take(Duration::ZERO).unwrap();
        let _b = s.take(Duration::ZERO).unwrap();
        let t = Instant::now();
        assert!(s.take(Duration::from_millis(50)).is_none());
        assert!(t.elapsed() >= Duration::from_millis(45));
        let s2 = s.clone();
        let h = std::thread::spawn(move || s2.take(Duration::from_secs(5)).is_some());
        std::thread::sleep(Duration::from_millis(30));
        drop(a);
        assert!(h.join().unwrap(), "a waiter gets the freed slot");
        assert_eq!(s.in_use(), 1);
    }
}
