//! UNO: Reno as RFC 5681 has it, with the NewReno recovery of RFC 6582 in the socket (one
//! segment per hole, `on_recovered` when it ends). smoltcp's own was not: it grew by one MSS on
//! every ACK in congestion avoidance (≈ doubling each round trip, as in slow start), only halved
//! on a timeout, and its `rwnd` only ever grew.
//!
//! - initial window 10 segments (RFC 6928);
//! - slow start (`cwnd < ssthresh`): `cwnd += acked`;
//! - congestion avoidance: `cwnd += mss * acked / cwnd` (≈ one segment a round trip);
//! - three duplicate ACKs: `ssthresh = max(in_flight / 2, 2 mss)`, `cwnd = ssthresh`, no growth
//!   until the recovery is over;
//! - a timeout: `ssthresh = max(in_flight / 2, 2 mss)`, `cwnd = 1 mss` (slow start again);
//! - the window grows no further than the peer's current window (it may still be above it, if
//!   the peer's shrank: the peer's window bounds what is sent anyway).

use crate::{socket::tcp::RttEstimator, time::Instant};

use super::Controller;

/// RFC 6928
const INITIAL_SEGMENTS: usize = 10;
/// RFC 9293's default MSS, until the peer's is known
const DEFAULT_MSS: usize = 536;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Reno {
    cwnd: usize,
    ssthresh: usize,
    mss: usize,
    rwnd: usize,
    recovering: bool,
    /// nothing acknowledged yet: the MSS sets the initial window
    fresh: bool,
}

impl Reno {
    pub fn new() -> Self {
        Reno {
            cwnd: INITIAL_SEGMENTS * DEFAULT_MSS,
            ssthresh: usize::MAX,
            mss: DEFAULT_MSS,
            rwnd: usize::MAX,
            recovering: false,
            fresh: true,
        }
    }

    fn floor(&self) -> usize {
        2 * self.mss
    }
}

impl Controller for Reno {
    fn window(&self) -> usize {
        self.cwnd
    }

    fn on_ack(&mut self, _now: Instant, len: usize, _rtt: &RttEstimator) {
        if len == 0 {
            return;
        }
        self.fresh = false;
        if self.recovering {
            return;
        }
        let grow = if self.cwnd < self.ssthresh {
            len
        } else {
            (self.mss * len / self.cwnd.max(1)).max(1)
        };
        // no further than the peer's window lets anything go
        self.cwnd = self.cwnd.saturating_add(grow).min(self.cwnd.max(self.rwnd));
    }

    fn on_loss(&mut self, _now: Instant, in_flight: usize, fast: bool) {
        self.fresh = false;
        self.ssthresh = (in_flight / 2).max(self.floor());
        if fast {
            self.cwnd = self.ssthresh;
            self.recovering = true;
        } else {
            self.cwnd = self.mss;
            self.recovering = false;
        }
    }

    fn on_recovered(&mut self, _now: Instant) {
        self.recovering = false;
        self.cwnd = self.ssthresh;
    }

    fn set_mss(&mut self, mss: usize) {
        self.mss = mss.max(1);
        if self.fresh {
            self.cwnd = INITIAL_SEGMENTS * self.mss;
        }
    }

    fn set_remote_window(&mut self, remote_window: usize) {
        self.rwnd = remote_window;
    }

    fn reset(&mut self) {
        *self = Reno::new();
    }
}

#[cfg(test)]
mod test {
    use crate::time::Instant;

    use super::*;

    const MSS: usize = 1460;

    fn reno() -> Reno {
        let mut r = Reno::new();
        r.set_mss(MSS);
        r.set_remote_window(4 << 20);
        r
    }

    #[test]
    fn reno_slow_start_then_avoidance() {
        let (now, rtt) = (Instant::from_millis(0), RttEstimator::default());
        let mut r = reno();
        assert_eq!(r.window(), 10 * MSS, "initial window");
        // slow start: the window doubles a round trip (an ACK per segment)
        for _ in 0..10 {
            r.on_ack(now, MSS, &rtt);
        }
        assert_eq!(r.window(), 20 * MSS);
        // a loss by three duplicate ACKs halves what was in flight; no growth while recovering
        r.on_loss(now, 20 * MSS, true);
        assert_eq!(r.window(), 10 * MSS);
        r.on_ack(now, MSS, &rtt);
        assert_eq!(r.window(), 10 * MSS);
        r.on_recovered(now);
        // congestion avoidance: ≈ one segment a round trip
        for _ in 0..10 {
            r.on_ack(now, MSS, &rtt);
        }
        assert!(r.window() > 10 * MSS && r.window() <= 11 * MSS + 10, "{}", r.window());
    }

    #[test]
    fn reno_timeout_starts_from_one_segment() {
        let (now, rtt) = (Instant::from_millis(0), RttEstimator::default());
        let mut r = reno();
        r.on_loss(now, 40 * MSS, false);
        assert_eq!((r.window(), r.ssthresh), (MSS, 20 * MSS));
        r.on_ack(now, MSS, &rtt);
        assert_eq!(r.window(), 2 * MSS, "slow start again");
        // never below two segments of threshold
        r.on_loss(now, MSS, false);
        assert_eq!(r.ssthresh, 2 * MSS);
    }

    #[test]
    fn reno_grows_no_further_than_the_peers_window() {
        let (now, rtt) = (Instant::from_millis(0), RttEstimator::default());
        let mut r = reno();
        r.set_remote_window(64 << 10);
        for _ in 0..1000 {
            r.on_ack(now, MSS, &rtt);
        }
        assert_eq!(r.window(), 64 << 10);
        // a smaller window from the peer now: no growth, no cut either
        r.set_remote_window(16 << 10);
        r.on_ack(now, MSS, &rtt);
        assert_eq!(r.window(), 64 << 10);
        r.reset();
        assert_eq!(r.window(), 10 * DEFAULT_MSS);
    }
}
