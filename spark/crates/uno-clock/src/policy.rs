// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's clock policy: one owner (the cell manager)
//! combines the server's RTC, the gateway's readings and the Roughtime servers' agreement into the
//! offset it publishes on the time page. No I/O, no atomics: the owner keeps one `NodeClock` and
//! tells it what came and when (its monotonic ms); tested on the host.
//!
//! Two rules ([`Rule`]), never worse than the node before Roughtime (10.11):
//!
//! * **The gateway's rule** — while no Roughtime agreement is live (no servers in the image, none
//!   reachable since boot, or the last agreement older than [`FIX_TTL_MS`]): exactly the old one,
//!   [`crate::follow`] — the RTC at boot is shown at once, a gateway reading within [`STEP_MS`]
//!   is followed, a larger step (either way) after [`AGREE_N`] agreeing readings in a row. The
//!   same offsets as `WallFollow` for the same readings (tested side by side).
//! * **Roughtime's rule** — while an agreement is live: the agreement of signed answers
//!   ([`NodeClock::roughtime`]) wins; the gateway is followed only inside the agreed interval,
//!   widened by the drift bound since ([`DRIFT_PPM`]) and [`GW_SLACK_MS`] — never outside, however
//!   many readings agree. The shown time never goes back more than [`BACK_MAX_MS`]: a correction
//!   backwards is slewed (the offset comes down by at most half the time since its last move, at
//!   most [`BACK_MAX_MS`] at once).
//!
//! Corrections by an agreement: forward at once; backward slewed; [`CONFIRM_MS`] or more — only
//! when a second round agrees with it. Such a large step is then taken at once forward, and also
//! backward when the time it corrects was never Roughtime's (an RTC kept in local time, a wrong
//! BIOS): the old rule took that step after ten gateway readings, the servers' two signed rounds
//! are no weaker, and slewing hours back would keep the node wrong for hours. A large step
//! backward against a live agreement is slewed. When nothing answers, the last offset stays; its
//! bound grows by [`DRIFT_PPM`] until [`FIX_TTL_MS`], then the gateway's rule takes over.

use crate::follow::{AGREE_N, STEP_MS};

/// How fast the node's counter may drift from true time, at most: the TSC rate comes from the
/// bootinfo rounded to MHz (non-goals of TSC calibration). 1000 ppm = 1 ms a second.
pub const DRIFT_PPM: u64 = 1_000;
/// While Roughtime's rule holds, the published time goes back at most this far.
pub const BACK_MAX_MS: u64 = 500;
/// A step this large or larger is taken only when a second round agrees with it.
pub const CONFIRM_MS: u64 = 300_000;
/// Two agreements this close (ms of offset) are the same step.
pub const SAME_MS: i64 = 5_000;
/// Slack around the agreed interval within which the gateway is still followed (its own
/// rounding and the ms of the messages).
pub const GW_SLACK_MS: u64 = 250;
/// An agreement holds the gateway to its bound this long (its bound is then ±21.6 s of drift
/// at most); after it, without a new one, the gateway's rule again.
pub const FIX_TTL_MS: u64 = 6 * 3_600_000;

pub const SRC_RTC: u64 = crate::page::SRC_RTC;
pub const SRC_GATEWAY: u64 = crate::page::SRC_GATEWAY;
pub const SRC_ROUGHTIME: u64 = crate::page::SRC_ROUGHTIME;

/// The last agreement: the true offset was in `lo..=hi` at `mono` (ms of the node's counter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fix {
    pub mono: u64,
    pub lo: i64,
    pub hi: i64,
}

/// Which rule the clock runs on now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// No live agreement: the RTC and the gateway, as before Roughtime.
    Gateway,
    /// An agreement younger than [`FIX_TTL_MS`].
    Roughtime,
}

/// What a gateway reading did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gw {
    /// Taken: the first time, drift, or (Roughtime's rule) inside the bound; `step_ms` signed.
    Taken { step_ms: i64 },
    /// The gateway's rule: [`AGREE_N`] agreeing readings made a step the new offset.
    Followed { step_ms: i64 },
    /// The gateway's rule: a step not taken alone (`first` — the first of this episode: say it).
    Refused { step_ms: i64, first: bool },
    /// Roughtime's rule: outside what the servers proved (`first` — say it once an episode).
    Outside { step_ms: i64, first: bool },
}

/// What an agreement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rt {
    /// The node's offset was within the agreed interval: kept.
    Kept,
    /// Moved at once (forward, a confirmed large step, or the node had no time).
    Stepped { step_ms: i64 },
    /// The node is ahead: coming back by slewing, `step_ms` (< 0) to go.
    Slewing { step_ms: i64 },
    /// A step of [`CONFIRM_MS`] or more: taken when the next round agrees.
    Confirm { step_ms: i64 },
}

#[derive(Debug, Clone)]
pub struct NodeClock {
    /// What readers see: `unix_ms - mono_ms` (0 while the node knows no time).
    off: u64,
    src: u64,
    /// A correction backwards under way: the offset to come down to, and when it last moved.
    target: Option<u64>,
    moved_mono: u64,
    fix: Option<Fix>,
    /// A large step waiting for a second round.
    pending: Option<Fix>,
    /// The gateway's rule: a step's candidate offset, readings that agreed, said.
    cand: u64,
    agree: u64,
    said: bool,
    said_outside: bool,
}

fn off_of(mono: u64, unix_ms: u64) -> u64 {
    unix_ms.saturating_sub(mono).max(1)
}

fn mid_of(lo: i64, hi: i64) -> u64 {
    (lo + (hi - lo) / 2).max(1) as u64
}

impl Default for NodeClock {
    fn default() -> Self {
        NodeClock::new()
    }
}

impl NodeClock {
    pub const fn new() -> NodeClock {
        NodeClock { off: 0, src: 0, target: None, moved_mono: 0, fix: None, pending: None, cand: 0, agree: 0, said: false, said_outside: false }
    }

    /// The offset readers see (`None` — no time yet) and where it came from (`page::SRC_*`).
    pub fn published(&self) -> Option<(u64, u64)> {
        (self.off != 0).then_some((self.off, self.src))
    }

    /// The last agreement, live or not.
    pub fn fix(&self) -> Option<Fix> {
        self.fix
    }

    /// The last agreement while it holds the clock ([`FIX_TTL_MS`]).
    fn live(&self, mono: u64) -> Option<Fix> {
        self.fix.filter(|f| mono.saturating_sub(f.mono) <= FIX_TTL_MS)
    }

    pub fn rule(&self, mono: u64) -> Rule {
        if self.live(mono).is_some() { Rule::Roughtime } else { Rule::Gateway }
    }

    /// Where a correction backwards is going (the offset), while it lasts.
    pub fn slewing_to(&self) -> Option<u64> {
        self.target
    }

    /// The error bound now, ms: how far the shown time may be from the true one by the live
    /// agreement and the drift since. `None` — the gateway's rule (no live agreement).
    pub fn bound_ms(&self, mono: u64) -> Option<u64> {
        let f = self.live(mono)?;
        let o = self.off as i64;
        Some((o - f.lo).unsigned_abs().max((f.hi - o).unsigned_abs()) + drift(mono.saturating_sub(f.mono)))
    }

    /// When [`NodeClock::tick`] has work: the next move of a slew.
    pub fn next_tick(&self, mono: u64) -> Option<u64> {
        self.target.map(|_| mono + 100)
    }

    /// A slew moves on. True if what readers see changed.
    pub fn tick(&mut self, mono: u64) -> bool {
        let Some(t) = self.target else { return false };
        let room = (mono.saturating_sub(self.moved_mono) / 2).min(BACK_MAX_MS);
        if room == 0 {
            return false;
        }
        let next = self.off.saturating_sub(room).max(t);
        self.off = next;
        self.moved_mono = mono;
        if next == t {
            self.target = None;
        }
        true
    }

    /// Moves the offset to `to` at once (any slew under way ends).
    fn jump(&mut self, mono: u64, to: u64, src: u64) -> i64 {
        let step = to as i64 - self.off as i64;
        (self.off, self.src, self.target, self.moved_mono) = (to, src, None, mono);
        step
    }

    /// Moves the offset to `to`: forward at once, backwards by slewing. Returns the signed step.
    fn go(&mut self, mono: u64, to: u64, src: u64) -> i64 {
        if to >= self.off {
            return self.jump(mono, to, src);
        }
        let step = to as i64 - self.off as i64;
        self.src = src;
        self.target = Some(to);
        self.tick(mono);
        step
    }

    /// The RTC at boot (Unix ms), shown at once. Taken only if the node has no time yet.
    pub fn rtc(&mut self, mono: u64, unix_ms: u64) -> bool {
        if self.off != 0 {
            return false;
        }
        self.jump(mono, off_of(mono, unix_ms), SRC_RTC);
        true
    }

    /// A reading of the gateway's clock (its policies and grants).
    pub fn gateway(&mut self, mono: u64, unix_ms: u64) -> Gw {
        let og = off_of(mono, unix_ms);
        if let Some(f) = self.live(mono) {
            let d = (drift(mono.saturating_sub(f.mono)) + GW_SLACK_MS) as i64;
            let step = og as i64 - self.off as i64;
            if (og as i64) < f.lo - d || (og as i64) > f.hi + d {
                let first = !self.said_outside;
                self.said_outside = true;
                return Gw::Outside { step_ms: step, first };
            }
            self.said_outside = false;
            // the gateway's finer time, inside what the servers proved; the source stays theirs
            let src = self.src;
            return Gw::Taken { step_ms: self.go(mono, og, src) };
        }
        // The gateway's rule: crate::follow exactly (its steps are steps, either way)
        if self.off == 0 {
            self.jump(mono, og, SRC_GATEWAY);
            return Gw::Taken { step_ms: 0 };
        }
        let step = og as i64 - self.off as i64;
        if step.unsigned_abs() <= STEP_MS {
            (self.cand, self.agree) = (0, 0);
            self.jump(mono, og, SRC_GATEWAY);
            return Gw::Taken { step_ms: step };
        }
        if self.cand != 0 && (og as i64 - self.cand as i64).unsigned_abs() <= STEP_MS {
            self.agree += 1;
        } else {
            (self.cand, self.agree) = (og, 1);
        }
        if self.agree >= AGREE_N {
            (self.cand, self.agree, self.said) = (0, 0, false);
            self.jump(mono, og, SRC_GATEWAY);
            return Gw::Followed { step_ms: step };
        }
        let first = !self.said;
        self.said = true;
        Gw::Refused { step_ms: step, first }
    }

    /// The servers agreed that the true offset is in `lo..=hi` (ms; `uno_roughtime::agree`) as of
    /// `mono`.
    pub fn roughtime(&mut self, mono: u64, lo: i64, hi: i64) -> Rt {
        let fix = Fix { mono, lo, hi };
        let mid = mid_of(lo, hi);
        let cur = self.target.unwrap_or(self.off) as i64;
        let was_live = self.live(mono).is_some();
        self.said_outside = false;
        (self.cand, self.agree, self.said) = (0, 0, false);
        if self.off == 0 {
            self.pending = None;
            self.fix = Some(fix);
            self.jump(mono, mid, SRC_ROUGHTIME);
            return Rt::Stepped { step_ms: 0 };
        }
        if lo <= cur && cur <= hi {
            self.fix = Some(fix);
            self.pending = None;
            self.src = SRC_ROUGHTIME;
            return Rt::Kept;
        }
        let step = mid as i64 - cur;
        if step.unsigned_abs() >= CONFIRM_MS {
            let again = self.pending.is_some_and(|p| (mid_of(p.lo, p.hi) as i64 - mid as i64).abs() <= SAME_MS);
            if !again {
                self.pending = Some(fix);
                return Rt::Confirm { step_ms: step };
            }
            self.pending = None;
            self.fix = Some(fix);
            // confirmed: forward at once; backward at once too when the time it corrects was
            // never the servers' (the old rule's step), slewed against a live agreement
            if step > 0 || !was_live {
                return Rt::Stepped { step_ms: self.jump(mono, mid, SRC_ROUGHTIME) };
            }
            return Rt::Slewing { step_ms: self.go(mono, mid, SRC_ROUGHTIME) };
        }
        self.pending = None;
        self.fix = Some(fix);
        let step = self.go(mono, mid, SRC_ROUGHTIME);
        if self.target.is_some() { Rt::Slewing { step_ms: step } } else { Rt::Stepped { step_ms: step } }
    }
}

fn drift(ms: u64) -> u64 {
    ms * DRIFT_PPM / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::follow::WallFollow;

    const T: u64 = 1_794_450_000_000;
    const HOUR: u64 = 3_600_000;

    /// What readers would see at `mono`.
    fn shown(c: &NodeClock, mono: u64) -> Option<u64> {
        c.published().map(|(o, _)| mono + o)
    }

    struct Rnd(u64);
    impl Rnd {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn without_roughtime_the_rtc_and_then_the_gateway_by_the_old_rule() {
        let mut c = NodeClock::new();
        assert_eq!(c.published(), None);
        assert_eq!(c.rule(0), Rule::Gateway);
        // the RTC is shown at once, as before Roughtime (no hold)
        assert!(c.rtc(1_000, T));
        assert_eq!(c.published(), Some((T - 1_000, SRC_RTC)));
        assert!(!c.rtc(2_000, T + 99_999));
        // drift followed at once, either way
        assert_eq!(c.gateway(2_000, T + 4_000), Gw::Taken { step_ms: 3_000 });
        assert_eq!(shown(&c, 2_000), Some(T + 4_000));
        assert_eq!(c.gateway(2_000, T + 1_000), Gw::Taken { step_ms: -3_000 });
        assert_eq!(shown(&c, 2_000), Some(T + 1_000));
        // an hour: refused alone, said once; ten in a row agreeing: taken
        assert_eq!(c.gateway(3_000, T + 3_602_000), Gw::Refused { step_ms: 3_600_000, first: true });
        for i in 1..AGREE_N - 1 {
            assert!(matches!(c.gateway(3_000 + i, T + 3_602_000 + i), Gw::Refused { first: false, .. }));
        }
        assert_eq!(c.gateway(4_000, T + 3_603_000), Gw::Followed { step_ms: 3_600_000 });
        assert_eq!(c.published().unwrap().1, SRC_GATEWAY);
        assert_eq!(c.bound_ms(4_000), None);
        assert_eq!(c.rule(4_000), Rule::Gateway);
        // no RTC: the gateway's first reading is the time
        let mut c = NodeClock::new();
        assert_eq!(c.gateway(500, T), Gw::Taken { step_ms: 0 });
        assert_eq!(c.published(), Some((T - 500, SRC_GATEWAY)));
    }

    /// No Roughtime at all from boot: the same offsets as the old `WallFollow` for the same RTC
    /// and gateway readings, reading after reading (random gateways: drift, restarts with a wrong
    /// clock, corrections either way).
    #[test]
    fn with_no_roughtime_from_boot_the_time_is_the_old_rules_exactly() {
        let mut r = Rnd(0x9e37_79b9_7f4a_7c15);
        for run in 0..300 {
            let (mut c, w) = (NodeClock::new(), WallFollow::new());
            let mut mono = 1 + r.next() % 5_000;
            if run % 3 != 0 {
                // an RTC: right, minutes off, or hours off (local time)
                let rtc = T + [0, 120_000, 3 * HOUR, 0][run % 4] - [0, 0, 0, 7_200_000][run % 4];
                c.rtc(mono, rtc);
                w.learn(mono, rtc);
            }
            let mut gw_off = T as i64;
            for _ in 0..1_000 {
                mono += 1 + r.next() % 6_000;
                match r.next() % 10 {
                    0 => gw_off += (r.next() % 7_200_000) as i64 - 3_600_000, // a restart with a wrong clock
                    1 => gw_off = T as i64,                                     // corrected
                    _ => gw_off += (r.next() % 400) as i64 - 200,               // drift
                }
                let unix = (mono as i64 + gw_off) as u64;
                let (g, l) = (c.gateway(mono, unix), w.learn(mono, unix));
                use crate::follow::Learned;
                let same = matches!(
                    (g, l),
                    (Gw::Taken { .. }, Learned::First | Learned::Drift) | (Gw::Followed { .. }, Learned::Followed { .. }) | (Gw::Refused { .. }, Learned::Refused { .. })
                );
                assert!(same, "run {run} at {mono}: {g:?} vs {l:?}");
                if let (Gw::Refused { step_ms: a, first: fa }, Learned::Refused { step_ms: b, first: fb }) = (g, l) {
                    assert_eq!((a, fa), (b, fb));
                }
                assert_eq!(c.published().map(|(o, _)| o), Some(w.offset_ms()), "run {run} at {mono}");
                c.tick(mono);
                assert_eq!(c.slewing_to(), None);
                assert_eq!(c.rule(mono), Rule::Gateway);
            }
        }
    }

    #[test]
    fn an_rtc_hours_ahead_is_shown_and_corrected_by_two_rounds_as_the_old_rule_would() {
        // an RTC kept in local time, three hours ahead: shown at boot (as before), the servers
        // say three hours back; a second round 30 s later confirms, and the step is taken at once
        // (the old rule took it after ten gateway readings, ~50 s)
        let mut c = NodeClock::new();
        c.rtc(500, T + 3 * HOUR);
        assert_eq!(c.published(), Some((T + 3 * HOUR - 500, SRC_RTC)));
        let r = c.roughtime(2_000, (T - 1_000 - 2_000) as i64, (T + 1_000 - 2_000) as i64);
        assert!(matches!(r, Rt::Confirm { step_ms } if step_ms < -(3 * HOUR as i64) + 1_000), "{r:?}");
        assert_eq!(c.rule(2_000), Rule::Gateway);
        let r = c.roughtime(32_000, (T - 1_000 - 2_000) as i64, (T + 1_000 - 2_000) as i64);
        assert!(matches!(r, Rt::Stepped { .. }), "{r:?}");
        assert_eq!(c.published(), Some((T - 2_000, SRC_ROUGHTIME)));
        assert_eq!(c.slewing_to(), None);
        assert_eq!(c.rule(32_000), Rule::Roughtime);
    }

    #[test]
    fn behind_the_servers_the_node_steps_forward_and_a_large_step_needs_a_second_round() {
        let mut c = NodeClock::new();
        c.rtc(0, T);
        // 40 s behind (a day of drift): at once
        assert_eq!(c.roughtime(1_000, (T + 39_000) as i64, (T + 41_000) as i64), Rt::Stepped { step_ms: 40_000 });
        assert_eq!(shown(&c, 1_000), Some(T + 41_000));
        // a year behind (an RTC reset to its epoch): only when the next round says the same
        let mut c = NodeClock::new();
        c.rtc(0, T - 365 * 86_400_000);
        assert!(matches!(c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000), Rt::Confirm { .. }));
        assert_eq!(shown(&c, 1_000), Some(T - 365 * 86_400_000 + 1_000));
        // a second round elsewhere: still waiting, now for that one
        assert!(matches!(c.roughtime(31_000, T as i64 + 86_400_000, T as i64 + 86_402_000), Rt::Confirm { .. }));
        assert!(matches!(c.roughtime(61_000, T as i64 + 86_400_000, T as i64 + 86_402_000), Rt::Stepped { .. }));
        assert_eq!(c.published().unwrap(), (T + 86_401_000, SRC_ROUGHTIME));
        // the node knew no time at all: the first agreement is the time
        let mut c = NodeClock::new();
        assert_eq!(c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000), Rt::Stepped { step_ms: 0 });
        assert_eq!(c.published(), Some((T, SRC_ROUGHTIME)));
    }

    #[test]
    fn ahead_of_the_servers_the_node_slews_back_and_never_shows_time_more_than_half_a_second_back() {
        let mut c = NodeClock::new();
        c.rtc(0, T + 60_000);
        let mut max = shown(&c, 0).unwrap();
        let r = c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000);
        assert!(matches!(r, Rt::Slewing { step_ms: -60_000 }), "{r:?}");
        let mut mono = 1_000;
        while c.slewing_to().is_some() {
            mono += 100;
            c.tick(mono);
            let s = shown(&c, mono).unwrap();
            assert!(s + BACK_MAX_MS >= max, "at {mono}: {s} vs {max}");
            max = max.max(s);
            assert!(mono < 200_000);
        }
        // 60 s at half speed: 2 minutes, and the offset is where the servers put it
        assert!((118_000..=122_000).contains(&(mono - 1_000)), "{mono}");
        assert_eq!(c.published().unwrap(), (T, SRC_ROUGHTIME));
    }

    /// While an agreement is live (rounds keep coming), whatever else comes: never back more than
    /// half a second.
    #[test]
    fn under_roughtime_the_shown_time_never_goes_back_more_than_half_a_second() {
        let mut r = Rnd(0x1234_5678_9abc_def0);
        for run in 0..200 {
            let mut c = NodeClock::new();
            let mut mono = 0u64;
            c.rtc(0, T + r.next() % 120_000);
            c.roughtime(0, T as i64 - 1_000, T as i64 + 1_000);
            let mut max = shown(&c, 0).unwrap();
            for _ in 0..2_000 {
                mono += 1 + r.next() % 3_000;
                let true_off = T as i64 + (r.next() % 20_000) as i64 - 10_000;
                match r.next() % 4 {
                    0 => {
                        c.gateway(mono, (mono as i64 + true_off + (r.next() % 120_000) as i64 - 60_000) as u64);
                    }
                    1 => {
                        let w = 1_000 + (r.next() % 3_000) as i64;
                        let far = if r.next() % 50 == 0 { -((r.next() % (2 * HOUR)) as i64) } else { 0 };
                        c.roughtime(mono, true_off + far - w, true_off + far + w);
                    }
                    _ => {
                        c.tick(mono);
                    }
                }
                assert_eq!(c.rule(mono), Rule::Roughtime);
                let s = shown(&c, mono).unwrap();
                assert!(s + BACK_MAX_MS >= max, "run {run} at {mono}: {s} after {max}");
                max = max.max(s);
            }
        }
    }

    #[test]
    fn after_the_servers_agree_the_gateway_is_followed_only_inside_their_bound() {
        let mut c = NodeClock::new();
        c.rtc(0, T);
        assert_eq!(c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000), Rt::Kept);
        assert_eq!(c.bound_ms(1_000), Some(1_000));
        // the gateway 400 ms ahead: inside, followed (finer than the servers' second)
        assert_eq!(c.gateway(2_000, T + 2_400), Gw::Taken { step_ms: 400 });
        assert_eq!(c.published(), Some((T + 400, SRC_ROUGHTIME)));
        // the bound grows with the time since the agreement (1 ms a second): an hour later the
        // gateway may be 3.6 s off
        assert_eq!(c.bound_ms(1_000 + HOUR), Some(1_400 + 3_600));
        assert!(matches!(c.gateway(1_000 + HOUR, T + 1_000 + HOUR + 4_500), Gw::Taken { .. }));
        assert!(matches!(c.gateway(1_000 + HOUR, T + 1_000 + HOUR + 5_000), Gw::Outside { .. }));
        // the gateway behind, inside: slewed back like any other backwards move
        assert!(matches!(c.gateway(2_000 + HOUR, T + 2_000 + HOUR - 800), Gw::Taken { step_ms } if step_ms < 0));
        assert!(c.slewing_to().is_some() || c.published().unwrap().0 == T - 800);
    }

    /// Roughtime and the gateway disagreeing by minutes: the servers' time stands, the gateway's
    /// readings are refused however many agree, as long as rounds keep agreeing.
    #[test]
    fn roughtime_and_the_gateway_minutes_apart_the_servers_win() {
        for gw_by in [180_000i64, -180_000, 20 * 60_000] {
            let mut c = NodeClock::new();
            c.rtc(0, T);
            assert_eq!(c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000), Rt::Kept);
            let mut mono = 1_000u64;
            let mut outside = 0;
            for i in 0..2_000u64 {
                mono += 5_000; // a grant every 5 s
                if i % 120 == 0 {
                    c.roughtime(mono, T as i64 - 1_000, T as i64 + 1_000); // a round every 10 min
                }
                match c.gateway(mono, (mono as i64 + T as i64 + gw_by) as u64) {
                    Gw::Outside { first, .. } => {
                        assert_eq!(first, outside == 0 || i % 120 == 0, "said once an episode (a round starts one)");
                        outside += 1;
                    }
                    g => panic!("{gw_by}: the gateway taken: {g:?}"),
                }
                assert_eq!(c.published().unwrap(), (T, SRC_ROUGHTIME));
            }
            assert_eq!(outside, 2_000);
        }
        // the gateway's time minutes off before any agreement (taken by the old rule): the first
        // agreement corrects it — 3 min back is slewed (6 min), 20 min back waits for a second round
        let mut c = NodeClock::new();
        c.gateway(0, T + 180_000);
        assert!(matches!(c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000), Rt::Slewing { step_ms: -180_000 }));
        let mut c = NodeClock::new();
        c.gateway(0, T + 20 * 60_000);
        assert!(matches!(c.roughtime(1_000, T as i64 - 1_000, T as i64 + 1_000), Rt::Confirm { .. }));
    }

    /// Roughtime lost after an agreement: the last offset stays and its bound grows; the gateway
    /// is held to that bound for FIX_TTL_MS, then its old rule runs again — drift followed, a step
    /// after AGREE_N agreeing readings — and a later agreement takes over again.
    #[test]
    fn roughtime_lost_after_agreement_falls_back_to_the_gateways_rule() {
        let mut c = NodeClock::new();
        c.rtc(0, T);
        c.roughtime(0, T as i64 - 1_000, T as i64 + 1_000);
        let day = 86_400_000;
        // nothing more answers: the time stays, the bound grows
        assert_eq!(c.published().unwrap(), (T, SRC_ROUGHTIME));
        assert_eq!(c.bound_ms(HOUR), Some(1_000 + 3_600));
        assert_eq!(c.next_tick(HOUR), None);
        // within FIX_TTL_MS a gateway a minute off is refused, drift inside the bound followed
        assert!(matches!(c.gateway(2 * HOUR, 2 * HOUR + T + 60_000), Gw::Outside { first: true, .. }));
        assert!(matches!(c.gateway(2 * HOUR, 2 * HOUR + T + 3_000), Gw::Taken { step_ms: 3_000 }));
        assert_eq!(c.rule(FIX_TTL_MS), Rule::Roughtime);
        // past it: the gateway's rule, no bound claimed
        let m = FIX_TTL_MS + 1;
        assert_eq!(c.rule(m), Rule::Gateway);
        assert_eq!(c.bound_ms(m), None);
        assert_eq!(c.gateway(m, m + T + 5_000), Gw::Taken { step_ms: 2_000 });
        assert_eq!(c.published().unwrap(), (T + 5_000, SRC_GATEWAY));
        // a gateway a minute off: refused alone, taken after AGREE_N agreeing readings (the old rule)
        for i in 0..AGREE_N - 1 {
            assert!(matches!(c.gateway(m + i, m + i + T + 65_000), Gw::Refused { first, .. } if first == (i == 0)));
        }
        assert_eq!(c.gateway(m + 10, m + 10 + T + 65_000), Gw::Followed { step_ms: 60_000 });
        assert_eq!(c.published().unwrap(), (T + 65_000, SRC_GATEWAY));
        // days on the gateway's rule, then the servers again: their rule; 1 min back is slewed
        let later = 3 * day;
        assert_eq!(c.gateway(later, later + T + 66_000), Gw::Taken { step_ms: 1_000 });
        assert!(matches!(c.roughtime(later, T as i64 - 1_000, T as i64 + 1_000), Rt::Slewing { step_ms: -66_000 }));
        assert_eq!(c.rule(later), Rule::Roughtime);
    }
}
