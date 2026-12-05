// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node speaks first (docs/CONTROL_CHANNEL.md §2.2), and how long an account's calls last
//! without a gateway (§9).
//!
//! A gateway used to ask a node what its entry had served (`EdgeUsage` → `EdgeUsageReply`): the
//! node handed its counts over with the answer and started from zero, so an answer lost with its
//! link was calls nobody was billed for. Now a node whose gateway asks for it
//! ([`crate::Frame::SyncBegin`] with `reports`) says it by itself, one numbered report at a time:
//!
//! * [`Ledger`] — the node's side. A report is kept until the gateway acknowledges its number
//!   and is said again, the same, on the next session; nothing new is said meanwhile (what the
//!   entry serves keeps adding up in the node's counters, which do not grow with time).
//! * [`Seen`] — the gateway's side. A number it has counted is acknowledged again and not counted
//!   again.
//!
//! and
//!
//! * [`Lease`] — the batch of calls a gateway grants an account lasts seconds under load. With a
//!   node policy ([`crate::Frame::NodePolicy`]) of `debt_s` seconds the node renews the last batch
//!   by itself while its gateway's grant is late, for at most that long; then the account gets
//!   503 until a grant comes. Without the policy (0, the default) nothing is renewed: 429 when the
//!   batch is used up, as before.
//!
//! The counters, the grants and the clock are the caller's (the cell manager); the rules are here
//! so that their tests run on the host, like [`crate::sync`].
use crate::{Frame, NodeKvUse, NodeLog, NodeUse};
use alloc::vec::Vec;

/// A node says what its entry served about this often, ms (a gateway asked as often: its sync),
/// and a gateway renews an account's grant as often.
pub const PERIOD_MS: u64 = 5_000;
/// A gateway's grant is late when it is not here this long after the one before, ms: a period
/// and a half. A node renews nothing by itself before that — a gateway that is there grants
/// every period, and the two must not add up.
pub const LATE_MS: u64 = PERIOD_MS + PERIOD_MS / 2;
/// The longest a node policy may let an account run without a gateway's grant, s.
pub const DEBT_MAX_S: u32 = 3600;

/// A policy's `debt_s` as the node keeps it: ms, at most [`DEBT_MAX_S`].
pub fn debt_ms(debt_s: u32) -> u64 {
    u64::from(debt_s.min(DEBT_MAX_S)) * 1000
}

/// One [`crate::Frame::NodeUsage`] as the node keeps it until it is acknowledged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub seq: u64,
    pub items: Vec<NodeUse>,
    pub kv: Vec<NodeKvUse>,
    pub logs: Vec<NodeLog>,
    pub logs_dropped: u64,
}

impl Report {
    pub fn frame(&self) -> Frame {
        Frame::NodeUsage { seq: self.seq, items: self.items.clone(), kv: self.kv.clone(), logs: self.logs.clone(), logs_dropped: self.logs_dropped }
    }

    /// The answer to [`Frame::NodeUsageAsk`] that is this report, of boot `boot_id`.
    pub fn reply(&self, boot_id: u64) -> Frame {
        Frame::NodeUsageReply { boot_id, seq: self.seq, items: self.items.clone(), kv: self.kv.clone(), logs: self.logs.clone(), logs_dropped: self.logs_dropped }
    }
}

/// Counters of a node's reports, for its stats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Reports made, said again on a later session, acknowledged, and given to a gateway that
    /// asked instead ([`Ledger::take_back`]).
    pub made: u64,
    pub again: u64,
    pub acked: u64,
    pub taken_back: u64,
}

/// What a node does about its report now ([`Ledger::due`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    /// Nothing: no gateway reads reports, or one is on its way, or it is not time.
    Nothing,
    /// The report that was not acknowledged: say it again ([`Ledger::again`]).
    Again,
    /// Gather what the entry served and make a report of it ([`Ledger::fresh`]).
    Fresh,
}

/// The node's side: one report at a time, kept until acknowledged.
#[derive(Default)]
pub struct Ledger {
    /// The number of the last report made.
    seq: u64,
    pending: Option<Report>,
    /// The pending report was said in this session.
    said: bool,
    /// This session's gateway reads reports.
    on: bool,
    /// When a report was last said or found empty.
    at_ms: u64,
    pub stats: Stats,
}

impl Ledger {
    pub const fn new() -> Ledger {
        Ledger { seq: 0, pending: None, said: false, on: false, at_ms: 0, stats: Stats { made: 0, again: 0, acked: 0, taken_back: 0 } }
    }

    /// A session began, or the link went down: nothing is said until a gateway asks for reports
    /// ([`Ledger::open`]); what was said and not acknowledged will be said again.
    pub fn session(&mut self) {
        self.on = false;
        self.said = false;
    }

    /// This session's gateway reads reports (`SyncBegin { reports: true }`).
    pub fn open(&mut self) {
        self.on = true;
        self.said = false;
    }

    /// Does this session's gateway read reports?
    pub fn is_on(&self) -> bool {
        self.on
    }

    /// Is a report waiting for its acknowledgement?
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn due(&self, now_ms: u64) -> Due {
        match (&self.pending, self.on) {
            (_, false) => Due::Nothing,
            (Some(_), true) if !self.said => Due::Again,
            (Some(_), true) => Due::Nothing,
            (None, true) if now_ms.saturating_sub(self.at_ms) >= PERIOD_MS || self.at_ms > now_ms => Due::Fresh,
            (None, true) => Due::Nothing,
        }
    }

    /// The report to say again on this session, once.
    pub fn again(&mut self, now_ms: u64) -> Option<&Report> {
        if !self.on || self.said {
            return None;
        }
        let r = self.pending.as_ref()?;
        self.said = true;
        self.at_ms = now_ms;
        self.stats.again += 1;
        Some(r)
    }

    /// What was gathered becomes the next report, to be said now. `None`: there is nothing to
    /// say (nothing was gathered) or it may not be said (the caller gathered without [`Due::Fresh`]
    /// — then what it gathered is in the report all the same and goes when its turn comes).
    pub fn fresh(&mut self, now_ms: u64, items: Vec<NodeUse>, kv: Vec<NodeKvUse>, logs: Vec<NodeLog>, logs_dropped: u64) -> Option<&Report> {
        self.at_ms = now_ms;
        if items.is_empty() && kv.is_empty() && logs.is_empty() && logs_dropped == 0 {
            return None;
        }
        match &mut self.pending {
            // Not by the rules, and nothing may be lost for it: it joins what waits.
            Some(p) => {
                p.items.extend(items);
                p.kv.extend(kv);
                p.logs.extend(logs);
                p.logs_dropped = p.logs_dropped.saturating_add(logs_dropped);
                None
            }
            None => {
                self.seq += 1;
                self.stats.made += 1;
                self.said = self.on;
                self.pending = Some(Report { seq: self.seq, items, kv, logs, logs_dropped });
                self.pending.as_ref().filter(|_| self.on)
            }
        }
    }

    /// The gateway counted report `seq`. `true`: it was the one that waited; the next may be made.
    pub fn ack(&mut self, seq: u64) -> bool {
        if self.pending.as_ref().is_some_and(|p| p.seq == seq) {
            self.pending = None;
            self.stats.acked += 1;
            return true;
        }
        false
    }

    /// A gateway that does not read reports asks for one ([`Frame::NodeUsageAsk`], review 11.11
    /// LOW-8): the report that waits for its acknowledgement goes again, the same — what was
    /// served since stays in the caller's counters for the next one. With none waiting the
    /// caller gathers what was served first and makes it the next report ([`Ledger::fresh`]).
    /// `None`: nothing to say.
    pub fn waiting(&self) -> Option<&Report> {
        self.pending.as_ref()
    }

    /// A gateway asks instead of reading reports (`EdgeUsage`, a gateway from before them): the
    /// report that waits goes with the answer to that — the caller puts its rows back into its
    /// counters. Its number is not used again.
    pub fn take_back(&mut self) -> Option<Report> {
        let r = self.pending.take()?;
        self.said = false;
        self.stats.taken_back += 1;
        Some(r)
    }
}

/// The gateway's side: the last report it counted of the node's current boot. A node that
/// restarted numbers from 1 again under another `boot_id`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    any: bool,
    boot_id: u64,
    seq: u64,
}

impl Seen {
    pub const fn new() -> Seen {
        Seen { any: false, boot_id: 0, seq: 0 }
    }

    /// What a gateway that ran before counted last of this node (kept in a file between its
    /// runs): report `seq` of boot `boot_id` and those before it are acknowledged, not counted.
    pub const fn remembered(boot_id: u64, seq: u64) -> Seen {
        Seen { any: true, boot_id, seq }
    }

    /// A report `seq` of boot `boot_id` came. `true`: count it. `false`: it was counted already —
    /// acknowledge it again and count nothing.
    pub fn fresh(&mut self, boot_id: u64, seq: u64) -> bool {
        if self.any && self.boot_id == boot_id && seq <= self.seq {
            return false;
        }
        *self = Seen { any: true, boot_id, seq };
        true
    }
}

/// One account's batch of calls at the node: when its gateway last granted one and how large,
/// and when the node last renewed it by itself. The calls left of it are the caller's counter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lease {
    batch: u64,
    real_ms: u64,
    renewed_ms: u64,
}

impl Lease {
    pub const fn new() -> Lease {
        Lease { batch: 0, real_ms: 0, renewed_ms: 0 }
    }

    /// The gateway granted `calls` (the caller sets its calls left to that).
    pub fn granted(&mut self, calls: u64, now_ms: u64) {
        *self = Lease { batch: calls, real_ms: now_ms, renewed_ms: now_ms };
    }

    /// Called often. `Some(calls)`: the gateway's grant is late and the policy lets the node renew
    /// the batch — the caller sets its calls left to `calls` (set, not added, as a grant does).
    /// At most once a [`PERIOD_MS`], not before the grant is [`LATE_MS`] old and not after it is
    /// `debt_ms` old. A last grant of no calls (the account's month is used up) renews nothing.
    pub fn renew(&mut self, now_ms: u64, debt_ms: u64) -> Option<u64> {
        let late = now_ms.saturating_sub(self.real_ms);
        if debt_ms == 0 || self.batch == 0 || late < LATE_MS || late > debt_ms || now_ms.saturating_sub(self.renewed_ms) < PERIOD_MS {
            return None;
        }
        self.renewed_ms = now_ms;
        Some(self.batch)
    }

    /// The policy's term is over: the gateway granted this account calls once and has not for
    /// longer than `debt_ms`. Its requests are refused 503 (it is the platform that is not
    /// there, not the account's limit) until a grant comes. Never without a policy.
    pub fn overdue(&self, now_ms: u64, debt_ms: u64) -> bool {
        debt_ms > 0 && self.batch > 0 && now_ms.saturating_sub(self.real_ms) > debt_ms
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::EdgeUse;
    use alloc::vec;

    fn row(calls: u64) -> Vec<NodeUse> {
        vec![NodeUse { tenant: 42, app: b"shop".to_vec(), used: EdgeUse { deploy: 3, calls, ok: calls, ..Default::default() } }]
    }

    #[test]
    fn a_report_waits_for_its_acknowledgement_and_is_said_again_on_the_next_session() {
        let mut l = Ledger::new();
        // nobody asked for reports: nothing is due, whatever the time
        assert_eq!(l.due(60_000), Due::Nothing);
        l.session();
        assert_eq!(l.due(60_000), Due::Nothing);
        l.open();
        assert_eq!(l.due(60_000), Due::Fresh);
        // nothing served: no report, and not asked again before a period has passed
        assert!(l.fresh(60_000, vec![], vec![], vec![], 0).is_none());
        assert_eq!((l.due(61_000), l.due(65_000), l.is_pending()), (Due::Nothing, Due::Fresh, false));
        let r = l.fresh(65_000, row(5), vec![], vec![], 1).expect("a report").clone();
        assert_eq!((r.seq, r.items[0].used.calls, r.logs_dropped), (1, 5, 1));
        assert!(matches!(r.frame(), Frame::NodeUsage { seq: 1, logs_dropped: 1, .. }));
        // one at a time: nothing more until it is acknowledged, however long that takes
        assert_eq!((l.due(66_000), l.due(900_000)), (Due::Nothing, Due::Nothing));
        assert!(l.again(66_000).is_none());
        // another number is not its acknowledgement
        assert!(!l.ack(0) && !l.ack(2) && l.is_pending());
        // the link breaks; the next session's gateway asks again: the same report, at once
        l.session();
        assert_eq!(l.due(70_000), Due::Nothing);
        l.open();
        assert_eq!(l.due(70_000), Due::Again);
        assert_eq!(l.again(70_000), Some(&r));
        assert_eq!(l.due(70_001), Due::Nothing);
        assert!(l.ack(1) && !l.ack(1) && !l.is_pending());
        // the next one a period after the last was said, under the next number
        assert_eq!((l.due(74_999), l.due(75_000)), (Due::Nothing, Due::Fresh));
        assert_eq!(l.fresh(75_000, row(2), vec![], vec![], 0).map(|r| r.seq), Some(2));
        assert_eq!(l.stats, Stats { made: 2, again: 1, acked: 1, taken_back: 0 });
    }

    #[test]
    fn a_gateway_that_asks_gets_the_report_that_waits() {
        let mut l = Ledger::new();
        l.open();
        l.fresh(5_000, row(5), vec![], vec![], 0).unwrap();
        l.session();
        // the next gateway is one from before reports: it asks, and what waits goes with the answer
        let back = l.take_back().expect("the report that waited");
        assert_eq!((back.seq, back.items[0].used.calls), (1, 5));
        assert!(l.take_back().is_none() && !l.is_pending());
        // its number is not used again
        l.open();
        assert_eq!(l.fresh(20_000, row(1), vec![], vec![], 0).map(|r| r.seq), Some(2));
        assert_eq!(l.stats.taken_back, 1);
        // gathered out of turn: nothing is lost, it joins the report that waits
        assert!(l.fresh(21_000, row(4), vec![], vec![], 2).is_none());
        let back = l.take_back().unwrap();
        assert_eq!((back.seq, back.items.iter().map(|i| i.used.calls).sum::<u64>(), back.logs_dropped), (2, 5, 2));
        // made while nobody reads reports: kept, and said when a gateway asks
        l.session();
        assert!(l.fresh(30_000, row(7), vec![], vec![], 0).is_none() && l.is_pending());
        l.open();
        assert_eq!(l.due(30_001), Due::Again);
        assert_eq!(l.again(30_001).map(|r| (r.seq, r.items[0].used.calls)), Some((3, 7)));
    }

    #[test]
    fn a_gateway_counts_a_report_once() {
        let mut s = Seen::new();
        assert!(s.fresh(7, 1) && !s.fresh(7, 1) && s.fresh(7, 2) && !s.fresh(7, 1) && !s.fresh(7, 2));
        // the node restarted: it numbers from 1 again
        assert!(s.fresh(8, 1) && !s.fresh(8, 1));
        // a boot id of 0 is a boot like any other
        assert!(s.fresh(0, 1) && !s.fresh(0, 1) && s.fresh(0, 3));
        // what a gateway before this one counted last: that and before are not counted again;
        // the same numbers of another boot are
        let mut s = Seen::remembered(7, 4);
        assert!(!s.fresh(7, 3) && !s.fresh(7, 4) && s.fresh(7, 5) && !s.fresh(7, 5));
        let mut s = Seen::remembered(7, 4);
        assert!(s.fresh(9, 1) && !s.fresh(9, 1));
    }

    /// What the manager does with [`Frame::NodeUsageAsk`]: the report that waits, or a new one of
    /// what was served (`waiting` calls) when none waits.
    fn asked(l: &mut Ledger, now: u64, waiting: &mut u64) -> Option<Report> {
        if !l.is_pending() {
            let items = if *waiting > 0 { row(core::mem::take(waiting)) } else { vec![] };
            let _ = l.fresh(now, items, vec![], vec![], 0);
        }
        l.waiting().cloned()
    }

    /// Review 11.11, LOW-8: a gateway that asks (`NodeUsageAsk`) instead of reading reports. The
    /// answer is lost: the next ask gets the same report, and the calls served meanwhile wait for
    /// the one after it. The answer counted and its acknowledgement lost: the same report again,
    /// not counted again.
    #[test]
    fn a_gateway_that_asks_for_the_report_loses_no_call_and_counts_none_twice() {
        let (mut l, mut seen, mut waiting) = (Ledger::new(), Seen::new(), 0u64);
        assert!(asked(&mut l, 1_000, &mut waiting).is_none(), "nothing served: nothing to say");
        waiting += 5;
        let r = asked(&mut l, 2_000, &mut waiting).expect("a report");
        assert_eq!((r.seq, r.items[0].used.calls), (1, 5));
        assert!(matches!(r.reply(77), Frame::NodeUsageReply { boot_id: 77, seq: 1, .. }));
        // the answer is lost; 3 more are served; the gateway asks again
        waiting += 3;
        let again = asked(&mut l, 3_000, &mut waiting).unwrap();
        assert_eq!(again, r, "the same report, the same counts");
        assert!(seen.fresh(77, again.seq));
        // counted; the acknowledgement is lost: asked again — the same, not counted again
        assert_eq!(asked(&mut l, 4_000, &mut waiting).unwrap().seq, 1);
        assert!(!seen.fresh(77, 1));
        assert!(l.ack(1));
        // then what was served meanwhile, under the next number
        let next = asked(&mut l, 5_000, &mut waiting).unwrap();
        assert_eq!((next.seq, next.items[0].used.calls, waiting), (2, 3, 0));
        // the gateway turns to reading reports (its next session is reconciled): the report that
        // waits is said by itself, the same — and is counted once
        assert!(seen.fresh(77, 2));
        l.session();
        l.open();
        assert_eq!(l.due(6_000), Due::Again);
        assert_eq!(l.again(6_000).map(|r| r.seq), Some(2));
        assert!(!seen.fresh(77, 2));
    }

    /// The whole of it over a link that loses reports and acknowledgements and breaks: what the
    /// gateway counted is what the entry served, to the call.
    #[test]
    fn over_a_link_that_breaks_every_call_is_counted_once() {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let (mut node, mut seen) = (Ledger::new(), Seen::new());
        let (mut served, mut counted, mut waiting, mut breaks, mut dups) = (0u64, 0u64, 0u64, 0u32, 0u32);
        let mut up = false;
        for step in 0..20_000u64 {
            let now = step * 1000;
            // the entry serves whether there is a link or not
            let calls = next(4);
            served += calls;
            waiting += calls;
            if !up {
                if next(5) == 0 {
                    up = true;
                    node.session();
                    node.open();
                }
                continue;
            }
            let said = match node.due(now) {
                Due::Again => node.again(now).cloned(),
                Due::Fresh => {
                    let items = if waiting > 0 { row(core::mem::take(&mut waiting)) } else { vec![] };
                    node.fresh(now, items, vec![], vec![], 0).cloned()
                }
                Due::Nothing => None,
            };
            // the link breaks: before the report arrives, or after it was counted and before its
            // acknowledgement is back
            let fate = next(12);
            if let Some(r) = said.filter(|_| fate != 0) {
                if seen.fresh(1, r.seq) {
                    counted += r.items.iter().map(|i| i.used.calls).sum::<u64>();
                } else {
                    dups += 1;
                }
                if fate != 1 {
                    assert!(node.ack(r.seq));
                }
            }
            if fate <= 1 || next(40) == 0 {
                up = false;
                breaks += 1;
                node.session();
            }
        }
        // the last words: a quiet link until everything is acknowledged
        node.session();
        node.open();
        for now in [30_000_000u64, 30_010_000, 30_020_000] {
            let said = match node.due(now) {
                Due::Again => node.again(now).cloned(),
                Due::Fresh => node.fresh(now, if waiting > 0 { row(core::mem::take(&mut waiting)) } else { vec![] }, vec![], vec![], 0).cloned(),
                Due::Nothing => None,
            };
            if let Some(r) = said {
                if seen.fresh(1, r.seq) {
                    counted += r.items.iter().map(|i| i.used.calls).sum::<u64>();
                }
                node.ack(r.seq);
            }
        }
        assert!(breaks > 500 && dups > 50, "the link broke {breaks} times, {dups} reports came twice");
        assert_eq!((counted, waiting, node.is_pending()), (served, 0, false));
    }

    /// As above with gateways that ask (`NodeUsageAsk`) on some sessions and read the reports on
    /// others: counted is served, to the call.
    #[test]
    fn asking_and_reading_over_a_link_that_breaks_every_call_is_counted_once() {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let (mut node, mut seen) = (Ledger::new(), Seen::new());
        let (mut served, mut counted, mut waiting) = (0u64, 0u64, 0u64);
        let (mut up, mut reads) = (false, false);
        for step in 0..20_000u64 {
            let now = step * 1000;
            let calls = next(4);
            served += calls;
            waiting += calls;
            if !up {
                if next(5) == 0 {
                    up = true;
                    reads = next(2) == 0;
                    node.session();
                    if reads {
                        node.open();
                    }
                }
                continue;
            }
            let said = match (reads, node.due(now)) {
                (false, _) => asked(&mut node, now, &mut waiting),
                (true, Due::Again) => node.again(now).cloned(),
                (true, Due::Fresh) => {
                    let items = if waiting > 0 { row(core::mem::take(&mut waiting)) } else { vec![] };
                    node.fresh(now, items, vec![], vec![], 0).cloned()
                }
                (true, Due::Nothing) => None,
            };
            let fate = next(12);
            if let Some(r) = said.filter(|_| fate != 0) {
                if seen.fresh(1, r.seq) {
                    counted += r.items.iter().map(|i| i.used.calls).sum::<u64>();
                }
                if fate != 1 {
                    node.ack(r.seq);
                }
            }
            if fate <= 1 || next(40) == 0 {
                up = false;
                node.session();
            }
        }
        // a quiet asking link to the end
        node.session();
        for now in [30_000_000u64, 30_010_000, 30_020_000] {
            if let Some(r) = asked(&mut node, now, &mut waiting) {
                if seen.fresh(1, r.seq) {
                    counted += r.items.iter().map(|i| i.used.calls).sum::<u64>();
                }
                assert!(node.ack(r.seq));
            }
        }
        assert!(!node.is_pending() && waiting == 0);
        assert_eq!(counted, served);
        assert!(node.stats.made > 1000, "{:?}", node.stats);
    }

    #[test]
    fn without_a_policy_a_batch_is_never_renewed() {
        let mut l = Lease::new();
        l.granted(1000, 10_000);
        for now in (10_000..4_000_000).step_by(500) {
            assert_eq!(l.renew(now, 0), None);
            assert!(!l.overdue(now, 0));
        }
    }

    #[test]
    fn a_gateway_that_is_there_leaves_the_node_nothing_to_renew() {
        let debt = debt_ms(1800);
        let mut l = Lease::new();
        // a grant every period, a second late now and then
        let mut now = 0;
        for i in 0..2000u64 {
            l.granted(1000, now);
            let next = now + PERIOD_MS + if i % 7 == 0 { 1000 } else { 0 };
            while now < next {
                assert_eq!(l.renew(now, debt), None, "at {now}");
                assert!(!l.overdue(now, debt));
                now += 250;
            }
        }
    }

    #[test]
    fn with_a_policy_the_last_batch_is_renewed_for_the_term_and_then_the_account_is_overdue() {
        let debt = debt_ms(1800);
        assert_eq!(debt, 1_800_000);
        let mut l = Lease::new();
        // an account the gateway never granted anything: nothing to renew, never overdue
        assert_eq!((l.renew(1_000_000, debt), l.overdue(1_000_000_000, debt)), (None, false));
        let t0 = 100_000;
        l.granted(1000, t0);
        let mut renewals = Vec::new();
        let mut now = t0;
        while now <= t0 + 2 * debt {
            if let Some(calls) = l.renew(now, debt) {
                assert_eq!(calls, 1000);
                renewals.push(now - t0);
            }
            assert_eq!(l.overdue(now, debt), now - t0 > debt, "at {now}");
            now += 250;
        }
        // the first when the grant is a period and a half late, then one a period, to the term
        assert_eq!(&renewals[..3], &[7_500, 12_500, 17_500]);
        assert!(renewals.windows(2).all(|w| w[1] - w[0] == PERIOD_MS));
        assert_eq!((renewals.len(), *renewals.last().unwrap()), (359, 1_797_500));
        // the gateway is back: its grant counts from now
        l.granted(500, now);
        assert!(!l.overdue(now, debt) && !l.overdue(now + debt, debt) && l.overdue(now + debt + 1, debt));
        assert_eq!((l.renew(now + LATE_MS - 1, debt), l.renew(now + LATE_MS, debt), l.renew(now + LATE_MS + 1, debt)), (None, Some(500), None));
        // the policy is taken back while the gateway is away: no more renewals, not overdue
        assert_eq!((l.renew(now + 60_000, 0), l.overdue(now + 10 * debt, 0)), (None, false));
        // a last grant of no calls (the month is used up) stays that: 429, not 503, and nothing renewed
        l.granted(0, now);
        assert_eq!((l.renew(now + 60_000, debt), l.overdue(now + 10 * debt, debt)), (None, false));
        // a policy asks for no more than the ceiling
        assert_eq!((debt_ms(0), debt_ms(DEBT_MAX_S), debt_ms(u32::MAX)), (0, 3_600_000, 3_600_000));
    }
}
