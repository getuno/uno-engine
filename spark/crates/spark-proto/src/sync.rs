// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Reconciliation instead of "everything anew" (docs/CONTROL_CHANNEL.md §7): what a cell system
//! does with the deploys it holds when a gateway's session begins.
//!
//! A session used to replace the world of the one before it: the deploys and their cells went,
//! the entry answered 404 until the gateway had deployed everything again. Now a new session
//! touches nothing. What happens next is the gateway's first frame:
//!
//! * [`crate::Frame::SyncBegin`] — a reconciliation. The gateway is told what is held; every
//!   `DeploySigned` that names a held deploy by its number and with its identity keeps it as it
//!   is (cells, route, policy, secrets); any other is made as always. At
//!   [`crate::Frame::SyncEnd`] what the gateway did not name is removed. A session that ends
//!   before that removes nothing — the next one begins again.
//! * anything else — a gateway from before this. It counts on a system that holds nothing, and
//!   numbers its deploys anew: everything is forgotten then, as it was at the start of a session.
//!
//! This is the bookkeeping of that: which deploys are named, and what the three moments decide.
//! The table of deploys, the cells and the routes are the caller's (the cell manager, the model
//! of a node). Like [`crate::deploys`], kept here so that its tests run on the host.
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Counters of a system's life, for its stats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Sessions whose first frame was not `SyncBegin`: everything was forgotten.
    pub wiped: u64,
    /// Reconciliations begun, and ended with `SyncEnd`.
    pub begun: u64,
    pub ended: u64,
    /// Over all reconciliations: deploys kept as they were, made, removed at the end.
    pub kept: u64,
    pub added: u64,
    pub dropped: u64,
}

#[derive(Default)]
pub struct Sync {
    /// A session began and its gateway has not sent a frame yet.
    fresh: bool,
    /// Between `SyncBegin` and `SyncEnd`.
    open: bool,
    /// While open: the deploys the gateway has named — kept or made.
    named: BTreeSet<u64>,
    kept: u32,
    added: u32,
    pub stats: Stats,
}

impl Sync {
    pub const fn new() -> Sync {
        Sync { fresh: false, open: false, named: BTreeSet::new(), kept: 0, added: 0, stats: Stats { wiped: 0, begun: 0, ended: 0, kept: 0, added: 0, dropped: 0 } }
    }

    /// A session began. Nothing is touched: its first frame decides ([`Sync::first`]).
    pub fn session(&mut self) {
        self.fresh = true;
    }

    /// A frame of the gateway came (`begin`: it is `SyncBegin`); call before acting on it.
    /// `true`: it is the first of its session and not `SyncBegin` — forget everything held, now,
    /// then act on the frame.
    pub fn first(&mut self, begin: bool) -> bool {
        if !core::mem::take(&mut self.fresh) || begin {
            return false;
        }
        // The reconciliation a lost session left open is over with what it was about.
        self.open = false;
        self.named.clear();
        self.stats.wiped += 1;
        true
    }

    /// `SyncBegin`: nothing held is named yet. One begun before (on this session or on a lost
    /// one) starts again from nothing.
    pub fn begin(&mut self) {
        self.open = true;
        self.named.clear();
        (self.kept, self.added) = (0, 0);
        self.stats.begun += 1;
    }

    /// Between `SyncBegin` and `SyncEnd`.
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// A `DeploySigned` under `deploy` passed its checks; `same`: a deploy of that number is held
    /// and is the same one (account, app, signed manifest, memory). `true`: keep it as it is —
    /// nothing of it is touched. `false`: make it as always, and say [`Sync::made`] when it is.
    ///
    /// A deploy is kept once: named again in the same reconciliation it is made anew, as a
    /// deploy repeated under its number always was.
    pub fn keeps(&mut self, deploy: u64, same: bool) -> bool {
        if !self.open || !same || self.named.contains(&deploy) {
            return false;
        }
        self.named.insert(deploy);
        self.kept += 1;
        self.stats.kept += 1;
        true
    }

    /// The deploy was made (new, or in the place of another under its number).
    pub fn made(&mut self, deploy: u64) {
        if self.open && self.named.insert(deploy) {
            self.added += 1;
            self.stats.added += 1;
        }
    }

    /// The deploy is gone (`Undeploy`).
    pub fn removed(&mut self, deploy: u64) {
        self.named.remove(&deploy);
    }

    /// `SyncEnd`; `held`: every deploy held now. The deploys to remove — those not named since
    /// `SyncBegin` — and the answer's (kept, added, dropped). `None`: no reconciliation is open
    /// (the answer is all zero, nothing is removed).
    pub fn end(&mut self, held: impl Iterator<Item = u64>) -> Option<(Vec<u64>, (u32, u32, u32))> {
        if !self.open {
            return None;
        }
        let drop: Vec<u64> = held.filter(|d| !self.named.contains(d)).collect();
        self.open = false;
        self.named.clear();
        self.stats.ended += 1;
        self.stats.dropped += drop.len() as u64;
        let n = drop.len() as u32;
        Some((drop, (self.kept, self.added, n)))
    }

    /// May what the entry served of `deploy` go to the gateway now? `held`: the deploy is held.
    /// Not while a reconciliation is open and the gateway has not named it: the number means
    /// nothing to that gateway yet (it would count the calls as nobody's). It goes once the
    /// deploy is named, or — removed at the end — with the deploy that has its app by then.
    pub fn hands_over(&self, deploy: u64, held: bool) -> bool {
        !self.open || !held || self.named.contains(&deploy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec;

    /// A system as the callers are: a table of deploys by number, each with its identity (here
    /// one number) and its "cell" — a counter that starts again when the deploy is made.
    #[derive(Default)]
    struct System {
        sync: Sync,
        deploys: BTreeMap<u64, (u32, u32)>, // number → (identity, requests its cell served)
    }

    impl System {
        fn session(&mut self) {
            self.sync.session();
        }
        fn frame(&mut self, begin: bool) {
            if self.sync.first(begin) {
                self.deploys.clear();
            }
        }
        fn begin(&mut self) -> Vec<u64> {
            self.frame(true);
            self.sync.begin();
            self.deploys.keys().copied().collect()
        }
        fn deploy(&mut self, n: u64, identity: u32) {
            self.frame(false);
            let same = self.deploys.get(&n).is_some_and(|(i, _)| *i == identity);
            if !self.sync.keeps(n, same) {
                self.deploys.insert(n, (identity, 0));
                self.sync.made(n);
            }
        }
        fn undeploy(&mut self, n: u64) {
            self.frame(false);
            self.deploys.remove(&n);
            self.sync.removed(n);
        }
        fn end(&mut self) -> (u32, u32, u32) {
            self.frame(false);
            let Some((drop, done)) = self.sync.end(self.deploys.keys().copied()) else { return (0, 0, 0) };
            for d in drop {
                self.deploys.remove(&d);
            }
            done
        }
        fn serve(&mut self, n: u64) -> bool {
            self.deploys.get_mut(&n).map(|d| d.1 += 1).is_some()
        }
        fn served(&self, n: u64) -> Option<u32> {
            self.deploys.get(&n).map(|d| d.1)
        }
    }

    fn three() -> System {
        let mut s = System::default();
        s.session();
        s.begin();
        for (n, identity) in [(1, 10), (2, 20), (3, 30)] {
            s.deploy(n, identity);
        }
        assert_eq!(s.end(), (0, 3, 0));
        for n in 1..=3 {
            assert!(s.serve(n));
        }
        s
    }

    #[test]
    fn a_new_session_touches_nothing_and_a_reconciliation_keeps_what_is_named() {
        let mut s = three();
        // The session is lost and another begins: the entry keeps serving what is held…
        s.session();
        assert!(s.serve(1) && s.serve(2) && s.serve(3));
        // …and through the reconciliation too. The gateway names two of the three as they are.
        assert_eq!(s.begin(), vec![1, 2, 3]);
        s.deploy(1, 10);
        assert!(s.serve(1) && s.serve(2) && s.serve(3), "nothing is removed before the end");
        s.deploy(3, 30);
        assert_eq!(s.end(), (2, 0, 1));
        // Their cells are the ones from before (the counters went on); the third is gone.
        assert_eq!((s.served(1), s.served(2), s.served(3)), (Some(3), None, Some(3)));
        assert_eq!(s.sync.stats, Stats { wiped: 0, begun: 2, ended: 2, kept: 2, added: 3, dropped: 1 });
        // After the end a deploy repeated under its number is made anew, as it always was.
        s.deploy(1, 10);
        assert_eq!(s.served(1), Some(0));
        assert_eq!(s.end(), (0, 0, 0), "no reconciliation is open: nothing is removed");
        assert_eq!(s.served(3), Some(3));
    }

    #[test]
    fn another_identity_under_a_held_number_is_made_and_a_new_number_is_added() {
        let mut s = three();
        s.session();
        s.begin();
        s.deploy(1, 10); // the same
        s.deploy(2, 21); // a new version under the old number: made, its cell is new
        s.deploy(7, 70); // a deploy the system never had
        assert_eq!((s.served(1), s.served(2), s.served(7)), (Some(1), Some(0), Some(0)));
        assert_eq!(s.end(), (1, 2, 1));
        assert_eq!(s.deploys.keys().copied().collect::<Vec<_>>(), [1, 2, 7]);
        // Named twice in one reconciliation: kept the first time, made anew the second.
        s.session();
        s.begin();
        s.deploy(1, 10);
        assert_eq!(s.served(1), Some(1));
        s.deploy(1, 10);
        assert_eq!(s.served(1), Some(0));
        // Named, then removed by the gateway before the end: it stays removed.
        s.deploy(7, 70);
        s.undeploy(7);
        assert_eq!(s.end(), (2, 0, 1));
        assert_eq!(s.deploys.keys().copied().collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn a_session_that_ends_before_the_end_removes_nothing() {
        let mut s = three();
        s.session();
        s.begin();
        s.deploy(1, 10);
        // Lost here. The next session: all three are still held, and none is named.
        s.session();
        assert!(s.serve(1) && s.serve(2) && s.serve(3));
        assert_eq!(s.begin(), vec![1, 2, 3]);
        s.deploy(2, 20);
        assert_eq!(s.end(), (1, 0, 2));
        assert_eq!(s.deploys.keys().copied().collect::<Vec<_>>(), [2]);
        assert_eq!(s.served(2), Some(2));
    }

    #[test]
    fn a_gateway_that_does_not_reconcile_gets_a_system_that_holds_nothing() {
        let mut s = three();
        // A gateway from before: its first frame is a deploy. Everything goes first, as it did
        // at the start of a session — under its numbers there is nothing of the old gateway's.
        s.session();
        assert!(s.serve(2), "until that frame the entry serves");
        s.deploy(2, 99);
        assert_eq!(s.deploys.keys().copied().collect::<Vec<_>>(), [2]);
        assert_eq!(s.served(2), Some(0));
        s.deploy(3, 30);
        assert_eq!(s.sync.stats.wiped, 1);
        // The same when a reconciliation was left open by a lost session: it is over.
        s.session();
        s.begin();
        s.deploy(2, 99);
        s.session();
        s.undeploy(40);
        assert!(s.deploys.is_empty() && !s.sync.is_open());
        assert_eq!(s.end(), (0, 0, 0));
        // And a session with no frame at all leaves everything as it is.
        s.deploy(5, 50);
        s.session();
        s.session();
        assert!(s.serve(5));
    }

    #[test]
    fn what_the_entry_served_waits_for_the_gateway_to_name_the_deploy() {
        let mut s = three();
        assert!(s.sync.hands_over(1, true));
        s.session();
        s.begin();
        assert!(!s.sync.hands_over(1, true) && !s.sync.hands_over(2, true));
        s.deploy(1, 10);
        assert!(s.sync.hands_over(1, true) && !s.sync.hands_over(2, true));
        // of a deploy removed meanwhile: nothing to wait for
        assert!(s.sync.hands_over(9, false));
        s.end();
        assert!(s.sync.hands_over(1, true) && s.sync.hands_over(2, false));
    }
}
