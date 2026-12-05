// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A keeper whose store answers later (the seL4 node's manager: its guardian's ring).
//! Waiting for the store's answer inside the keeper's loop holds everything else of that loop
//! (11.11, servecheck under host load: a write of 0.4–1 s, up to the 25 s bound, before each call
//! by a timer). So the keeper sends the read or the write and goes on; [`Later`] remembers what
//! each one was for, and its answer says what to do now:
//! - a write that went: the timer's call whose attempt it noted may be made — if that attempt is
//!   still under way ([`crate::Book::is_inflight`]); a write that failed (or got no answer by its
//!   deadline): the app's memory is not its record any more — forget it, read it again; nothing
//!   is called on a write that did not go (at least once, never "called but not noted");
//! - a read: taken only if it is the app's latest one and nothing read or forgot the app since
//!   (a read sent before a write and answered after it would put back what the write replaced).
//!
//! The store applies the calls in the order they were sent (one ring, one guardian); only their
//! answers come later.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::Due;

#[derive(Debug)]
enum What {
    Load,
    Store { fire: Option<Due> },
    /// a page of the records of all apps ([`crate::due`])
    List,
    /// the record of an app the node does not have, deleted ([`crate::due`])
    Drop,
}

#[derive(Debug)]
struct Call {
    account: u64,
    app: String,
    what: What,
    deadline: u64,
}

/// What an answer of the store means for the keeper.
#[derive(Debug)]
pub enum Answered {
    /// The app's record as the store has it (`None`: it has none): take it.
    Loaded { account: u64, app: String, rec: Option<Vec<u8>> },
    /// Written. `fire`: the call whose attempt it noted — make it if still under way.
    Stored { fire: Option<Due> },
    /// The store did not take it (or did not answer in time): forget the app, read it again.
    Failed { app: String },
    /// A read overtaken by another read or a forget: nothing to do.
    Stale,
    /// A page of the list of records (`None`: it failed, or got no answer in time — ask again).
    Listed { page: Option<Vec<u8>> },
    /// A record of an app not here deleted (or not: it stays, listed again next session).
    Dropped { account: u64, app: String, ok: bool },
}

/// The reads and writes sent to the store and not answered yet.
#[derive(Debug, Default)]
pub struct Later {
    calls: BTreeMap<u64, Call>,
    /// app → the id of its latest read in flight
    loading: BTreeMap<String, u64>,
}

impl Later {
    /// A read of `app`'s record went as `id`; no answer by `deadline` (the keeper's clock): failed.
    pub fn load(&mut self, id: u64, account: u64, app: &str, deadline: u64) {
        self.loading.insert(app.into(), id);
        self.calls.insert(id, Call { account, app: app.into(), what: What::Load, deadline });
    }

    /// A write of `app`'s record went as `id`; `fire`: the call to make once it is written.
    pub fn store(&mut self, id: u64, account: u64, app: &str, fire: Option<Due>, deadline: u64) {
        self.calls.insert(id, Call { account, app: app.into(), what: What::Store { fire }, deadline });
    }

    /// A page of the list of records went as `id`.
    pub fn list(&mut self, id: u64, deadline: u64) {
        self.calls.insert(id, Call { account: 0, app: String::new(), what: What::List, deadline });
    }

    /// The deletion of the record of `app` of `account` (not deployed here) went as `id`.
    pub fn drop_rec(&mut self, id: u64, account: u64, app: &str, deadline: u64) {
        self.calls.insert(id, Call { account, app: app.into(), what: What::Drop, deadline });
    }

    /// Is a page of the list under way?
    pub fn listing(&self) -> bool {
        self.calls.values().any(|c| matches!(c.what, What::List))
    }

    /// Is a read of `app` under way?
    pub fn loading(&self, app: &str) -> bool {
        self.loading.contains_key(app)
    }

    /// The app was read or forgotten another way: a read of it still under way is stale.
    pub fn overtake(&mut self, app: &str) {
        self.loading.remove(app);
    }

    /// The store's answer to `id`: `Ok(Some(record))`, `Ok(None)` (written; or read, none there),
    /// `Err(())` (refused, failed). `None`: not a call of ours (answered past its deadline, or sent
    /// before [`Later::clear`]).
    pub fn answer(&mut self, id: u64, r: Result<Option<Vec<u8>>, ()>) -> Option<Answered> {
        let c = self.calls.remove(&id)?;
        Some(match c.what {
            What::Load => {
                if self.loading.get(&c.app) != Some(&id) {
                    return Some(Answered::Stale);
                }
                self.loading.remove(&c.app);
                match r {
                    Ok(rec) => Answered::Loaded { account: c.account, app: c.app, rec },
                    Err(()) => Answered::Failed { app: c.app },
                }
            }
            What::Store { fire } => match r {
                Ok(_) => Answered::Stored { fire },
                Err(()) => Answered::Failed { app: c.app },
            },
            What::List => Answered::Listed { page: r.ok().flatten() },
            What::Drop => Answered::Dropped { account: c.account, app: c.app, ok: r.is_ok() },
        })
    }

    /// The calls with no answer by `now`, as if they failed: the apps to forget (a read that was
    /// overtaken meanwhile: none). Their answers, if they come, are nobody's.
    pub fn expire(&mut self, now: u64) -> Vec<String> {
        let late: Vec<u64> = self.calls.iter().filter(|(_, c)| now >= c.deadline).map(|(&id, _)| id).collect();
        let mut out = Vec::new();
        for id in late {
            // a list or a deletion that got no answer: nothing to forget (asked again, listed again)
            if let Some(Answered::Failed { app }) = self.answer(id, Err(())) {
                out.push(app);
            }
        }
        out
    }

    /// How many calls wait for their answer.
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    /// The soonest deadline of a call under way.
    pub fn next_deadline(&self) -> Option<u64> {
        self.calls.values().map(|c| c.deadline).min()
    }

    /// A new session of the keeper: what was sent before is nobody's.
    pub fn clear(&mut self) {
        self.calls.clear();
        self.loading.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Book, Limits};

    const T0: u64 = 1_790_000_000_000;
    const L: Limits = Limits { max_free: 10, max_paid: 100, gap_free_s: 60, gap_paid_s: 1, retries: 3 };

    fn book() -> Book {
        let mut b = Book::default();
        assert_eq!(b.api(&L, 7, "bot", true, "POST", "/v1/timers", br#"{"in_s": 0, "id": "a"}"#, T0).status, 201);
        b
    }

    #[test]
    fn a_call_goes_only_once_its_attempt_is_written() {
        let mut b = book();
        let mut w = Later::default();
        let before = b.app_json("bot").unwrap(); // the store's record before the attempt
        let d = b.take_due(&L, T0, 4, |_| true).remove(0);
        w.store(1, 7, "bot", Some(d.clone()), 100);
        assert_eq!(w.len(), 1);
        // written: the attempt is still under way, so the call is made now
        match w.answer(1, Ok(None)) {
            Some(Answered::Stored { fire: Some(f) }) => assert!(f.timer.id == "a" && f.timer.attempts == 1 && b.is_inflight(&f.app, &f.timer.id)),
            a => panic!("{a:?}"),
        }
        assert!(w.is_empty() && w.answer(1, Ok(None)).is_none(), "answered once");

        // The same attempt, but the write fails: nothing is called; the app is read again and its
        // timer comes back as the store has it — taken once more (at least once, never called unnoted).
        let mut b = book();
        let d = b.take_due(&L, T0, 4, |_| true).remove(0);
        w.store(2, 7, "bot", Some(d), 100);
        let Some(Answered::Failed { app }) = w.answer(2, Err(())) else { panic!() };
        assert!(b.drop_app(&app) && !b.is_inflight("bot", "a"));
        b.load_app("bot", &before).unwrap();
        let again = b.take_due(&L, T0, 4, |_| true);
        assert_eq!((again.len(), again[0].timer.attempts), (1, 1));
    }

    #[test]
    fn a_read_is_taken_only_if_nothing_overtook_it() {
        let mut w = Later::default();
        w.load(1, 7, "bot", 100);
        assert!(w.loading("bot"));
        match w.answer(1, Ok(Some(b"{}".to_vec()))) {
            Some(Answered::Loaded { account: 7, app, rec: Some(r) }) => assert!(app == "bot" && r == b"{}"),
            a => panic!("{a:?}"),
        }
        assert!(!w.loading("bot"));
        // read meanwhile another way (an API call that waits): the late answer would put back an
        // older record over a write since
        w.load(2, 7, "bot", 100);
        w.overtake("bot");
        assert!(matches!(w.answer(2, Ok(Some(b"old".to_vec()))), Some(Answered::Stale)));
        // sent again: only the latest counts
        w.load(3, 7, "bot", 100);
        w.load(4, 7, "bot", 100);
        assert!(matches!(w.answer(3, Ok(None)), Some(Answered::Stale)));
        assert!(matches!(w.answer(4, Ok(None)), Some(Answered::Loaded { rec: None, .. })));
        // a read that failed: read again later
        w.load(5, 7, "bot", 100);
        assert!(matches!(w.answer(5, Err(())), Some(Answered::Failed { .. })) && !w.loading("bot"));
    }

    #[test]
    fn no_answer_in_time_is_a_failure_and_a_late_one_is_nobodys() {
        let mut w = Later::default();
        w.store(1, 7, "bot", None, 50);
        w.load(2, 8, "shop", 80);
        w.load(3, 9, "old", 60);
        w.overtake("old");
        assert_eq!(w.next_deadline(), Some(50));
        assert!(w.expire(49).is_empty());
        assert_eq!(w.expire(80), ["bot", "shop"], "the overtaken read is just dropped");
        assert!(w.is_empty() && w.next_deadline().is_none() && !w.loading("shop"));
        assert!(w.answer(1, Ok(None)).is_none() && w.answer(2, Ok(None)).is_none());
        // a page of the list and a deletion: no answer is nothing to forget
        w.list(6, 10);
        w.drop_rec(7, 7, "gone", 10);
        assert!(w.listing());
        assert!(w.expire(10).is_empty() && !w.listing());
        w.list(8, 100);
        assert!(matches!(w.answer(8, Ok(Some(b"{}".to_vec()))), Some(Answered::Listed { page: Some(_) })));
        w.drop_rec(9, 7, "gone", 100);
        assert!(matches!(w.answer(9, Ok(None)), Some(Answered::Dropped { account: 7, ok: true, .. })));
        // a new session: what went before is nobody's
        w.store(4, 7, "bot", None, 100);
        w.load(5, 7, "shop", 100);
        w.clear();
        assert!(w.answer(4, Ok(None)).is_none() && !w.loading("shop"));
    }
}
