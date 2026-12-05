// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Timers of apps that are not deployed on the node. The gateway takes an app
//! off the node when nobody calls it (`SPARK_IDLE_UNLOAD_S`, `SPARK_MAX_LOADED`), and the node can
//! only call an app it has. So the node keeps an index of the records of such apps — account, app,
//! its soonest timer — and the gateway asks it every few seconds ([`PATH`], [`Ask`] → [`Reply`]):
//! - `due`: apps not deployed here with a timer at or before `now + ahead_ms` — the gateway loads
//!   them, the node reads their record on the deploy and fires them;
//! - `keep`: apps deployed here with a timer that soon — the gateway does not unload them now;
//! - `known`: a few other records in turn, so the gateway can say which are of apps it has no more;
//! - the gateway's `gone` (next ask): records of apps it has not (deleted, or the name is another
//!   account's) — the node deletes them.
//!
//! The node is the source of truth: the index is read from the guardian's records at the start of
//! each session and kept up as apps come and go; the gateway keeps nothing of it.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// The path of the node-wide `TimersApi` (deploy 0) the gateway asks with.
pub const PATH: &str = "/v1/node/due";
/// At most this many of each list in one answer, and of `gone` in one ask.
pub const DUE_MAX: usize = 64;
pub const KEEP_MAX: usize = 64;
pub const KNOWN_MAX: usize = 16;
pub const GONE_MAX: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Ask {
    pub ahead_ms: u64,
    #[serde(default)]
    pub gone: Vec<(u64, String)>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    /// (account, app, soonest timer, unix ms), soonest first
    pub due: Vec<(u64, String, u64)>,
    pub keep: Vec<(u64, String)>,
    pub known: Vec<(u64, String)>,
    /// The index is whole (read from the store this session): `false` — more may come.
    pub listed: bool,
}

/// The node's index of records of apps not deployed there.
#[derive(Debug, Default)]
pub struct Sleeping {
    apps: BTreeMap<(u64, String), u64>,
    /// where the next `known` starts
    turn: Option<(u64, String)>,
}

impl Sleeping {
    /// `app` of `account` has a record whose soonest timer is at `next_ms` (`u64::MAX`: not known).
    pub fn insert(&mut self, account: u64, app: &str, next_ms: u64) {
        self.apps.insert((account, app.into()), next_ms);
    }

    pub fn remove(&mut self, account: u64, app: &str) -> bool {
        self.apps.remove(&(account, app.into())).is_some()
    }

    pub fn contains(&self, account: u64, app: &str) -> bool {
        self.apps.contains_key(&(account, app.into()))
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    /// A new session: read again from the store. Whose turn it is stays.
    pub fn clear(&mut self) {
        self.apps.clear();
    }

    /// The gateway's `gone` (at most [`GONE_MAX`]): those of the index that are not deployed here
    /// (`deployed(account, app)`) leave it; their records are for the caller to delete.
    pub fn take_gone(&mut self, gone: &[(u64, String)], deployed: impl Fn(u64, &str) -> bool) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        for (a, app) in gone.iter().take(GONE_MAX) {
            if !deployed(*a, app) && self.apps.remove(&(*a, app.clone())).is_some() {
                out.push((*a, app.clone()));
            }
        }
        out
    }

    /// The answer to an ask at `now_ms`: `keep` as the caller found it among its deployed apps.
    pub fn reply(&mut self, now_ms: u64, ahead_ms: u64, deployed: impl Fn(u64, &str) -> bool, keep: Vec<(u64, String)>, listed: bool) -> Reply {
        let until = now_ms.saturating_add(ahead_ms);
        let mut due: Vec<(u64, String, u64)> = self.apps.iter().filter(|((a, app), n)| **n <= until && !deployed(*a, app)).map(|((a, app), n)| (*a, app.clone(), *n)).collect();
        due.sort_by_key(|d| d.2);
        due.truncate(DUE_MAX);
        // the rest in turn, from where the last answer stopped
        let rest = |(a, app): &(u64, String)| !due.iter().any(|d| d.0 == *a && d.1 == *app) && !deployed(*a, app);
        let after = self.turn.clone();
        let mut known: Vec<(u64, String)> = self.apps.keys().filter(|k| after.as_ref().is_none_or(|t| *k > t)).filter(|k| rest(k)).take(KNOWN_MAX).cloned().collect();
        if known.len() < KNOWN_MAX {
            let more: Vec<(u64, String)> = self.apps.keys().filter(|k| after.as_ref().is_some_and(|t| *k <= t)).filter(|k| rest(k) && !known.contains(k)).take(KNOWN_MAX - known.len()).cloned().collect();
            known.extend(more);
        }
        self.turn = known.last().cloned();
        let mut keep = keep;
        keep.truncate(KEEP_MAX);
        Reply { due, keep, known, listed }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;

    #[test]
    fn due_soonest_first_the_rest_in_turn_and_gone_only_if_not_here() {
        let mut s = Sleeping::default();
        s.insert(7, "daily", 1_000);
        s.insert(7, "later", 50_000);
        s.insert(8, "here", 500); // deployed again since
        for i in 0..20 {
            s.insert(9, &format!("x{i:02}"), 1_000_000);
        }
        let here = |a: u64, app: &str| a == 8 && app == "here";
        let r = s.reply(900, 200, here, alloc::vec![(8, "here".to_string())], true);
        assert_eq!(r.due, [(7, "daily".to_string(), 1_000)], "not the deployed one, not the later one");
        assert_eq!(r.keep, [(8, "here".to_string())]);
        assert_eq!(r.known.len(), KNOWN_MAX);
        assert!(!r.known.iter().any(|k| k.1 == "daily" || k.1 == "here"));
        // the next answers go on in turn and come round to the start
        let r2 = s.reply(900, 200, here, alloc::vec![], true);
        assert_ne!(r2.known[0], r.known[0]);
        let mut seen: alloc::collections::BTreeSet<(u64, String)> = r.known.into_iter().chain(r2.known).collect();
        seen.extend(s.reply(900, 200, here, alloc::vec![], true).known);
        assert_eq!(seen.len(), 21, "all of the others once in a while: {seen:?}");
        // gone: what is not deployed here leaves the index, the caller deletes it
        let g = s.take_gone(&[(7, "daily".into()), (8, "here".into()), (7, "nope".into())], here);
        assert_eq!(g, [(7, "daily".to_string())]);
        assert!(!s.contains(7, "daily") && s.contains(8, "here"));
        assert_eq!(s.reply(2_000_000, 0, here, alloc::vec![], false).due.len(), 21 - 0, "x00..x19 and later");
        s.clear();
        assert!(s.is_empty());
    }

    #[test]
    fn the_ask_and_the_reply_read_back() {
        let a = Ask { ahead_ms: 120_000, gone: alloc::vec![(7, "old".into())] };
        assert_eq!(serde_json::from_slice::<Ask>(&serde_json::to_vec(&a).unwrap()).unwrap(), a);
        assert_eq!(serde_json::from_slice::<Ask>(br#"{"ahead_ms":5}"#).unwrap().gone, []);
        let r = Reply { due: alloc::vec![(7, "a".into(), 9)], keep: alloc::vec![], known: alloc::vec![(8, "b".into())], listed: true };
        assert_eq!(serde_json::from_slice::<Reply>(&serde_json::to_vec(&r).unwrap()).unwrap(), r);
    }
}
