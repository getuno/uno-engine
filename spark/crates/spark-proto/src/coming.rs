// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The apps a gateway is bringing back to a node after its reboot (docs/CONTROL_CHANNEL.md §12),
//! the node's side: what its entry answers for a name that has no deploy here.
//!
//! A node that reboots holds nothing; its gateway deploys the apps again, one after another —
//! minutes for thousands. Meanwhile the entry used to answer 404 `not_found` for every app not yet
//! back: to a client, "no such site". With this the entry answers 503 `unavailable` and
//! `Retry-After` for an app the gateway named ([`crate::Frame::EdgeComing`]), and for any name
//! from the node's boot until its gateway has said what is coming: the node cannot tell an app
//! that is coming from a name that never was before that. A name with a deploy is served as
//! always; a name the gateway did not name (once it has said) is 404 as before.
//!
//! The entry also notes which coming names were asked for (each once), so that the gateway brings
//! those back ahead of the rest ([`crate::Frame::EdgeComingReply`]).
//!
//! A gateway from before this never says anything: the "any name" of the boot ends at its first
//! [`crate::Frame::EdgeGrant`] (sent at the start of every session), and the entry answers 404 as
//! it did. Like [`crate::sync`], kept here so that the cell manager and the node's model share it
//! and its tests run on the host.
use crate::{COMING_MAX, COMING_NAME_MAX, MAX_PAIRS};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Seconds a client is told to wait (`Retry-After`) for a coming app.
pub const RETRY_S: u64 = 5;

#[derive(Debug)]
pub struct Coming {
    names: BTreeSet<Vec<u8>>,
    /// Every name without a deploy is coming: from the boot until the gateway says, or as it says.
    all: bool,
    /// A gateway has said what is coming since the boot (an `EdgeComing`).
    told: bool,
    /// Coming names asked for at the entry since the gateway last asked, each once.
    asked: BTreeSet<Vec<u8>>,
    /// Requests answered "coming" (503) since the boot, and names not kept (over [`COMING_MAX`]).
    pub answered: u64,
    pub over: u64,
}

impl Default for Coming {
    fn default() -> Coming {
        Coming::new()
    }
}

impl Coming {
    /// At the node's boot: every name is coming until a gateway says.
    pub fn new() -> Coming {
        Coming { names: BTreeSet::new(), all: true, told: false, asked: BTreeSet::new(), answered: 0, over: 0 }
    }

    /// An `EdgeComing`: `first` begins the list anew, `all` makes every miss coming.
    pub fn told<'a>(&mut self, first: bool, all: bool, names: impl Iterator<Item = &'a [u8]>) {
        self.told = true;
        if first {
            // (what was asked meanwhile stays: the boot's asks are the ones to bring back first)
            self.names.clear();
        }
        self.all = all || (!first && self.all);
        for n in names.filter(|n| !n.is_empty() && n.len() <= COMING_NAME_MAX) {
            if self.names.len() >= COMING_MAX {
                self.over += 1;
                continue;
            }
            if !self.names.contains(n) {
                self.names.insert(n.to_vec());
            }
        }
    }

    /// An `EdgeGrant`: a gateway that has said nothing since the boot is one from before this —
    /// the boot's "any name" ends, misses are 404 as they were.
    pub fn granted(&mut self) {
        if !self.told {
            self.all = false;
        }
    }

    /// Is `name` (no deploy here) coming? Nothing noted: the early check of a request's head.
    pub fn is_coming(&self, name: &[u8]) -> bool {
        self.all || self.names.contains(name)
    }

    /// A request at the entry for `name`, which has no deploy here: is it coming (503 with
    /// `Retry-After` [`RETRY_S`])? Noted for the gateway if so.
    pub fn miss(&mut self, name: &[u8]) -> bool {
        if !self.is_coming(name) {
            return false;
        }
        self.answered += 1;
        if self.asked.len() < MAX_PAIRS && !self.asked.contains(name) {
            self.asked.insert(name.to_vec());
        }
        true
    }

    /// The coming names asked for since the last time (handed over), for `EdgeComingReply`.
    pub fn take_asked(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.asked).into_iter().collect()
    }

    /// Names on the list now.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Every miss coming now (the boot's, or the gateway's `all`).
    pub fn all(&self) -> bool {
        self.all
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn from_the_boot_every_name_is_coming_until_the_gateway_says() {
        let mut c = Coming::new();
        assert!(c.miss(b"shop") && c.miss(b"whatever"));
        // the gateway's list: only its names
        c.told(true, false, [&b"shop"[..], b"blog"].into_iter());
        assert!(c.miss(b"shop") && c.miss(b"blog") && !c.miss(b"whatever"));
        assert_eq!(c.take_asked(), vec![b"blog".to_vec(), b"shop".to_vec(), b"whatever".to_vec()], "each once, the boot's asks kept with the new list");
        assert!(c.take_asked().is_empty(), "handed over");
        // more of the list, then nothing coming
        c.told(false, false, [&b"wiki"[..]].into_iter());
        assert!(c.miss(b"wiki") && c.miss(b"shop"));
        c.told(true, false, core::iter::empty());
        assert!(!c.miss(b"shop") && c.is_empty());
        // a grant changes nothing once the gateway has said
        c.told(true, true, core::iter::empty());
        c.granted();
        assert!(c.all() && c.miss(b"x"));
        assert_eq!(c.answered, 7);
    }

    #[test]
    fn an_older_gateway_ends_the_boots_any_name_with_its_first_grant() {
        let mut c = Coming::new();
        c.granted();
        assert!(!c.all() && !c.miss(b"shop"), "404 as before");
    }

    #[test]
    fn the_list_and_the_asks_are_bounded() {
        let mut c = Coming::new();
        let names: Vec<Vec<u8>> = (0..COMING_MAX + 10).map(|i| alloc::format!("app-{i}").into_bytes()).collect();
        c.told(true, false, names.iter().map(|n| &n[..]));
        assert_eq!((c.len(), c.over), (COMING_MAX, 10));
        c.told(false, false, [&[b'a'; COMING_NAME_MAX + 1][..], b""].into_iter());
        assert_eq!(c.len(), COMING_MAX, "too long and empty names are not kept");
        for n in &names {
            c.miss(n);
        }
        assert_eq!(c.take_asked().len(), MAX_PAIRS);
    }
}
