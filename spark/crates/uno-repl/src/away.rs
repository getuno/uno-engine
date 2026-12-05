// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether the copy keeper is known away, one rule for the node's guardian
//! (`uno-guardian-link`'s data loop) and host N ([`crate::replicator::Replicator`]).
//!
//! The owner tells it what it saw: [`Away::went`] — the keeper's connection closed or could not
//! be made, or an answer waited the whole copy timeout for its ACK (a keeper silent on an open
//! link: the policy's own timeout is what "too long" means, so one answer per outage pays it,
//! not every one); [`Away::check`] — on every turn, with whether the connection is synced and
//! the window's `last` / `acked`. Away until the connection is synced **and** the keeper
//! confirmed everything appended when it synced: the catch-up goes first (while its backlog
//! streams a write would wait behind it to its timeout), and a link that flaps stays away from
//! its first close until it holds long enough to catch up — it costs no timeouts.
//!
//! What away means for an answer is the policy's: `degrade` answers at once with durability
//! `node`; `strict` refuses a write before it is made and an answer that rests on what the keeper
//! has not confirmed, at once (`503 copy_unavailable`) — no answer waits for a keeper known away.

use crate::chain::Lsn;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Away {
    down: bool,
    /// While away and synced: what the keeper must confirm before it is back.
    catch_up_to: Option<Lsn>,
    /// Times it went away / came back.
    pub downs: u64,
    pub ups: u64,
}

impl Away {
    pub fn is_away(&self) -> bool {
        self.down
    }

    /// The keeper's connection closed (or could not be made), or an answer waited the whole
    /// timeout for it. `true`: it just became known away.
    pub fn went(&mut self) -> bool {
        self.catch_up_to = None;
        if self.down {
            return false;
        }
        self.down = true;
        self.downs += 1;
        true
    }

    /// `synced`: the connection is up and streaming. `true`: it just came back (caught up).
    pub fn check(&mut self, synced: bool, last: Lsn, acked: Lsn) -> bool {
        if !self.down {
            return false;
        }
        if !synced {
            self.catch_up_to = None;
            return false;
        }
        let target = *self.catch_up_to.get_or_insert(last);
        if acked < target {
            return false;
        }
        self.down = false;
        self.catch_up_to = None;
        self.ups += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn away_until_synced_and_caught_up_to_what_was_there_at_the_sync() {
        let mut a = Away::default();
        assert!(!a.is_away() && !a.check(false, 5, 0), "not known away at the start");
        assert!(a.went() && !a.went(), "once");
        assert!(!a.check(false, 5, 0) && a.is_away());
        assert!(!a.check(true, 5, 3), "synced, catching up");
        assert!(!a.check(true, 9, 4), "the target is what was there at the sync, not what came after");
        assert!(a.check(true, 9, 5) && !a.is_away());
        assert_eq!((a.downs, a.ups), (1, 1));
        // A drop while catching up starts the count again at the next sync.
        a.went();
        assert!(!a.check(true, 10, 9));
        a.went();
        assert!(!a.check(true, 12, 10), "the new sync's target is 12");
        assert!(a.check(true, 12, 12));
        assert_eq!((a.downs, a.ups), (2, 2));
    }
}
