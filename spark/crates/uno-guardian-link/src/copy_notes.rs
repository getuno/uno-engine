// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The console's lines about the copy keeper going away and coming back (run 103 of
//! 11.11, where a strict copy whose ACK came late refused writes and the console said nothing
//! the operator could read it by): one line when the keeper is declared away — why (an ACK late
//! past the copy's timeout: for which lsn, after how long; the tunnel closed), the lsns — and one
//! when it is back and caught up — at which lsn, how long it was away, how many answers were
//! refused (`503 copy_unavailable`) or went out without it meanwhile.
//!
//! A keeper that flaps must not flood the console: an away line at most once every
//! [`NOTE_EVERY_MS`], its back line only with it (a pair). An outage inside that window is
//! counted, not shown; a keeper still away when the window is over gets its away line then
//! ([`CopyNotes::tick`]), and outages that ended unseen are summed in one line once it is over.
//! The data loop ([`crate::DataLoop`]) feeds it, the PD prints [`crate::DataLoop::take_copy_notes`].

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// At most one away/back pair of lines in this long.
pub const NOTE_EVERY_MS: u64 = 10_000;
/// Lines kept until the console takes them (the oldest go first).
const LINES_MAX: usize = 16;

/// What the copy looked like at a transition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyAt {
    pub strict: bool,
    /// The keeper's confirmed lsn, and the node's last.
    pub acked: u64,
    pub last: u64,
    /// The data loop's counters as of now: answers refused with `503 copy_unavailable`, and
    /// answers that went out without the keeper (`degrade`, durability `node`).
    pub refused: u64,
    pub unheld: u64,
}

#[derive(Debug, Default)]
pub struct CopyNotes {
    lines: VecDeque<String>,
    /// When a line was last shown (`None`: never).
    shown_ms: Option<u64>,
    /// The current outage: since when, why, the counters at its start, whether its away line went out.
    since: Option<u64>,
    why: String,
    at_start: CopyAt,
    shown: bool,
    /// Outages since the last line that were not shown: how many, how long all together, and
    /// what was refused / unheld in them.
    hidden: u64,
    hidden_ms: u64,
    hidden_refused: u64,
    hidden_unheld: u64,
}

impl CopyNotes {
    fn may_show(&self, now: u64) -> bool {
        self.shown_ms.is_none_or(|t| now.saturating_sub(t) >= NOTE_EVERY_MS)
    }

    fn push(&mut self, now: u64, line: String) {
        if self.lines.len() >= LINES_MAX {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
        self.shown_ms = Some(now);
    }

    /// Outages that ended unseen, in a few words ("" if none).
    fn hidden_words(&mut self) -> String {
        if self.hidden == 0 {
            return String::new();
        }
        let s = format!(
            "; before this {} more time(s) away and back, not shown (rate limit {} s): {} ms away in all, {} refused, {} without the copy",
            self.hidden,
            NOTE_EVERY_MS / 1000,
            self.hidden_ms,
            self.hidden_refused,
            self.hidden_unheld
        );
        (self.hidden, self.hidden_ms, self.hidden_refused, self.hidden_unheld) = (0, 0, 0, 0);
        s
    }

    fn away_line(&mut self, now: u64, c: &CopyAt) -> String {
        let since = self.since.unwrap_or(now);
        let late = if now > since { format!(", {} ms ago", now - since) } else { String::new() };
        let what = if c.strict {
            "strict — writes and answers it has not confirmed are refused at once (503 copy_unavailable) until it is back and caught up"
        } else {
            "degrade — answers go out at once with durability node until it is back and caught up"
        };
        let hidden = self.hidden_words();
        format!("copy: the keeper is away{late}: {} (keeper at lsn {}, ours {}): {what}{hidden}", self.why, c.acked, c.last)
    }

    /// The keeper was just declared away (`uno_repl::away::Away::went` said so), for `why`.
    pub fn away(&mut self, now: u64, why: String, c: CopyAt) {
        self.since = Some(now);
        self.why = why;
        self.at_start = c;
        self.shown = self.may_show(now);
        if self.shown {
            let line = self.away_line(now, &c);
            self.push(now, line);
        }
    }

    /// The keeper is back and caught up (`Away::check` said so).
    pub fn back(&mut self, now: u64, c: CopyAt) {
        let Some(since) = self.since.take() else { return };
        let away_ms = now.saturating_sub(since);
        let refused = c.refused.saturating_sub(self.at_start.refused);
        let unheld = c.unheld.saturating_sub(self.at_start.unheld);
        if self.shown {
            let line = format!("copy: the keeper is back and caught up at lsn {} (ours {}) after {away_ms} ms away: answers wait for it again; meanwhile {refused} refused (503 copy_unavailable), {unheld} went out without it", c.acked, c.last);
            self.lines.push_back(line);
            while self.lines.len() > LINES_MAX {
                self.lines.pop_front();
            }
        } else {
            self.hidden += 1;
            self.hidden_ms += away_ms;
            self.hidden_refused += refused;
            self.hidden_unheld += unheld;
        }
        self.shown = false;
    }

    /// On every turn of the loop: a keeper still away whose line was held back by the rate
    /// limit gets it once the window is over; outages that ended unseen get their sum.
    pub fn tick(&mut self, now: u64, c: CopyAt) {
        if !self.may_show(now) {
            return;
        }
        if self.since.is_some() && !self.shown {
            self.shown = true;
            let line = self.away_line(now, &c);
            self.push(now, line);
        } else if self.since.is_none() && self.hidden > 0 {
            let words = self.hidden_words();
            self.push(now, format!("copy: the keeper is back and caught up at lsn {} (ours {}){words}", c.acked, c.last));
        }
    }

    /// The lines since the last call, oldest first.
    pub fn take(&mut self) -> Vec<String> {
        self.lines.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(acked: u64, last: u64, refused: u64) -> CopyAt {
        CopyAt { strict: true, acked, last, refused, unheld: 0 }
    }

    #[test]
    fn one_pair_per_window_and_the_rest_counted() {
        let mut n = CopyNotes::default();
        // away after a late ACK, back caught up: a pair with the lsns, how long, refused
        n.away(1_000, "no ACK for lsn 223 in 1000 ms (the copy's timeout)".into(), at(222, 223, 1));
        let l = n.take();
        assert_eq!(l.len(), 1);
        assert!(l[0].contains("away: no ACK for lsn 223 in 1000 ms") && l[0].contains("keeper at lsn 222, ours 223") && l[0].contains("strict"), "{}", l[0]);
        n.tick(1_500, at(222, 223, 3));
        assert!(n.take().is_empty(), "nothing new while it stays away and was shown");
        n.back(4_200, at(230, 230, 7));
        let l = n.take();
        assert_eq!(l.len(), 1);
        assert!(l[0].contains("back and caught up at lsn 230") && l[0].contains("after 3200 ms away") && l[0].contains("6 refused"), "{}", l[0]);
        // flapping inside the window: counted, not shown
        for t in [5_000, 6_000, 7_000] {
            n.away(t, "the gateway closed the copy's tunnel".into(), at(230, 231, 7));
            n.back(t + 100, at(231, 231, 9));
        }
        n.tick(8_000, at(231, 231, 9));
        assert!(n.take().is_empty(), "inside the 10 s of the last line");
        // once the window is over: one line with their sum
        n.tick(11_000, at(231, 231, 9));
        let l = n.take();
        assert_eq!(l.len(), 1);
        assert!(l[0].contains("3 more time(s) away and back") && l[0].contains("300 ms away in all") && l[0].contains("6 refused"), "{}", l[0]);
        // away again inside the window and staying away: its line comes when the window is over
        n.away(12_000, "no ACK for lsn 240 in 1000 ms (the copy's timeout)".into(), at(239, 240, 9));
        assert!(n.take().is_empty());
        n.tick(20_999, at(239, 241, 10));
        assert!(n.take().is_empty());
        n.tick(21_000, at(239, 241, 10));
        let l = n.take();
        assert_eq!(l.len(), 1);
        assert!(l[0].contains("away, 9000 ms ago: no ACK for lsn 240") && l[0].contains("ours 241"), "{}", l[0]);
        n.back(25_000, at(241, 241, 12));
        let l = n.take();
        assert!(l.len() == 1 && l[0].contains("after 13000 ms away") && l[0].contains("3 refused"), "{l:?}");
    }

    #[test]
    fn a_flapping_keeper_cannot_flood_the_console() {
        let mut n = CopyNotes::default();
        let mut lines = 0;
        for i in 0..10_000u64 {
            let t = i * 50; // away and back 20 times a second for 500 s
            n.away(t, "the gateway closed the copy's tunnel".into(), at(i, i + 1, i));
            n.tick(t + 10, at(i, i + 1, i));
            n.back(t + 20, at(i + 1, i + 1, i + 1));
            n.tick(t + 30, at(i + 1, i + 1, i + 1));
            lines += n.take().len();
        }
        assert!(lines <= 2 * (500 / 10 + 1), "{lines} lines in 500 s");
    }
}
