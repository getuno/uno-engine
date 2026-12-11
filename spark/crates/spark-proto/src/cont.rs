// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Continuations: one message in parts (docs/KV_LARGE_VALUES.md "step 3", GAPS D1b and S3b).
//!
//! A channel of a cell system carries one bounded message at a time: the manager ↔ cell mailbox
//! (1 MiB a cell), a `spark-bmsg` ring (2 MiB a pair of PDs). A message that fits stays one
//! message, as before. A larger one — a KV value of 1 MiB with its call around it, an HTTP body of
//! 10 MiB — travels as **parts**: each names the `total` length of the whole message and its own
//! `offset` in it (the sequence number, in bytes), the first one has offset 0. The receiver puts
//! them together with an [`Assembly`], which owns the buffer and its bound:
//!
//! * the bound (`limit`) is the receiver's, set before the first byte is kept — a `total` over it
//!   is refused on the first part and nothing is taken;
//! * parts come in order, each once: an offset that is not the count of bytes so far, a `total`
//!   that changed, an empty part or one that runs past `total` ends the message (the sender is
//!   broken or hostile; what was gathered is freed);
//! * a part with offset 0 always starts a new message: whatever was half-gathered is dropped, so a
//!   sender that gave up needs no word for it. `total` 0 says so explicitly ([`Push::Dropped`]).
//!
//! The same state machine serves every channel; the framing of a part is the channel's:
//! `CellIn::Part` / `CellOut::Part` in the mailbox ([`crate::cell`]), `K_PART` on a ring
//! (`spark-bmsg`). Who waits for whom (back-pressure) is the channel's too — see the document.

use alloc::vec::Vec;

/// Why a part was not taken. The message it belonged to is over; nothing of it is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `total` is over the receiver's bound: refused before a byte was kept.
    TooLarge,
    /// Not the next part of the open message: a gap, a repeat, a `total` that changed, or a part
    /// past the first with no message open.
    OutOfOrder,
    /// An empty part, or one that runs past `total`.
    Malformed,
    /// The receiver has no memory for `total` bytes now.
    NoMemory,
}

/// What became of one part.
#[derive(Debug, PartialEq, Eq)]
pub enum Push {
    /// Kept; the message is not whole yet.
    More,
    /// The last part: the whole message.
    Whole(Vec<u8>),
    /// `total` 0: the sender gave the message up; whatever was gathered is freed.
    Dropped,
    Refused(Refusal),
}

/// Gathers one message from its parts. One message at a time: a channel that interleaves several
/// (a ring with many requests) keeps one `Assembly` per message it has agreed to take.
pub struct Assembly {
    limit: usize,
    total: usize,
    buf: Vec<u8>,
}

impl Assembly {
    /// `limit`: the largest whole message taken, in bytes.
    pub const fn new(limit: usize) -> Assembly {
        Assembly { limit, total: 0, buf: Vec::new() }
    }

    /// The bound given at [`Assembly::new`].
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// A message is half-gathered.
    pub fn open(&self) -> bool {
        self.total != 0
    }

    /// Bytes gathered of the open message (the offset the next part must have).
    pub fn got(&self) -> usize {
        self.buf.len()
    }

    /// The open message's whole length (0: none open).
    pub fn total(&self) -> usize {
        self.total
    }

    /// The bytes reserved for the open message (Kani proofs only).
    #[cfg(kani)]
    pub(crate) fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Forget the open message and free its buffer.
    pub fn clear(&mut self) {
        self.total = 0;
        self.buf = Vec::new();
    }

    /// One part: `data` at `offset` of a message of `total` bytes.
    pub fn push(&mut self, total: usize, offset: usize, data: &[u8]) -> Push {
        if total == 0 {
            self.clear();
            return Push::Dropped;
        }
        if offset == 0 {
            // A new message; a half-gathered one is dropped with no word from the sender.
            self.clear();
            if total > self.limit {
                return Push::Refused(Refusal::TooLarge);
            }
            if data.is_empty() || data.len() > total {
                return Push::Refused(Refusal::Malformed);
            }
            let mut buf = Vec::new();
            if buf.try_reserve_exact(total).is_err() {
                return Push::Refused(Refusal::NoMemory);
            }
            buf.extend_from_slice(data);
            if data.len() == total {
                return Push::Whole(buf);
            }
            self.total = total;
            self.buf = buf;
            return Push::More;
        }
        if self.total == 0 || total != self.total || offset != self.buf.len() {
            self.clear();
            return Push::Refused(Refusal::OutOfOrder);
        }
        if data.is_empty() || data.len() > self.total - offset {
            self.clear();
            return Push::Refused(Refusal::Malformed);
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() < self.total {
            return Push::More;
        }
        self.total = 0;
        Push::Whole(core::mem::take(&mut self.buf))
    }
}

/// The parts of a message of `len` bytes cut into pieces of at most `part` bytes (`part` ≥ 1):
/// `(offset, length)` of each, in order. A message of 0 bytes has none.
pub fn pieces(len: usize, part: usize) -> Pieces {
    Pieces { at: 0, len, part: part.max(1) }
}

/// [`pieces`].
#[derive(Clone, Debug)]
pub struct Pieces {
    at: usize,
    len: usize,
    part: usize,
}

impl Iterator for Pieces {
    type Item = (usize, usize);
    fn next(&mut self) -> Option<(usize, usize)> {
        if self.at >= self.len {
            return None;
        }
        let n = (self.len - self.at).min(self.part);
        let at = self.at;
        self.at += n;
        Some((at, n))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;

    fn msg(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn a_message_in_parts_comes_out_whole_whatever_the_part_size() {
        for (len, part) in [(1usize, 1usize), (10, 3), (10, 10), (10, 64), (1 << 20, 256 << 10), ((1 << 20) + 4096, 192 << 10), (300_001, 7919)] {
            let m = msg(len);
            let mut a = Assembly::new(len);
            let mut out = None;
            let n = pieces(len, part).count();
            for (i, (off, k)) in pieces(len, part).enumerate() {
                match a.push(len, off, &m[off..off + k]) {
                    Push::More => {
                        assert!(i + 1 < n && a.open());
                        assert_eq!(a.got(), off + k);
                    }
                    Push::Whole(v) => {
                        assert_eq!(i + 1, n);
                        out = Some(v);
                    }
                    x => panic!("{x:?}"),
                }
            }
            assert_eq!(out.as_deref(), Some(&m[..]), "len {len} part {part}");
            assert!(!a.open() && a.got() == 0, "nothing is kept once the message is handed over");
        }
    }

    #[test]
    fn pieces_cover_the_message_once_in_order() {
        assert_eq!(pieces(0, 4).count(), 0);
        assert_eq!(pieces(10, 4).collect::<Vec<_>>(), vec![(0, 4), (4, 4), (8, 2)]);
        assert_eq!(pieces(8, 4).collect::<Vec<_>>(), vec![(0, 4), (4, 4)]);
        assert_eq!(pieces(3, 0).collect::<Vec<_>>(), vec![(0, 1), (1, 1), (2, 1)], "a part of 0 bytes would never end");
    }

    #[test]
    fn a_total_over_the_bound_is_refused_before_anything_is_kept() {
        let mut a = Assembly::new(100);
        assert_eq!(a.push(101, 0, &[1; 50]), Push::Refused(Refusal::TooLarge));
        assert!(!a.open() && a.got() == 0);
        // the parts that follow a refused start are nobody's
        assert_eq!(a.push(101, 50, &[1; 51]), Push::Refused(Refusal::OutOfOrder));
        // a declared length no machine has: refused by the bound, not by the allocator
        assert_eq!(a.push(usize::MAX, 0, &[1]), Push::Refused(Refusal::TooLarge));
        // the bound itself is taken
        assert_eq!(a.push(100, 0, &[7; 100]), Push::Whole(vec![7; 100]));
    }

    #[test]
    fn gaps_repeats_and_a_changed_total_end_the_message() {
        let m = msg(30);
        // a gap
        let mut a = Assembly::new(64);
        assert_eq!(a.push(30, 0, &m[..10]), Push::More);
        assert_eq!(a.push(30, 20, &m[20..]), Push::Refused(Refusal::OutOfOrder));
        assert!(!a.open(), "what was gathered is freed");
        // and the rest of that message does not revive it
        assert_eq!(a.push(30, 10, &m[10..20]), Push::Refused(Refusal::OutOfOrder));
        // a repeat
        assert_eq!(a.push(30, 0, &m[..10]), Push::More);
        assert_eq!(a.push(30, 10, &m[10..20]), Push::More);
        assert_eq!(a.push(30, 10, &m[10..20]), Push::Refused(Refusal::OutOfOrder));
        // the total changed on the way
        assert_eq!(a.push(30, 0, &m[..10]), Push::More);
        assert_eq!(a.push(31, 10, &m[10..20]), Push::Refused(Refusal::OutOfOrder));
        // past the end, and empty
        assert_eq!(a.push(30, 0, &m[..20]), Push::More);
        assert_eq!(a.push(30, 20, &[0; 11]), Push::Refused(Refusal::Malformed));
        assert_eq!(a.push(30, 0, &m[..20]), Push::More);
        assert_eq!(a.push(30, 20, &[]), Push::Refused(Refusal::Malformed));
        assert_eq!(a.push(30, 0, &[]), Push::Refused(Refusal::Malformed));
        assert_eq!(a.push(5, 0, &[0; 6]), Push::Refused(Refusal::Malformed));
        assert!(!a.open());
    }

    #[test]
    fn a_new_start_or_a_drop_replaces_a_half_gathered_message() {
        let (m, n) = (msg(30), msg(12));
        let mut a = Assembly::new(64);
        assert_eq!(a.push(30, 0, &m[..10]), Push::More);
        // the sender gave up and started another: no word needed
        assert_eq!(a.push(12, 0, &n[..6]), Push::More);
        assert_eq!((a.total(), a.got()), (12, 6));
        assert_eq!(a.push(12, 6, &n[6..]), Push::Whole(n.clone()));
        // or it said so
        assert_eq!(a.push(30, 0, &m[..10]), Push::More);
        assert_eq!(a.push(0, 0, &[]), Push::Dropped);
        assert!(!a.open() && a.got() == 0);
        assert_eq!(a.push(30, 10, &m[10..]), Push::Refused(Refusal::OutOfOrder));
    }

    #[test]
    fn any_sequence_of_parts_keeps_the_bound_and_never_panics() {
        // a cheap deterministic generator: no part, in any order, makes the buffer pass the bound
        // or hands over a message that is not exactly `total` bytes
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let limit = 4096;
        let mut a = Assembly::new(limit);
        let data = vec![0xa5u8; 8192];
        for _ in 0..200_000 {
            let total = match next() % 8 {
                0 => 0,
                1 => next() as usize,
                2 => a.total(),
                _ => (next() % 6000) as usize,
            };
            let offset = match next() % 4 {
                0 => 0,
                1 => a.got(),
                _ => (next() % 6000) as usize,
            };
            let n = (next() % 2048) as usize;
            match a.push(total, offset, &data[..n]) {
                Push::Whole(v) => assert!(v.len() == total && total <= limit),
                Push::More => assert!(a.open() && a.got() < a.total() && a.total() <= limit),
                Push::Dropped | Push::Refused(_) => assert!(!a.open() && a.got() == 0),
            }
            assert!(a.got() <= limit);
        }
    }
}
