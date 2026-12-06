// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager's half of a cell's large fetch (GAPS S4, docs/FETCH_NODE.md "Large bodies"):
//! bookkeeping only, no rings and no mailbox — the manager does the I/O, these say what goes next.
//!
//! * [`Up`]: a request body the cell sends in parts (`CellOut::Part`, at most
//!   `spark_proto::cell::PART_OUT` each) goes on to the fetch PD as the parts of a [`K_PART`]
//!   transfer of the request's number, a part only when the PD asked for it ([`K_MORE`]
//!   [`UP_NEXT`]) — the cell is asked for its next part (`CellIn::More`) only then, so a slow
//!   site holds the cell back and the manager keeps one part of it at most. The transfer is the
//!   request's [`K_FETCH_START`] header, its deploy and nonce, head and mark (the `prefix`), then
//!   the body; the few bytes of the cell's message after the body (its timeout) are kept aside.
//!   [`UP_AGAIN`]: the PD counted the call's secrets in it — all of it again, from the cell's first
//!   part. [`UP_STOP`]: no more (answered early, refused, redirected) — and, of a transfer that
//!   may be counted (`keep`), the PD's word that it has it all: such a transfer waits for that
//!   word (or [`UP_AGAIN`]) after each pass, never taking itself for done.
//! * [`Down`]: a [`FETCH_BIG`] answer's body comes from the PD as [`K_FETCH_PIECE`]s within the
//!   room the manager gave it ([`FETCH_BIG_WINDOW`] beyond what the cell has taken), and goes to
//!   the cell as one piece of what came each time the cell asks. One that ends within its first
//!   window is an answer like any other, whole.

use crate::{FETCH_BIG_WINDOW, K_FETCH_END, K_FETCH_PIECE, K_MORE, MSG_HDR, MsgHdr, PART_MAX, StreamCredit, UP_AGAIN, UP_NEXT, UP_STOP, part};
use alloc::vec::Vec;

/// The bytes of a cell's message after a fetch's body at most (`spark_proto::cell::FETCH_TAIL_MAX`).
pub const TAIL_MAX: usize = 16;

/// What [`Up`] needs done now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpDo {
    /// put [`Up::part`] in the PD's ring (it had no room the last time: try again)
    Ring,
    /// ask the cell for its next part (`CellIn::More`)
    Cell,
    /// ask the cell for all of it again (`CellIn::Again`)
    Again,
    /// nothing until the PD's word or the cell's part
    Wait,
    /// all of the body went, and the cell's whole message is in: the request's answer is next
    Sent,
    /// the PD wants no more of it
    Stop,
}

/// Why a step of [`Up`] is refused: the other side broke the protocol (the request ends).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad;

/// A cell's request body in parts on its way to the fetch PD (see the module).
pub struct Up {
    id: u64,
    /// the transfer's bytes before the body; kept for a second pass only when one may come
    prefix: Vec<u8>,
    keep: bool,
    /// the transfer's bytes in all
    pub total: u64,
    /// the cell's message: its bytes in all, where the body starts and ends in it, what came of
    /// it this pass
    cell_total: u64,
    body_at: u64,
    body_end: u64,
    cell_got: u64,
    cell_asked: bool,
    /// transfer bytes put in the ring this pass; taken from the cell and not yet put
    sent: u64,
    held: Vec<u8>,
    /// the next part, built and not yet in the ring
    out: Option<(MsgHdr, Vec<u8>)>,
    /// the PD asked for the next part (the first one goes unasked)
    asked: bool,
    again: bool,
    stop: bool,
    passes: u8,
    tail: Vec<u8>,
}

impl Up {
    /// Request `id`'s body of `body_len` bytes at `body_at` of the cell's message of `cell_total`
    /// bytes, after `prefix` on the ring; `keep`: the PD may ask for it again (the call carries the
    /// deploy's secrets), keep the prefix for that. Then [`Up::cell_part`] with the cell's first part.
    pub fn new(id: u64, prefix: Vec<u8>, cell_total: u64, body_at: u64, body_len: u64, keep: bool) -> Option<Up> {
        let body_end = body_at.checked_add(body_len)?;
        if prefix.len() < MSG_HDR || body_end > cell_total || cell_total - body_end > TAIL_MAX as u64 {
            return None;
        }
        let total = prefix.len() as u64 + body_len;
        Some(Up { id, prefix, keep, total, cell_total, body_at, body_end, cell_got: 0, cell_asked: true, sent: 0, held: Vec::new(), out: None, asked: true, again: false, stop: false, passes: 1, tail: Vec::new() })
    }

    /// The request's number.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The cell's next part, at `offset` of its message (this pass's first: offset 0, the whole
    /// head in it). Its body bytes go on, the bytes after the body are kept ([`Up::tail`]).
    pub fn cell_part(&mut self, offset: u64, data: &[u8]) -> Result<(), Bad> {
        let end = offset.checked_add(data.len() as u64).ok_or(Bad)?;
        if !self.cell_asked || offset != self.cell_got || data.is_empty() || end > self.cell_total || offset == 0 && end < self.body_at.min(self.cell_total) {
            return Err(Bad);
        }
        self.cell_asked = false;
        self.cell_got = end;
        if offset == 0 {
            // the transfer starts with its own header and the head; the second pass sends them again
            if self.held.is_empty() && self.sent == 0 {
                self.held = if self.keep { self.prefix.clone() } else { core::mem::take(&mut self.prefix) };
            }
        }
        let cut = |x: u64| (x.clamp(offset, end) - offset) as usize;
        self.held.extend_from_slice(&data[cut(self.body_at)..cut(self.body_end)]);
        let tail = &data[cut(self.body_end)..];
        if self.tail.len() + tail.len() > TAIL_MAX {
            return Err(Bad);
        }
        self.tail.extend_from_slice(tail);
        Ok(())
    }

    /// The PD's word ([`K_MORE`] past its gate) about this transfer.
    pub fn pd_word(&mut self, h: &MsgHdr) -> Result<(), Bad> {
        if h.kind != K_MORE || h.inv != self.id {
            return Err(Bad);
        }
        match h.b {
            UP_STOP => self.stop = true,
            UP_NEXT if h.a == self.sent && self.out.is_none() && self.sent < self.total => self.asked = true,
            // once, when the PD has had it all, of a call that may be counted
            UP_AGAIN if self.keep && self.passes == 1 && self.sent == self.total && h.a == 0 => {
                self.passes = 2;
                self.again = true;
                self.sent = 0;
                self.cell_got = 0;
                self.cell_asked = false;
                self.held.clear();
                self.tail.clear();
                self.asked = true;
            }
            _ => return Err(Bad),
        }
        Ok(())
    }

    /// What to do now.
    pub fn next(&mut self) -> UpDo {
        if self.stop {
            return UpDo::Stop;
        }
        if self.again {
            self.again = false;
            self.cell_asked = true;
            return UpDo::Again;
        }
        if self.out.is_none() && self.asked && !self.held.is_empty() {
            let n = self.held.len().min(PART_MAX);
            let rest = self.held.split_off(n);
            let piece = core::mem::replace(&mut self.held, rest);
            self.out = Some((part(self.id, self.total as usize, self.sent as usize, piece.len()), piece));
            self.asked = false;
        }
        if self.out.is_some() {
            return UpDo::Ring;
        }
        let need_cell = if self.sent + (self.held.len() as u64) < self.total { self.asked } else { self.cell_got < self.cell_total };
        if need_cell && self.cell_got < self.cell_total {
            if self.cell_asked {
                return UpDo::Wait;
            }
            self.cell_asked = true;
            return UpDo::Cell;
        }
        if self.sent == self.total && self.cell_got == self.cell_total {
            // of a call with secrets the PD says what comes after a pass: again, or stop
            return if self.keep { UpDo::Wait } else { UpDo::Sent };
        }
        UpDo::Wait
    }

    /// The cell's whole message is in (this pass): its tail is all there.
    pub fn cell_all(&self) -> bool {
        self.cell_got == self.cell_total
    }

    /// The part to put in the ring ([`UpDo::Ring`]).
    pub fn part(&self) -> Option<&(MsgHdr, Vec<u8>)> {
        self.out.as_ref()
    }

    /// The ring took [`Up::part`].
    pub fn part_put(&mut self) {
        if let Some((h, _)) = self.out.take() {
            self.sent += h.len as u64;
        }
    }

    /// The bytes of the cell's message after the body (the timeout), once it is all in.
    pub fn tail(&self) -> &[u8] {
        &self.tail
    }

    /// The cell's part was asked for and has not come.
    pub fn cell_asked(&self) -> bool {
        self.cell_asked && self.cell_got < self.cell_total
    }

    /// The manager's heap this transfer holds now (the memory table).
    pub fn held(&self) -> usize {
        self.prefix.capacity() + self.held.capacity() + self.out.as_ref().map_or(0, |(_, p)| p.capacity())
    }
}

/// A [`crate::FETCH_BIG`] answer's body on its way from the fetch PD to the cell (see the module).
pub struct Down {
    pub credit: StreamCredit,
    /// the answer's head ([`crate::K_FETCH_DONE`] with [`crate::FETCH_DONE_STREAM`]), as it came
    pub head: Option<Vec<u8>>,
    buf: Vec<u8>,
    /// body bytes handed to the cell
    pub passed: u64,
    /// the PD's end: `Ok` — all of it came, `Err(code)` — it broke off (`ErrCode::code`)
    pub end: Option<Result<(), i64>>,
    /// the cell has the answer's head ([`Down::open`])
    pub opened: bool,
}

impl Default for Down {
    fn default() -> Self {
        Down::new()
    }
}

impl Down {
    pub fn new() -> Down {
        Down { credit: StreamCredit::window(FETCH_BIG_WINDOW), head: None, buf: Vec::new(), passed: 0, end: None, opened: false }
    }

    /// A [`K_FETCH_PIECE`] (past `valid_from_fetch`): taken if it is the next and within the room.
    pub fn piece(&mut self, h: &MsgHdr, data: &[u8]) -> bool {
        let ok = self.head.is_some() && h.kind == K_FETCH_PIECE && h.len as usize == data.len() && self.credit.take_piece(h);
        if ok {
            self.buf.extend_from_slice(data);
        }
        ok
    }

    /// A [`K_FETCH_END`]: taken once, after the last piece.
    pub fn end(&mut self, h: &MsgHdr) -> bool {
        let ok = self.head.is_some() && h.kind == K_FETCH_END && self.credit.take_end(h);
        if ok {
            self.end = Some(if h.a == 0 { Ok(()) } else { Err(-(h.a as i64)) });
        }
        ok
    }

    /// The answer can go to the cell: it is all here, or its first window is full.
    pub fn ready(&self) -> bool {
        self.head.is_some() && (self.end.is_some() || self.buf.len() as u64 >= FETCH_BIG_WINDOW)
    }

    /// It came whole within its first window: the body, or why it broke off. The cell gets it as
    /// any answer (a body over the plan's limit is `TooLarge`, nothing of it).
    pub fn whole(&mut self) -> Option<Result<Vec<u8>, i64>> {
        if self.opened || self.passed != 0 {
            return None;
        }
        match self.end? {
            Ok(()) => Some(Ok(core::mem::take(&mut self.buf))),
            Err(c) => Some(Err(c)),
        }
    }

    /// The answer goes to the cell open: its first bytes now, the rest in pieces.
    pub fn open(&mut self) -> Vec<u8> {
        self.opened = true;
        let b = core::mem::take(&mut self.buf);
        self.passed += b.len() as u64;
        b
    }

    /// The cell asks for more: what came since, and its end — 0: more to come, 1: this is the
    /// last, below 0: it broke off. `None`: nothing yet.
    pub fn take(&mut self) -> Option<(Vec<u8>, i32)> {
        let end = match self.end {
            None if self.buf.is_empty() => return None,
            None => 0,
            Some(Ok(())) => 1,
            Some(Err(c)) => c.clamp(i32::MIN as i64, -1) as i32,
        };
        let b = core::mem::take(&mut self.buf);
        self.passed += b.len() as u64;
        Some((b, end))
    }

    /// Room for more ([`crate::K_FETCH_MORE`] `a`), when it is worth a message.
    pub fn more(&mut self) -> Option<u64> {
        self.credit.more_by(self.passed, FETCH_BIG_WINDOW)
    }

    /// The manager's heap this answer holds now (the memory table).
    pub fn held(&self) -> usize {
        self.buf.capacity() + self.head.as_ref().map_or(0, |h| h.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FETCH_PIECE_MAX, more};
    use alloc::vec;

    /// A cell's message: `head` bytes, the body, `tail` bytes.
    fn msg(head: usize, body: &[u8], tail: usize) -> Vec<u8> {
        let mut m = vec![0xAA; head];
        m.extend_from_slice(body);
        m.extend(core::iter::repeat_n(0xEE, tail));
        m
    }

    fn body(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    /// Runs an upload: the cell in parts of `cell_part`, the PD asking after each part it got
    /// (`again`: once more from the start after it had all). What the PD got of the body, the
    /// passes, the most the relay held.
    fn run(head: usize, b: &[u8], tail: usize, cell_part: usize, prefix: usize, again: bool, ring_room: &mut dyn FnMut() -> bool) -> (Vec<u8>, u8, usize, Vec<u8>) {
        let m = msg(head, b, tail);
        let mut up = Up::new(7, vec![0x11; prefix], m.len() as u64, head as u64, b.len() as u64, again).unwrap();
        let mut cell_at = 0usize;
        up.cell_part(0, &m[..cell_part.min(m.len())]).unwrap();
        cell_at += cell_part.min(m.len());
        let mut got = Vec::new();
        let mut passes = 1;
        let mut most = 0;
        for _ in 0..100_000 {
            most = most.max(up.held());
            match up.next() {
                UpDo::Ring => {
                    if !ring_room() {
                        continue;
                    }
                    let (h, p) = up.part().unwrap().clone();
                    assert!(h.part_ok(crate::FETCH_UP_MAX) && h.inv == 7 && h.b == up.total, "{h:?}");
                    assert_eq!(h.a as usize, got.len());
                    got.extend_from_slice(&p);
                    up.part_put();
                    // the PD: the next one, unless it has all
                    if (got.len() as u64) < up.total {
                        up.pd_word(&more(7, got.len(), false)).unwrap();
                    } else if again && passes == 1 {
                        passes = 2;
                        let mut w = more(7, 0, false);
                        w.b = UP_AGAIN;
                        up.pd_word(&w).unwrap();
                        got.clear();
                    } else if again {
                        // of a call with secrets: the PD's word that it has it all
                        assert_eq!(up.next(), UpDo::Wait, "it waits for the word");
                        up.pd_word(&more(7, got.len(), true)).unwrap();
                        assert!(up.cell_all());
                        return (got, passes, most, up.tail().to_vec());
                    }
                }
                UpDo::Cell => {
                    let n = cell_part.min(m.len() - cell_at);
                    up.cell_part(cell_at as u64, &m[cell_at..cell_at + n]).unwrap();
                    cell_at += n;
                }
                UpDo::Again => {
                    cell_at = cell_part.min(m.len());
                    up.cell_part(0, &m[..cell_at]).unwrap();
                }
                UpDo::Sent => return (got, passes, most, up.tail().to_vec()),
                UpDo::Wait => panic!("waits on nothing at {cell_at} of {}", m.len()),
                UpDo::Stop => panic!("stop"),
            }
        }
        panic!("no end");
    }

    #[test]
    fn a_body_in_parts_goes_on_part_by_part_with_its_prefix_in_front() {
        const PART_OUT: usize = 192 << 10;
        for (head, n, tail, prefix) in [(100, 5 << 20, 3, 300), (100, 1, 1, 100), (64 << 10, 3 << 20, 11, (64 << 10) + 200), (50, PART_OUT - 50, 0, 64), (50, PART_OUT - 52, 2, 64), (10, 2 * PART_OUT, 9, 64)] {
            let b = body(n);
            let (got, passes, most, t) = run(head, &b, tail, PART_OUT, prefix, false, &mut || true);
            assert_eq!(passes, 1);
            assert_eq!(&got[..prefix], &vec![0x11; prefix][..], "the start's header and head first");
            assert!(got[prefix..] == b[..], "the body whole and in order ({n})");
            assert_eq!(t, vec![0xEE; tail], "the timeout aside");
            assert!(most <= 2 * PART_MAX + prefix + (64 << 10), "one part or so in hand: {most}");
        }
    }

    #[test]
    fn asked_again_it_all_goes_again_the_same() {
        let b = body(3 << 20);
        let mut full = 0;
        // the ring has no room every third try: the part waits and goes, never twice
        let mut room = || {
            full += 1;
            full % 3 != 0
        };
        let (got, passes, _, t) = run(200, &b, 5, 192 << 10, 400, true, &mut room);
        assert_eq!(passes, 2);
        assert!(got[400..] == b[..] && got[..400] == [0x11; 400][..]);
        assert_eq!(t.len(), 5);
    }

    #[test]
    fn the_other_side_out_of_step_is_refused() {
        let m = msg(100, &body(1000), 2);
        let new = |keep| Up::new(3, vec![1; 64], m.len() as u64, 100, 1000, keep).unwrap();
        assert!(Up::new(3, vec![1; 10], 10, 0, 0, false).is_none(), "a prefix shorter than a header");
        assert!(Up::new(3, vec![1; 64], 2000, 100, 1000, false).is_none(), "more after the body than a timeout");
        let mut up = new(false);
        assert_eq!(up.cell_part(0, &m[..50]), Err(Bad), "the first part without the whole head");
        let mut up2 = new(false);
        assert_eq!(up2.cell_part(10, &m[10..60]), Err(Bad), "not the first");
        up.cell_part(0, &m[..300]).unwrap();
        assert_eq!(up.cell_part(300, &m[300..400]), Err(Bad), "a part not asked for");
        assert_eq!(up.next(), UpDo::Ring);
        assert_eq!(up.pd_word(&more(3, 0, false)), Err(Bad), "next while a part waits for the ring");
        up.part_put();
        assert_eq!(up.pd_word(&more(3, 5, false)), Err(Bad), "not where the transfer is");
        assert_eq!(up.pd_word(&more(4, 264, false)), Err(Bad), "another transfer");
        let mut w = more(3, 0, false);
        w.b = UP_AGAIN;
        assert_eq!(up.pd_word(&w), Err(Bad), "again: not of a call without secrets, nor before the end");
        up.pd_word(&more(3, 264, false)).unwrap();
        assert_eq!(up.next(), UpDo::Cell);
        assert_eq!(up.next(), UpDo::Wait, "asked once");
        assert!(up.cell_asked());
        up.pd_word(&more(3, 0, true)).unwrap();
        assert_eq!(up.next(), UpDo::Stop);
    }

    #[test]
    fn an_answer_comes_whole_within_its_window_or_open_in_pieces() {
        let ph = |off: u64, n: usize| MsgHdr { inv: 5, a: off, ..MsgHdr::new(K_FETCH_PIECE, n) };
        let end = |a: u64, total: u64| MsgHdr { inv: 5, a, b: total, ..MsgHdr::new(K_FETCH_END, 0) };
        // small: whole
        let mut d = Down::new();
        assert!(!d.piece(&ph(0, 10), &[1; 10]), "no piece before the head");
        d.head = Some(vec![1, 2]);
        assert!(d.piece(&ph(0, 10), &[1; 10]) && !d.ready());
        assert!(!d.piece(&ph(0, 10), &[1; 10]), "not the next");
        assert!(d.end(&end(0, 10)) && d.ready());
        assert_eq!(d.whole(), Some(Ok(vec![1; 10])));
        // over the limit within the window: the error, nothing of it
        let mut d = Down::new();
        d.head = Some(vec![]);
        assert!(d.piece(&ph(0, 100), &[1; 100]) && d.end(&end(5, 100)));
        assert_eq!(d.whole(), Some(Err(-5)));
        // large: the window fills, nothing more comes until the cell takes some
        let mut d = Down::new();
        d.head = Some(vec![]);
        let mut at = 0u64;
        while d.credit.next < d.credit.limit {
            let n = FETCH_PIECE_MAX.min((d.credit.limit - d.credit.next) as usize);
            assert!(d.piece(&ph(at, n), &vec![2; n]));
            at += n as u64;
        }
        assert!(!d.piece(&ph(at, 1), &[2]), "past the room");
        assert!(d.ready() && d.whole().is_none());
        assert_eq!(d.open().len() as u64, FETCH_BIG_WINDOW);
        assert!(d.held() < 1024, "handed over");
        assert_eq!(d.take(), None, "nothing new yet");
        let upto = d.more().unwrap();
        assert_eq!(upto, 2 * FETCH_BIG_WINDOW);
        assert_eq!(d.more(), None, "once");
        assert!(d.piece(&ph(at, 1000), &[3; 1000]));
        assert_eq!(d.take(), Some((vec![3; 1000], 0)));
        assert!(d.end(&end(0, at + 1000)));
        assert_eq!(d.take(), Some((vec![], 1)), "the end");
        // broken off after some went: the error with the last bytes
        let mut d = Down::new();
        d.head = Some(vec![]);
        assert!(d.piece(&ph(0, 10), &[1; 10]));
        d.open();
        assert!(d.piece(&ph(10, 5), &[1; 5]) && d.end(&end(6, 15)));
        assert_eq!(d.take(), Some((vec![1; 5], -6)));
    }

    #[test]
    fn wrapped_high_offset_piece_is_refused_without_overflow() {
        let mut d = Down::new();
        d.head = Some(vec![]);
        for off in [u64::MAX, u64::MAX - 10, u64::MAX - 127] {
            let h = MsgHdr { inv: 5, a: off, ..MsgHdr::new(K_FETCH_PIECE, 64) };
            assert!(!d.piece(&h, &[0x55; 64]), "wrapped offset {off:#x} must be refused");
        }
        assert_eq!(d.held(), 0);
    }
}
