// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager's relay of a cell's large fetch (`spark_bmsg::relay`): [`Up`] — a request
//! body in parts from the cell to the fetch PD — and [`Down`] — a `FETCH_BIG` answer's pieces from
//! the PD to the cell — driven with a cell and a PD that do anything at any time: the right step,
//! parts and words out of their place, again and stop at any point, a ring with no room.
//!
//! Checked: no panic; of [`Up`]: every part put in the ring passes the PD's gate (`part_ok`), is
//! the next of this pass and is the transfer's bytes there (the prefix, then the body — never the
//! cell's head or tail); the tail kept is the cell's bytes after the body; the right step of an
//! honest side is never refused; it holds about a part (`held` within twice prefix + `PART_OUT` +
//! `PART_MAX`); with both sides honest from any point on it ends (`Sent`, or `Stop` after the PD's
//! word of a counted call) with all of the transfer. Of [`Down`]: what the cell gets is the PD's
//! bytes in order, within the room the manager gave (`FETCH_BIG_WINDOW` past what the cell took),
//! whole only when it ended within its first window; with both honest it ends with all of it.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_bmsg::relay::{Down, Up, UpDo, TAIL_MAX};
use spark_bmsg::{more, MsgHdr, FETCH_BIG_WINDOW, FETCH_PIECE_MAX, FETCH_UP_MAX, K_FETCH_END, K_FETCH_PIECE, MSG_HDR, PART_MAX, UP_AGAIN, UP_STOP};
use spark_proto::cell::PART_OUT;

struct In<'a>(&'a [u8]);
impl In<'_> {
    fn u8(&mut self) -> u8 {
        let Some((&b, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        b
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn byte(salt: u8, i: u64) -> u8 {
    (i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8 ^ salt
}

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    if i.u8() & 1 == 0 {
        up(&mut i)
    } else {
        down(&mut i)
    }
});

const ID: u64 = 7;

/// The cell's side and the PD's side of an upload, and what the PD has of it.
struct UpWorld {
    up: Up,
    /// the cell's message; the transfer's bytes (the prefix, then the body)
    m: Vec<u8>,
    want: Vec<u8>,
    body_at: usize,
    body_end: usize,
    part: usize,
    /// the cell's bytes sent this pass
    cell_at: usize,
    /// what the PD got this pass, and whether it asked for the next of it
    got: Vec<u8>,
    pd_asked: bool,
    passes: u8,
    /// the PD asks for it all again once (a call with secrets counted)
    pd_again: bool,
    room: bool,
    /// refused, or the PD's stop: the request ends
    over: bool,
    sent: bool,
}

impl UpWorld {
    fn bound(&self) {
        let most = 2 * (self.want.len() - (self.body_end - self.body_at) + PART_OUT + PART_MAX);
        assert!(self.up.held() <= most, "the relay holds {} (bound {most})", self.up.held());
    }

    /// The cell's honest next part (the first of a pass: at least its head).
    fn cell(&mut self) -> Result<(), ()> {
        let n = if self.cell_at == 0 { self.part.max(self.body_at) } else { self.part }.min(self.m.len() - self.cell_at);
        let at = self.cell_at;
        self.up.cell_part(at as u64, &self.m[at..at + n]).map_err(|_| ())?;
        self.cell_at += n;
        Ok(())
    }

    fn word(&mut self, h: &MsgHdr) -> Result<(), ()> {
        // the manager's gate first, as the ring's reader
        if !h.valid_from_fetch() {
            return Ok(());
        }
        let r = self.up.pd_word(h).map_err(|_| ());
        if r.is_ok() {
            match h.b {
                UP_STOP => self.over = true,
                UP_AGAIN => {
                    self.got.clear();
                    self.passes += 1;
                    self.pd_asked = true;
                    self.cell_at = 0;
                }
                _ => self.pd_asked = true,
            }
        }
        r
    }

    /// What the relay says, done honestly. `false`: nothing to do (it waits on the other side).
    fn step(&mut self) -> bool {
        match self.up.next() {
            UpDo::Ring => {
                if !self.room {
                    self.room = true;
                    return true;
                }
                let (h, p) = self.up.part().expect("a part to put").clone();
                assert!(h.part_ok(FETCH_UP_MAX) && h.inv == ID && h.b == self.want.len() as u64, "{h:?}");
                assert_eq!(h.a as usize, self.got.len(), "the next part of the pass");
                let at = self.got.len();
                assert!(p == self.want[at..at + p.len()], "the transfer's bytes at {at} (pass {})", self.passes);
                self.got.extend_from_slice(&p);
                self.up.part_put();
                self.pd_asked = false;
                // the PD: the next, unless it has all
                if self.got.len() < self.want.len() {
                    let w = more(ID, self.got.len(), false);
                    self.word(&w).expect("the PD's next asked for where it is");
                }
                true
            }
            UpDo::Cell => {
                self.cell().expect("the part asked for");
                true
            }
            UpDo::Again => {
                self.cell_at = 0;
                self.cell().expect("the first part again");
                true
            }
            UpDo::Sent => {
                assert!(self.got == self.want, "all of it went ({} of {})", self.got.len(), self.want.len());
                assert!(self.up.cell_all() && self.up.tail() == &self.m[self.body_end..], "the tail aside");
                self.sent = true;
                false
            }
            UpDo::Stop => {
                self.over = true;
                false
            }
            UpDo::Wait => {
                if self.up.cell_asked() {
                    self.cell().expect("the part asked for");
                    return true;
                }
                if self.got.len() < self.want.len() {
                    if self.pd_asked {
                        return false;
                    }
                    let w = more(ID, self.got.len(), false);
                    self.word(&w).expect("the PD asks for where it is");
                    return true;
                }
                if self.up.cell_all() {
                    // the PD has all of a counted call: again once, or its word that it has it
                    assert!(self.got == self.want, "all of it went");
                    let mut w = more(ID, 0, false);
                    if self.pd_again && self.passes == 1 {
                        w.b = UP_AGAIN;
                    } else {
                        w = more(ID, self.got.len(), true);
                    }
                    self.word(&w).expect("the PD's word after a pass");
                    return true;
                }
                false
            }
        }
    }
}

fn up(i: &mut In) {
    let salt = i.u8();
    let flags = i.u8();
    let keep = flags & 1 != 0;
    // the cell's message has its own header and the request's head before the body
    let head = 1 + (i.u16() % 2048) as usize;
    let body_len = match flags >> 1 & 3 {
        0 => i.u16() as usize,
        1 => i.u32() as usize % (1 << 20),
        2 => PART_OUT * (1 + (flags >> 3 & 3) as usize) - head + (i.u8() as usize % 3) - 1,
        _ => i.u8() as usize,
    };
    let tail = (i.u8() as usize) % (TAIL_MAX + 1);
    let prefix_len = MSG_HDR + (i.u16() % 4096) as usize;
    let part = match i.u8() % 4 {
        0 => PART_OUT,
        1 => 1 + i.u8() as usize,
        2 => 1 + i.u32() as usize % PART_OUT,
        _ => 1 + i.u16() as usize,
    };
    let m: Vec<u8> = (0..(head + body_len + tail) as u64).map(|x| byte(salt, x)).collect();
    // a few thousand parts at most (the drain's steps are bounded)
    let part = part.max(m.len() / 2000);
    let prefix: Vec<u8> = (0..prefix_len as u64).map(|x| byte(!salt, x)).collect();
    let mut want = prefix.clone();
    want.extend_from_slice(&m[head..head + body_len]);
    let Some(up) = Up::new(ID, prefix, m.len() as u64, head as u64, body_len as u64, keep) else {
        panic!("a request of {} bytes, head {head} tail {tail}", m.len());
    };
    let mut w = UpWorld { up, m, want, body_at: head, body_end: head + body_len, part, cell_at: 0, got: vec![], pd_asked: true, passes: 1, pd_again: flags & 0x20 != 0, room: true, over: false, sent: false };
    w.cell().expect("the first part");

    // the two sides as the input says
    let mut ops = 0;
    while !i.done() && !w.over && !w.sent && ops < 4000 {
        ops += 1;
        w.bound();
        let op = i.u8();
        let r = match op % 8 {
            0 => {
                w.room = false;
                Ok(())
            }
            // the cell: a part anywhere (its bytes), asked for or not
            1 => {
                let at = match i.u8() % 4 {
                    0 => w.cell_at,
                    1 => w.cell_at.saturating_sub(i.u8() as usize),
                    2 => w.cell_at + i.u8() as usize,
                    _ => i.u32() as usize % (w.m.len() + 2),
                };
                let n = match i.u8() % 3 {
                    0 => w.part,
                    1 => i.u8() as usize,
                    _ => i.u32() as usize % (PART_OUT + 1),
                };
                let at = at.min(w.m.len());
                let n = n.min(w.m.len() - at);
                let r = w.up.cell_part(at as u64, &w.m[at..at + n]).map_err(|_| ());
                if r.is_ok() {
                    w.cell_at = at + n;
                }
                r
            }
            // the PD: any word
            2 => {
                let a = match i.u8() % 4 {
                    0 => w.got.len() as u64,
                    1 => 0,
                    2 => (w.got.len() as u64).wrapping_add(i.u8() as u64).wrapping_sub(128),
                    _ => i.u32() as u64,
                };
                let mut h = more(ID, 0, false);
                (h.a, h.b) = (a, (i.u8() % 4) as u64);
                if i.u8() & 7 == 0 {
                    h.inv = i.u8() as u64;
                }
                w.word(&h)
            }
            3 => w.word(&more(ID, 0, true)),
            4 => {
                let mut h = more(ID, 0, false);
                h.b = UP_AGAIN;
                w.word(&h)
            }
            _ => {
                for _ in 0..1 + op / 8 {
                    if !w.step() {
                        break;
                    }
                }
                Ok(())
            }
        };
        if r.is_err() {
            // refused: the request ends
            return;
        }
    }
    // both sides honest from here: it ends, with all of it
    for _ in 0..100_000 {
        w.bound();
        if w.over || w.sent {
            break;
        }
        if !w.step() {
            break;
        }
    }
    if std::env::var_os("FUZZ_DEBUG").is_some() {
        eprintln!("up: keep {keep} passes {} got {} of {} sent {} over {} cell {} of {}", w.passes, w.got.len(), w.want.len(), w.sent, w.over, w.cell_at, w.m.len());
    }
    if w.over {
        return;
    }
    if !w.sent {
        // a counted call waits for the PD's word: it had it all, and said so (`over`) — or not yet
        panic!("stuck: then {:?}, got {} of {}, cell {} of {}, asked {}, pass {}", w.up.next(), w.got.len(), w.want.len(), w.cell_at, w.m.len(), w.pd_asked, w.passes);
    }
}

/// A `FETCH_BIG` answer: the PD's side (its credit and its bytes), the cell's side.
fn down(i: &mut In) {
    let salt = i.u8();
    let len = match i.u8() % 4 {
        0 => i.u16() as u64,
        1 => i.u32() as u64 % (1 << 20),
        2 => FETCH_BIG_WINDOW + (i.u8() as u64) - 128,
        _ => i.u8() as u64,
    };
    let code = i.u8() as u64 % 10;
    let mut d = Down::new();
    let mut pd = spark_bmsg::StreamCredit::window(FETCH_BIG_WINDOW);
    let mut cell: Vec<u8> = Vec::new();
    let mut cell_end: Option<i32> = None;
    let mut whole = false;
    let mut broke = false;
    let piece = |a: u64, n: usize| -> (MsgHdr, Vec<u8>) {
        let mut h = MsgHdr::new(K_FETCH_PIECE, n);
        (h.inv, h.a) = (ID, a);
        (h, (0..n as u64).map(|j| byte(salt, a.wrapping_add(j))).collect())
    };
    let end = |a: u64, b: u64| {
        let mut h = MsgHdr::new(K_FETCH_END, 0);
        (h.inv, h.a, h.b) = (ID, a, b);
        h
    };
    // the manager: a message from the PD past its gate; out of place, the answer ends
    let take = |d: &mut Down, h: &MsgHdr, p: &[u8], broke: &mut bool| {
        if !h.valid_from_fetch() {
            return;
        }
        let ok = if h.kind == K_FETCH_PIECE { d.piece(h, p) } else { d.end(h) };
        if !ok && d.end.is_none() {
            d.end = Some(Err(-9));
            *broke = true;
        }
    };
    // the cell takes what there is, as the manager hands it
    let give = |d: &mut Down, cell: &mut Vec<u8>, cell_end: &mut Option<i32>, whole: &mut bool| {
        if cell_end.is_some() || *whole {
            return;
        }
        if !d.opened {
            if !d.ready() {
                return;
            }
            if let Some(w) = d.whole() {
                *whole = true;
                if let Ok(b) = w {
                    cell.extend_from_slice(&b);
                }
                return;
            }
            let b = d.open();
            cell.extend_from_slice(&b);
            return;
        }
        if let Some((b, e)) = d.take() {
            cell.extend_from_slice(&b);
            if e != 0 {
                *cell_end = Some(e);
            }
        }
    };
    // the cell's bytes looked at so far
    let mut seen = 0usize;
    let mut check = |d: &Down, cell: &[u8]| {
        assert!(d.credit.next - d.passed <= FETCH_BIG_WINDOW, "within the room: {} came, {} passed", d.credit.next, d.passed);
        assert!(d.held() <= 2 * FETCH_BIG_WINDOW as usize + 64, "held {}", d.held());
        assert!(cell.len() as u64 <= d.credit.next && cell[seen..].iter().enumerate().all(|(x, &b)| b == byte(salt, (seen + x) as u64)), "the PD's bytes in order");
        seen = cell.len();
    };
    let mut ops = 0;
    while !i.done() && ops < 4000 {
        ops += 1;
        check(&d, &cell);
        let op = i.u8();
        match op % 8 {
            // the head (K_FETCH_DONE with FETCH_DONE_STREAM)
            0 => d.head = Some(vec![1; (i.u8() % 64) as usize]),
            // the PD: a piece anywhere
            1 => {
                let a = match i.u8() % 3 {
                    0 => pd.next,
                    1 => pd.next.wrapping_add(i.u8() as u64).wrapping_sub(128),
                    _ => i.u32() as u64,
                };
                let n = match i.u8() % 3 {
                    0 => FETCH_PIECE_MAX,
                    1 => i.u8() as usize,
                    _ => i.u32() as usize % (FETCH_PIECE_MAX + 2),
                };
                let (h, p) = piece(a, n);
                take(&mut d, &h, &p, &mut broke);
                if d.credit.next > pd.next {
                    pd.next = d.credit.next;
                }
            }
            2 => {
                let h = end(i.u8() as u64 % 12, if i.u8() & 1 == 0 { pd.next } else { i.u32() as u64 });
                take(&mut d, &h, &[], &mut broke);
            }
            3 => give(&mut d, &mut cell, &mut cell_end, &mut whole),
            4 => {
                if let Some(upto) = d.more() {
                    pd.allow(upto);
                }
            }
            _ => {
                // the PD honestly: its next piece within the room
                for _ in 0..1 + op / 8 {
                    let n = pd.room().min((len - pd.next.min(len)) as usize);
                    if n == 0 || pd.ended {
                        break;
                    }
                    let (h, p) = piece(pd.next, n);
                    take(&mut d, &h, &p, &mut broke);
                    pd.sent(n);
                }
            }
        }
    }
    // honest from here: the PD sends the rest within its room and its end, the cell takes it all
    d.head.get_or_insert_with(Vec::new);
    for _ in 0..100_000 {
        check(&d, &cell);
        if cell_end.is_some() || whole {
            break;
        }
        let n = pd.room().min((len - pd.next.min(len)) as usize);
        if n > 0 && d.end.is_none() {
            let (h, p) = piece(pd.next, n);
            take(&mut d, &h, &p, &mut broke);
            pd.sent(n);
        } else if pd.next >= len && d.end.is_none() {
            let h = end(code, pd.next);
            take(&mut d, &h, &[], &mut broke);
        }
        give(&mut d, &mut cell, &mut cell_end, &mut whole);
        if let Some(upto) = d.more() {
            pd.allow(upto);
        }
    }
    check(&d, &cell);
    if std::env::var_os("FUZZ_DEBUG").is_some() {
        eprintln!("down: len {len} came {} cell {} whole {whole} end {cell_end:?} broke {broke}", d.credit.next, cell.len());
    }
    assert!(cell_end.is_some() || whole, "ends: {} came of {len}, {} passed, end {:?}", d.credit.next, d.passed, d.end);
    if whole {
        assert!(d.passed == 0 && d.credit.next <= FETCH_BIG_WINDOW, "whole only within the first window");
    }
    // an honest PD from the start, its end Ok: all of it
    if !broke && d.end == Some(Ok(())) && d.credit.next == len {
        assert_eq!(cell.len() as u64, len, "all of it reached the cell");
    }
}
