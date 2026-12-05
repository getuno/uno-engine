// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Answers of unknown length (`spark_bmsg::PART_OPEN`) from a manager that sends whatever
//! the input says: real clients over TCP/TLS (`tests/common::World`), the edge, `cells::Link` on two
//! real rings, and on their other ends a manager that answers each client's request with any
//! sequence of open parts — first parts with any head, any offsets, lengths and ends, parts nobody
//! asked for, aborts, whole answers and parts of known length in between — at any pace, while the
//! clients read at theirs (paused, slow, HTTP/1.0, HEAD).
//!
//! Checked, every step: no panic; the edge never holds more of one stream than its bound
//! (`OPEN_AHEAD` + a part + framing, ≈ 132 KiB: `LinkStats::open_peak`, and the edge's whole
//! backlog within that per client); the edge asks only where the stream is (`K_MORE` `a` = the
//! next offset), once per part. At the end: every answer a client got starts with a well-formed
//! head; a chunked body reads back without a framing error; what a client got of a stream is
//! exactly a prefix of the bytes of the parts the edge took (a mirror of `OpenIn` here: a part is
//! taken only if asked for and where the stream is) — all of them, ended by the last chunk, once
//! a stream ended well and its client read it all; a stream that broke off never gets the last
//! chunk. And the edge answers a normal request on a new connection afterwards.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_bmsg::{MsgHdr, Reader, Writer, EDGE_DONE_OPEN, EDGE_NAME, EDGE_PASS, K_EDGE_CHECK, K_EDGE_CHECKED, K_EDGE_DONE, K_EDGE_INVOKE, K_MORE, K_PART, MSG_HDR, OPEN_BROKE, OPEN_END, OPEN_MORE, OPEN_PART_MAX, RING_HDR};
use spark_edge_core::cells::{Link, OPEN_AHEAD};
use spark_edge_core::{http, Edge};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "check.rs"]
mod check;
use common::*;

const DOMAIN: &str = "spark.test";
/// What the edge may hold of one stream not yet written to its client (as tests/cells.rs).
const OPEN_BOUND: usize = OPEN_AHEAD + OPEN_PART_MAX + 4096;
/// Answers that are not streams are kept small here, so the edge's whole backlog has a bound too.
const SMALL: usize = 4096;
/// Rounds the input may drive (each 1 ms of the world), then rounds for the clients to read.
const ROUNDS: usize = 1500;
const DRAIN: usize = 400;

struct In<'a> {
    d: &'a [u8],
    at: usize,
}

impl In<'_> {
    fn u8(&mut self) -> u8 {
        let b = self.d.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        b
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    fn bytes(&mut self, n: usize) -> &[u8] {
        let s = self.at.min(self.d.len());
        let e = (self.at + n).min(self.d.len());
        self.at += n;
        &self.d[s..e]
    }
    fn done(&self) -> bool {
        self.at >= self.d.len()
    }
}

/// The manager's mirror of one stream (what the edge's `OpenIn` must be).
#[derive(Debug, Clone, PartialEq)]
enum St {
    /// the request waits; no open part went
    Fresh,
    /// a first part went (`len` bytes); whether the edge took it is not known until it asks or stops
    Started { len: u64 },
    /// the edge took the first part and asked for more: the next offset, asked for and not yet sent
    Open { next: u64, asked: bool },
    /// the last part was taken: ended well (`true`) or broken off
    Ended(bool),
    /// cut, stopped, refused, or answered otherwise
    Dead,
}

struct Stream {
    client: usize,
    st: St,
    /// the mirror holds exactly (false: a step whose outcome the manager cannot know — the
    /// edge's word may wait in its queue — and only the bounds are checked for it)
    exact: bool,
    /// a first part went whose head the edge may have taken: the body bytes after its head
    first_body: Vec<u8>,
    /// body bytes of the parts the edge took, in order
    body: Vec<u8>,
    /// a word the edge may have written before it took the message that ended the stream here
    /// (both in one round): its offset
    late: Option<u64>,
}

impl Stream {
    /// Cut, stopped or answered otherwise by what the manager just sent; a word the edge wrote
    /// about the state before may still come.
    fn kill(&mut self) {
        self.late = match self.st {
            St::Open { next, asked: false } => Some(next),
            St::Started { len } => Some(len),
            St::Dead => self.late,
            _ => None,
        };
        self.st = St::Dead;
    }
}

struct Mgr {
    rx: Reader,
    tx: Writer,
    /// requests in the order they came: inv
    invs: Vec<u64>,
    streams: BTreeMap<u64, Stream>,
    ops: Vec<u8>,
    at: usize,
    sleep: usize,
    /// a counter that makes every part's bytes its own
    salt: u64,
    /// the client of the final normal request (answered at once)
    ok_invs: Vec<u64>,
}

fn fill(salt: u64, n: usize) -> Vec<u8> {
    (0..n as u64).map(|i| (salt.wrapping_mul(0x9e37_79b9).wrapping_add(i * 31) >> 3) as u8).collect()
}

impl Mgr {
    fn put(&mut self, h: &MsgHdr, p: &[u8]) -> bool {
        // the ring sets `len` to the payload's
        matches!(self.tx.put(h, &[p]), Ok(true))
    }

    /// The edge's words and requests.
    fn read(&mut self) {
        while let Some(h) = self.rx.peek().unwrap() {
            assert!(h.valid_from_edge(), "{h:?}");
            let mut p = vec![0u8; h.len as usize];
            assert!(self.rx.payload(&h, 0, &mut p));
            self.rx.consume(&h);
            match h.kind {
                K_EDGE_CHECK => {
                    let mut r = MsgHdr::new(K_EDGE_CHECKED, 0);
                    (r.inv, r.a) = (h.inv, EDGE_PASS);
                    let _ = self.put(&r, &[]);
                }
                K_EDGE_INVOKE => {
                    let a = h.a as usize;
                    let name = std::str::from_utf8(&p[..EDGE_NAME]).unwrap().trim_end_matches('\0').to_string();
                    let v: serde_json::Value = serde_json::from_slice(&p[EDGE_NAME..EDGE_NAME + a]).unwrap();
                    let url = v["url"].as_str().unwrap().to_string();
                    if name == "ok" {
                        self.ok_invs.push(h.inv);
                        continue;
                    }
                    let client = url.rsplit_once("/c/").and_then(|(_, n)| n.parse().ok()).unwrap_or(usize::MAX);
                    self.invs.push(h.inv);
                    self.streams.insert(h.inv, Stream { client, st: St::Fresh, exact: true, first_body: vec![], body: vec![], late: None });
                }
                K_MORE => self.word(&h),
                K_PART => {} // a request in parts: none here (no bodies)
                _ => {}
            }
        }
    }

    /// The edge's `K_MORE` about an answer.
    fn word(&mut self, h: &MsgHdr) {
        let Some(s) = self.streams.get_mut(&h.inv) else { return };
        if h.b == 1 {
            if !matches!(s.st, St::Ended(_)) {
                s.st = St::Dead;
                s.late = None;
            }
            return;
        }
        let exact = s.exact;
        match s.st.clone() {
            St::Started { len } => {
                if exact {
                    assert_eq!(h.a, len, "the edge asks for the part after the first: {h:?}");
                }
                s.body = std::mem::take(&mut s.first_body);
                s.st = St::Open { next: h.a, asked: true };
            }
            St::Open { next, asked } => {
                if exact {
                    assert!(!asked && h.a == next, "the edge asks once, where the stream is: {h:?} {:?}", s.st);
                }
                s.st = St::Open { next: h.a, asked: true };
            }
            // a word about an answer that is not a stream (parts of known length), or late
            St::Fresh => s.exact = false,
            St::Dead if s.late == Some(h.a) => s.late = None,
            St::Ended(_) | St::Dead => {
                assert!(!exact, "a word after the end: {h:?} {:?}", s.st);
            }
        }
    }

    fn pick(&mut self, i: &mut In) -> u64 {
        let w = i.u8();
        if w == 255 || self.invs.is_empty() {
            return i.u32() as u64;
        }
        self.invs[w as usize % self.invs.len()]
    }

    /// A first part: the answer's own header and head, and the first body bytes.
    fn first(&mut self, i: &mut In) {
        let inv = self.pick(i);
        let kind = i.u8();
        let status = i.u16() % 700;
        let body0 = (i.u16() as usize) % (OPEN_PART_MAX + 64);
        let e = (i.u8() % 4) as u64;
        let breaks = i.u8();
        let off = if breaks & 0x80 != 0 { i.u32() as u64 } else { 0 };
        let (head, comp): (Vec<u8>, bool) = match kind % 3 {
            0 => {
                let (k, v) = (String::from_utf8_lossy(i.bytes(8)).into_owned(), String::from_utf8_lossy(i.bytes(12)).into_owned());
                (serde_json::json!({"status": status, "headers": [["content-type", "text/event-stream"], [k, v], ["content-length", "3"]]}).to_string().into_bytes(), false)
            }
            1 => {
                let (k, v) = (String::from_utf8_lossy(i.bytes(8)).into_owned(), String::from_utf8_lossy(i.bytes(12)).into_owned());
                (spark_proto::head_to_bytes(&spark_proto::RespHead { status, headers: vec![("x-s".into(), "1".into()), (k, v)] }), true)
            }
            _ => {
                let n = i.u8() as usize;
                (i.bytes(n).to_vec(), kind & 4 != 0)
            }
        };
        let mut d = MsgHdr::new(K_EDGE_DONE, head.len());
        (d.inv, d.c, d.f, d.b) = (inv, head.len() as u64, EDGE_DONE_OPEN, comp as u64);
        match breaks & 7 {
            1 => d.f = 0,
            2 => d.a = 1 + (breaks >> 3) as u64,
            3 => d.c = d.c.wrapping_add(1),
            4 => d.inv = inv ^ 1,
            5 => d.len += 1,
            _ => {}
        }
        self.salt += 1;
        let mut payload = [&d.to_bytes()[..], &head].concat();
        let avail = OPEN_PART_MAX.saturating_sub(payload.len());
        let n = if breaks & 0x40 != 0 { body0 } else { body0.min(avail) };
        payload.extend_from_slice(&fill(self.salt, n));
        let h = spark_bmsg::part_open(inv, off, payload.len(), e);
        if !self.put(&h, &payload) {
            return;
        }
        let Some(s) = self.streams.get_mut(&inv) else { return };
        // the edge's gate: what is not a valid message is dropped and changes nothing
        let mut g = h;
        g.len = payload.len() as u32;
        if !g.valid_for_edge() {
            return;
        }
        match s.st {
            St::Fresh => {
                // `inner.c` says where the body starts (the edge's `open_head`)
                let c = d.c as usize;
                s.first_body = payload.get(MSG_HDR + c..).map(|b| b.to_vec()).unwrap_or_default();
                if e == OPEN_MORE {
                    s.st = St::Started { len: payload.len() as u64 };
                } else {
                    // all of it in its first part (or refused): nothing more is asked
                    s.body = std::mem::take(&mut s.first_body);
                    // (whether the edge took it: a refused head is an answer of known length)
                    s.st = St::Ended(e == OPEN_END);
                }
            }
            _ => self.part_taken(inv, &g, &payload),
        }
    }

    /// What the edge makes of an open part that is not a stream's first (the mirror of
    /// `OpenIn::take` and `Link::open_in`), the part having gone.
    fn part_taken(&mut self, inv: u64, h: &MsgHdr, p: &[u8]) {
        let Some(s) = self.streams.get_mut(&inv) else { return };
        match s.st.clone() {
            St::Open { next, asked: true } if h.part_open_ok() && h.a == next => {
                s.body.extend_from_slice(p);
                let next = next + p.len() as u64;
                s.st = match h.e {
                    OPEN_MORE => St::Open { next, asked: false },
                    e => St::Ended(e == OPEN_END),
                };
            }
            // not asked for (from the manager's view): the edge cuts it — unless it asked and its
            // word is still in its queue (a full ring): then it may have taken it
            St::Open { next, asked: false } | St::Started { len: next } if h.part_open_ok() && h.a == next => {
                s.exact = false;
                s.kill();
            }
            St::Fresh => s.exact = false,
            // an answer that is over takes nothing more (the edge: nobody waits for it)
            St::Ended(_) => {}
            _ => s.kill(),
        }
    }

    /// A part after the first.
    fn part(&mut self, i: &mut In) {
        let inv = self.pick(i);
        let how = i.u8();
        let raw = i.u32() as u64;
        let next = match self.streams.get(&inv).map(|s| &s.st) {
            Some(St::Open { next, .. }) => *next,
            Some(St::Started { len }) => *len,
            _ => 0,
        };
        let off = match how % 5 {
            0 | 1 => next,
            2 => next.wrapping_add((raw % 9) as u64).wrapping_sub(4),
            3 => raw,
            _ => 0,
        };
        let len = match (how >> 3) % 4 {
            0 => (raw >> 8) as usize % 512,
            1 => OPEN_PART_MAX - (raw >> 8) as usize % 8,
            2 => OPEN_PART_MAX + 1,
            _ => (raw >> 8) as usize % OPEN_PART_MAX,
        };
        let e = match (how >> 5) % 8 {
            0..=4 => OPEN_MORE,
            5 => OPEN_END,
            6 => OPEN_BROKE,
            _ => 3,
        };
        self.salt += 1;
        let p = fill(self.salt, len);
        let h = spark_bmsg::part_open(inv, off, len, e);
        if !self.put(&h, &p) {
            return;
        }
        let mut g = h;
        g.len = len as u32;
        if g.valid_for_edge() {
            self.part_taken(inv, &g, &p);
        }
    }

    /// Something that is not an open part, for an answer: an abort, a whole answer, a part of a
    /// transfer of known length, or a header with any fields.
    fn other(&mut self, i: &mut In, what: u8) {
        let inv = self.pick(i);
        let (h, p) = match what {
            0 => (spark_bmsg::part_abort(inv), vec![]),
            1 => {
                let head = br#"{"status":200,"headers":[["content-type","text/plain"]]}"#;
                let n = i.u16() as usize % SMALL;
                let mut d = MsgHdr::new(K_EDGE_DONE, head.len() + n);
                (d.inv, d.c) = (inv, head.len() as u64);
                (d, [&head[..], &fill(self.salt, n)].concat())
            }
            2 => {
                let total = MSG_HDR + 64 + i.u16() as usize % SMALL;
                let off = i.u16() as usize % total;
                let n = (i.u16() as usize % 300).min(total - off).max(1);
                let mut stream = vec![0u8; total];
                let head = br#"{"status":200}"#;
                let mut d = MsgHdr::new(K_EDGE_DONE, total - MSG_HDR);
                (d.inv, d.c) = (inv, head.len() as u64);
                stream[..MSG_HDR].copy_from_slice(&d.to_bytes());
                stream[MSG_HDR..MSG_HDR + head.len()].copy_from_slice(head);
                (spark_bmsg::part(inv, total, off, n), stream[off..off + n].to_vec())
            }
            _ => {
                let kinds = [K_PART, K_MORE, K_EDGE_DONE, K_EDGE_CHECKED, K_EDGE_INVOKE];
                let mut h = MsgHdr::new(kinds[i.u8() as usize % kinds.len()], 0);
                h.inv = inv;
                (h.a, h.b, h.c, h.d, h.e, h.f) = (i.u32() as u64, i.u8() as u64 % 4, i.u8() as u64 % 3, i.u8() as u64 % 3, i.u8() as u64 % 4, i.u8() as u64 % 3);
                let n = i.u16() as usize % 700;
                (h, fill(self.salt, n))
            }
        };
        if !self.put(&h, &p) {
            return;
        }
        let mut g = h;
        g.len = p.len() as u32;
        if !g.valid_for_edge() {
            return;
        }
        let Some(s) = self.streams.get_mut(&inv) else { return };
        if g.kind == K_PART && g.d == spark_bmsg::PART_OPEN && !g.part_aborts() {
            return self.part_taken(inv, &g, &p);
        }
        match s.st {
            // the answer is given otherwise: not a stream
            St::Fresh if g.kind == K_EDGE_DONE || g.kind == K_PART => {
                s.exact = false;
                s.kill();
            }
            St::Fresh | St::Ended(_) => {}
            _ if g.kind == K_EDGE_DONE || g.kind == K_PART => s.kill(),
            _ => {}
        }
    }

    fn round(&mut self, w: &mut WorldCtl) {
        self.read();
        for inv in std::mem::take(&mut self.ok_invs) {
            let head = br#"{"status":200,"headers":[["content-type","text/plain"]]}"#;
            let mut d = MsgHdr::new(K_EDGE_DONE, head.len() + 2);
            (d.inv, d.c) = (inv, head.len() as u64);
            if !self.put(&d, &[&head[..], b"ok"].concat()) {
                self.ok_invs.push(inv);
            }
        }
        if self.sleep > 0 {
            self.sleep -= 1;
            return;
        }
        let ops = std::mem::take(&mut self.ops);
        let mut i = In { d: &ops, at: self.at };
        while !i.done() {
            match i.u8() % 10 {
                0 | 1 => {
                    self.sleep = (i.u8() % 64) as usize;
                    break;
                }
                2 => self.first(&mut i),
                3 | 4 | 5 => self.part(&mut i),
                6 => self.other(&mut i, 0),
                7 => {
                    let what = 1 + i.u8() % 3;
                    self.other(&mut i, what)
                }
                _ => {
                    let c = i.u8();
                    w.client.push((c as usize, i.u8()));
                }
            }
        }
        self.at = i.at;
        self.ops = ops;
    }
}

/// What the manager's ops ask of the clients (applied by the harness between steps).
#[derive(Default)]
struct WorldCtl {
    client: Vec<(usize, u8)>,
}

struct Cells {
    link: Link,
    mgr: Mgr,
    ctl: WorldCtl,
}

/// A client's bytes: the head, the body read back (chunked or as it is), whether the last chunk
/// came, and whether the body came chunked. `None`: no head yet, or an answer of known length.
fn got(w: &World, c: usize) -> Option<(Vec<u8>, bool, bool)> {
    let b = &w.clients[c].tls.as_ref()?.plain_in;
    let end = b.windows(4).position(|x| x == b"\r\n\r\n")? + 4;
    check::well_formed(b);
    let head = String::from_utf8_lossy(&b[..end]).to_ascii_lowercase();
    if head.contains("\r\ncontent-length:") || head.starts_with("http/1.1 1") {
        return None; // an answer of known length (refused, 502, a whole one), or none yet
    }
    if head.contains("\r\ntransfer-encoding: chunked\r\n") {
        let mut out = Vec::new();
        let (n, st) = http::Chunked::bounded(usize::MAX, usize::MAX, usize::MAX).feed(&b[end..], &mut out, usize::MAX);
        assert!(!matches!(st, http::Chunk::Bad(_)), "{st:?}: {:?}", String::from_utf8_lossy(b));
        if st == http::Chunk::Done {
            assert_eq!(end + n, b.len(), "nothing after the last chunk (one request a connection)");
        }
        Some((out, st == http::Chunk::Done, true))
    } else {
        Some((b[end..].to_vec(), false, false))
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = In { d: data, at: 0 };
    let setup = i.u8();
    let cap: usize = if setup & 1 == 0 { 0x200000 } else { 0x20000 };
    let n_clients = 1 + (setup >> 1) as usize % 3;
    let modes: Vec<u8> = (0..n_clients).map(|_| i.u8()).collect();
    let ops = data[i.at.min(data.len())..].to_vec();

    // the rings: owned here, dropped after the world and the link that point into them
    let mut eg_in = vec![0u64; (RING_HDR + cap) / 8];
    let mut eg_out = vec![0u64; (RING_HDR + cap) / 8];
    let (pin, pout) = (eg_in.as_mut_ptr() as *mut u8, eg_out.as_mut_ptr() as *mut u8);
    // SAFETY: both regions live until the end of this function, past the link and the manager;
    // 8-aligned, RING_HDR + cap bytes; the link writes `pin` and reads `pout`, the manager the
    // other way round.
    let link = unsafe { Link::new(pin, pout, cap, DOMAIN, 60_000) };
    let mgr = Mgr { rx: unsafe { Reader::new(pin, cap) }, tx: unsafe { Writer::new(pout, cap) }, invs: vec![], streams: BTreeMap::new(), ops, at: 0, sleep: 0, salt: 0, ok_invs: vec![] };
    let cells = Rc::new(RefCell::new(Cells { link, mgr, ctl: WorldCtl::default() }));
    {
        let mut w = World::new(cfg());
        let c = cells.clone();
        w.serve = Box::new(move |edge: &mut Edge| {
            let mut c = c.borrow_mut();
            let reqs = edge.take_requests();
            c.link.send(edge, reqs);
            let Cells { mgr, ctl, .. } = &mut *c;
            mgr.round(ctl);
            c.link.receive(edge);
        });
        let mut clients = vec![];
        for (k, m) in modes.iter().enumerate() {
            let path = format!("/c/{k}");
            let req = match m % 4 {
                0 => get("sse.spark.test", &path),
                1 => format!("GET {path} HTTP/1.0\r\nHost: sse.spark.test\r\n\r\n").into_bytes(),
                2 => format!("HEAD {path} HTTP/1.1\r\nHost: sse.spark.test\r\n\r\n").into_bytes(),
                _ => format!("GET {path} HTTP/1.1\r\nHost: sse.spark.test\r\nConnection: close\r\n\r\n").into_bytes(),
            };
            let c = w.tls_client("sse.spark.test", vec![req]);
            w.clients[c].rate = if m & 4 != 0 { 1 + (*m as usize >> 3) * 64 } else { 0 };
            clients.push(c);
        }
        let bound = |w: &World, cells: &Rc<RefCell<Cells>>| {
            let c = cells.borrow();
            assert!(c.link.stats.open_peak <= OPEN_BOUND, "the edge held {} of one stream", c.link.stats.open_peak);
            let b = w.edge.out_backlog();
            assert!(b <= n_clients * (OPEN_BOUND + SMALL + 1024) + 4096, "the edge holds {b} for {n_clients} clients");
        };
        for _r in 0..ROUNDS {
            w.step();
            bound(&w, &cells);
            // the manager writes only through the ring's writer: the ring is never broken
            assert!(!cells.borrow().link.stats.broken, "broken at round {_r}: {:?}", cells.borrow().link.stats);
            for (c, a) in std::mem::take(&mut cells.borrow_mut().ctl.client) {
                let c = clients[c % clients.len()];
                match a % 3 {
                    0 => w.clients[c].paused = !w.clients[c].paused,
                    1 => w.clients[c].rate = (a as usize >> 2) * 97,
                    _ => w.clients[c].rate = 0,
                }
            }
            let c = cells.borrow();
            if c.mgr.at >= c.mgr.ops.len() && c.mgr.sleep == 0 {
                break;
            }
        }
        // the clients read what is left
        for &c in &clients {
            (w.clients[c].paused, w.clients[c].rate) = (false, 0);
        }
        let mut quiet = 0;
        for _ in 0..DRAIN {
            w.step();
            bound(&w, &cells);
            // nothing left on the edge for a while: the clients have it all
            quiet = if w.edge.out_backlog() == 0 { quiet + 1 } else { 0 };
            if quiet >= 30 {
                break;
            }
        }
        {
            let c = cells.borrow();
            for (inv, s) in &c.mgr.streams {
                let Some(&ci) = clients.get(s.client) else { continue };
                let Some((body, whole, chunked)) = got(&w, ci) else { continue };
                if !s.exact {
                    continue;
                }
                match &s.st {
                    St::Open { .. } | St::Ended(_) | St::Dead => {
                        assert!(s.body.starts_with(&body), "stream {inv}: the client got {} bytes that are not the parts taken ({} bytes, {:?})", body.len(), s.body.len(), s.st);
                    }
                    St::Started { .. } => assert!(s.first_body.starts_with(&body), "stream {inv}: {:?}", s.st),
                    St::Fresh => assert!(body.is_empty(), "stream {inv}: a body before any part"),
                }
                if whole {
                    assert!(s.st == St::Ended(true) && body == s.body, "stream {inv}: the last chunk, but {:?} ({} of {} bytes)", s.st, body.len(), s.body.len());
                }
                if s.st == St::Ended(false) {
                    assert!(!whole, "stream {inv}: broken off, yet the last chunk");
                }
                if s.st == St::Ended(true) && chunked {
                    // its client reads at full speed by now: all of it came, and the last chunk
                    assert!(whole && body == s.body, "stream {inv}: ended well, the client has {} of {} bytes (whole: {whole})", body.len(), s.body.len());
                }
            }
        }
        if std::env::var_os("FUZZ_DEBUG").is_some() {
            let c = cells.borrow();
            eprintln!("link {:?}\nedge opened {} ended {} short {}", c.link.stats, w.edge.stats.opened, w.edge.stats.open_ended, w.edge.stats.open_short);
            for (inv, s) in &c.mgr.streams {
                eprintln!("stream {inv}: client {} {:?} exact {} body {} got {:?}", s.client, s.st, s.exact, s.body.len(), clients.get(s.client).and_then(|&ci| got(&w, ci)).map(|g| (g.0.len(), g.1, g.2)));
            }
        }
        // a normal request on a new connection is answered
        let ok = w.tls_client("ok.spark.test", vec![get("ok.spark.test", "/after")]);
        w.run_until(3_000, |w| answers(&w.clients[ok].tls.as_ref().unwrap().plain_in) == 1);
        let ans = &w.clients[ok].tls.as_ref().unwrap().plain_in;
        check::well_formed(ans);
        // the ring is whole and the manager answers "ok" at once: the answer is the app's
        assert!(ans.starts_with(b"HTTP/1.1 200 "), "{:?}", String::from_utf8_lossy(&ans[..ans.len().min(200)]));
        drop(w);
    }
    drop(cells);
    drop((eg_in, eg_out));
});
