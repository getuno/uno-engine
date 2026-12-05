// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A cell's large fetch through the fetch PD core (large bodies):
//! a body in parts (`upload::Upload`, with the call's secrets counted and put in, or without) or a
//! GET, to a site on the fake internet (../tests/common) that answers with anything — its own
//! head and framing, a body of up to 2 MiB, cut, with junk after it, all at once, paced, never, or
//! a reset — before the request is all there or after. The answer goes as the PD sends a
//! `FETCH_BIG` one: pieces within the manager's credit (`StreamCredit::window(FETCH_BIG_WINDOW)`)
//! into the manager's `relay::Down`, and to a cell that takes it at the fuzzer's pace. The PD's
//! glue is followed as `fetch/pd/rs` does it: a part only when `Upload::want` asks, all again on
//! `Again`.
//!
//! Checked: no panic; the fetcher holds at most a part ahead of TCP for the body
//! (`UP_LOW + PART_MAX + 64 KiB`) and `STREAM_AHEAD + 128 KiB` of the answer; every piece and the
//! end pass the manager's gates (in order, within its room, the end naming every byte); the
//! manager holds no more than its window past what the cell took; the cell never gets more than
//! the plan's limit, and gets the site's body whole and in order when the site sent it so; a
//! request ends within its time; a refusal while the secrets are counted sends nothing at all; what
//! a site got as a whole request is the body with this call's values in place, as counted.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_bmsg::relay::Down;
use spark_bmsg::{MsgHdr, StreamCredit, FETCH_BIG_WINDOW, FETCH_HEAD_MAX, K_FETCH_END, K_FETCH_PIECE, PART_MAX};
use spark_fetch_core::secrets::{nonce_hex, Secrets, Store};
use spark_fetch_core::upload::{Upload, Want};
use spark_fetch_core::{Opts, StreamEv, STREAM_AHEAD, UP_LOW};
use spark_proto::ReqHead;
use std::rc::Rc;

#[path = "../../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;
use common::*;

const SITE: [u8; 4] = [93, 184, 0, 9];
const NONCE: [u8; 16] = [3; 16];
const ID: u64 = 40;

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
    fn take(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a.to_vec()
    }
}

fn fill(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[1] ^ seed).collect()
}

fn store() -> Store {
    let mut s = Store::new(&[9; 32]);
    let item = |n: &str, v: &[u8], h: &str| spark_seal::Item { name: n.into(), value: v.to_vec(), hosts: vec![h.into()], readable: false };
    let b = spark_seal::Bundle { items: vec![item("TOKEN", b"a-much-longer-value-than-the-placeholder-itself-is-0123456789abcdef0123456789abcdef", "big.test"), item("SHORT", b"s", "big.test"), item("ELSEWHERE", b"x", "other.test")] };
    let sealed = spark_seal::seal(&s.public(), 5, &b, &[5; 32]).unwrap();
    s.take(5, &sealed).unwrap();
    s
}

/// The site's answer and, when it is a well-formed one with all of its body, that body.
fn answer(i: &mut In) -> (Vec<u8>, Option<Vec<u8>>) {
    let status = match i.u8() % 6 {
        0 | 1 => 200,
        2 => 204,
        3 => 303,
        4 => 404,
        _ => i.u16() % 1200,
    };
    let framing = i.u8();
    let blen = match framing >> 2 & 3 {
        0 => i.u16() as usize,
        1 => i.u32() as usize % (2 << 20),
        2 => (FETCH_BIG_WINDOW as usize) + (i.u8() as usize) - 128,
        _ => i.u8() as usize,
    };
    let body = fill(blen, i.u8());
    let mut v = format!("HTTP/1.1 {status} X\r\n").into_bytes();
    if status == 303 {
        v.extend_from_slice(b"Location: /next\r\n");
    }
    let mut whole = status == 200;
    match framing & 3 {
        0 => {
            v.extend_from_slice(format!("Content-Length: {blen}\r\n\r\n").as_bytes());
            v.extend_from_slice(&body);
        }
        1 => {
            v.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            let size = 1 + i.u16() as usize;
            for c in body.chunks(size) {
                v.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
                v.extend_from_slice(c);
                v.extend_from_slice(b"\r\n");
            }
            v.extend_from_slice(b"0\r\n\r\n");
        }
        2 => {
            // to the end of the connection
            v.extend_from_slice(b"\r\n");
            v.extend_from_slice(&body);
            whole = false;
        }
        _ => {
            v = i.take(4096);
            whole = false;
        }
    }
    let cut = i.u8();
    if cut != 0 && cut < 128 {
        v.truncate(v.len() * cut as usize / 128);
        whole = false;
    } else if cut >= 250 {
        v.extend_from_slice(&i.take(64));
    }
    (v, whole.then_some(body))
}

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let mode = i.u8();
    let upload = mode & 1 != 0;
    // the call's deploy: none, one with secrets, one without
    let sec = match mode >> 1 & 3 {
        1 => Some((5u64, NONCE)),
        2 => Some((6u64, NONCE)),
        _ => None,
    };
    let eager = mode & 8 != 0;
    let change = mode & 16 != 0;
    let reply_kind = mode >> 5;
    let raw_len = match i.u8() % 4 {
        0 => i.u16() as usize,
        1 => i.u16() as usize * 16,
        2 => PART_MAX + i.u8() as usize,
        _ => i.u8() as usize,
    };
    let part = if i.u8() & 1 == 0 { PART_MAX } else { (4096 + i.u16() as usize * 4).min(PART_MAX) };
    let max_body = [64 << 10, 1 << 20, 16 << 20, 200 << 10][(i.u8() % 4) as usize];
    let stream_ms = 500 + i.u8() as u64 * 10;
    let timeout_ms = 300 + i.u8() as u64 * 10;
    // the body with placeholders of the call in it
    let names = ["TOKEN", "SHORT", "ELSEWHERE", "NOPE", "__UNO_AI"];
    let mut raw = fill(raw_len, 1);
    for _ in 0..i.u8() % 4 {
        let at = if raw.is_empty() { 0 } else { i.u16() as usize * 16 % raw.len() };
        let p = Secrets::placeholder(names[(i.u8() % 5) as usize], &nonce_hex(&NONCE));
        raw.splice(at..at, p.into_bytes());
    }
    let mut second = raw.clone();
    if change && !second.is_empty() {
        let at = i.u16() as usize * 16 % second.len();
        second[at] ^= 1 + i.u8() % 255;
    }
    let (reply, whole_body) = answer(&mut i);
    let pace = i.take(32);
    let pieces: Vec<(u64, Vec<u8>)> = reply.chunks(1 + reply.len() / 4).enumerate().map(|(k, c)| (k as u64 * 40, c.to_vec())).collect();

    let mut c = cfg(vec![]);
    c.max_body = 16 << 20;
    c.mem_budget = 20 << 20;
    let mut w = World::new(c);
    w.name("big.test", SITE);
    let r = reply.clone();
    let handler: Handler = Rc::new(move |_: &SrvReq| match reply_kind {
        0 | 1 => Reply::Close(r.clone()),
        2 => Reply::Open(r.clone()),
        3 => Reply::CloseNoNotify(r.clone()),
        4 => Reply::Reset,
        5 => Reply::Silent,
        6 => Reply::Paced(pieces.clone(), true),
        _ => Reply::Paced(pieces.clone(), false),
    });
    let log = if eager { w.serve_eager(SITE, 80, handler) } else { w.serve(SITE, 80, None, handler) };
    let mut s = store();
    let opts = Opts { max_body: Some(max_body), stream_ms: Some(stream_ms), ..Default::default() };
    let n = nonce_hex(&NONCE);

    // the request
    let mut up: Option<Upload> = None;
    let mut at = 0usize;
    let mut refused_counting = false;
    if upload {
        let h = ReqHead { method: "POST".into(), url: "http://big.test/up".into(), headers: vec![("content-type".into(), "application/octet-stream".into())] };
        let first = part.min(raw.len());
        match Upload::begin(&mut w.f, &mut s, ID, sec, &h, raw.len(), &raw[..first], timeout_ms, opts.clone()) {
            Ok(u) => {
                up = Some(u);
                at = first;
            }
            // refused at its start: nothing went
            Err(_) => refused_counting = true,
        }
    } else {
        let h = ReqHead { method: "GET".into(), url: "http://big.test/file".into(), headers: vec![] };
        if w.f.start_with(ID, &h, b"", timeout_ms, &opts).is_err() {
            return;
        }
    }
    let started = up.is_some() || !upload;
    let mut passes = 1;

    // the manager and the cell
    let mut credit: Option<StreamCredit> = None;
    let mut d = Down::new();
    let mut cell: Vec<u8> = Vec::new();
    let mut cell_end: Option<i32> = None;
    let mut whole: Option<Result<usize, i64>> = None;
    let mut done = None;
    let mut over = !started;
    let end_by = timeout_ms.max(stream_ms) + 3_000;
    let mut t = 0u64;
    let most_fetch = UP_LOW + PART_MAX + (64 << 10) + STREAM_AHEAD + (128 << 10);
    while !over && t < end_by {
        t += 1;
        w.step();
        assert!(w.f.held() <= most_fetch, "the fetcher holds {} bytes", w.f.held());
        // the PD's glue: a part when asked, all again when asked
        if let Some(u) = up.as_mut() {
            loop {
                let counting = u.counting();
                let r = match u.want(&w.f, part) {
                    Want::Next if at < raw.len() => {
                        let src = if passes > 1 { &second } else { &raw };
                        let k = part.min(raw.len() - at);
                        let r = u.part(&mut w.f, &mut s, &src[at..at + k]);
                        at += k;
                        r
                    }
                    Want::Again => {
                        passes += 1;
                        at = part.min(second.len());
                        u.restart(&mut w.f, &mut s, &second[..at])
                    }
                    _ => break,
                };
                if r.is_err() {
                    if counting {
                        // refused before anything went
                        refused_counting = true;
                        over = true;
                    } else {
                        w.f.abort(ID, spark_fetch_core::Why::BodyChanged);
                    }
                    up = None;
                    break;
                }
            }
        }
        // the PD's stream to the manager
        while let Some(ev) = w.f.take_stream() {
            match ev {
                StreamEv::Head { id, head } => {
                    assert_eq!(id, ID);
                    let hb = spark_proto::head_to_bytes(&head);
                    if hb.len() > FETCH_HEAD_MAX {
                        w.f.cancel(ID);
                        over = true;
                        break;
                    }
                    assert!(credit.is_none(), "one head");
                    credit = Some(StreamCredit::window(FETCH_BIG_WINDOW));
                    d.head = Some(hb);
                }
                StreamEv::End { id, total, result, .. } => {
                    assert_eq!(id, ID);
                    let c = credit.as_mut().expect("an end after the head");
                    assert_eq!(total, c.next, "the end names every byte sent");
                    let mut h = MsgHdr::new(K_FETCH_END, 0);
                    (h.inv, h.a, h.b) = (ID, result.err().map_or(0, |e| (-e.code()) as u64), total);
                    assert!(h.valid_from_fetch() && d.end(&h), "the manager takes the end: {h:?}");
                    c.ended = true;
                }
            }
        }
        if let Some(c) = credit.as_mut() {
            while let Some((off, p)) = w.f.take_piece(ID, c.room()) {
                let mut h = MsgHdr::new(K_FETCH_PIECE, p.len());
                (h.inv, h.a) = (ID, off);
                c.sent(p.len());
                assert!(h.valid_from_fetch() && d.piece(&h, &p), "the manager takes the piece at {off} of {}", p.len());
            }
        }
        if let Some(x) = w.done.pop() {
            assert_eq!(x.id, ID);
            assert!(credit.is_none() || d.end.is_some(), "a stream ends as a stream");
            if let Ok((_, b)) = &x.result {
                assert!(b.len() <= max_body);
            }
            done = Some(x);
            over = true;
        }
        // the cell, at its pace (full speed once the fuzzer's pace is used up)
        let speed = if (t as usize) < pace.len() * 64 { pace[t as usize / 64] } else { 255 };
        if speed > 0 && cell_end.is_none() && whole.is_none() && d.head.is_some() {
            if !d.opened {
                if d.ready() {
                    match d.whole() {
                        Some(r) => {
                            let r = r.map(|b| {
                                cell.extend_from_slice(&b);
                                b.len()
                            });
                            whole = Some(r);
                        }
                        None => cell.extend_from_slice(&d.open()),
                    }
                }
            } else {
                if let Some((b, e)) = d.take() {
                    cell.extend_from_slice(&b);
                    if e != 0 {
                        cell_end = Some(e);
                    }
                }
            }
            if let Some(upto) = d.more() {
                credit.as_mut().unwrap().allow(upto);
            }
        }
        assert!(d.credit.next - d.passed <= FETCH_BIG_WINDOW, "the manager holds {} past what the cell took", d.credit.next - d.passed);
        assert!(cell.len() <= max_body, "the cell got {} over the limit {max_body}", cell.len());
        if cell_end.is_some() || whole.is_some() {
            over = true;
        }
    }
    assert!(over, "not over in {end_by} ms: credit {credit:?}, down end {:?}, cell {}, {:?}", d.end, cell.len(), w.f.stats);
    let got_end = match (&whole, cell_end) {
        (Some(Ok(_)), _) | (_, Some(1)) => Some(true),
        (Some(Err(_)), _) | (_, Some(_)) => Some(false),
        _ => None,
    };
    if let (Some(b), Some(true)) = (&whole_body, got_end) {
        // a body the site sent whole, and that ended well at the cell, is the site's
        assert!(b.len() <= max_body, "a body of {} over the limit {max_body} ended well", b.len());
        assert!(cell == *b, "the body whole and in order: {} of {}", cell.len(), b.len());
    }
    if let (Some(b), Some(x)) = (&whole_body, &done) {
        if let Ok((h, got)) = &x.result {
            if h.status == 200 {
                assert!(got == b, "a whole answer is the site's body");
            }
        }
    }
    // what the site got
    let seen = log.borrow();
    if std::env::var_os("FUZZ_DEBUG").is_some() {
        eprintln!("t {t} ms, raw {} part {part} max {max_body}; cell {} whole {whole:?} end {cell_end:?} down {:?}; done {:?}; refused {refused_counting}; passes {passes}; site {:?}; reply {} whole_body {:?}",
            raw.len(), cell.len(), d.end, done.as_ref().map(|x| (&x.why, x.result.as_ref().map(|r| (r.0.status, r.1.len())).map_err(|e| *e))), seen.iter().map(|r| (r.line().to_string(), r.body.len())).collect::<Vec<_>>(), reply.len(), whole_body.as_ref().map(|b| b.len()));
    }
    if refused_counting {
        assert!(seen.is_empty(), "refused at the start or while counted: nothing went, the site has {} requests", seen.len());
    }
    if eager {
        return;
    }
    for r in seen.iter().filter(|r| r.line().starts_with("POST")) {
        assert_eq!(r.header("content-length"), Some(r.body.len().to_string()));
        let want = match sec {
            Some((5, _)) => {
                let a = s.of(5).substitute(&raw, "big.test", &n).expect("counted: no refusal").0;
                let b = s.of(5).substitute(&second, "big.test", &n).expect("sent: no refusal").0;
                assert_eq!(a.len(), b.len(), "sent as counted");
                b
            }
            Some(_) => {
                assert!(Secrets::default().substitute(&raw, "big.test", &n).is_ok(), "no placeholder of the call went out");
                raw.clone()
            }
            None => raw.clone(),
        };
        assert!(r.body == want, "the site got {} bytes, not the body with the values in ({})", r.body.len(), want.len());
    }
});
