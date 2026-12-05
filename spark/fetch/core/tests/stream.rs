// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Streamed answers (`Opts::stream_ms`; docs/STREAMING.md, docs/AI_NODE.md): a model gateway's
//! server-sent events taken piece by piece as they come, over plain HTTP and HTTPS in the fake
//! internet (tests/common) — the head at once, the body in order and whole, the end after the
//! last byte; a server that dies in the middle, the limits of time and size, a reader that does
//! not take, a cancel.

mod common;
use common::*;
use spark_fetch_core::http::BadResp;
use spark_fetch_core::{Opts, STREAM_AHEAD, StreamEv, Why};
use spark_proto::{ErrCode, ReqHead};
use std::rc::Rc;

const AI: [u8; 4] = [104, 18, 0, 7];

fn world(roots: Vec<Vec<u8>>) -> World {
    let mut w = World::new(cfg(roots));
    w.name("ai.stream.test", AI);
    w
}

/// SSE events of a chat completion as a model gateway writes them.
fn events(n: usize) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = (0..n).map(|i| format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"word{i} \"}}}}]}}\n\n").into_bytes()).collect();
    v.push(b"data: [DONE]\n\n".to_vec());
    v
}

fn chunk(b: &[u8]) -> Vec<u8> {
    let mut v = format!("{:x}\r\n", b.len()).into_bytes();
    v.extend_from_slice(b);
    v.extend_from_slice(b"\r\n");
    v
}

const SSE_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";

/// The model's events `gap` ms apart, chunked, then the last chunk and close.
fn paced(ev: &[Vec<u8>], gap: u64) -> Reply {
    let mut parts = vec![(0, SSE_HEAD.to_vec())];
    for (i, e) in ev.iter().enumerate() {
        parts.push((gap * (i as u64 + 1), chunk(e)));
    }
    parts.push((gap * (ev.len() as u64 + 1), b"0\r\n\r\n".to_vec()));
    Reply::Paced(parts, true)
}

fn post(w: &mut World, id: u64, url: &str, timeout_ms: u64, stream_ms: u64, max_body: Option<usize>) {
    let h = ReqHead { method: "POST".into(), url: url.into(), headers: vec![("content-type".into(), "application/json".into())] };
    w.f.start_with(id, &h, br#"{"stream":true,"messages":[]}"#, timeout_ms, &Opts { stream_ms: Some(stream_ms), max_body, no_redirects: true, ..Default::default() }).unwrap();
}

/// What the reader saw of a stream: its head, the pieces with the time each was taken, the end.
#[derive(Default)]
struct Seen {
    head: Option<(u64, spark_proto::RespHead)>,
    pieces: Vec<(u64, u64, Vec<u8>)>,
    end: Option<(u64, u64, Result<(), ErrCode>, Why)>,
}

impl Seen {
    fn body(&self) -> Vec<u8> {
        self.pieces.iter().flat_map(|p| p.2.clone()).collect()
    }
}

/// Runs the world for up to `ms`, taking what stream `id` gives — `take` bytes a millisecond at
/// most (`usize::MAX`: everything) — until its end.
fn run(w: &mut World, id: u64, ms: u64, take: usize) -> Seen {
    let mut s = Seen::default();
    for _ in 0..ms {
        w.step();
        while let Some(ev) = w.f.take_stream() {
            match ev {
                StreamEv::Head { id: i, head } if i == id => s.head = Some((w.t_ms, head)),
                StreamEv::End { id: i, total, result, why } if i == id => s.end = Some((w.t_ms, total, result, why)),
                other => panic!("another stream's: {other:?}"),
            }
        }
        if s.end.is_some() {
            return s;
        }
        let mut budget = take;
        while budget > 0 {
            let Some((off, b)) = w.f.take_piece(id, budget.min(16 << 10)) else { break };
            assert_eq!(off, s.pieces.iter().map(|p| p.2.len() as u64).sum::<u64>(), "pieces in order, none missing");
            budget = budget.saturating_sub(b.len());
            s.pieces.push((w.t_ms, off, b));
        }
    }
    s
}

#[test]
fn the_events_come_as_the_model_writes_them_and_whole() {
    let mut w = world(vec![]);
    let ev = events(8);
    let reply = Rc::new(std::cell::RefCell::new(Some(paced(&ev, 100))));
    let log = w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| reply.borrow_mut().take().unwrap_or(Reply::Reset)));
    let t0 = w.t_ms;
    post(&mut w, 7, "http://ai.stream.test/v1/chat/completions", 5_000, 120_000, None);
    let s = run(&mut w, 7, 5_000, usize::MAX);
    let (t_head, head) = s.head.clone().expect("the head");
    assert_eq!(head.status, 200);
    assert!(head.headers.contains(&("content-type".into(), "text/event-stream".into())), "{:?}", head.headers);
    assert!(t_head - t0 < 100, "the head at once, before the first event: {} ms", t_head - t0);
    assert_eq!(s.body(), ev.concat(), "the body whole, in order");
    // as the model writes them: the first event long before the last was sent
    let first = s.pieces.first().unwrap().0 - t0;
    let last = s.pieces.last().unwrap().0 - t0;
    assert!((100..200).contains(&first) && last >= 900, "first piece at {first} ms, last at {last} ms");
    assert!(s.pieces.len() >= 8, "a piece per event or so: {}", s.pieces.len());
    let (_, total, result, why) = s.end.clone().expect("the end");
    assert_eq!((total, result, why), (ev.concat().len() as u64, Ok(()), Why::Ok));
    assert!(w.done.is_empty(), "a stream ends through take_stream only");
    assert_eq!(log.borrow().len(), 1);
    assert_eq!(w.f.take_stream().map(|_| ()), None, "nothing after the end");
    assert_eq!(w.f.held(), 0, "nothing held after the end");
}

#[test]
fn over_https_the_same() {
    let ca = Ca::p256("Stream Root");
    let mut w = world(vec![ca.der.clone()]);
    let (srv, _) = server_config(ca.server(&["ai.stream.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let ev = events(5);
    let reply = Rc::new(std::cell::RefCell::new(Some(paced(&ev, 50))));
    w.serve(AI, 443, Some(srv), Rc::new(move |_: &SrvReq| reply.borrow_mut().take().unwrap_or(Reply::Reset)));
    let t0 = w.t_ms;
    post(&mut w, 3, "https://ai.stream.test/v1/chat/completions", 5_000, 120_000, None);
    let s = run(&mut w, 3, 5_000, usize::MAX);
    assert_eq!(s.head.as_ref().map(|h| h.1.status), Some(200));
    assert_eq!(s.body(), ev.concat());
    assert!(s.pieces.first().unwrap().0 - t0 < 150 && s.pieces.len() >= 5, "{:?}", s.pieces.iter().map(|p| p.0 - t0).collect::<Vec<_>>());
    assert_eq!(s.end.clone().map(|e| (e.2, e.3)), Some((Ok(()), Why::Ok)));
}

#[test]
fn a_server_that_dies_in_the_middle_ends_the_stream_short() {
    let mut w = world(vec![]);
    let ev = events(6);
    let mut parts = vec![(0, SSE_HEAD.to_vec()), (10, chunk(&ev[0])), (20, chunk(&ev[1]))];
    parts.push((400, chunk(&ev[2])[..5].to_vec())); // half a chunk, then a reset
    w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| Reply::Paced(parts.clone(), false)));
    post(&mut w, 1, "http://ai.stream.test/x", 5_000, 120_000, None);
    let s = run(&mut w, 1, 3_000, usize::MAX);
    assert!(s.head.is_some());
    let body = s.body();
    assert!(body.starts_with(&ev[..2].concat()), "what came before the end is there: {:?}", String::from_utf8_lossy(&body));
    let (_, total, result, why) = s.end.clone().expect("an end");
    assert_eq!(total, body.len() as u64);
    assert_eq!(result, Err(ErrCode::Unavailable), "{why:?}");
    // the same, cut cleanly (FIN without the last chunk): truncated
    let mut w = world(vec![]);
    let parts = vec![(0, SSE_HEAD.to_vec()), (10, chunk(&ev[0]))];
    w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| Reply::Paced(parts.clone(), true)));
    post(&mut w, 2, "http://ai.stream.test/x", 5_000, 120_000, None);
    let s = run(&mut w, 2, 3_000, usize::MAX);
    assert_eq!(s.body(), ev[0]);
    let (_, _, result, why) = s.end.clone().unwrap();
    assert_eq!((result, why), (Err(ErrCode::Unavailable), Why::Http(BadResp::Truncated)));
}

#[test]
fn the_head_within_its_timeout_the_stream_within_its_own_time() {
    // the head never comes: Timeout at the start's timeout, through take_done as any request
    let mut w = world(vec![]);
    w.serve(AI, 80, None, Rc::new(|_: &SrvReq| Reply::Silent));
    let t0 = w.t_ms;
    post(&mut w, 1, "http://ai.stream.test/x", 2_000, 120_000, None);
    let d = w.wait(1, 3_000);
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Timeout, Why::Timeout));
    assert!((2_000..2_010).contains(&(w.t_ms - t0)));
    assert!(w.f.take_stream().is_none());
    // the head at once, the body slower than the stream's time: the body ends at that time
    let mut w = world(vec![]);
    let ev = events(40);
    let reply = Rc::new(std::cell::RefCell::new(Some(paced(&ev, 100))));
    w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| reply.borrow_mut().take().unwrap_or(Reply::Reset)));
    let t0 = w.t_ms;
    post(&mut w, 2, "http://ai.stream.test/x", 1_000, 2_500, None);
    let s = run(&mut w, 2, 5_000, usize::MAX);
    let (t_end, total, result, why) = s.end.clone().expect("an end");
    assert_eq!((result, why), (Err(ErrCode::Timeout), Why::Timeout));
    assert!((2_500..2_520).contains(&(t_end - t0)), "past the head's 1 s, at the stream's 2.5 s: {}", t_end - t0);
    assert!(total > 0 && total == s.body().len() as u64 && s.body().len() < ev.concat().len());
}

#[test]
fn the_size_limit_holds_over_all_the_pieces() {
    let mut w = world(vec![]);
    let ev = events(50);
    let all = ev.concat();
    let reply = Rc::new(std::cell::RefCell::new(Some(paced(&ev, 5))));
    w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| reply.borrow_mut().take().unwrap_or(Reply::Reset)));
    post(&mut w, 4, "http://ai.stream.test/x", 2_000, 60_000, Some(1000));
    let s = run(&mut w, 4, 3_000, usize::MAX);
    let (_, total, result, why) = s.end.clone().expect("an end");
    assert_eq!((result, why), (Err(ErrCode::TooLarge), Why::Http(BadResp::BodyTooLarge)));
    assert!(total <= 1000 && total as usize == s.body().len() && all.starts_with(&s.body()), "{total}");
    assert!(s.pieces.len() > 1, "pieces came before the limit was met");
}

#[test]
fn a_reader_that_does_not_take_holds_the_server_back() {
    // 2 MiB of events at once: the fetcher reads STREAM_AHEAD and what TCP's buffer holds, no more
    let mut w = world(vec![]);
    let big = vec![b'x'; 2 << 20];
    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 2097152\r\n\r\n".to_vec();
    resp.extend_from_slice(&big);
    w.serve(AI, 80, None, fixed(&resp));
    post(&mut w, 5, "http://ai.stream.test/x", 2_000, 60_000, Some(4 << 20));
    let s = run(&mut w, 5, 500, 0);
    assert!(s.head.is_some() && s.end.is_none());
    let pending = w.f.stream_pending(5);
    assert!(pending >= STREAM_AHEAD / 2 && pending < STREAM_AHEAD + (64 << 10), "{pending}");
    assert!(w.f.held() < 512 << 10, "held {}", w.f.held());
    // taken slowly (64 KiB a millisecond): all of it, in order
    let mut s2 = run(&mut w, 5, 5_000, 64 << 10);
    let mut body = Vec::new();
    while let Some((_, b)) = w.f.take_piece(5, usize::MAX) {
        body.extend(b);
    }
    let got: Vec<u8> = s2.pieces.drain(..).flat_map(|p| p.2).chain(body).collect();
    assert_eq!(got.len(), big.len());
    let end = s2.end.or_else(|| run(&mut w, 5, 100, usize::MAX).end).expect("the end once all is taken");
    assert_eq!((end.1, end.2), (big.len() as u64, Ok(())));
}

#[test]
fn a_cancelled_stream_says_nothing_more() {
    let mut w = world(vec![]);
    let ev = events(20);
    let reply = Rc::new(std::cell::RefCell::new(Some(paced(&ev, 50))));
    w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| reply.borrow_mut().take().unwrap_or(Reply::Reset)));
    post(&mut w, 6, "http://ai.stream.test/x", 2_000, 60_000, None);
    let s = run(&mut w, 6, 300, usize::MAX);
    assert!(s.head.is_some() && !s.pieces.is_empty() && s.end.is_none());
    assert!(w.f.cancel(6));
    assert_eq!(w.f.in_flight(), 0);
    for _ in 0..2_000 {
        w.step();
        assert!(w.f.take_stream().is_none() && w.f.take_piece(6, usize::MAX).is_none());
    }
    assert!(w.done.is_empty() && w.f.held() == 0);
    assert!(!w.f.cancel(6), "gone");
}

#[test]
fn a_refusal_before_the_head_ends_as_any_request() {
    let mut w = world(vec![]);
    w.serve(AI, 80, None, fixed(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno"));
    post(&mut w, 8, "http://ai.stream.test/x", 2_000, 60_000, None);
    // a 401 is a head like any other: the stream starts, its body is the answer's
    let s = run(&mut w, 8, 2_000, usize::MAX);
    assert_eq!(s.head.as_ref().map(|h| h.1.status), Some(401));
    assert_eq!(s.body(), b"no");
    // a name that does not resolve: no head, a Done
    let h = ReqHead { method: "POST".into(), url: "http://nowhere.test/".into(), headers: vec![] };
    w.f.start_with(9, &h, b"", 2_000, &Opts { stream_ms: Some(10_000), ..Default::default() }).unwrap();
    let d = w.wait(9, 3_000);
    assert!(d.result.is_err());
    assert!(w.f.take_stream().is_none());
    assert_eq!(w.f.start_with(10, &h, b"", 2_000, &Opts { stream_ms: Some(0), ..Default::default() }), Err(ErrCode::Timeout));
}

/// The seam to the manager (fetch/pd `take_streams`, the manager's `drain`): the head as a
/// `K_FETCH_DONE` with `FETCH_DONE_STREAM`, the body as `K_FETCH_PIECE`s within the credit the
/// manager gives (`K_FETCH_MORE`), one `K_FETCH_END` — every message past `valid_from_fetch` and
/// both ends' `StreamCredit`. A manager that takes 8 KiB a millisecond: 1 MiB of events comes
/// through whole and in order, never more than a window in its ring, the end after the last byte.
#[test]
fn the_seam_to_the_manager_holds_a_large_stream_within_its_credit() {
    use spark_bmsg::{MsgHdr, StreamCredit, FETCH_DONE_STREAM, FETCH_STREAM_WINDOW, K_FETCH_DONE, K_FETCH_END, K_FETCH_PIECE};
    let mut w = world(vec![]);
    let ev: Vec<Vec<u8>> = (0..64).map(|i| format!("data: {{\"i\":{i},\"pad\":\"{}\"}}\n\n", "x".repeat(16 << 10)).into_bytes()).collect();
    let want = ev.concat();
    let reply = Rc::new(std::cell::RefCell::new(Some(paced(&ev, 2))));
    w.serve(AI, 80, None, Rc::new(move |_: &SrvReq| reply.borrow_mut().take().unwrap_or(Reply::Reset)));
    post(&mut w, 9, "http://ai.stream.test/v1/chat/completions", 5_000, 120_000, Some(4 << 20));
    let (mut pd, mut mgr) = (None::<StreamCredit>, StreamCredit::new());
    let mut ring: std::collections::VecDeque<(MsgHdr, Vec<u8>)> = Default::default();
    let (mut got, mut buf, mut consumed) = (Vec::new(), std::collections::VecDeque::<u8>::new(), 0u64);
    let (mut head, mut end, mut in_ring_max) = (false, None, 0usize);
    for _ in 0..20_000 {
        w.step();
        // the fetch PD's round
        loop {
            let mut any = false;
            while let Some(e) = w.f.take_stream() {
                any = true;
                match e {
                    StreamEv::Head { id, head } => {
                        let hb = spark_proto::head_to_bytes(&head);
                        let mut h = MsgHdr::new(K_FETCH_DONE, hb.len());
                        (h.inv, h.b, h.d) = (id, hb.len() as u64, FETCH_DONE_STREAM);
                        ring.push_back((h, hb));
                        pd = Some(StreamCredit::new());
                    }
                    StreamEv::End { id, total, result, .. } => {
                        let mut h = MsgHdr::new(K_FETCH_END, 0);
                        (h.inv, h.a, h.b) = (id, result.map_or_else(|c| (-c.code()) as u64, |_| 0), total);
                        ring.push_back((h, Vec::new()));
                    }
                }
            }
            if let Some(c) = pd.as_mut() {
                while let Some((off, piece)) = w.f.take_piece(9, c.room()) {
                    any = true;
                    let mut h = MsgHdr::new(K_FETCH_PIECE, piece.len());
                    (h.inv, h.a) = (9, off);
                    c.sent(piece.len());
                    ring.push_back((h, piece));
                }
            }
            if !any {
                break;
            }
        }
        in_ring_max = in_ring_max.max(ring.iter().map(|(_, p)| p.len()).sum());
        // the manager's drain: everything in the ring, past its gates
        while let Some((h, p)) = ring.pop_front() {
            assert!(h.valid_from_fetch(), "{h:?}");
            match h.kind {
                K_FETCH_DONE => {
                    assert!(!head && spark_proto::head_from_bytes::<spark_proto::RespHead>(&p).is_some_and(|r| r.status == 200));
                    head = true;
                }
                K_FETCH_PIECE => {
                    assert!(head && mgr.take_piece(&h), "a piece in order and within the credit: {h:?}");
                    buf.extend(p);
                }
                _ => {
                    assert!(mgr.take_end(&h), "the end once, naming every byte that came");
                    end = Some(h.a);
                }
            }
        }
        // it passes 8 KiB a millisecond on and gives the room back
        let n = buf.len().min(8 << 10);
        got.extend(buf.drain(..n));
        consumed += n as u64;
        if let Some(upto) = mgr.more(consumed) {
            pd.as_mut().expect("room only for a stream whose head came").allow(upto);
        }
        if end.is_some() && buf.is_empty() {
            break;
        }
    }
    assert_eq!(end, Some(0), "the stream ended well");
    assert_eq!(got.len(), want.len());
    assert!(got == want, "the body whole and in order");
    assert!(in_ring_max as u64 <= FETCH_STREAM_WINDOW, "never more than a window in the ring: {in_ring_max}");
    assert_eq!(w.f.held(), 0);
}
