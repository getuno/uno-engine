// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Large bodies: a request body that comes in parts
//! goes out as it comes and is never held whole; an answer of up to the plan's 16 MiB goes to its
//! reader piece by piece and holds the server back while the reader is slow; the limits are the
//! gateway's either way; the call's secrets in a body in parts — counted first, then put in. Plain
//! HTTP and HTTPS in the fake internet (tests/common).

mod common;
use common::*;
use spark_fetch_core::secrets::Store;
use spark_fetch_core::upload::{Upload, Want};
use spark_fetch_core::{Opts, STREAM_AHEAD, StreamEv, UP_LOW, Why};
use spark_proto::{ErrCode, ReqHead};
use std::cell::RefCell;
use std::rc::Rc;

const SITE: [u8; 4] = [93, 184, 0, 9];
/// a part of a body as the manager passes them on (`spark_bmsg::PART_MAX`)
const PART: usize = 256 << 10;
const MIB: usize = 1 << 20;

fn world(roots: Vec<Vec<u8>>) -> World {
    let mut c = cfg(roots);
    c.max_body = 16 * MIB;
    c.mem_budget = 20 * MIB;
    let mut w = World::new(c);
    w.name("big.test", SITE);
    w
}

/// FNV-1a: what the server got, without keeping two copies around in the assertion.
fn sum(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf29ce484222325u64, |h, &x| (h ^ x as u64).wrapping_mul(0x100000001b3))
}

fn body(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[1] ^ seed).collect()
}

/// A server that answers with the length and the sum of the body it got.
fn echo_sum() -> Handler {
    Rc::new(|r: &SrvReq| Reply::Close(ok_body(format!("{} {}", r.body.len(), sum(&r.body)).as_bytes())))
}

fn post_head(url: &str) -> ReqHead {
    ReqHead { method: "POST".into(), url: url.into(), headers: vec![("content-type".into(), "application/octet-stream".into())] }
}

/// Runs request `id` whose body comes in parts (`b`) until it ends: each part handed over only
/// when the fetcher asks for it. The most body bytes it held at once, and its end.
fn upload(w: &mut World, id: u64, b: &[u8], ms: u64) -> (usize, spark_fetch_core::Done) {
    let mut at = PART.min(b.len());
    let mut most = 0;
    for _ in 0..ms {
        w.step();
        most = most.max(w.f.held());
        while at < b.len() && w.f.up_want(id, PART) == Some(true) {
            let n = PART.min(b.len() - at);
            assert!(w.f.feed(id, &b[at..at + n]));
            at += n;
            most = most.max(w.f.held());
        }
        if let Some(i) = w.done.iter().position(|d| d.id == id) {
            return (most, w.done.remove(i));
        }
    }
    panic!("request {id} not done in {ms} ms ({at} of {} bytes handed over); {:?}", b.len(), w.f.stats);
}

#[test]
fn a_body_of_8_mib_in_parts_goes_out_as_it_comes_and_whole() {
    let mut w = world(vec![]);
    let log = w.serve(SITE, 80, None, echo_sum());
    let b = body(8 * MIB, 1);
    w.f.start_up(1, &post_head("http://big.test/up"), &b[..PART], b.len(), b.len(), 20_000, &Opts::default()).unwrap();
    let (most, d) = upload(&mut w, 1, &b, 20_000);
    assert_eq!(d.why, Why::Ok, "{:?}", d.result);
    assert_eq!(body_text(&d), format!("{} {}", b.len(), sum(&b)), "the server got the body whole and in order");
    let req = log.borrow()[0].clone();
    assert_eq!(req.header("content-length"), Some(b.len().to_string()), "its length up front: {}", req.head);
    assert!(most <= UP_LOW + PART + (64 << 10), "never more than a part ahead of TCP: {most} bytes held");
    assert_eq!(w.f.held(), 0);
}

#[test]
fn over_https_the_same() {
    let ca = Ca::p256("Big Root");
    let mut w = world(vec![ca.der.clone()]);
    let (srv, _) = server_config(ca.server(&["big.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    w.serve(SITE, 443, Some(srv), echo_sum());
    let b = body(3 * MIB + 12345, 2);
    w.f.start_up(2, &post_head("https://big.test/up"), &b[..PART], b.len(), b.len(), 30_000, &Opts::default()).unwrap();
    let (most, d) = upload(&mut w, 2, &b, 30_000);
    assert_eq!(body_text(&d), format!("{} {}", b.len(), sum(&b)));
    assert!(most <= UP_LOW + PART + (64 << 10), "{most}");
}

#[test]
fn a_body_over_the_limit_is_refused_before_anything_goes() {
    let mut w = world(vec![]);
    let log = w.serve(SITE, 80, None, echo_sum());
    let opts = Opts { max_body: Some(10 * MIB), ..Default::default() };
    let h = post_head("http://big.test/up");
    assert_eq!(w.f.start_up(3, &h, &[0; 100], 10 * MIB + 1, 10 * MIB + 1, 5_000, &opts), Err(ErrCode::TooLarge), "the plan's limit, as the gateway's");
    assert_eq!(w.f.precheck(&h, 10 * MIB + 1, 5_000, &opts), Err(ErrCode::TooLarge));
    assert_eq!(w.f.start_up(3, &h, &[0; 100], 10 * MIB, 10 * MIB, 5_000, &opts), Ok(()), "at the limit: goes");
    // the URL first, then the body (the gateway's order)
    assert_eq!(w.f.start_up(4, &post_head("ftp://big.test/"), &[], 20 * MIB, 20 * MIB, 5_000, &opts), Err(ErrCode::Denied));
    assert_eq!(w.f.start_up(5, &h, &[0; 10], 5, 5, 5_000, &opts), Err(ErrCode::BadArg), "more in hand than the body");
    assert!(!w.f.feed(99, b"x"), "no such request");
    for _ in 0..50 {
        w.step();
    }
    assert!(!w.f.feed(3, &vec![0; 10 * MIB]), "past its length");
    w.f.cancel(3);
    assert!(log.borrow().is_empty() || log.borrow()[0].body.len() < 10 * MIB);
}

#[test]
fn an_answer_before_the_body_is_all_there_stops_the_parts() {
    let mut w = world(vec![]);
    let log = w.serve_eager(SITE, 80, fixed(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 4\r\n\r\nnope"));
    let b = body(4 * MIB, 3);
    w.f.start_up(6, &post_head("http://big.test/up"), &b[..PART], b.len(), b.len(), 10_000, &Opts::default()).unwrap();
    let d = w.wait(6, 5_000);
    assert_eq!(status(&d), 413, "the server's answer is the answer");
    assert_eq!(w.f.up_want(6, PART), None, "no more parts: the request is over");
    assert!(!w.f.feed(6, &b[PART..2 * PART]));
    assert_eq!(log.borrow().len(), 1);
}

#[test]
fn a_redirect_drops_the_rest_of_the_body() {
    let mut w = world(vec![]);
    let hits = Rc::new(RefCell::new(0));
    let h2 = hits.clone();
    w.serve_eager(
        SITE,
        80,
        Rc::new(move |r: &SrvReq| {
            *h2.borrow_mut() += 1;
            if r.line().starts_with("POST") {
                Reply::Close(b"HTTP/1.1 303 See Other\r\nLocation: /done\r\nContent-Length: 0\r\n\r\n".to_vec())
            } else {
                Reply::Close(ok_body(b"got it"))
            }
        }),
    );
    let b = body(2 * MIB, 4);
    w.f.start_up(7, &post_head("http://big.test/up"), &b[..PART], b.len(), b.len(), 10_000, &Opts::default()).unwrap();
    let mut asked = false;
    for _ in 0..3_000 {
        w.step();
        asked |= w.f.up_want(7, PART) == Some(true);
        if !w.done.is_empty() {
            break;
        }
    }
    let d = w.done.pop().expect("done");
    assert_eq!(body_text(&d), "got it", "303: a GET without the body");
    assert!(*hits.borrow() >= 2);
    let _ = asked;
}

/// The node's large answer (`FETCH_BIG` on the ring): streamed, its body up to the plan's limit.
fn big_get(w: &mut World, id: u64, url: &str, max: usize) {
    let h = ReqHead { method: "GET".into(), url: url.into(), headers: vec![] };
    w.f.start_with(id, &h, b"", 20_000, &Opts { max_body: Some(max), stream_ms: Some(20_000), ..Default::default() }).unwrap();
}

/// Takes stream `id` at `per_ms` bytes a millisecond until its end: the body, its end, the most
/// the fetcher held meanwhile.
fn take_all(w: &mut World, id: u64, per_ms: usize, ms: u64) -> (Vec<u8>, Option<(u64, Result<(), ErrCode>, Why)>, usize, Option<spark_fetch_core::Done>) {
    let mut got = Vec::new();
    let mut most = 0;
    let mut head = false;
    for _ in 0..ms {
        w.step();
        most = most.max(w.f.held());
        while let Some(ev) = w.f.take_stream() {
            match ev {
                StreamEv::Head { .. } => head = true,
                StreamEv::End { total, result, why, .. } => return (got, Some((total, result, why)), most, None),
            }
        }
        if let Some(i) = w.done.iter().position(|d| d.id == id) {
            return (got, None, most, Some(w.done.remove(i)));
        }
        if head {
            let mut left = per_ms;
            while left > 0 {
                let Some((off, p)) = w.f.take_piece(id, left.min(64 << 10)) else { break };
                assert_eq!(off as usize, got.len());
                left -= p.len();
                got.extend_from_slice(&p);
            }
        }
    }
    panic!("stream {id} not over in {ms} ms");
}

#[test]
fn an_answer_of_8_mib_comes_in_pieces_and_a_slow_reader_holds_the_server_back() {
    let mut w = world(vec![]);
    let b = Rc::new(body(8 * MIB, 5));
    let bb = b.clone();
    w.serve(SITE, 80, None, Rc::new(move |_: &SrvReq| Reply::Close(ok_body(&bb))));
    big_get(&mut w, 8, "http://big.test/file", 16 * MIB);
    // 64 KiB a millisecond — about the pace of the manager handing 128 KiB to a cell each 2 ms
    let (got, end, most, _) = take_all(&mut w, 8, 64 << 10, 20_000);
    assert_eq!(end.map(|e| (e.0, e.1)), Some((b.len() as u64, Ok(()))));
    assert_eq!(sum(&got), sum(&b), "whole and in order");
    assert!(most <= STREAM_AHEAD + (128 << 10), "never the body whole in the fetcher: at most {most} bytes");
    // a reader that takes 4 KiB a millisecond: the fetcher holds no more, the server waits
    big_get(&mut w, 9, "http://big.test/file", 16 * MIB);
    let mut most = 0;
    let mut got = 0;
    for _ in 0..500 {
        w.step();
        while w.f.take_stream().is_some() {}
        most = most.max(w.f.held());
        if let Some((_, p)) = w.f.take_piece(9, 4 << 10) {
            got += p.len();
        }
    }
    assert!(got >= 400 << 10 && got <= 2 * MIB, "{got}");
    assert!(most <= STREAM_AHEAD + (128 << 10), "{most}");
    w.f.cancel(9);
}

#[test]
fn an_answer_over_the_plans_limit_is_too_large_as_the_gateways() {
    let mut w = world(vec![]);
    let b = Rc::new(body(3 * MIB, 6));
    let (b1, b2) = (b.clone(), b.clone());
    w.serve(SITE, 80, None, Rc::new(move |r: &SrvReq| {
        if r.line().contains("/chunked") {
            // no length: found out as it comes
            let mut v = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for c in b1.chunks(100_000) {
                v.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
                v.extend_from_slice(c);
                v.extend_from_slice(b"\r\n");
            }
            v.extend_from_slice(b"0\r\n\r\n");
            Reply::Close(v)
        } else {
            Reply::Close(ok_body(&b2))
        }
    }));
    // its length in the head: refused at once, before a byte of the body
    big_get(&mut w, 10, "http://big.test/len", 2 * MIB);
    let (_, end, _, done) = take_all(&mut w, 10, usize::MAX, 5_000);
    assert_eq!(done.map(|d| d.result.err()), Some(Some(ErrCode::TooLarge)), "{end:?}");
    // found out on the way: the stream ends with TooLarge, the reader gets the error not the body
    big_get(&mut w, 11, "http://big.test/chunked", 2 * MIB);
    let (got, end, _, _) = take_all(&mut w, 11, usize::MAX, 5_000);
    assert_eq!(end.map(|e| e.1), Some(Err(ErrCode::TooLarge)));
    assert!(got.len() <= 2 * MIB);
    // at the limit: whole
    big_get(&mut w, 12, "http://big.test/len", 3 * MIB);
    let (got, end, _, _) = take_all(&mut w, 12, usize::MAX, 5_000);
    assert_eq!((end.map(|e| e.1), got.len()), (Some(Ok(())), 3 * MIB));
}

#[test]
fn over_https_an_answer_of_4_mib_the_same() {
    let ca = Ca::p256("Big Root");
    let mut w = world(vec![ca.der.clone()]);
    let (srv, _) = server_config(ca.server(&["big.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let b = Rc::new(body(4 * MIB, 7));
    let bb = b.clone();
    w.serve(SITE, 443, Some(srv), Rc::new(move |_: &SrvReq| Reply::Close(ok_body(&bb))));
    big_get(&mut w, 13, "https://big.test/file", 16 * MIB);
    let (got, end, most, _) = take_all(&mut w, 13, 64 << 10, 30_000);
    assert_eq!(end.map(|e| e.1), Some(Ok(())));
    assert_eq!(sum(&got), sum(&b));
    assert!(most <= STREAM_AHEAD + (128 << 10), "{most}");
}

// ---------------------------------------------------------------- the call's secrets in a body in parts

const NONCE: [u8; 16] = [3; 16];

fn store() -> Store {
    let mut s = Store::new(&[9; 32]);
    let item = |n: &str, v: &[u8], h: &str| spark_seal::Item { name: n.into(), value: v.to_vec(), hosts: vec![h.into()], readable: false };
    let b = spark_seal::Bundle { items: vec![item("TOKEN", b"a-much-longer-value-than-the-placeholder-itself-is-0123456789abcdef0123456789abcdef0123456789abcdef", "big.test"), item("SHORT", b"s", "big.test"), item("ELSEWHERE", b"x", "other.test")] };
    let sealed = spark_seal::seal(&s.public(), 5, &b, &[5; 32]).unwrap();
    s.take(5, &sealed).unwrap();
    s
}

fn ph(name: &str) -> Vec<u8> {
    format!("__UNO_SECRET_{name}_{}__", spark_fetch_core::secrets::nonce_hex(&NONCE)).into_bytes()
}

/// A body of `n` bytes with these placeholders at these offsets, and what it is with the values in.
fn with_secrets(n: usize, at: &[(usize, &str, &[u8])]) -> (Vec<u8>, Vec<u8>) {
    let mut raw = Vec::new();
    let mut wire = Vec::new();
    let mut i = 0;
    for &(off, name, value) in at {
        let filler = body(off - i, 9);
        raw.extend_from_slice(&filler);
        wire.extend_from_slice(&filler);
        raw.extend_from_slice(&ph(name));
        wire.extend_from_slice(value);
        i = raw.len();
    }
    let filler = body(n - i, 8);
    raw.extend_from_slice(&filler);
    wire.extend_from_slice(&filler);
    (raw, wire)
}

/// What the PD does with a body in parts: each part when asked, all again when asked.
fn run_upload(w: &mut World, s: &mut Store, up: &mut Upload, raw: &[u8], second: Option<&[u8]>, ms: u64) -> (u32, Result<(), ErrCode>) {
    let mut at = PART.min(raw.len());
    let mut agains = 0;
    for _ in 0..ms {
        w.step();
        loop {
            match up.want(&w.f, PART) {
                Want::Next if at < raw.len() => {
                    let src = if agains > 0 { second.unwrap_or(raw) } else { raw };
                    let n = PART.min(raw.len() - at);
                    if let Err(e) = up.part(&mut w.f, s, &src[at..at + n]) {
                        return (agains, Err(e));
                    }
                    at += n;
                }
                Want::Again => {
                    agains += 1;
                    let src = second.unwrap_or(raw);
                    at = PART.min(raw.len());
                    if let Err(e) = up.restart(&mut w.f, s, &src[..at]) {
                        return (agains, Err(e));
                    }
                }
                _ => break,
            }
        }
        if w.done.iter().any(|d| d.id == up.id()) {
            return (agains, Ok(()));
        }
    }
    panic!("not done");
}

#[test]
fn the_calls_secrets_in_a_body_in_parts_are_counted_then_put_in() {
    let mut w = world(vec![]);
    let log = w.serve(SITE, 80, None, echo_sum());
    let mut s = store();
    let tok: &[u8] = b"a-much-longer-value-than-the-placeholder-itself-is-0123456789abcdef0123456789abcdef0123456789abcdef";
    // across the parts' edges, at the start, at the end
    let n = 2 * MIB + 100;
    let (raw, wire) = with_secrets(n, &[(0, "SHORT", b"s"), (PART - 10, "TOKEN", tok), (2 * PART - 60, "SHORT", b"s"), (n - 200, "TOKEN", tok)]);
    let mut up = Upload::begin(&mut w.f, &mut s, 20, Some((5, NONCE)), &post_head("http://big.test/up"), raw.len(), &raw[..PART], 20_000, Opts::default()).unwrap();
    assert!(up.counting() && log.borrow().is_empty(), "nothing sent while it is counted");
    let (again, r) = run_upload(&mut w, &mut s, &mut up, &raw, None, 20_000);
    assert_eq!((again, r), (1, Ok(())));
    let d = w.done.pop().unwrap();
    assert_eq!(body_text(&d), format!("{} {}", wire.len(), sum(&wire)), "the values in place, the length theirs");
    assert_eq!(log.borrow()[0].header("content-length"), Some(wire.len().to_string()));
    assert_eq!(s.stats.substituted, 1);
}

#[test]
fn a_secret_the_body_may_not_carry_is_refused_before_anything_goes() {
    let mut w = world(vec![]);
    let log = w.serve(SITE, 80, None, echo_sum());
    let mut s = store();
    for (name, code) in [("ELSEWHERE", ErrCode::Denied), ("NOPE", ErrCode::NotFound), ("__UNO_AI", ErrCode::NotFound)] {
        // deep in the body, past the first part: found by the count, nothing sent
        let (raw, _) = with_secrets(MIB, &[(700_000, name, b"")]);
        let mut up = Upload::begin(&mut w.f, &mut s, 21, Some((5, NONCE)), &post_head("http://big.test/up"), raw.len(), &raw[..PART], 20_000, Opts::default()).unwrap();
        let (again, r) = run_upload(&mut w, &mut s, &mut up, &raw, None, 2_000);
        assert_eq!((again, r), (0, Err(code)), "{name}");
    }
    // in the head: at once
    let mut h = post_head("http://big.test/up");
    h.headers.push(("authorization".into(), String::from_utf8(ph("ELSEWHERE")).unwrap()));
    assert_eq!(Upload::begin(&mut w.f, &mut s, 22, Some((5, NONCE)), &h, MIB, &[0; 100], 20_000, Opts::default()).err(), Some(ErrCode::Denied));
    // over the limit: TooLarge before the count
    let opts = Opts { max_body: Some(MIB), ..Default::default() };
    assert_eq!(Upload::begin(&mut w.f, &mut s, 23, Some((5, NONCE)), &post_head("http://big.test/up"), MIB + 1, &[0; 100], 20_000, opts.clone()).err(), Some(ErrCode::TooLarge));
    assert_eq!(Upload::begin(&mut w.f, &mut s, 24, None, &post_head("http://big.test/up"), MIB + 1, &[0; 100], 20_000, opts).err(), Some(ErrCode::TooLarge));
    for _ in 0..200 {
        w.step();
    }
    assert!(log.borrow().is_empty(), "the site saw none of them");
}

#[test]
fn a_body_that_comes_the_second_time_other_than_counted_is_cut_off() {
    let mut w = world(vec![]);
    let log = w.serve(SITE, 80, None, echo_sum());
    let mut s = store();
    let (raw, _) = with_secrets(MIB, &[(300_000, "SHORT", b"s")]);
    // the second time without the placeholder: longer on the wire than counted
    let mut other = raw.clone();
    other[300_000..300_000 + ph("SHORT").len()].fill(b'z');
    let mut up = Upload::begin(&mut w.f, &mut s, 25, Some((5, NONCE)), &post_head("http://big.test/up"), raw.len(), &raw[..PART], 20_000, Opts::default()).unwrap();
    let (again, r) = run_upload(&mut w, &mut s, &mut up, &raw, Some(&other), 5_000);
    assert_eq!((again, r), (1, Err(ErrCode::Internal)));
    let d = w.wait(25, 100);
    assert_eq!((d.result.err(), d.why), (Some(ErrCode::Internal), Why::BodyChanged));
    for _ in 0..200 {
        w.step();
    }
    assert!(log.borrow().iter().all(|r| r.body.len() < raw.len()), "the site never got a whole request");
}

#[test]
fn without_secrets_a_body_in_parts_is_sent_once() {
    let mut w = world(vec![]);
    w.serve(SITE, 80, None, echo_sum());
    let mut s = store();
    let b = body(MIB + 7, 10);
    let mut up = Upload::begin(&mut w.f, &mut s, 26, None, &post_head("http://big.test/up"), b.len(), &b[..PART], 20_000, Opts::default()).unwrap();
    assert!(!up.counting());
    let (again, r) = run_upload(&mut w, &mut s, &mut up, &b, None, 10_000);
    assert_eq!((again, r), (0, Ok(())));
    assert_eq!(body_text(&w.done.pop().unwrap()), format!("{} {}", b.len(), sum(&b)));
}

#[test]
fn a_guests_timeout_after_the_body_shortens_the_request() {
    let mut w = world(vec![]);
    w.serve(SITE, 80, None, Rc::new(|_: &SrvReq| Reply::Silent));
    let b = body(PART * 2, 11);
    w.f.start_up(27, &post_head("http://big.test/up"), &b[..PART], b.len(), b.len(), 20_000, &Opts::default()).unwrap();
    let t0 = w.t_ms;
    w.f.shorten(27, 300);
    let (_, d) = upload(&mut w, 27, &b, 5_000);
    assert_eq!(d.result.err(), Some(ErrCode::Timeout));
    assert!(w.t_ms - t0 <= 400, "{} ms", w.t_ms - t0);
}

#[test]
fn a_deploy_without_secrets_sends_once_and_a_placeholder_in_it_is_still_refused() {
    let mut w = world(vec![]);
    let log = w.serve(SITE, 80, None, echo_sum());
    let mut s = store();
    // deploy 6 has no secrets: no count, the body goes as it comes
    let b = body(MIB + 3, 12);
    let mut up = Upload::begin(&mut w.f, &mut s, 28, Some((6, NONCE)), &post_head("http://big.test/up"), b.len(), &b[..PART], 20_000, Opts::default()).unwrap();
    assert!(!up.counting());
    assert_eq!(run_upload(&mut w, &mut s, &mut up, &b, None, 10_000), (0, Ok(())));
    assert_eq!(body_text(&w.done.pop().unwrap()), format!("{} {}", b.len(), sum(&b)));
    // a placeholder of the call deep in it: NotFound, as the gateway's; the site never got it whole
    let (raw, _) = with_secrets(MIB, &[(700_000, "TOKEN", b"")]);
    let mut up = Upload::begin(&mut w.f, &mut s, 29, Some((6, NONCE)), &post_head("http://big.test/up"), raw.len(), &raw[..PART], 20_000, Opts::default()).unwrap();
    assert_eq!(run_upload(&mut w, &mut s, &mut up, &raw, None, 10_000), (0, Err(ErrCode::NotFound)));
    let d = w.wait(29, 100);
    assert_eq!((d.result.err(), d.why), (Some(ErrCode::NotFound), Why::NoSecret));
    for _ in 0..200 {
        w.step();
    }
    assert!(log.borrow().iter().skip(1).all(|r| r.body.len() < raw.len()));
    // in the head: at once, nothing sent
    let mut h = post_head("http://big.test/up");
    h.headers.push(("x-key".into(), String::from_utf8(ph("TOKEN")).unwrap()));
    assert_eq!(Upload::begin(&mut w.f, &mut s, 30, Some((6, NONCE)), &h, MIB, &[0; 100], 20_000, Opts::default()).err(), Some(ErrCode::NotFound));
}
