// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Servers, resolvers and packets that try to break the fetcher: every answer ends the request
//! with an error (or an answer), within its deadline, and nothing panics.

mod common;
use common::*;
use spark_fetch_core::http::BadResp;
use spark_fetch_core::{Done, Why};
use spark_proto::ErrCode;
use std::rc::Rc;

const WEB: [u8; 4] = [93, 184, 216, 34];

struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn upto(&mut self, max: u64) -> Vec<u8> {
        let n = (self.next() % max) as usize;
        self.bytes(n)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn world() -> World {
    let mut w = World::new(cfg(vec![]));
    w.name("evil.test", WEB);
    w
}

fn with(answer: &[u8]) -> Done {
    let mut w = world();
    w.serve(WEB, 80, None, fixed(answer));
    w.get("http://evil.test/")
}

#[test]
fn hostile_answers_are_errors() {
    let mut huge_head = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
    huge_head.resize(100_000, b'a');
    huge_head.extend_from_slice(b"\r\n\r\n");
    let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..400 {
        many.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    let cases: Vec<(&str, Vec<u8>, ErrCode, Why)> = vec![
        ("garbage status line", b"SSH-2.0-OpenSSH_9.6\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Syntax)),
        ("status of four digits", b"HTTP/1.1 2000 OK\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Syntax)),
        ("NUL in a header", b"HTTP/1.1 200 OK\r\nX: a\0b\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Syntax)),
        ("a huge header", huge_head, ErrCode::Unavailable, Why::Http(BadResp::HeadTooLarge)),
        ("too many header fields", many, ErrCode::TooLarge, Why::Http(BadResp::TooManyHeaders)),
        ("two lengths", b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Length)),
        ("a length that is not a number", b"HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Length)),
        ("a bad chunk size", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\nab\r\n0\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Chunk)),
        ("an overflowing chunk size", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffff\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Chunk)),
        ("a chunk longer than it says", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Chunk)),
        ("a chunk size line without end", [&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1"[..], &[b'0'; 10_000]].concat(), ErrCode::Unavailable, Why::Http(BadResp::Chunk)),
        ("chunks that never end", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Truncated)),
        ("a body shorter than its length", b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Truncated)),
        ("switching protocols", b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Interim)),
        ("endless 100 Continue", b"HTTP/1.1 100 Continue\r\n\r\n".repeat(50), ErrCode::Unavailable, Why::Http(BadResp::Interim)),
        ("nothing at all", vec![], ErrCode::Unavailable, Why::Http(BadResp::Truncated)),
        ("a head cut in the middle", b"HTTP/1.1 200 OK\r\nContent-Le".to_vec(), ErrCode::Unavailable, Why::Http(BadResp::Truncated)),
    ];
    for (what, answer, code, why) in cases {
        let d = with(&answer);
        assert_eq!((d.result.as_ref().err().copied(), &d.why), (Some(code), &why), "{what}");
    }
    // a server that resets in the middle of the body
    let mut w = world();
    w.serve(WEB, 80, None, Rc::new(|_: &SrvReq| Reply::Reset));
    let d = w.get("http://evil.test/");
    assert_eq!(d.result.unwrap_err(), ErrCode::Unavailable);
    // header values that are not text are left out, the answer is kept
    let d = with(b"HTTP/1.1 200 OK\r\nX-Latin1: caf\xe9\r\nX-Ok: 1\r\nContent-Length: 2\r\n\r\nok");
    let (h, b) = d.result.unwrap();
    assert_eq!(b, b"ok");
    assert!(h.headers.iter().all(|(k, _)| k != "x-latin1") && h.headers.iter().any(|(k, _)| k == "x-ok"));
}

#[test]
fn random_answers_never_panic() {
    let mut x = Xs(0x2545_f491_4f6c_dd1d);
    let seeds: [&[u8]; 4] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: http://evil.test/x\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.0 200 OK\r\n\r\nto the end",
    ];
    let mut w = world();
    let answers: Rc<std::cell::RefCell<Vec<Vec<u8>>>> = Rc::new(std::cell::RefCell::new(vec![]));
    let a2 = answers.clone();
    w.serve_eager(WEB, 80, Rc::new(move |_: &SrvReq| Reply::Close(a2.borrow_mut().pop().unwrap_or_default())));
    let mut outcomes = std::collections::BTreeMap::new();
    for n in 0..400u64 {
        let mut b = seeds[(n % 4) as usize].to_vec();
        match n % 3 {
            0 => b = x.upto(2000),
            _ => {
                for _ in 0..1 + x.next() % 6 {
                    let i = (x.next() as usize) % (b.len() + 1);
                    match x.next() % 4 {
                        0 => b.insert(i, x.next() as u8),
                        1 if i < b.len() => b[i] = x.next() as u8,
                        2 => b.splice(i..i, x.upto(64)).for_each(drop),
                        _ => b.truncate(i),
                    }
                }
            }
        }
        // a redirect may ask for more answers: keep a few ready
        answers.borrow_mut().clear();
        for _ in 0..5 {
            answers.borrow_mut().push(b.clone());
        }
        w.start(n, "GET", "http://evil.test/", &[], b"", 3_000).unwrap();
        let d = w.wait(n, 4_000);
        *outcomes.entry(format!("{:?}", d.why).chars().take(24).collect::<String>()).or_insert(0) += 1;
    }
    eprintln!("{outcomes:?}");
    assert!(outcomes.len() > 3, "the inputs reached different parts of the parser: {outcomes:?}");
}

#[test]
fn random_bytes_after_a_tls_handshake_never_panic() {
    let ca = Ca::p256("Fuzz Root");
    let mut w = World::new(cfg(vec![ca.der.clone()]));
    w.name("evil.test", WEB);
    let (srv, _) = server_config(ca.server(&["evil.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let next: Rc<std::cell::RefCell<Vec<u8>>> = Rc::new(std::cell::RefCell::new(vec![]));
    let n2 = next.clone();
    w.serve(WEB, 443, Some(srv), Rc::new(move |_: &SrvReq| Reply::Close(n2.borrow().clone())));
    let mut x = Xs(0x9e37_79b9_7f4a_7c15);
    for n in 0..60u64 {
        *next.borrow_mut() = if n % 2 == 0 { x.upto(3000) } else { [&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..], &x.bytes(200)].concat() };
        w.start(n, "GET", "https://evil.test/", &[], b"", 3_000).unwrap();
        let d = w.wait(n, 4_000);
        assert!(d.result.is_err() || status(&d) >= 100);
    }
}

#[test]
fn random_dns_answers_never_panic() {
    let mut w = World::new(cfg(vec![]));
    let mut x = Xs(0xdead_beef_cafe_f00d);
    for n in 0..300u64 {
        let name = format!("n{n}.test");
        let mut b = vec![0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        if n % 2 == 0 {
            // our question, then random records
            b.extend_from_slice(&[n.to_string().len() as u8 + 1, b'n']);
            b.extend_from_slice(n.to_string().as_bytes());
            b.extend_from_slice(b"\x04test\x00\x00\x01\x00\x01");
            b.extend(x.upto(200));
            b[7] = x.next() as u8;
        } else {
            b = x.upto(600);
        }
        w.zone(RESOLVER, &name, Zone::Raw(b));
        w.start(n, "GET", &format!("http://{name}/"), &[], b"", 6_000).unwrap();
        let d = w.wait(n, 7_000);
        assert!(d.result.is_err() || status(&d) > 0);
    }
}

#[test]
fn random_packets_never_panic() {
    let mut w = world();
    w.serve(WEB, 80, None, fixed(&ok_body(b"still here")));
    let mut x = Xs(0x1234_5678_9abc_def1);
    for n in 0..20_000 {
        let mut p = x.upto(1500);
        if n % 2 == 0 && p.len() >= 40 {
            // a plausible IPv4/TCP or UDP header to the node, the rest random
            p[0] = 0x45;
            p[9] = if n % 4 == 0 { 6 } else { 17 };
            p[16..20].copy_from_slice(&NODE);
        }
        w.f.dev.rx.push_back(p);
        if n % 100 == 0 {
            w.step();
        }
    }
    assert_eq!(body_text(&w.get("http://evil.test/")), "still here");
}
