// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Chunked request bodies at the edge, end to end on the host (common/mod.rs: smoltcp and rustls
//! on both sides, packets in memory; no manager — tests/cells.rs has the ones through it). The
//! app gets the body whole, as one by Content-Length; strict framing; 413 as soon
//! as the sizes named go over 10 MiB; the room in `big_max` taken in steps, waited for as any.

mod common;
use common::*;
use spark_edge_core::http;
use std::cell::RefCell;
use std::rc::Rc;

/// A POST whose body goes in chunks of `n` bytes (each with a chunk extension every 7th), the
/// trailers `trailers` after the last.
fn chunked(host: &str, extra: &str, body: &[u8], n: usize, trailers: &str) -> Vec<u8> {
    let mut r = format!("POST /up HTTP/1.1\r\nHost: {host}\r\n{extra}Transfer-Encoding: chunked\r\n\r\n").into_bytes();
    for (k, c) in body.chunks(n.max(1)).enumerate() {
        let ext = if k % 7 == 3 { ";k=\"v\"" } else { "" };
        r.extend_from_slice(format!("{:x}{ext}\r\n", c.len()).as_bytes());
        r.extend_from_slice(c);
        r.extend_from_slice(b"\r\n");
    }
    r.extend_from_slice(format!("0\r\n{trailers}\r\n").as_bytes());
    r
}

fn pattern(n: usize, seed: u64) -> Vec<u8> {
    (0..n as u64).map(|i| ((i * 7919 + seed * 131) % 251) as u8).collect()
}

/// What the app got: (path, header names, body) of every request, in order.
type Seen = Rc<RefCell<Vec<(String, Vec<String>, Vec<u8>)>>>;

fn keep(w: &mut World) -> Seen {
    let seen: Seen = Rc::default();
    let s = seen.clone();
    w.serve = Box::new(move |edge| {
        for r in edge.take_requests() {
            let line = format!("path={} body={}", r.head.path, r.body.len());
            s.borrow_mut().push((r.head.path.clone(), r.head.headers.iter().map(|(k, _)| k.clone()).collect(), r.body));
            assert!(edge.respond(r.conn, 200, "text/plain", line.as_bytes()));
        }
    });
    seen
}

fn answered(w: &World, c: usize) -> usize {
    answers(&w.clients[c].tls.as_ref().unwrap().plain_in)
}

#[test]
fn a_chunked_body_reaches_the_app_whole_and_the_next_request_after_it() {
    let host = "up.spark.test";
    let mut w = World::new(cfg());
    let seen = keep(&mut w);
    // 1 MiB in chunks of 64 KiB, with trailers; 3000 bytes in chunks of 1 byte; the smallest
    // (no chunk but the last); each followed on the same connection by a GET sent with it
    let cases = [(pattern(1 << 20, 1), 64 << 10, "x-sum: 1\r\nx-more: 2\r\n"), (pattern(3000, 2), 1, ""), (vec![], 1, "")];
    let mut clients = Vec::new();
    for (body, n, trailers) in &cases {
        let mut r = chunked(host, "", body, *n, trailers);
        r.extend(get(host, "/next"));
        clients.push(w.tls_client(host, vec![r]));
    }
    w.run_until(60_000, |w| clients.iter().all(|&c| answered(w, c) == 2));
    for (k, &c) in clients.iter().enumerate() {
        let t = w.text(c);
        assert!(t.contains(&format!("path=/up body={}", cases[k].0.len())) && t.contains("path=/next body=0"), "{k}: {t}");
    }
    let seen = seen.borrow();
    for (body, _, _) in &cases {
        let got = seen.iter().find(|(p, _, b)| p == "/up" && b.len() == body.len()).expect("the upload");
        assert!(got.2 == *body, "the body came whole and intact");
    }
    assert_eq!(seen.len(), 6);
    let st = w.edge.stats;
    assert_eq!((st.chunked, st.bad_http, st.body_busy), (3, 0, 0), "{st:?}");
    assert_eq!(w.edge.reading(), 0, "the room is back");
    // the trailers went nowhere: the app has only the head's fields
    assert!(seen.iter().all(|(_, names, _)| !names.iter().any(|n| n == "x-sum" || n == "x-more")));
}

#[test]
fn a_chunked_body_sent_a_byte_at_a_time_is_read_as_sent_whole() {
    // every byte of the request in its own TLS record and TCP segment
    let host = "up.spark.test";
    let mut w = World::new(cfg());
    let seen = keep(&mut w);
    let body = pattern(600, 3);
    let req = chunked(host, "", &body, 37, "t: x\r\n");
    let c = w.tls_client(host, vec![]);
    w.run_until(2_000, |w| w.edge.stats.handshakes == 1);
    for b in &req {
        w.clients[c].tls.as_mut().unwrap().plain_out.push(*b);
        w.step();
    }
    w.run_until(5_000, |w| answered(w, c) == 1);
    assert!(w.text(c).contains("body=600"));
    assert!(seen.borrow()[0].2 == body);
}

#[test]
fn smuggling_and_crooked_framing_are_refused_and_the_connection_closed() {
    let host = "x.spark.test";
    let mut w = World::new(cfg());
    let _seen = keep(&mut w);
    let bad: Vec<(Vec<u8>, &str)> = vec![
        // Content-Length and Transfer-Encoding: 400, whichever comes first
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.0\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: gzip\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n").into_bytes(), "501"),
        // crooked sizes, in the body
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000005\r\n").into_bytes(), "400"),
        (format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n5;{}\r\n", "e".repeat(2000)).into_bytes(), "400"),
    ];
    // (each followed by a GET that must never be answered: the connection is closed)
    let clients: Vec<usize> = bad.iter().map(|(r, _)| w.tls_client(host, vec![[&r[..], &get(host, "/smuggled")[..]].concat()])).collect();
    w.run_until(20_000, |w| clients.iter().all(|&c| answered(w, c) == 1));
    for _ in 0..500 {
        w.step();
    }
    for (k, &c) in clients.iter().enumerate() {
        let t = w.text(c);
        assert!(t.starts_with(&format!("HTTP/1.1 {} ", bad[k].1)) && t.contains("connection: close") && !t.contains("smuggled"), "{k}: {t}");
        assert_eq!(answered(&w, c), 1, "{k}: only the refusal");
    }
    assert_eq!((w.edge.stats.requests, w.edge.stats.bad_http), (0, bad.len() as u64));
}

#[test]
fn over_10_mib_is_413_at_the_size_that_goes_over_without_reading_on() {
    let host = "up.spark.test";
    let mut w = World::new(cfg());
    let seen = keep(&mut w);
    // exactly 10 MiB: whole; one byte more in the last chunk: 413 JSON at its size line
    let ten = pattern(http::BODY_MAX, 4);
    let ok = w.tls_client(host, vec![chunked(host, "", &ten, 256 << 10, "")]);
    let mut over = chunked(host, "", &ten, 256 << 10, "");
    over.truncate(over.len() - 5);
    over.extend_from_slice(b"1\r\nx\r\n0\r\n\r\n");
    let over = w.tls_client(host, vec![over]);
    // a first chunk that names 10 MiB + 1: 413 before any of it is read (the client is cut off
    // while it sends; the answer came first)
    let mut huge = format!("POST /up HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", http::BODY_MAX + 1).into_bytes();
    huge.extend(vec![0u8; 1 << 20]);
    let huge = w.tls_client(host, vec![huge]);
    w.run_until(400_000, |w| [ok, over, huge].iter().all(|&c| answered(w, c) == 1));
    assert!(w.text(ok).contains(&format!("body={}", http::BODY_MAX)));
    assert!(seen.borrow()[0].2 == ten);
    for c in [over, huge] {
        let t = w.text(c);
        assert!(t.starts_with("HTTP/1.1 413 Content Too Large\r\ncontent-type: application/json\r\n") && t.contains("connection: close") && t.contains("{\"error\":\"too_large\""), "{t}");
    }
    let st = w.edge.stats;
    assert_eq!((st.requests, st.chunked, st.bad_http), (1, 1, 2), "{st:?}");
    // nothing of them stays (the refused ones are closed, the one served waits idle)
    w.run_until(20_000, |w| w.edge.reading() == 0 && w.edge.stats.closed + w.edge.stats.timeouts >= 2);
    assert!(w.edge.buffered() < 32 << 10, "{}", w.edge.buffered());
}

#[test]
fn a_chunked_upload_takes_room_in_steps_waits_for_it_and_gets_503_after_park_ms() {
    // room for 3 MiB: two chunked uploads of 2 MiB — the second waits mid-body for the first to
    // be taken, then comes through; again with the first held (its client stops): 503 after
    // `park_ms`, the room back
    let mut c = cfg();
    (c.big_max, c.park_ms) = (3 << 20, 3_000);
    let mut w = World::new(c);
    let host = "up.spark.test";
    let gate = Rc::new(RefCell::new(true));
    let g = gate.clone();
    let seen: Seen = Rc::default();
    let s = seen.clone();
    // the app answers only while the gate is open
    w.serve = Box::new(move |edge| {
        if !*g.borrow() {
            return;
        }
        for r in edge.take_requests() {
            let line = format!("body={}", r.body.len());
            s.borrow_mut().push((r.head.path.clone(), vec![], r.body));
            assert!(edge.respond(r.conn, 200, "text/plain", line.as_bytes()));
        }
    });
    let two = pattern(2 << 20, 5);
    let a = w.tls_client(host, vec![chunked(host, "", &two, 32 << 10, "")]);
    let b = w.tls_client(host, vec![chunked(host, "", &two, 32 << 10, "")]);
    let most = std::cell::Cell::new(0usize);
    w.run_until(200_000, |w| {
        most.set(most.get().max(w.edge.reading()));
        answered(w, a) == 1 && answered(w, b) == 1
    });
    assert!(w.text(a).contains("body=2097152") && w.text(b).contains("body=2097152"));
    assert!(seen.borrow().iter().all(|(_, _, x)| *x == two));
    let st = w.edge.stats;
    assert!(st.parked >= 1 && st.body_busy == 0 && st.chunked == 2, "{st:?}");
    assert!(most.get() <= 3 << 20, "the room taken: {} of 3 MiB", most.get());
    assert_eq!(w.edge.reading(), 0);

    // the app holds the first (its answer does not come): its 2 MiB stay taken while it waits;
    // the next one gets to its 1 MiB step, waits 3 s for room and is answered 503
    *gate.borrow_mut() = false;
    let a2 = w.tls_client(host, vec![chunked(host, "", &two, 32 << 10, "")]);
    w.run_until(100_000, |w| w.edge.reading() >= 2 << 20);
    let c2 = w.tls_client(host, vec![chunked(host, "", &two, 32 << 10, "")]);
    let t0 = w.t_us;
    w.run_until(20_000, |w| answered(w, c2) == 1);
    let waited = (w.t_us - t0) / 1000;
    let t = w.text(c2);
    assert!(t.starts_with("HTTP/1.1 503 ") && t.contains("Retry-After: 1") && t.contains("unavailable"), "{t}");
    assert!((3_000..6_000).contains(&waited), "503 after the wait: {waited} ms");
    assert_eq!(w.edge.stats.body_busy, 1);
    *gate.borrow_mut() = true;
    w.run_until(20_000, |w| answered(w, a2) == 1);
    w.run_until(20_000, |w| w.edge.reading() == 0);
}

#[test]
fn a_slow_chunked_body_is_dropped_by_min_rate_and_expect_gets_its_100() {
    let host = "x.spark.test";
    // 1 KB/s of chunks: dropped once its 10 s of credit are gone
    let mut w = World::new(cfg());
    let _seen = keep(&mut w);
    let c = w.tls_client(host, vec![]);
    w.run_until(2_000, |w| w.edge.stats.handshakes == 1);
    w.clients[c].tls.as_mut().unwrap().plain_out.extend_from_slice(format!("POST / HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes());
    let t0 = w.t_us;
    for k in 0..40_000u64 {
        if k % 100 == 0 {
            w.clients[c].tls.as_mut().unwrap().plain_out.extend_from_slice(b"5e\r\n");
            w.clients[c].tls.as_mut().unwrap().plain_out.extend_from_slice(&[b'b'; 94]);
            w.clients[c].tls.as_mut().unwrap().plain_out.extend_from_slice(b"\r\n");
        }
        w.step();
        if w.edge.stats.timeouts == 1 {
            break;
        }
    }
    let took = (w.t_us - t0) / 1000;
    assert!(w.edge.stats.slow == 1 && (10_500..13_000).contains(&took), "{took} ms {:?}", w.edge.stats);

    // Expect: 100-continue: the 100 at once, then the body, then the answer
    let mut w = World::new(cfg());
    let _seen = keep(&mut w);
    let body = pattern(100 << 10, 6);
    let full = chunked(host, "Expect: 100-continue\r\n", &body, 8 << 10, "");
    let at = full.windows(4).position(|x| x == b"\r\n\r\n").unwrap() + 4;
    let c = w.expect_client(host, full[..at].to_vec(), full[at..].to_vec());
    w.run_until(20_000, |w| answered(w, c) == 1);
    let t = w.text(c);
    assert!(t.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n") && t.contains("body=102400"), "{t}");
    assert_eq!(w.edge.stats.continues, 1);
}
