// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The fetch PD's time requests (Roughtime): one datagram to a
//! pinned server, its first answer back; nothing to anyone else, nothing from anyone else.

mod common;
use common::*;
use spark_fetch_core::{TimeDone, TimeRefused};
use std::rc::Rc;

const SRV: [u8; 4] = [192, 36, 143, 134];
const OTHER: [u8; 4] = [51, 81, 57, 55];

fn world() -> World {
    let mut c = cfg(vec![]);
    c.time_servers = vec![(SRV, 2002), (OTHER, 2002), ([10, 0, 2, 9], 2002)];
    World::new(c)
}

fn wait_time(w: &mut World, ms: u64) -> Vec<TimeDone> {
    let mut out = vec![];
    for _ in 0..ms {
        w.step();
        while let Some(d) = w.f.take_time() {
            out.push(d);
        }
    }
    out
}

#[test]
fn a_request_goes_to_its_server_and_the_first_answer_comes_back_with_the_times() {
    let mut w = world();
    let log = w.udp_serve(SRV, 2002, Rc::new(|q: &[u8]| vec![q.iter().rev().cloned().collect(), b"second".to_vec()]));
    let req: Vec<u8> = (0..1024).map(|i| i as u8).collect();
    let t0 = w.t_ms;
    w.f.time_ask(7, SRV, 2002, &req, 3_000, t0).unwrap();
    let d = wait_time(&mut w, 50);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].id, 7);
    assert_eq!(d[0].answer.as_deref(), Some(req.iter().rev().cloned().collect::<Vec<u8>>().as_slice()));
    assert_eq!(d[0].sent_ms, t0);
    assert!(d[0].recv_ms > t0 && d[0].recv_ms < t0 + 50, "{d:?}");
    // the server got the request whole, from a port of the fetch PD's range
    let got = log.borrow();
    assert_eq!(got.len(), 1);
    assert!(got[0].0 >= 49152);
    assert_eq!(got[0].1, req);
    // the second datagram found the exchange over: dropped, counted
    drop(got);
    wait_time(&mut w, 10);
    let st = w.f.time_stats();
    assert_eq!((st.asks, st.answers, st.silent), (1, 1, 0));
    assert!(st.ignored <= 1);
}

#[test]
fn no_answer_is_said_at_its_time_and_the_port_is_given_back() {
    let mut w = world();
    w.udp_serve(SRV, 2002, Rc::new(|_: &[u8]| vec![]));
    let t0 = w.t_ms;
    w.f.time_ask(1, SRV, 2002, b"hello", 500, t0).unwrap();
    let d = wait_time(&mut w, 600);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].answer, None);
    assert!(d[0].recv_ms >= t0 + 500 && d[0].recv_ms <= t0 + 502);
    assert_eq!(w.f.time_stats().silent, 1);
    // ports are not used up: many in a row
    for i in 0..200 {
        let t = w.t_ms;
        w.f.time_ask(100 + i, SRV, 2002, b"x", 1, t).unwrap();
        wait_time(&mut w, 3);
    }
    assert_eq!(w.f.time_stats().silent, 201);
}

#[test]
fn only_listed_public_servers_are_asked() {
    let mut w = world();
    let t = w.t_ms;
    // not in the list (another port, another address); in the list but private (a mistake in
    // the build's list must not open the node's own network)
    assert_eq!(w.f.time_ask(1, SRV, 2003, b"x", 100, t), Err(TimeRefused::NotListed));
    assert_eq!(w.f.time_ask(1, [8, 8, 8, 8], 2002, b"x", 100, t), Err(TimeRefused::NotListed));
    assert_eq!(w.f.time_ask(1, [10, 0, 2, 9], 2002, b"x", 100, t), Err(TimeRefused::NotListed));
    assert_eq!(w.f.time_ask(1, SRV, 2002, b"", 100, t), Err(TimeRefused::BadArg));
    assert_eq!(w.f.time_ask(1, SRV, 2002, &[0; 1025], 100, t), Err(TimeRefused::BadArg));
    assert_eq!(w.f.time_ask(1, SRV, 2002, b"x", 0, t), Err(TimeRefused::BadArg));
    assert_eq!(w.f.time_ask(1, SRV, 2002, b"x", 10_001, t), Err(TimeRefused::BadArg));
    for i in 0..16 {
        w.f.time_ask(i, SRV, 2002, b"x", 1_000, t).unwrap();
    }
    assert_eq!(w.f.time_ask(16, SRV, 2002, b"x", 1_000, t), Err(TimeRefused::Busy));
    assert_eq!(w.f.time_stats().refused, 8);
    // a fetcher with no time servers asks nobody
    let mut w = World::new(cfg(vec![]));
    let t = w.t_ms;
    assert_eq!(w.f.time_ask(1, SRV, 2002, b"x", 100, t), Err(TimeRefused::NotListed));
}

#[test]
fn a_datagram_from_anyone_else_is_not_the_answer() {
    let mut w = world();
    let log = w.udp_serve(SRV, 2002, Rc::new(|_: &[u8]| vec![]));
    let t0 = w.t_ms;
    w.f.time_ask(3, SRV, 2002, b"ask", 300, t0).unwrap();
    wait_time(&mut w, 5);
    let port = log.borrow()[0].0;
    // another listed server, the right server from another port, then too large from the right
    // place: none of them is taken
    w.udp_send(OTHER, 2002, port, b"forged");
    w.udp_send(SRV, 2003, port, b"forged");
    w.udp_send(SRV, 2002, port, &[1; 1025]);
    let d = wait_time(&mut w, 20);
    assert!(d.is_empty(), "{d:?}");
    // the real answer still is
    w.udp_send(SRV, 2002, port, b"real");
    let d = wait_time(&mut w, 20);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].answer.as_deref(), Some(&b"real"[..]));
    assert_eq!(w.f.time_stats().ignored, 3);
}

#[test]
fn time_requests_and_fetches_share_the_fetcher_without_trouble() {
    let mut w = world();
    w.udp_serve(SRV, 2002, Rc::new(|q: &[u8]| vec![q.to_vec()]));
    w.name("a.test", [93, 184, 216, 34]);
    w.serve([93, 184, 216, 34], 80, None, fixed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    let t = w.t_ms;
    w.f.time_ask(1, SRV, 2002, b"t", 1_000, t).unwrap();
    let d = w.get("http://a.test/");
    assert_eq!(body_text(&d), "ok");
    let t = wait_time(&mut w, 5);
    assert!(t.is_empty() || t[0].answer.as_deref() == Some(&b"t"[..]));
    assert_eq!(w.f.time_stats().answers, 1);
}
