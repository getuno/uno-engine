// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge end to end on the host (common/mod.rs): connections, limits, refusals.

mod common;
use common::*;
use smoltcp::socket::tcp;
use smoltcp::time::Instant;

#[test]
fn forty_connections_with_three_requests_each() {
    let mut w = World::new(cfg());
    let n = 40;
    for i in 0..n {
        let host = format!("app{}.spark.test", i);
        let mut reqs = vec![get(&host, "/one"), get(&host, "/two")];
        reqs.push(format!("POST /three HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd", host).into_bytes());
        w.tls_client(&host, reqs);
    }
    w.run_until(20_000, |w| (0..n).all(|i| answers(&w.clients[i].tls.as_ref().unwrap().plain_in) == 3));
    for i in 0..n {
        let t = w.text(i);
        assert!(t.contains(&format!("host=app{}.spark.test path=/one body=0", i)), "{}", t);
        assert!(t.contains("path=/two"), "{}", t);
        assert!(t.contains("path=/three body=4"), "{}", t);
        assert!(t.contains("connection: close"), "{}", t);
    }
    let st = w.edge.stats;
    assert_eq!((st.accepted, st.handshakes, st.requests, st.answered), (n as u64, n as u64, 3 * n as u64, 3 * n as u64));
    // the edge closes after "Connection: close"; everything ends up closed or back to listening
    w.run_until(5_000, |w| w.edge.stats.active == 0);
    assert_eq!(w.edge.stats.tls_fail, 0);
    assert_eq!(w.edge.stats.listening as usize, cfg().listeners);
    assert_eq!(w.clients[0].host, "app0.spark.test");
}

#[test]
fn more_clients_than_listeners_all_get_served() {
    // 8 listeners, 100 clients at once: SYNs beyond the free listeners are dropped unanswered,
    // the clients send them again (smoltcp's SYN retransmit) and in the end everybody is served
    let mut c = cfg();
    c.sockets = 64;
    c.listeners = 8;
    let mut w = World::new(c);
    for i in 0..100 {
        let host = format!("a{}.spark.test", i);
        w.tls_client(&host, vec![format!("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", host).into_bytes()]);
    }
    w.run_until(120_000, |w| (0..100).all(|i| answers(&w.clients[i].tls.as_ref().unwrap().plain_in) == 1));
    w.run_until(10_000, |w| w.edge.stats.active == 0);
    let served = (0..100).filter(|&i| answers(&w.clients[i].tls.as_ref().unwrap().plain_in) == 1).count();
    let st = w.edge.stats;
    // (one address here: its SYNs past `ip_half_open` while no listener is free count as refused)
    assert!(served == 100 && st.syn_dropped + st.ip_refused > 0, "served {} {:?}", served, st);
    assert_eq!(st.answered as usize, served);
    assert_eq!(st.tls_fail, 0);
    assert!(st.active == 0 && st.listening == 8, "{:?}", st);
}

#[test]
fn garbage_and_plain_http_are_dropped_and_the_slot_comes_back() {
    let mut w = World::new(cfg());
    w.raw_client(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec());
    w.raw_client((0..5000u32).map(|i| (i * 7919 % 251) as u8).collect());
    let ok = w.tls_client("x.spark.test", vec![get("x.spark.test", "/after")]);
    w.run_until(20_000, |w| w.edge.stats.tls_fail >= 2 && answers(&w.clients[ok].tls.as_ref().unwrap().plain_in) == 1);
    assert!(w.text(ok).contains("path=/after"));
    // the TLS alert the edge may send is all a raw client ever sees
    assert!(!String::from_utf8_lossy(&w.clients[0].got).contains("HTTP/1.1 200"));
}

#[test]
fn a_bad_request_gets_400_and_close() {
    let mut w = World::new(cfg());
    let i = w.tls_client("x.spark.test", vec![b"GET / HTTP/1.1\r\n\r\n".to_vec()]);
    w.run_until(10_000, |w| answers(&w.clients[i].tls.as_ref().unwrap().plain_in) == 1);
    let t = w.text(i);
    assert!(t.starts_with("HTTP/1.1 400 Bad Request\r\n") && t.contains("connection: close"), "{}", t);
    assert_eq!(w.edge.stats.bad_http, 1);
}

#[test]
fn a_silent_connection_is_dropped_after_the_handshake_limit() {
    let mut c = cfg();
    c.handshake_ms = 2_000;
    let mut w = World::new(c);
    w.raw_client(vec![]); // connects, never speaks
    w.run_until(5_000, |w| w.edge.stats.timeouts == 1);
    w.run_until(1_000, |w| w.edge.stats.active == 0);
}

#[test]
fn an_unanswered_request_gets_504() {
    let mut w = World::new({
        let mut c = cfg();
        c.answer_ms = 1_000;
        c
    });
    let t = unanswered(&mut w, 1_000, 3_000);
    assert!(t.starts_with("HTTP/1.1 504 "), "{}", t);
}

#[test]
fn a_quiet_client_waiting_for_a_slow_app_keeps_its_connection_until_the_504() {
    // the default 30 s for the app, past the TCP socket's 20 s timeout: the client sends nothing
    // while it waits (it has its whole request out), the edge's keep-alives keep the socket alive
    let mut w = World::new(cfg());
    let t = unanswered(&mut w, 10_000, 4_000);
    assert!(t.starts_with("HTTP/1.1 504 "), "{}", t);
    assert!(w.t_us > 30_000_000);
}

/// One request no app answers, `steps` steps of `step_us` by hand (step() would answer); what the
/// client got.
fn unanswered(w: &mut World, step_us: u64, steps: u32) -> String {
    let i = w.tls_client("x.spark.test", vec![get("x.spark.test", "/slow")]);
    for _ in 0..steps {
        w.t_us += step_us;
        let now = Instant::from_micros(w.t_us as i64);
        while let Some(p) = w.edge.dev.tx.pop_front() {
            w.dev.rx.push_back(p);
        }
        w.iface.poll(now, &mut w.dev, &mut w.sockets);
        let c = &mut w.clients[i];
        let s = w.sockets.get_mut::<tcp::Socket>(c.h);
        let t = c.tls.as_mut().unwrap();
        while s.can_recv() {
            let n = s.recv_slice(t.room()).unwrap();
            if n == 0 {
                break;
            }
            t.filled(n);
            t.pump().unwrap();
        }
        if let Some(r) = c.to_send.pop() {
            t.plain_out.extend_from_slice(&r);
        }
        t.pump().unwrap();
        while !t.out.is_empty() && s.can_send() {
            let n = s.send_slice(&t.out).unwrap();
            t.out.drain(..n);
        }
        w.iface.poll(now, &mut w.dev, &mut w.sockets);
        while let Some(p) = w.dev.tx.pop_front() {
            w.edge.dev.rx.push_back(p);
        }
        w.edge.poll(w.t_us);
        let _ = w.edge.take_requests();
        if answers(&w.clients[i].tls.as_ref().unwrap().plain_in) == 1 {
            break;
        }
    }
    w.text(i)
}

#[test]
fn plain_http_is_sent_to_https_next_to_tls() {
    let mut c = cfg();
    c.http_port = 80;
    c.http_sockets = 8;
    c.http_listeners = 4;
    let mut w = World::new(c);
    let g301 = w.raw_client_to(80, b"GET /p?q=1 HTTP/1.1\r\nHost: App.Spark.Test\r\n\r\n".to_vec());
    let post = w.raw_client_to(80, b"POST /form HTTP/1.1\r\nHost: a.spark.test\r\nContent-Length: 5000000\r\n\r\nxx".to_vec());
    let bad = w.raw_client_to(80, b"\x16\x03\x01 TLS on the wrong port\r\n\r\n".to_vec());
    let silent = w.raw_client_to(80, vec![]);
    let tls = w.tls_client("b.spark.test", vec![get("b.spark.test", "/over-tls")]);
    w.run_until(20_000, |w| w.text(g301).contains("\n") && w.text(post).contains("\n") && w.text(bad).contains("\n") && answers(&w.clients[tls].tls.as_ref().unwrap().plain_in) == 1);
    let g = w.text(g301);
    assert!(g.starts_with("HTTP/1.1 301 ") && g.contains("location: https://app.spark.test/p?q=1\r\n") && g.contains("connection: close"), "{g}");
    assert!(w.text(post).starts_with("HTTP/1.1 308 ") && w.text(post).contains("location: https://a.spark.test/form\r\n"), "{}", w.text(post));
    assert!(w.text(bad).starts_with("HTTP/1.1 400 "), "{}", w.text(bad));
    assert!(w.text(tls).contains("path=/over-tls"), "{}", w.text(tls));
    // the edge closes each plain connection after its one answer; the silent one is dropped after
    // the handshake time, and the sockets listen again
    let st = w.edge.stats;
    assert_eq!((st.http_accepted, st.http_redirects, st.http_bad), (4, 2, 1), "{st:?}");
    w.run_until(15_000, |w| w.edge.stats.http_timeouts == 1);
    assert!(w.text(silent).is_empty());
    for i in [g301, post, bad] {
        let s = w.sockets.get::<tcp::Socket>(w.clients[i].h);
        assert!(!s.may_recv(), "client {i} still open: {:?}", s.state());
    }
    // plain connections never count against the TLS listeners
    assert_eq!((w.edge.stats.listening as usize, w.edge.stats.tls_fail, w.edge.stats.syn_dropped), (cfg().listeners, 0, 0));
}

#[test]
fn a_syn_flood_on_the_plain_port_leaves_https_alone() {
    let mut c = cfg();
    c.http_port = 80;
    c.http_sockets = 4;
    c.http_listeners = 2;
    let mut w = World::new(c);
    for _ in 0..20 {
        w.raw_client_to(80, vec![]);
    }
    let tls = w.tls_client("b.spark.test", vec![get("b.spark.test", "/still")]);
    w.run_until(20_000, |w| answers(&w.clients[tls].tls.as_ref().unwrap().plain_in) == 1);
    let st = w.edge.stats;
    assert!(st.http_syn_dropped > 0 && st.syn_dropped == 0, "{st:?}");
}

/// Audit 4.12 P1-6: one address holds at most `ip_plain` connections on the plain port (it took
/// all of them; the redirect to HTTPS was gone for everyone).
#[test]
fn audit_p1_6_one_address_does_not_take_the_plain_port() {
    let mut c = cfg();
    c.http_port = 80;
    c.http_sockets = 8;
    c.http_listeners = 8;
    c.ip_plain = 2; // new-api
    let mut w = World::new(c);
    for _ in 0..6 {
        w.raw_client_to(80, vec![]);
    }
    for _ in 0..500 {
        w.step();
    }
    let up = (0..6).filter(|&i| w.sockets.get::<tcp::Socket>(w.clients[i].h).state() == tcp::State::Established).count();
    assert_eq!(up, 2, "{:?}", w.edge.stats);
}
