// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge against hostile clients on the host (common/mod.rs): what one client may make the
//! edge hold, and for how long (the review of the node's ingress, 11.11).

mod common;
use common::*;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber};
use std::cell::RefCell;
use std::rc::Rc;

/// A SYN to the edge's port 443 from `src`:`port` — a client that will never answer the SYN-ACK
/// (a spoofed address).
fn syn(src: [u8; 4], port: u16) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: port,
        dst_port: 443,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(i32::from(port) * 1000),
        ack_number: None,
        window_len: 64240,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let (s, d) = (Ipv4Address::from(src), Ipv4Address::from(EDGE_IP));
    let ip = Ipv4Repr { src_addr: s, dst_addr: d, next_header: IpProtocol::Tcp, payload_len: tcp.buffer_len(), hop_limit: 64 };
    let mut b = vec![0u8; ip.buffer_len() + tcp.buffer_len()];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut b[..]), &ChecksumCapabilities::default());
    tcp.emit(&mut TcpPacket::new_unchecked(&mut b[20..]), &IpAddress::Ipv4(s), &IpAddress::Ipv4(d), &ChecksumCapabilities::default());
    b
}

/// `k` SYNs from as many addresses (198.51.x.y), none of which will answer.
fn flood(w: &mut World, n: &mut u32, k: u32) {
    for _ in 0..k {
        *n += 1;
        let p = syn([198, 51, (*n >> 8) as u8, *n as u8], 1024 + (*n % 60000) as u16);
        w.edge.dev.rx.push_back(p);
    }
}

/// A request of exactly `len` bytes: `head` with an `X-Pad` field that makes up the rest.
fn padded(head: &str, len: usize) -> Vec<u8> {
    let bare = format!("{head}X-Pad: \r\n\r\n");
    assert!(bare.len() <= len);
    format!("{head}X-Pad: {}\r\n\r\n", "p".repeat(len - bare.len())).into_bytes()
}

#[test]
fn a_large_body_with_more_in_its_last_record_is_held_at_its_own_size() {
    // the client's TLS cuts its bytes into records of 16 KiB: the body ends 1 byte into the last
    // one, the rest of that record is the next request (pipelined) — the edge decrypts the record
    // whole, past the body
    let mut w = World::new(cfg());
    let host = "up.spark.test";
    let (head_len, body_len) = (1025, (10 << 20) - 1024); // head + body = 1 (mod 16 KiB)
    let head_start = format!("POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {body_len}\r\n");
    let mut req = padded(&head_start, head_len);
    let total = req.len() + body_len;
    assert_eq!(total % 16384, 1);
    req.extend((0..body_len).map(|i| (i % 251) as u8));
    req.extend(padded(&format!("GET /next HTTP/1.1\r\nHost: {host}\r\n"), 16383));
    let seen: Rc<RefCell<Vec<(usize, usize)>>> = Rc::default();
    let s = seen.clone();
    w.serve = Box::new(move |edge| {
        for r in edge.take_requests() {
            s.borrow_mut().push((r.body.len(), r.body.capacity()));
            let line = format!("path={} body={}", r.head.path, r.body.len());
            assert!(edge.respond(r.conn, 200, "text/plain", line.as_bytes()));
        }
    });
    let c = w.tls_client(host, vec![req]);
    let mut peak = 0;
    for _ in 0..60_000 {
        w.step();
        peak = peak.max(w.edge.buffered());
        if answers(&w.clients[c].tls.as_ref().unwrap().plain_in) == 2 {
            break;
        }
    }
    let t = w.text(c);
    assert!(t.contains(&format!("path=/up body={body_len}")) && t.contains("path=/next body=0"), "{}", &t[..t.len().min(300)]);
    let seen = seen.borrow();
    assert_eq!(seen[0].0, body_len);
    assert!(seen[0].1 <= body_len + (16 << 10), "the body's buffer: {} for {} bytes", seen[0].1, body_len);
    // the request's buffer while it was read: its size and one TLS input's worth, never doubled
    assert!(peak <= total + spark_edge_core::tls::IN_BUF + (64 << 10), "peak {peak} for a request of {total}");
}

#[test]
fn a_syn_flood_from_addresses_that_never_answer_does_not_keep_clients_out() {
    // 160 SYNs a second from addresses that never finish the handshake (64 listeners of 512
    // sockets, 480 SYNs in the 3 s one is held): a new SYN
    // pushes out the oldest half-open connection, so a real client gets in at once
    let mut w = World::new(cfg());
    let mut n = 0;
    flood(&mut w, &mut n, 40);
    for _ in 0..100 {
        w.step();
    }
    let host = "x.spark.test";
    let c = w.tls_client(host, vec![get(host, "/in")]);
    let start = w.t_us;
    let mut done = false;
    for step in 0..10_000 {
        if step % 250 == 0 {
            flood(&mut w, &mut n, 40);
        }
        w.step();
        if answers(&w.clients[c].tls.as_ref().unwrap().plain_in) == 1 {
            done = true;
            break;
        }
    }
    let st = w.edge.stats;
    assert!(done, "no answer under the flood: {st:?}");
    assert!(w.t_us - start < 1_000_000, "answered after {} ms: {st:?}", (w.t_us - start) / 1000);
    assert!(st.syn_evicted > 0 && st.handshakes == 1, "{st:?}");
}

#[test]
fn half_open_connections_go_after_syn_ms_and_one_address_cannot_push_out_the_others() {
    let c = cfg();
    let l = c.listeners as u32;
    let mut w = World::new(c);
    let mut n = 0;
    flood(&mut w, &mut n, l);
    w.step();
    // every listener half-open; 20 SYNs from one address push out 8 (its bound), the rest dropped
    for p in 0..20 {
        w.edge.dev.rx.push_back(syn([203, 0, 113, 9], 2000 + p));
    }
    w.step();
    let st = w.edge.stats;
    assert_eq!((st.syn_evicted, st.ip_refused), (8, 12), "{st:?}");
    // no ACK comes: after `syn_ms` every one of them is gone, the sockets listen again
    for _ in 0..3_500 {
        w.step();
    }
    let st = w.edge.stats;
    assert!(st.syn_expired >= u64::from(l) && st.active == 0 && st.listening == l, "{st:?}");
    let host = "x.spark.test";
    let c = w.tls_client(host, vec![get(host, "/after")]);
    w.run_until(2_000, |w| answers(&w.clients[c].tls.as_ref().unwrap().plain_in) == 1);
}

#[test]
fn one_address_gets_at_most_ip_conns_connections() {
    let mut c = cfg();
    c.ip_conns = 4;
    let mut w = World::new(c);
    for _ in 0..6 {
        w.raw_client(vec![]); // connects, says nothing (yet)
    }
    for _ in 0..500 {
        w.step();
    }
    let st = w.edge.stats;
    assert!(st.active == 4 && st.ip_refused >= 2, "{st:?}");
}

/// Plaintext for client `c` to send next (its TLS sends it on the next step).
fn drip(w: &mut World, c: usize, b: &[u8]) {
    w.clients[c].tls.as_mut().unwrap().plain_out.extend_from_slice(b);
}

fn answered(w: &World, c: usize) -> usize {
    answers(&w.clients[c].tls.as_ref().unwrap().plain_in)
}

/// Steps until `done` or `ms` went by; the ms it took.
fn steps_until(w: &mut World, ms: u64, mut every: impl FnMut(&mut World, u64), done: impl Fn(&World) -> bool) -> Option<u64> {
    let t0 = w.t_us;
    for k in 0..ms {
        every(w, k);
        w.step();
        if done(w) {
            return Some((w.t_us - t0) / 1000);
        }
    }
    None
}

#[test]
fn a_head_sent_a_byte_at_a_time_is_dropped_by_its_deadline() {
    // slowloris: the first head a byte every 900 ms — dropped `handshake_ms` (10 s) after the
    // connection came, however busy it looks
    let mut w = World::new(cfg());
    let c = w.tls_client("x.spark.test", vec![]);
    let head = b"GET / HTTP/1.1\r\nHost: x.spark.test\r\nX-Slow: ".repeat(4);
    let mut at = 0;
    let took = steps_until(&mut w, 20_000, |w, k| {
        if k % 900 == 0 && at < head.len() {
            drip(w, c, &head[at..at + 1]);
            at += 1;
        }
    }, |w| w.edge.stats.timeouts == 1);
    let took = took.expect("never dropped");
    assert!((10_000..10_100).contains(&took), "dropped after {took} ms");
    assert_eq!(answered(&w, c), 0);
    // a kept-alive connection: the next head a byte a second — dropped `head_ms` after its first
    let mut w = World::new(cfg());
    let c = w.tls_client("x.spark.test", vec![get("x.spark.test", "/one")]);
    w.run_until(2_000, |w| answered(w, 0) == 1);
    let mut at = 0;
    let took = steps_until(&mut w, 30_000, |w, k| {
        if k % 1000 == 0 && at < head.len() {
            drip(w, c, &head[at..at + 1]);
            at += 1;
        }
    }, |w| w.edge.stats.timeouts == 1);
    let took = took.expect("never dropped");
    assert!((10_000..10_100).contains(&took), "dropped after {took} ms");
    assert_eq!(w.edge.stats.requests, 1);
}

#[test]
fn a_body_or_an_answer_slower_than_min_rate_is_dropped_a_faster_one_is_not() {
    let host = "x.spark.test";
    let len = 200 << 10;
    let post = format!("POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len}\r\n\r\n").into_bytes();
    for (per_100ms, dropped) in [(100usize, true), (1200, false)] {
        // 1 KB/s: dropped after its 10 s of credit run out (≈ 11 s); 12 KB/s: the whole body
        let mut w = World::new(cfg());
        let c = w.tls_client(host, vec![]);
        drip(&mut w, c, &post);
        let mut sent = 0;
        let took = steps_until(&mut w, 40_000, |w, k| {
            if k % 100 == 0 && sent < len {
                let n = per_100ms.min(len - sent);
                drip(w, c, &vec![b'b'; n]);
                sent += n;
            }
        }, |w| w.edge.stats.timeouts == 1 || answered(w, 0) == 1);
        let st = w.edge.stats;
        if dropped {
            let took = took.expect("never dropped");
            assert!((10_500..13_000).contains(&took) && st.slow == 1 && answered(&w, c) == 0, "{took} ms {st:?}");
        } else {
            assert!(answered(&w, c) == 1 && st.slow == 0, "{took:?} {st:?}");
            assert!(w.text(c).contains(&format!("body={len}")));
        }
    }
    // an answer of 1 MiB taken at 4 KB/s: dropped (≈ 20 s); at 12 KB/s, whole
    for (rate, dropped) in [(4usize, true), (12, false)] {
        let mut w = World::new(cfg());
        w.serve = Box::new(|edge| {
            for r in edge.take_requests() {
                assert!(edge.respond(r.conn, 200, "application/octet-stream", &vec![7u8; 1 << 20]));
            }
        });
        let c = w.tls_client(host, vec![get(host, "/big")]);
        w.clients[c].rate = rate;
        let took = steps_until(&mut w, 120_000, |_, _| {}, |w| w.edge.stats.timeouts == 1 || answered(w, 0) == 1);
        let st = w.edge.stats;
        if dropped {
            let took = took.expect("never dropped");
            assert!((15_000..30_000).contains(&took) && st.slow == 1 && st.stalled == 1, "{took} ms {st:?}");
        } else {
            assert!(answered(&w, c) == 1 && st.slow == 0, "{took:?} {st:?}");
        }
    }
}

#[test]
fn a_large_body_takes_its_room_only_once_its_head_passed() {
    // the word on the head never comes by itself here (no manager): it is given by hand
    let mut c = cfg();
    c.check_ms = 60_000;
    let mut w = World::new(c);
    let host = "x.spark.test";
    let len = 1 << 20;
    let mut req = format!("POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len}\r\n\r\n").into_bytes();
    req.extend(vec![b'u'; len]);
    let a = w.tls_client(host, vec![req.clone()]);
    let b = w.tls_client(host, vec![req]);
    let mut checks = Vec::new();
    w.run_until(2_000, |w| w.edge.stats.handshakes == 2);
    for _ in 0..1_000 {
        w.step();
        checks.extend(w.edge.take_checks());
    }
    assert_eq!(checks.len(), 2);
    // a second of its body on the wire, and no room taken by either
    assert_eq!(w.edge.reading(), 0);
    // one is refused by its head: it never held room; the other passes: it takes its room, is read
    assert!(w.edge.refuse_early(checks[0].id, 404, &[], b"no such app"));
    assert!(w.edge.pass_check(checks[1].id));
    w.step();
    assert_eq!(w.edge.reading(), len);
    w.run_until(10_000, |w| answered(w, a) == 1 && answered(w, b) == 1);
    let (ta, tb) = (w.text(a), w.text(b));
    let (refused, read) = if ta.starts_with("HTTP/1.1 404") { (ta, tb) } else { (tb, ta) };
    assert!(refused.starts_with("HTTP/1.1 404") && read.contains(&format!("body={len}")), "{refused}\n{read}");
    assert_eq!(w.edge.reading(), 0);
}

#[test]
fn one_app_holds_at_most_its_share_of_the_room_and_does_not_hold_up_the_others() {
    let mut c = cfg();
    (c.big_max, c.big_app_max) = (8 << 20, 2 << 20);
    let mut w = World::new(c);
    let len = 1 << 20;
    let up = |host: &str| {
        let mut r = format!("POST /up HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len}\r\n\r\n").into_bytes();
        r.extend(vec![b'u'; len]);
        r
    };
    // three uploads to one app (two fit its share), then one to another app
    let a: Vec<usize> = (0..3).map(|_| w.tls_client("a.spark.test", vec![up("a.spark.test")])).collect();
    w.run_until(2_000, |w| w.edge.stats.handshakes == 3);
    let b = w.tls_client("b.spark.test", vec![up("b.spark.test")]);
    let mut done_at = [0u64; 4];
    for _ in 0..30_000 {
        w.step();
        for (k, &c) in a.iter().chain([b].iter()).enumerate() {
            if done_at[k] == 0 && answered(&w, c) == 1 {
                done_at[k] = w.t_us / 1000;
            }
        }
        if done_at.iter().all(|&t| t > 0) {
            break;
        }
    }
    let st = w.edge.stats;
    assert!(done_at.iter().all(|&t| t > 0), "{done_at:?} {st:?}");
    assert!(st.app_parked >= 1 && st.body_busy == 0, "{st:?}");
    // the other app's upload did not wait behind the one held up by its app's share
    let last_a = *done_at[..3].iter().max().unwrap();
    assert!(done_at[3] < last_a, "{done_at:?}");
}

