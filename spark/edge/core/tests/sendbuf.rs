// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The vendored smoltcp's send side (edge/smoltcp `UNO:`), on its own: two stacks over
//! a link with a round trip of its own, a sender and a receiver, no TLS and no edge. How much one
//! round trip carries with the socket's own 16 KiB send buffer and with a 512 KiB one given to it
//! while connected (`replace_send_buffer`); the bytes in flight stay in order across the swap; the
//! receiver's window (and its window scale) still bounds what is in flight. Over a narrow link
//! with a short queue and lost packets: what a large window does without congestion control and
//! with the vendored Reno (`edge/smoltcp` `UNO:`).

use smoltcp::iface::{Config as IfConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use spark_edge_core::dev::Queues;
use std::collections::VecDeque;

struct Host {
    iface: Interface,
    dev: Queues,
    sockets: SocketSet<'static>,
    h: SocketHandle,
}

fn host(ip: [u8; 4], rx: usize, tx: usize, t_us: u64) -> Host {
    let mut dev = Queues::new(4096);
    let mut ic = IfConfig::new(HardwareAddress::Ip);
    ic.random_seed = ip[3] as u64;
    let mut iface = Interface::new(ic, &mut dev, Instant::from_micros(t_us as i64));
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), 24)).unwrap();
    });
    let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; rx]), tcp::SocketBuffer::new(vec![0; tx]));
    s.set_nagle_enabled(false);
    let mut sockets = SocketSet::new(vec![]);
    let h = sockets.add(s);
    Host { iface, dev, sockets, h }
}

/// A sender and a receiver `rtt_us` apart, stepped by the millisecond; each polls once a step.
/// With `rate` (bytes a millisecond, 0: none), the way from a to b goes through a bottleneck that
/// holds at most `qmax` packets (more are dropped) and sends `rate` a millisecond; `loss` of every
/// 10 000 packets from a are lost on the way (a fixed pseudo-random draw).
struct Link {
    t_us: u64,
    a: Host,
    b: Host,
    rtt_us: u64,
    wire: VecDeque<(u64, bool, Vec<u8>)>,
    rate: usize,
    qmax: usize,
    loss: u64,
    queue: VecDeque<Vec<u8>>,
    credit: usize,
    seed: u64,
    dropped: u64,
}

impl Link {
    fn new(rtt_us: u64, b_rx: usize) -> Link {
        let mut a = host([10, 0, 0, 1], 16 << 10, 16 << 10, 1_000);
        let mut b = host([10, 0, 0, 2], b_rx, 16 << 10, 1_000);
        b.sockets.get_mut::<tcp::Socket>(b.h).listen(80).unwrap();
        let cx = a.iface.context();
        a.sockets.get_mut::<tcp::Socket>(a.h).connect(cx, (IpAddress::v4(10, 0, 0, 2), 80), 40000).unwrap();
        Link { t_us: 1_000, a, b, rtt_us, wire: VecDeque::new(), rate: 0, qmax: 0, loss: 0, queue: VecDeque::new(), credit: 0, seed: 0x9e37_79b9_7f4a_7c15, dropped: 0 }
    }

    fn lost(&mut self) -> bool {
        // xorshift64
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed % 10_000 < self.loss
    }

    fn step(&mut self) {
        self.t_us += 1_000;
        let now = Instant::from_micros(self.t_us as i64);
        let due = self.t_us + self.rtt_us / 2;
        for to_b in [true, false] {
            let h = if to_b { &mut self.a } else { &mut self.b };
            h.iface.poll(now, &mut h.dev, &mut h.sockets);
            let out: Vec<Vec<u8>> = h.dev.tx.drain(..).collect();
            for p in out {
                if !to_b || (self.rate == 0 && self.loss == 0) {
                    self.wire.push_back((due, to_b, p));
                } else if self.lost() || (self.rate > 0 && self.queue.len() >= self.qmax) {
                    self.dropped += 1;
                } else if self.rate == 0 {
                    self.wire.push_back((due, to_b, p));
                } else {
                    self.queue.push_back(p);
                }
            }
        }
        if self.rate > 0 {
            self.credit += self.rate;
            while self.queue.front().is_some_and(|p| p.len() <= self.credit) {
                let p = self.queue.pop_front().unwrap();
                self.credit -= p.len();
                self.wire.push_back((due, true, p));
            }
            if self.queue.is_empty() {
                self.credit = self.credit.min(self.rate);
            }
        }
        let t = self.t_us;
        let mut keep = VecDeque::new();
        for (d, to_b, p) in self.wire.drain(..) {
            if d > t {
                keep.push_back((d, to_b, p));
            } else if to_b {
                self.b.dev.rx.push_back(p);
            } else {
                self.a.dev.rx.push_back(p);
            }
        }
        self.wire = keep;
    }

    fn sender(&mut self) -> &mut tcp::Socket<'static> {
        self.a.sockets.get_mut::<tcp::Socket>(self.a.h)
    }
    fn receiver(&mut self) -> &mut tcp::Socket<'static> {
        self.b.sockets.get_mut::<tcp::Socket>(self.b.h)
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n as u64).map(|i| (i * 7919 % 251) as u8).collect()
}

/// Sends `data` from a to b; `swap(ms, link)` runs each step (may change the send buffer).
/// Returns (ms from the first byte written to the last read, what b read).
fn send(l: &mut Link, data: &[u8], mut swap: impl FnMut(u64, &mut Link)) -> (u64, Vec<u8>) {
    for _ in 0..2_000 {
        l.step();
        if l.sender().state() == tcp::State::Established && l.receiver().state() == tcp::State::Established {
            break;
        }
    }
    assert_eq!(l.sender().state(), tcp::State::Established);
    let t0 = l.t_us;
    let (mut at, mut got) = (0usize, Vec::with_capacity(data.len()));
    while got.len() < data.len() {
        assert!(l.t_us - t0 < 600_000_000, "stuck at {} of {}", got.len(), data.len());
        swap((l.t_us - t0) / 1000, l);
        let s = l.sender();
        while at < data.len() && s.can_send() {
            at += s.send_slice(&data[at..]).unwrap();
        }
        l.step();
        let r = l.receiver();
        while r.can_recv() {
            r.recv(|b| {
                got.extend_from_slice(b);
                (b.len(), ())
            })
            .unwrap();
        }
    }
    ((l.t_us - t0) / 1000, got)
}

const RTT: u64 = 50_000;
const BIG: usize = 512 << 10;

#[test]
fn a_larger_send_buffer_given_while_connected_carries_more_per_round_trip() {
    let data = pattern(2 << 20);
    // the socket's own 16 KiB: at most that in flight a round trip
    let mut l = Link::new(RTT, 4 << 20);
    let (small_ms, got) = send(&mut l, &data, |_, _| {});
    assert!(got == data);
    // 512 KiB given to it 200 ms into the transfer, with bytes in flight, unacknowledged
    let mut l = Link::new(RTT, 4 << 20);
    let mut swapped = None;
    let (big_ms, got) = send(&mut l, &data, |ms, l| {
        if ms == 200 && swapped.is_none() {
            let queued = l.sender().send_queue();
            assert!(queued > 0, "bytes in flight at the swap");
            let old = l.sender().replace_send_buffer(tcp::SocketBuffer::new(vec![0; BIG])).unwrap_or_else(|_| panic!("16 KiB fit 512 KiB"));
            assert_eq!((old.capacity(), l.sender().send_capacity(), l.sender().send_queue()), (16 << 10, BIG, queued));
            swapped = Some(queued);
        }
    });
    assert!(got == data, "every byte in order across the swap");
    // and back: refused while more than 16 KiB is queued, taken once it has drained
    let s = l.sender();
    assert!(s.send_slice(&pattern(64 << 10)).unwrap() == 64 << 10);
    let small = s.replace_send_buffer(tcp::SocketBuffer::new(vec![0; 16 << 10])).err().expect("64 KiB do not fit 16 KiB");
    let mut small = Some(small);
    for _ in 0..1_000 {
        l.step();
        let r = l.receiver();
        while r.can_recv() {
            r.recv(|b| (b.len(), ())).unwrap();
        }
        if l.sender().send_queue() == 0 {
            let big = l.sender().replace_send_buffer(small.take().unwrap()).ok().expect("an empty queue fits");
            assert_eq!((big.capacity(), l.sender().send_capacity()), (BIG, 16 << 10));
            break;
        }
    }
    assert!(small.is_none(), "the small buffer went back");
    let per_rtt = |ms: u64| data.len() as u64 * (RTT / 1000) / ms.max(1);
    eprintln!(
        "smoltcp loopback at {} ms RTT (host, simulated time): 2 MiB with the 16 KiB send buffer {small_ms} ms ({} KiB per RTT), with 512 KiB from 200 ms on {big_ms} ms; queued at the swap {} KiB",
        RTT / 1000,
        per_rtt(small_ms) >> 10,
        swapped.unwrap() >> 10
    );
    assert!(per_rtt(small_ms) <= 17 << 10, "16 KiB a round trip at most: {}", per_rtt(small_ms));
    assert!(big_ms * 5 < small_ms, "{big_ms} ms vs {small_ms} ms");
}

/// The receiver's window bounds what is in flight, whatever the send buffer: a receiver of 64 KiB
/// (no window scale: 64 KiB at most) gets ≈ 64 KiB a round trip; one of 4 MiB (scale 7) takes the
/// whole 512 KiB a round trip.
#[test]
fn the_peers_window_and_its_scale_bound_what_is_in_flight() {
    let data = pattern(4 << 20);
    let run = |b_rx: usize| {
        let mut l = Link::new(RTT, b_rx);
        // (the peer's window alone: no slow start in the way)
        l.sender().set_congestion_control(tcp::CongestionControl::None);
        let mut done = false;
        let (ms, got) = send(&mut l, &data, |_, l| {
            if !done {
                let _ = l.sender().replace_send_buffer(tcp::SocketBuffer::new(vec![0; BIG]));
                done = true;
            }
        });
        assert!(got == data);
        data.len() as u64 * (RTT / 1000) / ms
    };
    let (narrow, wide) = (run(64 << 10), run(4 << 20));
    eprintln!("smoltcp loopback at {} ms RTT (host, simulated time), 512 KiB send buffer: receiver of 64 KiB {} KiB per RTT, of 4 MiB {} KiB per RTT", RTT / 1000, narrow >> 10, wide >> 10);
    assert!(narrow <= 64 << 10, "{narrow}");
    assert!(wide >= 400 << 10 && wide <= BIG as u64, "{wide}");
}

/// Congestion control: a large send window without congestion control floods a narrow link — its
/// short queue drops most of every burst and the sender keeps sending into it; with the vendored
/// Reno (slow start, halving on loss, NewReno recovery) the same window fills the link and sends
/// little twice. 4 MiB over 20 Mbit/s (2 500 bytes a ms) with a queue of 32 packets, 50 ms round
/// trip, the receiver's window 4 MiB; then the same with 1 % of the packets lost on top — there
/// Reno is held to what any Reno gets at that loss (≈ MSS/RTT · 1.22/√p ≈ 350 KB/s), about the
/// small buffer's, while no control collapses. Goodput: bytes a second the receiver read;
/// again: bytes the sender sent more than once.
#[test]
fn over_a_narrow_link_reno_fills_it_and_a_window_without_it_floods_it() {
    let data = pattern(4 << 20);
    let run = |buf: usize, cc: tcp::CongestionControl, loss: u64| {
        let mut l = Link::new(RTT, 4 << 20);
        (l.rate, l.qmax, l.loss) = (2_500, 32, loss);
        l.sender().set_congestion_control(cc);
        let mut done = false;
        let (ms, got) = send(&mut l, &data, |_, l| {
            if !done && buf > 16 << 10 {
                let _ = l.sender().replace_send_buffer(tcp::SocketBuffer::new(vec![0; buf]));
                done = true;
            }
        });
        assert!(got == data, "every byte in order");
        (data.len() as u64 * 1000 / ms.max(1), l.sender().retransmitted(), l.dropped, ms, l.sender().losses())
    };
    let kib = |x: u64| x >> 10;
    for loss in [0, 100] {
        let small = run(16 << 10, tcp::CongestionControl::None, loss);
        let flood = run(BIG, tcp::CongestionControl::None, loss);
        let reno = run(BIG, tcp::CongestionControl::Reno, loss);
        eprintln!(
            "narrow link (host, simulated time: 20 Mbit/s = {} KiB/s, queue 32 packets, {} % lost, RTT 50 ms), 4 MiB: 16 KiB buffer {} KiB/s ({} ms, {} KiB sent again, {} packets dropped); 512 KiB without congestion control {} KiB/s ({} ms, {} KiB again, {} dropped); 512 KiB + Reno {} KiB/s ({} ms, {} KiB again, {} dropped, losses seen by duplicate ACKs / by timeout {:?})",
            2_500_000u64 >> 10, loss / 100,
            kib(small.0), small.3, kib(small.1), small.2,
            kib(flood.0), flood.3, kib(flood.1), flood.2,
            kib(reno.0), reno.3, kib(reno.1), reno.2, reno.4,
        );
        assert!(reno.1 * 4 < flood.1, "Reno sends far less again than no control: {reno:?} vs {flood:?}");
        assert!(reno.0 > 2 * flood.0, "and gets more through: {reno:?} vs {flood:?}");
        if loss == 0 {
            // (4 MiB is a short transfer for Reno: after the loss that ends its slow start it
            // climbs back a segment a round trip)
            assert!(reno.0 > 3 * small.0 && reno.0 * 10 > 2_500_000 * 4, "Reno fills much of the link: {reno:?} vs {small:?}");
        } else {
            assert!(reno.0 * 10 > small.0 * 9, "at 1 % loss about the small buffer's: {reno:?} vs {small:?}");
        }
    }
}
