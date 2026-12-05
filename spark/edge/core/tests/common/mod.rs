// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge end to end on the host: a client network stack (smoltcp + rustls client) and the
//! edge exchange raw IPv4 packets in memory, as netlog's rings would carry them.
#![allow(dead_code)]

use rustls::client::UnbufferedClientConnection;
use smoltcp::iface::{Config as IfConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket};
use std::collections::VecDeque;
use spark_edge_core::dev::Queues;
use spark_edge_core::tls::Session;
use spark_edge_core::{Config, Edge};

/// Answers the edge's requests after each round of a [`World`] (the default: a line about the request).
pub type Serve = Box<dyn FnMut(&mut Edge)>;

pub const NOW_S: u64 = 1_800_000_000;
pub const EDGE_IP: [u8; 4] = [10, 0, 2, 15];

pub struct Client {
    pub h: SocketHandle,
    pub tls: Option<Session<UnbufferedClientConnection>>,
    pub host: String,
    pub to_send: Vec<Vec<u8>>,
    pub got: Vec<u8>,
    pub raw: Option<Vec<u8>>,
    /// a body held back until `100 Continue` (or the final answer) comes (`Expect: 100-continue`)
    pub held: Option<Vec<u8>>,
    /// when the `100 Continue` came (µs)
    pub continued_us: Option<u64>,
    /// reads nothing more (its receive window fills and stays shut)
    pub paused: bool,
    /// reads at most this many TLS bytes a step (0: as many as come)
    pub rate: usize,
}

pub struct World {
    pub t_us: u64,
    pub edge: Edge,
    pub iface: Interface,
    pub dev: Queues,
    pub sockets: SocketSet<'static>,
    pub clients: Vec<Client>,
    pub next_port: u16,
    pub serve: Serve,
    /// called with `true` before the edge works and `false` after (a test counts the edge's heap)
    pub mark: fn(bool),
    /// round trip between the clients and the edge, µs (half each way; 0: the next step)
    pub rtt_us: u64,
    /// packets on the wire: (due µs, to the edge, packet)
    wire: VecDeque<(u64, bool, Vec<u8>)>,
    /// the clients' socket buffers, each way, for the clients added from now on
    pub client_buf: usize,
    /// how many times a step polls the clients' stack after they wrote (smoltcp sends at most one
    /// segment per socket per poll: 1 makes every client send ≤ 1.5 MB/s)
    pub client_polls: usize,
    /// what the edge announced: the window scale of its last SYN-ACK, the largest window since
    /// (scaled), the SYN-ACKs that carried a scale
    pub edge_scale: Option<u8>,
    pub edge_win_max: usize,
    pub scaled_syn_acks: usize,
}

impl World {
    pub fn new(cfg: Config) -> World {
        let server = spark_tls_spike::server_config(NOW_S).unwrap();
        let edge = Edge::new(cfg, server, 1_000);
        let mut dev = Queues::new(4096);
        let mut ic = IfConfig::new(HardwareAddress::Ip);
        ic.random_seed = 7;
        let mut iface = Interface::new(ic, &mut dev, Instant::from_micros(1_000));
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 15)).unwrap();
        World {
            t_us: 1_000,
            edge,
            iface,
            dev,
            sockets: SocketSet::new(vec![]),
            clients: vec![],
            next_port: 40000,
            serve: Box::new(serve_line),
            mark: |_| {},
            rtt_us: 0,
            wire: VecDeque::new(),
            client_buf: 64 << 10,
            client_polls: 1,
            edge_scale: None,
            edge_win_max: 0,
            scaled_syn_acks: 0,
        }
    }

    /// A TLS client that will send `reqs` one after the other on one connection.
    pub fn tls_client(&mut self, host: &str, reqs: Vec<Vec<u8>>) -> usize {
        let cfg = spark_tls_spike::client_config(NOW_S).unwrap();
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let conn = UnbufferedClientConnection::new(cfg, name).unwrap();
        self.add(Some(Session::new(conn)), host, reqs, None)
    }

    /// A client that sends raw bytes (not TLS) and listens.
    pub fn raw_client(&mut self, bytes: Vec<u8>) -> usize {
        self.add(None, "", vec![], Some(bytes))
    }

    /// A raw client on another port of the edge (the plain HTTP one).
    pub fn raw_client_to(&mut self, port: u16, bytes: Vec<u8>) -> usize {
        self.add_to(port, None, "", vec![], Some(bytes))
    }

    pub fn add(&mut self, tls: Option<Session<UnbufferedClientConnection>>, host: &str, reqs: Vec<Vec<u8>>, raw: Option<Vec<u8>>) -> usize {
        self.add_to(443, tls, host, reqs, raw)
    }

    pub fn add_to(&mut self, edge_port: u16, tls: Option<Session<UnbufferedClientConnection>>, host: &str, reqs: Vec<Vec<u8>>, raw: Option<Vec<u8>>) -> usize {
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; self.client_buf]), tcp::SocketBuffer::new(vec![0; self.client_buf]));
        s.set_nagle_enabled(false);
        let port = self.next_port;
        self.next_port += 1;
        s.connect(self.iface.context(), (IpAddress::v4(EDGE_IP[0], EDGE_IP[1], EDGE_IP[2], EDGE_IP[3]), edge_port), port).unwrap();
        let h = self.sockets.add(s);
        let mut to_send = reqs;
        to_send.reverse();
        self.clients.push(Client { h, tls, host: host.into(), to_send, got: vec![], raw, held: None, continued_us: None, paused: false, rate: 0 });
        self.clients.len() - 1
    }

    /// A TLS client that sends `head` (with `Expect: 100-continue`) and `body` only once the edge
    /// says `100 Continue` — or never, if a final answer comes first.
    pub fn expect_client(&mut self, host: &str, head: Vec<u8>, body: Vec<u8>) -> usize {
        let i = self.tls_client(host, vec![head]);
        self.clients[i].held = Some(body);
        i
    }

    /// What the edge sends: the window it announces (and the scale in its SYN-ACKs).
    fn sniff(&mut self, p: &[u8]) {
        let Ok(ip) = Ipv4Packet::new_checked(p) else { return };
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { return };
        if tcp.src_port() != 443 {
            return;
        }
        if tcp.syn() {
            let mut scale = None;
            let mut o = tcp.options();
            while !o.is_empty() {
                match smoltcp::wire::TcpOption::parse(o) {
                    Ok((rest, opt)) => {
                        if let smoltcp::wire::TcpOption::WindowScale(s) = opt {
                            scale = Some(s);
                        }
                        o = rest;
                    }
                    Err(_) => break,
                }
            }
            self.edge_scale = scale;
            self.scaled_syn_acks += scale.is_some() as usize;
        } else {
            let w = (tcp.window_len() as usize) << self.edge_scale.unwrap_or(0);
            self.edge_win_max = self.edge_win_max.max(w);
        }
    }

    /// One millisecond: both stacks, packets across, the edge's requests answered.
    pub fn step(&mut self) {
        self.t_us += 1_000;
        let now = Instant::from_micros(self.t_us as i64);
        while let Some(p) = self.edge.dev.tx.pop_front() {
            self.sniff(&p);
            self.wire.push_back((self.t_us + self.rtt_us / 2, false, p));
        }
        self.deliver();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        for c in &mut self.clients {
            let s = self.sockets.get_mut::<tcp::Socket>(c.h);
            if let Some(raw) = c.raw.as_mut() {
                if s.can_send() && !raw.is_empty() {
                    let n = s.send_slice(raw).unwrap();
                    raw.drain(..n);
                }
                while s.can_recv() {
                    let mut b = [0u8; 4096];
                    let n = s.recv_slice(&mut b).unwrap();
                    c.got.extend_from_slice(&b[..n]);
                }
                continue;
            }
            if c.paused {
                continue;
            }
            let t = c.tls.as_mut().unwrap();
            if c.held.is_some() && (t.plain_in.starts_with(b"HTTP/1.1 100 Continue\r\n\r\n") || answers(&t.plain_in) > 0) {
                // the body waited for this: it goes now — or never (a final answer came)
                let body = c.held.take().unwrap();
                if t.plain_in.starts_with(b"HTTP/1.1 100 ") {
                    c.continued_us = Some(self.t_us);
                    t.plain_out.extend_from_slice(&body);
                }
            }
            if s.state() == tcp::State::CloseWait {
                s.close(); // the edge closed: so do we, as a browser would
            }
            let mut quota = if c.rate == 0 { usize::MAX } else { c.rate };
            while s.can_recv() && quota > 0 {
                let room = t.room();
                if room.is_empty() {
                    break;
                }
                let k = room.len().min(quota);
                let n = s.recv_slice(&mut room[..k]).unwrap();
                quota -= n;
                if n == 0 {
                    break;
                }
                t.filled(n);
                t.pump().unwrap();
            }
            // the next request once the answer to the previous one is in
            if t.plain_out.is_empty() && answers(&t.plain_in) == c.got.len() {
                if let Some(r) = c.to_send.pop() {
                    t.plain_out.extend_from_slice(&r);
                    c.got.push(0); // one more request outstanding (count only)
                }
            }
            t.pump().unwrap();
            while !t.out.is_empty() && s.can_send() {
                let n = s.send_slice(&t.out).unwrap();
                t.out.drain(..n);
            }
        }
        for _ in 0..self.client_polls {
            if self.iface.poll(now, &mut self.dev, &mut self.sockets) == smoltcp::iface::PollResult::None {
                break;
            }
        }
        while let Some(p) = self.dev.tx.pop_front() {
            self.wire.push_back((self.t_us + self.rtt_us / 2, true, p));
        }
        self.deliver();
        (self.mark)(true);
        self.edge.poll(self.t_us);
        (self.mark)(false);
        (self.serve)(&mut self.edge);
        (self.mark)(true);
        self.edge.poll(self.t_us);
        (self.mark)(false);
    }

    /// The packets due by now to whichever side they go to.
    fn deliver(&mut self) {
        let now = self.t_us;
        let mut keep = VecDeque::new();
        while let Some((due, to_edge, p)) = self.wire.pop_front() {
            if due > now {
                keep.push_back((due, to_edge, p));
            } else if to_edge {
                self.edge.dev.rx.push_back(p);
            } else {
                self.dev.rx.push_back(p);
            }
        }
        self.wire = keep;
    }

    pub fn run_until(&mut self, ms: u64, done: impl Fn(&World) -> bool) {
        for _ in 0..ms {
            self.step();
            if done(self) {
                return;
            }
        }
        panic!("not done after {} ms; edge {:?}", ms, self.edge.stats);
    }

    pub fn text(&self, i: usize) -> String {
        let c = &self.clients[i];
        String::from_utf8_lossy(c.tls.as_ref().map(|t| &t.plain_in[..]).unwrap_or(&c.got)).into_owned()
    }
}

/// Number of whole HTTP responses in `b` (content-length bodies only; `100 Continue` is not one).
pub fn answers(b: &[u8]) -> usize {
    let (mut n, mut at) = (0, 0);
    while let Some(p) = b[at..].windows(4).position(|w| w == b"\r\n\r\n") {
        if b[at..].starts_with(b"HTTP/1.1 1") {
            at += p + 4;
            continue;
        }
        let head = String::from_utf8_lossy(&b[at..at + p]).to_ascii_lowercase();
        let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map(|v| v.trim().parse().unwrap()).unwrap_or(0);
        if b.len() < at + p + 4 + len {
            break;
        }
        at += p + 4 + len;
        n += 1;
    }
    n
}

pub fn get(host: &str, path: &str) -> Vec<u8> {
    format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", path, host).into_bytes()
}

pub fn cfg() -> Config {
    let mut c = Config::new(EDGE_IP, 24, [10, 0, 2, 2], 443, 0x5eed);
    // every client here has one address (10.0.2.2): no bound per address but where a test sets it
    // (tests/ingress.rs)
    c.ip_conns = 0;
    c.ip_plain = 0; // new-api
    c
}

/// The default [`Serve`]: every request answered at once with a line about it.
pub fn serve_line(edge: &mut Edge) {
    for r in edge.take_requests() {
        let body = format!("host={} path={} body={}", r.head.host, r.head.path, r.body.len());
        assert!(edge.respond(r.conn, 200, "text/plain", body.as_bytes()));
    }
}
