// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge: many TCP connections on one port (smoltcp), TLS 1.3 on each (rustls), HTTP/1.1
//! requests out, answers in. No OS, no threads: the PD calls [`Edge::poll`] on every wake-up
//! (packets from netlog or its 10 ms tick), takes the requests and answers them — from a fixed
//! page, or through the cell manager (cells.rs).
//!
//! Bounds (all fixed at start, nothing grows with what the internet sends):
//! - `sockets` TCP sockets in all ([`SOCKETS`], 512, or as the image is built); `listeners` of them
//!   ([`listeners_for`]: an eighth) wait in LISTEN, so at most that many
//!   handshakes are half-open at a time; a half-open one goes after `syn_ms`, or sooner when a
//!   new SYN finds no free listener (the oldest first; an address with `ip_half_open` half-open
//!   pushes out nobody); an address has at most `ip_conns` connections (its SYNs past that are
//!   dropped unanswered, the client tries again);
//! - deadlines from the start, not from the last byte (a byte every few seconds keeps nothing
//!   open): the TLS handshake and the first request's head within `handshake_ms` of the
//!   connection, a later head within `head_ms` of its first byte; nothing for `idle_ms` between
//!   requests — dropped; a client that holds the edge up (a body the edge has room for, an answer
//!   in its socket) must keep `min_rate` on average, `slow_ms` of slowness banked at most; an app
//!   that does not answer in `answer_ms` gets 504;
//! - one request at a time per connection (no pipelining: the next one waits in TCP), header block
//!   16 KiB, body 10 MiB (http.rs); a connection reads at most its header block until the head is
//!   in, then exactly its request, and nothing while its request waits for the answer;
//! - a body over [`BODY_FREE`] is read only into room taken from one budget of the whole edge,
//!   `big_max` ([`BIG_MAX`]), which also holds the large bodies on their way to and from the cells
//!   and the answers not yet written (cells.rs) — and only once its head passed its check
//!   ([`Edge::pass_check`], or `check_ms` without a word): one refused by its head never holds
//!   room. No room — the request waits for it, its body unread (TCP holds the client back), first
//!   come first served, up to `park_ms`; then 503. One app (`Host`) holds at most `big_app_max`
//!   of it with bodies being read: its next one waits without holding up the other apps'. The
//!   room comes back when the request is taken, the client goes or the connection times out;
//! - a request's buffer is its size and one TLS input past it (`tls::IN_BUF`), never doubled; the
//!   body is kept at its own size; a head is parsed once, the search for its end goes on from
//!   where it stopped;
//! - receive windows: every socket has `rx_buf` (8 KiB) of its own; a connection reading a body
//!   over [`BODY_FREE`] (its head passed) borrows one of `win_bufs` buffers of `win_buf`
//!   ([`WIN_BUF`]) for its receive window, given back as soon as the body is in. The buffers are made at start; more uploads than buffers
//!   take turns in the order their heads came (one that got nothing for `win_idle_ms` passes its
//!   buffer on), the rest read at `rx_buf` meanwhile. Window scaling (RFC 7323) is announced to
//!   every client for the size of these buffers;
//! - send windows: every socket has `tx_buf` (16 KiB) of its own; a connection with more of an
//!   answer to write than that borrows one of `send_bufs` buffers of `win_buf` for its send window
//!   (made at start, first come first served; the rest send at `tx_buf` meanwhile), given back once
//!   the answer is written and what TCP still holds of it fits its own buffer again. How much is in
//!   flight is the smaller of that buffer and the client's window (its window scale honoured). An
//!   answer may come in pieces ([`Edge::respond_start`], [`Edge::respond_more`]): it is written as
//!   they come. A connection whose client takes nothing of its answer for `idle_ms` is dropped;
//! - `Expect: 100-continue`: `100 Continue` goes once the request has its room and its head passed;
//!   a refusal by the head (no such app, over the plan, 503 after the wait) goes instead of it;
//! - a chunked body (http.rs `Chunked`) is read as it comes: its first
//!   [`BODY_FREE`] with no room taken (and `100 Continue` at once), then — once its head passed the
//!   check asked as it goes past BODY_FREE — room in `big_max` taken in steps (twice as much each
//!   time, or what its chunk names), each as for a body by Content-Length: no room, it waits unread
//!   `park_ms`, then 503; the large receive window while it has room; `min_rate` while it is read.
//!   413 as soon as the sizes named go over [`http::BODY_MAX`], its rest unread. The app gets its
//!   body as any other (no `transfer-encoding`, no trailers);
//! - TLS state exists only for open connections;
//! - the plain HTTP port (`http_port`, 80) has `http_sockets` sockets of its own, `http_listeners`
//!   of them listening: each connection gets one answer — the same address over HTTPS — and is
//!   closed; it may take `handshake_ms` to send its request head (http.rs `to_https`).

use crate::dev::Queues;
use crate::http::{self, Chunk, Head, Parse};
use crate::tls::{Session, IN_BUF};
use alloc::{string::String, sync::Arc, vec, vec::Vec};
use rustls::server::UnbufferedServerConnection;
use rustls::ServerConfig;
use smoltcp::iface::{Config as IfConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

/// TCP keep-alive on the public connections, below their 20 s timeout (see `Edge::new`).
const KEEP_ALIVE_S: u64 = 8;

/// A request body up to this is read without taking room from [`Config::big_max`]: every
/// connection may hold that much (and its header block) on its own.
pub const BODY_FREE: usize = 16 << 10;

/// `Slot::want` of a request whose body comes chunked: its length is known once it is read.
const CHUNKED: usize = usize::MAX;

/// A chunked body being read: the decoder, the body so far (its room in `big_max` is the slot's
/// `reserved` once past [`BODY_FREE`]), where the decoder stopped, whether its head was asked
/// about ([`Check`], when the body first goes past BODY_FREE).
struct ChunkIn {
    dec: http::Chunked,
    body: Vec<u8>,
    at: Chunk,
    asked: bool,
}

impl ChunkIn {
    fn new() -> Self {
        ChunkIn { dec: http::Chunked::new(http::BODY_MAX), body: Vec::new(), at: Chunk::Need, asked: false }
    }

    /// Reads what `plain` holds (and takes it out) while the body has fewer than `limit` bytes.
    fn take(&mut self, plain: &mut Vec<u8>, limit: usize) {
        let (n, at) = self.dec.feed(plain, &mut self.body, limit);
        plain.drain(..n);
        self.at = at;
    }

    /// It stopped for room: nothing more is read until it has more.
    fn held(&self) -> bool {
        self.at == Chunk::Full
    }
}

/// The room for large bodies in the whole edge, by default: bodies being read from clients (over
/// [`BODY_FREE`]), requests on their way to the manager in parts, answers being gathered, and the
/// answers the edge has still to write. The edge PD's heap is [`heap_for`] its sockets (168 MiB
/// for [`SOCKETS`]); the rest of it is the sockets and TLS sessions (multi-part
/// transfers, heap measurement; tests/cells.rs, the heap tests).
pub const BIG_MAX: usize = 64 << 20;

/// TCP sockets of the HTTPS port, by default: 500 clients at once (stage B4, docs/NODE_ACCEPTANCE.md)
/// and room past them. The image sets its own when it is built (`make SPARK_EDGE_SOCKETS=N`,
/// cell-system/Makefile; edge/pd `SOCKETS`), the heap of the edge PD with it ([`heap_for`]).
pub const SOCKETS: usize = 512;

/// The sockets of those that listen (at most that many handshakes half-open at a time,
/// [`Config::listeners`]): an eighth, as 32 of 256 before — so many new connections a round trip.
pub const fn listeners_for(sockets: usize) -> usize {
    if sockets / 8 > 0 { sockets / 8 } else { 1 }
}

/// What the edge PD needs at most beyond [`BIG_MAX`] and its large buffers, a socket: its own
/// buffers (`rx_buf` + `tx_buf`, 24 KiB) and the most an open connection holds outside `big_max`
/// — the TLS input (`tls::IN_BUF`, 17 KiB), a header block read while its request waits (16 KiB
/// and `IN_BUF`), TLS bytes kept for TCP (`tls::OUT_KEEP`, 49 KiB), rustls's state: ≈ 130 KiB.
/// Measured on the host (tests/cells.rs `the_entry_full`, the PD's allocator): 26 KiB a connection
/// open and idle, 97 KiB one with an unread answer and a 15 KiB head behind it, on top of the
/// socket's 24 KiB; the region used grows by ≈ 135 KiB a socket from 256 to 512 at that worst.
pub const HEAP_PER_SOCKET: usize = 144 << 10;

/// The edge PD's heap for `sockets` TLS sockets, in bytes, a whole number of 2 MiB pages (the
/// `edge_heap` region's): [`BIG_MAX`] (64 MiB), the large receive and send buffers ([`WIN_BUF`] ×
/// ([`WIN_BUFS`] + [`SEND_BUFS`]), 16 MiB), [`HEAP_PER_SOCKET`] a socket and 16 MiB more (packets
/// waiting for the stack, the link to the manager, the allocator's slack): 168 MiB for 512 sockets
/// (the worst on the host: 153 MiB of it used), 132 MiB for 256 (the PD had 128; the worst there:
/// 120 MiB). The build's own copy of the rule: cell-system/Makefile `SPARK_EDGE_HEAP_MIB`.
pub const fn heap_for(sockets: usize) -> usize {
    let n = BIG_MAX + WIN_BUF * (WIN_BUFS + SEND_BUFS) + sockets * HEAP_PER_SOCKET + (16 << 20);
    n.div_ceil(2 << 20) * (2 << 20)
}

/// A large receive buffer, lent to a connection while it reads a body over [`BODY_FREE`]: a window
/// of 512 KiB is ≈ 10 MB/s at 50 ms of round trip (8 KiB, every socket's own: ≈ 160 KB/s).
pub const WIN_BUF: usize = 512 << 10;
/// How many of them the edge has (made at start: [`WIN_BUF`] × this of the heap).
pub const WIN_BUFS: usize = 16;
/// How many large send buffers (of [`WIN_BUF`] each) the edge has, for connections writing an
/// answer over `tx_buf` (made at start: [`WIN_BUF`] × this of the heap).
pub const SEND_BUFS: usize = 16;

/// Bytes a second below which a client's connection gives its large send buffer to another that
/// waits for one: as much as its own 16 KiB carries in a quarter-second round trip.
pub const SEND_SLOW: usize = 64 << 10;

#[derive(Debug, Clone)]
pub struct Config {
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gw: [u8; 4],
    pub port: u16,
    pub sockets: usize,
    pub listeners: usize,
    pub rx_buf: usize,
    pub tx_buf: usize,
    /// per boot, from the CPU's random numbers: smoltcp's initial sequence numbers come from it
    pub seed: u64,
    pub handshake_ms: u64,
    pub idle_ms: u64,
    pub answer_ms: u64,
    /// requests per connection before it is closed
    pub max_requests: u32,
    /// the plain HTTP port, answered with a redirect to HTTPS; 0: none
    pub http_port: u16,
    pub http_sockets: usize,
    pub http_listeners: usize,
    /// [`BIG_MAX`], or less for a test
    pub big_max: usize,
    /// the large receive buffers: size ([`WIN_BUF`]) and how many ([`WIN_BUFS`]; 0: none, every
    /// window `rx_buf` and no window scaling)
    pub win_buf: usize,
    pub win_bufs: usize,
    /// the large send buffers ([`SEND_BUFS`], of `win_buf` each; 0: none, every send window
    /// `tx_buf` — the edge before)
    pub send_bufs: usize,
    /// a connection that got nothing this long gives its large buffer to the next in line
    pub win_idle_ms: u64,
    /// a connection whose client takes less than this of its answer in `win_idle_ms` gives its
    /// large send buffer to one waiting for a buffer ([`SEND_SLOW`])
    pub send_slow: usize,
    /// how long a request with a large body waits for room in `big_max` before 503
    pub park_ms: u64,
    /// how long a large body's head waits for the word on its check ([`Edge::pass_check`])
    /// before it is let in at full speed anyway (no word comes from a manager that predates it)
    pub check_ms: u64,
    /// a half-open connection (SYN answered, no ACK) that has not finished its handshake in this
    /// long is dropped and its socket listens again ([`SYN_MS`])
    pub syn_ms: u64,
    /// half-open connections one address may have while no listener is free: past it, its next
    /// SYN does not push out another's half-open one ([`IP_HALF_OPEN`]; 0: no bound)
    pub ip_half_open: usize,
    /// connections one address may have at once, half-open ones included: its SYNs past that are
    /// dropped unanswered, as when no listener is free ([`IP_CONNS`]; 0: no bound)
    pub ip_conns: usize,
    /// connections one address may have at once on the plain HTTP port ([`IP_PLAIN`]; 0: no
    /// bound): one redirect each, a browser needs one or two (audit 4.12 P1-6: one address took
    /// all `http_sockets`)
    pub ip_plain: usize,
    /// a later request's head on a kept-alive connection must be in within this from its first
    /// byte (the first request's: within `handshake_ms` of the connection, with the TLS handshake)
    pub head_ms: u64,
    /// bytes a second a client must keep up, on average, while it holds the edge up — sending a
    /// body the edge has room for, or taking an answer the edge has in its socket ([`MIN_RATE`];
    /// 0: none). Slower for longer than `slow_ms` allows (time it banks by being faster, up to
    /// `slow_ms`): the connection is dropped
    pub min_rate: usize,
    pub slow_ms: u64,
    /// room of `big_max` the bodies being read for one app (by `Host`) may hold together
    /// ([`BIG_APP_MAX`]): past it its next large body waits for room (`park_ms`, then 503) while
    /// the other apps' go on
    pub big_app_max: usize,
    /// an answer of unknown length (a stream, [`Edge::respond_open`]) whose source sends nothing
    /// may stay quiet this long, its client having taken everything ([`OPEN_QUIET_MS`]): the
    /// source's own limit (the stream's 120 s) ends it first; past this the connection is dropped
    pub open_quiet_ms: u64,
}

/// See [`Config::open_quiet_ms`]: past a stream's 120 s (`spark-serve`'s `SPARK_STREAM_MAX_S`).
pub const OPEN_QUIET_MS: u64 = 130_000;

/// See [`Config::min_rate`]: 8 KiB/s (64 kbit/s) — slower than any phone on a weak signal still
/// gets; a 10 MiB upload may then take 21 minutes, and one connection held by a client that sends
/// a byte a second (slowloris) goes in `slow_ms`.
pub const MIN_RATE: usize = 8 << 10;
/// See [`Config::slow_ms`]: a pause (a phone between cells) of up to 10 s is forgiven.
pub const SLOW_MS: u64 = 10_000;
/// See [`Config::big_app_max`]: half of [`BIG_MAX`] — three 10 MiB uploads to one app at once;
/// the other half is always the other apps'.
pub const BIG_APP_MAX: usize = BIG_MAX / 2;

/// See [`Config::syn_ms`]: a client's handshake takes one round trip; 3 s leave room for a lost
/// SYN-ACK sent again, and a flood of SYNs from addresses that never answer holds a listener 3 s
/// at most (smoltcp alone: 20 s).
pub const SYN_MS: u64 = 3_000;
/// See [`Config::ip_half_open`]: a browser opens up to 6 connections to a site at once.
pub const IP_HALF_OPEN: usize = 8;
/// See [`Config::ip_conns`]: an eighth of the edge's 512 sockets (a quarter of the 256 it had) —
/// browsers open 6 connections to a site, and many people behind one address (an office, a
/// carrier's NAT) still fit; one address alone cannot take every slot.
pub const IP_CONNS: usize = 64;

/// See [`Config::ip_plain`].
pub const IP_PLAIN: usize = 2;

impl Config {
    /// `n` TLS sockets, [`listeners_for`] them listening.
    pub fn set_sockets(&mut self, n: usize) {
        self.sockets = n;
        self.listeners = listeners_for(n);
    }

    pub fn new(ip: [u8; 4], prefix: u8, gw: [u8; 4], port: u16, seed: u64) -> Self {
        Config {
            ip,
            prefix,
            gw,
            port,
            sockets: SOCKETS,
            listeners: listeners_for(SOCKETS),
            rx_buf: 8 * 1024,
            tx_buf: 16 * 1024,
            seed,
            handshake_ms: 10_000,
            idle_ms: 30_000,
            answer_ms: 30_000,
            max_requests: 1000,
            http_port: 0,
            http_sockets: 16,
            http_listeners: 8,
            big_max: BIG_MAX,
            win_buf: WIN_BUF,
            win_bufs: WIN_BUFS,
            send_bufs: SEND_BUFS,
            win_idle_ms: 1_000,
            send_slow: SEND_SLOW,
            park_ms: 10_000,
            check_ms: 300,
            syn_ms: SYN_MS,
            ip_half_open: IP_HALF_OPEN,
            ip_conns: IP_CONNS,
            ip_plain: IP_PLAIN,
            head_ms: 10_000,
            min_rate: MIN_RATE,
            slow_ms: SLOW_MS,
            big_app_max: BIG_APP_MAX,
            open_quiet_ms: OPEN_QUIET_MS,
        }
    }
}

/// Names one connection for as long as it lives; an answer for one that is gone is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnRef {
    pub slot: u32,
    pub epoch: u32,
}

#[derive(Debug)]
pub struct Request {
    pub conn: ConnRef,
    pub head: Head,
    pub body: Vec<u8>,
    pub peer: ([u8; 4], u16),
    /// when it was read whole (the edge's clock, µs)
    pub at_us: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub accepted: u64,
    pub handshakes: u64,
    pub requests: u64,
    pub answered: u64,
    pub tls_fail: u64,
    pub bad_http: u64,
    pub timeouts: u64,
    pub closed: u64,
    pub recycled: u64,
    /// SYNs dropped because every listener was taken (the client retries; no reset)
    pub syn_dropped: u64,
    pub active: u32,
    pub listening: u32,
    /// the plain HTTP port: connections, redirects to HTTPS, requests refused (bad head), dropped
    /// for saying nothing in time, SYNs dropped for want of a free listener
    pub http_accepted: u64,
    pub http_redirects: u64,
    pub http_bad: u64,
    pub http_timeouts: u64,
    pub http_syn_dropped: u64,
    /// requests answered 503 before their body was read (a chunked one: before the rest of it): no
    /// room for it in `big_max` within `park_ms`
    pub body_busy: u64,
    /// requests with a large body that waited for room in `big_max` (then let in, or 503)
    pub parked: u64,
    /// large receive buffers lent (each time one was)
    pub windows: u64,
    /// `100 Continue` sent
    pub continues: u64,
    /// requests refused while their body was still being read ([`Edge::refuse_early`]: no such
    /// app, over the plan's body, …)
    pub early_refused: u64,
    /// large send buffers lent (each time one was)
    pub send_windows: u64,
    /// answers written in pieces as they came ([`Edge::respond_start`] with more to come)
    pub streamed: u64,
    /// connections dropped in the middle of an answer because their client took nothing of it
    /// (or its rest did not come) for `idle_ms` (counted in `timeouts` too)
    pub stalled: u64,
    /// connections dropped because the rest of their answer cannot come ([`Edge::cut`])
    pub cut: u64,
    /// large send buffers given back by a slow client's connection to one waiting for a buffer
    pub send_passed: u64,
    /// half-open connections dropped: no ACK within `syn_ms`, or pushed out by a new SYN when no
    /// listener was free (the oldest goes first)
    pub syn_expired: u64,
    pub syn_evicted: u64,
    /// SYNs dropped because their address had `ip_conns` connections (or `ip_half_open`
    /// half-open ones and no listener was free)
    pub ip_refused: u64,
    /// connections dropped for sending a body or taking an answer slower than `min_rate` (counted
    /// in `timeouts` too)
    pub slow: u64,
    /// large bodies that waited for room because their app held `big_app_max` already
    pub app_parked: u64,
    /// answers of unknown length begun ([`Edge::respond_open`]), ended with their last chunk, and
    /// ended short (the source broke off: the connection closes without the last chunk)
    pub opened: u64,
    pub open_ended: u64,
    pub open_short: u64,
    /// requests whose body came chunked, read whole (refused ones are in `bad_http`, 413 and 400)
    pub chunked: u64,
}

/// A request whose head is in and whose large body (over [`BODY_FREE`]) is still being read:
/// whoever admits requests may refuse it now ([`Edge::refuse_early`]) instead of after the upload
/// before the body arrives. `id`: its own number (not 0).
#[derive(Debug, Clone)]
pub struct Check {
    pub id: u64,
    pub host: String,
    /// the request's path (with its query): the demo's entry bounds bodies by it
    pub path: String,
    pub body_len: usize,
    /// the body comes chunked: `body_len` is only what came so far, and a check passed lets it grow to
    /// `http::BODY_MAX` (the demo's entry refuses it: ABUSE-3 4.1)
    pub chunked: bool,
}

struct Slot {
    h: SocketHandle,
    epoch: u32,
    tls: Option<Session<UnbufferedServerConnection>>,
    counted_handshake: bool,
    waiting: bool,
    wait_since_ms: u64,
    keep_alive: bool,
    /// the request waiting for its answer is a HEAD: the answer goes without its body
    head_req: bool,
    closing: bool,
    last_ms: u64,
    requests: u32,
    /// we sent FIN: the peer has FIN_MS to finish closing
    fin_sent: bool,
    /// the request being read, head and body, in bytes, once its head is in (0: not yet;
    /// [`CHUNKED`]: a chunked body, in `ch`)
    want: usize,
    /// the chunked body being read
    ch: Option<ChunkIn>,
    /// room of `big_max` its body holds while it is read (0: a small body, or none)
    reserved: usize,
    /// the [`Check`] of the request being read (0: none)
    check: u64,
    /// the request's head passed its check (or there is none, or `check_ms` went by)
    cleared: bool,
    /// the client waits for `100 Continue`, not yet sent
    expect: bool,
    /// when the request's head came, and its place in line (for room and large buffers)
    head_ms: u64,
    order: u64,
    /// a request with a large body waiting for room in `big_max`: the body's length (0: none),
    /// since when; `room`: this round gave it room
    park: usize,
    park_since: u64,
    room: bool,
    /// the socket's own receive buffer, put aside while it has a large one
    small: Option<tcp::SocketBuffer<'static>>,
    /// the socket's own send buffer, put aside while it has a large one
    tx_small: Option<tcp::SocketBuffer<'static>>,
    /// bytes of the answer's body still to come ([`Edge::respond_more`]); while there are, the
    /// connection reads no next request
    stream_left: usize,
    /// the answer being written has no body on the wire (HEAD, 1xx, 204, 304): pieces that come
    /// for it are dropped
    no_body: bool,
    /// an answer of unknown length is being written ([`Edge::respond_open`]): its pieces come
    /// until [`Edge::respond_end`]; while it is, the connection reads no next request
    open: bool,
    /// its pieces go as chunks (HTTP/1.1), else as they are, to the connection's end (HTTP/1.0)
    open_chunked: bool,
    /// the request waiting for its answer is HTTP/1.0
    http10: bool,
    /// TLS bytes written to the socket on this connection; at `tx_mark.0` (ms) its client had
    /// taken `tx_mark.1` of them
    tx_sent: u64,
    tx_mark: (u64, u64),
    /// its large send buffer goes to a connection waiting for one: no more is written to the
    /// socket than its own buffer holds until the swap back
    tx_yield: bool,
    /// it gave up a large send buffer for being slow: it gets one again only when nobody else
    /// waits
    tx_passed: bool,
    /// since when (ms) its socket is half-open (SYN-RECEIVED; 0: it is not, or not seen yet)
    syn_seen: u64,
    /// the head of the request being read, once it is in (parsed once, kept until the request
    /// is taken or refused)
    head: Option<Head>,
    /// bytes of `plain_in` looked through for the end of the head (`http::parse_from`)
    scan: usize,
    /// when the connection was accepted; whether a request's head has come on it yet (until then
    /// `handshake_ms` from `accept_ms` bounds the TLS handshake and the head together)
    accept_ms: u64,
    got_head: bool,
    /// when the first byte of the next request's head came (0: none yet)
    head_from: u64,
    /// `min_rate`: what the client is ahead of it, in thousandths of a byte (at most `slow_ms`
    /// of it; below 0 — dropped); the clock of its last round; what its client had taken of the
    /// TLS bytes then
    credit: i64,
    seen_ms: u64,
    taken: u64,
}

impl Slot {
    /// More of the answer being written is to come (its pieces, [`Edge::respond_more`]): the
    /// connection reads no next request meanwhile.
    fn answering(&self) -> bool {
        self.stream_left > 0 || self.open
    }
}

/// A socket of the plain HTTP port: the request head so far, the answer once it is written.
struct Plain {
    h: SocketHandle,
    open: bool,
    head: Vec<u8>,
    out: Vec<u8>,
    answered: bool,
    fin_sent: bool,
    since_ms: u64,
}

pub struct Edge {
    cfg: Config,
    plain: Vec<Plain>,
    iface: Interface,
    sockets: SocketSet<'static>,
    slots: Vec<Slot>,
    server: Arc<ServerConfig>,
    pub dev: Queues,
    requests: Vec<Request>,
    now_ms: u64,
    now_us: u64,
    pub stats: Stats,
    /// large bodies the link to the manager holds (cells.rs `Link` sets it): part of `big_max`
    pub held: usize,
    /// checks not yet taken ([`Edge::take_checks`]); at most one per connection
    checks: Vec<Check>,
    next_check: u64,
    /// the large receive buffers not lent
    pool: Vec<tcp::SocketBuffer<'static>>,
    /// the large send buffers not lent
    send_pool: Vec<tcp::SocketBuffer<'static>>,
    next_order: u64,
}

/// How long a connection we closed may take to finish closing.
const FIN_MS: u64 = 5_000;

/// The destination port of a TCP segment that opens a connection (SYN without ACK) in a raw
/// IPv4 packet; `None` for anything else.
fn syn_port(p: &[u8]) -> Option<u16> {
    if p.len() < 20 || p[0] >> 4 != 4 || p[9] != 6 {
        return None;
    }
    let ihl = ((p[0] & 15) as usize) * 4;
    (p.len() >= ihl + 14 && p[ihl + 13] & 0x12 == 0x02).then(|| u16::from_be_bytes([p[ihl + 2], p[ihl + 3]]))
}

/// A client's credit at `min_rate` when it starts to hold the edge up: `slow_ms` of it (in
/// thousandths of a byte).
fn credit_of(cfg: &Config) -> i64 {
    (cfg.slow_ms.saturating_mul(cfg.min_rate as u64)).min(i64::MAX as u64) as i64
}

/// `n` more bytes for app `host` stay within `max` (0: no bound).
fn app_fits(apps: &[(String, usize)], host: &str, n: usize, max: usize) -> bool {
    max == 0 || apps.iter().find(|a| a.0 == host).map_or(0, |a| a.1) + n <= max
}

fn app_take(apps: &mut Vec<(String, usize)>, host: &str, n: usize) {
    match apps.iter_mut().find(|a| a.0 == host) {
        Some(a) => a.1 += n,
        None => apps.push((String::from(host), n)),
    }
}

fn now_of(us: u64) -> Instant {
    Instant::from_micros(us as i64)
}

impl Edge {
    pub fn new(cfg: Config, server: Arc<ServerConfig>, now_us: u64) -> Self {
        let mut dev = Queues::new(512);
        dev.ip_id = cfg.seed as u16 ^ (cfg.seed >> 16) as u16;
        let mut ic = IfConfig::new(HardwareAddress::Ip);
        ic.random_seed = cfg.seed;
        let mut iface = Interface::new(ic, &mut dev, now_of(now_us));
        let [a, b, c, d] = cfg.ip;
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), cfg.prefix));
        });
        let [a, b, c, d] = cfg.gw;
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(a, b, c, d));
        let mut sockets = SocketSet::new(Vec::with_capacity(cfg.sockets));
        let mut slots = Vec::with_capacity(cfg.sockets);
        for _ in 0..cfg.sockets {
            let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; cfg.rx_buf]), tcp::SocketBuffer::new(vec![0; cfg.tx_buf]));
            s.set_nagle_enabled(false);
            s.set_timeout(Some(Duration::from_secs(20)));
            // The timeout counts from the peer's last packet, and a client that has sent its whole
            // request is quiet while the app works (up to `answer_ms`, 30 s): keep-alives make it
            // answer, so a live client keeps its connection and a dead one still goes in 20 s.
            s.set_keep_alive(Some(Duration::from_secs(KEEP_ALIVE_S)));
            if cfg.win_bufs > 0 {
                // the window scale for the large buffer it may get
                s.set_recv_capacity_max(cfg.win_buf);
            }
            slots.push(Slot {
                h: sockets.add(s),
                epoch: 0,
                tls: None,
                counted_handshake: false,
                waiting: false,
                wait_since_ms: 0,
                keep_alive: false,
                head_req: false,
                closing: false,
                last_ms: 0,
                requests: 0,
                fin_sent: false,
                want: 0,
                ch: None,
                reserved: 0,
                check: 0,
                cleared: false,
                expect: false,
                head_ms: 0,
                order: 0,
                park: 0,
                park_since: 0,
                room: false,
                small: None,
                tx_small: None,
                stream_left: 0,
                no_body: false,
                open: false,
                open_chunked: false,
                http10: false,
                tx_sent: 0,
                tx_mark: (0, 0),
                tx_yield: false,
                tx_passed: false,
                syn_seen: 0,
                head: None,
                scan: 0,
                accept_ms: 0,
                got_head: false,
                head_from: 0,
                credit: 0,
                seen_ms: 0,
                taken: 0,
            });
        }
        let pool = (0..cfg.win_bufs).map(|_| tcp::SocketBuffer::new(vec![0; cfg.win_buf])).collect();
        let send_pool = (0..cfg.send_bufs).map(|_| tcp::SocketBuffer::new(vec![0; cfg.win_buf])).collect();
        let mut plain = Vec::new();
        if cfg.http_port != 0 {
            for _ in 0..cfg.http_sockets {
                let s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 2048]), tcp::SocketBuffer::new(vec![0; 2048]));
                plain.push(Plain { h: sockets.add(s), open: false, head: Vec::new(), out: Vec::new(), answered: false, fin_sent: false, since_ms: 0 });
            }
        }
        let mut e = Edge { cfg, plain, iface, sockets, slots, server, dev, requests: Vec::new(), now_ms: now_us / 1000, now_us, stats: Stats::default(), held: 0, checks: Vec::new(), next_check: 0, pool, send_pool, next_order: 0 };
        e.top_up();
        e
    }

    /// Serve new connections with `server` (a new certificate); connections already open keep the
    /// configuration their handshake used.
    pub fn set_server(&mut self, server: Arc<ServerConfig>) {
        self.server = server;
    }

    /// Keeps `listeners` sockets in LISTEN: closed ones first, then the oldest in TIME-WAIT.
    fn top_up(&mut self) {
        let mut listening = 0usize;
        for sl in &self.slots {
            let s = self.sockets.get::<tcp::Socket>(sl.h);
            if matches!(s.state(), State::Listen | State::SynReceived) {
                listening += 1;
            }
        }
        for pass in 0..2 {
            for sl in &self.slots {
                if listening >= self.cfg.listeners {
                    break;
                }
                let s = self.sockets.get_mut::<tcp::Socket>(sl.h);
                if pass == 1 && s.state() == State::TimeWait {
                    s.abort();
                    self.stats.recycled += 1;
                }
                if s.state() == State::Closed && sl.tls.is_none() && s.listen(self.cfg.port).is_ok() {
                    listening += 1;
                }
            }
        }
        self.stats.listening = listening as u32;
        let mut plain_listening = 0usize;
        for pl in &self.plain {
            if matches!(self.sockets.get::<tcp::Socket>(pl.h).state(), State::Listen | State::SynReceived) {
                plain_listening += 1;
            }
        }
        for pass in 0..2 {
            for pl in &self.plain {
                if plain_listening >= self.cfg.http_listeners {
                    break;
                }
                let s = self.sockets.get_mut::<tcp::Socket>(pl.h);
                if pass == 1 && s.state() == State::TimeWait {
                    s.abort();
                }
                if s.state() == State::Closed && !pl.open && s.listen(self.cfg.http_port).is_ok() {
                    plain_listening += 1;
                }
            }
        }
    }

    /// As many new connections as there are free listeners; the SYNs beyond that are dropped
    /// unanswered, so the client tries again in a second instead of getting a reset. On the TLS
    /// port, when no listener is free a new SYN pushes out the oldest half-open connection (its
    /// address got no further than a SYN; a client finishes in one round trip) — unless the new
    /// SYN's address has `ip_half_open` half-open already; an address with `ip_conns`
    /// connections gets none more.
    fn admit_syns(&mut self) {
        let ms = self.now_ms;
        let (port, http_port) = (self.cfg.port, self.cfg.http_port);
        let (ip_conns, ip_half) = (self.cfg.ip_conns, self.cfg.ip_half_open);
        // per address on the TLS port: (address, connections, half-open); the half-open sockets,
        // oldest first (one not seen yet by a round is the newest)
        let mut per_ip: Vec<([u8; 4], usize, usize)> = Vec::new();
        let mut half: Vec<(u64, usize)> = Vec::new();
        let mut free = 0usize;
        for (i, sl) in self.slots.iter().enumerate() {
            let s = self.sockets.get::<tcp::Socket>(sl.h);
            match s.state() {
                State::Listen => free += 1,
                State::Closed | State::TimeWait => {}
                st => {
                    let Some(ep) = s.remote_endpoint() else { continue };
                    let IpAddress::Ipv4(a) = ep.addr;
                    let a = a.octets();
                    let k = match per_ip.iter().position(|e| e.0 == a) {
                        Some(k) => k,
                        None => {
                            per_ip.push((a, 0, 0));
                            per_ip.len() - 1
                        }
                    };
                    per_ip[k].1 += 1;
                    if st == State::SynReceived {
                        per_ip[k].2 += 1;
                        half.push((if sl.syn_seen == 0 { u64::MAX } else { sl.syn_seen }, i));
                    }
                }
            }
        }
        half.sort_unstable();
        let mut oldest = half.into_iter().filter(|&(seen, _)| seen <= ms).map(|(_, i)| i);
        let mut evict: Vec<usize> = Vec::new();
        let mut free_plain = self.plain.iter().filter(|pl| self.sockets.get::<tcp::Socket>(pl.h).state() == State::Listen).count();
        // per address on the plain port: (address, connections)
        let mut plain_ip: Vec<([u8; 4], usize)> = Vec::new();
        for pl in &self.plain {
            let s = self.sockets.get::<tcp::Socket>(pl.h);
            if matches!(s.state(), State::Listen | State::Closed | State::TimeWait) {
                continue;
            }
            if let Some(IpEndpoint { addr: IpAddress::Ipv4(a), .. }) = s.remote_endpoint() {
                match plain_ip.iter_mut().find(|e| e.0 == a.octets()) {
                    Some(e) => e.1 += 1,
                    None => plain_ip.push((a.octets(), 1)),
                }
            }
        }
        let ip_plain = self.cfg.ip_plain;
        let (mut dropped, mut dropped_plain, mut refused) = (0u64, 0u64, 0u64);
        self.dev.rx.retain(|p| {
            match syn_port(p) {
                None => return true,
                Some(d) if d == http_port && http_port != 0 => {
                    let a = [p[12], p[13], p[14], p[15]];
                    let k = match plain_ip.iter().position(|e| e.0 == a) {
                        Some(k) => k,
                        None => {
                            plain_ip.push((a, 0));
                            plain_ip.len() - 1
                        }
                    };
                    if ip_plain > 0 && plain_ip[k].1 >= ip_plain {
                        refused += 1;
                        return false;
                    }
                    if free_plain > 0 {
                        free_plain -= 1;
                        plain_ip[k].1 += 1;
                        return true;
                    }
                    dropped_plain += 1;
                    return false;
                }
                Some(d) if d == port => {}
                Some(_) => return true, // smoltcp resets it: nobody listens there
            }
            let a = [p[12], p[13], p[14], p[15]];
            let k = match per_ip.iter().position(|e| e.0 == a) {
                Some(k) => k,
                None => {
                    per_ip.push((a, 0, 0));
                    per_ip.len() - 1
                }
            };
            let e = &mut per_ip[k];
            if ip_conns > 0 && e.1 >= ip_conns {
                refused += 1;
                return false;
            }
            if free > 0 {
                free -= 1;
            } else if ip_half > 0 && e.2 >= ip_half {
                refused += 1;
                return false;
            } else if let Some(i) = oldest.next() {
                evict.push(i);
            } else {
                dropped += 1;
                return false;
            }
            e.1 += 1;
            e.2 += 1;
            true
        });
        for i in evict {
            // silently: the address that sent its SYN gets no reset (it may not be the sender's)
            let s = self.sockets.get_mut::<tcp::Socket>(self.slots[i].h);
            s.abort();
            let _ = s.listen(port);
            self.slots[i].syn_seen = 0;
            self.stats.syn_evicted += 1;
        }
        self.stats.syn_dropped += dropped;
        self.stats.http_syn_dropped += dropped_plain;
        self.stats.ip_refused += refused;
    }

    /// The plain HTTP port: read a request head, answer it with the HTTPS address, close.
    fn poll_plain(&mut self, ms: u64) {
        for pl in self.plain.iter_mut() {
            let s = self.sockets.get_mut::<tcp::Socket>(pl.h);
            match s.state() {
                State::Listen | State::SynReceived => continue,
                State::Closed | State::TimeWait => {
                    pl.open = false;
                    continue;
                }
                _ => {}
            }
            if !pl.open {
                if s.state() != State::Established {
                    s.abort();
                    continue;
                }
                *pl = Plain { h: pl.h, open: true, head: Vec::new(), out: Vec::new(), answered: false, fin_sent: false, since_ms: ms };
                self.stats.http_accepted += 1;
            }
            while !pl.answered && s.can_recv() && pl.head.len() < http::HEAD_MAX {
                let mut b = [0u8; 1024];
                let room = (http::HEAD_MAX - pl.head.len()).min(b.len());
                match s.recv_slice(&mut b[..room]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => pl.head.extend_from_slice(&b[..n]),
                }
            }
            if !pl.answered {
                // only the head counts here: a body (of any length, chunked or not) is not read
                let a = match http::parse_head(&pl.head) {
                    Parse::Need => None,
                    Parse::Ok(h) => {
                        self.stats.http_redirects += 1;
                        Some(http::to_https(&h))
                    }
                    Parse::Bad(st) => {
                        self.stats.http_bad += 1;
                        Some(http::response(st, "text/plain", http::reason(st).as_bytes(), false))
                    }
                };
                if let Some(a) = a {
                    pl.out = a;
                    pl.answered = true;
                    pl.head = Vec::new();
                }
            }
            while !pl.out.is_empty() && s.can_send() {
                match s.send_slice(&pl.out) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        pl.out.drain(..n);
                    }
                }
            }
            if pl.answered && pl.out.is_empty() && !pl.fin_sent {
                s.close();
                pl.fin_sent = true;
                pl.since_ms = ms;
            }
            let limit = if pl.fin_sent { FIN_MS } else { self.cfg.handshake_ms };
            if ms.saturating_sub(pl.since_ms) > limit {
                if !pl.fin_sent {
                    self.stats.http_timeouts += 1;
                }
                s.abort();
                pl.open = false;
            }
        }
    }

    /// One round: packets in, TLS and HTTP on every open connection, packets out.
    pub fn poll(&mut self, now_us: u64) {
        let now = now_of(now_us);
        let ms = now_us / 1000;
        self.now_ms = ms;
        self.now_us = now_us;
        self.admit_syns();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        self.send_windows(ms);
        let tx_buf = self.cfg.tx_buf;
        let mut active = 0u32;
        // the room of `big_max` taken, as of now; bodies admitted this round add to it
        let mut taken = self.reading() + self.held + self.out_backlog();
        // requests waiting for room get it first, in the order they came; while one still waits,
        // a new one waits behind it
        // (one held up by its app's share does not hold up the others')
        let mut apps = self.app_rooms();
        let app_max = self.cfg.big_app_max;
        let mut parked: Vec<(u64, usize)> = self.slots.iter().enumerate().filter(|(_, sl)| sl.park > 0 && sl.tls.is_some() && !sl.closing).map(|(i, sl)| (sl.order, i)).collect();
        parked.sort_unstable();
        let mut queued = false;
        for (_, i) in parked {
            let sl = &mut self.slots[i];
            let Some(host) = sl.head.as_ref().map(|h| h.host.as_str()) else { continue };
            if !app_fits(&apps, host, sl.park, app_max) {
                continue;
            }
            if !queued && taken + sl.park <= self.cfg.big_max {
                taken += sl.park;
                app_take(&mut apps, host, sl.park);
                sl.room = true;
            } else {
                queued = true;
            }
        }
        for (i, sl) in self.slots.iter_mut().enumerate() {
            let s = self.sockets.get_mut::<tcp::Socket>(sl.h);
            match s.state() {
                State::Listen => {
                    sl.syn_seen = 0;
                    continue;
                }
                State::SynReceived => {
                    // half-open: no ACK in `syn_ms` — the socket listens again, silently
                    if sl.syn_seen == 0 {
                        sl.syn_seen = ms.max(1);
                    } else if ms.saturating_sub(sl.syn_seen) > self.cfg.syn_ms {
                        s.abort();
                        let _ = s.listen(self.cfg.port);
                        sl.syn_seen = 0;
                        self.stats.syn_expired += 1;
                    }
                    continue;
                }
                State::Closed | State::TimeWait => {
                    sl.syn_seen = 0;
                    sl.ch = None;
                    if sl.tls.take().is_some() {
                        sl.waiting = false;
                        (sl.stream_left, sl.open) = (0, false);
                        self.stats.closed += 1;
                    }
                    continue;
                }
                _ => {}
            }
            if sl.tls.is_none() {
                if s.state() != State::Established {
                    s.abort();
                    continue;
                }
                sl.syn_seen = 0;
                match UnbufferedServerConnection::new(self.server.clone()) {
                    Ok(c) => {
                        sl.tls = Some(Session::new(c));
                        sl.epoch = sl.epoch.wrapping_add(1);
                        sl.counted_handshake = false;
                        sl.waiting = false;
                        sl.closing = false;
                        sl.keep_alive = false;
                        sl.requests = 0;
                        sl.fin_sent = false;
                        sl.want = 0;
                        sl.ch = None;
                        sl.reserved = 0;
                        sl.check = 0;
                        (sl.stream_left, sl.open) = (0, false);
                        (sl.cleared, sl.expect, sl.park, sl.room) = (false, false, 0, false);
                        (sl.tx_sent, sl.tx_mark, sl.tx_yield, sl.tx_passed) = (0, (ms, 0), false, false);
                        (sl.head, sl.scan, sl.accept_ms, sl.got_head, sl.head_from) = (None, 0, ms, false, 0);
                        (sl.credit, sl.seen_ms, sl.taken) = (credit_of(&self.cfg), ms, 0);
                        sl.last_ms = ms;
                        self.stats.accepted += 1;
                    }
                    Err(_) => {
                        s.abort();
                        continue;
                    }
                }
            }
            active += 1;
            let t = sl.tls.as_mut().unwrap();
            // TLS bytes in, as long as TCP has them and the request is not over its bounds: the
            // header block until the head is in, then the request it names; while the request
            // waits for its answer (or the connection is closing) no more than a header block —
            // the rest waits in TCP. A chunked body is read as it comes in (what is left of the TLS
            // input is its framing and a record's worth at most), until it is whole or has no room
            let reading_chunked = sl.want == CHUNKED && !sl.waiting && !sl.closing && !(sl.stream_left > 0 || sl.open);
            let cap = if sl.waiting || sl.closing || (sl.stream_left > 0 || sl.open) || sl.want == 0 {
                http::HEAD_MAX
            } else if reading_chunked {
                if sl.ch.as_ref().is_some_and(|c| c.at == Chunk::Need) { usize::MAX } else { 0 }
            } else {
                sl.want
            };
            let mut fail = false;
            let mut got = 0u64;
            loop {
                if !s.can_recv() || t.plain_in.len() >= cap {
                    break;
                }
                let room = t.room();
                if room.is_empty() {
                    break;
                }
                match s.recv_slice(room) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        t.filled(n);
                        sl.last_ms = ms;
                        got += n as u64;
                    }
                }
                if t.pump().is_err() {
                    fail = true;
                    break;
                }
                if reading_chunked {
                    if let Some(c) = sl.ch.as_mut() {
                        c.take(&mut t.plain_in, BODY_FREE.max(sl.reserved));
                        if c.at != Chunk::Need {
                            break;
                        }
                    }
                }
            }
            if fail {
                self.stats.tls_fail += 1;
                s.abort();
                sl.tls = None;
                sl.ch = None;
                sl.waiting = false;
                continue;
            }
            if t.handshaken && !sl.counted_handshake {
                sl.counted_handshake = true;
                self.stats.handshakes += 1;
            }
            // a whole request: out to whoever answers it (not while an answer is still coming)
            if !sl.waiting && !sl.closing && !(sl.stream_left > 0 || sl.open) {
                if sl.head.is_none() {
                    if t.plain_in.is_empty() {
                        sl.head_from = 0;
                    } else if sl.head_from == 0 {
                        sl.head_from = ms.max(1);
                    }
                    // only what came since the last look is searched for the end of the head
                    match http::parse_from(&t.plain_in, &mut sl.scan) {
                        Parse::Need => {}
                        Parse::Bad(st) => {
                            self.stats.bad_http += 1;
                            t.plain_in = Vec::new();
                            (sl.want, sl.reserved, sl.check, sl.park, sl.expect, sl.scan, sl.head_from) = (0, 0, 0, 0, false, 0, 0);
                            t.send_plain(http::bad_response(st), Vec::new());
                            t.close_after = true;
                            sl.closing = true;
                        }
                        Parse::Ok(h) => {
                            // a new head: its place in line; a large body still to read is asked
                            // about now, not after the upload — and gets its room once
                            // the answer comes (or `check_ms` goes by without one)
                            let total = h.head_len + h.body_len;
                            self.next_order += 1;
                            (sl.order, sl.head_ms, sl.cleared, sl.got_head, sl.head_from) = (self.next_order, ms, true, true, 0);
                            // (a chunked body: none of it came with the head)
                            sl.expect = h.expect_continue && if h.chunked { t.plain_in.len() == h.head_len } else { t.plain_in.len() < total };
                            if h.body_len > BODY_FREE && t.plain_in.len() < total && self.checks.len() < self.cfg.sockets {
                                self.next_check += 1;
                                sl.check = self.next_check;
                                sl.cleared = false;
                                self.checks.push(Check { id: sl.check, host: h.host.clone(), path: h.path.clone(), body_len: h.body_len, chunked: false });
                            }
                            sl.head = Some(h);
                        }
                    }
                }
                let mut whole: Option<Vec<u8>> = None;
                if sl.head.as_ref().is_some_and(|h| h.chunked) {
                    if sl.want == 0 {
                        // let in at once: its first BODY_FREE takes no room; it is read from what
                        // follows its head
                        let head_len = sl.head.as_ref().map_or(0, |h| h.head_len);
                        t.plain_in.drain(..head_len);
                        let mut c = ChunkIn::new();
                        c.take(&mut t.plain_in, BODY_FREE);
                        (sl.want, sl.park, sl.room, sl.ch) = (CHUNKED, 0, false, Some(c));
                    }
                    let (host, path) = sl.head.as_ref().map_or(("", ""), |h| (h.host.as_str(), h.path.as_str()));
                    if let Some(c) = sl.ch.as_mut().filter(|c| c.held()) {
                        // more room before more of it is read. The first time past BODY_FREE its
                        // head is asked about (the length so far and what its chunk names: a
                        // plan's bound under that refuses it now); room only once it passed
                        if !c.asked {
                            c.asked = true;
                            if self.checks.len() < self.cfg.sockets {
                                self.next_check += 1;
                                (sl.check, sl.cleared, sl.head_ms) = (self.next_check, false, ms);
                                self.checks.push(Check { id: sl.check, host: String::from(host), path: String::from(path), body_len: c.dec.got() + c.dec.left(), chunked: true });
                            }
                        }
                        if !sl.cleared && ms.saturating_sub(sl.head_ms) >= self.cfg.check_ms {
                            sl.cleared = true;
                        }
                        // twice the room it has, or what its chunk names; the body's bound at most
                        let has = BODY_FREE.max(sl.reserved);
                        let need = http::BODY_MAX.min((2 * has).max(c.dec.got() + c.dec.left())).saturating_sub(sl.reserved);
                        let (fits, app_ok) = (taken + need <= self.cfg.big_max, app_fits(&apps, host, need, app_max));
                        let grant = if sl.room {
                            Some(sl.park)
                        } else if !sl.cleared {
                            None
                        } else if sl.park == 0 && !queued && fits && app_ok {
                            taken += need;
                            app_take(&mut apps, host, need);
                            Some(need)
                        } else {
                            None
                        };
                        if let Some(n) = grant {
                            sl.reserved += n;
                            (sl.park, sl.room) = (0, false);
                            c.body.reserve_exact(sl.reserved - c.body.len());
                            c.take(&mut t.plain_in, sl.reserved);
                        } else if !sl.cleared {
                            // the word on its head has not come: nothing more taken, nor read
                        } else if sl.park == 0 && need <= self.cfg.big_max {
                            // no room now: it waits for it, the rest unread (TCP holds the client
                            // back), in line as a body by Content-Length
                            (sl.park, sl.park_since) = (need, ms);
                            if !fits || queued {
                                queued = true;
                            } else {
                                self.stats.app_parked += 1;
                            }
                            self.stats.parked += 1;
                        } else if sl.park == 0 || ms.saturating_sub(sl.park_since) > self.cfg.park_ms {
                            self.stats.body_busy += 1;
                            t.plain_in = Vec::new();
                            (sl.want, sl.reserved, sl.check, sl.park, sl.expect, sl.scan) = (0, 0, 0, 0, false, 0);
                            (sl.head, sl.ch) = (None, None);
                            let (st, mut hd, b) = crate::cells::platform(503, "unavailable");
                            hd.push((String::from("Retry-After"), String::from("1")));
                            t.send_plain(http::response_with(st, &hd, &b, false, false), Vec::new());
                            t.close_after = true;
                            sl.closing = true;
                        }
                    }
                    match sl.ch.as_ref().map(|c| c.at) {
                        Some(Chunk::Done) => {
                            // what came after it stays (the next request's), in a buffer its size
                            t.plain_in.shrink_to_fit();
                            whole = sl.ch.take().map(|c| c.body);
                        }
                        Some(Chunk::Bad(st)) => {
                            // a crooked chunk (400), over the bound (413, JSON `too_large` as the
                            // gateway's), trailers too long (431): the rest is not read
                            self.stats.bad_http += 1;
                            t.plain_in = Vec::new();
                            (sl.want, sl.reserved, sl.check, sl.park, sl.expect, sl.scan, sl.head_from) = (0, 0, 0, 0, false, 0, 0);
                            (sl.head, sl.ch) = (None, None);
                            t.send_plain(http::bad_response(st), Vec::new());
                            t.close_after = true;
                            sl.closing = true;
                        }
                        _ => {}
                    }
                } else if let Some(h) = sl.head.as_ref() {
                    let (total, head_len) = (h.head_len + h.body_len, h.head_len);
                    let big = h.body_len > BODY_FREE;
                    if sl.want == 0 {
                        if !sl.cleared && ms.saturating_sub(sl.head_ms) >= self.cfg.check_ms {
                            sl.cleared = true;
                        }
                        // room for the body before a byte more of it is read; a large body's
                        // only once its head passed — one refused by its head never holds any
                        let (fits, app_ok) = (taken + h.body_len <= self.cfg.big_max, app_fits(&apps, &h.host, h.body_len, app_max));
                        let admit = if !big || sl.room {
                            true
                        } else if !sl.cleared {
                            false
                        } else if sl.park == 0 && !queued && fits && app_ok {
                            taken += h.body_len;
                            app_take(&mut apps, &h.host, h.body_len);
                            true
                        } else {
                            false
                        };
                        if admit {
                            if big {
                                sl.reserved = h.body_len;
                            }
                            (sl.want, sl.park, sl.room) = (total, 0, false);
                            // one buffer of the request's size and what one more pump may add
                            // past it (the last TLS record may carry the start of the next
                            // request): never one grown by doubling (a 10 MiB body in 20 MiB)
                            t.plain_in.reserve_exact((total + IN_BUF).saturating_sub(t.plain_in.len()));
                        } else if !sl.cleared {
                            // the word on its head has not come: nothing taken, the body unread
                        } else if sl.park == 0 && h.body_len <= self.cfg.big_max {
                            // no room now: the request waits for it, its body unread — TCP
                            // holds the client back (and one with `Expect` gets no 100 yet); held
                            // up by the edge's room, the ones after it wait behind it, by its
                            // app's share, only its own app's
                            (sl.park, sl.park_since) = (h.body_len, ms);
                            if !fits || queued {
                                queued = true;
                            } else {
                                self.stats.app_parked += 1;
                            }
                            self.stats.parked += 1;
                        } else if sl.park == 0 || ms.saturating_sub(sl.park_since) > self.cfg.park_ms {
                            self.stats.body_busy += 1;
                            t.plain_in = Vec::new();
                            (sl.park, sl.expect, sl.scan) = (0, false, 0);
                            sl.head = None;
                            let (st, mut hd, b) = crate::cells::platform(503, "unavailable");
                            hd.push((String::from("Retry-After"), String::from("1")));
                            t.send_plain(http::response_with(st, &hd, &b, false, false), Vec::new());
                            t.close_after = true;
                            sl.closing = true;
                        }
                    }
                    if !sl.closing && sl.want > 0 && t.plain_in.len() >= total {
                        // the body keeps the request's buffer; what came after it stays
                        let rest = t.plain_in.split_off(total);
                        let mut body = core::mem::replace(&mut t.plain_in, rest);
                        body.drain(..head_len);
                        whole = Some(body);
                    }
                }
                if let Some(mut body) = whole {
                    let h = sl.head.take().unwrap();
                    // the head's bytes and the slack past the body go back to the heap: the
                    // body is held (and counted, `reading`) at its own size
                    body.shrink_to_fit();
                    self.stats.chunked += h.chunked as u64;
                    (sl.want, sl.reserved, sl.check, sl.expect, sl.scan, sl.ch) = (0, 0, 0, false, 0, None);
                    sl.waiting = true;
                    sl.wait_since_ms = ms;
                    sl.keep_alive = h.keep_alive && sl.requests + 1 < self.cfg.max_requests;
                    sl.head_req = h.method == "HEAD";
                    sl.http10 = h.http10;
                    let peer = match s.remote_endpoint() {
                        Some(ep) => match ep.addr {
                            IpAddress::Ipv4(a) => (a.octets(), ep.port),
                        },
                        None => ([0; 4], 0),
                    };
                    self.stats.requests += 1;
                    self.requests.push(Request { conn: ConnRef { slot: i as u32, epoch: sl.epoch }, head: h, body, peer, at_us: self.now_us });
                }
            }
            // a body being read: its head passed, or no word on it came in time — `100 Continue`
            // to a client that waits for it (the large window follows, Edge::windows)
            if sl.want > 0 && !sl.waiting && !sl.closing && sl.cleared && sl.expect {
                sl.expect = false;
                if t.plain_in.len() < sl.want {
                    t.send_plain(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(), Vec::new());
                    self.stats.continues += 1;
                }
            }
            if sl.waiting && ms.saturating_sub(sl.wait_since_ms) > self.cfg.answer_ms {
                t.send_plain(http::response(504, "text/plain", b"the app did not answer", false), Vec::new());
                t.close_after = true;
                sl.closing = true;
                sl.waiting = false;
                self.stats.timeouts += 1;
            }
            if t.pump().is_err() {
                self.stats.tls_fail += 1;
                s.abort();
                sl.tls = None;
                sl.ch = None;
                sl.waiting = false;
                continue;
            }
            // TLS bytes out, as much as TCP takes: encrypted a little ahead of TCP at a time
            // (tls::OUT_HIGH), so a large answer is held once
            let mut fail = false;
            for _ in 0..64 {
                while !t.out.is_empty() && s.can_send() {
                    // giving its large send buffer back: no more in the socket than its own takes
                    let n = if sl.tx_yield { tx_buf.saturating_sub(s.send_queue()).min(t.out.len()) } else { t.out.len() };
                    if n == 0 {
                        break;
                    }
                    match s.send_slice(&t.out[..n]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            t.out.drain(..n);
                            sl.tx_sent += n as u64;
                            // an answer on its way is not idleness: a large one to a slow
                            // client may take longer than `idle_ms`
                            sl.last_ms = ms;
                        }
                    }
                }
                if !t.out.is_empty() || t.plain_len() == 0 || !s.can_send() || (sl.tx_yield && s.send_queue() >= tx_buf) {
                    break;
                }
                if t.pump().is_err() {
                    fail = true;
                    break;
                }
            }
            if fail {
                self.stats.tls_fail += 1;
                s.abort();
                sl.tls = None;
                sl.ch = None;
                sl.waiting = false;
                continue;
            }
            let drained = t.out.is_empty() && t.plain_len() == 0;
            if drained && !sl.fin_sent && (t.close_sent || ((t.peer_closed || !s.may_recv()) && !sl.waiting && !(sl.stream_left > 0 || sl.open))) {
                s.close();
                sl.fin_sent = true;
                sl.last_ms = ms;
            }
            // `min_rate`: while the client is what holds the connection up — a body the edge has
            // room for and reads, or TLS bytes in its socket it has not taken — it must keep up
            // the rate on average; it banks what it is faster, up to `slow_ms`
            let queued_tx = s.send_queue();
            let took = sl.tx_sent.saturating_sub(queued_tx as u64);
            let progress = took.saturating_sub(sl.taken);
            sl.taken = took;
            if progress > 0 {
                // its client takes the answer: not idle, even with all of it in the socket already
                sl.last_ms = ms;
            }
            // (a chunked body held for room or for the word on its head is not the client's doing)
            let body_due = sl.want > 0 && !sl.waiting && !sl.closing && t.plain_in.len() < sl.want && !sl.ch.as_ref().is_some_and(|c| c.held());
            let mut slow = false;
            let full = credit_of(&self.cfg);
            if self.cfg.min_rate > 0 && (body_due || queued_tx > 0) {
                // (in thousandths of a byte: what `dt` ms at `min_rate` asks, what came)
                let due = ms.saturating_sub(sl.seen_ms).saturating_mul(self.cfg.min_rate as u64);
                let came = (progress + if body_due { got } else { 0 }).saturating_mul(1000);
                sl.credit = sl.credit.saturating_sub(due.min(i64::MAX as u64) as i64).saturating_add(came.min(i64::MAX as u64) as i64).min(full);
                slow = sl.credit < 0;
            } else {
                sl.credit = full;
            }
            sl.seen_ms = ms;
            // too long: the TLS handshake and the first head (from the connection's start), a
            // later head (from its first byte), quiet between requests, or in the middle of an
            // answer its client takes nothing of (a window kept shut holds the answer and its send
            // buffer), or whose rest does not come; or slower than `min_rate`
            let late = if sl.waiting {
                false
            } else if sl.fin_sent {
                ms.saturating_sub(sl.last_ms) > FIN_MS
            } else if !sl.got_head {
                ms.saturating_sub(sl.accept_ms) > self.cfg.handshake_ms
            } else if sl.head_from != 0 && sl.head.is_none() {
                ms.saturating_sub(sl.head_from) > self.cfg.head_ms
            } else if sl.open && drained && queued_tx == 0 {
                // a stream whose source has said nothing new, all of it taken by its client: not
                // the client's idleness — the source's own time ends it (the edge's bound is past it)
                ms.saturating_sub(sl.last_ms) > self.cfg.open_quiet_ms
            } else {
                ms.saturating_sub(sl.last_ms) > self.cfg.idle_ms
            };
            if late || slow {
                self.stats.timeouts += 1;
                if slow {
                    self.stats.slow += 1;
                }
                if !drained || sl.answering() {
                    self.stats.stalled += 1;
                }
                s.abort();
                sl.tls = None;
                sl.ch = None;
                (sl.stream_left, sl.open) = (0, false);
            }
        }
        self.stats.active = active;
        self.windows(ms);
        self.poll_plain(ms);
        self.top_up();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    /// Bytes the answers not yet written to their clients hold (plaintext waiting for TLS; a
    /// body in full until the last of it is encrypted — `tls::Session::answer_held`).
    pub fn out_backlog(&self) -> usize {
        self.slots.iter().filter_map(|sl| sl.tls.as_ref()).map(|t| t.answer_held()).sum()
    }

    /// Room of `big_max` held by bodies being read from clients, and by the large bodies of
    /// requests read but not yet taken ([`Edge::take_requests`]).
    pub fn reading(&self) -> usize {
        let open = self.slots.iter().filter(|sl| sl.tls.is_some()).map(|sl| sl.reserved).sum::<usize>();
        open + self.requests.iter().filter(|r| r.body.len() > BODY_FREE).map(|r| r.body.capacity()).sum::<usize>()
    }

    /// Room of `big_max` the bodies being read hold, per app (`Host`).
    fn app_rooms(&self) -> Vec<(String, usize)> {
        let mut apps: Vec<(String, usize)> = Vec::new();
        for sl in self.slots.iter().filter(|sl| sl.tls.is_some() && sl.reserved > 0) {
            if let Some(h) = sl.head.as_ref() {
                app_take(&mut apps, &h.host, sl.reserved);
            }
        }
        apps
    }

    /// Plaintext the edge holds for its connections, whatever it is: requests being read, answers
    /// not yet written (for tests: what is left once every client has gone).
    pub fn buffered(&self) -> usize {
        let chunked: usize = self.slots.iter().filter(|sl| sl.tls.is_some()).filter_map(|sl| sl.ch.as_ref()).map(|c| c.body.len()).sum();
        chunked + self.slots.iter().filter_map(|sl| sl.tls.as_ref()).map(|t| t.plain_held()).sum::<usize>()
    }

    pub fn take_requests(&mut self) -> Vec<Request> {
        core::mem::take(&mut self.requests)
    }

    /// The requests whose head came in with a large body still to read, since the last call.
    pub fn take_checks(&mut self) -> Vec<Check> {
        core::mem::take(&mut self.checks)
    }

    /// Nothing refuses the request of check `id` by its head: its body is let in at full speed —
    /// `100 Continue` if the client waits for it, a large receive window. False if no request
    /// being read has that check.
    pub fn pass_check(&mut self, id: u64) -> bool {
        if id == 0 {
            return false;
        }
        match self.slots.iter_mut().find(|sl| sl.check == id && sl.tls.is_some()) {
            Some(sl) => {
                sl.cleared = true;
                true
            }
            None => false,
        }
    }

    /// Large receive buffers: (lent now, all).
    pub fn windows_lent(&self) -> (usize, usize) {
        (self.cfg.win_bufs - self.pool.len(), self.cfg.win_bufs)
    }

    /// The large receive buffers each round: back from connections no longer reading a large
    /// body, out to those that are (whose head passed) in the order their heads came; when there
    /// are none left, one whose client sent nothing for `win_idle_ms` passes its on.
    fn windows(&mut self, ms: u64) {
        if self.cfg.win_bufs == 0 {
            return;
        }
        // (a chunked body held for room has nothing to fill a large window with)
        let reading = |sl: &Slot| sl.tls.is_some() && sl.reserved > 0 && sl.want > 0 && !sl.waiting && !sl.closing && !sl.ch.as_ref().is_some_and(|c| c.held());
        for i in 0..self.slots.len() {
            if self.slots[i].small.is_some() && !reading(&self.slots[i]) {
                self.give_back(i);
            }
        }
        let rx_buf = self.cfg.rx_buf;
        let mut want: Vec<(u64, usize)> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, sl)| sl.small.is_none() && reading(sl) && sl.cleared && sl.tls.as_ref().is_some_and(|t| sl.want.saturating_sub(t.plain_in.len()) > rx_buf))
            .map(|(i, sl)| (sl.order, i))
            .collect();
        if want.is_empty() {
            return;
        }
        want.sort_unstable();
        if self.pool.len() < want.len() {
            let idle: Vec<usize> = (0..self.slots.len()).filter(|&i| self.slots[i].small.is_some() && ms.saturating_sub(self.slots[i].last_ms) > self.cfg.win_idle_ms).collect();
            for i in idle {
                if self.pool.len() >= want.len() {
                    break;
                }
                self.give_back(i);
            }
        }
        for (_, i) in want {
            let Some(big) = self.pool.pop() else { break };
            let sl = &mut self.slots[i];
            match self.sockets.get_mut::<tcp::Socket>(sl.h).replace_recv_buffer(big) {
                Ok(small) => {
                    sl.small = Some(small);
                    self.stats.windows += 1;
                }
                Err(big) => self.pool.push(big),
            }
        }
    }

    /// Slot `i`'s large buffer back to the pool, its own in its place — unless the socket holds
    /// more than its own takes (then it stays till a later round).
    fn give_back(&mut self, i: usize) {
        let sl = &mut self.slots[i];
        let Some(small) = sl.small.take() else { return };
        match self.sockets.get_mut::<tcp::Socket>(sl.h).replace_recv_buffer(small) {
            Ok(big) => self.pool.push(big),
            Err(small) => sl.small = Some(small),
        }
    }

    /// Large send buffers: (lent now, all).
    pub fn send_windows_lent(&self) -> (usize, usize) {
        (self.cfg.send_bufs - self.send_pool.len(), self.cfg.send_bufs)
    }

    /// The large send buffers each round: back from connections that have written their answer
    /// and whose socket holds no more than its own buffer takes; out to connections with more of
    /// an answer to write than their own buffer holds, in the order their requests came. No more
    /// left: the rest send through their own buffer until one comes back.
    fn send_windows(&mut self, ms: u64) {
        if self.cfg.send_bufs == 0 {
            return;
        }
        let small_cap = self.cfg.tx_buf;
        // what a connection has still to write past what its socket holds
        let rest = |sl: &Slot| sl.tls.as_ref().map_or(0, |t| t.plain_len() + t.out.len() + sl.stream_left);
        for i in 0..self.slots.len() {
            let sl = &mut self.slots[i];
            if sl.tx_small.is_none() || (rest(sl) > 0 && !sl.tx_yield) {
                continue;
            }
            // (more than its own buffer takes still in flight: a later round; a socket closed
            // or listening again holds nothing)
            let s = self.sockets.get_mut::<tcp::Socket>(sl.h);
            let small = sl.tx_small.take().unwrap();
            if sl.tx_yield {
                // what TCP has not sent yet comes back to wait for it in TLS's bytes, in front
                let mut back = Vec::new();
                match s.replace_send_buffer_unsent(small, |b| back.extend_from_slice(b)) {
                    Ok((big, n)) => {
                        self.send_pool.push(big);
                        sl.tx_sent -= n as u64;
                        if let Some(t) = sl.tls.as_mut() {
                            back.extend_from_slice(&t.out);
                            t.out = back;
                        }
                        (sl.tx_yield, sl.tx_passed) = (false, true);
                        self.stats.send_passed += 1;
                    }
                    Err(small) => sl.tx_small = Some(small),
                }
                continue;
            }
            match s.replace_send_buffer(small) {
                Ok(big) => self.send_pool.push(big),
                Err(small) => sl.tx_small = Some(small),
            }
        }
        // what each holder's client took since its mark: one that took less than `send_slow` in
        // `win_idle_ms` gains nothing from a large buffer its own would not carry as well
        let (every, slow_at) = (self.cfg.win_idle_ms.max(1), self.cfg.send_slow as u64);
        let mut slow: Vec<(u64, usize)> = Vec::new();
        for (i, sl) in self.slots.iter_mut().enumerate() {
            if sl.tx_small.is_none() || sl.tx_yield {
                continue;
            }
            let taken = sl.tx_sent - self.sockets.get::<tcp::Socket>(sl.h).send_queue() as u64;
            if ms.saturating_sub(sl.tx_mark.0) >= every {
                if taken - sl.tx_mark.1 < slow_at {
                    slow.push((sl.order, i));
                }
                sl.tx_mark = (ms, taken);
            }
        }
        let sockets = &self.sockets;
        let mut want: Vec<(bool, u64, usize)> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, sl)| sl.tx_small.is_none() && sl.tls.is_some() && sockets.get::<tcp::Socket>(sl.h).may_send())
            .filter(|(_, sl)| rest(sl) + sockets.get::<tcp::Socket>(sl.h).send_queue() > small_cap)
            .map(|(i, sl)| (sl.tx_passed, sl.order, i))
            .collect();
        want.sort_unstable();
        // none left for those waiting (that did not give one up themselves): slow holders give
        // theirs back, the oldest first — what their sockets have not sent then waits on the
        // heap, so only while `big_max` has room for it
        let yielding = self.slots.iter().filter(|sl| sl.tx_yield).count();
        let waiting = want.iter().filter(|w| !w.0).count();
        if waiting > self.send_pool.len() + yielding {
            slow.sort_unstable();
            let mut taken = self.reading() + self.held + self.out_backlog() + self.slots.iter().filter(|sl| sl.tx_yield).map(|sl| self.sockets.get::<tcp::Socket>(sl.h).send_queue()).sum::<usize>();
            for (_, i) in slow.into_iter().take(waiting - self.send_pool.len() - yielding) {
                let q = self.sockets.get::<tcp::Socket>(self.slots[i].h).send_queue();
                if taken + q > self.cfg.big_max {
                    break;
                }
                taken += q;
                self.slots[i].tx_yield = true;
            }
        }
        for (_, _, i) in want {
            let Some(big) = self.send_pool.pop() else { break };
            let sl = &mut self.slots[i];
            match self.sockets.get_mut::<tcp::Socket>(sl.h).replace_send_buffer(big) {
                Ok(small) => {
                    sl.tx_small = Some(small);
                    let taken = sl.tx_sent - self.sockets.get::<tcp::Socket>(sl.h).send_queue() as u64;
                    sl.tx_mark = (ms, taken);
                    self.stats.send_windows += 1;
                }
                Err(big) => self.send_pool.push(big),
            }
        }
    }

    /// The answer to the request of check `id` while its body is still being read (or waits for
    /// room): what was read of it is dropped, its room given back, the answer sent and the
    /// connection closed (the rest of the body is not read; a client that waits for `100 Continue`
    /// gets this instead). False if that request is no longer being read (it was read whole and
    /// went on — it gets its answer the usual way — or its connection is gone).
    pub fn refuse_early(&mut self, id: u64, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
        if id == 0 {
            return false;
        }
        let Some(sl) = self.slots.iter_mut().find(|sl| sl.check == id) else { return false };
        sl.check = 0;
        let Some(t) = sl.tls.as_mut() else { return false };
        if sl.waiting || sl.closing || sl.head.is_none() {
            return false;
        }
        t.plain_in = Vec::new();
        (sl.want, sl.reserved, sl.park, sl.expect, sl.scan, sl.head, sl.ch) = (0, 0, 0, false, 0, None, None);
        t.send_plain(http::response_with(status, headers, body, false, false), Vec::new());
        t.close_after = true;
        sl.closing = true;
        sl.last_ms = self.now_ms;
        self.stats.early_refused += 1;
        true
    }

    /// The answer to a request. False if its connection is gone (closed, timed out, reused).
    pub fn respond(&mut self, c: ConnRef, status: u16, content_type: &str, body: &[u8]) -> bool {
        self.respond_with(c, status, &[(String::from("content-type"), String::from(content_type))], body)
    }

    /// The answer to a request with the app's own header fields. The edge writes `content-length`
    /// and `connection` itself; hop-by-hop fields from the app and pairs that are not valid HTTP
    /// (a name that is not a token, a value with CR, LF, NUL or another control character) are
    /// dropped, not the answer (`http::response_with`). False if the connection is gone.
    pub fn respond_with(&mut self, c: ConnRef, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
        self.respond_owned(c, status, headers, body.to_vec())
    }

    /// [`Edge::respond_with`] with a body that is the caller's to give: it is sent from where it
    /// is (an answer of 10 MiB is not copied once more).
    pub fn respond_owned(&mut self, c: ConnRef, status: u16, headers: &[(String, String)], body: Vec<u8>) -> bool {
        let n = body.len();
        self.respond_start(c, status, headers, n, body)
    }

    /// The start of an answer whose body of `body_len` bytes comes in pieces (an answer from the
    /// manager in parts): the head and `first` go now, the rest by [`Edge::respond_more`]
    /// as it comes — the client gets it as it comes, and the connection takes no next request
    /// until all of it is written. `first` is all of the body: as [`Edge::respond_owned`]. False if
    /// the connection is gone, or `first` is longer than `body_len`.
    pub fn respond_start(&mut self, c: ConnRef, status: u16, headers: &[(String, String)], body_len: usize, first: Vec<u8>) -> bool {
        let sl = match self.slots.get_mut(c.slot as usize) {
            Some(sl) if sl.epoch == c.epoch && sl.waiting && first.len() <= body_len => sl,
            _ => return false,
        };
        let t = match sl.tls.as_mut() {
            Some(t) => t,
            None => return false,
        };
        let (head, with_body) = http::response_head(status, headers, body_len, sl.keep_alive, sl.head_req);
        sl.stream_left = body_len - first.len();
        sl.no_body = !with_body;
        t.send_plain(head, if with_body { first } else { Vec::new() });
        if !sl.keep_alive {
            // close_notify once all of it is out
            t.close_after = sl.stream_left == 0;
            sl.closing = true;
        }
        if sl.stream_left > 0 {
            self.stats.streamed += 1;
        }
        sl.waiting = false;
        sl.requests += 1;
        sl.last_ms = self.now_ms;
        self.stats.answered += 1;
        true
    }

    /// The start of an answer whose length is not known when it begins (a streamed
    /// answer): the head now — to HTTP/1.1 with `transfer-encoding: chunked` (no length), to
    /// HTTP/1.0 with none (the body ends with the connection) — and `first` as its first piece;
    /// the rest by [`Edge::respond_more`] as it comes, the end by [`Edge::respond_end`]. The
    /// connection takes no next request until then. `None`: the connection is gone. `Some(false)`:
    /// the answer has no body on the wire (HEAD, 204, 304) — it is complete as it is, nothing more
    /// is taken for it; `Some(true)`: its pieces are awaited.
    pub fn respond_open(&mut self, c: ConnRef, status: u16, headers: &[(String, String)], first: Vec<u8>) -> Option<bool> {
        let sl = match self.slots.get_mut(c.slot as usize) {
            Some(sl) if sl.epoch == c.epoch && sl.waiting => sl,
            _ => return None,
        };
        let t = sl.tls.as_mut()?;
        let (head, with_body) = http::response_head_open(status, headers, sl.keep_alive, sl.head_req, !sl.http10);
        sl.waiting = false;
        sl.requests += 1;
        sl.last_ms = self.now_ms;
        self.stats.answered += 1;
        if !with_body {
            t.send_plain(head, Vec::new());
            if !sl.keep_alive {
                t.close_after = true;
                sl.closing = true;
            }
            return Some(false);
        }
        // HTTP/1.0 (or a client that asked to close): the body's end is the connection's
        if sl.http10 {
            sl.keep_alive = false;
        }
        (sl.open, sl.open_chunked, sl.no_body, sl.stream_left) = (true, !sl.http10, false, 0);
        if !sl.keep_alive {
            sl.closing = true;
        }
        t.send_plain(head, Vec::new());
        Self::open_piece(t, sl.open_chunked, first);
        self.stats.opened += 1;
        Some(true)
    }

    /// A piece of an answer of unknown length on its way: a chunk, or as it is.
    fn open_piece(t: &mut Session<UnbufferedServerConnection>, chunked: bool, piece: Vec<u8>) {
        if piece.is_empty() {
            return; // an empty chunk would be the last one
        }
        if chunked {
            t.send_plain(http::chunk_prefix(piece.len()), piece);
            t.send_plain(http::CHUNK_END.to_vec(), Vec::new());
        } else {
            t.send_plain(Vec::new(), piece);
        }
    }

    /// The next piece of the body of an answer begun by [`Edge::respond_start`] or
    /// [`Edge::respond_open`]. False if the connection is gone (or has no answer coming), or the
    /// piece is longer than what is left of a body of known length.
    pub fn respond_more(&mut self, c: ConnRef, piece: Vec<u8>) -> bool {
        let sl = match self.slots.get_mut(c.slot as usize) {
            Some(sl) if sl.epoch == c.epoch && (sl.open || (sl.stream_left > 0 && piece.len() <= sl.stream_left)) => sl,
            _ => return false,
        };
        let Some(t) = sl.tls.as_mut() else { return false };
        sl.last_ms = self.now_ms;
        if sl.open {
            Self::open_piece(t, sl.open_chunked, piece);
            return true;
        }
        sl.stream_left -= piece.len();
        if !sl.no_body {
            t.send_plain(Vec::new(), piece);
        }
        if sl.stream_left == 0 && !sl.keep_alive {
            t.close_after = true;
        }
        true
    }

    /// The end of an answer begun by [`Edge::respond_open`]. `whole`: its source ended — the last
    /// chunk goes and the connection may take its next request; else the source broke off: what
    /// came is written and the connection closes without the last chunk (its client can tell the
    /// body is short; as `spark-serve` passes on a stream that broke). False if the connection is
    /// gone or had no such answer.
    pub fn respond_end(&mut self, c: ConnRef, whole: bool) -> bool {
        let Some(sl) = self.slots.get_mut(c.slot as usize).filter(|sl| sl.epoch == c.epoch && sl.open) else { return false };
        let Some(t) = sl.tls.as_mut() else { return false };
        sl.open = false;
        sl.last_ms = self.now_ms;
        if whole {
            if sl.open_chunked {
                t.send_plain(http::LAST_CHUNK.to_vec(), Vec::new());
            }
            self.stats.open_ended += 1;
        } else {
            sl.keep_alive = false;
            sl.closing = true;
            self.stats.open_short += 1;
        }
        if !sl.keep_alive {
            // close_notify once all of it is out
            t.close_after = true;
            sl.closing = true;
        }
        true
    }

    /// The bytes of connection `c`'s answer it has still to write (plaintext and TLS) while more
    /// of it is to come ([`Edge::respond_more`]); `None`: none is coming (the connection is gone,
    /// or its answer is all here).
    pub fn answer_backlog(&self, c: ConnRef) -> Option<usize> {
        let sl = self.slots.get(c.slot as usize).filter(|sl| sl.epoch == c.epoch && sl.answering())?;
        sl.tls.as_ref().map(|t| t.answer_held() + t.out.len())
    }

    /// The rest of connection `c`'s answer cannot come (the manager's parts broke off): the
    /// connection is dropped — its client sees the body end short of its `content-length`.
    pub fn cut(&mut self, c: ConnRef) {
        let Some(sl) = self.slots.get_mut(c.slot as usize).filter(|sl| sl.epoch == c.epoch && sl.tls.is_some()) else { return };
        self.sockets.get_mut::<tcp::Socket>(sl.h).abort();
        sl.tls = None;
        sl.ch = None;
        (sl.waiting, sl.stream_left, sl.open) = (false, 0, false);
        self.stats.cut += 1;
    }

    /// Connection `c` is still there and waits for the answer to its request.
    pub fn waiting_on(&self, c: ConnRef) -> bool {
        self.slots.get(c.slot as usize).is_some_and(|sl| sl.epoch == c.epoch && sl.waiting && sl.tls.is_some())
    }

    /// The clock of the last [`Edge::poll`], in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// The clock of the last [`Edge::poll`], µs.
    pub fn now_us(&self) -> u64 {
        self.now_us
    }

    /// When smoltcp next needs a poll (retransmits, timers), in microseconds from `now_us`.
    pub fn poll_delay_us(&mut self, now_us: u64) -> Option<u64> {
        self.iface.poll_delay(now_of(now_us), &self.sockets).map(|d| d.total_micros())
    }
}
