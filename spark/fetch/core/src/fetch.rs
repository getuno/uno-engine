// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The fetcher: an app's outgoing HTTP(S) requests from the node, without an OS. The PD feeds it
//! IPv4 packets and a clock and takes packets out (`dev`), calls [`Fetcher::poll`] on every
//! wake-up, starts requests with [`Fetcher::start`] and collects their ends with
//! [`Fetcher::take_done`]. Nothing blocks; nothing grows with what the internet sends.
//!
//! One request, in order: URL and head checked (as the gateway's `Fetcher::outgoing`), the
//! name resolved (dns.rs) or taken as a literal address, every address judged by the SSRF guard
//! (guard.rs) and the request sent only to an address that passed; TCP from a random ephemeral
//! port; TLS 1.3 or 1.2 (ECDHE + AEAD) for https (rustls, our provider, the PD's clock); HTTP/1.1 with
//! `Connection: close`; redirects followed as ureq 2.12 follows them for the gateway, each hop
//! judged by the guard again. The whole request — every hop, DNS, connect, body — has one
//! deadline.

use crate::crypto::{self, Clock};
use crate::dev::Queues;
use crate::datagram::Datagrams;
use crate::dns::{self, Answer, DnsConfig, DnsFail, Resolver};
use crate::guard::Guard;
use crate::http::{self, BadResp, Progress, RespParser};
use crate::tls::{Session, TlsFail};
use alloc::{boxed::Box, collections::BTreeMap, collections::BTreeSet, collections::VecDeque, string::String, sync::Arc, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr};
use pki_types::{CertificateDer, ServerName};
use rustls::client::UnbufferedClientConnection;
use rustls::{ClientConfig, RootCertStore};
use smoltcp::iface::{Config as IfConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use spark_proto::{ErrCode, ReqHead, RespHead};
use url::{Host, Url};

/// Where the trusted roots come from.
#[derive(Debug, Clone)]
pub struct Roots {
    /// Mozilla's roots, compiled in (`webpki-roots`).
    pub mozilla: bool,
    /// More roots, DER (tests; a private CA if we ever need one).
    pub der: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub ip: [u8; 4],
    pub prefix: u8,
    pub gw: [u8; 4],
    pub dns: DnsConfig,
    pub guard: Guard,
    /// As the gateway's `FetchPolicy::max_redirects`, with ureq's meaning: at most
    /// `max_redirects - 1` hops are followed, and the next redirect answer is an error.
    pub max_redirects: u32,
    /// A request's deadline is never later than this (the gateway's `max_timeout`).
    pub max_timeout_ms: u64,
    /// A streamed request's ([`Opts::stream_ms`]) whole time is never longer than this.
    pub max_stream_ms: u64,
    /// One address may take this long to answer the SYN; then the next address is tried.
    pub connect_timeout_ms: u64,
    /// Body of the answer (and of the request), unless the call gives its own.
    pub max_body: usize,
    /// Requests in flight at once; [`Fetcher::start`] beyond that is refused with `Limit`.
    pub max_fetches: usize,
    /// Bytes of bodies (requests' and answers', by the capacity of their buffers) all requests
    /// may hold together, with the finished answers the PD still holds ([`Fetcher::outside`]): a
    /// request whose body would not fit is refused with `Limit` at start; when answers fill it,
    /// the request holding the most fails with `Limit` (`Why::Memory`). Checked once a round, so
    /// it may be passed by up to `rx_buf` per request. [`MEM_BUDGET`].
    pub mem_budget: usize,
    /// Local ports for TCP and DNS, inclusive.
    pub ports: (u16, u16),
    pub rx_buf: usize,
    pub tx_buf: usize,
    /// Per boot, from the CPU's random numbers: smoltcp's sequence numbers and our port and
    /// DNS id choices start from it (and mix RDRAND in when the CPU has it).
    pub seed: u64,
    pub roots: Roots,
    pub user_agent: String,
    /// The image's time servers (`SPARK_TIME_SERVERS`): the only (address, port) pairs a
    /// time request ([`Fetcher::time_ask`]) may go to; empty — none.
    pub time_servers: Vec<([u8; 4], u16)>,
}

impl Config {
    pub fn new(ip: [u8; 4], prefix: u8, gw: [u8; 4], resolvers: Vec<[u8; 4]>, seed: u64) -> Self {
        Config {
            ip,
            prefix,
            gw,
            dns: DnsConfig::new(resolvers.into_iter().map(Ipv4Addr::from).collect()),
            guard: Guard::default(),
            max_redirects: 5,
            max_timeout_ms: 60_000,
            max_stream_ms: 600_000,
            connect_timeout_ms: 10_000,
            max_body: 16 << 20,
            max_fetches: 64,
            mem_budget: MEM_BUDGET,
            ports: (49152, 65535),
            rx_buf: 64 * 1024,
            tx_buf: 16 * 1024,
            seed,
            roots: Roots { mozilla: true, der: Vec::new() },
            user_agent: String::from("Uno-Spark/1"),
            time_servers: Vec::new(),
        }
    }
}

/// See [`Config::mem_budget`]: what the fetch PD's 64 MiB heap leaves to bodies once everything
/// else it may hold at its worst is counted — sockets (the ones closing too), TLS sessions,
/// secrets (8 MiB), packets, the manager's messages of one round (memory budget).
pub const MEM_BUDGET: usize = 20 << 20;

/// What one call may change ([`Fetcher::start_with`]).
#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// Body limit of this call (the gateway's `max_body`); `None` — the config's.
    pub max_body: Option<usize>,
    /// Never follow redirects (the gateway: a request that carries a secret).
    pub no_redirects: bool,
    /// `X-Uno-Spark: <mark>` — which Spark sent it (the gateway's header, for abuse reports).
    /// Not sent through an exit address (`via`): sites see an ordinary connection.
    pub mark: Option<String>,
    /// Clean exit IP (the gateway's `exit_ip.rs`): the request leaves through this
    /// provider's proxy — https as a `CONNECT host:port` tunnel with TLS to the site inside it,
    /// plain http in absolute form with `Proxy-Authorization`. The site's name is still resolved
    /// and checked here, every hop, as on the direct path; the proxy resolves it on its side.
    pub via: Option<Via>,
    /// A streamed answer (docs/STREAMING.md, on the node docs/AI_NODE.md): its head comes as a
    /// [`StreamEv::Head`] once it is in — within the start's timeout — and its body is taken as it
    /// arrives ([`Fetcher::take_piece`]) until the [`StreamEv::End`]; the whole request may take
    /// this many ms from its start (at most [`Config::max_stream_ms`]). `max_body` bounds the body
    /// over all its pieces. While [`STREAM_AHEAD`] bytes of it wait to be taken, nothing more is read
    /// from its connection: a server sends no faster than the stream's reader takes.
    pub stream_ms: Option<u64>,
}

/// A streamed answer's bytes decoded and not yet taken at most, before its connection is left
/// unread (TCP's window then holds the server back).
pub const STREAM_AHEAD: usize = 64 << 10;

/// A request body in parts ([`Fetcher::start_up`]) asks for its next part only when it holds less
/// than this not yet sent: one part (256 KiB) and this at most per request.
pub const UP_LOW: usize = 32 << 10;

/// What happened to a streamed request ([`Opts::stream_ms`]), in order: its head, then — after
/// every byte of the body was taken with [`Fetcher::take_piece`] — its end. A streamed request that
/// fails before its head ends as any other, through [`Fetcher::take_done`].
#[derive(Debug)]
pub enum StreamEv {
    Head { id: u64, head: RespHead },
    /// `total`: the body's bytes in all; `result`: `Err` — it broke off (`Timeout`, `TooLarge`, the
    /// connection ended short).
    End { id: u64, total: u64, result: Result<(), ErrCode>, why: Why },
}

/// A streamed body between its connection and its reader.
struct StreamBuf {
    bytes: Vec<u8>,
    /// the body's offset of `bytes[0]`
    off: u64,
    /// set once the request is over (its job gone); the end is given when `bytes` are all taken
    end: Option<(Result<(), ErrCode>, Why)>,
}

/// An exit address's proxy: an IPv4 address and port the gateway gave, and its `Basic …`
/// credentials ("" — none). Never logged.
#[derive(Clone, PartialEq)]
pub struct Via {
    pub addr: Ipv4Addr,
    pub port: u16,
    pub basic: String,
}

impl core::fmt::Debug for Via {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Via({}:{})", self.addr, self.port)
    }
}

/// Why a request ended — for counters and logs; the guest sees only the [`ErrCode`].
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    Ok,
    BadUrl,
    /// Not http or https.
    Scheme,
    Method,
    /// A header name that is not a token, a value with CR, LF, NUL or a control character.
    BadHeader,
    /// The request's body is over the limit.
    BodyTooLarge,
    Limit,
    Timeout,
    /// The guard refused the address or the port.
    Denied,
    /// A public IPv6 address: the node has no IPv6.
    NoIpv6,
    NxDomain,
    NoAddress,
    Dns(DnsFail),
    ConnectRefused,
    ConnectTimeout,
    NoClock,
    Cert(rustls::CertificateError),
    Tls(rustls::Error),
    Http(BadResp),
    TooManyRedirects,
    BadRedirect,
    /// No free local port or socket.
    NoPort,
    /// The exit address's proxy did not open the tunnel: its status (407 — credentials, 0 — it
    /// closed or answered garbage).
    Proxy(u16),
    /// All requests together hold more body bytes than `mem_budget`.
    Memory,
    Cancelled,
    /// A request body in parts came the second time (with the call's placeholders counted the
    /// first) other than the first: what was sent is cut off.
    BodyChanged,
    /// A placeholder of the call in a body in parts of a deploy without secrets: `NotFound`, as the
    /// gateway's; the request is cut off where it was.
    NoSecret,
}

impl Why {
    /// The guest's error, as the gateway maps the same failure.
    pub fn code(&self) -> ErrCode {
        match self {
            Why::Ok => ErrCode::Internal,
            Why::BadUrl | Why::Method | Why::BadHeader => ErrCode::BadArg,
            Why::Scheme | Why::Denied => ErrCode::Denied,
            Why::BodyTooLarge | Why::Http(BadResp::BodyTooLarge) | Why::Http(BadResp::TooManyHeaders) => ErrCode::TooLarge,
            Why::Limit | Why::Memory => ErrCode::Limit,
            Why::Timeout => ErrCode::Timeout,
            Why::BodyChanged => ErrCode::Internal,
            Why::NoSecret => ErrCode::NotFound,
            _ => ErrCode::Unavailable,
        }
    }
}

/// A request that ended.
#[derive(Debug)]
pub struct Done {
    pub id: u64,
    pub result: Result<(RespHead, Vec<u8>), ErrCode>,
    pub why: Why,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub started: u64,
    pub refused_at_start: u64,
    pub ok: u64,
    pub failed: u64,
    pub denied: u64,
    pub timeouts: u64,
    pub redirects: u64,
    pub connects: u64,
    /// Tunnels an exit address's proxy opened (`Opts::via`, https).
    pub tunnels: u64,
    pub connect_fail: u64,
    pub handshakes: u64,
    pub cert_fail: u64,
    pub tls_fail: u64,
    pub bad_http: u64,
    pub active: u32,
    pub closing: u32,
}

/// splitmix64, seeded per boot, with RDRAND mixed in when the CPU has it.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut hw = [0u8; 8];
        let extra = if spark_tls_spike::rng::fill(&mut hw).is_ok() { u64::from_le_bytes(hw) } else { 0 };
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15) ^ extra;
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn pick_port(used: &mut BTreeSet<u16>, rng: &mut Rng, (lo, hi): (u16, u16)) -> Option<u16> {
    let span = (hi as u32).saturating_sub(lo as u32) + 1;
    for _ in 0..64 {
        let p = lo + (rng.next() % span as u64) as u16;
        if used.insert(p) {
            return Some(p);
        }
    }
    let start = (rng.next() % span as u64) as u32;
    for i in 0..span {
        let p = lo + ((start + i) % span) as u16;
        if used.insert(p) {
            return Some(p);
        }
    }
    None
}

/// A tunnel through an exit address's proxy: `CONNECT` out, its answer in, before TLS starts.
struct Tunnel {
    head: Vec<u8>,
    sent: usize,
    open: bool,
}

/// The longest proxy answer to `CONNECT` we read.
const CONNECT_ANSWER_MAX: usize = 8192;

struct Conn {
    h: SocketHandle,
    tunnel: Option<Tunnel>,
    lport: u16,
    started_ms: u64,
    established: bool,
    tls: Option<Session<UnbufferedClientConnection>>,
    /// The request head, then its body; `sent` bytes of both have gone (to TCP or to TLS).
    head: Vec<u8>,
    sent: usize,
    resp: RespParser,
    /// The head of the answer was judged (redirect or not).
    judged: bool,
    handshake_counted: bool,
}

enum Step {
    Resolve { name: String },
    Connect { addrs: Vec<Ipv4Addr>, next: usize },
    Conn { conn: Box<Conn>, addrs: Vec<Ipv4Addr>, next: usize },
}

struct Job {
    id: u64,
    deadline_ms: u64,
    method: String,
    url: Url,
    port: u16,
    headers: Vec<(String, String)>,
    extra: Vec<(String, String)>,
    /// The body's bytes in hand: all of it, or — a body in parts ([`Fetcher::start_up`]) — those
    /// not yet sent, from offset `body_off`; `body_total` of it go on the wire.
    body: Vec<u8>,
    body_off: usize,
    body_total: usize,
    /// a body in parts: more of it may come ([`Fetcher::feed`])
    up: bool,
    /// when it started (the PD's clock): [`Fetcher::shorten`]
    t0_ms: u64,
    hops: u32,
    follow: u32,
    max_body: usize,
    via: Option<Via>,
    step: Step,
    /// the head must be in by this; the same as `deadline_ms` but for a streamed request
    head_deadline_ms: u64,
    /// a streamed request ([`Opts::stream_ms`]), and whether its head has been given
    stream: bool,
    head_out: bool,
}

pub struct Fetcher {
    /// Bytes the caller holds of answers already taken ([`Fetcher::take_done`]) and not yet
    /// passed on (the PD's queue to the manager's ring): counted in `mem_budget` — while they
    /// wait, fewer bodies fit.
    pub outside: usize,
    cfg: Config,
    iface: Interface,
    sockets: SocketSet<'static>,
    pub dev: Queues,
    tls: Arc<ClientConfig>,
    clock: Clock,
    dns: Resolver,
    time: Datagrams,
    jobs: Vec<Job>,
    done: VecDeque<Done>,
    /// streamed requests whose head was given: their body as it comes, and their end
    streams: BTreeMap<u64, StreamBuf>,
    /// heads of streamed requests not yet taken ([`Fetcher::take_stream`])
    heads: VecDeque<(u64, RespHead)>,
    /// Sockets of finished requests, until their RST or FIN is out.
    closing: Vec<(SocketHandle, u16, u64, u64)>,
    /// Polls so far: a socket closed in this round stays until the interface has polled once
    /// more (its RST or FIN goes out then).
    round: u64,
    tcp_ports: BTreeSet<u16>,
    udp_ports: BTreeSet<u16>,
    rng: Rng,
    now_ms: u64,
    pub stats: Stats,
}

/// How long a finished request's socket may take to close.
const LINGER_MS: u64 = 2_000;

fn now_of(ms: u64) -> Instant {
    Instant::from_millis(ms as i64)
}

/// The TLS client configuration: our provider, TLS 1.3 and 1.2 (ECDHE + AEAD only), the roots, the PD's clock.
pub fn client_config(roots: &Roots, clock: Clock) -> Result<Arc<ClientConfig>, String> {
    let mut store = RootCertStore::empty();
    if roots.mozilla {
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for der in &roots.der {
        store.add(CertificateDer::from(der.clone())).map_err(|e| alloc::format!("a root that does not parse: {e:?}"))?;
    }
    let cfg = ClientConfig::builder_with_details(Arc::new(crypto::provider()), Arc::new(clock))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| alloc::format!("{e:?}"))?
        .with_root_certificates(store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

impl Fetcher {
    /// `now_ms` — the PD's monotonic clock. Fails only on roots that do not parse.
    pub fn new(cfg: Config, now_ms: u64) -> Result<Self, String> {
        let clock = Clock::default();
        let tls = client_config(&cfg.roots, clock.clone())?;
        let mut dev = Queues::new(1024);
        dev.ip_id = cfg.seed as u16 ^ (cfg.seed >> 16) as u16;
        let mut ic = IfConfig::new(HardwareAddress::Ip);
        ic.random_seed = cfg.seed;
        let mut iface = Interface::new(ic, &mut dev, now_of(now_ms));
        let [a, b, c, d] = cfg.ip;
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), cfg.prefix));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Addr::from(cfg.gw));
        Ok(Fetcher {
            outside: 0,
            dns: Resolver::new(cfg.dns.clone()),
            time: Datagrams::new(cfg.time_servers.iter().map(|(ip, port)| (Ipv4Addr::from(*ip), *port)).collect()),
            rng: Rng(cfg.seed),
            cfg,
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            tls,
            clock,
            jobs: Vec::new(),
            done: VecDeque::new(),
            streams: BTreeMap::new(),
            heads: VecDeque::new(),
            closing: Vec::new(),
            tcp_ports: BTreeSet::new(),
            udp_ports: BTreeSet::new(),
            now_ms,
            round: 0,
            stats: Stats::default(),
        })
    }

    /// A time request: `payload` as one UDP datagram to `ip:port` — a server of
    /// [`Config::time_servers`] at a public address in no deny entry — and the first datagram
    /// back from there within `wait_ms`, through [`Fetcher::take_time`]. `now_ms`: the PD's clock
    /// now (the request goes out at the next poll).
    pub fn time_ask(&mut self, id: u64, ip: [u8; 4], port: u16, payload: &[u8], wait_ms: u64, now_ms: u64) -> Result<(), crate::datagram::Refused> {
        let (udp, rng, range) = (&mut self.udp_ports, &mut self.rng, self.cfg.ports);
        let mut taken = None;
        let r = self.time.ask(id, Ipv4Addr::from(ip), port, payload, wait_ms, now_ms, &self.cfg.guard.deny, &mut self.sockets, &mut || {
            taken = pick_port(udp, rng, range);
            taken
        });
        if r.is_err() {
            if let Some(p) = taken {
                self.udp_ports.remove(&p);
            }
        }
        r
    }

    /// A time request that ended ([`Fetcher::time_ask`]).
    pub fn take_time(&mut self) -> Option<crate::datagram::TimeDone> {
        self.time.take()
    }

    pub fn time_stats(&self) -> crate::datagram::TimeStats {
        self.time.stats
    }

    /// Starts a request with the config's limits ([`Fetcher::start_with`]).
    pub fn start(&mut self, id: u64, head: &ReqHead, body: &[u8], timeout_ms: u64) -> Result<(), ErrCode> {
        self.start_with(id, head, body, timeout_ms, &Opts::default())
    }

    /// Starts a request; its end comes through [`Fetcher::take_done`]. The checks that need no
    /// network happen here, and a refusal is the answer at once (as the gateway's `start`):
    /// `Timeout` (no time left), `BadArg` (URL, method, header), `Denied` (scheme, a literal
    /// address or a port the guard refuses), `TooLarge` (body), `Limit` (`max_fetches` in flight).
    /// `id` is the caller's; the fetcher does not check it is unique.
    pub fn start_with(&mut self, id: u64, h: &ReqHead, body: &[u8], timeout_ms: u64, opts: &Opts) -> Result<(), ErrCode> {
        let r = self.check(id, h, body, body.len(), body.len(), timeout_ms, opts);
        self.started(r)
    }

    /// A request whose body comes in parts (large bodies): `first`
    /// of its `body_total` bytes now, the rest with [`Fetcher::feed`] while [`Fetcher::up_want`]
    /// says so; its head (with `Content-Length: body_total`) goes as soon as it is connected and the
    /// body as it comes — none of it is held past what TCP has not taken. `raw_len`: the body's
    /// length before the call's secrets were put in, which the limit is for (the gateway's).
    /// Checks and refusals as [`Fetcher::start_with`].
    pub fn start_up(&mut self, id: u64, h: &ReqHead, first: &[u8], body_total: usize, raw_len: usize, timeout_ms: u64, opts: &Opts) -> Result<(), ErrCode> {
        if first.len() > body_total {
            return Err(ErrCode::BadArg);
        }
        let r = self.check(id, h, first, body_total, raw_len, timeout_ms, opts);
        self.started(r)
    }

    /// The checks of a request whose body comes in parts, without starting it: what
    /// [`Fetcher::start_up`] would refuse now (before its body is sent a first time to be counted).
    pub fn precheck(&self, h: &ReqHead, raw_len: usize, timeout_ms: u64, opts: &Opts) -> Result<(), ErrCode> {
        self.check(0, h, &[], raw_len, raw_len, timeout_ms, opts).map(|_| ()).map_err(|w| w.code())
    }

    fn started(&mut self, r: Result<Job, Why>) -> Result<(), ErrCode> {
        match r {
            Ok(job) => {
                self.jobs.push(job);
                self.stats.started += 1;
                Ok(())
            }
            Err(w) => {
                self.stats.refused_at_start += 1;
                if w == Why::Denied {
                    self.stats.denied += 1;
                }
                Err(w.code())
            }
        }
    }

    fn check(&self, id: u64, h: &ReqHead, body: &[u8], body_total: usize, raw_len: usize, timeout_ms: u64, opts: &Opts) -> Result<Job, Why> {
        let timeout = timeout_ms.min(self.cfg.max_timeout_ms);
        if timeout == 0 || opts.stream_ms == Some(0) {
            return Err(Why::Timeout);
        }
        // a stream: the head within `timeout`, all of it within its own time
        let whole = opts.stream_ms.map_or(timeout, |ms| ms.min(self.cfg.max_stream_ms).max(timeout));
        let url = Url::parse(&h.url).map_err(|_| Why::BadUrl)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Why::Scheme);
        }
        match url.host_str() {
            None => return Err(Why::BadUrl),
            // as the gateway, for every request: a placeholder is never part of where it goes
            Some(h) if crate::secrets::host_has_placeholder(h) => return Err(Why::Denied),
            Some(_) => {}
        }
        let max_body = opts.max_body.unwrap_or(self.cfg.max_body);
        if raw_len > max_body {
            return Err(Why::BodyTooLarge);
        }
        let mut headers = Vec::with_capacity(h.headers.len());
        for (k, v) in &h.headers {
            if http::HOP_BY_HOP.contains(&k.to_ascii_lowercase().as_str()) {
                continue;
            }
            if !http::is_token(k) || !http::value_ok(v) {
                return Err(Why::BadHeader);
            }
            headers.push((k.clone(), v.clone()));
        }
        let method = h.method.to_ascii_uppercase();
        if !http::METHODS.contains(&method.as_str()) {
            return Err(Why::Method);
        }
        let mut extra = Vec::new();
        if let Some(m) = opts.mark.as_ref().filter(|_| opts.via.is_none()) {
            if !http::value_ok(m) {
                return Err(Why::BadHeader);
            }
            extra.push((String::from("X-Uno-Spark"), m.clone()));
        }
        if let Some(v) = &opts.via {
            if v.port == 0 || !self.cfg.guard.proxy_ok(v.addr, v.port) {
                return Err(Why::Denied);
            }
        }
        let (port, step) = self.target(&url)?;
        if self.jobs.len() >= self.cfg.max_fetches || self.held() + self.outside + body.len() > self.cfg.mem_budget {
            return Err(Why::Limit);
        }
        Ok(Job {
            id,
            deadline_ms: self.now_ms + whole,
            head_deadline_ms: self.now_ms + timeout,
            stream: opts.stream_ms.is_some(),
            head_out: false,
            method,
            url,
            port,
            headers,
            extra,
            body: body.to_vec(),
            body_off: 0,
            body_total,
            up: body_total > body.len(),
            t0_ms: self.now_ms,
            hops: 0,
            follow: if opts.no_redirects { 0 } else { self.cfg.max_redirects },
            max_body,
            via: opts.via.clone(),
            step,
        })
    }

    /// Where a URL goes: its port and the first step — resolve a name, or connect to a literal
    /// address the guard let through.
    fn target(&self, url: &Url) -> Result<(u16, Step), Why> {
        let port = url.port_or_known_default().ok_or(Why::BadUrl)?;
        let ip = match url.host().ok_or(Why::BadUrl)? {
            Host::Domain(d) => {
                if !self.cfg.guard.allowed_ports.contains(&port) {
                    return Err(Why::Denied);
                }
                return Ok((port, Step::Resolve { name: dns::norm(d) }));
            }
            Host::Ipv4(v4) => IpAddr::V4(v4),
            Host::Ipv6(v6) => IpAddr::V6(v6),
        };
        match self.cfg.guard.check(ip, port) {
            Some(v4) => Ok((port, Step::Connect { addrs: vec![v4], next: 0 })),
            None if self.cfg.guard.allows(ip, port) => Err(Why::NoIpv6),
            None => Err(Why::Denied),
        }
    }

    /// Forgets a request (the call that started it is gone). Its connection is closed; a streamed
    /// one's body not yet taken is dropped, and no end comes for it.
    pub fn cancel(&mut self, id: u64) -> bool {
        let was_stream = self.streams.remove(&id).is_some();
        self.heads.retain(|(h, _)| *h != id);
        let Some(i) = self.jobs.iter().position(|j| j.id == id) else { return was_stream };
        let mut j = self.jobs.swap_remove(i);
        self.release(&mut j);
        true
    }

    /// The next bytes of request `id`'s body in parts ([`Fetcher::start_up`]). `false`: no such
    /// request now (it ended, or a redirect dropped its body), or more than its `body_total`.
    pub fn feed(&mut self, id: u64, data: &[u8]) -> bool {
        let Some(j) = self.jobs.iter_mut().find(|j| j.id == id && j.up) else { return false };
        if j.body_off + j.body.len() + data.len() > j.body_total {
            return false;
        }
        j.body.reserve_exact(data.len());
        j.body.extend_from_slice(data);
        if j.body_off + j.body.len() == j.body_total {
            j.up = false;
        }
        true
    }

    /// Whether request `id` wants the next part of its body: `None` — no more of it ever (it is
    /// over, it was redirected, it has all of it); `Some(true)` — what it holds is below
    /// [`UP_LOW`] and the budget has room for a part of `part` bytes; `Some(false)` — later.
    pub fn up_want(&self, id: u64, part: usize) -> Option<bool> {
        let j = self.jobs.iter().find(|j| j.id == id && j.up)?;
        Some(j.body.len() < UP_LOW && self.held() + self.outside + part <= self.cfg.mem_budget)
    }

    /// Request `id` must be over `ms` from its start (a guest's timeout that came after its body).
    pub fn shorten(&mut self, id: u64, ms: u64) {
        if let Some(j) = self.jobs.iter_mut().find(|j| j.id == id) {
            let at = j.t0_ms.saturating_add(ms.max(1));
            j.deadline_ms = j.deadline_ms.min(at);
            j.head_deadline_ms = j.head_deadline_ms.min(at);
        }
    }

    /// Request `id` fails now with `why` (its end comes as any failure's).
    pub fn abort(&mut self, id: u64, why: Why) {
        let Some(i) = self.jobs.iter().position(|j| j.id == id) else { return };
        let mut j = self.jobs.swap_remove(i);
        let rest = pending_body(&mut j);
        self.release(&mut j);
        self.count(&why);
        if !self.stream_end(&j, &rest, Err(why.code()), why.clone()) {
            self.done.push_back(Done { id: j.id, result: Err(why.code()), why });
        }
    }

    /// The next request that ended.
    pub fn take_done(&mut self) -> Option<Done> {
        self.done.pop_front()
    }

    /// The next head of a streamed request; once no head waits, the end of one whose body has all
    /// been taken ([`Fetcher::take_piece`]). Its end is the last of it: the id is free again.
    pub fn take_stream(&mut self) -> Option<StreamEv> {
        if let Some((id, head)) = self.heads.pop_front() {
            return Some(StreamEv::Head { id, head });
        }
        let id = *self.streams.iter().find(|(_, b)| b.end.is_some() && b.bytes.is_empty())?.0;
        let b = self.streams.remove(&id)?;
        let (result, why) = b.end?;
        Some(StreamEv::End { id, total: b.off, result, why })
    }

    /// Up to `max` bytes of streamed request `id`'s body that came and were not taken: its offset
    /// in the body and the bytes. `None`: none now (or no such stream, or its head not yet taken).
    pub fn take_piece(&mut self, id: u64, max: usize) -> Option<(u64, Vec<u8>)> {
        if self.heads.iter().any(|(h, _)| *h == id) {
            return None;
        }
        let b = self.streams.get_mut(&id)?;
        if b.bytes.is_empty() || max == 0 {
            return None;
        }
        let off = b.off;
        let piece = if b.bytes.len() <= max { core::mem::take(&mut b.bytes) } else { b.bytes.drain(..max).collect() };
        b.off += piece.len() as u64;
        Some((off, piece))
    }

    /// Bytes of streamed request `id`'s body waiting to be taken.
    pub fn stream_pending(&self, id: u64) -> usize {
        self.streams.get(&id).map_or(0, |b| b.bytes.len())
    }

    /// The body limit of a request without one of its own ([`Opts::max_body`]).
    pub fn max_body(&self) -> usize {
        self.cfg.max_body
    }

    pub fn in_flight(&self) -> usize {
        self.jobs.len()
    }

    /// Body bytes all requests hold now, by their buffers' capacity (`mem_budget`; without
    /// [`Fetcher::outside`]).
    pub fn held(&self) -> usize {
        self.jobs.iter().map(job_bytes).sum::<usize>() + self.streams.values().map(|b| b.bytes.capacity()).sum::<usize>()
    }

    /// The clock of the last poll.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn dns_stats(&self) -> dns::DnsStats {
        self.dns.stats
    }

    /// One round: packets in, every request a step further, packets out. `now_ms` — the PD's
    /// monotonic clock; `unix_ms` — wall time for certificate checks (`None`: not known, every
    /// https request fails with `Why::NoClock`).
    pub fn poll(&mut self, now_ms: u64, unix_ms: Option<u64>) {
        self.now_ms = now_ms;
        self.round += 1;
        self.clock.set(unix_ms);
        let t = now_of(now_ms);
        {
            let udp = &mut self.udp_ports;
            self.dns.reap(&mut self.sockets, &mut |p| {
                udp.remove(&p);
            });
        }
        self.iface.poll(t, &mut self.dev, &mut self.sockets);
        self.dns.poll(now_ms, &mut self.sockets);
        {
            let udp = &mut self.udp_ports;
            self.time.poll(now_ms, &mut self.sockets, &mut |p| {
                udp.remove(&p);
            });
        }
        let mut jobs = core::mem::take(&mut self.jobs);
        let mut i = 0;
        while i < jobs.len() {
            match self.advance(&mut jobs[i]) {
                None => i += 1,
                Some(Ok((head, body))) => {
                    let mut j = jobs.swap_remove(i);
                    self.release(&mut j);
                    self.stats.ok += 1;
                    if !self.stream_end(&j, &body, Ok(()), Why::Ok) {
                        self.done.push_back(Done { id: j.id, result: Ok((head, body)), why: Why::Ok });
                    }
                }
                Some(Err(why)) => {
                    let mut j = jobs.swap_remove(i);
                    // a stream that broke off: what came before the break is its reader's
                    let rest = pending_body(&mut j);
                    self.release(&mut j);
                    self.count(&why);
                    if !self.stream_end(&j, &rest, Err(why.code()), why.clone()) {
                        self.done.push_back(Done { id: j.id, result: Err(why.code()), why });
                    }
                }
            }
        }
        // requests started while this round ran (none: start needs &mut self) come after
        jobs.append(&mut self.jobs);
        self.jobs = jobs;
        while self.held() + self.outside > self.cfg.mem_budget {
            let Some(i) = (0..self.jobs.len()).max_by_key(|&i| job_bytes(&self.jobs[i])) else { break };
            let mut j = self.jobs.swap_remove(i);
            let rest = pending_body(&mut j);
            self.release(&mut j);
            self.count(&Why::Memory);
            if !self.stream_end(&j, &rest, Err(ErrCode::Limit), Why::Memory) {
                self.done.push_back(Done { id: j.id, result: Err(ErrCode::Limit), why: Why::Memory });
            }
        }
        self.dns.poll(now_ms, &mut self.sockets);
        self.linger(now_ms);
        self.iface.poll(t, &mut self.dev, &mut self.sockets);
        self.stats.active = self.jobs.len() as u32;
        self.stats.closing = self.closing.len() as u32;
    }

    /// When the fetcher next needs a poll, in ms from the last one's clock: smoltcp's timers,
    /// DNS retries, deadlines. `None` — nothing waits.
    pub fn poll_delay_ms(&mut self) -> Option<u64> {
        let now = self.now_ms;
        let mut at: Option<u64> = self.iface.poll_delay(now_of(now), &self.sockets).map(|d| now + d.total_millis());
        let mut min = |x: u64| at = Some(at.map_or(x, |a| a.min(x)));
        if let Some(d) = self.dns.next_ms() {
            min(d);
        }
        if let Some(d) = self.time.next_ms() {
            min(d);
        }
        for j in &self.jobs {
            min(if j.head_out { j.deadline_ms } else { j.head_deadline_ms });
            if let Step::Conn { conn, .. } = &j.step {
                if !conn.established {
                    min(conn.started_ms + self.cfg.connect_timeout_ms);
                }
            }
        }
        if !self.closing.is_empty() {
            min(now + 100);
        }
        at.map(|a| a.saturating_sub(now))
    }

    /// A streamed request whose head was given is over: the rest of its body and its end wait for
    /// the reader. `false`: not such a request — it ends through `done`.
    fn stream_end(&mut self, j: &Job, rest: &[u8], result: Result<(), ErrCode>, why: Why) -> bool {
        if !(j.stream && j.head_out) {
            return false;
        }
        if let Some(b) = self.streams.get_mut(&j.id) {
            b.bytes.extend_from_slice(rest);
            b.end = Some((result, why));
        }
        true
    }

    fn count(&mut self, why: &Why) {
        self.stats.failed += 1;
        match why {
            Why::Denied => self.stats.denied += 1,
            Why::Timeout => self.stats.timeouts += 1,
            Why::Cert(_) | Why::NoClock => self.stats.cert_fail += 1,
            Why::Tls(_) => self.stats.tls_fail += 1,
            Why::Http(_) => self.stats.bad_http += 1,
            _ => {}
        }
    }

    /// Closes a request's connection: politely if the server already closed its side, else with
    /// a reset; the socket lingers until that is out.
    fn release(&mut self, j: &mut Job) {
        if let Step::Conn { conn, .. } = core::mem::replace(&mut j.step, Step::Connect { addrs: Vec::new(), next: 0 }) {
            self.drop_conn(conn);
        }
    }

    fn drop_conn(&mut self, conn: Box<Conn>) {
        let s = self.sockets.get_mut::<tcp::Socket>(conn.h);
        if s.state() == State::CloseWait {
            s.close();
        } else {
            s.abort();
        }
        self.closing.push((conn.h, conn.lport, self.now_ms + LINGER_MS, self.round));
    }

    fn linger(&mut self, now_ms: u64) {
        // each holds its buffers (`rx_buf` + `tx_buf`) until removed: as many as may be in flight
        // (past that the oldest go at once — their FIN or RST may not be out)
        let max = self.cfg.max_fetches.max(16);
        let over = self.closing.len().saturating_sub(max);
        let mut k = 0;
        let sockets = &mut self.sockets;
        let ports = &mut self.tcp_ports;
        let round = self.round;
        self.closing.retain(|&(h, port, until, born)| {
            k += 1;
            let st = sockets.get::<tcp::Socket>(h).state();
            let gone = born < round && (matches!(st, State::Closed | State::TimeWait) || now_ms >= until || k <= over);
            if gone {
                sockets.remove(h);
                ports.remove(&port);
            }
            !gone
        });
    }

    /// Opens a TCP connection to the next address of the list.
    fn open(&mut self, addr: Ipv4Addr, port: u16, https: bool, j: &Job) -> Result<Box<Conn>, Why> {
        let (addr, port) = match &j.via {
            Some(v) => (v.addr, v.port),
            None => (addr, port),
        };
        // TESTS ONLY: a stand's server on its shifted port (Guard::dev_shift; 0 on a node)
        let port = self.cfg.guard.wire_port(addr, port);
        let lport = pick_port(&mut self.tcp_ports, &mut self.rng, self.cfg.ports).ok_or(Why::NoPort)?;
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; self.cfg.rx_buf]), tcp::SocketBuffer::new(vec![0; self.cfg.tx_buf]));
        s.set_nagle_enabled(false);
        if s.connect(self.iface.context(), (IpAddress::Ipv4(addr), port), lport).is_err() {
            self.tcp_ports.remove(&lport);
            return Err(Why::NoPort);
        }
        let tls = if https {
            let name = match j.url.host() {
                Some(Host::Domain(d)) => ServerName::try_from(String::from(d)).map_err(|_| Why::BadUrl)?,
                Some(Host::Ipv4(v4)) => ServerName::IpAddress(pki_types::IpAddr::V4(v4.octets().into())),
                Some(Host::Ipv6(v6)) => ServerName::IpAddress(pki_types::IpAddr::V6(v6.segments().into())),
                None => return Err(Why::BadUrl),
            };
            let c = UnbufferedClientConnection::new(self.tls.clone(), name).map_err(Why::Tls)?;
            Some(Session::new(c))
        } else {
            None
        };
        let h = self.sockets.add(s);
        self.stats.connects += 1;
        let (head, tunnel) = match &j.via {
            Some(v) if https => {
                let to = http::authority(&j.url, j.port);
                let mut t = alloc::format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n");
                if !v.basic.is_empty() {
                    t.push_str(&alloc::format!("Proxy-Authorization: {}\r\n", v.basic));
                }
                t.push_str("\r\n");
                let head = http::request_head(&j.method, &j.url, &j.headers, &j.extra, j.body_total, &self.cfg.user_agent);
                (head, Some(Tunnel { head: t.into_bytes(), sent: 0, open: false }))
            }
            Some(v) => {
                let mut extra = j.extra.clone();
                if !v.basic.is_empty() {
                    extra.push((String::from("Proxy-Authorization"), v.basic.clone()));
                }
                (http::request_head_absolute(&j.method, &j.url, &j.headers, &extra, j.body_total, &self.cfg.user_agent), None)
            }
            None => (http::request_head(&j.method, &j.url, &j.headers, &j.extra, j.body_total, &self.cfg.user_agent), None),
        };
        Ok(Box::new(Conn {
            h,
            tunnel,
            lport,
            started_ms: self.now_ms,
            established: false,
            tls,
            head,
            sent: 0,
            resp: if j.stream { RespParser::streamed(j.max_body, j.method == "HEAD") } else { RespParser::new(j.max_body, j.method == "HEAD") },
            judged: false,
            handshake_counted: false,
        }))
    }

    /// One request a step further: `None` — not done yet.
    fn advance(&mut self, j: &mut Job) -> Option<Result<(RespHead, Vec<u8>), Why>> {
        if self.now_ms >= j.deadline_ms || (!j.head_out && self.now_ms >= j.head_deadline_ms) {
            return Some(Err(Why::Timeout));
        }
        // a few steps in one round: resolve → connect, a redirect → its next hop
        for _ in 0..4 {
            match &mut j.step {
                Step::Resolve { name } => {
                    let name = name.clone();
                    let id = self.rng.next() as u16;
                    let (udp, rng, range) = (&mut self.udp_ports, &mut self.rng, self.cfg.ports);
                    let a = self.dns.lookup(&name, self.now_ms, &mut self.sockets, &mut || pick_port(udp, rng, range), id)?;
                    let addrs = match a {
                        Answer::Addrs(a) => a,
                        Answer::NxDomain => return Some(Err(Why::NxDomain)),
                        Answer::NoData => return Some(Err(Why::NoAddress)),
                        Answer::Fail(f) => return Some(Err(Why::Dns(f))),
                    };
                    let ok: Vec<Ipv4Addr> = addrs.into_iter().filter_map(|a| self.cfg.guard.check(IpAddr::V4(a), j.port)).collect();
                    if ok.is_empty() {
                        return Some(Err(Why::Denied));
                    }
                    j.step = Step::Connect { addrs: ok, next: 0 };
                }
                Step::Connect { addrs, next } => {
                    let Some(&addr) = addrs.get(*next) else { return Some(Err(Why::ConnectRefused)) };
                    // through a proxy there is one place to dial, whatever the site's addresses
                    let (addrs, next) = (core::mem::take(addrs), if j.via.is_some() { usize::MAX } else { *next + 1 });
                    let conn = match self.open(addr, j.port, j.url.scheme() == "https", j) {
                        Ok(c) => c,
                        Err(w) => return Some(Err(w)),
                    };
                    j.step = Step::Conn { conn, addrs, next };
                }
                Step::Conn { .. } => {
                    return match self.talk(j) {
                        Talk::Wait => None,
                        Talk::Done(r) => Some(r),
                        Talk::NextAddr(why) => {
                            let Step::Conn { conn, addrs, next } = core::mem::replace(&mut j.step, Step::Connect { addrs: Vec::new(), next: 0 }) else { unreachable!() };
                            self.drop_conn(conn);
                            self.stats.connect_fail += 1;
                            if next >= addrs.len() {
                                if let (Why::ConnectRefused | Why::ConnectTimeout, Some(_)) = (&why, &j.via) {
                                    return Some(Err(Why::Proxy(0)));
                                }
                                return Some(Err(why));
                            }
                            j.step = Step::Connect { addrs, next };
                            continue;
                        }
                        Talk::Redirect(url) => {
                            self.stats.redirects += 1;
                            let Step::Conn { conn, .. } = core::mem::replace(&mut j.step, Step::Connect { addrs: Vec::new(), next: 0 }) else { unreachable!() };
                            self.drop_conn(conn);
                            match self.target(&url) {
                                Ok((port, step)) => {
                                    j.url = url;
                                    j.port = port;
                                    j.step = step;
                                    continue;
                                }
                                Err(w) => Some(Err(w)),
                            }
                        }
                    };
                }
            }
        }
        None
    }

    /// Bytes both ways on an open connection.
    fn talk(&mut self, j: &mut Job) -> Talk {
        let Step::Conn { conn: c, .. } = &mut j.step else { return Talk::Wait };
        let s = self.sockets.get_mut::<tcp::Socket>(c.h);
        let st = s.state();
        if !c.established {
            match st {
                State::SynSent | State::SynReceived => {
                    if self.now_ms.saturating_sub(c.started_ms) >= self.cfg.connect_timeout_ms {
                        return Talk::NextAddr(Why::ConnectTimeout);
                    }
                    return Talk::Wait;
                }
                State::Closed | State::Listen => return Talk::NextAddr(Why::ConnectRefused),
                _ => c.established = true,
            }
        }
        if let Some(tn) = c.tunnel.as_mut().filter(|t| !t.open) {
            while tn.sent < tn.head.len() && s.can_send() {
                match s.send_slice(&tn.head[tn.sent..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => tn.sent += n,
                }
            }
            // the answer up to its blank line, nothing more: what follows is the site's TLS
            let mut peek = [0u8; CONNECT_ANSWER_MAX];
            let n = s.peek_slice(&mut peek).unwrap_or(0);
            let Some(end) = peek[..n].windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
                if n >= CONNECT_ANSWER_MAX || (n == 0 && !s.may_recv() && tn.sent > 0) || matches!(st, State::CloseWait | State::Closed) {
                    return Talk::Done(Err(Why::Proxy(0)));
                }
                return Talk::Wait;
            };
            let _ = s.recv_slice(&mut peek[..end]);
            let status = core::str::from_utf8(&peek[..end])
                .ok()
                .and_then(|h| h.strip_prefix("HTTP/1."))
                .and_then(|h| h.get(2..5))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            if status != 200 {
                return Talk::Done(Err(Why::Proxy(status)));
            }
            tn.open = true;
            self.stats.tunnels += 1;
        }
        let total = c.head.len() + j.body_total;
        // a streamed answer is read no further while its reader has STREAM_AHEAD bytes to take
        let waiting = if j.stream { self.streams.get(&j.id).map_or(0, |b| b.bytes.len()) } else { 0 };
        let stream = j.stream;
        let room = |resp: &RespParser| !stream || waiting + resp.pending() < STREAM_AHEAD;
        let mut progress = Ok(Progress::Need);
        let feed = |resp: &mut RespParser, data: &[u8], p: &mut Result<Progress, BadResp>| {
            if matches!(p, Ok(Progress::Need | Progress::Head)) && !data.is_empty() {
                *p = resp.feed(data);
            }
        };
        match c.tls.as_mut() {
            None => {
                while c.sent < total && s.can_send() {
                    let chunk = next_out(&c.head, c.sent, &j.body, j.body_off);
                    if chunk.is_empty() {
                        break; // the rest of a body in parts is still to come
                    }
                    match s.send_slice(chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => c.sent += n,
                    }
                }
                let mut buf = [0u8; 4096];
                while s.can_recv() && matches!(progress, Ok(Progress::Need | Progress::Head)) && room(&c.resp) {
                    match s.recv_slice(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => feed(&mut c.resp, &buf[..n], &mut progress),
                    }
                }
            }
            Some(t) => {
                let mut fail = None;
                loop {
                    if !s.can_recv() || !room(&c.resp) {
                        break;
                    }
                    let room = t.room();
                    if room.is_empty() {
                        break;
                    }
                    match s.recv_slice(room) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => t.filled(n),
                    }
                    if let Err(e) = t.pump() {
                        fail = Some(e);
                        break;
                    }
                    if !t.plain_in.is_empty() {
                        let data = core::mem::take(&mut t.plain_in);
                        feed(&mut c.resp, &data, &mut progress);
                    }
                }
                if fail.is_none() {
                    // the request into TLS, a piece at a time
                    while c.sent < total && t.plain_out.len() < 32 * 1024 {
                        let chunk = next_out(&c.head, c.sent, &j.body, j.body_off);
                        if chunk.is_empty() {
                            break;
                        }
                        let n = chunk.len().min(16 * 1024);
                        t.plain_out.extend_from_slice(&chunk[..n]);
                        c.sent += n;
                    }
                    if let Err(e) = t.pump() {
                        fail = Some(e);
                    }
                }
                if let Some(e) = fail {
                    return Talk::Done(Err(match e {
                        TlsFail::Protocol(rustls::Error::InvalidCertificate(ce)) => Why::Cert(ce),
                        TlsFail::Protocol(rustls::Error::FailedToGetCurrentTime) => Why::NoClock,
                        TlsFail::Protocol(e) => Why::Tls(e),
                        _ => Why::Tls(rustls::Error::General(String::from("TLS state"))),
                    }));
                }
                if t.handshaken && !c.handshake_counted {
                    c.handshake_counted = true;
                    self.stats.handshakes += 1;
                }
                if !t.plain_in.is_empty() {
                    let data = core::mem::take(&mut t.plain_in);
                    feed(&mut c.resp, &data, &mut progress);
                }
                while !t.out.is_empty() && s.can_send() {
                    match s.send_slice(&t.out) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            t.out.drain(..n);
                        }
                    }
                }
            }
        }
        // a body in parts keeps only what is not sent yet (nothing goes before the connection is
        // up, and a new connection is only made before that: the whole body is still here then)
        if j.up || j.body_off > 0 {
            let at = c.sent.saturating_sub(c.head.len()).saturating_sub(j.body_off).min(j.body.len());
            if at > 0 {
                j.body.drain(..at);
                j.body_off += at;
            }
        }
        // the end of the connection, once everything it carried is read
        if matches!(progress, Ok(Progress::Need | Progress::Head)) && !s.can_recv() {
            let fin = matches!(st, State::CloseWait | State::LastAck | State::Closing | State::TimeWait);
            let ended = fin || st == State::Closed;
            let tls_closed = c.tls.as_ref().map(|t| t.peer_closed);
            match tls_closed {
                Some(true) => progress = c.resp.eof(true),
                Some(false) if ended => progress = c.resp.eof(false),
                None if ended => progress = c.resp.eof(fin),
                _ => {}
            }
        }
        let p = match progress {
            Err(e) => return Talk::Done(Err(Why::Http(e))),
            Ok(p) => p,
        };
        let mut judge = None;
        if !c.judged && matches!(p, Progress::Head | Progress::Done) {
            c.judged = true;
            judge = c.resp.head().map(|h| (h.status, h.headers.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone())));
        }
        let finished = if p == Progress::Done { Some(c.resp.take()) } else { None };
        // the head of a streamed answer, once judged: given at once, its body from now on as it comes
        let stream_head = if j.stream && !j.head_out && judge.is_some() { finished.as_ref().map(|f| f.0.clone()).or_else(|| c.resp.head().cloned()) } else { None };
        if let Some((status, location)) = judge {
            match redirect(j, status, location.as_deref()) {
                Hop::None => {}
                Hop::Err(w) => return Talk::Done(Err(w)),
                Hop::To(url) => return Talk::Redirect(url),
            }
            if let Some(h) = stream_head {
                j.head_out = true;
                self.heads.push_back((j.id, h));
                self.streams.insert(j.id, StreamBuf { bytes: Vec::new(), off: 0, end: None });
            }
        }
        let Step::Conn { conn: c, .. } = &mut j.step else { return Talk::Wait };
        if j.head_out && finished.is_none() {
            let b = c.resp.take_body();
            if !b.is_empty() {
                if let Some(sb) = self.streams.get_mut(&j.id) {
                    sb.bytes.extend_from_slice(&b);
                }
            }
        }
        match finished {
            Some(r) => Talk::Done(Ok(r)),
            None => Talk::Wait,
        }
    }
}

/// The request's next bytes to send on its connection: the head's, then the body's in hand
/// (empty: a body in parts whose next bytes have not come yet).
fn next_out<'a>(head: &'a [u8], sent: usize, body: &'a [u8], body_off: usize) -> &'a [u8] {
    if sent < head.len() {
        return &head[sent..];
    }
    let at = (sent - head.len()).saturating_sub(body_off);
    &body[at.min(body.len())..]
}

/// A streamed request's body decoded and not yet moved to its reader (empty for any other).
fn pending_body(j: &mut Job) -> Vec<u8> {
    match &mut j.step {
        Step::Conn { conn, .. } if j.stream && j.head_out => conn.resp.take_body(),
        _ => Vec::new(),
    }
}

fn job_bytes(j: &Job) -> usize {
    j.body.capacity()
        + match &j.step {
            Step::Conn { conn, .. } => conn.resp.held(),
            _ => 0,
        }
}

enum Talk {
    Wait,
    Done(Result<(RespHead, Vec<u8>), Why>),
    NextAddr(Why),
    Redirect(Url),
}

enum Hop {
    None,
    Err(Why),
    To(Url),
}

/// ureq 2.12's redirect rules (`unit.rs` `connect`), which the gateway's direct path follows:
/// any 3xx counts against `max_redirects` (with `n` hops behind, `n + 1 >= max` is an error);
/// no Location — the answer as it is; 301/302/303 turn every method but GET and HEAD into GET;
/// 307/308 are followed only for GET, HEAD, OPTIONS (and TRACE); other 3xx are answers. A hop
/// sends no body, no `content-length`, `cookie` or `authorization` (ureq's default
/// `RedirectAuthHeaders::Never`) — to any host.
fn redirect(j: &mut Job, status: u16, location: Option<&str>) -> Hop {
    if !(300..399).contains(&status) || j.follow == 0 {
        return Hop::None;
    }
    if j.hops + 1 >= j.follow {
        return Hop::Err(Why::TooManyRedirects);
    }
    let Some(loc) = location else { return Hop::None };
    let Ok(next) = j.url.join(loc) else { return Hop::Err(Why::BadRedirect) };
    let method = match status {
        301..=303 => match j.method.as_str() {
            "GET" | "HEAD" => j.method.clone(),
            _ => String::from("GET"),
        },
        307 | 308 if matches!(j.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE") => j.method.clone(),
        _ => return Hop::None,
    };
    if !matches!(next.scheme(), "http" | "https") || next.host_str().is_none() {
        return Hop::Err(Why::BadRedirect);
    }
    j.hops += 1;
    j.method = method;
    j.body.clear();
    // a body in parts is over too: no more of it is wanted ([`Fetcher::up_want`])
    j.body_off = 0;
    j.body_total = 0;
    j.up = false;
    j.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization"));
    Hop::To(next)
}
