// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Outgoing `fetch` for guest code (docs/S1_DESIGN.md §5): SSRF guard + secret placeholders.
//!
//! Every connection, including each redirect hop, goes through `GuardResolver`: the name is
//! resolved once and only public addresses on allowed ports are handed to the HTTP client, so
//! DNS rebinding cannot point us at private networks, cloud metadata or our own infrastructure.

use crate::exit_ip::Via;
use crate::secrets::Secrets;
use serde::Deserialize;
use spark_proto::{ErrCode, HostReply, HostResult, ReqHead, RespHead};
use std::cell::Cell;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

pub struct FetchPolicy {
    pub allowed_ports: Vec<u16>,
    /// Our infrastructure (nodes, console, the gateway itself): denied even if public. Matched
    /// against the address in every spelling (`::ffff:a.b.c.d`, NAT64, 6to4 — [`canonical_ip`]),
    /// so a deny entry cannot be dodged by writing the same IPv4 address as IPv6. Empty by
    /// default: the code names no addresses. A front adds the operator's list (`spark-serve`
    /// `SPARK_FETCH_DENY`, required on a production front), its own addresses and its cell
    /// system's.
    pub deny: Vec<DenyNet>,
    /// Deny entries that change while the front runs (its cell system's host after a move, its
    /// own addresses): one list shared with the front's keeper, which replaces it (`spark-serve`
    /// `refresh_fetch_deny`, on every new connection of the cell link and on SIGHUP). Read on
    /// every address checked.
    pub deny_live: Arc<RwLock<Vec<DenyNet>>>,
    /// DEV ONLY: exact addresses allowed despite the guard (local mock servers in selftests).
    /// Must stay empty in any deployed gateway.
    pub dev_allow: Vec<SocketAddr>,
    pub max_redirects: u32,
    pub max_timeout: Duration,
    /// Where `max_timeout` is this front's own (not the call's wall time): words the app's log
    /// gets after "fetch: timeout N s" when a request ran into it, e.g. " on the seL4 preview".
    /// `None`: nothing is logged (the guest still gets the timeout error).
    pub timeout_note: Option<String>,
    /// Started requests one call may have uncollected at once ([`Fetcher::start`]), Free and paid
    /// plans (`plan::FETCH_PARALLEL_FREE` / `_PAID`).
    pub parallel_free: usize,
    pub parallel_paid: usize,
    /// Started requests in flight in the whole process (`plan::FETCH_THREADS_MAX`), counted in
    /// `threads`: by default one counter for the process, shared by every fetcher in it.
    pub threads_max: usize,
    pub threads: Arc<AtomicUsize>,
}

/// The process's count of started requests in flight ([`FetchPolicy::threads`]).
pub fn fetch_threads() -> Arc<AtomicUsize> {
    static N: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
    N.get_or_init(Default::default).clone()
}

/// What a started request ends with: its response, or the refusal or failure it ran into.
pub type FetchResult = Result<(RespHead, Vec<u8>), ErrCode>;

impl Default for FetchPolicy {
    fn default() -> Self {
        FetchPolicy {
            allowed_ports: vec![80, 443, 8080, 8443],
            deny: Vec::new(),
            deny_live: Arc::new(RwLock::new(Vec::new())),
            dev_allow: Vec::new(),
            max_redirects: 5,
            max_timeout: Duration::from_secs(60),
            timeout_note: None,
            parallel_free: crate::plan::FETCH_PARALLEL_FREE,
            parallel_paid: crate::plan::FETCH_PARALLEL_PAID,
            threads_max: crate::plan::FETCH_THREADS_MAX,
            threads: fetch_threads(),
        }
    }
}

impl FetchPolicy {
    /// An address apps may connect to: an allowed port, a public address, in no deny entry.
    /// (`dev_allow` is checked by the resolver, never here.)
    pub fn allows(&self, a: &SocketAddr) -> bool {
        self.allowed_ports.contains(&a.port())
            && ip_is_public(a.ip())
            && !self.deny.iter().any(|n| n.contains(a.ip()))
            && !self.deny_live.read().unwrap_or_else(|e| e.into_inner()).iter().any(|n| n.contains(a.ip()))
    }

    /// Adds deny entries, skipping ones already there.
    pub fn deny_more(&mut self, more: impl IntoIterator<Item = DenyNet>) {
        for n in more {
            if !self.deny.contains(&n) {
                self.deny.push(n);
            }
        }
    }
}

/// An address or a network apps may never fetch: `1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32`.
/// Kept in canonical form ([`canonical_ip`]): `::ffff:1.2.3.4` is the IPv4 entry `1.2.3.4`,
/// `::ffff:1.2.3.0/120` the network `1.2.3.0/24`, and the same in the SIIT form `::ffff:0:1.2.3.0/120`. A *network* in the NAT64, 6to4 or
/// IPv4-compatible form (`64:ff9b::/96`, `2002::/16`) is refused: it would stand for the whole
/// IPv4 internet (`64:ff9b::/96` is every IPv4 address, i.e. `0.0.0.0/0`), while a target in
/// those forms is already judged by the IPv4 address it embeds — name that network instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DenyNet {
    addr: IpAddr,
    prefix: u8,
}

impl DenyNet {
    /// One address.
    pub fn host(ip: IpAddr) -> DenyNet {
        let addr = canonical_ip(ip);
        DenyNet { addr, prefix: if addr.is_ipv4() { 32 } else { 128 } }
    }

    /// Whether `ip`, in any spelling, is in this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                (u32::from(n) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                (u128::from(n) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for DenyNet {
    type Err = String;
    fn from_str(s: &str) -> Result<DenyNet, String> {
        let bad = || format!("{s:?} is not an IP address or a network (1.2.3.4, 1.2.3.0/24, 2001:db8::/32)");
        let (ip, prefix) = match s.split_once('/') {
            None => (s, None),
            Some((ip, p)) => (ip, Some(p.parse::<u8>().map_err(|_| bad())?)),
        };
        let ip: IpAddr = ip.parse().map_err(|_| bad())?;
        let host = DenyNet::host(ip);
        let Some(p) = prefix else { return Ok(host) };
        // `::ffff:1.2.3.0/120` (or SIIT `::ffff:0:1.2.3.0/120`) is the IPv4 network `1.2.3.0/24`;
        // any other IPv6 form of an IPv4 network (`64:ff9b::/96` would be all of IPv4) is refused
        // rather than deny the internet.
        let p = match ip {
            IpAddr::V6(v6) if host.addr.is_ipv4() => {
                if v6.to_ipv4_mapped().is_none() && siit_v4(v6).is_none() {
                    return Err(format!("{s:?}: a NAT64, 6to4 or IPv4-compatible network stands for IPv4 addresses, which are checked as IPv4 already; name the IPv4 network itself (a.b.c.d/n)"));
                }
                p.checked_sub(96).ok_or_else(bad)?
            }
            _ => p,
        };
        if p > host.prefix {
            return Err(bad());
        }
        Ok(DenyNet { addr: host.addr, prefix: p })
    }
}

impl std::fmt::Display for DenyNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The IPv4 address an IPv6 one stands for — IPv4-mapped `::ffff:a.b.c.d`, SIIT
/// `::ffff:0:a.b.c.d`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-compatible `::a.b.c.d` — or
/// the address itself. Deny entries and fetch targets are compared in this form.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    if let Some(v4) = carried_v4(v6) {
        return IpAddr::V4(v4);
    }
    let s = v6.segments();
    if s[0..6] == [0, 0, 0, 0, 0, 0] && !(s[6] == 0 && s[7] <= 1) {
        return IpAddr::V4(v4_of(s[6], s[7]));
    }
    ip
}

fn v4_of(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

/// SIIT's IPv4-translated address `::ffff:0:a.b.c.d` (RFC 6145, RFC 7915): a translator on the
/// way turns it into the IPv4 address `a.b.c.d`.
fn siit_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    match v6.segments() {
        [0, 0, 0, 0, 0xffff, 0, hi, lo] => Some(v4_of(hi, lo)),
        _ => None,
    }
}

/// The IPv4 address a connection to `v6` reaches through a mapping or a translator, judged as that
/// address: IPv4-mapped `::ffff:0:0/96`, SIIT `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`.
fn carried_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| siit_v4(v6)) {
        return Some(v4);
    }
    let s = v6.segments();
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some(v4_of(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return Some(v4_of(s[1], s[2]));
    }
    None
}

/// Public unicast address that guest code may reach. IPv6: an address that carries IPv4 is judged
/// by it ([`carried_v4`]); anything else only inside global unicast `2000::/3` — never loopback,
/// link/site/unique local, multicast, IPv4-compatible, local-use or other NAT64 prefixes
/// (`64:ff9b:1::/48`, RFC 8215), discard-only, SRv6 or reserved blocks — and there not in the
/// special-purpose blocks that reach no web server: `2001::/23` (IETF protocol assignments: Teredo,
/// an obfuscated IPv4 inside, benchmarking, ORCHID, ORCHIDv2, DRIP, AMT, AS112, anycast),
/// documentation `2001:db8::/32` and `3fff::/20` (RFC 9637).
pub fn ip_is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = carried_v4(v6) {
                return v4_public(v4);
            }
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000 // global unicast 2000::/3
                && !(s[0] == 0x2001 && s[1] < 0x0200) // IETF protocol assignments 2001::/23
                && !(s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
                && !(s[0] == 0x3fff && s[1] < 0x1000) // documentation 3fff::/20
        }
    }
}

fn v4_public(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64/10
        || (o[0] == 169 && o[1] == 254) // link local, cloud metadata
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224) // multicast, reserved, broadcast
}

thread_local! {
    /// Set by the resolver when it refused every address of a host (ureq resolves on the calling thread).
    static DENIED: Cell<bool> = const { Cell::new(false) };
}

struct GuardResolver {
    policy: Arc<FetchPolicy>,
}

impl ureq::Resolver for GuardResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        let ok: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|a| self.policy.dev_allow.contains(a) || self.policy.allows(a))
            // `::ffff:a.b.c.d` is dialled as the IPv4 address it is: what was checked is what
            // the connection goes to, whatever form the URL or DNS gave.
            .map(|a| match a.ip() {
                IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => SocketAddr::new(canonical_ip(a.ip()), a.port()),
                _ => a,
            })
            .collect();
        if ok.is_empty() {
            DENIED.with(|d| d.set(true));
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "address not allowed for Spark fetch"));
        }
        Ok(ok)
    }
}

#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    method: Option<String>,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

pub struct Fetcher {
    policy: Arc<FetchPolicy>,
    follow: ureq::Agent,
    no_redirects: ureq::Agent,
}

const HOP_BY_HOP: &[&str] = &["host", "content-length", "connection", "transfer-encoding", "keep-alive", "upgrade", "te"];

impl Fetcher {
    /// The line for the app's log when a request of a call with `wall_left` to go timed out:
    /// only if this front's own ceiling was the shorter one and it asked for a note.
    pub fn timeout_line(&self, wall_left: Duration) -> Option<String> {
        let note = self.policy.timeout_note.as_ref()?;
        let t = self.policy.max_timeout;
        (t < wall_left).then(|| format!("fetch: timeout {} s{note} (the other server did not answer in time)", t.as_secs_f32()))
    }

    /// How many started requests one call may have uncollected ([`FetchPolicy::parallel_free`]).
    pub fn parallel_max(&self, free: bool) -> usize {
        if free { self.policy.parallel_free } else { self.policy.parallel_paid }
    }

    pub fn new(policy: FetchPolicy) -> Fetcher {
        let policy = Arc::new(policy);
        let build = |redirects| {
            ureq::AgentBuilder::new()
                .resolver(GuardResolver { policy: policy.clone() })
                .redirects(redirects)
                .user_agent("Uno-Spark/1")
                .build()
        };
        Fetcher { follow: build(policy.max_redirects), no_redirects: build(0), policy }
    }

    /// The head of an ABI v1 `spark.fetch` (JSON) as a typed one.
    pub fn v1_head(head: &[u8]) -> Result<ReqHead, ErrCode> {
        let h: Head = serde_json::from_slice(head).map_err(|_| ErrCode::BadArg)?;
        Ok(ReqHead { method: h.method.unwrap_or_else(|| "GET".into()), url: h.url, headers: h.headers })
    }

    /// The JSON head ABI v1 `spark.fetch` answers with.
    pub fn v1_resp_head(rh: &RespHead) -> Result<Vec<u8>, ErrCode> {
        serde_json::to_vec(&serde_json::json!({ "status": rh.status, "headers": rh.headers })).map_err(|_| ErrCode::Internal)
    }

    /// ABI v1 `spark.fetch`: JSON head in, JSON head out. `spark_name` and `free` go into a header
    /// so abuse reports can be traced to a Spark.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch(
        &self,
        head: &[u8],
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
    ) -> HostResult {
        let req = Fetcher::v1_head(head)?;
        let (rh, data) = self.fetch_typed(&req, body, secrets, nonce, spark_name, free, wall_left, max_body)?;
        Ok(HostReply::Http { head: Fetcher::v1_resp_head(&rh)?, body: data })
    }

    /// The one fetch path (ABI v1 `spark.fetch` and components' `wasi:http/outgoing-handler`):
    /// scheme and port policy, SSRF-guarded resolution, secret placeholders only to their hosts,
    /// no redirects for a request that carries a secret, size and time limits.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_typed(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
    ) -> Result<(RespHead, Vec<u8>), ErrCode> {
        self.fetch_typed_via(h, body, secrets, nonce, spark_name, free, wall_left, max_body, None)
    }

    /// [`Fetcher::fetch_typed`] through a Clean exit IP (`via`, crate::exit_ip) or, `None`, from
    /// the gateway's own address.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_typed_via(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
        via: Option<Via>,
    ) -> Result<(RespHead, Vec<u8>), ErrCode> {
        let timeout = wall_left.min(self.policy.max_timeout);
        if timeout.is_zero() {
            return Err(ErrCode::Timeout);
        }
        let out = self.outgoing(h, body, secrets, nonce, spark_name, free, max_body, via)?;
        let (rh, resp) = out.send(timeout)?;
        let mut data = Vec::new();
        resp.into_reader().take(max_body as u64 + 1).read_to_end(&mut data).map_err(|_| ErrCode::Unavailable)?;
        if data.len() > max_body {
            return Err(ErrCode::TooLarge);
        }
        Ok((rh, data))
    }

    /// The same request, but the answer's body is not read here: it is handed over as a reader
    /// for the front to pass on to the client as it arrives (docs/STREAMING.md). The guest waits
    /// for the head only, within its own budget (`wall_left`, this front's fetch ceiling); the
    /// body may then take up to `stream_max` from now, which no read outlives.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_stream(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
        stream_max: Duration,
    ) -> Result<(RespHead, Box<dyn Read + Send>), ErrCode> {
        self.fetch_stream_via(h, body, secrets, nonce, spark_name, free, wall_left, max_body, stream_max, None)
    }

    /// [`Fetcher::fetch_stream`] through a Clean exit IP (`via`) or from the gateway's address.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_stream_via(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
        stream_max: Duration,
        via: Option<Via>,
    ) -> Result<(RespHead, Box<dyn Read + Send>), ErrCode> {
        let wait = wall_left.min(self.policy.max_timeout);
        if wait.is_zero() {
            return Err(ErrCode::Timeout);
        }
        let out = self.outgoing(h, body, secrets, nonce, spark_name, free, max_body, via)?;
        // The request's own deadline is the stream's; the guest stops waiting for the head at its
        // budget, and a head that comes later is dropped with its connection.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("spark-stream-open".into())
            .spawn(move || {
                let _ = tx.send(out.send(stream_max));
            })
            .map_err(|_| ErrCode::Internal)?;
        let (rh, resp) = match rx.recv_timeout(wait) {
            Ok(r) => r?,
            Err(_) => return Err(ErrCode::Timeout),
        };
        Ok((rh, Box::new(resp.into_reader())))
    }

    /// Start the request and return at once (docs/PARALLEL_FETCH_PLAN.md, option C): every check
    /// of [`Fetcher::fetch_typed`] — scheme, secret placeholders, body size — happens here, on the
    /// caller's thread, before anything is sent; then a thread `spark-fetch-<id>` sends it through
    /// the same guarded agent (the SSRF resolver runs on that thread, as it does for
    /// `fetch_stream`), reads the body up to `max_body` and reports `(id, result)` on `done`.
    /// A target written as an IP address is judged here too, so an address the guard refuses
    /// (`http://169.254.169.254/`) is refused at once, as the start's answer; a name is resolved
    /// and judged by the guard on the request's thread, and a refusal there is its answer.
    /// The request's deadline is `wall_left` (capped by the front's ceiling), the body included,
    /// so the thread ends by then whatever happens to the call; `cancel` set skips reading a body
    /// nobody will take. Refused with `Limit` when the process has `threads_max` requests in flight.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
        id: u32,
        done: Sender<(u32, FetchResult)>,
        cancel: Arc<AtomicBool>,
    ) -> Result<(), ErrCode> {
        self.start_via(h, body, secrets, nonce, spark_name, free, wall_left, max_body, id, done, cancel, None)
    }

    /// [`Fetcher::start`] through a Clean exit IP (`via`) or from the gateway's address.
    #[allow(clippy::too_many_arguments)]
    pub fn start_via(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        wall_left: Duration,
        max_body: usize,
        id: u32,
        done: Sender<(u32, FetchResult)>,
        cancel: Arc<AtomicBool>,
        via: Option<Via>,
    ) -> Result<(), ErrCode> {
        let timeout = wall_left.min(self.policy.max_timeout);
        if timeout.is_zero() {
            return Err(ErrCode::Timeout);
        }
        let out = self.outgoing(h, body, secrets, nonce, spark_name, free, max_body, via)?;
        if let Some(a) = literal_addr(&out.url)
            && !(self.policy.dev_allow.contains(&a) || self.policy.allows(&a))
        {
            return Err(ErrCode::Denied);
        }
        let threads = self.policy.threads.clone();
        if threads.fetch_add(1, Ordering::AcqRel) >= self.policy.threads_max {
            threads.fetch_sub(1, Ordering::AcqRel);
            return Err(ErrCode::Limit);
        }
        /// Gives the thread's place back however the thread ends.
        struct Slot(Arc<AtomicUsize>);
        impl Drop for Slot {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let slot = Slot(threads);
        std::thread::Builder::new()
            .name(format!("spark-fetch-{id}"))
            .spawn(move || {
                let _slot = slot;
                let r = out.send(timeout).and_then(|(rh, resp)| {
                    if cancel.load(Ordering::Acquire) {
                        return Err(ErrCode::Unavailable);
                    }
                    let mut data = Vec::new();
                    resp.into_reader().take(max_body as u64 + 1).read_to_end(&mut data).map_err(|e| {
                        if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock { ErrCode::Timeout } else { ErrCode::Unavailable }
                    })?;
                    if data.len() > max_body {
                        return Err(ErrCode::TooLarge);
                    }
                    Ok((rh, data))
                });
                let _ = done.send((id, r));
            })
            .map(|_| ())
            .map_err(|_| ErrCode::Internal)
    }

    /// Checks and builds a request without sending it (see [`Fetcher::fetch_typed`]).
    #[allow(clippy::too_many_arguments)]
    fn outgoing(
        &self,
        h: &ReqHead,
        body: &[u8],
        secrets: &Secrets,
        nonce: &str,
        spark_name: &str,
        free: bool,
        max_body: usize,
        via: Option<Via>,
    ) -> Result<Outgoing, ErrCode> {
        let parsed = url::Url::parse(&h.url).map_err(|_| ErrCode::BadArg)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ErrCode::Denied);
        }
        let host = parsed.host_str().ok_or(ErrCode::BadArg)?.to_string();
        // `host_str` is lowercased; placeholders are uppercase. A placeholder in the host would be
        // expanded into the hostname (DNS, SNI, Host header) of a wildcard-allowed domain.
        if host.to_ascii_lowercase().contains("__uno_secret_") {
            return Err(ErrCode::Denied);
        }
        if body.len() > max_body {
            return Err(ErrCode::TooLarge);
        }
        let (url, n_url) = secrets.substitute(h.url.as_bytes(), &host, nonce)?;
        let url = String::from_utf8(url).map_err(|_| ErrCode::BadArg)?;
        // Substitution may only change the path, query or credentials, never where the request goes.
        let after = url::Url::parse(&url).map_err(|_| ErrCode::BadArg)?;
        if after.scheme() != parsed.scheme() || after.host_str() != parsed.host_str() || after.port_or_known_default() != parsed.port_or_known_default() {
            return Err(ErrCode::Denied);
        }
        let mut used_secret = n_url > 0;
        let mut headers = Vec::with_capacity(h.headers.len() + 1);
        for (k, v) in &h.headers {
            if HOP_BY_HOP.contains(&k.to_ascii_lowercase().as_str()) {
                continue;
            }
            let (v, n) = secrets.substitute(v.as_bytes(), &host, nonce)?;
            used_secret |= n > 0;
            headers.push((k.clone(), String::from_utf8(v).map_err(|_| ErrCode::BadArg)?));
        }
        let (body, n_body) = secrets.substitute(body, &host, nonce)?;
        used_secret |= n_body > 0;
        let method = h.method.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS") {
            return Err(ErrCode::BadArg);
        }
        // Through a Clean exit IP the request leaves as an ordinary connection: no mark of ours
        // (sites see a regular provider); the gateway's journal keeps the trace.
        if via.is_none() {
            headers.push(("X-Uno-Spark".into(), format!("{spark_name}{}", if free { "; free" } else { "" })));
        }
        // A request that carries a secret never follows redirects: the next hop could be another host.
        let agent = if used_secret { self.no_redirects.clone() } else { self.follow.clone() };
        let follow = if used_secret { 0 } else { self.policy.max_redirects };
        Ok(Outgoing { agent, method, url, headers, body, via, follow, policy: self.policy.clone() })
    }
}

/// The address of a URL whose host is an IP address (no resolution), with its port.
fn literal_addr(url: &str) -> Option<SocketAddr> {
    let u = url::Url::parse(url).ok()?;
    let ip = match u.host()? {
        url::Host::Ipv4(v4) => IpAddr::V4(v4),
        url::Host::Ipv6(v6) => IpAddr::V6(v6),
        url::Host::Domain(_) => return None,
    };
    Some(SocketAddr::new(ip, u.port_or_known_default()?))
}

/// A checked request, ready to go (secrets already in place).
struct Outgoing {
    agent: ureq::Agent,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Through a Clean exit IP: the route and the request's place in flight (held until the
    /// request is done, the body included — the `Outgoing` lives that long).
    via: Option<Via>,
    /// Redirects this request may follow (0 with a secret in it).
    follow: u32,
    policy: Arc<FetchPolicy>,
}

/// Whether a request through an exit address may go to `url`: the scheme, an allowed port, and
/// every address the name has here public and in no deny entry. The proxy resolves the name
/// itself (so a site answers as it does in that country); this is the same guard the direct path
/// applies, on our side of the proxy.
fn via_target_ok(policy: &FetchPolicy, url: &url::Url) -> Result<(), ErrCode> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ErrCode::Denied);
    }
    let port = url.port_or_known_default().ok_or(ErrCode::BadArg)?;
    let addrs: Vec<SocketAddr> = match url.host().ok_or(ErrCode::BadArg)? {
        url::Host::Ipv4(v4) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        url::Host::Ipv6(v6) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        url::Host::Domain(d) => (d, port).to_socket_addrs().map_err(|_| ErrCode::Unavailable)?.collect(),
    };
    if addrs.is_empty() || !addrs.iter().all(|a| policy.dev_allow.contains(a) || policy.allows(a)) {
        return Err(ErrCode::Denied);
    }
    Ok(())
}

/// A redirect status the fetcher follows itself on the exit path.
fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

impl Outgoing {
    /// Sends and reads the head; `timeout` is the whole request's deadline, the body included.
    fn send(self, timeout: Duration) -> Result<(RespHead, ureq::Response), ErrCode> {
        if self.via.is_some() {
            return self.send_via(timeout);
        }
        let mut req = self.agent.request(&self.method, &self.url).timeout(timeout);
        for (k, v) in &self.headers {
            req = req.set(k, v);
        }
        DENIED.with(|d| d.set(false));
        let resp = match req.send_bytes(&self.body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                if DENIED.with(|d| d.get()) {
                    return Err(ErrCode::Denied);
                }
                let msg = t.to_string().to_ascii_lowercase();
                return Err(if msg.contains("timed out") || msg.contains("timeout") { ErrCode::Timeout } else { ErrCode::Unavailable });
            }
        };
        Ok((head_of(&resp)?, resp))
    }

    /// The exit path: through the route's proxy, following redirects here — each hop checked by
    /// [`via_target_ok`] before it is sent, within the same deadline.
    fn send_via(self, timeout: Duration) -> Result<(RespHead, ureq::Response), ErrCode> {
        let Outgoing { mut method, url, mut headers, mut body, via, follow, policy, .. } = self;
        let via = via.expect("send_via is the exit path");
        let route = via.route.clone();
        let deadline = std::time::Instant::now() + timeout;
        let mut url = url::Url::parse(&url).map_err(|_| ErrCode::BadArg)?;
        let mut hop = 0;
        loop {
            via_target_ok(&policy, &url)?;
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(ErrCode::Timeout);
            }
            let agent = if url.scheme() == "https" { &route.agent_https } else { &route.agent_http };
            let mut req = agent.request(&method, url.as_str()).timeout(left);
            for (k, v) in &headers {
                req = req.set(k, v);
            }
            // https: the credentials go with our CONNECT (exit_ip::TunnelTls); a plain-http
            // request goes to the proxy as is and carries them in this header.
            if url.scheme() == "http" && !route.proxy_basic().is_empty() {
                req = req.set("Proxy-Authorization", route.proxy_basic());
            }
            let resp = match req.send_bytes(&body) {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(ureq::Error::Transport(t)) => {
                    let msg = t.to_string().to_ascii_lowercase();
                    return Err(if msg.contains("timed out") || msg.contains("timeout") { ErrCode::Timeout } else { ErrCode::Unavailable });
                }
            };
            let status = resp.status();
            let next = if is_redirect(status) && hop < follow { resp.header("location").and_then(|l| url.join(l).ok()) } else { None };
            let Some(next) = next else {
                drop(via.ticket);
                // The ticket is given back with the head: the body is read under the call's own
                // limits; what counts against the account is requests, not their length.
                return Ok((head_of(&resp)?, resp));
            };
            hop += 1;
            if status == 303 || (matches!(status, 301 | 302) && method == "POST") {
                method = "GET".into();
                body.clear();
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
            }
            // Another site never gets what was meant for this one.
            if next.host_str() != url.host_str() || next.port_or_known_default() != url.port_or_known_default() {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie"));
            }
            url = next;
        }
    }
}

/// The answer's head as the guest gets it.
fn head_of(resp: &ureq::Response) -> Result<RespHead, ErrCode> {
    let status = resp.status();
    let mut rh: Vec<(String, String)> = Vec::new();
    // `headers_names` has a name once per field: each name's values are taken once, at its first
    // field (else three `set-cookie` lines would come out nine times)
    let mut seen: Vec<String> = Vec::new();
    for name in resp.headers_names() {
        if seen.contains(&name) {
            continue;
        }
        for v in resp.all(&name) {
            rh.push((name.clone(), v.to_string()));
        }
        seen.push(name);
    }
    // A head holds `spark_proto::MAX_PAIRS` headers at most (ureq itself gives up at 100
    // header fields): never an answer the cell system would not decode.
    if rh.len() > spark_proto::MAX_PAIRS {
        return Err(ErrCode::TooLarge);
    }
    Ok(RespHead { status, headers: rh })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_answer_header_reaches_the_guest_once_per_field() {
        let r: ureq::Response = "HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nContent-Type: text/plain\r\nSet-Cookie: b=2\r\nSet-Cookie: c=3\r\n\r\n".parse().unwrap();
        let h = head_of(&r).unwrap();
        let cookies: Vec<&str> = h.headers.iter().filter(|(k, _)| k == "set-cookie").map(|(_, v)| v.as_str()).collect();
        assert_eq!(cookies, ["a=1", "b=2", "c=3"]);
        assert_eq!(h.headers.len(), 4, "{:?}", h.headers);
    }

    #[test]
    fn private_and_special_addresses_are_blocked() {
        for ip in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1",
            "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fd00::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "::7f00:1",
        ] {
            assert!(!ip_is_public(ip.parse().unwrap()), "{ip} must be blocked");
        }
        for ip in ["1.1.1.1", "149.154.167.220", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1"] {
            assert!(ip_is_public(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    /// Placeholders never reach the authority, whatever their case after URL normalization,
    /// even for a secret allowed on `*.example.com` (refused before any network I/O).
    #[test]
    fn secret_placeholder_in_host_is_refused() {
        use crate::secrets::Secret;
        let mut secrets = Secrets::default();
        secrets.insert("X", Secret { value: b"leak".to_vec(), hosts: vec!["*.example.com".into()], readable: false }).unwrap();
        let ph = Secrets::placeholder("X", "n0nce");
        let f = Fetcher::new(FetchPolicy::default());
        for url in [format!("https://{ph}.example.com/"), format!("https://a.{ph}.example.com/x"), format!("https://{}.example.com/", ph.to_ascii_lowercase())] {
            let head = ReqHead { method: "GET".into(), url: url.clone(), headers: vec![] };
            let r = f.fetch_typed(&head, b"", &secrets, "n0nce", "t", true, Duration::from_secs(1), 1 << 20);
            assert_eq!(r.err(), Some(ErrCode::Denied), "{url}");
        }
    }

    #[test]
    fn resolver_refuses_private_targets_and_bad_ports() {
        let r = GuardResolver { policy: Arc::new(FetchPolicy::default()) };
        use ureq::Resolver;
        assert!(r.resolve("127.0.0.1:80").is_err());
        assert!(r.resolve("169.254.169.254:80").is_err());
        assert!(r.resolve("[::1]:443").is_err());
        assert!(r.resolve("1.1.1.1:22").is_err());
        assert!(r.resolve("1.1.1.1:443").is_ok());
        let dev = GuardResolver {
            policy: Arc::new(FetchPolicy { dev_allow: vec!["127.0.0.1:18080".parse().unwrap()], ..Default::default() }),
        };
        assert!(dev.resolve("127.0.0.1:18080").is_ok());
        assert!(dev.resolve("127.0.0.1:18081").is_err());
    }

    /// A deny entry `203.0.114.7` once refused `http://203.0.114.7/` but let
    /// `http://[::ffff:203.0.114.7]:443/` through. Every spelling of a denied address is
    /// refused now, before any connection.
    #[test]
    fn a_deny_entry_holds_for_every_spelling_of_the_address() {
        let policy = FetchPolicy { deny: vec!["203.0.114.7".parse().unwrap()], ..Default::default() };
        let r = GuardResolver { policy: Arc::new(policy) };
        use ureq::Resolver;
        for netloc in [
            "203.0.114.7:443",
            "[::ffff:203.0.114.7]:443",
            "[::ffff:cb00:7207]:443",
            "[64:ff9b::cb00:7207]:443",
            "[2002:cb00:7207::1]:443",
            "[::cb00:7207]:443",
        ] {
            assert!(r.resolve(netloc).is_err(), "{netloc} must be refused");
        }
        assert!(r.resolve("203.0.114.8:443").is_ok());
        // An operator's infrastructure entries (a front's SPARK_FETCH_DENY), in the forms an app
        // may write them. Public addresses on purpose: the documentation ranges (RFC 5737) are
        // refused as non-public anyway and would not show that the deny list does it.
        let infra = ["203.0.114.10:443", "[::ffff:203.0.114.10]:443", "[::ffff:cb00:720a]:80", "198.51.101.10:443", "[::ffff:198.51.101.10]:8080"];
        let open = GuardResolver { policy: Arc::new(FetchPolicy::default()) };
        for netloc in infra {
            assert!(open.resolve(netloc).is_ok(), "{netloc} is public: only a deny entry refuses it");
        }
        let deny = FetchPolicy { deny: vec!["203.0.114.10".parse().unwrap(), "198.51.101.10".parse().unwrap()], ..Default::default() };
        let d = GuardResolver { policy: Arc::new(deny) };
        for netloc in infra {
            assert!(d.resolve(netloc).is_err(), "{netloc} must be refused");
        }
        // The code itself names no addresses.
        assert!(FetchPolicy::default().deny.is_empty());
    }

    /// An allowed IPv4-mapped target is dialled as plain IPv4: what was checked is what is used.
    #[test]
    fn a_mapped_address_is_dialled_as_ipv4() {
        let r = GuardResolver { policy: Arc::new(FetchPolicy::default()) };
        use ureq::Resolver;
        let got = r.resolve("[::ffff:1.1.1.1]:443").unwrap();
        assert_eq!(got, vec!["1.1.1.1:443".parse::<SocketAddr>().unwrap()]);
        // Embedded private addresses stay refused in every form.
        for netloc in ["[::ffff:10.0.0.1]:443", "[64:ff9b::a00:1]:443", "[64:ff9b:1::a00:1]:443", "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:443", "[::ffff:169.254.169.254]:80"] {
            assert!(r.resolve(netloc).is_err(), "{netloc} must be refused");
        }
    }

    #[test]
    fn deny_networks_parse_and_match() {
        let n: DenyNet = "10.77.0.0/16".parse().unwrap();
        assert!(n.contains("10.77.3.4".parse().unwrap()));
        assert!(n.contains("::ffff:10.77.3.4".parse().unwrap()));
        assert!(!n.contains("10.78.0.1".parse().unwrap()));
        let n: DenyNet = "::ffff:198.51.100.0/120".parse().unwrap();
        assert_eq!(n.to_string(), "198.51.100.0/24");
        assert!(n.contains("198.51.100.10".parse().unwrap()));
        let n: DenyNet = "2001:db8::/32".parse().unwrap();
        assert!(n.contains("2001:db8:1:2::3".parse().unwrap()));
        assert!(!n.contains("2001:db9::1".parse().unwrap()));
        assert!(!n.contains("1.2.3.4".parse().unwrap()));
        let all: DenyNet = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        assert_eq!("1.2.3.4".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        // A NAT64/6to4/compatible *host* is the IPv4 address it embeds; such a *network* is refused
        // (`64:ff9b::/96` would have been `0.0.0.0/0`: no fetch at all).
        assert_eq!("64:ff9b::1.2.3.4".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        assert_eq!("2002:102:304::".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        for bad in ["", "1.2.3", "1.2.3.4/33", "::1/129", "1.2.3.4/x", "host.example", "::ffff:1.2.3.4/95", "64:ff9b::/96", "64:ff9b::/120", "2002::/16", "::1.2.3.0/120"] {
            let r = bad.parse::<DenyNet>();
            assert!(r.is_err(), "{bad:?} must not parse: {r:?}");
            assert!(!r.is_ok_and(|n| n.contains("8.8.8.8".parse().unwrap())));
        }
        // The live list is consulted too, and a replacement is seen at once.
        let p = FetchPolicy::default();
        let a: SocketAddr = "203.0.114.7:443".parse().unwrap();
        assert!(p.allows(&a));
        *p.deny_live.write().unwrap() = vec!["203.0.114.0/24".parse().unwrap()];
        assert!(!p.allows(&a));
        assert!(!p.allows(&"[::ffff:203.0.114.7]:443".parse().unwrap()));
        p.deny_live.write().unwrap().clear();
        assert!(p.allows(&a));
    }

    /// B4: IPv6 spellings that once passed the guard (the node's `siit_and_non_global_ipv6_are_refused`).
    /// SIIT `::ffff:0:a.b.c.d` is judged by the IPv4 address it carries; IPv6 outside global
    /// unicast `2000::/3` is refused, and so are the special-purpose blocks inside it
    /// (`2001::/23`, `2001:db8::/32`, `3fff::/20`). On this gateway they reached the socket.
    #[test]
    fn siit_and_non_global_ipv6_are_refused() {
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let r = GuardResolver { policy: Arc::new(FetchPolicy::default()) };
        use ureq::Resolver;
        for a in [
            // SIIT (RFC 6145/7915) around private IPv4
            "::ffff:0:127.0.0.1", "::ffff:0:169.254.169.254", "::ffff:0:10.0.0.1", "::ffff:0:100.64.0.1", "::ffff:0:0.0.0.0",
            "::ffff:0:192.168.1.1", "::ffff:0:203.0.113.5",
            // outside 2000::/3: NAT64 neighbours that are not 64:ff9b::/96, reserved and unassigned blocks
            "64:ff9b:0:1::127.0.0.1", "64:ff9b:0:1::1.1.1.1", "64:ff9b:1::1.1.1.1", "64:ff9b:1:ffff::1", "::1:0:0:1", "::1:1.1.1.1",
            "100::1", "100:0:0:1::1", "4000::", "4000::1", "5f00::1", "8000::1", "e000::1", "fe00::1", "fec0::1", "ff02::1",
            // inside 2000::/3 but not global: documentation 3fff::/20 (RFC 9637), the IETF block 2001::/23
            // (ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28, DRIP 2001:30::/28, AMT, AS112, anycast)
            "3fff::1", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:10::1", "2001:1f:ffff::1", "2001:20::1", "2001:2f:ffff::1",
            "2001:30::1", "2001:3f:ffff::1", "2001:1::1", "2001:3::1", "2001:4:112::1", "2001:1ff:ffff::1",
        ] {
            assert!(!ip_is_public(ip(a)), "{a} must not be public");
            assert!(r.resolve(&format!("[{a}]:443")).is_err(), "{a} must be refused");
        }
        for a in [
            "::ffff:0:1.1.1.1", "64:ff9b::101:101", "2002:101:101::1", "2001:200::1", "2001:4860:4860::8888", "2620:4f:8000::1",
            "2a00:1450:4001::1", "3fff:1000::1", "3ffe::1", "2606:4700::1111",
        ] {
            assert!(ip_is_public(ip(a)), "{a} must be public");
        }
        assert_eq!(canonical_ip(ip("::ffff:0:1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(canonical_ip(ip("::ffff:0:0.0.0.0")), ip("0.0.0.0"));
        // an infra deny entry holds for the SIIT spelling, and a SIIT network is an IPv4 one, as mapped
        let d = GuardResolver { policy: Arc::new(FetchPolicy { deny: vec!["203.0.114.7".parse().unwrap()], ..Default::default() }) };
        for netloc in ["[::ffff:0:203.0.114.7]:443", "[::ffff:0:cb00:7207]:443"] {
            assert!(d.resolve(netloc).is_err(), "{netloc} must be refused");
        }
        assert!(r.resolve("[::ffff:0:203.0.114.7]:443").is_ok());
        let n: DenyNet = "::ffff:0:198.51.100.0/120".parse().unwrap();
        assert_eq!(n.to_string(), "198.51.100.0/24");
        assert!(n.contains(ip("198.51.100.9")) && n.contains(ip("::ffff:0:198.51.100.9")) && n.contains(ip("::ffff:198.51.100.9")));
        assert_eq!("::ffff:0:1.2.3.4".parse::<DenyNet>().unwrap().to_string(), "1.2.3.4/32");
        assert!("::ffff:0:0:0/95".parse::<DenyNet>().is_err());
        assert!(DenyNet::host(ip("1.2.3.4")).contains(ip("::ffff:0:1.2.3.4")));
        // a redirect or a URL to a SIIT loopback is refused before any connection
        let f = Fetcher::new(FetchPolicy::default());
        for url in ["http://[::ffff:0:127.0.0.1]/", "http://[::ffff:0:a9fe:a9fe]/latest/meta-data/", "http://[3fff::1]/", "http://[64:ff9b:0:1::7f00:1]/"] {
            let head = ReqHead { method: "GET".into(), url: url.into(), headers: vec![] };
            let r = f.fetch_typed(&head, b"", &Secrets::default(), "n", "t", true, Duration::from_secs(2), 1 << 20);
            assert_eq!(r.err(), Some(ErrCode::Denied), "{url}");
        }
    }

    /// A redirect is a new connection through the same guard: a public first hop cannot hand
    /// the request to loopback, to a mapped loopback, or to a denied address.
    #[test]
    fn a_redirect_to_a_refused_address_is_refused() {
        for to in ["http://127.0.0.1:80/healthz", "http://[::ffff:127.0.0.1]:80/", "http://169.254.169.254/latest/meta-data/", "https://[::ffff:198.51.100.10]/", "http://localhost/"] {
            let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = srv.local_addr().unwrap();
            let loc = to.to_string();
            let t = std::thread::spawn(move || {
                use std::io::Write;
                let (mut s, _) = srv.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = write!(s, "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            });
            let f = Fetcher::new(FetchPolicy { dev_allow: vec![addr], deny: vec!["198.51.100.10".parse().unwrap()], ..Default::default() });
            let head = ReqHead { method: "GET".into(), url: format!("http://{addr}/"), headers: vec![] };
            let r = f.fetch_typed(&head, b"", &Secrets::default(), "n", "t", true, Duration::from_secs(5), 1 << 20);
            assert_eq!(r.err(), Some(ErrCode::Denied), "redirect to {to}");
            t.join().unwrap();
        }
    }

    /// The seL4 preview's ceiling (`SPARK_FETCH_TIMEOUT_S`): a server that never answers costs the
    /// call that long, not its whole wall budget, and the app's log says why.
    #[test]
    fn the_fronts_fetch_ceiling_cuts_a_silent_server_and_is_named_in_the_log() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let policy = FetchPolicy { dev_allow: vec![addr], max_timeout: Duration::from_secs(1), timeout_note: Some(" on the seL4 preview".into()), ..Default::default() };
        let f = Fetcher::new(policy);
        let head = ReqHead { method: "GET".into(), url: format!("http://{addr}/"), headers: vec![] };
        let t0 = std::time::Instant::now();
        let r = f.fetch_typed(&head, b"", &Secrets::default(), "n", "t", true, Duration::from_secs(8), 1 << 20);
        assert_eq!(r.err(), Some(ErrCode::Timeout));
        assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
        assert_eq!(f.timeout_line(Duration::from_secs(8)).as_deref(), Some("fetch: timeout 1 s on the seL4 preview (the other server did not answer in time)"));
        // The call's own wall budget was the shorter one: that is not the front's ceiling.
        assert_eq!(f.timeout_line(Duration::from_millis(900)), None);
        // The preview (no note) logs nothing extra.
        assert_eq!(Fetcher::new(FetchPolicy::default()).timeout_line(Duration::from_secs(8)), None);
    }
}
