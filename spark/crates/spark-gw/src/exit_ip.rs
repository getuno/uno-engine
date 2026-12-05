// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean exit IP for outgoing `fetch`: an app can go
//! online from an address at a regular internet provider in a country of its owner's choice
//! instead of the gateway's data-center address — the app's setting `exit_ip` (`DE`), or one
//! request's header `X-Uno-Exit-IP: DE` / `off`, which is never sent on.
//!
//! Where the address comes from is the front's business ([`ExitRoutes`]: spark-serve asks the Uno
//! console): the account's own address in that country (a computer's Clean exit IP), or else
//! Uno's shared address there (the pool). The pool is the free step, so it is guarded here from
//! day one ([`ExitGuard`]): reading only (GET/HEAD — no sign-ins, no forms), a daily number of
//! requests per account, two at once, and a "fan-out" watch like the nodes' FANOUT alert — an
//! account that walks more than N different sites in a window loses the pool for a while.
//! The account's own address has only the concurrency ceiling: it is theirs, paid for.
//!
//! The proxy's credentials live in the route only (never in a log, an app or an answer); the
//! request goes as HTTP CONNECT (https) or absolute-form (http) to the provider's port, which
//! takes both (checked on an ISP proxy address). The CONNECT is ours ([`TunnelTls`]), not ureq's:
//! ureq 2 writes `Proxy-Authorization: basic …` in lower case, and at least one provider closes
//! such a tunnel without a word (`basic` → EOF, `Basic` → 200).

use spark_proto::ErrCode;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The request header that picks the exit of one request (`DE`, `US`, … or `off`). Removed before
/// the request is sent.
pub const EXIT_HEADER: &str = "x-uno-exit-ip";

/// A country code as apps write it: two ASCII letters, upper-cased (`de` → `DE`). `off`, `none`
/// and an empty value are "no exit address" (`Ok(None)`).
pub fn parse_country(v: &str) -> Result<Option<String>, String> {
    let v = v.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Ok(Some(v.to_ascii_uppercase()));
    }
    Err(format!("exit_ip {v:?}: a two-letter country code (DE, US, JP…) or \"off\""))
}

/// One exit address an account may use now.
pub struct ExitRoute {
    /// `DE`, `US`…
    pub country: String,
    /// The account's own address (`true`) or Uno's shared one (the pool, guarded).
    pub own: bool,
    /// The address sites see, when the console knows it (logs, `GET /v1/apps/<name>/exit-ip`).
    pub exit_ip: String,
    proxy_addr: SocketAddr,
    /// `Basic …`: the provider's credentials ("" — none), for a plain-http request's header and
    /// for our CONNECT.
    proxy_basic: String,
    /// Sends a plain-http request through this address: the proxy set (no credentials: the
    /// fetcher adds the header), no redirects (the fetcher follows them, checking every hop).
    pub(crate) agent_http: ureq::Agent,
    /// Sends an https request: every connection goes to the proxy ([`TunnelResolver`]) and becomes
    /// a tunnel to the site before TLS starts ([`TunnelTls`]); no redirects either.
    pub(crate) agent_https: ureq::Agent,
}

impl std::fmt::Debug for ExitRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExitRoute").field("country", &self.country).field("own", &self.own).field("exit_ip", &self.exit_ip).finish_non_exhaustive()
    }
}

/// Only what the proxy URL can carry without escaping (ureq splits `user:pass@host:port` as is).
fn plain_cred(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~+=".contains(&b))
}

impl ExitRoute {
    /// A route through `host:port` (an IP address: the console gives addresses, so nothing here
    /// depends on DNS) with these credentials. `user` empty — a proxy without them.
    pub fn new(country: &str, own: bool, exit_ip: &str, host: IpAddr, port: u16, user: &str, pass: &str) -> Result<ExitRoute, String> {
        if !crate::fetch::ip_is_public(host) {
            return Err("exit route: the proxy is not a public address".into());
        }
        Self::build(country, own, exit_ip, host, port, user, pass)
    }

    /// DEV and tests only: a proxy on this machine (loopback), which [`ExitRoute::new`] refuses.
    pub fn dev_local(country: &str, own: bool, port: u16, user: &str, pass: &str) -> Result<ExitRoute, String> {
        Self::build(country, own, "", IpAddr::from([127, 0, 0, 1]), port, user, pass)
    }

    /// DEV and tests only: a proxy at a private address as the seL4 node sees it (the emulator's
    /// host, 10.0.2.2: `spark-gw edgecheck`); the node goes there only if its image allows that
    /// address (`SPARK_NET_FETCH_DEV_ALLOW`, empty in every default build).
    pub fn dev_at(country: &str, own: bool, host: IpAddr, port: u16, user: &str, pass: &str) -> Result<ExitRoute, String> {
        Self::build(country, own, "", host, port, user, pass)
    }

    fn build(country: &str, own: bool, exit_ip: &str, host: IpAddr, port: u16, user: &str, pass: &str) -> Result<ExitRoute, String> {
        let country = parse_country(country)?.ok_or("exit route: no country")?;
        if port == 0 {
            return Err("exit route: no port".into());
        }
        let creds = match (user.is_empty(), pass.is_empty()) {
            (true, true) => String::new(),
            _ if plain_cred(user) && plain_cred(pass) => format!("{user}:{pass}@"),
            _ => return Err("exit route: credentials with characters a proxy URL cannot carry".into()),
        };
        let shown = match host {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        };
        let proxy = ureq::Proxy::new(format!("http://{shown}:{port}")).map_err(|e| format!("exit route: {e}"))?;
        let proxy_addr = SocketAddr::new(host, port);
        let proxy_basic = if creds.is_empty() {
            String::new()
        } else {
            use base64::Engine as _;
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
        };
        let agent_http = no_pool(ureq::AgentBuilder::new())
            .proxy(proxy)
            .resolver(PinnedResolver(proxy_addr))
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .build();
        let agent_https = no_pool(ureq::AgentBuilder::new())
            .resolver(TunnelResolver(proxy_addr))
            .tls_connector(Arc::new(TunnelTls { basic: proxy_basic.clone() }))
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .build();
        Ok(ExitRoute { country, own, exit_ip: exit_ip.to_string(), proxy_addr, proxy_basic, agent_http, agent_https })
    }

    /// The `Proxy-Authorization` value for a plain-http request ("" — none).
    pub(crate) fn proxy_basic(&self) -> &str {
        &self.proxy_basic
    }

    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy_addr
    }
}

/// A route's agents keep no connection for later: each request through the provider gets a
/// connection of its own. A kept one goes stale — the provider drops an idle tunnel after about a
/// minute, and the next request on it failed at once (seen in production: "NetworkError" in the app on the
/// first fetch to each site after a pause of a minute or more, the shared address and own ones
/// alike; the https agent pools like a direct one, its proxy being our resolver and connector).
fn no_pool(b: ureq::AgentBuilder) -> ureq::AgentBuilder {
    b.max_idle_connections(0).max_idle_connections_per_host(0)
}

/// The resolver of a route's plain-http agent: the proxy's address (with a proxy set, ureq
/// resolves only the proxy).
struct PinnedResolver(SocketAddr);

impl ureq::Resolver for PinnedResolver {
    fn resolve(&self, _netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

thread_local! {
    /// The site an https connection of this thread is for: set by [`TunnelResolver`], read by
    /// [`TunnelTls`] right after — ureq resolves and connects on the calling thread, in turn.
    static TUNNEL_TO: RefCell<Option<(String, u16)>> = const { RefCell::new(None) };
}

/// The resolver of a route's https agent: notes the site (`host:port`) and connects to the proxy.
struct TunnelResolver(SocketAddr);

impl ureq::Resolver for TunnelResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let (host, port) = netloc.rsplit_once(':').ok_or_else(|| std::io::Error::other("exit ip: no port"))?;
        let port: u16 = port.parse().map_err(|_| std::io::Error::other("exit ip: bad port"))?;
        TUNNEL_TO.with(|t| *t.borrow_mut() = Some((host.to_string(), port)));
        Ok(vec![self.0])
    }
}

/// ureq's own TLS settings (rustls, ring, the webpki roots), built once.
fn tls_config() -> Arc<ureq::rustls::ClientConfig> {
    static C: OnceLock<Arc<ureq::rustls::ClientConfig>> = OnceLock::new();
    C.get_or_init(|| {
        let roots = ureq::rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let c = ureq::rustls::ClientConfig::builder_with_provider(ureq::rustls::crypto::ring::default_provider().into())
            .with_protocol_versions(&[&ureq::rustls::version::TLS12, &ureq::rustls::version::TLS13])
            .expect("ring supports TLS 1.2 and 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(c)
    })
    .clone()
}

/// Opens the tunnel on the connection to the proxy (`CONNECT host:port` with `Basic`), then TLS
/// to the site inside it, as ureq would do on a direct connection.
struct TunnelTls {
    basic: String,
}

/// Reads the proxy's answer to CONNECT up to its blank line (a byte at a time: nothing of the
/// site's TLS may be eaten) and returns its status.
fn read_connect_answer(io: &mut dyn Read) -> std::io::Result<u16> {
    let mut head = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if io.read(&mut b)? == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "exit ip: the provider closed the tunnel"));
        }
        head.push(b[0]);
        if head.len() > 8192 {
            return Err(std::io::Error::other("exit ip: the provider's answer to CONNECT is too long"));
        }
    }
    let line = head.split(|&c| c == b'\n').next().unwrap_or_default();
    let text = String::from_utf8_lossy(line);
    let mut parts = text.split_whitespace();
    match (parts.next(), parts.next().and_then(|c| c.parse::<u16>().ok())) {
        (Some(v), Some(code)) if v.starts_with("HTTP/1.") => Ok(code),
        _ => Err(std::io::Error::other("exit ip: the provider did not answer CONNECT in HTTP")),
    }
}

impl ureq::TlsConnector for TunnelTls {
    fn connect(&self, dns_name: &str, mut io: Box<dyn ureq::ReadWrite>) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        let (host, port) = TUNNEL_TO.with(|t| t.borrow_mut().take()).ok_or_else(|| std::io::Error::other("exit ip: no site for the tunnel"))?;
        if host.trim_matches(['[', ']']) != dns_name.trim_matches(['[', ']']) {
            return Err(std::io::Error::other("exit ip: the tunnel is for another site").into());
        }
        let auth = if self.basic.is_empty() { String::new() } else { format!("Proxy-Authorization: {}\r\n", self.basic) };
        write!(io, "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n")?;
        io.flush()?;
        match read_connect_answer(&mut io)? {
            200..=299 => {}
            407 => return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "exit ip: the provider refused our credentials (407)").into()),
            code => return Err(std::io::Error::other(format!("exit ip: the provider answered {code} to CONNECT {host}:{port}")).into()),
        }
        tls_config().connect(dns_name, io)
    }
}

/// A refusal with the line for the app's log (what happened and what to do).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrCode,
    pub line: String,
}

impl Refusal {
    pub fn new(code: ErrCode, line: impl Into<String>) -> Refusal {
        Refusal { code, line: line.into() }
    }
}

/// Where an account's requests to a country go out (spark-serve: the Uno console, cached).
pub trait ExitRoutes: Send + Sync {
    fn route(&self, account: u64, country: &str) -> Result<Arc<ExitRoute>, Refusal>;
}

/// The guard's figures (spark-serve `SPARK_EXIT_*`).
#[derive(Clone, Debug)]
pub struct ExitLimits {
    /// Requests a UTC day through the shared address, Free / paid plans.
    pub pool_day_free: u32,
    pub pool_day_paid: u32,
    /// Requests in flight at once per account, through the shared address / the account's own.
    pub pool_inflight: u32,
    pub own_inflight: u32,
    /// Fan-out: more than `fanout_hosts` different sites within `fanout_window` through the shared
    /// address closes it to the account for `fanout_block`.
    pub fanout_hosts: usize,
    pub fanout_window: Duration,
    pub fanout_block: Duration,
    /// Requests a UTC day through the shared address of one country, all accounts together
    /// (0 — no ceiling): a farm of free accounts cannot wear the shared address out.
    pub pool_day_total: u32,
}

impl Default for ExitLimits {
    fn default() -> ExitLimits {
        ExitLimits {
            pool_day_free: 500,
            pool_day_paid: 5000,
            pool_inflight: 2,
            own_inflight: 16,
            fanout_hosts: 30,
            fanout_window: Duration::from_secs(600),
            fanout_block: Duration::from_secs(3600),
            pool_day_total: 20_000,
        }
    }
}

#[derive(Default)]
struct AcctState {
    day: u64,
    pool_used: u32,
    pool_inflight: u32,
    own_inflight: u32,
    /// Sites seen through the pool in the current window, with the last time.
    hosts: HashMap<String, Instant>,
    blocked_until: Option<Instant>,
}

/// What the guard tells the front about (an alert to the admins).
#[derive(Debug, Clone)]
pub struct ExitEvent {
    pub account: u64,
    pub app: String,
    pub kind: &'static str,
    pub detail: String,
}

pub type ExitAlert = Arc<dyn Fn(ExitEvent) + Send + Sync>;

/// Per-account accounting of exit-address requests (in memory: a restart forgets the day's count,
/// which only errs towards the client).
pub struct ExitGuard {
    limits: ExitLimits,
    state: Mutex<HashMap<u64, AcctState>>,
    /// Per country: (UTC day, requests through the shared address that day, alert sent).
    /// Locked only inside `state`'s lock.
    totals: Mutex<HashMap<String, (u64, u32, bool)>>,
    alert: Option<ExitAlert>,
}

fn utc_day() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() / 86_400).unwrap_or(0)
}

impl ExitGuard {
    pub fn new(limits: ExitLimits, alert: Option<ExitAlert>) -> ExitGuard {
        ExitGuard { limits, state: Mutex::new(HashMap::new()), totals: Mutex::new(HashMap::new()), alert }
    }

    pub fn limits(&self) -> &ExitLimits {
        &self.limits
    }

    /// Requests through the shared address the account made today, and its daily ceiling.
    pub fn pool_today(&self, account: u64, free: bool) -> (u32, u32) {
        let day = utc_day();
        let st = self.state.lock().unwrap();
        let used = st.get(&account).filter(|s| s.day == day).map_or(0, |s| s.pool_used);
        (used, if free { self.limits.pool_day_free } else { self.limits.pool_day_paid })
    }

    /// Lets one request through `route` or says why not. The ticket holds the request's place
    /// among the account's requests in flight until it is dropped.
    pub fn admit(self: &Arc<Self>, account: u64, app: &str, route: &ExitRoute, method: &str, host: &str, free: bool) -> Result<ExitTicket, Refusal> {
        self.admit_at(account, app, route.own, &route.country, method, host, free, Instant::now(), utc_day())
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_at(self: &Arc<Self>, account: u64, app: &str, own: bool, country: &str, method: &str, host: &str, free: bool, now: Instant, day: u64) -> Result<ExitTicket, Refusal> {
        let l = &self.limits;
        let mut alert = None;
        let r = {
            let mut all = self.state.lock().unwrap();
            let st = all.entry(account).or_default();
            if st.day != day {
                st.day = day;
                st.pool_used = 0;
            }
            if own {
                if st.own_inflight >= l.own_inflight {
                    Err(Refusal::new(ErrCode::Limit, format!("exit ip {country}: {} requests through your address are already in flight, the most at once", l.own_inflight)))
                } else {
                    st.own_inflight += 1;
                    Ok(())
                }
            } else if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD") {
                Err(Refusal::new(
                    ErrCode::Denied,
                    format!("exit ip {country}: Uno's shared address only reads pages (GET, HEAD); a {method} — signing in, sending a form — needs your own address: a computer with a Clean exit IP in {country} (https://console.uno.place/llms.txt, \"Clean exit IP\")"),
                ))
            } else if let Some(until) = st.blocked_until.filter(|u| *u > now) {
                let mins = until.duration_since(now).as_secs().div_ceil(60);
                Err(Refusal::new(ErrCode::Limit, format!("exit ip {country}: the shared address is closed to this account for {mins} more min — too many different sites in a short time")))
            } else {
                st.blocked_until = None;
                let cap = if free { l.pool_day_free } else { l.pool_day_paid };
                st.hosts.retain(|_, t| now.duration_since(*t) < l.fanout_window);
                let host = host.to_ascii_lowercase();
                let new_host = !st.hosts.contains_key(&host);
                if st.pool_used >= cap {
                    Err(Refusal::new(
                        ErrCode::Limit,
                        format!("exit ip {country}: {cap} requests through Uno's shared address today, this account's limit; it resets at 00:00 UTC. More: your own address — a computer with a Clean exit IP in {country}"),
                    ))
                } else if new_host && st.hosts.len() >= l.fanout_hosts {
                    st.blocked_until = Some(now + l.fanout_block);
                    let mins = l.fanout_block.as_secs() / 60;
                    alert = Some(ExitEvent { account, app: app.to_string(), kind: "fanout", detail: format!("{} different sites in {} min through the shared {country} address; closed for {mins} min", st.hosts.len() + 1, l.fanout_window.as_secs() / 60) });
                    Err(Refusal::new(ErrCode::Limit, format!("exit ip {country}: more than {} different sites in {} min through the shared address; it is closed to this account for {mins} min", l.fanout_hosts, l.fanout_window.as_secs() / 60)))
                } else if st.pool_inflight >= l.pool_inflight {
                    Err(Refusal::new(ErrCode::Limit, format!("exit ip {country}: {} requests through the shared address are already in flight, the most at once", l.pool_inflight)))
                } else {
                    let mut totals = self.totals.lock().unwrap();
                    let t = totals.entry(country.to_string()).or_insert((day, 0, false));
                    if t.0 != day {
                        *t = (day, 0, false);
                    }
                    if l.pool_day_total > 0 && t.1 >= l.pool_day_total {
                        if !t.2 {
                            t.2 = true;
                            alert = Some(ExitEvent { account, app: app.to_string(), kind: "pool_total", detail: format!("the shared {country} address reached {} requests today (all accounts); closed until 00:00 UTC", l.pool_day_total) });
                        }
                        Err(Refusal::new(
                            ErrCode::Limit,
                            format!("exit ip {country}: Uno's shared address in {country} is at its limit for today (all accounts); it resets at 00:00 UTC. Without waiting: your own address — a computer with a Clean exit IP in {country}"),
                        ))
                    } else {
                        t.1 += 1;
                        st.pool_used += 1;
                        st.pool_inflight += 1;
                        st.hosts.insert(host, now);
                        Ok(())
                    }
                }
            }
        };
        if let (Some(ev), Some(a)) = (alert, &self.alert) {
            a(ev);
        }
        r.map(|()| ExitTicket { guard: self.clone(), account, own })
    }

    fn release(&self, account: u64, own: bool) {
        if let Some(st) = self.state.lock().unwrap().get_mut(&account) {
            let n = if own { &mut st.own_inflight } else { &mut st.pool_inflight };
            *n = n.saturating_sub(1);
        }
    }
}

/// A request's place among its account's requests in flight; given back on drop.
pub struct ExitTicket {
    guard: Arc<ExitGuard>,
    account: u64,
    own: bool,
}

impl Drop for ExitTicket {
    fn drop(&mut self) {
        self.guard.release(self.account, self.own);
    }
}

/// The exit of one admitted request: the route and its place in flight.
pub struct Via {
    pub route: Arc<ExitRoute>,
    pub ticket: ExitTicket,
}

/// The front's exit setup (`Services::exit`): where routes come from and the guard.
pub struct ExitIp {
    pub routes: Arc<dyn ExitRoutes>,
    pub guard: Arc<ExitGuard>,
}

/// A fixed table of addresses, the same for every account (shared): the dev front and the demo
/// (`SPARK_EXIT_ROUTES_FILE`), never the production one.
pub struct StaticRoutes(pub HashMap<String, Arc<ExitRoute>>);

impl ExitRoutes for StaticRoutes {
    fn route(&self, _account: u64, country: &str) -> Result<Arc<ExitRoute>, Refusal> {
        self.0.get(country).cloned().ok_or_else(|| Refusal::new(ErrCode::Unavailable, format!("exit ip {country}: no address in this country on this Spark server")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(l: ExitLimits) -> Arc<ExitGuard> {
        Arc::new(ExitGuard::new(l, None))
    }

    #[test]
    fn countries_are_two_letters_or_off() {
        assert_eq!(parse_country(" de ").unwrap().as_deref(), Some("DE"));
        assert_eq!(parse_country("off").unwrap(), None);
        assert_eq!(parse_country("").unwrap(), None);
        assert!(parse_country("DEU").is_err());
        assert!(parse_country("D1").is_err());
    }

    #[test]
    fn routes_keep_credentials_out_of_debug_and_refuse_odd_ones() {
        let r = ExitRoute::new("de", false, "1.2.3.4", "1.2.3.4".parse().unwrap(), 11000, "user1", "s3cret").unwrap();
        assert_eq!(r.country, "DE");
        let shown = format!("{r:?}");
        assert!(!shown.contains("s3cret") && !shown.contains("user1"), "{shown}");
        assert!(r.proxy_basic().starts_with("Basic "));
        assert!(ExitRoute::new("DE", false, "", "1.2.3.4".parse().unwrap(), 11000, "u", "p@ss").is_err());
        assert!(ExitRoute::new("DE", false, "", "10.0.0.1".parse().unwrap(), 11000, "u", "p").is_err(), "a private proxy is refused");
    }

    /// What `no_pool` changes: an agent of ureq keeps a connection for the next request to the
    /// same place (a route's https agent too: to ureq its tunnel is a direct connection), a route's
    /// agent opens one a request. The stand-in keeps connections open, as the provider does for a
    /// while.
    #[test]
    fn a_route_keeps_no_connection_for_later() {
        use std::io::{BufRead, BufReader};
        use std::sync::atomic::{AtomicU32, Ordering};
        let serve = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicU32::new(0));
            let n = accepted.clone();
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    n.fetch_add(1, Ordering::SeqCst);
                    std::thread::spawn(move || {
                        let mut w = s.try_clone().unwrap();
                        let mut r = BufReader::new(s);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            if r.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" && w.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                                return;
                            }
                        }
                    });
                }
            });
            (port, accepted)
        };
        let three = |agent: ureq::Agent, port: u16| {
            for _ in 0..3 {
                assert_eq!(agent.get(&format!("http://127.0.0.1:{port}/page")).call().unwrap().into_string().unwrap(), "ok");
            }
        };
        let (port, accepted) = serve();
        three(ureq::AgentBuilder::new().build(), port);
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "ureq's own agent reuses its connection");
        let (port, accepted) = serve();
        three(no_pool(ureq::AgentBuilder::new()).build(), port);
        assert_eq!(accepted.load(Ordering::SeqCst), 3, "a route's agent: one connection a request");
    }

    #[test]
    fn the_pool_only_reads() {
        let g = guard(ExitLimits::default());
        assert!(g.admit_at(1, "a", false, "DE", "GET", "example.com", true, Instant::now(), 1).is_ok());
        let r = g.admit_at(1, "a", false, "DE", "POST", "example.com", true, Instant::now(), 1).err().unwrap();
        assert_eq!(r.code, ErrCode::Denied);
        assert!(r.line.contains("own address"), "{}", r.line);
        assert!(g.admit_at(1, "a", true, "DE", "POST", "example.com", true, Instant::now(), 1).is_ok(), "the own address takes any method");
    }

    #[test]
    fn the_daily_cap_resets_with_the_day() {
        let g = guard(ExitLimits { pool_day_free: 2, ..Default::default() });
        let t = Instant::now();
        drop(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 10).unwrap());
        drop(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 10).unwrap());
        assert_eq!(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 10).err().unwrap().code, ErrCode::Limit);
        assert!(g.admit_at(2, "b", false, "DE", "GET", "a.com", true, t, 10).is_ok(), "per account");
        assert!(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 11).is_ok(), "a new UTC day");
    }

    #[test]
    fn requests_in_flight_are_given_back() {
        let g = guard(ExitLimits { pool_inflight: 1, ..Default::default() });
        let t = Instant::now();
        let first = g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 1).unwrap();
        assert_eq!(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 1).err().unwrap().code, ErrCode::Limit);
        drop(first);
        assert!(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 1).is_ok());
    }

    #[test]
    fn fan_out_closes_the_pool_and_alerts_once() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let g = Arc::new(ExitGuard::new(
            ExitLimits { fanout_hosts: 3, fanout_window: Duration::from_secs(600), fanout_block: Duration::from_secs(3600), ..Default::default() },
            Some(Arc::new(move |e: ExitEvent| s2.lock().unwrap().push(e))),
        ));
        let t = Instant::now();
        for h in ["a.com", "b.com", "c.com", "a.com"] {
            drop(g.admit_at(7, "scan", false, "DE", "GET", h, true, t, 1).unwrap());
        }
        let r = g.admit_at(7, "scan", false, "DE", "GET", "d.com", true, t, 1).err().unwrap();
        assert!(r.line.contains("different sites"), "{}", r.line);
        let again = g.admit_at(7, "scan", false, "DE", "GET", "a.com", true, t + Duration::from_secs(60), 1).err().unwrap();
        assert!(again.line.contains("closed"), "{}", again.line);
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(seen.lock().unwrap()[0].account, 7);
        assert!(g.admit_at(7, "scan", false, "DE", "GET", "a.com", true, t + Duration::from_secs(3601), 1).is_ok(), "open again after the block");
        assert!(g.admit_at(7, "scan", true, "DE", "GET", "z.com", true, t + Duration::from_secs(60), 1).is_ok(), "the own address is not watched");
    }

    #[test]
    fn the_country_total_holds_back_a_farm_of_accounts() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let g = Arc::new(ExitGuard::new(ExitLimits { pool_day_total: 3, ..Default::default() }, Some(Arc::new(move |e: ExitEvent| s2.lock().unwrap().push(e)))));
        let t = Instant::now();
        for acct in 1..=3 {
            drop(g.admit_at(acct, "a", false, "DE", "GET", "a.com", true, t, 1).unwrap());
        }
        let r = g.admit_at(4, "a", false, "DE", "GET", "a.com", true, t, 1).err().unwrap();
        assert_eq!(r.code, ErrCode::Limit);
        assert!(r.line.contains("all accounts"), "{}", r.line);
        assert!(g.admit_at(5, "a", false, "DE", "GET", "a.com", true, t, 1).is_err());
        assert_eq!(seen.lock().unwrap().len(), 1, "one alert a day");
        assert_eq!(seen.lock().unwrap()[0].kind, "pool_total");
        assert!(g.admit_at(4, "a", false, "US", "GET", "a.com", true, t, 1).is_ok(), "per country");
        assert!(g.admit_at(4, "a", true, "DE", "POST", "a.com", true, t, 1).is_ok(), "the own address is not counted");
        assert!(g.admit_at(4, "a", false, "DE", "GET", "a.com", true, t, 2).is_ok(), "a new UTC day");
    }

    #[test]
    fn the_window_forgets_old_sites() {
        let g = guard(ExitLimits { fanout_hosts: 2, fanout_window: Duration::from_secs(600), ..Default::default() });
        let t = Instant::now();
        drop(g.admit_at(1, "a", false, "DE", "GET", "a.com", true, t, 1).unwrap());
        drop(g.admit_at(1, "a", false, "DE", "GET", "b.com", true, t, 1).unwrap());
        assert!(g.admit_at(1, "a", false, "DE", "GET", "c.com", true, t + Duration::from_secs(601), 1).is_ok());
    }
}
