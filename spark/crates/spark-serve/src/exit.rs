// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean exit IP for apps' `fetch` (docs/EXIT_IP.md): where an account's
//! requests to a country go out from. `SPARK_EXIT_IP=console` asks the Uno console — the account's
//! own address in that country (a computer's Clean exit IP) or Uno's shared one — with the
//! gateway's token (`SPARK_UNO_GATEWAY_TOKEN_FILE`, the same `X-Uno-Spark-Gateway` the sign-in
//! sends) and the account in `X-Uno-Account`; the gateway is the only caller the console answers
//! with credentials. `SPARK_EXIT_ROUTES_FILE` is a fixed table for the dev front and demos.
//!
//! The answer is kept per account and country (5 min; a refusal 1 min), and while the console is
//! away a known route keeps working up to 30 min. Credentials stay in memory, never in a file,
//! a log or an answer of the API.

use serde_json::Value;
use spark_gw::exit_ip::{ExitAlert, ExitEvent, ExitRoute, ExitRoutes, Refusal, StaticRoutes};
use spark_proto::ErrCode;
use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const OK_TTL: Duration = Duration::from_secs(300);
const NO_TTL: Duration = Duration::from_secs(60);
const STALE_MAX: Duration = Duration::from_secs(1800);

/// The console path the gateway asks (`GET`).
pub const ROUTE_PATH: &str = "/api/v1/spark/gateway/exit-route";
/// Where the guard's alerts go (`POST`).
pub const EVENT_PATH: &str = "/api/v1/spark/gateway/exit-event";

/// Where answers come from: the console over HTTPS, or a table in tests.
pub trait RouteSource: Send + Sync {
    /// `Ok((status, body))` — the console answered; `Err` — it did not (unreachable, timeout).
    fn ask(&self, account: u64, country: &str) -> Result<(u16, String), String>;
}

pub struct ConsoleSource {
    base: String,
    token: String,
    agent: ureq::Agent,
}

impl ConsoleSource {
    pub fn new(base: &str, token_file: &Path) -> Result<ConsoleSource, String> {
        // the gateway token goes there: https://, plain http:// for loopback only
        let base = spark_gw::console::http::check_base_url(base).map_err(|e| format!("SPARK_UNO_CONSOLE={base:?}: {e}"))?;
        let t = std::fs::read_to_string(token_file).map_err(|e| format!("{}: {e}", token_file.display()))?;
        let token = t.trim().to_string();
        if token.is_empty() || token.len() > 300 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("{}: one line of printable ASCII expected", token_file.display()));
        }
        let agent = ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(2)).timeout(Duration::from_secs(5)).user_agent("Uno-Spark-Gateway/1").build();
        Ok(ConsoleSource { base, token, agent })
    }

    /// Sends the guard's alerts to the console (admins' Telegram), in the background, best effort.
    pub fn alert(self: &Arc<Self>) -> ExitAlert {
        let me = self.clone();
        Arc::new(move |ev: ExitEvent| {
            let me = me.clone();
            let _ = std::thread::Builder::new().name("spark-exit-alert".into()).spawn(move || {
                let body = serde_json::json!({"account": ev.account, "app": ev.app, "kind": ev.kind, "detail": ev.detail});
                let r = me
                    .agent
                    .post(&format!("{}{EVENT_PATH}", me.base))
                    .set("X-Uno-Spark-Gateway", &me.token)
                    .set("Content-Type", "application/json")
                    .send_string(&body.to_string());
                if let Err(e) = r {
                    eprintln!("[spark-serve] exit ip alert for account {} not delivered: {e}", ev.account);
                }
            });
        })
    }
}

impl RouteSource for ConsoleSource {
    fn ask(&self, account: u64, country: &str) -> Result<(u16, String), String> {
        let url = format!("{}{ROUTE_PATH}?country={country}", self.base);
        let r = match self.agent.get(&url).set("X-Uno-Spark-Gateway", &self.token).set("X-Uno-Account", &account.to_string()).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return Err(format!("console unreachable: {}", t.kind())),
        };
        let status = r.status();
        let mut body = String::new();
        use std::io::Read;
        r.into_reader().take(16 << 10).read_to_string(&mut body).map_err(|e| format!("console: {e}"))?;
        Ok((status, body))
    }
}

/// The console's answer, read strictly: a route, or a refusal with the console's words for the
/// app's log; anything else is `Err` (the console's mistake — treated as "away").
pub fn read_route(country: &str, status: u16, body: &str) -> Result<Result<ExitRoute, Refusal>, String> {
    let v: Value = serde_json::from_str(body).map_err(|_| format!("console answered {status} without JSON"))?;
    if status == 200 {
        let p = v.get("proxy").ok_or("console: no proxy")?;
        // HTTP CONNECT only: the provider's ISP addresses take it on the same port as SOCKS5;
        // the console names the kind it gives.
        let kind = p.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != "http" {
            return Err(format!("console: proxy kind {kind:?} (http expected)"));
        }
        let host = p.get("host").and_then(Value::as_str).ok_or("console: no proxy host")?;
        let port = p.get("port").and_then(Value::as_u64).filter(|&n| n > 0 && n < 65536).ok_or("console: no proxy port")? as u16;
        let user = p.get("username").and_then(Value::as_str).unwrap_or("");
        let pass = p.get("password").and_then(Value::as_str).unwrap_or("");
        let ip: IpAddr = match host.parse() {
            Ok(ip) => ip,
            Err(_) => (host, port).to_socket_addrs().map_err(|e| format!("console: proxy host {host}: {e}"))?.map(|a| a.ip()).find(|ip| spark_gw::fetch::ip_is_public(*ip)).ok_or("console: proxy host has no public address")?,
        };
        let c = v.get("country").and_then(Value::as_str).unwrap_or(country);
        if !c.eq_ignore_ascii_case(country) {
            return Err(format!("console: a route for {c} when {country} was asked"));
        }
        let own = v.get("own").and_then(Value::as_bool).unwrap_or(false);
        let exit_ip = v.get("exit_ip").and_then(Value::as_str).unwrap_or("");
        return ExitRoute::new(country, own, exit_ip, ip, port, user, pass).map(Ok);
    }
    if (400..500).contains(&status) && status != 401 && status != 429 {
        let detail = v.get("detail").or_else(|| v.get("message")).and_then(Value::as_str).unwrap_or("");
        let code = v.get("error").and_then(Value::as_str).unwrap_or("");
        let line = if detail.is_empty() { format!("exit ip {country}: {code}") } else { format!("exit ip {country}: {detail}") };
        let ec = match status {
            403 => ErrCode::Denied,
            404 => ErrCode::NotFound,
            _ => ErrCode::Unavailable,
        };
        return Ok(Err(Refusal::new(ec, line)));
    }
    Err(format!("console answered {status}"))
}

enum Cached {
    Route(Arc<ExitRoute>),
    No(Refusal),
}

pub struct ConsoleRoutes {
    source: Box<dyn RouteSource>,
    cache: Mutex<HashMap<(u64, String), (Cached, Instant)>>,
}

impl ConsoleRoutes {
    pub fn new(source: Box<dyn RouteSource>) -> ConsoleRoutes {
        ConsoleRoutes { source, cache: Mutex::new(HashMap::new()) }
    }

    fn route_at(&self, account: u64, country: &str, now: Instant) -> Result<Arc<ExitRoute>, Refusal> {
        let key = (account, country.to_string());
        let stale = {
            let c = self.cache.lock().unwrap();
            match c.get(&key) {
                Some((Cached::Route(r), at)) if now.duration_since(*at) < OK_TTL => return Ok(r.clone()),
                Some((Cached::No(n), at)) if now.duration_since(*at) < NO_TTL => return Err(n.clone()),
                Some((Cached::Route(r), at)) if now.duration_since(*at) < STALE_MAX => Some(r.clone()),
                _ => None,
            }
        };
        let answer = self.source.ask(account, country).and_then(|(status, body)| read_route(country, status, &body));
        let mut c = self.cache.lock().unwrap();
        match answer {
            Ok(Ok(route)) => {
                let r = Arc::new(route);
                c.insert(key, (Cached::Route(r.clone()), now));
                Ok(r)
            }
            Ok(Err(no)) => {
                c.insert(key, (Cached::No(no.clone()), now));
                Err(no)
            }
            Err(e) => {
                eprintln!("[spark-serve] exit ip route for account {account} ({country}): {e}");
                stale.ok_or_else(|| Refusal::new(ErrCode::Unavailable, format!("exit ip {country}: Uno could not look up the address right now; the request was not sent, try again in a minute")))
            }
        }
    }
}

impl ExitRoutes for ConsoleRoutes {
    fn route(&self, account: u64, country: &str) -> Result<Arc<ExitRoute>, Refusal> {
        self.route_at(account, country, Instant::now())
    }
}

/// `SPARK_EXIT_ROUTES_FILE`: `{"DE": "http://user:pass@203.0.113.7:11000", …}` — Uno's shared
/// address per country for every account (dev front, demos). 0600, it holds credentials.
/// `dev_allow` — the test front's loopback addresses (`Config::fetch_dev_allow`, always empty from
/// the environment): a proxy there is taken as a local stand-in.
pub fn static_routes(path: &Path, dev_allow: &[std::net::SocketAddr]) -> Result<StaticRoutes, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{}: holds credentials, must be 0600", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m: HashMap<String, String> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = HashMap::new();
    for (country, u) in m {
        let parsed = url::Url::parse(&u).map_err(|e| format!("{}: {country}: {e}", path.display()))?;
        let host: IpAddr = parsed.host_str().unwrap_or("").trim_matches(['[', ']']).parse().map_err(|_| format!("{}: {country}: the proxy must be an IP address", path.display()))?;
        let port = parsed.port().ok_or_else(|| format!("{}: {country}: no port", path.display()))?;
        let local = host == IpAddr::from([127, 0, 0, 1]) && dev_allow.contains(&std::net::SocketAddr::new(host, port));
        let r = if local {
            ExitRoute::dev_local(&country, false, port, parsed.username(), parsed.password().unwrap_or(""))
        } else {
            ExitRoute::new(&country, false, "", host, port, parsed.username(), parsed.password().unwrap_or(""))
        }
        .map_err(|e| format!("{}: {e}", path.display()))?;
        out.insert(r.country.clone(), Arc::new(r));
    }
    Ok(StaticRoutes(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Table(Mutex<Vec<Result<(u16, String), String>>>, Arc<AtomicU32>);
    impl RouteSource for Table {
        fn ask(&self, _a: u64, _c: &str) -> Result<(u16, String), String> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.lock().unwrap().remove(0)
        }
    }

    #[test]
    fn console_source_base_url_must_be_https_unless_loopback() {
        let dir = std::env::temp_dir().join(format!("exit-base-url-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = dir.join("token");
        std::fs::write(&token, "gw-token\n").unwrap();
        for bad in ["http://console.example", "http://localhost.evil.com", "http://127.0.0.1@evil.com"] {
            assert!(ConsoleSource::new(bad, &token).is_err(), "{bad} must be refused");
        }
        for ok in ["https://console.uno.place", "http://127.0.0.1:41400/"] {
            assert!(ConsoleSource::new(ok, &token).is_ok(), "{ok} must be taken");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const OK: &str = r#"{"country":"DE","own":false,"exit_ip":"1.2.3.4","proxy":{"kind":"http","host":"1.2.3.4","port":11000,"username":"u1","password":"p1"}}"#;

    #[test]
    fn the_contract_is_read_strictly() {
        let r = read_route("DE", 200, OK).unwrap().unwrap();
        assert_eq!((r.country.as_str(), r.own, r.exit_ip.as_str()), ("DE", false, "1.2.3.4"));
        let no = read_route("DE", 403, r#"{"error":"EXIT_IP_NOT_INCLUDED","detail":"POST needs your own address"}"#).unwrap().unwrap_err();
        assert_eq!(no.code, ErrCode::Denied);
        assert_eq!(no.line, "exit ip DE: POST needs your own address");
        assert!(read_route("DE", 200, r#"{"country":"US","proxy":{"host":"1.1.1.1","port":1}}"#).is_err(), "another country");
        assert!(read_route("DE", 200, r#"{"proxy":{"host":"10.0.0.1","port":1}}"#).is_err(), "a private proxy");
        assert!(read_route("DE", 502, "{}").is_err());
        assert!(read_route("DE", 200, "<html>").is_err());
    }

    #[test]
    fn answers_are_cached_and_a_known_route_outlives_an_absent_console() {
        let n = Arc::new(AtomicU32::new(0));
        let src = Table(Mutex::new(vec![Ok((200, OK.into())), Err("down".into()), Err("down".into())]), n.clone());
        let routes = ConsoleRoutes::new(Box::new(src));
        let t = Instant::now();
        assert!(routes.route_at(1, "DE", t).is_ok());
        assert!(routes.route_at(1, "DE", t + Duration::from_secs(10)).is_ok());
        assert_eq!(n.load(Ordering::SeqCst), 1, "cached");
        assert!(routes.route_at(1, "DE", t + OK_TTL + Duration::from_secs(1)).is_ok(), "stale but known");
        assert_eq!(n.load(Ordering::SeqCst), 2);
        let e = routes.route_at(1, "DE", t + STALE_MAX + Duration::from_secs(1)).unwrap_err();
        assert_eq!(e.code, ErrCode::Unavailable);
    }

    #[test]
    fn refusals_are_cached_for_a_minute() {
        let n = Arc::new(AtomicU32::new(0));
        let no = r#"{"error":"EXIT_IP_UNAVAILABLE","detail":"no address in Japan"}"#;
        let src = Table(Mutex::new(vec![Ok((409, no.into())), Ok((200, OK.replace("DE", "JP")))]), n.clone());
        let routes = ConsoleRoutes::new(Box::new(src));
        let t = Instant::now();
        assert!(routes.route_at(1, "JP", t).is_err());
        assert!(routes.route_at(1, "JP", t + Duration::from_secs(30)).is_err());
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert!(routes.route_at(1, "JP", t + NO_TTL + Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn the_routes_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("spark-exit-routes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("routes.json");
        std::fs::write(&f, r#"{"de":"http://u1:p1@1.2.3.4:11000"}"#).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(static_routes(&f, &[]).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r = static_routes(&f, &[]).unwrap();
        assert!(r.0.contains_key("DE"));
        // A loopback proxy only as the test front's stand-in (its dev allow list), never otherwise.
        std::fs::write(&f, r#"{"DE":"http://u1:p1@127.0.0.1:18080"}"#).unwrap();
        assert!(static_routes(&f, &[]).is_err());
        assert!(static_routes(&f, &["127.0.0.1:18080".parse().unwrap()]).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
