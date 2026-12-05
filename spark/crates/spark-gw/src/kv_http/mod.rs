// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Client of the Uno KV service (`internal/kv`, docs/S1_DESIGN.md §9.1) behind the
//! gateway's [`Kv`] trait: `SPARK_KV=service` in spark-serve.
//!
//! - The contract — paths, headers, statuses and error codes → [`ErrCode`] — is in [`wire`] only.
//! - The service token has the console token's rules ([`ServiceToken`]): never printed, `https://`
//!   only (plain `http://` for a loopback address: tests), redirects not followed (a redirect would
//!   resend the token), answers read up to a cap.
//! - Every exchange has a deadline: connect 1 s, the whole exchange 3 s by default.
//! - Fast refusal: after `breaker_after` exchanges in a row that say the service is down
//!   (no connection, timeout, 5xx, 3xx, an answer not by the contract), calls get `UNAVAILABLE`
//!   at once for `breaker_open`, then the service is tried again. An app looping over KV while
//!   the service is down fails in microseconds, not in seconds per call.
//! - The app sees only an [`ErrCode`] (`NOT_FOUND` comes out of `get` as «none»): `CONFLICT`,
//!   `LIMIT`, `TOO_LARGE`, `BAD_ARG`, `DENIED`, `UNAVAILABLE`. The reason goes to the operator's log
//!   (stderr, at most once every 10 s) and to [`HttpKv::stats`]; it names the operation and the
//!   status, never the key, the URL with the key or the token.

pub mod mock;
pub mod suite;
pub mod wire;

use crate::backends::{KV_TTL_MIN, Kv, KvQuota, ListedKey, R, check_key, valid_ns};
use crate::console::http::{ServiceToken, check_base_url, error_code};
use crate::console::read_capped;
use spark_proto::ErrCode;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use wire::{Body, Request, Verdict};

#[derive(Clone, Debug)]
pub struct HttpKvConfig {
    pub connect: Duration,
    /// The whole exchange: connect, send, answer.
    pub request: Duration,
    /// Exchanges in a row that say «down» before calls are refused at once.
    pub breaker_after: u32,
    /// How long calls are refused at once before the service is tried again.
    pub breaker_open: Duration,
}

impl Default for HttpKvConfig {
    fn default() -> Self {
        HttpKvConfig { connect: Duration::from_secs(1), request: Duration::from_secs(3), breaker_after: 3, breaker_open: Duration::from_secs(5) }
    }
}

/// What the operator sees (`/healthz` of spark-serve).
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct KvServiceStats {
    pub requests: u64,
    /// Exchanges that said the service is down.
    pub down: u64,
    /// Calls refused at once by the breaker.
    pub refused_fast: u64,
    pub breaker_open: bool,
    pub last_problem: String,
}

pub struct HttpKv {
    base: String,
    token: ServiceToken,
    agent: ureq::Agent,
    cfg: HttpKvConfig,
    t0: Instant,
    streak: AtomicU32,
    open_until_ms: AtomicU64,
    requests: AtomicU64,
    down: AtomicU64,
    refused_fast: AtomicU64,
    logged_ms: AtomicU64,
    last_problem: Mutex<String>,
}

impl fmt::Debug for HttpKv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpKv").field("base", &self.base).field("token", &self.token).field("cfg", &self.cfg).finish()
    }
}

struct Answer {
    verdict: Verdict,
    version: Option<u64>,
    body: Vec<u8>,
}

/// The service token from a file that only its owner can read (0600 or 0400): not from the
/// environment of the unit, where `systemctl show` and the process environment would show it.
pub fn token_from_file(path: &Path) -> Result<ServiceToken, String> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() {
        return Err(format!("{}: not a file", path.display()));
    }
    let mode = m.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!("{}: mode {mode:04o}; the token file must be 0600 or 0400 (nobody but its owner reads it)", path.display()));
    }
    let mut s = String::new();
    f.take(4096).read_to_string(&mut s).map_err(|e| format!("{}: {e}", path.display()))?;
    ServiceToken::new(&s).map_err(|e| format!("{}: {e}", path.display()))
}

fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

impl HttpKv {
    /// `base`: where the service answers, e.g. `https://api.example.com` (the paths of [`wire`]
    /// go after it).
    pub fn new(base: &str, token: ServiceToken, cfg: HttpKvConfig) -> Result<HttpKv, String> {
        let base = check_base_url(base).map_err(|e| e.replace("console URL", "KV service URL"))?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(cfg.connect)
            .timeout(cfg.request)
            // Keep-alive to the one host: many calls at once each keep their connection.
            .max_idle_connections(64)
            .max_idle_connections_per_host(64)
            .user_agent("Uno-Spark-Gateway/1")
            .build();
        Ok(HttpKv {
            base,
            token,
            agent,
            cfg,
            t0: Instant::now(),
            streak: AtomicU32::new(0),
            open_until_ms: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            down: AtomicU64::new(0),
            refused_fast: AtomicU64::new(0),
            logged_ms: AtomicU64::new(0),
            last_problem: Mutex::new(String::new()),
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn stats(&self) -> KvServiceStats {
        KvServiceStats {
            requests: self.requests.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            refused_fast: self.refused_fast.load(Ordering::Relaxed),
            breaker_open: self.now_ms() < self.open_until_ms.load(Ordering::Acquire),
            last_problem: self.last_problem.lock().unwrap().clone(),
        }
    }

    /// One look at the service at start-up, for the log: does it answer, does it take the token.
    /// Asks `GET /internal/kv` without an account; never a failure of the start (the service may
    /// come up later — until then apps get `UNAVAILABLE`).
    pub fn probe(&self) -> String {
        let (h, v) = wire::auth_header(self.token.secret());
        match self.agent.get(&format!("{}{}", self.base, wire::PREFIX)).set(h, &v).call() {
            Ok(r) | Err(ureq::Error::Status(_, r)) => match r.status() {
                401 => "answers, but REFUSES THE TOKEN (HTTP 401): check the token file against KV_SERVICE_TOKEN of the service".into(),
                404 if error_code(&read_capped(r.into_reader(), 4096).unwrap_or_default()).is_empty() => {
                    "answers HTTP 404: no KV entry at this URL (wrong SPARK_KV_URL, or KV_SERVICE_TOKEN not set on the service)".into()
                }
                s => format!("answers (HTTP {s})"),
            },
            Err(ureq::Error::Transport(t)) => format!("DOES NOT ANSWER: {}", Self::transport(&t)),
        }
    }

    fn now_ms(&self) -> u64 {
        self.t0.elapsed().as_millis() as u64
    }

    /// The cause of a transport error without the URL (it holds the key).
    fn transport(t: &ureq::Transport) -> String {
        use std::error::Error;
        match t.source() {
            Some(s) => short(&format!("{}: {s}", t.kind())),
            None => short(&t.kind().to_string()),
        }
    }

    fn mark_down(&self, op: wire::Op, why: String) -> ErrCode {
        self.down.fetch_add(1, Ordering::Relaxed);
        let n = self.streak.fetch_add(1, Ordering::AcqRel) + 1;
        let now = self.now_ms();
        let opened = n >= self.cfg.breaker_after;
        if opened {
            self.open_until_ms.store(now + self.cfg.breaker_open.as_millis() as u64, Ordering::Release);
        }
        let line = format!("{}: {why}", op.name());
        *self.last_problem.lock().unwrap() = line.clone();
        let last = self.logged_ms.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 10_000) && self.logged_ms.compare_exchange(last, now.max(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            let tail = if opened { format!("; calls refused at once for {} s", self.cfg.breaker_open.as_secs_f32()) } else { String::new() };
            eprintln!("[spark-gw] KV service unavailable ({line}){tail}");
        }
        ErrCode::Unavailable
    }

    /// One exchange. `Ok` for `Done`, `Missing`, `NsMissing`; a definite failure as its code;
    /// anything that says «down» as `UNAVAILABLE`.
    fn exchange(&self, account: u64, r: &Request) -> R<Answer> {
        if account == 0 || account > wire::ACCOUNT_MAX {
            return Err(ErrCode::Denied);
        }
        if self.now_ms() < self.open_until_ms.load(Ordering::Acquire) {
            self.refused_fast.fetch_add(1, Ordering::Relaxed);
            return Err(ErrCode::Unavailable);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        let (h, v) = wire::auth_header(self.token.secret());
        let req = self
            .agent
            .request(r.method, &format!("{}{}", self.base, r.path))
            .set(h, &v)
            .set(wire::ACCOUNT_HEADER, &account.to_string())
            .set("Accept", "application/json, application/octet-stream");
        let sent = match &r.body {
            Body::None => req.call(),
            Body::Bytes(b) => req.set("Content-Type", "application/octet-stream").send_bytes(b),
            Body::Json(j) => req.set("Content-Type", "application/json").send_bytes(j.to_string().as_bytes()),
        };
        let resp = match sent {
            Ok(x) | Err(ureq::Error::Status(_, x)) => x,
            Err(ureq::Error::Transport(t)) => return Err(self.mark_down(r.op, Self::transport(&t))),
        };
        let status = resp.status();
        let version = wire::version_header(resp.header(wire::VERSION_HEADER));
        let Some(body) = read_capped(resp.into_reader(), r.cap) else {
            return Err(self.mark_down(r.op, format!("HTTP {status}: the answer is over {} bytes or broke off", r.cap)));
        };
        let code = if (200..300).contains(&status) { String::new() } else { error_code(&body) };
        match wire::verdict(r.op, status, &code) {
            Verdict::Down(why) => Err(self.mark_down(r.op, why)),
            Verdict::Fail(e) => {
                self.streak.store(0, Ordering::Release);
                Err(e)
            }
            verdict => {
                self.streak.store(0, Ordering::Release);
                Ok(Answer { verdict, version, body })
            }
        }
    }

    /// A write: if the namespace is not there yet, create it and write once more.
    fn write(&self, account: u64, ns: &str, r: &Request) -> R<Answer> {
        let a = self.exchange(account, r)?;
        if a.verdict != Verdict::NsMissing {
            return Ok(a);
        }
        self.exchange(account, &wire::create_ns(ns))?;
        let a = self.exchange(account, r)?;
        if a.verdict == Verdict::NsMissing {
            return Err(self.mark_down(r.op, "the namespace is still missing after it was created".into()));
        }
        Ok(a)
    }

    fn not_contract(&self, op: wire::Op, what: &str) -> ErrCode {
        self.mark_down(op, format!("HTTP 2xx, but {what}"))
    }
}

impl Kv for HttpKv {
    /// The keys are here, not on the node: the node's entry must not serve them (it would write
    /// into a KV of its own that the gateway's path never reads — docs/KV_MIGRATION.md).
    fn node_holds(&self, _account: u64) -> bool {
        false
    }
    fn get(&self, account: u64, ns: &str, key: &str) -> R<Option<(Vec<u8>, u64)>> {
        check_key(ns, key)?;
        let a = self.exchange(account, &wire::get(ns, key))?;
        Ok(match a.verdict {
            Verdict::Done => Some((a.body, a.version.unwrap_or(0))),
            _ => None,
        })
    }

    fn put(&self, account: u64, ns: &str, key: &str, value: &[u8], ttl_s: Option<u64>, if_version: Option<u64>, q: &KvQuota) -> R<u64> {
        check_key(ns, key)?;
        if value.len() > q.value_max {
            return Err(ErrCode::TooLarge);
        }
        if ttl_s.is_some_and(|t| t < KV_TTL_MIN) {
            return Err(ErrCode::BadArg);
        }
        let a = self.write(account, ns, &wire::put(ns, key, value, ttl_s, if_version))?;
        wire::put_answer(&a.body).ok_or_else(|| self.not_contract(wire::Op::Put, "no version in the answer"))
    }

    fn delete(&self, account: u64, ns: &str, key: &str) -> R<()> {
        check_key(ns, key)?;
        self.exchange(account, &wire::delete(ns, key)).map(|_| ())
    }

    fn list(&self, account: u64, ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> R<(Vec<ListedKey>, Option<String>)> {
        if !valid_ns(ns) || cursor.is_some_and(|c| c.len() > 4096) {
            return Err(ErrCode::BadArg);
        }
        let a = self.exchange(account, &wire::list(ns, prefix, cursor, limit))?;
        match a.verdict {
            Verdict::Done => wire::list_answer(&a.body).ok_or_else(|| self.not_contract(wire::Op::List, "the key list does not read")),
            _ => Ok((Vec::new(), None)),
        }
    }

    fn incr(&self, account: u64, ns: &str, key: &str, delta: i64, _q: &KvQuota) -> R<i64> {
        check_key(ns, key)?;
        let a = self.write(account, ns, &wire::incr(ns, key, delta))?;
        wire::incr_answer(&a.body).ok_or_else(|| self.not_contract(wire::Op::Incr, "no value in the answer"))
    }
}

#[cfg(test)]
mod tests;
