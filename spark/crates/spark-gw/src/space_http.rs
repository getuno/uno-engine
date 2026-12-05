// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Client of the Guardian's internal entry for `space.*` host calls (uno-guardian `internal.rs`,
//! `service.rs`): `POST /internal/space/{space}/query|op`, `GET .../head`.
//!
//! - The gateway vouches for the caller in headers: `X-Uno-Account`, `X-Uno-App`,
//!   `X-Uno-Invocation`, `X-Uno-Ceiling` (the function's manifest `ticket` line) and
//!   `X-Uno-Ticket` (the user's ticket of the request, if any). Only the gateway may say so: the
//!   entry takes its service token (`Authorization: Bearer`), which has the console token's
//!   rules ([`ServiceToken`]: never printed, `https://` only but for loopback, no redirects).
//! - The Guardian's refusals (4xx with `{"error": code}`) are answers for the app: passed on with
//!   `"status"` added. Anything else that is not a 2xx — no connection, a timeout, 5xx, 401 (our
//!   token refused), a 404 that is not the Guardian's — is `UNAVAILABLE` for the app and a line
//!   for the operator (at most one every 10 s; never the ticket or the token).

use crate::backends::{R, Space, SpaceAction, SpaceCaller};
use crate::console::http::{ServiceToken, check_base_url};
use crate::console::read_capped;
use serde_json::Value;
use spark_proto::ErrCode;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Largest answer read: a page of rows (1000 at most) of a space.
pub const ANSWER_CAP: usize = 8 << 20;

pub struct HttpSpace {
    base: String,
    token: ServiceToken,
    agent: ureq::Agent,
    /// Deadline of one call, however long the invocation still has.
    request: Duration,
    t0: Instant,
    logged_ms: AtomicU64,
}

impl fmt::Debug for HttpSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSpace").field("base", &self.base).field("token", &self.token).finish()
    }
}

/// Percent-encoding of a path segment (a space id is `[a-z0-9_-]:[a-z0-9_-]`, but the guest
/// sends any bytes).
pub(crate) fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Header values are what the gateway itself vouches for; a value with a control character would
/// break the request, so it is refused before anything is sent.
pub(crate) fn header_ok(v: &str) -> bool {
    v.len() <= 8192 && !v.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// The Guardian's answer for the app: a 2xx body as it is; a refusal (4xx with `{"error": code}`,
/// but not 401 — that is our token refused) with `"status"` added. Anything else is `Err`: the
/// call failed, `UNAVAILABLE` for the app. 503 `unavailable` is the Guardian's store.
pub(crate) fn guardian_answer(status: u16, body: Vec<u8>) -> Result<Vec<u8>, ()> {
    if (200..300).contains(&status) {
        return Ok(body);
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(mut o)) if (400..500).contains(&status) && status != 401 && o.get("error").is_some_and(Value::is_string) => {
            o.insert("status".into(), Value::from(status));
            Ok(Value::Object(o).to_string().into_bytes())
        }
        _ => Err(()),
    }
}

impl HttpSpace {
    pub fn new(base: &str, token: ServiceToken, connect: Duration, request: Duration) -> Result<HttpSpace, String> {
        let base = check_base_url(base).map_err(|e| e.replace("console URL", "Guardian URL"))?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(connect)
            .max_idle_connections_per_host(64)
            .user_agent("Uno-Spark-Gateway/1")
            .build();
        Ok(HttpSpace { base, token, agent, request, t0: Instant::now(), logged_ms: AtomicU64::new(0) })
    }

    /// One request to the guardian's internal entry other than `space.*` (`/internal/owners`,
    /// GAPS D2: `spark-serve owners`) under the service token: `path_query` after the base URL,
    /// starting with `/internal/`; the answer's status and body (at most [`ANSWER_CAP`]).
    pub fn internal(&self, method: &str, path_query: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        self.internal_with(method, path_query, &[], body)
    }

    /// [`Self::internal`] with more headers (a deploy's space definition, vouched by the gateway:
    /// `spark-serve` `spaces.rs`, GAPS D2). A value with a control character is refused unsent.
    pub fn internal_with(&self, method: &str, path_query: &str, headers: &[(&str, String)], body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        if !path_query.starts_with("/internal/") {
            return Err(format!("{path_query}: not an internal route"));
        }
        if let Some((k, _)) = headers.iter().find(|(k, v)| !header_ok(k) || !header_ok(v) || k.eq_ignore_ascii_case("authorization")) {
            return Err(format!("{method} {path_query}: header {k:?} refused"));
        }
        let mut r = self.agent.request(method, &format!("{}{path_query}", self.base)).timeout(self.request).set("Authorization", &format!("Bearer {}", self.token.secret()));
        for (k, v) in headers {
            r = r.set(k, v);
        }
        let sent = match body {
            Some(b) => r.set("Content-Type", "application/json").send_bytes(b),
            None => r.call(),
        };
        let resp = match sent {
            Ok(x) | Err(ureq::Error::Status(_, x)) => x,
            Err(ureq::Error::Transport(t)) => return Err(format!("{method} {path_query}: {t}")),
        };
        let status = resp.status();
        let body = read_capped(resp.into_reader(), ANSWER_CAP).ok_or_else(|| format!("{method} {path_query}: HTTP {status}, the answer is over {ANSWER_CAP} bytes or broke off"))?;
        Ok((status, body))
    }

    fn down(&self, why: String) -> ErrCode {
        let now = self.t0.elapsed().as_millis() as u64;
        let last = self.logged_ms.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 10_000) && self.logged_ms.compare_exchange(last, now.max(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            eprintln!("[spark-gw] Guardian unavailable for space calls: {why}");
        }
        ErrCode::Unavailable
    }
}

impl Space for HttpSpace {
    fn call(&self, who: &SpaceCaller<'_>, space: &str, action: SpaceAction, req: &[u8], timeout: Duration) -> R<Vec<u8>> {
        if !header_ok(who.app) || !header_ok(who.invocation) || !header_ok(who.ceiling) || who.ticket.is_some_and(|t| !header_ok(t)) {
            return Err(ErrCode::BadArg);
        }
        let url = format!("{}/internal/space/{}/{}", self.base, enc(space), action.path());
        let deadline = timeout.min(self.request).max(Duration::from_millis(1));
        let mut r = match action {
            SpaceAction::Head => self.agent.get(&url),
            _ => self.agent.post(&url),
        }
        .timeout(deadline)
        .set("Authorization", &format!("Bearer {}", self.token.secret()))
        .set("X-Uno-Account", &who.account.to_string())
        .set("X-Uno-App", who.app)
        .set("X-Uno-Invocation", who.invocation)
        .set("X-Uno-Ceiling", who.ceiling);
        if let Some(t) = who.ticket {
            r = r.set("X-Uno-Ticket", t);
        }
        let sent = match action {
            SpaceAction::Head => r.call(),
            _ => r.set("Content-Type", "application/json").send_bytes(req),
        };
        let resp = match sent {
            Ok(x) | Err(ureq::Error::Status(_, x)) => x,
            Err(ureq::Error::Transport(t)) => {
                let timed_out = t.kind() == ureq::ErrorKind::Io && t.to_string().contains("timed out");
                let e = self.down(format!("{} ({})", t.kind(), action.path()));
                return Err(if timed_out { ErrCode::Timeout } else { e });
            }
        };
        let status = resp.status();
        let Some(body) = read_capped(resp.into_reader(), ANSWER_CAP) else {
            return Err(self.down(format!("HTTP {status}: the answer is over {ANSWER_CAP} bytes or broke off")));
        };
        guardian_answer(status, body).map_err(|()| self.down(format!("HTTP {status} ({})", action.path())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_and_headers() {
        assert_eq!(enc("bank:main"), "bank:main");
        assert_eq!(enc("a/b?c"), "a%2Fb%3Fc");
        assert!(header_ok("read:bank:main, op:bank/transfer"));
        assert!(!header_ok("x\r\nX-Uno-Account: 1"));
    }

    #[test]
    fn https_only_and_the_token_never_printed() {
        let t = ServiceToken::new("gw-service-token-0123456789abcdef-secret-tail").unwrap();
        assert!(HttpSpace::new("http://guardian.example", t.clone(), Duration::from_secs(1), Duration::from_secs(3)).is_err());
        let s = HttpSpace::new("http://127.0.0.1:1", t, Duration::from_secs(1), Duration::from_secs(3)).unwrap();
        assert!(!format!("{s:?}").contains("secret-tail"));
        // Headers of an internal request: a control character or a second authorization is refused unsent.
        assert!(s.internal_with("PUT", "/internal/space/a:b", &[("x-uno-app", "a\r\nb".into())], None).unwrap_err().contains("refused"));
        assert!(s.internal_with("PUT", "/internal/space/a:b", &[("Authorization", "Bearer x".into())], None).unwrap_err().contains("refused"));
    }
}
