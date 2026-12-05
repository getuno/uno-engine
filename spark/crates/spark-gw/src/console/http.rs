// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The console over HTTP (docs/S2_CONSOLE_LINK.md §10): `POST {base}/internal/spark/lease` and
//! `/usage` with the gateway's service token.
//!
//! The token is the key to customers' bills, so:
//! - it is read once from the environment and lives in [`ServiceToken`], whose `Debug` prints
//!   nothing of it; no error text built here contains request headers;
//! - the base URL must be `https://` (plain `http://` only for a loopback address: tests, a local
//!   console) and carries no credentials, query or fragment;
//! - redirects are not followed: a redirect would resend the token wherever it points;
//! - the answer is read up to a small cap and within a deadline.

use super::{Console, ConsoleError, LeaseAnswer, LeaseRequest, UsageAck, UsageBatch, read_capped};
use serde_json::{Value, json};
use std::fmt;
use std::time::Duration;

/// The console refuses tokens shorter than this (`SPARK_SERVICE_TOKEN`), so the gateway does too.
pub const TOKEN_MIN: usize = 32;
/// Largest answer body that is read. A lease answer is about 600 bytes.
const BODY_CAP: usize = 64 << 10;

/// The gateway's service token. Never printed.
#[derive(Clone)]
pub struct ServiceToken(String);

impl ServiceToken {
    pub fn new(token: &str) -> Result<ServiceToken, String> {
        let t = token.trim();
        if t.len() < TOKEN_MIN {
            return Err(format!("the service token is shorter than {TOKEN_MIN} characters"));
        }
        if t.len() > 512 || !t.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("the service token must be up to 512 printable ASCII characters without spaces".into());
        }
        Ok(ServiceToken(t.to_string()))
    }

    /// The token itself, for a request header in this crate (the KV client has the same rules).
    pub(crate) fn secret(&self) -> &str {
        &self.0
    }

    /// Read the token from an environment variable (`SPARK_SERVICE_TOKEN`).
    pub fn from_env(var: &str) -> Result<ServiceToken, String> {
        let v = std::env::var(var).map_err(|_| format!("{var} is not set"))?;
        ServiceToken::new(&v).map_err(|e| format!("{var}: {e}"))
    }
}

impl fmt::Debug for ServiceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceToken(<redacted>)")
    }
}

#[derive(Clone, Debug)]
pub struct HttpTimeouts {
    pub connect: Duration,
    /// Whole lease exchange. A call may wait for it, so it is short.
    pub lease: Duration,
    /// Whole usage exchange (a background thread waits).
    pub usage: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        HttpTimeouts { connect: Duration::from_secs(1), lease: Duration::from_secs(2), usage: Duration::from_secs(5) }
    }
}

pub struct HttpConsole {
    base: String,
    token: ServiceToken,
    agent: ureq::Agent,
    timeouts: HttpTimeouts,
}

impl fmt::Debug for HttpConsole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConsole").field("base", &self.base).field("token", &self.token).field("timeouts", &self.timeouts).finish()
    }
}

/// `https://host[:port][/prefix]` without a trailing slash; `http://` only for loopback.
pub fn check_base_url(base: &str) -> Result<String, String> {
    let u = url::Url::parse(base).map_err(|e| format!("console URL: {e}"))?;
    let host = u.host().ok_or("console URL has no host")?;
    let loopback = match &host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(d) => *d == "localhost",
    };
    match u.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => return Err("console URL must be https:// (plain http:// is allowed for 127.0.0.1/localhost only): the service token would travel in clear".into()),
        other => return Err(format!("console URL scheme {other:?} is not supported")),
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        return Err("console URL must not carry credentials, a query or a fragment".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

impl HttpConsole {
    pub fn new(base: &str, token: ServiceToken, timeouts: HttpTimeouts) -> Result<HttpConsole, String> {
        let base = check_base_url(base)?;
        let agent = ureq::AgentBuilder::new().redirects(0).timeout_connect(timeouts.connect).user_agent("Uno-Spark-Gateway/1").build();
        Ok(HttpConsole { base, token, agent, timeouts })
    }

    /// `SPARK_CONSOLE_URL` and `SPARK_SERVICE_TOKEN`.
    pub fn from_env() -> Result<HttpConsole, String> {
        let base = std::env::var("SPARK_CONSOLE_URL").map_err(|_| "SPARK_CONSOLE_URL is not set".to_string())?;
        HttpConsole::new(&base, ServiceToken::from_env("SPARK_SERVICE_TOKEN")?, HttpTimeouts::default())
    }

    /// One POST. `Ok((status, body))` for every answer that has a status and a readable body.
    fn post(&self, path: &str, account: Option<i32>, body: &Value, timeout: Duration) -> Result<(u16, Vec<u8>), ConsoleError> {
        let mut req = self
            .agent
            .post(&format!("{}{path}", self.base))
            .timeout(timeout)
            .set("Authorization", &format!("Bearer {}", self.token.0))
            .set("Content-Type", "application/json")
            .set("Accept", "application/json");
        if let Some(a) = account {
            req = req.set("X-Uno-Account", &a.to_string());
        }
        let resp = match req.send_bytes(body.to_string().as_bytes()) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            // The transport error names the URL and the cause, never a header.
            Err(ureq::Error::Transport(t)) => return Err(ConsoleError::Unreachable(format!("{path}: {}", short(&t.to_string())))),
        };
        let status = resp.status();
        let body = read_capped(resp.into_reader(), BODY_CAP).ok_or_else(|| ConsoleError::Unreachable(format!("{path}: HTTP {status} with an unreadable or oversized body")))?;
        Ok((status, body))
    }
}

fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// The error code of a console error body, whichever of the common shapes it has:
/// `{"error": "CODE"}`, `{"error": {"code": "CODE"}}`, `{"code": "CODE"}`.
pub fn error_code(body: &[u8]) -> String {
    let Ok(v) = serde_json::from_slice::<Value>(body) else { return String::new() };
    let s = v
        .get("error")
        .and_then(|e| e.as_str().or_else(|| e.get("code").and_then(Value::as_str)))
        .or_else(|| v.get("code").and_then(Value::as_str))
        .unwrap_or("");
    s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect()
}

/// Statuses that say nothing definite about the request: retry later.
fn indefinite(status: u16) -> bool {
    !(200..300).contains(&status) && !(400..500).contains(&status) || status == 408 || status == 429
}

impl Console for HttpConsole {
    fn lease(&self, req: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError> {
        let body = json!({"spark_id": req.spark_id, "gateway": req.gateway, "pending_calls": req.pending_calls});
        let (status, bytes) = self.post("/internal/spark/lease", Some(req.user_id), &body, self.timeouts.lease)?;
        if indefinite(status) {
            return Err(ConsoleError::Unreachable(format!("lease: HTTP {status}")));
        }
        if !(200..300).contains(&status) {
            let code = error_code(&bytes);
            return Err(if status == 403 && code == "SPARK_UNAVAILABLE" { ConsoleError::SparkUnavailable } else { ConsoleError::Rejected { status, code } });
        }
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| ConsoleError::Unreachable("lease: HTTP 2xx with a body that is not JSON".into()))?;
        LeaseAnswer::from_json(&v).map_err(|e| ConsoleError::Unreachable(format!("lease: {e}")))
    }

    fn usage(&self, batch: &UsageBatch) -> Result<UsageAck, ConsoleError> {
        let body = serde_json::to_value(batch).map_err(|e| ConsoleError::Unreachable(format!("usage: {e}")))?;
        let (status, bytes) = self.post("/internal/spark/usage", None, &body, self.timeouts.usage)?;
        if indefinite(status) {
            return Err(ConsoleError::Unreachable(format!("usage: HTTP {status}")));
        }
        if !(200..300).contains(&status) {
            let code = error_code(&bytes);
            return Err(if status == 422 && code == "SPARK_BAD_BATCH" { ConsoleError::BadBatch } else { ConsoleError::Rejected { status, code } });
        }
        // Only a JSON object is an answer. Anything else (an empty body, a proxy's page) is
        // retried with the same batch id, which is safe whether or not the batch was applied.
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| ConsoleError::Unreachable("usage: HTTP 2xx with a body that is not JSON".into()))?;
        let o = v.as_object().ok_or_else(|| ConsoleError::Unreachable("usage: HTTP 2xx with a body that is not a JSON object".into()))?;
        Ok(if o.get("duplicate").and_then(Value::as_bool) == Some(true) { UsageAck::Duplicate } else { UsageAck::Accepted })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef-secret-tail";

    #[test]
    fn token_is_never_printed_and_short_tokens_are_refused() {
        let t = ServiceToken::new(TOKEN).unwrap();
        let c = HttpConsole::new("http://127.0.0.1:1", t.clone(), HttpTimeouts::default()).unwrap();
        for text in [format!("{t:?}"), format!("{c:?}"), format!("{:#?}", c)] {
            assert!(!text.contains("secret-tail") && !text.contains("0123456789abcdef"), "{text}");
            assert!(text.contains("redacted"));
        }
        assert!(ServiceToken::new("short").is_err());
        assert!(ServiceToken::new(&"a".repeat(31)).is_err());
        assert!(ServiceToken::new(&"a".repeat(32)).is_ok());
        assert!(ServiceToken::new(&format!("{}\n", "a".repeat(32))).is_ok(), "a trailing newline of a secret file is trimmed");
        assert!(ServiceToken::new(&format!("{} {}", "a".repeat(20), "b".repeat(20))).is_err(), "no spaces: it goes into a header");
        assert!(ServiceToken::new(&format!("{}\r\nX-Evil: 1", "a".repeat(32))).is_err(), "no header injection");
        // The error for a bad token does not echo the token.
        let e = ServiceToken::new("tooshort-but-secret").unwrap_err();
        assert!(!e.contains("secret"), "{e}");
    }

    #[test]
    fn base_url_must_be_https_unless_loopback() {
        for ok in ["https://console.example.com", "https://console.example.com/", "https://10.0.0.5:8443/api", "http://127.0.0.1:41400", "http://localhost:8080", "http://[::1]:8080"] {
            assert!(check_base_url(ok).is_ok(), "{ok}");
        }
        assert_eq!(check_base_url("https://console.example.com/").unwrap(), "https://console.example.com");
        assert_eq!(check_base_url("http://127.0.0.1:41400").unwrap(), "http://127.0.0.1:41400");
        for bad in [
            "http://console.example.com",
            "http://10.0.0.5:8080",
            "http://127.0.0.1.evil.example",
            "http://localhost.evil.example",
            "ftp://127.0.0.1",
            "https://user:pw@console.example.com",
            "https://console.example.com/?x=1",
            "https://console.example.com/#f",
            "console.example.com",
            "",
        ] {
            assert!(check_base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn error_codes_are_found_in_the_three_shapes() {
        assert_eq!(error_code(br#"{"error": "SPARK_BAD_BATCH"}"#), "SPARK_BAD_BATCH");
        assert_eq!(error_code(br#"{"error": {"code": "SPARK_UNAVAILABLE", "message": "x"}}"#), "SPARK_UNAVAILABLE");
        assert_eq!(error_code(br#"{"code": "SPARK_UNAVAILABLE"}"#), "SPARK_UNAVAILABLE");
        assert_eq!(error_code(b"<html>502</html>"), "");
        assert_eq!(error_code(br#"{"error": 5}"#), "");
        assert_eq!(error_code(br#"{"error": "A\r\nB <script>"}"#), "ABscript", "only [A-Za-z0-9_] reaches the log");
    }

    #[test]
    fn statuses_without_a_definite_answer_are_retried() {
        for s in [100, 301, 302, 307, 408, 429, 500, 502, 503, 504, 599] {
            assert!(indefinite(s), "{s}");
        }
        for s in [200, 201, 204, 400, 401, 403, 404, 409, 413, 422] {
            assert!(!indefinite(s), "{s}");
        }
    }

    #[test]
    fn nobody_listening_is_unreachable_not_a_panic() {
        // Port 1 on loopback: connection refused.
        let c = HttpConsole::new("http://127.0.0.1:1", ServiceToken::new(TOKEN).unwrap(), HttpTimeouts { connect: Duration::from_millis(300), lease: Duration::from_millis(300), usage: Duration::from_millis(300) }).unwrap();
        let e = c.lease(&LeaseRequest { user_id: 1, spark_id: 1, gateway: "g".into(), pending_calls: 0 }).unwrap_err();
        assert!(matches!(e, ConsoleError::Unreachable(_)), "{e:?}");
        assert!(!format!("{e:?}").contains("secret-tail"));
        let e = c.usage(&UsageBatch { batch_id: "b".into(), gateway: "g".into(), items: vec![] }).unwrap_err();
        assert!(matches!(e, ConsoleError::Unreachable(_)), "{e:?}");
    }
}
