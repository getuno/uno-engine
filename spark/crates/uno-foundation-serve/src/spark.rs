// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Ops and `/v1/run` code on Spark: `POST {api}/v1/run` (docs/RUN_INLINE.md), hash first, the
//! code only after `404 unknown_code`. The function gets one `POST /` with a JSON body.

use std::io::Read as _;
use std::time::Duration;

use serde_json::{Value, json};
use uno_guardian::ops::spark_code_hash;
use uno_guardian::{OpRunner, Request, Response, RunError, Upstream, UpstreamReply};

pub struct Spark {
    api: String,
    token: Option<String>,
    agent: ureq::Agent,
}

/// What Spark answered.
struct Answer {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl Spark {
    pub fn new(api: &str, token: Option<String>) -> Spark {
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(5)).timeout(Duration::from_secs(60)).build();
        Spark { api: api.trim_end_matches('/').to_string(), token, agent }
    }

    fn post(&self, body: &Value) -> Result<Answer, RunError> {
        let token = self.token.as_deref().ok_or_else(|| RunError::Unavailable("no Spark token configured (FND_SPARK_TOKEN_FILE)".into()))?;
        let r = self
            .agent
            .post(&format!("{}/v1/run", self.api))
            .set("authorization", &format!("Bearer {token}"))
            .set("content-type", "application/json")
            .send_string(&body.to_string());
        let resp = match r {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(RunError::Unavailable(format!("Spark: {e}"))),
        };
        let status = resp.status();
        let content_type = resp.header("content-type").map(str::to_string);
        let mut body = Vec::new();
        resp.into_reader()
            .take(4 << 20)
            .read_to_end(&mut body)
            .map_err(|e| RunError::Unavailable(format!("Spark: reading the answer: {e}")))?;
        Ok(Answer { status, content_type, body })
    }

    /// Runs `code` with `body` as the function's request body: by hash, then with the code.
    fn run_code(&self, lang: &str, code_hash: &str, code: &str, body: &[u8]) -> Result<Answer, RunError> {
        let request = json!({"method": "POST", "path": "/", "headers": {"content-type": "application/json"},
            "body": String::from_utf8_lossy(body)});
        let a = self.post(&json!({"code_hash": code_hash, "request": request}))?;
        if a.status == 404 && error_code(&a) == Some("unknown_code".into()) {
            return self.post(&json!({"lang": lang, "code": code, "code_hash": code_hash, "request": request}));
        }
        Ok(a)
    }
}

fn error_code(a: &Answer) -> Option<String> {
    let v: Value = serde_json::from_slice(&a.body).ok()?;
    v.get("error").and_then(Value::as_str).map(str::to_string)
}

fn spark_error(a: &Answer) -> RunError {
    let text = String::from_utf8_lossy(&a.body).chars().take(500).collect::<String>();
    match a.status {
        // Busy, rate-limited, gateway trouble, our token refused: not the code's fault.
        401 | 403 | 409 | 429 | 502 | 503 | 504 => RunError::Unavailable(format!("Spark {}: {text}", a.status)),
        _ => RunError::Failed(format!("Spark {}: {text}", a.status)),
    }
}

impl OpRunner for Spark {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError> {
        let a = self.run_code(lang, code_hash, code, input.to_string().as_bytes())?;
        if a.status != 200 {
            return Err(spark_error(&a));
        }
        serde_json::from_slice(&a.body).map_err(|_| RunError::Failed("the op cell did not answer JSON".into()))
    }
}

impl Upstream for Spark {
    /// The code runs on Spark and calls `api` over the network: `loopback` is not used.
    fn run(&self, lang: &str, code: &str, body: &[u8], _loopback: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        let a = self.run_code(lang, &spark_code_hash(lang, code), code, body)?;
        if matches!(a.status, 401 | 403 | 429 | 502 | 503 | 504) {
            return Err(spark_error(&a));
        }
        Ok(UpstreamReply { status: a.status, content_type: a.content_type, headers: vec![], body: a.body })
    }
}

/// Reads `UNO_SPARK_TOKEN` from an env file (`KEY=value` lines, `export` and quotes allowed).
pub fn token_from_env_file(path: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    for line in text.lines() {
        let l = line.trim();
        let l = l.strip_prefix("export ").unwrap_or(l);
        if let Some(v) = l.strip_prefix("UNO_SPARK_TOKEN=") {
            let v = v.trim().trim_matches('"').trim_matches('\'');
            if !v.is_empty() {
                return Ok(v.to_string());
            }
        }
    }
    Err(format!("{path}: no UNO_SPARK_TOKEN"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A one-thread fake of Spark's /v1/run: unknown hash → 404 unknown_code, then 200 with the
    /// echo of the function's body. Records the request bodies.
    fn fake_spark(known: bool) -> (String, Arc<Mutex<Vec<Value>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            let mut built = known;
            for conn in l.incoming() {
                let mut c = conn.unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut len = 0;
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    if lower.starts_with("authorization:") {
                        auth = line.trim().to_string();
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let v: Value = serde_json::from_slice(&body).unwrap();
                s2.lock().unwrap().push(v.clone());
                let (status, out) = if auth != "authorization: Bearer spk_test" {
                    (401, json!({"error": "unauthorized"}))
                } else if v.get("code").is_none() && !built {
                    (404, json!({"error": "unknown_code", "message": "send it again"}))
                } else {
                    built = true;
                    let fn_body: Value = serde_json::from_str(v["request"]["body"].as_str().unwrap()).unwrap();
                    (200, json!({"ok": true, "set": {}, "got": fn_body}))
                };
                let b = out.to_string();
                write!(c, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}", b.len()).unwrap();
            }
        });
        (addr, seen)
    }

    #[test]
    fn hash_first_then_code() {
        let (api, seen) = fake_spark(false);
        let s = Spark::new(&api, Some("spk_test".into()));
        let out = OpRunner::run(&s, "js", "sha256:ab", "code", &json!({"args": {"x": 1}})).unwrap();
        assert_eq!(out["got"], json!({"args": {"x": 1}}));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], json!({"code_hash": "sha256:ab", "request": {"method": "POST", "path": "/",
            "headers": {"content-type": "application/json"}, "body": "{\"args\":{\"x\":1}}"}}));
        assert_eq!((seen[1]["lang"].as_str(), seen[1]["code"].as_str()), (Some("js"), Some("code")));
    }

    #[test]
    fn known_hash_is_one_call_and_bad_token_is_unavailable() {
        let (api, seen) = fake_spark(true);
        let s = Spark::new(&api, Some("spk_test".into()));
        assert!(OpRunner::run(&s, "js", "sha256:ab", "code", &json!({})).is_ok());
        assert_eq!(seen.lock().unwrap().len(), 1);
        let bad = Spark::new(&api, Some("spk_wrong".into()));
        assert!(matches!(OpRunner::run(&bad, "js", "sha256:ab", "code", &json!({})), Err(RunError::Unavailable(_))));
        let none = Spark::new(&api, None);
        assert!(matches!(OpRunner::run(&none, "js", "sha256:ab", "code", &json!({})), Err(RunError::Unavailable(_))));
        let down = Spark::new("http://127.0.0.1:1", Some("spk_test".into()));
        assert!(matches!(OpRunner::run(&down, "js", "sha256:ab", "code", &json!({})), Err(RunError::Unavailable(_))));
    }

    #[test]
    fn token_file() {
        let p = std::env::temp_dir().join(format!("fnd-token-{}", std::process::id()));
        std::fs::write(&p, "# x\nOTHER=1\nexport UNO_SPARK_TOKEN=\"spk_abc\"\n").unwrap();
        assert_eq!(token_from_env_file(p.to_str().unwrap()).unwrap(), "spk_abc");
        std::fs::write(&p, "OTHER=1\n").unwrap();
        assert!(token_from_env_file(p.to_str().unwrap()).is_err());
        std::fs::remove_file(&p).unwrap();
    }
}
