// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! HTTP in host N's shape over the data link of a cell system (owner: §18 acceptance, M1_SPEC §18
//! "Failures" on the QEMU stand): `scripts/fnd-crash.py --backend cmd` talks to this as to host N,
//! the guardian PD on the image answers.
//!
//!   SPARK_CELL_DATA=link:127.0.0.1:41503 SPARK_LINK_KEY=DIR/link.key [SPARK_REPL_LOCAL=127.0.0.1:8791] \
//!   FNDBRIDGE_ADDR=127.0.0.1:8795 FNDBRIDGE_KINDS=bank fndbridge
//!
//! (`scripts/fnd-crash-qemu.py` starts it; SPARK_REPL_LOCAL is the copy's keeper, as for datacheck step 8.)
//!
//! `METHOD /v1/spaces/{space}[/{route}]` → `METHOD /internal/space/{space}[/{route}]` as a
//! `GuardianReq`, vouched as one function (`x-uno-account: 1`, `x-uno-app: fndcrash`, a fresh
//! `x-uno-invocation`) with the ceiling `space:create:K, read:K, op:K/<every op>` for every kind K
//! in FNDBRIDGE_KINDS (default `bank`), `x-uno-now` = this machine's clock. The `Authorization`
//! header is not passed: the image needs the policy module (SPARK_POLICY=1) and the space a
//! permit-all Cedar policy (`fnd-crash.py --permit-all --workload insert`). `GET /v1/whoami` answers 200
//! when the guardian PD answers a probe (503 otherwise) — the readiness probe after a reset.
//! A link error (`Unavailable`, timeout) is a `503 link_<code>`: the caller cannot know whether
//! the op reached the node — exactly the "in flight" case fnd-crash checks.
//! `FNDBRIDGE_TICKETS=1`: a request's `Authorization: Bearer <ticket>` goes on as `x-uno-ticket`
//! (the user's rights ∩ the ceiling, the policy sees the user) — `scripts/fnd-smoke.sh` with
//! `SMOKE_STAND=1` runs both reference apps this way (`FNDBRIDGE_OPS` must name their ops).
//! `FND_OPRUN_CWASM=…/fnd-oprun-none.cwasm`: custom ops too — the bridge opens the invocation link
//! (`SPARK_CELL=link:HOST:PORT`) and deploys fnd-oprun under `OPRUN_DEPLOY` signed with the suites'
//! TEST key, as spark-serve does at every session (datacheck step 10a).
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use spark_gw::backends::{Kv, KvQuota};
use spark_gw::data_link::DataLink;
use spark_gw::kv_link::LinkKv;

fn now_ms() -> String {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0).to_string()
}

struct Bridge {
    link: Arc<DataLink>,
    kv: LinkKv,
    ceiling: String,
    seq: AtomicU64,
    timeout: Duration,
    tickets: bool,
}

impl Bridge {
    fn answer(&self, method: &str, target: &str, ticket: Option<&str>, body: Vec<u8>) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if path == "/v1/whoami" {
            // a real round trip: a link that looks up may still be the one to a machine just reset
            let probe = json!({"method": "GET", "path": "/internal/space/fndbridge%3Aprobe/head", "query": "",
                "headers": [["x-uno-account", "1"], ["x-uno-app", "fndcrash"], ["x-uno-invocation", "fndbridge-probe"],
                            ["x-uno-ceiling", "read:fndbridge"], ["x-uno-now", now_ms()]]});
            return match self.link.guardian(probe.to_string().into_bytes(), vec![], Duration::from_secs(5)) {
                Ok(_) => (200, vec![], br#"{"ok":true,"via":"data link"}"#.to_vec()),
                Err(e) => (503, vec![], format!(r#"{{"error":"link_{e:?}","message":"the node does not answer"}}"#).into_bytes()),
            };
        }
        if let Some(rest) = path.strip_prefix("/v1/kv/") {
            return self.kv(method, rest, body);
        }
        let Some(rest) = path.strip_prefix("/v1/spaces/") else {
            return (404, vec![], br#"{"error":"not_found","message":"only /v1/spaces/..., /v1/kv/... and /v1/whoami"}"#.to_vec());
        };
        let inv = format!("fndbridge-{}", self.seq.fetch_add(1, Ordering::Relaxed));
        let mut headers = vec![
            ("x-uno-account".to_string(), "1".to_string()),
            ("x-uno-app".to_string(), "fndcrash".to_string()),
            ("x-uno-invocation".to_string(), inv),
            ("x-uno-ceiling".to_string(), self.ceiling.clone()),
            ("x-uno-now".to_string(), now_ms()),
        ];
        if !body.is_empty() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        if let Some(t) = ticket.filter(|_| self.tickets) {
            headers.push(("x-uno-ticket".into(), t.to_string()));
        }
        let head = json!({"method": method, "path": format!("/internal/space/{rest}"), "query": query, "headers": headers});
        match self.link.guardian(head.to_string().into_bytes(), body, self.timeout) {
            Ok((h, b)) => {
                let hv: Value = serde_json::from_slice(&h).unwrap_or(Value::Null);
                let status = hv["status"].as_u64().unwrap_or(502) as u16;
                let mut out = Vec::new();
                if let Some(hs) = hv["headers"].as_array() {
                    for p in hs {
                        if let (Some(k), Some(v)) = (p[0].as_str(), p[1].as_str()) {
                            if k.starts_with("x-uno-") {
                                out.push((k.to_string(), v.to_string()));
                            }
                        }
                    }
                }
                (status, out, b)
            }
            Err(e) => (503, vec![], format!(r#"{{"error":"link_{e:?}","message":"the data link did not answer"}}"#).into_bytes()),
        }
    }
}

impl Bridge {
    /// `PUT|GET|DELETE /v1/kv/{ns}/{key}` (GAPS D6 with large KV values, `fnd-crash.py --workload kv`):
    /// the gateway's own KV client over the data link (`LinkKv`: a value over one ring message goes
    /// in parts), account [`KV_ACCOUNT`] on a paid plan (values up to 1 MiB). `PUT` → `{"version":N}`,
    /// `GET` → the raw value with `x-uno-version` (404 if none). A link error is `503 link_<code>`:
    /// the caller cannot know whether a write reached the node — the "in flight" case.
    fn kv(&self, method: &str, rest: &str, body: Vec<u8>) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let Some((ns, key)) = rest.split_once('/') else {
            return (400, vec![], br#"{"error":"bad_arg","message":"/v1/kv/{ns}/{key}"}"#.to_vec());
        };
        let q = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };
        let err = |e: spark_proto::ErrCode| {
            let st = match e {
                spark_proto::ErrCode::Unavailable | spark_proto::ErrCode::Timeout => 503,
                spark_proto::ErrCode::TooLarge => 413,
                spark_proto::ErrCode::Conflict => 409,
                spark_proto::ErrCode::NotFound => 404,
                _ => 500,
            };
            (st, vec![], format!(r#"{{"error":"link_{e:?}"}}"#).into_bytes())
        };
        match method {
            "PUT" => match self.kv.put(KV_ACCOUNT, ns, key, &body, None, None, &q) {
                Ok(v) => (200, vec![], format!(r#"{{"version":{v}}}"#).into_bytes()),
                Err(e) => err(e),
            },
            "GET" => match self.kv.get(KV_ACCOUNT, ns, key) {
                Ok(Some((b, v))) => (200, vec![("x-uno-version".into(), v.to_string())], b),
                Ok(None) => (404, vec![], br#"{"error":"not_found"}"#.to_vec()),
                Err(e) => err(e),
            },
            "DELETE" => match self.kv.delete(KV_ACCOUNT, ns, key) {
                Ok(()) => (200, vec![], b"{}".to_vec()),
                Err(e) => err(e),
            },
            _ => (405, vec![], br#"{"error":"bad_method"}"#.to_vec()),
        }
    }
}

/// The account the bridge's KV writes as (a paid plan's 1 MiB values).
const KV_ACCOUNT: u64 = 9;

fn serve(b: Arc<Bridge>, s: TcpStream) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    let mut w = s.try_clone()?;
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let mut it = line.split_whitespace();
        let (Some(method), Some(target)) = (it.next(), it.next()) else { return Ok(()) };
        let (method, target) = (method.to_string(), target.to_string());
        let mut len = 0usize;
        let mut close = false;
        let mut ticket = None;
        loop {
            let mut h = String::new();
            if r.read_line(&mut h)? == 0 {
                return Ok(());
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                if k == "content-length" {
                    len = v.trim().parse().unwrap_or(0);
                } else if k == "connection" && v.trim().eq_ignore_ascii_case("close") {
                    close = true;
                } else if k == "authorization" {
                    ticket = v.trim().strip_prefix("Bearer ").map(|t| t.trim().to_string());
                }
            }
        }
        let mut body = vec![0u8; len.min(1 << 20)];
        r.read_exact(&mut body)?;
        let (st, hs, out) = b.answer(&method, &target, ticket.as_deref(), body);
        let mut resp = format!("HTTP/1.1 {st} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n", out.len());
        for (k, v) in hs {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        w.write_all(resp.as_bytes())?;
        w.write_all(&out)?;
        w.flush()?;
        if close {
            return Ok(());
        }
    }
}

fn main() {
    let addr = std::env::var("SPARK_CELL_DATA").unwrap_or_else(|_| {
        eprintln!("fndbridge: SPARK_CELL_DATA=link:HOST:PORT (the broker's data link) is required");
        std::process::exit(2)
    });
    let listen = std::env::var("FNDBRIDGE_ADDR").unwrap_or_else(|_| "127.0.0.1:8795".into());
    let kinds = std::env::var("FNDBRIDGE_KINDS").unwrap_or_else(|_| "bank".into());
    let ops = std::env::var("FNDBRIDGE_OPS").unwrap_or_else(|_| "insert,update,delete,transfer".into());
    let mut grants = Vec::new();
    for k in kinds.split(',').map(str::trim).filter(|k| !k.is_empty()) {
        grants.push(format!("space:create:{k}"));
        grants.push(format!("read:{k}"));
        for o in ops.split(',').map(str::trim).filter(|o| !o.is_empty()) {
            grants.push(format!("op:{k}/{o}"));
        }
    }
    let timeout = Duration::from_secs(std::env::var("FNDBRIDGE_TIMEOUT_S").ok().and_then(|s| s.parse().ok()).unwrap_or(30));
    let repl_local = std::env::var("SPARK_REPL_LOCAL").ok().filter(|s| !s.is_empty());
    let link = DataLink::new(&addr, repl_local.as_deref()).unwrap_or_else(|e| {
        eprintln!("fndbridge: {e}");
        std::process::exit(2)
    });
    // Keep the link as spark-serve does (its link tick): a node back after a crash is reached
    // within the reconnect backoff (≤ 1 s once it was up), with or without a request (GAPS D11).
    {
        let link = link.clone();
        std::thread::spawn(move || loop {
            link.maintain();
            std::thread::sleep(Duration::from_millis(100));
        });
    }
    let _gw = std::env::var("FND_OPRUN_CWASM").ok().filter(|s| !s.is_empty()).map(|path| {
        let cell = std::env::var("SPARK_CELL").unwrap_or_else(|_| {
            eprintln!("fndbridge: FND_OPRUN_CWASM needs the invocation link: SPARK_CELL=link:HOST:PORT");
            std::process::exit(2)
        });
        let bytes = std::fs::read(&path).unwrap_or_else(|e| {
            eprintln!("fndbridge: FND_OPRUN_CWASM={path}: {e}");
            std::process::exit(2)
        });
        let root = std::env::temp_dir().join(format!("fndbridge-storage-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&root);
        use spark_gw::backends::{DirStorage, MemKv, MockAi, MockDb, NoSpace};
        let services = spark_gw::exec::Services {
            kv: Arc::new(MemKv::default()),
            storage: Arc::new(DirStorage { root }),
            db: Arc::new(MockDb),
            ai: Arc::new(MockAi),
            fetch: spark_gw::fetch::Fetcher::new(spark_gw::fetch::FetchPolicy::default()),
            space: Arc::new(NoSpace),
            machines: Arc::new(spark_gw::uno_machines::UnoMachines::off()),
            timers: None,
            exit: None,
        };
        let mut gw = spark_gw::Gateway::new_remote(services, &cell).unwrap_or_else(|e| {
            eprintln!("fndbridge: the invocation link {cell}: {e}");
            std::process::exit(2)
        });
        let signer = spark_signer::TestSigner::load(&spark_signer::dev_key_path()).unwrap_or_else(|e| {
            eprintln!("fndbridge: {e} (the suites' TEST key)");
            std::process::exit(2)
        });
        gw.set_dev_signer(Box::new(move |m| signer.sign(m).to_vec()));
        let r = gw.set_oprun(&bytes);
        eprintln!("fndbridge: fnd-oprun as OPRUN_DEPLOY: {r:?}");
        if !matches!(r, Ok(true)) {
            std::process::exit(2)
        }
        gw
    });
    let tickets = std::env::var("FNDBRIDGE_TICKETS").is_ok_and(|v| v == "1");
    let kv = LinkKv::new(link.clone(), timeout);
    let b = Arc::new(Bridge { link, kv, ceiling: grants.join(", "), seq: AtomicU64::new(1), timeout, tickets });
    let l = TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("fndbridge: bind {listen}: {e}");
        std::process::exit(2)
    });
    eprintln!("fndbridge: http://{listen}/v1 → data link {addr}, ceiling {}", b.ceiling);
    for s in l.incoming().flatten() {
        let b = b.clone();
        std::thread::spawn(move || {
            let _ = serve(b, s);
        });
    }
}
