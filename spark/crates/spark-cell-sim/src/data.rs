// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The data link of the model (spark-gw `data_link.rs`; M1_SPEC §16): a second listener the
//! gateway connects to beside the invocation link, where the model plays the broker and the
//! guardian / storage PDs of the data service —
//!
//! - `Frame::GuardianReq` is handed to the data service as HTTP (`SPARK_SIM_GUARDIAN_URL`, host
//!   N's internal entry, with its service token from `SPARK_SIM_GUARDIAN_TOKEN_FILE`) and the
//!   answer comes back as `Frame::GuardianResp` with the same id, each request on a thread of its
//!   own — many in flight, as the guardian PD answers them; no guardian configured → `Done {
//!   Unavailable }`, as the broker answers without a guardian PD;
//! - `--repl-node ADDR`: a listener where the data node connects as if to its copy keeper; every
//!   connection becomes a `conn` of `Frame::Repl` segments to the gateway, which tunnels them to
//!   the keeper on its side, and the keeper's bytes come back the same way. Without a gateway on
//!   the data link a node connection is dropped at once (the replicator retries with its backoff).
//!
//! The Hello label carries `caps=guardian` when a guardian URL is set and `caps=repl` when the
//! node listener is open, as the engine's conditions want.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spark_proto::io::{read_frame, write_frame};
use spark_proto::{CAP_GUARDIAN, CAP_REPL, ErrCode, Frame, Outcome, Usage};

use crate::LinkCfg;

/// Bytes of one `Repl` segment from the node.
const CHUNK: usize = 64 << 10;
const _: () = assert!(CHUNK <= spark_proto::DATA_SEGMENT_MAX);

#[derive(Clone, Debug, Default)]
pub struct DataCfg {
    /// Base URL of the data service's internal entry (`http://127.0.0.1:PORT`).
    pub guardian_url: Option<String>,
    /// Its service token (sent as `Authorization: Bearer`, the credential the link stands for).
    pub guardian_token: Option<String>,
    /// Whether a node listener is served (the Hello says `caps=repl`).
    pub repl: bool,
    /// One request to the data service may take this long.
    pub timeout: Duration,
}

impl DataCfg {
    /// `SPARK_SIM_GUARDIAN_URL`, `SPARK_SIM_GUARDIAN_TOKEN_FILE`.
    pub fn from_env(repl: bool) -> DataCfg {
        let token = std::env::var("SPARK_SIM_GUARDIAN_TOKEN_FILE").ok().map(|p| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}")).trim().to_string());
        DataCfg { guardian_url: std::env::var("SPARK_SIM_GUARDIAN_URL").ok().map(|u| u.trim_end_matches('/').to_string()), guardian_token: token, repl, timeout: Duration::from_secs(30) }
    }
}

enum GwTx {
    Plain(TcpStream),
    Secure(spark_link::duplex::Tx),
}

impl Write for GwTx {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            GwTx::Plain(s) => s.write(b),
            GwTx::Secure(t) => t.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            GwTx::Plain(s) => s.flush(),
            GwTx::Secure(t) => t.flush(),
        }
    }
}

enum GwRx {
    Plain(TcpStream),
    Secure(spark_link::duplex::Rx),
}

impl Read for GwRx {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            GwRx::Plain(s) => s.read(b),
            GwRx::Secure(r) => r.read(b),
        }
    }
}

/// What the data listener and the node listener share: the gateway of the moment and the node
/// connections tunnelled through it.
pub struct DataHub {
    pub cfg: DataCfg,
    gw: Mutex<Option<Arc<Mutex<GwTx>>>>,
    /// Node connections by `conn`: the half the data loop writes the gateway's bytes to.
    nodes: Mutex<HashMap<u32, TcpStream>>,
    next_conn: AtomicU32,
    pub requests: AtomicU64,
    pub node_conns: AtomicU64,
    agent: ureq::Agent,
}

impl DataHub {
    pub fn new(cfg: DataCfg) -> Arc<DataHub> {
        let agent = ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(3)).timeout(cfg.timeout).build();
        Arc::new(DataHub { cfg, gw: Mutex::new(None), nodes: Mutex::new(HashMap::new()), next_conn: AtomicU32::new(1), requests: AtomicU64::new(0), node_conns: AtomicU64::new(0), agent })
    }

    fn label(&self) -> String {
        let mut caps = Vec::new();
        if self.cfg.guardian_url.is_some() {
            caps.push(CAP_GUARDIAN);
        }
        if self.cfg.repl {
            caps.push(CAP_REPL);
        }
        format!("spark-cell-sim data link (native model; {})", if caps.is_empty() { "no caps".to_string() } else { caps.join("; ") })
    }

    /// One frame to the gateway of the moment; `false` when there is none (or it is gone).
    fn to_gw(&self, id: u64, f: &Frame) -> bool {
        let gw = self.gw.lock().unwrap().clone();
        match gw {
            Some(w) => write_frame(&mut *w.lock().unwrap(), id, f).is_ok(),
            None => false,
        }
    }

    fn close_node(&self, conn: u32, tell_gw: bool) {
        if let Some(s) = self.nodes.lock().unwrap().remove(&conn) {
            let _ = s.shutdown(Shutdown::Both);
            if tell_gw {
                self.to_gw(0, &Frame::Repl { conn, data: Vec::new() });
            }
        }
    }

    /// The request as HTTP to the data service; its answer as a frame.
    fn guardian(&self, id: u64, head: Vec<u8>, body: Vec<u8>) -> (u64, Frame) {
        let unavailable = || (id, Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() });
        let Some(base) = &self.cfg.guardian_url else { return unavailable() };
        let h: serde_json::Value = match serde_json::from_slice(&head) {
            Ok(v) => v,
            Err(_) => return (id, Frame::GuardianResp { head: resp_head(400, &[]), body: br#"{"error":"bad_request","message":"the request head is not JSON"}"#.to_vec() }),
        };
        let method = h["method"].as_str().unwrap_or("POST");
        let path = h["path"].as_str().unwrap_or("/");
        let query = h["query"].as_str().unwrap_or("");
        let url = if query.is_empty() { format!("{base}{path}") } else { format!("{base}{path}?{query}") };
        let mut r = self.agent.request(method, &url);
        if let Some(t) = &self.cfg.guardian_token {
            r = r.set("Authorization", &format!("Bearer {t}"));
        }
        for p in h["headers"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            if let (Some(n), Some(v)) = (p[0].as_str(), p[1].as_str()) {
                if !n.eq_ignore_ascii_case("authorization") && !n.eq_ignore_ascii_case("host") && !n.eq_ignore_ascii_case("content-length") {
                    r = r.set(n, v);
                }
            }
        }
        let sent = if method == "GET" || method == "HEAD" { r.call() } else { r.send_bytes(&body) };
        let resp = match sent {
            Ok(x) | Err(ureq::Error::Status(_, x)) => x,
            Err(ureq::Error::Transport(t)) => {
                eprintln!("data link: the guardian at {base} did not answer: {t}");
                return unavailable();
            }
        };
        let status = resp.status();
        let headers: Vec<(String, String)> = resp.headers_names().into_iter().filter_map(|n| resp.header(&n).map(|v| (n.to_ascii_lowercase(), v.to_string()))).collect();
        let mut out = Vec::new();
        if resp.into_reader().take(spark_proto::DATA_FRAME_MAX as u64 + 1).read_to_end(&mut out).is_err() {
            return unavailable();
        }
        let answer = Frame::GuardianResp { head: resp_head(status, &headers), body: out };
        // One message of the guardian's ring: a larger page cannot be put there, so the app gets
        // a refusal it can act on (a narrower query) instead of a dead link.
        if spark_proto::encode(id, &answer).len() > spark_proto::DATA_FRAME_MAX {
            let body = format!(r#"{{"error":"unavailable","message":"the answer does not fit the data link ({} bytes at most): ask for less"}}"#, spark_proto::DATA_FRAME_MAX);
            return (id, Frame::GuardianResp { head: resp_head(503, &[("content-type".into(), "application/json".into())]), body: body.into_bytes() });
        }
        (id, answer)
    }
}

fn resp_head(status: u16, headers: &[(String, String)]) -> Vec<u8> {
    serde_json::json!({ "status": status, "headers": headers }).to_string().into_bytes()
}

/// One gateway connection on the data listener, until it ends.
fn serve_gateway(tcp: TcpStream, hub: Arc<DataHub>, link: Option<&LinkCfg>) -> std::io::Result<()> {
    tcp.set_nodelay(true)?;
    let (tx, mut rx) = match link {
        Some(cfg) => {
            tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
            let (tx, rx, _proto) = spark_link::duplex::accept_any(tcp, &cfg.accept(spark_link::kk::LINE_DATA))?;
            (GwTx::Secure(tx), GwRx::Secure(rx))
        }
        None => {
            let mut w = tcp.try_clone()?;
            w.write_all(&spark_proto::PREAMBLE)?;
            (GwTx::Plain(w), GwRx::Plain(tcp))
        }
    };
    let tx = Arc::new(Mutex::new(tx));
    if let GwRx::Secure(r) = &mut rx {
        let t2 = tx.clone();
        r.on_ping = Some(Box::new(move |echo| match &mut *t2.lock().unwrap() {
            GwTx::Secure(t) => t.pong(echo),
            GwTx::Plain(_) => Ok(()),
        }));
        // A handshake proves nothing about who sends it now (message 1 can be sent again by
        // anyone who saw one): this connection is the gateway, and takes the place of the one
        // before it, only when its first record shows the session keys — as at the broker.
        r.first()?;
        r.set_read_timeout(None)?;
    }
    write_frame(&mut *tx.lock().unwrap(), 0, &Frame::Hello { system: hub.label().into_bytes(), max_cells: 0 })?;
    // One gateway at a time: a new connection displaces the old one's node connections.
    let old = hub.gw.lock().unwrap().replace(tx.clone());
    if old.is_some() {
        let conns: Vec<u32> = hub.nodes.lock().unwrap().keys().copied().collect();
        for c in conns {
            hub.close_node(c, false);
        }
    }
    let result = loop {
        let (id, frame) = match read_frame(&mut rx) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break Ok(()),
            Err(e) => break Err(e),
        };
        match frame {
            Frame::GuardianReq { head, body } => {
                hub.requests.fetch_add(1, Ordering::Relaxed);
                let (hub2, tx2) = (hub.clone(), tx.clone());
                std::thread::spawn(move || {
                    let (id, reply) = hub2.guardian(id, head, body);
                    let _ = write_frame(&mut *tx2.lock().unwrap(), id, &reply);
                });
            }
            Frame::Repl { conn, data } => {
                if data.is_empty() {
                    hub.close_node(conn, false);
                } else {
                    let node = hub.nodes.lock().unwrap().get(&conn).and_then(|s| s.try_clone().ok());
                    match node {
                        Some(mut s) => {
                            if s.write_all(&data).is_err() {
                                hub.close_node(conn, true);
                            }
                        }
                        None => {
                            hub.to_gw(0, &Frame::Repl { conn, data: Vec::new() });
                        }
                    }
                }
            }
            _ => {}
        }
    };
    // This gateway is gone: its node connections with it.
    let mine = {
        let mut g = hub.gw.lock().unwrap();
        if g.as_ref().is_some_and(|w| Arc::ptr_eq(w, &tx)) {
            *g = None;
            true
        } else {
            false
        }
    };
    if mine {
        let conns: Vec<u32> = hub.nodes.lock().unwrap().keys().copied().collect();
        for c in conns {
            hub.close_node(c, false);
        }
    }
    result
}

/// Serve gateways on the data listener until the process ends.
pub fn serve_data(listener: TcpListener, hub: Arc<DataHub>, link: Option<&'static LinkCfg>) {
    for conn in listener.incoming() {
        match conn {
            Ok(sock) => {
                let hub = hub.clone();
                std::thread::spawn(move || {
                    if let Err(e) = serve_gateway(sock, hub, link) {
                        eprintln!("data link connection ended: {e}");
                    }
                });
            }
            Err(e) => eprintln!("data accept: {e}"),
        }
    }
}

/// Serve the data node's copy connections: each one a `conn` tunnelled to the gateway.
pub fn serve_repl_node(listener: TcpListener, hub: Arc<DataHub>) {
    for conn in listener.incoming() {
        let Ok(sock) = conn else { continue };
        if hub.gw.lock().unwrap().is_none() {
            // No gateway, no keeper: the node retries.
            let _ = sock.shutdown(Shutdown::Both);
            continue;
        }
        let _ = sock.set_nodelay(true);
        let conn = hub.next_conn.fetch_add(1, Ordering::Relaxed);
        hub.node_conns.fetch_add(1, Ordering::Relaxed);
        let Ok(reader) = sock.try_clone() else { continue };
        hub.nodes.lock().unwrap().insert(conn, sock);
        let hub = hub.clone();
        std::thread::spawn(move || {
            let mut reader = reader;
            let mut buf = vec![0u8; CHUNK];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !hub.to_gw(0, &Frame::Repl { conn, data: buf[..n].to_vec() }) {
                            break;
                        }
                    }
                }
            }
            hub.close_node(conn, true);
        });
    }
}

#[allow(dead_code)]
fn _err_code_is_used(_: ErrCode) {}
