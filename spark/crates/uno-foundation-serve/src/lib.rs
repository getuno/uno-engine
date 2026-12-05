// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation host (N) as a library: the HTTP server around a [`Guardian`], so tests (and
//! `spark-serve` tests later) can run the real host in-process. The binary (`main.rs`) only reads
//! the environment and calls [`serve`].

pub mod cell;
#[cfg(test)]
mod cell_tests;
pub mod filestore;
#[cfg(test)]
mod heads;
pub mod logsink;
pub mod pdsink;
pub mod replsink;
pub mod restore;
#[cfg(test)]
mod recovery_tests;
pub mod spark;

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;
use uno_guardian::api::MAX_BODY;
use uno_guardian::internal::InternalConfig;
use uno_guardian::{Guardian, HostPolicy, MemStore, OpRunner, Policy, Request, Response, Store, SystemClock, Upstream};
use uno_repl::replicator::Replicator;

/// The policy engine `FND_POLICY` picks (native, or the wasm module with an instance per space).
pub type BoxPolicy = Box<dyn Policy + Send + Sync>;

/// The guardian of host N over a store `S` (the binary: [`filestore::FileStore`]) and a policy
/// engine `P`.
pub type Host<S = filestore::FileStore, P = BoxPolicy> = Guardian<S, Box<dyn OpRunner + Send + Sync>, Box<dyn Upstream + Send + Sync>, SystemClock, P>;

/// A host over an in-memory store with the native policy engine (tests, benches).
pub type MemServed = Served<MemStore, HostPolicy>;

/// A store whose sink may copy the journal to a keeper (`FND_REPL`, [`replsink`]).
pub trait CopySource {
    fn replicator(&self) -> Option<&Replicator>;
}

impl CopySource for filestore::FileStore {
    fn replicator(&self) -> Option<&Replicator> {
        self.sink().copy().map(|r| &**r)
    }
}

impl CopySource for MemStore {
    fn replicator(&self) -> Option<&Replicator> {
        None
    }
}

/// What a host serves: the guardian, its internal entry if configured, and the copy keeper's
/// policy when the journal is copied.
pub struct Served<S = filestore::FileStore, P = BoxPolicy> {
    pub g: Host<S, P>,
    /// `/internal/*` (KV contract, `space.*` calls of cells); `None`: those paths answer 404.
    pub internal: Option<InternalConfig>,
    /// The copy keeper's policy, when `FND_REPL` is set (the replicator lives in the store's
    /// sink): an answer waits for the keeper's ACK of what it rests on.
    pub copy: Option<replsink::CopyPolicy>,
}

impl<S, P> Served<S, P> {
    /// Without a copy keeper.
    pub fn new(g: Host<S, P>, internal: Option<InternalConfig>) -> Self {
        Served { g, internal, copy: None }
    }
}

fn reply(r: Response) -> hyper::Response<Full<Bytes>> {
    let mut b = hyper::Response::builder().status(r.status);
    for (k, v) in &r.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    b.body(Full::new(Bytes::from(r.body))).unwrap_or_else(|_| hyper::Response::new(Full::new(Bytes::new())))
}

fn error(status: u16, code: &str, message: &str) -> hyper::Response<Full<Bytes>> {
    let mut r = Response::json(status, &serde_json::json!({"error": code, "message": message}));
    r.headers.push(("access-control-allow-origin".into(), "*".into()));
    r.headers.push(("access-control-expose-headers".into(), uno_guardian::api::EXPOSED_HEADERS.into()));
    reply(r)
}

async fn handle<S, P>(s: Arc<Served<S, P>>, req: hyper::Request<Incoming>) -> Result<hyper::Response<Full<Bytes>>, Infallible>
where
    S: Store + CopySource + Send + Sync + 'static,
    P: Policy + Send + Sync + 'static,
{
    let t0 = Instant::now();
    let (parts, body) = req.into_parts();
    let (method, path) = (parts.method.as_str().to_string(), parts.uri.path().to_string());
    let body = match tokio::time::timeout(Duration::from_secs(30), Limited::new(body, MAX_BODY).collect()).await {
        Err(_) => return Ok(error(408, "timeout", "the request body did not arrive in time")),
        Ok(Err(e)) if e.downcast_ref::<LengthLimitError>().is_some() => {
            return Ok(error(413, "too_large", &format!("the body is over {MAX_BODY} bytes")));
        }
        Ok(Err(_)) => return Ok(error(400, "bad_request", "the request body could not be read")),
        Ok(Ok(c)) => c.to_bytes().to_vec(),
    };
    let headers = parts.headers.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let r = Request { method: method.clone(), path: path.clone(), query: parts.uri.query().unwrap_or("").to_string(), headers, body };
    // The guardian is synchronous (store writes, Spark calls): run it off the reactor.
    let answer = match tokio::task::spawn_blocking(move || {
        let repl = s.copy.as_ref().and_then(|_| s.g.store.replicator());
        let before = repl.map(|r| r.last()).unwrap_or(0);
        let _ = replsink::take_last_lsn();
        // A request that may write waits for room in the copy's window before the store sees it
        // (strict): a keeper away for long gets 503s, never a store turned read-only.
        let may_write = !matches!(r.method.as_str(), "GET" | "HEAD" | "OPTIONS") || r.path.starts_with("/internal/");
        if let (true, Some(p), Some(rp)) = (may_write, &s.copy, repl) {
            if let Err(refused) = replsink::admit(rp, p, r.body.len()) {
                return refused;
            }
        }
        let mut a = match (&s.internal, r.path.starts_with("/internal/")) {
            (Some(cfg), true) => s.g.handle_internal(&r, cfg),
            (None, true) => Response::json(404, &serde_json::json!({"error": "not_found", "message": "no internal entry on this host"})),
            _ => s.g.handle(&r),
        };
        // Console lines of this request's code (thread-local in uno-jsrun; taken every time so
        // nothing leaks into the next request on this thread).
        let console = uno_jsrun::take_console();
        if !console.is_empty() {
            a.headers.push(("x-run-console".into(), serde_json::json!(console).to_string()));
        }
        // The internal entry's writes (KV, `space.*`) wait for the copy like any other.
        if let (Some(p), Some(r)) = (&s.copy, repl) {
            replsink::confirm_copy(r, p, before, &mut a);
        }
        a
    })
    .await
    {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[fnd] handler failed: {e}");
            return Ok(error(500, "internal", "internal error"));
        }
    };
    // One line per request; never headers or bodies (tickets live there).
    let code = if answer.status >= 400 { answer.json_body()["error"].as_str().unwrap_or("").to_string() } else { String::new() };
    eprintln!("[fnd] {method} {path} {} {code} {} ms", answer.status, t0.elapsed().as_millis());
    Ok(reply(answer))
}

/// Serves until `stop` resolves, then lets open requests finish (5 s at most).
pub async fn serve<S, P>(listener: TcpListener, s: Arc<Served<S, P>>, stop: impl std::future::Future<Output = ()>)
where
    S: Store + CopySource + Send + Sync + 'static,
    P: Policy + Send + Sync + 'static,
{
    let graceful = GracefulShutdown::new();
    let mut stop = std::pin::pin!(stop);
    loop {
        let stream = tokio::select! {
            r = listener.accept() => match r {
                Ok((s, _)) => s,
                Err(e) => {
                    eprintln!("[fnd] accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut stop => break,
        };
        let _ = stream.set_nodelay(true);
        let s = s.clone();
        let svc = service_fn(move |req| handle(s.clone(), req));
        let mut b = http1::Builder::new();
        b.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(64 << 10).keep_alive(true);
        let conn = graceful.watch(b.serve_connection(TokioIo::new(stream), svc));
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(300), conn).await;
        });
    }
    drop(listener);
    let _ = tokio::time::timeout(Duration::from_secs(5), graceful.shutdown()).await;
}
