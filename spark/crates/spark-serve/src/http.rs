// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! HTTP/1.1 on loopback, behind the node's TLS proxy (Caddy). hyper does the protocol; here are
//! the protections against slow and greedy clients:
//! - at most `SPARK_MAX_CONNS` connections (the next one waits in the kernel's backlog);
//! - the head must arrive within `SPARK_HEADER_TIMEOUT_S`, at most 64 KiB and 100 headers;
//! - the body within `SPARK_BODY_TIMEOUT_S`, no larger than the route allows (413 otherwise,
//!   checked against `Content-Length` before a byte of it is read);
//! - a connection lives at most `SPARK_CONN_MAX_S`.
//! The handler runs on the blocking pool: a call can take its whole wall budget (30 s on Free), a
//! build of JS or Python ~10 s. Neither waits for its turn on a thread: calls queue (async, up to
//! `SPARK_QUEUE_WAIT_MS`) for one of `SPARK_MAX_INFLIGHT` slots, deploys (up to 30 s) for one of
//! `SPARK_MAX_BUILDS`. So builds never take more than `SPARK_MAX_BUILDS` threads, and a queue of
//! deploys or calls holds no thread at all.
//! A streamed answer (docs/STREAMING.md) is passed on by a thread of its own that reads the other
//! server and hands chunks to the connection, after the call has given its slot back.

use crate::core::{Answer, BUILD_WAIT, Core, Req, Resp, Route, Streamed, hop_by_hop};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::io::{self, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

/// The queues in front of the blocking pool.
struct Gates {
    calls: Semaphore,
    builds: Semaphore,
}

type Body = BoxBody<Bytes, io::Error>;

/// The most a streamed answer passes on.
const STREAM_MAX_BYTES: u64 = 64 << 20;

fn build(r: Resp, close: bool) -> Response<Body> {
    head(r.status, r.headers, Full::new(Bytes::from(r.body)).map_err(|never| match never {}).boxed(), close)
}

fn head(status: u16, headers: Vec<(String, String)>, body: Body, close: bool) -> Response<Body> {
    let mut resp = Response::new(body);
    *resp.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let h = resp.headers_mut();
    for (k, v) in headers {
        if hop_by_hop(&k) {
            continue;
        }
        // A guest's header that is not valid HTTP is dropped, not the whole answer.
        if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
            h.append(k, v);
        }
    }
    if close {
        h.insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

/// The body of a streamed answer: chunks as the pump reads them.
struct ChanBody(tokio::sync::mpsc::Receiver<io::Result<Bytes>>);

impl hyper::body::Body for ChanBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        self.0.poll_recv(cx).map(|o| o.map(|r| r.map(Frame::data)))
    }
}

fn build_answer(core: &Arc<Core>, a: Answer) -> Response<Body> {
    let Some(st) = a.stream else { return build(a.resp, false) };
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let c = core.clone();
    tokio::task::spawn_blocking(move || pump(&c, st, tx));
    head(a.resp.status, a.resp.headers, ChanBody(rx).boxed(), false)
}

/// Reads the other server and hands each chunk on until it ends, the client goes away, or the
/// stream's time or size runs out (then the body just ends, and the app's log says why).
fn pump(core: &Core, mut st: Streamed, tx: tokio::sync::mpsc::Sender<io::Result<Bytes>>) {
    let started = Instant::now();
    let mut buf = vec![0u8; 16 << 10];
    let mut sent = 0u64;
    let why = loop {
        if Instant::now() >= st.up.deadline {
            break Some(format!("stream ended at the limit of {} s", core.cfg.stream_max.as_secs()));
        }
        if sent >= STREAM_MAX_BYTES {
            break Some(format!("stream ended at the limit of {} MiB", STREAM_MAX_BYTES >> 20));
        }
        match st.up.reader.read(&mut buf) {
            Ok(0) => break None,
            Ok(n) => {
                sent += n as u64;
                if tx.blocking_send(Ok(Bytes::copy_from_slice(&buf[..n]))).is_err() {
                    break None; // the client went away
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                // A deadline that ran out inside a read is the stream's limit, not a failure.
                if Instant::now() + Duration::from_millis(50) >= st.up.deadline {
                    break Some(format!("stream ended at the limit of {} s", core.cfg.stream_max.as_secs()));
                }
                let _ = tx.blocking_send(Err(io::Error::other("the other server broke off")));
                break Some(format!("stream: the other server broke off after {} s ({e})", started.elapsed().as_secs()));
            }
        }
    };
    core.usage.add_egress(st.account, &st.app, sent);
    if let Some(why) = why {
        core.logs.note(&st.app, &why);
    }
}

async fn handle(core: Arc<Core>, gates: Arc<Gates>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let (parts, body) = req.into_parts();
    let host = parts.headers.get(hyper::header::HOST).and_then(|v| v.to_str().ok()).or(parts.uri.host()).unwrap_or("").to_string();
    let route = core.route(&host);
    let limit = core.body_limit(&route);
    let declared = parts.headers.get(hyper::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return Ok(build(Resp::error(413, "too_large", format!("the body is larger than {limit} bytes")), true));
    }
    let body = match tokio::time::timeout(core.cfg.body_timeout, Limited::new(body, limit).collect()).await {
        Err(_) => return Ok(build(Resp::error(408, "timeout", "the request body did not arrive in time"), true)),
        Ok(Err(e)) if e.downcast_ref::<LengthLimitError>().is_some() => {
            return Ok(build(Resp::error(413, "too_large", format!("the body is larger than {limit} bytes")), true));
        }
        Ok(Err(_)) => return Ok(build(Resp::error(400, "bad_request", "the request body could not be read"), true)),
        Ok(Ok(c)) => c.to_bytes().to_vec(),
    };
    let headers: Vec<(String, String)> = parts.headers.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let scheme = parts.headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).filter(|s| *s == "https" || *s == "http").unwrap_or("http").to_string();
    let r = Req { method: parts.method.as_str().to_string(), host, path: parts.uri.path().to_string(), query: parts.uri.query().unwrap_or("").to_string(), scheme, headers, body };
    // Wait for a turn here, without a thread.
    let _permit = match &route {
        Route::App(name) => match tokio::time::timeout(core.cfg.queue_wait, gates.calls.acquire()).await {
            Ok(p) => Some(p.expect("never closed")),
            Err(_) => return Ok(build(core.busy(name), false)),
        },
        _ if Core::is_deploy(&route, &r.method, &r.path) => match tokio::time::timeout(BUILD_WAIT, gates.builds.acquire()).await {
            Ok(p) => Some(p.expect("never closed")),
            Err(_) => {
                let mut resp = Resp::error(503, "builder_busy", "all builders are busy, try again in a minute");
                resp.headers.push(("Retry-After".into(), "30".into()));
                return Ok(build(resp, false));
            }
        },
        _ => None,
    };
    let c = core.clone();
    let answer = match tokio::task::spawn_blocking(move || c.dispatch_full(r)).await {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[spark-serve] handler failed: {e}");
            Resp::error(500, "internal", "internal error").into()
        }
    };
    Ok(build_answer(&core, answer))
}

/// Serve until `stop` turns true, then stop accepting and give open connections `drain` to
/// finish their requests.
pub async fn serve(listener: TcpListener, core: Arc<Core>, mut stop: watch::Receiver<bool>) {
    let conns = Arc::new(Semaphore::new(core.cfg.max_conns));
    let gates = Arc::new(Gates { calls: Semaphore::new(core.cfg.max_inflight), builds: Semaphore::new(core.cfg.max_builds.max(1)) });
    loop {
        if *stop.borrow() {
            break;
        }
        let permit = tokio::select! {
            p = conns.clone().acquire_owned() => p.expect("semaphore is never closed"),
            _ = stop.changed() => break,
        };
        let stream = tokio::select! {
            r = listener.accept() => match r {
                Ok((s, _)) => s,
                Err(e) => {
                    // Out of file descriptors and the like: do not spin.
                    eprintln!("[spark-serve] accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.changed() => break,
        };
        let _ = stream.set_nodelay(true);
        let (c, g) = (core.clone(), gates.clone());
        let svc = service_fn(move |req| handle(c.clone(), g.clone(), req));
        let mut b = http1::Builder::new();
        b.timer(TokioTimer::new()).header_read_timeout(core.cfg.header_timeout).max_buf_size(64 << 10).keep_alive(true);
        let conn = b.serve_connection(TokioIo::new(stream), svc);
        let (max, drain, mut halt) = (core.cfg.conn_max, core.cfg.drain, stop.clone());
        tokio::spawn(async move {
            tokio::pin!(conn);
            // At its age limit, or when the server stops, a connection finishes the request in
            // flight and closes (`Connection: close`). Cut short, it would leave the proxy a
            // reused connection that answers nothing (Caddy: 502 "EOF").
            let done = tokio::select! {
                _ = conn.as_mut() => true,
                _ = tokio::time::sleep(max) => false,
                _ = halt.wait_for(|s| *s) => false,
            };
            if !done {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(drain, conn).await;
            }
            drop(permit);
        });
    }
    drop(listener);
    let all = u32::try_from(core.cfg.max_conns).unwrap_or(u32::MAX);
    if tokio::time::timeout(core.cfg.drain, conns.acquire_many(all)).await.is_err() {
        eprintln!("[spark-serve] some connections were still open after {} s", core.cfg.drain.as_secs());
    }
}
