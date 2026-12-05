// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Host S of the Foundation guardian (strategy/foundation/M1_SPEC.md §1): `uno_guardian` as a
//! Spark app on seL4 cells. State only in KV (a cell keeps nothing between calls); ops and the
//! code of `POST /v1/run` run in this cell on boa (`uno-jsrun`): a cell cannot `fetch` its own
//! node, so Spark's `/v1/run` is out of reach (strategy/foundation/CELL_SPIKE.md).
//!
//! Env (`PUT /v1/apps/<name>/env`): `ROOT_PUBLIC_KEY` (hex ed25519, the tickets' root), optional
//! `PUBLIC_URL` (else the request's own origin), `FND_OP_INSTRUCTIONS` / `FND_RUN_INSTRUCTIONS`
//! (boa instruction budgets; the cell's CPU limit is the hard stop behind them).
//!
//! Extra response headers: `x-fnd-host`, `x-fnd-kv` (KV operations of the call), `x-fnd-us`
//! (wall time in the cell), `x-run-console` (JSON lines of `console.*` from `/v1/run` code).
mod kv;

#[cfg(feature = "wizer")]
mod warm;

/// Wizer runs this once and snapshots the memory (`build.sh`); see `warm.rs`.
#[cfg(feature = "wizer")]
#[unsafe(export_name = "wizer.initialize")]
pub extern "C" fn wizer_initialize() {
    warm::warm();
}

use serde_json::json;
use std::sync::atomic::Ordering;
use std::time::Instant;
use uno_guardian::{Config, Guardian, NativePolicy, SystemClock};
use uno_jsrun::{JsOps, JsUpstream, Limits};
use uno_spark::{Request, Response};

uno_spark::main!(handle);

fn budget(name: &str, base: Limits) -> Limits {
    match uno_spark::env::get(name).and_then(|v| v.parse().ok()) {
        Some(n) => Limits { instructions: n, ..base },
        None => base,
    }
}

fn config(base: &str) -> Result<Config, String> {
    let root = uno_spark::env::get("ROOT_PUBLIC_KEY").ok_or("ROOT_PUBLIC_KEY is not set")?;
    Ok(Config { root: uno_guardian::ticket::parse_public_key(&root)?, public_url: Some(base.to_string()) })
}

fn ops() -> JsOps {
    JsOps { limits: budget("FND_OP_INSTRUCTIONS", Limits::OP) }
}

// A guardian per call: no ticket cache (nothing survives the call).
type G = Guardian<kv::KvStore, JsOps, JsUpstream, SystemClock, NativePolicy>;

fn guardian(base: &str) -> Result<G, String> {
    let up = JsUpstream { limits: budget("FND_RUN_INSTRUCTIONS", Limits::RUN) };
    Ok(Guardian::uncached(kv::KvStore, ops(), up, SystemClock, config(base)?))
}

/// `https://guardian.example.com/v1/x?y` → (`https://guardian.example.com`, `/v1/x`, `y`).
fn split_url(url: &str) -> (String, String, String) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let (host, pq) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (p, q) = pq.split_once('?').unwrap_or((pq, ""));
    (format!("{scheme}://{host}"), p.to_string(), q.to_string())
}

fn handle(req: Request) -> Response {
    let t = Instant::now();
    kv::OPS.store(0, Ordering::Relaxed);
    let (origin, path, query) = split_url(&req.url);
    let base = uno_spark::env::get("PUBLIC_URL").map(|u| u.trim_end_matches('/').to_string()).unwrap_or(origin);
    let g = match guardian(&base) {
        Ok(g) => g,
        Err(e) => return Response::json(500, &json!({"error": "misconfigured", "message": e})),
    };
    let r = g.handle(&uno_guardian::Request { method: req.method, path, query, headers: req.headers, body: req.body });
    let mut out = Response::new(r.status, r.body);
    for (k, v) in r.headers {
        out = out.header(&k, &v);
    }
    let console = uno_jsrun::take_console();
    if !console.is_empty() {
        out = out.header("x-run-console", &json!(console).to_string());
    }
    out.header("x-fnd-host", "spark-cell")
        .header("x-fnd-kv", &kv::OPS.load(Ordering::Relaxed).to_string())
        .header("x-fnd-us", &t.elapsed().as_micros().to_string())
}
