// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The guardian's internal entry: what the Spark gateway calls, never a browser.
//!
//! - `/internal/kv/...` — the KV service's contract as the gateway reads it
//!   (`spark-gw/src/kv_http/wire.rs`), over the KV view ([`crate::kv`]). The gateway's `HttpKv`
//!   (`SPARK_KV=service`, `SPARK_KV_URL=<guardian>`) works against it unchanged.
//! - `/internal/space/{space}/{query|op|head}` — host calls `space.*` of a cell
//!   ([`crate::service`]): the gateway says who calls (account, app, invocation) and with what
//!   ceiling; the guardian decides with a ticket and the space's policy.
//!
//! - `/internal/owners` — the one-time owners of spaces made before owners were recorded
//!   (`uno_guardian_core::owners`): a dry-run list and an assignment that never replaces
//!   an owner.
//!
//! All are behind one service token (`Authorization: Bearer <token>`, compared in constant time)
//! that only the gateway holds. A host serves this entry only when it is given an
//! [`InternalConfig`].
//!
//! Here, in the std facade, not in `uno-guardian-core`: it mints Biscuit service tickets
//! (`uno-policy`) and is an adapter over the core's public `kv_*` and `handle`. The KV view
//! itself (`kv.rs`) is in the core, since `/v1/spaces/kv:<n>/op` is the core's route.

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::api::{ApiError, Request, Response};
use uno_guardian_core::vouch::Ceiling;
use crate::kv::KvLimits;
use crate::{Clock, Guardian, OpRunner, Policy, Store, Upstream};

pub const KV_PREFIX: &str = "/internal/kv";
pub const SPACE_PREFIX: &str = "/internal/space/";
pub const APPS_PREFIX: &str = "/internal/apps/";
/// Owners for the spaces made before owners were recorded: `uno_guardian_core::owners`.
pub use uno_guardian_core::owners::OWNERS_PATH;

/// The console line of an owner assignment (the journal's `schema` entry is the record).
fn audit_owner(req: &Request, r: &Response) {
    if req.method != "POST" {
        return;
    }
    let b = r.json_body();
    if r.status == 200 && b["already"] == false {
        eprintln!("[guardian] owners: {} → account {} (journal pos {}, by {})", b["space"].as_str().unwrap_or("?"), b["owner"], b["pos"], serde_json::from_slice::<serde_json::Value>(&req.body).ok().and_then(|v| v["by"].as_str().map(str::to_string)).unwrap_or_else(|| "owners".into()));
    } else if r.status != 200 {
        eprintln!("[guardian] owners: refused {} ({})", r.status, String::from_utf8_lossy(&r.body));
    }
}

/// `PUT /internal/apps/{account}/{app}` `{"space_ticket": "<ceiling>"}` registers the app's ceiling
/// (idempotent; the gateway does it before the app's deploy and at every new session of its line);
/// `DELETE` forgets it; `GET` shows the grant count. As the node's guardian (`uno-guardian-link`).
fn app_route(req: &Request, cfg: &InternalConfig, rest: &str) -> Result<Response, ApiError> {
    let key = app_path(rest)?;
    let mut reg = cfg.ceilings.lock().unwrap_or_else(|e| e.into_inner());
    match req.method.as_str() {
        "PUT" => {
            let body: serde_json::Value = serde_json::from_slice(&req.body).map_err(|e| ApiError::bad("bad_request", format!("the body is not JSON: {e}")))?;
            let line = body.get("space_ticket").and_then(serde_json::Value::as_str).ok_or_else(|| ApiError::bad("bad_request", "\"space_ticket\" (string) is required"))?;
            let ceiling = Ceiling::parse(line).map_err(|e| ApiError::bad("bad_ticket", e))?;
            let grants = ceiling.0.len();
            reg.insert(key, ceiling);
            Ok(Response::json(200, &json!({"ok": true, "grants": grants})))
        }
        "DELETE" => {
            let had = reg.remove(&key).is_some();
            Ok(Response::json(200, &json!({"ok": true, "had": had})))
        }
        "GET" => match reg.get(&key) {
            Some(c) => Ok(Response::json(200, &json!({"grants": c.0.len()}))),
            None => Err(ApiError::new(404, "not_found", "no ceiling registered for the app")),
        },
        _ => Err(ApiError::new(405, "method_not_allowed", "PUT, DELETE or GET")),
    }
}
pub use uno_guardian_core::vouch::ACCOUNT_HEADER;
pub const VERSION_HEADER: &str = "x-kv-version";

/// What the internal entry needs.
pub struct InternalConfig {
    /// sha256 of the service token: the token itself is not kept in memory longer than it takes
    /// to read it.
    token_sha256: [u8; 32],
    /// The tariff's KV limits (one set for every account in the model; the gateway keeps
    /// counting reads and writes per plan, as today).
    pub kv: KvLimits,
    /// The root key pair, to mint the per-call service tickets of `space.*` (a call with no
    /// user's ticket). `None`: such calls are refused, user tickets still work.
    pub service_key: Option<crate::biscuit_auth::KeyPair>,
    /// The apps' ceilings the gateway registered (`PUT /internal/apps/{account}/{app}`, DATA_LINK
    /// §5.2 (6b)) — the same registry the node's guardian keeps per session: a vouched call without
    /// `x-uno-ceiling` gets the registered one, none → the empty ceiling (allows nothing).
    pub ceilings: std::sync::Mutex<std::collections::BTreeMap<(u64, String), Ceiling>>,
}

/// `/internal/apps/{account}/{app}` → `(account, app)`.
fn app_path(rest: &str) -> Result<(u64, String), ApiError> {
    let bad = |m: &str| ApiError::bad("bad_request", m.to_string());
    let (a, app) = rest.split_once('/').ok_or_else(|| bad("the path is /internal/apps/{account}/{app}"))?;
    let account = a.parse::<u64>().ok().filter(|&a| a > 0).ok_or_else(|| bad("the account is a positive number"))?;
    if !uno_space::valid_name(app) || app.contains('/') {
        return Err(bad("bad app name"));
    }
    Ok((account, app.to_string()))
}

impl InternalConfig {
    pub fn new(token: &str, kv: KvLimits, service_key: Option<crate::biscuit_auth::KeyPair>) -> Result<InternalConfig, String> {
        let t = token.trim();
        if t.len() < 32 {
            return Err("the service token must be at least 32 characters".into());
        }
        Ok(InternalConfig { token_sha256: Sha256::digest(t.as_bytes()).into(), kv, service_key, ceilings: Default::default() })
    }

    /// Compares hashes in constant time (the length of the token does not leak either).
    pub fn token_ok(&self, presented: &str) -> bool {
        let h: [u8; 32] = Sha256::digest(presented.trim().as_bytes()).into();
        h.iter().zip(self.token_sha256.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

fn kv_error(status: u16, code: &str) -> Response {
    Response::json(status, &json!({"error": code, "message": code}))
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// Answers a request under `/internal/`. Hosts route there only paths that start with it.
    pub fn handle_internal(&self, req: &Request, cfg: &InternalConfig) -> Response {
        let presented = req.header("authorization").and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")));
        if !presented.is_some_and(|t| cfg.token_ok(t)) {
            return Response::json(401, &json!({"error": "UNAUTHORIZED", "message": "the internal entry takes the gateway's service token"}));
        }
        let path = req.path.as_str();
        if path == KV_PREFIX || path.starts_with("/internal/kv/") {
            return self.kv_route(req, cfg);
        }
        if let Some(rest) = path.strip_prefix(SPACE_PREFIX) {
            return match self.space_route(req, cfg, rest) {
                Ok(r) => r,
                Err(e) => e.response(),
            };
        }
        if let Some(rest) = path.strip_prefix(APPS_PREFIX) {
            return match app_route(req, cfg, rest) {
                Ok(r) => r,
                Err(e) => e.response(),
            };
        }
        if path.trim_end_matches('/') == OWNERS_PATH {
            let r = self.owners_route(req);
            audit_owner(req, &r);
            return r;
        }
        Response::json(404, &json!({"error": "not_found", "message": "no such internal route"}))
    }

    fn kv_route(&self, req: &Request, cfg: &InternalConfig) -> Response {
        // The probe at the gateway's start: no account, just «do you take my token».
        if req.path.trim_end_matches('/') == KV_PREFIX && req.method == "GET" {
            return Response::json(200, &json!({"kv": "guardian"}));
        }
        let Some(account) = req.header(ACCOUNT_HEADER).and_then(|a| a.trim().parse::<u64>().ok()).filter(|&a| a > 0) else {
            return kv_error(400, "KV_BAD_ACCOUNT");
        };
        // The routes live in the core: the guardian PD answers the same contract.
        self.kv_http(req, account, &format!("gw:{account}"), &cfg.kv)
    }

    fn space_route(&self, req: &Request, cfg: &InternalConfig, rest: &str) -> Result<Response, ApiError> {
        self.space_call(req, cfg, rest)
    }
}
