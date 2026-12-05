// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The rules of `env.UNO` without state (docs/AI_NODE.md): Uno machines for Spark apps.
//!
//! An app asks for a machine with `env.UNO.run({cmd, size, expires_in_s})` as a `fetch` to the
//! reserved origin [`HOST`]; its keeper — the gateway on the VPS (`spark_gw::uno_machines`) or the
//! seL4 node's manager — calls the Uno API with the owner's machine key, which the app never sees.
//! What both must say the same is here: the routes, the checks of a run's options against the
//! ceilings ([`Caps`]), the fields of an API answer an app gets ([`RUN_OUT`], [`MACHINE_OUT`]) and
//! the refusals. What needs state — runs a minute, one-off machines to delete — is the keeper's.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{Map, Value, json};

/// The reserved origin the SDKs call (`https://machines.uno.invalid/...`).
pub const HOST: &str = "machines.uno.invalid";

/// Machine sizes of `POST /api/v1/machines/run`, smallest first.
pub const SIZES: [&str; 4] = ["micro", "small", "medium", "large"];
/// No keeper may allow more than this, whatever its environment says.
pub const HARD_MAX_SIZE: &str = "medium";
/// Longest lifetime a keeper may allow (s); the API's own ceiling is 30 days.
pub const HARD_MAX_TTL_S: u64 = 3600;
/// The API's shortest lifetime (s).
pub const MIN_TTL_S: u64 = 10;
/// Most runs a minute a keeper may allow per account.
pub const HARD_MAX_RUNS_PER_MIN: u32 = 60;
/// Longest wait the API is asked for in one request (behind Cloudflare an answer must come
/// within ~100 s); the API caller then polls the run until its own budget is out.
pub const API_WAIT_MAX_S: u64 = 85;

/// An answer for the guest: the HTTP status and the JSON body.
pub type Answer = (u16, Value);

/// The keeper's ceilings, never above the hard ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Index into [`SIZES`].
    pub max_size: usize,
    pub max_ttl_s: u64,
    pub default_ttl_s: u64,
    pub runs_per_min: u32,
}

fn size_index(s: &str) -> Option<usize> {
    SIZES.iter().position(|x| *x == s)
}

impl Caps {
    /// Values from the environment, cut to the hard ceilings (a typo cannot open more).
    pub fn new(max_size: &str, max_ttl_s: u64, default_ttl_s: u64, runs_per_min: u32) -> Result<Caps, String> {
        let hard = size_index(HARD_MAX_SIZE).expect("HARD_MAX_SIZE is a size");
        let max_size = size_index(max_size).ok_or_else(|| format!("machine size {max_size:?}: one of {}", SIZES.join(", ")))?.min(hard);
        let max_ttl_s = max_ttl_s.clamp(MIN_TTL_S, HARD_MAX_TTL_S);
        let default_ttl_s = default_ttl_s.clamp(MIN_TTL_S, max_ttl_s);
        let runs_per_min = runs_per_min.clamp(1, HARD_MAX_RUNS_PER_MIN);
        Ok(Caps { max_size, max_ttl_s, default_ttl_s, runs_per_min })
    }

    /// `small,900,300,10`: size, longest and default lifetime, runs a minute (a node's variable).
    pub fn to_text(&self) -> String {
        format!("{},{},{},{}", SIZES[self.max_size], self.max_ttl_s, self.default_ttl_s, self.runs_per_min)
    }

    /// [`Caps::to_text`] back, cut to the hard ceilings again.
    pub fn parse(s: &str) -> Option<Caps> {
        let p: Vec<&str> = s.split(',').map(str::trim).collect();
        let [size, max, def, runs] = p.as_slice() else { return None };
        Caps::new(size, max.parse().ok()?, def.parse().ok()?, runs.parse().ok()?).ok()
    }
}

impl Default for Caps {
    fn default() -> Caps {
        Caps::new("small", 900, 300, 10).expect("default caps")
    }
}

/// Who asks: an app through `env.UNO` (the reserved origin), or the account's own agent through
/// the gateway's control API (`POST /v1/run` with `cmd`, docs/RUN_LINUX.md). The API caller holds
/// the account's Spark token, so it may start the account's own images and waits for the command;
/// an app on the internet gets the base image only and whatever fits its call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    App,
    Api,
}

impl Caller {
    /// How refusals name the call.
    pub fn label(self) -> &'static str {
        match self {
            Caller::App => "env.UNO",
            Caller::Api => "run",
        }
    }
}

/// Why the API could not be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiErr {
    /// The account has no machine key at the keeper (owner not signed in since, or revoked).
    NoKey,
    Timeout,
    Unavailable,
}

/// A refusal: `{"error": <reason>, "code": <ABI code>, "message": <what to do>}`.
pub fn refuse(status: u16, reason: &str, message: impl Into<String>) -> Answer {
    let code = match status {
        400 => "bad-arg",
        401 | 403 => "denied",
        404 => "not-found",
        402 | 409 | 429 => "limit",
        504 => "timeout",
        _ => "unavailable",
    };
    (status, json!({"error": reason, "code": code, "message": message.into()}))
}

/// `env.UNO` is not on for this account (the keeper's switch).
pub fn off(caller: Caller) -> Answer {
    refuse(403, "off", format!("{}: Uno machines are not enabled for Spark on this account", caller.label()))
}

/// No time left in the call for an API request.
pub fn no_time(caller: Caller) -> Answer {
    refuse(504, "timeout", format!("{}: no time left in this call", caller.label()))
}

/// The account's minute of runs is full.
pub fn rate_limited(caller: Caller, caps: &Caps) -> Answer {
    refuse(429, "rate_limit", format!("{}.run: at most {} runs a minute for this account's Sparks", caller.label(), caps.runs_per_min))
}

/// The API could not be asked.
pub fn api_err(caller: Caller, e: ApiErr) -> Answer {
    let who = caller.label();
    match e {
        ApiErr::NoKey => refuse(
            403,
            "no_key",
            format!("{who}: this account has no Uno machine key for Spark yet — its owner signs in to Spark with their Uno token once, or the key was revoked in the console"),
        ),
        ApiErr::Timeout => refuse(504, "timeout", format!("{who}: the Uno API did not answer within the call's time; for long commands pass wait_s: 0 and ask for the result later")),
        ApiErr::Unavailable => refuse(503, "unavailable", format!("{who}: the Uno API cannot be reached; retry later")),
    }
}

/// What a call of the binding asks for: `method` and `path` (query dropped) of the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `POST /v1/run`: start (or reuse by `instance_key`) a machine and run a command.
    Run,
    /// `GET /v1/machines/{id}`.
    Machine(String),
    /// `GET /v1/machines/{id}/runs/{run}`: a run that outlived the call (202 of `run`).
    RunOf(String, String),
    /// `DELETE /v1/machines/{id}`.
    Delete(String),
    /// Nothing of the binding: the refusal.
    Refused(Answer),
}

impl Route {
    pub fn of(caller: Caller, method: &str, path: &str) -> Route {
        let who = caller.label();
        let path = path.split('?').next().unwrap_or("");
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let method = method.to_ascii_uppercase();
        match (method.as_str(), parts.as_slice()) {
            ("POST", ["v1", "run"]) => Route::Run,
            ("GET", ["v1", "machines", id]) if is_id(id) => Route::Machine(id.to_string()),
            ("GET", ["v1", "machines", id, "runs", run]) if is_id(id) && is_token(run, 64) => Route::RunOf(id.to_string(), run.to_string()),
            ("DELETE", ["v1", "machines", id]) if is_id(id) => Route::Delete(id.to_string()),
            ("GET" | "DELETE", ["v1", "machines", ..]) => Route::Refused(refuse(400, "bad_request", format!("{who}: a machine id is a number, a run id letters, digits, . _ -"))),
            _ => Route::Refused(refuse(404, "not_found", format!("{who}: no {method} {path} (run, get, result, stop)"))),
        }
    }

    /// The Uno API's method and path (under `/api/v1`) of a route that forwards, and the fields
    /// of its answer the app gets; `None` for [`Route::Run`] (its body is [`run_body`]) and
    /// [`Route::Refused`].
    pub fn api(&self) -> Option<(&'static str, String, &'static [(&'static str, &'static str)])> {
        Some(match self {
            Route::Machine(id) => ("GET", format!("/boxes/{id}"), MACHINE_OUT),
            Route::RunOf(id, run) => ("GET", format!("/boxes/{id}/runs/{run}"), RUN_OUT),
            Route::Delete(id) => ("DELETE", format!("/boxes/{id}"), &[]),
            Route::Run | Route::Refused(_) => return None,
        })
    }
}

/// The app's answer to a deletion the API took.
pub fn deleted(id: &str) -> Answer {
    (200, json!({"id": id.parse::<u64>().unwrap_or(0), "stopped": true}))
}

/// An API answer as the app gets it: a 2xx with the fields `out` keeps, anything else the refusal.
pub fn forwarded(caller: Caller, status: u16, v: &Value, out: &[(&str, &str)]) -> Answer {
    if (200..300).contains(&status) { (status, pick(v, out)) } else { api_refusal(caller, status, v) }
}

/// Fields of `env.UNO.run` passed on to `POST /api/v1/machines/run` (after the checks below).
pub const RUN_FIELDS: &[&str] = &[
    "cmd", "script", "env", "timeout_s", "wait_s", "size", "expires_in_s", "instance_key", "image", "idempotency_key", "recreate", "shutdown",
];

/// Fields refused with a hint (they would get round the keeper's ceilings or its image rule).
fn refused_field(k: &str) -> Option<&'static str> {
    Some(match k {
        "ram_mb" | "vcpu" | "disk_gb" => "use size (micro, small, medium) instead",
        "expires_at" => "use expires_in_s instead",
        "delete_after_idle_s" => "a Spark machine lives expires_in_s at most; there is no idle deletion",
        "ssh_public_key" | "name" | "stream" => "not available from Spark",
        _ => return None,
    })
}

/// A machine id: digits, at most 12.
pub fn is_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Letters, digits, `.`, `_`, `-`; at most `max`.
pub fn is_token(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Keeps what an app needs of an API answer, under names of its own (no box internals, no keys).
pub fn pick(v: &Value, fields: &[(&str, &str)]) -> Value {
    let mut out = Map::new();
    for (from, to) in fields {
        if let Some(x) = v.get(*from) {
            if !x.is_null() {
                out.insert((*to).to_string(), x.clone());
            }
        }
    }
    Value::Object(out)
}

/// A run's answer, as the app gets it.
pub const RUN_OUT: &[(&str, &str)] = &[
    ("box_id", "id"),
    ("run_id", "run_id"),
    ("status", "status"),
    ("exit_code", "exit_code"),
    ("stdout", "stdout"),
    ("stderr", "stderr"),
    ("stdout_truncated", "stdout_truncated"),
    ("stderr_truncated", "stderr_truncated"),
    ("duration_ms", "duration_ms"),
    ("instance_key", "instance_key"),
    ("box_created", "created"),
    ("expires_at", "expires_at"),
    ("idempotent_replay", "replayed"),
    ("error_code", "error_code"),
    ("command_started", "command_started"),
    ("retry_safe", "retry_safe"),
];

/// A machine's answer, as the app gets it.
pub const MACHINE_OUT: &[(&str, &str)] = &[
    ("id", "id"),
    ("status", "status"),
    ("instance_key", "instance_key"),
    ("expires_at", "expires_at"),
    ("ram_mb", "ram_mb"),
    ("vcpu", "vcpu"),
    ("created_at", "created_at"),
];

/// Whether a run's answer says its command has ended (`status` past running, or an exit code).
pub fn run_ended(v: &Value) -> bool {
    v.get("status").and_then(|x| x.as_str()).is_some_and(|st| st != "running" && st != "queued") || v.get("exit_code").is_some_and(|x| !x.is_null())
}

/// Whether the JSON object `body` names `key` at all (a `null` counts: the caller spoke).
pub fn body_has_key(body: &[u8], key: &str) -> bool {
    serde_json::from_slice::<Value>(body).ok().and_then(|v| v.as_object().map(|o| o.contains_key(key))).unwrap_or(false)
}

/// The body sent to `POST /api/v1/machines/run`, or the refusal. `timeout_ms`: what the call has
/// left for the API request. The API caller may name an image of the account (`image`: an id or
/// `"base"`) and gets `wait_s` of at most [`API_WAIT_MAX_S`]: it polls the run afterwards.
pub fn run_body(caps: &Caps, caller: Caller, body: &[u8], timeout_ms: u64) -> Result<Value, Answer> {
    let who = format!("{}.run", caller.label());
    let v: Value = serde_json::from_slice(body).map_err(|_| refuse(400, "bad_request", format!("{who}: the options must be a JSON object")))?;
    let Value::Object(o) = v else {
        return Err(refuse(400, "bad_request", format!("{who}: the options must be an object")));
    };
    let mut out = Map::new();
    for (k, x) in &o {
        if let Some(hint) = refused_field(k) {
            return Err(refuse(400, "bad_request", format!("{who}: {k} is not allowed: {hint}")));
        }
        if !RUN_FIELDS.contains(&k.as_str()) {
            return Err(refuse(400, "bad_request", format!("{who}: unknown option {k:?} (known: {})", RUN_FIELDS.join(", "))));
        }
        if !x.is_null() {
            out.insert(k.clone(), x.clone());
        }
    }
    let num = |out: &Map<String, Value>, k: &str| -> Result<Option<u64>, Answer> {
        match out.get(k) {
            None => Ok(None),
            Some(x) => x.as_u64().map(Some).ok_or_else(|| refuse(400, "bad_request", format!("{who}: {k} must be a whole number of seconds"))),
        }
    };
    match (out.get("cmd"), out.get("script")) {
        (None, None) => return Err(refuse(400, "bad_request", format!("{who}: give cmd (a shell command) or script"))),
        (Some(c), _) if !c.is_string() => return Err(refuse(400, "bad_request", format!("{who}: cmd must be a string"))),
        (_, Some(s)) if !s.is_string() => return Err(refuse(400, "bad_request", format!("{who}: script must be a string"))),
        _ => {}
    }
    if out.get("cmd").is_some_and(|c| c.as_str().is_some_and(|c| c.trim().is_empty())) {
        return Err(refuse(400, "bad_request", format!("{who}: cmd is empty")));
    }
    if let Some(e) = out.get("env") {
        if !e.as_object().is_some_and(|m| m.values().all(|v| v.is_string())) {
            return Err(refuse(400, "bad_request", format!("{who}: env must be an object of strings")));
        }
    }
    // An app on the internet must not be a way to start the owner's own images (their data)
    // and print it back: the base image only. The account's agent at the API, with the
    // account's token, may name an image of the account (an id, or "base"; nothing else).
    if let Some(img) = out.get("image") {
        let base = img.as_str() == Some("base");
        let id = img.as_u64().filter(|n| *n > 0).is_some() || img.as_str().is_some_and(|s| is_id(s) && s != "0");
        match caller {
            Caller::App if !base => {
                return Err(refuse(403, "image_not_allowed", format!("{who}: Spark starts machines from the base image only (image: \"base\" or none)")));
            }
            Caller::Api if !base && !id => {
                return Err(refuse(400, "bad_request", format!("{who}: image is an image id of this account (a number) or \"base\"")));
            }
            _ => {}
        }
        if base {
            out.remove("image");
        }
    }
    for (k, max) in [("instance_key", 128), ("idempotency_key", 128), ("shutdown", 16)] {
        if let Some(x) = out.get(k) {
            if !x.as_str().is_some_and(|s| is_token(s, max)) {
                return Err(refuse(400, "bad_request", format!("{who}: {k} is letters, digits, . _ - (at most {max})")));
            }
        }
    }
    if out.get("recreate").is_some_and(|x| !x.is_boolean()) {
        return Err(refuse(400, "bad_request", format!("{who}: recreate must be true or false")));
    }
    let size = match out.get("size") {
        None => SIZES[0].to_string(),
        Some(s) => s.as_str().map(str::to_string).ok_or_else(|| refuse(400, "bad_request", format!("{who}: size must be a string")))?,
    };
    let Some(si) = size_index(&size) else {
        return Err(refuse(400, "bad_request", format!("{who}: size {size:?}: one of {}", SIZES.join(", "))));
    };
    if si > caps.max_size {
        return Err(refuse(403, "size_limit", format!("{who}: size {size} is above the limit for Spark, {}", SIZES[caps.max_size])));
    }
    out.insert("size".into(), json!(size));
    let ttl = num(&out, "expires_in_s")?.unwrap_or(caps.default_ttl_s);
    if ttl < MIN_TTL_S {
        return Err(refuse(400, "bad_request", format!("{who}: expires_in_s is at least {MIN_TTL_S}")));
    }
    if ttl > caps.max_ttl_s {
        return Err(refuse(403, "ttl_limit", format!("{who}: expires_in_s {ttl} is above the limit for Spark, {} s", caps.max_ttl_s)));
    }
    out.insert("expires_in_s".into(), json!(ttl));
    if let Some(t) = num(&out, "timeout_s")? {
        if t == 0 || t > ttl {
            return Err(refuse(400, "bad_request", format!("{who}: timeout_s is 1…{ttl} (the machine's lifetime)")));
        }
    }
    // The API waits for the command at most this long, then answers 202 with a run id: never
    // longer than the call has left (1 s kept for the answer on its way back). The API caller
    // asks for at most API_WAIT_MAX_S at a time and polls the rest of its budget.
    let mut room = timeout_ms.saturating_sub(1000) / 1000;
    if caller == Caller::Api {
        room = room.min(API_WAIT_MAX_S);
    }
    let wait = num(&out, "wait_s")?.unwrap_or(room).min(room);
    out.insert("wait_s".into(), json!(wait));
    Ok(Value::Object(out))
}

/// An API refusal as the app sees it: the API's code and detail, the keeper's words for the usual
/// ones. Never the key, never anything but `error`/`detail`/`key_limit` of the answer.
pub fn api_refusal(caller: Caller, status: u16, v: &Value) -> Answer {
    let who = caller.label();
    let code = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    let detail = v.get("detail").and_then(|x| x.as_str()).unwrap_or("").chars().take(300).collect::<String>();
    let with = |base: String| if detail.is_empty() { base } else { format!("{base}: {detail}") };
    let (status, reason, msg) = match (status, code) {
        (409, "MACHINE_KEY_LIMIT") => (409, "key_limit", with(format!("{who}: the owner's machine limit for Spark is reached (live machines, memory or machine hours a day)"))),
        (403, "MACHINE_KEY_LIMITED" | "MACHINE_KEY_FOREIGN") => (403, "key_limited", with(format!("{who}: the Spark machine key may not do this (only machines it started itself)"))),
        (404, "NOT_ENABLED") | (403, "FEATURE_DISABLED") => (403, "off", with(format!("{who}: Uno machines are not enabled on this account"))),
        (401, _) => (403, "no_key", with(format!("{who}: the Spark machine key was revoked or expired — its owner signs in to Spark again"))),
        (404, _) => (404, "not_found", with(format!("{who}: no such machine or run"))),
        (400, _) => (400, "bad_request", with(format!("{who}: the Uno API refused the request ({code})"))),
        (503, "BOX_BUSY" | "MACHINE_BASE_IMAGE_UNSET") | (409, "BOX_BUSY") => (503, "unavailable", with(format!("{who}: the Uno API is busy ({code}); retry later"))),
        (402 | 403 | 409 | 429, _) => (status, "refused", with(format!("{who}: the Uno API refused ({code})"))),
        _ => (503, "unavailable", format!("{who}: the Uno API answered {status}; retry later")),
    };
    let mut a = refuse(status, reason, msg);
    if let (Some(o), Some(kl)) = (a.1.as_object_mut(), v.get("key_limit")) {
        o.insert("key_limit".into(), kl.clone());
    }
    if let Some(o) = a.1.as_object_mut() {
        if !code.is_empty() {
            o.insert("api_error".into(), json!(code));
        }
    }
    a
}

/// Whether an answer of `POST /machines/run` is the key's limit (worth one more try soon after a
/// one-off machine of the account was deleted: the API may still be counting it).
pub fn is_key_limit(a: &Answer) -> bool {
    a.0 == 409 && a.1.get("error").and_then(|x| x.as_str()) == Some("key_limit")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_go_through_text_and_stay_under_the_hard_ceilings() {
        let c = Caps::new("medium", 1800, 600, 20).unwrap();
        assert_eq!(Caps::parse(&c.to_text()), Some(c));
        let wide = Caps::parse("large, 99999, 99999, 1000").unwrap();
        assert_eq!((SIZES[wide.max_size], wide.max_ttl_s, wide.default_ttl_s, wide.runs_per_min), ("medium", HARD_MAX_TTL_S, HARD_MAX_TTL_S, HARD_MAX_RUNS_PER_MIN));
        assert_eq!(Caps::parse("small,900,300"), None);
        assert_eq!(Caps::parse("huge,900,300,10"), None);
    }

    #[test]
    fn routes() {
        assert_eq!(Route::of(Caller::App, "post", "/v1/run?x=1"), Route::Run);
        assert_eq!(Route::of(Caller::App, "GET", "/v1/machines/12"), Route::Machine("12".into()));
        assert_eq!(Route::of(Caller::App, "GET", "/v1/machines/12/runs/r-1").api().unwrap().1, "/boxes/12/runs/r-1");
        assert_eq!(Route::of(Caller::App, "DELETE", "/v1/machines/12").api().unwrap().0, "DELETE");
        assert!(matches!(Route::of(Caller::App, "GET", "/v1/machines/x"), Route::Refused((400, _))));
        assert!(matches!(Route::of(Caller::App, "PUT", "/v1/run"), Route::Refused((404, _))));
    }

    #[test]
    fn a_run_is_checked_against_the_caps_and_the_call_time() {
        let c = Caps::default();
        let b = run_body(&c, Caller::App, br#"{"cmd":"echo hi"}"#, 30_000).unwrap();
        assert_eq!((b["size"].as_str(), b["expires_in_s"].as_u64(), b["wait_s"].as_u64()), (Some("micro"), Some(300), Some(29)));
        assert_eq!(run_body(&c, Caller::App, br#"{"cmd":"x","size":"medium"}"#, 30_000).unwrap_err().1["error"], "size_limit");
        assert_eq!(run_body(&c, Caller::App, br#"{"cmd":"x","image":"7"}"#, 30_000).unwrap_err().1["error"], "image_not_allowed");
        assert!(run_body(&c, Caller::Api, br#"{"cmd":"x","image":"7"}"#, 300_000).unwrap()["wait_s"] == API_WAIT_MAX_S);
        assert_eq!(run_body(&c, Caller::App, br#"{"cmd":"x","ram_mb":1}"#, 30_000).unwrap_err().0, 400);
    }

    #[test]
    fn api_answers_keep_only_their_fields() {
        let (s, v) = forwarded(Caller::App, 200, &json!({"box_id": 5, "run_id": "r", "status": "done", "exit_code": 0, "token": "secret"}), RUN_OUT);
        assert_eq!((s, v.clone()), (200, json!({"id": 5, "run_id": "r", "status": "done", "exit_code": 0})));
        assert!(run_ended(&v));
        let a = forwarded(Caller::App, 409, &json!({"error": "MACHINE_KEY_LIMIT", "key_limit": {"live": 2}}), RUN_OUT);
        assert!(is_key_limit(&a) && a.1["key_limit"]["live"] == 2);
        assert_eq!(forwarded(Caller::App, 401, &json!({}), RUN_OUT).1["error"], "no_key");
    }
}
