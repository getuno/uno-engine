// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `env.UNO`: Uno machines for Spark apps .
//!
//! An app asks for a machine with `env.UNO.run({cmd, size, expires_in_s})`; the gateway — not the
//! app — calls the Uno API with the app owner's machine key, which never reaches the app's code,
//! its log or the client. The app's network stays closed to our infrastructure: the gateway is
//! the only one talking to the API, and only on the four routes below.
//!
//! Transport: the SDKs send the call as an ordinary `fetch` to the reserved origin [`HOST`]
//! (`.invalid` never resolves, RFC 2606); the gateway answers it here, before the SSRF guard and
//! before any secret substitution, and nothing goes to the network for it. So the binding needs
//! no new host call, no new WIT import and no new cell image: it works on the cells in prod as
//! they are, from JS, Python and any component that can `fetch`.
//!
//! Like `env.AI`: the key comes from the console with the owner's sign-in (`machine_key` in the
//! answer to `GET /api/v1/spark/session`) and is kept per account by the front. Off by default;
//! on top of the key's own ceilings (`machine_limits` in the console) the gateway holds hard ones
//! of its own: size, lifetime, runs a minute, and only the base image.
//!
//! Routes (path of the reserved origin), every answer JSON:
//! - `POST /v1/run` — start (or reuse by `instance_key`) a machine and run a command;
//! - `GET /v1/machines/{id}` — the machine;
//! - `GET /v1/machines/{id}/runs/{run_id}` — a run that outlived the call (202 of `run`);
//! - `DELETE /v1/machines/{id}` — remove the machine.
//!
//! An error is `{"error": <reason>, "code": <ABI code>, "message": <what to do>}` with an HTTP
//! status, so the app (and its log) says what happened instead of a bare network error.
//!
//! One-off machines (a run without `instance_key`, the SDKs' `machine`): once the
//! command has ended the gateway deletes the machine itself, in the background, so a one-off
//! command does not hold one of the key's live machines (`max_live_machines`) for its ttl. A run
//! that answered 202 is deleted when a look at it (`GET /v1/machines/{id}/runs/{run}`, or the
//! API caller's own polling) sees the command ended; nobody looks — the ttl removes it, as before.
//! The next run of the account waits for these deletions first, so the key's count is right.
//! A named machine lives its ttl, as before.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub use uno_machine_rules::{API_WAIT_MAX_S, Answer, ApiErr, Caller, Caps, HARD_MAX_RUNS_PER_MIN, HARD_MAX_SIZE, HARD_MAX_TTL_S, HOST, MIN_TTL_S, SIZES};
use uno_machine_rules::{RUN_OUT, Route, api_refusal, body_has_key, is_token, pick, run_ended};

/// Who has `env.UNO`: nobody (default), everybody, or listed accounts (a pilot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    Off,
    All,
    Accounts(Vec<u64>),
}

impl Access {
    /// `off`/empty, `all`, or `100,200`.
    pub fn parse(s: &str) -> Result<Access, String> {
        let s = s.trim();
        match s {
            "" | "off" | "0" | "no" => Ok(Access::Off),
            "all" => Ok(Access::All),
            _ => s
                .split([',', ' '])
                .filter(|x| !x.is_empty())
                .map(|x| x.parse::<u64>().map_err(|_| format!("{x:?} is not an account id (off, all or 100,200)")))
                .collect::<Result<Vec<_>, _>>()
                .map(Access::Accounts),
        }
    }

    pub fn allows(&self, account: u64) -> bool {
        match self {
            Access::Off => false,
            Access::All => true,
            Access::Accounts(a) => a.contains(&account),
        }
    }
}

/// The Uno API, called with the account's machine key: `HttpMachinesApi`, or a fake in tests.
pub trait MachinesApi: Send + Sync {
    /// `path` is under `/api/v1`; answers the status and the JSON body (`null` if none).
    fn call(&self, account: u64, spark: &str, method: &str, path: &str, body: Option<&Value>, timeout: Duration) -> Result<(u16, Value), ApiErr>;

    /// What a seL4 node needs to call the API itself for `account` (GAPS S5, docs/AI_NODE.md): the
    /// API's base URL and the account's machine key, if it has one. `None`: this API is not one a
    /// node can reach (a fake, a test), `env.UNO` stays on the gateway's path.
    fn node_route(&self, _account: u64) -> Option<(String, Option<String>)> {
        None
    }
}

/// `env.UNO` of a deploy on a node: the API's base URL, the account's machine key (none: the node
/// answers `no_key`, as here) and the gateway's ceilings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeMachines {
    pub base: String,
    pub key: Option<String>,
    pub caps: Caps,
}

/// The Uno API over HTTPS. `key_for(account)`: the account's machine key (`uno_…`), if any.
pub struct HttpMachinesApi {
    pub base: String,
    pub key_for: Box<dyn Fn(u64) -> Option<String> + Send + Sync>,
    pub agent: ureq::Agent,
}

impl HttpMachinesApi {
    /// `base`: as [`check_base_url`](crate::console::http::check_base_url) takes it — the account's
    /// machine key goes there, so `https://` (plain `http://` for loopback only).
    pub fn new(base: &str, key_for: Box<dyn Fn(u64) -> Option<String> + Send + Sync>) -> Result<HttpMachinesApi, String> {
        let base = crate::console::http::check_base_url(base).map_err(|e| e.replace("console URL", "boxes API URL"))?;
        Ok(HttpMachinesApi {
            base,
            key_for,
            agent: ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(3)).user_agent("Uno-Spark-Gateway/1").build(),
        })
    }
}

/// Largest API answer the gateway reads (run output is capped by the API itself).
const API_BODY_MAX: u64 = 4 << 20;

impl MachinesApi for HttpMachinesApi {
    fn call(&self, account: u64, spark: &str, method: &str, path: &str, body: Option<&Value>, timeout: Duration) -> Result<(u16, Value), ApiErr> {
        use std::io::Read;
        let key = (self.key_for)(account).ok_or(ApiErr::NoKey)?;
        let req = self
            .agent
            .request(method, &format!("{}/api/v1{path}", self.base))
            .timeout(timeout)
            .set("Authorization", &format!("Bearer {key}"))
            .set("X-Uno-App", &format!("spark:{spark}"));
        let r = match body {
            Some(b) => req.set("Content-Type", "application/json").send_string(&b.to_string()),
            None => req.call(),
        };
        let resp = match r {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                let m = t.to_string().to_ascii_lowercase();
                return Err(if m.contains("timed out") || m.contains("timeout") { ApiErr::Timeout } else { ApiErr::Unavailable });
            }
        };
        let status = resp.status();
        let mut data = Vec::new();
        resp.into_reader().take(API_BODY_MAX).read_to_end(&mut data).map_err(|_| ApiErr::Unavailable)?;
        let v = if data.is_empty() { Value::Null } else { serde_json::from_slice(&data).unwrap_or(Value::Null) };
        Ok((status, v))
    }

    fn node_route(&self, account: u64) -> Option<(String, Option<String>)> {
        Some((self.base.clone(), (self.key_for)(account)))
    }
}

/// `env.UNO` of one gateway.
pub struct UnoMachines {
    access: Access,
    caps: Caps,
    api: Option<Arc<dyn MachinesApi>>,
    /// Runs started per account in the current minute window.
    runs: Mutex<HashMap<u64, (Instant, u32)>>,
    oneshot: Arc<OneShot>,
}

/// One-off machines: those whose command outlived the run's answer, and the deletions under way.
#[derive(Default)]
struct OneShot {
    /// Machine id → (account, since): a 202 of a run without `instance_key`, deleted when a look
    /// at its run sees the end. Kept in memory only: after a restart the ttl removes them.
    waiting: Mutex<HashMap<u64, (u64, Instant)>>,
    /// Account → (deletions under way, when the last one ended).
    deleting: Mutex<HashMap<u64, (u32, Option<Instant>)>>,
    /// A deletion ended.
    gone: Condvar,
}

/// How long a one-off machine's deletion may take (past it, the machine's ttl removes it).
const DELETE_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest a run waits for the account's one-off deletions under way.
const SETTLE_MAX: Duration = Duration::from_secs(15);
/// A key-limit refusal this soon after a one-off deletion is asked again (the API may still be
/// counting the machine just deleted), every [`LIMIT_RETRY_EVERY`], at most [`LIMIT_RETRIES`] times.
const LIMIT_RETRY_WITHIN: Duration = Duration::from_secs(30);
const LIMIT_RETRY_EVERY: Duration = Duration::from_secs(1);
const LIMIT_RETRIES: u32 = 3;
/// One-off machines remembered at most (past it the oldest are left to their ttl).
const WAITING_MAX: usize = 4096;

/// The URL's path and query if it is the reserved origin (exactly [`HOST`], default port).
pub fn binding_path(url: &str) -> Option<String> {
    origin_path(url, HOST)
}

/// The path (and query) of `url` if it is exactly the reserved origin `host` (http or https, no
/// port, no user): the shared check of every binding answered by the gateway itself.
pub fn origin_path(url: &str, host: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    if !matches!(u.scheme(), "https" | "http") || u.host_str() != Some(host) || u.port().is_some() || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    Some(match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    })
}

/// Between two looks at a run that outlived the API's wait.
const POLL_EVERY: Duration = Duration::from_secs(2);

impl UnoMachines {
    /// `env.UNO` off for everybody.
    pub fn off() -> UnoMachines {
        UnoMachines { access: Access::Off, caps: Caps::default(), api: None, runs: Mutex::new(HashMap::new()), oneshot: Arc::default() }
    }

    pub fn new(access: Access, caps: Caps, api: Box<dyn MachinesApi>) -> UnoMachines {
        UnoMachines { access, caps, api: Some(Arc::from(api)), runs: Mutex::new(HashMap::new()), oneshot: Arc::default() }
    }

    pub fn caps(&self) -> &Caps {
        &self.caps
    }

    pub fn access(&self) -> &Access {
        &self.access
    }

    /// Whether anyone can reach the API through here (an API is set and access is not off).
    pub fn is_on(&self) -> bool {
        self.api.is_some() && self.access != Access::Off
    }

    /// Whether `account` can (the switch, not the key).
    pub fn allows(&self, account: u64) -> bool {
        self.is_on() && self.access.allows(account)
    }

    /// `env.UNO` for a deploy of `account` on a node: `None` if the account may not (the switch)
    /// or the API is not one a node can call.
    pub fn node_route(&self, account: u64) -> Option<NodeMachines> {
        let api = self.api.as_deref().filter(|_| self.allows(account))?;
        let (base, key) = api.node_route(account)?;
        Some(NodeMachines { base: base.trim_end_matches('/').to_string(), key, caps: self.caps.clone() })
    }

    /// One call of the binding: `method` and `path` of the request to [`HOST`], its body, and
    /// what is left of the app's wall time. Always an answer for the guest, never a network call
    /// of the app's own.
    pub fn handle(&self, account: u64, spark: &str, method: &str, path: &str, body: &[u8], wall_left: Duration) -> Answer {
        self.handle_from(Caller::App, account, spark, method, path, body, wall_left)
    }

    /// The same routes for the account's agent at the control API (`spark` names the caller in
    /// the API's `X-Uno-App`); `budget` is how long the front lets this request take.
    pub fn handle_api(&self, account: u64, method: &str, path: &str, body: &[u8], budget: Duration) -> Answer {
        self.handle_from(Caller::Api, account, "_api", method, path, body, budget)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_from(&self, caller: Caller, account: u64, spark: &str, method: &str, path: &str, body: &[u8], wall_left: Duration) -> Answer {
        let Some(api) = self.api.as_deref().filter(|_| self.access.allows(account)) else {
            return uno_machine_rules::off(caller);
        };
        // Time to answer the guest in: the API call never outlives the app's call.
        let Some(timeout) = wall_left.checked_sub(Duration::from_millis(200)).filter(|t| !t.is_zero()) else {
            return uno_machine_rules::no_time(caller);
        };
        let route = Route::of(caller, method, path);
        let id = match &route {
            Route::Run => return self.run(caller, api, account, spark, body, timeout),
            Route::Refused(a) => return a.clone(),
            Route::Machine(id) | Route::RunOf(id, _) | Route::Delete(id) => id.parse::<u64>().unwrap_or(0),
        };
        let (m, api_path, out) = route.api().expect("a forwarding route");
        if matches!(route, Route::Delete(_)) {
            self.forget_oneshot(account, id);
        }
        let a = self.forward(caller, api, account, spark, m, &api_path, None, timeout, out);
        match route {
            // A one-off machine whose command has now ended: deleted, the answer goes as is.
            Route::RunOf(..) if a.0 == 200 && run_ended(&a.1) && self.forget_oneshot(account, id) => self.delete_later(account, spark, id),
            Route::Delete(ref id) if (200..300).contains(&a.0) => return uno_machine_rules::deleted(id),
            _ => {}
        }
        a
    }

    /// Counts a run against the account's minute; false if the minute is full.
    fn admit_run(&self, account: u64) -> bool {
        let mut runs = self.runs.lock().unwrap();
        let now = Instant::now();
        let e = runs.entry(account).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(60) {
            *e = (now, 0);
        }
        if e.1 >= self.caps.runs_per_min {
            return false;
        }
        e.1 += 1;
        true
    }

    /// The body sent to `POST /api/v1/machines/run`, or the refusal (an app's call).
    pub fn run_body(&self, body: &[u8], timeout: Duration) -> Result<Value, Answer> {
        self.run_body_from(Caller::App, body, timeout)
    }

    /// [`UnoMachines::run_body`] for either caller. The API caller may name an image of the
    /// account (`image`: an id or `"base"`) and gets `wait_s` of at most [`API_WAIT_MAX_S`]: it
    /// polls the run afterwards ([`UnoMachines::run`]).
    pub fn run_body_from(&self, caller: Caller, body: &[u8], timeout: Duration) -> Result<Value, Answer> {
        uno_machine_rules::run_body(&self.caps, caller, body, timeout.as_millis() as u64)
    }

    fn run(&self, caller: Caller, api: &dyn MachinesApi, account: u64, spark: &str, body: &[u8], timeout: Duration) -> Answer {
        let deadline = Instant::now() + timeout;
        let mut req = match self.run_body_from(caller, body, timeout) {
            Ok(r) => r,
            Err(a) => return a,
        };
        if !self.admit_run(account) {
            return uno_machine_rules::rate_limited(caller, &self.caps);
        }
        // The account's one-off machines being deleted still count at the key: wait for them
        // (the body is made again for the time that is left).
        if self.settle(account, SETTLE_MAX.min(timeout / 2)) {
            let left = deadline.saturating_duration_since(Instant::now());
            req = match self.run_body_from(caller, body, left) {
                Ok(r) => r,
                Err(a) => return a,
            };
        }
        let oneshot = req.get("instance_key").is_none();
        let wait_asked = body_has_key(body, "wait_s");
        let (status, v) = self.start(caller, api, account, spark, &req, deadline);
        let answer = self.poll(caller, api, account, spark, status, v, wait_asked, deadline);
        if oneshot {
            if let Some(id) = answer.1.get("id").and_then(|x| x.as_u64()) {
                match answer.0 {
                    200 if run_ended(&answer.1) || answer.1.get("status").is_none() => self.delete_later(account, spark, id),
                    200 | 202 => self.remember_oneshot(account, id),
                    _ => {}
                }
            }
        }
        answer
    }

    /// `POST /machines/run`; a key-limit refusal soon after a one-off deletion of the account is
    /// asked again a few times (the deleted machine may still be counted for a moment).
    fn start(&self, caller: Caller, api: &dyn MachinesApi, account: u64, spark: &str, req: &Value, deadline: Instant) -> Answer {
        let mut tries = 0;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let a = self.forward(caller, api, account, spark, "POST", "/machines/run", Some(req), left, RUN_OUT);
            let limited = uno_machine_rules::is_key_limit(&a);
            if !limited || tries >= LIMIT_RETRIES || !self.deleted_lately(account) || left <= LIMIT_RETRY_EVERY * 2 {
                return a;
            }
            tries += 1;
            std::thread::sleep(LIMIT_RETRY_EVERY);
        }
    }

    /// The command outlived the API's wait (202 with a run id). The API caller came for the
    /// result: look at the run every POLL_EVERY while its budget lasts — unless it asked for a
    /// wait of its own (`wait_s`), which means it will poll itself.
    #[allow(clippy::too_many_arguments)]
    fn poll(&self, caller: Caller, api: &dyn MachinesApi, account: u64, spark: &str, status: u16, v: Value, wait_asked: bool, deadline: Instant) -> Answer {
        if caller != Caller::Api || status != 202 || wait_asked {
            return (status, v);
        }
        let (Some(id), Some(run)) = (v.get("id").and_then(|x| x.as_u64()), v.get("run_id").and_then(|x| x.as_str()).map(str::to_string)) else {
            return (status, v);
        };
        if !is_token(&run, 64) {
            return (status, v);
        }
        let mut last = v;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left <= POLL_EVERY {
                return (202, last);
            }
            std::thread::sleep(POLL_EVERY);
            let t = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(10));
            if t.is_zero() {
                return (202, last);
            }
            match api.call(account, spark, "GET", &format!("/boxes/{id}/runs/{run}"), None, t) {
                Ok((s, r)) if (200..300).contains(&s) => {
                    let done = run_ended(&r);
                    let mut merged = last.as_object().cloned().unwrap_or_default();
                    if let Some(o) = pick(&r, RUN_OUT).as_object() {
                        for (k, x) in o {
                            merged.insert(k.clone(), x.clone());
                        }
                    }
                    last = Value::Object(merged);
                    if done {
                        return (200, last);
                    }
                }
                // The run is gone (the machine's lifetime ended): say so instead of "running".
                Ok((404, r)) => return api_refusal(caller, 404, &r),
                // Anything else: the 202 stands, the caller can ask again.
                _ => return (202, last),
            }
        }
    }

    /// A one-off machine whose command is still running: deleted when a look at its run sees the end.
    fn remember_oneshot(&self, account: u64, id: u64) {
        let mut w = self.oneshot.waiting.lock().unwrap();
        // Machines older than the longest lifetime are gone by their ttl anyway.
        let max_age = Duration::from_secs(self.caps.max_ttl_s);
        w.retain(|_, (_, since)| since.elapsed() < max_age);
        while w.len() >= WAITING_MAX {
            let Some(oldest) = w.iter().min_by_key(|(_, (_, since))| *since).map(|(k, _)| *k) else { break };
            w.remove(&oldest);
        }
        w.insert(id, (account, Instant::now()));
    }

    /// Takes machine `id` of `account` off the one-off list; whether it was there.
    fn forget_oneshot(&self, account: u64, id: u64) -> bool {
        let mut w = self.oneshot.waiting.lock().unwrap();
        match w.get(&id) {
            Some((a, _)) if *a == account => w.remove(&id).is_some(),
            _ => false,
        }
    }

    /// Deletes one-off machine `id` in the background; the answer to the caller does not wait.
    /// A failure is a line in the log: the machine's ttl removes it.
    fn delete_later(&self, account: u64, spark: &str, id: u64) {
        let Some(api) = self.api.clone() else { return };
        let one = self.oneshot.clone();
        one.deleting.lock().unwrap().entry(account).or_insert((0, None)).0 += 1;
        /// Counts the deletion as ended whatever happens to it.
        struct Ended(Arc<OneShot>, u64);
        impl Drop for Ended {
            fn drop(&mut self) {
                let mut d = self.0.deleting.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(e) = d.get_mut(&self.1) {
                    e.0 = e.0.saturating_sub(1);
                    e.1 = Some(Instant::now());
                }
                // Accounts with nothing under way and no deletion lately are dropped.
                d.retain(|_, (n, at)| *n > 0 || at.is_some_and(|t| t.elapsed() < LIMIT_RETRY_WITHIN));
                self.0.gone.notify_all();
            }
        }
        let ended = Ended(one, account);
        let spark = spark.to_string();
        let r = std::thread::Builder::new().name("uno-oneshot-delete".into()).spawn(move || {
            let _ended = ended;
            match api.call(account, &spark, "DELETE", &format!("/boxes/{id}"), None, DELETE_TIMEOUT) {
                // 404: already gone (stopped by hand, or its ttl).
                Ok((s, _)) if (200..300).contains(&s) || s == 404 => {}
                Ok((s, v)) => {
                    let code = v.get("error").and_then(|x| x.as_str()).unwrap_or("").chars().take(64).collect::<String>();
                    eprintln!("[spark-gw] uno machines: one-off machine {id} of account {account} not deleted: API {s} {code}; its ttl removes it");
                }
                Err(e) => eprintln!("[spark-gw] uno machines: one-off machine {id} of account {account} not deleted: {e:?}; its ttl removes it"),
            }
        });
        if let Err(e) = r {
            // The closure (and `ended` with it) is dropped: the count is right again.
            eprintln!("[spark-gw] uno machines: one-off machine {id} of account {account} not deleted: no thread ({e}); its ttl removes it");
        }
    }

    /// Waits, at most `max`, until no one-off machine of `account` is being deleted, so the key's
    /// live-machine count is right for the next run; whether it had to wait.
    pub fn settle(&self, account: u64, max: Duration) -> bool {
        let deadline = Instant::now() + max;
        let mut d = self.oneshot.deleting.lock().unwrap();
        let mut waited = false;
        while d.get(&account).is_some_and(|e| e.0 > 0) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            waited = true;
            d = self.oneshot.gone.wait_timeout(d, left).unwrap().0;
        }
        waited
    }

    /// Whether a one-off machine of `account` was deleted within [`LIMIT_RETRY_WITHIN`].
    fn deleted_lately(&self, account: u64) -> bool {
        self.oneshot.deleting.lock().unwrap().get(&account).is_some_and(|e| e.0 > 0 || e.1.is_some_and(|t| t.elapsed() < LIMIT_RETRY_WITHIN))
    }

    #[allow(clippy::too_many_arguments)]
    fn forward(&self, caller: Caller, api: &dyn MachinesApi, account: u64, spark: &str, method: &str, path: &str, body: Option<&Value>, timeout: Duration, out: &[(&str, &str)]) -> Answer {
        match api.call(account, spark, method, path, body, timeout) {
            Ok((s, v)) => uno_machine_rules::forwarded(caller, s, &v, out),
            Err(e) => uno_machine_rules::api_err(caller, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    type Seen = Arc<Mutex<Vec<(u64, String, String, String, Option<Value>)>>>;

    /// The Uno API: records calls and answers what it is told.
    struct FakeApi {
        seen: Seen,
        answer: Mutex<Result<(u16, Value), ApiErr>>,
    }

    impl MachinesApi for FakeApi {
        fn call(&self, account: u64, spark: &str, method: &str, path: &str, body: Option<&Value>, _t: Duration) -> Result<(u16, Value), ApiErr> {
            self.seen.lock().unwrap().push((account, spark.into(), method.into(), path.into(), body.cloned()));
            self.answer.lock().unwrap().clone()
        }
    }

    fn uno(answer: Result<(u16, Value), ApiErr>) -> (UnoMachines, Seen) {
        let seen: Seen = Arc::default();
        let api = FakeApi { seen: seen.clone(), answer: Mutex::new(answer) };
        (UnoMachines::new(Access::Accounts(vec![85]), Caps::default(), Box::new(api)), seen)
    }

    const WALL: Duration = Duration::from_secs(10);

    fn ok_run() -> Result<(u16, Value), ApiErr> {
        Ok((
            200,
            json!({"run_id": "run_1", "status": "finished", "stdout": "hi\n", "stderr": "", "exit_code": 0, "box_id": 4242,
                   "instance_key": "m-abc", "box_created": true, "expires_at": "2026-10-28T22:00:00Z",
                   "wake_ms": 3, "transport_ms": 9, "billed_ms": 120, "budget_alert": {"x": 1}}),
        ))
    }

    /// The Uno API answering a scripted sequence (the last answer repeats).
    struct SeqApi {
        seen: Seen,
        answers: Mutex<std::collections::VecDeque<Result<(u16, Value), ApiErr>>>,
    }

    impl MachinesApi for SeqApi {
        fn call(&self, account: u64, spark: &str, method: &str, path: &str, body: Option<&Value>, _t: Duration) -> Result<(u16, Value), ApiErr> {
            self.seen.lock().unwrap().push((account, spark.into(), method.into(), path.into(), body.cloned()));
            let mut a = self.answers.lock().unwrap();
            if a.len() > 1 { a.pop_front().unwrap() } else { a.front().cloned().unwrap() }
        }
    }

    fn uno_seq(answers: Vec<Result<(u16, Value), ApiErr>>) -> (UnoMachines, Seen) {
        let seen: Seen = Arc::default();
        let api = SeqApi { seen: seen.clone(), answers: Mutex::new(answers.into()) };
        (UnoMachines::new(Access::Accounts(vec![85]), Caps::default(), Box::new(api)), seen)
    }

    /// The calls but the deletions of one-off machines (they go in the background, in any order).
    fn asked(seen: &Seen) -> Vec<(u64, String, String, String, Option<Value>)> {
        seen.lock().unwrap().iter().filter(|c| c.2 != "DELETE").cloned().collect()
    }

    fn deletes(seen: &Seen) -> Vec<String> {
        seen.lock().unwrap().iter().filter(|c| c.2 == "DELETE").map(|c| c.3.clone()).collect()
    }

    /// The Uno API with a key of `max_live` live machines (`MACHINE_KEY_LIMIT` past it), as in
    /// prod: a run without `instance_key` starts a new machine; `sleep` in the command outlives
    /// the wait (202) until its run is looked at `slow_looks` times; a deletion takes `delete_ms`,
    /// fails with `delete_status` if set, and frees the machine `lag_ms` after it answered.
    struct LiveApi {
        seen: Seen,
        max_live: usize,
        delete_ms: u64,
        delete_status: Option<u16>,
        lag_ms: u64,
        slow_looks: u32,
        state: Mutex<LiveState>,
    }

    #[derive(Default)]
    struct LiveState {
        next: u64,
        /// id → (instance_key, freed at)
        live: HashMap<u64, (Option<String>, Option<Instant>)>,
        looks: u32,
    }

    impl LiveApi {
        fn new(max_live: usize) -> LiveApi {
            LiveApi { seen: Seen::default(), max_live, delete_ms: 0, delete_status: None, lag_ms: 0, slow_looks: 1, state: Mutex::default() }
        }

        fn live(&self) -> Vec<u64> {
            let mut st = self.state.lock().unwrap();
            st.live.retain(|_, (_, freed)| freed.is_none_or(|t| Instant::now() < t));
            let mut ids: Vec<u64> = st.live.keys().copied().collect();
            ids.sort();
            ids
        }
    }

    impl MachinesApi for Arc<LiveApi> {
        fn call(&self, account: u64, spark: &str, method: &str, path: &str, body: Option<&Value>, _t: Duration) -> Result<(u16, Value), ApiErr> {
            self.seen.lock().unwrap().push((account, spark.into(), method.into(), path.into(), body.cloned()));
            let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
            match (method, parts.as_slice()) {
                ("POST", ["machines", "run"]) => {
                    let b = body.unwrap();
                    let key = b.get("instance_key").and_then(|x| x.as_str()).map(str::to_string);
                    let live = self.live();
                    let mut st = self.state.lock().unwrap();
                    let reuse = key.as_ref().and_then(|k| st.live.iter().find(|(_, (ik, _))| ik.as_ref() == Some(k)).map(|(id, _)| *id));
                    let id = match reuse {
                        Some(id) => id,
                        None if live.len() >= self.max_live => {
                            return Ok((409, json!({"error": "MACHINE_KEY_LIMIT", "detail": format!("{} live machines", live.len())})));
                        }
                        None => {
                            st.next += 1;
                            let id = 100 + st.next;
                            st.live.insert(id, (key.clone(), None));
                            id
                        }
                    };
                    if b["cmd"].as_str().unwrap_or("").contains("sleep") {
                        return Ok((202, json!({"run_id": format!("run_{id}"), "status": "running", "box_id": id, "box_created": reuse.is_none()})));
                    }
                    Ok((200, json!({"run_id": format!("run_{id}"), "status": "finished", "exit_code": 0, "stdout": "ok\n", "stderr": "", "box_id": id, "instance_key": key, "box_created": reuse.is_none()})))
                }
                ("GET", ["boxes", id, "runs", run]) => {
                    let id: u64 = id.parse().unwrap();
                    if !self.live().contains(&id) {
                        return Ok((404, json!({"error": "NOT_FOUND"})));
                    }
                    let mut st = self.state.lock().unwrap();
                    st.looks += 1;
                    if st.looks <= self.slow_looks {
                        return Ok((200, json!({"run_id": run, "status": "running", "box_id": id})));
                    }
                    Ok((200, json!({"run_id": run, "status": "finished", "exit_code": 0, "stdout": "slept\n", "stderr": "", "box_id": id})))
                }
                ("DELETE", ["boxes", id]) => {
                    std::thread::sleep(Duration::from_millis(self.delete_ms));
                    if let Some(s) = self.delete_status {
                        return Ok((s, json!({"error": "INTERNAL"})));
                    }
                    let id: u64 = id.parse().unwrap();
                    let mut st = self.state.lock().unwrap();
                    match st.live.get_mut(&id) {
                        Some(e) => {
                            e.1 = Some(Instant::now() + Duration::from_millis(self.lag_ms));
                            Ok((204, Value::Null))
                        }
                        None => Ok((404, json!({"error": "NOT_FOUND"}))),
                    }
                }
                _ => Ok((404, json!({"error": "NOT_FOUND"}))),
            }
        }
    }

    fn uno_live(api: LiveApi) -> (UnoMachines, Arc<LiveApi>) {
        let api = Arc::new(api);
        (UnoMachines::new(Access::Accounts(vec![85]), Caps::default(), Box::new(api.clone())), api)
    }

    /// A key of two live machines, one-off commands one after another — every one
    /// goes through, from an app and from the API; the machine is deleted after its command
    /// (in the background: the answer does not wait), a named machine is left to its ttl.
    #[test]
    fn one_off_commands_in_a_row_do_not_hold_the_keys_limit() {
        let mut api = LiveApi::new(2);
        api.delete_ms = 300;
        let (u, api) = uno_live(api);
        for i in 0..5 {
            let t = Instant::now();
            let (s, v) = if i % 2 == 0 { u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL) } else { u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL) };
            assert_eq!((s, v["stdout"].as_str(), v["exit_code"].as_u64()), (200, Some("ok\n"), Some(0)), "run {i}: {v}");
            // The answer came before the deletion (300 ms) of this run's machine — the wait is for the one before.
            assert!(t.elapsed() < Duration::from_millis(if i == 0 { 250 } else { 550 }), "run {i}: {:?}", t.elapsed());
        }
        u.settle(85, Duration::from_secs(5));
        assert_eq!(deletes(&api.seen), ["/boxes/101", "/boxes/102", "/boxes/103", "/boxes/104", "/boxes/105"]);
        assert!(api.live().is_empty());
        // A named machine lives on (its files stay for the ttl); one-off ones still go through beside it.
        for _ in 0..2 {
            assert_eq!(u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok","instance_key":"job"}"#, WALL).0, 200);
        }
        for _ in 0..3 {
            assert_eq!(u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL).0, 200);
        }
        u.settle(85, Duration::from_secs(5));
        assert_eq!(api.live(), [106], "only the named machine is live");
        assert_eq!(deletes(&api.seen).len(), 8);
    }

    /// The API may count a machine for a moment after deleting it: a key-limit refusal right after
    /// a one-off deletion is asked again, and three in a row still pass.
    #[test]
    fn a_key_limit_right_after_a_one_off_deletion_is_asked_again() {
        let mut api = LiveApi::new(1);
        api.lag_ms = 1500;
        let (u, api) = uno_live(api);
        for i in 0..3 {
            let (s, v) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL);
            assert_eq!(s, 200, "run {i}: {v}");
        }
        let posts = asked(&api.seen).iter().filter(|c| c.2 == "POST").count();
        assert!(posts > 3, "the refusals were asked again: {posts}");
        // Without a deletion lately the key's refusal comes straight back.
        let (u, api) = uno_live(LiveApi::new(1));
        assert_eq!(u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok","instance_key":"a"}"#, WALL).0, 200);
        let (s, v) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok","instance_key":"b"}"#, WALL);
        assert_eq!((s, v["error"].as_str()), (409, Some("key_limit")), "{v}");
        assert_eq!(asked(&api.seen).len(), 2);
    }

    /// 202: the machine is deleted when a look at its run sees the command ended — the app's own
    /// look, or the API caller's polling; a run nobody looks at is left to the ttl.
    #[test]
    fn a_one_off_run_that_answered_202_is_deleted_when_its_end_is_seen() {
        let (u, api) = uno_live(LiveApi::new(2));
        let (s, v) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"sleep 30"}"#, WALL);
        assert_eq!((s, v["id"].as_u64(), v["run_id"].as_str()), (202, Some(101), Some("run_101")), "{v}");
        // Still running: nothing deleted.
        let (s, v) = u.handle(85, "bot", "GET", "/v1/machines/101/runs/run_101", b"", WALL);
        assert_eq!((s, v["status"].as_str()), (200, Some("running")), "{v}");
        // Another account cannot have it deleted.
        assert_eq!(u.handle(86, "bot", "GET", "/v1/machines/101/runs/run_101", b"", WALL).0, 403);
        u.settle(85, Duration::from_secs(5));
        assert!(deletes(&api.seen).is_empty());
        // Ended: the answer as it is, the machine deleted.
        let (s, v) = u.handle(85, "bot", "GET", "/v1/machines/101/runs/run_101", b"", WALL);
        assert_eq!((s, v["exit_code"].as_u64(), v["stdout"].as_str()), (200, Some(0), Some("slept\n")), "{v}");
        u.settle(85, Duration::from_secs(5));
        assert_eq!(deletes(&api.seen), ["/boxes/101"]);
        assert!(api.live().is_empty());
        // A second look (the run is gone with its machine) deletes nothing more.
        u.handle(85, "bot", "GET", "/v1/machines/101/runs/run_101", b"", WALL);
        u.settle(85, Duration::from_secs(5));
        assert_eq!(deletes(&api.seen).len(), 1);

        // The API caller polls the run itself: deleted as soon as the poll sees the end.
        let (u, api) = uno_live(LiveApi::new(2));
        let (s, v) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"sleep 3"}"#, Duration::from_secs(12));
        assert_eq!((s, v["stdout"].as_str()), (200, Some("slept\n")), "{v}");
        u.settle(85, Duration::from_secs(5));
        assert_eq!(deletes(&api.seen), ["/boxes/101"]);

        // A named machine's 202 is never deleted; a one-off run nobody looks at stays to its ttl.
        let (u, api) = uno_live(LiveApi::new(3));
        assert_eq!(u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"sleep 30","instance_key":"job"}"#, WALL).0, 202);
        assert_eq!(u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"sleep 30"}"#, WALL).0, 202);
        for _ in 0..2 {
            u.handle(85, "bot", "GET", "/v1/machines/101/runs/run_101", b"", WALL);
        }
        u.settle(85, Duration::from_secs(5));
        assert!(deletes(&api.seen).is_empty());
        assert_eq!(api.live(), [101, 102]);
        // Stopped by hand: forgotten, a later look deletes nothing.
        assert_eq!(u.handle(85, "bot", "DELETE", "/v1/machines/102", b"", WALL).0, 200);
        u.handle(85, "bot", "GET", "/v1/machines/102/runs/run_102", b"", WALL);
        u.settle(85, Duration::from_secs(5));
        assert_eq!(deletes(&api.seen), ["/boxes/102"]);
    }

    /// A deletion that fails does not spoil the answer: a line in the log, the ttl removes it.
    #[test]
    fn a_failed_one_off_deletion_leaves_the_answer_alone() {
        let mut api = LiveApi::new(2);
        api.delete_status = Some(500);
        let (u, api) = uno_live(api);
        let (s, v) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL);
        assert_eq!((s, v["stdout"].as_str()), (200, Some("ok\n")), "{v}");
        u.settle(85, Duration::from_secs(5));
        assert_eq!(deletes(&api.seen), ["/boxes/101"]);
        assert_eq!(api.live(), [101], "left to its ttl");
        assert_eq!(u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL).0, 200);
    }

    #[test]
    fn the_api_caller_may_name_an_image_and_waits_at_most_the_cloudflare_room() {
        let (u, seen) = uno(ok_run());
        // An app: images are refused, as before.
        let (s, v) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"ls","image":17}"#, WALL);
        assert_eq!((s, v["error"].as_str()), (403, Some("image_not_allowed")), "{v}");
        assert!(v["message"].as_str().unwrap().starts_with("env.UNO.run:"));
        // The account's agent at the API: an image id goes through, "base" means none, junk is refused.
        let (s, v) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"ls","image":17,"size":"small","expires_in_s":null}"#, Duration::from_secs(600));
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["stdout"], "hi\n");
        let (s, v) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"ls","image":"ubuntu"}"#, WALL);
        assert_eq!((s, v["error"].as_str()), (400, Some("bad_request")), "{v}");
        assert!(v["message"].as_str().unwrap().starts_with("run.run:"), "{v}");
        let (s, _) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"ls","image":"base"}"#, WALL);
        assert_eq!(s, 200);
        let seen = asked(&seen);
        assert_eq!(seen.len(), 2);
        let body = seen[0].4.as_ref().unwrap();
        assert_eq!((body["image"].as_u64(), body["size"].as_str(), body["cmd"].as_str()), (Some(17), Some("small"), Some("ls")));
        // 600 s of budget, but the API is asked for API_WAIT_MAX_S at most; the caller labels itself.
        assert_eq!(body["wait_s"], API_WAIT_MAX_S);
        assert_eq!(seen[0].1, "_api");
        assert!(seen[1].4.as_ref().unwrap().get("image").is_none());
    }

    #[test]
    fn the_api_caller_polls_a_run_that_outlived_the_wait() {
        let accepted = Ok((202, json!({"run_id": "run_9", "status": "running", "box_id": 77})));
        let running = Ok((200, json!({"run_id": "run_9", "status": "running", "box_id": 77})));
        let done = Ok((200, json!({"run_id": "run_9", "status": "finished", "exit_code": 3, "stdout": "late\n", "stderr": "", "box_id": 77, "duration_ms": 2500})));
        let (u, seen) = uno_seq(vec![accepted.clone(), running, done]);
        let (s, v) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"sleep 3"}"#, Duration::from_secs(12));
        assert_eq!(s, 200, "{v}");
        assert_eq!((v["exit_code"].as_u64(), v["stdout"].as_str(), v["id"].as_u64(), v["run_id"].as_str()), (Some(3), Some("late\n"), Some(77), Some("run_9")));
        {
            let seen = asked(&seen);
            assert_eq!(seen.len(), 3);
            assert_eq!((seen[1].2.as_str(), seen[1].3.as_str()), ("GET", "/boxes/77/runs/run_9"));
        }
        // Out of budget before the run ends: the 202 stands and the caller asks later.
        let (u, _) = uno_seq(vec![accepted.clone()]);
        let (s, v) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"sleep 30"}"#, Duration::from_secs(3));
        assert_eq!((s, v["status"].as_str(), v["run_id"].as_str()), (202, Some("running"), Some("run_9")));
        // The caller named wait_s itself: it polls on its own, the gateway hands the 202 straight back.
        let (u, seen) = uno_seq(vec![accepted]);
        let (s, _) = u.handle_api(85, "POST", "/v1/run", br#"{"cmd":"sleep 30","wait_s":0}"#, Duration::from_secs(60));
        assert_eq!(s, 202);
        assert_eq!(seen.lock().unwrap().len(), 1);
        // An app never polls: its call gets the 202 as the API gave it.
        let (u, seen) = uno_seq(vec![Ok((202, json!({"run_id": "run_9", "status": "running", "box_id": 77})))]);
        let (s, _) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"sleep 30"}"#, Duration::from_secs(12));
        assert_eq!(s, 202);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_reserved_origin_is_matched_exactly() {
        assert_eq!(binding_path("https://machines.uno.invalid/v1/run").as_deref(), Some("/v1/run"));
        assert_eq!(binding_path("https://MACHINES.uno.invalid/v1/machines/5?x=1").as_deref(), Some("/v1/machines/5?x=1"));
        assert_eq!(binding_path("http://machines.uno.invalid/v1/run").as_deref(), Some("/v1/run"));
        for not in [
            "https://machines.uno.invalid.example.com/v1/run",
            "https://example.com/machines.uno.invalid",
            "https://x.machines.uno.invalid/v1/run",
            "https://machines.uno.invalid:8443/v1/run",
            "https://u:p@machines.uno.invalid/v1/run",
            "ftp://machines.uno.invalid/v1/run",
            "not a url",
        ] {
            assert_eq!(binding_path(not), None, "{not}");
        }
    }

    #[test]
    fn access_and_caps_parse_and_never_exceed_the_hard_ceilings() {
        assert_eq!(Access::parse("").unwrap(), Access::Off);
        assert_eq!(Access::parse("off").unwrap(), Access::Off);
        assert_eq!(Access::parse("all").unwrap(), Access::All);
        assert_eq!(Access::parse("100, 200").unwrap(), Access::Accounts(vec![100, 200]));
        assert!(Access::parse("85,bob").is_err());
        assert!(!Access::Off.allows(85) && Access::All.allows(1) && Access::Accounts(vec![85]).allows(85) && !Access::Accounts(vec![85]).allows(86));
        let c = Caps::new("large", 999_999, 999_999, 10_000).unwrap();
        assert_eq!(SIZES[c.max_size], HARD_MAX_SIZE);
        assert_eq!((c.max_ttl_s, c.default_ttl_s, c.runs_per_min), (HARD_MAX_TTL_S, HARD_MAX_TTL_S, HARD_MAX_RUNS_PER_MIN));
        let c = Caps::new("micro", 1, 0, 0).unwrap();
        assert_eq!((c.max_size, c.max_ttl_s, c.default_ttl_s, c.runs_per_min), (0, MIN_TTL_S, MIN_TTL_S, 1));
        assert!(Caps::new("huge", 60, 60, 1).is_err());
        let d = Caps::default();
        assert_eq!((SIZES[d.max_size], d.max_ttl_s, d.default_ttl_s, d.runs_per_min), ("small", 900, 300, 10));
    }

    #[test]
    fn off_or_another_account_never_reaches_the_api() {
        let (u, seen) = uno(ok_run());
        let (s, v) = u.handle(86, "app", "POST", "/v1/run", br#"{"cmd":"true"}"#, WALL);
        assert_eq!((s, v["error"].as_str(), v["code"].as_str()), (403, Some("off"), Some("denied")));
        let (s, _) = UnoMachines::off().handle(85, "app", "POST", "/v1/run", br#"{"cmd":"true"}"#, WALL);
        assert_eq!(s, 403);
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn a_run_goes_to_the_api_checked_and_comes_back_trimmed() {
        let (u, seen) = uno(ok_run());
        let (s, v) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo hi","env":{"A":"1"},"instance_key":"job-1"}"#, WALL);
        assert_eq!(s, 200, "{v}");
        assert_eq!(v, json!({"id": 4242, "run_id": "run_1", "status": "finished", "stdout": "hi\n", "stderr": "", "exit_code": 0,
                              "instance_key": "m-abc", "created": true, "expires_at": "2026-10-28T22:00:00Z"}));
        let seen = seen.lock().unwrap();
        let (acct, spark, method, path, body) = &seen[0];
        assert_eq!((*acct, spark.as_str(), method.as_str(), path.as_str()), (85, "bot", "POST", "/machines/run"));
        let body = body.as_ref().unwrap();
        // Defaults filled in by the gateway: the smallest size, its default lifetime, a wait that
        // fits the app's call.
        assert_eq!(body["size"], "micro");
        assert_eq!(body["expires_in_s"], 300);
        assert_eq!(body["wait_s"], 8);
        assert_eq!(body["cmd"], "echo hi");
        assert_eq!(body["instance_key"], "job-1");
        assert_eq!(body.as_object().unwrap().len(), 6, "{body}");
    }

    #[test]
    fn the_gateways_ceilings_hold_before_the_api_is_asked() {
        let (u, seen) = uno(ok_run());
        let ask = |b: &str| u.handle(85, "app", "POST", "/v1/run", b.as_bytes(), WALL);
        let cases: &[(&str, u16, &str)] = &[
            (r#"{"cmd":"x","size":"medium"}"#, 403, "size_limit"),
            (r#"{"cmd":"x","size":"large"}"#, 403, "size_limit"),
            (r#"{"cmd":"x","size":"huge"}"#, 400, "bad_request"),
            (r#"{"cmd":"x","expires_in_s":901}"#, 403, "ttl_limit"),
            (r#"{"cmd":"x","expires_in_s":5}"#, 400, "bad_request"),
            (r#"{"cmd":"x","expires_in_s":"60"}"#, 400, "bad_request"),
            (r#"{"cmd":"x","timeout_s":400}"#, 400, "bad_request"),
            (r#"{"cmd":"x","ram_mb":65536}"#, 400, "bad_request"),
            (r#"{"cmd":"x","vcpu":32}"#, 400, "bad_request"),
            (r#"{"cmd":"x","disk_gb":500}"#, 400, "bad_request"),
            (r#"{"cmd":"x","expires_at":"2030-01-01T00:00:00Z"}"#, 400, "bad_request"),
            (r#"{"cmd":"x","image":"1234"}"#, 403, "image_not_allowed"),
            (r#"{"cmd":"x","image":1234}"#, 403, "image_not_allowed"),
            (r#"{"cmd":"x","ssh_public_key":"ssh-ed25519 AAAA"}"#, 400, "bad_request"),
            (r#"{"cmd":"x","delete_after_idle_s":99999}"#, 400, "bad_request"),
            (r#"{"cmd":"x","whatever":1}"#, 400, "bad_request"),
            (r#"{"cmd":"x","instance_key":"a b"}"#, 400, "bad_request"),
            (r#"{"cmd":"x","env":{"A":1}}"#, 400, "bad_request"),
            (r#"{"cmd":["ls"]}"#, 400, "bad_request"),
            (r#"{"size":"micro"}"#, 400, "bad_request"),
            (r#"[1,2]"#, 400, "bad_request"),
            (r#"not json"#, 400, "bad_request"),
        ];
        for (b, status, reason) in cases {
            let (s, v) = ask(b);
            assert_eq!((s, v["error"].as_str().unwrap_or("")), (*status, *reason), "{b}: {v}");
            assert!(v["message"].as_str().is_some_and(|m| m.starts_with("env.UNO")), "{b}: {v}");
        }
        assert!(seen.lock().unwrap().is_empty(), "no refused run reached the API");
        // Within the ceilings it goes.
        let (s, _) = ask(r#"{"cmd":"x","size":"small","expires_in_s":900,"image":"base","timeout_s":60,"recreate":true}"#);
        assert_eq!(s, 200);
    }

    #[test]
    fn runs_a_minute_are_capped_per_account() {
        let seen: Seen = Arc::default();
        let api = FakeApi { seen: seen.clone(), answer: Mutex::new(ok_run()) };
        let u = UnoMachines::new(Access::All, Caps::new("small", 900, 300, 2).unwrap(), Box::new(api));
        let run = |a| u.handle(a, "app", "POST", "/v1/run", br#"{"cmd":"x"}"#, WALL).0;
        assert_eq!((run(1), run(1), run(1)), (200, 200, 429));
        assert_eq!(run(2), 200, "another account has its own minute");
        // Reading and stopping are not runs.
        assert_eq!(u.handle(1, "app", "GET", "/v1/machines/4242", b"", WALL).0, 200);
        assert_eq!(asked(&seen).len(), 4);
    }

    #[test]
    fn the_wait_never_outlasts_the_apps_call() {
        let (u, seen) = uno(ok_run());
        assert_eq!(u.handle(85, "a", "POST", "/v1/run", br#"{"cmd":"x","wait_s":60}"#, Duration::from_secs(5)).0, 200);
        assert_eq!(u.handle(85, "a", "POST", "/v1/run", br#"{"cmd":"x","wait_s":0}"#, WALL).0, 200);
        let (s, v) = u.handle(85, "a", "POST", "/v1/run", br#"{"cmd":"x"}"#, Duration::from_millis(150));
        assert_eq!((s, v["error"].as_str()), (504, Some("timeout")));
        let seen = asked(&seen);
        assert_eq!(seen[0].4.as_ref().unwrap()["wait_s"], 3);
        assert_eq!(seen[1].4.as_ref().unwrap()["wait_s"], 0);
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn get_result_and_stop_use_their_routes_and_ids_are_checked() {
        let (u, seen) = uno(Ok((200, json!({"id": 7, "status": "running", "ip": "10.0.0.7", "root_password": "x", "expires_at": "t", "ram_mb": 512}))));
        let (s, v) = u.handle(85, "a", "GET", "/v1/machines/7", b"", WALL);
        assert_eq!((s, v.clone()), (200, json!({"id": 7, "status": "running", "expires_at": "t", "ram_mb": 512})), "only the listed fields");
        assert_eq!(u.handle(85, "a", "GET", "/v1/machines/7/runs/run_1", b"", WALL).0, 200);
        let (s, v) = u.handle(85, "a", "DELETE", "/v1/machines/7", b"", WALL);
        assert_eq!((s, v), (200, json!({"id": 7, "stopped": true})));
        for (m, p) in [("GET", "/v1/machines/abc"), ("GET", "/v1/machines/7/runs/a%2Fb"), ("DELETE", "/v1/machines/../tokens"), ("GET", "/v1/machines/7/runs/")] {
            assert_eq!(u.handle(85, "a", m, p, b"", WALL).0, 400, "{m} {p}");
        }
        assert_eq!(u.handle(85, "a", "POST", "/v1/tokens", b"{}", WALL).0, 404);
        assert_eq!(u.handle(85, "a", "PUT", "/v1/run", b"{}", WALL).0, 404);
        let paths: Vec<String> = seen.lock().unwrap().iter().map(|c| format!("{} {}", c.2, c.3)).collect();
        assert_eq!(paths, ["GET /boxes/7", "GET /boxes/7/runs/run_1", "DELETE /boxes/7"]);
    }

    #[test]
    fn api_refusals_reach_the_app_in_words() {
        let cases = [
            (Ok((409, json!({"error": "MACHINE_KEY_LIMIT", "detail": "2 live machines", "key_limit": {"rule": "max_live_machines", "limit": 2}}))), 409, "key_limit"),
            (Ok((403, json!({"error": "MACHINE_KEY_LIMITED"}))), 403, "key_limited"),
            (Ok((403, json!({"error": "MACHINE_KEY_FOREIGN"}))), 403, "key_limited"),
            (Ok((404, json!({"error": "NOT_ENABLED"}))), 403, "off"),
            (Ok((401, json!({"error": "UNAUTHORIZED"}))), 403, "no_key"),
            (Ok((402, json!({"error": "INSUFFICIENT_BALANCE", "detail": "top up"}))), 402, "refused"),
            (Ok((409, json!({"error": "BOX_BUSY"}))), 503, "unavailable"),
            (Ok((500, json!({"error": "INTERNAL"}))), 503, "unavailable"),
            (Ok((502, Value::Null)), 503, "unavailable"),
            (Err(ApiErr::NoKey), 403, "no_key"),
            (Err(ApiErr::Timeout), 504, "timeout"),
            (Err(ApiErr::Unavailable), 503, "unavailable"),
        ];
        for (answer, status, reason) in cases {
            let (u, _) = uno(answer.clone());
            let (s, v) = u.handle(85, "a", "POST", "/v1/run", br#"{"cmd":"x"}"#, WALL);
            assert_eq!((s, v["error"].as_str().unwrap()), (status, reason), "{answer:?}: {v}");
            assert!(v["message"].as_str().unwrap().starts_with("env.UNO"), "{v}");
        }
        let (u, _) = uno(Ok((409, json!({"error": "MACHINE_KEY_LIMIT", "detail": "2 live machines", "key_limit": {"rule": "max_live_machines"}}))));
        let (_, v) = u.handle(85, "a", "POST", "/v1/run", br#"{"cmd":"x"}"#, WALL);
        assert_eq!(v["key_limit"]["rule"], "max_live_machines");
        assert!(v["message"].as_str().unwrap().contains("2 live machines"));
        assert_eq!(v["code"], "limit");
    }

    /// The real client: the key goes only in the API request, as a bearer token, to `/api/v1`;
    /// the app gets the trimmed answer, never the key.
    #[test]
    fn http_machines_api_base_url_must_be_https_unless_loopback() {
        for bad in ["http://console.example", "http://localhost.evil.com", "http://127.0.0.1.evil.com", "http://127.0.0.1@evil.com", "https://k@api.example"] {
            assert!(HttpMachinesApi::new(bad, Box::new(|_| None)).is_err(), "{bad} must be refused");
        }
        for ok in ["https://api.example/", "http://127.0.0.1:9", "http://localhost:9", "http://[::1]:9"] {
            assert!(HttpMachinesApi::new(ok, Box::new(|_| None)).is_ok(), "{ok} must be taken");
        }
    }

    #[test]
    fn the_http_client_sends_the_owners_key_only_to_the_api() {
        use std::io::{Read, Write};
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = srv.accept().unwrap();
            let mut buf = vec![0u8; 16384];
            let mut got = Vec::new();
            loop {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some(i) = text.find("\r\n\r\n") {
                    let len = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                    if got.len() >= i + 4 + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let body = r#"{"run_id":"r","status":"finished","stdout":"ok","box_id":9,"exit_code":0}"#;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            String::from_utf8_lossy(&got).to_string()
        });
        let api = HttpMachinesApi::new(&format!("http://{addr}/"), Box::new(|a| (a == 85).then(|| "uno_secretkey85".to_string()))).unwrap();
        let u = UnoMachines::new(Access::All, Caps::default(), Box::new(api));
        let (s, v) = u.handle(85, "bot", "POST", "/v1/run", br#"{"cmd":"echo ok"}"#, WALL);
        assert_eq!(s, 200, "{v}");
        assert_eq!(v, json!({"id": 9, "run_id": "r", "status": "finished", "stdout": "ok", "exit_code": 0}));
        assert!(!v.to_string().contains("uno_secretkey85"));
        let req = t.join().unwrap();
        assert!(req.starts_with("POST /api/v1/machines/run HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Authorization: Bearer uno_secretkey85\r\n"), "{req}");
        assert!(req.contains("X-Uno-App: spark:bot\r\n"), "{req}");
        assert!(req.contains(r#""cmd":"echo ok""#), "{req}");
        // No key for the account: refused without a request.
        let api = HttpMachinesApi::new("http://127.0.0.1:9/", Box::new(|_| None)).unwrap();
        let u = UnoMachines::new(Access::All, Caps::default(), Box::new(api));
        assert_eq!(u.handle(1, "bot", "POST", "/v1/run", br#"{"cmd":"x"}"#, WALL).1["error"], "no_key");
    }
}
