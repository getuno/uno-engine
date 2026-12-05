// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `env.UNO` of a cell at the node's entry (GAPS S5, docs/AI_NODE.md): Uno machines for Spark apps.
//!
//! The SDKs send the call as a `fetch` to `https://machines.uno.invalid/...`; the manager answers it
//! here, before the fetch PD, with the rules the gateway uses (`uno_machine_rules`), and makes the
//! Uno API's requests itself through the fetch PD: the owner's machine key is the deploy's sealed
//! secret `__UNO_MACHINES` (the Uno API's host alone), this call's placeholder in `Authorization`.
//! The API's URL and the gateway's ceilings are hidden variables of the deploy's policy; without
//! them `env.UNO` is off for the Spark on this node, as the gateway says.
//!
//! The manager never waits for the Uno API in place (review 11.11: `env.UNO.run({cmd:"sleep 20"})`
//! held every cell of every account for 20 s): a request of the binding goes out through the fetch
//! PD and the app's call parks on it ([`Step::Wait`], [`Cont`]) like a cell's own fetch; its answer
//! (or a pause before a retry) brings the call back here ([`Machines::resume`]).
//!
//! State, as the gateway's `UnoMachines` keeps it, in memory (a reboot forgets it: the machines'
//! ttl removes what is left):
//! - runs a minute per account;
//! - one-off machines (a run without `instance_key`): once the command has ended the machine is
//!   deleted, as the gateway's background thread does: the `DELETE` goes to the fetch PD at once,
//!   with the app's answer, and nobody waits for it ([`Machines::tick`] in the manager's loop looks
//!   at its answer, and starts those queued past [`DELETES_AT_ONCE`]); a run that answered 202 is
//!   deleted when a look at its run sees the end. (Run 123 of 11.11: the deletion was only queued,
//!   and the loop looked at the queue before the entry's turn that queued it — the `DELETE` went
//!   with whatever woke the manager next, 15 s and more later, or never if nothing did.)
//! - as on the gateway, a run waits (at most 15 s, half its time) while one-off machines of its
//!   account are being deleted — they still count at the key — and a key-limit refusal while one is
//!   being deleted or soon after is asked again a few times, a second apart.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::Value;
use spark_proto::ErrCode;
use uno_machine_rules::{self as rules, Answer, ApiErr, Caller, Caps, Route};

use crate::fetch;
use crate::{eng_freq, eng_now};

/// The owner's machine key among the deploy's secrets (`spark_gw::NODE_UNO_KEY`).
const KEY: &str = "__UNO_MACHINES";
/// The deploy's hidden variables (`spark_gw::NODE_UNO_BASE`, `NODE_UNO_CAPS`).
pub(crate) const BASE_VAR: &[u8] = b"__UNO_MACHINES_BASE";
pub(crate) const CAPS_VAR: &[u8] = b"__UNO_MACHINES_CAPS";

/// How long a one-off machine's deletion may take (past it, the machine's ttl removes it).
const DELETE_TIMEOUT_MS: u64 = 15_000;
/// The longest a run waits for the account's one-off deletions under way (the gateway's
/// `SETTLE_MAX`), looking again this often.
const SETTLE_MAX_MS: u64 = 15_000;
const SETTLE_STEP_MS: u64 = 250;
/// A key-limit refusal while a one-off machine of the account is being deleted or this soon after
/// is asked again, every second, at most three times (the gateway's `LIMIT_RETRY_*`).
const LIMIT_RETRY_WITHIN_S: u64 = 30;
const LIMIT_RETRY_EVERY_MS: u64 = 1_000;
const LIMIT_RETRIES: u32 = 3;
/// One-off machines remembered at most, and deletions queued at most (past it: the ttl).
const WAITING_MAX: usize = 1024;
const QUEUE_MAX: usize = 256;
/// Deletions out at once (each a request through the fetch PD, not waited for).
const DELETES_AT_ONCE: usize = 4;
const UA: &str = "Uno-Spark-Gateway/1";

/// A one-off machine to delete: by whom (its deploy holds the key), for whom.
struct Pending {
    deploy: u64,
    tenant: u64,
    app: Vec<u8>,
    id: u64,
}

/// A deletion out: its own call (the deploy's key and nonce) and what it waits for.
struct Deleting {
    tenant: u64,
    call: fetch::Call,
    wait: fetch::Pending,
}

/// Where a call of the binding is while it waits ([`Step::Wait`]): what it needs to go on.
pub(crate) struct Cont {
    base: String,
    caps: Caps,
    tenant: u64,
    deploy: u64,
    app: Vec<u8>,
    unix_ms: u64,
    at: At,
}

enum At {
    /// One request forwarded to the API (a machine, a run of it, a deletion).
    Forward { route: Route, id: u64, out: &'static [(&'static str, &'static str)] },
    /// The run waits while one-off machines of the account are being deleted, until `until`
    /// (ticks); then its body is made again for the time left.
    Settle { body: Vec<u8>, until: u64 },
    /// `POST /machines/run` out (`tries`: key-limit retries so far).
    Run { req: Value, tries: u32 },
    /// The pause before the run is asked again.
    Retry { req: Value, tries: u32 },
}

/// What the binding's call does next: its answer (status, JSON) now, or a wait for the fetch PD.
pub(crate) enum Step {
    Done(u16, Vec<u8>),
    Wait(fetch::Pending, Box<Cont>),
}

#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) calls: u64,
    pub(crate) runs: u64,
    pub(crate) api_requests: u64,
    pub(crate) deleted: u64,
    pub(crate) delete_failed: u64,
    pub(crate) rate_limited: u64,
}

pub(crate) struct Machines {
    /// Runs in the current minute per account: (the minute's start, ticks; runs).
    runs: BTreeMap<u64, (u64, u32)>,
    /// One-off machines whose command outlived the run's answer: id → (account, since, ticks).
    waiting: BTreeMap<u64, (u64, u64)>,
    queue: VecDeque<Pending>,
    deleting: Vec<Deleting>,
    /// When the account's last one-off deletion ended, done or not (ticks).
    deleted_at: BTreeMap<u64, u64>,
    pub(crate) st: Stats,
}

/// The deploy's `env.UNO` on this node: the API's base URL and the ceilings (`None`: off).
pub(crate) fn conf(base: Option<Vec<u8>>, caps: Option<Vec<u8>>) -> Option<(String, Caps)> {
    let base = String::from_utf8(base?).ok()?;
    let caps = Caps::parse(core::str::from_utf8(&caps?).ok()?)?;
    Some((base, caps))
}

fn secs(ticks: u64) -> u64 {
    ticks / unsafe { eng_freq() }.max(1)
}

fn to_json(a: Answer) -> (u16, Vec<u8>) {
    (a.0, serde_json::to_vec(&a.1).unwrap_or_default())
}

impl Machines {
    pub(crate) fn new() -> Machines {
        Machines { runs: BTreeMap::new(), waiting: BTreeMap::new(), queue: VecDeque::new(), deleting: Vec::new(), deleted_at: BTreeMap::new(), st: Stats::default() }
    }

    /// One call of the binding by a cell of `deploy` (account `tenant`, app `app`) at the entry:
    /// the status and JSON body for the cell, now or after a wait ([`Step::Wait`]). Never the
    /// app's own network call.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle(&mut self, call: &mut fetch::Call, conf: Option<(String, Caps)>, tenant: u64, deploy: u64, app: &[u8], method: &str, path: &str, body: &[u8], unix_ms: u64) -> Step {
        self.st.calls += 1;
        let Some((base, caps)) = conf else { return done(rules::off(Caller::App)) };
        // Time to answer the guest in: the API call never outlives the app's call.
        let left = call.time_left_ms();
        if left <= 200 {
            return done(rules::no_time(Caller::App));
        }
        let route = Route::of(Caller::App, method, path);
        let id = match &route {
            Route::Run => {
                let c = Box::new(Cont { base, caps, tenant, deploy, app: app.to_vec(), unix_ms, at: At::Settle { body: Vec::new(), until: 0 } });
                return self.run(call, c, body, left - 200);
            }
            Route::Refused(a) => return done(a.clone()),
            Route::Machine(id) | Route::RunOf(id, _) | Route::Delete(id) => id.parse::<u64>().unwrap_or(0),
        };
        let (m, api_path, out) = route.api().expect("a forwarding route");
        if matches!(route, Route::Delete(_)) {
            self.forget(tenant, id);
        }
        let c = Box::new(Cont { base, caps, tenant, deploy, app: app.to_vec(), unix_ms, at: At::Forward { route, id, out } });
        self.send(call, c, m, &api_path, None, left - 200)
    }

    /// The call's wait is over: its request answered (or timed out), or its pause done.
    pub(crate) fn resume(&mut self, call: &mut fetch::Call, mut c: Box<Cont>, w: fetch::Woke) -> Step {
        let answer = match w {
            fetch::Woke::Own(a) => Some(api_answer(a)),
            _ => None,
        };
        match core::mem::replace(&mut c.at, At::Settle { body: Vec::new(), until: 0 }) {
            At::Forward { route, id, out } => {
                let a = forwarded(answer, out);
                match route {
                    // A one-off machine whose command has now ended: deleted after this call.
                    Route::RunOf(..) if a.0 == 200 && rules::run_ended(&a.1) && self.forget(c.tenant, id) => self.delete_now(&c, id),
                    Route::Delete(ref id) if (200..300).contains(&a.0) => return done(rules::deleted(id)),
                    _ => {}
                }
                done(a)
            }
            At::Settle { body, until } => {
                if self.deleting_of(c.tenant) && unsafe { eng_now() } < until && call.time_left_ms() > SETTLE_STEP_MS + 2_500 {
                    c.at = At::Settle { body, until };
                    return Step::Wait(fetch::sleep(SETTLE_STEP_MS), c);
                }
                // the body made again for the time left (the gateway's `run_body_from` after `settle`)
                let left = call.time_left_ms();
                if left <= 200 {
                    return done(rules::no_time(Caller::App));
                }
                match rules::run_body(&c.caps, Caller::App, &body, left - 200) {
                    Ok(req) => self.run_send(call, c, req, 0),
                    Err(a) => done(a),
                }
            }
            At::Run { req, tries } => {
                let a = forwarded(answer, rules::RUN_OUT);
                if rules::is_key_limit(&a) && tries < LIMIT_RETRIES && self.lately(c.tenant) && call.time_left_ms() > 2_500 {
                    c.at = At::Retry { req, tries: tries + 1 };
                    return Step::Wait(fetch::sleep(LIMIT_RETRY_EVERY_MS), c);
                }
                if req.get("instance_key").is_none() {
                    if let Some(id) = a.1.get("id").and_then(|x| x.as_u64()) {
                        match a.0 {
                            200 if rules::run_ended(&a.1) || a.1.get("status").is_none() => self.delete_now(&c, id),
                            200 | 202 => self.remember(c.tenant, id),
                            _ => {}
                        }
                    }
                }
                done(a)
            }
            At::Retry { req, tries } => self.run_send(call, c, req, tries),
        }
    }

    fn run(&mut self, call: &mut fetch::Call, mut c: Box<Cont>, body: &[u8], timeout_ms: u64) -> Step {
        let req = match rules::run_body(&c.caps, Caller::App, body, timeout_ms) {
            Ok(r) => r,
            Err(a) => return done(a),
        };
        if !self.admit(c.tenant, &c.caps) {
            self.st.rate_limited += 1;
            return done(rules::rate_limited(Caller::App, &c.caps));
        }
        self.st.runs += 1;
        // The account's one-off machines being deleted still count at the key: the run waits for
        // them (the gateway's `settle`), at most SETTLE_MAX or half its time.
        if self.deleting_of(c.tenant) {
            let wait = SETTLE_MAX_MS.min(timeout_ms / 2);
            c.at = At::Settle { body: body.to_vec(), until: ticks_after_ms(wait) };
            return Step::Wait(fetch::sleep(SETTLE_STEP_MS.min(wait)), c);
        }
        self.run_send(call, c, req, 0)
    }

    fn run_send(&mut self, call: &mut fetch::Call, mut c: Box<Cont>, req: Value, tries: u32) -> Step {
        let left = call.time_left_ms().saturating_sub(200);
        let r = Api { base: &c.base, app: &c.app, unix_ms: c.unix_ms }.start(self, call, "POST", "/machines/run", Some(&req), left);
        match r {
            Ok(p) => {
                c.at = At::Run { req, tries };
                Step::Wait(p, c)
            }
            Err(e) => done(rules::api_err(Caller::App, e)),
        }
    }

    /// One request of a forwarding route out: the call waits for it.
    fn send(&mut self, call: &mut fetch::Call, c: Box<Cont>, method: &str, path: &str, body: Option<&Value>, timeout_ms: u64) -> Step {
        let r = Api { base: &c.base, app: &c.app, unix_ms: c.unix_ms }.start(self, call, method, path, body, timeout_ms);
        match r {
            Ok(p) => Step::Wait(p, c),
            Err(e) => done(rules::api_err(Caller::App, e)),
        }
    }

    /// Counts a run against the account's minute; false if the minute is full.
    fn admit(&mut self, tenant: u64, caps: &Caps) -> bool {
        let now = unsafe { eng_now() };
        let e = self.runs.entry(tenant).or_insert((now, 0));
        if secs(now.saturating_sub(e.0)) >= 60 {
            *e = (now, 0);
        }
        if e.1 >= caps.runs_per_min {
            return false;
        }
        e.1 += 1;
        true
    }

    fn remember(&mut self, tenant: u64, id: u64) {
        let now = unsafe { eng_now() };
        // older than the longest lifetime: gone by their ttl anyway
        self.waiting.retain(|_, (_, since)| secs(now.saturating_sub(*since)) < rules::HARD_MAX_TTL_S);
        while self.waiting.len() >= WAITING_MAX {
            let Some(oldest) = self.waiting.iter().min_by_key(|(_, (_, since))| *since).map(|(k, _)| *k) else { break };
            self.waiting.remove(&oldest);
        }
        self.waiting.insert(id, (tenant, now));
    }

    /// Takes machine `id` of `tenant` off the one-off list; whether it was there.
    fn forget(&mut self, tenant: u64, id: u64) -> bool {
        match self.waiting.get(&id) {
            Some((t, _)) if *t == tenant => self.waiting.remove(&id).is_some(),
            _ => false,
        }
    }

    /// One-off machine `id` of the call's deploy goes: its `DELETE` out now if fewer than
    /// [`DELETES_AT_ONCE`] are out and none is queued before it, else queued for [`Machines::tick`].
    /// Never waited for.
    fn delete_now(&mut self, c: &Cont, id: u64) {
        let p = Pending { deploy: c.deploy, tenant: c.tenant, app: c.app.clone(), id };
        if self.queue.is_empty() && self.deleting.len() < DELETES_AT_ONCE {
            self.start_delete(p, &c.base, crate::seed(), c.unix_ms);
            return;
        }
        if self.queue.len() >= QUEUE_MAX {
            self.st.delete_failed += 1;
            return;
        }
        self.queue.push_back(p);
    }

    /// The `DELETE` of `p` out through the fetch PD with a call of its own (the deploy's key and a
    /// fresh nonce), not waited for; a failure to send it: the machine's ttl removes it.
    fn start_delete(&mut self, p: Pending, base: &str, seed: [u8; 32], unix_ms: u64) {
        let mut call = fetch::Call::new(DELETE_TIMEOUT_MS * 1000 + 2_000_000, p.deploy, seed);
        let path = alloc::format!("/boxes/{}", p.id);
        match (Api { base, app: &p.app, unix_ms }).start(self, &mut call, "DELETE", &path, None, DELETE_TIMEOUT_MS) {
            Ok(wait) => self.deleting.push(Deleting { tenant: p.tenant, call, wait }),
            Err(_) => {
                self.st.delete_failed += 1;
                self.deleted_at.insert(p.tenant, unsafe { eng_now() });
            }
        }
    }

    /// One-off machines of `tenant` queued for deletion or being deleted.
    fn deleting_of(&self, tenant: u64) -> bool {
        self.queue.iter().any(|p| p.tenant == tenant) || self.deleting.iter().any(|d| d.tenant == tenant)
    }

    /// A one-off machine of `tenant` is being deleted, or one was within [`LIMIT_RETRY_WITHIN_S`]
    /// (the gateway's `deleted_lately`: under way counts).
    fn lately(&self, tenant: u64) -> bool {
        self.deleting_of(tenant) || self.deleted_at.get(&tenant).is_some_and(|&t| secs(unsafe { eng_now() }.saturating_sub(t)) < LIMIT_RETRY_WITHIN_S)
    }

    /// Whether the loop has deletions to start or to look at.
    pub(crate) fn busy(&self) -> bool {
        !self.queue.is_empty() || !self.deleting.is_empty()
    }

    /// When the loop must look again for the deletions (ticks): now if one can start, else the
    /// first one's time (their answers come with the fetch PD's notification).
    pub(crate) fn deadline(&self) -> Option<u64> {
        if !self.queue.is_empty() && self.deleting.len() < DELETES_AT_ONCE {
            return Some(unsafe { eng_now() });
        }
        self.deleting.iter().map(|d| d.wait.deadline()).min()
    }

    /// Between requests: the deletions whose answer came (or whose time is up) are over, queued
    /// ones start, at most [`DELETES_AT_ONCE`] out — none waited for. Each has a call of its own
    /// (the key is its deploy's secret: a deploy gone meanwhile has no key, the machine's ttl
    /// removes it).
    pub(crate) fn tick(&mut self, seed: impl Fn() -> [u8; 32], base_of: impl Fn(u64) -> Option<String>, unix_ms: u64) {
        let mut i = 0;
        while i < self.deleting.len() {
            let d = &mut self.deleting[i];
            match fetch::wake(&mut d.call, &d.wait) {
                None => i += 1,
                Some(w) => {
                    let d = self.deleting.swap_remove(i);
                    match w {
                        // 404: already gone (stopped by hand, or its ttl)
                        fetch::Woke::Own(Ok((h, _))) if (200..300).contains(&h.status) || h.status == 404 => self.st.deleted += 1,
                        _ => self.st.delete_failed += 1,
                    }
                    self.deleted_at.insert(d.tenant, unsafe { eng_now() });
                }
            }
        }
        while self.deleting.len() < DELETES_AT_ONCE {
            let Some(p) = self.queue.pop_front() else { break };
            let Some(base) = base_of(p.deploy) else {
                self.st.delete_failed += 1;
                self.deleted_at.insert(p.tenant, unsafe { eng_now() });
                continue;
            };
            self.start_delete(p, &base, seed(), unix_ms);
        }
        // accounts with no deletion lately are forgotten
        let now = unsafe { eng_now() };
        self.deleted_at.retain(|_, t| secs(now.saturating_sub(*t)) < LIMIT_RETRY_WITHIN_S);
    }
}

fn done(a: Answer) -> Step {
    let (s, j) = to_json(a);
    Step::Done(s, j)
}

fn ticks_after_ms(ms: u64) -> u64 {
    let (now, f) = unsafe { (eng_now(), eng_freq()) };
    now.saturating_add((ms as u128 * f as u128 / 1000) as u64)
}

/// The fetch PD's answer to a request of the API: the status and the JSON (not built past what
/// the heap can take).
fn api_answer(a: fetch::Answer) -> Result<(u16, Value), ApiErr> {
    match a {
        Ok((h, b)) => Ok((h.status, if b.is_empty() || !crate::json::json_fits(&b) { Value::Null } else { serde_json::from_slice(&b).unwrap_or(Value::Null) })),
        Err(ErrCode::Timeout) => Err(ApiErr::Timeout),
        Err(_) => Err(ApiErr::Unavailable),
    }
}

/// The app's answer of a forwarded request (no answer at all: unavailable).
fn forwarded(a: Option<Result<(u16, Value), ApiErr>>, out: &[(&str, &str)]) -> Answer {
    match a {
        Some(Ok((s, v))) => rules::forwarded(Caller::App, s, &v, out),
        Some(Err(e)) => rules::api_err(Caller::App, e),
        None => rules::api_err(Caller::App, ApiErr::Unavailable),
    }
}

/// The Uno API for one deploy: `<base>/api/v1<path>` with the deploy's key.
struct Api<'a> {
    base: &'a str,
    app: &'a [u8],
    unix_ms: u64,
}

impl Api<'_> {
    /// The request out through the fetch PD as the system's (the key, `__UNO_MACHINES`, put into
    /// `Authorization` there and nowhere else): what to wait for.
    fn start(&self, m: &mut Machines, call: &mut fetch::Call, method: &str, path: &str, body: Option<&Value>, timeout_ms: u64) -> Result<fetch::Pending, ApiErr> {
        if !call.has_secret(KEY) {
            return Err(ApiErr::NoKey);
        }
        if timeout_ms == 0 {
            return Err(ApiErr::Timeout);
        }
        let mut headers: Vec<(String, String)> = alloc::vec![
            ("authorization".into(), alloc::format!("Bearer {}", call.placeholder(KEY))),
            ("x-uno-app".into(), alloc::format!("spark:{}", String::from_utf8_lossy(self.app))),
            ("user-agent".into(), UA.to_string()),
        ];
        let data = match body {
            Some(b) => {
                headers.push(("content-type".into(), "application/json".into()));
                serde_json::to_vec(b).unwrap_or_default()
            }
            None => Vec::new(),
        };
        m.st.api_requests += 1;
        let url = alloc::format!("{}/api/v1{path}", self.base.trim_end_matches('/'));
        fetch::own_start(call, method, url, headers, &data, timeout_ms, self.unix_ms, self.app).map_err(|e| if e == ErrCode::Timeout { ApiErr::Timeout } else { ApiErr::Unavailable })
    }
}
