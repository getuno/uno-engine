// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The rules of `env.TIMERS` (docs/TIMERS_PUBLIC.md, docs/TIMERS_NODE.md): an app asks to be
//! called at a moment or on a cron schedule, and its keeper sends it the request itself — an
//! ordinary request of the app, counted against its plan like any other.
//!
//! [`Book`] is the timers of many apps and what is under way, with no clock and no storage of its
//! own: the keeper gives it `now` (unix ms) and keeps [`Book::to_json`] (or one app's
//! [`Book::app_json`]) safe after every call that says it changed something:
//! - `spark-serve` on the VPS writes the whole book to `timers.json`;
//! - the seL4 node's manager writes each app's record to its guardian's journal.
//!
//! - **At least once.** An attempt is noted ([`Book::take_due`] changes the book) before the call
//!   goes out; a keeper that dies during it sends it again after the restart. A refusal or failure
//!   of the moment (429, 5xx) is tried again later (1, 2, 4, 8… minutes), up to `retries` attempts.
//!   The app tells a repeat by `x-uno-spark-timer-at` and `x-uno-spark-attempt`.
//! - **Missed while down:** a one-shot timer fires late; a schedule fires once for what it missed,
//!   then goes on from now.
//! - **Ceilings** per plan: how many timers an app keeps, and the least time between two calls of
//!   one app by its timers (Free: a minute).
#![no_std]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub mod due;
pub mod later;

/// The request headers of a call by a timer.
pub const H_TIMER: &str = "x-uno-spark-timer";
pub const H_TIMER_AT: &str = "x-uno-spark-timer-at";
pub const H_ATTEMPT: &str = "x-uno-spark-attempt";

/// Longest a one-shot timer may be set ahead.
const HORIZON_MS: u64 = 366 * 86_400_000;
const PATH_MAX: usize = 1024;
pub const BODY_MAX: usize = 16 << 10;
const ID_MAX: usize = 64;
/// The longest wait between two attempts.
const BACKOFF_MAX_MS: u64 = 30 * 60_000;

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_free: usize,
    pub max_paid: usize,
    /// Least time between two calls of one app by its timers, s.
    pub gap_free_s: u64,
    pub gap_paid_s: u64,
    /// Attempts of one firing before it is given up.
    pub retries: u32,
}

impl Limits {
    /// The product's numbers (docs/TIMERS_PUBLIC.md): Free 10 timers and a minute's gap, paid 100
    /// and a second, 5 attempts.
    pub const PRODUCT: Limits = Limits { max_free: 10, max_paid: 100, gap_free_s: 60, gap_paid_s: 1, retries: 5 };

    fn max(&self, free: bool) -> usize {
        if free { self.max_free } else { self.max_paid }
    }
    pub fn gap_ms(&self, free: bool) -> u64 {
        1000 * if free { self.gap_free_s } else { self.gap_paid_s }
    }
    pub fn view(&self, free: bool) -> Value {
        json!({"timers_per_app": self.max(free), "min_gap_s": self.gap_ms(free) / 1000, "attempts": self.retries})
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Timer {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron: Option<String>,
    /// When it is due (unix ms); for a retry, when the next attempt is.
    pub next_ms: u64,
    /// The moment this firing was for (unix ms): `x-uno-spark-timer-at`, the same on every attempt.
    pub for_ms: u64,
    pub path: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    /// Attempts of the current firing so far.
    #[serde(default)]
    pub attempts: u32,
}

/// One app's timers: the record a keeper stores.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AppTimers {
    pub account: u64,
    /// When a timer last started a call of this app (unix ms), for the gap.
    #[serde(default)]
    pub last_ms: u64,
    pub timers: Vec<Timer>,
}

/// One call to make: the app, its account, and the timer as it is now.
#[derive(Clone, Debug)]
pub struct Due {
    pub app: String,
    pub account: u64,
    pub timer: Timer,
}

/// The timers of many apps; see the crate's text.
#[derive(Default)]
pub struct Book {
    apps: BTreeMap<String, AppTimers>,
    /// (app, id) of timers whose call is under way.
    inflight: BTreeSet<(String, String)>,
    seq: u64,
    /// One app's record ([`Book::app_json`]) at most, if its keeper stores it in a bounded value
    /// (the node: `spark_proto::TIMERS_REC_MAX`): a set past it is 413.
    record_max: Option<usize>,
    /// The memory of all records together at most ([`cost`]), if the keeper holds the book in a
    /// bounded heap (the node: its manager's): a set or a merge that would grow the book past it
    /// is 507. Records read back ([`Book::load_app`]) are always taken — they were stored.
    budget: Option<usize>,
    /// With a budget: each app's [`cost`] as last measured, and their sum.
    sizes: BTreeMap<String, usize>,
    total: usize,
}

fn err(status: u16, error: &str, message: impl Into<String>) -> (u16, Value) {
    let code = match error {
        "not_found" => "not-found",
        "limit" => "limit",
        "off" => "denied",
        "too_large" => "too-large",
        "full" => "full",
        _ => "bad-arg",
    };
    (status, json!({"error": error, "code": code, "message": message.into()}))
}

/// The heap an app's record takes in a [`Book`], from its stored bytes and its timers: the bytes,
/// plus what the maps, strings and vectors around them take. Measured on the host
/// (`tests/heap.rs`: one small timer an app ≈ 810 bytes of heap for 170 stored, ten ≈ 2.8 KiB for
/// 1.35 KiB), with a margin.
pub fn cost(stored: usize, timers: usize) -> usize {
    stored + 640 + 128 * timers
}

/// What a call of the API did: its answer, and which app's record changed (store it).
pub struct Answer {
    pub status: u16,
    pub json: Value,
    pub changed: Option<String>,
}

impl Book {
    /// A book whose records are at most `n` bytes each.
    pub fn with_record_max(n: usize) -> Book {
        Book { record_max: Some(n), ..Default::default() }
    }

    /// A book whose records are at most `record` bytes each and `all` bytes together.
    pub fn with_bounds(record: usize, all: usize) -> Book {
        Book { record_max: Some(record), budget: Some(all), ..Default::default() }
    }

    /// The memory all records take together ([`cost`]), as last measured (0 without a budget).
    pub fn bytes(&self) -> usize {
        self.total
    }

    /// Measure `app`'s record again (with a budget only: it costs a serialisation).
    fn measure(&mut self, app: &str) {
        if self.budget.is_none() {
            return;
        }
        let now = self.apps.get(app).map_or(0, |a| serde_json::to_vec(a).map_or(0, |b| cost(b.len(), a.timers.len())));
        let was = if now == 0 { self.sizes.remove(app).unwrap_or(0) } else { self.sizes.insert(app.to_string(), now).unwrap_or(0) };
        self.total = self.total - was + now;
    }

    /// May an app's record (its [`cost`] `was` now) become `a`, `len` bytes stored? Answers the
    /// refusal (413 past the record's bound, 507 past the book's) or `None`. A record that does not
    /// grow is never refused by the book's.
    fn refuse(record_max: Option<usize>, budget: Option<usize>, total: usize, was: usize, a: &AppTimers, len: usize) -> Option<u16> {
        if record_max.is_some_and(|m| len > m) {
            return Some(413);
        }
        let now = cost(len, a.timers.len());
        if budget.is_some_and(|b| now > was && total - was + now > b) {
            return Some(507);
        }
        None
    }

    /// A whole book as [`Book::to_json`] wrote it.
    pub fn from_json(b: &[u8]) -> Result<Book, serde_json::Error> {
        Ok(Book { apps: serde_json::from_slice(b)?, ..Default::default() })
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(&self.apps).unwrap_or_default()
    }

    /// One app's record, `None` if it has no timers (the keeper deletes it).
    pub fn app_json(&self, app: &str) -> Option<Vec<u8>> {
        self.apps.get(app).map(|a| serde_json::to_vec(a).unwrap_or_default())
    }

    /// Put back one app's record as [`Book::app_json`] wrote it (a keeper's start).
    pub fn load_app(&mut self, app: &str, b: &[u8]) -> Result<(), serde_json::Error> {
        let a: AppTimers = serde_json::from_slice(b)?;
        if a.timers.is_empty() {
            self.apps.remove(app);
        } else {
            self.apps.insert(app.to_string(), a);
        }
        self.measure(app);
        Ok(())
    }

    /// One app's record as it is now (`None`: none).
    pub fn app(&self, app: &str) -> Option<&AppTimers> {
        self.apps.get(app)
    }

    /// The apps that have timers.
    pub fn apps(&self) -> impl Iterator<Item = &str> {
        self.apps.keys().map(String::as_str)
    }

    /// How many timers there are, all apps together (`/healthz`).
    pub fn count(&self) -> usize {
        self.apps.values().map(|a| a.timers.len()).sum()
    }

    /// The app's timers are gone with it. True if it had any.
    pub fn drop_app(&mut self, app: &str) -> bool {
        self.inflight.retain(|(a, _)| a != app);
        let had = self.apps.remove(app).is_some();
        self.measure(app);
        had
    }

    /// The routes of `env.TIMERS` (path of the reserved origin) and of the control API (the same,
    /// under `/v1/apps/{name}`): `POST /v1/timers`, `GET /v1/timers`, `GET|DELETE /v1/timers/{id}`.
    pub fn api(&mut self, limits: &Limits, account: u64, app: &str, free: bool, method: &str, path: &str, body: &[u8], now: u64) -> Answer {
        let (status, json, changed) = self.api_inner(limits, account, app, free, method, path, body, now);
        if changed {
            self.measure(app);
        }
        Answer { status, json, changed: changed.then(|| app.to_string()) }
    }

    fn api_inner(&mut self, limits: &Limits, account: u64, app: &str, free: bool, method: &str, path: &str, body: &[u8], now: u64) -> (u16, Value, bool) {
        let e = |(s, v): (u16, Value)| (s, v, false);
        if app.is_empty() || app.starts_with('_') {
            return e(err(403, "off", "timers are for deployed apps"));
        }
        let path = path.split('?').next().unwrap_or("");
        let rest = match path.strip_prefix("/v1/timers") {
            Some("" | "/") => None,
            Some(r) => match r.strip_prefix('/') {
                Some(id) if !id.contains('/') => Some(id),
                _ => return e(err(404, "not_found", format!("no route {path}: POST/GET /v1/timers, GET/DELETE /v1/timers/<id>"))),
            },
            None => return e(err(404, "not_found", format!("no route {path}: POST/GET /v1/timers, GET/DELETE /v1/timers/<id>"))),
        };
        match (method, rest) {
            ("POST" | "PUT", None) => self.set(limits, account, app, free, body, now),
            ("GET", None) => {
                let list: Vec<Value> = self.apps.get(app).filter(|a| a.account == account).map(|a| a.timers.iter().map(view).collect()).unwrap_or_default();
                (200, json!({"timers": list, "limits": limits.view(free)}), false)
            }
            ("GET", Some(id)) => match self.apps.get(app).filter(|a| a.account == account).and_then(|a| a.timers.iter().find(|t| t.id == id)) {
                Some(t) => (200, view(t), false),
                None => e(err(404, "not_found", format!("no timer {id:?}"))),
            },
            ("DELETE", Some(id)) => {
                let Some(a) = self.apps.get_mut(app).filter(|a| a.account == account) else { return e(err(404, "not_found", format!("no timer {id:?}"))) };
                let before = a.timers.len();
                a.timers.retain(|t| t.id != id);
                if a.timers.len() == before {
                    return e(err(404, "not_found", format!("no timer {id:?}")));
                }
                if a.timers.is_empty() {
                    self.apps.remove(app);
                }
                (200, json!({"deleted": id}), true)
            }
            _ => e(err(405, "bad_request", format!("{method} {path}: POST/GET /v1/timers, GET/DELETE /v1/timers/<id>"))),
        }
    }

    fn set(&mut self, limits: &Limits, account: u64, app: &str, free: bool, body: &[u8], now: u64) -> (u16, Value, bool) {
        let e = |(s, v): (u16, Value)| (s, v, false);
        let v: Value = match serde_json::from_slice(body) {
            Ok(v @ Value::Object(_)) => v,
            _ => return e(err(400, "bad_request", "the body is a JSON object: {\"in_s\": 60} or {\"at\": <unix ms>} or {\"cron\": \"*/5 * * * *\"}, with path, method, body, id")),
        };
        let given = ["at", "in_s", "cron"].iter().filter(|k| v.get(**k).is_some_and(|x| !x.is_null())).count();
        if given != 1 {
            return e(err(400, "bad_request", "exactly one of at (unix ms), in_s (seconds from now) or cron (\"min hour day month weekday\", UTC)"));
        }
        let (cron, next_ms) = if let Some(c) = v.get("cron").and_then(|c| c.as_str()) {
            let parsed = match Cron::parse(c) {
                Ok(p) => p,
                Err(m) => return e(err(400, "bad_request", format!("cron {c:?}: {m}"))),
            };
            match parsed.next_after(now) {
                Some(t) => (Some(c.trim().to_string()), t),
                None => return e(err(400, "bad_request", format!("cron {c:?} never fires"))),
            }
        } else if let Some(at) = v.get("at") {
            match at.as_u64() {
                Some(t) if t <= now + HORIZON_MS => (None, t.max(now)),
                _ => return e(err(400, "bad_request", "at: unix time in milliseconds, at most a year ahead")),
            }
        } else {
            match v.get("in_s").and_then(|x| x.as_f64()) {
                Some(s) if (0.0..=(HORIZON_MS / 1000) as f64).contains(&s) => (None, now + (s * 1000.0) as u64),
                _ => return e(err(400, "bad_request", "in_s: seconds from now, 0 to a year")),
            }
        };
        let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("/");
        if !path_ok(path) {
            return e(err(400, "bad_request", "path: starts with /, no spaces, at most 1024 characters"));
        }
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("POST").to_ascii_uppercase();
        if !method_ok(&method) {
            return e(err(400, "bad_request", "method: GET, POST, PUT, PATCH or DELETE"));
        }
        let body = match v.get("body") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
        };
        if body.len() > BODY_MAX {
            return e(err(400, "bad_request", format!("body: at most {BODY_MAX} bytes; keep the data in KV and send its key")));
        }
        let id = match v.get("id").and_then(|i| i.as_str()) {
            Some(id) if id_ok(id) => id.to_string(),
            Some(_) => return e(err(400, "bad_request", "id: 1 to 64 of A-Z a-z 0-9 - _ . :")),
            None => {
                self.seq += 1;
                format!("t{now:x}{:x}", self.seq - 1)
            }
        };
        let t = Timer { id: id.clone(), cron, next_ms, for_ms: next_ms, path: path.to_string(), method, body, attempts: 0 };
        let a = self.apps.entry(app.to_string()).or_default();
        if a.account != account {
            // The name was someone else's (deleted since): nothing of theirs is kept.
            *a = AppTimers { account, ..Default::default() };
        }
        let answer = view(&t);
        let old = match a.timers.iter().position(|x| x.id == id) {
            Some(i) => Some(core::mem::replace(&mut a.timers[i], t)),
            None if a.timers.len() >= limits.max(free) => {
                let n = a.timers.len();
                if n == 0 {
                    self.apps.remove(app);
                }
                return e(err(429, "limit", format!("this app has {n} timers, the most its plan allows; delete one or use a cron schedule")));
            }
            None => {
                a.timers.push(t);
                None
            }
        };
        if self.record_max.is_some() || self.budget.is_some() {
            let len = serde_json::to_vec(&*a).map_or(usize::MAX, |b| b.len());
            let was = self.sizes.get(app).copied().unwrap_or(0);
            if let Some(status) = Self::refuse(self.record_max, self.budget, self.total, was, a, len) {
                match old {
                    Some(o) => {
                        if let Some(x) = a.timers.iter_mut().find(|x| x.id == id) {
                            *x = o;
                        }
                    }
                    None => {
                        a.timers.pop();
                    }
                }
                if a.timers.is_empty() {
                    self.apps.remove(app);
                }
                return e(if status == 413 {
                    err(413, "too_large", format!("this app's timers take more than {} KiB together on its node; keep the data in KV and send its key", self.record_max.unwrap_or(0) >> 10))
                } else {
                    err(507, "full", "the node holds as many timers as it can, all apps together; delete some, keep the data in KV, or try later")
                });
            }
        }
        (201, answer, true)
    }

    /// The calls to make now, at most `max`, at most one per app, and marks them under way. The
    /// attempt is noted here, before it is made: store the apps of the answer before calling
    /// (at least once). `free(account)`: the gap of its plan.
    pub fn take_due(&mut self, limits: &Limits, now: u64, max: usize, free: impl Fn(u64) -> bool) -> Vec<Due> {
        let mut out = Vec::new();
        if max == 0 {
            return out;
        }
        for (name, a) in self.apps.iter_mut() {
            if out.len() >= max {
                break;
            }
            if a.timers.iter().any(|t| self.inflight.contains(&(name.clone(), t.id.clone()))) {
                continue;
            }
            if now < a.last_ms.saturating_add(limits.gap_ms(free(a.account))) {
                continue;
            }
            let Some(t) = a.timers.iter_mut().filter(|t| t.next_ms <= now).min_by_key(|t| t.next_ms) else { continue };
            t.attempts += 1;
            a.last_ms = now;
            self.inflight.insert((name.clone(), t.id.clone()));
            out.push(Due { app: name.clone(), account: a.account, timer: t.clone() });
        }
        out
    }

    /// The end of a call by a timer: `status` of the app's answer. Answers what to note in the
    /// app's log, if anything; the app's record changed (store it) unless it had no such timer.
    pub fn finish(&mut self, limits: &Limits, d: &Due, status: u16, now: u64) -> (bool, Option<String>) {
        self.inflight.remove(&(d.app.clone(), d.timer.id.clone()));
        let again = status == 429 || (500..600).contains(&status) && status != 501;
        let Some(a) = self.apps.get_mut(&d.app) else { return (false, None) };
        let Some(i) = a.timers.iter().position(|t| t.id == d.timer.id && t.for_ms == d.timer.for_ms) else { return (false, None) };
        let t = &mut a.timers[i];
        let mut note = None;
        let mut gone = false;
        if again && t.attempts < limits.retries {
            let wait = (60_000u64 << (t.attempts - 1).min(10)).min(BACKOFF_MAX_MS);
            t.next_ms = now + wait;
            note = Some(format!("timer {}: the call answered {status}; attempt {} of {} in {} s", t.id, t.attempts + 1, limits.retries, wait / 1000));
        } else {
            if again {
                note = Some(format!("timer {}: the call answered {status} {} times; this firing is given up", t.id, t.attempts));
            }
            match t.cron.as_deref().and_then(|c| Cron::parse(c).ok()).and_then(|c| c.next_after(now)) {
                Some(next) => {
                    t.next_ms = next;
                    t.for_ms = next;
                    t.attempts = 0;
                }
                None => {
                    a.timers.remove(i);
                    gone = true;
                }
            }
        }
        if a.timers.is_empty() {
            self.apps.remove(&d.app);
        }
        if gone {
            // Only a timer's end changes the record's size much (a firing changes its numbers).
            self.measure(&d.app);
        }
        (true, note)
    }

    /// Timers of `app` kept elsewhere meanwhile, added to its own (the node, from the VPS that
    /// kept the app's timers while the node was away: spare cells, an app not on the node). One with
    /// an id the app has here replaces it — the keeper elsewhere only has what the app set there,
    /// later. Past the plan's count or the record's bound the rest are not taken. A record of
    /// another account under the name is replaced, as [`Book::api`] does. Answers (taken, not taken).
    pub fn merge_app(&mut self, limits: &Limits, app: &str, from: AppTimers, free: bool) -> (usize, usize) {
        let max = limits.max(free);
        let (record_max, budget) = (self.record_max, self.budget);
        let was = self.sizes.get(app).copied().unwrap_or(0);
        let total = self.total;
        let a = self.apps.entry(app.to_string()).or_default();
        if a.account != from.account {
            *a = AppTimers { account: from.account, ..Default::default() };
        }
        a.last_ms = a.last_ms.max(from.last_ms);
        let fits = |a: &AppTimers| {
            (record_max.is_none() && budget.is_none()) || serde_json::to_vec(a).is_ok_and(|b| Self::refuse(record_max, budget, total, was, a, b.len()).is_none())
        };
        let (mut taken, mut left) = (0, 0);
        for t in from.timers {
            if !timer_ok(&t) {
                left += 1;
                continue;
            }
            match a.timers.iter().position(|x| x.id == t.id) {
                Some(i) => {
                    let old = core::mem::replace(&mut a.timers[i], t);
                    if fits(a) {
                        taken += 1;
                    } else {
                        a.timers[i] = old;
                        left += 1;
                    }
                }
                None if a.timers.len() >= max => left += 1,
                None => {
                    a.timers.push(t);
                    if fits(a) {
                        taken += 1;
                    } else {
                        a.timers.pop();
                        left += 1;
                    }
                }
            }
        }
        if a.timers.is_empty() {
            self.apps.remove(app);
        }
        self.measure(app);
        (taken, left)
    }

    /// Is the call of `app`'s timer `id` that [`Book::take_due`] gave still under way (not ended by
    /// [`Book::finish`], not dropped with its app)? A keeper that stores the attempt before making
    /// the call (the node: the store's answer comes later) asks before it calls.
    pub fn is_inflight(&self, app: &str, id: &str) -> bool {
        self.inflight.iter().any(|(a, i)| a == app && i == id)
    }

    /// The soonest moment one of `app`'s timers is due (unix ms).
    pub fn next_due_of(&self, app: &str) -> Option<u64> {
        self.apps.get(app).and_then(|a| a.timers.iter().map(|t| t.next_ms).min())
    }

    /// The soonest moment a timer is due (unix ms), for a keeper that sleeps until then.
    pub fn next_due(&self) -> Option<u64> {
        self.apps.values().flat_map(|a| a.timers.iter().map(|t| t.next_ms)).min()
    }
}

fn path_ok(path: &str) -> bool {
    path.starts_with('/') && path.len() <= PATH_MAX && !path.chars().any(|c| c.is_control() || c == ' ')
}

fn method_ok(m: &str) -> bool {
    matches!(m, "GET" | "POST" | "PUT" | "PATCH" | "DELETE")
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= ID_MAX && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

/// What [`Book::api`] would have taken: a timer from elsewhere ([`Book::merge_app`]) is held to the
/// same rules (review 11.11: a record of the VPS with any path, method or cron was taken as it was).
fn timer_ok(t: &Timer) -> bool {
    id_ok(&t.id) && path_ok(&t.path) && method_ok(&t.method) && t.body.len() <= BODY_MAX && t.cron.as_deref().is_none_or(|c| Cron::parse(c).is_ok())
}

pub fn view(t: &Timer) -> Value {
    let mut v = json!({"id": t.id, "next_at": t.next_ms, "path": t.path, "method": t.method});
    if let Some(c) = &t.cron {
        v["cron"] = json!(c);
    }
    if t.attempts > 0 {
        v["attempts"] = json!(t.attempts);
    }
    v
}

// ------------------------------------------------------------------ cron

/// A five-field cron schedule in UTC: `minute hour day-of-month month day-of-week`, each `*`,
/// `*/n`, `a`, `a-b`, `a-b/n` or a list of those; Sunday is 0 or 7. As in cron, when both days
/// are restricted either one matching is enough. `@hourly`, `@daily`, `@weekly`, `@monthly`,
/// `@yearly` stand for the usual lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    min: u64,
    hour: u64,
    dom: u64,
    mon: u64,
    dow: u64,
    dom_any: bool,
    dow_any: bool,
}

fn field(s: &str, lo: u32, hi: u32) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, st)) => (r, st.parse::<u32>().ok().filter(|&n| n > 0).ok_or_else(|| format!("bad step in {part:?}"))?),
            None => (part, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            (a.parse().map_err(|_| format!("bad number in {part:?}"))?, b.parse().map_err(|_| format!("bad number in {part:?}"))?)
        } else {
            let a: u32 = range.parse().map_err(|_| format!("bad number in {part:?}"))?;
            (a, if part.contains('/') { hi } else { a })
        };
        if a < lo || b > hi || a > b {
            return Err(format!("{part:?} is outside {lo}-{hi}"));
        }
        let mut x = a;
        while x <= b {
            bits |= 1 << x;
            x += step;
        }
    }
    Ok((bits, s == "*"))
}

impl Cron {
    pub fn parse(s: &str) -> Result<Cron, String> {
        let s = s.trim();
        let line = match s {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            _ => s,
        };
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 5 {
            return Err("five fields: minute hour day-of-month month day-of-week (UTC)".into());
        }
        let (min, _) = field(f[0], 0, 59)?;
        let (hour, _) = field(f[1], 0, 23)?;
        let (dom, dom_any) = field(f[2], 1, 31)?;
        let (mon, _) = field(f[3], 1, 12)?;
        let (mut dow, dow_any) = field(f[4], 0, 7)?;
        if dow & (1 << 7) != 0 {
            dow = (dow | 1) & !(1 << 7);
        }
        Ok(Cron { min, hour, dom, mon, dow, dom_any, dow_any })
    }

    fn day_ok(&self, d: u32, wd: u32) -> bool {
        let dm = self.dom & (1 << d) != 0;
        let wm = self.dow & (1 << wd) != 0;
        match (self.dom_any, self.dow_any) {
            (true, true) => true,
            (true, false) => wm,
            (false, true) => dm,
            (false, false) => dm || wm,
        }
    }

    /// The first minute strictly after `ms` (unix ms) the schedule fires at; `None` if it does
    /// not within eight years (a date that never comes, such as 30 February).
    pub fn next_after(&self, ms: u64) -> Option<u64> {
        let mut t = (ms / 60_000 + 1) * 60; // seconds, on a minute
        let end = t + 8 * 366 * 86_400;
        while t < end {
            let days = t / 86_400;
            let (y, m, d) = civil(days as i64);
            if self.mon & (1 << m) == 0 {
                let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
                t = days_from_civil(ny, nm, 1) as u64 * 86_400;
                continue;
            }
            if !self.day_ok(d, ((days + 4) % 7) as u32) {
                t = (days + 1) * 86_400;
                continue;
            }
            if self.hour & (1 << ((t % 86_400) / 3600)) == 0 {
                t = (t / 3600 + 1) * 3600;
                continue;
            }
            if self.min & (1 << ((t % 3600) / 60)) == 0 {
                t += 60;
                continue;
            }
            return Some(t * 1000);
        }
        None
    }
}

/// (year, month 1-12, day 1-31) of a day since 1970-01-01 (H. Hinnant's civil_from_days).
#[doc(hidden)]
pub fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[doc(hidden)]
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-10-30 21:55:00 UTC, a Friday.
    const T0: u64 = 1_793_397_300_000;

    fn limits() -> Limits {
        Limits { max_free: 2, max_paid: 100, gap_free_s: 60, gap_paid_s: 1, retries: 3 }
    }

    fn at(y: i64, m: u32, d: u32, h: u64, mi: u64) -> u64 {
        (days_from_civil(y, m, d) as u64 * 86_400 + h * 3600 + mi * 60) * 1000
    }

    #[test]
    fn calendar_round_trips() {
        assert_eq!(at(2026, 10, 30, 21, 55), T0);
        for z in [-1000i64, 0, 59, 60, 365, 10_957, 20_756, 25_000, 100_000] {
            let (y, m, d) = civil(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(days_from_civil(2028, 2, 29)), (2028, 2, 29));
    }

    #[test]
    fn cron_finds_the_next_minute() {
        let c = |s: &str| Cron::parse(s).unwrap().next_after(T0).unwrap();
        assert_eq!(c("* * * * *"), at(2026, 10, 30, 21, 56));
        assert_eq!(c("*/5 * * * *"), at(2026, 10, 30, 22, 0));
        assert_eq!(c("0 9 * * *"), at(2026, 10, 31, 9, 0));
        assert_eq!(c("@hourly"), at(2026, 10, 30, 22, 0));
        assert_eq!(c("30 8 * * 1-5"), at(2026, 11, 2, 8, 30), "Saturday and Sunday skipped");
        assert_eq!(c("0 0 * * 7"), at(2026, 11, 1, 0, 0), "7 is Sunday");
        assert_eq!(c("0 0 1 * *"), at(2026, 11, 1, 0, 0));
        assert_eq!(c("0 0 29 2 *"), at(2028, 2, 29, 0, 0));
        assert_eq!(c("15,45 10-12 * 1 *"), at(2027, 1, 1, 10, 15));
        // Both days restricted: either matches (the 13th, or any Friday).
        assert_eq!(c("0 12 13 * 5"), at(2026, 11, 6, 12, 0), "a Friday before the 13th");
        assert_eq!(c("0 12 2 * 3"), at(2026, 11, 2, 12, 0), "the 2nd (a Monday) before a Wednesday");
        assert_eq!(Cron::parse("0 0 30 2 *").unwrap().next_after(T0), None);
        for bad in ["", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "a * * * *", "5-1 * * * *"] {
            assert!(Cron::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_book_kept_per_app_comes_back_whole() {
        let l = limits();
        let mut b = Book::default();
        let post = |b: &mut Book, app: &str, body: &str| b.api(&l, 7, app, true, "POST", "/v1/timers", body.as_bytes(), T0);
        let a = post(&mut b, "bot", r#"{"in_s": 0, "id": "a"}"#);
        assert_eq!((a.status, a.changed.as_deref()), (201, Some("bot")));
        post(&mut b, "bot", r#"{"cron": "0 9 * * *", "id": "c", "body": {"k": 1}}"#);
        let full = post(&mut b, "bot", r#"{"in_s": 5}"#);
        assert_eq!((full.status, full.changed), (429, None), "Free keeps 2 here; nothing to store");
        assert_eq!(b.api(&l, 7, "bot", true, "GET", "/v1/timers", b"", T0).changed, None);
        let d = b.take_due(&l, T0, 8, |_| true);
        assert_eq!((d.len(), d[0].timer.attempts), (1, 1));
        assert!(b.is_inflight("bot", "a") && !b.is_inflight("bot", "c") && !b.is_inflight("other", "a"));
        // The keeper stored the record after take_due; a restart reads it back with the attempt.
        let rec = b.app_json("bot").unwrap();
        let mut b2 = Book::default();
        b2.load_app("bot", &rec).unwrap();
        assert_eq!(b2.app("bot"), b.app("bot"));
        assert_eq!(b2.next_due(), Some(T0));
        let d2 = b2.take_due(&l, T0 + 60_000, 8, |_| true);
        assert_eq!((d2[0].timer.id.as_str(), d2[0].timer.attempts), ("a", 2), "at least once");
        assert!(b2.is_inflight("bot", "a"));
        assert_eq!(b2.finish(&l, &d2[0], 200, T0 + 60_000), (true, None));
        assert!(!b2.is_inflight("bot", "a"), "ended: not under way any more");
        assert!(b.drop_app("bot") && !b.is_inflight("bot", "a"), "dropped with its app");
        assert_eq!(b2.count(), 1);
        assert_eq!(b2.app("bot").unwrap().timers[0].body, r#"{"k":1}"#);
        // The whole book round-trips too, and an app's timers go with it.
        let mut b3 = Book::from_json(&b2.to_json()).unwrap();
        assert_eq!(b3.app("bot"), b2.app("bot"));
        assert!(b3.drop_app("bot") && b3.app_json("bot").is_none() && !b3.drop_app("bot"));
    }

    #[test]
    fn timers_kept_elsewhere_meanwhile_are_added_to_the_apps_own() {
        let l = limits(); // Free: 2
        let mut node = Book::default();
        let post = |b: &mut Book, body: &str| assert_eq!(b.api(&l, 7, "bot", false, "POST", "/v1/timers", body.as_bytes(), T0).status, 201);
        post(&mut node, r#"{"in_s": 60, "id": "daily", "path": "/old"}"#);
        post(&mut node, r#"{"in_s": 60, "id": "mine"}"#);
        // the VPS's spare cells, while the node was away: the app set "daily" again and two more
        let mut vps = Book::default();
        post(&mut vps, r#"{"in_s": 120, "id": "daily", "path": "/new"}"#);
        post(&mut vps, r#"{"in_s": 120, "id": "x"}"#);
        post(&mut vps, r#"{"in_s": 120, "id": "y"}"#);
        let rec: AppTimers = serde_json::from_slice(&vps.app_json("bot").unwrap()).unwrap();
        assert_eq!(node.merge_app(&l, "bot", rec.clone(), false), (3, 0));
        let ids = |b: &Book| b.app("bot").unwrap().timers.iter().map(|t| (t.id.clone(), t.path.clone())).collect::<Vec<_>>();
        assert_eq!(ids(&node), [("daily".into(), "/new".into()), ("mine".into(), "/".into()), ("x".into(), "/".into()), ("y".into(), "/".into())]);
        assert_eq!(node.merge_app(&l, "bot", rec.clone(), false), (3, 0), "again: the same, nothing doubled");
        assert_eq!(node.count(), 4);
        // Free keeps 2: the replacement is taken, the new ones past the plan are not
        let mut free = Book::default();
        assert_eq!(free.api(&l, 7, "bot", true, "POST", "/v1/timers", br#"{"in_s": 60, "id": "daily"}"#, T0).status, 201);
        assert_eq!(free.merge_app(&l, "bot", rec.clone(), true), (2, 1));
        assert_eq!(free.app("bot").unwrap().timers.len(), 2);
        // into nothing: all of it; another account's record under the name is not mixed in
        let mut empty = Book::default();
        assert_eq!(empty.merge_app(&l, "bot", rec.clone(), false), (3, 0));
        let mut other = Book::default();
        assert_eq!(other.api(&l, 9, "bot", false, "POST", "/v1/timers", br#"{"in_s": 60, "id": "theirs"}"#, T0).status, 201);
        assert_eq!(other.merge_app(&l, "bot", rec, false), (3, 0));
        assert!(other.app("bot").unwrap().account == 7 && other.app("bot").unwrap().timers.iter().all(|t| t.id != "theirs"));
        // a bounded record takes what fits
        let mut small = Book::with_record_max(300);
        let mut big = Book::default();
        for i in 0..4 {
            post(&mut big, &alloc::format!(r#"{{"in_s": 60, "id": "b{i}", "body": "{}"}}"#, "z".repeat(60)));
        }
        let (taken, left) = small.merge_app(&l, "bot", serde_json::from_slice(&big.app_json("bot").unwrap()).unwrap(), false);
        assert!(taken >= 1 && left >= 1 && taken + left == 4 && small.app_json("bot").unwrap().len() <= 300, "{taken} {left}");
        // what the API would not have taken is not taken from elsewhere either
        let ok = Timer { id: "ok".into(), cron: None, next_ms: T0, for_ms: T0, path: "/".into(), method: "POST".into(), body: String::new(), attempts: 0 };
        let bad = [
            Timer { id: "".into(), ..ok.clone() },
            Timer { id: "a/b".into(), ..ok.clone() },
            Timer { path: "no-slash".into(), ..ok.clone() },
            Timer { path: "/a b".into(), ..ok.clone() },
            Timer { method: "CONNECT".into(), ..ok.clone() },
            Timer { body: "x".repeat(BODY_MAX + 1), ..ok.clone() },
            Timer { cron: Some("not a cron".into()), ..ok.clone() },
        ];
        let mut timers: Vec<Timer> = bad.iter().enumerate().map(|(i, t)| Timer { id: if t.id == "ok" { alloc::format!("b{i}") } else { t.id.clone() }, ..t.clone() }).collect();
        timers.push(ok);
        let mut node = Book::default();
        assert_eq!(node.merge_app(&l, "bot", AppTimers { account: 7, last_ms: 0, timers }, false), (1, 7));
        assert_eq!(node.app("bot").unwrap().timers.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["ok"]);
    }

    #[test]
    fn a_bounded_record_refuses_what_would_not_fit() {
        let l = Limits { max_free: 100, ..limits() };
        let mut b = Book::with_record_max(4096);
        let big = |id: &str, n: usize| alloc::format!(r#"{{"in_s": 60, "id": "{id}", "body": "{}"}}"#, "x".repeat(n));
        let post = |b: &mut Book, body: &str| b.api(&l, 7, "bot", true, "POST", "/v1/timers", body.as_bytes(), T0);
        assert_eq!(post(&mut b, &big("a", 1500)).status, 201);
        assert_eq!(post(&mut b, &big("b", 1500)).status, 201);
        let r = post(&mut b, &big("c", 1500));
        assert_eq!((r.status, r.json["code"].as_str(), r.changed), (413, Some("too-large"), None), "{}", r.json);
        let r = post(&mut b, &big("a", 3000));
        assert_eq!(r.status, 413, "a replacement that does not fit keeps the old one");
        assert_eq!(b.app("bot").unwrap().timers.iter().map(|t| (t.id.as_str(), t.body.len())).collect::<Vec<_>>(), [("a", 1500), ("b", 1500)]);
        assert!(b.app_json("bot").unwrap().len() <= 4096);
        let mut one = Book::with_record_max(100);
        assert_eq!(post(&mut one, &big("z", 200)).status, 413);
        assert!(one.app("bot").is_none(), "nothing kept of a first timer that does not fit");
    }

    #[test]
    fn a_bounded_book_refuses_to_grow_past_its_bytes() {
        let l = Limits { max_free: 100, ..limits() };
        let big = |id: &str, n: usize| alloc::format!(r#"{{"in_s": 60, "id": "{id}", "body": "{}"}}"#, "x".repeat(n));
        let post = |b: &mut Book, app: &str, body: &str| b.api(&l, 7, app, true, "POST", "/v1/timers", body.as_bytes(), T0);
        let mut b = Book::with_bounds(8192, 5000 + 3 * 768);
        assert_eq!(post(&mut b, "a", &big("1", 1500)).status, 201);
        assert_eq!(post(&mut b, "b", &big("1", 1500)).status, 201);
        let sum = |b: &Book| b.apps().map(|a| cost(b.app_json(a).unwrap().len(), b.app(a).unwrap().timers.len())).sum::<usize>();
        assert_eq!(b.bytes(), sum(&b));
        // a third app's timer would take the book past its bound: refused, nothing kept
        let r = post(&mut b, "c", &big("1", 2500));
        assert_eq!((r.status, r.json["code"].as_str(), r.changed), (507, Some("full"), None), "{}", r.json);
        assert!(b.app("c").is_none() && b.bytes() == sum(&b));
        // growing an app's own record is refused the same; one that does not grow is not
        assert_eq!(post(&mut b, "a", &big("2", 2600)).status, 507);
        assert_eq!(post(&mut b, "a", &big("1", 1400)).status, 201, "smaller: taken");
        assert_eq!(post(&mut b, "a", &big("1", 1400)).status, 201, "the same size: taken");
        // deleting makes room
        assert_eq!(b.api(&l, 7, "b", true, "DELETE", "/v1/timers/1", b"", T0).status, 200);
        assert_eq!(b.bytes(), sum(&b));
        assert_eq!(post(&mut b, "c", &big("1", 2500)).status, 201);
        // a merge takes what fits the book
        let mut vps = Book::default();
        for i in 0..4 {
            assert_eq!(post(&mut vps, "d", &big(&alloc::format!("{i}"), 300)).status, 201);
        }
        let rec: AppTimers = serde_json::from_slice(&vps.app_json("d").unwrap()).unwrap();
        let (taken, left) = b.merge_app(&l, "d", rec, true);
        assert!(taken >= 1 && left >= 1 && taken + left == 4, "{taken} {left}");
        assert!(b.bytes() <= 5000 + 3 * 768 && b.bytes() == sum(&b));
        // records read back are always taken (they were stored), and counted
        let mut again = Book::with_bounds(4096, 100);
        again.load_app("a", &b.app_json("a").unwrap()).unwrap();
        assert!(again.app("a").is_some() && again.bytes() == cost(b.app_json("a").unwrap().len(), 1));
        assert_eq!(post(&mut again, "z", &big("1", 10)).status, 507);
        // a timer's end and its app's drop give the bytes back
        let d = b.take_due(&l, T0 + 61_000, 16, |_| false);
        for x in &d {
            b.finish(&l, x, 200, T0 + 61_000);
        }
        assert_eq!(b.bytes(), sum(&b));
        b.drop_app("c");
        assert_eq!(b.bytes(), sum(&b));
    }
}
