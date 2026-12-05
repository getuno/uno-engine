// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Executes host calls of one invocation on the gateway side (implements `spark_core::host::HostIo`).
//! Checks bindings (which KV namespaces, databases, storage, AI the Spark declared), per-call
//! limits of the tariff, monthly KV quota, then dispatches to the data services.

use crate::backends::{Ai, Db, Kv, KvOp, KvQuota, Space, SpaceAction, SpaceCaller, Storage};
use crate::exit_ip::{self, ExitIp, Via};
use crate::fetch::{FetchResult, Fetcher};
use crate::meter::Meter;
use crate::plan::{Plan, SparkLimits};
use crate::secrets::Secrets;
use crate::kv_batch;
use crate::timers::{self, Timers};
use crate::uno_machines::{self, UnoMachines};
use crate::{STREAM_HEADER, StreamSlot, UpStream};
use serde::Deserialize;
use serde_json::{Value, json};
use spark_core::host::HostIo;
use spark_proto::{ErrCode, HostCall, HostReply, HostResult, OpClass, ReqHead, RespHead};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A deployed Spark as the route table knows it.
pub struct Spark {
    pub account: u64,
    pub name: String,
    pub plan: Plan,
    pub env: HashMap<String, String>,
    pub secrets: Secrets,
    pub kv: Vec<String>,
    pub dbs: Vec<String>,
    pub storage: bool,
    pub ai: bool,
    /// TESTS ONLY, never set in production: replace the tariff's per-call CPU limit (ms), so that
    /// functional checks do not depend on the speed of the machine that runs them. Under QEMU TCG
    /// a cell runs 30–100× slower than on hardware, and a slow host CPU (a 2016 Xeon) runs the
    /// heaviest test handlers of JS/Python past Free's 10 ms. The CPU-limit checks themselves run
    /// without it, at the tariff's exact figure.
    pub dev_cpu_ms: Option<u64>,
    /// TESTS ONLY: replace the per-cell memory ceiling sent to a remote cell system (bytes), to
    /// exercise the cell's own quota below the tariff's limit.
    pub dev_cell_mem: Option<u64>,
    /// "Always on" (docs/EVICTION.md): the cell system never evicts this Spark's warm cell, neither
    /// for being idle nor to free memory for others. A paid option; `false` unless the product
    /// says otherwise for this Spark.
    pub always_on: bool,
    /// TESTS ONLY: replace the tariff's idle time (`plan::idle_ms`, ms) sent to a remote cell
    /// system, so that eviction checks do not wait a minute.
    pub dev_idle_ms: Option<u32>,
    /// The KV namespace the bound ones are kept in, instead of their own names: code run with
    /// `POST /v1/run` of spark-serve binds `default` (`env.KV`) and keeps it in the account's
    /// `_run`, apart from the account's apps. `None`: each bound namespace under its own name.
    pub kv_space: Option<String>,
    /// Clean exit IP (`exit_ip`): the country this Spark's outgoing `fetch` goes out from (`DE`),
    /// unless a request's `X-Uno-Exit-IP` says otherwise; `None` — the gateway's own address.
    pub exit_ip: Option<String>,
    /// The function's ceiling for Uno Foundation spaces: the `ticket` line of its manifest
    /// (`"read:shop:main, op:shop/mark_paid"`, docs-draft/manifest.md). `None`: no `space.*` at
    /// all (`DENIED` without asking the Guardian).
    pub space_ticket: Option<String>,
}

pub struct Services {
    pub kv: Arc<dyn Kv>,
    pub storage: Arc<dyn Storage>,
    pub db: Arc<dyn Db>,
    pub ai: Arc<dyn Ai>,
    pub fetch: Fetcher,
    /// `env.UNO` (`uno_machines`): a `fetch` to its reserved origin is answered here, never sent.
    pub machines: Arc<UnoMachines>,
    /// `env.TIMERS` (`timers`): the same for its origin; `None` — timers are off on this front.
    pub timers: Option<Arc<dyn Timers>>,
    /// Clean exit IP for `fetch` (`exit_ip`); `None` — not on this front: a request that asks
    /// for an exit address is refused, never sent from the gateway's own address instead.
    pub exit: Option<Arc<ExitIp>>,
    /// The Guardian of Uno Foundation spaces (`space.*`); `NoSpace` where there is none.
    pub space: Arc<dyn Space>,
}

#[derive(Default, Debug, Clone)]
pub struct CallCounts {
    pub subrequests: u32,
    pub kv: u32,
}

pub type LogSink = Arc<Mutex<Vec<(u8, String)>>>;

/// What the host calls of one invocation add to the accounting. Counted here, on the trusted
/// side, and shared with the gateway (the executor itself is moved into the cell runner).
#[derive(Default, Debug)]
pub struct IoStats {
    /// Bytes of outgoing `fetch` requests that were sent: URL, headers, body.
    pub egress: AtomicU64,
    pub kv_reads: AtomicU64,
    pub kv_writes: AtomicU64,
}

pub struct GwIo {
    pub spark: Arc<Spark>,
    pub svc: Arc<Services>,
    pub meter: Arc<Meter>,
    pub limits: SparkLimits,
    /// Per-invocation random value that makes secret placeholders unique.
    pub nonce: String,
    pub counts: CallCounts,
    pub logs: LogSink,
    /// The account is on the Free tariff (marks outgoing `fetch` for abuse reports).
    pub free: bool,
    pub stats: Arc<IoStats>,
    /// Meter CPU by this thread's CPU time ([`ThreadMeter`]): the in-process cell only, where
    /// the invocation runs on the calling thread from start to end (`Gateway::set_thread_cpu`).
    pub thread_cpu: Option<ThreadMeter>,
    /// Where a streamed `fetch` of this call leaves its body, and how long a stream may run
    /// (`Gateway::set_stream_max`); `None`: streams are off, such a `fetch` is an ordinary one.
    pub stream: Option<(StreamSlot, Duration)>,
    /// Requests of this call started with `FetchStart` and not collected yet (parallel fetch).
    pub fetches: Fetches,
    /// The exit country of this call's `fetch` when a request does not name one: the Spark's
    /// setting, or the one `POST /v1/run` was given (`Gateway::handle_exit`).
    pub exit_default: Option<String>,
    /// The user's ticket (`Authorization: Bearer …` of the request), passed to the Guardian with
    /// `space.*` calls of a function that has a ceiling; the Guardian decides whether it is one.
    pub user_ticket: Option<String>,
    /// The invocation's id as the Guardian records it (random, not the secrets' nonce).
    pub invocation: String,
}

/// The started requests of one call (docs/PARALLEL_FETCH_PLAN.md, option C). A request is
/// "in flight" for the plan's parallel limit from its start until the guest collects its answer
/// (`FetchWait`) or drops it (`FetchDrop`): an answer that arrived and waits here still holds
/// memory, so it still counts.
pub struct Fetches {
    inflight: HashMap<u32, Inflight>,
    /// Answers that arrived and were not asked for yet.
    ready: HashMap<u32, FetchResult>,
    done_tx: Sender<(u32, FetchResult)>,
    done_rx: Receiver<(u32, FetchResult)>,
    next_id: u32,
}

struct Inflight {
    /// Bytes of the request (URL, headers, body), for `IoStats::egress` once it has an answer.
    sent: u64,
    /// The call's wall budget when it started (the timeout note compares the front's ceiling with it).
    wall_left: Duration,
    /// Set when nobody will take the answer: its thread skips reading the body.
    cancel: Arc<AtomicBool>,
}

impl Default for Fetches {
    fn default() -> Fetches {
        let (done_tx, done_rx) = channel();
        Fetches { inflight: HashMap::new(), ready: HashMap::new(), done_tx, done_rx, next_id: 1 }
    }
}

impl Drop for Fetches {
    /// The call is over: the threads of its unfinished requests need not read their bodies.
    /// Nothing to join, each one ends by its own deadline (the call's wall budget at most).
    fn drop(&mut self) {
        for f in self.inflight.values() {
            f.cancel.store(true, Ordering::Release);
        }
    }
}

/// CPU time (µs) the calling thread has run, monotonic for that thread; waits and time spent
/// preempted by other work do not advance it.
pub fn thread_cpu_us() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: a valid clock id and a valid out pointer; the call has no other effect.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    if rc != 0 {
        return 0;
    }
    ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1000
}

/// The in-process cell's CPU meter: this thread's CPU time since the invocation's first reading,
/// the way a cell system's platform meter counts from the invocation's start (`spark-core` takes
/// the start-up's CPU as the meter's whole figure). The thread is a pooled one that ran other
/// calls before; their CPU is not this invocation's. (Seen on a test gateway: after ~5 min of a
/// call a second, a reused thread had run 4 s, and every start-up on it was over its allowance,
/// 503 cpu_limit.)
#[derive(Debug, Default)]
pub struct ThreadMeter {
    zero: Option<u64>,
}

impl ThreadMeter {
    /// µs of this thread's CPU since the first reading (which is 0).
    pub fn read(&mut self) -> u64 {
        let now = thread_cpu_us();
        now.saturating_sub(*self.zero.get_or_insert(now))
    }
}

fn s(b: &[u8]) -> Result<&str, ErrCode> {
    std::str::from_utf8(b).map_err(|_| ErrCode::BadArg)
}

fn opts<T: for<'de> Deserialize<'de> + Default>(b: &[u8]) -> Result<T, ErrCode> {
    if b.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(b).map_err(|_| ErrCode::BadArg)
}

#[derive(Deserialize, Default)]
struct PutOpts {
    ttl: Option<u64>,
    if_version: Option<u64>,
}

#[derive(Deserialize, Default)]
struct ListOpts {
    #[serde(default)]
    prefix: String,
    cursor: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize, Default)]
struct UrlOpts {
    method: Option<String>,
    ttl: Option<u64>,
}

impl GwIo {
    /// Where this request goes out from (crate::exit_ip): its `X-Uno-Exit-IP` header (taken out,
    /// never sent) or the call's default. `None` — the gateway's own address. A request that asks
    /// for an exit address it cannot have is refused with the reason in the app's log, never
    /// sent from the data center instead.
    fn via_for(&self, head: &mut ReqHead) -> Result<Option<Via>, ErrCode> {
        let mut asked: Option<String> = None;
        head.headers.retain(|(k, v)| {
            if k.eq_ignore_ascii_case(exit_ip::EXIT_HEADER) {
                asked = Some(v.clone());
                false
            } else {
                true
            }
        });
        let country = match asked {
            Some(v) => match exit_ip::parse_country(&v) {
                Ok(c) => c,
                Err(e) => {
                    self.logs.lock().unwrap().push((3, format!("fetch: {e}")));
                    return Err(ErrCode::BadArg);
                }
            },
            None => self.exit_default.clone(),
        };
        let Some(country) = country else { return Ok(None) };
        let refuse = |code: ErrCode, line: String| {
            self.logs.lock().unwrap().push((3, line));
            Err(code)
        };
        let Some(exit) = self.svc.exit.as_ref() else {
            return refuse(ErrCode::Denied, format!("exit ip {country}: Clean exit IP is not on this Spark server yet; the request was not sent"));
        };
        let host = url::Url::parse(&head.url).ok().and_then(|u| u.host_str().map(str::to_string)).ok_or(ErrCode::BadArg)?;
        let route = match exit.routes.route(self.spark.account, &country) {
            Ok(r) => r,
            Err(r) => return refuse(r.code, r.line),
        };
        let ticket = match exit.guard.admit(self.spark.account, &self.spark.name, &route, &head.method, &host, self.free) {
            Ok(t) => t,
            Err(r) => return refuse(r.code, r.line),
        };
        // The gateway's journal: which app went where through which address (abuse reports).
        eprintln!(
            "[spark-gw] exit_ip account={} app={} country={} {} ip={} {} {}",
            self.spark.account,
            self.spark.name,
            route.country,
            if route.own { "own" } else { "pool" },
            route.exit_ip,
            head.method,
            host
        );
        Ok(Some(Via { route, ticket }))
    }

    /// A `fetch` that ran into the front's own ceiling (`FetchPolicy::timeout_note`): say so in
    /// the app's log, where the participant looks — the guest only sees "timeout".
    fn note_fetch_timeout(&self, err: Option<&ErrCode>, wall_left: Duration) {
        if matches!(err, Some(ErrCode::Timeout)) {
            if let Some(line) = self.svc.fetch.timeout_line(wall_left) {
                self.logs.lock().unwrap().push((3, line));
            }
        }
    }

    /// Why an AI call was refused, for the app's log: the code alone does not say what to do.
    fn note_ai(&self, err: Option<&ErrCode>) {
        let line = match err {
            Some(ErrCode::Denied) => "Uno AI: this account has no Uno AI key for Spark yet — its owner signs in to Spark with their Uno token once, or the key «spark» was revoked in the console",
            Some(ErrCode::Limit) => "Uno AI: the account's AI balance is used up or its key «spark» reached its limit (Uno console → keys)",
            Some(ErrCode::Timeout) => "Uno AI: no answer from the model within the call's time; for long answers ask with stream: true",
            _ => return,
        };
        self.logs.lock().unwrap().push((3, line.to_string()));
    }

    /// `env.UNO`: a request to the reserved origin, answered by the gateway with the owner's
    /// machine key (`uno_machines`). The guest's headers are not used and nothing of the request
    /// goes to the network; a refusal also goes to the app's log, where its owner looks.
    fn uno_machines(&self, method: &str, path: &str, body: &[u8], timeout: Duration) -> (RespHead, Vec<u8>) {
        let (status, v) = self.svc.machines.handle(self.spark.account, &self.spark.name, method, path, body, timeout);
        if status >= 400 {
            if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
                self.logs.lock().unwrap().push((3, m.to_string()));
            }
        }
        (RespHead { status, headers: vec![("content-type".into(), "application/json".into())] }, v.to_string().into_bytes())
    }

    /// `env.TIMERS`: a request to its reserved origin, answered by the front that keeps the timers.
    fn timers(&self, method: &str, path: &str, body: &[u8]) -> (RespHead, Vec<u8>) {
        let (status, v) = match &self.svc.timers {
            Some(t) => t.handle(self.spark.account, &self.spark.name, self.free, method, path, body),
            None => (403, serde_json::json!({"error": "off", "code": "denied", "message": "timers are not on for this Spark"})),
        };
        if status >= 400 {
            if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
                self.logs.lock().unwrap().push((3, format!("timers: {m}")));
            }
        }
        (RespHead { status, headers: vec![("content-type".into(), "application/json".into())] }, v.to_string().into_bytes())
    }

    /// A request to a reserved origin answered by the gateway itself (`env.UNO`, `env.TIMERS`),
    /// if `url` is one: nothing of it goes to the network.
    fn binding(&mut self, url: &str, method: &str, body: &[u8], timeout: Duration) -> Option<(RespHead, Vec<u8>)> {
        if let Some(path) = uno_machines::binding_path(url) {
            return Some(self.uno_machines(method, &path, body, timeout));
        }
        if let Some(path) = kv_batch::binding_path(url) {
            return Some(self.kv_batch(method, &path, body));
        }
        timers::binding_path(url).map(|path| self.timers(method, &path, body))
    }

    /// `env.KV.batch` / `env.KV.getWithVersion`: a request to its reserved origin, answered with
    /// this Spark's KV; each operation counts like the host call it stands for.
    fn kv_batch(&mut self, method: &str, path: &str, body: &[u8]) -> (RespHead, Vec<u8>) {
        let (status, v) = self.kv_batch_answer(method, path, body);
        if status >= 400 && status != 404 && status != 409 {
            if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
                self.logs.lock().unwrap().push((3, m.to_string()));
            }
        }
        (RespHead { status, headers: kv_batch::headers(&v) }, v.to_string().into_bytes())
    }

    fn kv_batch_answer(&mut self, method: &str, path: &str, body: &[u8]) -> (u16, serde_json::Value) {
        if kv_batch::too_big(body, &self.quota()) {
            return kv_batch::refusal(ErrCode::TooLarge, "env.KV.batch");
        }
        let req = match kv_batch::parse(method, path, body) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let (ns, what) = match &req {
            kv_batch::Request::Batch { ns, .. } => (ns.clone(), "env.KV.batch"),
            kv_batch::Request::Get { ns, .. } => (ns.clone(), "env.KV.getWithVersion"),
        };
        let space = match self.kv_ns(ns.as_bytes()) {
            Ok(n) => n.to_string(),
            Err(e) => return kv_batch::refusal(e, what),
        };
        let svc = self.svc.clone();
        let a = self.spark.account;
        match req {
            kv_batch::Request::Get { key, .. } => {
                if let Err(e) = self.check_limits(OpClass::KvRead) {
                    return kv_batch::refusal(e, what);
                }
                match svc.kv.get(a, &space, &key) {
                    Ok(Some((v, ver))) => (200, kv_batch::got(v, ver)),
                    Ok(None) => kv_batch::refusal(ErrCode::NotFound, what),
                    Err(e) => kv_batch::refusal(e, what),
                }
            }
            kv_batch::Request::Batch { ops, .. } => {
                for op in &ops {
                    let class = if matches!(op, KvOp::Check { .. }) { OpClass::KvRead } else { OpClass::KvWrite };
                    if let Err(e) = self.check_limits(class) {
                        return kv_batch::refusal(e, what);
                    }
                }
                match svc.kv.batch(a, &space, &ops, &self.quota()) {
                    Ok(versions) => (200, serde_json::json!({ "versions": versions })),
                    Err(ErrCode::Unavailable) if !svc.kv.batch_atomic() => kv_batch::no_batch(what),
                    Err(e) => kv_batch::refusal(e, what),
                }
            }
        }
    }

    fn kv_ns<'a>(&'a self, ns: &'a [u8]) -> Result<&'a str, ErrCode> {
        let ns = s(ns)?;
        if !self.spark.kv.iter().any(|b| b == ns) {
            return Err(ErrCode::Denied);
        }
        Ok(self.spark.kv_space.as_deref().unwrap_or(ns))
    }

    fn check_limits(&mut self, class: OpClass) -> Result<(), ErrCode> {
        match class {
            OpClass::KvRead | OpClass::KvWrite => {
                self.counts.kv += 1;
                if self.counts.kv > self.limits.kv_ops_per_call {
                    return Err(ErrCode::Limit);
                }
                if !self.meter.kv_op(self.spark.account, &self.limits, class == OpClass::KvWrite) {
                    return Err(ErrCode::Limit);
                }
                let n = if class == OpClass::KvWrite { &self.stats.kv_writes } else { &self.stats.kv_reads };
                n.fetch_add(1, Ordering::Relaxed);
            }
            OpClass::Storage | OpClass::Db | OpClass::Ai | OpClass::Fetch => {
                self.counts.subrequests += 1;
                if self.counts.subrequests > self.limits.subrequests_per_call {
                    return Err(ErrCode::Limit);
                }
            }
            OpClass::Local => {}
        }
        match class {
            OpClass::Storage if !self.spark.storage => Err(ErrCode::Denied),
            OpClass::Ai if !self.spark.ai => Err(ErrCode::Denied),
            OpClass::Db if !self.limits.db => Err(ErrCode::Denied),
            _ => Ok(()),
        }
    }

    /// A `fetch` whose answer's body goes to the client as it arrives (docs/STREAMING.md): the
    /// guest gets the head and an empty body, the head carrying the token that claims the stream
    /// when the guest's answer passes it on. One per call: the answer can carry one body.
    fn fetch_stream(&mut self, head: &ReqHead, body: &[u8], timeout: Duration, slot: StreamSlot, max: Duration) -> Result<RespHead, ErrCode> {
        if slot.lock().unwrap().is_some() {
            return Err(ErrCode::Limit);
        }
        let mut head = head.clone();
        let via = self.via_for(&mut head)?;
        let head = &head;
        let sp = self.spark.clone();
        let sent = (head.method.len() + head.url.len() + head.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>() + body.len()) as u64;
        let r = self.svc.fetch.fetch_stream_via(head, body, &sp.secrets, &self.nonce, &sp.name, self.free, timeout, self.limits.body_max, max, via);
        self.note_fetch_timeout(r.as_ref().err(), timeout);
        let (mut rh, reader) = r?;
        self.stats.egress.fetch_add(sent, Ordering::Relaxed);
        // The guest gets the head with an empty body: a length it would pass on (and its runtime
        // would hold the answer to) is not the body's here.
        rh.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER) && !k.eq_ignore_ascii_case("content-length"));
        if rh.headers.len() >= spark_proto::MAX_PAIRS {
            return Err(ErrCode::TooLarge);
        }
        let token = crate::nonce();
        rh.headers.push((STREAM_HEADER.into(), token.clone()));
        *slot.lock().unwrap() = Some((token, UpStream { reader, free: self.free, deadline: std::time::Instant::now() + max }));
        Ok(rh)
    }

    /// Bytes of an outgoing request as `IoStats::egress` counts them.
    fn request_bytes(head: &ReqHead, body: &[u8]) -> u64 {
        (head.method.len() + head.url.len() + head.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>() + body.len()) as u64
    }

    /// Take an answer that arrived for a started request: kept until the guest asks for it;
    /// a response counts its request's bytes as egress, once. Answers of dropped requests go.
    fn fetch_arrived(&mut self, id: u32, r: FetchResult) {
        let Some(f) = self.fetches.inflight.get(&id) else { return };
        if r.is_ok() {
            self.stats.egress.fetch_add(f.sent, Ordering::Relaxed);
        }
        let wall_left = f.wall_left;
        self.note_fetch_timeout(r.as_ref().err(), wall_left);
        self.fetches.ready.insert(id, r);
    }

    /// `FetchStart`: the plan's parallel limit, then the same path as `HttpFetch` up to sending.
    fn fetch_start(&mut self, mut head: ReqHead, body: Vec<u8>, timeout: Duration) -> HostResult {
        let max = self.svc.fetch.parallel_max(self.free);
        if self.fetches.inflight.len() >= max {
            let line = format!("fetch: more than {max} requests at once in one call (the plan's limit); this one was refused with «limit»");
            self.logs.lock().unwrap().push((3, line));
            return Err(ErrCode::Limit);
        }
        let id = self.fetches.next_id;
        self.fetches.next_id = id.checked_add(1).ok_or(ErrCode::Limit)?;
        let sp = self.spark.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let inflight = Inflight { sent: Self::request_bytes(&head, &body), wall_left: timeout, cancel: cancel.clone() };
        if let Some((rh, data)) = self.binding(&head.url, &head.method, &body, timeout) {
            // `env.UNO`, `env.TIMERS` are answered here, at once; collected like any other.
            self.fetches.inflight.insert(id, Inflight { sent: 0, ..inflight });
            self.fetches.ready.insert(id, Ok((rh, data)));
            return Ok(HostReply::Int(id as i64));
        }
        // A streamed answer is per call and synchronous (`HttpFetch`); here the header is only dropped.
        head.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER));
        let via = self.via_for(&mut head)?;
        let tx = self.fetches.done_tx.clone();
        let r = self.svc.fetch.start_via(&head, &body, &sp.secrets, &self.nonce, &sp.name, self.free, timeout, self.limits.body_max, id, tx, cancel, via);
        if r == Err(ErrCode::Limit) {
            self.logs.lock().unwrap().push((3, "fetch: the server has too many requests in flight; this one was refused with «limit»".into()));
        }
        self.note_fetch_timeout(r.as_ref().err(), timeout);
        r?;
        self.fetches.inflight.insert(id, inflight);
        Ok(HostReply::Int(id as i64))
    }

    /// `FetchWait`: the first of `ids` that has an answer, waiting up to `wait` for one; `Unit`
    /// if none came in time. Answers for other requests are kept for their own wait.
    fn fetch_wait(&mut self, ids: &[u32], wait: Duration) -> HostResult {
        if !ids.iter().any(|id| self.fetches.inflight.contains_key(id)) {
            return Err(ErrCode::NotFound);
        }
        let deadline = Instant::now() + wait;
        loop {
            while let Ok((id, r)) = self.fetches.done_rx.try_recv() {
                self.fetch_arrived(id, r);
            }
            if let Some(&id) = ids.iter().find(|id| self.fetches.ready.contains_key(id)) {
                let result = self.fetches.ready.remove(&id).expect("found above");
                self.fetches.inflight.remove(&id);
                return Ok(HostReply::FetchDone { id, result });
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(HostReply::Unit);
            }
            match self.fetches.done_rx.recv_timeout(left) {
                Ok((id, r)) => self.fetch_arrived(id, r),
                Err(RecvTimeoutError::Timeout) => return Ok(HostReply::Unit),
                Err(RecvTimeoutError::Disconnected) => unreachable!("this call holds a sender"),
            }
        }
    }

    /// A `space.*` call: refused here without a ceiling, otherwise the Guardian decides. The
    /// ticket the call carries (the cell's side put it there: an explicit one, else the request's
    /// bearer) goes to the Guardian; a call without one falls back to the request's bearer as the
    /// gateway saw it (an older cell). Longer than `SPACE_TICKET_MAX` or not UTF-8 → `Denied`.
    fn space(&self, action: SpaceAction, space: &[u8], req: &[u8], ticket: Option<&[u8]>, timeout: Duration) -> HostResult {
        let ceiling = self.spark.space_ticket.as_deref().ok_or(ErrCode::Denied)?;
        let ticket = match ticket {
            Some(t) if t.len() > spark_proto::SPACE_TICKET_MAX => return Err(ErrCode::Denied),
            Some(t) => Some(core::str::from_utf8(t).map_err(|_| ErrCode::Denied)?),
            None => self.user_ticket.as_deref(),
        };
        let who = SpaceCaller { account: self.spark.account, app: &self.spark.name, invocation: &self.invocation, ceiling, ticket };
        Ok(HostReply::Bytes(self.svc.space.call(&who, s(space)?, action, req, timeout)?))
    }

    fn quota(&self) -> KvQuota {
        KvQuota { bytes: self.limits.kv_bytes, value_max: self.limits.kv_value_max }
    }

    fn dispatch(&mut self, call: HostCall, timeout: Duration) -> HostResult {
        let sp = self.spark.clone();
        let a = sp.account;
        let svc = self.svc.clone();
        match call {
            HostCall::KvGet { ns, key } => match svc.kv.get(a, self.kv_ns(&ns)?, s(&key)?)? {
                Some((v, _)) => Ok(HostReply::Bytes(v)),
                None => Err(ErrCode::NotFound),
            },
            HostCall::KvPut { ns, key, value, opts: o } => {
                let o: PutOpts = opts(&o)?;
                let v = svc.kv.put(a, self.kv_ns(&ns)?, s(&key)?, &value, o.ttl, o.if_version, &self.quota())?;
                Ok(HostReply::Int(v as i64))
            }
            HostCall::KvDelete { ns, key } => {
                svc.kv.delete(a, self.kv_ns(&ns)?, s(&key)?)?;
                Ok(HostReply::Unit)
            }
            HostCall::KvList { ns, opts: o } => {
                let o: ListOpts = opts(&o)?;
                let (keys, cursor) = svc.kv.list(a, self.kv_ns(&ns)?, &o.prefix, o.cursor.as_deref(), o.limit.unwrap_or(100))?;
                let keys: Vec<Value> =
                    keys.into_iter().map(|k| json!({"key": k.key, "version": k.version, "expires_at": k.expires_at})).collect();
                Ok(HostReply::Bytes(json!({"keys": keys, "cursor": cursor}).to_string().into_bytes()))
            }
            HostCall::KvIncr { ns, key, delta } => Ok(HostReply::Int(svc.kv.incr(a, self.kv_ns(&ns)?, s(&key)?, delta, &self.quota())?)),

            HostCall::StorageGet { path } => Ok(HostReply::Bytes(svc.storage.get(a, &sp.name, s(&path)?)?)),
            HostCall::StoragePut { path, data, content_type } => {
                if data.len() > self.limits.body_max {
                    return Err(ErrCode::TooLarge);
                }
                svc.storage.put(a, &sp.name, s(&path)?, &data, s(&content_type)?)?;
                Ok(HostReply::Unit)
            }
            HostCall::StorageDelete { path } => {
                svc.storage.delete(a, &sp.name, s(&path)?)?;
                Ok(HostReply::Unit)
            }
            HostCall::StorageList { opts: o } => {
                let o: ListOpts = opts(&o)?;
                let items = svc.storage.list(a, &sp.name, &o.prefix, o.limit.unwrap_or(100))?;
                let items: Vec<Value> = items.into_iter().map(|(p, size)| json!({"path": p, "size": size})).collect();
                Ok(HostReply::Bytes(json!({"objects": items}).to_string().into_bytes()))
            }
            HostCall::StorageUrl { path, opts: o } => {
                let o: UrlOpts = opts(&o)?;
                let url = svc.storage.signed_url(a, &sp.name, s(&path)?, o.method.as_deref().unwrap_or("GET"), o.ttl.unwrap_or(3600))?;
                Ok(HostReply::Bytes(url.into_bytes()))
            }

            HostCall::DbQuery { db, sql, params } => {
                let db = s(&db)?;
                if !sp.dbs.iter().any(|d| d == db) {
                    return Err(ErrCode::Denied);
                }
                let params: Value = if params.is_empty() { json!([]) } else { serde_json::from_slice(&params).map_err(|_| ErrCode::BadArg)? };
                Ok(HostReply::Bytes(svc.db.query(a, db, s(&sql)?, &params, timeout)?))
            }
            HostCall::DbBatch { db, stmts } => {
                let db = s(&db)?;
                if !sp.dbs.iter().any(|d| d == db) {
                    return Err(ErrCode::Denied);
                }
                let stmts: Value = serde_json::from_slice(&stmts).map_err(|_| ErrCode::BadArg)?;
                Ok(HostReply::Bytes(svc.db.batch(a, db, &stmts, timeout)?))
            }

            HostCall::AiChat { req } => {
                let req: Value = serde_json::from_slice(&req).map_err(|_| ErrCode::BadArg)?;
                if let (Some(true), Some((slot, max))) = (req.get("stream").and_then(|v| v.as_bool()), self.stream.clone()) {
                    // The model's events go to the client as a streamed answer (docs/STREAMING.md).
                    // The guest gets a response head with the token among its headers (ABI v1:
                    // `respond` with it as is) and `"stream"`: the token again, to tell it apart.
                    if slot.lock().unwrap().is_some() {
                        return Err(ErrCode::Limit);
                    }
                    let r = svc.ai.chat_stream(a, &sp.name, &req, timeout, max);
                    self.note_ai(r.as_ref().err());
                    let (mut rh, reader) = r?;
                    let token = crate::nonce();
                    rh.headers.push((STREAM_HEADER.into(), token.clone()));
                    *slot.lock().unwrap() = Some((token.clone(), UpStream { reader, free: self.free, deadline: std::time::Instant::now() + max }));
                    let out = json!({"stream": token, "status": rh.status, "headers": rh.headers});
                    return Ok(HostReply::Bytes(out.to_string().into_bytes()));
                }
                let r = svc.ai.chat(a, &sp.name, &req, timeout);
                self.note_ai(r.as_ref().err());
                Ok(HostReply::Bytes(r?))
            }

            HostCall::Fetch { head, body } => {
                let h = Fetcher::v1_head(&head)?;
                if let Some((rh, data)) = self.binding(&h.url, &h.method, &body, timeout) {
                    return Ok(HostReply::Http { head: Fetcher::v1_resp_head(&rh)?, body: data });
                }
                if let Some((slot, max)) = self.stream.clone() {
                    let mut h = Fetcher::v1_head(&head)?;
                    if h.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(STREAM_HEADER)) {
                        h.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER));
                        let rh = self.fetch_stream(&h, &body, timeout, slot, max)?;
                        return Ok(HostReply::Http { head: Fetcher::v1_resp_head(&rh)?, body: Vec::new() });
                    }
                }
                let sent = (head.len() + body.len()) as u64;
                let mut h = h;
                let via = self.via_for(&mut h)?;
                let r = svc
                    .fetch
                    .fetch_typed_via(&h, &body, &sp.secrets, &self.nonce, &sp.name, self.free, timeout, self.limits.body_max, via)
                    .and_then(|(rh, data)| Ok(HostReply::Http { head: Fetcher::v1_resp_head(&rh)?, body: data }));
                if r.is_ok() {
                    self.stats.egress.fetch_add(sent, Ordering::Relaxed);
                }
                self.note_fetch_timeout(r.as_ref().err(), timeout);
                r
            }
            HostCall::HttpFetch { mut head, body, timeout_ms } => {
                // The guest's request-options can only shorten the wall budget, never extend it.
                let timeout = timeout_ms.map_or(timeout, |ms| timeout.min(Duration::from_millis(ms)));
                if let Some((head, body)) = self.binding(&head.url, &head.method, &body, timeout) {
                    return Ok(HostReply::HttpResp { head, body });
                }
                let wants_stream = head.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(STREAM_HEADER));
                head.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(STREAM_HEADER));
                if let (true, Some((slot, max))) = (wants_stream, self.stream.clone()) {
                    let rh = self.fetch_stream(&head, &body, timeout, slot, max)?;
                    return Ok(HostReply::HttpResp { head: rh, body: Vec::new() });
                }
                let sent = Self::request_bytes(&head, &body);
                let via = self.via_for(&mut head)?;
                let r = svc.fetch.fetch_typed_via(&head, &body, &sp.secrets, &self.nonce, &sp.name, self.free, timeout, self.limits.body_max, via);
                self.note_fetch_timeout(r.as_ref().err(), timeout);
                let (head, body) = r?;
                self.stats.egress.fetch_add(sent, Ordering::Relaxed);
                Ok(HostReply::HttpResp { head, body })
            }

            HostCall::EnvGet { name } => {
                let name = s(&name)?;
                if let Some(v) = sp.env.get(name) {
                    return Ok(HostReply::Bytes(v.clone().into_bytes()));
                }
                match sp.secrets.get(name) {
                    Some(sec) if sec.readable => Ok(HostReply::Bytes(sec.value.clone())),
                    Some(_) => Ok(HostReply::Bytes(Secrets::placeholder(name, &self.nonce).into_bytes())),
                    None => Err(ErrCode::NotFound),
                }
            }
            HostCall::SecretEq { name, data } => Ok(HostReply::Int(sp.secrets.eq(s(&name)?, &data)? as i64)),
            HostCall::SecretHmac { name, alg, data } => Ok(HostReply::Bytes(sp.secrets.hmac(s(&name)?, s(&alg)?, &data)?)),
            // A remote cell has no timer: the gateway waits for it, never past the wall budget.
            HostCall::SpaceQuery { space, req, ticket } => self.space(SpaceAction::Query, &space, &req, ticket.as_deref(), timeout),
            HostCall::SpaceOp { space, req, ticket } => self.space(SpaceAction::Op, &space, &req, ticket.as_deref(), timeout),
            HostCall::SpaceHead { space, ticket } => self.space(SpaceAction::Head, &space, b"", ticket.as_deref(), timeout),
            HostCall::Sleep { us } => {
                std::thread::sleep(timeout.min(Duration::from_micros(us)));
                Ok(HostReply::Unit)
            }
            // Parallel fetch of components (docs/PARALLEL_FETCH_PLAN.md, option C).
            HostCall::FetchStart { head, body, timeout_ms } => {
                let timeout = timeout_ms.map_or(timeout, |ms| timeout.min(Duration::from_millis(ms)));
                self.fetch_start(head, body, timeout)
            }
            // Never past the call's wall budget.
            HostCall::FetchWait { ids, timeout_ms } => self.fetch_wait(&ids, timeout.min(Duration::from_millis(timeout_ms))),
            HostCall::FetchDrop { id } => {
                if let Some(f) = self.fetches.inflight.remove(&id) {
                    f.cancel.store(true, Ordering::Release);
                }
                self.fetches.ready.remove(&id);
                Ok(HostReply::Unit)
            }
        }
    }
}

impl HostIo for GwIo {
    fn call(&mut self, call: HostCall, wall_left_us: u64) -> HostResult {
        self.check_limits(call.class())?;
        self.dispatch(call, Duration::from_micros(wall_left_us))
    }

    fn log(&mut self, level: u8, text: &[u8]) {
        self.logs.lock().unwrap().push((level, String::from_utf8_lossy(text).into_owned()));
    }

    /// Dev gateway: the cell runs in-process, one thread per invocation, so a sleep is a sleep.
    fn wait(&mut self, us: u64) {
        std::thread::sleep(Duration::from_micros(us));
    }

    fn cpu_mark(&mut self) -> Option<u64> {
        self.thread_cpu.as_mut().map(ThreadMeter::read)
    }

    fn cpu_now(&mut self) -> Option<u64> {
        self.thread_cpu.as_mut().map(ThreadMeter::read)
    }
}

#[cfg(test)]
mod tests {
    use super::{ThreadMeter, thread_cpu_us};

    fn burn(ms: u64) {
        let start = std::time::Instant::now();
        let mut x = 1u64;
        while start.elapsed() < std::time::Duration::from_millis(ms) {
            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    }

    /// A pooled thread that already ran other calls: the next invocation's meter starts at 0, not
    /// at the thread's whole CPU time (that made every start-up on such a thread look 4 s long).
    #[test]
    fn the_thread_meter_counts_from_the_invocation_not_from_the_thread() {
        burn(60);
        assert!(thread_cpu_us() >= 30_000, "the thread has run before");
        let mut m = ThreadMeter::default();
        let first = m.read();
        assert_eq!(first, 0);
        burn(30);
        let used = m.read();
        assert!((5_000..60_000).contains(&used), "30 ms of work in this invocation counted as {used} µs");
        let mut next = ThreadMeter::default();
        assert_eq!(next.read(), 0, "the next invocation on the same thread starts at 0 again");
    }

    /// The meter a front turns on with `Gateway::set_thread_cpu`: a thread that sleeps or waits
    /// for the CPU is not charged; one that computes is.
    #[test]
    fn thread_cpu_counts_work_not_sleep() {
        let t0 = thread_cpu_us();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let slept = thread_cpu_us() - t0;
        assert!(slept < 10_000, "50 ms of sleep cost {slept} µs of thread CPU");
        let t1 = thread_cpu_us();
        let start = std::time::Instant::now();
        let mut x = 1u64;
        while start.elapsed() < std::time::Duration::from_millis(30) {
            x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        let busy = thread_cpu_us() - t1;
        assert!(busy >= 5_000, "30 ms of work counted as {busy} µs");
    }
}

#[cfg(test)]
mod uno_binding_tests {
    use super::*;
    use crate::backends::{DirStorage, MemKv, MockAi, MockDb};
    use crate::fetch::FetchPolicy;
    use crate::uno_machines::{Access, ApiErr, Caps, MachinesApi};

    struct Api(Arc<Mutex<Vec<String>>>);
    impl MachinesApi for Api {
        fn call(&self, account: u64, spark: &str, method: &str, path: &str, _b: Option<&Value>, _t: Duration) -> Result<(u16, Value), ApiErr> {
            self.0.lock().unwrap().push(format!("{account} {spark} {method} {path}"));
            Ok((200, json!({"box_id": 5, "run_id": "r1", "status": "finished", "stdout": "hi", "exit_code": 0})))
        }
    }

    fn io(machines: UnoMachines) -> GwIo {
        let spark = Spark {
            account: 85,
            name: "bot".into(),
            plan: Plan::Free,
            env: HashMap::new(),
            secrets: Secrets::default(),
            kv: vec![],
            dbs: vec![],
            storage: false,
            ai: false,
            dev_cpu_ms: None,
            dev_cell_mem: None,
            always_on: false,
            dev_idle_ms: None,
            space_ticket: None,
            kv_space: None,
            exit_ip: None,
        };
        // Outgoing fetch is off (no allowed port): a binding call must not need the network.
        let svc = Services {
            kv: Arc::new(MemKv::default()),
            storage: Arc::new(DirStorage { root: std::env::temp_dir().join("spark-uno-binding-none") }),
            db: Arc::new(MockDb),
            ai: Arc::new(MockAi),
            fetch: Fetcher::new(FetchPolicy { allowed_ports: vec![], ..Default::default() }),
            machines: Arc::new(machines),
            timers: None,
            exit: None,
            space: Arc::new(crate::backends::NoSpace),
        };
        GwIo {
            spark: Arc::new(spark),
            svc: Arc::new(svc),
            meter: Arc::new(Meter::default()),
            limits: crate::plan::limits(Plan::Free),
            nonce: "n".into(),
            counts: CallCounts::default(),
            logs: LogSink::default(),
            free: true,
            stats: Arc::new(IoStats::default()),
            thread_cpu: None,
            stream: None,
            fetches: Fetches::default(),
            exit_default: None,
            user_ticket: None,
            invocation: "inv".into(),
        }
    }

    const WALL_US: u64 = 10_000_000;

    #[test]
    fn a_fetch_to_the_reserved_origin_is_answered_by_the_gateway() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut g = io(UnoMachines::new(Access::All, Caps::default(), Box::new(Api(seen.clone()))));
        // Components (JS, Python): wasi:http.
        let head = ReqHead {
            method: "POST".into(),
            url: "https://machines.uno.invalid/v1/run".into(),
            headers: vec![("authorization".into(), "Bearer from-the-app".into())],
        };
        let r = g.call(HostCall::HttpFetch { head, body: br#"{"cmd":"echo hi"}"#.to_vec(), timeout_ms: None }, WALL_US).unwrap();
        let HostReply::HttpResp { head, body } = r else { panic!("{r:?}") };
        assert_eq!(head.status, 200);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((v["id"].as_u64(), v["stdout"].as_str()), (Some(5), Some("hi")));
        // Core modules (ABI v1 fetch): the same.
        let head = br#"{"method":"GET","url":"https://machines.uno.invalid/v1/machines/5"}"#.to_vec();
        let r = g.call(HostCall::Fetch { head, body: vec![] }, WALL_US).unwrap();
        let HostReply::Http { head, .. } = r else { panic!("{r:?}") };
        assert!(String::from_utf8(head).unwrap().contains("\"status\":200"));
        // the one-off machine is removed in the background (`DELETE /boxes/5`), whenever it gets there
        let calls: Vec<String> = seen.lock().unwrap().iter().filter(|c: &&String| !c.contains(" DELETE ")).cloned().collect();
        assert_eq!(calls, ["85 bot POST /machines/run", "85 bot GET /boxes/5"]);
        // A binding call is a subrequest like any fetch: the plan's per-call cap holds.
        assert_eq!(g.counts.subrequests, 2);
        // Anything else still goes through the guard (fetch is off here: denied).
        let head = ReqHead { method: "GET".into(), url: "https://1.1.1.1/machines.uno.invalid/v1/run".into(), headers: vec![] };
        assert_eq!(g.call(HostCall::HttpFetch { head, body: vec![], timeout_ms: None }, WALL_US).err(), Some(ErrCode::Denied));
    }

    struct FakeTimers(Arc<Mutex<Vec<String>>>);
    impl crate::timers::Timers for FakeTimers {
        fn handle(&self, account: u64, app: &str, free: bool, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
            self.0.lock().unwrap().push(format!("{account} {app} {free} {method} {path} {}", String::from_utf8_lossy(body)));
            (201, serde_json::json!({"id": "t1", "next_at": 1}))
        }
    }

    #[test]
    fn env_timers_is_answered_by_the_front_that_keeps_the_timers() {
        let mut g = io(UnoMachines::off());
        // Off on this front: a clear refusal, also in the app's log.
        let head = ReqHead { method: "POST".into(), url: "https://timers.uno.invalid/v1/timers".into(), headers: vec![] };
        let r = g.call(HostCall::HttpFetch { head, body: br#"{"in_s":60}"#.to_vec(), timeout_ms: None }, WALL_US).unwrap();
        let HostReply::HttpResp { head, .. } = r else { panic!("{r:?}") };
        assert_eq!(head.status, 403);
        assert!(g.logs.lock().unwrap().iter().any(|(_, l)| l.starts_with("timers: ")));
        let seen = Arc::new(Mutex::new(Vec::new()));
        Arc::get_mut(&mut g.svc).unwrap().timers = Some(Arc::new(FakeTimers(seen.clone())));
        let head = ReqHead { method: "POST".into(), url: "https://timers.uno.invalid/v1/timers".into(), headers: vec![] };
        let r = g.call(HostCall::HttpFetch { head, body: br#"{"in_s":60}"#.to_vec(), timeout_ms: None }, WALL_US).unwrap();
        let HostReply::HttpResp { head, body } = r else { panic!("{r:?}") };
        assert_eq!(head.status, 201);
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["id"], "t1");
        // ABI v1 and the parallel path go the same way; nothing reaches the network (fetch is off).
        let head = br#"{"method":"DELETE","url":"https://timers.uno.invalid/v1/timers/t1"}"#.to_vec();
        assert!(matches!(g.call(HostCall::Fetch { head, body: vec![] }, WALL_US), Ok(HostReply::Http { .. })));
        let head = ReqHead { method: "GET".into(), url: "https://timers.uno.invalid/v1/timers".into(), headers: vec![] };
        let Ok(HostReply::Int(id)) = g.call(HostCall::FetchStart { head, body: vec![], timeout_ms: None }, WALL_US) else { panic!() };
        assert!(id > 0);
        let sp = &g.spark;
        let (a, n) = (sp.account, sp.name.clone());
        assert_eq!(*seen.lock().unwrap(), [format!("{a} {n} true POST /v1/timers {{\"in_s\":60}}"), format!("{a} {n} true DELETE /v1/timers/t1 "), format!("{a} {n} true GET /v1/timers ")]);
    }

    #[test]
    fn env_kv_batch_writes_all_or_nothing_through_the_gateway() {
        let mut g = io(UnoMachines::off());
        Arc::get_mut(&mut g.spark).unwrap().kv = vec!["default".into()];
        let mut post = |path: &str, body: &str| {
            let head = ReqHead { method: "POST".into(), url: format!("https://kv.uno.invalid{path}"), headers: vec![] };
            let HostReply::HttpResp { head, body } = g.call(HostCall::HttpFetch { head, body: body.as_bytes().to_vec(), timeout_ms: None }, WALL_US).unwrap() else { panic!() };
            (head.status, serde_json::from_slice::<Value>(&body).unwrap())
        };
        let (st, v) = post("/v1/batch", r#"{"ops":[{"op":"put","key":"state","value":"s1","if_version":0},{"op":"put","key":"log/1","value":"e1"}]}"#);
        assert_eq!(st, 200, "{v}");
        let state_v = v["versions"][0].as_u64().unwrap();
        assert!(state_v > 0 && v["versions"][1].as_u64().unwrap() > state_v, "{v}");
        let (st, v) = post("/v1/get", r#"{"key":"state"}"#);
        assert_eq!((st, v["value"].as_str(), v["version"].as_u64()), (200, Some("s1"), Some(state_v)), "{v}");
        // A stale condition: nothing of the batch is written.
        let stale = format!(r#"{{"ops":[{{"op":"put","key":"log/2","value":"e2"}},{{"op":"put","key":"state","value":"s2","if_version":{}}}]}}"#, state_v + 100);
        assert_eq!(post("/v1/batch", &stale).0, 409);
        assert_eq!(post("/v1/get", r#"{"key":"log/2"}"#).0, 404);
        assert_eq!(post("/v1/get", r#"{"key":"state"}"#).1["value"], "s1");
        // A check holds the batch to a version it does not write; a key twice is refused.
        let ok = format!(r#"{{"ops":[{{"op":"check","key":"state","if_version":{state_v}}},{{"op":"delete","key":"log/1"}}]}}"#);
        assert_eq!(post("/v1/batch", &ok).1["versions"], json!([0, 0]));
        assert_eq!(post("/v1/get", r#"{"key":"log/1"}"#).0, 404);
        assert_eq!(post("/v1/batch", r#"{"ops":[{"op":"put","key":"d","value":"1"},{"op":"delete","key":"d"}]}"#).0, 400);
        // Only the app's own KV bindings.
        assert_eq!(post("/v1/batch", r#"{"ns":"other","ops":[{"op":"put","key":"d","value":"1"}]}"#).0, 403);
    }

    /// Run 87: a strict node copy whose ACK came late refuses the batch (`503 copy_unavailable`,
    /// `LinkKv`: `UNAVAILABLE`): the app gets 503 with what it is — a moment's, retry in 1 s,
    /// `Retry-After: 1` — and «cannot do it atomically» only from a KV that has no batch at all.
    #[test]
    fn env_kv_batch_says_a_moments_unavailable_apart_from_no_batch() {
        use crate::backends::{ListedKey, R};
        struct Busy(bool);
        impl Kv for Busy {
            fn get(&self, _: u64, _: &str, _: &str) -> R<Option<(Vec<u8>, u64)>> {
                Err(ErrCode::Unavailable)
            }
            fn put(&self, _: u64, _: &str, _: &str, _: &[u8], _: Option<u64>, _: Option<u64>, _: &KvQuota) -> R<u64> {
                Err(ErrCode::Unavailable)
            }
            fn delete(&self, _: u64, _: &str, _: &str) -> R<()> {
                Err(ErrCode::Unavailable)
            }
            fn list(&self, _: u64, _: &str, _: &str, _: Option<&str>, _: usize) -> R<(Vec<ListedKey>, Option<String>)> {
                Err(ErrCode::Unavailable)
            }
            fn incr(&self, _: u64, _: &str, _: &str, _: i64, _: &KvQuota) -> R<i64> {
                Err(ErrCode::Unavailable)
            }
            fn batch(&self, _: u64, _: &str, _: &[KvOp], _: &KvQuota) -> R<Vec<u64>> {
                Err(ErrCode::Unavailable)
            }
            fn batch_atomic(&self) -> bool {
                self.0
            }
        }
        for atomic in [true, false] {
            let mut g = io(UnoMachines::off());
            Arc::get_mut(&mut g.spark).unwrap().kv = vec!["default".into()];
            Arc::get_mut(&mut g.svc).unwrap().kv = Arc::new(Busy(atomic));
            let head = ReqHead { method: "POST".into(), url: "https://kv.uno.invalid/v1/batch".into(), headers: vec![] };
            let body = br#"{"ops":[{"op":"put","key":"big","value":"x"}]}"#.to_vec();
            let HostReply::HttpResp { head, body } = g.call(HostCall::HttpFetch { head, body, timeout_ms: None }, WALL_US).unwrap() else { panic!() };
            let v: Value = serde_json::from_slice(&body).unwrap();
            let msg = v["message"].as_str().unwrap();
            let retry = head.headers.iter().find(|(k, _)| k == "retry-after").map(|(_, v)| v.as_str());
            assert_eq!((head.status, v["code"].as_str()), (503, Some("unavailable")), "{v}");
            if atomic {
                assert!(msg.contains("data copy is catching up") && msg.contains("retry in 1 s") && !msg.contains("atomically"), "{msg}");
                assert_eq!(retry, Some("1"));
            } else {
                assert!(msg.contains("cannot do it atomically"), "{msg}");
                assert_eq!(retry, None);
            }
        }
        // the node's words for the same refusal (its own route): the same text and Retry-After
        let (st, v) = crate::kv_batch::refusal(ErrCode::Unavailable, "env.KV.batch");
        assert_eq!((st, crate::kv_batch::headers(&v).iter().any(|(k, v)| k == "retry-after" && v == "1")), (503, true));
    }

    #[test]
    fn a_refusal_is_an_http_answer_and_a_line_in_the_apps_log() {
        let mut g = io(UnoMachines::off());
        let head = ReqHead { method: "POST".into(), url: "https://machines.uno.invalid/v1/run".into(), headers: vec![] };
        let r = g.call(HostCall::HttpFetch { head, body: br#"{"cmd":"x"}"#.to_vec(), timeout_ms: None }, WALL_US).unwrap();
        let HostReply::HttpResp { head, body } = r else { panic!("{r:?}") };
        assert_eq!(head.status, 403);
        assert!(String::from_utf8_lossy(&body).contains("\"error\":\"off\""));
        let logs = g.logs.lock().unwrap();
        assert!(logs.iter().any(|(lvl, l)| *lvl == 3 && l.starts_with("env.UNO")), "{logs:?}");
    }
}

/// Parallel fetch on the gateway side (docs/PARALLEL_FETCH_PLAN.md, option C, test plan items 1
/// and 6): `FetchStart` checks and sends, `FetchWait` collects.
#[cfg(test)]
pub(crate) mod parallel_fetch_tests {
    use super::*;
    use crate::backends::{DirStorage, MemKv, MockAi, MockDb};
    use crate::fetch::FetchPolicy;
    use crate::uno_machines::UnoMachines;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;

    /// `/slow` answers after 300 ms, anything else at once with its path as the body.
    fn mock_server() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut line = String::new();
                    let _ = r.read_line(&mut line);
                    let mut len = 0usize;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0; len];
                    let _ = r.read_exact(&mut body);
                    let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                    if path.starts_with("/slow") {
                        std::thread::sleep(Duration::from_millis(300));
                    }
                    let mut s = s;
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{path}", path.len());
                });
            }
        });
        addr
    }

    pub(crate) fn io(policy: FetchPolicy, plan: Plan) -> GwIo {
        io_with(policy, plan, Secrets::default())
    }

    fn io_with(policy: FetchPolicy, plan: Plan, secrets: Secrets) -> GwIo {
        let spark = Spark {
            account: 7,
            name: "par".into(),
            plan,
            env: HashMap::new(),
            secrets,
            kv: vec![],
            dbs: vec![],
            storage: false,
            ai: false,
            dev_cpu_ms: None,
            dev_cell_mem: None,
            always_on: false,
            dev_idle_ms: None,
            space_ticket: None,
            kv_space: None,
            exit_ip: None,
        };
        let svc = Services {
            kv: Arc::new(MemKv::default()),
            storage: Arc::new(DirStorage { root: std::env::temp_dir().join("spark-par-fetch-none") }),
            db: Arc::new(MockDb),
            ai: Arc::new(MockAi),
            fetch: Fetcher::new(policy),
            machines: Arc::new(UnoMachines::off()),
            timers: None,
            exit: None,
            space: Arc::new(crate::backends::NoSpace),
        };
        GwIo {
            spark: Arc::new(spark),
            svc: Arc::new(svc),
            meter: Arc::new(Meter::default()),
            limits: crate::plan::limits(plan),
            nonce: "n".into(),
            counts: CallCounts::default(),
            logs: LogSink::default(),
            free: plan == Plan::Free,
            stats: Arc::new(IoStats::default()),
            thread_cpu: None,
            stream: None,
            fetches: Fetches::default(),
            exit_default: None,
            user_ticket: None,
            invocation: "inv".into(),
        }
    }

    /// The mock server allowed, a process count of its own (tests run side by side).
    fn policy(addr: SocketAddr) -> FetchPolicy {
        FetchPolicy { dev_allow: vec![addr], threads: Arc::new(AtomicUsize::new(0)), ..Default::default() }
    }

    const WALL_US: u64 = 10_000_000;

    fn head(url: String) -> ReqHead {
        ReqHead { method: "GET".into(), url, headers: vec![("x-a".into(), "1".into())] }
    }

    fn start(g: &mut GwIo, url: String, wall_us: u64) -> HostResult {
        g.call(HostCall::FetchStart { head: head(url), body: vec![], timeout_ms: None }, wall_us)
    }

    fn id(r: HostResult) -> u32 {
        match r {
            Ok(HostReply::Int(n)) => n as u32,
            other => panic!("{other:?}"),
        }
    }

    fn wait(g: &mut GwIo, ids: &[u32], ms: u64) -> HostResult {
        g.call(HostCall::FetchWait { ids: ids.to_vec(), timeout_ms: ms }, WALL_US)
    }

    /// Collect every one of `ids`: (id, body) in the order they finished.
    fn collect(g: &mut GwIo, mut ids: Vec<u32>) -> Vec<(u32, Result<String, ErrCode>)> {
        let mut out = Vec::new();
        while !ids.is_empty() {
            match wait(g, &ids, 5_000) {
                Ok(HostReply::FetchDone { id, result }) => {
                    ids.retain(|&i| i != id);
                    out.push((id, result.map(|(h, b)| format!("{} {}", h.status, String::from_utf8(b).unwrap()))));
                }
                other => panic!("{other:?}"),
            }
        }
        out
    }

    fn logs(g: &GwIo) -> Vec<String> {
        g.logs.lock().unwrap().iter().map(|(_, l)| l.clone()).collect()
    }

    #[test]
    fn two_requests_run_side_by_side() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        let t0 = Instant::now();
        let a = id(start(&mut g, format!("http://{addr}/slow?a"), WALL_US));
        let b = id(start(&mut g, format!("http://{addr}/slow?b"), WALL_US));
        assert!(t0.elapsed() < Duration::from_millis(100), "a start does not wait: {:?}", t0.elapsed());
        let mut got = collect(&mut g, vec![a, b]);
        let took = t0.elapsed();
        assert!(took < Duration::from_millis(450), "two 300 ms requests took {took:?}");
        got.sort_by_key(|(i, _)| *i);
        assert_eq!(got, [(a, Ok("200 /slow?a".to_string())), (b, Ok("200 /slow?b".to_string()))]);
        // Each request's bytes counted once, as `HttpFetch` counts them; two subrequests.
        let one = GwIo::request_bytes(&head(format!("http://{addr}/slow?a")), b"");
        assert_eq!(g.stats.egress.load(Ordering::Relaxed), 2 * one);
        assert_eq!(g.counts.subrequests, 2);
        // Collected requests are gone: a wait for them has nothing to wait for.
        assert_eq!(wait(&mut g, &[a, b], 0).err(), Some(ErrCode::NotFound));
        assert_eq!(g.stats.egress.load(Ordering::Relaxed), 2 * one);
    }

    /// The SSRF guard holds for started requests: an address written in the URL is refused at
    /// the start; a name that resolves to a refused address is refused on the request's thread,
    /// as its answer. Nothing is in flight for a refused start.
    #[test]
    fn the_guard_refuses_started_requests() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        for url in ["http://169.254.169.254/latest/meta-data/", "http://[::ffff:169.254.169.254]/", "http://127.0.0.1:80/", "ftp://example.com/"] {
            let t0 = Instant::now();
            assert_eq!(start(&mut g, url.into(), WALL_US).err(), Some(ErrCode::Denied), "{url}");
            assert!(t0.elapsed() < Duration::from_millis(100));
        }
        assert!(g.fetches.inflight.is_empty());
        let n = id(start(&mut g, "http://localhost/".into(), WALL_US));
        assert_eq!(collect(&mut g, vec![n]), [(n, Err(ErrCode::Denied))]);
        // A placeholder in the host is refused before anything is sent, as for `HttpFetch`.
        let mut s = Secrets::default();
        s.insert("X", crate::secrets::Secret { value: b"leak".to_vec(), hosts: vec!["*.example.com".into()], readable: false }).unwrap();
        let ph = Secrets::placeholder("X", "n");
        let mut g = io_with(policy(addr), Plan::Free, s);
        assert_eq!(start(&mut g, format!("https://{ph}.example.com/"), WALL_US).err(), Some(ErrCode::Denied));
        assert_eq!(g.stats.egress.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_plans_parallel_limit_holds() {
        let addr = mock_server();
        for (plan, max) in [(Plan::Free, 4), (Plan::Small, 8)] {
            let mut g = io(policy(addr), plan);
            let ids: Vec<u32> = (0..max).map(|i| id(start(&mut g, format!("http://{addr}/slow?{i}"), WALL_US))).collect();
            assert_eq!(start(&mut g, format!("http://{addr}/slow?over"), WALL_US).err(), Some(ErrCode::Limit), "{plan:?}");
            assert!(logs(&g).iter().any(|l| l.contains(&format!("more than {max} requests at once"))), "{:?}", logs(&g));
            // An answer that arrived but is not collected still counts ...
            std::thread::sleep(Duration::from_millis(400));
            assert_eq!(start(&mut g, format!("http://{addr}/x"), WALL_US).err(), Some(ErrCode::Limit));
            // ... a collected one frees its place.
            let first = collect(&mut g, vec![ids[0]]);
            assert_eq!(first[0].1, Ok(format!("200 /slow?0")));
            let more = id(start(&mut g, format!("http://{addr}/x"), WALL_US));
            assert_eq!(collect(&mut g, vec![more]), [(more, Ok("200 /x".to_string()))]);
        }
    }

    /// The process-wide cap on request threads, every call together.
    #[test]
    fn the_process_wide_thread_cap_holds() {
        let addr = mock_server();
        let threads = Arc::new(AtomicUsize::new(0));
        let p = || FetchPolicy { threads_max: 2, threads: threads.clone(), ..policy(addr) };
        let (mut g1, mut g2) = (io(p(), Plan::Small), io(p(), Plan::Small));
        let a = id(start(&mut g1, format!("http://{addr}/slow?1"), WALL_US));
        let b = id(start(&mut g2, format!("http://{addr}/slow?2"), WALL_US));
        assert_eq!(start(&mut g1, format!("http://{addr}/slow?3"), WALL_US).err(), Some(ErrCode::Limit));
        assert!(logs(&g1).iter().any(|l| l.contains("too many requests in flight")), "{:?}", logs(&g1));
        assert_eq!(threads.load(Ordering::Relaxed), 2);
        collect(&mut g1, vec![a]);
        collect(&mut g2, vec![b]);
        let t0 = Instant::now();
        while threads.load(Ordering::Relaxed) > 0 && t0.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(threads.load(Ordering::Relaxed), 0, "every thread gave its place back");
        id(start(&mut g1, format!("http://{addr}/x"), WALL_US));
    }

    #[test]
    fn a_zero_wait_is_a_probe() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        let a = id(start(&mut g, format!("http://{addr}/slow"), WALL_US));
        let t0 = Instant::now();
        assert_eq!(wait(&mut g, &[a], 0), Ok(HostReply::Unit));
        assert!(t0.elapsed() < Duration::from_millis(50));
        // A short wait ends with nothing done too; then the answer comes.
        assert_eq!(wait(&mut g, &[a], 50), Ok(HostReply::Unit));
        assert_eq!(collect(&mut g, vec![a]), [(a, Ok("200 /slow".to_string()))]);
    }

    /// A request runs within the call's wall budget as it was at the start; past it, `timeout`.
    /// The app's log names the front's own ceiling when that was the shorter one.
    #[test]
    fn timeouts() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        let a = id(start(&mut g, format!("http://{addr}/slow"), 100_000));
        let t0 = Instant::now();
        assert_eq!(collect(&mut g, vec![a]), [(a, Err(ErrCode::Timeout))]);
        assert!(t0.elapsed() < Duration::from_millis(280), "{:?}", t0.elapsed());
        assert!(logs(&g).is_empty(), "the call's own budget is not the front's ceiling: {:?}", logs(&g));
        assert_eq!(g.stats.egress.load(Ordering::Relaxed), 0);
        // The wait itself never outlasts the call's wall budget.
        let b = id(start(&mut g, format!("http://{addr}/slow"), WALL_US));
        let t0 = Instant::now();
        assert_eq!(g.call(HostCall::FetchWait { ids: vec![b], timeout_ms: 10_000 }, 50_000), Ok(HostReply::Unit));
        assert!(t0.elapsed() < Duration::from_millis(250), "{:?}", t0.elapsed());

        let p = FetchPolicy { max_timeout: Duration::from_millis(100), timeout_note: Some(" on Uno Spark".into()), ..policy(addr) };
        let mut g = io(p, Plan::Free);
        let a = id(start(&mut g, format!("http://{addr}/slow"), WALL_US));
        assert_eq!(collect(&mut g, vec![a]), [(a, Err(ErrCode::Timeout))]);
        assert_eq!(logs(&g), ["fetch: timeout 0.1 s on Uno Spark (the other server did not answer in time)"]);
    }

    /// An answer that comes while the guest waits for another request is kept for its own wait.
    #[test]
    fn an_answer_not_asked_for_is_kept() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        let fast = id(start(&mut g, format!("http://{addr}/fast"), WALL_US));
        let slow = id(start(&mut g, format!("http://{addr}/slow"), WALL_US));
        assert_eq!(collect(&mut g, vec![slow]), [(slow, Ok("200 /slow".to_string()))]);
        let t0 = Instant::now();
        assert_eq!(collect(&mut g, vec![fast]), [(fast, Ok("200 /fast".to_string()))]);
        assert!(t0.elapsed() < Duration::from_millis(50), "already there");
        let one = |p: &str| GwIo::request_bytes(&head(format!("http://{addr}{p}")), b"");
        assert_eq!(g.stats.egress.load(Ordering::Relaxed), one("/fast") + one("/slow"));
    }

    /// A dropped request: its place is free at once, its answer is never delivered.
    #[test]
    fn a_dropped_request_is_forgotten() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        let a = id(start(&mut g, format!("http://{addr}/slow"), WALL_US));
        assert_eq!(g.call(HostCall::FetchDrop { id: a }, WALL_US), Ok(HostReply::Unit));
        assert!(g.fetches.inflight.is_empty());
        assert_eq!(wait(&mut g, &[a], 0).err(), Some(ErrCode::NotFound));
        let b = id(start(&mut g, format!("http://{addr}/slow?b"), WALL_US));
        assert_eq!(collect(&mut g, vec![b]), [(b, Ok("200 /slow?b".to_string()))]);
        assert!(g.fetches.ready.is_empty(), "the dropped answer was not kept");
    }

    /// The old synchronous path still works beside the new one.
    #[test]
    fn http_fetch_still_works() {
        let addr = mock_server();
        let mut g = io(policy(addr), Plan::Free);
        let r = g.call(HostCall::HttpFetch { head: head(format!("http://{addr}/old")), body: vec![], timeout_ms: None }, WALL_US).unwrap();
        let HostReply::HttpResp { head: h, body } = r else { panic!("{r:?}") };
        assert_eq!((h.status, body.as_slice()), (200, &b"/old"[..]));
    }
}

/// Clean exit IP through a fake provider on loopback (docs/EXIT_IP.md): what leaves, and what is
/// refused before anything leaves.
#[cfg(test)]
mod exit_ip_tests {
    use super::*;
    use crate::backends::{DirStorage, MemKv, MockAi, MockDb};
    use crate::exit_ip::{ExitGuard, ExitLimits, ExitRoute, StaticRoutes};
    use crate::fetch::FetchPolicy;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;

    /// A proxy that answers every request itself with what it got: the request line and headers.
    fn fake_proxy() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let seen = s2.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut head = String::new();
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        head.push_str(&line);
                    }
                    seen.lock().unwrap().push(head.clone());
                    let mut s = s;
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}", head.len());
                });
            }
        });
        (addr, seen)
    }

    /// An ordinary server (the direct path), answering with the request line.
    fn origin() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut first = String::new();
                    let _ = r.read_line(&mut first);
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    let mut s = s;
                    let body = format!("direct {first}");
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                });
            }
        });
        addr
    }

    fn io(proxy: SocketAddr, target: SocketAddr, own: bool, default: Option<&str>, limits: ExitLimits) -> GwIo {
        let route = Arc::new(ExitRoute::dev_local("DE", own, proxy.port(), "user1", "pass1").unwrap());
        let exit = ExitIp { routes: Arc::new(StaticRoutes(HashMap::from([("DE".to_string(), route)]))), guard: Arc::new(ExitGuard::new(limits, None)) };
        let spark = Spark {
            account: 42,
            name: "parser".into(),
            plan: Plan::Free,
            env: HashMap::new(),
            secrets: Secrets::default(),
            kv: vec![],
            dbs: vec![],
            storage: false,
            ai: false,
            dev_cpu_ms: None,
            dev_cell_mem: None,
            always_on: false,
            dev_idle_ms: None,
            space_ticket: None,
            kv_space: None,
            exit_ip: default.map(str::to_string),
        };
        let svc = Services {
            kv: Arc::new(MemKv::default()),
            storage: Arc::new(DirStorage { root: std::env::temp_dir().join("spark-exit-none") }),
            db: Arc::new(MockDb),
            ai: Arc::new(MockAi),
            fetch: Fetcher::new(FetchPolicy { dev_allow: vec![target], threads: Arc::new(AtomicUsize::new(0)), ..Default::default() }),
            machines: Arc::new(UnoMachines::off()),
            timers: None,
            exit: Some(Arc::new(exit)),
            space: Arc::new(crate::backends::NoSpace),
        };
        let exit_default = spark.exit_ip.clone();
        GwIo {
            spark: Arc::new(spark),
            svc: Arc::new(svc),
            meter: Arc::new(Meter::default()),
            limits: crate::plan::limits(Plan::Free),
            nonce: "n".into(),
            counts: CallCounts::default(),
            logs: LogSink::default(),
            free: true,
            stats: Arc::new(IoStats::default()),
            thread_cpu: None,
            stream: None,
            fetches: Fetches::default(),
            exit_default,
            user_ticket: None,
            invocation: "inv".into(),
        }
    }

    fn get(g: &mut GwIo, url: String, headers: Vec<(String, String)>, method: &str) -> HostResult {
        g.call(HostCall::HttpFetch { head: ReqHead { method: method.into(), url, headers }, body: vec![], timeout_ms: None }, 10_000_000)
    }

    fn body(r: HostResult) -> String {
        match r {
            Ok(HostReply::HttpResp { body, .. }) => String::from_utf8(body).unwrap(),
            other => panic!("not an answer: {other:?}"),
        }
    }

    #[test]
    fn the_apps_setting_sends_through_the_address_without_our_marks() {
        let (proxy, seen) = fake_proxy();
        let target = origin();
        let mut g = io(proxy, target, false, Some("DE"), ExitLimits::default());
        let got = body(get(&mut g, format!("http://{target}/page?q=1"), vec![("accept".into(), "text/html".into())], "GET"));
        assert!(got.starts_with(&format!("GET http://{target}/page?q=1 HTTP/1.1")), "absolute form to the proxy: {got}");
        let lower = got.to_ascii_lowercase();
        assert!(lower.contains("proxy-authorization: basic ") && got.contains("dXNlcjE6cGFzczE="), "the provider's credentials (user1:pass1): {got}");
        assert!(!lower.contains("x-uno-spark"), "no mark of ours through the address: {got}");
        assert!(!lower.contains("x-uno-exit-ip"));
        assert!(lower.contains("accept: text/html"));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_header_overrides_the_setting_and_is_never_sent() {
        let (proxy, seen) = fake_proxy();
        let target = origin();
        // The app goes out directly; one request asks for Germany.
        let mut g = io(proxy, target, false, None, ExitLimits::default());
        let direct = body(get(&mut g, format!("http://{target}/a"), vec![], "GET"));
        assert!(direct.starts_with("direct GET /a"), "{direct}");
        let via = body(get(&mut g, format!("http://{target}/b"), vec![("X-Uno-Exit-IP".into(), "de".into())], "GET"));
        assert!(via.starts_with(&format!("GET http://{target}/b")), "{via}");
        assert!(!via.to_ascii_lowercase().contains("x-uno-exit-ip"));
        // An app set to Germany; one request goes out directly.
        let mut g = io(proxy, target, false, Some("DE"), ExitLimits::default());
        let off = body(get(&mut g, format!("http://{target}/c"), vec![("x-uno-exit-ip".into(), "off".into())], "GET"));
        assert!(off.starts_with("direct GET /c"), "{off}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn what_cannot_go_through_is_refused_and_not_sent_from_the_data_center() {
        let (proxy, seen) = fake_proxy();
        let target = origin();
        let mut g = io(proxy, target, false, Some("DE"), ExitLimits::default());
        // A country with no address: refused, the reason in the log.
        let r = get(&mut g, format!("http://{target}/x"), vec![("x-uno-exit-ip".into(), "JP".into())], "GET");
        assert_eq!(r.err(), Some(ErrCode::Unavailable));
        // The shared address only reads.
        let r = get(&mut g, format!("http://{target}/login"), vec![], "POST");
        assert_eq!(r.err(), Some(ErrCode::Denied));
        // A bad code.
        assert_eq!(get(&mut g, format!("http://{target}/x"), vec![("x-uno-exit-ip".into(), "Germany".into())], "GET").err(), Some(ErrCode::BadArg));
        // Private targets stay refused through the address.
        assert_eq!(get(&mut g, "http://10.0.0.1/".into(), vec![], "GET").err(), Some(ErrCode::Denied));
        assert_eq!(get(&mut g, "http://169.254.169.254/latest/".into(), vec![], "GET").err(), Some(ErrCode::Denied));
        assert!(seen.lock().unwrap().is_empty(), "nothing reached the proxy");
        let logs = g.logs.lock().unwrap().iter().map(|(_, l)| l.clone()).collect::<Vec<_>>().join("\n");
        assert!(logs.contains("exit ip JP"), "{logs}");
        assert!(logs.contains("only reads pages"), "{logs}");
        // The account's own address takes a POST.
        let mut g = io(proxy, target, true, Some("DE"), ExitLimits::default());
        let ok = body(get(&mut g, format!("http://{target}/login"), vec![], "POST"));
        assert!(ok.starts_with(&format!("POST http://{target}/login")), "{ok}");
    }

    /// https goes as our own CONNECT with `Basic` (ProxyVenture closes ureq's lower-case `basic`).
    #[test]
    fn https_opens_a_tunnel_with_capitalised_basic() {
        let (proxy, seen) = fake_proxy();
        let target = origin();
        let mut g = io(proxy, target, false, Some("DE"), ExitLimits::default());
        // The fake proxy is no proxy: TLS fails after its answer; what matters is what it got.
        let r = get(&mut g, format!("https://{target}/x"), vec![], "GET");
        assert!(r.is_err());
        let heads = seen.lock().unwrap().clone();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(heads[0].starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")), "{heads:?}");
        assert!(heads[0].contains("Proxy-Authorization: Basic dXNlcjE6cGFzczE=\r\n"), "{heads:?}");
    }

    #[test]
    fn without_exit_on_the_front_a_request_for_it_is_refused() {
        let target = origin();
        let (proxy, _) = fake_proxy();
        let mut g = io(proxy, target, false, None, ExitLimits::default());
        Arc::get_mut(&mut g.svc).unwrap().exit = None;
        let r = get(&mut g, format!("http://{target}/x"), vec![("x-uno-exit-ip".into(), "DE".into())], "GET");
        assert_eq!(r.err(), Some(ErrCode::Denied));
        assert!(body(get(&mut g, format!("http://{target}/y"), vec![], "GET")).starts_with("direct GET /y"));
    }

    #[test]
    fn the_daily_cap_counts_requests_through_the_shared_address() {
        let (proxy, _) = fake_proxy();
        let target = origin();
        let mut g = io(proxy, target, false, Some("DE"), ExitLimits { pool_day_free: 2, ..Default::default() });
        for _ in 0..2 {
            body(get(&mut g, format!("http://{target}/x"), vec![], "GET"));
        }
        assert_eq!(get(&mut g, format!("http://{target}/x"), vec![], "GET").err(), Some(ErrCode::Limit));
    }

    /// By hand, against a real address (docs/EXIT_IP.md "Demo"): `SPARK_EXIT_DEMO=http://user:pass@ip:port
    /// cargo test -p spark-gw --lib live_through_a_real_address -- --ignored --nocapture`. The same
    /// path an app's `fetch` takes on the gateway: the address the site sees is the route's, not the
    /// gateway's own (the same request with `x-uno-exit-ip: off`).
    #[test]
    #[ignore]
    fn live_through_a_real_address() {
        let u = url::Url::parse(&std::env::var("SPARK_EXIT_DEMO").expect("SPARK_EXIT_DEMO=http://user:pass@ip:port")).unwrap();
        let route = ExitRoute::new("DE", false, "", u.host_str().unwrap().parse().unwrap(), u.port().unwrap(), u.username(), u.password().unwrap_or("")).unwrap();
        let exit = ExitIp { routes: Arc::new(StaticRoutes(HashMap::from([("DE".to_string(), Arc::new(route))]))), guard: Arc::new(ExitGuard::new(ExitLimits::default(), None)) };
        let mut g = io("127.0.0.1:9".parse().unwrap(), "127.0.0.1:9".parse().unwrap(), false, Some("DE"), ExitLimits::default());
        Arc::get_mut(&mut g.svc).unwrap().exit = Some(Arc::new(exit));
        let ip = |page: &str| serde_json::from_str::<serde_json::Value>(page).ok().and_then(|v| v["ip"].as_str().map(str::to_owned));
        let mut seen = None;
        for url in ["https://ipinfo.io/json", "http://ip-api.com/json/?fields=query,country,city,isp,as"] {
            let t = Instant::now();
            let got = body(get(&mut g, url.into(), vec![], "GET"));
            println!("through the address ({} ms): {url}\n{got}", t.elapsed().as_millis());
            seen = seen.or_else(|| ip(&got));
        }
        let direct = body(get(&mut g, "https://ipinfo.io/json".into(), vec![("x-uno-exit-ip".into(), "off".into())], "GET"));
        println!("direct, for comparison:\n{direct}");
        let (seen, direct) = (seen.expect("no address through the route"), ip(&direct).expect("no direct address"));
        assert_ne!(seen, direct, "the request went out from the gateway's own address");
    }

    #[test]
    fn parallel_starts_go_through_the_address_too() {
        let (proxy, seen) = fake_proxy();
        let target = origin();
        let mut g = io(proxy, target, false, Some("DE"), ExitLimits::default());
        let id = match g.call(HostCall::FetchStart { head: ReqHead { method: "GET".into(), url: format!("http://{target}/p"), headers: vec![] }, body: vec![], timeout_ms: None }, 10_000_000) {
            Ok(HostReply::Int(id)) => id as u32,
            other => panic!("{other:?}"),
        };
        match g.call(HostCall::FetchWait { ids: vec![id], timeout_ms: 5000 }, 10_000_000) {
            Ok(HostReply::FetchDone { result: Ok((_, b)), .. }) => assert!(String::from_utf8(b).unwrap().starts_with(&format!("GET http://{target}/p"))),
            other => panic!("{other:?}"),
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}
