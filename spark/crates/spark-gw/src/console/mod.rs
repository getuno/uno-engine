// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The gateway's link to the product console: quota leases and usage batches
//! (docs/S2_CONSOLE_LINK.md).
//!
//! - [`Console`] is the contract: `POST /internal/spark/lease` and `POST /internal/spark/usage`.
//!   [`http::HttpConsole`] speaks it over HTTP with the service token; tests script it.
//! - [`ConsoleLink`] is what the gateway uses: `admit` takes a call out of the account's lease,
//!   the returned [`Permit`] is committed with the call's usage or dropped (the unit goes back).
//!   Two threads work behind it: one renews leases, one writes the spool and sends batches.
//! - A gateway without a link (`Gateway::new` alone) behaves as before: limits from `plan.rs`,
//!   the monthly counter in `Meter`. That stays the dev and test default.

pub mod http;
pub mod ids;
pub mod lease;
pub mod mock;
pub mod time;
pub mod usage;

use crate::plan::SparkLimits;
use ids::{ConsoleIds, Directory, IdError};
use lease::{Admitted, BookConfig, Deny, Gate, LeaseBook, RefreshJob};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use time::{WallClock, day_of, system_clock};
pub use usage::Counters;
use usage::{Ledger, Spool, batch_totals};

// ------------------------------------------------------------------ the contract

/// One line of a usage batch: exactly the fields of the contract, nothing else about the customer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageItem {
    pub user_id: i32,
    pub spark_id: i64,
    /// UTC day, `YYYY-MM-DD`.
    pub day: String,
    pub calls: u64,
    pub cpu_ms: u64,
    pub wall_ms: u64,
    pub egress_bytes: u64,
    pub kv_reads: u64,
    pub kv_writes: u64,
    pub errors: u64,
}

/// Body of `POST /internal/spark/usage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBatch {
    /// Idempotency key: the console applies an id once.
    pub batch_id: String,
    pub gateway: String,
    pub items: Vec<UsageItem>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageAck {
    Accepted,
    /// The console had this `batch_id` already and changed nothing.
    Duplicate,
}

/// `POST /internal/spark/lease`: header `X-Uno-Account: <user_id>`, body `{spark_id, gateway, pending_calls}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRequest {
    pub user_id: i32,
    pub spark_id: i64,
    pub gateway: String,
    /// Calls of the account on this gateway that the console has not been told about.
    pub pending_calls: u64,
}

/// The console's answer to a lease request, as sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseAnswer {
    pub state: String,
    pub grant_calls: u64,
    pub stop: Option<String>,
    pub payg_closed: bool,
    pub calls_used: u64,
    pub calls_limit: u64,
    pub cpu_used_ms: u64,
    pub cpu_limit_ms: u64,
    pub plan_level: String,
    pub limits: Option<SparkLimits>,
    pub ttl_s: Option<u64>,
}

/// No lease the contract describes is larger than 100 000 calls; ten times that is not a lease.
pub const MAX_GRANT: u64 = 1_000_000;

impl LeaseAnswer {
    /// Strict where a wrong value would cost money or safety (`state`, `grant_calls`, `limits`,
    /// `ttl_s`), tolerant for the informational fields.
    pub fn from_json(v: &Value) -> Result<LeaseAnswer, String> {
        let o = v.as_object().ok_or("the lease answer is not a JSON object")?;
        let state = o.get("state").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 32).ok_or("the lease answer has no `state`")?.to_string();
        let count = |k: &str| -> Result<Option<u64>, String> {
            match o.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(x) => x.as_u64().map(Some).ok_or_else(|| format!("`{k}` is not a non-negative integer")),
            }
        };
        let grant_calls = count("grant_calls")?.unwrap_or(0);
        if grant_calls > MAX_GRANT {
            return Err(format!("grant_calls = {grant_calls} is larger than any lease of the contract"));
        }
        let limits = match o.get("limits") {
            None | Some(Value::Null) => None,
            Some(l) => {
                let l: SparkLimits = serde_json::from_value(l.clone()).map_err(|e| format!("`limits`: {e}"))?;
                l.validate()?;
                Some(l)
            }
        };
        let loose = |k: &str| o.get(k).and_then(Value::as_u64).unwrap_or(0);
        Ok(LeaseAnswer {
            state,
            grant_calls,
            stop: o.get("stop").and_then(Value::as_str).filter(|s| !s.is_empty()).map(|s| s.chars().take(32).collect()),
            payg_closed: o.get("payg_closed").and_then(Value::as_bool).unwrap_or(false),
            calls_used: loose("calls_used"),
            calls_limit: loose("calls_limit"),
            cpu_used_ms: loose("cpu_used_ms"),
            cpu_limit_ms: loose("cpu_limit_ms"),
            plan_level: o.get("plan_level").and_then(Value::as_str).unwrap_or("").chars().take(32).collect(),
            limits,
            ttl_s: count("ttl_s")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsoleError {
    /// No definite answer: no connection, timeout, 5xx, a redirect, a body that is not the
    /// contract. Whether the request was applied is unknown.
    Unreachable(String),
    /// A definite refusal that is neither of the two below (401, 403 without a Spark code, 404,
    /// 400 …). Nothing was applied.
    Rejected { status: u16, code: String },
    /// `403 SPARK_UNAVAILABLE` on a lease: the product is switched off for the account.
    SparkUnavailable,
    /// `422 SPARK_BAD_BATCH` on usage: nothing applied, the batch id not consumed.
    BadBatch,
}

impl fmt::Display for ConsoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsoleError::Unreachable(m) => write!(f, "no answer: {m}"),
            ConsoleError::Rejected { status, code } => write!(f, "refused: HTTP {status} {code}"),
            ConsoleError::SparkUnavailable => write!(f, "403 SPARK_UNAVAILABLE"),
            ConsoleError::BadBatch => write!(f, "422 SPARK_BAD_BATCH"),
        }
    }
}

/// The console as the gateway sees it.
pub trait Console: Send + Sync {
    fn lease(&self, req: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError>;
    fn usage(&self, batch: &UsageBatch) -> Result<UsageAck, ConsoleError>;
}

// ------------------------------------------------------------------ the link

#[derive(Clone)]
pub struct LinkConfig {
    /// Name of this gateway instance in batches and lease requests.
    pub gateway: String,
    /// Folder of the spool file. `None`: usage lives in memory only (tests, dev).
    pub state_dir: Option<PathBuf>,
    /// A batch is sealed and sent this often.
    pub flush_every: Duration,
    /// The accumulator is written to the spool this often when it changed: what a hard kill can lose.
    pub checkpoint_every: Duration,
    pub batch_max_items: usize,
    /// A sealed batch older than this is not retried (the console forgets batch ids after 7 days).
    pub batch_max_age: Duration,
    pub lease_wait: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    pub outage_grace: Duration,
    pub outage_credit: bool,
    pub recheck_max: Duration,
    pub default_ttl: Duration,
    pub clock: WallClock,
}

impl LinkConfig {
    pub fn new(gateway: &str) -> LinkConfig {
        LinkConfig {
            gateway: gateway.to_string(),
            state_dir: None,
            flush_every: Duration::from_secs(10),
            checkpoint_every: Duration::from_secs(1),
            batch_max_items: 500,
            batch_max_age: Duration::from_secs(6 * 24 * 3600),
            lease_wait: Duration::from_millis(2500),
            backoff_min: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
            outage_grace: Duration::from_secs(600),
            outage_credit: true,
            recheck_max: Duration::from_secs(30),
            default_ttl: Duration::from_secs(60),
            clock: system_clock(),
        }
    }

    fn check(&self) -> Result<(), String> {
        let g = &self.gateway;
        if g.is_empty() || g.len() > 64 || !g.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(format!("gateway name {g:?}: 1..=64 characters of [A-Za-z0-9._-]"));
        }
        if self.flush_every.is_zero() || self.checkpoint_every.is_zero() || self.recheck_max < Duration::from_millis(1) || self.backoff_min.is_zero() || self.backoff_max < self.backoff_min {
            return Err("intervals of the console link must be positive (and backoff_max >= backoff_min)".into());
        }
        Ok(())
    }
}

/// What one billed call adds to the accounting.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallUsage {
    pub cpu_us: u64,
    pub wall_us: u64,
    pub egress_bytes: u64,
    pub kv_reads: u64,
    pub kv_writes: u64,
    /// The client got a platform error instead of the guest's answer.
    pub error: bool,
}

#[derive(Default)]
pub struct LinkStats {
    pub batches_acked: AtomicU64,
    pub batches_duplicate: AtomicU64,
    pub batches_split: AtomicU64,
    pub batches_quarantined: AtomicU64,
    pub usage_failures: AtomicU64,
    pub spool_writes: AtomicU64,
    pub spool_failures: AtomicU64,
    pub calls_committed: AtomicU64,
}

/// What a flush attempt ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flush {
    /// Nothing is waiting: everything sealed has been answered.
    Clean,
    /// A batch is waiting for a later attempt (the console did not answer or refused).
    Pending,
    /// The spool could not be written; nothing was sent.
    SpoolError,
}

struct FlushIo {
    spool: Option<Spool>,
    last_seal: Instant,
    retry_at: Instant,
    backoff: Duration,
    failing: bool,
}

struct Inner {
    cfg: LinkConfig,
    console: Arc<dyn Console>,
    directory: Arc<dyn Directory>,
    book: LeaseBook,
    /// Keeps a usage post and lease requests from overlapping (`lease::Gate`).
    gate: Arc<Gate>,
    ledger: Mutex<Ledger>,
    io: Mutex<FlushIo>,
    /// Requests for an immediate flush (a counter), and the last request the usage thread served.
    wake: (Mutex<u64>, Condvar),
    flushed: (Mutex<u64>, Condvar),
    stop: AtomicBool,
    /// TESTS: behave as if the process was killed — nothing more is written or sent.
    dead: AtomicBool,
    stats: LinkStats,
}

fn batch_id() -> String {
    let mut b = crate::urandom::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

impl Inner {
    /// Write the spool if memory is ahead of it. `false`: the write failed (memory stays ahead).
    fn persist(&self, io: &mut FlushIo) -> bool {
        let Some(spool) = &io.spool else {
            self.ledger.lock().unwrap().mark_clean();
            return true;
        };
        let state = {
            let mut l = self.ledger.lock().unwrap();
            if !l.is_dirty() {
                return true;
            }
            l.mark_clean();
            l.state()
        };
        match spool.write(&state) {
            Ok(()) => {
                self.stats.spool_writes.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(e) => {
                self.ledger.lock().unwrap().mark_dirty();
                if self.stats.spool_failures.fetch_add(1, Ordering::Relaxed) % 60 == 0 {
                    eprintln!("[spark-gw] USAGE SPOOL WRITE FAILED: {e}; usage is held in memory and not sent until the spool can be written");
                }
                false
            }
        }
    }

    fn settle_batch(&self, batch: &UsageBatch) {
        for (user, t) in batch_totals(batch) {
            self.book.acked(user, t.calls, t.cpu_us);
        }
    }

    /// One pass of the usage pipeline: seal when due, write the spool, send what is sealed.
    /// `force`: seal now and ignore the retry pause (shutdown, CPU-pool check, tests).
    fn flush(&self, force: bool) -> Flush {
        let mut io = self.io.lock().unwrap();
        let mut forced_seal = force;
        loop {
            if self.dead.load(Ordering::Relaxed) {
                return Flush::Pending;
            }
            let now_unix = (self.cfg.clock)();
            {
                let mut l = self.ledger.lock().unwrap();
                let due = io.last_seal.elapsed() >= self.cfg.flush_every || l.open_lines() >= self.cfg.batch_max_items;
                if l.sealed_len() == 0 && (due || forced_seal) {
                    io.last_seal = Instant::now();
                    forced_seal = false;
                    l.seal(now_unix, batch_id);
                }
            }
            // A sealed batch is on disk before it is sent, an answered one is off the disk before
            // the next is sealed: the order that makes a resend after a crash carry the same id.
            if !self.persist(&mut io) {
                return Flush::SpoolError;
            }
            let Some(front) = self.ledger.lock().unwrap().front().cloned() else {
                return Flush::Clean;
            };
            let id = front.batch.batch_id.clone();
            if now_unix.saturating_sub(front.sealed_unix) > self.cfg.batch_max_age.as_secs() {
                let q = self.ledger.lock().unwrap().quarantine_front(&id, "older than the console's idempotency window: a retry could be applied twice", now_unix);
                if let Some(b) = q {
                    self.quarantined(&b, "too old to retry safely");
                }
                continue;
            }
            if !force && Instant::now() < io.retry_at {
                return Flush::Pending;
            }
            // From the post until its answer is booked no lease request is sent: `pending_calls`
            // would count this batch's calls a second time.
            let _apart = self.gate.usage(self.cfg.lease_wait);
            match self.console.usage(&front.batch) {
                Ok(ack) => {
                    if self.dead.load(Ordering::Relaxed) {
                        return Flush::Pending;
                    }
                    if self.ledger.lock().unwrap().ack_front(&id).is_some() {
                        self.settle_batch(&front.batch);
                    }
                    self.stats.batches_acked.fetch_add(1, Ordering::Relaxed);
                    if ack == UsageAck::Duplicate {
                        self.stats.batches_duplicate.fetch_add(1, Ordering::Relaxed);
                    }
                    if io.failing {
                        eprintln!("[spark-gw] console: usage batches are accepted again");
                    }
                    io.failing = false;
                    io.backoff = self.cfg.backoff_min;
                    io.retry_at = Instant::now();
                }
                Err(ConsoleError::BadBatch) => {
                    let (split, single) = {
                        let mut l = self.ledger.lock().unwrap();
                        let n = l.split_front(&id, batch_id);
                        (n, if n == 0 { l.quarantine_front(&id, "422 SPARK_BAD_BATCH for a single line", now_unix) } else { None })
                    };
                    if split > 0 {
                        self.stats.batches_split.fetch_add(1, Ordering::Relaxed);
                        eprintln!("[spark-gw] console: usage batch {id} refused as a whole (422 SPARK_BAD_BATCH), {split} lines; resending line by line");
                    } else if let Some(b) = single {
                        self.quarantined(&b, "refused by the console (422 SPARK_BAD_BATCH)");
                    }
                }
                Err(e) => {
                    self.stats.usage_failures.fetch_add(1, Ordering::Relaxed);
                    if !io.failing {
                        eprintln!("[spark-gw] console: usage batch {id} not accepted ({e}); it will be resent with the same id");
                    }
                    io.failing = true;
                    io.retry_at = Instant::now() + io.backoff;
                    io.backoff = (io.backoff * 2).min(self.cfg.backoff_max);
                    return Flush::Pending;
                }
            }
        }
    }

    /// Ask the usage thread to seal and send now, and wait for that pass — but not longer than
    /// `patience`: a call is waiting for the lease request that follows.
    fn flush_soon(&self, patience: Duration) {
        let want = {
            let (m, cv) = &self.wake;
            let mut kicks = m.lock().unwrap();
            *kicks += 1;
            cv.notify_all();
            *kicks
        };
        let deadline = Instant::now() + patience;
        let (m, cv) = &self.flushed;
        let mut done = m.lock().unwrap();
        while *done < want && !self.stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            done = cv.wait_timeout(done, deadline - now).unwrap().0;
        }
    }

    fn quarantined(&self, b: &UsageBatch, why: &str) {
        self.stats.batches_quarantined.fetch_add(1, Ordering::Relaxed);
        self.settle_batch(b);
        let lines: Vec<String> = b.items.iter().map(|i| format!("user {} spark {} day {} calls {}", i.user_id, i.spark_id, i.day, i.calls)).collect();
        eprintln!("[spark-gw] USAGE QUARANTINED: batch {} {why}; kept in the spool for manual reconciliation: {}", b.batch_id, lines.join("; "));
    }
}

/// An admitted call. Commit it with the call's usage when it was billed; dropping it without a
/// commit gives the lease unit back (the call never reached customer code).
pub struct Permit {
    inner: Arc<Inner>,
    ids: ConsoleIds,
    adm: Admitted,
    settled: bool,
}

impl Permit {
    pub fn limits(&self) -> SparkLimits {
        self.adm.limits
    }
    pub fn free(&self) -> bool {
        self.adm.free
    }

    /// The call reached customer code: it goes into the accounting. (Stop the front and let the
    /// calls in flight finish before `ConsoleLink::shutdown`: a call committed after it is not
    /// written anywhere.)
    pub fn commit(mut self, u: CallUsage) {
        self.settled = true;
        let inner = &self.inner;
        let day = day_of((inner.cfg.clock)());
        let c = Counters { calls: 1, cpu_us: u.cpu_us, wall_us: u.wall_us, egress_bytes: u.egress_bytes, kv_reads: u.kv_reads, kv_writes: u.kv_writes, errors: u.error as u64 };
        inner.ledger.lock().unwrap().add(self.ids, day, &c);
        inner.stats.calls_committed.fetch_add(1, Ordering::Relaxed);
        inner.book.settle_billed(self.ids, u.cpu_us);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if !self.settled {
            self.inner.book.refund(&self.adm);
        }
    }
}

/// Calls for the node's own HTTPS entry (docs/EDGE_CELLS.md, limits): one admission out of the
/// account's lease and as many more as asked and the balance has, given to the node as its grant.
/// Settle it with what the node served of it at the next sync; dropped unsettled, every call of
/// it goes back (the node got none of them).
pub struct Batch {
    inner: Arc<Inner>,
    adm: Admitted,
    n: u64,
    settled: bool,
}

impl Batch {
    /// How many calls the node may serve on it.
    pub fn calls(&self) -> u64 {
        self.n
    }
    pub fn limits(&self) -> SparkLimits {
        self.adm.limits
    }
    pub fn free(&self) -> bool {
        self.adm.free
    }

    /// The node served `used` calls of it (`cpu_us` in all; the calls themselves go into the
    /// accounting with `ConsoleLink::record_served`): the rest go back to the balance.
    pub fn settle(mut self, used: u64, cpu_us: u64) {
        self.settled = true;
        self.inner.book.settle_batch(self.adm.user_id, Some((&self.adm, self.n)), used, cpu_us);
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if !self.settled {
            self.inner.book.settle_batch(self.adm.user_id, Some((&self.adm, self.n)), 0, 0);
        }
    }
}

pub struct ConsoleLink {
    inner: Arc<Inner>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl ConsoleLink {
    /// Open the spool (continuing whatever a previous run left), start the two threads.
    pub fn start(cfg: LinkConfig, console: Arc<dyn Console>, directory: Arc<dyn Directory>) -> Result<Arc<ConsoleLink>, String> {
        cfg.check()?;
        let (spool, ledger) = match &cfg.state_dir {
            Some(dir) => {
                let (spool, st) = Spool::open(dir)?;
                let ledger = match st {
                    Some(st) => Ledger::restore(&cfg.gateway, cfg.batch_max_items, st),
                    None => Ledger::new(&cfg.gateway, cfg.batch_max_items),
                };
                (Some(spool), ledger)
            }
            None => (None, Ledger::new(&cfg.gateway, cfg.batch_max_items)),
        };
        let gate = Arc::new(Gate::default());
        let book = LeaseBook::new(
            BookConfig {
                gateway: cfg.gateway.clone(),
                lease_wait: cfg.lease_wait,
                backoff_min: cfg.backoff_min,
                backoff_max: cfg.backoff_max,
                renew_gap: cfg.backoff_min,
                outage_grace: cfg.outage_grace,
                outage_credit: cfg.outage_credit,
                recheck_max: cfg.recheck_max,
                default_ttl: cfg.default_ttl,
                clock: cfg.clock.clone(),
            },
            console.clone(),
            gate.clone(),
        );
        let restored = ledger.unacked_by_user();
        if !restored.is_empty() || ledger.sealed_len() > 0 {
            eprintln!(
                "[spark-gw] console: continuing from the spool: {} sealed batch(es), {} unreported call(s), {} quarantined batch(es)",
                ledger.sealed_len(),
                restored.values().map(|t| t.calls).sum::<u64>(),
                ledger.quarantine().len()
            );
        }
        for (user, t) in &restored {
            book.seed_unacked(*user, t.calls, t.cpu_us);
        }
        let now = Instant::now();
        let io = FlushIo { spool, last_seal: now, retry_at: now, backoff: cfg.backoff_min, failing: false };
        let inner = Arc::new(Inner {
            cfg,
            console,
            directory,
            book,
            gate,
            ledger: Mutex::new(ledger),
            io: Mutex::new(io),
            wake: (Mutex::new(0), Condvar::new()),
            flushed: (Mutex::new(0), Condvar::new()),
            stop: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            stats: LinkStats::default(),
        });
        let (tx, rx) = mpsc::channel::<RefreshJob>();
        inner.book.set_jobs(Some(tx));
        let weak = Arc::downgrade(&inner);
        inner.book.set_sync_flush(Some(Arc::new(move || {
            if let Some(i) = weak.upgrade() {
                i.flush_soon(i.cfg.lease_wait.min(Duration::from_secs(1)));
            }
        })));
        let mut threads = Vec::new();
        let i = inner.clone();
        threads.push(std::thread::Builder::new().name("spark-gw-lease".into()).spawn(move || {
            while let Ok(job) = rx.recv() {
                if i.stop.load(Ordering::Relaxed) {
                    break;
                }
                i.book.refresh(job, &|| {
                    i.flush(true);
                });
            }
        }).map_err(|e| e.to_string())?);
        let i = inner.clone();
        threads.push(std::thread::Builder::new().name("spark-gw-usage".into()).spawn(move || {
            let mut served = 0u64;
            loop {
                let kicks = {
                    let (m, cv) = &i.wake;
                    let mut kicks = m.lock().unwrap();
                    if *kicks == served && !i.stop.load(Ordering::Relaxed) {
                        kicks = cv.wait_timeout(kicks, i.cfg.checkpoint_every.min(i.cfg.flush_every)).unwrap().0;
                    }
                    *kicks
                };
                if i.stop.load(Ordering::Relaxed) {
                    break;
                }
                i.flush(kicks != served);
                if kicks != served {
                    served = kicks;
                    let (m, cv) = &i.flushed;
                    *m.lock().unwrap() = served;
                    cv.notify_all();
                }
            }
        }).map_err(|e| e.to_string())?);
        Ok(Arc::new(ConsoleLink { inner, threads: Mutex::new(threads) }))
    }

    /// The console address of a Spark, or why it cannot be served through the console.
    pub fn ids(&self, account: u64, name: &str) -> Result<ConsoleIds, IdError> {
        ids::resolve(&*self.inner.directory, account, name)
    }

    pub fn admit(&self, ids: ConsoleIds) -> Result<Permit, Deny> {
        let adm = self.inner.book.admit(ids)?;
        Ok(Permit { inner: self.inner.clone(), ids, adm, settled: false })
    }

    /// A batch of up to `want` calls (at least one) of the account of `ids`, for the node's entry.
    /// The first is admitted as a single call is (the console asked if the lease needs it), the
    /// rest come out of the same balance without asking.
    pub fn admit_batch(&self, ids: ConsoleIds, want: u64) -> Result<Batch, Deny> {
        let adm = self.inner.book.admit(ids)?;
        let n = 1 + self.inner.book.admit_more(&adm, want.saturating_sub(1));
        Ok(Batch { inner: self.inner.clone(), adm, n, settled: false })
    }

    /// What the node's entry served of the Spark `ids` since the last sync goes into the
    /// accounting as calls of its own (its calls, CPU and errors in the usage batches). The lease
    /// side is `Batch::settle` (or `settle_served` with no batch).
    pub fn record_served(&self, ids: ConsoleIds, c: &Counters) {
        // KV of the entry's requests may come without a call counted in the same sync (review
        // 11.11: such a line was dropped, and the KV never reached the console)
        if c.calls == 0 && c.kv_reads == 0 && c.kv_writes == 0 && c.cpu_us == 0 && c.wall_us == 0 && c.egress_bytes == 0 {
            return;
        }
        let inner = &self.inner;
        let day = day_of((inner.cfg.clock)());
        inner.ledger.lock().unwrap().add(ids, day, c);
        inner.stats.calls_committed.fetch_add(c.calls, Ordering::Relaxed);
    }

    /// Calls the node served on no batch of this gateway (a grant made before it started): they
    /// are pending for the console all the same.
    pub fn settle_served(&self, user_id: i32, used: u64, cpu_us: u64) {
        self.inner.book.settle_batch(user_id, None, used, cpu_us);
    }

    /// Seal and send now (tests, shutdown). Returns what is left.
    pub fn flush_now(&self) -> Flush {
        self.inner.flush(true)
    }

    pub fn stats(&self) -> &LinkStats {
        &self.inner.stats
    }
    pub fn lease_stats(&self) -> &lease::BookStats {
        &self.inner.book.stats
    }
    /// (lease balance, calls the console has not confirmed) of an account.
    pub fn peek(&self, user_id: i32) -> Option<(u64, u64)> {
        self.inner.book.peek(user_id)
    }
    /// Everything accumulated so far is in the spool file (or there is no spool).
    pub fn persisted(&self) -> bool {
        !self.inner.ledger.lock().unwrap().is_dirty()
    }
    /// Batches that will not be sent again (see the spool file).
    pub fn quarantined(&self) -> Vec<UsageBatch> {
        self.inner.ledger.lock().unwrap().quarantine().iter().map(|q| q.batch.clone()).collect()
    }

    fn stop_threads(&self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        self.inner.book.set_jobs(None);
        self.inner.book.set_sync_flush(None);
        {
            let (m, cv) = &self.inner.wake;
            let _g = m.lock().unwrap();
            cv.notify_all();
        }
        {
            let (m, cv) = &self.inner.flushed;
            let _g = m.lock().unwrap();
            cv.notify_all();
        }
        for t in self.threads.lock().unwrap().drain(..) {
            let _ = t.join();
        }
    }

    /// Orderly stop: everything accumulated is sealed, written and offered to the console once
    /// more; what the console did not take stays in the spool for the next start.
    pub fn shutdown(&self) -> Flush {
        self.stop_threads();
        if self.inner.dead.load(Ordering::Relaxed) {
            return Flush::Pending;
        }
        let r = self.inner.flush(true);
        let mut io = self.inner.io.lock().unwrap();
        self.inner.persist(&mut io);
        io.spool = None; // releases the folder's lock
        self.inner.dead.store(true, Ordering::Relaxed);
        r
    }

    /// TESTS: stop as a killed process would — nothing is sealed, written or sent any more, the
    /// spool keeps whatever the last write put there, the folder's lock is released.
    pub fn abort(&self) {
        self.inner.dead.store(true, Ordering::Relaxed);
        self.stop_threads();
        self.inner.io.lock().unwrap().spool = None;
    }
}

impl Drop for ConsoleLink {
    fn drop(&mut self) {
        if !self.inner.dead.load(Ordering::Relaxed) {
            self.shutdown();
        }
    }
}

/// The production wiring, all from the environment (docs/S2_CONSOLE_LINK.md §10):
/// `SPARK_CONSOLE_URL`, `SPARK_SERVICE_TOKEN`, `SPARK_GW_ID`, `SPARK_GW_STATE_DIR` (required: with
/// the real console usage must survive a restart), `SPARK_GW_SPARK_IDS` (the dev table of console
/// ids until the route table exists). `SPARK_GW_FLUSH_MS` and `SPARK_GW_CHECKPOINT_MS` shorten the
/// two intervals (tests).
pub fn link_from_env() -> Result<Arc<ConsoleLink>, String> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).ok_or_else(|| format!("{k} is not set"));
    let ms = |k: &str| -> Result<Option<Duration>, String> {
        match std::env::var(k).ok().filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) => v.parse::<u64>().ok().filter(|n| *n > 0).map(|n| Some(Duration::from_millis(n))).ok_or_else(|| format!("{k}: a positive number of milliseconds is expected")),
        }
    };
    let console = http::HttpConsole::from_env()?;
    let mut cfg = LinkConfig::new(&var("SPARK_GW_ID")?);
    cfg.state_dir = Some(PathBuf::from(var("SPARK_GW_STATE_DIR")?));
    if let Some(d) = ms("SPARK_GW_FLUSH_MS")? {
        cfg.flush_every = d;
    }
    if let Some(d) = ms("SPARK_GW_CHECKPOINT_MS")? {
        cfg.checkpoint_every = d;
    }
    let directory = ids::DevDirectory::parse(&std::env::var("SPARK_GW_SPARK_IDS").unwrap_or_default())?;
    ConsoleLink::start(cfg, Arc::new(console), Arc::new(directory))
}

/// Read at most `cap` bytes of a body; `None` if it is longer or cannot be read.
pub(crate) fn read_capped(r: impl Read, cap: usize) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    r.take(cap as u64 + 1).read_to_end(&mut v).ok()?;
    (v.len() <= cap).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn limits_json() -> Value {
        serde_json::to_value(crate::plan::limits(crate::plan::Plan::Small)).unwrap()
    }

    #[test]
    fn lease_answer_is_parsed_as_sent() {
        let v = json!({"state": "ok", "grant_calls": 100000, "stop": null, "payg_closed": false, "calls_used": 5, "calls_limit": 10000000,
            "cpu_used_ms": 7, "cpu_limit_ms": 72000000, "plan_level": "small", "limits": limits_json(), "ttl_s": 60, "future_field": [1, 2]});
        let a = LeaseAnswer::from_json(&v).unwrap();
        assert_eq!((a.state.as_str(), a.grant_calls, a.stop.clone(), a.ttl_s, a.cpu_limit_ms, a.plan_level.as_str()), ("ok", 100_000, None, Some(60), 72_000_000, "small"));
        assert_eq!(a.limits, Some(crate::plan::limits(crate::plan::Plan::Small)));
        let v = json!({"state": "exhausted", "stop": "cpu_pool"});
        let a = LeaseAnswer::from_json(&v).unwrap();
        assert_eq!((a.grant_calls, a.stop.as_deref(), a.limits), (0, Some("cpu_pool"), None));
    }

    /// Answers that are not the contract are errors, never a grant and never a panic.
    #[test]
    fn garbage_lease_answers_are_refused() {
        let mut bad_limits = limits_json();
        bad_limits.as_object_mut().unwrap().remove("mem_mb");
        let mut absurd = limits_json();
        absurd["mem_mb"] = json!(1_000_000_000u64);
        for v in [
            json!(null),
            json!([]),
            json!("ok"),
            json!(42),
            json!({}),
            json!({"state": ""}),
            json!({"state": 5, "grant_calls": 10}),
            json!({"state": "ok", "grant_calls": -1}),
            json!({"state": "ok", "grant_calls": "100"}),
            json!({"state": "ok", "grant_calls": 1.5}),
            json!({"state": "ok", "grant_calls": 100000000000u64, "limits": limits_json()}),
            json!({"state": "ok", "grant_calls": 10, "limits": bad_limits}),
            json!({"state": "ok", "grant_calls": 10, "limits": absurd}),
            json!({"state": "ok", "grant_calls": 10, "limits": "none"}),
            json!({"state": "ok", "grant_calls": 10, "limits": limits_json(), "ttl_s": -5}),
        ] {
            assert!(LeaseAnswer::from_json(&v).is_err(), "{v}");
        }
    }

    #[test]
    fn batch_ids_are_uuids_and_do_not_repeat() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let id = batch_id();
            assert_eq!(id.len(), 36);
            assert_eq!(id.as_bytes()[14], b'4', "{id}");
            assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'), "{id}");
            assert!(id.bytes().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }));
            assert!(seen.insert(id));
        }
    }

    /// A console for link tests: grants leases, records every usage post, answers them as told.
    struct Recorder {
        posts: Mutex<Vec<UsageBatch>>,
        answer: Mutex<Result<UsageAck, ConsoleError>>,
    }
    impl Console for Recorder {
        fn lease(&self, _: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError> {
            LeaseAnswer::from_json(&json!({"state": "ok", "grant_calls": 1000, "plan_level": "small", "limits": limits_json(), "ttl_s": 60})).map_err(ConsoleError::Unreachable)
        }
        fn usage(&self, b: &UsageBatch) -> Result<UsageAck, ConsoleError> {
            self.posts.lock().unwrap().push(b.clone());
            self.answer.lock().unwrap().clone()
        }
    }

    fn link(cfg: LinkConfig) -> (Arc<ConsoleLink>, Arc<Recorder>) {
        let rec = Arc::new(Recorder { posts: Mutex::default(), answer: Mutex::new(Ok(UsageAck::Accepted)) });
        (ConsoleLink::start(cfg, rec.clone(), Arc::new(ids::DevDirectory::default())).unwrap(), rec)
    }

    fn quiet(name: &str) -> LinkConfig {
        let mut c = LinkConfig::new(name);
        c.flush_every = Duration::from_secs(3600); // nothing happens unless the test asks
        c.checkpoint_every = Duration::from_secs(3600);
        c
    }

    const SHOP: ConsoleIds = ConsoleIds { user_id: 85, spark_id: 17 };

    fn serve(link: &ConsoleLink, n: usize) {
        for _ in 0..n {
            link.admit(SHOP).ok().expect("admitted").commit(CallUsage { cpu_us: 1500, wall_us: 2500, egress_bytes: 10, ..Default::default() });
        }
    }

    /// The console forgets batch ids after 7 days. A batch that old is never offered again — it
    /// might be applied a second time — and is kept for a person instead.
    #[test]
    fn a_batch_older_than_the_idempotency_window_is_quarantined_not_resent() {
        let now = Arc::new(AtomicU64::new(1_791_504_000));
        let clock = now.clone();
        let mut c = quiet("gw-age");
        c.clock = Arc::new(move || clock.load(Ordering::Relaxed));
        let (link, rec) = link(c);
        serve(&link, 3);
        *rec.answer.lock().unwrap() = Err(ConsoleError::Unreachable("down".into()));
        assert_eq!(link.flush_now(), Flush::Pending);
        assert_eq!(link.flush_now(), Flush::Pending);
        let posts = rec.posts.lock().unwrap().clone();
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0], posts[1], "the same batch, byte for byte, with the same id");
        assert_eq!((posts[0].items[0].calls, posts[0].items[0].cpu_ms, posts[0].items[0].day.as_str()), (3, 4, "2026-10-09"));
        assert_eq!(link.peek(85).map(|p| p.1), Some(3));
        // Six days later (the outage never ended): not sent a third time.
        now.fetch_add(6 * 24 * 3600 + 1, Ordering::Relaxed);
        *rec.answer.lock().unwrap() = Ok(UsageAck::Accepted);
        assert_eq!(link.flush_now(), Flush::Clean);
        assert_eq!(rec.posts.lock().unwrap().len(), 2);
        assert_eq!(link.quarantined(), [posts[0].clone()]);
        assert_eq!(link.peek(85).map(|p| p.1), Some(0), "quarantined calls are no longer pending");
        assert_eq!(link.stats().batches_quarantined.load(Ordering::Relaxed), 1);
    }

    /// If the spool cannot be written, nothing is sent: a batch that is not on disk would get a
    /// new id after a restart and be counted twice.
    #[test]
    fn nothing_is_sent_while_the_spool_cannot_be_written() {
        let dir = std::env::temp_dir().join(format!("spark-gw-link-{}-spool", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = quiet("gw-disk");
        c.state_dir = Some(dir.clone());
        let (link, rec) = link(c);
        serve(&link, 5);
        std::fs::remove_dir_all(&dir).unwrap(); // the disk "fails"
        assert_eq!(link.flush_now(), Flush::SpoolError);
        assert_eq!(link.flush_now(), Flush::SpoolError);
        assert!(rec.posts.lock().unwrap().is_empty(), "not sent");
        assert!(!link.persisted());
        std::fs::create_dir_all(&dir).unwrap(); // and comes back
        assert_eq!(link.flush_now(), Flush::Clean);
        let posts = rec.posts.lock().unwrap().clone();
        assert_eq!((posts.len(), posts[0].items[0].calls), (1, 5), "the batch sealed before the failure, once");
        assert!(link.persisted());
        link.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An orderly stop delivers everything; a link that is simply dropped does the same.
    #[test]
    fn shutdown_and_drop_deliver_what_is_accumulated() {
        let (link, rec) = link(quiet("gw-stop"));
        serve(&link, 7);
        assert!(rec.posts.lock().unwrap().is_empty());
        assert_eq!(link.shutdown(), Flush::Clean);
        assert_eq!(rec.posts.lock().unwrap().iter().map(|b| b.items[0].calls).sum::<u64>(), 7);
        let (link, rec) = link_pair();
        serve(&link, 4);
        drop(link);
        assert_eq!(rec.posts.lock().unwrap().iter().map(|b| b.items[0].calls).sum::<u64>(), 4);
    }

    fn link_pair() -> (Arc<ConsoleLink>, Arc<Recorder>) {
        link(quiet("gw-drop"))
    }

    #[test]
    fn link_config_refuses_bad_gateway_names() {
        for bad in ["", "gw 1", "gw/1", "gätewäy", &"x".repeat(65)] {
            assert!(LinkConfig::new(bad).check().is_err(), "{bad:?}");
        }
        assert!(LinkConfig::new("gw-nl-1.spark").check().is_ok());
    }
}
