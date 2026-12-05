// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Quota leases (docs/S2_CONSOLE_LINK.md §2, §3, §5).
//!
//! The gateway never asks the console per call. It holds, per account, the balance of the last
//! lease, spends it in memory and asks for the next lease in the background at 80 %. The balance
//! is one per account (the console counts per account and does not reserve leases, so a balance
//! per Spark would multiply the overrun by the number of Sparks); what the console decides per
//! Spark — `disabled`, "limit exhausted" — is kept per Spark, and a Spark is served from the
//! account's balance only after the console has answered a lease request made in its name (and
//! again every `ttl_s`): that is how a disabled or unknown Spark is never served.
//!
//! Three properties are load-bearing:
//! - **An answer replaces the balance.** The unspent rest of the old lease is not added to the new
//!   grant, so one gateway never passes the limit by a single call.
//! - **What the console does not know never exceeds one lease.** New balance = min(`grant_calls`,
//!   lease size − `pending_calls` of the request) − calls admitted since, where the lease size is
//!   the largest grant the console has given the account on its tariff. So, per account,
//!   unreported calls + balance ≤ one lease, always. The console subtracts `pending_calls` from
//!   what is left of the quota but does not remember it, and it does not reserve leases; without
//!   this rule a second gateway could be granted, in one flush interval, everything the first
//!   one had already used. With it the overrun is at most one lease per extra gateway. When
//!   unreported usage would eat a noticeable part of the lease, the usage is sent first and the
//!   lease asked after.
//! - **Without the console the overrun is bounded.** A stale lease is spent to its end, then at
//!   most one more lease on credit, and never past `ttl + grace`. After that: 503, not free calls.
//!
//! `pending_calls` must not count a call twice. A usage batch that the console has applied but
//! whose answer the gateway has not processed yet would be in both `calls` and `pending_calls`,
//! and the console could buy a boost early or say "exhausted" with calls left. [`Gate`] keeps a
//! lease request and a usage post from overlapping (for a bounded time: a slow console must not
//! stall calls).

use super::ids::ConsoleIds;
use super::time::{WallClock, month_of};
use super::{Console, ConsoleError, LeaseAnswer, LeaseRequest};
use crate::plan::SparkLimits;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Keeps lease requests and usage posts apart (see the module text). Lease requests may overlap
/// each other; a usage post is alone. Both sides give up waiting after their patience and go on:
/// the cost of that is the rare double count described above, never a wrong bill.
#[derive(Default)]
pub struct Gate {
    st: Mutex<(u32, bool)>,
    cv: Condvar,
}

pub struct GateGuard<'a> {
    gate: &'a Gate,
    usage: bool,
}

impl Gate {
    /// A lease request begins: wait while a usage post is in flight.
    pub fn lease(&self, patience: Duration) -> GateGuard<'_> {
        let deadline = Instant::now() + patience;
        let mut g = self.st.lock().unwrap();
        while g.1 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            g = self.cv.wait_timeout(g, deadline - now).unwrap().0;
        }
        g.0 += 1;
        GateGuard { gate: self, usage: false }
    }

    /// A usage post begins: new lease requests wait from now on; wait for those in flight.
    pub fn usage(&self, patience: Duration) -> GateGuard<'_> {
        let deadline = Instant::now() + patience;
        let mut g = self.st.lock().unwrap();
        g.1 = true;
        while g.0 > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            g = self.cv.wait_timeout(g, deadline - now).unwrap().0;
        }
        GateGuard { gate: self, usage: true }
    }
}

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.gate.st.lock().unwrap();
        if self.usage {
            g.1 = false;
        } else {
            g.0 = g.0.saturating_sub(1);
        }
        self.gate.cv.notify_all();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyKind {
    /// 429 `limit_exhausted`.
    Exhausted,
    /// 403 `disabled`.
    Disabled,
    /// 503 `unavailable` with `Retry-After`.
    Unavailable,
}

/// Why a call was not admitted. `why` is for the gateway's log, never for the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deny {
    pub kind: DenyKind,
    pub why: &'static str,
    pub retry_after_s: u32,
}

impl Deny {
    fn exhausted(why: &'static str) -> Deny {
        Deny { kind: DenyKind::Exhausted, why, retry_after_s: 0 }
    }
    fn disabled(why: &'static str) -> Deny {
        Deny { kind: DenyKind::Disabled, why, retry_after_s: 0 }
    }
    fn unavailable(why: &'static str) -> Deny {
        Deny { kind: DenyKind::Unavailable, why, retry_after_s: 5 }
    }
}

/// An admitted call: the limits it runs under and what is needed to give the unit back.
#[derive(Clone, Copy, Debug)]
pub struct Admitted {
    pub limits: SparkLimits,
    /// The account is on the Free tariff (`plan_level` of the lease).
    pub free: bool,
    pub(crate) user_id: i32,
    pub(crate) spark_id: i64,
    generation: u64,
}

#[derive(Clone)]
pub struct BookConfig {
    pub gateway: String,
    /// How long a call waits for a lease answer that is being fetched.
    pub lease_wait: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// Least distance between two renewals of an account that are due only to "80 % is spent".
    pub renew_gap: Duration,
    /// How long past its `ttl_s` a lease may still be spent when it cannot be renewed.
    pub outage_grace: Duration,
    /// One more lease on credit during an outage.
    pub outage_credit: bool,
    /// Upper bound of the re-ask interval after a refusal (exhausted, disabled, blocked).
    pub recheck_max: Duration,
    /// `ttl_s` when the console sends none.
    pub default_ttl: Duration,
    pub clock: WallClock,
}

/// A request to renew a lease in the background.
#[derive(Clone, Copy, Debug)]
pub struct RefreshJob {
    pub ids: ConsoleIds,
    /// Send the usage first: the console must see the CPU already spent to judge the CPU pool.
    pub flush_first: bool,
}

#[derive(Default)]
pub struct BookStats {
    pub lease_requests: AtomicU64,
    pub lease_failures: AtomicU64,
    pub grants: AtomicU64,
    pub credits: AtomicU64,
    pub credit_calls: AtomicU64,
    /// Calls answered 503 because no lease could be had, by cause (`lease_wait`,
    /// `unreported_usage`, `console_down`, `no_lease`): for the operator, never for the client.
    pub unavailable: Mutex<std::collections::BTreeMap<&'static str, u64>>,
}

impl BookStats {
    /// "cause × count" of the calls refused for want of a lease; empty if there were none.
    pub fn unavailable_by_cause(&self) -> String {
        self.unavailable.lock().unwrap().iter().map(|(why, n)| format!("{why} × {n}")).collect::<Vec<_>>().join(", ")
    }
}

struct Acct {
    /// A lease was granted at least once: limits are known.
    have: bool,
    /// The last definite answer for the account was a grant (only then is credit given).
    creditworthy: bool,
    balance: u64,
    grant: u64,
    spent: u64,
    /// The size of a whole lease: the largest grant seen for `cap_tariff` calls a month.
    lease_cap: u64,
    cap_tariff: u64,
    refresh_at: Instant,
    usable_until: Instant,
    /// When the last answer was booked: renewals "because 80 % is spent" keep a distance, or a
    /// grant that unreported usage keeps small would be re-asked on every call.
    renewed_at: Option<Instant>,
    month: (i64, u32),
    limits: Option<SparkLimits>,
    free: bool,
    /// Bumped whenever an answer replaces the balance: a refund of an older admission must not
    /// add to a newer balance.
    generation: u64,
    /// Net admissions (refunds subtracted): the "since the snapshot" arithmetic of an answer.
    admitted: i64,
    /// Calls the console does not know yet: in flight, in the accumulator, in unanswered batches.
    unacked: u64,
    /// Of those, the ones still running (nothing to report about them yet).
    in_flight: u64,
    unacked_cpu_us: u64,
    cpu_total_us: u64,
    /// Estimated CPU pool left (µs); `None`: the tariff has no pool.
    cpu_budget_us: Option<i64>,
    cpu_asked_at: Option<Instant>,
    /// Account-wide refusal from the console (blocked account, product switched off).
    blocked: Option<(Deny, Instant)>,
    refreshing: Option<Instant>,
    /// The last grant left nothing to spend because as much is still unreported: no new lease
    /// request before this instant (the usage has to reach the console first).
    capped_until: Option<Instant>,
    /// The last attempt to renew failed for lack of a definite answer.
    outage: bool,
    credit_used: bool,
}

impl Acct {
    fn new(now: Instant) -> Acct {
        Acct {
            have: false,
            creditworthy: false,
            balance: 0,
            grant: 0,
            spent: 0,
            lease_cap: 0,
            cap_tariff: 0,
            refresh_at: now,
            usable_until: now,
            renewed_at: None,
            month: (0, 0),
            limits: None,
            free: false,
            generation: 0,
            admitted: 0,
            unacked: 0,
            in_flight: 0,
            unacked_cpu_us: 0,
            cpu_total_us: 0,
            cpu_budget_us: None,
            cpu_asked_at: None,
            blocked: None,
            refreshing: None,
            capped_until: None,
            outage: false,
            credit_used: false,
        }
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot { pending: self.unacked, admitted: self.admitted, unacked_cpu_us: self.unacked_cpu_us, cpu_total_us: self.cpu_total_us }
    }
}

#[derive(Default)]
struct SparkState {
    denied: Option<(Deny, Instant)>,
    /// The console answered for this Spark (it exists, belongs to the account, is not disabled):
    /// when to ask again, and until when the answer may be relied on if it cannot be renewed.
    checked: Option<(Instant, Instant)>,
    /// A lease request in this Spark's name is out.
    asking: Option<Instant>,
}

/// The account as the lease request describes it to the console.
#[derive(Clone, Copy, Debug)]
struct Snapshot {
    pending: u64,
    admitted: i64,
    unacked_cpu_us: u64,
    cpu_total_us: u64,
}

struct Health {
    /// `Some`: the console gave no definite answer last time; no request before this instant.
    down_until: Option<Instant>,
    backoff: Duration,
    /// One request is testing whether the console is back (since when).
    probing: Option<Instant>,
}

impl Health {
    /// May a request be sent now? Not during the pause after a failure, and one probe at a time.
    fn may_ask(&self, now: Instant) -> bool {
        self.probing.is_none_or(|t| now.duration_since(t) > REFRESH_STUCK) && self.down_until.is_none_or(|t| now >= t)
    }
}

struct State {
    accounts: HashMap<i32, Acct>,
    sparks: HashMap<i64, SparkState>,
    health: Health,
}

/// How long a "being fetched" mark is believed: a lost background job must not block an account.
const REFRESH_STUCK: Duration = Duration::from_secs(30);
/// At most one CPU-pool-triggered renewal per account in this time.
const CPU_RECHECK: Duration = Duration::from_secs(1);
/// How long a lease request waits for a usage post in flight to finish.
pub const GATE_PATIENCE: Duration = Duration::from_millis(150);

enum Verdict {
    Grant { calls: u64, limits: SparkLimits, free: bool, ttl: Option<u64>, cpu_left_ms: Option<u64> },
    Exhausted { why: &'static str, ttl: Option<u64>, limits: Option<SparkLimits> },
    Blocked { why: &'static str, ttl: Option<u64> },
    SparkDisabled { ttl: Option<u64> },
    /// The console refused this very request (unknown Spark and the like): not an outage.
    SparkRejected { status: u16 },
    Down(String),
}

fn interpret(res: Result<LeaseAnswer, ConsoleError>) -> Verdict {
    match res {
        Ok(a) => match a.state.as_str() {
            "disabled" => Verdict::SparkDisabled { ttl: a.ttl_s },
            "exhausted" => match a.stop.as_deref() {
                Some("account") => Verdict::Blocked { why: "account", ttl: a.ttl_s },
                Some("cpu_pool") => Verdict::Exhausted { why: "cpu_pool", ttl: a.ttl_s, limits: a.limits },
                _ => Verdict::Exhausted { why: "calls", ttl: a.ttl_s, limits: a.limits },
            },
            _ if a.grant_calls > 0 => match a.limits {
                Some(limits) => Verdict::Grant {
                    calls: a.grant_calls,
                    limits,
                    free: a.plan_level.eq_ignore_ascii_case("free"),
                    ttl: a.ttl_s,
                    cpu_left_ms: (a.cpu_limit_ms > 0).then(|| a.cpu_limit_ms.saturating_sub(a.cpu_used_ms)),
                },
                None => Verdict::Down("a grant without limits is not the contract".into()),
            },
            other => Verdict::Down(format!("state {other:?} with no grant is not the contract")),
        },
        Err(ConsoleError::SparkUnavailable) => Verdict::Blocked { why: "flag_off", ttl: None },
        Err(ConsoleError::Unreachable(m)) => Verdict::Down(m),
        Err(ConsoleError::Rejected { status: s @ (401 | 403), code }) => Verdict::Down(format!("the console refused the gateway itself: HTTP {s} {code}")),
        Err(ConsoleError::Rejected { status, .. }) => Verdict::SparkRejected { status },
        Err(ConsoleError::BadBatch) => Verdict::Down("a usage answer to a lease request".into()),
    }
}

pub struct LeaseBook {
    cfg: BookConfig,
    console: Arc<dyn Console>,
    gate: Arc<Gate>,
    st: Mutex<State>,
    cv: Condvar,
    jobs: Mutex<Option<Sender<RefreshJob>>>,
    /// Sends the usage now, for a lease request made on a calling thread.
    sync_flush: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub stats: BookStats,
}

impl LeaseBook {
    pub fn new(cfg: BookConfig, console: Arc<dyn Console>, gate: Arc<Gate>) -> LeaseBook {
        let health = Health { down_until: None, backoff: cfg.backoff_min, probing: None };
        LeaseBook { cfg, console, gate, st: Mutex::new(State { accounts: HashMap::new(), sparks: HashMap::new(), health }), cv: Condvar::new(), jobs: Mutex::new(None), sync_flush: Mutex::new(None), stats: BookStats::default() }
    }

    /// Where background renewals are queued (the link's lease thread). Without it every renewal
    /// happens on a calling thread when the balance runs out.
    pub fn set_jobs(&self, tx: Option<Sender<RefreshJob>>) {
        *self.jobs.lock().unwrap() = tx;
    }

    pub fn set_sync_flush(&self, f: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.sync_flush.lock().unwrap() = f;
    }

    /// After a restart: calls already in the spool are pending for the console.
    pub fn seed_unacked(&self, user_id: i32, calls: u64, cpu_us: u64) {
        let mut st = self.st.lock().unwrap();
        let a = st.accounts.entry(user_id).or_insert_with(|| Acct::new(Instant::now()));
        a.unacked += calls;
        a.unacked_cpu_us += cpu_us;
    }

    fn queue(&self, job: RefreshJob) -> bool {
        self.jobs.lock().unwrap().as_ref().is_some_and(|tx| tx.send(job).is_ok())
    }

    fn now_month(&self) -> (i64, u32) {
        month_of((self.cfg.clock)())
    }

    /// Take one call out of the account's lease, asking the console only when there is nothing
    /// left to take.
    pub fn admit(&self, ids: ConsoleIds) -> Result<Admitted, Deny> {
        let deadline = Instant::now() + self.cfg.lease_wait;
        let mut asked = 0u32;
        let mut st = self.st.lock().unwrap();
        loop {
            let now = Instant::now();
            let month = self.now_month();
            let down = st.health.down_until.is_some();
            let may_ask = st.health.may_ask(now);
            let spark_deny = st.sparks.get(&ids.spark_id).and_then(|s| s.denied).filter(|(_, until)| now < *until).map(|(d, _)| d);
            let checked = st.sparks.get(&ids.spark_id).and_then(|s| s.checked);
            let spark_asking = st.sparks.get(&ids.spark_id).and_then(|s| s.asking).is_some_and(|t| now.duration_since(t) <= REFRESH_STUCK);
            // Served only if the console has answered for this very Spark, recently enough.
            let spark_ok = checked.is_some_and(|(_, reliable_until)| now <= reliable_until);
            let spark_due = checked.is_none_or(|(again_at, _)| now >= again_at);
            let a = st.accounts.entry(ids.user_id).or_insert_with(|| Acct::new(now));
            if a.refreshing.is_some_and(|t| now.duration_since(t) > REFRESH_STUCK) {
                a.refreshing = None;
            }
            if let Some((d, until)) = a.blocked {
                if now < until {
                    return Err(d);
                }
            }
            // A Spark the console switched off, or does not know, is not served from anybody's lease.
            if let Some(d) = spark_deny.filter(|d| d.kind != DenyKind::Exhausted) {
                return Err(d);
            }
            let usable = spark_ok && a.have && a.month == month && now <= a.usable_until;
            if usable && a.balance > 0 {
                if let Some(limits) = a.limits {
                    a.balance -= 1;
                    a.spent += 1;
                    a.admitted += 1;
                    a.unacked += 1;
                    a.in_flight += 1;
                    let adm = Admitted { limits, free: a.free, user_id: ids.user_id, spark_id: ids.spark_id, generation: a.generation };
                    let spent_80 = a.spent.saturating_mul(5) >= a.grant.saturating_mul(4) && a.renewed_at.is_none_or(|t| now.duration_since(t) >= self.cfg.renew_gap);
                    let wants = a.outage || spark_due || spent_80 || now >= a.refresh_at;
                    if wants && a.refreshing.is_none() && may_ask {
                        a.refreshing = Some(now);
                        if self.queue(RefreshJob { ids, flush_first: false }) {
                            if down {
                                st.health.probing = Some(now);
                            }
                            st.sparks.entry(ids.spark_id).or_default().asking = Some(now);
                        } else if let Some(a) = st.accounts.get_mut(&ids.user_id) {
                            a.refreshing = None;
                        }
                    }
                    return Ok(adm);
                }
            }
            // Nothing to spend: this Spark was told "exhausted" and it is not yet time to ask again.
            if let Some(d) = spark_deny {
                return Err(d);
            }
            // Can an answer be had now? Not while a request that will answer for this Spark is still
            // out past our patience (one in its own name, or — if the console has already vouched
            // for it — any renewal of the account's lease), not right after our own request went
            // unanswered, not while the console is known to be down.
            let stuck = if spark_asking || (spark_ok && a.refreshing.is_some()) {
                if now < deadline {
                    st = self.cv.wait_timeout(st, deadline - now).unwrap().0;
                    continue;
                }
                Some("lease_wait")
            } else if a.capped_until.is_some_and(|t| now < t) {
                Some("unreported_usage")
            } else if asked > 0 && a.outage {
                Some("console_down")
            } else if !may_ask {
                Some("console_down")
            } else if asked >= 2 {
                Some("no_lease")
            } else {
                None
            };
            if let Some(why) = stuck {
                // One more lease on credit, once per outage, and only for an account whose last
                // definite answer was a grant that is still within ttl + grace. With it, what the
                // console does not know is at most two leases, however long the outage lasts.
                let credit = a.grant.min((a.grant.saturating_mul(2)).saturating_sub(a.unacked.saturating_add(a.balance)));
                if why != "no_lease" && usable && self.cfg.outage_credit && a.creditworthy && !a.credit_used && credit > 0 {
                    a.balance += credit;
                    a.spent = 0;
                    a.credit_used = true;
                    self.stats.credits.fetch_add(1, Ordering::Relaxed);
                    self.stats.credit_calls.fetch_add(credit, Ordering::Relaxed);
                    eprintln!("[spark-gw] console: no answer; account {} gets {credit} calls on credit (one lease)", ids.user_id);
                    continue;
                }
                *self.stats.unavailable.lock().unwrap().entry(why).or_insert(0) += 1;
                return Err(Deny::unavailable(why));
            }
            // This thread asks; the other calls of the account wait for its answer.
            a.refreshing = Some(now);
            if down {
                st.health.probing = Some(now);
            }
            st.sparks.entry(ids.spark_id).or_default().asking = Some(now);
            drop(st);
            let flush = self.sync_flush.lock().unwrap().clone();
            // The answer is booked and this thread keeps the lock into the next round: it takes
            // its call before the threads that waited for it.
            st = match &flush {
                Some(f) => self.renew(ids, false, &|| f()),
                None => self.renew(ids, false, &|| {}),
            };
            self.cv.notify_all();
            asked += 1;
        }
    }

    /// A background renewal (the link's lease thread). `flush` sends the usage now.
    pub fn refresh(&self, job: RefreshJob, flush: &dyn Fn()) {
        drop(self.renew(job.ids, job.flush_first, flush));
        self.cv.notify_all();
    }

    /// One lease request and its answer. The caller has marked the account as being renewed (or
    /// this marks it); no lock is held on entry, the state lock is held on return (the caller
    /// wakes the waiting threads).
    fn renew(&self, ids: ConsoleIds, flush_first: bool, flush: &dyn Fn()) -> std::sync::MutexGuard<'_, State> {
        // Usage first when it matters: the grant is cut by what the console does not know (see
        // `apply`), so unreported usage that is a fifth of a lease, or any at all when nothing is
        // left to spend, is delivered before asking. Calls still running cannot be reported.
        let wants_flush = self.st.lock().unwrap().accounts.get(&ids.user_id).is_some_and(|a| {
            let finished = a.unacked.saturating_sub(a.in_flight);
            finished > 0 && (flush_first || a.balance == 0 || finished.saturating_mul(5) >= a.grant)
        });
        if wants_flush {
            flush();
        }
        // Not while a usage batch is on its way: its calls must be either in the console's count
        // or in our pending_calls, not in both.
        let _apart = self.gate.lease(GATE_PATIENCE);
        let snap = {
            let mut st = self.st.lock().unwrap();
            st.sparks.entry(ids.spark_id).or_default().asking = Some(Instant::now());
            let a = st.accounts.entry(ids.user_id).or_insert_with(|| Acct::new(Instant::now()));
            if a.refreshing.is_none() {
                a.refreshing = Some(Instant::now());
            }
            a.snapshot()
        };
        self.stats.lease_requests.fetch_add(1, Ordering::Relaxed);
        let res = self.console.lease(&LeaseRequest { user_id: ids.user_id, spark_id: ids.spark_id, gateway: self.cfg.gateway.clone(), pending_calls: snap.pending });
        let mut st = self.st.lock().unwrap();
        self.apply(&mut st, ids, &snap, res);
        st
    }

    fn apply(&self, st: &mut State, ids: ConsoleIds, snap: &Snapshot, res: Result<LeaseAnswer, ConsoleError>) {
        let now = Instant::now();
        let month = self.now_month();
        let cfg = &self.cfg;
        let recheck = |ttl: Option<u64>| now + ttl.map(Duration::from_secs).unwrap_or(cfg.default_ttl).clamp(Duration::from_millis(1), cfg.recheck_max);
        let verdict = interpret(res);
        let was_down = st.health.down_until.is_some();
        st.health.probing = None;
        if let Verdict::Down(msg) = &verdict {
            self.stats.lease_failures.fetch_add(1, Ordering::Relaxed);
            let pause = st.health.backoff;
            st.health.down_until = Some(now + pause);
            st.health.backoff = (pause * 2).min(cfg.backoff_max);
            if !was_down {
                eprintln!("[spark-gw] console: no lease answer ({msg}); serving from leases in hand, next attempt in {pause:?}");
            }
            // A refusal that was in force stays in force: no answer is not a better answer.
            if let Some(s) = st.sparks.get_mut(&ids.spark_id) {
                s.asking = None;
                if let Some((_, until)) = &mut s.denied {
                    *until = (*until).max(now + pause);
                }
            }
            let a = st.accounts.entry(ids.user_id).or_insert_with(|| Acct::new(now));
            if let Some((_, until)) = &mut a.blocked {
                *until = (*until).max(now + pause);
            }
            a.outage = true;
            a.refreshing = None;
            return;
        }
        if !matches!(verdict, Verdict::SparkRejected { .. }) {
            if was_down {
                eprintln!("[spark-gw] console: answering again");
            }
            st.health.down_until = None;
            st.health.backoff = cfg.backoff_min;
        }
        let lease_ttl = |ttl: Option<u64>| ttl.map(Duration::from_secs).unwrap_or(cfg.default_ttl).clamp(Duration::from_secs(1), Duration::from_secs(3600));
        let spark = st.sparks.entry(ids.spark_id).or_default();
        spark.asking = None;
        match &verdict {
            // Both a grant and "exhausted" say the Spark exists, is the account's and is enabled.
            Verdict::Grant { ttl, .. } => {
                spark.denied = None;
                spark.checked = Some((now + lease_ttl(*ttl) * 4 / 5, now + lease_ttl(*ttl) + cfg.outage_grace));
            }
            Verdict::Exhausted { why, ttl, .. } => {
                spark.denied = Some((Deny::exhausted(why), recheck(*ttl)));
                spark.checked = Some((now + lease_ttl(*ttl) * 4 / 5, now + lease_ttl(*ttl) + cfg.outage_grace));
            }
            Verdict::SparkDisabled { ttl } => {
                spark.denied = Some((Deny::disabled("spark_disabled"), recheck(*ttl)));
                spark.checked = None;
            }
            Verdict::SparkRejected { status } => {
                if spark.denied.is_none_or(|(d, _)| d.why != "route") {
                    eprintln!("[spark-gw] console: lease for spark_id {} of user {} refused with HTTP {status}: route error, the Spark is not served", ids.spark_id, ids.user_id);
                }
                spark.denied = Some((Deny::unavailable("route"), now + cfg.recheck_max));
                spark.checked = None;
            }
            Verdict::Blocked { .. } | Verdict::Down(_) => {}
        }
        let a = st.accounts.entry(ids.user_id).or_insert_with(|| Acct::new(now));
        a.refreshing = None;
        match verdict {
            Verdict::Grant { calls, limits, free, ttl, cpu_left_ms } => {
                self.stats.grants.fetch_add(1, Ordering::Relaxed);
                // The size of a whole lease on this tariff, as far as the console has shown it.
                if a.cap_tariff != limits.calls_per_month || a.month != month {
                    a.cap_tariff = limits.calls_per_month;
                    a.lease_cap = 0;
                }
                a.lease_cap = a.lease_cap.max(calls);
                // The console took `pending_calls` out of what is left of the quota, so the grant
                // itself is not cut by them again; but pending + balance must fit in one lease.
                // Calls admitted while the request was out come out of the grant.
                let uncut = a.lease_cap.saturating_sub(snap.pending);
                let room = uncut.min(calls);
                a.balance = (room as i64 - (a.admitted - snap.admitted)).max(0) as u64;
                a.grant = calls;
                a.spent = calls - a.balance.min(calls);
                a.renewed_at = Some(now);
                // Nothing to spend because unreported usage took the room: every incoming call
                // would ask again. Pause; the usage thread is delivering what stands in the way.
                // Not so when the grant was whole and merely spent while the request was out (a
                // small grant at the end of the quota): then the next call asks at once and gets
                // the console's own answer — 429 when the quota is over, not 503 for a pause.
                a.capped_until = (a.balance == 0 && uncut < calls).then(|| now + cfg.backoff_min);
                a.generation += 1;
                let ttl = lease_ttl(ttl);
                a.refresh_at = now + ttl * 4 / 5;
                a.usable_until = now + ttl + cfg.outage_grace;
                a.month = month;
                a.have = true;
                a.creditworthy = true;
                a.limits = Some(limits);
                a.free = free;
                a.cpu_budget_us = cpu_left_ms.map(|ms| {
                    let known = (ms.min(i64::MAX as u64 / 2000) * 1000) as i64;
                    known - snap.unacked_cpu_us.min(i64::MAX as u64 / 2) as i64 - (a.cpu_total_us - snap.cpu_total_us).min(i64::MAX as u64 / 2) as i64
                });
                a.blocked = None;
                a.outage = false;
                a.credit_used = false;
            }
            Verdict::Exhausted { limits, .. } => {
                a.balance = 0;
                a.generation += 1;
                a.creditworthy = false;
                a.outage = false;
                if let Some(l) = limits {
                    a.limits = Some(l);
                }
            }
            Verdict::Blocked { why, ttl } => {
                a.balance = 0;
                a.generation += 1;
                a.creditworthy = false;
                a.outage = false;
                a.blocked = Some((Deny::disabled(why), recheck(ttl)));
            }
            Verdict::SparkDisabled { .. } | Verdict::SparkRejected { .. } => a.outage = false,
            Verdict::Down(_) => {}
        }
    }

    /// The call reached customer code and is billed. Returns nothing; may queue a renewal when the
    /// CPU pool is estimated to be used up.
    pub fn settle_billed(&self, ids: ConsoleIds, cpu_us: u64) {
        let now = Instant::now();
        let mut st = self.st.lock().unwrap();
        let may_ask = st.health.may_ask(now);
        let Some(a) = st.accounts.get_mut(&ids.user_id) else { return };
        a.in_flight = a.in_flight.saturating_sub(1);
        a.cpu_total_us = a.cpu_total_us.saturating_add(cpu_us);
        a.unacked_cpu_us = a.unacked_cpu_us.saturating_add(cpu_us);
        let Some(budget) = &mut a.cpu_budget_us else { return };
        *budget = budget.saturating_sub(cpu_us.min(i64::MAX as u64) as i64);
        if *budget <= 0 && a.refreshing.is_none() && may_ask && a.cpu_asked_at.is_none_or(|t| now.duration_since(t) >= CPU_RECHECK) {
            a.cpu_asked_at = Some(now);
            a.refreshing = Some(now);
            if !self.queue(RefreshJob { ids, flush_first: true }) {
                a.refreshing = None;
            }
        }
    }

    /// The admitted call did not reach customer code (no cell, concurrency, body too large): the
    /// unit goes back.
    pub fn refund(&self, adm: &Admitted) {
        let mut st = self.st.lock().unwrap();
        let Some(a) = st.accounts.get_mut(&adm.user_id) else { return };
        a.unacked = a.unacked.saturating_sub(1);
        a.in_flight = a.in_flight.saturating_sub(1);
        a.admitted -= 1;
        if a.generation == adm.generation {
            a.balance += 1;
            a.spent = a.spent.saturating_sub(1);
        }
    }

    /// More calls for an admission just made, out of the same balance (the node's entry: one
    /// grant of many calls, docs/EDGE_CELLS.md). As many as the balance has, up to `want`; none
    /// when the balance was replaced since `adm`. Never asks the console.
    pub fn admit_more(&self, adm: &Admitted, want: u64) -> u64 {
        let mut st = self.st.lock().unwrap();
        let Some(a) = st.accounts.get_mut(&adm.user_id) else { return 0 };
        if a.generation != adm.generation {
            return 0;
        }
        let n = want.min(a.balance);
        a.balance -= n;
        a.spent += n;
        a.admitted += n as i64;
        a.unacked += n;
        a.in_flight += n;
        // a batch spends the lease as fast as single calls do: the same renewal at 80 %
        let now = Instant::now();
        let spent_80 = a.spent.saturating_mul(5) >= a.grant.saturating_mul(4) && a.renewed_at.is_none_or(|t| now.duration_since(t) >= self.cfg.renew_gap);
        if spent_80 && a.refreshing.is_none() && st.health.may_ask(now) {
            let ids = ConsoleIds { user_id: adm.user_id, spark_id: adm.spark_id };
            let a = st.accounts.get_mut(&adm.user_id).unwrap();
            a.refreshing = Some(now);
            if self.queue(RefreshJob { ids, flush_first: false }) {
                st.sparks.entry(ids.spark_id).or_default().asking = Some(now);
            } else if let Some(a) = st.accounts.get_mut(&ids.user_id) {
                a.refreshing = None;
            }
        }
        n
    }

    /// The end of a batch of `n` calls admitted with `admit` and `admit_more` (`n` = 0: calls
    /// served with no batch, a grant older than this gateway): `used` reached customer code
    /// (`cpu_us` in all) and are billed, the rest go back to the balance. More used than admitted
    /// (the node spent the end of an older grant before the new one came) are pending for the
    /// console as well: what it does not know is never less than what was served.
    pub fn settle_batch(&self, user_id: i32, adm: Option<(&Admitted, u64)>, used: u64, cpu_us: u64) {
        let now = Instant::now();
        let mut st = self.st.lock().unwrap();
        let may_ask = st.health.may_ask(now);
        let a = st.accounts.entry(user_id).or_insert_with(|| Acct::new(now));
        let (n, same) = adm.map_or((0, false), |(adm, n)| (n, a.generation == adm.generation));
        a.in_flight = a.in_flight.saturating_sub(n);
        let unused = n.saturating_sub(used);
        let extra = used.saturating_sub(n);
        a.unacked = a.unacked.saturating_sub(unused).saturating_add(extra);
        a.admitted += extra as i64 - unused as i64;
        if same {
            a.balance += unused;
            a.spent = a.spent.saturating_sub(unused);
        }
        a.cpu_total_us = a.cpu_total_us.saturating_add(cpu_us);
        a.unacked_cpu_us = a.unacked_cpu_us.saturating_add(cpu_us);
        let Some(budget) = &mut a.cpu_budget_us else { return };
        *budget = budget.saturating_sub(cpu_us.min(i64::MAX as u64) as i64);
        // the CPU pool used up: renewed in the name of the batch's Spark (the lease is the account's)
        let Some((adm, _)) = adm else { return };
        if *budget <= 0 && a.refreshing.is_none() && may_ask && a.cpu_asked_at.is_none_or(|t| now.duration_since(t) >= CPU_RECHECK) {
            a.cpu_asked_at = Some(now);
            a.refreshing = Some(now);
            if !self.queue(RefreshJob { ids: ConsoleIds { user_id, spark_id: adm.spark_id }, flush_first: true }) {
                a.refreshing = None;
            }
        }
    }

    /// The console has these calls now (a batch was answered) or never will (quarantine).
    pub fn acked(&self, user_id: i32, calls: u64, cpu_us: u64) {
        let mut st = self.st.lock().unwrap();
        if let Some(a) = st.accounts.get_mut(&user_id) {
            a.unacked = a.unacked.saturating_sub(calls);
            a.unacked_cpu_us = a.unacked_cpu_us.saturating_sub(cpu_us);
        }
    }

    /// (balance, pending calls) of an account: diagnostics and tests.
    pub fn peek(&self, user_id: i32) -> Option<(u64, u64)> {
        self.st.lock().unwrap().accounts.get(&user_id).map(|a| (a.balance, a.unacked))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Plan, limits};
    use std::collections::VecDeque;
    use std::sync::mpsc;

    /// A console that answers from a script and records what it was asked.
    #[derive(Default)]
    struct Script {
        answers: Mutex<VecDeque<Result<LeaseAnswer, ConsoleError>>>,
        asked: Mutex<Vec<LeaseRequest>>,
    }
    impl Console for Script {
        fn lease(&self, req: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError> {
            self.asked.lock().unwrap().push(req.clone());
            self.answers.lock().unwrap().pop_front().unwrap_or(Err(ConsoleError::Unreachable("script is empty".into())))
        }
        fn usage(&self, _: &super::super::UsageBatch) -> Result<super::super::UsageAck, ConsoleError> {
            Ok(super::super::UsageAck::Accepted)
        }
    }

    fn grant(n: u64, ttl: u64) -> Result<LeaseAnswer, ConsoleError> {
        Ok(LeaseAnswer { state: "ok".into(), grant_calls: n, stop: None, payg_closed: false, calls_used: 0, calls_limit: 0, cpu_used_ms: 0, cpu_limit_ms: 0, plan_level: "small".into(), limits: Some(limits(Plan::Small)), ttl_s: Some(ttl) })
    }
    fn stop(state: &str, stop: Option<&str>) -> Result<LeaseAnswer, ConsoleError> {
        Ok(LeaseAnswer { state: state.into(), grant_calls: 0, stop: stop.map(String::from), payg_closed: false, calls_used: 0, calls_limit: 0, cpu_used_ms: 0, cpu_limit_ms: 0, plan_level: "small".into(), limits: Some(limits(Plan::Small)), ttl_s: Some(60) })
    }
    fn down() -> Result<LeaseAnswer, ConsoleError> {
        Err(ConsoleError::Unreachable("connection refused".into()))
    }

    fn cfg() -> BookConfig {
        BookConfig {
            gateway: "gw-test".into(),
            lease_wait: Duration::from_millis(200),
            backoff_min: Duration::from_millis(20),
            backoff_max: Duration::from_millis(40),
            renew_gap: Duration::ZERO,
            outage_grace: Duration::from_secs(600),
            outage_credit: true,
            recheck_max: Duration::from_millis(30),
            default_ttl: Duration::from_secs(60),
            clock: Arc::new(|| 1_791_504_000),
        }
    }

    fn book(cfg: BookConfig, answers: Vec<Result<LeaseAnswer, ConsoleError>>) -> (LeaseBook, Arc<Script>, mpsc::Receiver<RefreshJob>) {
        let script = Arc::new(Script { answers: Mutex::new(answers.into()), asked: Mutex::default() });
        let b = LeaseBook::new(cfg, script.clone(), Arc::default());
        let (tx, rx) = mpsc::channel();
        b.set_jobs(Some(tx));
        (b, script, rx)
    }

    const A: ConsoleIds = ConsoleIds { user_id: 85, spark_id: 17 };
    const B: ConsoleIds = ConsoleIds { user_id: 85, spark_id: 18 };

    fn admit_n(b: &LeaseBook, ids: ConsoleIds, n: usize) -> usize {
        (0..n).filter(|_| b.admit(ids).is_ok()).count()
    }

    /// The node's entry takes a batch: one admission asks the console, the rest of the batch comes
    /// out of the same balance; at the end what was served is billed and the rest goes back. What
    /// the console has not heard of is exactly what was served, also when the node served more
    /// than the batch (the end of an older grant) or with no batch at all.
    #[test]
    fn a_batch_for_the_node_s_entry_comes_out_of_the_lease_and_the_rest_goes_back() {
        let (b, script, _rx) = book(cfg(), vec![grant(100, 60)]);
        let adm = b.admit(A).unwrap();
        let more = b.admit_more(&adm, 39);
        assert_eq!((more, script.asked.lock().unwrap().len()), (39, 1), "one console request for a batch of 40");
        assert_eq!(b.peek(85), Some((60, 40)));
        // the node served 25 of the 40: 25 pending for the console, 15 back in the balance
        b.settle_batch(85, Some((&adm, 40)), 25, 25_000);
        assert_eq!(b.peek(85), Some((75, 25)));
        // a batch larger than the balance gets what there is
        let adm = b.admit(A).unwrap();
        assert_eq!(b.admit_more(&adm, 1000), 74);
        assert_eq!(b.peek(85), Some((0, 100)));
        // the node served 80 of the 75: all 80 are pending, nothing comes back
        b.settle_batch(85, Some((&adm, 75)), 80, 0);
        assert_eq!(b.peek(85), Some((0, 105)));
        // served on a grant this gateway never made: pending as well
        b.settle_batch(85, None, 3, 0);
        assert_eq!(b.peek(85), Some((0, 108)));
        b.acked(85, 108, 0);
        assert_eq!(b.peek(85), Some((0, 0)));
    }

    /// A batch admitted before the balance was replaced by a new answer gives nothing back to the
    /// new balance (as a single call's refund), and cannot be topped up from it.
    #[test]
    fn a_batch_of_an_older_lease_does_not_refill_the_new_one() {
        let (b, _script, rx) = book(cfg(), vec![grant(100, 60), grant(50, 60)]);
        let adm = b.admit(A).unwrap();
        assert_eq!(b.admit_more(&adm, 89), 89);
        let job = rx.try_recv().expect("90 % spent: a renewal is queued");
        b.refresh(job, &|| {});
        let (bal, pending) = b.peek(85).unwrap();
        assert!(bal <= 50 && pending == 90, "({bal}, {pending})");
        assert_eq!(b.admit_more(&adm, 10), 0, "the old admission cannot draw on the new balance");
        b.settle_batch(85, Some((&adm, 90)), 10, 0);
        assert_eq!(b.peek(85), Some((bal, 10)), "the 80 unused of the old lease are not added to the new balance");
    }

    #[test]
    fn one_request_for_a_whole_lease_and_a_background_renewal_at_80_percent() {
        let (b, script, rx) = book(cfg(), vec![grant(100, 60)]);
        assert_eq!(admit_n(&b, A, 79), 79);
        assert_eq!(script.asked.lock().unwrap().len(), 1, "one console request for 79 calls");
        assert!(rx.try_recv().is_err(), "no renewal below 80 %");
        assert!(b.admit(A).is_ok());
        let job = rx.try_recv().expect("the 80th call queues a renewal");
        assert_eq!((job.ids, job.flush_first), (A, false));
        assert_eq!(admit_n(&b, A, 10), 10);
        assert!(rx.try_recv().is_err(), "only one renewal is in flight");
        assert_eq!(script.asked.lock().unwrap()[0].pending_calls, 0);
        assert_eq!(b.peek(85), Some((10, 90)));
    }

    /// The answer replaces the balance (the 20 unspent calls of the old lease are not added), and
    /// what the console was told is pending comes out of the grant: unreported + balance never
    /// exceeds one lease. Once the usage is delivered the next answer is a whole lease again.
    #[test]
    fn an_answer_replaces_the_balance_and_unreported_calls_come_out_of_the_grant() {
        let (b, script, rx) = book(cfg(), vec![grant(100, 60), grant(100, 60), grant(100, 60), grant(100, 60)]);
        assert_eq!(admit_n(&b, A, 80), 80);
        let job = rx.try_recv().unwrap();
        // Spark B, same account, first call: the console is asked in B's name although 20 calls
        // of the lease are in hand.
        assert_eq!(admit_n(&b, B, 5), 5);
        assert_eq!(script.asked.lock().unwrap().iter().map(|r| (r.spark_id, r.pending_calls)).collect::<Vec<_>>(), [(17, 0), (18, 80)]);
        assert_eq!(b.peek(85), Some((15, 85)), "100 granted − 80 pending − 5 spent: unreported 85 + balance 15 = one lease");
        b.refresh(job, &|| panic!("the calls are still running: there is nothing to send first"));
        assert_eq!(script.asked.lock().unwrap()[2].pending_calls, 85, "all 85 unreported calls of the account, both Sparks");
        assert_eq!(b.peek(85), Some((15, 85)));
        // The calls finish and a renewal is due: now the usage goes first, and the grant is whole.
        for _ in 0..85 {
            b.settle_billed(A, 0);
        }
        let flushed = std::cell::Cell::new(false);
        b.refresh(RefreshJob { ids: A, flush_first: false }, &|| {
            flushed.set(true);
            b.acked(85, 85, 0);
        });
        assert!(flushed.get(), "85 unreported calls are more than a fifth of the lease: usage first");
        assert_eq!(script.asked.lock().unwrap()[3].pending_calls, 0);
        assert_eq!(b.peek(85), Some((100, 0)));
    }

    /// A Spark the console would refuse is never served from the account's lease, in whatever
    /// order the calls come; and its refusal leaves the account's lease alone.
    #[test]
    fn a_spark_is_served_only_after_the_console_answered_for_it() {
        let (b, script, _rx) = book(cfg(), vec![grant(100, 60), stop("disabled", None), Err(ConsoleError::Rejected { status: 404, code: "SPARK_NOT_FOUND".into() })]);
        assert!(b.admit(A).is_ok());
        let d = b.admit(B).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Disabled, "spark_disabled"), "B is disabled in the console: the 99 calls in hand are not for it");
        let ghost = ConsoleIds { user_id: 85, spark_id: 999 };
        let d = b.admit(ghost).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Unavailable, "route"));
        assert_eq!(script.asked.lock().unwrap().iter().map(|r| r.spark_id).collect::<Vec<_>>(), [17, 18, 999]);
        assert!(b.admit(A).is_ok());
        assert_eq!(b.peek(85), Some((98, 2)), "the account's lease is untouched by the two refusals");
    }

    /// Near the end of the quota the console grants what is left, having already taken the pending
    /// calls out of it: the grant is not cut by them a second time (that would refuse the last
    /// calls of the month to a busy Spark).
    #[test]
    fn a_small_grant_at_the_end_of_the_quota_is_not_cut_twice() {
        let (b, script, rx) = book(cfg(), vec![grant(100, 60), grant(2, 60), stop("exhausted", None)]);
        assert_eq!(admit_n(&b, A, 3), 3); // three calls running
        b.refresh(RefreshJob { ids: A, flush_first: false }, &|| {});
        assert_eq!(script.asked.lock().unwrap()[1].pending_calls, 3);
        assert_eq!(b.peek(85), Some((2, 3)), "the two calls the console granted, although three are pending");
        assert_eq!(admit_n(&b, A, 2), 2);
        while let Ok(job) = rx.try_recv() {
            b.refresh(job, &|| {}); // the renewal queued at 80 %: the console says exhausted
        }
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Exhausted);
        assert_eq!(b.peek(85), Some((0, 5)));
    }

    /// Leases are granted but the usage cannot be delivered: what the console does not know stops
    /// between one and two leases (one lease by the rule, one more on credit only while there is no
    /// answer), and the console is not asked on every call meanwhile.
    #[test]
    fn undelivered_usage_caps_the_exposure_and_does_not_hammer_the_console() {
        let answers = (0..500).map(|_| grant(100, 60)).collect();
        let mut c = cfg();
        c.renew_gap = Duration::from_millis(20);
        let (b, script, rx) = book(c, answers);
        let mut served = 0u64;
        for _ in 0..1000 {
            if b.admit(A).is_ok() {
                served += 1;
                b.settle_billed(A, 0); // finished, but no batch is ever answered
            }
            while let Ok(job) = rx.try_recv() {
                b.refresh(job, &|| {});
            }
            let (balance, unreported) = b.peek(85).unwrap();
            assert!(unreported + balance <= 200, "unreported {unreported} + balance {balance}");
        }
        assert!((100..=200).contains(&served), "{served}");
        assert_eq!(b.peek(85), Some((0, served)));
        let asked = script.asked.lock().unwrap().len();
        assert!(asked <= 40, "{asked} lease requests for 1000 calls");
        // The usage gets through: the next request is granted in full.
        b.acked(85, served, 0);
        std::thread::sleep(Duration::from_millis(30));
        assert!(b.admit(A).is_ok());
        assert_eq!(b.peek(85), Some((99, 1)));
    }

    /// The gate: a lease request waits for a usage post in flight and the other way round, each
    /// for a bounded time only.
    #[test]
    fn gate_keeps_usage_and_lease_requests_apart_for_a_bounded_time() {
        let g = Arc::new(Gate::default());
        let usage = g.usage(Duration::from_millis(10));
        let t0 = Instant::now();
        let g2 = g.clone();
        let h = std::thread::spawn(move || {
            let _l = g2.lease(Duration::from_secs(5));
            t0.elapsed()
        });
        std::thread::sleep(Duration::from_millis(60));
        drop(usage);
        let waited = h.join().unwrap();
        assert!(waited >= Duration::from_millis(50) && waited < Duration::from_secs(2), "the lease request waited for the usage post: {waited:?}");
        // Patience runs out: both go on rather than stall.
        let _usage = g.usage(Duration::from_millis(10));
        let t1 = Instant::now();
        let _l = g.lease(Duration::from_millis(40));
        assert!(t1.elapsed() >= Duration::from_millis(35) && t1.elapsed() < Duration::from_secs(1));
        let t2 = Instant::now();
        let _u = g.usage(Duration::from_millis(40));
        assert!(t2.elapsed() >= Duration::from_millis(35) && t2.elapsed() < Duration::from_secs(1), "a usage post waits for lease requests in flight, not forever");
    }

    /// The console's word for a Spark is renewed in the background every 80 % of ttl_s, and is not
    /// relied on past ttl_s + grace.
    #[test]
    fn a_sparks_check_is_renewed_and_expires() {
        let mut c = cfg();
        c.outage_grace = Duration::from_millis(200);
        let (b, _s, rx) = book(c, vec![grant(100, 1), grant(100, 1)]);
        assert!(b.admit(A).is_ok());
        assert!(b.admit(B).is_ok());
        let _ = rx.try_recv();
        std::thread::sleep(Duration::from_millis(850));
        assert!(b.admit(B).is_ok(), "stale-while-revalidate: served");
        assert_eq!(rx.try_recv().expect("a renewal in B's name").ids, B);
        std::thread::sleep(Duration::from_millis(450));
        // 1.3 s: past ttl + grace, and the renewal was never answered (the script is empty).
        assert_eq!(b.admit(B).unwrap_err().kind, DenyKind::Unavailable);
    }

    /// The console's answer arrives after three more admissions: a console whose `lease` admits
    /// through the same book before answering.
    #[test]
    fn calls_admitted_while_the_request_is_in_flight_come_out_of_the_new_grant() {
        struct Reentrant {
            book: Mutex<Option<Arc<LeaseBook>>>,
            n: Mutex<u32>,
        }
        impl Console for Reentrant {
            fn lease(&self, _: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError> {
                let mut n = self.n.lock().unwrap();
                *n += 1;
                if *n == 2 {
                    let b = self.book.lock().unwrap().clone().unwrap();
                    for _ in 0..3 {
                        assert!(b.admit(A).is_ok());
                    }
                }
                grant(100, 60)
            }
            fn usage(&self, _: &super::super::UsageBatch) -> Result<super::super::UsageAck, ConsoleError> {
                Ok(super::super::UsageAck::Accepted)
            }
        }
        let console = Arc::new(Reentrant { book: Mutex::new(None), n: Mutex::new(0) });
        let b = Arc::new(LeaseBook::new(cfg(), console.clone(), Arc::default()));
        *console.book.lock().unwrap() = Some(b.clone());
        let (tx, rx) = mpsc::channel();
        b.set_jobs(Some(tx));
        assert_eq!(admit_n(&b, A, 80), 80);
        b.refresh(rx.try_recv().unwrap(), &|| {});
        assert_eq!(b.peek(85), Some((17, 83)), "100 granted; 80 were pending and 3 were admitted meanwhile: 83 unreported + 17 = one lease");
        *console.book.lock().unwrap() = None;
    }

    /// The end of the quota under load: the background renewal brings the last 5 calls of the
    /// month while the 20 calls still in hand are being spent. Nothing is left when the answer is
    /// booked, but no unreported usage stands in the way, so there is no pause: the next call asks
    /// and gets the console's answer (429 for the customer), never 503.
    #[test]
    fn a_last_small_grant_spent_while_the_request_was_out_leads_to_the_consoles_answer_not_to_503() {
        struct LastDrops {
            book: Mutex<Option<Arc<LeaseBook>>>,
            n: Mutex<u32>,
        }
        impl Console for LastDrops {
            fn lease(&self, _: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError> {
                let n = {
                    let mut n = self.n.lock().unwrap();
                    *n += 1;
                    *n
                };
                match n {
                    1 => grant(100, 60),
                    2 => {
                        let b = self.book.lock().unwrap().clone().unwrap();
                        for _ in 0..20 {
                            assert!(b.admit(A).is_ok());
                        }
                        grant(5, 60)
                    }
                    _ => stop("exhausted", None),
                }
            }
            fn usage(&self, _: &super::super::UsageBatch) -> Result<super::super::UsageAck, ConsoleError> {
                Ok(super::super::UsageAck::Accepted)
            }
        }
        let console = Arc::new(LastDrops { book: Mutex::new(None), n: Mutex::new(0) });
        let b = Arc::new(LeaseBook::new(cfg(), console.clone(), Arc::default()));
        *console.book.lock().unwrap() = Some(b.clone());
        let (tx, rx) = mpsc::channel();
        b.set_jobs(Some(tx));
        assert_eq!(admit_n(&b, A, 80), 80);
        b.refresh(rx.try_recv().unwrap(), &|| {});
        assert_eq!(b.peek(85), Some((0, 100)), "5 granted, 20 spent meanwhile: nothing in hand");
        let d = b.admit(A).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Exhausted, "calls"), "the console is asked at once and says the quota is over");
        assert_eq!(*console.n.lock().unwrap(), 3);
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Exhausted, "and that answer is kept: no further request");
        assert_eq!(*console.n.lock().unwrap(), 3);
        *console.book.lock().unwrap() = None;
    }

    #[test]
    fn exhausted_is_answered_from_memory_until_the_recheck_and_a_top_up_is_seen() {
        let (b, script, _rx) = book(cfg(), vec![stop("exhausted", None), stop("exhausted", Some("cpu_pool")), grant(50, 60)]);
        let d = b.admit(A).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Exhausted, "calls"));
        for _ in 0..100 {
            assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Exhausted);
        }
        assert_eq!(script.asked.lock().unwrap().len(), 1, "100 refusals without a console request");
        std::thread::sleep(Duration::from_millis(40));
        let d = b.admit(A).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Exhausted, "cpu_pool"), "the CPU pool stop is the same 429");
        std::thread::sleep(Duration::from_millis(40));
        assert!(b.admit(A).is_ok(), "after the top-up the next recheck gets a grant");
        assert_eq!(script.asked.lock().unwrap().len(), 3);
    }

    #[test]
    fn disabled_blocked_and_flag_off_are_403_and_a_blocked_account_loses_its_balance() {
        let (b, _s, _rx) = book(cfg(), vec![stop("disabled", None), grant(100, 60), stop("exhausted", Some("account")), Err(ConsoleError::SparkUnavailable)]);
        let d = b.admit(A).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Disabled, "spark_disabled"));
        assert!(b.admit(B).is_ok(), "another Spark of the account is served");
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Disabled, "a disabled Spark is not served from the account's lease");
        b.refresh(RefreshJob { ids: B, flush_first: false }, &|| {});
        let d = b.admit(B).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Disabled, "account"));
        assert_eq!(b.peek(85).unwrap().0, 0, "the 99 calls left of the lease are gone with the block");
        std::thread::sleep(Duration::from_millis(40));
        let d = b.admit(B).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Disabled, "flag_off"));
    }

    /// Console gone: the rest of the lease is served, then exactly one more lease on credit, then
    /// 503 — and never a 429, the customer did not run out of anything.
    #[test]
    fn outage_serves_the_rest_plus_one_lease_on_credit_then_503() {
        let (b, script, rx) = book(cfg(), vec![grant(100, 60)]);
        assert_eq!(admit_n(&b, A, 80), 80);
        b.refresh(rx.try_recv().unwrap(), &|| {}); // script is empty → unreachable
        let mut served = 80;
        let mut refused = Vec::new();
        for _ in 0..400 {
            match b.admit(A) {
                Ok(_) => served += 1,
                Err(d) => refused.push(d),
            }
            while let Ok(job) = rx.try_recv() {
                b.refresh(job, &|| {});
            }
        }
        assert_eq!(served, 200, "100 leased + 100 on credit, not one call more");
        assert_eq!(refused.len(), 280);
        assert!(refused.iter().all(|d| d.kind == DenyKind::Unavailable && d.retry_after_s > 0), "{:?}", refused[0]);
        assert_eq!(b.stats.credits.load(Ordering::Relaxed), 1);
        assert!(script.asked.lock().unwrap().len() < 30, "backoff: the console is not hammered ({} requests)", script.asked.lock().unwrap().len());
        // Back, but the usage has not reached the console yet: the 200 unreported calls are more
        // than the lease it grants, so nothing is added — and no second credit either.
        script.answers.lock().unwrap().push_back(grant(100, 60));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Unavailable);
        assert_eq!(script.asked.lock().unwrap().iter().rev().find(|r| r.pending_calls > 0).unwrap().pending_calls, 200);
        assert_eq!((b.peek(85), b.stats.credits.load(Ordering::Relaxed)), (Some((0, 200)), 1));
        // The usage is delivered (here: by the hook a calling thread uses), then the lease is whole.
        for _ in 0..200 {
            b.settle_billed(A, 0);
        }
        let b = Arc::new(b);
        let b2 = Arc::downgrade(&b);
        b.set_sync_flush(Some(Arc::new(move || {
            if let Some(b) = b2.upgrade() {
                b.acked(85, 200, 0);
            }
        })));
        script.answers.lock().unwrap().push_back(grant(100, 60));
        std::thread::sleep(Duration::from_millis(50));
        assert!(b.admit(A).is_ok());
        assert_eq!(script.asked.lock().unwrap().last().unwrap().pending_calls, 0);
        assert_eq!(b.peek(85), Some((99, 1)));
    }

    #[test]
    fn no_credit_without_a_lease_after_a_refusal_or_past_the_grace() {
        // Never had a lease: nothing is known about the account.
        let (b, _s, _rx) = book(cfg(), vec![down()]);
        let d = b.admit(A).unwrap_err();
        assert_eq!(d.kind, DenyKind::Unavailable);
        // Exhausted, then the console goes away: still 429, no credit.
        let (b, _s, _rx) = book(cfg(), vec![stop("exhausted", None)]);
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Exhausted);
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Exhausted, "no answer keeps the refusal in force");
        assert_eq!(b.stats.credits.load(Ordering::Relaxed), 0);
        // Past ttl + grace the lease in hand is worth nothing.
        let mut c = cfg();
        c.outage_grace = Duration::from_millis(0);
        let (b, _s, _rx) = book(c, vec![grant(100, 1)]);
        assert!(b.admit(A).is_ok());
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(b.admit(A).unwrap_err().kind, DenyKind::Unavailable);
        assert_eq!(b.stats.credits.load(Ordering::Relaxed), 0);
        // Credit switched off: only the lease itself.
        let mut c = cfg();
        c.outage_credit = false;
        let (b, _s, rx) = book(c, vec![grant(10, 60)]);
        let mut served = 0;
        for _ in 0..50 {
            served += b.admit(A).is_ok() as u32;
            while let Ok(job) = rx.try_recv() {
                b.refresh(job, &|| {});
            }
        }
        assert_eq!(served, 10);
    }

    #[test]
    fn refund_gives_the_unit_back_and_a_route_error_is_not_an_outage() {
        let (b, _s, _rx) = book(cfg(), vec![grant(10, 60), Err(ConsoleError::Rejected { status: 404, code: "SPARK_NOT_FOUND".into() })]);
        let adm = b.admit(A).unwrap();
        assert_eq!(b.peek(85), Some((9, 1)));
        b.refund(&adm);
        assert_eq!(b.peek(85), Some((10, 0)));
        // A Spark the console does not know: 503 for that Spark only, the account goes on.
        let other = ConsoleIds { user_id: 86, spark_id: 99 };
        let d = b.admit(other).unwrap_err();
        assert_eq!((d.kind, d.why), (DenyKind::Unavailable, "route"));
        assert!(b.admit(A).is_ok(), "the console is not considered down");
    }

    #[test]
    fn month_change_and_ttl_force_a_renewal_and_the_cpu_pool_estimate_asks_with_a_flush() {
        let clock = Arc::new(AtomicU64::new(1_793_491_199)); // 31 October 23:59:59 UTC
        let c2 = clock.clone();
        let mut c = cfg();
        c.clock = Arc::new(move || c2.load(Ordering::Relaxed));
        let mut pool = grant(100, 60).unwrap();
        pool.cpu_limit_ms = 1000;
        pool.cpu_used_ms = 990;
        let (b, script, rx) = book(c, vec![grant(100, 60), Ok(pool), grant(100, 60)]);
        assert!(b.admit(A).is_ok());
        clock.store(1_793_491_200, Ordering::Relaxed); // 1 November
        assert!(b.admit(A).is_ok(), "a lease of the previous month is not spent: a new one is asked for");
        assert_eq!(script.asked.lock().unwrap().len(), 2);
        // 10 ms of pool left by the console's count; the second call uses it up.
        b.settle_billed(A, 6_000);
        assert!(rx.try_recv().is_err());
        b.settle_billed(A, 6_000);
        let job = rx.try_recv().expect("pool estimated empty → renewal");
        assert!(job.flush_first, "usage goes first so the console sees the CPU");
        let flushed = std::cell::Cell::new(false);
        b.refresh(job, &|| flushed.set(true));
        assert!(flushed.get());
    }

    /// Many threads, one empty balance: one request to the console, everybody is served by it.
    #[test]
    fn one_thread_asks_the_others_wait_for_its_answer() {
        struct SlowOnce(Mutex<u32>);
        impl Console for SlowOnce {
            fn lease(&self, _: &LeaseRequest) -> Result<LeaseAnswer, ConsoleError> {
                *self.0.lock().unwrap() += 1;
                std::thread::sleep(Duration::from_millis(60));
                grant(1000, 60)
            }
            fn usage(&self, _: &super::super::UsageBatch) -> Result<super::super::UsageAck, ConsoleError> {
                Ok(super::super::UsageAck::Accepted)
            }
        }
        let console = Arc::new(SlowOnce(Mutex::new(0)));
        let b = Arc::new(LeaseBook::new(cfg(), console.clone(), Arc::default()));
        let hs: Vec<_> = (0..16)
            .map(|_| {
                let b = b.clone();
                std::thread::spawn(move || b.admit(A).is_ok())
            })
            .collect();
        assert!(hs.into_iter().all(|h| h.join().unwrap()));
        assert_eq!(*console.0.lock().unwrap(), 1);
        assert_eq!(b.peek(85), Some((984, 16)));
    }
}
