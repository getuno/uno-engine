// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! TESTS ONLY: a console that implements the console's Spark contract literally, as a small HTTP
//! server on 127.0.0.1.
//!
//! What it does as the document says: the service token; `POST /internal/spark/usage` in one
//! transaction (a repeated `batch_id` → `{"duplicate": true}` and nothing changes; a Spark that
//! is not the named account's → the whole batch `422 SPARK_BAD_BATCH`, the id not consumed; the
//! day must be in this or the previous month and not later than tomorrow); `POST
//! /internal/spark/lease` with the order CPU pool → remaining calls → boost → PAYG → stop, the
//! lease `min(remaining, min(10 % of the tariff, 100 000))`, `403 SPARK_UNAVAILABLE` without the
//! flag, `exhausted`/`account` for a blocked account, `disabled` for a disabled Spark.
//!
//! Where the document is silent this mock picks one reading (each is a question in
//! docs/S2_CONSOLE_LINK.md §11): the token travels as `Authorization: Bearer`, an accepted batch
//! is answered `{"ok": true, "duplicate": false}`, errors are `{"error": "CODE"}`, the ordinary
//! lease state is `ok`, running out of calls is `stop: "calls"`, a lease for an unknown Spark is
//! `404 SPARK_NOT_FOUND`, a malformed body or a bad day is `400`.
//!
//! It also misbehaves on request ([`Fault`]) — that is what the gateway is tested against.

use super::time::{WallClock, day_of, month_of, parse_day, prev_month, civil};
use super::UsageItem;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const BOOST_CALLS: u64 = 100_000;
pub const PAYG_BLOCK_CALLS: u64 = 1_000_000;
pub const PAYG_BLOCK_CENTS: i64 = 30;
pub const PAYG_CAP_CENTS: i64 = 500;
pub const PAYG_CPU_BLOCK_MS: u64 = 15_000_000;
pub const LEASE_CAP: u64 = 100_000;

/// The tariff table of the document: (name, calls a month, CPU pool hours; 0 = no pool).
pub const TIERS: [(&str, u64, u64); 5] = [("free", 1_000_000, 0), ("small", 2_000_000, 20), ("plus", 5_000_000, 60), ("pro", 20_000_000, 200), ("max", 100_000_000, 600)];

/// `limits` of a lease for a tariff, written out as the console sends it: the keys are the field
/// names of the engine's `SparkLimits`. A unit test holds it equal to `plan.rs`.
pub fn limits_json(tier: &str) -> Value {
    match tier {
        "free" => json!({"calls_per_month": 1000000, "rps": 5, "sparks": 3, "concurrency": 10, "cpu_ms_per_call": 10, "wall_s_per_call": 30, "mem_mb": 128,
            "subrequests_per_call": 50, "kv_ops_per_call": 1000, "kv_bytes": 104857600, "kv_value_max": 65536,
            "kv_reads_per_month": 3000000, "kv_writes_per_month": 300000, "db": false, "body_max": 10485760}),
        "small" => json!({"calls_per_month": 2000000, "rps": 10, "sparks": 5, "concurrency": 50, "cpu_ms_per_call": 50, "wall_s_per_call": 300, "mem_mb": 128,
            "subrequests_per_call": 1000, "kv_ops_per_call": 10000, "kv_bytes": 1073741824, "kv_value_max": 1048576,
            "kv_reads_per_month": 30000000, "kv_writes_per_month": 3000000, "db": true, "body_max": 10485760}),
        "plus" => json!({"calls_per_month": 5000000, "rps": 25, "sparks": 20, "concurrency": 200, "cpu_ms_per_call": 1000, "wall_s_per_call": 300, "mem_mb": 256,
            "subrequests_per_call": 1000, "kv_ops_per_call": 10000, "kv_bytes": 5368709120u64, "kv_value_max": 1048576,
            "kv_reads_per_month": 90000000, "kv_writes_per_month": 9000000, "db": true, "body_max": 10485760}),
        "pro" => json!({"calls_per_month": 20000000, "rps": 100, "sparks": 50, "concurrency": 1000, "cpu_ms_per_call": 1000, "wall_s_per_call": 300, "mem_mb": 512,
            "subrequests_per_call": 1000, "kv_ops_per_call": 10000, "kv_bytes": 21474836480u64, "kv_value_max": 1048576,
            "kv_reads_per_month": 300000000, "kv_writes_per_month": 30000000, "db": true, "body_max": 10485760}),
        _ => json!({"calls_per_month": 100000000, "rps": 300, "sparks": 200, "concurrency": 3000, "cpu_ms_per_call": 1000, "wall_s_per_call": 300, "mem_mb": 512,
            "subrequests_per_call": 1000, "kv_ops_per_call": 10000, "kv_bytes": 53687091200u64, "kv_value_max": 1048576,
            "kv_reads_per_month": 900000000, "kv_writes_per_month": 90000000, "db": true, "body_max": 10485760}),
    }
}

/// One accounting month of an account (`spark_usage`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Month {
    pub calls: u64,
    pub cpu_ms: u64,
    pub wall_ms: u64,
    pub egress_bytes: u64,
    pub kv_reads: u64,
    pub kv_writes: u64,
    pub errors: u64,
    pub extra_calls: u64,
    pub extra_cpu_ms: u64,
    pub boosts_spent: u32,
    pub exhausted: bool,
    pub cpu_exhausted: bool,
}

#[derive(Clone, Debug)]
pub struct Account {
    pub tier: &'static str,
    /// The `SPARK` flag covers the account.
    pub flag: bool,
    pub blocked: bool,
    pub boosts_left: u32,
    pub payg_enabled: bool,
    pub payg_paused: bool,
    pub balance_cents: i64,
    /// TEST KNOBS: a smaller tariff than any real one, a smaller CPU pool, changed `limits`.
    pub tariff_calls: Option<u64>,
    pub cpu_pool_ms: Option<u64>,
    pub limits_patch: Option<Value>,
    pub months: HashMap<(i64, u32), Month>,
}

impl Account {
    pub fn new(tier: &'static str) -> Account {
        assert!(TIERS.iter().any(|t| t.0 == tier), "unknown tier {tier}");
        Account { tier, flag: true, blocked: false, boosts_left: 0, payg_enabled: false, payg_paused: false, balance_cents: 0, tariff_calls: None, cpu_pool_ms: None, limits_patch: None, months: HashMap::new() }
    }
    fn tier_row(&self) -> (&'static str, u64, u64) {
        *TIERS.iter().find(|t| t.0 == self.tier).unwrap_or(&TIERS[0])
    }
    pub fn tariff(&self) -> u64 {
        self.tariff_calls.unwrap_or(self.tier_row().1)
    }
    pub fn pool_ms(&self) -> u64 {
        self.cpu_pool_ms.unwrap_or(self.tier_row().2 * 3_600_000)
    }
}

#[derive(Clone, Debug)]
pub struct SparkRow {
    pub user_id: i32,
    pub disabled: bool,
    /// PAYG spent on this app this month (the cap is per app).
    pub payg_cents: i64,
}

/// How the mock misbehaves on an endpoint.
#[derive(Clone, Debug, PartialEq)]
pub enum Fault {
    None,
    /// Close the connection without an answer (the console is down).
    Refuse,
    /// Read the request, answer nothing for this long, close.
    Hang(Duration),
    /// Do the work, then close the connection without answering: the answer is lost on the way.
    ApplyThenDrop,
    /// Answer this status and body without doing the work.
    Reply(u16, String),
    /// Do the work, then answer 200 with this body instead of the real answer.
    ApplyThenReply(String),
    /// Answer `307` to this location.
    Redirect(String),
}

/// One request the mock received.
#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub status: u16,
    pub body: Value,
    pub authorized: bool,
    pub account_header: Option<String>,
    /// Lease requests: the account's calls of this month as the console had them at that moment.
    pub known_calls: Option<u64>,
}

#[derive(Default)]
pub struct MockState {
    pub accounts: HashMap<i32, Account>,
    pub sparks: HashMap<i64, SparkRow>,
    /// `spark_usage_batches`.
    pub batches: HashSet<String>,
    /// `spark_usage_daily`: (spark_id, day) → what the gateway reported.
    pub daily: BTreeMap<(i64, String), UsageItem>,
    pub seen: Vec<Seen>,
    pub lease_fault: Option<(Fault, Option<u32>)>,
    pub usage_fault: Option<(Fault, Option<u32>)>,
    pub ttl_s: u64,
    pub duplicates: u64,
    pub applied_batches: u64,
    pub applied_lines: u64,
    pub bad_batches: u64,
    pub unauthorized: u64,
    /// Requests that reached a path which is not the console's (a followed redirect would).
    pub strays: Vec<(String, bool)>,
}

impl MockState {
    pub fn month(&mut self, user_id: i32, ym: (i64, u32)) -> &mut Month {
        self.accounts.get_mut(&user_id).expect("account").months.entry(ym).or_default()
    }
}

struct Inner {
    token: String,
    clock: WallClock,
    st: Mutex<MockState>,
    stop: AtomicBool,
}

pub struct MockConsole {
    inner: Arc<Inner>,
    pub addr: SocketAddr,
}

impl Drop for MockConsole {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
    }
}

impl MockConsole {
    /// Listen on the first free port of `ports` on 127.0.0.1 (the shared build server gives every
    /// agent its own range of test ports).
    pub fn start(ports: std::ops::RangeInclusive<u16>, token: &str, clock: WallClock) -> MockConsole {
        let l = ports.clone().find_map(|p| TcpListener::bind(("127.0.0.1", p)).ok()).unwrap_or_else(|| panic!("mock console: no free port in 127.0.0.1:{ports:?}"));
        let addr = l.local_addr().unwrap();
        let inner = Arc::new(Inner { token: token.to_string(), clock, st: Mutex::new(MockState { ttl_s: 60, ..Default::default() }), stop: AtomicBool::new(false) });
        let i = inner.clone();
        std::thread::Builder::new()
            .name("mock-console".into())
            .spawn(move || {
                for s in l.incoming() {
                    if i.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(s) = s else { continue };
                    let i = i.clone();
                    std::thread::spawn(move || serve(&i, s));
                }
            })
            .expect("mock console thread");
        MockConsole { inner, addr }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Look at or change the console's state.
    pub fn with<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R {
        f(&mut self.inner.st.lock().unwrap())
    }

    pub fn add_account(&self, user_id: i32, a: Account) {
        self.with(|st| st.accounts.insert(user_id, a));
    }
    pub fn add_spark(&self, spark_id: i64, user_id: i32) {
        self.with(|st| st.sparks.insert(spark_id, SparkRow { user_id, disabled: false, payg_cents: 0 }));
    }
    /// `n`: for that many requests (`None` = until cleared).
    pub fn fault_lease(&self, f: Fault, n: Option<u32>) {
        self.with(|st| st.lease_fault = Some((f, n)));
    }
    pub fn fault_usage(&self, f: Fault, n: Option<u32>) {
        self.with(|st| st.usage_fault = Some((f, n)));
    }
    pub fn clear_faults(&self) {
        self.with(|st| {
            st.lease_fault = None;
            st.usage_fault = None;
        });
    }
    fn this_month(&self) -> (i64, u32) {
        month_of((self.inner.clock)())
    }
    /// This month's counters of an account.
    pub fn month(&self, user_id: i32) -> Month {
        let ym = self.this_month();
        self.with(|st| st.accounts.get(&user_id).and_then(|a| a.months.get(&ym)).cloned().unwrap_or_default())
    }
    /// Pretend the account already made `calls` this month (and used `cpu_ms`).
    pub fn preload(&self, user_id: i32, calls: u64, cpu_ms: u64) {
        let ym = self.this_month();
        self.with(|st| {
            let m = st.month(user_id, ym);
            m.calls += calls;
            m.cpu_ms += cpu_ms;
        });
    }
    pub fn count(&self, path: &str) -> usize {
        self.with(|st| st.seen.iter().filter(|s| s.path == path).count())
    }
}

fn reply(mut s: TcpStream, status: u16, extra: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        _ => "Status",
    };
    let _ = write!(s, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = s.flush();
}

fn err_body(code: &str) -> String {
    json!({ "error": code }).to_string()
}

fn serve(inner: &Arc<Inner>, s: TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(clone) = s.try_clone() else { return };
    let mut r = BufReader::new(clone);
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let (mut len, mut auth, mut account) = (0usize, None::<String>, None::<String>);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(0),
                "authorization" => auth = Some(v.trim().to_string()),
                "x-uno-account" => account = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let mut body = vec![0u8; len.min(8 << 20)];
    if r.read_exact(&mut body).is_err() {
        return;
    }
    let authorized = auth.as_deref() == Some(format!("Bearer {}", inner.token).as_str());
    let json_body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let is_lease = path == "/internal/spark/lease";
    let is_usage = path == "/internal/spark/usage";

    // Faults come first: a console that is down does not check tokens.
    let fault = {
        let mut st = inner.st.lock().unwrap();
        let mut none = None;
        let slot = if is_lease { &mut st.lease_fault } else if is_usage { &mut st.usage_fault } else { &mut none };
        let f = slot.as_ref().map(|(f, _)| f.clone()).unwrap_or(Fault::None);
        let mut used_up = false;
        if let Some((_, Some(n))) = slot.as_mut() {
            *n = n.saturating_sub(1);
            used_up = *n == 0;
        }
        if used_up {
            *slot = None;
        }
        f
    };
    let record = |status: u16| {
        let mut st = inner.st.lock().unwrap();
        let ym = month_of((inner.clock)());
        let known_calls = if is_lease { account.as_deref().and_then(|a| a.parse::<i32>().ok()).and_then(|u| st.accounts.get(&u)).map(|a| a.months.get(&ym).map(|m| m.calls).unwrap_or(0)) } else { None };
        st.seen.push(Seen { path: path.clone(), status, body: json_body.clone(), authorized, account_header: account.clone(), known_calls });
    };
    match &fault {
        Fault::Refuse => {
            record(0);
            return;
        }
        Fault::Hang(d) => {
            record(0);
            std::thread::sleep(*d);
            return;
        }
        Fault::Reply(status, text) => {
            record(*status);
            return reply(s, *status, "", text);
        }
        Fault::Redirect(to) => {
            record(307);
            return reply(s, 307, &format!("Location: {to}\r\n"), "");
        }
        Fault::None | Fault::ApplyThenDrop | Fault::ApplyThenReply(_) => {}
    }
    if method != "POST" || !(is_lease || is_usage) {
        inner.st.lock().unwrap().strays.push((path.clone(), auth.is_some()));
        record(404);
        return reply(s, 404, "", &err_body("NOT_FOUND"));
    }
    if !authorized {
        inner.st.lock().unwrap().unauthorized += 1;
        record(401);
        return reply(s, 401, "", &err_body("UNAUTHORIZED"));
    }
    let now = (inner.clock)();
    let (status, answer) = {
        let mut st = inner.st.lock().unwrap();
        if is_usage { usage(&mut st, &json_body, now) } else { lease(&mut st, account.as_deref(), &json_body, now) }
    };
    record(status);
    match fault {
        Fault::ApplyThenDrop => {}
        Fault::ApplyThenReply(text) => reply(s, 200, "", &text),
        _ => reply(s, status, "", &answer.to_string()),
    }
}

fn bad(code: &str) -> (u16, Value) {
    (400, json!({ "error": code }))
}

/// `POST /internal/spark/usage`: one transaction.
fn usage(st: &mut MockState, body: &Value, now: u64) -> (u16, Value) {
    let Some(o) = body.as_object() else { return bad("SPARK_BAD_REQUEST") };
    let Some(batch_id) = o.get("batch_id").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 128) else { return bad("SPARK_BAD_REQUEST") };
    if o.get("gateway").and_then(Value::as_str).is_none_or(str::is_empty) {
        return bad("SPARK_BAD_REQUEST");
    }
    let Some(items) = o.get("items").and_then(Value::as_array) else { return bad("SPARK_BAD_REQUEST") };
    let Ok(items) = items.iter().map(|i| serde_json::from_value::<UsageItem>(i.clone())).collect::<Result<Vec<_>, _>>() else { return bad("SPARK_BAD_REQUEST") };
    let this = month_of(now);
    let tomorrow = day_of(now) + 1;
    let mut days = Vec::with_capacity(items.len());
    for it in &items {
        let Some(day) = parse_day(&it.day) else { return bad("SPARK_BAD_DAY") };
        let (y, m, _) = civil(day);
        if !((y, m) == this || (y, m) == prev_month(this)) || day > tomorrow || it.user_id <= 0 || it.spark_id <= 0 {
            return bad("SPARK_BAD_DAY");
        }
        days.push((y, m));
    }
    if st.batches.contains(batch_id) {
        st.duplicates += 1;
        return (200, json!({"ok": true, "duplicate": true}));
    }
    // Every Spark belongs to the named account, or nothing is applied and the id is not consumed.
    for it in &items {
        if st.sparks.get(&it.spark_id).is_none_or(|s| s.user_id != it.user_id) || !st.accounts.contains_key(&it.user_id) {
            st.bad_batches += 1;
            return (422, json!({"error": "SPARK_BAD_BATCH"}));
        }
    }
    st.batches.insert(batch_id.to_string());
    st.applied_batches += 1;
    for (it, ym) in items.iter().zip(days) {
        st.applied_lines += 1;
        let d = st.daily.entry((it.spark_id, it.day.clone())).or_insert_with(|| UsageItem { calls: 0, cpu_ms: 0, wall_ms: 0, egress_bytes: 0, kv_reads: 0, kv_writes: 0, errors: 0, ..it.clone() });
        d.calls += it.calls;
        d.cpu_ms += it.cpu_ms;
        d.wall_ms += it.wall_ms;
        d.egress_bytes += it.egress_bytes;
        d.kv_reads += it.kv_reads;
        d.kv_writes += it.kv_writes;
        d.errors += it.errors;
        let m = st.month(it.user_id, ym);
        m.calls += it.calls;
        m.cpu_ms += it.cpu_ms;
        m.wall_ms += it.wall_ms;
        m.egress_bytes += it.egress_bytes;
        m.kv_reads += it.kv_reads;
        m.kv_writes += it.kv_writes;
        m.errors += it.errors;
    }
    (200, json!({"ok": true, "duplicate": false}))
}

/// `POST /internal/spark/lease`: `spark.Decide` of the document.
fn lease(st: &mut MockState, account: Option<&str>, body: &Value, now: u64) -> (u16, Value) {
    let Some(user_id) = account.and_then(|a| a.parse::<i32>().ok()).filter(|u| *u > 0) else { return bad("SPARK_BAD_REQUEST") };
    let Some(o) = body.as_object() else { return bad("SPARK_BAD_REQUEST") };
    let (Some(spark_id), Some(pending)) = (o.get("spark_id").and_then(Value::as_i64), o.get("pending_calls").and_then(Value::as_u64)) else { return bad("SPARK_BAD_REQUEST") };
    if o.get("gateway").and_then(Value::as_str).is_none_or(str::is_empty) {
        return bad("SPARK_BAD_REQUEST");
    }
    let ttl_s = st.ttl_s;
    let ym = month_of(now);
    let Some(acct) = st.accounts.get_mut(&user_id) else { return (404, json!({"error": "SPARK_NOT_FOUND"})) };
    let Some(spark) = st.sparks.get_mut(&spark_id).filter(|s| s.user_id == user_id) else { return (404, json!({"error": "SPARK_NOT_FOUND"})) };
    if !acct.flag {
        return (403, json!({"error": "SPARK_UNAVAILABLE"}));
    }
    let tariff = acct.tariff();
    let pool = acct.pool_ms();
    let mut limits = limits_json(acct.tier);
    if let (Some(patch), Some(l)) = (acct.limits_patch.as_ref().and_then(Value::as_object), limits.as_object_mut()) {
        for (k, v) in patch {
            l.insert(k.clone(), v.clone());
        }
    }
    let tier = acct.tier;
    let m = acct.months.entry(ym).or_default().clone();
    let answer = |state: &str, grant: u64, stop: Value, payg_closed: bool, m: &Month| {
        json!({"state": state, "grant_calls": grant, "stop": stop, "payg_closed": payg_closed,
            "calls_used": m.calls, "calls_limit": tariff + m.extra_calls,
            "cpu_used_ms": m.cpu_ms, "cpu_limit_ms": if pool > 0 { pool + m.extra_cpu_ms } else { 0 },
            "plan_level": tier, "limits": limits, "ttl_s": ttl_s})
    };
    if acct.blocked {
        return (200, answer("exhausted", 0, json!("account"), false, &m));
    }
    if spark.disabled {
        return (200, answer("disabled", 0, Value::Null, false, &m));
    }
    let mut m = m;
    let can_payg = |acct: &Account, spark: &SparkRow| acct.payg_enabled && !acct.payg_paused && acct.balance_cents >= PAYG_BLOCK_CENTS && spark.payg_cents + PAYG_BLOCK_CENTS <= PAYG_CAP_CENTS;
    let payg_closed = |acct: &Account, spark: &SparkRow| acct.payg_enabled && spark.payg_cents + PAYG_BLOCK_CENTS > PAYG_CAP_CENTS;
    // 1. The CPU pool of a paid tariff.
    if pool > 0 {
        while m.cpu_ms >= pool + m.extra_cpu_ms {
            if can_payg(acct, spark) {
                acct.balance_cents -= PAYG_BLOCK_CENTS;
                spark.payg_cents += PAYG_BLOCK_CENTS;
                m.extra_cpu_ms += PAYG_CPU_BLOCK_MS;
                m.cpu_exhausted = false;
            } else {
                m.cpu_exhausted = true;
                let closed = payg_closed(acct, spark);
                acct.months.insert(ym, m.clone());
                return (200, answer("exhausted", 0, json!("cpu_pool"), closed, &m));
            }
        }
    }
    // 2–3. Remaining calls, then boost → PAYG → stop.
    let result = loop {
        let remaining = (tariff + m.extra_calls) as i128 - m.calls as i128 - pending as i128;
        if remaining > 0 {
            m.exhausted = false;
            let grant = (remaining as u64).min((tariff / 10).min(LEASE_CAP));
            break (200, answer("ok", grant, Value::Null, payg_closed(acct, spark), &m));
        }
        if acct.boosts_left > 0 {
            acct.boosts_left -= 1;
            m.boosts_spent += 1;
            m.extra_calls += BOOST_CALLS;
            continue;
        }
        if can_payg(acct, spark) {
            acct.balance_cents -= PAYG_BLOCK_CENTS;
            spark.payg_cents += PAYG_BLOCK_CENTS;
            m.extra_calls += PAYG_BLOCK_CALLS;
            continue;
        }
        m.exhausted = true;
        break (200, answer("exhausted", 0, json!("calls"), payg_closed(acct, spark), &m));
    };
    acct.months.insert(ym, m);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Plan, SparkLimits, limits};

    /// The mock's literal `limits` (what the console sends) against the engine's table: the
    /// gateway-side twin of the console's own test of the same table.
    #[test]
    fn literal_limits_equal_the_engine_table() {
        for (plan, tier) in [(Plan::Free, "free"), (Plan::Small, "small"), (Plan::Plus, "plus"), (Plan::Pro, "pro"), (Plan::Max, "max")] {
            let l: SparkLimits = serde_json::from_value(limits_json(tier)).unwrap();
            assert_eq!(l, limits(plan), "{tier}");
            assert_eq!(limits_json(tier).as_object().unwrap().len(), 15);
            let row = TIERS.iter().find(|t| t.0 == tier).unwrap();
            assert_eq!(row.1, l.calls_per_month);
        }
        assert_eq!(TIERS.map(|t| t.2), [0, 20, 60, 200, 600], "CPU pool hours of the document");
    }

    fn state() -> MockState {
        let mut st = MockState { ttl_s: 60, ..Default::default() };
        st.accounts.insert(85, Account::new("free"));
        st.sparks.insert(17, SparkRow { user_id: 85, disabled: false, payg_cents: 0 });
        st.sparks.insert(18, SparkRow { user_id: 85, disabled: false, payg_cents: 0 });
        st.accounts.insert(90, Account::new("small"));
        st.sparks.insert(20, SparkRow { user_id: 90, disabled: false, payg_cents: 0 });
        st
    }
    const NOW: u64 = 1_791_504_000; // 2026-10-09
    fn ask(st: &mut MockState, user: i32, spark: i64, pending: u64) -> Value {
        let (status, v) = lease(st, Some(&user.to_string()), &json!({"spark_id": spark, "gateway": "g", "pending_calls": pending}), NOW);
        assert_eq!(status, 200, "{v}");
        v
    }
    fn line(user: i32, spark: i64, day: &str, calls: u64) -> Value {
        json!({"user_id": user, "spark_id": spark, "day": day, "calls": calls, "cpu_ms": calls * 2, "wall_ms": calls * 3, "egress_bytes": 5, "kv_reads": 1, "kv_writes": 0, "errors": 0})
    }

    #[test]
    fn lease_is_min_of_remaining_and_min_of_ten_percent_and_100k() {
        let mut st = state();
        assert_eq!(ask(&mut st, 85, 17, 0)["grant_calls"], 100_000, "Free: 10 % of 1M = 100k");
        assert_eq!(ask(&mut st, 90, 20, 0)["grant_calls"], 100_000, "Small: 10 % is 1M, the cap is 100k");
        st.month(85, (2026, 10)).calls = 950_000;
        assert_eq!(ask(&mut st, 85, 17, 0)["grant_calls"], 50_000, "the remaining 50k");
        assert_eq!(ask(&mut st, 85, 17, 49_999)["grant_calls"], 1, "pending calls come out of the remaining");
        st.accounts.get_mut(&85).unwrap().tariff_calls = Some(1000);
        st.month(85, (2026, 10)).calls = 0;
        let v = ask(&mut st, 85, 17, 0);
        assert_eq!((v["grant_calls"].as_u64(), v["state"].as_str(), v["plan_level"].as_str(), v["ttl_s"].as_u64(), v["cpu_limit_ms"].as_u64()), (Some(100), Some("ok"), Some("free"), Some(60), Some(0)));
        assert_eq!(v["limits"], limits_json("free"));
    }

    #[test]
    fn ladder_boost_then_payg_then_stop_with_the_cap_per_app() {
        let mut st = state();
        st.month(85, (2026, 10)).calls = 1_000_000;
        let v = ask(&mut st, 85, 17, 0);
        assert_eq!((v["state"].as_str(), v["stop"].as_str(), v["grant_calls"].as_u64()), (Some("exhausted"), Some("calls"), Some(0)));
        assert!(st.accounts[&85].months[&(2026, 10)].exhausted);
        // A boost: +100k, one boost spent.
        st.accounts.get_mut(&85).unwrap().boosts_left = 1;
        let v = ask(&mut st, 85, 17, 0);
        assert_eq!((v["state"].as_str(), v["grant_calls"].as_u64(), v["calls_limit"].as_u64()), (Some("ok"), Some(100_000), Some(1_100_000)));
        assert_eq!((st.accounts[&85].boosts_left, st.accounts[&85].months[&(2026, 10)].boosts_spent), (0, 1));
        // PAYG: +1M for $0.30 from the balance, on the app that asked; 16 blocks = $4.80 is the cap.
        st.month(85, (2026, 10)).calls = 1_100_000;
        let a = st.accounts.get_mut(&85).unwrap();
        a.payg_enabled = true;
        a.balance_cents = 10_000;
        for block in 1..=16u64 {
            let v = ask(&mut st, 85, 17, 0);
            assert_eq!(v["state"], "ok", "block {block}");
            assert_eq!(st.sparks[&17].payg_cents, 30 * block as i64);
            st.month(85, (2026, 10)).calls = 1_100_000 + block * 1_000_000;
        }
        assert_eq!(st.accounts[&85].balance_cents, 10_000 - 480);
        let v = ask(&mut st, 85, 17, 0);
        assert_eq!((v["state"].as_str(), v["stop"].as_str(), v["payg_closed"].as_bool()), (Some("exhausted"), Some("calls"), Some(true)), "the 17th block would pass $5");
        // Another app of the account has its own cap; the calls it buys are the account's.
        let v = ask(&mut st, 85, 18, 0);
        assert_eq!(v["state"], "ok");
        assert_eq!(st.sparks[&18].payg_cents, 30);
        assert_eq!(ask(&mut st, 85, 17, 0)["state"], "ok", "the app at its cap is served from the account's calls");
        // No money, paused PAYG, no boosts: stop.
        st.month(85, (2026, 10)).calls = 100_000_000;
        st.accounts.get_mut(&85).unwrap().balance_cents = 29;
        assert_eq!(ask(&mut st, 85, 18, 0)["state"], "exhausted");
        st.accounts.get_mut(&85).unwrap().balance_cents = 30;
        st.accounts.get_mut(&85).unwrap().payg_paused = true;
        assert_eq!(ask(&mut st, 85, 18, 0)["state"], "exhausted");
        assert_eq!(st.accounts[&85].balance_cents, 30, "the balance never goes below zero and is not touched without a purchase");
    }

    #[test]
    fn cpu_pool_comes_first_blocked_disabled_flag_and_unknown_spark() {
        let mut st = state();
        st.month(90, (2026, 10)).cpu_ms = 20 * 3_600_000;
        let v = ask(&mut st, 90, 20, 0);
        assert_eq!((v["state"].as_str(), v["stop"].as_str(), v["cpu_limit_ms"].as_u64()), (Some("exhausted"), Some("cpu_pool"), Some(72_000_000)));
        let a = st.accounts.get_mut(&90).unwrap();
        a.payg_enabled = true;
        a.balance_cents = 100;
        let v = ask(&mut st, 90, 20, 0);
        assert_eq!((v["state"].as_str(), v["cpu_limit_ms"].as_u64()), (Some("ok"), Some(72_000_000 + 15_000_000)), "a CPU block: 15M CPU-ms for $0.30");
        assert_eq!(st.accounts[&90].balance_cents, 70);
        st.accounts.get_mut(&90).unwrap().blocked = true;
        let v = ask(&mut st, 90, 20, 0);
        assert_eq!((v["state"].as_str(), v["stop"].as_str()), (Some("exhausted"), Some("account")));
        st.accounts.get_mut(&90).unwrap().blocked = false;
        st.sparks.get_mut(&20).unwrap().disabled = true;
        assert_eq!(ask(&mut st, 90, 20, 0)["state"], "disabled");
        st.accounts.get_mut(&90).unwrap().flag = false;
        let (status, v) = lease(&mut st, Some("90"), &json!({"spark_id": 20, "gateway": "g", "pending_calls": 0}), NOW);
        assert_eq!((status, v["error"].as_str()), (403, Some("SPARK_UNAVAILABLE")));
        for (acct, spark) in [("85", 20), ("85", 999), ("7", 17)] {
            let (status, _) = lease(&mut st, Some(acct), &json!({"spark_id": spark, "gateway": "g", "pending_calls": 0}), NOW);
            assert_eq!(status, 404, "{acct}/{spark}");
        }
        for (acct, body) in [(None, json!({"spark_id": 17, "gateway": "g", "pending_calls": 0})), (Some("x"), json!({"spark_id": 17, "gateway": "g", "pending_calls": 0})), (Some("85"), json!({"spark_id": 17, "gateway": "g", "pending_calls": -1})), (Some("85"), json!([]))] {
            assert_eq!(lease(&mut st, acct, &body, NOW).0, 400);
        }
    }

    #[test]
    fn usage_duplicate_bad_batch_and_day_window() {
        let mut st = state();
        let batch = |id: &str, items: Vec<Value>| json!({"batch_id": id, "gateway": "g", "items": items});
        assert_eq!(usage(&mut st, &batch("b1", vec![line(85, 17, "2026-10-09", 10), line(90, 20, "2026-10-08", 5)]), NOW), (200, json!({"ok": true, "duplicate": false})));
        assert_eq!(usage(&mut st, &batch("b1", vec![line(85, 17, "2026-10-09", 10)]), NOW), (200, json!({"ok": true, "duplicate": true})), "a repeated id changes nothing");
        assert_eq!((st.accounts[&85].months[&(2026, 10)].calls, st.accounts[&85].months[&(2026, 10)].cpu_ms, st.duplicates), (10, 20, 1));
        // One foreign Spark: nothing of the batch is applied and the id can be used again.
        let (status, v) = usage(&mut st, &batch("b2", vec![line(85, 17, "2026-10-09", 1), line(85, 20, "2026-10-09", 1)]), NOW);
        assert_eq!((status, v["error"].as_str()), (422, Some("SPARK_BAD_BATCH")));
        assert_eq!(st.accounts[&85].months[&(2026, 10)].calls, 10);
        assert_eq!(usage(&mut st, &batch("b2", vec![line(85, 17, "2026-10-09", 1)]), NOW).0, 200);
        assert_eq!(st.accounts[&85].months[&(2026, 10)].calls, 11);
        // Days: this month, the previous month, tomorrow — yes; the day after, two months ago — no.
        assert_eq!(usage(&mut st, &batch("b3", vec![line(85, 17, "2026-09-30", 2), line(85, 17, "2026-10-10", 1)]), NOW).0, 200);
        assert_eq!((st.accounts[&85].months[&(2026, 9)].calls, st.accounts[&85].months[&(2026, 10)].calls), (2, 12), "a late batch lands in its own month");
        for day in ["2026-10-11", "2026-08-31", "2026-11-01", "2026-02-30", "09.10.2026"] {
            assert_eq!(usage(&mut st, &batch("b4", vec![line(85, 17, day, 1)]), NOW).0, 400, "{day}");
        }
        assert!(!st.batches.contains("b4"));
        for body in [json!(null), json!({"gateway": "g", "items": []}), json!({"batch_id": "", "gateway": "g", "items": []}), json!({"batch_id": "x", "items": []}), json!({"batch_id": "x", "gateway": "g", "items": [{"user_id": 85}]}), json!({"batch_id": "x", "gateway": "g", "items": [{"user_id": 85, "spark_id": 17, "day": "2026-10-09", "calls": -1, "cpu_ms": 0, "wall_ms": 0, "egress_bytes": 0, "kv_reads": 0, "kv_writes": 0, "errors": 0}]})] {
            assert_eq!(usage(&mut st, &body, NOW).0, 400, "{body}");
        }
        assert_eq!(st.daily[&(17, "2026-10-09".to_string())].calls, 11);
    }
}
