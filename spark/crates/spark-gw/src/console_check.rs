// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-gw console <hostfns.cwasm>` (`make s2-console`): the gateway against a console that
//! follows the contract literally and misbehaves on request (docs/S2_CONSOLE_LINK.md).
//!
//! Everything is real except the console: the gateway runs guest code in its in-process cell, the
//! link talks HTTP on 127.0.0.1 to `console::mock`, usage goes through the spool file. Every
//! scenario ends with the same oracle: the calls the test saw served, counted on the client's
//! side, against what the console has on the account — equal, never one more or one less.

use super::{Report, call, dev_signed, mock_server, results, services, spark};
use serde_json::{Value, json};
use spark_core::vfs::Bundle;
use spark_gw::console::http::{HttpConsole, HttpTimeouts, ServiceToken, check_base_url};
use spark_gw::console::ids::DevDirectory;
use spark_gw::console::mock::{Account, Fault, MockConsole};
use spark_gw::console::time::system_clock;
use spark_gw::console::{ConsoleLink, Flush, LinkConfig};
use spark_gw::plan::Plan;
use spark_gw::{Gateway, HttpOut};
use spark_proto::Outcome;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const TOKEN: &str = "s2-console-suite-token-0123456789abcdef0123456789";
const LEASE: &str = "/internal/spark/lease";
const USAGE: &str = "/internal/spark/usage";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Poll `f` every 10 ms until it holds or `limit` passes.
fn until(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    loop {
        if f() {
            return true;
        }
        if t.elapsed() > limit {
            return false;
        }
        std::thread::sleep(ms(10));
    }
}

fn scratch(name: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!("spark-s2-{}-{}-{name}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Link settings for the suite: the production logic with short intervals.
fn cfg(gateway: &str, state_dir: Option<PathBuf>) -> LinkConfig {
    let mut c = LinkConfig::new(gateway);
    c.state_dir = state_dir;
    c.flush_every = ms(100);
    c.checkpoint_every = ms(20);
    c.lease_wait = ms(1500);
    c.backoff_min = ms(50);
    c.backoff_max = ms(200);
    c.recheck_max = ms(150);
    c
}

fn http(mock: &MockConsole, token: &str) -> Arc<HttpConsole> {
    let t = HttpTimeouts { connect: ms(300), lease: ms(400), usage: ms(400) };
    Arc::new(HttpConsole::new(&mock.url(), ServiceToken::new(token).expect("token"), t).expect("console client"))
}

/// A gateway with an in-process cell, linked to the mock console.
struct Stand {
    gw: Gateway,
    link: Arc<ConsoleLink>,
    tmp: PathBuf,
}

impl Stand {
    /// `sparks`: (name, engine account, console spark_id).
    fn new(cw: &[u8], mock: &MockConsole, cfg: LinkConfig, sparks: &[(&str, u64, i64)], fetch_allow: Vec<SocketAddr>) -> Stand {
        let tmp = scratch("storage");
        let mut gw = dev_signed(Gateway::new(services(fetch_allow, tmp.clone())));
        let dir = DevDirectory::new(sparks.iter().map(|(n, _, id)| (n.to_string(), *id)));
        let link = ConsoleLink::start(cfg, http(mock, TOKEN), Arc::new(dir)).expect("console link");
        gw.attach_console(link.clone()).expect("attach console");
        for (name, account, _) in sparks {
            // Deployed as Free locally on purpose: with a console the limits come from the lease.
            gw.deploy(spark(name, *account, Plan::Free), cw, Bundle::empty()).expect("deploy");
        }
        Stand { gw, link, tmp }
    }

    /// Seal and deliver everything; true when the console has answered for all of it.
    fn settle(&self) -> bool {
        until(Duration::from_secs(10), || self.link.flush_now() == Flush::Clean)
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

/// What the client side saw: the test's own count, independent of the gateway's bookkeeping.
#[derive(Default, Debug, Clone)]
struct Tally {
    served: u64,
    cpu_us: u64,
    wall_us: u64,
    egress: u64,
    errors: u64,
    s429: u64,
    s403: u64,
    s503: u64,
    other: Vec<u16>,
}

impl Tally {
    /// A call is "served" when it reached customer code (the gateway reports its usage).
    fn note(&mut self, o: &HttpOut) -> bool {
        match (&o.usage, o.outcome) {
            (Some(u), Some(oc)) if oc != Outcome::Unavailable => {
                self.served += 1;
                self.cpu_us += u.cpu_us;
                self.wall_us += u.wall_us;
                self.egress += o.egress_bytes;
                self.errors += o.error_code.is_some() as u64;
                true
            }
            _ => {
                match o.status {
                    429 => self.s429 += 1,
                    403 => self.s403 += 1,
                    503 => self.s503 += 1,
                    s => self.other.push(s),
                }
                false
            }
        }
    }
}

fn hit(st: &Stand, name: &str, t: &mut Tally) -> HttpOut {
    let o = call(&st.gw, name, json!([]));
    t.note(&o);
    o
}

fn small() -> Account {
    Account::new("small")
}
fn free() -> Account {
    Account::new("free")
}

/// A mock console on 127.0.0.1, on a port of `SPARK_S2_PORTS` (`first-last`, default 41400-41409:
/// this suite's range on the shared build server).
fn mock() -> MockConsole {
    let spec = std::env::var("SPARK_S2_PORTS").unwrap_or_else(|_| "41400-41409".into());
    let range = spec.split_once('-').and_then(|(a, b)| Some(a.trim().parse::<u16>().ok()?..=b.trim().parse::<u16>().ok()?)).unwrap_or_else(|| panic!("SPARK_S2_PORTS={spec:?}: expected first-last"));
    MockConsole::start(range, TOKEN, system_clock())
}

fn is_platform(o: &HttpOut, status: u16, code: &str) -> bool {
    o.status == status
        && o.error_code == Some(code)
        && o.body == json!({ "error": code }).to_string().into_bytes()
        && o.headers.iter().any(|(k, v)| k == "X-Uno-Spark-Error" && v == code)
}

// ------------------------------------------------------------------ 1. ordinary work

fn normal(cw: &[u8], rep: &mut Report) {
    let m = mock();
    let mut a = small();
    a.limits_patch = Some(json!({"subrequests_per_call": 3}));
    m.add_account(85, a);
    m.add_account(90, free());
    m.add_spark(17, 85);
    m.add_spark(18, 85);
    m.add_spark(20, 90);
    let srv = mock_server();
    let st = Stand::new(cw, &m, cfg("gw-a", Some(scratch("state"))), &[("shop", 85, 17), ("blog", 85, 18), ("bot", 90, 20)], vec![srv]);
    let (mut shop, mut blog, mut bot) = (Tally::default(), Tally::default(), Tally::default());
    let (mut kv_r, mut kv_w) = (0u64, 0u64);
    for i in 0..120 {
        if i % 10 == 0 {
            let o = call(&st.gw, "shop", json!([{"op": "kv_put", "key": format!("k{i}"), "value": "v"}, {"op": "kv_get", "key": format!("k{i}")}, {"op": "kv_get", "key": "none"}]));
            shop.note(&o);
            kv_w += 1;
            kv_r += 2;
        } else {
            hit(&st, "shop", &mut shop);
        }
    }
    for _ in 0..60 {
        hit(&st, "blog", &mut blog);
    }
    for _ in 0..40 {
        hit(&st, "bot", &mut bot);
    }
    let boom = call(&st.gw, "bot", json!([{"op": "panic"}]));
    bot.note(&boom);

    // Limits come from the lease, not from the local plan the Spark was deployed with (Free).
    let subs = call(&st.gw, "shop", json!([{"op": "ai", "prompt": "1"}, {"op": "ai", "prompt": "2"}, {"op": "ai", "prompt": "3"}, {"op": "ai", "prompt": "4"}]));
    shop.note(&subs);
    let r = results(&subs);
    let burn = call(&st.gw, "shop", json!([{"op": "burn", "n": 50_000_000_000u64}]));
    shop.note(&burn);
    let burn_us = burn.usage.as_ref().map(|u| u.cpu_us).unwrap_or(0);
    let db = call(&st.gw, "shop", json!([{"op": "db_query", "db": "shop", "sql": "select 1", "params": []}]));
    shop.note(&db);
    let db_r = results(&db);
    let bot_db = call(&st.gw, "bot", json!([{"op": "db_query", "db": "shop", "sql": "select 1", "params": []}]));
    bot.note(&bot_db);
    rep.check(
        "limits come from the lease: Small's 50 ms CPU, databases on, the console's own subrequest limit (3); Free stays without databases",
        r.len() == 4 && r[2]["ok"].is_object() && r[3] == json!({"err": "limit"})
            && is_platform(&burn, 503, "cpu_limit") && (50_000..53_000).contains(&burn_us)
            && db_r.first().is_some_and(|x| x["ok"].is_object())
            && results(&bot_db) == [json!({"err": "denied"})],
        format!("4th subrequest: {}; burn stopped at {burn_us} µs; db on Small: {}; db on Free: {}", r.get(3).unwrap_or(&Value::Null), db_r.first().is_some_and(|x| x["ok"].is_object()), results(&bot_db).first().unwrap_or(&Value::Null)),
    );

    // Egress: the response plus an outgoing fetch.
    let plain = hit(&st, "blog", &mut blog);
    let url = format!("http://{srv}/echo-egress-probe");
    let fetched = call(&st.gw, "blog", json!([{"op": "fetch", "url": url}]));
    blog.note(&fetched);
    let resp_bytes = |o: &HttpOut| (o.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>() + o.body.len()) as u64;
    rep.check(
        "egress is metered: response headers and body, plus the outgoing fetch request",
        plain.status == 200 && plain.egress_bytes == resp_bytes(&plain) && fetched.status == 200 && fetched.egress_bytes >= resp_bytes(&fetched) + url.len() as u64,
        format!("plain call {} B (response {} B); call with a fetch {} B (response {} B, URL {} B)", plain.egress_bytes, resp_bytes(&plain), fetched.egress_bytes, resp_bytes(&fetched), url.len()),
    );

    let settled = st.settle();
    let (m85, m90) = (m.month(85), m.month(90));
    let per_spark = |id: i64| m.with(|s| s.daily.iter().filter(|((sp, _), _)| *sp == id).map(|(_, d)| (d.calls, d.cpu_ms, d.errors)).fold((0, 0, 0), |a, d| (a.0 + d.0, a.1 + d.1, a.2 + d.2)));
    let (d17, d18, d20) = (per_spark(17), per_spark(18), per_spark(20));
    rep.check(
        "every call is on the bill once: calls per account and per Spark equal what the clients were served",
        settled && m85.calls == shop.served + blog.served && m90.calls == bot.served && d17.0 == shop.served && d18.0 == blog.served && d20.0 == bot.served && shop.other.is_empty() && shop.s503 + blog.s503 + bot.s503 == 0,
        format!("served shop {} blog {} bot {}; console: account 85 {} calls, account 90 {} calls; per Spark {} {} {}", shop.served, blog.served, bot.served, m85.calls, m90.calls, d17.0, d18.0, d20.0),
    );
    rep.check(
        "CPU, wall time, egress, KV operations and errors on the bill equal the measured ones",
        m85.cpu_ms == shop.cpu_us / 1000 + blog.cpu_us / 1000 && d17.1 == shop.cpu_us / 1000 && d18.1 == blog.cpu_us / 1000
            && m85.wall_ms == shop.wall_us / 1000 + blog.wall_us / 1000
            && m85.egress_bytes == shop.egress + blog.egress && m90.egress_bytes == bot.egress
            && (m85.kv_reads, m85.kv_writes) == (kv_r, kv_w)
            && d17.2 == shop.errors && shop.errors == 1 && d20.2 == bot.errors && bot.errors == 1 && m85.errors == 1,
        format!(
            "account 85: cpu {} ms of {} µs measured, wall {} ms, egress {} B (measured {}), kv {}r/{}w (made {kv_r}r/{kv_w}w), errors {} (CPU limit); account 90: errors {} (panic)",
            m85.cpu_ms, shop.cpu_us + blog.cpu_us, m85.wall_ms, m85.egress_bytes, shop.egress + blog.egress, m85.kv_reads, m85.kv_writes, m85.errors, m90.errors
        ),
    );
    let leases = m.count(LEASE);
    let total = shop.served + blog.served + bot.served;
    rep.check("the console is not asked per call: one lease request per Spark when it is first called", leases == 3, format!("{leases} lease requests for {total} calls of 3 Sparks"));

    // What travels: only the contract's fields, the account in the header, the token on every request.
    let item_keys = ["calls", "cpu_ms", "day", "egress_bytes", "errors", "kv_reads", "kv_writes", "spark_id", "user_id", "wall_ms"];
    let (shape_ok, hdr_ok, auth_ok, text) = m.with(|s| {
        let usage: Vec<_> = s.seen.iter().filter(|x| x.path == USAGE).collect();
        let shape = !usage.is_empty()
            && usage.iter().all(|x| {
                let o = x.body.as_object().unwrap();
                let mut top: Vec<&str> = o.keys().map(String::as_str).collect();
                top.sort();
                top == ["batch_id", "gateway", "items"]
                    && x.body["gateway"] == "gw-a"
                    && x.body["items"].as_array().is_some_and(|it| {
                        !it.is_empty()
                            && it.iter().all(|i| {
                                let mut k: Vec<&str> = i.as_object().unwrap().keys().map(String::as_str).collect();
                                k.sort();
                                k == item_keys
                            })
                    })
            });
        let text: String = usage.iter().map(|x| x.body.to_string()).collect();
        let hdr = s.seen.iter().filter(|x| x.path == LEASE).all(|x| matches!(x.account_header.as_deref(), Some("85") | Some("90")) && x.body["gateway"] == "gw-a" && x.body["pending_calls"].is_u64() && x.body["spark_id"].is_i64());
        (shape, hdr, s.seen.iter().all(|x| x.authorized) && s.unauthorized == 0, text)
    });
    rep.check(
        "a batch carries the contract's fields and nothing else about the customer (no names, URLs, bodies)",
        shape_ok && hdr_ok && auth_ok && !text.contains("shop") && !text.contains("blog") && !text.contains("spark.local") && !text.contains("echo-egress"),
        format!("batch = batch_id, gateway, items[{}]; lease = X-Uno-Account + spark_id, gateway, pending_calls", item_keys.join(", ")),
    );
}

// ------------------------------------------------------------------ 2. limit exhausted → top-up

fn limit(cw: &[u8], rep: &mut Report) {
    // Free with the real tariff, 10 calls left of the million.
    let m = mock();
    m.add_account(85, free());
    m.add_spark(17, 85);
    m.with(|s| s.ttl_s = 1);
    m.preload(85, 999_990, 0);
    let st = Stand::new(cw, &m, cfg("gw-a", None), &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    let first: Vec<u16> = (0..15).map(|_| hit(&st, "shop", &mut t).status).collect();
    let o = hit(&st, "shop", &mut t);
    let leases_before = m.count(LEASE);
    let t0 = Instant::now();
    let mut burst = 0;
    while t0.elapsed() < ms(100) {
        burst += 1;
        hit(&st, "shop", &mut t);
    }
    let burst_leases = m.count(LEASE) - leases_before;
    rep.check(
        "the limit is exact on one gateway: 10 calls left → 10 pass, the 11th gets 429 limit_exhausted",
        first[..10].iter().all(|s| *s == 200) && first[10..].iter().all(|s| *s == 429) && t.served == 10 && is_platform(&o, 429, "limit_exhausted") && t.s503 == 0,
        format!("{first:?}; body {}", String::from_utf8_lossy(&o.body)),
    );
    rep.check(
        "while exhausted the gateway answers from memory: a burst of 429 costs at most one console request per recheck",
        burst > 50 && burst_leases <= 2,
        format!("{burst} calls refused in 100 ms, {burst_leases} lease request(s) meanwhile"),
    );
    // The customer buys a boost: the next recheck sees it.
    m.with(|s| s.accounts.get_mut(&85).unwrap().boosts_left = 1);
    let t1 = Instant::now();
    let back = until(Duration::from_secs(3), || hit(&st, "shop", &mut t).status == 200);
    let waited = t1.elapsed();
    for _ in 0..50 {
        hit(&st, "shop", &mut t);
    }
    let settled = st.settle();
    let mo = m.month(85);
    rep.check(
        "top-up → working again: a boost bought in the console is picked up at the next recheck",
        back && settled && mo.boosts_spent == 1 && mo.extra_calls == 100_000 && t.served == 61 && mo.calls == 999_990 + 61 && !mo.exhausted,
        format!("back after {} ms; boosts spent {}, calls on the bill {} = 999 990 + {} served", waited.as_millis(), mo.boosts_spent, mo.calls, t.served),
    );

    // PAYG: nothing left, pay-as-you-go on, money on the balance → the console buys a block on the lease request.
    let m = mock();
    let mut a = free();
    a.payg_enabled = true;
    a.balance_cents = 45;
    m.add_account(85, a);
    m.add_spark(17, 85);
    m.with(|s| s.ttl_s = 1);
    m.preload(85, 1_000_000, 0);
    let st = Stand::new(cw, &m, cfg("gw-a", None), &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    let ok = hit(&st, "shop", &mut t).status;
    let (bal, payg) = m.with(|s| (s.accounts[&85].balance_cents, s.sparks[&17].payg_cents));
    // The block is used up (as if by other gateways); the balance cannot pay for another one.
    m.preload(85, 1_000_000, 0);
    let stopped = until(Duration::from_secs(3), || {
        // The lease in hand is still valid; it ends when the gateway next asks the console.
        (0..2000).any(|_| hit(&st, "shop", &mut t).status == 429)
    });
    rep.check(
        "ladder: pay-as-you-go block bought by the console ($0.30 from the balance) → calls go on; no money for the next block → 429",
        ok == 200 && bal == 15 && payg == 30 && stopped && m.with(|s| s.accounts[&85].balance_cents) == 15,
        format!("first call {ok}; balance 45 → {bal} cents, app PAYG {payg} cents; after the block is used up: 429 = {stopped}, balance untouched"),
    );

    // The CPU pool of a paid tariff: used up → the same 429; a CPU block bought → working again.
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    m.with(|s| s.ttl_s = 1);
    m.preload(85, 0, 20 * 3_600_000);
    let st = Stand::new(cw, &m, cfg("gw-a", None), &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    let o = hit(&st, "shop", &mut t);
    m.with(|s| {
        let a = s.accounts.get_mut(&85).unwrap();
        a.payg_enabled = true;
        a.balance_cents = 30;
    });
    let back = until(Duration::from_secs(3), || hit(&st, "shop", &mut t).status == 200);
    rep.check(
        "CPU pool used up (stop: cpu_pool) → the same 429 limit_exhausted; a CPU block bought → working again",
        is_platform(&o, 429, "limit_exhausted") && back && m.month(85).extra_cpu_ms == 15_000_000,
        format!("{} {}; back = {back}, CPU limit now {} ms", o.status, String::from_utf8_lossy(&o.body), 72_000_000 + m.month(85).extra_cpu_ms),
    );

    // The gateway's own estimate of the pool: 40 ms left by the console's count. The burn uses
    // it up; the gateway sends the usage at once and asks again instead of spending the lease.
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    m.preload(85, 0, 20 * 3_600_000 - 40);
    let mut c = cfg("gw-a", None);
    c.flush_every = Duration::from_secs(3600);
    let st = Stand::new(cw, &m, c, &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    let burn = call(&st.gw, "shop", json!([{"op": "burn", "n": 50_000_000_000u64}]));
    t.note(&burn);
    let stopped = until(Duration::from_secs(3), || hit(&st, "shop", &mut t).status == 429);
    let after = t.served - 1;
    rep.check(
        "CPU pool overrun is bounded: when the pool is used up by the gateway's estimate, usage goes out at once and the lease is re-asked",
        burn.status == 503 && stopped && after < 2000 && m.month(85).cpu_ms >= 20 * 3_600_000,
        format!("lease of 100 000 calls in hand; after the call that emptied the pool {after} more call(s) passed before 429 (no flush timer in this stand)"),
    );
}

// ------------------------------------------------------------------ 3. console states → HTTP

fn states(cw: &[u8], rep: &mut Report) {
    let m = mock();
    m.with(|s| s.ttl_s = 1);
    for (user, sparks) in [(85, vec![17, 18]), (86, vec![27]), (87, vec![37]), (88, vec![47])] {
        m.add_account(user, small());
        for s in sparks {
            m.add_spark(s, user);
        }
    }
    m.with(|s| {
        s.sparks.get_mut(&18).unwrap().disabled = true;
        s.accounts.get_mut(&86).unwrap().blocked = true;
        s.accounts.get_mut(&87).unwrap().flag = false;
    });
    let st = Stand::new(cw, &m, cfg("gw-a", None), &[("shop", 85, 17), ("off", 85, 18), ("blocked", 86, 27), ("noflag", 87, 37), ("late", 88, 47), ("ghost", 85, 999)], vec![]);
    let mut t = Tally::default();
    let ok = hit(&st, "shop", &mut t);
    let off = hit(&st, "off", &mut t);
    let blocked = hit(&st, "blocked", &mut t);
    let noflag = hit(&st, "noflag", &mut t);
    let ghost = hit(&st, "ghost", &mut t);
    rep.check(
        "disabled Spark, blocked account, flag off → 403 disabled (one answer, no details); the account's other Spark works",
        ok.status == 200 && is_platform(&off, 403, "disabled") && is_platform(&blocked, 403, "disabled") && is_platform(&noflag, 403, "disabled") && off.body == blocked.body && blocked.body == noflag.body,
        format!("shop {}, disabled {}, blocked {}, flag off {}: {}", ok.status, off.status, blocked.status, noflag.status, String::from_utf8_lossy(&off.body)),
    );
    rep.check(
        "a Spark the console does not know → 503 unavailable with Retry-After (a route error, not the customer's limit); the account goes on",
        is_platform(&ghost, 503, "unavailable") && ghost.headers.iter().any(|(k, v)| k == "Retry-After" && v.parse::<u32>().is_ok_and(|n| n >= 1)) && hit(&st, "shop", &mut t).status == 200,
        format!("{} {:?}", ghost.status, ghost.headers),
    );
    // A block that arrives while the gateway holds a lease is seen within the lease's ttl, and the
    // rest of the lease dies with it; unblocking is seen at the next recheck.
    let before = hit(&st, "late", &mut t).status;
    m.with(|s| s.accounts.get_mut(&88).unwrap().blocked = true);
    let t0 = Instant::now();
    let seen = until(Duration::from_secs(4), || hit(&st, "late", &mut t).status == 403);
    let took = t0.elapsed();
    let balance = st.link.peek(88).map(|p| p.0);
    m.with(|s| s.accounts.get_mut(&88).unwrap().blocked = false);
    let back = until(Duration::from_secs(3), || hit(&st, "late", &mut t).status == 200);
    rep.check(
        "an account blocked while a lease is in hand: 403 within ttl_s (1 s here), the lease is dropped; unblocked → working again",
        before == 200 && seen && took < ms(2500) && balance == Some(0) && back,
        format!("403 after {} ms, lease balance {balance:?}, back = {back}", took.as_millis()),
    );
    let settled = st.settle();
    let billed: u64 = [85, 86, 87, 88].iter().map(|u| m.month(*u).calls).sum();
    rep.check("refused calls are not on anybody's bill", settled && billed == t.served && m.month(86).calls == 0 && m.month(87).calls == 0, format!("served {}, billed {billed}", t.served));
}

// ------------------------------------------------------------------ 4. console down and back

fn outage(cw: &[u8], rep: &mut Report) {
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    let st = Stand::new(cw, &m, cfg("gw-a", Some(scratch("state"))), &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    for _ in 0..200 {
        hit(&st, "shop", &mut t);
    }
    // Down for 1.5 s: no connection for either endpoint. Traffic does not stop.
    m.fault_lease(Fault::Refuse, None);
    m.fault_usage(Fault::Refuse, None);
    let t0 = Instant::now();
    let before = t.served;
    while t0.elapsed() < ms(1500) {
        hit(&st, "shop", &mut t);
    }
    let during = t.served - before;
    let failures = st.link.stats().usage_failures.load(Ordering::Relaxed);
    let behind = m.month(85).calls;
    m.clear_faults();
    for _ in 0..100 {
        hit(&st, "shop", &mut t);
    }
    let settled = st.settle();
    let mo = m.month(85);
    rep.check(
        "console down for 1.5 s and back: no client saw an error, and the bill has every call exactly once",
        settled && t.s503 + t.s429 + t.s403 == 0 && t.other.is_empty() && failures >= 2 && behind < t.served && mo.calls == t.served && mo.cpu_ms == t.cpu_us / 1000 && mo.egress_bytes == t.egress,
        format!("{during} calls served during the outage, {failures} failed batch deliveries; console had {behind} calls when it came back, {} after catching up = {} served", mo.calls, t.served),
    );

    // The worst case for double counting: the console applies a batch and the answer is lost.
    let dup0 = m.with(|s| s.duplicates);
    m.fault_usage(Fault::ApplyThenDrop, None);
    let t0 = Instant::now();
    while t0.elapsed() < ms(600) {
        hit(&st, "shop", &mut t);
    }
    let applied_unseen = m.month(85).calls;
    let pending = st.link.peek(85).map(|p| p.1).unwrap_or(0);
    m.clear_faults();
    for _ in 0..50 {
        hit(&st, "shop", &mut t);
    }
    let settled = st.settle();
    let mo = m.month(85);
    let dups = m.with(|s| s.duplicates) - dup0;
    let resent = m.with(|s| {
        let mut ids: Vec<&str> = s.seen.iter().filter(|x| x.path == USAGE).filter_map(|x| x.body["batch_id"].as_str()).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        n - ids.len()
    });
    rep.check(
        "the console applied a batch but its answer was lost: the same batch_id is resent, the console says duplicate, nothing is counted twice",
        settled && dups >= 1 && resent >= 1 && mo.calls == t.served && mo.cpu_ms == t.cpu_us / 1000 && pending > 0,
        format!("{resent} resend(s) with an unchanged batch_id, {dups} answered duplicate; console {} calls = {} served (it had {applied_unseen} while the gateway still held {pending} as unconfirmed)", mo.calls, t.served),
    );

    // Slow and garbled answers to usage: the gateway neither hangs nor believes them.
    let mut note = Vec::new();
    let mut all = true;
    for (name, fault) in [
        ("hangs 2 s", Fault::Hang(ms(2000))),
        ("HTTP 500 page", Fault::Reply(500, "<html>Internal Server Error</html>".into())),
        ("200 with HTML after applying", Fault::ApplyThenReply("<html>ok</html>".into())),
        ("200 with a JSON array", Fault::Reply(200, "[]".into())),
        ("200 with half a JSON", Fault::ApplyThenReply("{\"ok\": tr".into())),
        ("redirect", Fault::Redirect(format!("{}/elsewhere", m.url()))),
    ] {
        for _ in 0..20 {
            hit(&st, "shop", &mut t);
        }
        m.fault_usage(fault, None);
        let t0 = Instant::now();
        let r = st.link.flush_now();
        let took = t0.elapsed();
        m.clear_faults();
        let ok = r == Flush::Pending && took < ms(1500) && st.settle() && m.month(85).calls == t.served;
        all &= ok;
        note.push(format!("{name}: {} in {} ms", if ok { "kept, resent, exact" } else { "WRONG" }, took.as_millis()));
    }
    let strays = m.with(|s| s.strays.len());
    rep.check(
        "usage answers that hang or are garbage: the batch is kept and resent, never dropped, never doubled; redirects are not followed",
        all && strays == 0 && m.month(85).calls == t.served,
        note.join("; "),
    );
}

// ------------------------------------------------------------------ 5. long outage: bounded

fn long_outage(cw: &[u8], rep: &mut Report) {
    let m = mock();
    let mut a = small();
    a.tariff_calls = Some(1000); // lease = min(remaining, 10 % = 100)
    m.add_account(85, a);
    m.add_spark(17, 85);
    let st = Stand::new(cw, &m, cfg("gw-a", None), &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    for _ in 0..50 {
        hit(&st, "shop", &mut t);
    }
    m.fault_lease(Fault::Refuse, None);
    m.fault_usage(Fault::Refuse, None);
    let mut seq = Vec::new();
    for _ in 0..400 {
        seq.push(hit(&st, "shop", &mut t).status);
    }
    let served_out = seq.iter().filter(|s| **s == 200).count();
    let o = hit(&st, "shop", &mut t);
    let credits = st.link.lease_stats().credits.load(Ordering::Relaxed);
    let down_requests = m.count(LEASE);
    rep.check(
        "console gone for long: the rest of the lease, then exactly one lease on credit, then 503 unavailable (not 429, not free work)",
        served_out == 150 && seq[..150].iter().all(|s| *s == 200) && seq[150..].iter().all(|s| *s == 503) && credits == 1 && is_platform(&o, 503, "unavailable") && o.headers.iter().any(|(k, _)| k == "Retry-After") && t.s429 == 0,
        format!("lease 100: 50 used before, {served_out} served without the console (50 left + 100 on credit), then 503; {down_requests} lease requests in total (backoff)"),
    );
    m.clear_faults();
    let back = until(Duration::from_secs(3), || hit(&st, "shop", &mut t).status == 200);
    // The lease that brought the account back: by then the console knew of every call served
    // without it — on the bill already (usage goes first) or named in pending_calls.
    let (known, pending) = m.with(|s| s.seen.iter().rev().find(|x| x.path == LEASE && x.status == 200).map(|x| (x.known_calls.unwrap_or(0), x.body["pending_calls"].as_u64().unwrap_or(0))).unwrap_or((0, 0)));
    let settled = st.settle();
    rep.check(
        "console back: before it grants the next lease the console knows of every call served without it, and all of them are on the bill",
        back && settled && known + pending >= 200 && m.month(85).calls == t.served,
        format!("at the next grant: {known} calls on the bill + {pending} pending (200 had been served); bill {} = served {}", m.month(85).calls, t.served),
    );

    // A partial failure: leases are granted, usage batches are not accepted. Without a bound the
    // gateway would pile up unbilled calls for as long as that lasts.
    let m = mock();
    let mut a = small();
    a.tariff_calls = Some(1000); // lease = 100
    m.add_account(85, a);
    m.add_spark(17, 85);
    let st = Stand::new(cw, &m, cfg("gw-a", None), &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    m.fault_usage(Fault::Reply(500, "<html>500</html>".into()), None);
    let leases0 = m.count(LEASE);
    let seq: Vec<u16> = (0..600).map(|_| hit(&st, "shop", &mut t).status).collect();
    let served_blind = t.served;
    let leases = m.count(LEASE) - leases0;
    let unreported = st.link.peek(85).map(|p| p.0 + p.1).unwrap_or(0);
    m.clear_faults();
    let back = until(Duration::from_secs(4), || hit(&st, "shop", &mut t).status == 200);
    let settled = st.settle();
    rep.check(
        "leases granted but usage not accepted: unbilled calls stop at one lease (two with the credit), then 503 — and nothing is lost when usage flows again",
        (100..=200).contains(&served_blind) && seq.iter().all(|s| *s == 200 || *s == 503) && seq.last() == Some(&503) && unreported <= 200 && leases <= 40 && m.month(85).calls == t.served && back && settled && t.s429 == 0,
        format!("lease 100: {served_blind} calls served while no batch was accepted, then 503 ({leases} lease requests for 600 calls); after recovery bill {} = served {}", m.month(85).calls, t.served),
    );

    // The time bound: past ttl_s + grace even an unspent lease is not served.
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    m.with(|s| s.ttl_s = 1);
    let mut c = cfg("gw-a", None);
    c.outage_grace = ms(300);
    let st = Stand::new(cw, &m, c, &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    let first = hit(&st, "shop", &mut t).status;
    let balance = st.link.peek(85).map(|p| p.0).unwrap_or(0);
    m.fault_lease(Fault::Refuse, None);
    let t0 = Instant::now();
    let mut ok_until = Duration::ZERO;
    let cut = until(Duration::from_secs(4), || {
        let s = hit(&st, "shop", &mut t).status;
        if s == 200 {
            ok_until = t0.elapsed();
        }
        s == 503
    });
    rep.check(
        "the time bound: with 99 999 calls of the lease unspent, service without the console ends at ttl_s + grace (1 s + 0.3 s here; 60 s + 10 min by default)",
        first == 200 && balance > 90_000 && cut && ok_until >= ms(900) && ok_until < ms(1800) && t.s429 == 0,
        format!("served for {} ms after the console went away, then 503", ok_until.as_millis()),
    );
}

// ------------------------------------------------------------------ 6. restart in the middle of a batch

fn restart(cw: &[u8], rep: &mut Report) {
    // In-process, deterministic: the process "dies" (nothing more is written or sent) at chosen points.
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    let dir = scratch("state");
    let mut served = 0u64;
    let mut cpu_us = 0u64;
    {
        let mut c = cfg("gw-a", Some(dir.clone()));
        c.flush_every = Duration::from_secs(3600); // batches only when the test says so
        let st = Stand::new(cw, &m, c, &[("shop", 85, 17)], vec![]);
        let mut t = Tally::default();
        for _ in 0..100 {
            hit(&st, "shop", &mut t);
        }
        // The batch of 100 is sealed, written, sent and applied by the console; the answer is lost.
        m.fault_usage(Fault::ApplyThenDrop, None);
        let r = st.link.flush_now();
        for _ in 0..30 {
            hit(&st, "shop", &mut t);
        }
        // The accumulator's checkpoint (every 20 ms here) puts the 30 on disk.
        let checkpointed = until(Duration::from_secs(2), || st.link.persisted());
        st.link.abort();
        served += t.served;
        cpu_us += t.cpu_us;
        rep.check("restart, step 1: a batch is in flight (applied by the console, unanswered) and 30 newer calls are checkpointed when the gateway is killed", r == Flush::Pending && checkpointed && m.month(85).calls == 100, format!("console has {} of {} calls", m.month(85).calls, t.served));
    }
    m.clear_faults();
    let batch_ids = |m: &MockConsole| m.with(|s| s.seen.iter().filter(|x| x.path == USAGE).filter_map(|x| x.body["batch_id"].as_str().map(String::from)).collect::<Vec<_>>());
    let first_id = batch_ids(&m).first().cloned().unwrap_or_default();
    {
        let st = Stand::new(cw, &m, cfg("gw-a", Some(dir.clone())), &[("shop", 85, 17)], vec![]);
        let pending = st.link.peek(85).map(|p| p.1);
        let mut t = Tally::default();
        for _ in 0..20 {
            hit(&st, "shop", &mut t);
        }
        let settled = st.settle();
        served += t.served;
        cpu_us += t.cpu_us;
        let ids = batch_ids(&m);
        let mo = m.month(85);
        rep.check(
            "restart, step 2: the new process resends the same batch_id (duplicate, not counted again) and delivers the checkpointed calls: the bill is exact",
            settled && pending == Some(130) && ids.iter().filter(|i| **i == first_id).count() >= 2 && m.with(|s| s.duplicates) >= 1 && mo.calls == served && served == 150 && mo.cpu_ms == cpu_us / 1000,
            format!("after restart {pending:?} calls known as unconfirmed; batch {first_id} sent {} times, applied once; bill {} = served {served}; cpu {} ms = floor({cpu_us} µs)", ids.iter().filter(|i| **i == first_id).count(), mo.calls, mo.cpu_ms),
        );
        st.link.shutdown();
    }
    // A second process on a live state folder is refused: two writers would corrupt the spool.
    {
        let st = Stand::new(cw, &m, cfg("gw-a", Some(dir.clone())), &[("shop", 85, 17)], vec![]);
        let second = ConsoleLink::start(cfg("gw-b", Some(dir.clone())), http(&m, TOKEN), Arc::new(DevDirectory::default()));
        rep.check("a second gateway process on the same state folder does not start", second.as_ref().err().is_some_and(|e| e.contains("in use")), second.err().unwrap_or_default());
        drop(st);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same with a real process and a real SIGKILL at an arbitrary moment.
fn kill9(cw_path: &Path, rep: &mut Report) {
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    let dir = scratch("state-kill");
    let exe = std::env::current_exe().expect("current exe");
    let worker = |calls: u32| {
        Command::new(&exe)
            .args(["--cell", "local", "console-worker"])
            .arg(cw_path)
            .arg(calls.to_string())
            .env("SPARK_CONSOLE_URL", m.url())
            .env("SPARK_SERVICE_TOKEN", TOKEN)
            .env("SPARK_GW_ID", "gw-kill")
            .env("SPARK_GW_STATE_DIR", &dir)
            .env("SPARK_GW_SPARK_IDS", "shop=17")
            .env("SPARK_GW_FLUSH_MS", "40")
            .env("SPARK_GW_CHECKPOINT_MS", "10")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn worker")
    };
    const KILL_AT: u64 = 1500;
    let mut child = worker(1_000_000);
    let out = BufReader::new(child.stdout.take().expect("stdout"));
    let t0 = Instant::now();
    let (mut done, mut bad) = (0u64, 0u64);
    let mut killed_at = Duration::ZERO;
    for line in out.lines().map_while(Result::ok) {
        if line.starts_with("done ") {
            done += 1;
        } else if line.starts_with("fail ") {
            bad += 1;
        }
        // From the 500th call on, the console applies batches without answering.
        if done == 500 {
            m.fault_usage(Fault::ApplyThenDrop, None);
        }
        if done == KILL_AT && killed_at.is_zero() {
            killed_at = t0.elapsed();
            let _ = child.kill(); // SIGKILL
        }
    }
    let _ = child.wait();
    let rate = done as f64 / killed_at.as_secs_f64().max(0.001);
    let at_kill = m.month(85).calls;
    m.clear_faults();
    // The next process: reads the spool, delivers, stops in an orderly way.
    let mut child2 = worker(0);
    let mut drained = String::new();
    for line in BufReader::new(child2.stdout.take().expect("stdout")).lines().map_while(Result::ok) {
        if line.starts_with("drained ") {
            drained = line;
        }
    }
    let code = child2.wait().ok().and_then(|s| s.code());
    let mo = m.month(85);
    let dups = m.with(|s| s.duplicates);
    // A checkpoint every 10 ms: what a kill may lose is the calls of the last interval (plus the
    // time one write takes). Allow five intervals of this run's own rate.
    let allowed = (rate * 0.050).ceil() as u64 + 2;
    let lost = done.saturating_sub(mo.calls);
    rep.check(
        "kill -9 of a real gateway process mid-flight, then a restart: nothing is counted twice, and the loss is bounded by the checkpoint interval",
        done >= KILL_AT && bad == 0 && drained == "drained Clean" && code == Some(0) && mo.calls <= done + 1 && lost <= allowed && dups >= 1,
        format!(
            "{done} calls answered before SIGKILL ({:.0} calls/s); console had {at_kill} then, {} after the restart: lost {lost} (bound {allowed} = 50 ms of traffic; the checkpoint is every 10 ms), doubled 0; {dups} batch(es) resent with the same id were answered duplicate",
            rate, mo.calls
        ),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `spark-gw console-worker <cwasm> <calls>`: a gateway wired from the environment like a real one.
/// Prints `done <i>` after every answered call; at the end stops in an orderly way.
pub fn worker(cw: &[u8], calls: u64) -> bool {
    let link = match spark_gw::console::link_from_env() {
        Ok(l) => l,
        Err(e) => {
            println!("error {e}");
            return false;
        }
    };
    let tmp = scratch("worker");
    let mut gw = dev_signed(Gateway::new(services(vec![], tmp.clone())));
    if let Err(e) = gw.attach_console(link.clone()).and_then(|_| gw.deploy(spark("shop", 85, Plan::Free), cw, Bundle::empty())) {
        println!("error {e}");
        return false;
    }
    for i in 1..=calls {
        let o = call(&gw, "shop", json!([]));
        if o.status == 200 {
            println!("done {i}");
        } else {
            println!("fail {i} {}", o.status);
        }
    }
    // Whatever the previous process left is delivered here too.
    let mut r = link.flush_now();
    let t0 = Instant::now();
    while r != Flush::Clean && t0.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(ms(50));
        r = link.flush_now();
    }
    let r = if r == Flush::Clean { link.shutdown() } else { r };
    println!("drained {r:?}");
    let _ = std::fs::remove_dir_all(tmp);
    r == Flush::Clean
}

// ------------------------------------------------------------------ 7. two gateways, one app

fn two_gateways(cw: &[u8], rep: &mut Report) {
    // The worst case made deterministic: exactly one lease is left, both gateways take it.
    let m = mock();
    let mut a = small();
    a.tariff_calls = Some(2000); // lease = 200
    m.add_account(85, a);
    m.add_spark(17, 85);
    m.with(|s| s.ttl_s = 1);
    m.preload(85, 1800, 0);
    let mk = |id: &str| {
        let mut c = cfg(id, None);
        c.flush_every = Duration::from_secs(3600); // neither reports until both hold their lease
        Stand::new(cw, &m, c, &[("shop", 85, 17)], vec![])
    };
    let (g1, g2) = (mk("gw-1"), mk("gw-2"));
    let (mut t1, mut t2) = (Tally::default(), Tally::default());
    hit(&g1, "shop", &mut t1);
    hit(&g2, "shop", &mut t2);
    let mut exhausted = [false, false];
    for _ in 0..40 {
        for _ in 0..25 {
            exhausted[0] = hit(&g1, "shop", &mut t1).status == 429;
            exhausted[1] = hit(&g2, "shop", &mut t2).status == 429;
        }
        g1.link.flush_now();
        g2.link.flush_now();
        if exhausted == [true, true] {
            break;
        }
    }
    let settled = g1.settle() && g2.settle();
    let served = t1.served + t2.served;
    let over = (1800 + served).saturating_sub(2000);
    rep.check(
        "two gateways on one app, one lease left: the overrun is one lease per extra gateway, no more — and all of it is on the bill",
        settled && exhausted == [true, true] && over <= 200 && served >= 200 && m.month(85).calls == 1800 + served && t1.s503 + t2.s503 == 0,
        format!("limit 2000, 1800 used, lease 200: gateway 1 served {}, gateway 2 served {}; overrun {over} (bound 200); bill {}", t1.served, t2.served, m.month(85).calls),
    );

    // The ordinary case: both under load in parallel, reporting every 100 ms.
    let m = mock();
    let mut a = small();
    a.tariff_calls = Some(5000); // lease = 500
    m.add_account(85, a);
    m.add_spark(17, 85);
    m.with(|s| s.ttl_s = 1);
    let g: Vec<Stand> = ["gw-1", "gw-2"].iter().map(|id| Stand::new(cw, &m, cfg(id, None), &[("shop", 85, 17)], vec![])).collect();
    let tallies: Vec<Tally> = std::thread::scope(|sc| {
        let hs: Vec<_> = g
            .iter()
            .flat_map(|st| (0..2).map(move |_| st))
            .map(|st| {
                sc.spawn(move || {
                    let mut t = Tally::default();
                    let mut refused_in_a_row = 0;
                    let t0 = Instant::now();
                    while refused_in_a_row < 300 && t0.elapsed() < Duration::from_secs(60) {
                        if hit(st, "shop", &mut t).status == 429 {
                            refused_in_a_row += 1;
                            std::thread::sleep(ms(1));
                        } else {
                            refused_in_a_row = 0;
                        }
                    }
                    t
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let settled = g.iter().all(|st| st.settle());
    let served: u64 = tallies.iter().map(|t| t.served).sum();
    let s503: u64 = tallies.iter().map(|t| t.s503).sum();
    let over = served.saturating_sub(5000);
    rep.check(
        "two gateways under parallel load up to the limit: served ≥ limit, overrun ≤ one lease, bill = served",
        settled && served >= 5000 && over <= 500 && m.month(85).calls == served && s503 == 0,
        format!(
            "limit 5000, lease 500, 4 threads on 2 gateways: served {served} (overrun {over}), bill {}, {} lease requests, {s503} answers 503{}",
            m.month(85).calls,
            m.count(LEASE),
            if s503 > 0 { format!(" ({})", g.iter().map(|st| st.link.lease_stats().unavailable_by_cause()).collect::<Vec<_>>().join("; ")) } else { String::new() }
        ),
    );
}

// ------------------------------------------------------------------ 8. calls shorter than 1 ms

fn sub_ms(cw: &[u8], rep: &mut Report) {
    let m = mock();
    m.add_account(85, small());
    m.add_spark(17, 85);
    let mut c = cfg("gw-a", Some(scratch("state")));
    c.flush_every = Duration::from_secs(3600);
    let st = Stand::new(cw, &m, c, &[("shop", 85, 17)], vec![]);
    let mut t = Tally::default();
    let mut per_call = Vec::new();
    let (mut naive_batch, mut batch_us, mut naive_call) = (0u64, 0u64, 0u64);
    let mut flushed = true;
    for i in 0..3000 {
        let o = hit(&st, "shop", &mut t);
        let us = o.usage.as_ref().map(|u| u.cpu_us).unwrap_or(0);
        per_call.push(us);
        naive_call += us / 1000;
        batch_us += us;
        if i % 25 == 24 {
            naive_batch += batch_us / 1000;
            batch_us = 0;
            flushed &= st.link.flush_now() == Flush::Clean;
        }
    }
    let mo = m.month(85);
    per_call.sort();
    let median = per_call[per_call.len() / 2];
    let short = per_call.iter().filter(|u| **u < 1000).count();
    let batches = m.with(|s| s.applied_batches);
    rep.check(
        "calls shorter than 1 ms: the sum of cpu_ms over all batches is floor(total µs / 1000) — the fractions are carried, not dropped",
        flushed && t.served == 3000 && mo.calls == 3000 && mo.cpu_ms == t.cpu_us / 1000 && mo.wall_ms == t.wall_us / 1000 && short >= 2700 && batches == 120 && mo.cpu_ms > naive_call,
        format!(
            "3000 calls, median {median} µs CPU, {short} under 1 ms, 120 batches: measured {} µs → billed {} ms (rounding each call down would bill {naive_call} ms, each batch {naive_batch} ms)",
            t.cpu_us, mo.cpu_ms
        ),
    );
}

// ------------------------------------------------------------------ 9. garbage and timeouts on the lease

fn garbage(cw: &[u8], rep: &mut Report) {
    let m = mock();
    let good_limits = spark_gw::console::mock::limits_json("small");
    let mut no_mem = good_limits.clone();
    no_mem.as_object_mut().unwrap().remove("mem_mb");
    let mut absurd = good_limits.clone();
    absurd["mem_mb"] = json!(1_000_000_000u64);
    let grant = |extra: Value| {
        let mut v = json!({"state": "ok", "grant_calls": 100, "stop": null, "payg_closed": false, "calls_used": 0, "calls_limit": 10000000, "cpu_used_ms": 0, "cpu_limit_ms": 0, "plan_level": "small", "ttl_s": 60});
        for (k, x) in extra.as_object().unwrap() {
            v[k.as_str()] = x.clone();
        }
        v.to_string()
    };
    let cases: Vec<(&str, Fault)> = vec![
        ("not JSON", Fault::Reply(200, "<html>It works!</html>".into())),
        ("empty body", Fault::Reply(200, String::new())),
        ("{}", Fault::Reply(200, "{}".into())),
        ("half a JSON", Fault::Reply(200, "{\"state\":\"ok\",\"grant_ca".into())),
        ("a grant without limits", Fault::Reply(200, grant(json!({})))),
        ("limits without mem_mb", Fault::Reply(200, grant(json!({"limits": no_mem})))),
        ("limits with mem_mb = 10^9", Fault::Reply(200, grant(json!({"limits": absurd})))),
        ("a negative grant", Fault::Reply(200, grant(json!({"limits": good_limits, "grant_calls": -5})))),
        ("a grant of 10^12 calls", Fault::Reply(200, grant(json!({"limits": good_limits, "grant_calls": 1_000_000_000_000u64})))),
        ("a grant as text", Fault::Reply(200, grant(json!({"limits": good_limits, "grant_calls": "many"})))),
        ("an unknown state with no grant", Fault::Reply(200, grant(json!({"limits": good_limits, "grant_calls": 0, "state": "pending"})))),
        ("1 MiB of letters", Fault::Reply(200, "A".repeat(1 << 20))),
        ("HTTP 500 page", Fault::Reply(500, "<html>500</html>".into())),
        ("HTTP 401", Fault::Reply(401, "{\"error\":\"UNAUTHORIZED\"}".into())),
        ("redirect", Fault::Redirect(format!("{}/steal-the-token", m.url()))),
        ("no answer for 2 s", Fault::Hang(ms(2000))),
        ("connection closed", Fault::Refuse),
    ];
    // One account per case: each first call has to ask the console and gets the garbage.
    let names: Vec<String> = (0..cases.len()).map(|i| format!("app{i}")).collect();
    let mut sparks = Vec::new();
    for (i, name) in names.iter().enumerate() {
        m.add_account(100 + i as i32, small());
        m.add_spark(200 + i as i64, 100 + i as i32);
        sparks.push((name.as_str(), 100 + i as u64, 200 + i as i64));
    }
    let st = Stand::new(cw, &m, cfg("gw-a", None), &sparks, vec![]);
    let mut t = Tally::default();
    let mut all = true;
    let mut slowest = Duration::ZERO;
    let mut notes = Vec::new();
    for (i, (what, fault)) in cases.iter().enumerate() {
        m.fault_lease(fault.clone(), None);
        // Every call while the console talks garbage must be a quick 503; wait until one of them
        // has really reached the console (the gateway pauses between attempts).
        let mut reached = false;
        let mut ok = true;
        let t0 = Instant::now();
        while !reached && t0.elapsed() < Duration::from_secs(4) {
            let before = m.count(LEASE);
            let c0 = Instant::now();
            let o = hit(&st, &names[i], &mut t);
            let took = c0.elapsed();
            slowest = slowest.max(took);
            ok &= is_platform(&o, 503, "unavailable") && took < ms(1200);
            reached = m.count(LEASE) > before;
            if !reached {
                std::thread::sleep(ms(20));
            }
        }
        m.clear_faults();
        let back = until(Duration::from_secs(4), || hit(&st, &names[i], &mut t).status == 200);
        if !(ok && reached && back) {
            notes.push(format!("{what}: 503 quickly = {ok}, reached the console = {reached}, recovered = {back}"));
        }
        all &= ok && reached && back;
    }
    let strays = m.with(|s| s.strays.clone());
    let settled = st.settle();
    let billed: u64 = (0..cases.len()).map(|i| m.month(100 + i as i32).calls).sum();
    rep.check(
        "garbage and timeouts on the lease: 17 kinds of wrong answer → 503 unavailable at once, no panic, no hang, no grant; recovery when the console is sane again",
        all && strays.is_empty() && settled && billed == t.served && t.s429 + t.s403 == 0,
        if notes.is_empty() {
            format!("{}: all refused, slowest answer to a client {} ms (lease timeout 400 ms); redirect not followed; bill {billed} = served {}", cases.iter().map(|c| c.0).collect::<Vec<_>>().join(", "), slowest.as_millis(), t.served)
        } else {
            notes.join("; ")
        },
    );

    // A contradiction is resolved towards refusing: "exhausted" with a grant is exhausted.
    m.add_account(300, small());
    m.add_spark(301, 300);
    let st2 = Stand::new(cw, &m, cfg("gw-b", None), &[("odd", 300, 301)], vec![]);
    m.fault_lease(Fault::Reply(200, grant(json!({"limits": spark_gw::console::mock::limits_json("small"), "state": "exhausted", "grant_calls": 500}))), None);
    let o = call(&st2.gw, "odd", json!([]));
    m.clear_faults();
    rep.check("a contradictory answer (exhausted with a grant) is a refusal", is_platform(&o, 429, "limit_exhausted"), format!("{}", o.status));

    // A wrong token: the console refuses the gateway itself; nothing is served, nothing is billed.
    let m2 = mock();
    m2.add_account(85, small());
    m2.add_spark(17, 85);
    let tmp = scratch("storage");
    let mut gw = dev_signed(Gateway::new(services(vec![], tmp.clone())));
    let link = ConsoleLink::start(cfg("gw-x", None), http(&m2, "a-wrong-token-a-wrong-token-a-wrong-token"), Arc::new(DevDirectory::new([("shop".to_string(), 17)]))).expect("link");
    gw.attach_console(link).expect("attach");
    gw.deploy(spark("shop", 85, Plan::Free), cw, Bundle::empty()).expect("deploy");
    let o = call(&gw, "shop", json!([]));
    rep.check(
        "a gateway with a wrong service token serves nothing (503), and the console is not told the right one by any path",
        is_platform(&o, 503, "unavailable") && m2.with(|s| s.unauthorized) >= 1 && m2.month(85).calls == 0,
        format!("{}; console counted {} unauthorized request(s)", o.status, m2.with(|s| s.unauthorized)),
    );
    let _ = std::fs::remove_dir_all(tmp);
}

// ------------------------------------------------------------------ 10. a line the console refuses

fn bad_batch(cw: &[u8], rep: &mut Report) {
    let m = mock();
    m.add_account(85, small());
    m.add_account(90, free());
    m.add_spark(17, 85);
    m.add_spark(19, 85);
    m.add_spark(20, 90);
    let dir = scratch("state");
    let mut c = cfg("gw-a", Some(dir.clone()));
    c.flush_every = Duration::from_secs(3600);
    let st = Stand::new(cw, &m, c.clone(), &[("shop", 85, 17), ("gone", 85, 19), ("bot", 90, 20)], vec![]);
    let (mut shop, mut gone, mut bot) = (Tally::default(), Tally::default(), Tally::default());
    for _ in 0..20 {
        hit(&st, "shop", &mut shop);
    }
    for _ in 0..5 {
        hit(&st, "gone", &mut gone);
    }
    for _ in 0..10 {
        hit(&st, "bot", &mut bot);
    }
    // The Spark is deleted in the console before its usage arrives.
    m.with(|s| s.sparks.remove(&19));
    let settled = st.settle();
    let q = st.link.quarantined();
    let stats = st.link.stats();
    rep.check(
        "422 SPARK_BAD_BATCH: one foreign line does not hold back the other customers — the batch is resent line by line, the refused line is quarantined, not dropped and not retried forever",
        settled && m.month(85).calls == 20 && m.month(90).calls == 10 && q.len() == 1 && q[0].items.len() == 1 && q[0].items[0].spark_id == 19 && q[0].items[0].calls == 5
            && stats.batches_split.load(Ordering::Relaxed) == 1 && stats.batches_quarantined.load(Ordering::Relaxed) == 1 && m.with(|s| s.bad_batches) == 2,
        format!("bill: account 85 {} calls, account 90 {}; quarantined: spark {} with {} calls; the console said 422 {} times", m.month(85).calls, m.month(90).calls, q.first().map(|b| b.items[0].spark_id).unwrap_or(0), q.first().map(|b| b.items[0].calls).unwrap_or(0), m.with(|s| s.bad_batches)),
    );
    st.link.shutdown();
    drop(st);
    let usage_before = m.count(USAGE);
    let st = Stand::new(cw, &m, c, &[("shop", 85, 17), ("bot", 90, 20)], vec![]);
    let settled = st.settle();
    rep.check(
        "the quarantined line survives a restart in the spool file and is not sent again",
        settled && st.link.quarantined().len() == 1 && m.count(USAGE) == usage_before && m.month(85).calls == 20,
        format!("{} quarantined batch after restart, {} new usage requests", st.link.quarantined().len(), m.count(USAGE) - usage_before),
    );
    st.link.shutdown();
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ 11. addressing and the token

fn addressing(cw: &[u8], rep: &mut Report) {
    let m = mock();
    let tmp = scratch("storage");
    let mut gw = dev_signed(Gateway::new(services(vec![], tmp.clone())));
    let link = ConsoleLink::start(cfg("gw-a", None), http(&m, TOKEN), Arc::new(DevDirectory::parse("shop=17,neg=18").unwrap())).expect("link");
    gw.attach_console(link).expect("attach");
    let wide = gw.deploy(spark("shop", (1u64 << 32) + 85, Plan::Free), cw, Bundle::empty());
    let zero = gw.deploy(spark("shop", 0, Plan::Free), cw, Bundle::empty());
    let unknown = gw.deploy(spark("nobody", 85, Plan::Free), cw, Bundle::empty());
    let fine = gw.deploy(spark("shop", 85, Plan::Free), cw, Bundle::empty());
    // A gateway that already has Sparks cannot be given a console that does not know them.
    let mut gw2 = dev_signed(Gateway::new(services(vec![], tmp.clone())));
    gw2.deploy(spark("legacy", 85, Plan::Free), cw, Bundle::empty()).expect("deploy");
    let link2 = ConsoleLink::start(cfg("gw-b", None), http(&m, TOKEN), Arc::new(DevDirectory::default())).expect("link");
    let late = gw2.attach_console(link2);
    rep.check(
        "addressing: an account that does not fit users.id (int32) or a Spark without a console spark_id is a deploy error, never a truncated id",
        wide.as_ref().err().is_some_and(|e| e.contains("4294967381") && e.contains("not a console user id"))
            && zero.is_err()
            && unknown.as_ref().err().is_some_and(|e| e.contains("no console spark_id"))
            && fine.is_ok()
            && late.as_ref().err().is_some_and(|e| e.contains("legacy")),
        format!("account 2^32+85 (would truncate to 85): {}; no spark_id: {}", wide.err().unwrap_or_default(), unknown.err().unwrap_or_default()),
    );
    let client = http(&m, TOKEN);
    let printed = format!("{client:?} {:?}", ServiceToken::new(TOKEN));
    rep.check(
        "the service token: not printable, at least 32 characters, sent only over https or to loopback",
        !printed.contains(TOKEN) && !printed.contains(&TOKEN[..16]) && ServiceToken::new("short-token").is_err() && check_base_url("http://console.example.com").is_err() && check_base_url("https://console.example.com").is_ok() && check_base_url(&m.url()).is_ok(),
        printed,
    );
    let _ = std::fs::remove_dir_all(tmp);
}

pub fn run(cw_path: &Path) -> bool {
    let cw = std::fs::read(cw_path).expect("read cwasm");
    let cw = &cw[..];
    let mut rep = Report { rows: Vec::new() };
    normal(cw, &mut rep);
    limit(cw, &mut rep);
    states(cw, &mut rep);
    outage(cw, &mut rep);
    long_outage(cw, &mut rep);
    restart(cw, &mut rep);
    kill9(cw_path, &mut rep);
    two_gateways(cw, &mut rep);
    sub_ms(cw, &mut rep);
    garbage(cw, &mut rep);
    bad_batch(cw, &mut rep);
    addressing(cw, &mut rep);

    // Every stand is gone by now: leave nothing of this run behind in the temp folder (the state
    // folders outlive their stands on purpose — the restart checks reopen them).
    let mine = format!("spark-s2-{}-", std::process::id());
    if let Ok(dir) = std::fs::read_dir(std::env::temp_dir()) {
        for e in dir.flatten() {
            if e.file_name().to_string_lossy().starts_with(&mine) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }

    let mut all = true;
    println!("\n| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        all &= ok;
        let d: String = d.chars().take(420).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/").replace('\n', " "));
    }
    all
}

/// The node's own HTTPS entry billed through the console (docs/EDGE_CELLS.md, limits), on a
/// gateway linked to a real node (`edgecheck`): what the node serves of an account comes out of
/// the account's lease as a batch, goes to the console in the usage batches, the rest back to
/// the lease; an account with three calls left gets three at the entry and then 429. The oracle
/// is the suite's: the calls the client saw answered against what the console has, equal.
/// `apps`: what is deployed already (name, account), console ids are given to them here.
pub(super) fn edge_console_checks(gw: &mut Gateway, rep: &mut Report, apps: &[(&str, u64)], client: &str, addr: &str, code: &[u8]) {
    let many = |app: &str, n: u32| -> std::collections::HashMap<String, u64> {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(format!("{client} {addr} many {app} {n} 1"));
        // the node serves the ACME CA's certificate now if that check ran
        if let Some(root) = std::env::var_os("SPARK_ACME_ROOT").filter(|r| !r.is_empty()) {
            cmd.env("CELLCHECK_CA", root);
        }
        let out = cmd.output();
        let line = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        let j: Value = serde_json::from_str(line.trim()).unwrap_or_default();
        j["codes"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0))).collect()).unwrap_or_default()
    };
    let n = |c: &std::collections::HashMap<String, u64>, k: &str| c.get(k).copied().unwrap_or(0);
    let m = mock();
    // the emulator's CPU: the lease's per-call limit as the suite's other calls have it
    let account = |tier| {
        let mut a = Account::new(tier);
        a.limits_patch = Some(json!({"cpu_ms_per_call": super::TCG_CPU_MS}));
        a
    };
    let mut pairs: Vec<(String, i64)> = Vec::new();
    for (i, (name, acct)) in apps.iter().chain([("billed", 4), ("lean", 5), ("slow", 6)].iter()).enumerate() {
        let id = 900 + i as i64;
        pairs.push((name.to_string(), id));
        if m.with(|s| !s.accounts.contains_key(&(*acct as i32))) {
            m.add_account(*acct as i32, account("free"));
        }
        m.add_spark(id, *acct as i32);
    }
    // three calls left this month for account 5
    m.preload(5, 1_000_000 - 3, 0);
    // account 6: the lease gives 2 s of wall time a call (the tariff: 30 s); account 4: 2 subrequests
    // a call (50). Not both on one: with 2 s a call the node keeps them for the answer (the
    // manager's 2 s reserve) and gives a fetch no time at all — it times out at once
    m.with(|s| {
        s.accounts.get_mut(&6).unwrap().limits_patch = Some(json!({"cpu_ms_per_call": super::TCG_CPU_MS, "wall_s_per_call": 2}));
        s.accounts.get_mut(&4).unwrap().limits_patch = Some(json!({"cpu_ms_per_call": super::TCG_CPU_MS, "subrequests_per_call": 2}));
    });
    let link = match ConsoleLink::start(cfg("gw-edge", None), http(&m, TOKEN), Arc::new(DevDirectory::new(pairs))) {
        Ok(l) => l,
        Err(e) => return rep.check("a console link for the node's entry", false, e),
    };
    let att = gw.attach_console(link.clone());
    rep.check("the console attached to the gateway of a node with an entry", att.is_ok(), format!("{att:?}"));
    let settle = || until(Duration::from_secs(10), || link.flush_now() == Flush::Clean);
    for (name, acct) in [("billed", 4u64), ("lean", 5), ("slow", 6)] {
        gw.set_dev_edge_rps(acct, 1000);
        let mut s = spark(name, acct, Plan::Free);
        s.dev_cpu_ms = Some(super::TCG_CPU_MS);
        let dep = gw.deploy(s, code, Bundle::empty());
        rep.check(&format!("deploy {name} (account {acct}) with the console: its grant at the entry out of the lease"), dep.is_ok(), format!("{dep:?}"));
    }
    let leases_before = m.count(LEASE);
    let c = many("billed", 6);
    let synced = gw.edge_sync();
    let flushed = settle();
    let month = m.month(4);
    rep.check(
        "six calls at the node's entry are six calls at the console (out of the batch the node holds), CPU with them",
        n(&c, "200") == 6 && synced.is_ok() && flushed && month.calls == 6 && month.errors == 0 && month.cpu_ms > 0,
        format!("{c:?}; console: {month:?}; lease requests since the deploys (every account's new batch at the sync) {}", m.count(LEASE) - leases_before),
    );
    // the console's lease for a Free account is 100 000 calls (a tenth of the month); the node
    // holds a new batch now, unconfirmed until it is served or comes back
    let (bal, pending) = link.peek(4).unwrap_or_default();
    rep.check(
        "the batch's unused calls went back to the lease: balance + the node's new batch = the lease − 6",
        bal + pending == 100_000 - 6 && pending > 0,
        format!("balance {bal}, the node's batch (unconfirmed) {pending}"),
    );
    let c = many("lean", 5);
    let synced = gw.edge_sync();
    let flushed = settle();
    let c2 = many("lean", 1);
    let own = super::call(gw, "lean", json!([]));
    let month = m.month(5);
    rep.check(
        "an account with three calls left: three answered at the entry, then 429 limit_exhausted there and on the gateway's path; the console has its month used up",
        n(&c, "200") == 3 && n(&c, "429 limit_exhausted") == 2 && n(&c2, "429 limit_exhausted") == 1 && own.status == 429 && synced.is_ok() && flushed && month.calls == 1_000_000,
        format!("{c:?} then {c2:?}; own path {}; console {} calls", own.status, month.calls),
    );
    // the lease's per-call limits reach the node's policy: 2 s of wall time, not the tariff's 30
    let to = |app: &str, body: Value| -> (u16, String, f64) {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(format!("{client} {addr} req {app}")).stdin(Stdio::piped()).stdout(Stdio::piped());
        if let Some(root) = std::env::var_os("SPARK_ACME_ROOT").filter(|r| !r.is_empty()) {
            cmd.env("CELLCHECK_CA", root);
        }
        let Ok(mut ch) = cmd.spawn() else { return (0, "spawn".into(), 0.0) };
        let _ = std::io::Write::write_all(&mut ch.stdin.take().unwrap(), body.to_string().as_bytes());
        let out = ch.wait_with_output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        let j: Value = serde_json::from_str(out.trim()).unwrap_or_default();
        (j["status"].as_u64().unwrap_or(0) as u16, j["body"].as_str().unwrap_or("").chars().take(120).collect(), j["ms"].as_f64().unwrap_or(0.0))
    };
    let one = |body: Value| to("slow", body);
    let warm = one(json!({"ops": [{"op": "log", "msg": "warm"}]}));
    let burn = one(json!({"ops": [{"op": "burn", "n": 4_000_000_000u64}]}));
    let after = one(json!({"ops": [{"op": "log", "msg": "after"}]}));
    rep.check(
        "the lease's wall time per call (2 s) is the node's: a long call stops at it with 504 wall_limit, the next one answers",
        burn.0 == 504 && burn.1.contains("wall_limit") && burn.2 < 15_000.0 && after.0 == 200,
        format!("warm {warm:?}; burn {burn:?}; after {after:?}"),
    );
    // and account 4's subrequests a call (2, the tariff's 50): fetch's third request of a call is
    // refused at the node as `limit`; the first two go to the fetch PD, which refuses "not a url"
    // itself (bad_arg: no resolver or site needed)
    let f = json!({"op": "fetch", "method": "GET", "url": "not a url", "headers": [], "body": ""});
    let sub = to("billed", json!({"ops": [f, f, f]}));
    rep.check(
        "the lease's subrequests a call (2, account 4) are the node's fetch limit: the third fetch of a call is refused with limit",
        sub.0 == 200 && sub.1.matches("bad_arg").count() == 2 && sub.1.matches("limit").count() == 1,
        format!("{sub:?}"),
    );
}
