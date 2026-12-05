// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Steps of the build machine's queue (scripts/stand/README.md §8, §9) that were done by hand on
//! the log, each switched on by its variable (off: servecheck runs as before):
//!
//! * `SERVECHECK_KV_QUERY=1` (§9 run 70, in step 1 over the seeding data link): a fresh account's
//!   KV of `SERVECHECK_KV_QUERY_MB` (50) MB — values of 300–700 bytes, one in 16 of 1.1–1.6 KiB,
//!   `KV.batch` of 128 (straight over the seed's link, which carries the copy's keeper tunnel:
//!   `503 copy_unavailable` from strict copy — a late ACK under the writers on TCG — is retried
//!   each second, up to 180 s in a row; `507 storage_full` ends the writing at the node's data
//!   ceiling: `FAIL - kv query: the account's KV written … batch N: 507 storage_full`, and the
//!   queries still run if 64+ batches went in) — then `POST /v1/spaces/kv:<acc>/query` (vouched, as a function of the
//!   account calls it): `order ["-v"], limit 1000`, `limit 10`, `where {"ns": "other"}, limit 1000`.
//!   PASS: 200 and exactly 1000 / 10 / 1000 rows; the guardian's heap (its heartbeat on the serial
//!   console, `SERVECHECK_SERIAL`, which netcheck sets) grew < 8 MiB over the queries; the guardian
//!   PD did not start again (no new `replay:` line, no `PANIC`).
//! * `SERVECHECK_U1=1` (§8 scenarios 1–3, U1 steps 5–6), under load — a client thread calling 3
//!   apps on the node's entry (`SPARK_EDGE_ADDR`) without a stop:
//!   2. the link held silent for 60 s (a TCP relay of this process between the front and the
//!      node stops passing bytes both ways, as `iptables … -j DROP` would) → the front's count of
//!      the apps' calls grows by exactly the client's 200s; `node_reports_again` ≤ 1,
//!      `node_report_waits` 0, `gateway_node_report_dups` ≤ 1;
//!   1. the front killed (its ticks stop, the relay drops its connections) and started again from
//!      its state → not one 404; the node kept the deploys (`sync_kept` ≥ the apps, `sync_dropped`
//!      0);
//!   3. with `SPARK_NODE_DEBT_S`: the front away for it + 30 s → 200s for the debt, then
//!      `503 unavailable`, never `429 limit_exhausted`; without (the control): the front away
//!      until the gateway's last grant is spent (1000 calls on Free, ~5–6 min of this load on TCG;
//!      `SERVECHECK_U1_AWAY_MAX_S`, 900) → the node served ≤ that grant, then `429
//!      limit_exhausted` and not one 200, no debt renewed; then the front started again → 200
//!      again within 15 s of its link being up.
//! * `SERVECHECK_LINE_CUTS=N` (§9 gw-low A; the queue runs it with `SPARK_LINK_STREAMS=0`): the
//!   link's connections dropped N times (3 s refused each, 10 s apart) under the same load → the
//!   front's count = the client's 200s.
//! * `SERVECHECK_REWARM=1` (§13 runs 79–82, docs/CONTROL_CHANNEL.md §12): under the same load the
//!   node loses every deploy (a front that does not reconcile) → every app back, 0 × 404 at its
//!   entry meanwhile (503 `unavailable` instead).
//!
//! The relay is in the way for the whole run once U1, REWARM or LINE_CUTS is on (`SPARK_CELL` →
//! `link:127.0.0.1:<relay>`); the data link is not relayed.
use super::{Check, SPK_TOKEN, as_json, die, edge_call_once, req};
use serde_json::{Value, json};
use spark_gw::data_link::DataLink;
use spark_serve::builder::Builder;
use spark_serve::config::Config;
use spark_serve::core::Core;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Quiet edge calls (the load's thousands of lines) while set.
pub static QUIET: AtomicBool = AtomicBool::new(false);

pub fn on(k: &str) -> bool {
    std::env::var(k).is_ok_and(|v| !v.is_empty() && v != "0")
}

/// The figures' label (`SERVECHECK_LABEL`): "emulator" by default (QEMU TCG through netcheck);
/// with a remote node (`SERVECHECK_NODE`) servecheck asks for it — "bare-metal", "KVM", ...
pub fn label() -> String {
    std::env::var("SERVECHECK_LABEL").ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "emulator".into())
}

pub fn num(k: &str, default: u64) -> u64 {
    std::env::var(k).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

/// Whether the front's link goes through the relay ([`Proxy`]).
pub fn wanted() -> bool {
    on("SERVECHECK_U1") || on("SERVECHECK_REWARM") || num("SERVECHECK_LINE_CUTS", 0) > 0
}

fn sleep(s: u64) {
    std::thread::sleep(Duration::from_secs(s));
}

// ---------------------------------------------------------------- the relay

/// A TCP relay between the front and the node's link port: it can stop passing bytes (`hold`:
/// the connections stay open, nothing goes either way, as a firewall's DROP) or drop every
/// connection and refuse new ones for a while (`cut`: the line broke, or the front's process died).
pub struct Proxy {
    pub port: u16,
    st: Arc<Relay>,
}

struct Relay {
    upstream: String,
    hold: AtomicBool,
    refuse_until: Mutex<Option<Instant>>,
    conns: Mutex<Vec<TcpStream>>,
}

impl Proxy {
    pub fn start(upstream: &str) -> Proxy {
        let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| die(format!("the link relay: {e}")));
        let port = l.local_addr().unwrap().port();
        let st = Arc::new(Relay { upstream: upstream.to_string(), hold: AtomicBool::new(false), refuse_until: Mutex::new(None), conns: Mutex::new(Vec::new()) });
        let s = st.clone();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let s = s.clone();
                std::thread::spawn(move || s.serve(c));
            }
        });
        println!("[servecheck] the front's link goes through a relay: 127.0.0.1:{port} → {upstream}");
        Proxy { port, st }
    }

    pub fn hold(&self, on: bool) {
        self.st.hold.store(on, Ordering::Release);
    }

    /// Drop every connection now; new ones are closed at once for `down`.
    pub fn cut(&self, down: Duration) {
        *self.st.refuse_until.lock().unwrap() = Some(Instant::now() + down);
        for s in self.st.conns.lock().unwrap().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

impl Relay {
    fn held(&self) {
        while self.hold.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn serve(self: Arc<Self>, client: TcpStream) {
        if self.refuse_until.lock().unwrap().is_some_and(|t| Instant::now() < t) {
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
        self.held();
        let Ok(up) = TcpStream::connect(&self.upstream) else {
            let _ = client.shutdown(Shutdown::Both);
            return;
        };
        let _ = (up.set_nodelay(true), client.set_nodelay(true));
        let (Ok(c2), Ok(u2), Ok(c3), Ok(u3)) = (client.try_clone(), up.try_clone(), client.try_clone(), up.try_clone()) else { return };
        self.conns.lock().unwrap().extend([c3, u3]);
        let me = self.clone();
        std::thread::spawn(move || me.pump(c2, u2));
        self.pump(up, client);
    }

    fn pump(&self, mut from: TcpStream, mut to: TcpStream) {
        let mut buf = vec![0u8; 64 << 10];
        loop {
            self.held();
            let n = match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            self.held();
            if to.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = (from.shutdown(Shutdown::Both), to.shutdown(Shutdown::Both));
    }
}

// ---------------------------------------------------------------- the front

/// spark-serve's `Core` with its ticks (`main.rs`: link, adopt, timers; the node entry's sync
/// every 5 s once `edge` is set), which can be stopped as a killed process stops.
pub struct Front {
    pub core: Arc<Core>,
    pub edge: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl Front {
    pub fn start(cfg: Config, builder: Box<dyn Builder>) -> Front {
        let core = Arc::new(Core::new(cfg, builder).unwrap_or_else(|e| die(e)));
        let (stop, edge) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let th = {
            let (core, stop, edge) = (core.clone(), stop.clone(), edge.clone());
            std::thread::spawn(move || {
                let mut n = 0u32;
                while !stop.load(Ordering::Acquire) {
                    core.link_tick();
                    // what the node holds from a front before this one is taken over and the
                    // reconciliation ended (`main.rs` does it in a thread of its own; U1 step 5)
                    core.adopt_tick();
                    // the front's timers each second (`main.rs`): here, the hand-over to the node
                    n += 1;
                    if n % 3 == 0 {
                        core.timers_tick();
                    }
                    // the node entry's usage and the accounts' grants (`main.rs`: every EDGE_SYNC)
                    if n % 17 == 0 && edge.load(Ordering::Acquire) {
                        core.edge_tick();
                    }
                    // the apps back to a node that holds none of them (`main.rs`: every 2 s); it
                    // also ends the "every miss is coming" of the session's start (§12)
                    if n % 7 == 0 {
                        core.rewarm_tick();
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            })
        };
        Front { core, edge, stop, th: Some(th) }
    }

    /// Its ticks stop; the `Core` goes when the last holder lets it go.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }

    /// Both links up (the data link and the cells'), within `max`.
    pub fn wait_up(&self, max: Duration) -> Option<Duration> {
        let t = Instant::now();
        while t.elapsed() < max {
            let hz = as_json(&self.core.healthz());
            if hz["data_link"]["up"] == true && hz["cells"]["up"] == true {
                return Some(t.elapsed());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        None
    }
}

fn stats(core: &Core) -> std::collections::BTreeMap<String, u64> {
    core.cell_stats().into_iter().collect()
}

fn delta(a: &std::collections::BTreeMap<String, u64>, b: &std::collections::BTreeMap<String, u64>, k: &str) -> i64 {
    b.get(k).copied().unwrap_or(0) as i64 - a.get(k).copied().unwrap_or(0) as i64
}

// ---------------------------------------------------------------- the load

#[derive(Clone)]
struct Hit {
    at: Instant,
    status: u16,
    error: String,
}

struct Load {
    stop: Arc<AtomicBool>,
    hits: Arc<Mutex<Vec<Hit>>>,
    th: JoinHandle<()>,
}

/// One client calling `apps` on the node's entry in turn, about 3 a second (the account is on
/// Free: 5 a second; a `429 rate_limited` is the client's, counted apart).
fn load(addr: &str, user: &str, apps: &[&'static str]) -> Load {
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(Mutex::new(Vec::new()));
    let (s, out, addr, user, apps) = (stop.clone(), hits.clone(), addr.to_string(), user.to_string(), apps.to_vec());
    let th = std::thread::spawn(move || {
        let mut i = 0;
        while !s.load(Ordering::Acquire) {
            let (status, v, _) = edge_call_once(&addr, apps[i % apps.len()], Some(&user), "", "h");
            out.lock().unwrap().push(Hit { at: Instant::now(), status, error: v["error"].as_str().unwrap_or("").to_string() });
            i += 1;
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    Load { stop, hits, th }
}

impl Load {
    /// The answers so far (the load goes on).
    fn peek(&self) -> Vec<Hit> {
        self.hits.lock().unwrap().clone()
    }

    fn end(self) -> Vec<Hit> {
        self.stop.store(true, Ordering::Release);
        let _ = self.th.join();
        std::mem::take(&mut *self.hits.lock().unwrap())
    }
}

fn tally<'a>(hits: impl IntoIterator<Item = &'a Hit>) -> String {
    let mut m = std::collections::BTreeMap::new();
    for h in hits {
        *m.entry(if h.error.is_empty() { h.status.to_string() } else { format!("{} {}", h.status, h.error) }).or_insert(0u64) += 1;
    }
    if m.is_empty() {
        return "no answers".into();
    }
    m.iter().map(|(k, n)| format!("{k} × {n}")).collect::<Vec<_>>().join(", ")
}

fn ok200(hits: &[Hit]) -> u64 {
    hits.iter().filter(|h| h.status == 200).count() as u64
}

const APPS: [&str; 3] = ["shop", "shopread", "shopplain"];

/// The front's count of the load apps' calls (`GET /v1/usage`, what the node's entry reported).
fn calls(core: &Core) -> u64 {
    let v = as_json(&core.dispatch(req("GET", "api.spark.test", "/v1/usage", Some(SPK_TOKEN), b"")));
    APPS.iter().map(|a| v["apps"][*a]["calls"].as_u64().unwrap_or(0)).sum()
}

/// The count once nothing more comes in (two reads 6 s apart agree), at most `max`.
fn settled(core: &Core, max: Duration) -> u64 {
    let t = Instant::now();
    core.edge_tick();
    let mut a = calls(core);
    loop {
        sleep(6);
        core.edge_tick();
        let b = calls(core);
        if b == a || t.elapsed() > max {
            return b;
        }
        a = b;
    }
}

/// The count until it reaches `want` (at most 120 s), then 12 s more: a report counted twice
/// would show there.
fn caught_up(core: &Core, want: u64) -> (u64, Duration) {
    let t = Instant::now();
    loop {
        core.edge_tick();
        let n = calls(core);
        if n >= want || t.elapsed() > Duration::from_secs(120) {
            break;
        }
        sleep(2);
    }
    let took = t.elapsed();
    sleep(12);
    core.edge_tick();
    (calls(core), took)
}

// ---------------------------------------------------------------- U1 and the line's cuts

/// After servecheck's parts: the steps of `SERVECHECK_U1` and `SERVECHECK_LINE_CUTS`, on the front
/// `front` (which may be replaced: the front that runs at the end is returned).
pub fn after_parts(mut front: Front, proxy: &Proxy, cfg: &Config, builder: &dyn Fn() -> Box<dyn Builder>, edge: Option<&str>, user: &str, c: &mut Check) -> Front {
    let Some(addr) = edge else {
        c.check("stand steps (SERVECHECK_U1 / SERVECHECK_LINE_CUTS): the node's entry (SPARK_EDGE_ADDR) to load", false, "none");
        return front;
    };
    QUIET.store(true, Ordering::Release);
    front.edge.store(true, Ordering::Release);
    let cuts = num("SERVECHECK_LINE_CUTS", 0);
    if on("SERVECHECK_U1") {
        link_held(&front, proxy, addr, user, c);
    }
    if cuts > 0 {
        line_cuts(&front, proxy, addr, user, cuts, c);
    }
    if on("SERVECHECK_U1") {
        front = restart(front, proxy, cfg, builder, addr, user, c);
        front = debt(front, proxy, cfg, builder, addr, user, c);
    }
    if on("SERVECHECK_REWARM") {
        front = rewarm(front, proxy, cfg, builder, addr, user, c);
    }
    QUIET.store(false, Ordering::Release);
    front
}

/// §8 scenario 2: the link silent for 60 s under load.
fn link_held(front: &Front, proxy: &Proxy, addr: &str, user: &str, c: &mut Check) {
    let core = &front.core;
    println!("[servecheck] U1 scenario 2: the link held silent for 60 s under load");
    let t = Instant::now();
    let base = settled(core, Duration::from_secs(60));
    let s0 = stats(core);
    let l = load(addr, user, &APPS);
    sleep(15);
    proxy.hold(true);
    sleep(60);
    proxy.hold(false);
    let up = front.wait_up(Duration::from_secs(180));
    sleep(20);
    let hits = l.end();
    let n200 = ok200(&hits);
    let (got, took) = caught_up(core, base + n200);
    let s1 = stats(core);
    let (again, waits, dups) = (delta(&s0, &s1, "node_reports_again"), s1.get("node_report_waits").copied().unwrap_or(0), delta(&s0, &s1, "gateway_node_report_dups"));
    let lbl = label();
    c.check(
        "U1 2: the link silent 60 s under load → the front's count grew by exactly the client's 200s; node_reports_again ≤ 1, node_report_waits 0, gateway_node_report_dups ≤ 1",
        got as i64 - base as i64 == n200 as i64 && n200 > 0 && again <= 1 && waits == 0 && dups <= 1,
        format!(
            "count +{} for {n200} × 200 (caught up in {} s; client: {}); again +{again}, waits {waits}, dups +{dups}, link up again after {up:?}; {} s ({lbl})",
            got as i64 - base as i64,
            took.as_secs(),
            tally(&hits),
            t.elapsed().as_secs()
        ),
    );
}

/// §9 gw-low A: the line dropped `n` times under load.
fn line_cuts(front: &Front, proxy: &Proxy, addr: &str, user: &str, n: u64, c: &mut Check) {
    let core = &front.core;
    println!("[servecheck] gw-low A: the link dropped {n} times under load");
    let t = Instant::now();
    let base = settled(core, Duration::from_secs(60));
    let s0 = stats(core);
    let l = load(addr, user, &APPS);
    sleep(10);
    let mut back = Vec::new();
    for _ in 0..n {
        proxy.cut(Duration::from_secs(3));
        sleep(4);
        back.push(front.wait_up(Duration::from_secs(60)).map_or(-1, |d| d.as_secs() as i64 + 4));
        sleep(6);
    }
    sleep(15);
    let hits = l.end();
    let n200 = ok200(&hits);
    let (got, took) = caught_up(core, base + n200);
    let s1 = stats(core);
    let lbl = label();
    c.check(
        &format!("gw-low A: {n} drops of the link under load → the front's count = the client's 200s, the link back each time"),
        got as i64 - base as i64 == n200 as i64 && n200 > 0 && !back.contains(&-1),
        format!(
            "count +{} for {n200} × 200 (caught up in {} s; client: {}); back after {back:?} s; gateway_link_connects +{}, gateway_node_report_dups +{}, node_reports_again +{}, node_reports_taken_back +{}; {} s ({lbl})",
            got as i64 - base as i64,
            took.as_secs(),
            tally(&hits),
            delta(&s0, &s1, "gateway_link_connects"),
            delta(&s0, &s1, "gateway_node_report_dups"),
            delta(&s0, &s1, "node_reports_again"),
            delta(&s0, &s1, "node_reports_taken_back"),
            t.elapsed().as_secs()
        ),
    );
}

/// Kill the front (ticks stop, its connections drop) and start it again from its state.
fn kill_and_start(front: Front, proxy: &Proxy, cfg: &Config, builder: &dyn Fn() -> Box<dyn Builder>, away: Duration) -> (Front, Instant, Option<Duration>) {
    kill_and_start_after(front, proxy, cfg, builder, || std::thread::sleep(away))
}

/// [`kill_and_start`], the front away until `away` returns.
fn kill_and_start_after(front: Front, proxy: &Proxy, cfg: &Config, builder: &dyn Fn() -> Box<dyn Builder>, away: impl FnOnce()) -> (Front, Instant, Option<Duration>) {
    front.stop();
    proxy.cut(Duration::ZERO);
    away();
    let t = Instant::now();
    let f = Front::start(cfg.clone(), builder());
    f.edge.store(true, Ordering::Release);
    let up = f.wait_up(Duration::from_secs(180));
    (f, t, up)
}

/// §8 scenario 1: the front restarted under load → not one 404.
fn restart(front: Front, proxy: &Proxy, cfg: &Config, builder: &dyn Fn() -> Box<dyn Builder>, addr: &str, user: &str, c: &mut Check) -> Front {
    println!("[servecheck] U1 scenario 1: the front restarted under load");
    let s0 = stats(&front.core);
    let l = load(addr, user, &APPS);
    sleep(10);
    let (front, _, up) = kill_and_start(front, proxy, cfg, builder, Duration::from_secs(1));
    sleep(30);
    let hits = l.end();
    let s1 = stats(&front.core);
    let n404 = hits.iter().filter(|h| h.status == 404).count();
    let (kept, dropped) = (delta(&s0, &s1, "sync_kept"), delta(&s0, &s1, "sync_dropped"));
    c.check(
        "U1 1: the front restarted under load → 0 × 404 at the node's entry; the node kept the deploys (sync_kept ≥ 3 apps, sync_dropped 0)",
        n404 == 0 && up.is_some() && kept >= APPS.len() as i64 && dropped == 0,
        format!(
            "client: {}; up again after {up:?}; sync_kept +{kept}, sync_added +{}, sync_dropped +{dropped}, cells_created +{} (expected 0: the same cells)",
            tally(&hits),
            delta(&s0, &s1, "sync_added"),
            delta(&s0, &s1, "cells_created")
        ),
    );
    front
}

/// Step 8 (`SERVECHECK_REWARM=1`, docs/CONTROL_CHANNEL.md §12): the node loses every deploy under
/// load, as in its reboot — here the front is restarted with `SPARK_LINK_KEEP=0`, so its first
/// session does not reconcile and the manager forgets all it held (the stand cannot reboot the
/// node from inside a run). The new front brings every app back (`SPARK_REWARM_ALL`): the
/// client at the node's entry sees 200 or 503 `unavailable` with `Retry-After` meanwhile, never
/// 404; all apps back, none failed, none over the node's room.
fn rewarm(front: Front, proxy: &Proxy, cfg: &Config, builder: &dyn Fn() -> Box<dyn Builder>, addr: &str, user: &str, c: &mut Check) -> Front {
    println!("[servecheck] step 8: the node loses its deploys under load (a front that does not reconcile), every app comes back");
    let s0 = stats(&front.core);
    let l = load(addr, user, &APPS);
    sleep(5);
    // SAFETY: read by the gateway at the start of each session; nothing else here sets or reads it.
    unsafe { std::env::set_var("SPARK_LINK_KEEP", "0") };
    let (front, t, up) = kill_and_start(front, proxy, cfg, builder, Duration::from_secs(1));
    let mut back = None;
    // (`SPARK_REWARM_ALL=0`, the control: no rounds to wait for — a minute of the load)
    let max = Duration::from_secs(if cfg.rewarm_all { 300 } else { 60 });
    while t.elapsed() < max {
        let r = as_json(&front.core.healthz())["rewarm"].clone();
        if r["rounds"].as_u64() >= Some(1) && r["running"] == false && r["apps"].as_u64() > Some(0) {
            back = Some(t.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    unsafe { std::env::remove_var("SPARK_LINK_KEEP") };
    sleep(10);
    let hits = l.end();
    let s1 = stats(&front.core);
    let r = as_json(&front.core.healthz())["rewarm"].clone();
    let n404 = hits.iter().filter(|h| h.status == 404).count();
    let n503 = hits.iter().filter(|h| h.status == 503 && h.error == "unavailable").count();
    let last_ok = hits.iter().rev().take(APPS.len()).all(|h| h.status == 200);
    c.check(
        "rewarm: the node lost its deploys under load → every app back (failed 0, over 0), 0 × 404 at its entry meanwhile (503 unavailable instead), 200 at the end",
        n404 == 0 && up.is_some() && back.is_some() && r["failed"] == 0 && r["over"] == 0 && r["loaded"].as_u64() >= Some(APPS.len() as u64) && last_ok,
        format!(
            "client: {}; 503 unavailable {n503}; up after {up:?}, all back after {back:?}; rewarm {r}; edge_coming +{}, edge_no_app +{}",
            tally(&hits),
            delta(&s0, &s1, "edge_coming"),
            delta(&s0, &s1, "edge_no_app")
        ),
    );
    front
}

/// §8 scenario 3: the front away for the node's debt (`SPARK_NODE_DEBT_S`) and then some.
///
/// Without the flag (the control, docs/CONTROL_CHANNEL.md §9 variant C) the node renews nothing:
/// it serves the account out of the gateway's last grant and then answers `429 limit_exhausted`
/// until a front is back. That grant is a batch of `spark_gw::edge_lease` calls — four syncs at the
/// account's full rate, at least 1000: on Free (5 a second) 1000, which this load (one client,
/// about 3 a second on TCG) spends in about 5–6 minutes, not "within seconds" (the 40 s window this
/// control had saw 200s only — runs 92, 118). So the front stays away here until the first
/// `429 limit_exhausted` (at most `SERVECHECK_U1_AWAY_MAX_S`, 900 s) and 10 s more, and the check
/// is the money's: the node served no more than that grant without its front (and most of it —
/// a 429 early would be another refusal), not one 200 after the first 429, no debt.
/// `200 ticket_invalid` is `shopread`'s own answer (its manifest does not let it insert): a call
/// that ran and was counted, as with the front there.
fn debt(front: Front, proxy: &Proxy, cfg: &Config, builder: &dyn Fn() -> Box<dyn Builder>, addr: &str, user: &str, c: &mut Check) -> Front {
    let debt = num("SPARK_NODE_DEBT_S", 0);
    let batch = spark_gw::edge_lease(spark_gw::plan::limits(spark_gw::plan::Plan::Free).rps);
    let away_max = Duration::from_secs(num("SERVECHECK_U1_AWAY_MAX_S", 900));
    let exhausted = |h: &Hit| h.status == 429 && h.error == "limit_exhausted";
    if debt > 0 {
        println!("[servecheck] U1 scenario 3: the front away {} s under load (SPARK_NODE_DEBT_S={debt})", debt + 30);
    } else {
        println!("[servecheck] U1 scenario 3 (control): the front away under load until the last grant ({batch} calls) is spent, {} s at most", away_max.as_secs());
    }
    let s0 = stats(&front.core);
    let l = load(addr, user, &APPS);
    sleep(5);
    let stopped = Instant::now();
    let mut first_429 = None;
    let (front, started, up) = kill_and_start_after(front, proxy, cfg, builder, || {
        if debt > 0 {
            sleep(debt + 30);
            return;
        }
        while stopped.elapsed() < away_max {
            sleep(2);
            if let Some(h) = l.peek().iter().find(|h| h.at > stopped && exhausted(h)) {
                first_429 = Some(h.at);
                sleep(10);
                return;
            }
        }
    });
    let t_up = up.map(|d| started + d);
    // the load until 20 s past the link's return (enough for a grant, 5 s, on TCG), 60 s at most
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(60) && !t_up.is_some_and(|u| u.elapsed() > Duration::from_secs(20)) {
        sleep(1);
    }
    let l_hits = l.end();
    let s1 = stats(&front.core);
    let window = |from: Instant, to: Instant| l_hits.iter().filter(move |h| h.at > from && h.at < to);
    let first_ok = t_up.and_then(|u| l_hits.iter().find(|h| h.at > u && h.status == 200).map(|h| h.at.duration_since(u)));
    let back = first_ok.is_some_and(|d| d <= Duration::from_secs(15));
    let (renewed, refused) = (delta(&s0, &s1, "node_debt_renewed"), delta(&s0, &s1, "node_debt_refused"));
    if debt > 0 {
        let in_debt: Vec<&Hit> = window(stopped + Duration::from_secs(2), stopped + Duration::from_secs(debt.saturating_sub(5))).collect();
        let after: Vec<&Hit> = window(stopped + Duration::from_secs(debt + 10), started).collect();
        let debt_ok = !in_debt.is_empty() && in_debt.iter().all(|h| h.status == 200 || h.error == "rate_limited");
        let then_503 = after.iter().any(|h| h.status == 503 && h.error == "unavailable") && !after.iter().any(|h| exhausted(h)) && !after.iter().any(|h| h.status == 200);
        c.check(
            &format!("U1 3: the front away under load with SPARK_NODE_DEBT_S={debt} → 200 for the debt, then 503 unavailable (no 429 limit_exhausted), 200 again ≤ 15 s after the front is back"),
            debt_ok && then_503 && back && renewed > 0 && refused > 0 && s1.get("node_debt_s") == Some(&debt),
            format!(
                "in the debt: {}; after it: {}; first 200 {first_ok:?} after the link was up (up after {up:?}); node_debt_s {:?}, node_debt_renewed +{renewed}, node_debt_refused +{refused}",
                tally(in_debt.iter().copied()),
                tally(after.iter().copied()),
                s1.get("node_debt_s")
            ),
        );
    } else {
        // a call that ran on the node (a cell's own failure included) took one of the grant's calls;
        // a 429, a 503 and a refusal before the cell did not
        let took = |h: &Hit| h.status == 200 || matches!(h.error.as_str(), "cpu_limit" | "wall_limit" | "oom" | "crashed");
        let away_hits: Vec<&Hit> = window(stopped, started).collect();
        let served = away_hits.iter().filter(|h| took(h)).count() as u64;
        let after_429: Vec<&Hit> = first_429.map(|f| window(f - Duration::from_millis(1), started).collect()).unwrap_or_default();
        let spent = served <= batch && served >= batch * 9 / 10;
        let held = !after_429.is_empty() && !after_429.iter().any(|h| h.status == 200);
        c.check(
            &format!("U1 3 (control, no SPARK_NODE_DEBT_S): the front away under load → the node serves the last grant ({batch} calls, ≥ 90 % of it) and no more: 429 limit_exhausted after it, not one 200 till the front is back, no debt; 200 again ≤ 15 s after it is back"),
            first_429.is_some() && spent && held && renewed == 0 && refused == 0 && back,
            format!(
                "away {} s: {}; {served} calls served without the front (of {batch}); the first 429 limit_exhausted {:?} after the front left, then: {}; first 200 {first_ok:?} after the link was up (up after {up:?}); node_debt_renewed +{renewed}, node_debt_refused +{refused} ({})",
                started.duration_since(stopped).as_secs(),
                tally(away_hits.iter().copied()),
                first_429.map(|f| f.duration_since(stopped)),
                tally(after_429.iter().copied()),
                label()
            ),
        );
    }
    front
}

// ---------------------------------------------------------------- run 70: the KV of 50 MB

/// The serial console's guardian lines: heaps of its heartbeats (KiB), and how many times it
/// started (`replay:`, or `data link: journal replayed` in an image with the data link) or panicked.
fn guardian_console() -> Option<(Vec<u64>, usize)> {
    let p = std::env::var("SERVECHECK_SERIAL").ok().filter(|v| !v.is_empty())?;
    let text = std::fs::read(&p).ok()?;
    let text = String::from_utf8_lossy(&text);
    let mut heaps = Vec::new();
    let mut starts = 0;
    for l in text.lines().filter(|l| l.contains("GUARDIAN|FND: ")) {
        if l.contains("GUARDIAN|FND: replay:") || l.contains("GUARDIAN|FND: data link: journal replayed") || l.contains("PANIC") {
            starts += 1;
        }
        if l.contains("heartbeat ") {
            if let Some(h) = l.split(", heap ").nth(1).and_then(|r| r.split(' ').next()).and_then(|n| n.parse().ok()) {
                heaps.push(h);
            }
        }
    }
    Some((heaps, starts))
}

/// The next heartbeat's heap (the guardian beats once a minute), 90 s at most.
fn next_heap() -> Option<u64> {
    let n0 = guardian_console()?.0.len();
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(90) {
        sleep(2);
        let (h, _) = guardian_console()?;
        if h.len() > n0 {
            return h.last().copied();
        }
    }
    None
}

fn kv_value(i: usize) -> Vec<u8> {
    let len = if i % 16 == 0 { 1100 + (i * 37) % 500 } else { 300 + (i * 131) % 401 };
    let mut v = format!("{:08x}-{i}-", ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 32).into_bytes();
    v.extend((v.len()..len).map(|j| b'a' + (j % 26) as u8));
    v
}

/// How one `KV.batch` of the step ended.
enum Put {
    Done,
    /// `507 storage_full`: the node's data ceiling (what runs 103/107/108/126 look for).
    Full(String),
    Failed(String),
}

/// One `KV.batch` straight over the data link, as [`spark_gw::kv_link::LinkKv`] sends it, but with
/// the node's status and error code in hand: `LinkKv` makes both `503 copy_unavailable` and
/// `507 storage_full` an app's `UNAVAILABLE`, and the step must tell them apart. Strict copy
/// refuses a write with `503 copy_unavailable` + `Retry-After: 1` while the keeper's ACK is late
/// (over the copy's 1000 ms on TCG under 4 writers: the keeper is then "away" until it catches
/// up) — a client's "retry (the same id is safe)": sent again after a second, for up to
/// 180 s in a row, as the seed does (run 103: the step ended at the first such refusal). The
/// same puts again are harmless if the refused one was written after all.
fn kv_batch_raw(link: &Arc<DataLink>, account: u64, ns: &str, ops: &[spark_gw::backends::KvOp], retried: &std::sync::atomic::AtomicU64) -> Put {
    use spark_gw::kv_http::wire::{self, Body, Verdict};
    let send = |r: &wire::Request| -> Result<(u16, String, Vec<u8>), String> {
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let mut hs = vec![
            ("x-uno-account".to_string(), account.to_string()),
            ("x-uno-now".to_string(), now_ms.to_string()),
            (spark_gw::kv_link::KV_BYTES_HEADER.to_string(), u64::MAX.to_string()),
            (spark_gw::kv_link::KV_VALUE_MAX_HEADER.to_string(), (1u64 << 20).to_string()),
        ];
        let body = match &r.body {
            Body::Json(j) => {
                hs.push(("content-type".into(), "application/json".into()));
                j.to_string().into_bytes()
            }
            Body::Bytes(b) => b.clone(),
            Body::None => Vec::new(),
        };
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        let head = json!({"method": r.method, "path": path, "query": query, "headers": hs}).to_string().into_bytes();
        let (h, b) = link.guardian_room(head, body, Duration::from_secs(60), r.cap).map_err(|e| format!("the data link: {e:?}"))?;
        let st = serde_json::from_slice::<Value>(&h).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
        let code = if (200..300).contains(&st) { String::new() } else { spark_gw::console::http::error_code(&b) };
        Ok((st, code, b))
    };
    let r = wire::batch(ns, ops);
    let mut refused_since: Option<Instant> = None;
    loop {
        let (st, code, b) = match send(&r) {
            Ok(x) => x,
            Err(e) => return Put::Failed(e),
        };
        match wire::verdict(r.op, st, &code) {
            Verdict::Done => {
                return match wire::batch_answer(&b, ops.len()) {
                    Some(_) => Put::Done,
                    None => Put::Failed(format!("{st}: no versions in the answer")),
                };
            }
            Verdict::NsMissing => match send(&wire::create_ns(ns)) {
                Ok((s, _, _)) if (200..300).contains(&s) || s == 409 => continue,
                Ok((s, c, _)) => return Put::Failed(format!("creating the namespace {ns}: {s} {c}")),
                Err(e) => return Put::Failed(e),
            },
            _ if st == 507 => return Put::Full(format!("{st} {code}")),
            _ if st == 503 && code == "copy_unavailable" => {
                let since = *refused_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(180) {
                    return Put::Failed(format!("503 copy_unavailable for {} s in a row (the copy did not come back)", since.elapsed().as_secs()));
                }
                retried.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_secs(1));
            }
            _ => return Put::Failed(format!("{st} {code}: {}", String::from_utf8_lossy(&b).chars().take(200).collect::<String>())),
        }
    }
}

/// §9 run 70 (in step 1, on the seeding data link): a KV of 50 MB and the account's queries of it.
pub fn kv_query_part(link: &Arc<DataLink>, now: u64, c: &mut Check) {
    use spark_gw::backends::KvOp;
    use std::sync::atomic::AtomicU64;
    let mb = num("SERVECHECK_KV_QUERY_MB", 50);
    let a = 5_000_000 + now / 1000 % 1_000_000;
    let console0 = guardian_console();
    // the batches: 128 keys each until `mb` MB; one in 8 in the namespace `other`
    let (mut batches, mut bytes, mut i) = (0usize, 0usize, 0usize);
    while bytes < (mb as usize) * 1_000_000 {
        bytes += (i..i + 128).map(|k| kv_value(k).len() + 10).sum::<usize>();
        i += 128;
        batches += 1;
    }
    println!("[servecheck] kv query: account {a}: {} keys, {} MB in {batches} KV.batch of 128 (4 at a time)", i, bytes / 1_000_000);
    let t = Instant::now();
    // the first `507 storage_full` (the ceiling) or failure ends the writing
    let ended: Mutex<Option<(usize, Put)>> = Mutex::new(None);
    let (written, written_bytes, retried) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    std::thread::scope(|s| {
        for th in 0..4 {
            let (ended, written, written_bytes, retried) = (&ended, &written, &written_bytes, &retried);
            s.spawn(move || {
                for b in (th..batches).step_by(4) {
                    if ended.lock().unwrap().is_some() {
                        return;
                    }
                    let ops: Vec<KvOp> = (b * 128..b * 128 + 128).map(|k| KvOp::Put { key: format!("k/{k:07}"), value: kv_value(k), ttl_s: None, if_version: None }).collect();
                    let ns = if b % 8 == 0 { "other" } else { "default" };
                    match kv_batch_raw(link, a, ns, &ops, retried) {
                        Put::Done => {
                            let n = written.fetch_add(1, Ordering::Relaxed) + 1;
                            let size: usize = ops.iter().map(|o| if let KvOp::Put { value, .. } = o { value.len() + 10 } else { 0 }).sum();
                            let wb = written_bytes.fetch_add(size as u64, Ordering::Relaxed) + size as u64;
                            if n % 250 == 0 {
                                println!("[servecheck] kv query: {n} of {batches} batches, {} MB, {} s; 503 copy_unavailable retried {} (emulator)", wb / 1_000_000, t.elapsed().as_secs(), retried.load(Ordering::Relaxed));
                            }
                        }
                        end => {
                            let mut e = ended.lock().unwrap();
                            if e.is_none() {
                                *e = Some((b, end));
                            }
                            return;
                        }
                    }
                }
            });
        }
    });
    let load_s = t.elapsed().as_secs();
    let (n, wb, r) = (written.load(Ordering::Relaxed), written_bytes.load(Ordering::Relaxed), retried.load(Ordering::Relaxed));
    let so_far = format!("{n} batches ({} keys, {} MB) written in {load_s} s; 503 copy_unavailable retried {r} (emulator)", n * 128, wb / 1_000_000);
    match ended.into_inner().unwrap() {
        None => {}
        // The ceiling: what runs 103/107/108/126 look for — a FAIL of the writing with 507, then the
        // queries over what is there (reads go on at the ceiling).
        Some((b, Put::Full(why))) => {
            c.check("kv query: the account's KV written (KV.batch over the data link)", false, format!("batch {b}: {why} — the node's data ceiling; {so_far}"));
            if n < 64 {
                return;
            }
        }
        Some((_, Put::Done)) => unreachable!("a batch that was written does not end the writing"),
        Some((b, Put::Failed(why))) => {
            c.check("kv query: the account's KV written (KV.batch over the data link)", false, format!("batch {b}: {why}; {so_far}"));
            return;
        }
    }
    let lbl = label();
    println!("[servecheck] kv query: written in {load_s} s ({lbl})");
    let h0 = next_heap();
    let nows = now.to_string();
    let query = |body: Value| -> (u16, usize, u128) {
        let hs: Vec<(String, String)> = [("x-uno-account", a.to_string()), ("x-uno-app", "kvq".into()), ("x-uno-invocation", "servecheck-kvq".into()), ("x-uno-ceiling", format!("read:kv:{a}")), ("x-uno-now", nows.clone()), ("content-type", "application/json".into())]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        let head = json!({"method": "POST", "path": format!("/internal/space/kv%3A{a}/query"), "query": "", "headers": hs}).to_string().into_bytes();
        let t = Instant::now();
        match link.guardian_room(head, body.to_string().into_bytes(), Duration::from_secs(120), 16 << 20) {
            Ok((h, b)) => {
                let st = serde_json::from_slice::<Value>(&h).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
                let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                if st != 200 {
                    eprintln!("  kv query {body} → {st} {}", v.to_string().chars().take(300).collect::<String>());
                }
                (st, v["rows"].as_array().map_or(0, |r| r.len()), t.elapsed().as_millis())
            }
            Err(e) => {
                eprintln!("  kv query {body} → {e:?}");
                (0, 0, t.elapsed().as_millis())
            }
        }
    };
    let r1 = query(json!({"table": "kv", "order": ["-v"], "limit": 1000}));
    let r2 = query(json!({"table": "kv", "limit": 10}));
    let r3 = query(json!({"table": "kv", "where": {"ns": "other"}, "limit": 1000}));
    let h1 = next_heap();
    let console1 = guardian_console();
    let rise = match (h0, h1) {
        (Some(x), Some(y)) => Some(y as i64 - x as i64),
        _ => None,
    };
    let restarted = match (&console0, &console1) {
        (Some((_, s0)), Some((_, s1))) => Some(s1 - s0),
        _ => None,
    };
    let rows_ok = r1.0 == 200 && r1.1 == 1000 && r2.0 == 200 && r2.1 == 10 && r3.0 == 200 && r3.1 == 1000;
    let lbl = label();
    c.check(
        &format!("kv query: a KV of {mb} MB, then POST /v1/spaces/kv:<acc>/query order -v limit 1000, limit 10, where ns limit 1000 → 200 with 1000 / 10 / 1000 rows; the guardian's heap +< 8 MiB, not restarted"),
        rows_ok && rise.is_some_and(|r| r < 8 << 10) && restarted == Some(0),
        format!(
            "{}/{} rows ({} ms), {}/{} ({} ms), {}/{} ({} ms); heap {h0:?} → {h1:?} KiB (+{rise:?}); guardian starts/panics since the step: {restarted:?}{}; written in {load_s} s ({lbl})",
            r1.0, r1.1, r1.2, r2.0, r2.1, r2.2, r3.0, r3.1, r3.2,
            if console0.is_none() { " (no SERVECHECK_SERIAL console)" } else { "" }
        ),
    );
}
