// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Stage B4 load at the node's entry (`SERVECHECK_LOAD=1`; network servecheck and load,
//! entry under load, metrics T3, T4, T8, T9), driven
//! by `edge/edgeload.py` (`SERVECHECK_EDGELOAD` overrides the command) on this host:
//!   1. `hello` (WAT: 200 "hello", nothing else) deployed for account 10 (plan Max), whose rate at the entry
//!      is lifted to `SERVECHECK_LOAD_RPS` (100 000; `Core::set_dev_edge_rps`, stand builds only): the node is
//!      measured, not the tariff's 429.
//!   2. The round trip: 20 TCP connects to the entry (`edgeload rtt`).
//!   3. T4 at the entry: the first call after the deploy (the node loads the app: cold) and 20 more (warm),
//!      each on a new TLS connection (`cellcheck req`) — the handshake and the round trip are in them.
//!   4. C1 / T9: `SERVECHECK_LOAD_CLIENTS` (500) clients × `SERVECHECK_LOAD_REQS` (20) keep-alive requests,
//!      at most `SERVECHECK_LOAD_AT_ONCE` at once. Its default is what the entry takes from this host: 64
//!      connections from one address (edge/core `IP_CONNS`) times the addresses in `EDGELOAD_SRC`, at most
//!      512 (its sockets, edge/core `SOCKETS`); past that SYNs are dropped and a client waits or times out. PASS: every answer
//!      200, no error. Recorded: ok/s, request p50/p99, handshake and connect times under load. With
//!      `EDGELOAD_HOLD_S=S` every connection stays open till S s after the start (a keep-alive request every 5 s
//!      meanwhile): PASS needs all of them open at its end — the entry held them all at once.
//!   5. T8: `SERVECHECK_LOAD_HS_AT_ONCE` (32) connections at a time for `SERVECHECK_LOAD_HS_S` (30) s, a full
//!      TLS 1.3 handshake each, no request: handshakes a second (no threshold; the edge PD runs on one core).
//!   6. T3: the front's usage of `hello` once the entry's reports settle (every 5 s): the calls counted equal
//!      the answers the clients got (PASS); the cell's CPU and wall time a call, as the node bills them.
//!   7. «B4 load»: Markdown table rows to paste into a report, each figure with `SERVECHECK_LABEL`.
//! `SERVECHECK_LOAD_ONLY=1`: servecheck runs only this after the seed and the front (its parts 3–8 skipped).
use super::{Check, SPK_TOKEN_MAX, as_json, die, edge_call_once, req};
use crate::stand::{label, num};
use serde_json::{Value, json};
use spark_serve::core::Core;
use std::time::{Duration, Instant};

/// Account 10's app: answers 200 "hello" and nothing else (no host call but `respond`).
const HELLO: &str = r#"(module
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{\22status\22:200}")
  (data (i32.const 32) "hello")
  (func (export "spark_handle") (result i32)
    (drop (call $respond (i32.const 0) (i32.const 14) (i32.const 32) (i32.const 5)))
    (i32.const 0)))
"#;

pub const ACCOUNT: u64 = 10;
/// edge/core/src/edge.rs: connections one address may hold at the entry, and its sockets in all
/// (`SOCKETS`, the image's `SPARK_EDGE_SOCKETS`).
const IP_CONNS: u64 = 64;
const SOCKETS: u64 = 512;

pub fn wanted() -> bool {
    crate::stand::on("SERVECHECK_LOAD") || only()
}

pub fn only() -> bool {
    crate::stand::on("SERVECHECK_LOAD_ONLY")
}

/// One run of edgeload.py: its JSON line (the last line of its stdout), its exit code.
fn edgeload(args: &str) -> (Value, i32) {
    let tool = std::env::var("SERVECHECK_EDGELOAD").unwrap_or_else(|_| "python3 -I edge/edgeload.py".into());
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("{tool} {args}"))
        .env("EDGELOAD_LABEL", label())
        .stderr(std::process::Stdio::inherit())
        .output()
        .unwrap_or_else(|e| die(format!("edgeload: {e}")));
    let text = String::from_utf8_lossy(&out.stdout);
    let v = text.lines().rev().find_map(|l| serde_json::from_str::<Value>(l).ok()).unwrap_or_else(|| json!({"raw": text}));
    (v, out.status.code().unwrap_or(-1))
}

fn ms(v: &Value) -> String {
    match v.as_f64() {
        Some(x) => format!("{x:.1}"),
        None => "—".into(),
    }
}

fn hello_usage(core: &Core) -> (u64, u64, u64) {
    let v = as_json(&core.dispatch(req("GET", "api.spark.test", "/v1/usage", Some(SPK_TOKEN_MAX), b"")));
    let a = &v["apps"]["hello"];
    (a["calls"].as_u64().unwrap_or(0), a["cpu_us"].as_u64().unwrap_or(0), a["wall_us"].as_u64().unwrap_or(0))
}

pub fn load_part(core: &Core, addr: &str, c: &mut Check) {
    let lbl = label();
    println!("[servecheck] load part ({lbl}): the node's entry {addr}");
    let rps = num("SERVECHECK_LOAD_RPS", 100_000) as u32;
    core.set_dev_edge_rps(ACCOUNT, rps);
    let wasm = wat::parse_str(HELLO).unwrap_or_else(|e| die(e));
    let t = Instant::now();
    let r = core.dispatch(req("PUT", "api.spark.test", "/v1/apps/hello?type=wasm", Some(SPK_TOKEN_MAX), &wasm));
    c.check(&format!("load: deploy `hello` (account 10, Max, the entry's rate {rps}/s for the stand)"), r.status == 200 || r.status == 201, format!("{} {} ({} ms)", r.status, String::from_utf8_lossy(&r.body), t.elapsed().as_millis()));
    core.edge_tick();
    let (calls0, _, _) = hello_usage(core);

    // 2. the round trip
    let (rtt, _) = edgeload(&format!("{addr} rtt 20"));

    // 3. T4 at the entry: cold, then warm (a new TLS connection each)
    let (s, v, cold) = edge_call_once(addr, "hello", None, "", "");
    c.check("load: `hello` at the entry, its first call (cold) → 200 hello", s == 200 && v["raw"] == "hello", format!("{s} {v} ({cold} ms)"));
    let mut warm: Vec<f64> = Vec::new();
    let mut warm_bad = 0;
    for _ in 0..20 {
        let (s, v, ms) = edge_call_once(addr, "hello", None, "", "");
        if s == 200 && v["raw"] == "hello" {
            warm.push(ms);
        } else {
            warm_bad += 1;
        }
    }
    warm.sort_by(|a, b| a.total_cmp(b));
    c.check("load: 20 more calls (warm, a new TLS connection each) → 200", warm_bad == 0, format!("{} × 200, {warm_bad} other", warm.len()));
    let wp = |q: f64| warm.get(((warm.len().max(1) - 1) as f64 * q).round() as usize).copied();

    // 4. C1 / T9
    let clients = num("SERVECHECK_LOAD_CLIENTS", 500);
    let reqs = num("SERVECHECK_LOAD_REQS", 20);
    let sources = std::env::var("EDGELOAD_SRC").map(|s| s.split(',').filter(|x| !x.trim().is_empty()).count() as u64).unwrap_or(0).max(1);
    let at_once = num("SERVECHECK_LOAD_AT_ONCE", clients.min(IP_CONNS * sources).min(SOCKETS));
    if at_once < clients {
        println!(
            "[servecheck] load: {clients} clients, at most {at_once} at once — the entry takes {IP_CONNS} connections from one address ({sources} here: EDGELOAD_SRC) and {SOCKETS} in all; SERVECHECK_LOAD_AT_ONCE={clients} to try all at once"
        );
    }
    // EDGELOAD_HOLD_S (edge/edgeload.py): every connection held open till then, so all are open at the entry
    // together; a keep-alive request every 5 s meanwhile, so there are more than clients × reqs
    let hold = num("EDGELOAD_HOLD_S", 0);
    let (cl, rc) = edgeload(&format!("{addr} clients hello {clients} {reqs} {at_once}"));
    let sent = clients * reqs;
    let ok = cl["ok"].as_u64().unwrap_or(0);
    let held = cl["held"].as_u64().unwrap_or(0);
    let all = if hold == 0 { ok == sent } else { ok >= sent && Some(ok) == cl["requests"].as_u64() && held == clients };
    let what = if hold == 0 { String::new() } else { format!(", all {clients} open together {hold} s after the start") };
    c.check(
        &format!("load (C1/T9): {clients} HTTPS clients × {reqs} keep-alive requests, {at_once} at once{what} → every answer 200, no error"),
        rc == 0 && all && cl["errors"].as_object().is_some_and(|e| e.is_empty()),
        format!(
            "{} of {} × 200, codes {}, errors {}, {}{} ok/s, request p50 {} / p99 {} ms ({lbl})",
            ok,
            cl["requests"],
            cl["codes"],
            cl["errors"],
            if hold == 0 { String::new() } else { format!("{held} of {clients} open at the hold's end, ") },
            cl["rps"],
            ms(&cl["req_ms"]["p50"]),
            ms(&cl["req_ms"]["p99"])
        ),
    );

    // 5. T8
    let hs_at = num("SERVECHECK_LOAD_HS_AT_ONCE", 32);
    let hs_s = num("SERVECHECK_LOAD_HS_S", 30);
    let (hs, rc) = edgeload(&format!("{addr} handshakes {hs_at} {hs_s}"));
    c.check(
        &format!("load (T8): full TLS 1.3 handshakes, {hs_at} at a time for {hs_s} s → no error"),
        rc == 0 && hs["handshakes"].as_u64().unwrap_or(0) > 0,
        format!("{} handshakes, {}/s, errors {} ({lbl})", hs["handshakes"], hs["per_s"], hs["errors"]),
    );

    // 6. T3: what the entry reported (every 5 s), settled
    // the calls the node answered: all of them at most (a refusal at the entry may or may not be a call),
    // the 200s at least
    let answered = 1 + warm.len() as u64 + warm_bad + cl["requests"].as_u64().unwrap_or(0);
    let answered_200 = u64::from(s == 200) + warm.len() as u64 + ok;
    let t = Instant::now();
    let mut last = (0, 0, 0);
    loop {
        core.edge_tick();
        let u = hello_usage(core);
        if u.0 - calls0 >= answered || t.elapsed() > Duration::from_secs(120) {
            last = u;
            break;
        }
        if u == last && t.elapsed() > Duration::from_secs(30) {
            break;
        }
        last = u;
        std::thread::sleep(Duration::from_secs(3));
    }
    let counted = last.0 - calls0;
    c.check(
        "load (T3): the entry's calls of `hello` counted at the front = the answers the clients got (every 200 counted, none twice)",
        answered_200 <= counted && counted <= answered,
        format!("{counted} counted; {answered_200} × 200 of {answered} answered; in {:.0} s", t.elapsed().as_secs_f64()),
    );
    let per = |x: u64| if last.0 > 0 { format!("{:.0}", x as f64 / last.0 as f64) } else { "—".into() };

    // 7. the rows for the report
    let host = std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_default();
    let now = std::process::Command::new("date").args(["-u", "+%Y-%m-%d %H:%M UTC"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    println!("\n[servecheck] B4 load ({lbl}): the node's entry {addr}, client host {host}, {now}, client CPU {} / {} of its cores", cl["client_cpu"], hs["client_cpu"]);
    println!("| Metric | Value | Label |\n|---|---|---|");
    let row = |what: &str, val: String| println!("| {what} | {val} | {lbl} |");
    row("RTT to node entry (TCP connect × 20), p50 / min", format!("{} / {} ms", ms(&rtt["rtt_ms"]["p50"]), ms(&rtt["min_ms"])));
    row("T4 first `hello` call after deploy at entry (new TLS connection, incl. RTT)", format!("{cold:.1} ms"));
    row("T4 warm `hello` call × 20 (new TLS connection each), p50 / max", format!("{} / {} ms", wp(0.5).map_or("—".into(), |x| format!("{x:.1}")), wp(1.0).map_or("—".into(), |x| format!("{x:.1}"))));
    row(&format!("C1 {clients} HTTPS clients × {reqs} keep-alive requests, {at_once} concurrent: 200 / total / errors"), format!("{ok} / {} / {}", cl["requests"], cl["errors"]));
    if hold > 0 {
        row(&format!("C1 concurrent open at entry (at end of {hold} s hold)"), format!("{held} of {clients}"));
    }
    row("T9 `hello` calls/s (200 across run, incl. handshakes)", format!("{}", cl["rps"]));
    row("C1 request latency under load p50 / p99 / max", format!("{} / {} / {} ms", ms(&cl["req_ms"]["p50"]), ms(&cl["req_ms"]["p99"]), ms(&cl["req_ms"]["max"])));
    row("C1 TLS handshake under load p50 / p99", format!("{} / {} ms", ms(&cl["tls_ms"]["p50"]), ms(&cl["tls_ms"]["p99"])));
    row("C1 TCP connect under load p50 / p99 (entry queue wait)", format!("{} / {} ms", ms(&cl["tcp_ms"]["p50"]), ms(&cl["tcp_ms"]["p99"])));
    row(&format!("T8 full TLS 1.3 handshakes/s ({hs_at} concurrent, {hs_s} s; single-core entry)"), format!("{} ({} total, {} errors)", hs["per_s"], hs["handshakes"], hs["errors"]));
    row("T8 handshake p50 / p99", format!("{} / {} ms", ms(&hs["tls_ms"]["p50"]), ms(&hs["tls_ms"]["p99"])));
    row("T3 cell CPU per `hello` call (node entry report)", format!("{} us ({} calls)", per(last.1), last.0));
    row("T3 wall time per `hello` call in cell", format!("{} us", per(last.2)));
    println!();
}
