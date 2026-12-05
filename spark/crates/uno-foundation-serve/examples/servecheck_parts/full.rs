// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The restart on a full disk (scripts/stand/README.md runs 104, 109, 141): `SERVECHECK_FULL=1`.
//!
//! The run before (`SERVECHECK_KV_QUERY=1 SERVECHECK_KV_QUERY_MB=200`: 103, 108, 140) filled the
//! node's data to its ceiling at its end and left two marks for this run, written just before the
//! fill: account [`MARK_ACCOUNT`]'s KV key [`MARK_KEY`] over the data link names the account the
//! fill wrote (`SERVECHECK_FULL_KV_ACCOUNT` overrides it: a disk filled before the marks, take the
//! number from that run's `kv query: account N`), and `kvapp`'s env.KV key [`APP_MARK_KEY`]
//! (account 7). This run expects, nothing written by it counted as a failure:
//!
//! * the node came up from its journal: the console has the guardian's replay, no `PANIC`, no
//!   `compaction incomplete`, its ceiling line at ≥ 900‰; a heartbeat `data at N‰` ≥ 900;
//! * reads 200: two of the fill's keys over the data link, the account's query `limit 10` → 10
//!   rows; the app's mark through the gateway's path and through the node's entry;
//! * a write that grows the data (1 MiB) → `507 storage_full` on the data link, `limit` to the
//!   app on the gateway's path and at the node's entry; the seed's own writes are 200 or 507;
//! * a delete goes on at the ceiling (docs/M6_LITE.md «The node's ceiling»: reads, deletes,
//!   writes of the same size or smaller go on): one of the fill's keys (a different one each run)
//!   → 200, then 404;
//! * the guardian did not start again during the run (one replay line, still no `PANIC`).
//!
//! No `unwrap` on the node's answers on this path: a refusal is a check's FAIL, not a panic.
use super::{Check, SPK_TOKEN, SPK_TOKEN_PLUS, as_json, die, edge_call, req, results, stand};
use serde_json::{Value, json};
use spark_gw::data_link::DataLink;
use spark_gw::kv_http::wire;
use spark_serve::core::Core;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The account whose KV names the fill's account (a number nobody else uses: the KV suite's are
/// 1 000 000+, the move's 3 000 000+, the fill's 5 000 000+).
pub const MARK_ACCOUNT: u64 = 4_999_999;
pub const MARK_KEY: &str = "full/kv-query-account";
/// `kvapp`'s (account 7) env.KV key written before the fill.
pub const APP_MARK_KEY: &str = "full/mark";
/// A write that grows the data by far more than any room a few restart runs' deletes free.
const GROW: usize = 1 << 20;

pub fn on() -> bool {
    stand::on("SERVECHECK_FULL")
}

/// The account `stand::kv_query_part` fills (its own formula, kept in step with it).
pub fn kv_query_account(now: u64) -> u64 {
    5_000_000 + now / 1000 % 1_000_000
}

/// A data link of this process, up (the seed's way): the front's is given up before this one.
pub fn data_link(addr: &str) -> Arc<DataLink> {
    let repl = std::env::var("SPARK_REPL_LOCAL").ok().filter(|v| !v.is_empty());
    let link = DataLink::new(addr, repl.as_deref()).unwrap_or_else(|e| die(e));
    let t0 = Instant::now();
    while !link.maintain() {
        if t0.elapsed() > Duration::from_secs(180) {
            die("the data link did not come up in 180 s");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    link
}

/// One KV request over the data link as `LinkKv` sends it, with the node's status and error code
/// in hand. Strict copy's `503 copy_unavailable` (a new session: the copy catches up) is waited out
/// for up to 180 s; a write to a namespace not there yet creates it first.
fn kv_raw(link: &Arc<DataLink>, account: u64, ns: &str, r: &wire::Request) -> Result<(u16, String, Vec<u8>), String> {
    let send = |r: &wire::Request| -> Result<(u16, String, Vec<u8>), String> {
        let now_ms = super::now_ms();
        let mut hs = vec![
            ("x-uno-account".to_string(), account.to_string()),
            ("x-uno-now".to_string(), now_ms.to_string()),
            (spark_gw::kv_link::KV_BYTES_HEADER.to_string(), u64::MAX.to_string()),
            (spark_gw::kv_link::KV_VALUE_MAX_HEADER.to_string(), (1u64 << 20).to_string()),
        ];
        let body = match &r.body {
            wire::Body::Json(j) => {
                hs.push(("content-type".into(), "application/json".into()));
                j.to_string().into_bytes()
            }
            wire::Body::Bytes(b) => b.clone(),
            wire::Body::None => Vec::new(),
        };
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        let head = json!({"method": r.method, "path": path, "query": query, "headers": hs}).to_string().into_bytes();
        let (h, b) = link.guardian_room(head, body, Duration::from_secs(60), r.cap.max(64 << 10)).map_err(|e| format!("the data link: {e:?}"))?;
        let st = serde_json::from_slice::<Value>(&h).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
        let code = if (200..300).contains(&st) { String::new() } else { spark_gw::console::http::error_code(&b) };
        Ok((st, code, b))
    };
    let t = Instant::now();
    let mut created = false;
    loop {
        let (st, code, b) = send(r)?;
        if st == 503 && code == "copy_unavailable" && t.elapsed() < Duration::from_secs(180) {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        if !created && wire::verdict(r.op, st, &code) == wire::Verdict::NsMissing {
            created = true;
            send(&wire::create_ns(ns))?;
            continue;
        }
        return Ok((st, code, b));
    }
}

fn shown(st: u16, code: &str, b: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(b).chars().take(200).collect();
    if code.is_empty() { format!("{st} {text}") } else { format!("{st} {code}: {text}") }
}

// ---------------------------------------------------------------- the run that fills (103, 140)

/// Before the fill, with the front up: `kvapp`'s env.KV mark (the gateway's path).
pub fn mark_app(core: &Core, now: u64, c: &mut Check) {
    let value = format!("written before the fill, run {now}");
    let ops = json!({"ops": [{"op": "kv_put", "key": APP_MARK_KEY, "value": value}]}).to_string();
    let mut r = Vec::new();
    for _ in 0..3 {
        let resp = core.dispatch(req("POST", "kvapp.spark.test", "/", None, ops.as_bytes()));
        r = results(&as_json(&resp));
        if !r.first().is_some_and(|x| x["error"] == "cpu_limit") {
            break;
        }
    }
    c.check(
        &format!("full: the restart run's mark — `kvapp`'s env.KV key {APP_MARK_KEY} written before the fill (gateway path)"),
        r.first().is_some_and(|x| x["ok"].is_u64()),
        format!("{r:?}"),
    );
}

/// Before the fill, on the link it writes over: which account it fills.
pub fn mark_link(link: &Arc<DataLink>, now: u64, c: &mut Check) {
    let a = kv_query_account(now);
    let r = kv_raw(link, MARK_ACCOUNT, "default", &wire::put("default", MARK_KEY, a.to_string().as_bytes(), None, None));
    c.check(
        &format!("full: the restart run's mark — account {MARK_ACCOUNT}'s KV {MARK_KEY} = the account the fill writes ({a}), over the data link"),
        matches!(&r, Ok((st, _, _)) if (200..300).contains(st)),
        match &r {
            Ok((st, code, b)) => shown(*st, code, b),
            Err(e) => e.clone(),
        },
    );
}

// ---------------------------------------------------------------- the restart run (104, 141)

/// The serial console (`SERVECHECK_SERIAL`, netcheck sets it).
fn console() -> Option<String> {
    let p = std::env::var("SERVECHECK_SERIAL").ok().filter(|v| !v.is_empty())?;
    std::fs::read(&p).ok().map(|t| String::from_utf8_lossy(&t).into_owned())
}

/// The guardian's starts (its replay lines) and the console's `PANIC` / `compaction incomplete`.
fn starts(text: &str) -> (usize, usize, usize) {
    let replays = text.lines().filter(|l| l.contains("GUARDIAN|FND: data link: journal replayed") || l.contains("GUARDIAN|FND: replay:")).count();
    let panics = text.lines().filter(|l| l.contains("PANIC")).count();
    let incomplete = text.lines().filter(|l| l.contains("compaction incomplete")).count();
    (replays, panics, incomplete)
}

/// `… — N‰; past it …` of the ceiling line, `data at N‰` of a heartbeat.
fn permille(line: &str, after: &str) -> Option<u64> {
    let rest = &line[line.find(after)? + after.len()..];
    rest.split('‰').next()?.trim().parse().ok()
}

/// At the start of the seed: the node came up from its journal at its ceiling.
pub fn boot_checks(c: &mut Check) -> usize {
    let Some(mut text) = console() else {
        c.check("full: the node's console (SERVECHECK_SERIAL)", false, "not set or not readable");
        return 0;
    };
    // The seed starts once the broker listens; the guardian may still be replaying a full journal
    // (run 141 on the emulator: no replay line yet at the seed's start) — wait for it, 300 s at most.
    let t0 = std::time::Instant::now();
    while starts(&text).0 == 0 && starts(&text).1 == 0 && t0.elapsed() < Duration::from_secs(300) {
        std::thread::sleep(Duration::from_secs(2));
        text = console().unwrap_or(text);
    }
    if t0.elapsed() >= Duration::from_secs(2) {
        println!("  full: the guardian's replay line came {} s after the seed's start", t0.elapsed().as_secs());
    }
    let (replays, panics, incomplete) = starts(&text);
    let ceiling = text.lines().rev().find(|l| l.contains("GUARDIAN|FND: store: the node's data ceiling:")).map(str::to_string);
    let fill = ceiling.as_deref().and_then(|l| permille(l, " KiB — "));
    let replayed = text.lines().rev().find(|l| l.contains("journal replayed")).unwrap_or("").trim().to_string();
    c.check(
        "full: the guardian came up from the full disk's journal — one replay, no PANIC, no «compaction incomplete», its ceiling line at ≥ 900‰",
        replays == 1 && panics == 0 && incomplete == 0 && fill.is_some_and(|f| f >= 900),
        format!("replays {replays} ({replayed}), PANIC {panics}, compaction incomplete {incomplete}, data at {fill:?}‰ at the start"),
    );
    replays
}

/// The fill's account: `SERVECHECK_FULL_KV_ACCOUNT`, else the mark.
fn fill_account(link: &Arc<DataLink>) -> Result<u64, String> {
    if let Some(a) = std::env::var("SERVECHECK_FULL_KV_ACCOUNT").ok().and_then(|v| v.trim().parse().ok()) {
        return Ok(a);
    }
    match kv_raw(link, MARK_ACCOUNT, "default", &wire::get("default", MARK_KEY))? {
        (200, _, b) => String::from_utf8_lossy(&b).trim().parse().map_err(|_| format!("the mark reads {:?}", String::from_utf8_lossy(&b))),
        (st, code, b) => Err(format!(
            "no mark ({}); a disk filled before the marks: SERVECHECK_FULL_KV_ACCOUNT=<N of the filling run's `kv query: account N`>",
            shown(st, &code, &b)
        )),
    }
}

/// The fill's key `k/{i}` (`stand::kv_query_part`: batches of 128, one in 8 in `other`).
fn fill_key(i: usize) -> (&'static str, String) {
    (if (i / 128).is_multiple_of(8) { "other" } else { "default" }, format!("k/{i:07}"))
}

/// In the seed (its data link, before the front): reads of the fill and a growing write.
/// Answers the fill's account for [`end_part`].
pub fn link_part(link: &Arc<DataLink>, now: u64, c: &mut Check) -> Option<u64> {
    let a = match fill_account(link) {
        Ok(a) => a,
        Err(e) => {
            c.check("full: the fill's account (the mark of the filling run, or SERVECHECK_FULL_KV_ACCOUNT)", false, e);
            return None;
        }
    };
    println!("[servecheck] full: the fill's account {a}");
    // reads: the fill's first key (`other`) and one of `default`
    let mut got = Vec::new();
    for i in [0usize, 128] {
        let (ns, key) = fill_key(i);
        let r = kv_raw(link, a, ns, &wire::get(ns, &key));
        let ok = matches!(&r, Ok((200, _, b)) if String::from_utf8_lossy(b).contains(&format!("-{i}-")));
        got.push((ok, format!("{ns}/{key} → {}", match &r { Ok((st, code, b)) => shown(*st, code, &b[..b.len().min(24)]), Err(e) => e.clone() })));
    }
    c.check(
        &format!("full: reads at the ceiling — the fill's keys over the data link (account {a}) → 200 with their values"),
        got.iter().all(|g| g.0),
        got.iter().map(|g| g.1.as_str()).collect::<Vec<_>>().join(" | "),
    );
    // the account's query
    let hs: Vec<(String, String)> = [("x-uno-account", a.to_string()), ("x-uno-app", "kvq".into()), ("x-uno-invocation", "servecheck-full".into()), ("x-uno-ceiling", format!("read:kv:{a}")), ("x-uno-now", now.to_string()), ("content-type", "application/json".into())]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    let head = json!({"method": "POST", "path": format!("/internal/space/kv%3A{a}/query"), "query": "", "headers": hs}).to_string().into_bytes();
    let t = Instant::now();
    let (st, rows, why) = match link.guardian_room(head, json!({"table": "kv", "limit": 10}).to_string().into_bytes(), Duration::from_secs(120), 16 << 20) {
        Ok((h, b)) => {
            let st = serde_json::from_slice::<Value>(&h).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
            let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
            (st, v["rows"].as_array().map_or(0, |r| r.len()), if st == 200 { String::new() } else { v.to_string().chars().take(200).collect() })
        }
        Err(e) => (0, 0, format!("{e:?}")),
    };
    c.check(
        "full: POST /v1/spaces/kv:<acc>/query limit 10 at the ceiling → 200 with 10 rows",
        st == 200 && rows == 10,
        format!("{st} {rows} rows ({} ms) {why}", t.elapsed().as_millis()),
    );
    // a write that grows the data
    let r = kv_raw(link, a, "default", &wire::put("default", &format!("full/grow-{now}"), &vec![b'g'; GROW], None, None));
    c.check(
        "full: a write that grows the data (1 MiB) over the data link → 507 storage_full, nothing written",
        matches!(&r, Ok((507, code, _)) if code == "storage_full"),
        match &r {
            Ok((st, code, b)) => shown(*st, code, b),
            Err(e) => e.clone(),
        },
    );
    Some(a)
}

/// With the front up: the apps read at the ceiling and get `limit` for a growing write.
pub fn app_part(core: &Core, edge: Option<&str>, now: u64, c: &mut Check) {
    let path = std::env::var("SERVECHECK_HOSTFNS").unwrap_or_else(|_| "build/sel4-x86_64/hostfns.wasm".into());
    let Ok(wasm) = std::fs::read(&path) else {
        c.check("full: the test guest hostfns.wasm (SERVECHECK_HOSTFNS)", false, format!("{path}: not readable"));
        return;
    };
    for (name, token) in [("kvapp", SPK_TOKEN), ("kvplus", SPK_TOKEN_PLUS)] {
        let r = core.dispatch(req("PUT", "api.spark.test", &format!("/v1/apps/{name}?type=wasm"), Some(token), &wasm));
        c.check(&format!("full: deploy hostfns as `{name}` on the full node"), r.status == 200 || r.status == 201, format!("{} {}", r.status, String::from_utf8_lossy(&r.body).chars().take(200).collect::<String>()));
    }
    // a cold cell under TCG can be over Free's 10 ms of CPU: tried up to 3 times, said
    let gw = |app: &str, ops: Value| -> Vec<Value> {
        let body = json!({"ops": ops}).to_string();
        let mut r = Vec::new();
        for i in 0..3 {
            let resp = core.dispatch(req("POST", &format!("{app}.spark.test"), "/", None, body.as_bytes()));
            let v = as_json(&resp);
            eprintln!("  gw {app} → {} {}", resp.status, v.to_string().chars().take(300).collect::<String>());
            r = results(&v);
            if !r.first().is_some_and(|x| x["error"] == "cpu_limit") {
                break;
            }
            println!("[servecheck] full: `{app}` hit cpu_limit (emulator), try {}", i + 2);
        }
        r
    };
    let ed = |addr: &str, app: &str, ops: Value| -> (u16, Vec<Value>) {
        let body = json!({"ops": ops}).to_string();
        let mut out = (0, Vec::new());
        for i in 0..3 {
            let (s, v, _) = edge_call(addr, app, None, "", &body);
            out = (s, results(&v));
            if !out.1.first().is_some_and(|x| x["error"] == "cpu_limit") {
                break;
            }
            println!("[servecheck] full: `{app}` at the entry hit cpu_limit (emulator), try {}", i + 2);
        }
        out
    };
    let mark_ok = |r: &[Value]| r.first().and_then(|x| x["ok"].as_str()).is_some_and(|s| s.starts_with("written before the fill"));
    let get = json!([{"op": "kv_get", "key": APP_MARK_KEY}]);
    let r = gw("kvapp", get.clone());
    c.check(&format!("full: env.KV read at the ceiling, gateway path — `kvapp`'s {APP_MARK_KEY} from before the fill"), mark_ok(&r), format!("{r:?}"));
    let grow = json!([{"op": "kv_put_fill", "key": format!("full/grow-{now}"), "len": GROW}]);
    let r = gw("kvplus", grow.clone());
    c.check("full: env.KV write that grows the data (1 MiB, Plus), gateway path → limit", r.first().is_some_and(|x| x["err"] == "limit"), format!("{r:?}"));
    let Some(addr) = edge else { return };
    let (s, r) = ed(addr, "kvapp", get);
    c.check(&format!("full: env.KV read at the ceiling, the node's entry — `kvapp`'s {APP_MARK_KEY}"), s == 200 && mark_ok(&r), format!("{s} {r:?}"));
    let (s, r) = ed(addr, "kvplus", grow);
    c.check("full: env.KV write that grows the data (1 MiB, Plus), the node's entry → limit", s == 200 && r.first().is_some_and(|x| x["err"] == "limit"), format!("{s} {r:?}"));
}

/// The last step, on a link of its own (the front stopped): a delete at the ceiling, a heartbeat
/// at ≥ 900‰, no new start of the guardian.
pub fn end_part(link: &Arc<DataLink>, account: Option<u64>, replays0: usize, now: u64, c: &mut Check) {
    if let Some(a) = account {
        // a key of 1.1–1.6 KiB (one in 16 of the fill), another one each run; the fill wrote
        // ~90 000 keys before its 507 (runs 103, 140), these are within the first 64 000
        let i = 16 * (now / 1000 % 4000) as usize;
        let (ns, key) = fill_key(i);
        let before = kv_raw(link, a, ns, &wire::get(ns, &key));
        let del = kv_raw(link, a, ns, &wire::delete(ns, &key));
        let after = kv_raw(link, a, ns, &wire::get(ns, &key));
        let st = |r: &Result<(u16, String, Vec<u8>), String>| match r {
            Ok((st, code, _)) => format!("{st} {code}"),
            Err(e) => e.clone(),
        };
        c.check(
            &format!("full: a delete at the ceiling goes on — the fill's {ns}/{key} → 200, then get → 404"),
            matches!(&before, Ok((200, _, _))) && matches!(&del, Ok((st, _, _)) if (200..300).contains(st)) && matches!(&after, Ok((404, _, _))),
            format!("get {} | delete {} | get {}", st(&before), st(&del), st(&after)),
        );
    }
    // a heartbeat (one a minute) with `data at N‰`
    let t = Instant::now();
    let beat = loop {
        // the console wraps the long heartbeat line: `, data at N‰ …` can be the next line (104, 11.11)
        let last = console().and_then(|t| {
            let ls: Vec<&str> = t.lines().collect();
            (0..ls.len()).rev().filter(|&i| ls[i].contains("GUARDIAN|FND: heartbeat")).map(|i| format!("{}{}", ls[i], ls.get(i + 1).copied().unwrap_or(""))).find(|l| l.contains("data at "))
        });
        if last.is_some() || t.elapsed() > Duration::from_secs(90) {
            break last;
        }
        std::thread::sleep(Duration::from_secs(2));
    };
    let fill = beat.as_deref().and_then(|l| permille(l, "data at "));
    c.check("full: the guardian's heartbeat says data at ≥ 900‰ of the ceiling", fill.is_some_and(|f| f >= 900), format!("{fill:?}‰ ({})", beat.as_deref().map_or("no heartbeat in 90 s", |l| l.trim())));
    let (replays, panics, incomplete) = console().map_or((0, 0, 0), |t| starts(&t));
    c.check(
        "full: the guardian did not start again during the run (still one replay, no PANIC, no «compaction incomplete»)",
        replays == replays0 && replays == 1 && panics == 0 && incomplete == 0,
        format!("replays {replays0} → {replays}, PANIC {panics}, compaction incomplete {incomplete}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // the guardian's lines as run 104 (11.11, emulator) printed them
    const CONSOLE: &str = "STORAGE|FND: journal open: 31 segments of 16384 KiB, mirror slots 2052 KiB, largest batch 2093008 bytes (the rings' frame: 2097130); last record 1157, durable 1157; waiting for the Guardian's Hello (replay is read then)
GUARDIAN|FND: store: the node's data ceiling: view 104857 KiB of heap (keys at 160 B each over their bytes), snapshot 126976 KiB (a quarter of the journal); now 104369 keys, 88549 KiB — 999‰; past it writes that grow the data are refused (507 storage_full), reads go on
GUARDIAN|FND: data link: journal replayed (148 batches) from the Storage PD
GUARDIAN|FND: heartbeat 603 s: session Some(281474976710658), 1052 requests, 2 sessions, 1 link downs, 0 broker restarts, 0 bad messages, 873 answers waited for the copy, 5 not held for a keeper away, 0 held back for the broker, heap 12345 KiB, data at 998‰ of the ceiling
";

    #[test]
    fn the_console_lines_read() {
        assert_eq!(starts(CONSOLE), (1, 0, 0));
        let ceiling = CONSOLE.lines().find(|l| l.contains("the node's data ceiling:")).unwrap();
        assert_eq!(permille(ceiling, " KiB — "), Some(999));
        let beat = CONSOLE.lines().find(|l| l.contains("heartbeat")).unwrap();
        assert_eq!(permille(beat, "data at "), Some(998));
        let bad = format!("{CONSOLE}GUARDIAN|FND: store: compaction incomplete (x): y; the node runs\nGUARDIAN|FND: PANIC heap\n");
        assert_eq!(starts(&bad), (1, 1, 1));
    }

    #[test]
    fn the_fill_keys_are_where_the_step_wrote_them() {
        assert_eq!(fill_key(0), ("other", "k/0000000".to_string()));
        assert_eq!(fill_key(128), ("default", "k/0000128".to_string()));
        assert_eq!(fill_key(1024), ("other", "k/0001024".to_string()));
        assert_eq!(kv_query_account(1_794_427_189_854), 5_427_189);
    }
}
