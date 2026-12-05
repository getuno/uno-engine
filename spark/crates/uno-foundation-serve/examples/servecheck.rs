// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! (6b) live: spark-serve over the seL4 stand (owner: foundation; docs/DATA_LINK.md §5.2 (6b)).
//! Meant for `cell-system/scripts/netcheck.py gw` with `SPARK_GW=<this example>`: it gets
//! `--cell remote link:HOST:PORT`, `SPARK_LINK_KEY` and `SPARK_CELL_DATA` from netcheck.
//!
//!   1. Seed (the data link alone, as datacheck): the space `shop:main` with a permit-all Cedar
//!      policy and a JS op `bump`, a row, created vouched for account 7 — the account of the `shop`
//!      apps (a space belongs to the account that created it); the link is then given up — the
//!      broker keeps one data session, and spark-serve's own takes it over.
//!   2. A spark-serve `Core` in this process, as `spark-serve` builds it from the environment:
//!      `SPARK_CELL` = the stand, `SPARK_CELL_DATA`, `SPARK_SPACE_URL=cell`, `FND_OPRUN_CWASM` +
//!      `FND_OPRUN_SIGNED`, `SPARK_REPL_LOCAL` (optional), the wasm builder with the pinned wasmtime
//!      CLI (`SPARK_WASMTIME_CLI`) for `x86_64-unknown-none`, signed with the suites' TEST key (the
//!      image trusts it). The keeper thread is a loop of `link_tick`.
//!   3. An app (WAT) that imports `space_query` / `space_op` / `space_head` on `shop:main`, deployed
//!      with the ceiling `read:shop:main, op:shop/insert, op:shop/bump`; called with a user's ticket
//!      (`SERVECHECK_TICKET`, read+op on shop:main): head, query, the built-in `insert`, the custom
//!      op `bump` (from a cell: the guardian asks the manager for an op cell while the app's cell
//!      waits — the nested case), a read-only app's op → 403, an app without a ticket line → denied,
//!      an app of account 8 with the same ceiling → refused (the space is account 7's).
//!      The data link's request counter before/after tells whether the calls took the local route
//!      (manager → guardian on the node) or the gateway's.
//!   4. With `SPARK_EDGE_ADDR` (netcheck sets it for an image with the edge PD, SPARK_EDGE=1): the
//!      same apps from the internet — HTTPS to `<app>.spark.test` on the edge's port 443, the user's
//!      ticket as `Authorization: Bearer` (`edge/cellcheck.py … req`): head, query, insert, `bump`
//!      (the op's cell nested while the edge request's cell waits), the edge's row read back on the
//!      gateway's path, refused Biscuits (`SERVECHECK_TICKET_EXPIRED`, `SERVECHECK_TICKET_WRONG_SPACE`),
//!      ceilings, another app with spoofed `x-uno-*` headers, no route to `fnd-oprun`; the data
//!      link's counter must not move (docs/EDGE_CELLS.md, results/edge-data-20261110.md).
//!   5. env.KV on the node (spark-serve runs `SPARK_KV=cell`): in step 1, over the seed's
//!      data link, the gateway's KV behaviour suite and its batch suite (`spark_gw::kv_http::suite`)
//!      against the node's guardian (fresh accounts every run); then the test guest `hostfns`
//!      (`SERVECHECK_HOSTFNS`, default build/sel4-x86_64/hostfns.wasm) deployed as `kvapp`
//!      (account 7) and `kvother` (account 8): with the edge, what the gateway's path writes the
//!      edge reads and back, versions/CAS, TTL, list, incr, a namespace outside the binding refused,
//!      account 8 sees none of account 7's keys, the data link carries none of the edge's KV calls;
//!      a counter `boots` survives the reboot (`SERVECHECK_KV_BOOT=N`: the run expects N).
//!      The move of an account's KV (docs/KV_MIGRATION.md), in step 1: a fresh account's
//!      keys in a gateway KV of this process (`SnapKv`, what production runs) — 2 000 small keys,
//!      every tenth with a TTL, two values of 1 MiB, a `_run` key — moved to the node's guardian
//!      while two writers write, then back; nothing lost, versions and expiries kept.
//!   7. The build machine's stand steps, each off unless its variable is set
//!      (`SERVECHECK_KV_QUERY`, `SERVECHECK_U1`, `SERVECHECK_LINE_CUTS`, `SERVECHECK_REWARM`): see servecheck_parts/stand.rs.
//!      `SERVECHECK_KV_QUERY` (it may fill the node to its ceiling) is the run's last step, over a data
//!      link of its own once the front has stopped; it leaves marks for the restart run first.
//!   8. Stage B4 (docs/HW_STAGE_B_SPLIT.md §1): `--remote HOST[:LINK]` / `SERVECHECK_NODE` — the node on the
//!      network instead of netcheck's QEMU (servecheck_parts/remote.rs); `SERVECHECK_LOAD=1` — the load at the
//!      node's entry, 500 HTTPS clients, TLS handshakes a second, T3/T4/T8/T9 (servecheck_parts/load.rs).
//!   9. `SERVECHECK_FULL=1`: the restart on that full disk (servecheck_parts/full.rs) — the seed's
//!      writes may get 507, then only the full disk's checks (replay, reads 200, growing writes 507 /
//!      `limit`, a delete, the heartbeat); parts 3-8 and the KV suite skipped.
//!
//! Exit 0 when every expectation holds; round trips are printed (labelled `SERVECHECK_LABEL`, default emulator).
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use spark_gw::backends::KvQuota;
use spark_gw::data_link::DataLink;
use spark_serve::config::Config;
use spark_serve::core::{Core, Req, Resp};

#[path = "servecheck_parts/stand.rs"]
mod stand;
#[path = "servecheck_parts/remote.rs"]
mod remote;
#[path = "servecheck_parts/load.rs"]
mod load;
#[path = "servecheck_parts/full.rs"]
mod full;

const SPK_TOKEN: &str = "spk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// Account 8's token: another customer on the same node (step 5).
const SPK_TOKEN_OTHER: &str = "spk_cccccccccccccccccccccccccccccccccccccccc";
/// Account 9's token, a paid plan (Plus): the node's timers of a paid app (step 6).
const SPK_TOKEN_PLUS: &str = "spk_dddddddddddddddddddddddddddddddddddddddd";
/// Account 10's token, plan Max: the load part's `hello` (servecheck_parts/load.rs).
const SPK_TOKEN_MAX: &str = "spk_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const TARGET: &str = "x86_64-unknown-none";

/// The app: body = one letter + JSON. `q` → space_query, `o` → space_op, `h` → space_head on
/// shop:main; answers the guardian's JSON or the host call's error code as one digit.
const APP: &str = r#"(module
  (import "spark" "buf_len" (func $buf_len (param i32) (result i64)))
  (import "spark" "buf_read" (func $buf_read (param i32 i32 i32 i32) (result i64)))
  (import "spark" "req_body" (func $req_body (result i64)))
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (import "spark" "space_query" (func $sq (param i32 i32 i32 i32) (result i64)))
  (import "spark" "space_op" (func $so (param i32 i32 i32 i32) (result i64)))
  (import "spark" "space_head" (func $sh (param i32 i32) (result i64)))
  (memory (export "memory") 2)
  (data (i32.const 0) "{\22status\22:200}")
  (data (i32.const 32) "shop:main")
  (func $reply (param $p i32) (param $l i32)
    (drop (call $respond (i32.const 0) (i32.const 14) (local.get $p) (local.get $l))))
  (func (export "spark_handle") (result i32)
    (local $h i64) (local $n i32) (local $c i32)
    (local.set $h (call $req_body))
    (if (i64.ge_s (local.get $h) (i64.const 0)) (then
      (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
      (if (i32.gt_u (local.get $n) (i32.const 16384)) (then (local.set $n (i32.const 16384))))
      (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 4096) (local.get $n)))))
    (if (i32.gt_u (local.get $n) (i32.const 0)) (then (local.set $c (i32.load8_u (i32.const 4096)))))
    (local.set $h (i64.const -2))
    (if (i32.eq (local.get $c) (i32.const 113))
      (then (local.set $h (call $sq (i32.const 32) (i32.const 9) (i32.const 4097) (i32.sub (local.get $n) (i32.const 1))))))
    (if (i32.eq (local.get $c) (i32.const 111))
      (then (local.set $h (call $so (i32.const 32) (i32.const 9) (i32.const 4097) (i32.sub (local.get $n) (i32.const 1))))))
    (if (i32.eq (local.get $c) (i32.const 104))
      (then (local.set $h (call $sh (i32.const 32) (i32.const 9)))))
    (if (i64.lt_s (local.get $h) (i64.const 0)) (then
      (i32.store8 (i32.const 200) (i32.add (i32.const 48) (i32.wrap_i64 (i64.sub (i64.const 0) (local.get $h)))))
      (call $reply (i32.const 200) (i32.const 1))
      (return (i32.const 0))))
    (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
    (if (i32.gt_u (local.get $n) (i32.const 32768)) (then (local.set $n (i32.const 32768))))
    (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 32768) (local.get $n)))
    (call $reply (i32.const 32768) (local.get $n))
    (i32.const 0)))
"#;

const SHOP_DEF: &str = r#"{"tables":{"accounts":{"columns":{"balance":"int"}}},"policy":"permit(principal, action, resource);","ops":{"bump":{"reads":["accounts/{id}"],"writes":["accounts/{id}.balance"],"lang":"js","code":"export function check({ args, rows }) { if (!rows[`accounts/${args.id}`]) return 'no_such_account'; if (!Number.isInteger(args.by)) return 'bad_amount'; return true; }\nexport function apply({ args, rows }) { const r = rows[`accounts/${args.id}`]; return { [`accounts/${args.id}`]: { balance: r.balance + args.by } }; }"}}}"#;

struct Check {
    fails: u32,
}

impl Check {
    fn check(&mut self, what: &str, ok: bool, got: impl std::fmt::Display) {
        println!("[servecheck] {} - {what}: {got}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            self.fails += 1;
        }
    }
}

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("servecheck: {m}");
    std::process::exit(2)
}

fn env(k: &str) -> String {
    std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| die(format!("{k} is required")))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Step 1: the space and a row, over the data link alone (vouched as the gateway does).
fn seed(addr: &str, now: u64, row: &str, c: &mut Check) -> Seeded {
    // The node's copy reaches its keeper only through the gateway's link. Without the tunnel the copy
    // stays "not connected" and, in degrade, every answer (reads too) waits out its timeout (1 s) —
    // the KV move's round trips measured that, not the node. Same keeper address spark-serve gets.
    let repl = std::env::var("SPARK_REPL_LOCAL").ok().filter(|v| !v.is_empty());
    let link = DataLink::new(addr, repl.as_deref()).unwrap_or_else(|e| die(e));
    let t0 = Instant::now();
    while !link.maintain() {
        if t0.elapsed() > Duration::from_secs(180) {
            die("the data link did not come up in 180 s");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let nows = now.to_string();
    let req = |method: &str, path: &str, ceiling: &str, body: &str| -> (u16, Value) {
        // Account 7: the `shop` apps' (SPK_TOKEN). A space is its creator's account's, and only that
        // account's functions reach it.
        let hs: Vec<(String, String)> = [("x-uno-account", "7"), ("x-uno-app", "seed"), ("x-uno-invocation", "servecheck-seed"), ("x-uno-ceiling", ceiling), ("x-uno-now", nows.as_str()), ("content-type", "application/json")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let head = json!({"method": method, "path": path, "query": "", "headers": hs}).to_string().into_bytes();
        // strict copy: right after the link is up the node may still be seeding its keeper (a new chain:
        // the whole store, ~10 MB in the emulator) — the first writes get 503 copy_unavailable "retry",
        // as a client would; retried here for up to 180 s (run 102 of 11.11: copy switched on a disk without it).
        let t = Instant::now();
        loop {
            let (st, b) = match link.guardian(head.clone(), body.as_bytes().to_vec(), Duration::from_secs(60)) {
                Ok((h, b)) => {
                    let st = serde_json::from_slice::<Value>(&h).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
                    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
                }
                Err(e) => (0, json!(format!("{e:?}"))),
            };
            if st == 503 && b["error"] == "copy_unavailable" && t.elapsed() < Duration::from_secs(180) {
                println!("  seed: {method} {path} → 503 copy_unavailable after {:?}: the copy is catching up, again in 2 s", t.elapsed());
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            break (st, b);
        }
    };
    // `SERVECHECK_FULL=1` (servecheck_parts/full.rs): the node restarted on a full disk — the seed's
    // writes may be refused at the ceiling (507 storage_full), as any write that grows the data.
    let full = full::on();
    let replays = if full { full::boot_checks(c) } else { 0 };
    let at_ceiling = |s: u16, b: &Value| full && s == 507 && b["error"] == "storage_full";
    let (s, b) = req("PUT", "/internal/space/shop%3Amain", "space:create:shop, read:shop:main", SHOP_DEF);
    c.check(if full { "seed: PUT shop:main → 200, or 507 storage_full at the ceiling (full disk)" } else { "seed: PUT shop:main (Cedar permit-all, JS op bump) → 200" }, s == 200 || at_ceiling(s, &b), format!("{s} {b}"));
    let (s, b) = req("POST", "/internal/space/shop%3Amain/op", "op:shop/insert, read:shop:main", &format!(r#"{{"id":"seed-{now}","op":"insert","args":{{"table":"accounts","id":"{row}","row":{{"balance":10}}}}}}"#));
    c.check(if full { "seed: insert the row → 200, or 507 storage_full at the ceiling (full disk)" } else { "seed: insert the row → 200" }, s == 200 || at_ceiling(s, &b), format!("{s} {b}"));
    // Vouch tickets: a `vouch:` ticket the node did not seal is nobody's (public /v1 over the data link), and an
    // owner is written once (`/internal/owners`, the release tool's route).
    let call = |method: &str, path: &str, auth: Option<&str>, body: &str| -> (u16, Value) {
        let mut hs = vec![("x-uno-now".to_string(), nows.clone()), ("content-type".to_string(), "application/json".to_string())];
        if let Some(a) = auth {
            hs.push(("authorization".into(), format!("Bearer {a}")));
        }
        let head = json!({"method": method, "path": path, "query": "", "headers": hs}).to_string().into_bytes();
        // strict copy: right after the link is up the node may still be seeding its keeper (a new chain:
        // the whole store, ~10 MB in the emulator) — the first writes get 503 copy_unavailable "retry",
        // as a client would; retried here for up to 180 s (run 102 of 11.11: copy switched on a disk without it).
        let t = Instant::now();
        loop {
            let (st, b) = match link.guardian(head.clone(), body.as_bytes().to_vec(), Duration::from_secs(60)) {
                Ok((h, b)) => {
                    let st = serde_json::from_slice::<Value>(&h).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
                    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
                }
                Err(e) => (0, json!(format!("{e:?}"))),
            };
            if st == 503 && b["error"] == "copy_unavailable" && t.elapsed() < Duration::from_secs(180) {
                println!("  seed: {method} {path} → 503 copy_unavailable after {:?}: the copy is catching up, again in 2 s", t.elapsed());
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            break (st, b);
        }
    };
    let (s, b) = call("PUT", "/v1/spaces/shop%3Aforged", Some("vouch:7:seed:shop:forged:admin"), SHOP_DEF);
    let (s2, b2) = call("GET", "/v1/spaces/shop%3Amain/head", Some("vouch:7:seed:shop:main:admin"), "");
    c.check(
        "vouch: a vouch: ticket the node did not seal → 403 ticket_invalid (PUT a space, read a head)",
        s == 403 && b.to_string().contains("ticket_invalid") && s2 == 403 && b2.to_string().contains("ticket_invalid"),
        format!("{s} {b} | {s2} {b2}"),
    );
    let (s0, b0) = call("GET", "/internal/owners", None, "");
    let (s, b) = call("POST", "/internal/owners", None, r#"{"space":"shop:main","owner":7,"by":"servecheck"}"#);
    let (s2, b2) = call("POST", "/internal/owners", None, r#"{"space":"shop:main","owner":8,"by":"servecheck"}"#);
    let (s3, b3) = call("GET", "/internal/owners", None, "");
    c.check(
        "owners: /internal/owners — account 7 owns shop:main (a space older than owners gets it once), another account → 409 owner_set, then it is not listed as ownerless",
        s0 == 200 && b0["spaces"].is_array() && s == 200 && b["ok"] == true && s2 == 409 && b2.to_string().contains("owner_set") && s3 == 200 && !b3["spaces"].to_string().contains("\"shop:main\""),
        format!("{s0} listed {} | {s} already {} | {s2} {b2} | {s3} listed {}", b0["spaces"].as_array().map_or(0, |a| a.len()), b["already"], b3["spaces"].as_array().map_or(0, |a| a.len())),
    );
    if full {
        // the KV suite and the move write (and the suite panics on a refusal): not on a full node
        let account = full::link_part(&link, now, c);
        println!("[servecheck] seeded over the data link ({} ms); giving the link up to spark-serve", t0.elapsed().as_millis());
        return Seeded { full: Some((account, replays)) };
    }
    kv_suite(&link, now, c);
    kv_move_part(&link, now, c);
    // `SERVECHECK_KV_QUERY` fills the node: it is the run's last step now (end of `main`).
    println!("[servecheck] seeded over the data link ({} ms); giving the link up to spark-serve", t0.elapsed().as_millis());
    Seeded { full: None }
}

/// What the seed leaves for the rest of the run.
struct Seeded {
    /// `SERVECHECK_FULL`: the fill's account (if found) and the guardian's replay lines at the start.
    full: Option<(Option<u64>, usize)>,
}

fn req(method: &str, host: &str, path: &str, auth: Option<&str>, body: &[u8]) -> Req {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = vec![("host".to_string(), host.to_string())];
    if let Some(t) = auth {
        headers.push(("authorization".into(), format!("Bearer {t}")));
    }
    Req { method: method.into(), host: host.into(), path: path.into(), query: query.into(), scheme: "https".into(), headers, body: body.to_vec() }
}

fn as_json(r: &Resp) -> Value {
    serde_json::from_slice(&r.body).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&r.body)}))
}

fn link_requests(core: &Core) -> u64 {
    as_json(&core.healthz())["data_link"]["requests"].as_u64().unwrap_or(0)
}

/// One HTTPS request to `<app>.spark.test` at the node's edge PD (`edge/cellcheck.py … req`,
/// `SERVECHECK_EDGE_CLIENT` overrides): the user's bearer, extra header lines, the body. The
/// answer's HTTP status, its body as JSON (`{"raw": …}` if it is not JSON) and the round trip in ms.
/// The node's entry keeps the account's rate (Free: 5 a second, a burst of 2): a `429
/// rate_limited` is waited out (`Retry-After` is 1 s here) and the request sent again, as a client
/// that respects the limit would.
fn edge_call(addr: &str, app: &str, bearer: Option<&str>, headers: &str, body: &str) -> (u16, Value, f64) {
    for _ in 0..5 {
        let r = edge_call_once(addr, app, bearer, headers, body);
        if !(r.0 == 429 && r.1["error"] == "rate_limited") {
            return r;
        }
        std::thread::sleep(std::time::Duration::from_millis(1100));
    }
    edge_call_once(addr, app, bearer, headers, body)
}

fn edge_call_once(addr: &str, app: &str, bearer: Option<&str>, headers: &str, body: &str) -> (u16, Value, f64) {
    edge_call_chunked(addr, app, bearer, headers, body, 0)
}

/// [`edge_call_once`] with the body sent `Transfer-Encoding: chunked` in chunks of `chunk` bytes
/// (0: with its Content-Length).
fn edge_call_chunked(addr: &str, app: &str, bearer: Option<&str>, headers: &str, body: &str, chunk: usize) -> (u16, Value, f64) {
    use std::io::Write;
    let client = std::env::var("SERVECHECK_EDGE_CLIENT").unwrap_or_else(|_| "python3 -I edge/cellcheck.py".into());
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c").arg(format!("{client} {addr} req {app} {}", bearer.unwrap_or(""))).env("CELLCHECK_HEADERS", headers);
    if chunk > 0 {
        cmd.env("CELLCHECK_CHUNKED", chunk.to_string());
    }
    let mut ch = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap_or_else(|e| die(format!("the edge client: {e}")));
    ch.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    let out = ch.wait_with_output().unwrap_or_else(|e| die(format!("the edge client: {e}")));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| json!({"status": 0, "body": String::from_utf8_lossy(&out.stdout)}));
    let st = v["status"].as_u64().unwrap_or(0) as u16;
    let text = v["body"].as_str().unwrap_or("");
    let b = serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({"raw": text}));
    let ms = v["ms"].as_f64().unwrap_or(0.0);
    let shown: String = body.chars().take(300).collect();
    let more = if shown.len() < body.len() { format!("… ({} bytes)", body.len()) } else { String::new() };
    if !stand::QUIET.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("  edge {app} {shown}{more} → {st} {b} ({ms} ms)");
    }
    (st, b, ms)
}

/// Whether the app's answer is a refusal of the space call: the guardian's 403 (passed through by
/// the app) or the host call's `Denied` (the app's digit "3").
fn refused(s: u16, v: &Value) -> bool {
    s == 200 && (v["status"] == 403 || v["raw"] == "3")
}

/// Step 4 (docs/EDGE_CELLS.md + DATA_LINK.md §5.2 (6b)): the app's data on the node through the
/// edge — the request comes from the internet to the edge PD, the manager runs the app's cell, the
/// cell's `space.*` calls go manager → guardian on the node with the identity of the signed deploy
/// and the user's ticket from the request's `Authorization: Bearer` (spark-core passes the bearer
/// as the call's ticket). The gateway's data link must carry none of it.
fn edge_part(core: &Core, addr: &str, user: &str, row: &str, now: u64, c: &mut Check) {
    println!("[servecheck] edge part: HTTPS to {addr} (the node's edge PD, port 443)");
    let balance = |v: &Value, id: &str| v["rows"].as_array().and_then(|a| a.iter().find(|r| r["id"] == id)).and_then(|r| r["balance"].as_i64());
    let before = link_requests(core);
    let (s, v, _) = edge_call(addr, "shop", Some(user), "", "h");
    c.check("edge: space_head from the app's cell → the head (pos)", s == 200 && v["pos"].is_u64(), format!("{s} {v}"));
    let (s, v, ms) = edge_call(addr, "shop", Some(user), "", r#"q{"table":"accounts"}"#);
    let bal0 = balance(&v, row);
    c.check("edge: space_query → the seeded row (written over the data link, bumped on the gateway's path)", s == 200 && bal0.is_some(), format!("{s} balance {bal0:?} ({ms} ms)"));
    let ins = format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"edge-{now}","row":{{"balance":3}}}},"id":"edge-ins-{now}"}}"#);
    let (s, v, ms) = edge_call(addr, "shop", Some(user), "", &ins);
    c.check("edge: space_op `insert` → ok with a position", s == 200 && v["ok"] == true && v["pos"].is_u64(), format!("{s} {v} ({ms} ms)"));
    let (s2, v2, _) = edge_call(addr, "shop", Some(user), "", &ins);
    c.check("edge: the same op id again → the same position (nothing new written)", s2 == 200 && v2["pos"] == v["pos"], format!("{s2} {v2}"));
    // The row the edge wrote, read on the gateway's path: one space, whichever door.
    let r = core.dispatch(req("POST", "shop.spark.test", "/", Some(user), br#"q{"table":"accounts"}"#));
    let gv = as_json(&r);
    c.check("the edge's row read back on the gateway's path (same space on the node)", r.status == 200 && balance(&gv, &format!("edge-{now}")) == Some(3), format!("{} {:?}", r.status, balance(&gv, &format!("edge-{now}"))));
    // The custom op: the guardian asks the manager for the op's cell while the edge request's cell waits.
    let (s, v, cold) = edge_call(addr, "shop", Some(user), "", &format!(r#"o{{"op":"bump","args":{{"id":"{row}","by":5}},"id":"edge-bump-{now}"}}"#));
    c.check("edge: space_op `bump` (custom op: an op cell while the edge request's cell waits) → ok", s == 200 && v["ok"] == true, format!("{s} {v} ({cold} ms)"));
    let (s, v, _) = edge_call(addr, "shop", Some(user), "", r#"q{"table":"accounts"}"#);
    let bal1 = balance(&v, row);
    c.check("edge: the row after bump: + 5", s == 200 && bal0.is_some() && bal1 == bal0.map(|b| b + 5), format!("{bal0:?} → {bal1:?}"));
    let (s, v, _) = edge_call(addr, "shop", Some(user), "", &format!(r#"o{{"op":"bump","args":{{"id":"nobody-{now}","by":1}},"id":"edge-bump3-{now}"}}"#));
    c.check("edge: bump of a missing account → the op's refusal reaches the app (422 no_such_account)", s == 200 && v["status"] == 422 && v.to_string().contains("no_such_account"), format!("{s} {v}"));
    let mut warm = Vec::new();
    for _ in 0..5 {
        warm.push(edge_call(addr, "shop", Some(user), "", "h").2);
    }
    warm.sort_by(|a, b| a.total_cmp(b));
    let lbl = stand::label();
    println!("[servecheck] edge: HTTPS head round trip × 5 (new TLS connection each): min {} ms, median {} ms, max {} ms ({lbl})", warm[0], warm[2], warm[4]);
    let mut wb = Vec::new();
    for i in 0..3 {
        let (s, v, ms) = edge_call(addr, "shop", Some(user), "", &format!(r#"o{{"op":"bump","args":{{"id":"{row}","by":1}},"id":"edge-bumpw{i}-{now}"}}"#));
        if s == 200 && v["ok"] == true {
            wb.push(ms);
        }
    }
    c.check("edge: three more bumps (the op's cell warm)", wb.len() == 3, format!("{wb:?} ms"));

    // Tickets and ceilings, from the internet.
    // The data service's rule (uno-guardian-link `space_call`, host N's `is_biscuit`): no user's
    // ticket, or a bearer that is no Biscuit at all (an app's own JWT), is a service call under the
    // app's ceiling — the app answers its own users; a Biscuit that fails is refused, not downgraded.
    let (s, v, _) = edge_call(addr, "shop", None, "", "h");
    c.check("edge: no Authorization → a service call under the app's ceiling (served; the data service's rule)", s == 200 && v["pos"].is_u64(), format!("{s} {v}"));
    let (s, v, _) = edge_call(addr, "shop", Some("not-a-ticket"), "", "h");
    c.check("edge: a bearer that is no Biscuit → a service call under the ceiling (served)", s == 200 && v["pos"].is_u64(), format!("{s} {v}"));
    for (name, what) in [("SERVECHECK_TICKET_EXPIRED", "an expired ticket"), ("SERVECHECK_TICKET_WRONG_SPACE", "a ticket for another space")] {
        if let Some(t) = std::env::var(name).ok().filter(|v| !v.is_empty()) {
            let (s, v, _) = edge_call(addr, "shop", Some(t.trim()), "", "h");
            c.check(&format!("edge: {what} → refused"), refused(s, &v), format!("{s} {v}"));
        }
    }
    let (s, v, _) = edge_call(addr, "shopread", Some(user), "", &format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"edge-ro-{now}","row":{{"balance":1}}}},"id":"edge-ro-{now}"}}"#));
    c.check("edge: a read-only app's op → refused by its ceiling", refused(s, &v), format!("{s} {v}"));
    let (s, v, _) = edge_call(addr, "shopread", Some(user), "", "h");
    c.check("edge: the read-only app may read", s == 200 && v["pos"].is_u64(), format!("{s} {v}"));
    // Another app (no shop:main in its ticket line) cannot touch the space, whatever the request
    // claims: identity and ceiling are the manager's and the guardian's, not the request's.
    let spoof = "X-Uno-App: shop\nX-Uno-Account: 1\nX-Uno-Ceiling: read:shop:main, op:shop/insert\nX-Uno-Ticket: x";
    let (s, v, _) = edge_call(addr, "shopplain", Some(user), spoof, "h");
    c.check("edge: another app (headers claiming to be `shop`) → refused", refused(s, &v), format!("{s} {v}"));
    let (s, v, _) = edge_call(addr, "shopplain", Some(user), "", &format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"edge-pl-{now}","row":{{"balance":1}}}},"id":"edge-pl-{now}"}}"#));
    c.check("edge: another app's write → refused", refused(s, &v), format!("{s} {v}"));
    // The op runner is the guardian's, not an app: no route from the internet.
    let (s, v, _) = edge_call(addr, "fnd-oprun", Some(user), "", "{}");
    c.check("edge: the op runner (system deploy fnd-oprun) is not reachable from the internet → 404", s == 404, format!("{s} {v}"));
    let after = link_requests(core);
    c.check("edge: the space calls took the local route (the gateway's data link carried none of them)", after == before, format!("{before} → {after}"));
}

/// Step 5a: the gateway's KV client of the node (`LinkKv`, what `SPARK_KV=cell` runs) held to the
/// gateway's behaviour suite for every KV and to its batch suite, over the data link to the node's
/// guardian. Accounts nobody used before (from the clock): the suite wants empty ones.
fn kv_suite(link: &Arc<DataLink>, now: u64, c: &mut Check) {
    let kv = spark_gw::kv_link::LinkKv::new(link.clone(), Duration::from_secs(30));
    let q = KvQuota { bytes: 4000, value_max: 100 };
    let a = 1_000_000 + (now / 1000 % 1_000_000) * 4;
    let t = Instant::now();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        spark_gw::kv_http::suite::run(&kv, a, a + 1, &q);
        spark_gw::kv_http::suite::run_batch(&kv, a + 2, &q);
    }));
    let why = match &r {
        Ok(()) => String::new(),
        Err(p) => p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default(),
    };
    c.check(
        "kv: the gateway's KV suite + batch suite against the node's guardian over the data link (LinkKv)",
        r.is_ok(),
        format!("accounts {a}..{} in {} ms{}", a + 2, t.elapsed().as_millis(), if why.is_empty() { String::new() } else { format!(": {why}") }),
    );
}

/// The switch of a move step by step: `drain 0, last keys 12 (3), compare 140, …` (ms; the keys
/// copied in it in brackets).
fn switch_steps(rep: &spark_gw::kv_move::MoveReport) -> String {
    rep.phases.iter().map(|(n, ms)| if *n == "last keys" { format!("{n} {ms} ({})", rep.last_keys) } else { format!("{n} {ms}") }).collect::<Vec<_>>().join(", ")
}

/// Step 5a': the move of an account's KV from the gateway to the node and back
/// (docs/KV_MIGRATION.md), with the account's writes going on: `spark_gw::kv_move::MovingKv` over a
/// gateway `SnapKv` of this process and the node's `LinkKv`. A fresh account every run.
fn kv_move_part(link: &Arc<DataLink>, now: u64, c: &mut Check) {
    use spark_gw::backends::Kv;
    use spark_gw::kv_move::{Home, KvStore, MoveConfig, MovePlan, MovingKv};
    use std::sync::atomic::{AtomicBool, Ordering};
    let q = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };
    let a = 3_000_000 + now / 1000 % 1_000_000;
    let gw = Arc::new(spark_serve::kv::SnapKv::open(None, 1 << 31).unwrap_or_else(|e| die(e)));
    let node = Arc::new(spark_gw::kv_link::LinkKv::new(link.clone(), Duration::from_secs(60)));
    let big = |seed: u8| -> Vec<u8> { (0..1usize << 20).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect() };
    let mut versions = Vec::new();
    for i in 0..2000u64 {
        let k = format!("k/{i:05}");
        versions.push((k.clone(), gw.put(a, "default", &k, format!("value {i}").as_bytes(), (i % 10 == 0).then_some(3600 + i), None, &q).unwrap()));
    }
    for i in 0..2u8 {
        gw.put(a, "default", &format!("big/{i}"), &big(i), None, None, &q).unwrap();
    }
    gw.put(a, "_run", "code", b"run", None, None, &q).unwrap();
    let exp = gw.record(a, "default", "k/00010").ok().flatten().and_then(|r| r.expires_at);
    let high = gw.version_high(a).unwrap_or(0);
    let cfg = MoveConfig { pause_max: Duration::from_secs(20), ..Default::default() };
    let run = |plan: MovePlan, writer: &str| {
        let kv = Arc::new(MovingKv::new(gw.clone(), node.clone(), plan, cfg.clone(), None).unwrap_or_else(|e| die(e)));
        let stop = Arc::new(AtomicBool::new(false));
        let w = {
            let (kv, stop, writer) = (kv.clone(), stop.clone(), writer.to_string());
            std::thread::spawn(move || {
                let (mut n, mut lost) = (0u64, Vec::new());
                let mut last = std::collections::BTreeMap::new();
                while !stop.load(Ordering::Acquire) {
                    let k = format!("w-{writer}/{}", n % 50);
                    if kv.put(a, "default", &k, n.to_string().as_bytes(), None, None, &KvQuota { bytes: 1 << 30, value_max: 1 << 20 }).is_ok() {
                        last.insert(k, n.to_string());
                    }
                    n += 1;
                    std::thread::sleep(Duration::from_millis(20));
                }
                for (k, v) in &last {
                    if kv.get(a, "default", k).ok().flatten().map(|x| x.0) != Some(v.clone().into_bytes()) {
                        lost.push(k.clone());
                    }
                }
                (n, lost)
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        (kv, stop, w)
    };
    let mut plan = MovePlan::default();
    plan.to_node.insert(a);
    let t = Instant::now();
    let (kv, stop, w) = run(plan, "there");
    let rep = kv.move_account(a, Home::Node);
    std::thread::sleep(Duration::from_millis(300));
    stop.store(true, Ordering::Release);
    let (writes, lost) = w.join().unwrap_or_default();
    let lbl = stand::label();
    c.check(
        "kv move: an account's KV from the gateway to the node with its writes going on (2 000 keys, 2 × 1 MiB, TTL) — both sides agree key by key at the switch, no write lost",
        rep.ok && kv.home(a) == Ok(Home::Node) && kv.node_holds(a) && lost.is_empty() && writes > 0,
        format!(
            "account {a}: {} in {} ms ({lbl}), writes held {} ms (comparison {} ms; the switch {}), {} keys / {} bytes, {} carried in {} imports; {writes} writes, lost {lost:?}{}",
            if rep.ok { "moved" } else { "FAILED" },
            t.elapsed().as_millis(),
            rep.pause_ms,
            rep.verify_ms,
            switch_steps(&rep),
            rep.keys,
            rep.bytes,
            rep.copied.put,
            rep.copied.imports,
            rep.error.as_deref().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );
    let kept = versions.iter().step_by(97).filter(|(k, v)| node.record(a, "default", k).ok().flatten().is_some_and(|r| r.version == *v)).count();
    let sampled = versions.iter().step_by(97).count();
    let bigs = (0..2u8).all(|i| node.get(a, "default", &format!("big/{i}")).ok().flatten().is_some_and(|x| x.0 == big(i)));
    let exp_node = node.record(a, "default", "k/00010").ok().flatten().and_then(|r| r.expires_at);
    let run_key = node.get(a, "_run", "code").ok().flatten().map(|x| x.0);
    c.check(
        "kv move: on the node the keys keep their versions, the absolute expiry and the 1 MiB values whole; `_run` came too",
        kept == sampled && bigs && exp.is_some() && exp_node == exp && run_key.as_deref() == Some(b"run".as_slice()),
        format!("versions {kept}/{sampled}, 1 MiB {bigs}, expiry {exp:?} → {exp_node:?}, _run {:?}", run_key.map(|v| String::from_utf8_lossy(&v).into_owned())),
    );
    let (k0, v0) = versions[1].clone();
    let stale = kv.put(a, "default", &k0, b"x", None, Some(v0 - 1), &q);
    let cas = kv.put(a, "default", &k0, b"cas", None, Some(v0), &q);
    c.check(
        "kv move: a version read before the move holds for a compare-and-swap on the node, a stale one is refused, new versions are above the gateway's",
        stale.is_err() && cas.as_ref().is_ok_and(|v| *v > high),
        format!("stale {stale:?}, cas {cas:?}, gateway's highest {high}"),
    );
    drop(kv);
    // and back (the rollback), as a gateway restarted with SPARK_KV_MOVE_BACK: the home from its file
    let homes = std::env::temp_dir().join(format!("servecheck-kv-homes-{a}.json"));
    let _ = std::fs::write(&homes, format!(r#"{{"v":1,"homes":{{"{a}":"node"}}}}"#));
    let t = Instant::now();
    let mut p = MovePlan::default();
    p.to_gateway.insert(a);
    let kv = Arc::new(MovingKv::new(gw.clone(), node.clone(), p, cfg.clone(), Some(&homes)).unwrap_or_else(|e| die(e)));
    let stop = Arc::new(AtomicBool::new(false));
    let w = {
        let (kv, stop) = (kv.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut n = 0u64;
            let mut last = None;
            while !stop.load(Ordering::Acquire) {
                if kv.put(a, "default", "w-back", n.to_string().as_bytes(), None, None, &KvQuota { bytes: 1 << 30, value_max: 1 << 20 }).is_ok() {
                    last = Some(n.to_string());
                }
                n += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            (n, last)
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    let rep = kv.tick().unwrap_or_default();
    std::thread::sleep(Duration::from_millis(300));
    stop.store(true, Ordering::Release);
    let (writes, last) = w.join().unwrap_or_default();
    let got = gw.get(a, "default", "w-back").ok().flatten().map(|x| String::from_utf8_lossy(&x.0).into_owned());
    let cas_back = gw.get(a, "default", &k0).ok().flatten().map(|x| x.0);
    let lbl = stand::label();
    c.check(
        "kv move back (rollback): the account's KV returns to the gateway with its writes going on, nothing lost, only what changed on the node carried",
        rep.ok && kv.home(a) == Ok(Home::Gateway) && !kv.node_holds(a) && got == last && last.is_some() && cas_back.as_deref() == Some(b"cas".as_slice()),
        format!(
            "{} in {} ms ({lbl}), writes held {} ms (the switch {}), {} carried in {} imports; {writes} writes, last {last:?} → {got:?}{}",
            if rep.ok { "back" } else { "FAILED" },
            t.elapsed().as_millis(),
            rep.pause_ms,
            switch_steps(&rep),
            rep.copied.put,
            rep.copied.imports,
            rep.error.as_deref().map(|e| format!(": {e}")).unwrap_or_default()
        ),
    );
    let _ = std::fs::remove_file(&homes);
}

/// The results of one `hostfns` request: `{"results": [..]}` of its ops, or the whole answer.
fn results(v: &Value) -> Vec<Value> {
    v["results"].as_array().cloned().unwrap_or_else(|| vec![v.clone()])
}

/// Step 5b–d: env.KV of the apps, edge and gateway.
fn kv_part(core: &Core, edge: Option<&str>, now: u64, c: &mut Check) {
    let path = std::env::var("SERVECHECK_HOSTFNS").unwrap_or_else(|_| "build/sel4-x86_64/hostfns.wasm".into());
    let Ok(wasm) = std::fs::read(&path) else {
        c.check("kv: the test guest hostfns.wasm (SERVECHECK_HOSTFNS)", false, format!("{path}: not readable"));
        return;
    };
    let deploy = |name: &str, token: &str| core.dispatch(req("PUT", "api.spark.test", &format!("/v1/apps/{name}?type=wasm"), Some(token), &wasm));
    for (name, token) in [("kvapp", SPK_TOKEN), ("kvother", SPK_TOKEN_OTHER), ("kvplus", SPK_TOKEN_PLUS)] {
        let r = deploy(name, token);
        c.check(&format!("kv: deploy hostfns as `{name}`"), r.status == 200 || r.status == 201, format!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    }
    let gw = |app: &str, ops: Value| -> Vec<Value> {
        let r = core.dispatch(req("POST", &format!("{app}.spark.test"), "/", None, json!({"ops": ops}).to_string().as_bytes()));
        let v = as_json(&r);
        eprintln!("  gw {app} → {} {v}", r.status);
        results(&v)
    };
    let tag = format!("sc-{now}");
    // The cell's first call is its cold start: under TCG a Rust guest's start-up alone can be over
    // Free's 10 ms of CPU (503 cpu_limit). Warm it with an empty call first, said, not checked.
    for i in 1..=3 {
        let r = core.dispatch(req("POST", "kvapp.spark.test", "/", None, br#"{"ops":[]}"#));
        println!("[servecheck] kv: warm-up call {i} of `kvapp` on the gateway's path → {} {}", r.status, String::from_utf8_lossy(&r.body));
        if r.status == 200 {
            break;
        }
    }
    // The gateway's path alone (no edge image: only this).
    let put_gw = || gw("kvapp", json!([{"op": "kv_put", "key": format!("{tag}/gw"), "value": "from the gateway"}, {"op": "kv_get", "key": format!("{tag}/gw")}]));
    let mut r = put_gw();
    if r.first().is_some_and(|x| x["error"] == "cpu_limit") {
        // the emulator's CPU over Free's 10 ms (a loaded machine): once more, said
        println!("[servecheck] kv: the gateway's put hit cpu_limit (emulator) — once more");
        r = put_gw();
    }
    let v_gw = r[0]["ok"].as_u64();
    c.check("kv (gateway path → the node): put then get", v_gw.is_some() && r.get(1).map(|x| &x["ok"]) == Some(&json!("from the gateway")), format!("{r:?}"));
    let Some(addr) = edge else { return };

    println!("[servecheck] kv part through the edge: {addr}");
    // Data link requests while an edge call was in flight (the gateway's own reads in between do
    // go over the data link: that is its KV).
    let via_link = std::cell::Cell::new(0u64);
    let ed = |app: &str, ops: Value| -> (u16, Vec<Value>, f64) {
        let before = link_requests(core);
        let (s, v, ms) = edge_call(addr, app, None, "", &json!({"ops": ops}).to_string());
        via_link.set(via_link.get() + link_requests(core).saturating_sub(before));
        (s, results(&v), ms)
    };
    // Cross-reads: one KV, whichever door.
    let (s, r, ms) = ed("kvapp", json!([{"op": "kv_get", "key": format!("{tag}/gw")}]));
    c.check("kv: the edge reads what the gateway's path wrote", s == 200 && r[0]["ok"] == "from the gateway", format!("{s} {r:?} ({ms} ms)"));
    let (s, r, ms) = ed("kvapp", json!([{"op": "kv_put", "key": format!("{tag}/edge"), "value": "from the edge"}]));
    let v_e = r[0]["ok"].as_u64();
    // (later than the gateway's put, when that one came: its own check says if it did not)
    c.check("kv: kv_put from the edge → a version", s == 200 && v_e.is_some_and(|v| v_gw.is_none_or(|g| v > g)), format!("{s} {r:?} ({ms} ms)"));
    let g = gw("kvapp", json!([{"op": "kv_get", "key": format!("{tag}/edge")}]));
    c.check("kv: the gateway's path reads what the edge wrote", g[0]["ok"] == "from the edge", format!("{g:?}"));
    // Versions / CAS from the edge, seen by the gateway.
    let v1 = v_e.unwrap_or(0);
    let (s, r, _) = ed("kvapp", json!([
        {"op": "kv_put", "key": format!("{tag}/edge"), "value": "stale", "if_version": v1 + 1000},
        {"op": "kv_put", "key": format!("{tag}/edge"), "value": "absent?", "if_version": 0},
        {"op": "kv_put", "key": format!("{tag}/edge"), "value": "cas ok", "if_version": v1},
    ]));
    let v2 = r.get(2).and_then(|x| x["ok"].as_u64());
    c.check("kv: CAS from the edge — a stale version and «only if absent» conflict, the current one writes", s == 200 && r[0]["err"] == "conflict" && r[1]["err"] == "conflict" && v2.is_some_and(|v| v > v1), format!("{s} {r:?}"));
    let g = gw("kvapp", json!([{"op": "kv_get", "key": format!("{tag}/edge")}]));
    c.check("kv: the gateway reads the CAS's value", g[0]["ok"] == "cas ok", format!("{g:?}"));
    // env.KV.batch from the edge: the SDKs' fetch to kv.uno.invalid, the node's KV
    let usage = |token: &str| -> (u64, u64) {
        let v = as_json(&core.dispatch(req("GET", "api.spark.test", "/v1/usage", Some(token), b"")));
        (v["kv_reads"].as_u64().unwrap_or(0), v["kv_writes"].as_u64().unwrap_or(0))
    };
    let kv_before = usage(SPK_TOKEN);
    let kvf = |route: &str, body: Value| json!({"op": "fetch", "method": "POST", "url": format!("https://kv.uno.invalid{route}"), "headers": [["content-type", "application/json"]], "body": body.to_string()});
    let answer = |r: &Value| (r["ok"]["status"].as_u64().unwrap_or(0), serde_json::from_str::<Value>(r["ok"]["body"].as_str().unwrap_or("")).unwrap_or(Value::Null));
    let (s, r, _) = ed("kvapp", json!([
        kvf("/v1/batch", json!({"ops": [{"op": "put", "key": format!("{tag}/b1"), "value": "one"}, {"op": "put", "key": format!("{tag}/b2"), "value": "two", "if_version": 0}]})),
        kvf("/v1/batch", json!({"ops": [{"op": "put", "key": format!("{tag}/b1"), "value": "no"}, {"op": "check", "key": format!("{tag}/b2"), "if_version": 1}]})),
        kvf("/v1/get", json!({"key": format!("{tag}/b1")})),
        {"op": "kv_get", "key": format!("{tag}/b2")},
    ]));
    let (b1, b2, b3) = (r.first().map(answer).unwrap_or_default(), r.get(1).map(answer).unwrap_or_default(), r.get(2).map(answer).unwrap_or_default());
    let ver = b1.1["versions"][0].as_u64();
    c.check(
        "kv: env.KV.batch from the edge — two puts at one version, a condition that fails writes nothing (409), getWithVersion",
        s == 200 && b1.0 == 200 && ver.is_some() && b1.1["versions"][1].as_u64() == ver && b2.0 == 409 && b3 == (200, json!({"value": "one", "version": ver})) && r.get(3).map(|x| &x["ok"]) == Some(&json!("two")),
        format!("{s} {b1:?} {b2:?} {b3:?} {:?}", r.get(3)),
    );
    let g = gw("kvapp", json!([{"op": "kv_get", "key": format!("{tag}/b1")}]));
    c.check("kv: the gateway's path reads what the edge's batch wrote", g[0]["ok"] == "one", format!("{g:?}"));
    // the entry's KV operations reach the gateway's meter (its sync, every 5 s): the batches'
    // 2 + 2 operations (puts 3, check 1), getWithVersion 1, kv_get 1 → at least 3 reads, 3 writes
    // (spark-serve's main runs `edge_tick` every EDGE_SYNC; this check has no such thread)
    let mut kv_after = kv_before;
    let t = Instant::now();
    while (kv_after.0 < kv_before.0 + 3 || kv_after.1 < kv_before.1 + 3) && t.elapsed() < Duration::from_secs(30) {
        core.edge_tick();
        kv_after = usage(SPK_TOKEN);
        if kv_after.0 < kv_before.0 + 3 || kv_after.1 < kv_before.1 + 3 {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    c.check("kv: the edge's KV operations are counted in the account's usage (GET /v1/usage kv_reads, kv_writes)", kv_after.0 >= kv_before.0 + 3 && kv_after.1 >= kv_before.1 + 3, format!("{kv_before:?} → {kv_after:?} in {:?}", t.elapsed()));
    // the plan's KV sizes at the entry: a 100 KiB value is over Free's 64 KiB, within Plus's
    let big = "v".repeat(100 << 10);
    let (s, r, _) = ed("kvapp", json!([{"op": "kv_put", "key": format!("{tag}/big"), "value": big}]));
    c.check("kv: a 100 KiB value from the edge on Free → too_large", s == 200 && r[0]["err"] == "too_large", format!("{s} {:?}", r.first().map(|x| x["err"].clone())));
    // Large KV journal record regression: a 100 KiB value from a Plus app previously stopped writes on the node.
    // The stand's journal now uses the disk's geometry (M1_SPEC: 2 MiB mirror
    // slots, 4 MiB rings, VALUE_MAX 1 MiB): 100 KiB on Plus is written, and the node's next write
    // goes in after it.
    core.edge_tick();
    let (s, r, _) = ed("kvplus", json!([
        {"op": "kv_put", "key": format!("{tag}/big"), "value": big},
        {"op": "kv_put", "key": format!("{tag}/after-big"), "value": "small"},
    ]));
    let first = r.first().map(|x| if x["ok"].is_u64() { json!("written") } else { x["err"].clone() });
    c.check(
        "kv: a 100 KiB value on Plus → written, and the node's next write goes in",
        s == 200 && first == Some(json!("written")) && r.get(1).is_some_and(|x| x["ok"].is_u64()),
        format!("{s} {first:?} {:?}", r.get(1)),
    );
    // Plan value-size limits on the node. Free's 64 KiB exactly is written and
    // read back (Free's 10 ms of CPU under TCG: a cpu_limit is tried once more, said); Plus's
    // 512 KiB is written through the edge, read back through it and through the gateway's path.
    // Exactly 1 MiB is over one ring message (CELL_MSG_MAX = 1 MiB − 64): step 3.
    let pattern = |n: usize| -> String { (0..n).map(|i| (b'a' + (i % 26) as u8) as char).collect() };
    let free_max = pattern(64 << 10);
    let free_ops = json!([
        {"op": "kv_put", "key": format!("{tag}/free-max"), "value": free_max},
        {"op": "kv_get", "key": format!("{tag}/free-max")},
    ]);
    let (mut s, mut r, _) = ed("kvapp", free_ops.clone());
    if r.first().is_some_and(|x| x["error"] == "cpu_limit") {
        println!("[servecheck] kv: Free's 64 KiB put hit cpu_limit (emulator) — once more");
        (s, r, _) = ed("kvapp", free_ops);
    }
    c.check(
        "kv: a 64 KiB value on Free (the plan's limit) → written and read back whole",
        s == 200 && r[0]["ok"].is_u64() && r.get(1).and_then(|x| x["ok"].as_str()) == Some(free_max.as_str()),
        format!("{s} {:?} {:?}", r.first().map(|x| x.get("err").or(x.get("error")).cloned()), r.get(1).map(|x| x["ok"].as_str().map(str::len))),
    );
    let half = pattern(512 << 10);
    let (s, r, _) = ed("kvplus", json!([
        {"op": "kv_put", "key": format!("{tag}/half"), "value": half},
        {"op": "kv_get", "key": format!("{tag}/half")},
    ]));
    c.check(
        "kv: a 512 KiB value on Plus → written through the edge and read back whole",
        s == 200 && r[0]["ok"].is_u64() && r.get(1).and_then(|x| x["ok"].as_str()) == Some(half.as_str()),
        format!("{s} {:?} {:?}", r.first().map(|x| x.get("err").or(x.get("error")).cloned()), r.get(1).map(|x| x["ok"].as_str().map(str::len))),
    );
    let r = gw("kvplus", json!([{"op": "kv_get", "key": format!("{tag}/half")}]));
    c.check(
        "kv: the gateway's path reads the edge's 512 KiB value back whole",
        r.first().and_then(|x| x["ok"].as_str()) == Some(half.as_str()),
        format!("{:?}", r.first().map(|x| x["ok"].as_str().map(str::len).ok_or_else(|| x.clone()))),
    );
    // Multi-part ring messages: the guest makes the value itself (`kv_put_fill`,
    // the request stays small), so 1 MiB — over one ring message — goes cell → manager → guardian
    // in parts; `kv_get_len` answers its length and FNV-1a; a plain `kv_get` brings the whole MiB
    // back in parts and out through the edge in a response over 1 MiB; one byte over the plan's
    // 1 MiB is too_large; `big_reply` is a 3 MiB response body from the cell.
    let fnv = |b: &[u8]| -> String {
        let mut h: u64 = 0xcbf29ce484222325;
        for &x in b {
            h = (h ^ x as u64).wrapping_mul(0x100000001b3);
        }
        format!("{h:016x}")
    };
    let mib = pattern(1 << 20);
    let (s, r, ms) = ed("kvplus", json!([
        {"op": "kv_put_fill", "key": format!("{tag}/mib"), "len": 1 << 20},
        {"op": "kv_get_len", "key": format!("{tag}/mib")},
        {"op": "kv_put_fill", "key": format!("{tag}/over"), "len": (1 << 20) + 1},
    ]));
    let got = r.get(1).map(|x| x["ok"].clone()).unwrap_or_default();
    c.check(
        "kv: a 1 MiB value on Plus (over one ring message) → written in parts and read back whole",
        s == 200 && r[0]["ok"].is_u64() && got["len"] == json!(1 << 20) && got["fnv"].as_str() == Some(fnv(mib.as_bytes()).as_str()),
        format!("{s} {:?} {got} ({ms} ms)", r.first().map(|x| x.get("err").or(x.get("error")).cloned())),
    );
    c.check(
        "kv: 1 MiB + 1 byte on Plus → too_large, nothing written",
        s == 200 && r.get(2).map(|x| &x["err"]) == Some(&json!("too_large")),
        format!("{s} {:?}", r.get(2)),
    );
    let (s, r, ms) = ed("kvplus", json!([{"op": "kv_get", "key": format!("{tag}/mib")}]));
    c.check(
        "kv: the 1 MiB value comes back whole through the edge — in parts from the guardian, a response over 1 MiB",
        s == 200 && r.first().and_then(|x| x["ok"].as_str()) == Some(mib.as_str()),
        format!("{s} {:?} ({ms} ms)", r.first().map(|x| x["ok"].as_str().map(str::len).ok_or_else(|| x.get("err").or(x.get("error")).cloned()))),
    );
    // the gateway's path: the data link brings the edge's 1 MiB back in parts (caps=parts); the
    // cell's own 1 MiB write is gathered by the manager from the cell's parts and goes to the
    // gateway as one `HostCall` frame (manager `pump`, bound from the plan), the gateway writes it
    // over the data link in parts and reads it back.
    let r = gw("kvplus", json!([
        {"op": "kv_get_len", "key": format!("{tag}/mib")},
        {"op": "kv_put_fill", "key": format!("{tag}/mib-gw"), "len": 1 << 20},
        {"op": "kv_get_len", "key": format!("{tag}/mib-gw")},
    ]));
    let want = json!({"len": 1 << 20, "fnv": fnv(mib.as_bytes())});
    c.check(
        "kv: the gateway's path reads the edge's 1 MiB over the data link in parts and writes its own 1 MiB, read back whole",
        r.first().map(|x| &x["ok"]) == Some(&want) && r.get(1).is_some_and(|x| x["ok"].is_u64()) && r.get(2).map(|x| &x["ok"]) == Some(&want),
        format!("{:?}", r.iter().map(|x| x.get("ok").or(x.get("err")).or(x.get("error")).cloned()).collect::<Vec<_>>()),
    );
    // env.KV.batch with one 1 MiB value (the guest builds it, `kv_batch_fill`): on the edge's path
    // and on the gateway's (its bound: base64 of the plan's value + 64 KiB); two 1 MiB values in
    // one batch are refused whole (`too_large`) and nothing is written.
    let batch_ok = |r: &[Value]| r.first().is_some_and(|x| x["ok"]["status"] == json!(200)) && r.get(1).map(|x| &x["ok"]) == Some(&want);
    // two values: the cell's call is over its bound (the plan's value + room) — `too_large` on the
    // call itself, or a 413 answer — and nothing is written
    let batch_two = |r: &[Value]| r.first().is_some_and(|x| x["err"] == json!("too_large") || x["ok"]["status"] == json!(413)) && r.get(1).map(|x| &x["ok"]) == Some(&Value::Null);
    let show = |r: &[Value]| format!("{:?}", r.iter().map(|x| x.get("ok").or(x.get("err")).or(x.get("error")).map(|v| { let t = v.to_string(); t.chars().take(160).collect::<String>() })).collect::<Vec<_>>());
    let (s, r, ms) = ed("kvplus", json!([
        {"op": "kv_batch_fill", "keys": [format!("{tag}/bm-e")], "len": 1 << 20},
        {"op": "kv_get_len", "key": format!("{tag}/bm-e")},
    ]));
    c.check("kv: env.KV.batch with a 1 MiB value from the edge → written, read back whole", s == 200 && batch_ok(&r), format!("{s} {} ({ms} ms)", show(&r)));
    let (s, r, _) = ed("kvplus", json!([
        {"op": "kv_batch_fill", "keys": [format!("{tag}/bm-e2a"), format!("{tag}/bm-e2b")], "len": 1 << 20},
        {"op": "kv_get_len", "key": format!("{tag}/bm-e2a")},
    ]));
    c.check("kv: env.KV.batch with two 1 MiB values from the edge → too_large, nothing written", s == 200 && batch_two(&r), format!("{s} {}", show(&r)));
    // a binary value (`value_b64`, the batch ~1.4 MiB): the edge's call bound and the guardian's
    // gate take base64 of the plan's value + room (`spark_bmsg::KV_BATCH_BODY_MAX`)
    let (s, r, ms) = ed("kvplus", json!([
        {"op": "kv_batch_fill", "keys": [format!("{tag}/bm-eb")], "len": 1 << 20, "b64": true},
        {"op": "kv_get_len", "key": format!("{tag}/bm-eb")},
    ]));
    c.check("kv: env.KV.batch with a binary 1 MiB value (value_b64) from the edge → written, read back whole", s == 200 && batch_ok(&r), format!("{s} {} ({ms} ms)", show(&r)));
    // a strict copy refuses at once (503) while the keeper's ACK is late — on the emulator a 1 MiB
    // record can be (runs 87, 88): the app tries again, as here, up to 3 times 1 s apart
    let mut tries = 0;
    let r = loop {
        let r = gw("kvplus", json!([
            {"op": "kv_batch_fill", "keys": [format!("{tag}/bm-g")], "len": 1 << 20},
            {"op": "kv_get_len", "key": format!("{tag}/bm-g")},
        ]));
        tries += 1;
        if tries < 4 && r.first().is_some_and(|x| x["ok"]["status"] == json!(503)) {
            println!("  kv: env.KV.batch on the gateway's path → 503 (try {tries}): {}; again in 1 s", show(&r));
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        break r;
    };
    c.check("kv: env.KV.batch with a 1 MiB value on the gateway's path → written, read back whole", batch_ok(&r), show(&r));
    let (s, r, ms) = ed("kvplus", json!([{"op": "big_reply", "len": 3 << 20}]));
    c.check(
        "edge: a 3 MiB response body from the cell arrives whole (in parts)",
        s == 200 && r.first().and_then(|x| x["ok"].as_str()).map(|x| x.len() == 3 << 20 && x.as_bytes() == pattern(3 << 20).as_bytes()) == Some(true),
        format!("{s} {:?} ({ms} ms)", r.first().map(|x| x["ok"].as_str().map(str::len).ok_or_else(|| x.get("err").or(x.get("error")).cloned()))),
    );
    // Edge send side: a response of ≈ 10 MiB (the plans' body_max, less the JSON envelope)
    // goes out as its parts come, through a 512 KiB send window from the edge's pool (was 16 KiB:
    // ≈ 33 s at 50 ms RTT). Its time is the download's; the EDGE status line counts `tx a/16 lent
    // N streamed M cut 0 stalled 0`.
    let n = (10 << 20) - 256;
    let (s, r, ms) = ed("kvplus", json!([{"op": "big_reply", "len": n}]));
    c.check(
        "edge: a 10 MiB response body from the cell arrives whole, streamed (send window)",
        s == 200 && r.first().and_then(|x| x["ok"].as_str()).map(|x| x.len() == n && x.as_bytes() == pattern(n).as_bytes()) == Some(true),
        format!("{s} {:?} ({ms} ms)", r.first().map(|x| x["ok"].as_str().map(str::len).ok_or_else(|| x.get("err").or(x.get("error")).cloned()))),
    );
    // Large request body: 10 MiB (the plans' body_max) through the edge — read by the
    // edge into its budget, in parts edge → manager → cell; the guest (`x-body-len`) answers the
    // length and FNV-1a of what it got. One byte more: 413 by the length, before the body is read.
    let ten = pattern(10 << 20);
    let (s, v, ms) = edge_call(addr, "kvplus", None, "X-Body-Len: 1", &ten);
    c.check(
        "edge: a 10 MiB request body reaches the cell whole (in parts)",
        s == 200 && v["len"] == json!(10 << 20) && v["fnv"].as_str() == Some(fnv(ten.as_bytes()).as_str()),
        format!("{s} {v} ({ms} ms)"),
    );
    let (s, v, ms) = edge_call(addr, "kvplus", None, "X-Body-Len: 1", &pattern((10 << 20) + 1));
    c.check("edge: a request body of 10 MiB + 1 → 413 too_large", s == 413 && v["error"] == "too_large", format!("{s} {v} ({ms} ms)"));
    // The same bodies `Transfer-Encoding: chunked` (11.11; was 411): the cell gets the body as
    // with a length; the chunk that goes over 10 MiB → 413 at its size line; CL with TE → 400.
    let (s, v, ms) = edge_call_chunked(addr, "kvplus", None, "X-Body-Len: 1", &ten, 64 << 10);
    c.check(
        "edge: a 10 MiB chunked request body reaches the cell whole",
        s == 200 && v["len"] == json!(10 << 20) && v["fnv"].as_str() == Some(fnv(ten.as_bytes()).as_str()),
        format!("{s} {v} ({ms} ms)"),
    );
    let (s, v, ms) = edge_call_chunked(addr, "kvplus", None, "X-Body-Len: 1", &pattern((10 << 20) + 1), 1 << 20);
    c.check("edge: a chunked body of 10 MiB + 1 → 413 too_large", s == 413 && v["error"] == "too_large", format!("{s} {v} ({ms} ms)"));
    let (s, v, ms) = edge_call_chunked(addr, "kvplus", None, "X-Body-Len: 1\nContent-Length: 5", "hello", 5);
    c.check("edge: Content-Length with Transfer-Encoding → 400 (no smuggling)", s == 400, format!("{s} {v} ({ms} ms)"));
    // Early refusal: a body over 16 KiB to an app that is not on the node is refused by its head
    // (the edge asks the manager `K_EDGE_CHECK`), before the body is uploaded — `cellcheck.py` sends
    // the head of a body over 1 MiB first and waits up to 1 s for an early answer.
    let (s, v, ms) = edge_call(addr, "ghost", None, "", &pattern(2 << 20));
    c.check("edge: 2 MiB to an app that is not here → 404 by the head, body not uploaded", s == 404 && v["error"] == "not_found" && ms < 1000.0, format!("{s} {v} ({ms} ms)"));
    // Raw large KV blobs: a value above 1 KiB is stored in its batch once and raw (was 2.7× — the emulator
    // took ~20 KiB): 40 KiB fitted the emulator's old 64 KiB slot, and reads back whole.
    let mid: String = (0..40 << 10).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let (s, r, _) = ed("kvplus", json!([
        {"op": "kv_put", "key": format!("{tag}/mid"), "value": mid},
        {"op": "kv_get", "key": format!("{tag}/mid")},
    ]));
    c.check(
        "kv: a 40 KiB value on Plus → written once in the node's journal and read back whole",
        s == 200 && r[0]["ok"].is_u64() && r[1]["ok"].as_str() == Some(mid.as_str()),
        format!("{s} {:?} {:?}", r.first().map(|x| x.get("err").cloned()), r.get(1).map(|x| x["ok"].as_str().map(str::len))),
    );
    // The plan's limits from the gateway's grant (EdgeKv): KV operations in one request — Free
    // 1000, Plus 10 000. Eight env.KV.batch of 128 operations (127 checks, 1 put) in one call:
    // Free's eighth is refused (429 limit, 1024 > 1000), Plus takes all eight.
    let batches = |app: &str| -> Value {
        let ops: Vec<Value> = (0..8)
            .map(|j| {
                let mut b: Vec<Value> = (0..127).map(|i| json!({"op": "check", "key": format!("ops-{tag}/{app}/c{j}-{i}"), "if_version": 0})).collect();
                b.push(json!({"op": "put", "key": format!("ops-{tag}/{app}/p{j}"), "value": "x"}));
                kvf("/v1/batch", json!({ "ops": b }))
            })
            .collect();
        Value::Array(ops)
    };
    let statuses = |r: &[Value]| r.iter().map(|x| answer(x).0).collect::<Vec<u64>>();
    let (mut s, mut r, _) = ed("kvapp", batches("kvapp"));
    if s == 503 {
        // Free's 10 ms of CPU under TCG on a loaded host (cpu_limit before any batch ran): once more, said
        println!("[servecheck] kv: Free's 8 batches hit 503 (cpu_limit under the emulator) — once more");
        (s, r, _) = ed("kvapp", batches("kvapp"));
    }
    let free = statuses(&r);
    c.check("kv: Free at the entry — 8 batches of 128 operations in one request: the 8th refused (429, over 1000 a request)", s == 200 && free == [200, 200, 200, 200, 200, 200, 200, 429], format!("{s} {free:?}"));
    let (s, r, _) = ed("kvplus", batches("kvplus"));
    let plus = statuses(&r);
    c.check("kv: Plus at the entry — the same 8 batches all taken (its 10 000 a request, from the gateway's grant)", s == 200 && plus == [200; 8], format!("{s} {plus:?}"));
    // TTL, incr, list, delete.
    let (s, r, _) = ed("kvapp", json!([
        {"op": "kv_put", "key": format!("{tag}/ttl"), "value": "x", "ttl": 30},
        {"op": "kv_put", "key": format!("{tag}/ttl"), "value": "x", "ttl": 3600},
        {"op": "kv_incr", "key": format!("{tag}/n"), "delta": 2},
        {"op": "kv_incr", "key": format!("{tag}/n"), "delta": 3},
        {"op": "kv_list", "prefix": format!("{tag}/"), "limit": 10},
        {"op": "kv_delete", "key": format!("{tag}/gw")},
        {"op": "kv_get", "key": format!("{tag}/gw")},
    ]));
    let listed: Vec<Value> = r.get(4).and_then(|x| x["ok"]["keys"].as_array().cloned()).unwrap_or_default();
    let names: Vec<&str> = listed.iter().filter_map(|k| k["key"].as_str()).collect();
    let exp = listed.iter().find(|k| k["key"] == format!("{tag}/ttl")).and_then(|k| k["expires_at"].as_u64());
    let ttl_ok = exp.is_some_and(|e| e.abs_diff(now / 1000 + 3600) <= 600);
    c.check("kv: TTL under 60 s refused (bad_arg), 3600 s taken", s == 200 && r[0]["err"] == "bad_arg" && r[1]["ok"].is_u64(), format!("{:?}", &r[..2.min(r.len())]));
    c.check("kv: incr 2 then 3 → 2, 5", r.get(2).map(|x| &x["ok"]) == Some(&json!(2)) && r.get(3).map(|x| &x["ok"]) == Some(&json!(5)), format!("{:?}", r.get(2..4)));
    c.check("kv: list by prefix → the run's keys, the TTL key with its expiry (≈ now + 3600)", names.len() == 7 && ttl_ok, format!("{names:?} expires_at {exp:?}"));
    c.check("kv: delete from the edge, then get → none", r.get(5).map(|x| &x["ok"]) == Some(&Value::Null) && r.get(6).map(|x| &x["ok"]) == Some(&Value::Null), format!("{:?}", r.get(5..7)));
    // Bounds: the app's namespace binding; another account.
    let (s, r, _) = ed("kvapp", json!([{"op": "kv_get", "key": "x", "ns": "other"}]));
    c.check("kv: a namespace outside the app's binding (`other`) → denied", s == 200 && r[0]["err"] == "denied", format!("{s} {r:?}"));
    let (s, r, _) = ed("kvother", json!([{"op": "kv_get", "key": format!("{tag}/edge")}, {"op": "kv_list", "prefix": "sc-", "limit": 10}]));
    let others = r.get(1).and_then(|x| x["ok"]["keys"].as_array().map(Vec::len));
    c.check("kv: another account's app (8) does not see account 7's keys (get → none, list → empty)", s == 200 && r[0]["ok"] == Value::Null && others == Some(0), format!("{s} {r:?}"));
    let g = gw("kvother", json!([{"op": "kv_get", "key": format!("{tag}/edge")}]));
    c.check("kv: …nor on the gateway's path", g[0]["ok"] == Value::Null, format!("{g:?}"));
    // Across reboots: a counter on the node's disk.
    let (s, r, _) = ed("kvapp", json!([{"op": "kv_get", "key": "last-boot"}, {"op": "kv_incr", "key": "boots", "delta": 1}, {"op": "kv_put", "key": "last-boot", "value": tag}]));
    let boots = r.get(1).and_then(|x| x["ok"].as_i64());
    let want = std::env::var("SERVECHECK_KV_BOOT").ok().and_then(|v| v.parse::<i64>().ok());
    let prev = r[0]["ok"].clone();
    let ok = s == 200 && boots.is_some() && want.is_none_or(|w| boots == Some(w) && (w == 1 || prev.is_string()));
    c.check("kv: the counter `boots` on the node's disk (SERVECHECK_KV_BOOT: the expected value)", ok, format!("boots {boots:?} (expected {want:?}), last-boot before this run: {prev}"));
    let mut warm = Vec::new();
    for _ in 0..5 {
        warm.push(ed("kvapp", json!([{"op": "kv_get", "key": "boots"}])).2);
    }
    warm.sort_by(|a, b| a.total_cmp(b));
    let lbl = stand::label();
    println!("[servecheck] kv: edge request with one kv_get × 5 (new TLS connection each): min {} ms, median {} ms, max {} ms ({lbl})", warm[0], warm[2], warm[4]);
    c.check("kv: the edge's KV calls took the local route (the gateway's data link carried none of them)", via_link.get() == 0, format!("{} data link requests during the edge's calls", via_link.get()));
}

/// One `env.TIMERS` call of `app`'s cell at the node's entry: a `fetch` to the reserved origin
/// (what the SDKs do), which the manager answers itself. The node's status and JSON; status 0 if
/// the request did not reach the app.
fn tm_edge(addr: &str, app: &str, method: &str, path: &str, body: &str) -> (u16, Value) {
    let op = json!({"op": "fetch", "method": method, "url": format!("https://timers.uno.invalid{path}"), "headers": [["content-type", "application/json"]], "body": body});
    let (s, v, _) = edge_call(addr, app, None, "", &json!({"ops": [op]}).to_string());
    let r = results(&v);
    let f = &r[0]["ok"];
    match (s, f["status"].as_u64()) {
        (200, Some(st)) => (st as u16, serde_json::from_str(f["body"].as_str().unwrap_or("")).unwrap_or_else(|_| json!({"raw": f["body"]}))),
        _ => (0, json!({"edge": s, "answer": v})),
    }
}

/// Keys of `app`'s KV (the namespace `default`) under `prefix`, with their values, read from the entry.
fn tm_kv(addr: &str, app: &str, prefix: &str) -> Vec<(String, String)> {
    let (_, v, _) = edge_call(addr, app, None, "", &json!({"ops": [{"op": "kv_list", "prefix": prefix, "limit": 100}]}).to_string());
    let keys: Vec<String> = results(&v)[0]["ok"]["keys"].as_array().map(|a| a.iter().filter_map(|k| k["key"].as_str().map(str::to_string)).collect()).unwrap_or_default();
    if keys.is_empty() {
        return Vec::new();
    }
    let ops: Vec<Value> = keys.iter().map(|k| json!({"op": "kv_get", "key": k})).collect();
    let (_, v, _) = edge_call(addr, app, None, "", &json!({"ops": ops}).to_string());
    let r = results(&v);
    keys.into_iter().enumerate().map(|(i, k)| (k, r.get(i).and_then(|x| x["ok"].as_str()).unwrap_or("").to_string())).collect()
}

fn tm_count(addr: &str, app: &str, key: &str) -> i64 {
    let (_, v, _) = edge_call(addr, app, None, "", &json!({"ops": [{"op": "kv_get", "key": key}]}).to_string());
    results(&v)[0]["ok"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn tm_ids(v: &Value) -> Vec<String> {
    v["timers"].as_array().map(|a| a.iter().filter_map(|t| t["id"].as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// Waits (at most `max`) until `f` says yes; how long it took, `None` if never.
fn until(max: Duration, mut f: impl FnMut() -> bool) -> Option<Duration> {
    let t = Instant::now();
    loop {
        if f() {
            return Some(t.elapsed());
        }
        if t.elapsed() > max {
            return None;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn idle_wanted() -> bool {
    std::env::var("SERVECHECK_IDLE").is_ok_and(|v| v == "1")
}

/// Step 7 (`SERVECHECK_IDLE=1`, idle app eviction): `shop` gets no
/// call for `SERVECHECK_IDLE_WAIT_S` (60 s; three times `SPARK_IDLE_UNLOAD_S` = 20 s) while the
/// front's idle unload runs as its main does; then a request at the node's entry is served (200),
/// not 404, and the front still has it loaded. `SPARK_EDGE_KEEP_LOADED=0` (the way back): it was
/// taken off the node, the check fails — the run that shows the switch works.
fn idle_part(core: &Core, addr: &str, user: &str, c: &mut Check) {
    let wait = Duration::from_secs(std::env::var("SERVECHECK_IDLE_WAIT_S").ok().and_then(|v| v.parse().ok()).unwrap_or(60));
    println!("[servecheck] idle part: shop gets no call for {} s", wait.as_secs());
    let t = Instant::now();
    let mut unloaded = 0;
    while t.elapsed() < wait {
        // spark-serve's main: `unload_idle` every quarter of SPARK_IDLE_UNLOAD_S, `edge_tick` every 5 s
        unloaded += core.unload_idle();
        core.edge_tick();
        std::thread::sleep(Duration::from_secs(5));
    }
    let loaded = as_json(&core.dispatch(req("GET", "api.spark.test", "/v1/apps/shop", Some(SPK_TOKEN), b"")))["loaded"].clone();
    let (s, v, ms) = edge_call(addr, "shop", Some(user), "", "h");
    c.check(
        "idle: an app idle past SPARK_IDLE_UNLOAD_S → served at the node's entry (200, not 404), still loaded at the front",
        s == 200 && v["pos"].is_u64() && loaded == true,
        format!("{s} {v} ({ms} ms; loaded {loaded}, {unloaded} apps unloaded meanwhile)"),
    );
}

/// Step 6: `env.TIMERS` of the node's apps (docs/TIMERS_NODE.md) — the node keeps and
/// fires them, no front on the way. `tmapp` (account 9, Plus) is the test guest `hostfns`: a
/// timer's body is its ops, `record` leaves the call's headers in its KV, `fail_first` answers 503.
/// The front's own timer for it goes to the node (the hand-over); timers set from the entry fire
/// once, a 503 is tried again (a minute later), cron repeats; another account sees none of them;
/// Free's ceiling; across the reboot (`SERVECHECK_KV_BOOT` this run, `SERVECHECK_TIMERS_PREV` the
/// one before), what the run before left on the node.
fn timers_part(core: &Core, addr: &str, now: u64, c: &mut Check) {
    let path = std::env::var("SERVECHECK_HOSTFNS").unwrap_or_else(|_| "build/sel4-x86_64/hostfns.wasm".into());
    let Ok(wasm) = std::fs::read(&path) else { return };
    let boot = std::env::var("SERVECHECK_KV_BOOT").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
    let tag = format!("tm{now}");
    println!("[servecheck] timers part (boot {boot}): env.TIMERS of the node's apps");
    let r = core.dispatch(req("PUT", "api.spark.test", "/v1/apps/tmapp?type=wasm", Some(SPK_TOKEN_PLUS), &wasm));
    c.check("timers: deploy hostfns as `tmapp` (account 9, Plus)", r.status == 200 || r.status == 201, format!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    let owner = |token: &str, app: &str| -> (u16, Value) {
        let r = core.dispatch(req("GET", "api.spark.test", &format!("/v1/apps/{app}/timers"), Some(token), b""));
        (r.status, as_json(&r))
    };
    // The hand-over: the front's timer of `handover` is the node's once the app is deployed there
    // (TimersImport, 200), the front keeps none. Deleting the app takes them off the node.
    let r = core.dispatch(req("PUT", "api.spark.test", "/v1/apps/handover?type=wasm", Some(SPK_TOKEN_PLUS), &wasm));
    c.check("timers: deploy hostfns as `handover` (account 9; the front kept a timer for it)", r.status == 200 || r.status == 201, r.status);
    let mut last = (0, Value::Null);
    let took = until(Duration::from_secs(90), || {
        last = owner(SPK_TOKEN_PLUS, "handover");
        let parked = as_json(&core.healthz())["timers"]["parked_apps"].as_u64();
        last.0 == 200 && tm_ids(&last.1).iter().any(|i| i == "handed") && parked == Some(0)
    });
    let set = as_json(&core.healthz())["timers"]["set"].as_u64();
    c.check("timers: the front's timer handed to the node (TimersImport) — the owner's API, answered by the node, lists it; the front keeps none", took.is_some() && set == Some(0), format!("{took:?} {} {} (front: {set:?} set)", last.0, last.1));
    let r = core.dispatch(req("DELETE", "api.spark.test", "/v1/apps/handover", Some(SPK_TOKEN_PLUS), b""));
    c.check("timers: delete the app `handover`", r.status == 200 || r.status == 204, format!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    let r = core.dispatch(req("PUT", "api.spark.test", "/v1/apps/handover?type=wasm", Some(SPK_TOKEN_PLUS), &wasm));
    let (s, v) = owner(SPK_TOKEN_PLUS, "handover");
    c.check("timers: deployed again under the same name, it has no timers on the node (the deletion took them: DELETE /v1/timers)", (r.status == 200 || r.status == 201) && s == 200 && tm_ids(&v).is_empty(), format!("{} | {s} {v}", r.status));
    let _ = core.dispatch(req("DELETE", "api.spark.test", "/v1/apps/handover", Some(SPK_TOKEN_PLUS), b""));
    let last = owner(SPK_TOKEN_PLUS, "tmapp");
    c.check("timers: the node's ceilings for a paid account (EdgePlan): 100 timers, 1 s apart", last.1["limits"]["timers_per_app"] == 100 && last.1["limits"]["min_gap_s"] == 1, format!("{}", last.1["limits"]));
    let (s, v) = owner(SPK_TOKEN_OTHER, "tmapp");
    c.check("timers: another account's token on `tmapp`'s timers → 404", s == 404, format!("{s} {v}"));

    // Across the reboot: what the run before set (`SERVECHECK_TIMERS_PREV`: its boot).
    if let Some(p) = std::env::var("SERVECHECK_TIMERS_PREV").ok().and_then(|v| v.parse::<u64>().ok()) {
        let (s, v) = tm_edge(addr, "tmapp", "GET", "/v1/timers", "");
        c.check(&format!("timers: after the reboot the node still keeps `boot-{p}` (set by the run before, in the guardian's store)"), s == 200 && tm_ids(&v).contains(&format!("boot-{p}")), format!("{s} {:?}", tm_ids(&v)));
        let mut n = 0;
        let took = until(Duration::from_secs(120), || {
            n = tm_count(addr, "tmapp", &format!("tmb/late-{p}-n"));
            n >= 1
        });
        c.check(&format!("timers: `late-{p}` (due 25 s after the run before ended its part) fired exactly once across the reboot"), took.is_some() && n == 1, format!("{n} calls ({took:?})"));
        let (s, _) = tm_edge(addr, "tmapp", "DELETE", &format!("/v1/timers/boot-{p}"), "");
        c.check(&format!("timers: DELETE boot-{p} from the cell → 200"), s == 200, s);
    }

    // Set from the entry: once, a retry, cron.
    // 503 = the node's store did not take it, nothing changed (a strict copy while the keeper's ACK
    // is late, run 88): tried again, up to 3 times 1 s apart, as the app would
    let set = |body: Value| {
        let mut tries = 0;
        loop {
            let (s, v) = tm_edge(addr, "tmapp", "POST", "/v1/timers", &body.to_string());
            tries += 1;
            if s == 503 && tries < 4 {
                println!("  timers: POST /v1/timers → 503 (try {tries}): {v}; again in 1 s");
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
            break (s, v);
        }
    };
    let (s1, v1) = set(json!({"id": format!("once-{tag}"), "in_s": 2, "path": "/once", "body": {"record": format!("{tag}/once"), "ops": [{"op": "kv_incr", "key": format!("{tag}/once-n")}]}}));
    let (s2, v2) = set(json!({"id": format!("retry-{tag}"), "in_s": 1, "path": "/retry", "body": {"record": format!("{tag}/retry"), "fail_first": 1, "fail_key": format!("{tag}/retry-fails")}}));
    let (s3, v3) = set(json!({"id": format!("cron-{tag}"), "cron": "* * * * *", "path": "/cron", "body": {"ops": [{"op": "kv_incr", "key": format!("{tag}/cron-n")}]}}));
    let (s4, v4) = set(json!({"id": format!("boot-{boot}"), "in_s": 86400, "path": "/boot"}));
    c.check("timers: POST /v1/timers from the app's cell at the entry (once, retry, cron, boot) → 201 each", [s1, s2, s3, s4] == [201; 4], format!("{s1} {v1} | {s2} {v2} | {s3} {v3} | {s4} {v4}"));
    let (s, v) = tm_edge(addr, "tmapp", "GET", "/v1/timers", "");
    let ids = tm_ids(&v);
    c.check("timers: GET from the cell lists them", s == 200 && ids.contains(&format!("cron-{tag}")) && ids.contains(&format!("boot-{boot}")), format!("{s} {ids:?}"));

    let mut n = 0;
    let took = until(Duration::from_secs(60), || {
        n = tm_count(addr, "tmapp", &format!("{tag}/once-n"));
        n >= 1
    });
    c.check("timers: `once` (in 2 s) fired — its ops ran in the app's cell", took.is_some(), format!("{n} ({took:?})"));
    let rec = tm_kv(addr, "tmapp", &format!("{tag}/once/"));
    let seen: Value = rec.first().map(|(_, v)| serde_json::from_str(v).unwrap_or(Value::Null)).unwrap_or(Value::Null);
    c.check(
        "timers: the call came as spark-serve's do: POST /once, x-uno-spark-timer = its id, -attempt 1, -timer-at, user-agent uno-spark-timer",
        rec.len() == 1 && seen["timer"] == format!("once-{tag}") && seen["attempt"] == "1" && seen["method"] == "POST" && seen["path"] == "/once" && seen["ua"] == "uno-spark-timer" && seen["at"].as_str().and_then(|a| a.parse::<u64>().ok()).is_some_and(|a| a.abs_diff(now) < 3_600_000),
        format!("{rec:?}"),
    );

    // The retry: 503 first, the next attempt a minute later.
    let mut rec = Vec::new();
    let took = until(Duration::from_secs(200), || {
        rec = tm_kv(addr, "tmapp", &format!("{tag}/retry/"));
        rec.len() >= 2
    });
    c.check("timers: `retry` answered 503 the first time, tried again (attempt 2) and taken", took.is_some() && rec.iter().any(|(k, _)| k.ends_with("/1")) && rec.iter().any(|(k, _)| k.ends_with("/2")), format!("{:?} ({took:?})", rec.iter().map(|(k, _)| k).collect::<Vec<_>>()));
    let fails = tm_count(addr, "tmapp", &format!("{tag}/retry-fails"));
    let once = tm_count(addr, "tmapp", &format!("{tag}/once-n"));
    let (s, v) = tm_edge(addr, "tmapp", "GET", "/v1/timers", "");
    let ids = tm_ids(&v);
    c.check("timers: each fired once in all (once: 1 call; retry: 2 calls); neither is listed any more", once == 1 && fails == 2 && s == 200 && !ids.contains(&format!("once-{tag}")) && !ids.contains(&format!("retry-{tag}")), format!("once {once}, retry {fails}, {ids:?}"));
    // Cron: by now a minute boundary has passed.
    let mut n = 0;
    let took = until(Duration::from_secs(75), || {
        n = tm_count(addr, "tmapp", &format!("{tag}/cron-n"));
        n >= 1
    });
    let next = v["timers"].as_array().and_then(|a| a.iter().find(|t| t["id"] == format!("cron-{tag}"))).and_then(|t| t["next_at"].as_u64());
    c.check("timers: cron `* * * * *` fired and stays with its next minute ahead", took.is_some() && next.is_some_and(|t| t > now && t % 60_000 == 0), format!("{n} calls ({took:?}), next_at {next:?}"));
    let (s, _) = tm_edge(addr, "tmapp", "DELETE", &format!("/v1/timers/cron-{tag}"), "");
    c.check("timers: DELETE the cron from the cell → 200", s == 200, s);

    // Accounts apart.
    let (s, v) = tm_edge(addr, "kvother", "GET", "/v1/timers", "");
    c.check("timers: another account's app (8) lists none of tmapp's timers", s == 200 && tm_ids(&v).is_empty(), format!("{s} {v}"));
    let (s, v, _) = edge_call(addr, "kvother", None, "", &json!({"ops": [{"op": "kv_list", "prefix": "", "limit": 10, "ns": "_uno_timers"}, {"op": "kv_get", "key": "tmapp", "ns": "_uno_timers"}]}).to_string());
    let r = results(&v);
    c.check("timers: the node's record namespace `_uno_timers` is not the app's (denied)", s == 200 && r[0]["err"] == "denied" && r[1]["err"] == "denied", format!("{s} {r:?}"));
    let (s, v, _) = edge_call(addr, "tmapp", None, "", &json!({"ops": [{"op": "kv_get", "key": "tmapp", "ns": "_uno_timers"}]}).to_string());
    c.check("timers: …not even its own app's (denied)", s == 200 && results(&v)[0]["err"] == "denied", format!("{s} {v}"));

    // Free's ceiling (account 7): 10 timers, the 11th refused.
    let (s, v) = tm_edge(addr, "kvapp", "GET", "/v1/timers", "");
    c.check("timers: a Free account's ceilings on the node: 10 timers, 60 s apart", s == 200 && v["limits"]["timers_per_app"] == 10 && v["limits"]["min_gap_s"] == 60, format!("{s} {}", v["limits"]));
    // In requests of a few calls each: a Free call has 10 ms of CPU.
    let batch = |ops: Vec<Value>| -> (Vec<u64>, String) {
        let mut st = Vec::new();
        let mut last = String::new();
        for chunk in ops.chunks(4) {
            let (s, v, _) = edge_call(addr, "kvapp", None, "", &json!({"ops": chunk}).to_string());
            for x in results(&v).iter().take(chunk.len()) {
                st.push(if s == 200 { x["ok"]["status"].as_u64().unwrap_or(0) } else { 0 });
                last = x["ok"]["body"].as_str().map(str::to_string).unwrap_or_else(|| format!("{s} {x}"));
            }
        }
        (st, last)
    };
    let post = |id: String| json!({"op": "fetch", "method": "POST", "url": "https://timers.uno.invalid/v1/timers", "headers": [["content-type", "application/json"]], "body": json!({"id": id, "in_s": 86400}).to_string()});
    let mut ops: Vec<Value> = (0..10).map(|i| post(format!("free-{i}"))).collect();
    ops.push(post(format!("free-x-{tag}")));
    let (st, last) = batch(ops);
    c.check("timers: Free: 10 timers taken, the 11th refused (429 limit)", st.len() == 11 && st[..10].iter().all(|&x| x == 201) && st[10] == 429 && last.contains("\"limit\""), format!("{st:?} {last}"));
    let (st, last) = batch((0..10).map(|i| json!({"op": "fetch", "method": "DELETE", "url": format!("https://timers.uno.invalid/v1/timers/free-{i}"), "headers": [], "body": ""})).collect());
    c.check("timers: …and deleted again (200 each)", st == [200; 10], format!("{st:?} {last}"));

    // For the run after the reboot: one due while the node is down.
    let (s, v) = set(json!({"id": format!("late-{boot}"), "in_s": 25, "path": "/late", "body": {"ops": [{"op": "kv_incr", "key": format!("tmb/late-{boot}-n")}]}}));
    c.check(&format!("timers: `late-{boot}` set for 25 s on (the next run, after the reboot, finds it fired once)"), s == 201, format!("{s} {v}"));
    let hz = as_json(&core.healthz());
    println!("[servecheck] timers: the front's healthz timers {}", hz["timers"]);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Stage B4: a node on the network (`--remote HOST[:LINK]` / `SERVECHECK_NODE`, servecheck_parts/remote.rs);
    // without it, netcheck's QEMU on this host as before.
    let node = remote::resolve(&args);
    if let Some(n) = &node {
        remote::preflight(n);
    }
    let cell = match &node {
        Some(n) => n.cell.clone(),
        None => args.iter().position(|a| a == "remote").and_then(|i| args.get(i + 1).cloned()).unwrap_or_else(|| env("SPARK_CELL")),
    };
    let data = match &node {
        Some(n) => n.data.clone(),
        None => env("SPARK_CELL_DATA"),
    };
    let user = env("SERVECHECK_TICKET");
    let now = now_ms();
    let row = format!("acct-{now}");
    let mut c = Check { fails: 0 };

    let seeded = seed(&data, now, &row, &mut c);

    // 2. The front.
    let dir = std::env::temp_dir().join(format!("servecheck-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let h = spark_serve::access::sha256_hex(SPK_TOKEN.as_bytes());
    let h2 = spark_serve::access::sha256_hex(SPK_TOKEN_OTHER.as_bytes());
    let h3 = spark_serve::access::sha256_hex(SPK_TOKEN_PLUS.as_bytes());
    let h4 = spark_serve::access::sha256_hex(SPK_TOKEN_MAX.as_bytes());
    std::fs::write(
        dir.join("access.conf"),
        format!("token {h} account=7 apps=10 label=servecheck\ntoken {h2} account=8 apps=10 label=servecheck-other\ntoken {h3} account=9 apps=10 plan=plus label=servecheck-plus\ntoken {h4} account={} apps=10 plan=max label=servecheck-load\n", load::ACCOUNT),
    )
    .unwrap();
    let mut cfg = Config::for_tests(&dir);
    // A timer this server kept for `handover` before the app moved to the node (step 6).
    std::fs::create_dir_all(&cfg.state_dir).unwrap();
    // As spark-serve's start: the last node report counted is kept in the state, so a front
    // restarted (U1 1, step 8) does not count a report again (docs/CONTROL_CHANNEL.md §2.2).
    spark_gw::remote::node_reports_counted_file(cfg.state_dir.join("node-reports-counted"));
    if let Ok(t) = spark_serve::timers::TimerStore::open(Some(cfg.state_dir.join("timers.json")), cfg.timers_limits.clone()) {
        let (s, v) = t.api(9, "handover", false, "POST", "/v1/timers", br#"{"id":"handed","in_s":86400,"path":"/handed"}"#, now);
        if s != 201 {
            die(format!("the server's own timer for the hand-over: {s} {v}"));
        }
    }
    // The stand steps' relay between the front and the node's link port (stand.rs).
    let proxy = stand::wanted().then(|| stand::Proxy::start(cell.strip_prefix("link:").unwrap_or(&cell)));
    cfg.cell = Some(match &proxy {
        Some(p) => format!("link:127.0.0.1:{}", p.port),
        None => cell.clone(),
    });
    cfg.cell_target = Some(TARGET.into());
    cfg.cell_data = Some(data.clone());
    cfg.space_url = Some("cell".into());
    // The apps' env.KV on the node's guardian.
    cfg.kv = spark_serve::config::KvMode::Cell;
    // The production default (SPARK_KV_TIMEOUT_MS 3000), not the tests' 1 s: a 1 MiB KV.batch in parts
    // to a TCG guest takes about 1 s, more on a loaded host (servecheck 32: timed out at 1 s).
    cfg.kv_timeout = Duration::from_millis(3000);
    cfg.repl_local = std::env::var("SPARK_REPL_LOCAL").ok().filter(|v| !v.is_empty());
    cfg.fnd_oprun = Some((PathBuf::from(env("FND_OPRUN_CWASM")), PathBuf::from(env("FND_OPRUN_SIGNED"))));
    // `SERVECHECK_IDLE=1` (step 7): the front's idle unload as in production (`SPARK_IDLE_UNLOAD_S`,
    // 20 s here) and its switch (`SPARK_EDGE_KEEP_LOADED`); the tests' config has neither.
    // `SERVECHECK_REWARM=1` (step 8): the front's switches as spark-serve reads them
    // (`SPARK_REWARM_ALL`, `SPARK_REWARM_APPS` 8); the tests' config has neither.
    if stand::on("SERVECHECK_REWARM") {
        cfg.rewarm_all = !matches!(std::env::var("SPARK_REWARM_ALL").as_deref(), Ok("0" | "off" | "no"));
        cfg.rewarm_apps = 8;
    }
    if idle_wanted() {
        cfg.idle_unload = Duration::from_secs(std::env::var("SPARK_IDLE_UNLOAD_S").ok().and_then(|v| v.parse().ok()).unwrap_or(20));
        cfg.edge_keep_loaded = !matches!(std::env::var("SPARK_EDGE_KEEP_LOADED").as_deref(), Ok("0" | "off" | "no"));
    }
    let scratch = dir.join("build");
    let builder = move || -> Box<dyn spark_serve::builder::Builder> {
        let compiler = spark_deploy::Compiler::from_env(Some(TARGET)).unwrap_or_else(|e| die(e));
        let signer = spark_signer::BuildSigner::load(&spark_signer::dev_key_path()).unwrap_or_else(|e| die(e));
        Box::new(spark_serve::builder::WasmCliBuilder { compiler, signer, scratch: scratch.clone() })
    };
    let t = Instant::now();
    let front = stand::Front::start(cfg.clone(), builder());
    let core = front.core.clone();
    // Up: the invocation link and the data link (a deploy needs the system's target and keys).
    let t0 = Instant::now();
    loop {
        let hz = as_json(&core.healthz());
        if hz["data_link"]["up"] == true && hz["cells"]["up"] == true {
            break;
        }
        if t0.elapsed() > Duration::from_secs(120) {
            die(format!("spark-serve's links did not come up in 120 s: {hz}"));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    println!("[servecheck] spark-serve over the stand up after {:.1} s", t.elapsed().as_secs_f64());
    // The node's entry: the remote node's (servecheck_parts/remote.rs), or what netcheck forwarded.
    let edge = match &node {
        Some(n) => n.edge.clone(),
        None => std::env::var("SPARK_EDGE_ADDR").ok().filter(|v| !v.is_empty()),
    };
    // `SERVECHECK_FULL=1`: the restart on a full disk (servecheck_parts/full.rs), parts 3-8 skipped.
    if let Some((account, replays)) = seeded.full {
        full::app_part(&core, edge.as_deref(), now, &mut c);
        drop(core);
        front.stop();
        let link = full::data_link(&data);
        full::end_part(&link, account, replays, now, &mut c);
        println!("\n{}", if c.fails == 0 { "ALL PASS" } else { "SOME CHECKS FAILED" });
        let _ = std::fs::remove_dir_all(&dir);
        std::process::exit(if c.fails == 0 { 0 } else { 1 });
    }
    // `SERVECHECK_LOAD_ONLY=1`: the load part alone (servecheck_parts/load.rs), parts 3-8 skipped.
    if load::only() {
        match &edge {
            Some(addr) => load::load_part(&core, addr, &mut c),
            None => c.check("load: the node's entry (SPARK_EDGE_ADDR / SERVECHECK_EDGE)", false, "none"),
        }
        drop(core);
        front.stop();
        println!("\n{}", if c.fails == 0 { "ALL PASS" } else { "SOME CHECKS FAILED" });
        let _ = std::fs::remove_dir_all(&dir);
        std::process::exit(if c.fails == 0 { 0 } else { 1 });
    }

    // 3. The apps.
    let wasm = wat::parse_str(APP).unwrap_or_else(|e| die(e));
    let deploy = |name: &str, ticket: Option<&str>| -> Resp {
        let q = ticket.map(|t| format!("&ticket={}", t.replace(' ', "%20").replace(',', "%2C"))).unwrap_or_default();
        core.dispatch(req("PUT", "api.spark.test", &format!("/v1/apps/{name}?type=wasm{q}"), Some(SPK_TOKEN), &wasm))
    };
    let t = Instant::now();
    let r = deploy("shop", Some("read:shop:main, op:shop/insert, op:shop/bump"));
    c.check("deploy `shop` with the ceiling read:shop:main, op:shop/insert, op:shop/bump (built for the stand, the ceiling registered on the guardian)", r.status == 200 || r.status == 201, format!("{} {} ({} ms)", r.status, String::from_utf8_lossy(&r.body), t.elapsed().as_millis()));
    let call = |app: &str, auth: Option<&str>, body: &str| -> (u16, Value, u128) {
        let t = Instant::now();
        let r = core.dispatch(req("POST", &format!("{app}.spark.test"), "/", auth, body.as_bytes()));
        let ms = t.elapsed().as_millis();
        let v = as_json(&r);
        eprintln!("  {app} {body} → {} {v} ({ms} ms)", r.status);
        (r.status, v, ms)
    };
    let before = link_requests(&core);
    let (s, v, cold) = call("shop", Some(&user), "h");
    c.check("space_head from the app's cell → the head (pos)", s == 200 && v["pos"].is_u64(), format!("{s} {v} ({cold} ms, the cell's first call)"));
    let (s, v, ms) = call("shop", Some(&user), r#"q{"table":"accounts"}"#);
    let has_row = v["rows"].as_array().is_some_and(|a| a.iter().any(|r| r["id"] == row.as_str()));
    c.check("space_query from the cell → the seeded row", s == 200 && has_row, format!("{s} rows {} ({ms} ms)", v["rows"].as_array().map_or(0, |a| a.len())));
    let (s, v, ms) = call("shop", Some(&user), &format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"app-{now}","row":{{"balance":1}}}},"id":"app-ins-{now}"}}"#));
    c.check("space_op `insert` (built-in) from the cell → ok with a position", s == 200 && v["ok"] == true && v["pos"].is_u64(), format!("{s} {v} ({ms} ms)"));
    let (s2, v2, _) = call("shop", Some(&user), &format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"app-{now}","row":{{"balance":1}}}},"id":"app-ins-{now}"}}"#));
    c.check("the same op id again → the same position (nothing new written)", s2 == 200 && v2["pos"] == v["pos"], format!("{s2} {v2}"));
    let mut warm = Vec::new();
    for _ in 0..5 {
        warm.push(call("shop", Some(&user), "h").2);
    }
    warm.sort_unstable();
    let lbl = stand::label();
    println!("[servecheck] space_head from a warm cell × 5: min {} ms, median {} ms, max {} ms ({lbl})", warm[0], warm[2], warm[4]);
    let after = link_requests(&core);
    println!("[servecheck] data link requests during the app's calls: {} (0 = every call took the local route manager → guardian)", after - before);
    c.check("the app's space calls took the local route (the gateway's data link carried none of them)", after == before, format!("{before} → {after}"));

    // The custom op from a cell: the guardian needs an op cell while the app's cell waits.
    let (s, v, ms) = call("shop", Some(&user), &format!(r#"o{{"op":"bump","args":{{"id":"{row}","by":5}},"id":"app-bump-{now}"}}"#));
    c.check("space_op `bump` (a custom op: an op cell while the app's cell waits) → ok", s == 200 && v["ok"] == true, format!("{s} {v} ({ms} ms)"));
    let (_, v, _) = call("shop", Some(&user), r#"q{"table":"accounts"}"#);
    let bal = v["rows"].as_array().and_then(|a| a.iter().find(|r| r["id"] == row.as_str())).and_then(|r| r["balance"].as_i64());
    c.check("the row after bump: balance 10 + 5", bal == Some(15), format!("{bal:?}"));
    let (s, v, warm_ms) = call("shop", Some(&user), &format!(r#"o{{"op":"bump","args":{{"id":"{row}","by":1}},"id":"app-bump2-{now}"}}"#));
    c.check("a second bump (the op's cell warm)", s == 200 && v["ok"] == true, format!("{s} {v} ({warm_ms} ms)"));
    let (s, v, _) = call("shop", Some(&user), &format!(r#"o{{"op":"bump","args":{{"id":"nobody-{now}","by":1}},"id":"app-bump3-{now}"}}"#));
    c.check("bump of a missing account → the op's refusal reaches the app (422 no_such_account)", s == 200 && v["status"] == 422 && v.to_string().contains("no_such_account"), format!("{s} {v}"));

    // Ceilings.
    let r = deploy("shopread", Some("read:shop:main"));
    c.check("deploy `shopread` with read:shop:main only", r.status == 200 || r.status == 201, r.status);
    let (s, v, _) = call("shopread", Some(&user), &format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"ro-{now}","row":{{"balance":1}}}},"id":"ro-{now}"}}"#));
    c.check("a read-only app's op → refused (403 ticket_invalid, or the denied digit)", (s == 200 && (v["status"] == 403 || v["raw"] == "3")) || s == 403, format!("{s} {v}"));
    let r = deploy("shopplain", None);
    c.check("deploy `shopplain` without a ticket line", r.status == 200 || r.status == 201, r.status);
    let (s, v, _) = call("shopplain", Some(&user), "h");
    // On the stand the manager has no manifest: the guardian refuses by the (empty) registered
    // ceiling; spark-serve's own cells refuse before asking (DENIED, "3").
    c.check("an app without a ticket line → refused (403 ticket_invalid, or the denied digit)", s == 200 && (v["raw"] == "3" || v["status"] == 403), format!("{s} {v}"));
    // A space belongs to its account: account 8's app with the same ceiling — with the user's ticket
    // and without (a service call) — does not reach account 7's shop:main (node-local route).
    let r = core.dispatch(req("PUT", "api.spark.test", &format!("/v1/apps/shopother?type=wasm&ticket={}", "read:shop:main%2C%20op:shop/insert"), Some(SPK_TOKEN_OTHER), &wasm));
    c.check("deploy `shopother` (account 8) with the ceiling read:shop:main, op:shop/insert", r.status == 200 || r.status == 201, r.status);
    let before = link_requests(&core);
    let (s, v, _) = call("shopother", Some(&user), "h");
    let (s2, v2, _) = call("shopother", None, &format!(r#"o{{"op":"insert","args":{{"table":"accounts","id":"x8-{now}","row":{{"balance":1}}}},"id":"x8-{now}"}}"#));
    let foreign = |s: u16, v: &Value| s == 200 && v["status"] == 403 && v["error"] == "ticket_invalid" && v["message"].as_str().is_some_and(|m| m.contains("another account"));
    c.check(
        "another account's app, the same ceiling: head (user's ticket) and insert (service call) → 403 ticket_invalid «another account», on the local route",
        foreign(s, &v) && foreign(s2, &v2) && link_requests(&core) == before,
        format!("{s} {v} / {s2} {v2}"),
    );

    // 4. The same apps from the internet: HTTPS through the node's edge PD (images with
    // SPARK_EDGE=1; netcheck sets SPARK_EDGE_ADDR) — no gateway on the request's path.
    // An edge image whose address got lost on the way (11.11: runs 37-44 skipped parts 4-6 and said
    // ALL PASS): the stand says it expects the edge, so its absence is a failure, not a skip.
    if std::env::var("SERVECHECK_EXPECT_EDGE").is_ok_and(|v| v == "1") {
        c.check("the edge PD's address reached servecheck (SPARK_EDGE_ADDR; parts 4-6 run)", edge.is_some(), format!("{edge:?}"));
    }
    if let Some(addr) = &edge {
        edge_part(&core, addr, &user, &row, now, &mut c);
    }
    // 5. env.KV on the node.
    kv_part(&core, edge.as_deref(), now, &mut c);
    // 6. env.TIMERS on the node.
    if let Some(addr) = &edge {
        timers_part(&core, addr, now, &mut c);
    }
    // 7. An app idle longer than SPARK_IDLE_UNLOAD_S is still served at the node's entry.
    if let (Some(addr), true) = (&edge, idle_wanted()) {
        idle_part(&core, addr, &user, &mut c);
    }
    // 7a. Stage B4's load at the node's entry (`SERVECHECK_LOAD=1`).
    if load::wanted() {
        match &edge {
            Some(addr) => load::load_part(&core, addr, &mut c),
            None => c.check("load: the node's entry (SPARK_EDGE_ADDR / SERVECHECK_EDGE)", false, "none"),
        }
    }

    let front = match &proxy {
        Some(p) => {
            drop(core);
            stand::after_parts(front, p, &cfg, &builder, edge.as_deref(), &user, &mut c)
        }
        None => front,
    };
    let hz = as_json(&front.core.healthz());
    println!("[servecheck] spark-serve healthz data_link: {}", hz["data_link"]);
    // Last: `SERVECHECK_KV_QUERY=1` fills the node (to its ceiling with SERVECHECK_KV_QUERY_MB=200): the
    // run's last step, so every part above ran on a node with room (until 11.11 it was in step 1, and
    // ~30 writes after it were refused `limit`). Its marks first, for the restart run on the full disk
    // (`SERVECHECK_FULL=1`, servecheck_parts/full.rs); then the front gives the data link up (the
    // broker keeps one data session) and the step writes over a link of its own.
    if stand::on("SERVECHECK_KV_QUERY") {
        full::mark_app(&front.core, now, &mut c);
        front.stop();
        let link = full::data_link(&data);
        full::mark_link(&link, now, &mut c);
        stand::kv_query_part(&link, now, &mut c);
    }
    println!("\n{}", if c.fails == 0 { "ALL PASS" } else { "SOME CHECKS FAILED" });
    let _ = std::fs::remove_dir_all(&dir);
    std::process::exit(if c.fails == 0 { 0 } else { 1 });
}
