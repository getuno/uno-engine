// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The data line of a cell system, live (owner: foundation; docs/DATA_LINK.md §5, HW_ACCEPT §6):
//! open the data link to the broker (`SPARK_CELL_DATA=link:HOST:PORT`, key `SPARK_LINK_KEY`) and
//! make the guardian PD answer a few vouched requests - what spark-serve does for an app's
//! `space.*` calls, without spark-serve. Meant for `cell-system/scripts/netcheck.py gw` with
//! `SPARK_GW=target/debug/examples/datacheck` (the `--cell remote ADDR` arguments it adds are ignored).
//!
//!   1. Hello of the system: `caps=guardian` in its label.
//!   2. A request without `x-uno-now` before the node knows the time: 503 `no_clock`.
//!   3. `GET /internal/space/bank:main/head` vouched with a ceiling that covers it: not 503/5xx
//!      (a fresh node has no spaces: 404 `unknown_space` is the expected answer; 200 if it has one).
//!   4. The same outside the ceiling: 403.
//!   5. The ceiling registry: PUT `/internal/apps/1/ops` → 200 grants 1; head without the ceiling
//!      header uses it; GET → grants; DELETE → had; head again → 403.
//!   6. A custom op (`POST …/op`) on a space that does not exist yet: 404, or 503 `unavailable`.
//!   7. The write path: `PUT /internal/space/bank:main` (the definition; grant `space:create:bank`)
//!      → 200 with the head's position — a journal batch on the node's disk; without the grant → 403;
//!      `head` → 200. On a second boot with the same disk the head is there before any write
//!      (the Storage PD replayed the journal): DATACHECK_EXPECT_REPLAY=1 makes that a check.
//!   8. The copy: with `SPARK_REPL_LOCAL=HOST:PORT` (a `uno-repl-recv` keeper) the link forwards the
//!      node's copy connections there; the write's `x-uno-durability` header is printed, and
//!      DATACHECK_EXPECT_DURABILITY=node+copy|node makes it a check (node+copy also expects Hello's
//!      caps=repl — an image built with SPARK_REPL_KEY_FILE).
//!   9. The policy module (an image built with SPARK_POLICY=1): a second space `shop:main` with the
//!      Cedar policy `permit(principal, action, resource);`, the built-in op `insert` and a `query`.
//!      Without the module the op is 403 `denied_by_policy` (fail closed) and a user's ticket cannot be
//!      verified (403); with it the op is 200 and the query shows the row, Hello carries `caps=tickets`,
//!      a value that is not a Biscuit at all is no user's ticket (the call runs under the ceiling, as host N),
//!      and real Biscuits from DATACHECK_TICKET_OK (read+op on shop:main) / DATACHECK_TICKET_WRONG_SPACE /
//!      DATACHECK_TICKET_EXPIRED (`uno-ticket issue` under the image's root key) answer 200 / 403 / 403.
//!      DATACHECK_EXPECT_TICKETS=1 makes the module's presence a check.
//!  10. The op module (DATA_LINK §5.2 (6a)): with `FND_OPRUN_CWASM=…/fnd-oprun-none.cwasm` this tool
//!      plays spark-serve's part — opens the invocation link too (`--cell remote ADDR` as netcheck
//!      gives it, or `SPARK_CELL`) and deploys fnd-oprun under `OPRUN_DEPLOY`, signed with the suites'
//!      TEST key; then a custom JS op on `shop:main` (`bump`, defined with the space) must answer 200
//!      and the query show the row changed — the op ran in a cell of the manager's, asked by the
//!      guardian PD over the gm_* rings. Without the module's deploy the op is 503 `unavailable`
//!      (with the policy module) or 403 `denied_by_policy` (without). DATACHECK_EXPECT_OPS=1 makes the
//!      200 a check. The op's round trip is printed (emulator figures).
//! Exit 0 when every expectation holds. DATACHECK_ROUNDS=N (default 1) repeats step 3 N times and
//! prints the round-trip time (emulator figures: for the shape, not for the record).
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use spark_gw::data_link::DataLink;

const SPACE: &str = "bank:main";

/// The gateway's services for the invocation link: nothing of them is used — the link carries one
/// system deploy and no invocation.
fn services() -> spark_gw::exec::Services {
    use spark_gw::backends::{DirStorage, MemKv, MockAi, MockDb, NoSpace};
    let root = std::env::temp_dir().join(format!("datacheck-storage-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    spark_gw::exec::Services {
        kv: std::sync::Arc::new(MemKv::default()),
        storage: std::sync::Arc::new(DirStorage { root }),
        db: std::sync::Arc::new(MockDb),
        ai: std::sync::Arc::new(MockAi),
        fetch: spark_gw::fetch::Fetcher::new(spark_gw::fetch::FetchPolicy::default()),
        space: std::sync::Arc::new(NoSpace),
        machines: std::sync::Arc::new(spark_gw::uno_machines::UnoMachines::off()),
        timers: None,
        exit: None,
    }
}

fn head(method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let hs: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    json!({"method": method, "path": path, "query": "", "headers": hs}).to_string().into_bytes()
}

fn now_ms() -> String {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0).to_string()
}

struct Check {
    link: std::sync::Arc<DataLink>,
    timeout: Duration,
    fails: u32,
}

impl Check {
    /// One request; `(status, body JSON or the text)`.
    fn req(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, Value) {
        let (s, b, _) = self.req_full(method, path, headers, body);
        (s, b)
    }

    /// One request with the answer's headers (lower-case names, as the guardian sends them).
    fn req_full(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, Value, Vec<(String, String)>) {
        let t0 = Instant::now();
        match self.link.guardian(head(method, path, headers), body.as_bytes().to_vec(), self.timeout) {
            Ok((h, b)) => {
                let hv = serde_json::from_slice::<Value>(&h).unwrap_or(Value::Null);
                let status = hv["status"].as_u64().unwrap_or(0) as u16;
                let hs = hv["headers"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_ascii_lowercase(), p.get(1)?.as_str()?.to_string()))).collect())
                    .unwrap_or_default();
                let body = serde_json::from_slice::<Value>(&b).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&b).into_owned()));
                eprintln!("  {method} {path} → {status} {} ({} ms)", body, t0.elapsed().as_millis());
                (status, body, hs)
            }
            Err(e) => {
                eprintln!("  {method} {path} → link error {e:?} ({} ms)", t0.elapsed().as_millis());
                (0, Value::String(format!("{e:?}")), Vec::new())
            }
        }
    }

    fn check(&mut self, what: &str, ok: bool, got: impl std::fmt::Display) {
        println!("[datacheck] {} - {what}: {got}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            self.fails += 1;
        }
    }
}

fn main() {
    let addr = std::env::var("SPARK_CELL_DATA").unwrap_or_else(|_| {
        eprintln!("datacheck: SPARK_CELL_DATA=link:HOST:PORT (the broker's data link) is required");
        std::process::exit(2)
    });
    let timeout = Duration::from_secs(std::env::var("DATACHECK_TIMEOUT_S").ok().and_then(|s| s.parse().ok()).unwrap_or(60));
    let rounds: u32 = std::env::var("DATACHECK_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let repl_local = std::env::var("SPARK_REPL_LOCAL").ok().filter(|s| !s.is_empty());
    let expect_durability = std::env::var("DATACHECK_EXPECT_DURABILITY").ok().filter(|s| !s.is_empty());
    let link = DataLink::new(&addr, repl_local.as_deref()).unwrap_or_else(|e| {
        eprintln!("datacheck: {e}");
        std::process::exit(2)
    });
    // 1. The session: the broker answers Hello once the TCP connection is authenticated.
    let t0 = Instant::now();
    while !link.maintain() {
        if t0.elapsed() > Duration::from_secs(180) {
            eprintln!("datacheck: the data link did not come up in 180 s ({addr})");
            std::process::exit(1);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let st = link.status();
    println!("[datacheck] data link up after {:.1} s: system {:?}, caps guardian={} repl={}", t0.elapsed().as_secs_f64(), st.system, st.caps_guardian, st.caps_repl);
    let mut c = Check { link: link.clone(), timeout, fails: 0 };
    c.check("Hello carries caps=guardian", st.caps_guardian, &st.system);

    // 10a. The op module: spark-serve's part — the invocation link and the system deploy of fnd-oprun
    // (`Gateway::set_oprun`: a manifest for the system's target, signed with the suites' TEST key).
    let expect_ops = std::env::var("DATACHECK_EXPECT_OPS").is_ok_and(|v| v == "1");
    let oprun = std::env::var("FND_OPRUN_CWASM").ok().filter(|s| !s.is_empty());
    let _gw = oprun.as_ref().map(|path| {
        let args: Vec<String> = std::env::args().collect();
        let cell = args.iter().position(|a| a == "remote").and_then(|i| args.get(i + 1).cloned()).or_else(|| std::env::var("SPARK_CELL").ok()).unwrap_or_else(|| {
            eprintln!("datacheck: FND_OPRUN_CWASM needs the invocation link as well: `--cell remote link:HOST:PORT` (netcheck gives it) or SPARK_CELL");
            std::process::exit(2)
        });
        let bytes = std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("datacheck: FND_OPRUN_CWASM={path}: {e}");
            std::process::exit(2)
        });
        let t = Instant::now();
        let mut gw = spark_gw::Gateway::new_remote(services(), &cell).unwrap_or_else(|e| {
            eprintln!("datacheck: the invocation link {cell}: {e}");
            std::process::exit(2)
        });
        let signer = spark_signer::TestSigner::load(&spark_signer::dev_key_path()).unwrap_or_else(|e| {
            eprintln!("datacheck: {e} (the suites' TEST key: make sign-keys)");
            std::process::exit(2)
        });
        gw.set_dev_signer(Box::new(move |m| signer.sign(m).to_vec()));
        let r = gw.set_oprun(&bytes);
        c.check("FND_OPRUN_CWASM: fnd-oprun deployed on the cell system as OPRUN_DEPLOY (the manager took the gateway's signed system deploy)", matches!(r, Ok(true)), format!("{r:?} ({} KiB, {} ms, link {})", bytes.len() >> 10, t.elapsed().as_millis(), gw.system_label()));
        gw
    });
    if expect_ops && oprun.is_none() {
        c.check("DATACHECK_EXPECT_OPS needs FND_OPRUN_CWASM", false, "unset");
    }

    let now = now_ms();
    let path = format!("/internal/space/{}/head", SPACE.replace(':', "%3A"));
    let vouch = |ceiling: &'static str, now: &'static str| -> Vec<(&'static str, &'static str)> {
        let mut h = vec![("x-uno-account", "1"), ("x-uno-app", "ops"), ("x-uno-invocation", "datacheck-1"), ("x-uno-ceiling", ceiling)];
        if !now.is_empty() {
            h.push(("x-uno-now", now));
        }
        h
    };
    let now: &'static str = Box::leak(now.into_boxed_str());

    // 2. Before the node learned the time (DATA_LINK §5.2 (4)).
    let (s, b) = c.req("GET", &path, &vouch("read:bank:main", ""), "");
    let first_boot = s == 503 && b["error"] == "no_clock";
    c.check("a request without x-uno-now before the clock is known → 503 no_clock (or the node already knows it)", first_boot || (s != 0 && s != 503), format!("{s} {b}"));

    // 3. head inside the ceiling: a round trip through the broker to the guardian PD.
    let mut rtt = Vec::new();
    let mut last = (0u16, Value::Null);
    for _ in 0..rounds.max(1) {
        let t = Instant::now();
        last = c.req("GET", &path, &vouch("read:bank:main", now), "");
        rtt.push(t.elapsed().as_millis());
    }
    let (s, b) = last;
    c.check("GET head inside the ceiling answers (404 unknown_space on a fresh node, 200 with a space)", s == 404 || s == 200, format!("{s} {b}"));
    if rounds > 1 {
        rtt.sort_unstable();
        println!("[datacheck] head × {}: p50 {} ms, p99 {} ms, max {} ms (emulator)", rtt.len(), rtt[rtt.len() / 2], rtt[rtt.len() * 99 / 100], rtt[rtt.len() - 1]);
    }

    // 4. Outside the ceiling.
    let (s, b) = c.req("GET", &path, &vouch("read:shop:main", now), "");
    c.check("GET head outside the ceiling → 403", s == 403, format!("{s} {b}"));

    // 5. The ceiling registry (DATA_LINK §5.2 (6b) identity).
    let reg = "/internal/apps/1/ops";
    let (s, b) = c.req("PUT", reg, &[("content-type", "application/json"), ("x-uno-now", now)], r#"{"space_ticket":"read:bank:main"}"#);
    c.check("PUT /internal/apps/1/ops → 200 grants 1", s == 200 && b["grants"] == 1, format!("{s} {b}"));
    let (s, b) = c.req("GET", &path, &vouch("", now).into_iter().filter(|(k, _)| *k != "x-uno-ceiling").collect::<Vec<_>>(), "");
    c.check("head without x-uno-ceiling uses the registered ceiling (not 403)", s == 404 || s == 200, format!("{s} {b}"));
    let (s, b) = c.req("GET", reg, &[("x-uno-now", now)], "");
    c.check("GET /internal/apps/1/ops → grants 1", s == 200 && b["grants"] == 1, format!("{s} {b}"));
    let (s, b) = c.req("DELETE", reg, &[("x-uno-now", now)], "");
    c.check("DELETE /internal/apps/1/ops → had true", s == 200 && b["had"] == true, format!("{s} {b}"));
    let (s, b) = c.req("GET", &path, &vouch("", now).into_iter().filter(|(k, _)| *k != "x-uno-ceiling").collect::<Vec<_>>(), "");
    c.check("head without a ceiling after DELETE → 403", s == 403, format!("{s} {b}"));

    // 6. A custom op on a space that is not there yet (or has no such op).
    let op_path = format!("/internal/space/{}/op", SPACE.replace(':', "%3A"));
    let mut hs = vouch("op:bank/credit", now);
    hs.push(("content-type", "application/json"));
    let (s, b) = c.req("POST", &op_path, &hs, r#"{"id":"datacheck-op-1","op":"credit","args":{"amount":1}}"#);
    c.check("POST an op of a space that is not there → 404 (no space / no such op), or 503 unavailable", s == 503 || s == 404, format!("{s} {b}"));

    // 7. The write path: the space's definition, a journal batch on the node's disk.
    let def_path = format!("/internal/space/{}", SPACE.replace(':', "%3A"));
    let expect_replay = std::env::var("DATACHECK_EXPECT_REPLAY").is_ok_and(|v| v == "1");
    let (s0, b0) = c.req("GET", &path, &vouch("read:bank:main", now), "");
    let replayed = s0 == 200;
    println!("[datacheck] node state before any write: {}", if replayed { format!("the space is there (replayed from the disk), pos {}", b0["pos"]) } else { format!("fresh ({s0})") });
    if expect_replay {
        c.check("DATACHECK_EXPECT_REPLAY: the head of a previous boot came back from the Storage PD", replayed, format!("{s0} {b0}"));
    }
    let def = r#"{"tables":{"accounts":{}},"policy":"","ops":{}}"#;
    let mut hs = vouch("read:bank:main", now);
    hs.push(("content-type", "application/json"));
    let (s, b) = c.req("PUT", &def_path, &hs, def);
    c.check("PUT the definition without space:create → 403", s == 403 && b["message"].as_str().is_some_and(|m| m.contains("space:create:bank")), format!("{s} {b}"));
    let mut hs = vouch("space:create:bank, read:bank:main", now);
    hs.push(("content-type", "application/json"));
    let t = Instant::now();
    let (s, b, rh) = c.req_full("PUT", &def_path, &hs, def);
    let write_ms = t.elapsed().as_millis();
    c.check("PUT the definition with space:create:bank → 200 (a journal batch written)", s == 200 && b["pos"].is_u64(), format!("{s} {b} ({write_ms} ms)"));
    let durability = rh.iter().find(|(k, _)| k == "x-uno-durability").map(|(_, v)| v.clone()).unwrap_or_else(|| "(no header)".into());
    let (s, b) = c.req("GET", &path, &vouch("read:bank:main", now), "");
    c.check("GET head after the write → 200 with the position", s == 200 && b["pos"].is_u64(), format!("{s} {b}"));
    println!("[datacheck] write (definition) {write_ms} ms (emulator); head pos {}; durability {durability}", b["pos"]);

    // 8. The copy: what the write's durability header says, against the expectation.
    if let Some(want) = &expect_durability {
        let st = link.status();
        if want == "node+copy" {
            c.check("DATACHECK_EXPECT_DURABILITY=node+copy: Hello carries caps=repl (an image with the copy's keys)", st.caps_repl, &st.system);
        }
        c.check(&format!("DATACHECK_EXPECT_DURABILITY={want}: the write's x-uno-durability"), &durability == want, format!("{durability} (keeper via SPARK_REPL_LOCAL: {})", repl_local.as_deref().unwrap_or("none")));
    }

    // 9. The policy module: a Cedar policy decides rows; a user's ticket is verified on the node.
    let st = link.status();
    let has_module = st.system.contains("caps=tickets");
    let expect_tickets = std::env::var("DATACHECK_EXPECT_TICKETS").is_ok_and(|v| v == "1");
    println!("[datacheck] policy module on the node: {} (Hello: {})", if has_module { "yes (caps=tickets)" } else { "no" }, st.system);
    if expect_tickets {
        c.check("DATACHECK_EXPECT_TICKETS: Hello carries caps=tickets (an image with the policy module)", has_module, &st.system);
    }
    let shop_def_path = "/internal/space/shop%3Amain";
    let shop_head = "/internal/space/shop%3Amain/head";
    // `bump`: a custom JS op (step 10b) — reads the account, writes its balance.
    let shop_def = r#"{"tables":{"accounts":{"columns":{"balance":"int"}}},"policy":"permit(principal, action, resource);","ops":{"bump":{"reads":["accounts/{id}"],"writes":["accounts/{id}.balance"],"lang":"js","code":"export function check({ args, rows }) { if (!rows[`accounts/${args.id}`]) return 'no_such_account'; if (!Number.isInteger(args.by)) return 'bad_amount'; return true; }\nexport function apply({ args, rows }) { const r = rows[`accounts/${args.id}`]; return { [`accounts/${args.id}`]: { balance: r.balance + args.by } }; }"}}}"#;
    let mut hs = vouch("space:create:shop, read:shop:main", now);
    hs.push(("content-type", "application/json"));
    let (s, b) = c.req("PUT", shop_def_path, &hs, shop_def);
    c.check("PUT the definition of shop:main with a Cedar policy → 200", s == 200 && b["pos"].is_u64(), format!("{s} {b}"));
    let mut hs = vouch("op:shop/insert, read:shop:main", now);
    hs.push(("content-type", "application/json"));
    let (s, b) = c.req("POST", "/internal/space/shop%3Amain/op", &hs, &format!(r#"{{"id":"datacheck-ins-{now}","op":"insert","args":{{"table":"accounts","id":"alice-{now}","row":{{"balance":10}}}}}}"#));
    if has_module {
        c.check("insert under permit-all Cedar with the module → 200 (the module decided the row)", s == 200, format!("{s} {b}"));
    } else {
        c.check("insert under a Cedar policy without the module → 403 denied_by_policy (fail closed)", s == 403 && b["error"] == "denied_by_policy", format!("{s} {b}"));
    }
    let (s, b) = c.req("POST", "/internal/space/shop%3Amain/query", &hs, r#"{"table":"accounts"}"#);
    let rows = b["rows"].as_array().map(|a| a.len());
    if has_module {
        c.check("query with the module → 200 with the inserted row", s == 200 && rows.is_some_and(|n| n >= 1), format!("{s} rows {rows:?}"));
    } else {
        c.check("query without the module → 200 with no rows (nothing it cannot decide)", s == 200 && rows == Some(0), format!("{s} rows {rows:?}"));
    }
    // 10b. The custom op: with fnd-oprun on the system the guardian hands the job to the manager over
    // the gm_* rings, the cell runs `check`/`apply`, the guardian applies the writes → 200.
    let mut hs = vouch("op:shop/bump, read:shop:main", now);
    hs.push(("content-type", "application/json"));
    let t = Instant::now();
    let (s, b) = c.req("POST", "/internal/space/shop%3Amain/op", &hs, &format!(r#"{{"id":"datacheck-bump-{now}","op":"bump","args":{{"id":"alice-{now}","by":5}}}}"#));
    let op_ms = t.elapsed().as_millis();
    if !has_module {
        c.check("a custom op without the policy module → 403 denied_by_policy (fail closed)", s == 403 && b["error"] == "denied_by_policy", format!("{s} {b}"));
    } else if oprun.is_some() {
        c.check("the custom op `bump` with fnd-oprun on the system → 200 (ran in a cell of the manager's)", s == 200 && b["pos"].is_u64(), format!("{s} {b} ({op_ms} ms)"));
        let (s, b) = c.req("POST", "/internal/space/shop%3Amain/query", &hs, r#"{"table":"accounts"}"#);
        let me = format!("alice-{now}");
        let row = b["rows"].as_array().and_then(|a| a.iter().find(|r| r["id"] == me)).cloned();
        c.check("the query after the op shows this boot's row bumped 10 → 15", s == 200 && row.as_ref().is_some_and(|r| r["balance"] == 15), format!("{s} {}", row.map(|r| r.to_string()).unwrap_or_else(|| b.to_string())));
        // A second run: the cell is warm now — the op's own cost on this system.
        let t = Instant::now();
        let (s2, b2) = c.req("POST", "/internal/space/shop%3Amain/op", &hs, &format!(r#"{{"id":"datacheck-bump2-{now}","op":"bump","args":{{"id":"alice-{now}","by":1}}}}"#));
        println!("[datacheck] custom op round trip: first {op_ms} ms (the cell's start), second {} ms → {s2} {b2} (emulator)", t.elapsed().as_millis());
        c.check("the second run of the custom op → 200", s2 == 200, format!("{s2} {b2}"));
        let (s3, b3) = c.req("POST", "/internal/space/shop%3Amain/op", &hs, &format!(r#"{{"id":"datacheck-bump3-{now}","op":"bump","args":{{"id":"nobody-{now}","by":1}}}}"#));
        c.check("the op's `check` refuses (no_such_account) → 4xx with the reason from the cell", (400..500).contains(&s3) && b3.to_string().contains("no_such_account"), format!("{s3} {b3}"));
    } else {
        c.check("a custom op without fnd-oprun on the system → 503 unavailable (nothing runs it; built-ins work)", s == 503, format!("{s} {b} ({op_ms} ms)"));
    }
    if expect_ops && !(has_module && oprun.is_some()) {
        c.check("DATACHECK_EXPECT_OPS: the policy module and FND_OPRUN_CWASM are both there", false, format!("module {has_module}, oprun {}", oprun.is_some()));
    }

    let ticket = |name: &str| std::env::var(name).ok().filter(|t| !t.is_empty());
    let mut with_garbage = vouch("read:shop:main", now);
    with_garbage.push(("x-uno-ticket", "EqAB.biscuit"));
    let (s, b) = c.req("GET", shop_head, &with_garbage, "");
    if has_module {
        // host N's `is_biscuit`: a value that is not a Biscuit at all is no user's ticket — the call runs under the vouch ticket (the ceiling)
        c.check("an x-uno-ticket that is not a Biscuit at all, with the module → the call runs under the ceiling (200, as host N)", s == 200, format!("{s} {b}"));
    } else {
        c.check("a user's ticket without the module → 403 (cannot be verified here; not downgraded)", s == 403, format!("{s} {b}"));
    }
    for (name, want, what) in [("DATACHECK_TICKET_OK", 200u16, "a real Biscuit (read+op on shop:main) → 200: the user's rights ∩ the ceiling"),
                               ("DATACHECK_TICKET_WRONG_SPACE", 403, "a real Biscuit for another space → 403"),
                               ("DATACHECK_TICKET_EXPIRED", 403, "a real Biscuit past its expiry → 403 (the node's wall clock from the gateway)")] {
        if let Some(t) = ticket(name) {
            let t: &'static str = Box::leak(t.into_boxed_str());
            let mut h = vouch("read:shop:main", now);
            h.push(("x-uno-ticket", t));
            let (s, b) = c.req("GET", shop_head, &h, "");
            if has_module {
                c.check(what, s == want, format!("{s} {b}"));
            } else {
                c.check(&format!("{name} without the module → 403 (cannot be verified on this node)"), s == 403, format!("{s} {b}"));
            }
        } else if expect_tickets {
            c.check(&format!("{name} is set (uno-ticket issue under the image's root key)"), false, "unset");
        }
    }

    let st = link.status();
    println!("[datacheck] link: requests {} answered {} timeouts {} connects {}", st.requests, st.answered, st.timeouts, st.connects);
    println!("\n{}", if c.fails == 0 { "ALL PASS" } else { "SOME CHECKS FAILED" });
    std::process::exit(if c.fails == 0 { 0 } else { 1 });
}
