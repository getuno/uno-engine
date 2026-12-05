// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Dev entry point.
//!   spark-gw selftest <hostfns.cwasm>       — S1 host-function and metering checks + numbers
//!   spark-gw langs <dir>                    — Rust/C/Go guests over WASI + spark ABI, deploy checks
//!   spark-gw components <dir>               — JS/Python components (WASI 0.2 + uno:spark), Javy baseline
//!   spark-gw run <x.cwasm> <plan> <METHOD> <URL> [body] [--bundle DIR]   — one request
//!   spark-gw console <hostfns.cwasm>        — S2: quota leases and usage batches against a mock console
//!   spark-gw b4check <dir>                  — NODE_ACCEPTANCE §B4: idle session, killed gateway, silent path, H1 (b4check.rs)
//! Everything is local: KV in memory, storage in a temp folder, DB and AI mocked, fetch real but
//! guarded (the selftest's own mock server is the only private address allowed).

use serde_json::{Value, json};
use spark_gw::backends::{DirStorage, MemKv, MockAi, MockDb};
use spark_gw::exec::{Services, Spark};
use spark_gw::fetch::{FetchPolicy, Fetcher};
use spark_gw::plan::Plan;
use spark_proto::Outcome;
use spark_gw::secrets::{Secret, Secrets};
use spark_core::vfs::Bundle;
use spark_gw::{Gateway, HttpIn, HttpOut, InvokeOpts};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

mod b4check;
mod console_check;
mod evict_check;
mod linkcheck;
mod sign_check;

/// Address of a remote cell system (`--cell remote <addr>` → env `SPARK_CELL`), or `None` for the
/// in-process cell. The host-call executor, metering and selftests are identical for both.
fn cell_addr() -> Option<String> {
    std::env::var("SPARK_CELL").ok().filter(|s| !s.is_empty())
}

/// A gateway on whichever cell backend was selected. Panics with a clear message if the remote
/// system cannot be reached (run `spark-cell-sim <addr>` or boot the seL4 system in QEMU first).
/// Every gateway of the harness signs its dev deploys with the suites' TEST key (`make sign-keys`:
/// build/sign/, or the file in `SPARK_SIGN_KEY`) — the builder's part, played here, outside the
/// gateway library (docs/ARTIFACT_SIGNING.md §2).
fn dev_signed(mut gw: Gateway) -> Gateway {
    let signer = spark_signer::TestSigner::load(&spark_signer::dev_key_path()).unwrap_or_else(|e| panic!("{e}"));
    gw.set_dev_signer(Box::new(move |m| signer.sign(m).to_vec()));
    gw
}

fn gateway(svc: Services) -> Gateway {
    let gw = dev_signed(gateway_bare(svc));
    // The guardian PD's op module (DATA_LINK.md §5.2 (6)): `FND_OPRUN_CWASM` names the artifact
    // compiled for the cell system (`uno-policy-aot --cell --target x86_64-unknown-none`); the
    // gateway deploys it under OPRUN_DEPLOY at the start of every session.
    if let Ok(path) = std::env::var("FND_OPRUN_CWASM") {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("FND_OPRUN_CWASM={path}: {e}"));
        match gw.set_oprun(&bytes) {
            Ok(true) => eprintln!("[spark-gw] fnd-oprun ({} KiB) deployed on the cell system as {:#x}: the guardian's custom ops run there", bytes.len() >> 10, spark_bmsg::OPRUN_DEPLOY),
            Ok(false) => eprintln!("[spark-gw] fnd-oprun ({} KiB) is deployed when the cell system link comes up", bytes.len() >> 10),
            Err(e) => panic!("FND_OPRUN_CWASM={path}: {e}"),
        }
    }
    gw
}

fn gateway_bare(svc: Services) -> Gateway {
    match cell_addr() {
        Some(addr) => {
            let gw = Gateway::new_remote(svc, &addr).unwrap_or_else(|e| panic!("connect to the cell system at {addr}: {e} (start spark-cell-sim or the QEMU system)"));
            eprintln!("[spark-gw] cell backend: {} at {addr}", gw.system_label());
            gw
        }
        None => Gateway::new(svc),
    }
}

fn services(dev_allow: Vec<SocketAddr>, storage_root: std::path::PathBuf) -> Services {
    Services {
        kv: Arc::new(MemKv::default()),
        storage: Arc::new(DirStorage { root: storage_root }),
        db: Arc::new(MockDb),
        ai: Arc::new(MockAi),
        fetch: Fetcher::new(FetchPolicy { dev_allow, ..Default::default() }),
        machines: Arc::new(spark_gw::uno_machines::UnoMachines::off()),
        timers: None,
        exit: None,
        space: Arc::new(spark_gw::backends::NoSpace),
    }
}

fn spark(name: &str, account: u64, plan: Plan) -> Spark {
    let mut secrets = Secrets::default();
    secrets
        .insert("TG_TOKEN", Secret { value: b"123:ABC".to_vec(), hosts: vec!["127.0.0.1".into()], readable: false })
        .unwrap();
    secrets.insert("HOOK_SECRET", Secret { value: b"s3cr3t".to_vec(), hosts: vec![], readable: false }).unwrap();
    Spark {
        account,
        name: name.into(),
        plan,
        env: HashMap::from([("GREETING".to_string(), "hi".to_string())]),
        secrets,
        kv: vec!["default".into()],
        dbs: vec!["shop".into()],
        storage: true,
        ai: true,
        dev_cpu_ms: None,
        dev_cell_mem: None,
        always_on: false,
        dev_idle_ms: None,
        space_ticket: None,
        kv_space: None,
        exit_ip: None,
    }
}

/// Tiny HTTP server for fetch tests: `/slow` sleeps 300 ms, `/redirect-meta` redirects to the
/// cloud metadata address, anything else echoes the request line.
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
                let (status, extra, text) = if path.starts_with("/slow") {
                    std::thread::sleep(Duration::from_millis(300));
                    ("200 OK", String::new(), "slow".to_string())
                } else if path.starts_with("/redirect-meta") {
                    ("302 Found", "Location: http://169.254.169.254/latest/meta-data/\r\n".to_string(), String::new())
                } else {
                    ("200 OK", String::new(), line.trim().to_string())
                };
                let mut s = s;
                let _ = write!(s, "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
            });
        }
    });
    addr
}

fn call(gw: &Gateway, name: &str, ops: Value) -> HttpOut {
    gw.handle(
        name,
        HttpIn {
            method: "POST".into(),
            url: format!("https://{name}.spark.local/test"),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: json!({ "ops": ops }).to_string().into_bytes(),
        },
    )
}

fn results(o: &HttpOut) -> Vec<Value> {
    serde_json::from_slice::<Value>(&o.body).ok().and_then(|v| v["results"].as_array().cloned()).unwrap_or_default()
}

struct Report {
    rows: Vec<(String, bool, String)>,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        let detail = detail.into();
        if std::env::var("SPARK_PROGRESS").is_ok() {
            let d: String = detail.chars().take(300).collect();
            eprintln!("[check] {}: {name}{}", if ok { "PASS" } else { "FAIL" }, if ok { String::new() } else { format!("  >> {d}") });
        }
        self.rows.push((name.to_string(), ok, detail));
    }
}

/// The host's own float and vector arithmetic (the same source as the guest's: guest/hostfns/src/floats.rs).
mod floats {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guest/hostfns/src/floats.rs"));
}

/// Float and vector arithmetic of the hostfns guest (Rust), line by line against the same code run
/// here on the host: f32/f64 floor, ceil, trunc, nearest, sqrt, abs, neg, copysign, saturating
/// conversions to i32/u32/i64/u64 and back, promote/demote, min/max, the library's fused
/// multiply-add; WebAssembly SIMD rounding, byte swizzle and shuffle, relaxed multiply-add. Some of
/// these the engine compiles into calls of its own helpers with the operands in float registers,
/// which a soft-float build of the runtime does not read (docs/X86_COMPONENTS.md): floor(2.5)
/// answered 2.5 in an x86_64 cell.
fn float_check(rep: &mut Report, gw: &Gateway, name: &str) {
    let o = call(gw, name, json!([{"op": "floats"}, {"op": "simd"}]));
    let rr = results(&o);
    let got = |i: usize| -> Vec<String> {
        rr.get(i).and_then(|v| v["ok"].as_array()).map(|a| a.iter().map(|s| s.as_str().unwrap_or("?").to_string()).collect()).unwrap_or_default()
    };
    let sets = [
        ("float arithmetic: rounding, sqrt, conversions, min/max of f32 and f64 (ties, ±0, edges of the integers, NaN) as on the host", got(0), floats::float_set()),
        ("vector arithmetic (SIMD): rounding, byte swizzle and shuffle, relaxed multiply-add as on the host", got(1), floats::simd_want()),
    ];
    for (title, got, want) in sets {
        let bad: Vec<String> = (0..want.len().max(got.len()))
            .filter(|&i| got.get(i) != want.get(i))
            .map(|i| format!("line {i}: got `{}`, the host has `{}`", got.get(i).map_or("nothing", |s| s.as_str()), want.get(i).map_or("nothing", |s| s.as_str())))
            .collect();
        let detail = match bad.first() {
            None => format!("{} {} lines, all equal", o.status, want.len()),
            Some(first) => format!("{} {} of {} lines differ; {first}", o.status, bad.len(), want.len()),
        };
        rep.check(title, o.status == 200 && bad.is_empty(), detail);
    }
}

/// What `/?op=round` of guest/js-hello answers: per number, Math.floor, ceil, trunc, round, sqrt of
/// the absolute value, `% 1`, `| 0`, toFixed(0), parseInt, Math.fround, the day of that many days
/// since 1970. (The language's rules, checked against another engine; the native suite is the reference.)
const ROUND_JS: [&str; 12] = [
    "2 3 2 3 1.5811388300841898 0.5 2 3 2 2.5 3",
    "-3 -2 -2 -2 1.5811388300841898 -0.5 -2 -3 -2 -2.5 29",
    "0 1 0 1 0.7071067811865476 0.5 0 1 0 0.5 1",
    "-1 -0 -0 -0 0.7071067811865476 -0.5 0 -1 -0 -0.5 31",
    "1 2 1 2 1.224744871391589 0.5 1 2 1 1.5 2",
    "-2 -1 -1 -1 1.224744871391589 -0.5 -1 -2 -1 -1.5 30",
    "0 1 0 0 0.7071067811865475 0.49999999999999994 0 0 0 0.5 1",
    "7 8 7 8 2.8106938645110393 0.9000000000000004 7 8 7 7.900000095367432 8",
    "-8 -7 -7 -8 2.8106938645110393 -0.9000000000000004 -7 -8 -7 -7.900000095367432 24",
    "123456 123457 123456 123457 351.3641828644462 0.7890000000043074 123456 123457 123456 123456.7890625 6",
    "4294967295 4294967296 4294967295 4294967296 65535.9999961853 0.5 -1 4294967296 4294967295 4294967296 NaN",
    "1e+21 1e+21 1e+21 1e+21 31622776601.683792 0 -559939584 1e+21 1 1.0000000200408773e+21 NaN",
];

/// The same of guest/py-hello: math.floor, ceil, trunc, round(v), round(v, 1), int, `// 1`, `% 1`,
/// math.fmod(v, 1), sqrt of the absolute value, divmod(v, 2), "%.0f".
const ROUND_PY: [&str; 12] = [
    "2 3 2 2 2.5 2 2.0 0.5 0.5 1.5811388300841898 (1.0, 0.5) '2'",
    "-3 -2 -2 -2 -2.5 -2 -3.0 0.5 -0.5 1.5811388300841898 (-2.0, 1.5) '-2'",
    "0 1 0 0 0.5 0 0.0 0.5 0.5 0.7071067811865476 (0.0, 0.5) '0'",
    "-1 0 0 0 -0.5 0 -1.0 0.5 -0.5 0.7071067811865476 (-1.0, 1.5) '-0'",
    "1 2 1 2 1.5 1 1.0 0.5 0.5 1.224744871391589 (0.0, 1.5) '2'",
    "-2 -1 -1 -2 -1.5 -1 -2.0 0.5 -0.5 1.224744871391589 (-1.0, 0.5) '-2'",
    "0 1 0 0 0.5 0 0.0 0.49999999999999994 0.49999999999999994 0.7071067811865475 (0.0, 0.49999999999999994) '0'",
    "7 8 7 8 7.9 7 7.0 0.9000000000000004 0.9000000000000004 2.8106938645110393 (3.0, 1.9000000000000004) '8'",
    "-8 -7 -7 -8 -7.9 -7 -8.0 0.09999999999999964 -0.9000000000000004 2.8106938645110393 (-4.0, 0.09999999999999964) '-8'",
    "123456 123457 123456 123457 123456.8 123456 123456.0 0.7890000000043074 0.7890000000043074 351.3641828644462 (61728.0, 0.7890000000043074) '123457'",
    "4294967295 4294967296 4294967295 4294967296 4294967295.5 4294967295 4294967295.0 0.5 0.5 65535.9999961853 (2147483647.0, 1.5) '4294967296'",
    "1000000000000000000000 1000000000000000000000 1000000000000000000000 1000000000000000000000 1e+21 1000000000000000000000 1e+21 0.0 0.0 31622776601.683792 (5e+20, 0.0) '1000000000000000000000'",
];

/// Float rounding in a component: the language's engine (StarlingMonkey, CPython) and its C
/// library do it for the customer's `Math.round`, `round()`, `int()`, `//`, `%`, dates
/// (docs/X86_COMPONENTS.md; for a Rust guest: `float_check`).
fn round_check_comp(rep: &mut Report, gw: &Gateway, lang: &str, name: &str, base: &str) {
    let js = js_lang(lang);
    let o = creq(gw, name, "/?op=round", base, "", InvokeOpts::fresh());
    let want: &[&str] = if js { &ROUND_JS } else { &ROUND_PY };
    let got: Vec<String> = serde_json::from_slice(&o.body).unwrap_or_default();
    let bad: Vec<usize> = (0..want.len().max(got.len())).filter(|&i| got.get(i).map(String::as_str) != want.get(i).copied()).collect();
    let detail = match bad.first() {
        None => format!("{} {} numbers, all as the language says", o.status, want.len()),
        Some(&i) => format!("{} {} of {} differ; number {i}: got `{}`, must be `{}`", o.status, bad.len(), want.len(), got.get(i).map_or("nothing", |s| s.as_str()), want.get(i).copied().unwrap_or("nothing")),
    };
    let what = if js { "Math.floor/ceil/trunc/round, sqrt, %, bitwise or, toFixed, parseInt, fround, dates" } else { "math.floor/ceil/trunc, round(), int(), //, %, fmod, sqrt, divmod, %.0f" };
    rep.check(&format!("{lang}: float rounding ({what})"), o.status == 200 && bad.is_empty(), detail);
}

fn median(mut v: Vec<u64>) -> u64 {
    v.sort();
    v[v.len() / 2]
}

/// Slack (µs) past a CPU bound for a stop by the in-process deadline callback: the 1 ms epoch
/// tick plus the host's scheduling.
const NATIVE_STOP_SLACK_US: u64 = 3_000;

/// `dir`: where the build put the start-up fixtures next to `hostfns.cwasm` (make s1-guest; see
/// `deploy_path_checks` and guest/start-loop).
fn selftest(cwasm: &[u8], dir: &Path) -> bool {
    let fixture = |name: &str| std::fs::read(dir.join(name)).map_err(|e| format!("{}: {e} (make s1-guest)", dir.join(name).display()));
    // TEST FIXTURE: compiled around the deploy check (see `deploy_path_checks`).
    let start_loop = fixture(UNCHECKED_START_LOOP);
    let srv = mock_server();
    let tmp = std::env::temp_dir().join(format!("spark-selftest-{}", std::process::id()));
    let mut gw = gateway(services(vec![srv], tmp.clone()));
    for (n, a, p) in [("free-bot", 1, Plan::Free), ("small-app", 2, Plan::Small), ("plus-app", 3, Plan::Plus), ("free-conc", 4, Plan::Free)] {
        gw.deploy(spark(n, a, p), cwasm, Bundle::empty()).expect("deploy");
    }
    let mut rep = Report { rows: Vec::new() };
    let base = format!("http://{srv}");
    float_check(&mut rep, &gw, "free-bot");

    // --- KV
    let o = call(&gw, "free-bot", json!([
        {"op": "kv_put", "key": "a", "value": "1"},
        {"op": "kv_get", "key": "a"},
        {"op": "kv_put", "key": "a", "value": "2", "if_version": 5},
        {"op": "kv_put", "key": "a", "value": "2", "if_version": 1},
        {"op": "kv_incr", "key": "hits"}, {"op": "kv_incr", "key": "hits", "delta": 41},
        {"op": "kv_list", "prefix": ""},
        {"op": "kv_delete", "key": "a"}, {"op": "kv_get", "key": "a"},
        {"op": "kv_get", "ns": "other", "key": "a"},
        {"op": "kv_put", "key": "t", "value": "x", "ttl": 5}
    ]));
    let r = results(&o);
    let want = json!([{"ok":1},{"ok":"1"},{"err":"conflict"},{"ok":2},{"ok":1},{"ok":42}]);
    let kv_ok = o.status == 200
        && r.len() == 11
        && r[..6] == want.as_array().unwrap()[..]
        && r[6]["ok"]["keys"].as_array().map(|k| k.len()) == Some(2)
        && r[7] == json!({"ok": null})
        && r[8] == json!({"ok": null})
        && r[9] == json!({"err": "denied"})
        && r[10] == json!({"err": "bad_arg"});
    rep.check("kv: put/get/CAS/incr/list/delete, unbound ns denied, ttl≥60", kv_ok, format!("{}", Value::Array(r.clone())));

    // --- storage
    let o = call(&gw, "free-bot", json!([
        {"op": "storage_put", "path": "x/y.txt", "data": "hello"},
        {"op": "storage_get", "path": "x/y.txt"},
        {"op": "storage_list", "prefix": "x/"},
        {"op": "storage_url", "path": "x/y.txt"},
        {"op": "storage_delete", "path": "x/y.txt"},
        {"op": "storage_get", "path": "x/y.txt"},
        {"op": "storage_put", "path": "../../etc/x", "data": "no"}
    ]));
    let r = results(&o);
    let st_ok = r.len() == 7
        && r[1] == json!({"ok": "hello"})
        && r[2]["ok"]["objects"][0]["path"] == "x/y.txt"
        && r[3]["ok"].as_str().is_some_and(|u| u.contains("x/y.txt"))
        && r[5] == json!({"err": "not_found"})
        && r[6] == json!({"err": "bad_arg"});
    rep.check("storage: put/get/list/url/delete, path escape refused", st_ok, format!("{}", Value::Array(r)));

    // --- db
    let o1 = call(&gw, "free-bot", json!([{"op": "db_query", "db": "shop", "sql": "select 1"}]));
    let o2 = call(&gw, "small-app", json!([
        {"op": "db_query", "db": "shop", "sql": "select $1", "params": [5]},
        {"op": "db_batch", "db": "shop", "stmts": [{"sql": "insert 1"}, {"sql": "insert 2"}]},
        {"op": "db_query", "db": "nope", "sql": "select 1"}
    ]));
    let (r1, r2) = (results(&o1), results(&o2));
    let db_ok = r1[0] == json!({"err": "denied"})
        && r2[0]["ok"]["rowCount"] == 1
        && r2[1]["ok"].as_array().map(|a| a.len()) == Some(2)
        && r2[2] == json!({"err": "denied"});
    rep.check("db: Free denied, Small query+batch, unbound db denied", db_ok, format!("{} {}", Value::Array(r1), Value::Array(r2)));

    // --- ai
    let r = results(&call(&gw, "free-bot", json!([{"op": "ai", "prompt": "héllo"}])));
    let ai_ok = r[0]["ok"]["choices"][0]["message"]["content"] == "echo: héllo";
    rep.check("ai: chat via gateway (mock)", ai_ok, format!("{}", r[0]));

    // --- env and secrets
    let r = results(&call(&gw, "free-bot", json!([
        {"op": "env", "name": "GREETING"},
        {"op": "env", "name": "TG_TOKEN"},
        {"op": "env", "name": "NOPE"},
        {"op": "secret_eq", "name": "HOOK_SECRET", "data": "s3cr3t"},
        {"op": "secret_eq", "name": "HOOK_SECRET", "data": "guess"},
        {"op": "secret_hmac", "name": "HOOK_SECRET", "data": "body"}
    ])));
    let mac = spark_gw::secrets::hmac_sha256(b"s3cr3t", b"body").iter().map(|b| format!("{b:02x}")).collect::<String>();
    let env_ok = r[0] == json!({"ok": "hi"})
        && r[1]["ok"].as_str().is_some_and(|p| p.starts_with("__UNO_SECRET_TG_TOKEN_") && !p.contains("123:ABC"))
        && r[2] == json!({"ok": null})
        && r[3] == json!({"ok": true})
        && r[4] == json!({"ok": false})
        && r[5] == json!({"ok": mac});
    rep.check("env + secrets: placeholder (value never in guest), eq, hmac", env_ok, format!("{}", Value::Array(r)));

    // --- fetch
    let r = results(&call(&gw, "free-bot", json!([
        {"op": "fetch", "url": format!("{base}/echo")},
        {"op": "fetch_with_secret", "secret": "TG_TOKEN", "url": format!("{base}/bot{{SECRET}}/sendMessage")},
        {"op": "fetch_with_secret", "secret": "TG_TOKEN", "url": "http://example.com/bot{SECRET}/x"},
        {"op": "fetch", "url": "http://169.254.169.254/latest/meta-data/"},
        {"op": "fetch", "url": "http://10.0.0.1/"},
        {"op": "fetch", "url": "http://127.0.0.1:1/"},
        {"op": "fetch", "url": format!("{base}/redirect-meta")},
        {"op": "fetch", "url": "file:///etc/passwd"}
    ])));
    let f_ok = r[0]["ok"]["status"] == 200
        && r[1]["ok"]["body"].as_str().is_some_and(|b| b.contains("/bot123:ABC/sendMessage"))
        && r[2] == json!({"err": "denied"})
        && r[3] == json!({"err": "denied"})
        && r[4] == json!({"err": "denied"})
        && r[5] == json!({"err": "denied"})
        && r[6] == json!({"err": "denied"})
        && r[7] == json!({"err": "denied"});
    rep.check("fetch: ok; secret only to its host; metadata/private/redirect/file denied", f_ok, format!("{}", Value::Array(r)));

    // --- logs, panic, oom
    let o = call(&gw, "free-bot", json!([{"op": "log", "msg": "hello log"}]));
    rep.check("log: line reaches the Spark's log", o.logs.iter().any(|(_, l)| l == "hello log"), format!("{:?}", o.logs));
    // --- a head holds `spark_proto::MAX_PAIRS` headers; one more is refused before the cell system sees it
    let with_headers = |n: usize| {
        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        headers.extend((1..n).map(|i| (format!("X-Fill-{i}"), "1".to_string())));
        gw.handle("free-bot", HttpIn { method: "POST".into(), url: "https://free-bot.spark.local/test".into(), headers, body: json!({ "ops": [] }).to_string().into_bytes() })
    };
    let (most, over) = (with_headers(spark_proto::MAX_PAIRS), with_headers(spark_proto::MAX_PAIRS + 1));
    rep.check(
        "request headers: 256 pass, 257 → 431 too_many_headers",
        most.status == 200 && over.status == 431 && over.error_code == Some("too_many_headers"),
        format!("{} {:?}; {} {:?}", most.status, most.error_code, over.status, over.error_code),
    );
    let o = call(&gw, "free-bot", json!([{"op": "panic"}]));
    rep.check(
        "panic → 500 crashed, message in the Spark's log",
        o.status == 500 && o.error_code == Some("crashed") && o.logs.iter().any(|(_, l)| l.contains("boom from guest")),
        format!("{} {:?}", o.status, o.logs),
    );
    let o = call(&gw, "free-bot", json!([{"op": "oom"}]));
    rep.check("1 GiB allocation on Free (128 MB) → 500 oom", o.status == 500 && o.error_code == Some("oom"), format!("{} {:?}", o.status, o.outcome));

    // --- CPU limits and accounting
    let mut cpu_detail = String::new();
    let mut cpu_ok = true;
    for (name, limit_ms) in [("free-bot", 10u64), ("small-app", 50)] {
        let o = call(&gw, name, json!([{"op": "burn", "n": 50_000_000_000u64}]));
        let u = o.usage.unwrap();
        let ok = o.status == 503 && o.error_code == Some("cpu_limit") && u.cpu_us >= limit_ms * 1000 && u.cpu_us < limit_ms * 1000 + NATIVE_STOP_SLACK_US;
        cpu_ok &= ok;
        cpu_detail += &format!("{name}: stopped at {} µs CPU (limit {limit_ms} ms); ", u.cpu_us);
    }
    let o = call(&gw, "plus-app", json!([{"op": "burn", "n": 150_000_000u64}]));
    let u = o.usage.unwrap();
    cpu_ok &= o.status == 200 && u.cpu_us > 50_000;
    cpu_detail += &format!("plus-app: {} µs CPU finished ok", u.cpu_us);
    rep.check("CPU limit per call: Free 10 ms, Small 50 ms stop; Plus 1 s passes", cpu_ok, cpu_detail);

    let o = call(&gw, "free-bot", json!([
        {"op": "fetch", "url": format!("{base}/slow")}, {"op": "fetch", "url": format!("{base}/slow")}, {"op": "fetch", "url": format!("{base}/slow")}
    ]));
    let u = o.usage.unwrap();
    rep.check(
        "waiting for fetch is not CPU: 3×300 ms on Free (10 ms CPU) succeeds",
        o.status == 200 && u.io_wait_us >= 900_000 && u.cpu_us < 5_000,
        format!("cpu {} µs, io_wait {} µs, wall {} µs", u.cpu_us, u.io_wait_us, u.wall_us),
    );

    // --- start-up: not billed and outside the tariff's CPU limit, but under its own hard allowance.
    // A module whose start code never ends runs far past Free's 10 ms and is stopped at the
    // allowance; the customer's CPU of that call is ~0, the start-up is counted apart.
    let allowance = spark_proto::START_ALLOWANCE_US;
    match start_loop.and_then(|art| gw.deploy(spark("free-startloop", 5, Plan::Free), &art, Bundle::empty())) {
        Ok(()) => {
            let o = call(&gw, "free-startloop", json!([]));
            let u = o.usage.unwrap_or_default();
            let at = stopped_at(&o);
            let m = gw.meter().snapshot(5);
            let next = call(&gw, "free-bot", json!([{"op": "kv_get", "key": "hits"}]));
            rep.check(
                "start-up allowance: an endless start function on Free is not cut at 10 ms and is stopped at 4 s of CPU (503 cpu_limit); billed ~0, start-up metered apart",
                o.status == 503
                    && o.error_code == Some("cpu_limit")
                    && o.trap.as_deref().is_some_and(|t| t.starts_with("Start-up allowance"))
                    && at.is_some_and(|a| a > allowance && a < allowance + NATIVE_STOP_SLACK_US)
                    && u.cpu_us < 1_000
                    && u.start_cpu_us() >= allowance
                    && (m.calls, m.cpu_us, m.start_cpu_us, m.cpu_limit_hits) == (1, u.cpu_us, u.start_cpu_us(), 1)
                    && next.status == 200,
                format!(
                    "{} {:?} stopped at {at:?} µs (allowance {allowance}); guest CPU {} µs, start-up {} µs, wall {} µs; metered cpu {} µs, start-up {} µs; next {}; {:?}",
                    o.status, o.error_code, u.cpu_us, u.start_cpu_us(), u.wall_us, m.cpu_us, m.start_cpu_us, next.status, o.trap.as_deref().map(|t| t.chars().take(90).collect::<String>())
                ),
            );
        }
        Err(e) => rep.check("start-up allowance: an endless start function is stopped", false, e),
    }

    // --- `_initialize` is guest code, not start-up: an endless one is cut by the tariff's limit,
    // at 10 ms on Free, and billed.
    match fixture("init-loop.cwasm").and_then(|art| gw.deploy(spark("free-initloop", 6, Plan::Free), &art, Bundle::empty())) {
        Ok(()) => {
            let o = call(&gw, "free-initloop", json!([]));
            let u = o.usage.unwrap_or_default();
            let at = stopped_at(&o);
            rep.check(
                "`_initialize` is guest code: an endless one on Free is stopped by the tariff's CPU limit at 10 ms (not by the start-up allowance) and billed",
                o.status == 503
                    && o.error_code == Some("cpu_limit")
                    && o.trap.as_deref().is_some_and(|t| t.starts_with("CPU limit of 10000 µs"))
                    && at.is_some_and(|a| a > 10_000 && a < 10_000 + NATIVE_STOP_SLACK_US)
                    && u.cpu_us >= 10_000
                    && u.start_cpu_us() < 1_000_000,
                format!("{} {:?} stopped at {at:?} µs; guest CPU {} µs (billed), start-up {} µs; {:?}", o.status, o.error_code, u.cpu_us, u.start_cpu_us(), o.trap.as_deref().map(|t| t.chars().take(70).collect::<String>())),
            );
            gw.undeploy("free-initloop");
        }
        Err(e) => rep.check("`_initialize` is guest code: an endless one is stopped by the tariff's CPU limit", false, e),
    }

    // --- the deploy path: the check in front of the compiler
    deploy_path_checks(&mut rep, &mut gw, dir, 8, None);

    // --- per-call subrequest limit (Free: 50)
    let ops: Vec<Value> = (0..51).map(|i| json!({"op": "ai", "prompt": format!("{i}")})).collect();
    let r = results(&call(&gw, "free-bot", Value::Array(ops)));
    rep.check(
        "subrequests per call: 51st on Free → limit",
        r.len() == 51 && r[49]["ok"].is_object() && r[50] == json!({"err": "limit"}),
        format!("{} {}", r[49], r[50]),
    );

    // --- monthly quota → 429, extra calls (boosts / PAYG) → back
    let before = gw.meter().snapshot(1).calls;
    gw.meter().preload_calls(1, 1_000_000 - before);
    let o1 = call(&gw, "free-bot", json!([]));
    gw.meter().add_extra_calls(1, 1);
    let o2 = call(&gw, "free-bot", json!([]));
    let o3 = call(&gw, "free-bot", json!([]));
    rep.check(
        "monthly calls: 1M on Free → 429; +1 extra call → one more passes",
        o1.status == 429 && o1.error_code == Some("limit_exhausted") && o2.status == 200 && o3.status == 429,
        format!("{} {} {}", o1.status, o2.status, o3.status),
    );

    // --- concurrency (Free: 10)
    let gw_ref = &gw;
    let slow = format!("{base}/slow");
    let slow = slow.as_str();
    let statuses: Vec<u16> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..12)
            .map(|_| s.spawn(move || call(gw_ref, "free-conc", json!([{"op": "fetch", "url": slow}])).status))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok200 = statuses.iter().filter(|s| **s == 200).count();
    let busy = statuses.iter().filter(|s| **s == 503).count();
    rep.check("concurrency on Free: 12 parallel → 10 run, 2 get 503", ok200 == 10 && busy == 2, format!("{statuses:?}"));

    // --- numbers
    let mut inst = Vec::new();
    let mut total = Vec::new();
    for _ in 0..300 {
        let t = std::time::Instant::now();
        let o = call(&gw, "small-app", json!([]));
        total.push(t.elapsed().as_micros() as u64);
        inst.push(o.usage.unwrap().instantiate_us);
    }
    let ops: Vec<Value> = (0..1000).map(|_| json!({"op": "kv_get", "key": "hits"})).collect();
    let o = call(&gw, "small-app", Value::Array(ops));
    let u = o.usage.unwrap();
    let per_kv_ns = (u.cpu_us + u.io_wait_us) * 1000 / 1000;
    let usage = gw.meter().snapshot(2);

    // --- idle cells are evicted and their memory returned (docs/EVICTION.md)
    evict_check::run(&mut gw, &mut rep, cwasm);

    // --- only artifacts signed by the build service are loaded (docs/ARTIFACT_SIGNING.md)
    sign_check::run(&mut gw, &mut rep, cwasm, |s| s);

    let mut all = true;
    println!("\n| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        all &= ok;
        let d: String = d.chars().take(220).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/"));
    }
    println!("\n| number (native, this Mac) | value |\n|---|---|");
    println!("| fresh instance before guest code (median of 300) | {} µs |", median(inst));
    println!("| whole request through gateway + guest JSON parse/serialize (median) | {} µs |", median(total));
    println!("| kv_get host call, guest→runtime→gateway→MemKv→guest, per call | {} ns ({} µs CPU + {} µs io for 1000) |", per_kv_ns, u.cpu_us, u.io_wait_us);
    println!("| small-app metered this run | {} calls, {} µs CPU, {} KV reads, {} KV writes |", usage.calls, usage.cpu_us, usage.kv_reads, usage.kv_writes);
    let _ = std::fs::remove_dir_all(tmp);
    all
}

// ------------------------------------------------------------------ languages (WASI)

/// 2030-01-01T00:00:00Z: a wall clock no host has, so seeing it proves time comes from the gateway.
const FAKE_NOW_NS: u64 = 1_893_456_000 * 1_000_000_000;

fn plain(gw: &Gateway, name: &str, body: &str, opts: InvokeOpts) -> HttpOut {
    gw.handle_with(
        name,
        HttpIn { method: "POST".into(), url: format!("https://{name}.spark.local/"), headers: vec![], body: body.as_bytes().to_vec() },
        opts,
    )
}

fn json_of(o: &HttpOut) -> Value {
    serde_json::from_slice(&o.body).unwrap_or(Value::Null)
}

fn langs(dir: &Path) -> bool {
    let srv = mock_server();
    let base = format!("http://{srv}");
    let tmp = std::env::temp_dir().join(format!("spark-langs-{}", std::process::id()));
    let gw = gateway(services(vec![srv], tmp.clone()));
    let bundle = || {
        let files: [(&str, &[u8]); 3] =
            [("data/hello.txt", b"hello from the bundle\n"), ("data/b.txt", b"b"), ("index.html", b"<h1>spark</h1>")];
        Bundle::new(files.map(|(p, d)| (p, Arc::<[u8]>::from(d))), FAKE_NOW_NS).unwrap()
    };
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {e} (run make s1-langs-guests)", dir.join(n).display()));
    let mut rep = Report { rows: Vec::new() };

    // --- deploy-time module check
    for (file, want) in [
        ("reject-wasi.cwasm", "`wasi_snapshot_preview1::fd_frobnicate`: not provided by Spark"),
        ("reject-env.cwasm", "`env::missing_function`: unresolved symbol"),
        ("reject-command.cwasm", "command module"),
    ] {
        let r = gw.deploy(spark("reject", 99, Plan::Free), &read(file), Bundle::empty());
        let msg = r.err().unwrap_or_default();
        rep.check(&format!("deploy refuses {file} with a clear reason"), msg.contains(want), msg);
    }

    let langs = [("rust", 11u64), ("c", 12), ("go", 13)];
    for (lang, account) in langs {
        let name = format!("{lang}-hello");
        if let Err(e) = gw.deploy(spark(&name, account, Plan::Free), &read(&format!("{name}.cwasm")), bundle()) {
            rep.check(&format!("{lang}: deploy"), false, e);
            continue;
        }
        let seed_a = InvokeOpts { seed: [0xa5; 32], realtime_ns: FAKE_NOW_NS };
        let seed_b = InvokeOpts { seed: [0x5a; 32], realtime_ns: FAKE_NOW_NS };
        let full = format!("fetch {base}/echo\nsleep_ms 20");
        let o1 = plain(&gw, &name, &full, seed_a);
        let o2 = plain(&gw, &name, "", seed_a);
        let o3 = plain(&gw, &name, "", seed_b);
        let (j1, j2, j3) = (json_of(&o1), json_of(&o2), json_of(&o3));

        let logs_ok = o1.logs.contains(&(1, format!("hello from {lang}"))) && o1.logs.contains(&(3, format!("stderr line from {lang}")));
        rep.check(
            &format!("{lang}: answers; stdout line → log (info), stderr line → log (error)"),
            o1.status == 200 && j1["lang"] == lang && logs_ok,
            format!("{} {:?} logs {:?} {}", o1.status, o1.outcome, o1.logs, o1.trap.clone().unwrap_or_default()),
        );
        rep.check(
            &format!("{lang}: env = public vars only (no secrets); KV counter; fetch to the mock"),
            j1["greeting"] == "hi"
                && j1["env_keys"] == json!(["GREETING"])
                && j1["hits"] == 1
                && j2["hits"] == 2
                && j1["fetch_status"] == 200
                && j1["fetch_body"].as_str().is_some_and(|b| b.starts_with("GET /echo")),
            format!("env {} hits {} {} fetch {} {}", j1["env_keys"], j1["hits"], j2["hits"], j1["fetch_status"], j1["fetch_body"]),
        );
        let rt = j1["realtime_ms"].as_u64().unwrap_or(0);
        let fake_ms = FAKE_NOW_NS / 1_000_000;
        let rnd = |j: &Value| j["random"].as_str().unwrap_or("").to_string();
        let res_ok = lang != "c" || j1["clock_res_ns"] == 1_000_000;
        rep.check(
            &format!("{lang}: clock = gateway's (2030-01-01), monotonic; random repeats per seed, differs across seeds"),
            (fake_ms..fake_ms + 5_000).contains(&rt)
                && j1["monotonic_ok"] == true
                && res_ok
                && rnd(&j1).len() == 32
                && rnd(&j1) == rnd(&j2)
                && rnd(&j1) != rnd(&j3),
            format!("realtime {rt} ms res {} random {} / {} / {}", j1["clock_res_ns"], rnd(&j1), rnd(&j2), rnd(&j3)),
        );
        let werr = j1["write_error"].as_str().unwrap_or("").to_ascii_lowercase();
        rep.check(
            &format!("{lang}: bundle file + listing readable; write → read-only FS; /../etc/passwd refused"),
            j1["file"] == "hello from the bundle\n"
                && j1["dir"] == json!(["b.txt", "hello.txt"])
                && werr.contains("read-only file system")
                && j1["escape_error"].is_string(),
            format!("file {} dir {} write {} escape {}", j1["file"], j1["dir"], j1["write_error"], j1["escape_error"]),
        );
        let u = o1.usage.unwrap_or_default();
        rep.check(
            &format!("{lang}: sleep 20 ms = waiting, not CPU"),
            // the guest sets its deadline first and gets to wait a little later: 19770 µs was seen for Go
            j1["slept_ms"].as_u64().is_some_and(|ms| ms >= 20) && u.io_wait_us >= 19_000 && u.cpu_us < u.io_wait_us,
            format!("slept {} ms; cpu {} µs, io_wait {} µs (incl. fetch), init {} µs", j1["slept_ms"], u.cpu_us, u.io_wait_us, u.init_us),
        );

        let e3 = plain(&gw, &name, "exit_before 3", seed_a);
        let e0 = plain(&gw, &name, "exit_before 0", seed_a);
        let mut exit_ok = e3.status == 500
            && e3.outcome == Some(Outcome::Trap)
            && e3.trap.as_deref().is_some_and(|t| t.contains("proc_exit(3)"))
            && e0.status == 500
            && e0.outcome == Some(Outcome::NoResponse);
        let mut detail = format!("exit 3 → {} {:?}; exit 0 → {} {:?}", e3.status, e3.outcome, e0.status, e0.outcome);
        if lang != "rust" {
            let ea = plain(&gw, &name, "exit_after 7", seed_a);
            exit_ok &= ea.status == 200 && json_of(&ea)["lang"] == lang && ea.logs.iter().any(|(l, t)| *l == 2 && t.contains("proc_exit(7)"));
            detail += &format!("; answer then exit 7 → {} {:?}", ea.status, ea.outcome);
        }
        rep.check(&format!("{lang}: proc_exit before answer → 500; after answer → 200 + warning"), exit_ok, detail);
    }

    // --- numbers
    let mut nums = Vec::new();
    for (lang, _) in langs {
        let name = format!("{lang}-hello");
        let (mut inst, mut init, mut cpu, mut total, mut mem) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 0);
        for _ in 0..200 {
            let t = std::time::Instant::now();
            let o = plain(&gw, &name, "ping", InvokeOpts::fresh());
            total.push(t.elapsed().as_micros() as u64);
            if o.status != 200 {
                break;
            }
            let u = o.usage.unwrap_or_default();
            inst.push(u.instantiate_us);
            init.push(u.init_us);
            cpu.push(u.cpu_us);
            mem = mem.max(u.mem_peak_bytes);
        }
        let size = |ext: &str| std::fs::metadata(dir.join(format!("{name}.{ext}"))).map(|m| m.len()).unwrap_or(0);
        if inst.is_empty() {
            nums.push(format!("| {lang} | failed | | | | | | |"));
            continue;
        }
        nums.push(format!(
            "| {lang} | {} KB | {} KB | {} µs | {} µs | {} µs | {} µs | {} KB |",
            size("wasm") / 1024,
            size("cwasm") / 1024,
            median(inst),
            median(init),
            median(cpu),
            median(total),
            mem >> 10
        ));
    }

    let mut all = true;
    println!("\n| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        all &= ok;
        let d: String = d.chars().take(260).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/").replace('\n', " "));
    }
    println!("\n| guest (native, this Mac; `ping`, median of 200) | .wasm | .cwasm | fresh instance | _initialize | CPU billed | whole request | memory peak |");
    println!("|---|---|---|---|---|---|---|---|");
    for n in nums {
        println!("{n}");
    }
    let _ = std::fs::remove_dir_all(tmp);
    all
}

// ------------------------------------------------------------------ components (WASI 0.2)

fn js_lang(lang: &str) -> bool {
    lang.starts_with("js")
}

/// One request to a component Spark: the selftest's mock server goes in `x-mock`.
fn creq(gw: &Gateway, name: &str, path_query: &str, base: &str, body: &str, opts: InvokeOpts) -> HttpOut {
    gw.handle_with(
        name,
        HttpIn {
            method: "POST".into(),
            url: format!("https://{name}.spark.local{path_query}"),
            headers: vec![("X-Mock".into(), base.into()), ("X-Test".into(), "yes".into()), ("Host".into(), "evil.example".into())],
            body: body.as_bytes().to_vec(),
        },
        opts,
    )
}

fn has_log(o: &HttpOut, level: u8, text: &str) -> bool {
    o.logs.iter().any(|(l, t)| *l == level && t.contains(text))
}

/// Null I/O for the Javy bench: no host calls, logs dropped (a sink keeps their size honest).
struct BenchIo;
impl spark_core::host::HostIo for BenchIo {
    fn call(&mut self, _: spark_proto::HostCall, _: u64) -> spark_proto::HostResult {
        Err(spark_proto::ErrCode::Internal)
    }
    fn log(&mut self, _: u8, _: &[u8]) {}
    fn wait(&mut self, _: u64) {}
}

/// Medians of one engine's runs: instantiate, CPU, whole request (µs), first request (µs), peak
/// linear memory (bytes).
struct Runs {
    inst: Vec<u64>,
    cpu: Vec<u64>,
    total: Vec<u64>,
    first: Option<u64>,
    mem: u64,
    /// Runs stopped by the CPU limit. The dev gateway counts elapsed time minus waiting as CPU,
    /// so on a loaded Mac a preempted thread can overrun 10 ms; a few are noise, many are a bug.
    limited: u32,
}

impl Runs {
    fn new() -> Runs {
        Runs { inst: Vec::new(), cpu: Vec::new(), total: Vec::new(), first: None, mem: 0, limited: 0 }
    }
    fn add(&mut self, u: &spark_proto::Usage, total_us: u64) {
        self.first.get_or_insert(total_us);
        self.inst.push(u.instantiate_us);
        self.cpu.push(u.cpu_us);
        self.total.push(total_us);
        self.mem = self.mem.max(u.mem_peak_bytes);
    }
    fn med(v: &[u64]) -> u64 {
        if v.is_empty() { 0 } else { median(v.to_vec()) }
    }
}

/// Javy (QuickJS) on the core-module path (WASI preview 1), same engine settings, limits and
/// accounting; run as a command (bench-only entry, see `Runner::bench_prepare_command`).
/// Returns (load+link µs, runs).
fn javy_runs(dir: &Path, name: &str) -> Option<(u64, Runs)> {
    use spark_core::host::{Request, Runner};
    let cwasm = std::fs::read(dir.join(format!("{name}.cwasm"))).ok()?;
    let runner = Runner::new(&spark_core::wt::CodePlacement::Os).ok()?;
    let engine = runner.engine().clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ticker = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
                engine.increment_epoch();
            }
        })
    };
    let t = std::time::Instant::now();
    let module = unsafe { runner.load_os(&cwasm) }.ok()?;
    let prepared = runner.bench_prepare_command(&module).ok()?;
    let load_us = t.elapsed().as_micros() as u64;
    let lim = spark_proto::InvokeLimits { cpu_us: 10_000, wall_us: 30_000_000, mem_bytes: 128 << 20 };
    let mut runs = Runs::new();
    for _ in 0..200 {
        let req = Request { head: Vec::new(), body: Vec::new(), seed: [7; 32], realtime_ns: FAKE_NOW_NS, env: Vec::new() };
        let t = std::time::Instant::now();
        let f = runner.invoke(&prepared, Box::new(BenchIo), spark_gw::CLOCK, lim.clone(), req);
        let us = t.elapsed().as_micros() as u64;
        if f.outcome == Outcome::CpuLimit {
            runs.limited += 1;
            continue;
        }
        if f.outcome != Outcome::NoResponse || f.usage.log_bytes == 0 {
            eprintln!("{name}: unexpected {:?} {:?}", f.outcome, f.error);
            break;
        }
        runs.add(&f.usage, us);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = ticker.join();
    (runs.cpu.len() >= 190).then_some((load_us, runs))
}

/// Per-call CPU limit (ms) of the *functional* deploys of the `components` suite
/// (`Spark::dev_cpu_ms`): what a handler answers must not depend on how fast the machine under the
/// suite is. The heaviest test handler (every host call in one request) takes 10–14 ms of CPU for
/// Python and JS-AOT on a 2016 Xeon, and the first touch of
/// 128 MB costs 80 ms with 4 KiB pages. Everything that checks a CPU limit or the accounting runs
/// on separate deploys at the tariff's exact figure (`-free`: Free, exactly 10 ms).
const COMP_DEV_CPU_MS: u64 = 10_000;

fn components(dir: &Path) -> bool {
    let srv = mock_server();
    let base = format!("http://{srv}");
    let tmp = std::env::temp_dir().join(format!("spark-comp-{}", std::process::id()));
    let gw = gateway(services(vec![srv], tmp.clone()));
    let bundle = || {
        let files: [(&str, &[u8]); 3] =
            [("data/hello.txt", b"hello from the bundle\n"), ("data/b.txt", b"b"), ("index.html", b"<h1>spark</h1>")];
        Bundle::new(files.map(|(p, d)| (p, Arc::<[u8]>::from(d))), FAKE_NOW_NS).unwrap()
    };
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {e} (run make s1-comp-guests)", dir.join(n).display()));
    let mut rep = Report { rows: Vec::new() };

    // --- deploy-time component check
    for (file, want) in [
        ("reject-evil.cwasm", "imports `spark-test:reject/evil"),
        ("reject-nohandler.cwasm", "does not export `wasi:http/incoming-handler"),
    ] {
        let r = gw.deploy(spark("reject", 99, Plan::Free), &read(file), Bundle::empty());
        let msg = r.err().unwrap_or_default();
        // `component rejected` is the runner's verdict; a remote backend prefixes it with its own
        // "deploy to the cell system failed:" wrapper, so match it anywhere in the message.
        rep.check(&format!("deploy refuses {file} with a clear reason"), msg.contains(want) && msg.contains("component rejected"), msg);
    }

    let mac = spark_gw::secrets::hmac_sha256(b"s3cr3t", b"body").iter().map(|b| format!("{b:02x}")).collect::<String>();
    // (label, artifact, account): the guest language is the label's first word.
    let langs = [("js", "js-hello", 31u64), ("js-aot", "js-hello-aot", 33), ("python", "py-hello", 32)];
    let mut deploy_ms = HashMap::new();
    let mut first_req: HashMap<&str, (u64, u64, u16)> = HashMap::new();
    // Start-up (instance creation, µs) of the first and the second call after a deploy: the cold start.
    let mut cold: Vec<String> = Vec::new();
    let dev = |name: &str, account: u64, plan: Plan| Spark { dev_cpu_ms: Some(COMP_DEV_CPU_MS), ..spark(name, account, plan) };
    for (lang, name, account) in langs {
        // Python: the bundle the build made (stdlib + sources for imports at request time + the
        // app's files); JS reads no files, it gets the plain test bundle.
        let js = js_lang(lang);
        let guest = if js { "js" } else { "python" };
        let comp_bundle = || if js { Ok(bundle()) } else { spark_gw::bundle_from_dir(&dir.join(format!("{name}.bundle"))) };
        let (art, b) = (read(&format!("{name}.cwasm")), comp_bundle());
        let t = std::time::Instant::now(); // load + check + link; reading files is not part of it
        let d = b.and_then(|b| gw.deploy(dev(name, account, Plan::Free), &art, b));
        deploy_ms.insert(name, t.elapsed().as_millis() as u64);
        if let Err(e) = d {
            rep.check(&format!("{lang}: deploy"), false, e);
            continue;
        }
        // The same artifact at the exact tariff: Free, 10 ms of CPU per call. Its first call is a
        // cold start (tens of MB of machine code and the memory image are read for the first
        // time): on a slow host creating the instance alone takes longer than 10 ms. The start-up
        // is not under the tariff's limit and not in the customer's CPU, so the call passes.
        let free = format!("{name}-free");
        gw.deploy(spark(&free, account + 300, Plan::Free), &art, comp_bundle().expect("bundle")).expect("deploy free");
        let t = std::time::Instant::now();
        let c1 = creq(&gw, &free, "/?op=ping", &base, "", InvokeOpts::fresh());
        let c1_us = t.elapsed().as_micros() as u64;
        let c2 = creq(&gw, &free, "/?op=ping", &base, "", InvokeOpts::fresh());
        let (u1, u2) = (c1.usage.unwrap_or_default(), c2.usage.unwrap_or_default());
        first_req.insert(name, (c1_us, u1.cpu_us, c1.status));
        let before = gw.meter().snapshot(account + 300);
        rep.check(
            &format!("{lang}: first calls after deploy pass on Free (10 ms): the cold start is outside the tariff CPU limit and not billed"),
            c1.status == 200 && c2.status == 200 && before.calls == 2 && before.cpu_us == u1.cpu_us + u2.cpu_us && before.start_cpu_us == u1.start_cpu_us() + u2.start_cpu_us(),
            format!(
                "{} {} start-up {} / {} µs, guest CPU {} / {} µs; metered: cpu {} µs, start-up {} µs; trap {:?}",
                c1.status, c2.status, u1.start_cpu_us(), u2.start_cpu_us(), u1.cpu_us, u2.cpu_us, before.cpu_us, before.start_cpu_us, c1.trap.as_ref().or(c2.trap.as_ref())
            ),
        );
        cold.push(format!("{lang}: start-up {} / {} µs, guest CPU {} / {} µs", u1.start_cpu_us(), u2.start_cpu_us(), u1.cpu_us, u2.cpu_us));
        // The first request after deploy pays for faulting in tens of MB of machine code: spent
        // once here, so the functional checks below do not depend on how loaded the host is.
        let _ = creq(&gw, name, "/?op=ping", &base, "", InvokeOpts::fresh());
        let seed_a = InvokeOpts { seed: [0xa5; 32], realtime_ns: FAKE_NOW_NS };
        let seed_b = InvokeOpts { seed: [0x5a; 32], realtime_ns: FAKE_NOW_NS };
        let o1 = creq(&gw, name, "/hello/world?q=1", &base, "hello body", seed_a);
        let o2 = creq(&gw, name, "/hello/world?q=1", &base, "", seed_a);
        let o3 = creq(&gw, name, "/hello/world?q=1", &base, "", seed_b);
        let (j1, j2, j3) = (json_of(&o1), json_of(&o2), json_of(&o3));
        let hdr = |o: &HttpOut, k: &str| o.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
        rep.check(
            &format!("{lang}: Workers-style handler answers (Request: method, URL, query, headers, body; Response headers)"),
            o1.status == 200
                && j1["lang"] == guest
                && j1["method"] == "POST"
                && j1["path"] == "/hello/world"
                && j1["q"] == "1"
                && j1["header"] == "yes"
                && j1["body"] == "hello body"
                && hdr(&o1, "x-spark").as_deref() == Some(guest),
            format!("{} {:?} {} logs {:?} trap {:?}", o1.status, o1.outcome, j1, o1.logs.iter().rev().take(4).collect::<Vec<_>>(), o1.trap),
        );
        rep.check(
            &if js {
                format!("{lang}: TextEncoder/UTF-8, crypto.subtle SHA-256, URL, Headers, streams, randomUUID, ctx.waitUntil")
            } else {
                format!("{lang}: UTF-8, hashlib SHA-256")
            },
            j1["utf8_len"] == 5
                && j1["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                && (!js || (j1["url_ok"] == true && j1["headers_ok"] == true && j1["stream"] == "stream" && j1["uuid_ok"] == true && j1["wait_until"] == true)),
            format!("utf8 {} sha {} url {} headers {} stream {} uuid {} waitUntil {}", j1["utf8_len"], j1["sha256"], j1["url_ok"], j1["headers_ok"], j1["stream"], j1["uuid_ok"], j1["wait_until"]),
        );
        rep.check(
            &format!("{lang}: env.KV counter, text, bytes, list; STORAGE put/get; missing → null; unbound namespace → denied; public var; unknown name → undefined"),
            j1["hits"] == 1
                && j2["hits"] == 2
                && j1["kv_text"] == "héllo"
                && j1["kv_bin"] == "1,2,255"
                && j1["kv_list"] == "greeting"
                && j1["storage"] == "hello storage"
                && j1["kv_none"].is_null()
                && j1["kv_other"] == "denied"
                && j1["greeting"] == "hi"
                && j1["missing"] == true
                && (js || j1["env_keys"] == json!(["GREETING"])),
            format!(
                "hits {} {} text {} bin {} list {} storage {} none {} other {} greeting {} env {}",
                j1["hits"], j2["hits"], j1["kv_text"], j1["kv_bin"], j1["kv_list"], j1["storage"], j1["kv_none"], j1["kv_other"], j1["greeting"], j1["env_keys"]
            ),
        );
        rep.check(
            &format!("{lang}: fetch → mock (wasi:http → gateway); cloud metadata refused; env.AI (mock); env.DB on Free → denied"),
            j1["fetch_status"] == 200
                && j1["fetch_body"].as_str().is_some_and(|b| b.starts_with("POST /echo"))
                && j1["metadata"] == "refused"
                && j1["ai"] == "echo: héllo"
                && j1["db"] == "denied",
            format!("{} {} {} ai {} db {}", j1["fetch_status"], j1["fetch_body"], j1["metadata"], j1["ai"], j1["db"]),
        );
        rep.check(
            &format!("{lang}: secret = placeholder; value only to its host; other host refused; equals/hmac"),
            j1["secret_placeholder"] == true
                && j1["secret_fetch"].as_str().is_some_and(|b| b.contains("/bot123:ABC/sendMessage"))
                && j1["secret_other_host"] == "refused"
                && j1["secret_equals"] == true
                && j1["secret_equals_wrong"] == false
                && j1["secret_hmac"] == mac.as_str(),
            format!("{} {} {} {} {} {}", j1["secret_placeholder"], j1["secret_fetch"], j1["secret_other_host"], j1["secret_equals"], j1["secret_equals_wrong"], j1["secret_hmac"]),
        );
        let now = j1["now_ms"].as_u64().unwrap_or(0);
        let fake_ms = FAKE_NOW_NS / 1_000_000;
        let rnd = |j: &Value| j["random"].as_str().unwrap_or("").to_string();
        rep.check(
            &format!("{lang}: clock = gateway's (2030-01-01); random repeats per seed, differs across seeds"),
            (fake_ms..fake_ms + 5_000).contains(&now) && rnd(&j1).len() == 32 && rnd(&j1) == rnd(&j2) && rnd(&j1) != rnd(&j3),
            format!("now {now} random {} / {} / {}", rnd(&j1), rnd(&j2), rnd(&j3)),
        );
        round_check_comp(&mut rep, &gw, lang, name, &base);
        if !js {
            let werr = j1["write_error"].as_str().unwrap_or("").to_ascii_lowercase();
            rep.check(
                "python: bundle file + listing; write → read-only FS; /../etc/passwd refused; late stdlib import works",
                j1["file"] == "hello from the bundle\n"
                    && j1["dir"] == json!(["b.txt", "hello.txt"])
                    && werr.contains("read-only")
                    && j1["escape_error"].is_string()
                    && j1["late_import"] == "1/2",
                format!("file {} dir {} write {} escape {} late {}", j1["file"], j1["dir"], j1["write_error"], j1["escape_error"], j1["late_import"]),
            );
            rep.check(
                "python: spark.fetch percent-encodes the target; a forbidden header (Host) → SparkError bad-arg",
                j1["fetch_encoded"].as_str().is_some_and(|b| b.starts_with("GET /echo%20path?q=a%20b ")) && j1["fetch_bad_header"] == "bad-arg",
                format!("{} {}", j1["fetch_encoded"], j1["fetch_bad_header"]),
            );
        }

        let o = creq(&gw, name, "/?op=log", &base, "", InvokeOpts::fresh());
        let l = guest;
        rep.check(
            &format!("{lang}: stdout → log info, stderr → error, log.write warn → warn"),
            o.status == 200
                && has_log(&o, 1, &format!("hello from {l}"))
                && has_log(&o, 3, &format!("stderr line from {l}"))
                && has_log(&o, 2, &format!("warn line from {l}")),
            format!("{:?}", o.logs),
        );
        let o = creq(&gw, name, "/?op=throw", &base, "", InvokeOpts::fresh());
        rep.check(
            &format!("{lang}: uncaught exception → 500 crashed, message in the Spark's log"),
            o.status == 500 && o.error_code == Some("crashed") && o.logs.iter().any(|(_, t)| t.contains(&format!("boom from {l}"))),
            format!("{} {:?} {:?} {:?}", o.status, o.outcome, o.error_code, o.logs.iter().map(|(_, t)| t.chars().take(80).collect::<String>()).collect::<Vec<_>>()),
        );
        let o = creq(&gw, &free, "/?op=burn", &base, "", InvokeOpts::fresh());
        let u = o.usage.unwrap_or_default();
        rep.check(
            &format!("{lang}: CPU limit on Free (10 ms) stops a busy loop"),
            o.status == 503 && o.error_code == Some("cpu_limit") && u.cpu_us >= 10_000 && u.cpu_us < 13_000,
            format!("{} {:?} cpu {} µs", o.status, o.outcome, u.cpu_us),
        );
        // Memory limits, at the tariff's exact figure (Small: 128 MB, Plus: 256 MB). The CPU these
        // take is not their subject and depends on the host (first touch of 128 MB: 80 ms on Linux
        // with 4 KiB pages, over Small's 50 ms), so they run under the dev CPU limit.
        let small = format!("{name}-small");
        gw.deploy(dev(&small, account + 100, Plan::Small), &art, comp_bundle().expect("bundle")).expect("deploy small");
        if !js {
            let plus = format!("{name}-plus");
            gw.deploy(dev(&plus, account + 200, Plan::Plus), &art, comp_bundle().expect("bundle")).expect("deploy plus");
            let o = creq(&gw, &plus, "/?op=hoard", &base, "", InvokeOpts::fresh());
            rep.check(
                "python: bodies held by the host count toward the memory limit (200 × 8 MB outgoing bodies on Plus, 256 MB → oom)",
                o.status == 500 && o.error_code == Some("oom"),
                format!("{} {:?} peak {} MB", o.status, o.outcome, o.usage.unwrap_or_default().mem_peak_bytes >> 20),
            );
            let o = creq(&gw, name, "/?op=ladder", &base, "", InvokeOpts::fresh());
            rep.check(
                "python: pollable readiness follows the 1 ms clock (9 deadlines within one ms fire together)",
                o.status == 200 && json_of(&o)["together"] == true && json_of(&o)["quantized"] == true,
                format!("{} {}", o.status, String::from_utf8_lossy(&o.body)),
            );
        }
        let o = creq(&gw, &small, "/?op=alloc&mb=200", &base, "", InvokeOpts::fresh());
        rep.check(
            &format!("{lang}: 200 MB on Small (128 MB for all memories of the component) → 500 oom"),
            o.status == 500 && o.error_code == Some("oom"),
            format!("{} {:?} peak {} MB", o.status, o.outcome, o.usage.unwrap_or_default().mem_peak_bytes >> 20),
        );
        let o = creq(&gw, &free, "/?op=sleep&ms=300", &base, "", InvokeOpts::fresh());
        let u = o.usage.unwrap_or_default();
        rep.check(
            &format!("{lang}: sleep 300 ms on Free = waiting, not CPU"),
            // 298 ms, not 300: the guest builds its deadline from the 1 ms-quantized clock, so a
            // 300 ms sleep can round to 299 ms of real waiting (seen on js-aot).
            o.status == 200 && json_of(&o)["slept_ms"].as_u64().is_some_and(|ms| ms >= 299) && u.io_wait_us >= 298_000 && u.cpu_us < 10_000,
            format!("{} {} cpu {} µs io {} µs", o.status, json_of(&o), u.cpu_us, u.io_wait_us),
        );
        let o = creq(&gw, &free, "/?op=slow_fetch", &base, "", InvokeOpts::fresh());
        let u = o.usage.unwrap_or_default();
        rep.check(
            &format!("{lang}: fetch of a 300 ms endpoint on Free = waiting, not CPU"),
            o.status == 200 && o.body == b"slow" && u.io_wait_us >= 300_000 && u.cpu_us < 10_000,
            format!("{} cpu {} µs io {} µs", o.status, u.cpu_us, u.io_wait_us),
        );
    }

    // --- numbers: fresh instance per request; `ping` (trivial) and `work` (bot-like: parse and
    // aggregate 100 Telegram-style updates, 18 KB of JSON)
    let work_body = std::fs::read_to_string(dir.join("work.json")).unwrap_or_default();
    let mut nums = Vec::new();
    let mut work_nums = Vec::new();
    let size = |name: &str, ext: &str| std::fs::metadata(dir.join(format!("{name}.{ext}"))).map(|m| m.len()).unwrap_or(0);
    let row = |label: &str, name: &str, load_ms: u64, r: &Runs| {
        let first = match first_req.get(name) {
            Some((us, cpu, st)) => format!("{us} µs (CPU {cpu} µs{})", if *st == 200 { String::new() } else { format!(", HTTP {st}") }),
            None => format!("{} µs", r.first.unwrap_or(0)),
        };
        format!(
            "| {label} | {} KB | {} KB | {load_ms} ms | {} µs | {} µs | {} µs | {first} | {} KB |",
            size(name, "wasm") / 1024,
            size(name, "cwasm") / 1024,
            Runs::med(&r.inst),
            Runs::med(&r.cpu),
            Runs::med(&r.total),
            r.mem >> 10
        )
    };
    let work_row = |label: &str, r: &Runs| format!("| {label} | {} µs | {} µs | {} KB |", Runs::med(&r.cpu), Runs::med(&r.total), r.mem >> 10);
    for (lang, name, _) in langs {
        let label = match lang {
            "js" => "JS — StarlingMonkey (componentize-js 0.23.0), component",
            "js-aot" => "JS — StarlingMonkey + weval AOT (componentize-js 0.23.0 `enableAot`), component",
            _ => "Python — CPython 3.14.0 (componentize-py 0.25.1), component",
        };
        // At the exact tariff (Free, 10 ms): the typical requests must fit it.
        let free = format!("{name}-free");
        let free = free.as_str();
        let mut ping = Runs::new();
        let mut work = Runs::new();
        for _ in 0..200 {
            let t = std::time::Instant::now();
            let o = creq(&gw, free, "/?op=ping", &base, "", InvokeOpts::fresh());
            let us = t.elapsed().as_micros() as u64;
            if o.outcome == Some(Outcome::CpuLimit) {
                ping.limited += 1;
                continue;
            }
            if o.status != 200 {
                break;
            }
            ping.add(&o.usage.unwrap_or_default(), us);
        }
        for _ in 0..100 {
            let t = std::time::Instant::now();
            let o = creq(&gw, free, "/?op=work", &base, &work_body, InvokeOpts::fresh());
            let us = t.elapsed().as_micros() as u64;
            if o.outcome == Some(Outcome::CpuLimit) {
                work.limited += 1;
                continue;
            }
            if o.status != 200 || json_of(&o)["words"] != 882 {
                rep.check(&format!("{lang}: bot-like work answers"), false, format!("{} {:?} {}", o.status, o.outcome, String::from_utf8_lossy(&o.body)));
                break;
            }
            work.add(&o.usage.unwrap_or_default(), us);
        }
        rep.check(
            &format!("{lang}: `ping` and `work` runs complete on Free (≤ 5% cut by the CPU limit under host load)"),
            ping.cpu.len() >= 190 && work.cpu.len() >= 95,
            format!("ping {} ok / {} cpu_limit; work {} ok / {} cpu_limit", ping.cpu.len(), ping.limited, work.cpu.len(), work.limited),
        );
        nums.push(row(label, name, deploy_ms.get(name).copied().unwrap_or(0), &ping));
        work_nums.push(work_row(label, &work));
    }
    let javy = "JS — Javy 9.1.0 (QuickJS), core module + WASI p1 (command, bench-only entry)";
    match (javy_runs(dir, "javy-hello"), javy_runs(dir, "javy-work")) {
        (Some((load_us, ping)), Some((_, work))) => {
            nums.push(row(javy, "javy-hello", load_us / 1000, &ping));
            work_nums.push(work_row(javy, &work));
        }
        _ => rep.check("javy baseline runs", false, "see stderr"),
    }

    // --- stack depth: plain recursion, the engines' own limits vs the 256 KiB wasm stack
    let mut depth = Vec::new();
    for (lang, name, _) in langs {
        for n in [100u32, 500, 900, 5000] {
            let o = creq(&gw, name, &format!("/?op=recurse&n={n}"), &base, "", InvokeOpts::fresh());
            depth.push(format!("{lang} {n}: {} {}", o.status, String::from_utf8_lossy(&o.body).chars().take(60).collect::<String>()));
        }
    }

    let mut all = true;
    println!("\n| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        all &= ok;
        let d: String = d.chars().take(300).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/").replace('\n', " "));
    }
    println!(
        "\n| engine (native, this Mac; `ping`, fresh instance, median of 200) | .wasm | .cwasm | load+link | instantiate (snapshot restore) | CPU billed | whole request | first request after deploy | memory peak |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for n in nums {
        println!("{n}");
    }
    println!("\n| bot-like request (`work`: 100 updates, 18 KB JSON; fresh instance, median of 100/200) | CPU billed | whole request | memory peak |");
    println!("|---|---|---|---|");
    for n in work_nums {
        println!("{n}");
    }
    println!("\nrecursion depth (status, answer): {}", depth.join("; "));
    println!("\ncold start, first / second call after deploy on Free (not billed, outside the 10 ms limit): {}", cold.join("; "));
    let _ = std::fs::remove_dir_all(tmp);
    all
}

// ------------------------------------------------------------------ seL4 cell system check
/// Per-call CPU limit (ms) of functional deploys on the emulator (`Spark::dev_cpu_ms`): QEMU TCG
/// is 30–100× slower than hardware and first runs also pay for code translation.
const TCG_CPU_MS: u64 = 60_000;
/// How far past the limit a soft stop may land: the aligned tick (µs), the epoch check, and the
/// unwinding/teardown of the store, which the kernel also counts — all under TCG.
const CPU_SLACK_US: u64 = 2_000;
/// The manager's grace (engine.c `GRACE_US`): guest CPU past limit + this → the kernel backstop.
const GRACE_US: u64 = 20_000;

/// The stop decision comes at the first tick past the limit: the budget is aligned to land there
/// (≤ 100 µs, MIN_SLICE in engine.c), plus the platform's timer delivery. Bound: one tick (1 ms)
/// and that latency — under x86 TCG (no TSC-deadline, APIC one-shot) expiries come late, see the
/// manager's `avg_tick_us`.
const TICK_SLACK_US: u64 = 1_500;

/// The same bound for the stop at the start allowance, following the tick the platform really
/// gives. x86 TCG with the emulated NIC (`LINK=net`) delivers an expiry about a tick late
/// (`avg_tick_us` ≈ 1950 against ≈ 1050 without the NIC and under KVM): that stop then landed up to
/// 2.4 ms past the allowance, and the fixed bound failed there now and then. Where the tick is as
/// configured the bound stays within 0.2 ms of the fixed one.
fn tick_slack_us(stats: &HashMap<String, u64>) -> u64 {
    TICK_SLACK_US + tick_late_us(stats)
}

/// Twice how late the platform's ticks come on average. The stops at the tariff limits carry it
/// too, in the decision and in what is billed up to it: on x86 TCG with the emulated NIC a stop at
/// Small's 50 ms was decided at 51862 µs and billed 52116 µs (`avg_tick_us` 1944).
fn tick_late_us(stats: &HashMap<String, u64>) -> u64 {
    let tick = 1_000; // engine.c TICK_US
    2 * stats.get("avg_tick_us").copied().unwrap_or(tick).saturating_sub(tick)
}

/// Where the deadline callback stopped a request for its CPU limit (from the error text).
fn stopped_at(o: &HttpOut) -> Option<u64> {
    let t = o.trap.as_deref()?;
    let rest = &t[t.find("stopped at ")? + "stopped at ".len()..];
    rest.split(' ').next()?.parse().ok()
}

/// TEST FIXTURE ONLY: `guest/start-loop/start-loop.wat` compiled with the bare compiler, around
/// the deploy check (the Makefile's `s1-guest` and `cell-system/scripts/make-artifacts.sh` say so
/// where they do it). The deploy path (`spark_deploy::Compiler::build`) refuses this module; the
/// suites load the unchecked artifact to prove that the start-up allowance still stops a start
/// function that got through anyway.
const UNCHECKED_START_LOOP: &str = "unchecked-start-loop.cwasm";

/// TEST FIXTURE ONLY, x86_64: guest/hostfns compiled with the bare compiler for plain x86_64,
/// without the CPU features the deploy path turns on (`spark_deploy::cpu_flags`;
/// cell-system/scripts/make-artifacts.sh says so where it makes it). An x86_64 cell must refuse it.
const PLAIN_CPU_HOSTFNS: &str = "hostfns-plain-cpu.cwasm";

/// Target triple the deploy path compiles for: the cell system behind this gateway says what it
/// is in its Hello (`None`: an executor on this host — the in-process cell, `spark-cell-sim`).
fn cell_target(gw: &Gateway) -> Option<&'static str> {
    let label = gw.system_label();
    if !label.contains("seL4") {
        None
    } else if label.contains("x86_64") {
        Some("x86_64-unknown-none")
    } else {
        Some("aarch64-unknown-none")
    }
}

/// The deploy path in front of this gateway's executor, as the build service walks it
/// (docs/DEPLOY_CHECK.md, docs/ARTIFACT_SIGNING.md §2): `spark_deploy` checks the customer's
/// WebAssembly binary and only then compiles it, and the signer (`spark_signer::BuildSigner`)
/// signs only what came out of that — so what the check refuses never becomes an artifact, is
/// never signed, and no executor runs it. `dir` holds the binaries: `start-loop.wasm` (a module
/// with an endless `start` function), `nested-start.wasm` (the same inside a core module embedded
/// in a component), `heavy-start.wasm` (no start function; one module instantiated 60 times) and
/// `hostfns.wasm` (the suite's guest). `cpu_ms`: a dev CPU limit for the deploy that must work
/// (the emulator), `None` for the tariff's.
///
/// Refusing needs no compiler. The end-to-end row needs the pinned compiler
/// (`SPARK_WASMTIME_CLI`) and `hostfns.wasm`; with a hardware set (artifacts only, run on a
/// gateway machine or rehearsed on the build server) it is not run, and a line says so. The
/// suites' baselines (scripts/check-all.sh) count it, so it cannot go missing there unnoticed.
///
/// The key is the suites' TEST key, here on the build path — the one a production key has too.
/// (Everything else the suites deploy is a ready artifact signed by `TestSigner`, the path that
/// exists for a test key only: see `dev_signed`.)
fn deploy_path_checks(rep: &mut Report, gw: &mut Gateway, dir: &Path, account: u64, cpu_ms: Option<u64>) {
    use spark_deploy::{BuildError, Compiler, Refusal};
    use spark_signer::{BuildRequest, BuildSigner, SignError};
    let target = cell_target(gw);
    let compiler = Compiler::from_env(target);
    let tmp = std::env::temp_dir().join(format!("spark-deploy-path-{}", std::process::id()));
    // No compiler is needed to be refused: the check comes first.
    let refuser = compiler.as_ref().ok().cloned().unwrap_or(Compiler { wasmtime_cli: "/nonexistent/wasmtime".into(), target: target.map(str::to_string) });
    let fixture = |file: &str| std::fs::read(dir.join(file)).map_err(|e| format!("{}: {e}", dir.join(file).display()));
    // What the deploy front says to a fixture, and whether it left an artifact behind.
    let attempt = |file: &str| {
        let out = tmp.join(format!("{file}.cwasm"));
        let _ = std::fs::create_dir_all(&tmp);
        let r = fixture(file).map(|wasm| refuser.build(&wasm, &out));
        let detail = match &r {
            Ok(Err(e)) => format!("{file}: {e}; "),
            Ok(Ok(c)) => format!("{file}: ACCEPTED ({c}); "),
            Err(e) => format!("{e}; "),
        };
        (r, out.exists(), detail)
    };
    let (mut ok, mut detail) = (true, String::new());
    for (file, culprit) in [("start-loop.wasm", "The module"), ("nested-start.wasm", "Core module #1 of the component")] {
        let (r, left, d) = attempt(file);
        ok &= matches!(&r, Ok(Err(BuildError::Refused(Refusal::StartFunction { location }))) if location == culprit) && !left;
        detail += &d;
    }
    rep.check("deploy refuses a start function before anything is compiled: in a plain module and in a core module embedded in a component", ok, detail);
    let (r, left, detail) = attempt("heavy-start.wasm");
    rep.check(
        "deploy refuses a binary whose instance creation is more work than the start-up budget (no start function: one module instantiated 60 times)",
        matches!(&r, Ok(Err(BuildError::Refused(Refusal::StartTooHeavy { work }))) if work.instances == 60 && work.units() > spark_deploy::START_BUDGET) && !left,
        detail,
    );

    // The same binaries at the signer: the only signing operation the build service has starts
    // with that check, so there is nothing to sign and nothing is signed.
    const SIGNER_ROW: &str = "the signer signs nothing for a binary the deploy check refuses (a start function, plain and nested; too much start-up work): no envelope, no artifact";
    const E2E_ROW: &str = "the deploy path end to end: a guest's binary is checked, compiled for this executor, signed, deployed by its signed manifest and serves a request";
    let signer = match BuildSigner::load(&spark_signer::dev_key_path()) {
        Ok(s) => s,
        Err(e) => return rep.check(SIGNER_ROW, false, e),
    };
    let request = |app: &'static str| BuildRequest { account, app, seq: spark_gw::dev_seq(), bundle: None, epoch: spark_manifest::baked::MIN_EPOCH };
    let sign_dir = tmp.join("signer");
    let (mut ok, mut left, mut detail) = (true, 0, String::new());
    for (file, why) in [("start-loop.wasm", "start"), ("nested-start.wasm", "start"), ("heavy-start.wasm", "budget")] {
        let r = fixture(file).map(|wasm| signer.sign_build(&refuser, &wasm, &request("refused-app"), &sign_dir));
        left += std::fs::read_dir(&sign_dir).map_or(0, |d| d.count());
        ok &= match (&r, why) {
            (Ok(Err(SignError::Build(BuildError::Refused(Refusal::StartFunction { .. })))), "start") => true,
            (Ok(Err(SignError::Build(BuildError::Refused(Refusal::StartTooHeavy { .. })))), "budget") => true,
            _ => false,
        };
        let said = match &r {
            Ok(Err(e)) => format!("{file}: {}…; ", e.to_string().chars().take(96).collect::<String>()),
            Ok(Ok(b)) => format!("{file}: SIGNED ({} bytes of artifact); ", b.cwasm.len()),
            Err(e) => format!("{e}; "),
        };
        detail += &said;
    }
    rep.check(SIGNER_ROW, ok && left == 0, format!("{} key {}: {detail}files left behind: {left}", if signer.is_test() { "TEST" } else { "production" }, spark_manifest::hex(&signer.key_id())));

    // The end-to-end row needs the compiler and the guest's binary. A set of artifacts for a
    // gateway machine (cells/scripts/hw-artifacts.sh) carries neither, wherever it is run.
    let has_wasm = dir.join("hostfns.wasm").is_file();
    match compiler {
        Ok(_) if !has_wasm => eprintln!("[deploy-path] the end-to-end row is not run here: no hostfns.wasm in {} (a set of artifacts only)", dir.display()),
        Ok(compiler) => {
            let name = "deploy-path";
            // The build service's part: check, compile, sign. The gateway's part: deploy what it
            // was handed — the envelope and the artifact it names (`deploy_signed`, the
            // production path; the gateway signs nothing here).
            let built = fixture("hostfns.wasm").and_then(|wasm| signer.sign_build(&compiler, &wasm, &request(name), &sign_dir).map_err(|e| e.to_string()));
            let res = built.and_then(|b| {
                let mut sp = spark(name, account, Plan::Free);
                sp.dev_cpu_ms = cpu_ms;
                gw.deploy_signed(sp, &b.envelope, &b.cwasm, Bundle::empty()).map(|()| b)
            });
            match res {
                Ok(b) => {
                    let o = call(gw, name, json!([{"op": "kv_put", "key": "deploy-path", "value": "1"}, {"op": "kv_get", "key": "deploy-path"}]));
                    let r = results(&o);
                    rep.check(
                        E2E_ROW,
                        o.status == 200 && r.len() == 2 && r[1] == json!({"ok": "1"}),
                        format!("hostfns.wasm: {}; compiled for {} ({} bytes); manifest seq {} signed with key {}; request {} {:?}", b.checked, b.manifest.target(), b.cwasm.len(), b.manifest.seq, spark_manifest::hex(&signer.key_id()), o.status, o.error_code),
                    );
                    gw.undeploy(name);
                }
                Err(e) => rep.check(E2E_ROW, false, e),
            }
        }
        Err(e) => eprintln!("[deploy-path] the end-to-end row is not run here: {e}"),
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// What filling the cell pool showed.
struct Fill {
    ok: u32,
    avg_bytes: u64,
    /// Pool bytes the filled cells held together (from the manager's own counters).
    used: u64,
    stopped_by_pool: bool,
    stop_text: String,
    free_before: u64,
    free_after: u64,
}

/// Deploy `prefix-0`, `prefix-1`, … and send each one request (a fresh cell each) until the system
/// is out of cell memory or `max`; then undeploy them all. Cells per GiB, measured, not projected.
fn fill_pool(
    gw: &mut Gateway,
    prefix: &str,
    max: u64,
    deploy: &dyn Fn(&mut Gateway, &str, u64) -> Result<(), String>,
    req: &dyn Fn(&Gateway, &str) -> HttpOut,
) -> Fill {
    let free = |gw: &Gateway| gw.cell_stats().into_iter().find(|(k, _)| k == "pool_free_bytes").map_or(0, |(_, v)| v);
    // Eviction (docs/EVICTION.md): a full pool takes the memory of idle cells before it refuses.
    // The warm cells of earlier checks go first, so that the count is of this fill's cells only;
    // the callers fill with "Always on" cells (`evict_check::pinned`), which are never taken.
    for n in gw.spark_names() {
        gw.evict(&n);
    }
    let free_before = free(gw);
    let (mut ok, mut sum, mut stop_text, mut stopped_by_pool) = (0u32, 0u64, String::from("max reached"), false);
    let mut n = 0;
    for i in 0..max {
        let name = format!("{prefix}-{i}");
        n = i + 1;
        if let Err(e) = deploy(gw, &name, i) {
            stop_text = format!("deploy: {e}");
            break;
        }
        let o = req(gw, &name);
        if o.status == 200 {
            ok += 1;
            sum += o.trace.map_or(0, |t| t.cell_mem_bytes);
            if std::env::var("SPARK_PROGRESS").is_ok() && i % 10 == 0 {
                eprintln!("[fill] {name}: {} KB", o.trace.map_or(0, |t| t.cell_mem_bytes >> 10));
            }
            continue;
        }
        stopped_by_pool = o.status == 503 && o.error_code == Some("unavailable") && o.trap.as_deref().is_some_and(|t| t.contains("out of memory"));
        stop_text = format!("{} {:?}: {}", o.status, o.error_code, o.trap.unwrap_or_default());
        break;
    }
    let used = free_before.saturating_sub(free(gw));
    for i in 0..n {
        gw.undeploy(&format!("{prefix}-{i}"));
    }
    Fill { ok, avg_bytes: sum / (ok.max(1) as u64), used, stopped_by_pool, stop_text, free_before, free_after: free(gw) }
}
/// A curated battery for the seL4 cell system in QEMU (TCG): the host-call surface, logs, a trap,
/// the CPU limit in the cell (S1-E: kernel CPU, epoch ticks from MCS budget expiries, the cell
/// survives; waiting is free; the kernel backstop), memory on demand (footprint, zeroed reuse,
/// the cell's own quota, memory returned, cells per GiB by filling the pool), the three WASI
/// languages, and cold-vs-warm latency — small loops, because every request runs a real Wasmtime
/// instance in a seL4 PD under emulation. Intended with `--cell remote`.
///
/// Functional deploys get `dev_cpu_ms` (TCG is 30–100× slower than hardware, and the very first
/// requests also pay for QEMU translating the code); the CPU checks use the tariffs' exact limits.
fn sel4check(dir: &Path) -> bool {
    let srv = mock_server();
    let base = format!("http://{srv}");
    let tmp = std::env::temp_dir().join(format!("spark-sel4-{}", std::process::id()));
    let mut gw = gateway(services(vec![srv], tmp.clone()));
    eprintln!("[sel4check] system: {}", gw.system_label());
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {e}", dir.join(n).display()));
    let mut rep = Report { rows: Vec::new() };

    let tcg = |mut s: Spark| {
        s.dev_cpu_ms = Some(TCG_CPU_MS);
        s
    };
    let stats = |gw: &Gateway| gw.cell_stats().into_iter().collect::<HashMap<String, u64>>();
    let st0 = stats(&gw);
    for (n, a, p) in [("free-bot", 1, Plan::Free), ("small-app", 2, Plan::Small), ("plus-app", 3, Plan::Plus)] {
        if let Err(e) = gw.deploy(tcg(spark(n, a, p)), &read("hostfns.cwasm"), Bundle::empty()) {
            rep.check("deploy hostfns", false, e);
        }
    }
    // Exact tariffs for the CPU checks (same artifact, own cells).
    for (n, a, p) in [("cpu-free", 4, Plan::Free), ("cpu-small", 5, Plan::Small), ("cpu-plus", 6, Plan::Plus)] {
        if let Err(e) = gw.deploy(spark(n, a, p), &read("hostfns.cwasm"), Bundle::empty()) {
            rep.check("deploy hostfns", false, e);
        }
    }

    // --- host-call surface (one request each) ---
    let o = call(&gw, "free-bot", json!([
        {"op": "kv_put", "key": "a", "value": "1"}, {"op": "kv_get", "key": "a"},
        {"op": "kv_incr", "key": "hits"}, {"op": "kv_incr", "key": "hits", "delta": 41},
        {"op": "storage_put", "path": "x/y.txt", "data": "hello"}, {"op": "storage_get", "path": "x/y.txt"},
        {"op": "ai", "prompt": "héllo"},
        {"op": "env", "name": "TG_TOKEN"}, {"op": "secret_eq", "name": "HOOK_SECRET", "data": "s3cr3t"},
        {"op": "secret_hmac", "name": "HOOK_SECRET", "data": "body"},
        {"op": "fetch", "url": format!("{base}/echo")},
        {"op": "fetch_with_secret", "secret": "TG_TOKEN", "url": format!("{base}/bot{{SECRET}}/x")},
        {"op": "fetch", "url": "http://169.254.169.254/latest/meta-data/"},
        {"op": "db_query", "db": "shop", "sql": "select 1"}
    ]));
    let r = results(&o);
    let mac = spark_gw::secrets::hmac_sha256(b"s3cr3t", b"body").iter().map(|b| format!("{b:02x}")).collect::<String>();
    let ok = o.status == 200
        && r.len() == 14
        && r[0] == json!({"ok":1}) && r[1] == json!({"ok":"1"}) && r[2] == json!({"ok":1}) && r[3] == json!({"ok":42})
        && r[5] == json!({"ok":"hello"})
        && r[6]["ok"]["choices"][0]["message"]["content"] == "echo: héllo"
        && r[7]["ok"].as_str().is_some_and(|p| p.starts_with("__UNO_SECRET_TG_TOKEN_") && !p.contains("123:ABC"))
        && r[8] == json!({"ok": true}) && r[9] == json!({"ok": mac})
        && r[10]["ok"]["status"] == 200
        && r[11]["ok"]["body"].as_str().is_some_and(|b| b.contains("/bot123:ABC/x"))
        && r[12] == json!({"err":"denied"})
        && r[13] == json!({"err":"denied"});
    rep.check("host calls in a seL4 cell: kv, storage, ai, secret placeholder+hmac, fetch (ok, secret-to-host, SSRF denied), Free db denied", ok, format!("{}", Value::Array(r)));

    // --- log + trap ---
    let o = call(&gw, "free-bot", json!([{"op": "log", "msg": "hello from a seL4 cell"}]));
    rep.check("log line reaches the Spark's log", o.logs.iter().any(|(_, l)| l == "hello from a seL4 cell"), format!("{:?}", o.logs));
    let o = call(&gw, "free-bot", json!([{"op": "panic"}]));
    rep.check("guest trap → 500 crashed, message in the log", o.status == 500 && o.error_code == Some("crashed") && o.logs.iter().any(|(_, l)| l.contains("boom from guest")), format!("{} {:?}", o.status, o.outcome));

    // --- memory limit: 1 GiB on Free → oom, the cell is contained, the next request is fine ---
    let o = call(&gw, "free-bot", json!([{"op": "oom"}]));
    let o2 = call(&gw, "free-bot", json!([{"op": "kv_get", "key": "a"}]));
    rep.check(
        "memory limit: 1 GiB on Free → oom (runtime limiter), cell contained; the next request on the same Spark is fine",
        o.status == 500 && o.error_code == Some("oom") && o2.status == 200,
        format!("oom {} {:?}; next {}", o.status, o.outcome, o2.status),
    );

    // --- CPU limit in the cell (S1-E): the kernel's figure, epoch ticks on MCS budget expiries ---
    let mut cpu_rows = Vec::new();
    if std::env::var("SPARK_SKIP_BURN").is_err() {
        let kv = json!([{"op": "kv_get", "key": "a"}]);
        let spin = json!([{"op": "burn", "n": 50_000_000_000u64}]);
        let cell_of = |o: &HttpOut| o.trace.map(|t| (t.cell, t.cold));
        let mut stop_ok = true;
        let mut survive_ok = true;
        let mut detail = String::new();
        for (name, limit_ms) in [("cpu-free", 10u64), ("cpu-small", 50)] {
            let w = call(&gw, name, kv.clone()); // the deploy's cell, warm
            let o = call(&gw, name, spin.clone());
            let u = o.usage.unwrap_or_default();
            let after = call(&gw, name, kv.clone());
            let lim = limit_ms * 1000;
            let late = tick_late_us(&stats(&gw));
            stop_ok &= o.status == 503 && o.error_code == Some("cpu_limit") && u.cpu_us >= lim && u.cpu_us < lim + CPU_SLACK_US + late;
            survive_ok &= w.status == 200 && after.status == 200 && cell_of(&after) == cell_of(&w).map(|(c, _)| (c, false));
            let at = stopped_at(&o);
            stop_ok &= at.is_some_and(|a| a > lim && a < lim + TICK_SLACK_US + late);
            detail += &format!("{name}: decided at {at:?} µs, billed {} µs guest CPU (kernel; limit {lim}), whole cell {} µs; ", u.cpu_us, u.cell_cpu_us);
            cpu_rows.push(format!(
                "| {name} ({limit_ms} ms) | {} µs (+{}) | {} µs (+{}) | {} µs | {} |",
                at.unwrap_or(0),
                at.unwrap_or(0).saturating_sub(lim),
                u.cpu_us,
                u.cpu_us.saturating_sub(lim),
                u.cell_cpu_us,
                u.wall_us
            ));
        }
        rep.check("CPU limit in the cell: Free stops a busy loop at 10 ms, Small at 50 ms of kernel CPU (+ < 2 ms), 503 cpu_limit", stop_ok, detail);
        rep.check(
            "the stopped cell survives: the tenant's next request is served by the same warm cell (no new cell, no kill)",
            survive_ok && stats(&gw).get("kills_cpu").copied().unwrap_or(1) == st0.get("kills_cpu").copied().unwrap_or(0),
            format!("kills_cpu {:?}", stats(&gw).get("kills_cpu")),
        );
        // Plus (1 s): a ~150 ms job passes. The speed is calibrated first, by two short calls of
        // different length: a call also costs CPU that does not grow with `n`, and with one short
        // call that part was read as slowness of the machine — the job then came out at 91-131 ms
        // over the network link under KVM, and under the 100 ms this check requires in 1 run of 3.
        // The difference of the two has only the loop in it. A hiccup of the host can only
        // lengthen a call, so the fastest of three is taken for each.
        let burn = |n: u64| (0..3).map(|_| call(&gw, "cpu-plus", json!([{"op": "burn", "n": n}])).usage.unwrap_or_default().cpu_us).filter(|&c| c > 0).min().unwrap_or(1);
        let (n1, n2) = (2_000_000u64, 6_000_000u64);
        let (c1, c2) = (burn(n1), burn(n2));
        let n = (n2 - n1) * 150_000 / c2.saturating_sub(c1).max(1);
        let o = call(&gw, "cpu-plus", json!([{"op": "burn", "n": n}]));
        let u = o.usage.unwrap_or_default();
        rep.check(
            "Plus: a ~150 ms CPU job passes (limit 1 s)",
            o.status == 200 && u.cpu_us > 100_000 && u.cpu_us < 600_000,
            format!("{} burn n={n}: {} µs guest CPU (kernel), wall {} µs", o.status, u.cpu_us, u.wall_us),
        );
        cpu_rows.push(format!("| cpu-plus (1 s), ~150 ms job | passes | {} µs | {} µs | {} |", u.cpu_us, u.cell_cpu_us, u.wall_us));
        // Waiting is not CPU: 3 × 300 ms fetch on Free (10 ms CPU) succeeds.
        let o = call(&gw, "cpu-free", json!([
            {"op": "fetch", "url": format!("{base}/slow")}, {"op": "fetch", "url": format!("{base}/slow")}, {"op": "fetch", "url": format!("{base}/slow")}
        ]));
        let u = o.usage.unwrap_or_default();
        rep.check(
            "waiting on host calls is not CPU: 3×300 ms fetch on Free (10 ms) succeeds; the kernel counts only the cell's own work",
            o.status == 200 && u.io_wait_us >= 900_000 && u.cpu_us < 10_000 && u.cell_cpu_us < 30_000,
            format!("guest cpu {} µs, cell cpu {} µs (kernel), io_wait {} µs, wall {} µs", u.cpu_us, u.cell_cpu_us, u.io_wait_us, u.wall_us),
        );
        cpu_rows.push(format!("| cpu-free, 3×300 ms fetch (io wait {} µs) | — | {} µs | {} µs | {} |", u.io_wait_us, u.cpu_us, u.cell_cpu_us, u.wall_us));
        // Neighbours: right after the burns, another tenant's request is charged only its own work.
        let o = call(&gw, "small-app", kv.clone());
        let u = o.usage.unwrap_or_default();
        rep.check(
            "neighbours unaffected: after the burns another tenant's request is fast and charged only its own CPU",
            o.status == 200 && u.cpu_us < 5_000,
            format!("small-app {} guest cpu {} µs", o.status, u.cpu_us),
        );
        // The kernel backstop at the tariff's exact figure: an operation the epoch cannot interrupt
        // (zeroing + filling 120 MB in one go) on Free. Under TCG it runs far past limit + grace and
        // the manager kills the cell: required, as before. At native speed (KVM, hardware) the same
        // fill takes about limit + grace (29–31 ms against 30 on the 2016 Xeon), so which of the two
        // mechanisms ends the call is a race: the backstop, or — if the fill ended first — the
        // runtime at its next epoch check. Both are correct there and both are accepted: 503
        // cpu_limit, the bill within limit + grace, the tenant served next, others unaffected. That
        // the backstop fires by itself is shown by the next check, which does not race.
        let native_speed = std::env::var("QEMU_ACCEL").is_ok_and(|a| a == "kvm");
        let lim = 10_000u64;
        let k0 = stats(&gw).get("kills_cpu").copied().unwrap_or(0);
        let before = call(&gw, "cpu-free", kv.clone());
        let o = call(&gw, "cpu-free", json!([{"op": "dirty", "mb": 120}]));
        let u = o.usage.unwrap_or_default();
        let next = call(&gw, "cpu-free", kv.clone());
        let other = call(&gw, "cpu-small", kv.clone());
        let kills = stats(&gw).get("kills_cpu").copied().unwrap_or(0);
        let limited = o.status == 503 && o.error_code == Some("cpu_limit");
        let by_backstop = limited && o.trap.as_deref().is_some_and(|t| t.contains("backstop")) && kills == k0 + 1 && cell_of(&next).is_some_and(|(_, cold)| cold);
        let by_runtime = limited
            && o.trap.as_deref().is_some_and(|t| t.starts_with("CPU limit of"))
            && kills == k0
            && u.cpu_us > lim
            && u.cpu_us <= lim + GRACE_US + CPU_SLACK_US
            && cell_of(&next) == cell_of(&before).map(|(c, _)| (c, false));
        rep.check(
            "kernel backstop: a non-interruptible 120 MB fill on Free ends in 503 cpu_limit — the cell is killed past limit + grace (required under TCG; at native speed the runtime may stop it first if the fill ended within limit + grace); the tenant's next request is served; others unaffected",
            (by_backstop || (native_speed && by_runtime)) && next.status == 200 && other.status == 200,
            format!(
                "{} by {}: {:?} guest {} µs (limit {lim} + grace {GRACE_US}); kills_cpu {k0} → {kills}; next {} {:?}; other {}",
                o.status,
                if by_backstop { "the kernel backstop" } else if by_runtime { "the runtime (the fill ended first)" } else { "?" },
                o.trap,
                u.cpu_us,
                next.status,
                cell_of(&next),
                other.status
            ),
        );

        // The kernel backstop on its own, without a race: the load is several times longer than
        // limit + grace, and the runtime cannot stop it. Pro's memory (512 MB) and one fill of
        // 480 MB — a single wasm instruction, and Wasmtime checks the epoch only after it (seen in
        // the machine code of a `.cwasm`: load + compare of the epoch follows every `memory.fill`
        // call, never inside). The speed of this machine is measured first, under the dev limit:
        // a trivial request (what the handler costs before the fill starts) and a 48 MB fill. The
        // CPU limit of the check is then the smallest that the handler's own start cannot trip —
        // 4 × the trivial request, between 1 ms and Free's 10 ms — so the margin is as wide as the
        // machine allows (KVM on the 2016 Xeon: limit 1 ms, 480 MB ≈ 100 ms against 21 ms).
        let name = "kernel backstop on its own: one 480 MB fill (Pro's memory) under a CPU limit of 1–10 ms cannot be stopped by the runtime and lasts several times limit + grace → the manager kills the cell by the kernel's count (503 cpu_limit); next request gets a fresh cell; others unaffected";
        let bs = |name: &str, cpu_ms: u64| Spark { dev_cpu_ms: Some(cpu_ms), ..spark(name, 8, Plan::Pro) };
        let calib = gw.deploy(bs("bs-calib", TCG_CPU_MS), &read("hostfns.cwasm"), Bundle::empty()).and_then(|()| {
            let _cold = call(&gw, "bs-calib", kv.clone());
            let p = call(&gw, "bs-calib", kv.clone());
            let c = call(&gw, "bs-calib", json!([{"op": "dirty", "mb": 48}]));
            if p.status == 200 && c.status == 200 {
                Ok((p.usage.unwrap_or_default().cpu_us, c.usage.unwrap_or_default().cpu_us))
            } else {
                Err(format!("calibration: kv {} fill {} {:?}", p.status, c.status, c.trap))
            }
        });
        gw.undeploy("bs-calib");
        match calib {
            Ok((pre_us, fill48_us)) => {
                let lim = (pre_us * 4).div_ceil(1000).clamp(1, 10) * 1000;
                match gw.deploy(bs("bs", lim / 1000), &read("hostfns.cwasm"), Bundle::empty()) {
                    Ok(()) => {
                        let warm = call(&gw, "bs", kv.clone());
                        let k0 = stats(&gw).get("kills_cpu").copied().unwrap_or(0);
                        let o = call(&gw, "bs", json!([{"op": "dirty", "mb": 480}]));
                        let u = o.usage.unwrap_or_default();
                        let next = call(&gw, "bs", kv.clone());
                        let other = call(&gw, "cpu-small", kv.clone());
                        let kills = stats(&gw).get("kills_cpu").copied().unwrap_or(0);
                        rep.check(
                            name,
                            warm.status == 200
                                && o.status == 503
                                && o.error_code == Some("cpu_limit")
                                && o.trap.as_deref().is_some_and(|t| t.contains("backstop"))
                                && u.cpu_us > lim + GRACE_US
                                && kills == k0 + 1
                                && next.status == 200
                                && cell_of(&next).is_some_and(|(_, cold)| cold)
                                && other.status == 200,
                            format!(
                                "trivial request {pre_us} µs → limit {lim} µs (+ grace {GRACE_US}); 48 MB fill {fill48_us} µs → 480 MB ≈ {} µs = {:.1}× limit + grace; {} {:?} guest {} µs; kills_cpu {k0} → {kills}; next {} {:?}; other {}",
                                fill48_us * 10,
                                (fill48_us * 10) as f64 / (lim + GRACE_US) as f64,
                                o.status,
                                o.trap,
                                u.cpu_us,
                                next.status,
                                cell_of(&next),
                                other.status
                            ),
                        );
                        gw.undeploy("bs");
                    }
                    Err(e) => rep.check(name, false, format!("deploy: {e}")),
                }
            }
            Err(e) => rep.check(name, false, e),
        }
    }

    // --- start-up in the cell: outside the tariff's CPU limit, under the one start allowance ---
    // A module whose wasm start function never returns: Free's 10 ms does not cut it, the runtime
    // in the cell stops it at START_ALLOWANCE_US of the cell's CPU (kernel's count); the cell is
    // not killed, the customer's CPU of the call is ~0 and the start-up shows in the whole cell's.
    // The first call is a cold cell: the allowance counts from the kernel meter's zero (runtime
    // preparation included), so the runtime's stop comes before the manager's hard bound (limit +
    // allowance of the whole invocation) by the tariff limit however slow the host is — the whole
    // cell's CPU must stay under that bound (it ended 326 µs over it on aarch64 TCG, and the kill
    // was missed only by luck, while the allowance counted from the runtime's first mark).
    let allowance = spark_proto::START_ALLOWANCE_US;
    let hard = allowance + spark_gw::plan::limits(Plan::Free).cpu_ms_per_call as u64 * 1000;
    let k0 = stats(&gw).get("kills_cpu").copied().unwrap_or(0);
    // TEST FIXTURE: compiled around the deploy check (see `deploy_path_checks`).
    match std::fs::read(dir.join(UNCHECKED_START_LOOP)).map_err(|e| e.to_string()).and_then(|art| gw.deploy(spark("start-loop", 7, Plan::Free), &art, Bundle::empty())) {
        Ok(()) => {
            let cell_of = |o: &HttpOut| o.trace.map(|t| (t.cell, t.cold));
            let o = call(&gw, "start-loop", json!([]));
            let u = o.usage.unwrap_or_default();
            let at = stopped_at(&o);
            let again = call(&gw, "start-loop", json!([]));
            let other = call(&gw, "free-bot", json!([{"op": "kv_get", "key": "a"}]));
            let stopped = |o: &HttpOut| o.status == 503 && o.error_code == Some("cpu_limit") && o.trap.as_deref().is_some_and(|t| t.starts_with("Start-up allowance"));
            rep.check(
                "start-up allowance in the cell: an endless start function on Free is not cut at 10 ms, the runtime stops it at 4 s of kernel CPU (503 cpu_limit); billed ~0; the cell survives; others unaffected",
                stopped(&o)
                    && at.is_some_and(|a| a > allowance && a < allowance + tick_slack_us(&stats(&gw)))
                    && u.cpu_us < CPU_SLACK_US
                    && u.cell_cpu_us > allowance
                    && u.cell_cpu_us < hard
                    && stopped(&again)
                    && cell_of(&again) == cell_of(&o).map(|(c, _)| (c, false))
                    && stats(&gw).get("kills_cpu").copied().unwrap_or(0) == k0
                    && other.status == 200,
                format!(
                    "{} {:?} decided at {at:?} µs (allowance {allowance}); billed {} µs guest CPU, whole cell {} µs (kernel; hard bound {hard}); again {} cell {:?} → {:?}; other {}; {:?}",
                    o.status, o.error_code, u.cpu_us, u.cell_cpu_us, again.status, cell_of(&o), cell_of(&again), other.status, o.trap.as_deref().map(|t| t.chars().take(90).collect::<String>())
                ),
            );
            gw.undeploy("start-loop");
        }
        Err(e) => rep.check("start-up allowance in the cell: an endless start function is stopped", false, format!("{UNCHECKED_START_LOOP}: {e}")),
    }

    // `_initialize` is guest code, not start-up: an endless one is cut by the tariff's limit (Free:
    // 10 ms of the kernel's count from the first instruction of guest code), not by the allowance.
    match std::fs::read(dir.join("init-loop.cwasm")).map_err(|e| e.to_string()).and_then(|art| gw.deploy(spark("init-loop", 41, Plan::Free), &art, Bundle::empty())) {
        Ok(()) => {
            let o = call(&gw, "init-loop", json!([]));
            let u = o.usage.unwrap_or_default();
            let at = stopped_at(&o);
            let lim = spark_gw::plan::limits(Plan::Free).cpu_ms_per_call as u64 * 1000;
            rep.check(
                "`_initialize` in the cell is guest code: an endless one on Free is stopped by the tariff's CPU limit at 10 ms of kernel CPU (not by the start-up allowance) and billed",
                o.status == 503
                    && o.error_code == Some("cpu_limit")
                    && o.trap.as_deref().is_some_and(|t| t.starts_with("CPU limit of"))
                    && at.is_some_and(|a| a > lim && a < lim + tick_slack_us(&stats(&gw)))
                    && u.cpu_us >= lim
                    && u.cpu_us < lim + GRACE_US
                    && stats(&gw).get("kills_cpu").copied().unwrap_or(0) == k0,
                format!("{} {:?} decided at {at:?} µs (limit {lim}); billed {} µs guest CPU, whole cell {} µs (kernel); {:?}", o.status, o.error_code, u.cpu_us, u.cell_cpu_us, o.trap.as_deref().map(|t| t.chars().take(70).collect::<String>())),
            );
            gw.undeploy("init-loop");
        }
        Err(e) => rep.check("`_initialize` in the cell is guest code: an endless one is stopped by the tariff's CPU limit", false, format!("init-loop.cwasm: {e}")),
    }

    // The deploy path in front of this cell system: the check, then the compiler for its target.
    deploy_path_checks(&mut rep, &mut gw, dir, 42, Some(TCG_CPU_MS));

    // --- memory on demand (S1-E) ---
    let w = call(&gw, "free-bot", json!([{"op": "kv_get", "key": "a"}]));
    let foot = w.trace.map_or(0, |t| t.cell_mem_bytes);
    rep.check(
        "memory on demand: a warm hostfns cell holds only what it touched (was 28 MB with the heap mapped up front)",
        w.status == 200 && foot > 0 && foot < 8 << 20,
        format!("cell holds {} KB (all of it: objects, tables, pages)", foot >> 10),
    );
    // Reuse is zeroed: tenant A dirties 48 MB, is undeployed; B's fresh memory comes from A's
    // blocks, and every reused frame reads back as zero before B sees it.
    let s1 = stats(&gw);
    gw.deploy(tcg(spark("dirty-a", 21, Plan::Free)), &read("hostfns.cwasm"), Bundle::empty()).expect("deploy dirty-a");
    let a = call(&gw, "dirty-a", json!([{"op": "dirty", "mb": 48}]));
    let a_mem = a.trace.map_or(0, |t| t.cell_mem_bytes);
    let free_with_a = stats(&gw).get("pool_free_bytes").copied().unwrap_or(0);
    gw.undeploy("dirty-a");
    let free_after_a = stats(&gw).get("pool_free_bytes").copied().unwrap_or(0);
    gw.deploy(tcg(spark("dirty-b", 22, Plan::Free)), &read("hostfns.cwasm"), Bundle::empty()).expect("deploy dirty-b");
    let b = call(&gw, "dirty-b", json!([{"op": "dirty", "mb": 48}]));
    let s2 = stats(&gw);
    let d = |k: &str| s2.get(k).copied().unwrap_or(0).saturating_sub(s1.get(k).copied().unwrap_or(0));
    rep.check(
        "memory returned on destroy: undeploying a 48 MB cell gives all its blocks back to the pool",
        a.status == 200 && free_after_a == free_with_a + a_mem,
        format!("cell A held {} KB; pool free {} → {} KB", a_mem >> 10, free_with_a >> 10, free_after_a >> 10),
    );
    rep.check(
        "no frame reused without zeroing: B's memory reuses A's blocks and every reused frame reads back zero",
        b.status == 200 && d("blocks_reused") >= 48 * 16 && d("audit_frames") >= 48 * 256 && d("audit_dirty_frames") == 0 && s2.get("audit_dirty_frames") == Some(&0),
        format!("reused blocks {}, audited frames {}, dirty {}", d("blocks_reused"), d("audit_frames"), s2.get("audit_dirty_frames").copied().unwrap_or(99)),
    );
    gw.undeploy("dirty-b");
    // The cell's own quota (below the tariff): the heap window runs out → oom, the cell survives.
    let mut tight = tcg(spark("tight", 23, Plan::Free));
    tight.dev_cell_mem = Some(12 << 20);
    gw.deploy(tight, &read("hostfns.cwasm"), Bundle::empty()).expect("deploy tight");
    let t1 = call(&gw, "tight", json!([{"op": "kv_get", "key": "a"}]));
    let t2 = call(&gw, "tight", json!([{"op": "dirty", "mb": 16}]));
    let t3 = call(&gw, "tight", json!([{"op": "kv_get", "key": "a"}]));
    rep.check(
        "per-cell memory quota: 16 MB in a 12 MiB cell (Free allows 128 MB) → 500 oom; the cell survives and serves the next request",
        t1.status == 200 && t2.status == 500 && t2.error_code == Some("oom") && t3.status == 200 && t3.trace.is_some_and(|t| !t.cold),
        format!("{} → {} {:?} → {} cold {:?}; cell holds {} KB", t1.status, t2.status, t2.error_code, t3.status, t3.trace.map(|t| t.cold), t3.trace.map_or(0, |t| t.cell_mem_bytes >> 10)),
    );
    gw.undeploy("tight");
    let mut tiny = tcg(spark("tiny", 24, Plan::Free));
    tiny.dev_cell_mem = Some(3 << 20);
    gw.deploy(tiny, &read("hostfns.cwasm"), Bundle::empty()).expect("deploy tiny");
    let o = call(&gw, "tiny", json!([{"op": "kv_get", "key": "a"}]));
    rep.check("a quota that cannot hold a cell → 500 oom, nothing created", o.status == 500 && o.error_code == Some("oom"), format!("{} {:?} {:?}", o.status, o.error_code, o.trap));
    gw.undeploy("tiny");

    // --- float and vector arithmetic in the cell (the helpers of the runtime: see `float_check`)
    gw.deploy(tcg(spark("floats", 25, Plan::Free)), &read("hostfns.cwasm"), Bundle::empty()).expect("deploy floats");
    float_check(&mut rep, &gw, "floats");
    gw.undeploy("floats");
    // x86_64: the same guest compiled for plain x86_64 (no SSE4.1: its rounding would go through
    // those helpers) is not executed at all — the cell refuses to load it and says why.
    if cell_target(&gw) == Some("x86_64-unknown-none") {
        let o = match gw.deploy(tcg(spark("plain-cpu", 26, Plan::Free)), &read(PLAIN_CPU_HOSTFNS), Bundle::empty()) {
            Ok(()) => Some((call(&gw, "plain-cpu", json!([{"op": "floats"}])), call(&gw, "plain-cpu", json!([{"op": "env", "name": "X"}])))),
            Err(e) => {
                rep.check("deploy plain-cpu", false, e);
                None
            }
        };
        if let Some((a, b)) = o {
            let refused = |o: &HttpOut| o.status == 500 && o.outcome == Some(Outcome::Trap) && o.trap.as_deref().is_some_and(|t| t.contains("compiled without the CPU feature"));
            rep.check(
                "x86_64: an artifact compiled without SSE4.1 (plain x86_64) is not executed — the cell refuses to load it, every time, and says why",
                refused(&a) && refused(&b),
                format!("{} {:?} / {} {:?}: {}", a.status, a.outcome, b.status, b.outcome, a.trap.as_deref().or(b.trap.as_deref()).unwrap_or("no error text").chars().take(150).collect::<String>()),
            );
        }
        gw.undeploy("plain-cpu");
    }

    // --- languages: one request each ---
    // SPARK_LANGS=rust,c limits the set (Go's 28 MB artifact takes minutes over the emulated UART).
    let only = std::env::var("SPARK_LANGS").ok();
    let mut uploads: Vec<(&str, usize, u64)> = Vec::new();
    for (lang, acct, file) in [("rust", 11u64, "rust-hello.cwasm"), ("c", 12, "c-hello.cwasm"), ("go", 13, "go-hello.cwasm")] {
        if only.as_deref().is_some_and(|o| !o.split(',').any(|x| x == lang)) {
            continue;
        }
        let name = format!("{lang}-hello");
        let files: [(&str, &[u8]); 2] = [("data/hello.txt", b"hello from the bundle\n"), ("data/b.txt", b"b")];
        let bundle = Bundle::new(files.map(|(p, d)| (p, std::sync::Arc::<[u8]>::from(d))), FAKE_NOW_NS).unwrap();
        let art = read(file);
        let t = std::time::Instant::now();
        if let Err(e) = gw.deploy(tcg(spark(&name, acct, Plan::Free)), &art, bundle) {
            rep.check(&format!("{lang}: deploy"), false, e);
            continue;
        }
        uploads.push((lang, art.len(), t.elapsed().as_micros() as u64));
        let o = plain(&gw, &name, &format!("fetch {base}/echo"), InvokeOpts { seed: [0x33; 32], realtime_ns: FAKE_NOW_NS });
        let j = json_of(&o);
        rep.check(
            &format!("{lang} guest in a seL4 cell: answers; KV; fetch; bundle file; stdout→log"),
            o.status == 200 && j["lang"] == lang && j["hits"] == 1 && j["fetch_status"] == 200
                && j["file"] == "hello from the bundle\n" && o.logs.iter().any(|(l, t)| *l == 1 && t.contains(&format!("hello from {lang}"))),
            format!("{} {} hits {} fetch {} file {} logs {:?}", o.status, j["lang"], j["hits"], j["fetch_status"], j["file"], o.logs),
        );
    }

    // --- numbers: cold (fresh cell) vs warm, small sample; host-call round trip; memory ---
    let one = json!([{"op": "kv_get", "key": "x"}]);
    // Cold: five fresh cells (one deploy each), the median request — single TCG samples jitter.
    let mut colds = Vec::new();
    for i in 0..5u64 {
        let n = format!("num-cold-{i}");
        gw.deploy(spark(&n, 60 + i, Plan::Small), &read("hostfns.cwasm"), Bundle::empty()).expect("deploy num");
        let t = std::time::Instant::now();
        let o = call(&gw, &n, one.clone());
        colds.push((t.elapsed().as_micros() as u64, o));
        gw.undeploy(&n);
    }
    colds.sort_by_key(|(us, _)| *us);
    let (cold_us, cold) = colds.swap_remove(2);
    let cold_all: Vec<u64> = colds.iter().map(|(us, _)| *us).chain([cold_us]).collect();
    gw.deploy(spark("num", 50, Plan::Small), &read("hostfns.cwasm"), Bundle::empty()).expect("deploy num");
    let _ = call(&gw, "num", one.clone());
    let mut warm = Vec::new();
    let mut warm_last = None;
    for _ in 0..5 {
        let t = std::time::Instant::now();
        let o = call(&gw, "num", one.clone());
        warm.push(t.elapsed().as_micros() as u64);
        warm_last = Some(o);
    }
    let ops: Vec<Value> = (0..20).map(|_| json!({"op": "kv_get", "key": "x"})).collect();
    let many = call(&gw, "num", Value::Array(ops));
    let mu = many.usage.unwrap_or_default();
    let rows = |label: &str, o: &HttpOut, whole: u64| {
        let u = o.usage.unwrap_or_default();
        let t = o.trace.unwrap_or_default();
        let (ri, heap) = o.cell_info.unwrap_or((0, 0));
        format!(
            "| {label} | {whole} | {} | {} | {ri} | {} | {} | {} | {} |",
            t.dispatch_us, t.acquire_us, u.instantiate_us, u.cpu_us, t.in_cell_us, u.cell_cpu_us
        ) + &format!(" {} KB / {} KB |", heap >> 10, t.cell_mem_bytes >> 10)
    };
    // --- cells per GiB, measured: fill the pool with fresh hostfns cells until the machine says no,
    //     then undeploy them all and check every byte came back ---
    let fill = if std::env::var("SPARK_SKIP_FILL").is_err() {
        let art = read("hostfns.cwasm");
        Some(fill_pool(
            &mut gw,
            "fill",
            240,
            &|gw, name, i| gw.deploy(tcg(evict_check::pinned(spark(name, 1000 + i, Plan::Free))), &art, Bundle::empty()),
            &|gw, name| call(gw, name, json!([{"op": "kv_get", "key": "a"}])),
        ))
    } else {
        None
    };
    if let Some(f) = &fill {
        rep.check(
            "the pool fills with cells until the machine is out of cell memory (503 unavailable), and undeploying them returns every block",
            f.ok > 0 && f.stopped_by_pool && f.free_after == f.free_before,
            format!("{} cells, {} KB each on average; stopped by {}; pool free {} → {} KB", f.ok, f.avg_bytes >> 10, f.stop_text, f.free_before >> 10, f.free_after >> 10),
        );
    }

    // --- idle cells are evicted and their memory returned, zeroed (docs/EVICTION.md)
    evict_check::run(&mut gw, &mut rep, &read("hostfns.cwasm"));

    // --- only artifacts signed by the build service are loaded (docs/ARTIFACT_SIGNING.md):
    // the refusals come from the cell manager, with frames sent past the gateway
    sign_check::run(&mut gw, &mut rep, &read("hostfns.cwasm"), tcg);
    let sign_cost = stats(&gw);

    let mut all = true;
    println!("\n| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        all &= ok;
        let d: String = d.chars().take(300).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/"));
    }
    println!("\n{} µs unless noted.", emu_label());
    if !cpu_rows.is_empty() {
        println!("\n| CPU limit (kernel CPU, epoch ticks on MCS budget expiry) | stop decided at (meter at the tick) | billed guest CPU (incl. teardown) | whole cell (kernel) | wall |\n|---|---|---|---|---|");
        for r in &cpu_rows {
            println!("{r}");
        }
    }
    println!("\n| request (hostfns, 1 kv_get) | whole (gateway) | broker dispatch | of it: create cell | runtime start in cell | instantiate | guest CPU | in cell (broker) | cell CPU (kernel) | heap touched / cell untyped |");
    println!("|---|---|---|---|---|---|---|---|---|---|");
    println!("{}", rows(&format!("cold: new cell (median of 5: {cold_all:?} µs)"), &cold, cold_us));
    if let Some(w) = &warm_last {
        println!("{}", rows(&format!("warm: same cell (median whole of 5 = {} µs)", median(warm.clone())), w, *warm.last().unwrap()));
    }
    let t = many.trace.unwrap_or_default();
    println!("\n| host-call round trip (20 kv_get in one request) | value |\n|---|---|");
    println!("| seen by the cell (io wait / call, incl. mailbox hops) | {} µs |", mu.io_wait_us / 20);
    println!("| seen by the broker (frame out → result in: transport + gateway) | {} µs |", t.hostcall_broker_us / (t.hostcalls.max(1) as u64));
    if !uploads.is_empty() {
        println!("\n| artifact upload (gateway → cell system, hash-checked, staged) | size | time | rate |\n|---|---|---|---|");
        for (l, n, us) in &uploads {
            println!("| {l} | {} KB | {} ms | {} KB/s |", n >> 10, us / 1000, (*n as u64 * 1_000_000 / (*us).max(1)) >> 10);
        }
    }
    {
        let g = |k: &str| sign_cost.get(k).copied().unwrap_or(0);
        println!("\n| what the cell manager pays to check an artifact (emulator, not hardware) | value |\n|---|---|");
        println!("| ed25519 signature + manifest, one check (last / slowest of {}) | {} µs / {} µs |", g("sign_verified") + g("sign_refused"), g("sign_verify_us_last"), g("sign_verify_us_max"));
        println!("| SHA-256 over staged bytes, all artifacts of this run | {} KB in {} ms = {} KB/s |", g("sign_hash_bytes_total") >> 10, g("sign_hash_us_total") / 1000, (g("sign_hash_bytes_total") * 1_000_000 / g("sign_hash_us_total").max(1)) >> 10);
    }
    if let Some(w) = &warm_last {
        let t = w.trace.unwrap_or_default();
        let (_, heap) = w.cell_info.unwrap_or((0, 0));
        let mem = t.cell_mem_bytes.max(1);
        println!("\n| memory per hostfns cell (on demand, 64 KiB clusters) | bytes | cells per GiB |\n|---|---|---|");
        println!("| warm cell, everything it holds (objects, tables, cap tree, pages; heap high-water {} KB) | {} KB | {} |", heap >> 10, mem >> 10, (1u64 << 30) / mem);
        if let Some(f) = &fill {
            println!("| measured: {} cells filled {} KB of the pool | {} KB avg | {} |", f.ok, f.used >> 10, f.avg_bytes >> 10, (f.ok as u64) * (1u64 << 30) / f.used.max(1));
        }
    }
    // Everything this suite deployed goes away; the pool must be whole again.
    for n in ["free-bot", "small-app", "plus-app", "cpu-free", "cpu-small", "cpu-plus", "num", "rust-hello", "c-hello", "go-hello"] {
        gw.undeploy(n);
    }
    let end = stats(&gw);
    let whole = end.get("pool_free_bytes") == end.get("pool_bytes") && end.get("cells_live") == Some(&0);
    // The manager's watchdog (a cell silent past its wall time is stopped) is alive: its waker
    // reached the manager while it waited on cells, and nothing was killed for silence.
    let dog = end.get("watchdog_wakes").copied().unwrap_or(0) > 0 && end.get("kills_silent") == Some(&0);
    println!("| manager watchdog alive (wakes while waiting on cells), no cell stopped for silence | {} |", if dog { "PASS" } else { "**FAIL**" });
    all &= dog;
    println!("\n| manager counter | value |\n|---|---|");
    for (k, v) in gw.cell_stats() {
        println!("| {k} | {v} |");
    }
    println!("\n| all cells undeployed: pool whole again | {} |", if whole { "PASS" } else { "**FAIL**" });
    all &= whole;
    let _ = std::fs::remove_dir_all(tmp);
    all
}


/// Cold against warm, per language, in the cell system behind this gateway (`make coldwarm
/// ARCH=x86_64 QEMU_ACCEL=kvm`): the first answer of a bot nobody has called yet (the manager makes
/// a cell, the runtime starts in it, the code is instantiated) against the answers after it, and
/// what the warm cell holds. One deploy per language and `SPARK_COLD_ROUNDS` (10) rounds: one call
/// cold, three warm, then the gateway asks the system to evict the cell; the request is the smallest one the guest has
/// (rust: guest/hostfns with an empty list of operations; js, python: `/?op=ping`) and makes no
/// host call. The dev CPU allowance is on, so that the emulator's speed cannot cut a call: a table
/// of measurements, nothing is checked but that every call answered. Times at the gateway include
/// the link; "inside the cell system" is the trusted side's own clock, from the request being
/// complete in the broker to the cell's DONE, less the waits on host calls if there were any. The
/// first round's cell is made of memory nobody has used in this boot, the others' of memory an
/// evicted cell gave back (every page of it is zeroed on first touch): the usual case on a node.
fn coldwarm(dir: &Path, comp: &Path) -> bool {
    let srv = mock_server();
    let base = format!("http://{srv}");
    let tmp = std::env::temp_dir().join(format!("spark-coldwarm-{}", std::process::id()));
    let gw = gateway(services(vec![srv], tmp.clone()));
    eprintln!("[coldwarm] system: {}", gw.system_label());
    let only = std::env::var("SPARK_LANGS").ok();
    let rounds: u64 = std::env::var("SPARK_COLD_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(10);
    let progress = std::env::var("SPARK_PROGRESS").is_ok();
    let mw = |v: &[u64]| format!("{} / {}", Runs::med(v), v.iter().max().copied().unwrap_or(0));
    let mib = |b: u64| format!("{:.1}", b as f64 / 1048576.0);
    // Every call as measured (SPARK_PROGRESS=1), for whoever doubts a median.
    let raw = |name: &str, round: u64, wall: u64, tr: &spark_proto::Trace, u: &spark_proto::Usage| {
        if progress {
            eprintln!(
                "[coldwarm] {name} {round} {}: gateway {wall} µs; system: dispatch {} (create {}) + in cell {}; cell CPU {} (start {}, instantiate {}, guest {}); host calls {} ({} µs); cell {} KiB",
                if tr.cold { "cold" } else { "warm" },
                tr.dispatch_us,
                tr.acquire_us,
                tr.in_cell_us,
                u.cell_cpu_us,
                u.start_cpu_us(),
                u.instantiate_us,
                u.cpu_us,
                tr.hostcalls,
                tr.hostcall_broker_us,
                tr.cell_mem_bytes >> 10
            );
        }
    };
    let mut rows = Vec::new();
    let mut ok = true;
    for (lang, file) in [("rust", "hostfns.cwasm"), ("js", "js-hello.cwasm"), ("python", "py-hello.cwasm"), ("js-aot", "js-hello-aot.cwasm")] {
        let wanted = match only.as_deref() {
            Some(o) => o.split(',').any(|x| x == lang),
            None => lang != "js-aot",
        };
        if !wanted {
            continue;
        }
        let art = match std::fs::read(dir.join(file)) {
            Ok(a) => a,
            Err(e) => {
                rows.push(format!("| {lang} | {}: {e} |", dir.join(file).display()));
                ok = false;
                continue;
            }
        };
        let bundle = || {
            if lang == "rust" {
                Bundle::empty()
            } else if js_lang(lang) {
                let files: [(&str, &[u8]); 2] = [("data/hello.txt", b"hello from the bundle\n"), ("data/b.txt", b"b")];
                Bundle::new(files.map(|(p, d)| (p, std::sync::Arc::<[u8]>::from(d))), FAKE_NOW_NS).unwrap()
            } else {
                spark_gw::bundle_from_dir_at(&comp.join("py-hello.bundle"), FAKE_NOW_NS).expect("python bundle")
            }
        };
        let ask = |gw: &Gateway, name: &str| {
            let t = std::time::Instant::now();
            let o = if lang == "rust" { call(gw, name, json!([])) } else { creq(gw, name, "/?op=ping", &base, "", InvokeOpts::fresh()) };
            (t.elapsed().as_micros() as u64, o)
        };
        let (mut cold_wall, mut cold_sys, mut create, mut rt, mut inst, mut cold_cpu) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut warm_wall, mut warm_sys, mut warm_cpu, mut mem) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut bad = 0u32;
        // One deploy (one upload of the artifact); every round starts with its warm cell evicted.
        let name = format!("cw-{lang}");
        let mut s = spark(&name, 400, Plan::Small);
        s.dev_cpu_ms = Some(TCG_CPU_MS);
        if let Err(e) = gw.deploy(s, &art, bundle()) {
            rows.push(format!("| {lang} | deploy: {e} |"));
            ok = false;
            continue;
        }
        for i in 0..rounds {
            let (wall, o) = ask(&gw, &name);
            let (tr, u) = (o.trace.unwrap_or_default(), o.usage.unwrap_or_default());
            raw(&name, i, wall, &tr, &u);
            if o.status == 200 && tr.cold {
                cold_wall.push(wall);
                cold_sys.push((tr.dispatch_us + tr.in_cell_us).saturating_sub(tr.hostcall_broker_us));
                create.push(tr.acquire_us);
                rt.push(o.cell_info.map_or(0, |c| c.0));
                inst.push(u.instantiate_us);
                cold_cpu.push(u.cpu_us);
            } else {
                eprintln!("[coldwarm] {name}: first call {} {:?} cold {} {:?}", o.status, o.error_code, tr.cold, o.trap);
                bad += 1;
            }
            for _ in 0..3 {
                let (wall, o) = ask(&gw, &name);
                let (tr, u) = (o.trace.unwrap_or_default(), o.usage.unwrap_or_default());
                raw(&name, i, wall, &tr, &u);
                if o.status == 200 && !tr.cold {
                    warm_wall.push(wall);
                    warm_sys.push((tr.dispatch_us + tr.in_cell_us).saturating_sub(tr.hostcall_broker_us));
                    warm_cpu.push(u.cpu_us);
                    mem.push(tr.cell_mem_bytes);
                } else {
                    eprintln!("[coldwarm] {name}: warm call {} {:?} cold {} {:?}", o.status, o.error_code, tr.cold, o.trap);
                    bad += 1;
                }
            }
            gw.evict(&name);
        }
        gw.undeploy(&name);
        ok &= bad == 0 && !cold_wall.is_empty();
        rows.push(format!(
            "| {lang} | {} | {} | {} / {} / {} / {} | {} | {} | {} | {} / {} | {} cold, {} warm{} |",
            mw(&cold_wall),
            mw(&cold_sys),
            Runs::med(&create),
            Runs::med(&rt),
            Runs::med(&inst),
            Runs::med(&cold_cpu),
            mw(&warm_wall),
            mw(&warm_sys),
            Runs::med(&warm_cpu),
            mib(Runs::med(&mem)),
            mib(mem.iter().max().copied().unwrap_or(0)),
            cold_wall.len(),
            warm_wall.len(),
            if bad > 0 { format!(", {bad} FAILED") } else { String::new() }
        ));
    }
    println!("{} µs; \"a / b\" is median / worst.\n", emu_label());
    println!("| language | first answer of a cold bot, at the gateway | the same inside the cell system | of it, medians: create the cell / runtime start / instantiate / guest CPU | warm answer, at the gateway | the same inside the cell system | guest CPU, warm (median) | a warm cell holds, MiB (median / most) | calls |");
    println!("|---|---|---|---|---|---|---|---|---|");
    for r in rows {
        println!("{r}");
    }
    let _ = std::fs::remove_dir_all(tmp);
    ok
}

/// x86_64 only: the cell system on a CPU without SSSE3 / SSE4.1 (`make sel4cpu`: QEMU TCG with an
/// old CPU model). Code for an x86_64 cell is compiled for SSE3..SSE4.2 (`spark_deploy::cpu_flags`,
/// docs/X86_COMPONENTS.md); here the cell's engine, which asks CPUID, must refuse to load it and
/// say which feature is missing — and the node must stay in order: nothing runs, nothing leaks.
fn sel4cpu(dir: &Path) -> bool {
    let srv = mock_server();
    let tmp = std::env::temp_dir().join(format!("spark-sel4cpu-{}", std::process::id()));
    let gw = gateway(services(vec![srv], tmp.clone()));
    eprintln!("[sel4cpu] system: {}", gw.system_label());
    let art = std::fs::read(dir.join("hostfns.cwasm")).unwrap_or_else(|e| panic!("{}: {e}", dir.join("hostfns.cwasm").display()));
    let mut rep = Report { rows: Vec::new() };
    let stats = |gw: &Gateway| gw.cell_stats().into_iter().collect::<HashMap<String, u64>>();
    let mut outs = Vec::new();
    for (n, a) in [("old-cpu-a", 1u64), ("old-cpu-b", 2)] {
        match gw.deploy(spark(n, a, Plan::Small), &art, Bundle::empty()) {
            Ok(()) => {
                outs.push(call(&gw, n, json!([{"op": "floats"}])));
                outs.push(call(&gw, n, json!([{"op": "env", "name": "X"}])));
            }
            Err(e) => rep.check(&format!("deploy {n}"), false, e),
        }
    }
    let refused = |o: &HttpOut| o.status == 500 && o.outcome == Some(Outcome::Trap) && o.trap.as_deref().is_some_and(|t| t.contains("is enabled, but not available on the host"));
    rep.check(
        "a CPU without SSSE3 / SSE4.1: the cell does not execute code compiled for them — the engine refuses to load the artifact and names the missing feature",
        outs.len() == 4 && outs.iter().all(refused),
        format!(
            "{:?}: {}",
            outs.iter().map(|o| o.status).collect::<Vec<_>>(),
            outs.iter().find_map(|o| o.trap.as_deref()).unwrap_or("no error text").chars().take(200).collect::<String>()
        ),
    );
    let mid = stats(&gw);
    gw.undeploy("old-cpu-a");
    gw.undeploy("old-cpu-b");
    let end = stats(&gw);
    let whole = end.get("pool_free_bytes") == end.get("pool_bytes") && end.get("cells_live") == Some(&0);
    rep.check(
        "the node stays in order: the manager answers, the refused deploys go away, the pool is whole again",
        !mid.is_empty() && whole,
        format!("cells live {:?} → {:?}, pool free {:?} of {:?} bytes, kills for silence {:?}", mid.get("cells_live"), end.get("cells_live"), end.get("pool_free_bytes"), end.get("pool_bytes"), end.get("kills_silent")),
    );
    let all = rep.rows.iter().all(|r| r.1);
    println!("| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        let d: String = d.chars().take(300).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/").replace('\n', " "));
    }
    println!("\n{}", emu_label());
    let _ = std::fs::remove_dir_all(tmp);
    all
}

/// What the numbers of a cell-system suite were measured on: `QEMU_ACCEL` as the check scripts
/// (cell-system/scripts/run-qemu.sh, netcheck.py) got it.
fn emu_label() -> &'static str {
    match std::env::var("QEMU_ACCEL").as_deref() {
        Ok("kvm") => "QEMU KVM — an emulator with hardware virtualization on the build server's CPU: not hardware, not the target CPU.",
        _ => "QEMU TCG — emulator numbers, not hardware.",
    }
}

/// A run of calls at an exact tariff (`sel4comp` with SPARK_COMP_NUMS=1): start-up and guest CPU
/// (µs, the kernel's count) of the calls that answered, and how many the CPU limit cut.
struct Series {
    start: Vec<u64>,
    cpu: Vec<u64>,
    cut: u32,
    other: u32,
}

impl Series {
    fn run(n: u32, mut f: impl FnMut() -> HttpOut) -> Series {
        let mut s = Series { start: Vec::new(), cpu: Vec::new(), cut: 0, other: 0 };
        for _ in 0..n {
            let o = f();
            let u = o.usage.unwrap_or_default();
            if o.status == 200 {
                s.start.push(u.start_cpu_us());
                s.cpu.push(u.cpu_us);
            } else if o.outcome == Some(Outcome::CpuLimit) {
                s.cut += 1;
            } else {
                s.other += 1;
            }
        }
        s
    }
    /// "median start-up / median guest, slowest guest (answered, cut)".
    fn cell(&self) -> String {
        format!(
            "{} / {}, slowest {} ({} ok, {} cpu_limit{})",
            Runs::med(&self.start),
            Runs::med(&self.cpu),
            self.cpu.iter().max().copied().unwrap_or(0),
            self.cpu.len(),
            self.cut,
            if self.other > 0 { format!(", {} other", self.other) } else { String::new() }
        )
    }
}

/// "start-up CPU / guest CPU" of one call, with its status when it is not 200.
fn one_call(o: &HttpOut) -> String {
    let u = o.usage.unwrap_or_default();
    let st = if o.status == 200 { String::new() } else { format!(" [{} {}]", o.status, o.error_code.unwrap_or("?")) };
    format!("{} / {}{st}", u.start_cpu_us(), u.cpu_us)
}

/// JS (StarlingMonkey) and Python (CPython) components in seL4 cells: the same functional request
/// as the native `components` suite (handler, Web APIs, KV, fetch, secrets, clock, logs), once per
/// language — every artifact crosses the emulated serial line (tens of MB), so no loops. `dir` holds
/// the cell-target AOT components; `comp` the build dir with `py-hello.bundle`.
///
/// `SPARK_LANGS`: js, python (the default set) and js-aot (StarlingMonkey with weval AOT, 40% more
/// machine code: only when named). `SPARK_COMP_NUMS=1` adds, per language, the calls of a bot at
/// Free's exact limit (`ping` and `work`, cold and warm): a table, not checks
/// (docs/X86_COMPONENTS.md).
fn sel4comp(dir: &Path, comp: &Path) -> bool {
    let srv = mock_server();
    let base = format!("http://{srv}");
    let tmp = std::env::temp_dir().join(format!("spark-sel4comp-{}", std::process::id()));
    let mut gw = gateway(services(vec![srv], tmp.clone()));
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {e}", dir.join(n).display()));
    let mut rep = Report { rows: Vec::new() };
    let mut nums = Vec::new();
    let mut dens = Vec::new();
    let only = std::env::var("SPARK_LANGS").ok();
    let nums_on = std::env::var("SPARK_COMP_NUMS").is_ok_and(|v| v == "1");
    let work_body = std::fs::read_to_string(comp.join("work.json")).unwrap_or_default();
    let mut tariff: Vec<String> = Vec::new();
    // Functional checks under TCG get the emulator CPU allowance (cold JS/Python take seconds here).
    let tcg = |mut s: Spark| {
        s.dev_cpu_ms = Some(TCG_CPU_MS);
        s
    };
    // What the cell manager paid to check each deploy's artifacts (its own clock, its counters).
    let mut sign_rows: Vec<String> = Vec::new();
    let sign_stats = |gw: &Gateway| {
        let s = gw.cell_stats().into_iter().collect::<HashMap<String, u64>>();
        let g = |k: &str| s.get(k).copied().unwrap_or(0);
        (g("sign_hash_bytes_total"), g("sign_hash_us_total"), g("sign_verify_us_last"), g("sign_verify_us_max"))
    };
    for (lang, file, acct) in [("js", "js-hello.cwasm", 31u64), ("python", "py-hello.cwasm", 32), ("js-aot", "js-hello-aot.cwasm", 33)] {
        let wanted = match only.as_deref() {
            Some(o) => o.split(',').any(|x| x == lang),
            None => lang != "js-aot",
        };
        if !wanted {
            continue;
        }
        let name = format!("{lang}-hello");
        let sign0 = sign_stats(&gw);
        let make_bundle = || {
            if js_lang(lang) {
                let files: [(&str, &[u8]); 2] = [("data/hello.txt", b"hello from the bundle\n"), ("data/b.txt", b"b")];
                Bundle::new(files.map(|(p, d)| (p, std::sync::Arc::<[u8]>::from(d))), FAKE_NOW_NS).unwrap()
            } else {
                spark_gw::bundle_from_dir_at(&comp.join("py-hello.bundle"), FAKE_NOW_NS).expect("python bundle")
            }
        };
        let art = read(file);
        let t = std::time::Instant::now();
        if let Err(e) = gw.deploy(tcg(spark(&name, acct, Plan::Small)), &art, make_bundle()) {
            rep.check(&format!("{lang}: deploy"), false, e);
            continue;
        }
        let deploy_ms = t.elapsed().as_millis() as u64;
        let sign1 = sign_stats(&gw);
        let (hb, hu) = (sign1.0 - sign0.0, sign1.1 - sign0.1);
        sign_rows.push(format!("| {lang} (code + files) | {} KB | {} ms ({} KB/s) | {} µs (slowest so far {} µs) | {deploy_ms} ms |", hb >> 10, hu / 1000, (hb * 1_000_000 / hu.max(1)) >> 10, sign1.2, sign1.3));
        let opts = InvokeOpts { seed: [0xa5; 32], realtime_ns: FAKE_NOW_NS };
        let t = std::time::Instant::now();
        let o1 = creq(&gw, &name, "/hello/world?q=1", &base, "hello body", opts);
        let cold_us = t.elapsed().as_micros() as u64;
        let t = std::time::Instant::now();
        let o2 = creq(&gw, &name, "/hello/world?q=1", &base, "", opts);
        let warm_us = t.elapsed().as_micros() as u64;
        let (j1, j2) = (json_of(&o1), json_of(&o2));
        let guest = if js_lang(lang) { "js" } else { "python" };
        let fake_ms = FAKE_NOW_NS / 1_000_000;
        rep.check(
            &format!("{lang} component in a seL4 cell: handler answers (method, path, query, header, body)"),
            o1.status == 200 && j1["lang"] == guest && j1["path"] == "/hello/world" && j1["q"] == "1" && j1["header"] == "yes" && j1["body"] == "hello body",
            format!("{} {:?} trap {:?} logs {:?}", o1.status, o1.outcome, o1.trap.as_deref().map(|t| t.chars().take(200).collect::<String>()), o1.logs.iter().rev().take(3).collect::<Vec<_>>()),
        );
        rep.check(
            &format!("{lang}: UTF-8 + SHA-256; KV counter 1→2 across requests; STORAGE; fetch → mock; secret placeholder, value only to its host; clock = gateway's"),
            j1["utf8_len"] == 5
                && j1["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                && j1["hits"] == 1
                && j2["hits"] == 2
                && j1["storage"] == "hello storage"
                && j1["fetch_status"] == 200
                && j1["secret_placeholder"] == true
                && j1["secret_fetch"].as_str().is_some_and(|b| b.contains("/bot123:ABC/sendMessage"))
                && j1["secret_other_host"] == "refused"
                && (fake_ms..fake_ms + 5_000).contains(&j1["now_ms"].as_u64().unwrap_or(0)),
            format!(
                "utf8 {} hits {} {} storage {} fetch {} placeholder {} secret {} other {} now {}",
                j1["utf8_len"], j1["hits"], j2["hits"], j1["storage"], j1["fetch_status"], j1["secret_placeholder"], j1["secret_fetch"], j1["secret_other_host"], j1["now_ms"]
            ),
        );
        round_check_comp(&mut rep, &gw, lang, &name, &base);
        let u1 = o1.usage.unwrap_or_default();
        let u2 = o2.usage.unwrap_or_default();
        let (ri, heap) = o1.cell_info.unwrap_or((0, 0));
        let tr = o1.trace.unwrap_or_default();
        // Numbers at the exact tariff (SPARK_COMP_NUMS=1): the same artifact deployed once more on
        // Free — 10 ms of guest CPU per call, nothing is uploaded again — and called the way a bot
        // is: the first call makes a cell (cold start), the rest find it warm; every call is a
        // fresh instance. Rows of a table, not checks: whether a typical request fits the tariff
        // on this CPU is the result, not a condition.
        if nums_on {
            let free = format!("{name}-free");
            match gw.deploy(spark(&free, acct + 300, Plan::Free), &art, make_bundle()) {
                Err(e) => tariff.push(format!("| {lang} | deploy on Free failed: {e} |")),
                Ok(()) => {
                    let ping = |gw: &Gateway| creq(gw, &free, "/?op=ping", &base, "", InvokeOpts::fresh());
                    let work = |gw: &Gateway| creq(gw, &free, "/?op=work", &base, &work_body, InvokeOpts::fresh());
                    let t = std::time::Instant::now();
                    let p1 = ping(&gw);
                    let p1_us = t.elapsed().as_micros() as u64;
                    let p2 = ping(&gw);
                    let (w1, w2) = (work(&gw), work(&gw));
                    let wrong = w1.status == 200 && json_of(&w1)["words"] != 882;
                    let pings = Series::run(20, || ping(&gw));
                    let works = Series::run(20, || work(&gw));
                    // The same request on the functional deploy, whose CPU limit is the emulator
                    // allowance: what `work` takes when the tariff does not cut it.
                    let uncut = Series::run(5, || creq(&gw, &name, "/?op=work", &base, &work_body, InvokeOpts::fresh()));
                    let m = ping(&gw);
                    let (p1u, p1t) = (p1.usage.unwrap_or_default(), p1.trace.unwrap_or_default());
                    tariff.push(format!(
                        "| {lang} | {} | {p1_us} (cold {}; create cell {}, runtime start {}, instantiate {}, in cell {}) | {} | {}{} | {} | {} | {} | {} | {} KB (heap high-water {} KB) |",
                        one_call(&p1),
                        p1t.cold,
                        p1t.acquire_us,
                        p1.cell_info.map_or(0, |c| c.0),
                        p1u.instantiate_us,
                        p1t.in_cell_us,
                        one_call(&p2),
                        one_call(&w1),
                        if wrong { " [wrong answer]" } else { "" },
                        one_call(&w2),
                        pings.cell(),
                        works.cell(),
                        uncut.cell(),
                        m.trace.map_or(0, |t| t.cell_mem_bytes >> 10),
                        m.cell_info.map_or(0, |c| c.1 >> 10)
                    ));
                    gw.undeploy(&free);
                }
            }
        }
        // Cells per GiB, measured: fresh cells of this component until the pool runs out.
        if std::env::var("SPARK_SKIP_FILL").is_err() {
            let opts2 = opts;
            let f = fill_pool(
                &mut gw,
                &format!("fill-{lang}"),
                120,
                &|gw, n, i| gw.deploy(tcg(evict_check::pinned(spark(n, 3000 + acct * 1000 + i, Plan::Small))), &art, make_bundle()),
                &|gw, n| creq(gw, n, "/hello/world?q=1", &base, "", opts2),
            );
            rep.check(
                &format!("{lang}: the pool fills with {lang} cells until it is out of cell memory; undeploying them returns every block"),
                f.ok > 0 && f.stopped_by_pool && f.free_after == f.free_before,
                format!("{} cells, {} KB each on average; stopped by {}; pool free {} → {} KB", f.ok, f.avg_bytes >> 10, f.stop_text, f.free_before >> 10, f.free_after >> 10),
            );
            dens.push(format!(
                "| {lang} | {} KB | {} cells in {} KB | {} |",
                f.avg_bytes >> 10,
                f.ok,
                f.used >> 10,
                (f.ok as u64) * (1u64 << 30) / f.used.max(1)
            ));
        }
        nums.push(format!(
            "| {lang} | {} KB | {deploy_ms} ms | {cold_us} µs (create {} µs, runtime start {ri} µs, instantiate {} µs, guest CPU {} µs) | {warm_us} µs (instantiate {} µs, guest CPU {} µs) | {} KB / {} KB |",
            art.len() >> 10,
            tr.acquire_us,
            u1.instantiate_us,
            u1.cpu_us,
            u2.instantiate_us,
            u2.cpu_us,
            heap >> 10,
            tr.cell_mem_bytes >> 10
        ));
    }
    let mut all = true;
    println!("\n| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        all &= ok;
        let d: String = d.chars().take(300).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/").replace('\n', " "));
    }
    println!("\n{}\n", emu_label());
    println!("| component | .cwasm | deploy (upload + hash + stage) | cold request | warm request | heap high-water / cell holds |");
    println!("|---|---|---|---|---|---|");
    for n in nums {
        println!("{n}");
    }
    if !tariff.is_empty() {
        println!(
            "\n| component on Free, exactly 10 ms of guest CPU per call; cells are \"start-up CPU / guest CPU\", µs (kernel's count; start-up is outside the limit and not billed) | first `ping`: a new cell | its whole time at the gateway, µs | second `ping` | first `work` (100 updates, 18 KB JSON) | second `work` | 20 × `ping`: medians | 20 × `work`: medians | `work` with no tariff limit, 5 × | the warm cell holds |"
        );
        println!("|---|---|---|---|---|---|---|---|---|---|");
        for r in tariff {
            println!("{r}");
        }
    }
    if !dens.is_empty() {
        println!("\n| component cells, memory on demand | per cell (avg, all it holds) | pool filled | cells per GiB |\n|---|---|---|---|");
        for d in dens {
            println!("{d}");
        }
    }
    if !sign_rows.is_empty() {
        println!("\n| signed artifact check in the cell manager (emulator, not hardware) | bytes hashed | SHA-256 | ed25519 + manifest, one check | whole deploy (upload included) |\n|---|---|---|---|---|");
        for r in sign_rows {
            println!("{r}");
        }
    }
    for (k, v) in gw.cell_stats() {
        println!("| manager: {k} | {v} |");
    }
    let _ = std::fs::remove_dir_all(tmp);
    all
}

/// docs/EDGE_CELLS.md: a request from the internet answered by a cell with no gateway on its path.
/// The gateway here only deploys (artifacts and signed deploys over its link, as always); then
/// `SPARK_EDGE_CLIENT` (edge/cellcheck.py) plays the internet against the node's port 443
/// (`SPARK_EDGE_ADDR`), and the gateway checks that its own path still works next to the edge's.
/// The node's own certificate over the gateway's link (docs/EDGE_CELLS.md, certificate): the
/// gateway takes the node key's request, a test CA (`SPARK_EDGE_CA`: edge/core's `testca`, in
/// place of Let's Encrypt) signs it, the gateway hands the chain back. A chain for another key is
/// refused; the right one serves new connections while an open one goes on (edge/cellcheck.py
/// `cert`).
fn edge_cert_checks(gw: &Gateway, rep: &mut Report, client: &str, addr: &str, tmp: &Path) {
    use std::io::{BufRead, Write};
    let csr = gw.edge_csr();
    rep.check("the node's certificate request comes over the gateway's link", csr.as_ref().is_ok_and(|c| c.len() > 100), format!("{:?} bytes", csr.as_ref().map(Vec::len)));
    let Ok(csr) = csr else { return };
    let ca = std::env::var("SPARK_EDGE_CA").unwrap_or_default();
    if ca.is_empty() {
        rep.check("a test CA to sign it (SPARK_EDGE_CA)", false, "not set");
        return;
    }
    let sign = |out: &Path, other: bool| -> Option<Vec<Vec<u8>>> {
        let mut c = std::process::Command::new(&ca);
        c.arg(out).stdin(std::process::Stdio::piped());
        if other {
            c.arg("other");
        }
        let mut ch = c.spawn().ok()?;
        ch.stdin.take()?.write_all(&csr).ok()?;
        ch.wait().ok()?.success().then_some(())?;
        Some(vec![std::fs::read(out.join("leaf.der")).ok()?, std::fs::read(out.join("ca.der")).ok()?])
    };
    let stat = |k: &str| gw.cell_stats().into_iter().find(|(n, _)| n == k).map_or(0, |(_, v)| v);
    let wait = |k: &str, want: u64| {
        let t0 = std::time::Instant::now();
        while stat(k) != want && t0.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(200));
        }
        stat(k) == want
    };
    // a chain for some other key: the node keeps the certificate it has
    let bad = sign(&tmp.join("ca-other"), true);
    let r = bad.map(|c| gw.edge_cert(c));
    let refused = matches!(r, Some(Ok(()))) && wait("edge_cert_refused", 1);
    rep.check("a chain for another key is refused by the node", refused && stat("edge_cert_installed") == 0, format!("{r:?} refused {} installed {}", stat("edge_cert_refused"), stat("edge_cert_installed")));
    let dir = tmp.join("ca");
    let Some(chain) = sign(&dir, false) else {
        rep.check("the test CA signs the node's request", false, "testca failed");
        return;
    };
    use sha2::Digest;
    let fp = u64::from_be_bytes(sha2::Sha256::digest(&chain[0])[..8].try_into().unwrap());
    let ca_der = dir.join("ca.der");
    let mut ch = match std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("{client} {addr} cert {}", ca_der.display()))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return rep.check("the edge client in `cert` mode", false, format!("{e}")),
    };
    let mut out = std::io::BufReader::new(ch.stdout.take().unwrap());
    let mut line = String::new();
    let _ = out.read_line(&mut line);
    let ready = line.trim() == "READY";
    let r = gw.edge_cert(chain);
    let took = r.is_ok() && wait("edge_cert_installed", 1) && stat("edge_cert_leaf") == fp;
    rep.check("the node takes the chain for its own key (stats: installed, the leaf in use)", ready && took, format!("ready {ready} {r:?} installed {} leaf {:x} want {fp:x}", stat("edge_cert_installed"), stat("edge_cert_leaf")));
    if let Some(mut i) = ch.stdin.take() {
        let _ = i.write_all(b"GO\n");
    }
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut out, &mut rest);
    print!("{rest}");
    let st = ch.wait();
    rep.check("open connection survives, new ones get the new certificate, the test one is gone (edge/cellcheck.py cert)", st.as_ref().is_ok_and(|s| s.success()), format!("{st:?}"));
}

/// The node's certificate from an ACME CA over DNS-01 (spark_gw::acme): Let's Encrypt's test CA
/// (pebble, `SPARK_ACME_DIRECTORY`, its TLS root `SPARK_ACME_CA`, the root it issues under
/// `SPARK_ACME_ROOT`) and its DNS (pebble-challtestsrv, `SPARK_ACME_DNS`), both on the stand's
/// loopback. The keeper proves the node's names, sends its request as it came, hands the chain
/// to the node; a connection open with the test CA's certificate goes on, new ones get the CA's.
/// A second look renews nothing; a keeper for another domain asks the CA for nothing.
fn edge_acme_checks(gw: &Gateway, rep: &mut Report, client: &str, addr: &str, tmp: &Path) {
    use spark_gw::acme::{Acme, AcmeConfig, ChallTestSrv, Keeper, Tick};
    use std::io::{BufRead, Write};
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (Some(dir), Some(dns), Some(root)) = (env("SPARK_ACME_DIRECTORY"), env("SPARK_ACME_DNS"), env("SPARK_ACME_ROOT")) else {
        println!("(no SPARK_ACME_DIRECTORY / SPARK_ACME_DNS / SPARK_ACME_ROOT: the ACME checks are skipped)");
        return;
    };
    let stat = |k: &str| gw.cell_stats().into_iter().find(|(n, _)| n == k).map_or(0, |(_, v)| v);
    let acme = Acme::new(AcmeConfig {
        directory: dir,
        ca_pem: env("SPARK_ACME_CA").and_then(|p| std::fs::read(p).ok()),
        account_key: tmp.join("acme").join("account.key"),
        contact: None,
    });
    let Ok(acme) = acme else { return rep.check("the ACME client starts (account key, the test CA's root)", false, format!("{:?}", acme.err())) };
    let dns = ChallTestSrv { base: dns };
    // someone else's domain: refused before the CA is asked
    let mut other = Keeper::new("other.test", None);
    let r = other.tick(gw, &acme, &dns, 1);
    rep.check("a keeper for another domain does not ask for the node's names", r.as_ref().is_err_and(|e| e.contains("not under other.test")), format!("{r:?}"));
    let installed = stat("edge_cert_installed");
    let old_ca = tmp.join("ca").join("ca.der");
    let mut ch = match std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("{client} {addr} cert {root} {}", old_ca.display()))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return rep.check("the edge client in `cert` mode (ACME)", false, format!("{e}")),
    };
    let mut out = std::io::BufReader::new(ch.stdout.take().unwrap());
    let mut line = String::new();
    let _ = out.read_line(&mut line);
    let ready = line.trim() == "READY";
    let store = tmp.join("acme").join("node-cert.json");
    let mut k = Keeper::new("spark.test", Some(store.clone()));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let t0 = std::time::Instant::now();
    let r = k.tick(gw, &acme, &dns, now);
    let took = t0.elapsed();
    let t1 = std::time::Instant::now();
    while stat("edge_cert_installed") == installed && t1.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(200));
    }
    let names_ok = matches!(&r, Ok(Tick::Renewed { names, not_after }) if names.contains(&"*.spark.test".to_string()) && names.contains(&"spark.test".to_string()) && *not_after > now + 30 * 86400);
    rep.check(
        "ACME DNS-01 (test CA): the node's names proven, its request signed, the chain on the node",
        ready && names_ok && stat("edge_cert_installed") == installed + 1,
        format!("ready {ready} {r:?} in {} ms (emulator); installed {} -> {}", took.as_millis(), installed, stat("edge_cert_installed")),
    );
    if let Some(mut i) = ch.stdin.take() {
        let _ = i.write_all(b"GO\n");
    }
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut out, &mut rest);
    print!("{rest}");
    let st = ch.wait();
    rep.check("open connection survives, new ones verify against the ACME CA's root, the test CA's is gone (edge/cellcheck.py cert)", st.as_ref().is_ok_and(|s| s.success()), format!("{st:?}"));
    let r = k.tick(gw, &acme, &dns, now + 60);
    rep.check("a second look a minute later renews nothing", matches!(r, Ok(Tick::Idle)) && stat("edge_cert_installed") == installed + 1, format!("{r:?}"));
    let r = k.tick(gw, &acme, &dns, now + 61 * 86400);
    let t1 = std::time::Instant::now();
    while stat("edge_cert_installed") == installed + 1 && t1.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(200));
    }
    rep.check("with a third of its life left the certificate is renewed", matches!(r, Ok(Tick::Renewed { .. })) && stat("edge_cert_installed") == installed + 2, format!("{r:?}"));
    // this side restarted, the node did not: the kept chain goes back, the CA is not asked
    let mut again = Keeper::new("spark.test", Some(store));
    let dead = Acme::new(AcmeConfig { directory: "https://127.0.0.1:9/dir".into(), ca_pem: None, account_key: tmp.join("acme").join("account2.key"), contact: None });
    let r = dead.and_then(|d| again.tick(gw, &d, &dns, now + 120));
    let t1 = std::time::Instant::now();
    while stat("edge_cert_installed") == installed + 2 && t1.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(200));
    }
    rep.check("after a restart of this side the kept chain goes back to the node, no CA asked", matches!(r, Ok(Tick::Restored { .. })) && stat("edge_cert_installed") == installed + 3, format!("{r:?}"));
}

/// The account's limits at the node's entry (docs/EDGE_CELLS.md, limits): the gateway grants each
/// account a rate and a number of calls, the node keeps to them with no gateway on the path, and
/// what it served comes into the gateway's meter at the next sync. `ratelim` (account 2, 1 request
/// a second): a burst is cut to 429 `rate_limited` with Retry-After. `quota` (account 3, three
/// calls left this month): the fourth is 429 `limit_exhausted`, until calls are bought.
fn edge_limit_checks(gw: &Gateway, rep: &mut Report, client: &str, addr: &str, code: &[u8]) {
    let many = |app: &str, n: u32, p: u32| -> (HashMap<String, u64>, Vec<String>) {
        let out = std::process::Command::new("sh").arg("-c").arg(format!("{client} {addr} many {app} {n} {p}")).output();
        let line = out.as_ref().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        let j: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_default();
        let codes = j["codes"].as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0))).collect()).unwrap_or_default();
        let ra = j["retry_after"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
        (codes, ra)
    };
    let n = |c: &HashMap<String, u64>, k: &str| c.get(k).copied().unwrap_or(0);
    let sync = || gw.edge_sync();

    gw.set_dev_edge_rps(2, 1);
    let mut s = spark("ratelim", 2, Plan::Free);
    s.dev_cpu_ms = Some(TCG_CPU_MS);
    let dep = gw.deploy(s, code, Bundle::empty());
    rep.check("deploy ratelim (account 2, 1 request a second at the entry)", dep.is_ok(), format!("{dep:?}"));
    let before = sync();
    let (c, ra) = many("ratelim", 24, 12);
    let (ok, limited) = (n(&c, "200"), n(&c, "429 rate_limited"));
    let retry_ok = !ra.is_empty() && ra.iter().all(|v| v.parse::<u64>().is_ok_and(|s| (1..=60).contains(&s)));
    rep.check(
        "a burst over the account's rate at the node's entry: 429 rate_limited with Retry-After, the rest answered",
        ok >= 1 && limited >= 1 && ok + limited == 24 && retry_ok && ra.len() as u64 == limited,
        format!("{c:?} retry-after {:?}", &ra[..ra.len().min(4)]),
    );
    let synced = sync();
    let u = gw.meter().snapshot(2);
    rep.check(
        "the node's counts came into the gateway's meter: as many calls as were answered, the refusals apart",
        before.is_ok() && synced.is_ok() && u.calls == ok && u.edge_calls == ok && u.edge_rate_limited == limited && u.cpu_us > 0,
        format!("sync {synced:?}; account 2: calls {} (entry {}) rate_limited {} cpu {} µs wall {} µs egress {} B", u.calls, u.edge_calls, u.edge_rate_limited, u.cpu_us, u.wall_us, u.egress_bytes),
    );

    let month = spark_gw::plan::limits(Plan::Free).calls_per_month;
    gw.meter().preload_calls(3, month - 3);
    let mut s = spark("quota", 3, Plan::Free);
    s.dev_cpu_ms = Some(TCG_CPU_MS);
    let dep = gw.deploy(s, code, Bundle::empty());
    rep.check("deploy quota (account 3, three calls left this month)", dep.is_ok(), format!("{dep:?}"));
    let (c, _) = many("quota", 5, 1);
    rep.check("the account's monthly calls at the node's entry: three answered, then 429 limit_exhausted", n(&c, "200") == 3 && n(&c, "429 limit_exhausted") == 2, format!("{c:?}"));
    let synced = sync();
    let u = gw.meter().snapshot(3);
    let (c2, _) = many("quota", 1, 1);
    rep.check(
        "after the sync the meter has the month used up and the node keeps refusing",
        synced.is_ok() && u.calls == month && u.edge_quota == 2 && n(&c2, "429 limit_exhausted") == 1,
        format!("calls {} of {month}, refused {}; then {c2:?}", u.calls, u.edge_quota),
    );
    gw.meter().add_extra_calls(3, 2);
    let synced = sync();
    let (c, _) = many("quota", 3, 1);
    rep.check("two calls bought: the next sync grants them at the entry, the third is refused again", synced.is_ok() && n(&c, "200") == 2 && n(&c, "429 limit_exhausted") == 1, format!("{c:?}"));
}

/// Wait (up to `wait`) until the node's fetch PD holds the secrets of at least `n` deploys, as the
/// manager heard (`edge_secrets_deploys`); a session without the node's key yet asks again
/// (`edge_sync`, as the front does every 5 s). Values never: counts only.
fn secrets_held(gw: &Gateway, n: u64, wait: Duration) -> (bool, String) {
    let t0 = std::time::Instant::now();
    let mut synced = false;
    loop {
        let st: HashMap<String, u64> = gw.cell_stats().into_iter().collect();
        let v = |k: &str| st.get(k).copied().unwrap_or(0);
        let line = format!(
            "seal key {} deploys {} sent {} taken {} refused {} in {:.1} s",
            v("edge_seal_key"), v("edge_secrets_deploys"), v("edge_secrets_sent"), v("edge_secrets_taken"), v("edge_secrets_refused"), t0.elapsed().as_secs_f64()
        );
        if v("edge_secrets_deploys") >= n && v("edge_secrets_refused") == 0 {
            return (true, line);
        }
        if t0.elapsed() > wait {
            return (false, line);
        }
        if !synced && v("edge_seal_key") == 1 && t0.elapsed() > Duration::from_secs(5) {
            synced = true;
            let _ = gw.edge_sync();
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `env.AI` for the edge check (GAPS S5): the gateway's own path is the mock; a node is sent the
/// model gateway of `fetch/fetchcheck.py` (`ai.fetch.test`, its key) for the Sparks with env.AI.
struct EdgeAi;

impl spark_gw::backends::Ai for EdgeAi {
    fn chat(&self, a: u64, s: &str, req: &Value, t: Duration) -> Result<Vec<u8>, spark_proto::ErrCode> {
        MockAi.chat(a, s, req, t)
    }
    fn node_route(&self, _account: u64, _spark: &str) -> Option<spark_gw::backends::NodeAi> {
        Some(spark_gw::backends::NodeAi { base: "https://ai.fetch.test".into(), default_model: "test-default".into(), key: "unollm_test_node_key".into() })
    }
}

/// `env.UNO` for the edge check (GAPS S5): account 1 (hostfns, tight) has it, with the Uno API of
/// `fetch/fetchcheck.py` (`uno.fetch.test`, its machine key). The gateway's own path is not used.
struct EdgeUno;

impl spark_gw::uno_machines::MachinesApi for EdgeUno {
    fn call(&self, _: u64, _: &str, _: &str, _: &str, _: Option<&Value>, _: Duration) -> Result<(u16, Value), spark_gw::uno_machines::ApiErr> {
        Err(spark_gw::uno_machines::ApiErr::Unavailable)
    }
    fn node_route(&self, _account: u64) -> Option<(String, Option<String>)> {
        Some(("https://uno.fetch.test".into(), Some("uno_test_machine_key".into())))
    }
}

fn edgecheck(dir: &Path) -> bool {
    let tmp = std::env::temp_dir().join(format!("spark-edge-{}", std::process::id()));
    let mut svc = services(vec![], tmp.clone());
    svc.ai = Arc::new(EdgeAi);
    {
        use spark_gw::uno_machines::{Access, Caps, UnoMachines};
        svc.machines = Arc::new(UnoMachines::new(Access::Accounts(vec![1]), Caps::default(), Box::new(EdgeUno)));
    }
    // Clean exit IP (GAPS S4, fetchcheck.py `exit_checks`): Uno's shared address in DE is a proxy
    // fetchcheck.py plays on the emulator's host port 80 (10.0.2.2:80 from the guest, one of the
    // image's TESTS-ONLY exceptions); the gateway seals it to hostpro (exit_ip DE), the node's
    // fetch goes through it, the node's manager keeps the guard.
    {
        use spark_gw::exit_ip::{ExitGuard, ExitIp, ExitLimits, ExitRoute, StaticRoutes};
        let r = ExitRoute::dev_at("DE", false, std::net::IpAddr::from([10, 0, 2, 2]), 80, "exit", "pw-123").unwrap();
        svc.exit = Some(Arc::new(ExitIp { routes: Arc::new(StaticRoutes(HashMap::from([("DE".to_string(), Arc::new(r))]))), guard: Arc::new(ExitGuard::new(ExitLimits::default(), None)) }));
    }
    let mut gw = gateway(svc);
    eprintln!("[edgecheck] system: {}", gw.system_label());
    let read = |n: &str| std::fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {e}", dir.join(n).display()));
    let mut rep = Report { rows: Vec::new() };
    // account 1 runs the functional checks, many requests at once: not the Free rate's subject here
    gw.set_dev_edge_rps(1, 1000);
    let mut s = spark("hostfns", 1, Plan::Free);
    s.dev_cpu_ms = Some(TCG_CPU_MS);
    // The apps' secrets at the node (GAPS D3, fetch/fetchcheck.py `secret_checks`): only the fetch
    // PD has their values, and puts them only into requests to s.fetch.test (the test server).
    for (name, value, readable) in [("SITE_KEY", &b"k-site-123"[..], false), ("OPEN_KEY", b"open-456", true)] {
        s.secrets.insert(name, Secret { value: value.to_vec(), hosts: vec!["s.fetch.test".into()], readable }).unwrap();
    }
    let dep = gw.deploy(s, &read("hostfns.cwasm"), Bundle::empty());
    rep.check("deploy hostfns (a core module) through the gateway's link", dep.is_ok(), format!("{dep:?}"));
    // The same code with a tight CPU limit: the node must take each deploy's own (EdgePolicy, 1b).
    let mut t = spark("tight", 1, Plan::Free);
    t.dev_cpu_ms = Some(300);
    t.ai = false; // no env.AI: the node refuses it (fetchcheck.py `ai_checks`)
    let dep = gw.deploy(t, &read("hostfns.cwasm"), Bundle::empty());
    rep.check("deploy tight (hostfns, 300 ms of CPU)", dep.is_ok(), format!("{dep:?}"));
    // The same code on a paid plan: the node takes its plan's fetch limits from the policy
    // (GAPS S4; fetchcheck.py `/f/limit` on hostpro), not Free's.
    let mut p = spark("hostpro", 1, Plan::Pro);
    p.dev_cpu_ms = Some(TCG_CPU_MS);
    p.secrets = Secrets::default();
    p.ai = false;
    p.exit_ip = Some("DE".into()); // Clean exit IP: through the proxy above
    let dep = gw.deploy(p, &read("hostfns.cwasm"), Bundle::empty());
    rep.check("deploy hostpro (hostfns on Pro, exit_ip DE)", dep.is_ok(), format!("{dep:?}"));
    // Large bodies (GAPS S4, fetchcheck.py `big_checks`): 16 fetches of 4 MiB at once need 16
    // cells, the node gives a deploy 4 — three more copies of hostfns, without secrets (a body
    // in parts goes once), on the edge for the client's time only.
    let client = std::env::var("SPARK_EDGE_CLIENT").unwrap_or_default();
    let big = client.contains("fetchcheck") && std::env::var("FETCHCHECK_BIG").as_deref() != Ok("0");
    let bigs = ["hostbig1", "hostbig2", "hostbig3"];
    if big {
        for n in bigs {
            let mut b = spark(n, 1, Plan::Free);
            b.dev_cpu_ms = Some(TCG_CPU_MS);
            b.secrets = Secrets::default();
            b.ai = false;
            let dep = gw.deploy(b, &read("hostfns.cwasm"), Bundle::empty());
            rep.check(&format!("deploy {n} (hostfns on Free, no secrets: fetchcheck.py big_checks)"), dep.is_ok(), format!("{dep:?}"));
        }
    }
    let o = call(&gw, "hostfns", json!([{"op": "log", "msg": "via the gateway"}, {"op": "kv_get", "key": "a"}]));
    rep.check("the gateway's own path answers (log, kv)", o.status == 200 && results(&o).len() == 2, format!("{} {}", o.status, String::from_utf8_lossy(&o.body)));
    let held = secrets_held(&gw, 3, Duration::from_secs(30));
    rep.check("the node's key came to the gateway, the deploys' secrets sealed to it are held by the node's fetch PD (hostfns, tight; hostpro: its exit route)", held.0, held.1);

    let addr = std::env::var("SPARK_EDGE_ADDR").unwrap_or_default();
    if client.is_empty() || addr.is_empty() {
        rep.check("an edge client to run (SPARK_EDGE_CLIENT, SPARK_EDGE_ADDR)", false, "not set");
    } else {
        eprintln!("[edgecheck] the client: {client} {addr}");
        let st = std::process::Command::new("sh").arg("-c").arg(format!("{client} {addr}")).status();
        rep.check("the edge client: HTTPS to the node, answers from the cell (edge/cellcheck.py)", st.as_ref().is_ok_and(|s| s.success()), format!("{st:?}"));
        // hostpro was only for the plan's fetch limits: the console part below names every Spark of account 1
        gw.undeploy("hostpro");
        if big {
            for n in bigs {
                gw.undeploy(n);
            }
            // the manager's side of it: pieces and parts, never a whole large body in its heap
            let st: HashMap<String, u64> = gw.cell_stats().into_iter().collect();
            let v = |k: &str| st.get(k).copied().unwrap_or(0);
            rep.check(
                "large fetch bodies through the manager (GAPS S4): answers opened to the cells in pieces, request bodies relayed in parts, at most 8 MiB of them in its heap at once (64 × the 128 KiB window)",
                v("fetch_big_opened") >= 16 && v("fetch_ups") >= 3 && v("fetch_up_parts") > v("fetch_ups") && v("fetch_big_held_max") <= 8 << 20,
                format!("fetch_big_opened {} fetch_ups {} fetch_up_parts {} fetch_big_held_max {} B", v("fetch_big_opened"), v("fetch_ups"), v("fetch_up_parts"), v("fetch_big_held_max")),
            );
        }
        // What those requests printed reaches the gateway with the usage (docs/EDGE_CELLS.md, logs).
        let synced = gw.edge_sync();
        let logs: Vec<(String, spark_proto::EdgeLog)> = synced.as_ref().map(|s| s.logs.clone()).unwrap_or_default();
        let find = |app: &str, path: &str| logs.iter().find(|(a, l)| a == app && l.path == path).map(|(_, l)| l);
        let first = find("hostfns", "/edge?x=1");
        let trap = find("hostfns", "/p");
        let burn = find("tight", "/burn");
        let tight_use = synced.as_ref().ok().and_then(|s| s.used.iter().find(|(_, app, _)| app == "tight").map(|(_, _, u)| u.clone()));
        rep.check(
            "the apps' log of the entry's requests comes with the usage: request line, the app's output, the trap, the CPU limit (and per app counts for the front's usage)",
            first.is_some_and(|l| l.outcome == spark_proto::Outcome::Ok && l.status == 200 && l.method == "POST" && l.lines.iter().any(|(_, t)| t.contains("from the edge")) && l.at_ns > 1_700_000_000_000_000_000)
                && trap.is_some_and(|l| l.outcome == spark_proto::Outcome::Trap && l.trap.is_some())
                && burn.is_some_and(|l| l.outcome == spark_proto::Outcome::CpuLimit)
                && synced.as_ref().is_ok_and(|s| s.logs_dropped == 0 && s.logs.len() >= 34)
                // /burn and the env.AI refusal of fetchcheck.py `ai_checks`
                && tight_use.as_ref().is_some_and(|u| u.calls == 2 && u.cpu_limit == 1 && u.errors == 0),
            format!(
                "{} logs (dropped {:?}); first {:?}; trap {:?}; burn {:?}",
                logs.len(),
                synced.as_ref().map(|s| s.logs_dropped),
                first.map(|l| (l.status, &l.lines, l.at_ns)),
                trap.map(|l| (l.outcome, &l.trap)),
                burn.map(|l| l.outcome)
            ) + &format!("; tight {tight_use:?}"),
        );
        // The gateway's switch at the node's entry (EdgePolicy serve=false), and back.
        for (on, what) in [(false, "off"), (true, "on")] {
            let found = gw.edge_switch("hostfns", on);
            let st = std::process::Command::new("sh").arg("-c").arg(format!("{client} {addr} {what}")).status();
            rep.check(&format!("switched {what} at the node's entry by the gateway: {}", if on { "200 again" } else { "403 disabled" }), found && st.as_ref().is_ok_and(|s| s.success()), format!("{st:?}"));
        }
        // the plain HTTP port (80): the node sends it to HTTPS itself, no gateway on the path
        match std::env::var("SPARK_EDGE_HTTP_ADDR") {
            Ok(http) if !http.is_empty() => {
                let st = std::process::Command::new("sh").arg("-c").arg(format!("{client} {addr} http {http}")).status();
                rep.check("port 80 at the node: 301/308 to the same address over HTTPS, which answers (edge/cellcheck.py http)", st.as_ref().is_ok_and(|s| s.success()), format!("{st:?}"));
            }
            _ => rep.check("the node's plain HTTP port is forwarded (SPARK_EDGE_HTTP_ADDR)", false, "not set: an image without pub_http"),
        }
        // before the certificate changes: the client trusts the test CA
        edge_limit_checks(&gw, &mut rep, &client, &addr, &read("hostfns.cwasm"));
        edge_cert_checks(&gw, &mut rep, &client, &addr, &tmp);
        edge_acme_checks(&gw, &mut rep, &client, &addr, &tmp);
        // last: from here on the quota is the console's
        let apps = [("hostfns", 1), ("tight", 1), ("ratelim", 2), ("quota", 3)];
        console_check::edge_console_checks(&mut gw, &mut rep, &apps, &client, &addr, &read("hostfns.cwasm"));
    }
    let o = call(&gw, "hostfns", json!([{"op": "kv_get", "key": "a"}]));
    rep.check("after the edge's requests the gateway's path still answers", o.status == 200 && results(&o).len() == 1, format!("{}", o.status));
    let st: HashMap<String, u64> = gw.cell_stats().into_iter().collect();
    let edge = |k: &str| st.get(k).copied().unwrap_or(0);
    rep.check(
        "the manager counted the edge's requests (and refused nothing it should not have)",
        edge("edge_requests") > 0 && edge("edge_bad_msgs") == 0 && edge("edge_broken") == 0 && edge("edge_tx_dropped") == 0 && edge("edge_off") == 1 && edge("edge_policies") == 7 && edge("edge_grants") == 6,
        format!(
            "edge_requests {} edge_no_app {} edge_off {} edge_bad {} edge_bad_msgs {} edge_tx_dropped {} edge_routes {} edge_policies {} edge_grants {}",
            edge("edge_requests"), edge("edge_no_app"), edge("edge_off"), edge("edge_bad"), edge("edge_bad_msgs"), edge("edge_tx_dropped"), edge("edge_routes"), edge("edge_policies"), edge("edge_grants")
        ),
    );
    // GAPS D5: the node read its own time from the RTC at boot and keeps it (the gateway's readings
    // only follow drift): QEMU's RTC is the host's UTC. SPARK_EDGE_RTC_BEHIND_S (TESTS ONLY, with
    // netlog/check.py NETCHECK_RTC): the RTC was set that far behind on purpose — the node starts
    // there, refuses the gateway's step alone, and takes it after AGREE_N agreeing readings.
    let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (rtc, unix, refused) = (edge("clock_rtc_s"), edge("clock_unix_s"), edge("clock_refused"));
    let behind: u64 = std::env::var("SPARK_EDGE_RTC_BEHIND_S").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let rtc_ok = rtc > 0 && rtc + behind <= now_s && now_s - (rtc + behind) < 3600;
    // GAPS D5 «Roughtime»: when the time servers agreed, they set the clock — an RTC behind is never
    // shown (the boot hold) and the gateway's readings come within what they proved, so its step is
    // not the one that fixes the time (at most the few readings before the first round agreed).
    let rounds = edge("clock_sync_rounds");
    let refused_ok = if rounds > 0 {
        refused < uno_clock::AGREE_N
    } else if behind == 0 {
        refused == 0
    } else {
        refused + 1 >= uno_clock::AGREE_N && refused < 2 * uno_clock::AGREE_N
    };
    rep.check(
        if behind == 0 {
            "the node's clock: read from the RTC at boot, within 5 s of the gateway's now, no step refused"
        } else {
            "the node's clock: an RTC hours behind — the gateway's step refused alone, taken after agreeing readings; within 5 s now"
        },
        rtc_ok && unix.abs_diff(now_s) <= 5 && refused_ok,
        format!("clock_rtc_s {rtc} ({} s before now) clock_unix_s {unix} (now {now_s}) clock_refused {refused}", now_s.saturating_sub(rtc)),
    );
    // GAPS D5 «Roughtime» (scripts/stand/README.md 146): SPARK_EDGE_ROUGHTIME=1 — the stand passes the
    // guest's UDP to the internet: the node's time must be the pinned servers' (page source 3), agreed
    // by at least two, no answer that failed its signature, within 5 s of the host's now.
    if std::env::var("SPARK_EDGE_ROUGHTIME").is_ok_and(|v| v == "1") {
        let (src, agree, bad, fails, bound) = (edge("clock_src"), edge("clock_sync_agree"), edge("clock_sync_bad"), edge("clock_sync_fails"), edge("clock_bound_ms"));
        rep.check(
            "the node's clock: set by the Roughtime servers (signed, 2 or more agree), within 5 s of the host's now",
            src == uno_clock::page::SRC_ROUGHTIME && rounds >= 1 && agree >= 2 && bad == 0 && unix.abs_diff(now_s) <= 5 && bound <= 15_000,
            format!(
                "clock_src {src} clock_sync_rounds {rounds} clock_sync_fails {fails} clock_sync_agree {agree} of clock_sync_answered {} clock_sync_bad {bad} clock_sync_silent {} clock_sync_off_ms {} clock_bound_ms {bound} clock_gw_outside {}",
                edge("clock_sync_answered"),
                edge("clock_sync_silent"),
                edge("clock_sync_off_ms"),
                edge("clock_gw_outside")
            ),
        );
    }
    // ... and SPARK_EDGE_ROUGHTIME=off (scripts/stand/README.md 148): the image's servers never
    // answer (UDP to them goes nowhere) — the node must run on the gateway's rule exactly as before
    // D5 (the line above), say so (`clock_rt_unreachable` 1, `clock_rule` 2) and take no server time.
    if std::env::var("SPARK_EDGE_ROUGHTIME").is_ok_and(|v| v == "off") {
        let (src, rule, unreach, fails) = (edge("clock_src"), edge("clock_rule"), edge("clock_rt_unreachable"), edge("clock_sync_fails"));
        rep.check(
            "the node's clock: Roughtime unreachable — on the gateway's rule as before, said in Stats, within 5 s of the host's now",
            rounds == 0 && rule == 2 && unreach == 1 && fails >= 3 && src != uno_clock::page::SRC_ROUGHTIME && unix.abs_diff(now_s) <= 5,
            format!(
                "clock_rule {rule} clock_rt_unreachable {unreach} clock_src {src} clock_sync_rounds {rounds} clock_sync_fails {fails} clock_sync_silent {} clock_sync_age_s {}",
                edge("clock_sync_silent"),
                edge("clock_sync_age_s")
            ),
        );
    }
    // GAPS D3 (e), last (it takes the link away): a new session — another gateway takes the link
    // and goes; the manager has the fetch PD forget every deploy's secrets, this gateway comes back
    // (DISPLACED_WAIT), registers its deploys again and seals their secrets to the node anew.
    if !client.is_empty() && !addr.is_empty() && cell_addr().is_some() {
        let tmp2 = std::env::temp_dir().join(format!("spark-edge-{}-2", std::process::id()));
        let connects = |gw: &Gateway| gw.cell_stats().into_iter().find(|(k, _)| k == "gateway_link_connects").map_or(0, |(_, v)| v);
        let before = connects(&gw);
        let other = gateway_bare(services(vec![], tmp2.clone()));
        let other_stats: HashMap<String, u64> = other.cell_stats().into_iter().collect();
        drop(other);
        let _ = std::fs::remove_dir_all(&tmp2);
        let held = secrets_held(&gw, 2, Duration::from_secs(60));
        let _ = gw.edge_sync(); // the accounts' grants on the new session
        let after = connects(&gw);
        let st = std::process::Command::new("sh").arg("-c").arg(format!("{client} {addr} secrets")).envs(std::env::var_os("SPARK_ACME_ROOT").filter(|r| !r.is_empty()).map(|r| ("CELLCHECK_CA", r))).status();
        rep.check(
            "after a new gateway session the node has the apps' secrets again: substituted, refused elsewhere, env, Eq/Hmac (fetchcheck.py secrets)",
            after > before && other_stats.get("edge_secrets_deploys") == Some(&0) && held.0 && st.as_ref().is_ok_and(|s| s.success()),
            format!("link connects {before} → {after}; the other gateway's session saw {:?} deploys with secrets; then {}; {st:?}", other_stats.get("edge_secrets_deploys"), held.1),
        );
    }
    let all = rep.rows.iter().all(|r| r.1);
    println!("| check | result | detail |\n|---|---|---|");
    for (n, ok, d) in &rep.rows {
        let d: String = d.chars().take(300).collect();
        println!("| {n} | {} | {} |", if *ok { "PASS" } else { "**FAIL**" }, d.replace('|', "/").replace('\n', " "));
    }
    println!("\n{}", emu_label());
    let _ = std::fs::remove_dir_all(tmp);
    all
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    // `--cell remote [addr]` runs every command against a cell system over spark-proto (the native
    // spark-cell-sim, or the seL4 system in QEMU via hostfwd); `--cell local` (default) runs the
    // in-process cell. Also honoured via the SPARK_CELL env var.
    if let Some(i) = args.iter().position(|a| a == "--cell") {
        let mode = args.get(i + 1).cloned().unwrap_or_default();
        let mut taken = 2;
        match mode.as_str() {
            "remote" => {
                let addr = match args.get(i + 2) {
                    Some(a) if !a.starts_with('-') && a.contains(':') => {
                        taken = 3;
                        a.clone()
                    }
                    _ => "127.0.0.1:7000".to_string(),
                };
                unsafe { std::env::set_var("SPARK_CELL", addr) };
            }
            "local" => unsafe { std::env::set_var("SPARK_CELL", "") },
            other => {
                eprintln!("--cell takes `local` or `remote [addr]`, not {other:?}");
                std::process::exit(2);
            }
        }
        args.drain(i..i + taken);
    }
    match args.get(1).map(String::as_str) {
        Some("selftest") => {
            let path = Path::new(args.get(2).expect("usage: spark-gw selftest <hostfns.cwasm>"));
            let cw = std::fs::read(path).expect("read cwasm");
            // The start-up fixtures sit next to it (make s1-guest builds them all).
            let ok = selftest(&cw, path.parent().unwrap_or(Path::new(".")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("langs") => {
            let ok = langs(Path::new(args.get(2).map(String::as_str).unwrap_or("build/native")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("components") => {
            let ok = components(Path::new(args.get(2).map(String::as_str).unwrap_or("build/comp")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("sel4comp") => {
            let ok = sel4comp(
                Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-aarch64")),
                Path::new(args.get(3).map(String::as_str).unwrap_or("build/comp")),
            );
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("coldwarm") => {
            let ok = coldwarm(
                Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-x86_64")),
                Path::new(args.get(3).map(String::as_str).unwrap_or("build/comp")),
            );
            println!("\n{}", if ok { "ALL ANSWERED" } else { "SOME CALLS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("sel4cpu") => {
            let ok = sel4cpu(Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-x86_64")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("linkcheck") => {
            let ok = linkcheck::linkcheck(Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-x86_64")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        // The gateway's key of the control channel (docs/CONTROL_CHANNEL.md §3.5): `linkkey new FILE`
        // makes one, `linkkey pub FILE` prints the half that goes into the node's image. Only the
        // public key is ever printed.
        Some("linkkey") => {
            let made = match (args.get(2).map(String::as_str), args.get(3)) {
                (Some("new"), Some(file)) => spark_link::dial::new_key_file(file),
                (Some("pub"), Some(file)) => spark_link::dial::public_of(file),
                _ => {
                    eprintln!("usage: spark-gw linkkey new <file> | spark-gw linkkey pub <file>");
                    std::process::exit(2);
                }
            };
            match made {
                Ok(public) => println!("{}", spark_link::dial::hex(&public)),
                Err(e) => {
                    eprintln!("spark-gw linkkey: {e}");
                    std::process::exit(1);
                }
            }
            std::process::exit(0);
        }
        // docs/NODE_ACCEPTANCE.md §B4 (b4check.rs): run by netcheck.py gw; its gateways are `b4worker` children.
        Some("b4check") => {
            let ok = b4check::b4check(Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-x86_64")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("b4worker") => {
            let mode = args.get(2).expect("usage: spark-gw b4worker <idle|hold|call|h1> <dir>");
            let ok = b4check::worker(mode, Path::new(args.get(3).map(String::as_str).unwrap_or("build/sel4-x86_64")));
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("edgecheck") => {
            let ok = edgecheck(Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-x86_64")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("sel4check") => {
            let ok = sel4check(Path::new(args.get(2).map(String::as_str).unwrap_or("build/sel4-aarch64")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("console") => {
            let ok = console_check::run(Path::new(args.get(2).expect("usage: spark-gw console <hostfns.cwasm>")));
            println!("\n{}", if ok { "ALL PASS" } else { "SOME CHECKS FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        // Helper process of the `console` suite (it is started, killed and restarted by it).
        Some("console-worker") => {
            let cw = std::fs::read(args.get(2).expect("usage: spark-gw console-worker <hostfns.cwasm> <calls>")).expect("read cwasm");
            let calls = args.get(3).and_then(|n| n.parse().ok()).unwrap_or(0);
            std::process::exit(if console_check::worker(&cw, calls) { 0 } else { 1 });
        }
        Some("run") if args.len() >= 6 => {
            let mut args = args.clone();
            let bundle = match args.iter().position(|a| a == "--bundle") {
                Some(i) if i + 1 < args.len() => {
                    let dir = args.remove(i + 1);
                    args.remove(i);
                    spark_gw::bundle_from_dir(Path::new(&dir)).unwrap_or_else(|e| panic!("bundle: {e}"))
                }
                _ => Bundle::empty(),
            };
            let cw = std::fs::read(&args[2]).expect("read cwasm");
            let plan: Plan = args[3].parse().expect("plan");
            let tmp = std::env::temp_dir().join("spark-run");
            let gw = gateway(services(vec![], tmp));
            if let Err(e) = gw.deploy(spark("app", 1, plan), &cw, bundle) {
                eprintln!("deploy: {e}");
                std::process::exit(1);
            }
            let o = gw.handle(
                "app",
                HttpIn { method: args[4].clone(), url: args[5].clone(), headers: vec![], body: args.get(6).cloned().unwrap_or_default().into_bytes() },
            );
            println!("HTTP {} {:?}", o.status, o.headers);
            println!("{}", String::from_utf8_lossy(&o.body));
            for (l, m) in &o.logs {
                println!("[log {l}] {m}");
            }
            if let Some(t) = &o.trap {
                println!("[trap] {t}");
            }
            println!("{:?} {:?}", o.outcome, o.usage);
        }
        _ => {
            eprintln!(
                "usage:\n  spark-gw selftest <hostfns.cwasm>\n  spark-gw console <hostfns.cwasm>\n  spark-gw langs [dir with *-hello.cwasm, reject-*.cwasm]\n  spark-gw components [dir with js-hello.cwasm, py-hello.cwasm, reject-*.cwasm, javy-hello.cwasm]\n  spark-gw run <x.cwasm> <free|small|plus|pro|max> <METHOD> <URL> [body] [--bundle DIR]"
            );
            std::process::exit(2);
        }
    }
}
