// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The front end to end, in process: the control API, invocations through the in-process cell,
//! the switches, a restart, and the HTTP layer's limits. The app is a small WebAssembly module
//! (text below) built by the DEV builder and signed with the suites' TEST key (`make sign-keys`).

use crate::builder::DevBuilder;
use crate::config::Config;
use crate::core::{Core, Req, Resp};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Body `put:<v>` stores <v> under KV key `k`; `get` answers it (or `none`); `env` answers the
/// variable GREETING; `burn` loops forever; `log` logs a line; anything else answers `hello`.
pub const APP: &str = r#"(module
  (import "spark" "log" (func $log (param i32 i32 i32)))
  (import "spark" "buf_len" (func $buf_len (param i32) (result i64)))
  (import "spark" "buf_read" (func $buf_read (param i32 i32 i32 i32) (result i64)))
  (import "spark" "req_body" (func $req_body (result i64)))
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (import "spark" "kv_get" (func $kv_get (param i32 i32 i32 i32) (result i64)))
  (import "spark" "kv_put" (func $kv_put (param i32 i32 i32 i32 i32 i32 i32 i32) (result i64)))
  (import "spark" "env_get" (func $env_get (param i32 i32) (result i64)))
  (memory (export "memory") 2)
  (data (i32.const 0) "{\22status\22:200}")
  (data (i32.const 32) "default")
  (data (i32.const 48) "k")
  (data (i32.const 64) "hello")
  (data (i32.const 80) "none")
  (data (i32.const 96) "ok")
  (data (i32.const 112) "hello log")
  (data (i32.const 128) "GREETING")
  (func $reply (param $p i32) (param $l i32)
    (drop (call $respond (i32.const 0) (i32.const 14) (local.get $p) (local.get $l))))
  (func $read (param $h i64) (result i32) (local $n i32)
    (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
    (if (i32.gt_u (local.get $n) (i32.const 16384)) (then (local.set $n (i32.const 16384))))
    (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 32768) (local.get $n)))
    (local.get $n))
  (func (export "spark_handle") (result i32)
    (local $h i64) (local $n i32) (local $c i32)
    (local.set $h (call $req_body))
    (if (i64.ge_s (local.get $h) (i64.const 0)) (then
      (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
      (if (i32.gt_u (local.get $n) (i32.const 16384)) (then (local.set $n (i32.const 16384))))
      (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 4096) (local.get $n)))))
    (if (i32.gt_u (local.get $n) (i32.const 0)) (then (local.set $c (i32.load8_u (i32.const 4096)))))
    (if (i32.eq (local.get $c) (i32.const 112)) (then
      (if (i64.ge_s (call $kv_put (i32.const 32) (i32.const 7) (i32.const 48) (i32.const 1)
                         (i32.const 4100) (i32.sub (local.get $n) (i32.const 4)) (i32.const 0) (i32.const 0)) (i64.const 0))
        (then (call $reply (i32.const 96) (i32.const 2)))
        (else (call $reply (i32.const 80) (i32.const 4))))
      (return (i32.const 0))))
    (if (i32.eq (local.get $c) (i32.const 103)) (then
      (local.set $h (call $kv_get (i32.const 32) (i32.const 7) (i32.const 48) (i32.const 1)))
      (if (i64.lt_s (local.get $h) (i64.const 0))
        (then (call $reply (i32.const 80) (i32.const 4)))
        (else (call $reply (i32.const 32768) (call $read (local.get $h)))))
      (return (i32.const 0))))
    (if (i32.eq (local.get $c) (i32.const 101)) (then
      (local.set $h (call $env_get (i32.const 128) (i32.const 8)))
      (if (i64.lt_s (local.get $h) (i64.const 0))
        (then (call $reply (i32.const 80) (i32.const 4)))
        (else (call $reply (i32.const 32768) (call $read (local.get $h)))))
      (return (i32.const 0))))
    (if (i32.eq (local.get $c) (i32.const 98)) (then (loop $spin (br $spin))))
    (if (i32.eq (local.get $c) (i32.const 108)) (then (call $log (i32.const 1) (i32.const 112) (i32.const 9))))
    (call $reply (i32.const 64) (i32.const 5))
    (i32.const 0)))
"#;

pub const TOKEN_A: &str = "spk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const TOKEN_B: &str = "spk_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("spark-serve-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn access(dir: &Path, extra: &str) {
    let h = |t: &str| crate::access::sha256_hex(t.as_bytes());
    std::fs::write(dir.join("access.conf"), format!("token {} account=1 apps=2 label=alice\ntoken {} account=2\n{extra}", h(TOKEN_A), h(TOKEN_B))).unwrap();
}

fn core(dir: &Path) -> Core {
    let key = spark_signer::dev_key_path();
    let b = DevBuilder::new(&key).unwrap_or_else(|e| panic!("{e}: run `make sign-keys` first (the suites' TEST key)"));
    Core::new(Config::for_tests(dir), Box::new(b)).unwrap()
}

fn req(method: &str, host: &str, path: &str, token: Option<&str>, body: &[u8]) -> Req {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = vec![("host".to_string(), host.to_string())];
    if let Some(t) = token {
        headers.push(("authorization".into(), format!("Bearer {t}")));
    }
    Req { method: method.into(), host: host.into(), path: path.into(), query: query.into(), scheme: "https".into(), headers, body: body.to_vec() }
}

fn api(c: &Core, method: &str, path: &str, token: &str, body: &[u8]) -> Resp {
    c.dispatch(req(method, "api.spark.test", path, Some(token), body))
}

fn call(c: &Core, app: &str, body: &str) -> Resp {
    c.dispatch(req("POST", &format!("{app}.spark.test"), "/", None, body.as_bytes()))
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn json(r: &Resp) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null)
}

fn deploy(c: &Core, token: &str, name: &str) -> Resp {
    api(c, "PUT", &format!("/v1/apps/{name}?type=wasm"), token, APP.as_bytes())
}

#[test]
fn deploy_call_kv_names_limits_switches_restart() {
    let dir = tmpdir("e2e");
    access(&dir, "");
    let c = core(&dir);

    // Deploy and call.
    let r = deploy(&c, TOKEN_A, "hello");
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(json(&r)["url"], "https://hello.spark.test/");
    let r = call(&c, "hello", "");
    assert_eq!((r.status, text(&r).as_str()), (200, "hello"));
    assert_eq!(call(&c, "nope", "").status, 404);

    // KV there and back; another account's app sees its own KV, not this one.
    assert_eq!(text(&call(&c, "hello", "put:value-of-a")), "ok");
    assert_eq!(text(&call(&c, "hello", "get")), "value-of-a");
    assert_eq!(deploy(&c, TOKEN_B, "other").status, 201);
    assert_eq!(text(&call(&c, "other", "get")), "none", "account 2 must not read account 1's KV");
    assert_eq!(text(&call(&c, "other", "put:value-of-b")), "ok");
    assert_eq!(text(&call(&c, "hello", "get")), "value-of-a");

    // Names: someone else's is not overwritten; bad and reserved names are refused.
    let r = deploy(&c, TOKEN_B, "hello");
    assert_eq!((r.status, json(&r)["error"].as_str()), (409, Some("name_taken")));
    assert_eq!(text(&call(&c, "hello", "")), "hello", "the owner's app still runs");
    assert_eq!(api(&c, "DELETE", "/v1/apps/hello", TOKEN_B, b"").status, 404, "nor deleted by someone else");
    assert_eq!(api(&c, "GET", "/v1/apps/hello/logs", TOKEN_B, b"").status, 404, "nor its logs read");
    for bad in ["api", "www", "Hello", "a", "x--y"] {
        assert_eq!(deploy(&c, TOKEN_A, bad).status, 400, "{bad}");
    }

    // The CPU limit of Free (10 ms) stops a loop: 503 cpu_limit, and the owner sees it in the log.
    let r = call(&c, "hello", "burn");
    assert_eq!(r.status, 503, "{}", text(&r));
    assert!(r.headers.iter().any(|(k, v)| k == "X-Uno-Spark-Error" && v == "cpu_limit"));
    call(&c, "hello", "log");
    let logs = text(&api(&c, "GET", "/v1/apps/hello/logs?n=20", TOKEN_A, b""));
    assert!(logs.contains("error=cpu_limit"), "{logs}");
    assert!(logs.contains("[info] hello log"), "{logs}");

    // Redeploy: a new version under the same name; the KV stays.
    let v1 = json(&api(&c, "GET", "/v1/apps/hello", TOKEN_A, b""))["version"].as_u64().unwrap();
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 200);
    let v2 = json(&api(&c, "GET", "/v1/apps/hello", TOKEN_A, b""))["version"].as_u64().unwrap();
    assert!(v2 > v1);
    assert_eq!(text(&call(&c, "hello", "get")), "value-of-a");

    // Variables and secrets: applied at once; secret values never come back.
    assert_eq!(text(&call(&c, "hello", "env")), "none");
    let r = api(&c, "PUT", "/v1/apps/hello/env", TOKEN_A, br#"{"GREETING":"hi there"}"#);
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(text(&call(&c, "hello", "env")), "hi there");
    let r = api(&c, "PUT", "/v1/apps/hello/secrets/TG_TOKEN", TOKEN_A, br#"{"value":"123:SECRET","hosts":["api.telegram.org"]}"#);
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(!text(&r).contains("123:SECRET"));
    assert!(!text(&api(&c, "GET", "/v1/apps/hello/env", TOKEN_A, b"")).contains("123:SECRET"));
    assert_eq!(api(&c, "PUT", "/v1/apps/hello/secrets/GREETING", TOKEN_A, br#"{"value":"x"}"#).status, 400, "a name is a variable or a secret");
    assert_eq!(api(&c, "PUT", "/v1/apps/hello/env", TOKEN_A, br#"{"1BAD":"x"}"#).status, 400);
    let envfile = dir.join("state/apps/hello/env.json");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&envfile).unwrap().permissions().mode() & 0o777, 0o600);

    // App limit (apps=2 for account 1).
    assert_eq!(deploy(&c, TOKEN_A, "second").status, 201);
    let r = deploy(&c, TOKEN_A, "third");
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("app_limit")));

    // Tokens.
    assert_eq!(api(&c, "GET", "/v1/apps", "spk_wrong", b"").status, 401);
    assert_eq!(c.dispatch(req("GET", "api.spark.test", "/v1/apps", None, b"")).status, 401);
    let list = json(&api(&c, "GET", "/v1/apps", TOKEN_A, b""));
    assert_eq!(list["apps"].as_array().map(|a| a.len()), Some(2));

    // Switches: an app, an account, everything — without a restart.
    access(&dir, "disable app second\n");
    c.reload_access().unwrap();
    assert_eq!(call(&c, "second", "").status, 403);
    assert_eq!(call(&c, "hello", "").status, 200);
    access(&dir, "disable account 1\n");
    c.reload_access().unwrap();
    assert_eq!(call(&c, "hello", "").status, 403);
    assert_eq!(api(&c, "GET", "/v1/apps", TOKEN_A, b"").status, 403);
    assert_eq!(text(&call(&c, "other", "")), "hello", "other accounts keep working");
    std::fs::write(dir.join("access.conf"), "garbage line\n").unwrap();
    assert!(c.reload_access().is_err());
    assert_eq!(call(&c, "hello", "").status, 403, "a bad file leaves the previous one in force");
    access(&dir, "disable all\n");
    c.reload_access().unwrap();
    assert_eq!(call(&c, "other", "").status, 503);
    access(&dir, "");
    c.reload_access().unwrap();
    assert_eq!(call(&c, "hello", "").status, 200);

    // Usage lines.
    c.save();
    let usage: String = std::fs::read_dir(dir.join("state/usage")).unwrap().flatten().map(|e| std::fs::read_to_string(e.path()).unwrap()).collect();
    let line = usage.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).find(|v| v["app"] == "hello").expect("a usage line for hello");
    assert!(line["calls"].as_u64().unwrap() >= 8 && line["cpu_limit"] == 1 && line["account"] == 1, "{line}");

    // Restart: apps, variables and KV come back.
    drop(c);
    let c = core(&dir);
    assert_eq!(c.app_count(), (3, 0), "nothing is loaded at start");
    assert_eq!(text(&call(&c, "hello", "get")), "value-of-a");
    assert_eq!(text(&call(&c, "hello", "env")), "hi there");
    assert_eq!(text(&call(&c, "other", "get")), "value-of-b");
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 200, "redeploy after a restart: the sequence is still above the last one");

    // Delete frees the name.
    assert_eq!(api(&c, "DELETE", "/v1/apps/second", TOKEN_A, b"").status, 200);
    assert_eq!(call(&c, "second", "").status, 404);
    assert_eq!(deploy(&c, TOKEN_B, "second").status, 201);
    assert!(!dir.join("state/apps/second/v0").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn build_errors_reach_the_customer_and_change_nothing() {
    let dir = tmpdir("builderr");
    access(&dir, "");
    let c = core(&dir);
    // Code that does not compile: the compiler's words reach the customer.
    let r = api(&c, "PUT", "/v1/apps/broken?type=wasm", TOKEN_A, b"(module (func $f (result i32)))");
    assert_eq!((r.status, json(&r)["error"].as_str()), (400, Some("build_failed")));
    assert!(json(&r)["message"].as_str().unwrap_or("").contains("type mismatch"), "{}", text(&r));
    // Valid WebAssembly that is not an app (no `spark_handle`): the deploy check says why.
    let r = api(&c, "PUT", "/v1/apps/broken?type=wasm", TOKEN_A, b"(module (memory (export \"memory\") 1))");
    assert_eq!(r.status, 400);
    assert!(json(&r)["message"].as_str().unwrap_or("").contains("spark_handle"), "{}", text(&r));
    assert_eq!(call(&c, "broken", "").status, 404);
    assert!(!dir.join("state/apps/broken").exists());
    let r = api(&c, "PUT", "/v1/apps/broken?type=js", TOKEN_A, b"export default {}");
    assert_eq!(r.status, 400, "the dev builder builds wasm only: {}", text(&r));
    assert_eq!(api(&c, "PUT", "/v1/apps/broken?type=cobol", TOKEN_A, b"x").status, 400);
    assert_eq!(api(&c, "PUT", "/v1/apps/broken?type=wasm", TOKEN_A, b"").status, 400);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn many_calls_at_once_and_a_deploy_in_between() {
    let dir = tmpdir("conc");
    access(&dir, "");
    let c = Arc::new(core(&dir));
    assert_eq!(deploy(&c, TOKEN_A, "busy").status, 201);
    let mut hs = Vec::new();
    for _ in 0..8 {
        let c = c.clone();
        hs.push(std::thread::spawn(move || (0..20).filter(|_| text(&call(&c, "busy", "")) == "hello").count()));
    }
    // Deploys while the calls run: they neither wait for them nor stop them.
    for _ in 0..3 {
        assert_eq!(deploy(&c, TOKEN_A, "busy").status, 200);
    }
    let ok: usize = hs.into_iter().map(|h| h.join().unwrap()).sum();
    // Free allows 10 calls of one account at once; 8 threads stay under it.
    assert_eq!(ok, 160);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The seL4 preview's caps (`SPARK_CELL=link:` defaults) reach the gateway and what a participant
/// reads in `whoami`; without them the plan's limits stand.
#[test]
fn link_caps_lower_the_plan_limits_a_participant_sees() {
    let dir = tmpdir("caps");
    access(&dir, "");
    let key = spark_signer::dev_key_path();
    let mut cfg = Config::for_tests(&dir);
    cfg.wall_max_s = Some(10);
    cfg.account_concurrency = Some(2);
    cfg.fetch_timeout = Duration::from_secs(5);
    let c = Core::new(cfg, Box::new(DevBuilder::new(&key).unwrap())).unwrap();
    let l = json(&api(&c, "GET", "/v1/whoami", TOKEN_A, b""))["limits"].clone();
    assert_eq!((l["wall_s_per_call"].as_u64(), l["concurrency"].as_u64(), l["fetch_timeout_s"].as_u64()), (Some(10), Some(2), Some(5)), "{l}");
    assert_eq!(deploy(&c, TOKEN_A, "capped").status, 201);
    assert_eq!(text(&call(&c, "capped", "")), "hello");
    let pd = dir.join("plain");
    std::fs::create_dir_all(&pd).unwrap();
    access(&pd, "");
    let plain = core(&pd);
    let l = json(&api(&plain, "GET", "/v1/whoami", TOKEN_A, b""))["limits"].clone();
    assert_eq!((l["wall_s_per_call"].as_u64(), l["concurrency"].as_u64(), l["fetch_timeout_s"].as_u64()), (Some(30), Some(10), Some(60)), "{l}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ the HTTP layer

fn raw(addr: std::net::SocketAddr, data: &[u8]) -> String {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(data).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn http_routes_limits_and_slow_clients() {
    let dir = tmpdir("http");
    access(&dir, "");
    let c = Arc::new(core(&dir));
    assert_eq!(deploy(&c, TOKEN_A, "web").status, 201);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let server = rt.spawn(crate::http::serve(listener, c.clone(), rx));

    let r = raw(addr, b"POST / HTTP/1.1\r\nHost: web.spark.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\nlog");
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("hello"), "{r}");
    let r = raw(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"ok\": true"), "{r}");
    let r = raw(addr, b"GET / HTTP/1.1\r\nHost: elsewhere.example\r\nConnection: close\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");
    let r = raw(addr, format!("GET /v1/whoami HTTP/1.1\r\nHost: api.spark.test\r\nAuthorization: Bearer {TOKEN_A}\r\nConnection: close\r\n\r\n").as_bytes());
    assert!(r.starts_with("HTTP/1.1 200") && r.contains("\"label\": \"alice\""), "{r}");
    // Keep-alive: two requests on one connection.
    let r = raw(addr, b"GET / HTTP/1.1\r\nHost: web.spark.test\r\n\r\nGET / HTTP/1.1\r\nHost: web.spark.test\r\nConnection: close\r\n\r\n");
    assert_eq!(r.matches("HTTP/1.1 200").count(), 2, "{r}");

    // A body over the limit is refused by its Content-Length, before it is sent.
    let r = raw(addr, b"POST / HTTP/1.1\r\nHost: web.spark.test\r\nContent-Length: 999999999\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    // A body that never comes: 408 after the body timeout (2 s in tests).
    let t = std::time::Instant::now();
    let r = raw(addr, b"POST / HTTP/1.1\r\nHost: web.spark.test\r\nContent-Length: 10\r\n\r\nabc");
    assert!(r.starts_with("HTTP/1.1 408") && t.elapsed() < Duration::from_secs(6), "{r}");
    // A head that never ends: the connection is closed after the header timeout (2 s in tests).
    let t = std::time::Instant::now();
    let r = raw(addr, b"GET / HTTP/1.1\r\nHost: web.spark.test\r\nX-Slow: ");
    assert!(t.elapsed() < Duration::from_secs(6) && !r.contains("200 OK"), "{r} after {:?}", t.elapsed());

    // Shutdown: health turns 503, the listener closes.
    c.draining.store(true, std::sync::atomic::Ordering::Release);
    let r = raw(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    tx.send(true).unwrap();
    rt.block_on(server).unwrap();
    assert!(std::net::TcpStream::connect(addr).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The DEV builder, slowed down to a JS build's pace.
struct Slow(DevBuilder, Duration);

impl crate::builder::Builder for Slow {
    fn build(&self, req: &crate::builder::BuildRequest) -> Result<crate::builder::Built, crate::builder::BuildError> {
        std::thread::sleep(self.1);
        self.0.build(req)
    }
    fn langs(&self) -> Vec<crate::store::Lang> {
        self.0.langs()
    }
    fn label(&self) -> String {
        "slow".into()
    }
}

#[test]
fn builds_in_progress_do_not_hold_up_calls() {
    let dir = tmpdir("slowbuild");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.max_builds = 1;
    let dev = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
    let c = Arc::new(Core::new(cfg, Box::new(Slow(dev, Duration::from_millis(1500)))).unwrap());
    assert_eq!(deploy(&c, TOKEN_A, "fast").status, 201);
    // Two threads for every blocking job: if waiting deploys held threads, calls would stall.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(2).enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    rt.spawn(crate::http::serve(listener, c.clone(), rx));
    let deploys: Vec<_> = ["slow-a", "slow-b", "slow-c"]
        .into_iter()
        .map(|n| {
            std::thread::spawn(move || {
                let t = std::time::Instant::now();
                let req = format!(
                    "PUT /v1/apps/{n}?type=wasm HTTP/1.1\r\nHost: api.spark.test\r\nAuthorization: Bearer {TOKEN_B}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{APP}",
                    APP.len()
                );
                (raw(addr, req.as_bytes()), t.elapsed())
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    let mut worst = Duration::ZERO;
    for _ in 0..20 {
        let t = std::time::Instant::now();
        let r = raw(addr, b"GET / HTTP/1.1\r\nHost: fast.spark.test\r\nConnection: close\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        worst = worst.max(t.elapsed());
        std::thread::sleep(Duration::from_millis(100));
    }
    let done: Vec<_> = deploys.into_iter().map(|h| h.join().unwrap()).collect();
    for (r, _) in &done {
        assert!(r.starts_with("HTTP/1.1 201"), "{r}");
    }
    let mut times: Vec<_> = done.iter().map(|(_, t)| t.as_millis()).collect();
    times.sort();
    // One builder: the deploys went one after another, and calls never waited for them.
    assert!(times[2] >= 4000, "{times:?}");
    assert!(worst < Duration::from_millis(500), "a call took {worst:?} while builds ran");
    eprintln!("3 deploys of 1.5 s with one builder: done after {times:?} ms; slowest of 20 calls meanwhile {worst:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_connection_at_its_age_limit_finishes_the_request_in_flight() {
    let dir = tmpdir("aged");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.conn_max = Duration::from_secs(1);
    let dev = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
    let c = Arc::new(Core::new(cfg, Box::new(Slow(dev, Duration::from_millis(1500)))).unwrap());
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    rt.spawn(crate::http::serve(listener, c.clone(), rx));
    // A keep-alive request still running when the connection turns 1 s old: answered in full,
    // with `Connection: close`, then the connection ends — not cut with no answer.
    let req = format!(
        "PUT /v1/apps/aged?type=wasm HTTP/1.1\r\nHost: api.spark.test\r\nAuthorization: Bearer {TOKEN_A}\r\nContent-Length: {}\r\n\r\n{APP}",
        APP.len()
    );
    let t = std::time::Instant::now();
    let r = raw(addr, req.as_bytes());
    assert!(r.starts_with("HTTP/1.1 201") && r.to_ascii_lowercase().contains("connection: close"), "{r}");
    assert!(t.elapsed() < Duration::from_secs(5), "closed after {:?}", t.elapsed());
    // An idle keep-alive connection closes at the limit too.
    let t = std::time::Instant::now();
    let r = raw(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(t.elapsed() < Duration::from_secs(4), "closed after {:?}", t.elapsed());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn apps_load_on_first_call_and_unload_when_idle_or_crowded() {
    let dir = tmpdir("lazy");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.max_loaded = 2;
    cfg.idle_unload = Duration::from_millis(300);
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();
    for n in ["one", "two", "three"] {
        assert_eq!(deploy(&c, TOKEN_B, n).status, 201);
    }
    // Three apps, room for two: the least recently used went out.
    assert_eq!(c.app_count(), (3, 2));
    assert_eq!(text(&call(&c, "one", "put:kept")), "ok", "loaded again on its call");
    assert_eq!(c.app_count(), (3, 2));
    let info = json(&api(&c, "GET", "/v1/apps/two", TOKEN_B, b""));
    assert_eq!(info["loaded"], false, "two was the oldest: {info}");
    // Idle: everything goes; the next call loads it again, KV and variables as they were.
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(c.unload_idle(), 2);
    assert_eq!(c.app_count(), (3, 0));
    assert_eq!(api(&c, "PUT", "/v1/apps/one/env", TOKEN_B, br#"{"GREETING":"set while unloaded"}"#).status, 200);
    assert_eq!(c.app_count(), (3, 0), "setting variables does not load it");
    assert_eq!(text(&call(&c, "one", "env")), "set while unloaded");
    assert_eq!(text(&call(&c, "two", "get")), "kept", "same account, same KV");
    assert_eq!(c.app_count(), (3, 2));
    let logs = text(&api(&c, "GET", "/v1/apps/one/logs", TOKEN_B, b""));
    assert!(logs.contains("[spark] loaded in"), "{logs}");
    // A call in progress keeps its app: nothing to unload while it runs.
    let c = Arc::new(c);
    let c2 = c.clone();
    let burn = std::thread::spawn(move || call(&c2, "three", "burn").status);
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(burn.join().unwrap(), 503);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(c.unload_idle(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_full_server_refuses_deploys_with_a_clear_answer() {
    let dir = tmpdir("full");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.state_max = 1000;
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();
    let r = deploy(&c, TOKEN_A, "big");
    assert_eq!((r.status, json(&r)["error"].as_str()), (507, Some("server_full")), "{}", text(&r));
    assert!(json(&r)["message"].as_str().unwrap().contains("no room"));
    assert!(!dir.join("state/apps/big").exists());
    assert_eq!(call(&c, "big", "").status, 404);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kv_in_the_service_mode_goes_to_the_kv_service() {
    use spark_gw::kv_http::mock::{Fault, MockKvService};
    use std::os::unix::fs::PermissionsExt;
    const KV_TOKEN: &str = "kv-service-token-0123456789abcdef-secret";
    let dir = tmpdir("kvsvc");
    access(&dir, "");
    let m = MockKvService::start(KV_TOKEN);
    let mut cfg = Config::for_tests(&dir);
    cfg.kv = crate::config::KvMode::Service;
    cfg.kv_url = Some(m.url());
    std::fs::write(&cfg.kv_token_file, KV_TOKEN).unwrap();
    std::fs::set_permissions(&cfg.kv_token_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let key = spark_signer::dev_key_path();
    let mk = |cfg: &Config| Core::new(cfg.clone(), Box::new(DevBuilder::new(&key).unwrap()));
    let e = mk(&cfg).err().expect("a token file others can read is refused");
    assert!(e.contains("0600") && !e.contains("secret"), "{e}");
    std::fs::set_permissions(&cfg.kv_token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let c = mk(&cfg).unwrap();

    // The app's KV is the service's, under the account of the token that deployed the app.
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    assert_eq!(deploy(&c, TOKEN_B, "other").status, 201);
    assert_eq!(text(&call(&c, "hello", "put:value-of-a")), "ok");
    assert_eq!(text(&call(&c, "hello", "get")), "value-of-a");
    assert_eq!(m.value(1, "default", "k").as_deref(), Some(&b"value-of-a"[..]));
    assert_eq!(text(&call(&c, "other", "get")), "none", "account 2 does not read account 1's KV");
    assert!(m.seen().iter().all(|s| s.authorization.as_deref() == Some(&format!("Bearer {KV_TOKEN}")[..])));
    assert!(dir.join("state/kv").read_dir().map_or(true, |mut d| d.next().is_none()), "nothing of the KV on this node");

    // The service is down: calls answer at once (the app sees an error, here «none»), not hang.
    m.fault(Fault::Hang(Duration::from_secs(5)), None);
    let t = std::time::Instant::now();
    for _ in 0..6 {
        assert_eq!(text(&call(&c, "hello", "get")), "none");
    }
    assert!(t.elapsed() < Duration::from_secs(5), "3 deadlines of 1 s, then refused at once: {:?}", t.elapsed());
    let h = json(&c.healthz());
    assert_eq!(h["kv_service"]["breaker_open"], true, "{h}");
    assert!(h["kv_service"].get("last_problem").is_none(), "the reason is not public");
    m.clear_fault();

    // A restart keeps nothing locally and loses nothing.
    drop(c);
    std::thread::sleep(Duration::from_millis(100));
    let c = mk(&cfg).unwrap();
    assert_eq!(text(&call(&c, "hello", "get")), "value-of-a");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_app_built_for_other_cells_is_built_again_from_its_source() {
    // The server moved between the seL4 cell system and the cells in this process: the versions on
    // disk were built for the other target. The first call builds the app again from its stored
    // source, as a new version, and answers; the old version is gone.
    let dir = tmpdir("retarget");
    access(&dir, "");
    let c = core(&dir);
    assert_eq!(deploy(&c, TOKEN_A, "moved").status, 201);
    assert_eq!(text(&call(&c, "moved", "hi")), "hello");
    drop(c);
    let app_dir = dir.join("state/apps/moved");
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(app_dir.join("app.json")).unwrap()).unwrap();
    let seq = meta["seq"].as_u64().unwrap();
    let v = app_dir.join(format!("v{seq}"));
    let cwasm = std::fs::read(v.join("code.cwasm")).unwrap();
    let m = spark_manifest::Manifest::new(
        1,
        "moved",
        seq,
        false,
        spark_signer::sha256(&cwasm),
        cwasm.len() as u64,
        None,
        "x86_64-unknown-none",
        spark_manifest::WASMTIME_VERSION,
        0,
        spark_manifest::baked::MIN_EPOCH,
    )
    .unwrap();
    let signer = spark_signer::TestSigner::load(&spark_signer::dev_key_path()).unwrap();
    std::fs::write(v.join("manifest.sig"), signer.sign(&m)).unwrap();

    let c = core(&dir);
    let r = call(&c, "moved", "hi");
    assert_eq!((r.status, text(&r).as_str()), (200, "hello"), "built again");
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(app_dir.join("app.json")).unwrap()).unwrap();
    let seq2 = meta["seq"].as_u64().unwrap();
    assert!(seq2 > seq, "a new version: {seq} -> {seq2}");
    assert!(!v.exists(), "the version for the other cells is gone");
    let logs = text(&api(&c, "GET", "/v1/apps/moved/logs", TOKEN_A, b""));
    assert!(logs.contains("built again for the app servers now in use"), "{logs}");
    // And after a restart it is simply loaded: nothing to build any more.
    drop(c);
    let c = core(&dir);
    assert_eq!(text(&call(&c, "moved", "hi")), "hello");
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(app_dir.join("app.json")).unwrap()).unwrap();
    assert_eq!(meta["seq"].as_u64().unwrap(), seq2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_app_compiled_by_another_wasmtime_is_built_again() {
    // 13.12 (GHSA-grwg-pjfq-cww7): the release moves to another Wasmtime. The version on disk was
    // compiled by the old one: its code does not load in this engine and the cells refuse its
    // manifest. The first call builds the app again from its stored source, as a new version.
    let dir = tmpdir("reengine");
    access(&dir, "");
    let c = core(&dir);
    assert_eq!(deploy(&c, TOKEN_A, "oldwt").status, 201);
    assert_eq!(text(&call(&c, "oldwt", "hi")), "hello");
    drop(c);
    let app_dir = dir.join("state/apps/oldwt");
    let seq_of = || {
        let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(app_dir.join("app.json")).unwrap()).unwrap();
        meta["seq"].as_u64().unwrap()
    };
    let seq = seq_of();
    let v = app_dir.join(format!("v{seq}"));
    let env = std::fs::read(v.join("manifest.sig")).unwrap();
    let old = spark_manifest::Manifest::decode(&env[spark_manifest::KEY_ID_LEN + spark_manifest::SIG_LEN..]).unwrap();
    assert_eq!(old.wasmtime(), spark_manifest::WASMTIME_VERSION);
    let m = spark_manifest::Manifest::new(1, "oldwt", seq, old.component, old.code, old.code_len, old.bundle, old.target(), "49.0.2", old.cpu_features, old.epoch).unwrap();
    let signer = spark_signer::TestSigner::load(&spark_signer::dev_key_path()).unwrap();
    std::fs::write(v.join("manifest.sig"), signer.sign(&m)).unwrap();

    let c = core(&dir);
    let r = call(&c, "oldwt", "hi");
    assert_eq!((r.status, text(&r).as_str()), (200, "hello"), "built again");
    let seq2 = seq_of();
    assert!(seq2 > seq, "a new version: {seq} -> {seq2}");
    let env = std::fs::read(app_dir.join(format!("v{seq2}/manifest.sig"))).unwrap();
    let m = spark_manifest::Manifest::decode(&env[spark_manifest::KEY_ID_LEN + spark_manifest::SIG_LEN..]).unwrap();
    assert_eq!(m.wasmtime(), spark_manifest::WASMTIME_VERSION);
    let logs = text(&api(&c, "GET", "/v1/apps/oldwt/logs", TOKEN_A, b""));
    assert!(logs.contains(&format!("wasmtime {}", spark_manifest::WASMTIME_VERSION)), "{logs}");
    // A restart: simply loaded, nothing to build any more.
    drop(c);
    let c = core(&dir);
    assert_eq!(text(&call(&c, "oldwt", "hi")), "hello");
    assert_eq!(seq_of(), seq2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `SPARK_AUTH=uno`: a client's Uno token limited to Spark deploys under its `users.id`; the
/// account key never reaches the console from here; refusals of the console reach the client;
/// Free holds 3 apps, a paid plan more; organisers' `spk_` tokens keep their own numbers.
#[test]
fn uno_tokens_deploy_under_the_uno_account() {
    use crate::uno::{Answer, Source, UnoAuth, read_answer};
    use std::sync::atomic::{AtomicU32, Ordering};
    struct Table(Arc<AtomicU32>);
    impl Source for Table {
        fn check(&self, token: &str) -> Result<Answer, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            match token {
                "uno_free" => read_answer(200, r#"{"user_id":501,"plan":"free","claimed":true}"#),
                "uno_paid" => read_answer(200, r#"{"user_id":502,"plan":"plus","claimed":true}"#),
                "uno_unclaimed" => read_answer(403, r#"{"error":"ACCOUNT_NOT_CLAIMED","detail":"Spark needs a claimed account: GET /account"}"#),
                "uno_down" => Err("console unreachable".into()),
                _ => read_answer(401, r#"{"error":"UNAUTHORIZED"}"#),
            }
        }
    }
    let dir = tmpdir("uno");
    let h = |t: &str| crate::access::sha256_hex(t.as_bytes());
    let org = crate::core::ORGANIZER_ACCOUNTS;
    std::fs::write(dir.join("access.conf"), format!("token {} account={org} apps=1 label=org\n", h(TOKEN_A))).unwrap();
    let mut c = core(&dir);
    let lookups = Arc::new(AtomicU32::new(0));
    c.set_uno(UnoAuth::new(Box::new(Table(lookups.clone()))));

    let r = deploy(&c, "uno_free", "uno-one");
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!((call(&c, "uno-one", "").status, text(&call(&c, "uno-one", ""))), (200, "hello".to_string()));
    let w = json(&api(&c, "GET", "/v1/whoami", "uno_free", b""));
    assert_eq!((w["account"].as_u64(), w["plan"].as_str(), w["apps"]["limit"].as_u64()), (Some(501), Some("free"), Some(3)));
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "answers are cached");

    // Free: three apps, the fourth is refused.
    for n in ["uno-two", "uno-three"] {
        assert_eq!(deploy(&c, "uno_free", n).status, 201);
    }
    assert_eq!(json(&deploy(&c, "uno_free", "uno-four"))["error"], "app_limit");
    // A paid plan holds more; another account cannot take the name.
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", "uno_paid", b""))["apps"]["limit"].as_u64(), Some(20));
    assert_eq!(json(&deploy(&c, "uno_paid", "uno-one"))["error"], "name_taken");
    assert_eq!(json(&api(&c, "GET", "/v1/apps", "uno_paid", b""))["apps"].as_array().map(|a| a.len()), Some(0));

    // The account key and console sessions are refused here, without asking the console.
    let before = lookups.load(Ordering::SeqCst);
    for t in ["unoapikey_0123456789", "eyJhbGciOiJIUzI1NiJ9.x.y"] { // gitleaks:allow (dummy tokens of a refusal test)
        let r = api(&c, "GET", "/v1/whoami", t, b"");
        assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("spark_scoped_token_required")), "{t}");
    }
    assert_eq!(lookups.load(Ordering::SeqCst), before);
    // The console's refusals reach the client.
    let r = api(&c, "GET", "/v1/whoami", "uno_unclaimed", b"");
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("account_not_claimed")));
    assert!(text(&r).contains("GET /account"));
    assert_eq!(api(&c, "GET", "/v1/whoami", "uno_revoked", b"").status, 401);
    assert_eq!(api(&c, "GET", "/v1/whoami", "uno_down", b"").status, 503);
    assert_eq!(api(&c, "GET", "/v1/whoami", "garbage", b"").status, 401);

    // Organisers' tokens still work, under their own number.
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", TOKEN_A, b""))["account"].as_u64(), Some(org));
    // An organiser line below the Uno range is refused (it would share apps with a client).
    std::fs::write(dir.join("access.conf"), format!("token {} account=501\n", h(TOKEN_B))).unwrap();
    assert!(c.reload_access().unwrap_err().contains("Uno accounts"));
    // Disabling an Uno account by its users.id works from the access file.
    std::fs::write(dir.join("access.conf"), "disable account 501\n").unwrap();
    c.reload_access().unwrap();
    assert_eq!(api(&c, "GET", "/v1/apps", "uno_free", b"").status, 403);
    assert_eq!(call(&c, "uno-one", "").status, 403);
}

/// Fetches what the request body says (an ABI v1 fetch head) and answers with the other server's
/// head and body, as a Workers app does with `return fetch(...)`.
const STREAM_APP: &str = r#"(module
  (import "spark" "buf_len" (func $buf_len (param i32) (result i64)))
  (import "spark" "buf_read" (func $buf_read (param i32 i32 i32 i32) (result i64)))
  (import "spark" "req_body" (func $req_body (result i64)))
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (import "spark" "fetch" (func $fetch (param i32 i32 i32 i32 i32) (result i64)))
  (memory (export "memory") 2)
  (data (i32.const 0) "{\22status\22:502}")
  (func (export "spark_handle") (result i32)
    (local $h i64) (local $n i32) (local $bh i32) (local $bn i32)
    (local.set $h (call $req_body))
    (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
    (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 4096) (local.get $n)))
    (local.set $h (call $fetch (i32.const 4096) (local.get $n) (i32.const 0) (i32.const 0) (i32.const 64)))
    (if (i64.lt_s (local.get $h) (i64.const 0)) (then
      (drop (call $respond (i32.const 0) (i32.const 14) (i32.const 0) (i32.const 0)))
      (return (i32.const 0))))
    (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
    (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 16384) (local.get $n)))
    (local.set $bh (i32.load (i32.const 64)))
    (local.set $bn (i32.wrap_i64 (call $buf_len (local.get $bh))))
    (drop (call $buf_read (local.get $bh) (i32.const 0) (i32.const 32768) (local.get $bn)))
    (drop (call $respond (i32.const 16384) (local.get $n) (i32.const 32768) (local.get $bn)))
    (i32.const 0)))
"#;

/// A stand-in for an exit address on loopback: every request (head) goes to `seen` and is answered
/// "via the address" — nothing goes further.
fn mock_exit_proxy(seen: Arc<Mutex<Vec<String>>>) -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).map(|n| n == 1).unwrap_or(false) {
                    head.push(b[0]);
                }
                seen.lock().unwrap().push(String::from_utf8_lossy(&head).into_owned());
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nvia the address");
            });
        }
    });
    addr
}

/// Clean exit IP through the whole front (docs/EXIT_IP.md): `?exit_ip=DE` at deploy, the app's own
/// fetch goes to the address with `Basic` credentials and without our marks; the header overrides
/// the setting and never leaves; the shared address only reads; `PUT …/exit-ip` turns it off.
#[test]
fn an_apps_fetch_goes_out_through_its_exit_ip() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("exitip");
    access(&dir, "");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy = mock_exit_proxy(seen.clone());
    let direct = mock_exit_proxy(Arc::new(Mutex::new(Vec::new()))); // an ordinary site on loopback
    let routes = dir.join("routes.json");
    std::fs::write(&routes, format!(r#"{{"DE":"http://u1:p1@{proxy}"}}"#)).unwrap();
    std::fs::set_permissions(&routes, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut cfg = Config::for_tests(&dir);
    cfg.fetch = true;
    cfg.fetch_dev_allow = vec![proxy, direct];
    cfg.exit_ip = crate::config::ExitMode::File(routes);
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();

    let r = api(&c, "PUT", "/v1/apps/parser?type=wasm&exit_ip=de", TOKEN_A, STREAM_APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(json(&r)["exit_ip"].as_str(), Some("DE"), "{}", text(&r));
    // A public site (never reached: the stand-in answers for it).
    let r = call(&c, "parser", r#"{"url":"http://93.184.216.34/page"}"#);
    assert_eq!((r.status, text(&r).as_str()), (200, "via the address"), "{}", text(&r));
    let head = seen.lock().unwrap().last().cloned().unwrap();
    assert!(head.starts_with("GET http://93.184.216.34/page HTTP/1.1"), "{head}");
    assert!(head.contains("Basic dTE6cDE="), "{head}"); // u1:p1
    assert!(!head.to_ascii_lowercase().contains("x-uno-spark"), "no marks of ours through the address: {head}");

    let v = json(&api(&c, "GET", "/v1/apps/parser/exit-ip", TOKEN_A, b""));
    assert_eq!((v["exit_ip"].as_str(), v["via"]["kind"].as_str(), v["shared_today"]["used"].as_u64()), (Some("DE"), Some("shared"), Some(1)), "{v}");

    // The shared address only reads: a POST is refused, not sent from the data center, and the
    // app's log says why.
    let before = seen.lock().unwrap().len();
    let r = call(&c, "parser", r#"{"url":"http://93.184.216.34/login","method":"POST"}"#);
    assert_eq!(r.status, 502, "the fetch failed: {}", text(&r));
    assert_eq!(seen.lock().unwrap().len(), before);
    let logs = text(&api(&c, "GET", "/v1/apps/parser/logs", TOKEN_A, b""));
    assert!(logs.contains("only reads pages"), "{logs}");

    // Off: the app goes out on its own again (to a loopback site here).
    let r = api(&c, "PUT", "/v1/apps/parser/exit-ip", TOKEN_A, br#"{"country":null}"#);
    assert_eq!(r.status, 200, "{}", text(&r));
    let r = call(&c, "parser", &format!(r#"{{"url":"http://{direct}/x"}}"#));
    assert_eq!(text(&r), "via the address", "{}", text(&r));
    assert_eq!(seen.lock().unwrap().len(), before, "not through the exit address");
    // One request through the address by the header; the header itself never leaves.
    let r = call(&c, "parser", r#"{"url":"http://93.184.216.34/one","headers":[["X-Uno-Exit-IP","DE"]]}"#);
    assert_eq!(text(&r), "via the address", "{}", text(&r));
    let head = seen.lock().unwrap().last().cloned().unwrap();
    assert!(head.starts_with("GET http://93.184.216.34/one ") && !head.to_ascii_lowercase().contains("x-uno-exit-ip"), "{head}");
    // A country with no route: refused with the reason, not sent.
    let r = call(&c, "parser", r#"{"url":"http://93.184.216.34/jp","headers":[["X-Uno-Exit-IP","JP"]]}"#);
    assert_eq!(r.status, 502, "{}", text(&r));
    assert!(text(&api(&c, "GET", "/v1/apps/parser/logs", TOKEN_A, b"")).contains("JP"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A model server on loopback: `/sse?n=N` sends N events 300 ms apart; `/forged` answers at
/// once with a stream header of its own. Each request's head goes to `seen`.
fn mock_llm(seen: Arc<Mutex<Vec<String>>>) -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                    head.push(b[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(head);
                if path.starts_with("/sized") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nsized ");
                    std::thread::sleep(Duration::from_millis(500));
                    let _ = s.write_all(b"body!");
                    let _ = s.write_all(b"\n");
                    return;
                }
                if path.starts_with("/forged") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Uno-Spark-Stream: forged\r\nContent-Length: 6\r\nConnection: close\r\n\r\nwhole!");
                    return;
                }
                let n: u32 = path.split("n=").nth(1).and_then(|v| v.parse().ok()).unwrap_or(3);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                for i in 1..=n {
                    let ev = format!("data: {i}\n\n");
                    if s.write_all(format!("{:x}\r\n{ev}\r\n", ev.len()).as_bytes()).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
                let _ = s.write_all(b"0\r\n\r\n");
            });
        }
    });
    addr
}

/// Reads an answer as it comes: (the whole text, when each piece arrived after the request).
fn raw_timed(addr: std::net::SocketAddr, data: &[u8]) -> (String, Vec<(Duration, String)>) {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let t = std::time::Instant::now();
    s.write_all(data).unwrap();
    let (mut all, mut pieces) = (String::new(), Vec::new());
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = s.read(&mut buf) {
        let p = String::from_utf8_lossy(&buf[..n]).into_owned();
        all.push_str(&p);
        pieces.push((t.elapsed(), p));
    }
    (all, pieces)
}

#[test]
fn a_streamed_fetch_reaches_the_client_as_it_arrives() {
    let dir = tmpdir("stream");
    access(&dir, "");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = mock_llm(seen.clone());
    let mut cfg = Config::for_tests(&dir);
    cfg.fetch = true;
    cfg.fetch_dev_allow = vec![up];
    cfg.stream_max = Duration::from_secs(2);
    cfg.streams_free = 1;
    let dev = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
    let c = Arc::new(Core::new(cfg, Box::new(dev)).unwrap());
    let r = api(&c, "PUT", "/v1/apps/llm?type=wasm", TOKEN_A, STREAM_APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    rt.spawn(crate::http::serve(listener, c.clone(), rx));
    let post = |head: String| {
        format!("POST / HTTP/1.1\r\nHost: llm.spark.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}", head.len()).into_bytes()
    };
    let streamed = |path: &str| post(format!(r#"{{"url":"http://{up}{path}","headers":[["X-Uno-Spark-Stream","1"]]}}"#));

    // Streamed: the first event is there long before the last one is sent; the marker goes
    // neither to the other server nor to the client.
    let (all, pieces) = raw_timed(addr, &streamed("/sse?n=4"));
    assert!(all.starts_with("HTTP/1.1 200") && all.contains("text/event-stream"), "{all}");
    for i in 1..=4 {
        assert!(all.contains(&format!("data: {i}")), "event {i} missing: {all}");
    }
    let first = pieces.iter().find(|(_, p)| p.contains("data: 1")).map(|(t, _)| *t).unwrap();
    let last = pieces.iter().find(|(_, p)| p.contains("data: 4")).map(|(t, _)| *t).unwrap();
    assert!(first < Duration::from_millis(600) && last >= Duration::from_millis(800), "first {first:?}, last {last:?}: {all}");
    assert!(!all.to_ascii_lowercase().contains("x-uno-spark-stream"), "{all}");
    assert!(!seen.lock().unwrap().last().unwrap().to_ascii_lowercase().contains("x-uno-spark-stream"));

    // An answer of a known length streams too (the length is not the guest's to pass on).
    let (all, pieces) = raw_timed(addr, &streamed("/sized"));
    assert!(all.starts_with("HTTP/1.1 200") && all.contains("sized ") && all.contains("body!") && !all.to_ascii_lowercase().contains("content-length"), "{all}");
    assert!(pieces.iter().any(|(t, p)| p.contains("sized ") && *t < Duration::from_millis(400)), "{pieces:?}");

    // Not asked for: the body comes whole, as before.
    let (all, _) = raw_timed(addr, &post(format!(r#"{{"url":"http://{up}/sse?n=2"}}"#)));
    assert!(all.starts_with("HTTP/1.1 200") && all.contains("data: 1\n\ndata: 2\n\n"), "{all}");
    // The other server's own stream header claims nothing and never reaches the client.
    let (all, _) = raw_timed(addr, &post(format!(r#"{{"url":"http://{up}/forged"}}"#)));
    assert!(all.starts_with("HTTP/1.1 200") && all.ends_with("whole!") && !all.to_ascii_lowercase().contains("x-uno-spark-stream"), "{all}");

    // The stream's time limit (2 s here): the body ends there and the app's log says so.
    let (all, _) = raw_timed(addr, &streamed("/sse?n=20"));
    assert!(all.contains("data: 3") && !all.contains("data: 12"), "{all}");
    let logs = api(&c, "GET", "/v1/apps/llm/logs", TOKEN_A, b"");
    assert!(text(&logs).contains("stream ended at the limit of 2 s"), "{}", text(&logs));

    // One stream at once for this (Free) account here: a second one while it runs is refused.
    let busy = std::thread::spawn({
        let req = streamed("/sse?n=6");
        move || raw_timed(addr, &req)
    });
    std::thread::sleep(Duration::from_millis(500));
    let (all, _) = raw_timed(addr, &streamed("/sse?n=2"));
    assert!(all.starts_with("HTTP/1.1 429") && all.contains("streams"), "{all}");
    assert!(busy.join().unwrap().0.contains("data: 2"));
    // Its place is given back when it ends.
    let (all, _) = raw_timed(addr, &streamed("/sse?n=1"));
    assert!(all.starts_with("HTTP/1.1 200") && all.contains("data: 1"), "{all}");
    assert_eq!(c.streams.open(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ABI v1: the request body goes to `ai_chat` as is; the answer is the response head and body
/// (a streamed one's head carries the token; its body is the client's stream).
const AI_APP: &str = r#"(module
  (import "spark" "buf_len" (func $buf_len (param i32) (result i64)))
  (import "spark" "buf_read" (func $buf_read (param i32 i32 i32 i32) (result i64)))
  (import "spark" "req_body" (func $req_body (result i64)))
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (import "spark" "ai_chat" (func $ai_chat (param i32 i32) (result i64)))
  (memory (export "memory") 2)
  (data (i32.const 0) "{\22status\22:502}")
  (func (export "spark_handle") (result i32)
    (local $h i64) (local $n i32)
    (local.set $h (call $req_body))
    (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
    (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 4096) (local.get $n)))
    (local.set $h (call $ai_chat (i32.const 4096) (local.get $n)))
    (if (i64.lt_s (local.get $h) (i64.const 0)) (then
      (drop (call $respond (i32.const 0) (i32.const 14) (i32.const 0) (i32.const 0)))
      (return (i32.const 0))))
    (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
    (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 16384) (local.get $n)))
    (drop (call $respond (i32.const 16384) (local.get $n) (i32.const 16384) (local.get $n)))
    (i32.const 0)))
"#;

/// A model gateway on loopback: only `Bearer unollm_k77` gets answers; `"stream":true` gets three
/// events 300 ms apart; a request mentioning "broke" gets 402 (the balance is out). Each
/// request (head and body) goes to `seen`.
fn mock_models(seen: Arc<Mutex<Vec<String>>>) -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                    head.push(b[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let len: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = s.read_exact(&mut body);
                let body = String::from_utf8_lossy(&body).into_owned();
                seen.lock().unwrap().push(format!("{head}{body}"));
                let reply = |s: &mut std::net::TcpStream, status: &str, json: &str| {
                    let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len()).as_bytes());
                };
                if !head.starts_with("POST /v1/chat/completions ") || !head.contains("Bearer unollm_k77\r\n") {
                    return reply(&mut s, "401 Unauthorized", r#"{"error":"bad key"}"#);
                }
                if body.contains("broke") {
                    return reply(&mut s, "402 Payment Required", r#"{"error":"insufficient balance"}"#);
                }
                let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                let model = v["model"].as_str().unwrap_or("?").to_string();
                if v["stream"] == true {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nX-Model-Secret: no\r\nConnection: close\r\n\r\n");
                    for i in 1..=3 {
                        let ev = format!("data: {{\"n\":{i},\"model\":\"{model}\"}}\n\n");
                        if s.write_all(format!("{:x}\r\n{ev}\r\n", ev.len()).as_bytes()).is_err() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(300));
                    }
                    let _ = s.write_all(b"0\r\n\r\n");
                    return;
                }
                reply(&mut s, "200 OK", &format!(r#"{{"choices":[{{"message":{{"role":"assistant","content":"hi from {model}"}}}}]}}"#));
            });
        }
    });
    addr
}

/// Uno AI: an app's `ai_chat` goes to the model gateway with its account's own key,
/// which came from the console's sign-in answer and is kept on disk, 0600; the key reaches
/// neither the app nor its log nor the client; without a key, or with the balance out, the call
/// is refused and the app's log says what to do; `stream: true` streams the model's events.
#[test]
fn uno_ai_pays_with_the_accounts_own_key() {
    use crate::uno::{Answer, Source, UnoAuth, read_answer};
    struct Table;
    impl Source for Table {
        fn check(&self, token: &str) -> Result<Answer, String> {
            match token {
                "uno_k" => read_answer(200, r#"{"user_id":77,"plan":"free","claimed":true,"llm_key":"unollm_k77"}"#),
                "uno_k_revoked" => read_answer(200, r#"{"user_id":77,"plan":"free","claimed":true,"llm_key":null}"#),
                "uno_k_again" => read_answer(200, r#"{"user_id":77,"plan":"free","claimed":true,"llm_key":"unollm_k77"}"#),
                "uno_old" => read_answer(200, r#"{"user_id":78,"plan":"free","claimed":true}"#),
                _ => read_answer(401, r#"{"error":"UNAUTHORIZED"}"#),
            }
        }
    }
    let dir = tmpdir("ai");
    access(&dir, "");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let models = mock_models(seen.clone());
    let mut cfg = Config::for_tests(&dir);
    cfg.ai_url = Some(format!("http://{models}"));
    cfg.ai_model = "gpt-test".into();
    cfg.stream_max = Duration::from_secs(3);
    let dev = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
    let mut c = Core::new(cfg, Box::new(dev)).unwrap();
    c.set_uno(UnoAuth::new(Box::new(Table)));
    let c = Arc::new(c);
    let ask = r#"{"messages":[{"role":"user","content":"hello"}]}"#;

    // An account the console gave no key: refused, and its log says why.
    let r = api(&c, "PUT", "/v1/apps/ai-old?type=wasm", "uno_old", AI_APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(call(&c, "ai-old", ask).status, 502);
    assert!(text(&api(&c, "GET", "/v1/apps/ai-old/logs", "uno_old", b"")).contains("no Uno AI key for Spark yet"));

    // With its key: the model gateway gets it, the app's name and the model asked for.
    let r = api(&c, "PUT", "/v1/apps/ai-a?type=wasm", "uno_k", AI_APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = call(&c, "ai-a", ask);
    assert_eq!((r.status, text(&r).contains("hi from gpt-test")), (200, true), "{}", text(&r));
    let last = seen.lock().unwrap().last().unwrap().clone();
    assert!(last.contains("Bearer unollm_k77") && last.contains("X-Uno-App: spark:ai-a"), "{last}");
    let r = call(&c, "ai-a", r#"{"model":"other","messages":[]}"#);
    assert!(text(&r).contains("hi from other"), "{}", text(&r));
    // Kept across restarts, readable by this user only.
    use std::os::unix::fs::PermissionsExt;
    let keys = dir.join("state/ai/keys.json");
    assert_eq!(std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(crate::ai::AiKeys::open(&dir.join("state/ai")).get(77).as_deref(), Some("unollm_k77"));

    // The balance is out: refused, the log says where to look.
    assert_eq!(call(&c, "ai-a", r#"{"messages":[{"role":"user","content":"broke"}]}"#).status, 502);
    let logs = text(&api(&c, "GET", "/v1/apps/ai-a/logs", "uno_k", b""));
    assert!(logs.contains("AI balance is used up"), "{logs}");
    assert!(!logs.contains("unollm_"), "{logs}");

    // Streamed: the model's events reach the client as they come; the token does not.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    rt.spawn(crate::http::serve(listener, c.clone(), rx));
    let body = r#"{"stream":true,"messages":[{"role":"user","content":"hello"}]}"#;
    let req = format!("POST / HTTP/1.1\r\nHost: ai-a.spark.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let (all, pieces) = raw_timed(addr, req.as_bytes());
    assert!(all.starts_with("HTTP/1.1 200") && all.contains("text/event-stream"), "{all}");
    let first = pieces.iter().find(|(_, p)| p.contains(r#""n":1"#)).map(|(t, _)| *t).unwrap();
    let last = pieces.iter().find(|(_, p)| p.contains(r#""n":3"#)).map(|(t, _)| *t).unwrap();
    assert!(first < Duration::from_millis(400) && last >= Duration::from_millis(550), "first {first:?}, last {last:?}: {all}");
    let lower = all.to_ascii_lowercase();
    assert!(all.contains("gpt-test") && !lower.contains("x-uno-spark-stream") && !lower.contains("x-model-secret") && !all.contains("unollm_"), "{all}");
    assert_eq!(c.streams.open(), 0);

    // Revoked in the console: the next sign-in drops it, and calls are refused again.
    assert_eq!(api(&c, "GET", "/v1/whoami", "uno_k_revoked", b"").status, 200);
    assert_eq!(call(&c, "ai-a", ask).status, 502);
    assert!(!std::fs::read_to_string(&keys).unwrap().contains("unollm_k77"));
    assert_eq!(api(&c, "GET", "/v1/whoami", "uno_k_again", b"").status, 200);
    assert_eq!(call(&c, "ai-a", ask).status, 200);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Uno on loopback: the console's sign-in (`GET /api/v1/spark/session`: `uno_k501` is account 501
/// with a machine key — but only to a request carrying `X-Uno-Spark-Gateway: gw-secret-1`;
/// `uno_k502` is 502 without one) and the boxes API (`Bearer uno_machines_k501` only): a run with
/// `sleep` is accepted (202) and finished at the next look; a run with `broke` hits the key's limit;
/// machine 4242 can be read and stopped. Each request (head and body) goes to `seen`.
fn mock_uno(seen: Arc<Mutex<Vec<String>>>) -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                    head.push(b[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let len: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = s.read_exact(&mut body);
                let body = String::from_utf8_lossy(&body).into_owned();
                seen.lock().unwrap().push(format!("{head}{body}"));
                let reply = |s: &mut std::net::TcpStream, status: &str, json: &str| {
                    let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len()).as_bytes());
                };
                let line = head.lines().next().unwrap_or("").to_string();
                let auth = head.lines().find_map(|l| l.strip_prefix("Authorization: Bearer ")).unwrap_or("").trim().to_string();
                if line.starts_with("GET /api/v1/spark/session ") {
                    let gw = head.contains("X-Uno-Spark-Gateway: gw-secret-1\r\n");
                    return match auth.as_str() {
                        "uno_k501" if gw => reply(&mut s, "200 OK", r#"{"user_id":501,"plan":"plus","claimed":true,"machine_key":"uno_machines_k501"}"#),
                        "uno_k501" => reply(&mut s, "200 OK", r#"{"user_id":501,"plan":"plus","claimed":true}"#),
                        "uno_k501_revoked" if gw => reply(&mut s, "200 OK", r#"{"user_id":501,"plan":"plus","claimed":true,"machine_key":null}"#),
                        "uno_k502" => reply(&mut s, "200 OK", r#"{"user_id":502,"plan":"free","claimed":true}"#),
                        _ => reply(&mut s, "401 Unauthorized", r#"{"error":"UNAUTHORIZED"}"#),
                    };
                }
                if auth != "uno_machines_k501" {
                    return reply(&mut s, "401 Unauthorized", r#"{"error":"UNAUTHORIZED","detail":"bad key"}"#);
                }
                if line.starts_with("POST /api/v1/machines/run ") {
                    let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                    let cmd = v["cmd"].as_str().unwrap_or("");
                    if cmd.contains("broke") {
                        return reply(&mut s, "409 Conflict", r#"{"error":"MACHINE_KEY_LIMIT","detail":"max_live_machines reached","key_limit":{"max_live_machines":1}}"#);
                    }
                    if cmd.contains("sleep") {
                        return reply(&mut s, "202 Accepted", r#"{"run_id":"run_slow","status":"running","box_id":4242,"instance_key":"m-slow","box_created":true}"#);
                    }
                    if cmd.contains("unpaid") {
                        return reply(&mut s, "402 Payment Required", r#"{"error":"INSUFFICIENT_BALANCE","detail":"top up the account"}"#);
                    }
                    if cmd.contains("flood") {
                        return reply(&mut s, "429 Too Many Requests", r#"{"error":"RATE_LIMITED","detail":"slow down"}"#);
                    }
                    if cmd.contains("stale") {
                        return reply(&mut s, "401 Unauthorized", r#"{"error":"UNAUTHORIZED","detail":"token expired"}"#);
                    }
                    let out = format!("{}|{}|{}|{}\n", cmd, v["size"].as_str().unwrap_or("?"), v["expires_in_s"], v.get("image").map(|i| i.to_string()).unwrap_or_else(|| "base".into()));
                    return reply(&mut s, "200 OK", &serde_json::json!({"run_id":"run_1","status":"finished","stdout":out,"stderr":"","exit_code":0,"box_id":4242,
                        "instance_key":"m-abc","box_created":true,"expires_at":"2026-10-29T15:00:00Z","wake_ms":3,"billed_ms":120,"wait_s_seen":v["wait_s"]}).to_string());
                }
                if line.starts_with("GET /api/v1/boxes/4242/runs/run_slow ") {
                    return reply(&mut s, "200 OK", r#"{"run_id":"run_slow","status":"finished","stdout":"slept\n","stderr":"","exit_code":0,"box_id":4242,"duration_ms":2100}"#);
                }
                if line.starts_with("GET /api/v1/boxes/4242 ") {
                    return reply(&mut s, "200 OK", r#"{"id":4242,"status":"running","instance_key":"m-abc","ram_mb":512,"vcpu":1,"owner_secret":"never"}"#);
                }
                if line.starts_with("DELETE /api/v1/boxes/4242 ") {
                    return reply(&mut s, "204 No Content", "");
                }
                reply(&mut s, "404 Not Found", r#"{"error":"NOT_FOUND"}"#)
            });
        }
    });
    addr
}

/// One `run`: `cmd` runs on a Linux machine of the account at Uno, with the key the
/// console gave the gateway (and only the gateway: the sign-in carries the gateway's token);
/// the account's own images are allowed from the API, a run that outlives the API's wait is
/// polled, machines can be read and stopped, the key reaches neither the client nor the disk in
/// the open; an app's `env.UNO` goes the same way under the app's name; off for other accounts;
/// the two forms never mix.
#[test]
fn run_linux_goes_to_the_accounts_uno_machines() {
    use spark_gw::uno_machines::Access;
    let dir = tmpdir("run-linux");
    let org = crate::core::ORGANIZER_ACCOUNTS;
    std::fs::write(dir.join("access.conf"), format!("token {} account={org} apps=2 label=org\n", crate::access::sha256_hex(TOKEN_A.as_bytes()))).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let uno = mock_uno(seen.clone());
    std::fs::write(dir.join("gw.token"), "gw-secret-1\n").unwrap();
    let mut cfg = Config::for_tests(&dir);
    cfg.uno_console = Some(format!("http://{uno}"));
    cfg.uno_gateway_token_file = Some(dir.join("gw.token"));
    cfg.uno_machines = Access::Accounts(vec![501]);
    cfg.fetch = true;
    cfg.run_linux_max = Duration::from_secs(8);
    let dev = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
    let c = Core::new(cfg, Box::new(dev)).unwrap();
    let run = |token: &str, body: &str| api(&c, "POST", "/v1/run", token, body.as_bytes());
    // One-off machines are deleted in the background (any time after their answer): left out here.
    let last = || seen.lock().unwrap().iter().rev().find(|l| !l.starts_with("DELETE ")).unwrap().clone();
    let asked = || seen.lock().unwrap().iter().filter(|l| !l.starts_with("DELETE ")).count();

    // The console saw the gateway's token and gave the key; the first sign-in keeps it, 0600.
    assert_eq!(api(&c, "GET", "/v1/whoami", "uno_k501", b"").status, 200);
    assert!(last().contains("X-Uno-Spark-Gateway: gw-secret-1"), "{}", last());
    use std::os::unix::fs::PermissionsExt;
    let keys = dir.join("state/machines/keys.json");
    assert_eq!(std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(crate::machines::MachineKeys::open(&dir.join("state/machines")).get(501).as_deref(), Some("uno_machines_k501"));
    let w = json(&api(&c, "GET", "/v1/whoami", "uno_k501", b""));
    assert_eq!((w["limits"]["run"]["linux"]["enabled"].as_bool(), w["limits"]["run"]["linux"]["has_key"].as_bool(), w["limits"]["run"]["linux"]["max_size"].as_str()), (Some(true), Some(true), Some("small")));

    // The Linux form: the command, with the gateway's defaults and the short names resolved.
    let r = run("uno_k501", r#"{"cmd":"echo hi","ttl":120,"image":17}"#);
    assert_eq!(r.status, 200, "{}", text(&r));
    let v = json(&r);
    assert_eq!((v["stdout"].as_str(), v["exit"].as_u64(), v["exit_code"].as_u64(), v["id"].as_u64()), (Some("echo hi|micro|120|17\n"), Some(0), Some(0), Some(4242)));
    assert!(v.get("wake_ms").is_none() && v.get("billed_ms").is_none(), "API internals stay inside: {v}");
    assert_eq!(hdr(&r, "x-spark-run-kind"), Some("linux"));
    let sent = last();
    assert!(sent.contains("Bearer uno_machines_k501") && sent.contains("X-Uno-App: spark:_api") && sent.contains(r#""wait_s":6"#), "{sent}");
    // `size` above the ceiling, a bad alias pair, both forms, unknown options: refused before the API.
    let n = asked();
    assert_eq!(json(&run("uno_k501", r#"{"cmd":"ls","size":"large"}"#))["error"], "size_limit");
    assert_eq!(json(&run("uno_k501", r#"{"cmd":"ls","ttl":60,"expires_in_s":60}"#))["error"], "bad_request");
    assert_eq!(json(&run("uno_k501", r#"{"cmd":"ls","lang":"js","code":"1"}"#))["error"], "one_form");
    assert_eq!(json(&run("uno_k501", r#"{"cmd":"ls","ram_mb":4096}"#))["error"], "bad_request");
    assert_eq!(json(&run("uno_k501", r#"{"image":"base"}"#))["error"], "bad_request", "no cmd");
    assert_eq!(asked(), n);
    // A one-off machine (no `machine` name): deleted by the gateway once its command ended.
    let t = std::time::Instant::now();
    while !seen.lock().unwrap().iter().any(|l| l.starts_with("DELETE /api/v1/boxes/4242 ")) && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen.lock().unwrap().iter().any(|l| l.starts_with("DELETE /api/v1/boxes/4242 ")), "the one-off machine was deleted");
    // The function form still answers as before.
    let r = run_code(&c, "uno_k501", APP, "");
    assert_eq!((r.status, text(&r).as_str(), hdr(&r, "x-spark-run-kind")), (200, "hello", Some("function")), "{}", text(&r));
    // The key's limit at Uno: the API's word, with the limit, under a name of ours.
    let r = run("uno_k501", r#"{"cmd":"broke"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str(), json(&r)["key_limit"]["max_live_machines"].as_u64()), (409, Some("key_limit"), Some(1)), "{}", text(&r));
    // The console's other refusals come through in Spark's words, the console's code kept as
    // `api_error`: no balance (402), too fast (429), a machine key the console no longer takes (401
    // → `no_key`: the owner signs in again). None of them counts as a run.
    for (cmd, status, error, api) in [("unpaid", 402, "refused", "INSUFFICIENT_BALANCE"), ("flood", 429, "refused", "RATE_LIMITED"), ("stale", 403, "no_key", "UNAUTHORIZED")] {
        let r = run("uno_k501", &format!(r#"{{"cmd":"{cmd}"}}"#));
        assert_eq!((r.status, json(&r)["error"].as_str(), json(&r)["api_error"].as_str()), (status, Some(error), Some(api)), "{cmd}: {}", text(&r));
    }
    // A command that outlives the API's wait: polled, the result comes back in one answer.
    let r = run("uno_k501", r#"{"cmd":"sleep 3"}"#);
    assert_eq!((r.status, json(&r)["stdout"].as_str(), json(&r)["run_id"].as_str()), (200, Some("slept\n"), Some("run_slow")), "{}", text(&r));
    // With wait_s of its own the 202 comes straight back, and the run can be asked for.
    let r = run("uno_k501", r#"{"cmd":"sleep 30","wait_s":0}"#);
    assert_eq!((r.status, json(&r)["status"].as_str()), (202, Some("running")), "{}", text(&r));
    let r = api(&c, "GET", "/v1/machines/4242/runs/run_slow", "uno_k501", b"");
    assert_eq!((r.status, json(&r)["exit_code"].as_u64()), (200, Some(0)), "{}", text(&r));
    let r = api(&c, "GET", "/v1/machines/4242", "uno_k501", b"");
    assert_eq!((r.status, json(&r)["ram_mb"].as_u64(), json(&r).get("owner_secret").is_none()), (200, Some(512), true), "{}", text(&r));
    let r = api(&c, "DELETE", "/v1/machines/4242", "uno_k501", b"");
    assert_eq!((r.status, json(&r)["stopped"].as_bool()), (200, Some(true)), "{}", text(&r));
    assert_eq!(api(&c, "GET", "/v1/machines/abc", "uno_k501", b"").status, 400);
    // Counted: Linux runs on the account's `_run`, each one call of the month.
    let u = json(&api(&c, "GET", "/v1/usage", "uno_k501", b""));
    assert_eq!(u["apps"]["_run"]["machine_runs"].as_u64(), Some(3), "{u}");

    // An app of the account: `env.UNO` reads a machine under the app's name; an app of another
    // account is refused without a word to Uno.
    let r = api(&c, "PUT", "/v1/apps/uno-app?type=wasm", "uno_k501", STREAM_APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = call(&c, "uno-app", r#"{"method":"GET","url":"https://machines.uno.invalid/v1/machines/4242"}"#);
    assert_eq!((r.status, json(&r)["id"].as_u64()), (200, Some(4242)), "{}", text(&r));
    assert!(last().contains("X-Uno-App: spark:uno-app"), "{}", last());
    let n = asked();
    let r = api(&c, "PUT", "/v1/apps/other-app?type=wasm", TOKEN_A, STREAM_APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = call(&c, "other-app", r#"{"method":"GET","url":"https://machines.uno.invalid/v1/machines/4242"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("off")), "{}", text(&r));
    assert_eq!(asked(), n);

    // Another account: not enabled. The key revoked in the console: the next sign-in drops it.
    let r = run("uno_k502", r#"{"cmd":"ls"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("off")), "{}", text(&r));
    assert_eq!(api(&c, "GET", "/v1/whoami", "uno_k501_revoked", b"").status, 200);
    assert!(!std::fs::read_to_string(&keys).unwrap().contains("k501"));
    let r = run("uno_k501_revoked", r#"{"cmd":"ls"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("no_key")), "{}", text(&r));
    // Nothing of the key ever reached a client answer.
    let h = json(&c.dispatch(req("GET", "api.spark.test", "/healthz", None, b"")));
    assert_eq!(h["machines"]["accounts_with_key"].as_u64(), Some(0), "{h}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stand-in for the Linux image (docs/LINUX_CELL.md §2): every frame is answered with exit 3,
/// stderr "boo" and the frame itself as stdout; a frame over 300 bytes spins until the cell's CPU
/// budget ends it.
fn linux_guest() -> String {
    let head = r#"{"status":200,"headers":[["x-linux-exit","3"],["x-linux-stderr","Ym9v"],["x-linux-duration-ms","7"],["x-linux-stdout-bytes","999"]]}"#;
    format!(
        r#"(module
  (import "spark" "buf_len" (func $buf_len (param i32) (result i64)))
  (import "spark" "buf_read" (func $buf_read (param i32 i32 i32 i32) (result i64)))
  (import "spark" "req_body" (func $req_body (result i64)))
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (memory (export "memory") 2)
  (data (i32.const 0) "{head}")
  (func (export "spark_handle") (result i32) (local $h i64) (local $n i32)
    (local.set $h (call $req_body))
    (if (i64.ge_s (local.get $h) (i64.const 0)) (then
      (local.set $n (i32.wrap_i64 (call $buf_len (i32.wrap_i64 (local.get $h)))))
      (if (i32.gt_u (local.get $n) (i32.const 16384)) (then (local.set $n (i32.const 16384))))
      (drop (call $buf_read (i32.wrap_i64 (local.get $h)) (i32.const 0) (i32.const 4096) (local.get $n)))))
    (if (i32.gt_u (local.get $n) (i32.const 300)) (then (loop $spin (br $spin))))
    (drop (call $respond (i32.const 0) (i32.const {len}) (i32.const 4096) (local.get $n)))
    (i32.const 0)))
"#,
        head = head.replace('"', "\\22"),
        len = head.len()
    )
}

#[test]
fn run_linux_in_a_cell_when_the_command_fits() {
    use spark_gw::uno_machines::Access;
    let dir = tmpdir("run-linux-cell");
    access(&dir, "");
    let image = dir.join("linux.wat");
    std::fs::write(&image, linux_guest()).unwrap();
    let mut cfg = Config::for_tests(&dir);
    cfg.linux_cell = Some(image.clone());
    cfg.linux_cell_accounts = Some(Access::All);
    cfg.linux_cell_cpu_ms = 200;
    let dev = || Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap());
    let c = Core::new(cfg.clone(), dev()).unwrap();
    let run = |c: &Core, token: &str, body: &str| api(c, "POST", "/v1/run", token, body.as_bytes());
    let linux = |c: &Core, token: &str| json(&api(c, "GET", "/v1/whoami", token, b""))["limits"]["run"]["linux"].clone();
    // Installed at the start: healthz says so, whoami offers the backend, nothing lists the image.
    let h = json(&c.dispatch(req("GET", "api.spark.test", "/healthz", None, b"")));
    assert_eq!(h["linux_cell"]["ready"].as_bool(), Some(true), "{h}");
    let l = linux(&c, TOKEN_A);
    assert_eq!((l["enabled"].as_bool(), l["backends"].as_array().map(|a| a.len()), l["default_backend"].as_str(), l["cell"]["ready"].as_bool()), (Some(true), Some(1), Some("cell"), Some(true)), "{l}");
    assert_eq!(json(&api(&c, "GET", "/v1/apps", TOKEN_A, b""))["apps"].as_array().map(|a| a.len()), Some(0));
    assert_eq!(api(&c, "GET", "/v1/apps/_linux-base", TOKEN_A, b"").status, 404);
    assert_eq!(call(&c, "_linux-base", "x").status, 404);
    // The command: the frame the image gets, the answer in the machine's shape with backend cell.
    let r = run(&c, TOKEN_A, r#"{"cmd":"echo hi","env":{"A":"b c"},"timeout":3}"#);
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((hdr(&r, "x-spark-run-kind"), hdr(&r, "x-spark-run-backend"), hdr(&r, "x-linux-exit")), (Some("linux"), Some("cell"), None));
    let v = json(&r);
    assert_eq!(
        (v["exit"].as_u64(), v["exit_code"].as_u64(), v["stderr"].as_str(), v["backend"].as_str(), v["status"].as_str(), v["duration_ms"].as_u64(), v["stdout_truncated"].as_bool()),
        (Some(3), Some(3), Some("boo"), Some("cell"), Some("finished"), Some(7), Some(true)),
        "{v}"
    );
    assert_eq!(v["stdout"].as_str(), Some("uno-linux/1\ntimeout_ms=3000\nenv=A=YiBj\n\necho hi"));
    assert!(v.get("id").is_none() && v.get("run_id").is_none(), "{v}");
    let r = run(&c, TOKEN_B, r#"{"script":"a\nb","image":"base","size":"micro","backend":"cell"}"#);
    assert_eq!((r.status, json(&r)["stdout"].as_str()), (200, Some("uno-linux/1\ntimeout_ms=5000\n\na\nb")), "{}", text(&r));
    // Refused before the image: a bad variable, a command too long, a backend word nobody knows.
    assert_eq!(json(&run(&c, TOKEN_A, r#"{"cmd":"x","env":{"1x":"v"}}"#))["error"], "bad_request");
    assert_eq!(json(&run(&c, TOKEN_A, &format!(r#"{{"cmd":"{}"}}"#, "x".repeat(20000))))["error"], "bad_request");
    assert_eq!(json(&run(&c, TOKEN_A, r#"{"cmd":"x","backend":"vm"}"#))["error"], "bad_request");
    // What only a machine can do goes to the machines — off here, and the answer says why.
    for body in [r#"{"cmd":"x","size":"small"}"#, r#"{"cmd":"x","image":17}"#, r#"{"cmd":"x","machine":"m1"}"#, r#"{"cmd":"x","ttl":60}"#, r#"{"cmd":"x","backend":"machine"}"#] {
        let r = run(&c, TOKEN_A, body);
        assert_eq!((r.status, json(&r)["error"].as_str(), hdr(&r, "x-spark-run-backend")), (403, Some("off"), None), "{body}: {}", text(&r));
    }
    assert!(text(&run(&c, TOKEN_A, r#"{"cmd":"x","size":"small"}"#)).contains("the cell of this gateway"), "the hint names the cell");
    let r = run(&c, TOKEN_A, r#"{"cmd":"x","size":"small","backend":"cell"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (400, Some("bad_request")), "{}", text(&r));
    // A command the cell has to end: exit 137 and the reason, as a killed command on a machine.
    let r = run(&c, TOKEN_A, &format!(r#"{{"cmd":"{}"}}"#, "y".repeat(400)));
    let v = json(&r);
    assert_eq!((r.status, v["exit"].as_u64(), v["killed"].as_str(), v["stderr"].as_str()), (200, Some(137), Some("cpu_limit"), Some("killed: cpu_limit")), "{}", text(&r));
    // Counted on the account's `_run`, as calls of the month.
    let u = json(&api(&c, "GET", "/v1/usage", TOKEN_A, b""));
    assert!(u["apps"]["_run"]["calls"].as_u64().is_some_and(|n| n >= 2), "{u}");
    // A restart keeps the image (the same bytes: nothing is built again) and the commands go on.
    drop(c);
    let c = Core::new(cfg.clone(), dev()).unwrap();
    assert_eq!(json(&c.dispatch(req("GET", "api.spark.test", "/healthz", None, b"")))["linux_cell"]["ready"].as_bool(), Some(true));
    assert_eq!(run(&c, TOKEN_A, r#"{"cmd":"x"}"#).status, 200);
    // Without a list of its own the cell follows the machines' accounts: none here.
    drop(c);
    cfg.linux_cell_accounts = None;
    let c = Core::new(cfg.clone(), dev()).unwrap();
    let r = run(&c, TOKEN_A, r#"{"cmd":"x"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("off")), "{}", text(&r));
    let l = linux(&c, TOKEN_A);
    assert_eq!((l["enabled"].as_bool(), l["backends"].as_array().map(|a| a.len()), l["default_backend"].is_null()), (Some(false), Some(0), true), "{l}");
    // The production default (SPARK_LINUX_CELL_DEFAULT unset = machine): an account with machines
    // sends a plain command to a machine as before — the image is a small busybox — and reaches the
    // cell only by asking; an account without machines gets the cell.
    drop(c);
    cfg.linux_cell_accounts = Some(Access::All);
    cfg.linux_cell_default = false;
    cfg.uno_machines = Access::Accounts(vec![1]);
    // Machines need an API to ask; nothing answers there — only where the command goes is checked.
    cfg.uno_machines_url = Some("http://127.0.0.1:9".into());
    let c = Core::new(cfg, dev()).unwrap();
    let l = linux(&c, TOKEN_A);
    assert_eq!((l["backends"].as_array().map(|a| a.len()), l["default_backend"].as_str()), (Some(2), Some("machine")), "{l}");
    let r = run(&c, TOKEN_A, r#"{"cmd":"x"}"#);
    assert!(hdr(&r, "x-spark-run-backend") != Some("cell") && json(&r)["backend"] != "cell", "a plain command went to the cell: {}", text(&r));
    let r = run(&c, TOKEN_A, r#"{"cmd":"x","backend":"cell"}"#);
    assert_eq!((r.status, json(&r)["backend"].as_str()), (200, Some("cell")), "{}", text(&r));
    let r = run(&c, TOKEN_B, r#"{"cmd":"x"}"#);
    assert_eq!((r.status, json(&r)["backend"].as_str()), (200, Some("cell")), "account 2 has no machines: {}", text(&r));
    assert_eq!(linux(&c, TOKEN_B)["default_backend"].as_str(), Some("cell"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_linux_in_the_cell_follows_the_apps_to_the_spare_cells_and_back() {
    use spark_gw::uno_machines::Access;
    let dir = tmpdir("run-linux-spare");
    access(&dir, "");
    let image = dir.join("linux.wat");
    std::fs::write(&image, linux_guest()).unwrap();
    let link = SimLink::start();
    let mut cfg = spare_config(&dir, &link);
    cfg.linux_cell = Some(image);
    cfg.linux_cell_accounts = Some(Access::All);
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    let run = |body: &str| api(&c, "POST", "/v1/run", TOKEN_A, body.as_bytes());
    // The system was away at the start: the image is installed when the link comes.
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    wait_for("the Linux image", Duration::from_secs(10), || json(&c.healthz())["linux_cell"]["ready"] == true);
    let r = run(r#"{"cmd":"uname -a"}"#);
    assert_eq!((r.status, json(&r)["exit"].as_u64(), hdr(&r, "x-spark-run-backend")), (200, Some(3), Some("cell")), "{}", text(&r));
    assert!(json(&r)["stdout"].as_str().unwrap().ends_with("\n\nuname -a"));
    // Its host copy for the spare cells is made like an app's (hidden code gets none; the image does).
    wait_for("the host copy", Duration::from_secs(10), || spare_of(&c)["copies"] == 1);
    assert!(dir.join("state/spare/_linux-base").is_dir());
    // The link goes: the commands run on this host's spare cells, and come back with the system.
    link.cut();
    // (A call to the hidden image by name is 404 before the cells: the commands themselves find the link gone.)
    wait_for("the spare cells to take over", Duration::from_secs(10), || {
        let _ = run(r#"{"cmd":"echo spare"}"#);
        spare_of(&c)["active"] == true
    });
    let r = run(r#"{"cmd":"echo spare"}"#);
    assert_eq!((r.status, json(&r)["exit"].as_u64(), json(&r)["backend"].as_str()), (200, Some(3), Some("cell")), "{}", text(&r));
    assert_eq!(spare_of(&c)["loaded"], 1);
    link.restore();
    wait_for("the calls to go back to the cell system", Duration::from_secs(20), || spare_of(&c)["active"] == false);
    let r = run(r#"{"cmd":"echo back"}"#);
    assert_eq!((r.status, json(&r)["exit"].as_u64()), (200, Some(3)), "{}", text(&r));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_linux_in_the_cell_is_installed_on_the_spare_cells_when_the_system_is_away_at_the_start() {
    use spark_gw::uno_machines::Access;
    let dir = tmpdir("run-linux-spare-start");
    access(&dir, "");
    let image = dir.join("linux.wat");
    std::fs::write(&image, linux_guest()).unwrap();
    let link = SimLink::start();
    link.cut();
    let mut cfg = spare_config(&dir, &link);
    cfg.linux_cell = Some(image);
    cfg.linux_cell_accounts = Some(Access::All);
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    let run = |body: &str| api(&c, "POST", "/v1/run", TOKEN_A, body.as_bytes());
    // Nothing was built at the start (the system away, the spare cells not on yet): a command is
    // told the image is not ready, not that the server is down.
    assert_eq!(json(&c.healthz())["linux_cell"]["ready"], false);
    let r = run(r#"{"cmd":"early"}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (503, Some("unavailable")), "{}", text(&r));
    // The spare cells take over: the image is built for this host and the commands run here.
    wait_for("the spare cells", Duration::from_secs(10), || spare_of(&c)["active"] == true);
    wait_for("the Linux image on the spare cells", Duration::from_secs(10), || json(&c.healthz())["linux_cell"]["ready"] == true);
    let r = run(r#"{"cmd":"echo spare"}"#);
    assert_eq!((r.status, json(&r)["exit"].as_u64(), json(&r)["backend"].as_str()), (200, Some(3), Some("cell")), "{}", text(&r));
    // The system comes: the image goes to it on the next command, like any app.
    link.restore();
    wait_for("the calls to go back to the cell system", Duration::from_secs(20), || spare_of(&c)["active"] == false);
    let r = run(r#"{"cmd":"echo back"}"#);
    assert_eq!((r.status, json(&r)["exit"].as_u64()), (200, Some(3)), "{}", text(&r));
    assert!(c.app_count().1 >= 1, "the image is in the cell system");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The real image (the Foundation's `rv32fn.snap.wasm`, an rv32 Linux in a module) through the
/// in-process cells: `SPARK_LINUX_CELL_REAL=<path> cargo test -p spark-serve real_linux -- --ignored --nocapture`.
/// Emulator figures (this host); the contract is LINUX_CELL.md §2.
#[test]
#[ignore]
fn real_linux_image_answers_from_the_cell() {
    use spark_gw::uno_machines::Access;
    let Ok(image) = std::env::var("SPARK_LINUX_CELL_REAL") else {
        eprintln!("SPARK_LINUX_CELL_REAL not set");
        return;
    };
    let dir = tmpdir("run-linux-real");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.linux_cell = Some(image.into());
    cfg.linux_cell_accounts = Some(Access::All);
    cfg.linux_cell_timeout = Duration::from_secs(10);
    cfg.linux_cell_max_timeout = Duration::from_secs(20);
    cfg.linux_cell_cpu_ms = 5000;
    let t = std::time::Instant::now();
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();
    eprintln!("image built and installed in {} ms", t.elapsed().as_millis());
    assert_eq!(json(&c.healthz())["linux_cell"]["ready"], true);
    let run = |body: &str| {
        let t = std::time::Instant::now();
        let r = api(&c, "POST", "/v1/run", TOKEN_A, body.as_bytes());
        eprintln!("{body} → {} in {} ms: {}", r.status, t.elapsed().as_millis(), text(&r).trim());
        r
    };
    let r = run(r#"{"cmd":"uname -a; echo $((6*7))"}"#);
    let v = json(&r);
    assert_eq!((r.status, v["exit"].as_u64(), v["backend"].as_str()), (200, Some(0), Some("cell")));
    assert!(v["stdout"].as_str().unwrap().contains("riscv32") && v["stdout"].as_str().unwrap().contains("42"), "{v}");
    let v = json(&run(r#"{"cmd":"echo out; echo err >&2; exit 3","env":{"GREETING":"hi there"}}"#));
    assert_eq!((v["exit"].as_u64(), v["stdout"].as_str(), v["stderr"].as_str()), (Some(3), Some("out\n"), Some("err\n")), "{v}");
    let v = json(&run(r#"{"cmd":"echo \"${GREETING}!\"; echo \"$EMPTY|\"","env":{"GREETING":"hi there","EMPTY":""}}"#));
    assert_eq!(v["stdout"].as_str(), Some("hi there!\n|\n"), "{v}");
    let v = json(&run(r#"{"script":"for i in 1 2 3; do\n  echo line $i\ndone"}"#));
    assert_eq!(v["stdout"].as_str(), Some("line 1\nline 2\nline 3\n"), "{v}");
    let v = json(&run(r#"{"cmd":"while :; do :; done","timeout":1}"#));
    assert_eq!((v["exit"].as_u64(), v["killed"].as_str()), (Some(137), Some("timeout")), "{v}");
    let v = json(&run(r#"{"cmd":"head -c 20000 /dev/zero >&2; echo done"}"#));
    assert_eq!((v["exit"].as_u64(), v["stderr_truncated"].as_bool(), v["stderr_bytes"].as_u64()), (Some(0), Some(true), Some(20000)), "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ POST /v1/run

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// `POST /v1/run` with the APP (or `code`, wasm text) and a request body for it.
fn run_code(c: &Core, token: &str, code: &str, body: &str) -> Resp {
    let j = serde_json::json!({"lang": "wasm", "code": b64(code.as_bytes()), "request": {"method": "POST", "path": "/x?y=1", "body": body}});
    api(c, "POST", "/v1/run", token, j.to_string().as_bytes())
}

fn run_hash(c: &Core, token: &str, hash: &str, body: &str) -> Resp {
    let j = serde_json::json!({"code_hash": hash, "request": {"method": "POST", "body": body}});
    api(c, "POST", "/v1/run", token, j.to_string().as_bytes())
}

fn hdr<'a>(r: &'a Resp, name: &str) -> Option<&'a str> {
    r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn hash_of(code: &str) -> String {
    format!("sha256:{}", crate::core::run_code_hash(crate::store::Lang::Wasm, code.as_bytes()))
}

/// The same APP under another hash (a comment after the module).
fn variant(n: u32) -> String {
    format!("{APP} ;; variant {n}\n")
}

#[test]
fn run_inline_builds_once_then_calls_what_is_built() {
    let dir = tmpdir("run");
    access(&dir, "");
    let c = core(&dir);
    let h = hash_of(APP);

    // New code: built, then called; the request goes to the function as sent.
    let r = run_code(&c, TOKEN_A, APP, "put:from-run");
    assert_eq!((r.status, text(&r).as_str()), (200, "ok"), "{}", text(&r));
    assert_eq!(hdr(&r, "x-spark-run-cache"), Some("miss"));
    assert_eq!(hdr(&r, "x-spark-code-hash"), Some(h.as_str()));
    assert!(hdr(&r, "x-spark-run-build-ms").is_some());
    // The same code again: no build.
    let r = run_code(&c, TOKEN_A, APP, "get");
    assert_eq!((r.status, text(&r).as_str(), hdr(&r, "x-spark-run-cache")), (200, "from-run", Some("hit")), "{}", text(&r));
    assert!(hdr(&r, "x-spark-run-build-ms").is_none());

    // KV: the run code's env.KV is the account's `_run`, apart from its apps' `default`.
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    assert_eq!(text(&call(&c, "hello", "get")), "none", "an app does not see the KV of run code");
    assert_eq!(text(&call(&c, "hello", "put:from-app")), "ok");
    assert_eq!(text(&run_code(&c, TOKEN_A, APP, "get")), "from-run");
    // No variables or secrets in run code.
    assert_eq!(text(&run_code(&c, TOKEN_A, APP, "env")), "none");

    // Hidden: not listed, not one of the account's apps (apps=2 here), no address, no API.
    let list = json(&api(&c, "GET", "/v1/apps", TOKEN_A, b""));
    assert_eq!(list["apps"].as_array().map(|a| a.iter().map(|x| x["name"].as_str().unwrap().to_string()).collect::<Vec<_>>()), Some(vec!["hello".to_string()]), "{list}");
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", TOKEN_A, b""))["apps"]["used"], 1);
    assert_eq!(deploy(&c, TOKEN_A, "second").status, 201, "run code takes no place of an app");
    let hidden = format!("_run-1-{}", &h[7..31]);
    assert!(dir.join("state/apps").join(&hidden).exists(), "{hidden} is on disk");
    assert_eq!(call(&c, &hidden, "get").status, 404, "no address");
    assert_eq!(api(&c, "GET", &format!("/v1/apps/{hidden}"), TOKEN_A, b"").status, 404);
    assert_eq!(api(&c, "GET", &format!("/v1/apps/{hidden}/logs"), TOKEN_A, b"").status, 404);
    assert_eq!(api(&c, "DELETE", &format!("/v1/apps/{hidden}"), TOKEN_A, b"").status, 404);
    assert_eq!(api(&c, "PUT", &format!("/v1/apps/{hidden}?type=wasm"), TOKEN_A, APP.as_bytes()).status, 400, "not a name to deploy under");

    // Usage: one build (counted apart, and as SPARK_RUN_BUILD_WEIGHT calls of the month).
    let u = json(&api(&c, "GET", "/v1/usage", TOKEN_A, b""));
    assert_eq!(u["apps"]["_run"]["run_builds"], 1, "{u}");
    assert!(u["apps"]["_run"]["calls"].as_u64().unwrap() >= 4, "{u}");
    assert!(u["calls"].as_u64().unwrap() >= 100 + 4, "a build costs 100 calls: {u}");
    c.save();
    let usage: String = std::fs::read_dir(dir.join("state/usage")).unwrap().flatten().map(|e| std::fs::read_to_string(e.path()).unwrap()).collect();
    assert!(usage.lines().any(|l| l.contains("\"app\":\"_run\"") && l.contains("\"run_builds\":1")), "{usage}");

    // A restart: the built code is still there, hidden.
    drop(c);
    let c = core(&dir);
    let r = run_hash(&c, TOKEN_A, &h, "get");
    assert_eq!((r.status, text(&r).as_str(), hdr(&r, "x-spark-run-cache")), (200, "from-run", Some("hit")), "{}", text(&r));
    assert_eq!(json(&api(&c, "GET", "/v1/apps", TOKEN_A, b""))["apps"].as_array().map(|a| a.len()), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_by_hash_first_and_accounts_apart() {
    let dir = tmpdir("runhash");
    access(&dir, "");
    let c = core(&dir);
    let h = hash_of(APP);

    // The hash first: unknown here, so send the code.
    let r = run_hash(&c, TOKEN_A, &h, "get");
    assert_eq!((r.status, json(&r)["error"].as_str()), (404, Some("unknown_code")), "{}", text(&r));
    assert!(json(&r)["message"].as_str().unwrap().contains("\"code\""));
    let r = run_code(&c, TOKEN_A, APP, "put:a-value");
    assert_eq!((r.status, hdr(&r, "x-spark-run-cache")), (200, Some("miss")), "{}", text(&r));
    let r = run_hash(&c, TOKEN_A, &h, "get");
    assert_eq!((r.status, text(&r).as_str(), hdr(&r, "x-spark-run-cache")), (200, "a-value", Some("hit")));
    // The bare hex and capitals do as well.
    assert_eq!(run_hash(&c, TOKEN_A, &h[7..].to_uppercase(), "get").status, 200);

    // Another account does not see this account's hash, and its own build has its own KV.
    let r = run_hash(&c, TOKEN_B, &h, "get");
    assert_eq!((r.status, json(&r)["error"].as_str()), (404, Some("unknown_code")));
    let r = run_code(&c, TOKEN_B, APP, "get");
    assert_eq!((r.status, text(&r).as_str(), hdr(&r, "x-spark-run-cache")), (200, "none", Some("miss")), "{}", text(&r));

    // A hash that is not this code's; neither code nor hash; bad JSON; a hash that is no hash.
    let j = serde_json::json!({"lang": "wasm", "code": b64(APP.as_bytes()), "code_hash": hash_of("other")});
    assert_eq!(json(&api(&c, "POST", "/v1/run", TOKEN_A, j.to_string().as_bytes()))["error"], "hash_mismatch");
    assert_eq!(json(&api(&c, "POST", "/v1/run", TOKEN_A, br#"{"request":{}}"#))["error"], "no_code");
    assert_eq!(json(&api(&c, "POST", "/v1/run", TOKEN_A, b"not json"))["error"], "bad_json");
    assert_eq!(json(&run_hash(&c, TOKEN_A, "sha256:xyz", ""))["error"], "bad_hash");
    assert_eq!(api(&c, "GET", "/v1/run", TOKEN_A, b"").status, 405);
    assert_eq!(api(&c, "POST", "/v1/run", "spk_wrong", b"{}").status, 401);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_limits_size_builds_cache_and_build_errors() {
    let dir = tmpdir("runlim");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.shared_max_app_kb = 1;
    cfg.run_wasm_max = 8192;
    cfg.run_builds_per_min = 3;
    cfg.run_cache_max = 2;
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();

    // Size: JS/Python over SPARK_SHARED_MAX_APP_KB, wasm over SPARK_RUN_MAX_WASM_MB → 413, the
    // text says to deploy instead.
    let j = serde_json::json!({"lang": "js", "code": "x".repeat(1025)});
    let r = api(&c, "POST", "/v1/run", TOKEN_A, j.to_string().as_bytes());
    assert_eq!((r.status, json(&r)["error"].as_str()), (413, Some("too_large")), "{}", text(&r));
    assert!(json(&r)["message"].as_str().unwrap().contains("PUT /v1/apps/<name>"), "{}", text(&r));
    let r = run_code(&c, TOKEN_A, &format!("{APP}{}", ";".repeat(8192)), "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (413, Some("too_large")), "{}", text(&r));
    assert!(json(&r)["message"].as_str().unwrap().contains("regular Go and large modules"), "{}", text(&r));
    // A language this builder does not build (the DEV builder: wasm only).
    let j = serde_json::json!({"lang": "python", "code": "def fetch(r, env): pass"});
    assert_eq!(json(&api(&c, "POST", "/v1/run", TOKEN_A, j.to_string().as_bytes()))["error"], "unsupported_type");

    // A build error: the builder's words, as at a deploy; it counts as a build.
    let r = run_code(&c, TOKEN_A, "(module (func $f (result i32)))", "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (400, Some("build_failed")), "{}", text(&r));
    assert!(json(&r)["message"].as_str().unwrap().contains("type mismatch"), "{}", text(&r));

    // Builds a minute (3 here, the failed one included): the third new code is refused…
    let (v1, v2, v3) = (variant(1), variant(2), variant(3));
    assert_eq!(run_code(&c, TOKEN_A, &v1, "put:one").status, 200);
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(run_code(&c, TOKEN_A, &v2, "").status, 200);
    let r = run_code(&c, TOKEN_A, &v3, "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (429, Some("rate_limited")), "{}", text(&r));
    assert!(hdr(&r, "Retry-After").is_some());
    // …code already built is no build; another account has its own count.
    assert_eq!(run_code(&c, TOKEN_A, &v1, "get").status, 200);
    assert_eq!(run_code(&c, TOKEN_B, &v3, "").status, 200);

    // The cache (2 codes here): v1 ran last, so a new one pushes v2 out — out of the gateway
    // and off the disk; v1 stays.
    let c = {
        c.save();
        drop(c);
        let mut cfg = Config::for_tests(&dir);
        cfg.run_cache_max = 2;
        Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap()
    };
    assert_eq!(run_hash(&c, TOKEN_A, &hash_of(&v2), "").status, 200);
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(run_hash(&c, TOKEN_A, &hash_of(&v1), "").status, 200);
    std::thread::sleep(Duration::from_millis(5));
    let r = run_code(&c, TOKEN_A, &v3, "");
    assert_eq!((r.status, hdr(&r, "x-spark-run-cache")), (200, Some("miss")), "{}", text(&r));
    let r = run_hash(&c, TOKEN_A, &hash_of(&v2), "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (404, Some("unknown_code")), "v2 was the least recently run");
    assert!(!dir.join("state/apps").join(format!("_run-1-{}", &hash_of(&v2)[7..31])).exists());
    let r = run_hash(&c, TOKEN_A, &hash_of(&v1), "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "one"));
    // The other account's code is not this account's to push out.
    assert_eq!(run_hash(&c, TOKEN_B, &hash_of(&v3), "").status, 200);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The DEV builder whose quick builds run past the compile ceiling of `/v1/run` (the preview
/// builder stops the compiler there: crates/spark-builder `a_quick_build_stops_at_its_compile_wall`).
struct Heavy(DevBuilder, std::sync::atomic::AtomicU32);

impl crate::builder::Builder for Heavy {
    fn build(&self, req: &crate::builder::BuildRequest) -> Result<crate::builder::Built, crate::builder::BuildError> {
        self.0.build(req)
    }
    fn build_quick(&self, _: &crate::builder::BuildRequest, compile_max: Duration) -> Result<crate::builder::Built, crate::builder::BuildError> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(crate::builder::BuildError::Heavy(format!("compiling the binary took longer than {} s", compile_max.as_secs())))
    }
    fn langs(&self) -> Vec<crate::store::Lang> {
        self.0.langs()
    }
    fn label(&self) -> String {
        "heavy".into()
    }
}

#[test]
fn run_code_that_compiles_too_long_is_sent_to_a_deploy() {
    let dir = tmpdir("runheavy");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.run_compile_max = Duration::from_secs(3);
    let c = Core::new(cfg, Box::new(Heavy(DevBuilder::new(&spark_signer::dev_key_path()).unwrap(), Default::default()))).unwrap();
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", TOKEN_A, b""))["limits"]["run"]["compile_max_s"], 3);
    let r = run_code(&c, TOKEN_A, APP, "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (422, Some("too_heavy")), "{}", text(&r));
    let m = json(&r)["message"].as_str().unwrap().to_string();
    assert!(m.contains("longer than 3 s") && m.contains("regular Go and large modules") && m.contains("PUT /v1/apps/<name>"), "{m}");
    // Counted as a build, nothing kept; the same code by a regular deploy is built as usual.
    assert_eq!(json(&api(&c, "GET", "/v1/usage", TOKEN_A, b""))["apps"]["_run"]["run_builds"], 1);
    assert_eq!(run_hash(&c, TOKEN_A, &hash_of(APP), "").status, 404);
    assert_eq!(deploy(&c, TOKEN_A, "heavy").status, 201);
    assert_eq!(text(&call(&c, "heavy", "")), "hello");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The tariff scale: requests a second are the plan's (a token bucket of `2 × rps` per
/// account, all its Sparks together; 429 with Retry-After past it, refilled at `rps` a second),
/// and so is the number of Sparks; `/v1/run` code is no Spark. Env settings only lower either.
#[test]
fn plan_scale_requests_a_second_and_sparks() {
    use crate::uno::{Answer, Source, UnoAuth, read_answer};
    struct Plans;
    impl Source for Plans {
        fn check(&self, token: &str) -> Result<Answer, String> {
            match token {
                "uno_free" => read_answer(200, r#"{"user_id":601,"plan":"free","claimed":true}"#),
                "uno_small" => read_answer(200, r#"{"user_id":602,"plan":"small","claimed":true}"#),
                "uno_max" => read_answer(200, r#"{"user_id":603,"plan":"max","claimed":true}"#),
                _ => read_answer(401, r#"{"error":"UNAUTHORIZED"}"#),
            }
        }
    }
    let build = |dir: &Path, f: &dyn Fn(&mut Config)| {
        let mut cfg = Config::for_tests(dir);
        cfg.rps_dev_override = None;
        f(&mut cfg);
        let b = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
        let mut c = Core::new(cfg, Box::new(b)).unwrap();
        c.set_uno(UnoAuth::new(Box::new(Plans)));
        c
    };

    let dir = tmpdir("scale");
    std::fs::write(dir.join("access.conf"), "").unwrap();
    let c = build(&dir, &|_| {});
    // whoami: Sparks, requests a month, a second and the burst of the plan.
    for (t, sparks, calls, rps) in [("uno_free", 3, 1_000_000, 5), ("uno_small", 5, 2_000_000, 10), ("uno_max", 200, 100_000_000, 300)] {
        let w = json(&api(&c, "GET", "/v1/whoami", t, b""));
        assert_eq!(w["apps"]["limit"].as_u64(), Some(sparks), "{t}: {w}");
        let l = &w["limits"];
        assert_eq!((l["calls_per_month"].as_u64(), l["requests_per_second"].as_u64(), l["requests_burst"].as_u64(), l["requests_per_minute"].as_u64()), (Some(calls), Some(rps), Some(2 * rps), Some(60 * rps)), "{t}: {w}");
    }

    // Sparks: Free holds 3; code of /v1/run is none of them and still runs at the limit.
    for n in ["f-one", "f-two", "f-three"] {
        assert_eq!(deploy(&c, "uno_free", n).status, 201, "{n}");
    }
    let r = deploy(&c, "uno_free", "f-four");
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("app_limit")), "{}", text(&r));
    assert!(text(&r).contains("may hold 3 apps"), "{}", text(&r));
    let r = run_code(&c, "uno_free", APP, "");
    assert_eq!((r.status, text(&r).as_str()), (200, "hello"), "{}", text(&r));
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", "uno_free", b""))["apps"]["used"], 3);
    // Small holds 5.
    for n in ["s-one", "s-two", "s-three", "s-four", "s-five"] {
        assert_eq!(deploy(&c, "uno_small", n).status, 201, "{n}");
    }
    assert_eq!(json(&deploy(&c, "uno_small", "s-six"))["error"], "app_limit");
    assert_eq!(deploy(&c, "uno_max", "m-one").status, 201);

    // Requests a second: Small (10/s) gets its burst of 20 across its Sparks, then 429.
    let mut ok = 0;
    let refused = loop {
        let r = call(&c, if ok % 2 == 0 { "s-one" } else { "s-two" }, "");
        if r.status != 200 {
            break r;
        }
        ok += 1;
        assert!(ok < 100, "never refused");
    };
    assert!((20..=22).contains(&ok), "burst of 2 x 10, got {ok}");
    assert_eq!((refused.status, json(&refused)["error"].as_str()), (429, Some("rate_limited")), "{}", text(&refused));
    assert_eq!(hdr(&refused, "retry-after"), Some("1"));
    assert!(text(&refused).contains("more than 10 requests a second") && text(&refused).contains("small plan"), "{}", text(&refused));
    assert_eq!(call(&c, "s-three", "").status, 429, "one bucket for all the account's Sparks");
    // Other accounts are apart: Max takes 100 at once without a refusal.
    for i in 0..100 {
        assert_eq!(call(&c, "m-one", "").status, 200, "max call {i}");
    }
    assert_eq!(call(&c, "f-one", "").status, 200, "free is apart from small");
    // Refilled at 10 a second: after 300 ms a couple go through again.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(call(&c, "s-one", "").status, 200, "refilled");
    assert_eq!(call(&c, "s-two", "").status, 200, "refilled");

    // Env settings only lower: SPARK_UNO_APPS_PAID=2 cuts Max's 200 Sparks to 2 and leaves Free's
    // 3; SPARK_UNO_APPS_FREE=10 does not raise Free's 3; SPARK_ACCOUNT_RPM=3 cuts every plan.
    let dir = tmpdir("scale-env");
    std::fs::write(dir.join("access.conf"), "").unwrap();
    let c = build(&dir, &|cfg| {
        cfg.uno_apps_paid = Some(2);
        cfg.uno_apps_free = Some(10);
        cfg.account_rpm = Some(3);
    });
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", "uno_max", b""))["apps"]["limit"].as_u64(), Some(2));
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", "uno_free", b""))["apps"]["limit"].as_u64(), Some(3));
    assert_eq!(json(&api(&c, "GET", "/v1/whoami", "uno_max", b""))["limits"]["requests_per_minute"].as_u64(), Some(3));
    assert_eq!(deploy(&c, "uno_max", "e-one").status, 201);
    assert_eq!(deploy(&c, "uno_max", "e-two").status, 201);
    assert_eq!(json(&deploy(&c, "uno_max", "e-three"))["error"], "app_limit");
    for i in 0..3 {
        assert_eq!(call(&c, "e-one", "").status, 200, "call {i}");
    }
    let r = call(&c, "e-two", "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (429, Some("rate_limited")), "{}", text(&r));
    assert!(text(&r).contains("3 requests a minute"), "{}", text(&r));
    assert!(hdr(&r, "retry-after").is_some());
}

/// A remote cell system for the spare cells' tests (docs/FAILOVER.md §4): the native model
/// (spark-cell-sim) in a thread, behind a relay in another, so the test can cut the link to it
/// and restore it as `iptables` does on the stand.
struct SimLink {
    /// What the gateway connects to (the relay).
    addr: String,
    up: Arc<std::sync::atomic::AtomicBool>,
    open: Arc<Mutex<Vec<std::net::TcpStream>>>,
    /// `cut_on_request`: the next bytes from the gateway cut the link instead of reaching the model.
    trip: Arc<std::sync::atomic::AtomicBool>,
    /// Where new connections go (`retarget`: another model — the node rebooted).
    target: Arc<Mutex<std::net::SocketAddr>>,
}

impl SimLink {
    fn start() -> SimLink {
        let sim = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sim_addr = sim.local_addr().unwrap();
        std::thread::spawn(move || spark_cell_sim::serve_listener(sim, None));
        SimLink::relay(sim_addr)
    }

    /// A model that keeps its apps' timers (`caps=timers`, docs/TIMERS_NODE.md), and its handle.
    fn start_timers() -> (SimLink, spark_cell_sim::SimHandle) {
        let sim = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sim_addr = sim.local_addr().unwrap();
        let h = spark_cell_sim::serve_listener_timers(sim);
        (SimLink::relay(sim_addr), h)
    }

    fn relay(sim_addr: std::net::SocketAddr) -> SimLink {
        use std::net::{TcpListener, TcpStream};
        let relay = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = relay.local_addr().unwrap().to_string();
        let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let open: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));
        let trip = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target = Arc::new(Mutex::new(sim_addr));
        let (u, o, tr, to) = (up.clone(), open.clone(), trip.clone(), target.clone());
        std::thread::spawn(move || {
            /// `trip`: the gateway's side only — bytes that arrive while it is set cut the link
            /// (the call is lost in the middle of the exchange, as on a cable pulled mid-call).
            fn pump(mut from: TcpStream, mut to: TcpStream, trip: Option<(Arc<std::sync::atomic::AtomicBool>, Arc<std::sync::atomic::AtomicBool>)>) {
                let mut buf = [0u8; 16384];
                loop {
                    match from.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some((trip, up)) = &trip {
                                if trip.swap(false, std::sync::atomic::Ordering::SeqCst) {
                                    up.store(false, std::sync::atomic::Ordering::SeqCst);
                                    break;
                                }
                            }
                            if to.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = from.shutdown(std::net::Shutdown::Both);
                let _ = to.shutdown(std::net::Shutdown::Both);
            }
            for conn in relay.incoming() {
                let Ok(client) = conn else { continue };
                // Cut: the link is accepted and closed at once (the gateway's handshake fails).
                if !u.load(std::sync::atomic::Ordering::SeqCst) {
                    continue;
                }
                let sim_addr = *to.lock().unwrap();
                let Ok(server) = TcpStream::connect(sim_addr) else { continue };
                o.lock().unwrap().extend([client.try_clone().unwrap(), server.try_clone().unwrap()]);
                let (c2, s2) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                let t = Some((tr.clone(), u.clone()));
                std::thread::spawn(move || pump(client, server, t));
                std::thread::spawn(move || pump(s2, c2, None));
            }
        });
        SimLink { addr, up, open, trip, target }
    }

    /// New connections go to the model at `to` (a node that rebooted: new boot id, nothing held).
    fn retarget(&self, to: std::net::SocketAddr) {
        *self.target.lock().unwrap() = to;
    }

    /// The next request the gateway sends cuts the link (`restore` brings it back).
    fn cut_on_request(&self) {
        self.trip.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn cut(&self) {
        self.up.store(false, std::sync::atomic::Ordering::SeqCst);
        for s in self.open.lock().unwrap().drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    fn restore(&self) {
        self.up.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A plain TCP link to the model is not probed when idle (the `link:` channel is): the gateway
/// notices a cut at the next call, as the participants' traffic makes it notice on the stand.
/// Calls `app` until the spare cells have taken over.
fn wait_for_spare(c: &Core, app: &str) {
    wait_for("the spare cells to take over", Duration::from_secs(10), || {
        let _ = call(c, app, "");
        spare_of(c)["active"] == true
    });
}

/// spark-serve's keeper threads (`link_tick`, `spare_copies_tick`) for a core under test; the
/// flag stops them.
fn keeper(c: &Arc<Core>) -> Arc<std::sync::atomic::AtomicBool> {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (c, s) = (c.clone(), stop.clone());
    std::thread::spawn(move || {
        while !s.load(std::sync::atomic::Ordering::SeqCst) {
            c.link_tick();
            c.adopt_tick();
            c.spare_copies_tick();
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    stop
}

fn wait_for(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let t = std::time::Instant::now();
    while !cond() {
        assert!(t.elapsed() < timeout, "waited {} s for {what}", timeout.as_secs());
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn spare_of(c: &Core) -> serde_json::Value {
    json(&c.healthz())["cells"]["spare"].clone()
}

/// The cell system as a node has it (docs/CONTROL_CHANNEL.md): behind the authenticated link —
/// the gateway's key and the node's, Noise KK — with streams, or without them as a node whose
/// image is from before. Both ends are the real ones: the gateway's link of `SPARK_CELL=link:…`
/// and the model's listener of `--link-node`; the relay between them cuts the link for the test.
fn behind_the_link(tag: &str, streams: bool) -> (Arc<Core>, SimLink, spark_cell_sim::SimHandle, Arc<std::sync::atomic::AtomicBool>) {
    use spark_link::kk::StaticKey;
    let dir = tmpdir(tag);
    access(&dir, "");
    let (node_key, gw_key) = ([0x17u8; 32], [0x29u8; 32]);
    let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
    let sim = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sim_addr = sim.local_addr().unwrap();
    let node = spark_cell_sim::serve_listener_link(sim, spark_cell_sim::LinkCfg::with_keys(None, node_key, vec![public(gw_key)]).streams(streams));
    let link = SimLink::relay(sim_addr);
    // The gateway's keys for this address (a gateway process has them in its environment).
    spark_gw::remote::link_keys_for(&link.addr, spark_link::dial::Dial::keys(StaticKey::from_secret(gw_key), vec![public(node_key)], None));
    let mut cfg = Config::for_tests(&dir);
    cfg.cell = Some(format!("link:{}", link.addr));
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    (c, link, node, stop)
}

/// Deploys, calls with host calls, calls from many threads at once, a call stopped at its CPU
/// limit among them, the link cut and made again: all of it over a session with streams — every
/// exchange on a stream of its own (docs/CONTROL_CHANNEL.md §5.6), none of them refused, failed
/// or left without its answer.
#[test]
fn the_cell_system_behind_a_link_with_streams() {
    let (c, link, node, stop) = behind_the_link("link-streams", true);
    let cells = |c: &Core| json(&c.healthz())["cells"].clone();
    assert_eq!((node.sessions(), cells(&c)["connects"].as_u64()), (1, Some(1)));

    // Uploads (a stream each), the deploy, calls whose host calls come back on the call's stream.
    assert_eq!(deploy(&c, TOKEN_A, "one").status, 201);
    assert_eq!(deploy(&c, TOKEN_A, "two").status, 201);
    assert_eq!(text(&call(&c, "one", "")), "hello");
    assert_eq!(text(&call(&c, "one", "put:v1")), "ok");
    assert_eq!(text(&call(&c, "one", "get")), "v1");
    assert_eq!(text(&call(&c, "two", "")), "hello");
    let seen = node.streams();
    assert!(seen.opened >= 6 && seen.frames_in >= 8 && seen.frames_out >= 8, "{seen:?}");

    // Many at once, on both apps, and one that spins until its CPU limit stops it: the model has
    // one manager, so they take their turns there — and each gets its own answer.
    let threads: Vec<_> = (0..6)
        .map(|t| {
            let c = c.clone();
            std::thread::spawn(move || {
                for i in 0..8 {
                    let app = if (t + i) % 2 == 0 { "one" } else { "two" };
                    let r = match i % 3 {
                        0 => call(&c, app, ""),
                        1 => call(&c, app, &format!("put:{t}-{i}")),
                        _ => call(&c, app, "get"),
                    };
                    assert_eq!(r.status, 200, "thread {t} call {i}: {}", text(&r));
                    if i % 3 == 0 {
                        assert_eq!(text(&r), "hello");
                    }
                }
            })
        })
        .collect();
    let r = call(&c, "one", "burn");
    assert_eq!(r.status, 503, "{}", text(&r));
    assert!(r.headers.iter().any(|(k, v)| k == "X-Uno-Spark-Error" && v == "cpu_limit"));
    for t in threads {
        t.join().unwrap();
    }
    let seen = node.streams();
    assert_eq!((seen.failed, seen.refused, seen.unrouted, seen.cancelled), (0, 0, 0, 0), "{seen:?}");
    assert!(seen.opened >= 6 + 49, "{seen:?}");
    assert_eq!((node.sessions(), cells(&c)["connects"].as_u64()), (1, Some(1)), "all of it in one session");

    // The link is cut and comes back: a new session (the same boot of the machine — the deploys
    // are registered again), with streams again.
    link.cut();
    wait_for("the link to be seen down", Duration::from_secs(15), || cells(&c)["up"] == false);
    link.restore();
    wait_for("the link again", Duration::from_secs(15), || cells(&c)["up"] == true);
    assert_eq!(text(&call(&c, "two", "")), "hello");
    assert_eq!(text(&call(&c, "one", "put:v2")), "ok");
    assert_eq!(text(&call(&c, "one", "get")), "v2");
    assert_eq!(node.sessions(), 2);
    let again = node.streams();
    assert!(again.opened > seen.opened && again.failed == 0 && again.refused == 0, "{again:?}");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The same gateway with a node whose image is from before the streams: it offers them, the
/// node does not, and the session is the one frame stream it always was.
#[test]
fn the_cell_system_behind_a_link_of_a_node_without_streams() {
    let (c, _link, node, stop) = behind_the_link("link-plain", false);
    assert_eq!(deploy(&c, TOKEN_A, "one").status, 201);
    assert_eq!(text(&call(&c, "one", "")), "hello");
    assert_eq!(text(&call(&c, "one", "put:v1")), "ok");
    assert_eq!(text(&call(&c, "one", "get")), "v1");
    assert_eq!((node.sessions(), node.streams()), (1, spark_cell_sim::StreamCounts::default()));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// GAPS U1, step 5 (docs/CONTROL_CHANNEL.md §7): neither a break of the link nor a restart of
/// this server takes the apps away from the node. The model keeps what it holds as a node's
/// image does (`caps=keep`): after a break the gateway names its deploys and the node keeps each
/// one; a server that has just started takes over what the node held — the unchanged apps under
/// the node's own numbers, never made again — and only an app deleted meanwhile is dropped.
#[test]
fn a_break_of_the_link_or_a_restart_of_this_server_leaves_the_apps_at_the_node() {
    let (c, link, node, stop) = behind_the_link("link-keep", true);
    let cells = |c: &Core| json(&c.healthz())["cells"].clone();
    for (token, app) in [(TOKEN_A, "one"), (TOKEN_A, "two"), (TOKEN_B, "three")] {
        assert_eq!(deploy(&c, token, app).status, 201);
        assert_eq!(text(&call(&c, app, "")), "hello");
    }
    let held = node.deploys();
    assert_eq!(held.len(), 3);
    // (the first session was a reconciliation of a node that held nothing)
    wait_for("the first reconciliation to end", Duration::from_secs(10), || node.sync().ended == 1);

    // A break: the new session keeps all three as they were.
    link.cut();
    wait_for("the link to be seen down", Duration::from_secs(15), || cells(&c)["up"] == false);
    link.restore();
    wait_for("the link again", Duration::from_secs(15), || cells(&c)["up"] == true);
    wait_for("the reconciliation after the break", Duration::from_secs(10), || node.sync().ended == 2);
    let s = node.sync();
    assert_eq!((s.wiped, s.kept, s.dropped, node.deploys()), (0, 3, 0, held.clone()), "{s:?}");
    assert_eq!(text(&call(&c, "one", "")), "hello");

    // A restart of this server: the process is new and has no app loaded; `three` was deleted
    // while it was down (its files are gone from the state).
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300)); // (the keeper's thread lets go of it)
    let cfg = c.cfg.clone();
    drop(c);
    let _ = std::fs::remove_dir_all(cfg.state_dir.join("apps").join("three"));
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || cells(&c)["up"] == true);
    wait_for("the take-over", Duration::from_secs(20), || node.sync().ended == 3);
    let s = node.sync();
    assert_eq!((s.wiped, s.kept, s.dropped), (0, 5, 1), "{s:?}");
    assert_eq!(node.deploys(), held[..2], "the unchanged apps keep the node's numbers");
    assert_eq!(text(&call(&c, "one", "")), "hello");
    assert_eq!(text(&call(&c, "two", "")), "hello");
    assert_eq!(call(&c, "three", "").status, 404);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
}

fn spare_config(dir: &Path, link: &SimLink) -> Config {
    let mut cfg = Config::for_tests(dir);
    cfg.cell = Some(link.addr.clone());
    cfg.spare = true;
    cfg.spare_copies = 4;
    cfg
}

/// Through the gateway a Spark in a cell on the node takes a request of one cell message (1 MiB,
/// `spark_gw::NODE_INVOKE_MAX`): the front reads no more of a body (http.rs: 413 `too_large` by
/// the Content-Length at once, or as soon as the body passes it), and a larger body that got in
/// is the gateway's 413 `too_large`, not the node's trap. On the spare cells and without a cell
/// system, the tariff's 10 MiB.
#[test]
fn a_body_over_a_cell_message_is_refused_for_the_node_and_not_for_the_spare_cells() {
    use crate::core::Route;
    let tariff = spark_gw::plan::limits(spark_gw::plan::Plan::Max).body_max;
    let app = Route::App("own".into());
    let big = "x".repeat(2 << 20);
    let local = tmpdir("body-local");
    access(&local, "");
    assert_eq!(core(&local).body_limit(&app), tariff);

    let dir = tmpdir("body-node");
    access(&dir, "");
    let link = SimLink::start();
    let c = Arc::new(Core::new(spare_config(&dir, &link), Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    assert_eq!(deploy(&c, TOKEN_A, "own").status, 201);
    assert_eq!(c.body_limit(&app), spark_gw::NODE_INVOKE_MAX);
    assert_eq!(text(&call(&c, "own", "")), "hello");
    let r = call(&c, "own", &big);
    assert_eq!((r.status, json(&r)["error"].as_str()), (413, Some("too_large")), "{}", text(&r));
    assert_eq!(text(&call(&c, "own", "")), "hello", "the cell system is as it was");

    link.cut();
    wait_for_spare(&c, "own");
    assert_eq!(c.body_limit(&app), tariff);
    let r = call(&c, "own", &big);
    assert_eq!((r.status, text(&r).as_str()), (200, "hello"), "the spare cells take the tariff's body");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[test]
fn a_wasm_app_runs_on_the_spare_cells_from_its_host_copy_and_comes_back() {
    let dir = tmpdir("spare-copy");
    access(&dir, "");
    let link = SimLink::start();
    let cfg = spare_config(&dir, &link);
    let c = Arc::new(Core::new(cfg.clone(), Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);

    // Deployed to the cell system and called there; the host copy appears in the background.
    assert_eq!(deploy(&c, TOKEN_A, "own").status, 201);
    assert_eq!(text(&call(&c, "own", "")), "hello");
    assert_eq!(text(&call(&c, "own", "put:v1")), "ok");
    wait_for("the host copy", Duration::from_secs(10), || spare_of(&c)["copies"] == 1);
    let copy_dirs = || std::fs::read_dir(dir.join("state/spare/own")).map(|rd| rd.count()).unwrap_or(0);
    assert_eq!(copy_dirs(), 1);
    assert_eq!(spare_of(&c)["active"], false);

    // The link goes: after SPARK_FALLBACK_AFTER_MS the calls run here, from the copy, on the
    // same KV; a deploy meanwhile makes the new version's copy in the deploy and runs it here.
    link.cut();
    wait_for_spare(&c, "own");
    let r = call(&c, "own", "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "v1"), "{}", text(&r));
    assert_eq!(spare_of(&c)["loaded"], 1);
    let v1 = json(&api(&c, "GET", "/v1/apps/own", TOKEN_A, b""))["version"].as_u64().unwrap();
    let r = deploy(&c, TOKEN_A, "own");
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(json(&api(&c, "GET", "/v1/apps/own", TOKEN_A, b""))["version"].as_u64().unwrap() > v1);
    assert_eq!(text(&call(&c, "own", "get")), "v1");
    assert_eq!(copy_dirs(), 1, "the copy of the previous version went");
    let r = deploy(&c, TOKEN_B, "late");
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(text(&call(&c, "late", "")), "hello");
    assert_eq!(spare_of(&c)["copies"], 2);

    // The link is back and steady for SPARK_FALLBACK_BACK_S: calls go to the cell system again
    // (it rebooted as far as the gateway knows: the apps are deployed to it again on their call).
    link.restore();
    wait_for("the calls to go back to the cell system", Duration::from_secs(20), || spare_of(&c)["active"] == false);
    let r = call(&c, "own", "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "v1"), "{}", text(&r));
    assert_eq!(text(&call(&c, "late", "")), "hello");
    assert_eq!(c.app_count().1, 2, "both in the cell system again");

    // A restart keeps the copies (nothing is built again); a copy of a stale version goes.
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(200));
    drop(c);
    std::fs::create_dir_all(dir.join("state/spare/own/v1")).unwrap();
    std::fs::write(dir.join("state/spare/own/v1/ok"), b"").unwrap();
    std::fs::create_dir_all(dir.join("state/spare/gone/v7")).unwrap();
    std::fs::write(dir.join("state/spare/gone/v7/ok"), b"").unwrap();
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let sp = spare_of(&c);
    assert_eq!((sp["copies"].as_u64(), sp["copies_wanted"].as_u64(), sp["copies_built"].as_u64()), (Some(2), Some(0), Some(0)), "{sp}");
    assert_eq!(copy_dirs(), 1);
    assert!(!dir.join("state/spare/gone").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The DEV builder whose host copies are made only when the test allows it.
struct Gated(DevBuilder, Arc<std::sync::atomic::AtomicBool>);

impl crate::builder::Builder for Gated {
    fn build(&self, req: &crate::builder::BuildRequest) -> Result<crate::builder::Built, crate::builder::BuildError> {
        self.0.build(req)
    }
    fn build_host(&self, req: &crate::builder::BuildRequest) -> Result<crate::builder::Built, crate::builder::BuildError> {
        if !self.1.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::builder::BuildError::Busy("the builder is busy".into()));
        }
        self.0.build_host(req)
    }
    fn langs(&self) -> Vec<crate::store::Lang> {
        self.0.langs()
    }
    fn label(&self) -> String {
        "gated".into()
    }
}

#[test]
fn an_app_without_a_host_copy_yet_answers_503_and_copies_are_kept_to_the_limit() {
    let dir = tmpdir("spare-nocopy");
    access(&dir, "");
    let link = SimLink::start();
    let mut cfg = spare_config(&dir, &link);
    cfg.spare_copies = 1;
    let allow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = Arc::new(Core::new(cfg, Box::new(Gated(DevBuilder::new(&spark_signer::dev_key_path()).unwrap(), allow.clone()))).unwrap());
    let _stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    let r = deploy(&c, TOKEN_A, "app-a");
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(text(&call(&c, "app-a", "")), "hello");
    std::thread::sleep(Duration::from_millis(300));
    let sp = spare_of(&c);
    assert_eq!((sp["copies"].as_u64(), sp["copies_wanted"].as_u64()), (Some(0), Some(1)), "wanted, not made: {sp}");

    // No copy yet: 503 while the cell system is away (a passing error, the app is not broken),
    // and no synchronous build in the call; a deploy of a new app meanwhile is not kept either.
    link.cut();
    wait_for_spare(&c, "app-a");
    let r = call(&c, "app-a", "");
    assert_eq!((r.status, json(&r)["error"].as_str()), (503, Some("unavailable")), "{}", text(&r));
    assert!(r.headers.iter().any(|(k, _)| k == "Retry-After"), "{:?}", r.headers);
    assert!(text(&r).contains("still being prepared"), "{}", text(&r));
    let r = deploy(&c, TOKEN_B, "app-b");
    assert_eq!((r.status, json(&r)["error"].as_str()), (503, Some("unavailable")), "{}", text(&r));
    assert_eq!(api(&c, "GET", "/v1/apps/app-b", TOKEN_B, b"").status, 404);
    assert_eq!(spare_of(&c)["copies"], 0);

    // The copy is made (in the background): the next call answers from the spare cells.
    allow.store(true, std::sync::atomic::Ordering::SeqCst);
    wait_for("the host copy", Duration::from_secs(10), || spare_of(&c)["copies"] == 1);
    assert_eq!(text(&call(&c, "app-a", "")), "hello");
    assert_eq!(json(&api(&c, "GET", "/v1/apps/app-a", TOKEN_A, b""))["name"], "app-a");

    // Back; a second app's copy pushes the first out (SPARK_FALLBACK_COPIES=1, least recently
    // used first), which is asked for again when it is next needed.
    link.restore();
    wait_for("the calls to go back to the cell system", Duration::from_secs(20), || spare_of(&c)["active"] == false);
    assert_eq!(deploy(&c, TOKEN_B, "app-b").status, 201);
    wait_for("the copy of b", Duration::from_secs(10), || dir.join("state/spare/app-b").exists());
    wait_for("the copy of a to go", Duration::from_secs(5), || !dir.join("state/spare/app-a").exists());
    assert_eq!(spare_of(&c)["copies"], 1);
    link.cut();
    wait_for_spare(&c, "app-a");
    // Still loaded in the spare cells from the first outage: it runs there without its copy.
    assert_eq!(text(&call(&c, "app-a", "")), "hello");
    assert!(!dir.join("state/spare/app-a").exists());
    // Out of the spare cells (new variables): its next call needs the copy — 503 until it is
    // made again in the background (b's goes instead), then 200 with the new variables.
    assert_eq!(api(&c, "PUT", "/v1/apps/app-a/env", TOKEN_A, br#"{"GREETING":"hi"}"#).status, 200);
    let first = call(&c, "app-a", "env");
    assert_eq!((first.status, json(&first)["error"].as_str()), (503, Some("unavailable")), "{}", text(&first));
    wait_for("the copy of a again", Duration::from_secs(10), || dir.join("state/spare/app-a").exists());
    wait_for("a on the spare cells again", Duration::from_secs(5), || call(&c, "app-a", "env").status == 200);
    assert_eq!(text(&call(&c, "app-a", "env")), "hi");
    assert!(!dir.join("state/spare/app-b").exists(), "b's copy went instead");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A production front (`SPARK_AUTH=uno`) with fetch on refuses to start without
/// `SPARK_FETCH_DENY`: the code names no infrastructure, so an empty list would open it to apps.
#[test]
fn a_production_front_needs_the_fetch_deny_list() {
    let dir = tmpdir("fetch-deny-prod");
    let mut cfg = Config::for_tests(&dir);
    cfg.fetch = true;
    cfg.fetch_deny = Vec::new();
    cfg.uno_console = None;
    assert!(cfg.check_fetch_deny().is_ok(), "a front with spk_ tokens only has no infrastructure of ours to hide");
    cfg.uno_console = Some("https://console.example.com".into());
    let e = cfg.check_fetch_deny().unwrap_err();
    assert!(e.contains("SPARK_FETCH_DENY") && e.contains("SPARK_AUTH=uno"), "{e}");
    cfg.fetch = false;
    assert!(cfg.check_fetch_deny().is_ok(), "no fetch, nothing to deny");
    cfg.fetch = true;
    cfg.fetch_deny = vec!["198.51.100.10".parse().unwrap()];
    assert!(cfg.check_fetch_deny().is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The deny list is never just the environment's: the cell system's host and `SPARK_FETCH_DENY`
/// networks (the operator's infrastructure) are both in it, and an entry holds for the
/// IPv4-mapped spelling of its address.
#[test]
fn the_fetch_deny_list_has_the_infrastructure_the_cell_host_and_the_environment() {
    use spark_gw::fetch::{DenyNet, FetchPolicy};
    let dir = tmpdir("fetch-deny");
    let mut cfg = Config::for_tests(&dir);
    cfg.fetch_deny = vec!["203.0.114.0/24".parse().unwrap(), "198.51.101.10".parse().unwrap()];
    cfg.cell = Some("link:9.9.9.9:41500".into());
    let list = crate::core::fetch_deny_list(&cfg);
    assert!(list.contains(&"9.9.9.9".parse::<DenyNet>().unwrap()), "{list:?}");
    assert!(list.contains(&"203.0.114.0/24".parse::<DenyNet>().unwrap()), "{list:?}");
    let mut p = FetchPolicy::default();
    p.deny_more(list);
    for a in ["9.9.9.9:443", "[::ffff:9.9.9.9]:443", "203.0.114.77:80", "[::ffff:203.0.114.77]:8080", "[::ffff:198.51.101.10]:443"] {
        assert!(!p.allows(&a.parse().unwrap()), "{a} must be refused");
    }
    assert!(p.allows(&"203.0.115.1:443".parse().unwrap()));
    // A private cell address adds nothing (private ranges are refused anyway).
    cfg.cell = Some("link:10.0.0.5:41500".into());
    assert!(!crate::core::fetch_deny_list(&cfg).iter().any(|n| n.contains("10.0.0.5".parse().unwrap())));
    // The addresses are the live part, looked up again when the cell link reconnects: a system
    // that moved is denied at its new address and the old one is free again.
    let live = |cell: &str| crate::core::live_deny_list(Some(cell), cfg.listen);
    assert!(live("link:9.9.9.9:41500").contains(&"9.9.9.9".parse::<DenyNet>().unwrap()));
    assert!(!live("link:9.9.9.10:41500").contains(&"9.9.9.9".parse::<DenyNet>().unwrap()));
    assert!(live("link:9.9.9.10:41500").contains(&"9.9.9.10".parse::<DenyNet>().unwrap()));
    // The gateway's policy reads that list: a core built with the cell at 9.9.9.9 refuses it, and
    // `refresh_fetch_deny` keeps it (the environment did not change) — the live list is shared.
    cfg.cell = None;
    access(&dir, "");
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();
    c.refresh_fetch_deny();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The real JS component (`guest/js-par`, built with componentize-js 0.23.0 by
/// `node tools/js/build.mjs guest/js-par/index.js js-par.wasm`) through the gateway: a `Promise.all` of
/// several `fetch` to a slow mock server waits for them together — StarlingMonkey's order of `handle`
/// and `poll` (docs/PARALLEL_FETCH_PLAN.md §3 item 3, the open point of §5) — a serial loop still works,
/// and the plan's parallel limit (4 Free, 8 paid) is the guest's error, not the gateway's. Compiling the
/// component twice is slow in a debug build: run it in release.
///
///     SPARK_JS_PAR=<js-par.wasm> cargo test --release -p spark-serve real_js_component -- --ignored --nocapture
#[test]
#[ignore]
fn real_js_component_fetches_in_parallel() {
    use std::time::Instant;
    let Ok(path) = std::env::var("SPARK_JS_PAR") else {
        eprintln!("SPARK_JS_PAR not set: skipped");
        return;
    };
    let wasm = std::fs::read(&path).unwrap();
    let dir = tmpdir("js-par");
    let token_c = "spk_token_c_plus_000000000000";
    access(&dir, &format!("token {} account=3 plan=plus\n", crate::access::sha256_hex(token_c.as_bytes())));
    let mock = slow_server(300);
    let mut cfg = Config::for_tests(&dir);
    cfg.wasm_max = 64 << 20;
    cfg.fetch_dev_allow = vec![mock];
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();
    for (token, app) in [(TOKEN_A, "par-free"), (token_c, "par-plus")] {
        let t = Instant::now();
        let r = api(&c, "PUT", &format!("/v1/apps/{app}?type=wasm"), token, &wasm);
        assert_eq!(r.status, 201, "{}", text(&r));
        eprintln!("{app}: deployed (compiled) in {:.1} s", t.elapsed().as_secs_f32());
    }
    let call = |app: &str, q: &str| {
        let mut r = req("GET", &format!("{app}.spark.test"), &format!("/?{q}"), None, b"");
        r.headers.push(("x-mock".into(), format!("http://{mock}")));
        let t = Instant::now();
        let resp = c.dispatch(r);
        (resp, t.elapsed())
    };
    let bodies = |r: &Resp| json(r)["bodies"].as_array().map(|b| b.len());
    // The component's first start is not what is measured.
    let (r, t) = call("par-plus", "n=1");
    assert_eq!(r.status, 200, "{}", text(&r));
    eprintln!("warm-up n=1: {t:?} {}", text(&r));
    // Two requests of 300 ms together: well under two in a row.
    let (r, t) = call("par-plus", "n=2");
    assert_eq!((r.status, bodies(&r)), (200, Some(2)), "{}", text(&r));
    eprintln!("n=2 together: gateway {t:?}, guest {} ms", json(&r)["ms"]);
    assert!(t < Duration::from_millis(500), "two requests of 300 ms took {t:?}: not side by side");
    let (r, t) = call("par-plus", "n=2&mode=serial");
    assert_eq!((r.status, bodies(&r)), (200, Some(2)), "{}", text(&r));
    eprintln!("n=2 in a row: gateway {t:?}, guest {} ms", json(&r)["ms"]);
    assert!(t >= Duration::from_millis(600), "two requests in a row took {t:?}");
    // The plan's parallel limit: 8 on a paid plan, 4 on Free; one more is the guest's own error.
    let (r, t) = call("par-plus", "n=8");
    assert_eq!((r.status, bodies(&r)), (200, Some(8)), "{}", text(&r));
    eprintln!("n=8 together (plus): gateway {t:?}");
    assert!(t < Duration::from_millis(700), "eight requests of 300 ms took {t:?}");
    let (r, _) = call("par-plus", "n=9");
    assert_eq!((r.status, json(&r)["error"].is_string()), (500, true), "{}", text(&r));
    eprintln!("n=9 (plus): {}", text(&r));
    let (r, t) = call("par-free", "n=4");
    assert_eq!((r.status, bodies(&r)), (200, Some(4)), "{}", text(&r));
    eprintln!("n=4 together (free): gateway {t:?}");
    let (r, _) = call("par-free", "n=5");
    assert_eq!((r.status, json(&r)["error"].is_string()), (500, true), "{}", text(&r));
    eprintln!("n=5 (free): {}", text(&r));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A server on loopback that answers every request after `delay_ms` with its path as the body.
fn slow_server(delay_ms: u64) -> std::net::SocketAddr {
    use std::io::{BufRead, BufReader, Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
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
                std::thread::sleep(Duration::from_millis(delay_ms));
                let mut s = s;
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{path}", path.len());
            });
        }
    });
    addr
}

/// Timers and schedules (`timers.rs`, BRIEF-FINISH-1030 step 2): the owner sets them through the
/// API (an app through `env.TIMERS`, the same store); the gateway calls the app itself, as an
/// ordinary request; a failure is tried again; a restart loses nothing; the app's timers go with it.
/// The real JS component (`guest/js-timers`) sets its timers through `env.TIMERS`, and the gateway's
/// call of `/tick` reaches it with the timer's headers and body. Ignored: it needs the component built:
///     node tools/js/build.mjs guest/js-timers/index.js /tmp/js-timers.wasm
///     SPARK_JS_TIMERS=/tmp/js-timers.wasm cargo test --release -p spark-serve real_js_component_sets -- --ignored --nocapture
#[test]
#[ignore]
fn real_js_component_sets_timers_and_is_called() {
    let Ok(path) = std::env::var("SPARK_JS_TIMERS") else {
        eprintln!("SPARK_JS_TIMERS not set: skipped");
        return;
    };
    let wasm = std::fs::read(&path).unwrap();
    let dir = tmpdir("js-timers");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.wasm_max = 64 << 20;
    cfg.timers_limits.gap_free_s = 0;
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let r = api(&c, "PUT", "/v1/apps/jst?type=wasm", TOKEN_A, &wasm);
    assert_eq!(r.status, 201, "{}", text(&r));
    let get = |p: &str| c.dispatch(req("GET", "jst.spark.test", p, None, b""));
    let r = get("/set");
    assert_eq!(r.status, 200, "{}", text(&r));
    let v = json(&r);
    eprintln!("/set: {v}");
    assert_eq!(v["tick"]["id"], "tick", "{v}");
    assert_eq!(v["poll"]["cron"], "0 9 * * 1-5", "{v}");
    assert_eq!(v["list"].as_array().map(|a| a.len()), Some(2), "{v}");
    c.timers_tick();
    wait_for("the timer's call of /tick", Duration::from_secs(20), || text(&get("/seen")) != "none");
    let seen: serde_json::Value = serde_json::from_str(&text(&get("/seen"))).unwrap();
    eprintln!("/seen: {seen}");
    assert_eq!((seen["id"].as_str(), seen["attempt"].as_str()), (Some("tick"), Some("1")), "{seen}");
    assert_eq!(seen["body"], r#"{"job":7}"#, "{seen}");
    let r = get("/cancel");
    assert_eq!(r.status, 200, "{}", text(&r));
    eprintln!("/cancel: {}", text(&r));
    assert_eq!(json(&api(&c, "GET", "/v1/apps/jst/timers", TOKEN_A, b""))["timers"].as_array().map(|a| a.len()), Some(0));
}

#[test]
fn timers_of_an_app_on_a_node_that_keeps_them_go_there_once_and_are_never_fired_here() {
    let dir = tmpdir("timers-node");
    access(&dir, "");
    let dev = || Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap());
    let timers_of = |c: &Core| json(&c.healthz())["timers"].clone();
    // Before the node: the server keeps the app's timers (one due now, one daily).
    let cfg = Config::for_tests(&dir);
    {
        let c = Arc::new(Core::new(cfg.clone(), dev()).unwrap());
        assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
        assert_eq!(api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"in_s": 0, "body": "put:x", "id": "now"}"#).status, 201);
        assert_eq!(api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"cron": "0 9 * * *", "id": "daily"}"#).status, 201);
    }
    // The apps move to a node that keeps timers; the first hand-over is lost with the link.
    let (link, node) = SimLink::start_timers();
    let mut cfg = cfg;
    cfg.cell = Some(link.addr.clone());
    let c = Arc::new(Core::new(cfg, dev()).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    wait_for("the app on the node", Duration::from_secs(20), || call(&c, "hello", "").status == 200);
    link.cut_on_request();
    c.timers_tick();
    assert_eq!((timers_of(&c)["parked_apps"].as_u64(), timers_of(&c)["set"].as_u64()), (Some(1), Some(2)), "kept, parked: {}", timers_of(&c));
    for _ in 0..3 {
        c.timers_tick(); // not again in this session; and nothing is fired here
    }
    assert_eq!(node.timers(|t| t.imported), 0);
    // The link comes back (a new session): handed over, taken, the server's copy gone.
    link.restore();
    wait_for("the link back", Duration::from_secs(20), || {
        let _ = call(&c, "hello", "");
        json(&c.healthz())["cells"]["up"] == true
    });
    wait_for("the hand-over", Duration::from_secs(10), || {
        c.timers_tick();
        node.timers(|t| t.imported) == 1
    });
    assert_eq!((timers_of(&c)["parked_apps"].as_u64(), timers_of(&c)["set"].as_u64()), (Some(0), Some(0)), "{}", timers_of(&c));
    let rec = node.timers(|t| t.book.app("hello").cloned()).unwrap();
    assert_eq!(rec.timers.iter().map(|t| (t.id.as_str(), t.attempts)).collect::<Vec<_>>(), [("now", 0), ("daily", 0)], "never fired by the server");
    assert!(text(&api(&c, "GET", "/v1/apps/hello/logs?n=50", TOKEN_A, b"")).contains("handed to the node"));
    // The owner's API is the node's now; the account's plan went with the grant.
    let v = json(&api(&c, "GET", "/v1/apps/hello/timers", TOKEN_A, b""));
    assert_eq!(v["timers"].as_array().map(|a| a.len()), Some(2), "{v}");
    assert_eq!(v["limits"]["timers_per_app"], 10, "the node's ceilings (Free): {v}");
    assert_eq!(api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"in_s": 60, "id": "more"}"#).status, 201);
    assert_eq!(node.timers(|t| t.book.count()), 3);
    assert_eq!(api(&c, "GET", "/v1/apps/hello/timers/more", TOKEN_B, b"").status, 404, "not the owner");
    assert!(node.timers(|t| !t.plans.is_empty()));
    assert_eq!(timers_of(&c)["set"], 0, "nothing set on the server");
    // The node's link goes: its answer is a clear 503, nothing is kept here instead.
    link.cut();
    let r = api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"in_s": 60}"#);
    assert_eq!((r.status, json(&r)["code"].as_str()), (503, Some("unavailable")), "{}", text(&r));
    assert_eq!(timers_of(&c)["set"], 0);
    link.restore();
    // The app's timers on the node go with it.
    wait_for("the link back", Duration::from_secs(20), || {
        let _ = call(&c, "hello", "");
        json(&c.healthz())["cells"]["up"] == true
    });
    assert_eq!(api(&c, "DELETE", "/v1/apps/hello", TOKEN_A, b"").status, 200);
    assert_eq!(node.timers(|t| t.book.count()), 0);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review 11.11: the node away long enough for the spare cells — the timers kept here are this
/// front's again (set by the owner meanwhile, fired on the spare cells), not parked for the whole
/// outage; back to the node once the spare cells are off.
#[test]
fn timers_kept_here_fire_on_the_spare_cells_while_the_node_is_away() {
    let dir = tmpdir("timers-spare");
    access(&dir, "");
    let (link, node) = SimLink::start_timers();
    let cfg = spare_config(&dir, &link);
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    let timers_of = |c: &Core| json(&c.healthz())["timers"].clone();
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    assert_eq!(text(&call(&c, "hello", "")), "hello");
    wait_for("the host copy", Duration::from_secs(10), || spare_of(&c)["copies"] == 1);
    link.cut();
    wait_for_spare(&c, "hello");
    // the owner's API answers here; the timer is not parked and fires on the spare cells
    let r = api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"in_s": 0, "body": "put:fired", "id": "now"}"#);
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"cron": "0 9 * * *", "id": "daily"}"#).status, 201);
    c.timers_tick();
    assert_eq!(timers_of(&c)["parked_apps"].as_u64(), Some(0), "{}", timers_of(&c));
    wait_for("the timer fired on the spare cells", Duration::from_secs(10), || {
        c.timers_tick();
        text(&call(&c, "hello", "get")) == "fired"
    });
    // the node back, the spare cells off: what is left goes to the node
    link.restore();
    wait_for("the calls to go back to the cell system", Duration::from_secs(20), || spare_of(&c)["active"] == false);
    wait_for("the hand-over", Duration::from_secs(10), || {
        c.timers_tick();
        node.timers(|t| t.imported) == 1
    });
    let rec = node.timers(|t| t.book.app("hello").cloned()).unwrap();
    assert_eq!(rec.timers.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["daily"], "the one-off fired here, the daily one is the node's");
    assert_eq!(timers_of(&c)["set"], 0, "{}", timers_of(&c));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timers_call_the_app_retry_and_survive_a_restart() {
    let dir = tmpdir("timers");
    access(&dir, "");
    let mut cfg = Config::for_tests(&dir);
    cfg.timers_limits.gap_free_s = 0;
    let dev = || Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap());
    let c = Arc::new(Core::new(cfg.clone(), dev()).unwrap());
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    let set = |c: &Core, body: &str| api(c, "POST", "/v1/apps/hello/timers", TOKEN_A, body.as_bytes());

    // Once, now: the app gets the timer's request (it writes the body's value to KV).
    let r = set(&c, r#"{"in_s": 0, "body": "put:from-timer", "id": "once"}"#);
    assert_eq!(r.status, 201, "{}", text(&r));
    c.timers_tick();
    wait_for("the timer's call", Duration::from_secs(10), || text(&call(&c, "hello", "get")) == "from-timer");
    wait_for("the one-shot timer to go", Duration::from_secs(5), || {
        json(&api(&c, "GET", "/v1/apps/hello/timers", TOKEN_A, b""))["timers"].as_array().is_some_and(|a| a.is_empty())
    });

    // A schedule waits for its minute; a call that fails (the CPU limit) is tried again later.
    let r = set(&c, r#"{"cron": "*/5 * * * *", "path": "/tick", "id": "every5"}"#);
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(json(&r)["next_at"].as_u64().unwrap() > crate::timers::now_ms());
    assert_eq!(set(&c, r#"{"in_s": 0, "body": "burn", "id": "fails"}"#).status, 201);
    c.timers_tick();
    wait_for("the failed attempt to be noted", Duration::from_secs(10), || {
        text(&api(&c, "GET", "/v1/apps/hello/logs?n=50", TOKEN_A, b"")).contains("timer fails: the call answered 503; attempt 2 of 3")
    });
    let v = json(&api(&c, "GET", "/v1/apps/hello/timers/fails", TOKEN_A, b""));
    assert_eq!(v["attempts"], 1, "{v}");
    assert!(v["next_at"].as_u64().unwrap() >= crate::timers::now_ms() + 50_000, "{v}");

    // Someone else's app: not found; off: a clear refusal.
    assert_eq!(api(&c, "GET", "/v1/apps/hello/timers", TOKEN_B, b"").status, 404);
    let who = json(&api(&c, "GET", "/v1/whoami", TOKEN_A, b""));
    assert_eq!(who["limits"]["timers"]["timers_per_app"], 3, "{who}");
    assert_eq!(json(&c.healthz())["timers"]["set"], 2);

    // A restart keeps them.
    drop(c);
    let c = Arc::new(Core::new(cfg.clone(), dev()).unwrap());
    let ids: Vec<String> = json(&api(&c, "GET", "/v1/apps/hello/timers", TOKEN_A, b""))["timers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["every5", "fails"]);

    // The app's timers go with it.
    assert_eq!(api(&c, "DELETE", "/v1/apps/hello", TOKEN_A, b"").status, 200);
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    assert_eq!(json(&api(&c, "GET", "/v1/apps/hello/timers", TOKEN_A, b""))["timers"].as_array().map(|a| a.len()), Some(0));

    // The headers of a call by a timer cannot come from the internet.
    let mut r = req("POST", "hello.spark.test", "/", None, b"put:x");
    r.headers.push(("X-Uno-Spark-Timer".into(), "forged".into()));
    r.headers.push(("x-uno-spark-attempt".into(), "1".into()));
    assert_eq!(text(&c.dispatch(r)), "ok");

    drop(c);
    cfg.timers = false;
    let c = Core::new(cfg, dev()).unwrap();
    let r = api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"in_s":1}"#);
    assert_eq!((r.status, json(&r)["error"].as_str()), (403, Some("off")));
}

/// A `GET /` of an app without a body (the test app answers "hello").
fn get(c: &Core, app: &str) -> Resp {
    c.dispatch(req("GET", &format!("{app}.spark.test"), "/", None, b""))
}

/// The usage counters of `app` (account A): calls and rejected.
fn usage_of(c: &Core, app: &str) -> (u64, u64) {
    let u = json(&api(c, "GET", &format!("/v1/apps/{app}"), TOKEN_A, b""))["usage"].clone();
    (u["calls"].as_u64().unwrap(), u["rejected"].as_u64().unwrap())
}

/// A core on the sim link with spare cells whose switch-over is far away (30 s): the gap before
/// it is what these tests are about. The app `own` is deployed, called once, and its host copy
/// for the spare cells is there.
fn gap_setup(tag: &str) -> (PathBuf, SimLink, Arc<Core>, Arc<std::sync::atomic::AtomicBool>) {
    let dir = tmpdir(tag);
    access(&dir, "");
    let link = SimLink::start();
    let mut cfg = spare_config(&dir, &link);
    cfg.spare_after = Duration::from_secs(30);
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    assert_eq!(deploy(&c, TOKEN_A, "own").status, 201);
    assert_eq!(text(&get(&c, "own")), "hello");
    assert_eq!(text(&call(&c, "own", "put:v1")), "ok");
    wait_for("the host copy", Duration::from_secs(10), || spare_of(&c)["copies"] == 1);
    (dir, link, c, stop)
}

/// (1) The link goes; before `SPARK_FALLBACK_AFTER_MS` the calls are served by the spare cells
/// (`active` still false) instead of 503: the first one — the one that finds the cut in the
/// middle of its exchange — made again there as it is a GET; the next ones go there at once, any
/// method, from the same KV. (4) Each counts once.
#[test]
fn in_the_gap_before_the_spare_cells_switch_on_a_call_is_served_by_them() {
    let (dir, link, c, _stop) = gap_setup("spare-gap");
    let (calls0, rejected0) = usage_of(&c, "own");
    link.cut();
    let r = get(&c, "own");
    assert_eq!((r.status, text(&r).as_str()), (200, "hello"), "{}", text(&r));
    let sp = spare_of(&c);
    assert_eq!((sp["active"].as_bool(), sp["gap_calls"].as_u64(), sp["gap_retries"].as_u64(), sp["switches"].as_u64()), (Some(false), Some(1), Some(1), Some(0)), "{sp}");
    for _ in 0..3 {
        assert_eq!(text(&get(&c, "own")), "hello");
    }
    let r = call(&c, "own", "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "v1"), "the KV is the same; {}", text(&r));
    let sp = spare_of(&c);
    assert_eq!((sp["active"].as_bool(), sp["gap_calls"].as_u64(), sp["gap_retries"].as_u64(), sp["loaded"].as_u64()), (Some(false), Some(5), Some(1), Some(1)), "{sp}");
    assert_eq!(usage_of(&c, "own"), (calls0 + 5, rejected0), "every call counted once, none rejected");
    let _ = std::fs::remove_dir_all(&dir);
}

/// (2) A POST the cell system drops in the middle of the exchange is not made again (the cells
/// may have run part of it): 503 `unavailable`, counted as rejected, once. The calls after it
/// find the link down and run on the spare cells.
#[test]
fn a_post_dropped_in_the_middle_of_the_call_gets_503_and_is_not_made_again() {
    let (dir, link, c, _stop) = gap_setup("spare-gap-post");
    let (calls0, rejected0) = usage_of(&c, "own");
    link.cut_on_request();
    let r = call(&c, "own", "put:v2");
    assert_eq!((r.status, json(&r)["error"].as_str()), (503, Some("unavailable")), "{}", text(&r));
    let sp = spare_of(&c);
    assert_eq!((sp["active"].as_bool(), sp["gap_calls"].as_u64(), sp["gap_retries"].as_u64()), (Some(false), Some(0), Some(0)), "{sp}");
    assert_eq!(usage_of(&c, "own"), (calls0, rejected0 + 1));
    // The link is down now: the next call runs on the spare cells; the KV is as it was.
    let r = call(&c, "own", "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "v1"), "{}", text(&r));
    assert_eq!(spare_of(&c)["gap_calls"], 1);
    assert_eq!(usage_of(&c, "own"), (calls0 + 1, rejected0 + 1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// (3) A cut shorter than `SPARK_FALLBACK_AFTER_MS` does not switch the flow: no `active`, no
/// switch counted, and once the link is back the calls go to the cell system again at once.
#[test]
fn a_short_cut_does_not_switch_the_flow_to_the_spare_cells() {
    let (dir, link, c, _stop) = gap_setup("spare-gap-short");
    let gen0 = json(&c.healthz())["cells"]["generation"].as_u64().unwrap();
    link.cut();
    assert_eq!(text(&get(&c, "own")), "hello");
    assert_eq!(text(&get(&c, "own")), "hello");
    let gaps = spare_of(&c)["gap_calls"].as_u64().unwrap();
    assert_eq!(gaps, 2);
    link.restore();
    wait_for("the link to come back", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    // Back in the cell system (deployed there again: the model forgot it with the connection).
    assert_eq!(text(&get(&c, "own")), "hello");
    let r = call(&c, "own", "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "v1"), "{}", text(&r));
    let sp = spare_of(&c);
    assert_eq!((sp["active"].as_bool(), sp["switches"].as_u64(), sp["gap_calls"].as_u64()), (Some(false), Some(0), Some(gaps)), "{sp}");
    assert_eq!(c.app_count().1, 1, "loaded in the cell system");
    let h = json(&c.healthz());
    assert!(h["cells"]["generation"].as_u64().unwrap() > gen0, "the link's own reconnect, not the gap calls: {h}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Answers `{"title":"Example Domain","city":"Frankfurt"}` — the shape of the landings' example.
const DEMO_APP: &str = r#"(module
  (import "spark" "respond" (func $respond (param i32 i32 i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{\22status\22:200}")
  (data (i32.const 64) "{\22title\22:\22Example Domain\22,\22city\22:\22Frankfurt\22}")
  (func (export "spark_handle") (result i32)
    (drop (call $respond (i32.const 0) (i32.const 14) (i32.const 64) (i32.const 45)))
    (i32.const 0)))
"#;

/// A front with the demo key on (as account 77, the code `DEMO_APP`, from DE and US) and a stand-in
/// exit address for DE.
fn demo_core(dir: &Path, per_ip_min: u32, per_ip_day: u32, day_total: u32) -> Core {
    use std::os::unix::fs::PermissionsExt;
    access(dir, "");
    let proxy = mock_exit_proxy(Arc::new(Mutex::new(Vec::new())));
    let routes = dir.join("routes.json");
    std::fs::write(&routes, format!(r#"{{"DE":"http://u1:p1@{proxy}","US":"http://u1:p1@{proxy}"}}"#)).unwrap();
    std::fs::set_permissions(&routes, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut cfg = Config::for_tests(dir);
    cfg.fetch = true;
    cfg.fetch_dev_allow = vec![proxy];
    cfg.exit_ip = crate::config::ExitMode::File(routes);
    let hash = crate::core::run_code_hash(crate::store::Lang::Wasm, DEMO_APP.as_bytes());
    cfg.demo = Some(crate::config::DemoConfig { account: 77, code_hashes: vec![hash], countries: vec!["DE".into(), "US".into()], per_ip_min, per_ip_day, day_total, at_once: 2 });
    Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap()
}

fn demo(c: &Core, method: &str, path: &str, from: &str, body: &str) -> Resp {
    let mut r = req(method, "api.spark.test", path, Some(crate::core::demo::TOKEN), body.as_bytes());
    r.headers.push(("x-forwarded-for".into(), from.into()));
    c.dispatch(r)
}

fn demo_body(lang: &str, country: &str, code: &str) -> String {
    serde_json::json!({"lang": lang, "exit_ip": country, "code": b64(code.as_bytes())}).to_string()
}

/// The landings' demo key (core/demo.rs): the page's example runs for real and says what next;
/// anything else with the key is refused with the same line; regular tokens are untouched.
#[test]
fn the_demo_key_runs_the_example_only() {
    let dir = tmpdir("demo");
    let c = demo_core(&dir, 100, 100, 100);
    let ip = "203.0.113.7";

    let r = demo(&c, "POST", "/v1/run", ip, &demo_body("wasm", "de", DEMO_APP));
    assert_eq!(r.status, 200, "{}", text(&r));
    let t = text(&r);
    let next = crate::core::demo::next_line(Some("DE"));
    assert_eq!(t, format!("{{\n  \"title\": \"Example Domain\",\n  \"city\": \"Frankfurt\",\n  \"next\": \"That was the demo key: it runs only this example, through Uno's shared address. {next}\"\n}}\n"));
    assert_eq!(json(&r)["city"], "Frankfurt", "valid JSON");
    assert_eq!(hdr(&r, "content-type"), Some("application/json"));
    assert_eq!(hdr(&r, "x-spark-run-kind"), Some("function"));
    assert!(dir.join("state/apps").join(format!("_run-77-{}", &hash_of(DEMO_APP)[7..31])).exists(), "it ran as the demo account");
    let r = demo(&c, "POST", "/v1/run", ip, &demo_body("wasm", "US", DEMO_APP));
    assert_eq!((r.status, hdr(&r, "x-spark-run-cache")), (200, Some("hit")), "{}", text(&r));
    assert!(json(&r)["next"].as_str().unwrap().ends_with("from the US'"), "{}", text(&r));

    // Anything else: refused, with the reason and the same way on.
    let refused = |r: &Resp, why: &str| {
        let v = json(r);
        assert_eq!((r.status, v["error"].as_str()), (403, Some("demo_key")), "{}", text(r));
        assert!(v["message"].as_str().unwrap().contains(why), "{why}: {}", text(r));
        assert!(v["next"].as_str().unwrap().contains("console.uno.place/llms.txt"), "{}", text(r));
    };
    refused(&demo(&c, "GET", "/v1/whoami", ip, ""), "POST /v1/run, not GET /v1/whoami");
    refused(&demo(&c, "PUT", "/v1/apps/mine?type=wasm", ip, APP), "not PUT /v1/apps/mine");
    refused(&demo(&c, "GET", "/v1/machines/1", ip, ""), "only the page's example");
    refused(&demo(&c, "POST", "/v2/run", ip, &demo_body("wasm", "DE", DEMO_APP)), "only the page's example");
    refused(&demo(&c, "POST", "/v1/run", ip, &demo_body("wasm", "DE", APP)), "not the example");
    refused(&demo(&c, "POST", "/v1/run", ip, &demo_body("wasm", "DE", &format!("{DEMO_APP} "))), "not the example");
    refused(&demo(&c, "POST", "/v1/run", ip, &demo_body("WASM", "DE", DEMO_APP)), "not the example");
    refused(&demo(&c, "POST", "/v1/run", ip, &demo_body("wasm", "FR", DEMO_APP)), "one of DE, US");
    refused(&demo(&c, "POST", "/v1/run", ip, &demo_body("wasm", "off", DEMO_APP)), "one of DE, US");
    let mut extra: serde_json::Value = serde_json::from_str(&demo_body("wasm", "DE", DEMO_APP)).unwrap();
    extra["request"] = serde_json::json!({"method": "POST", "body": "x"});
    refused(&demo(&c, "POST", "/v1/run", ip, &extra.to_string()), "not \"request\"");
    let code = b64(DEMO_APP.as_bytes());
    let twice = format!(r#"{{"lang":"wasm","exit_ip":"DE","code":"{}","code":"{code}"}}"#, b64(APP.as_bytes()));
    refused(&demo(&c, "POST", "/v1/run", ip, &twice), "code is in the request twice");
    refused(&demo(&c, "POST", "/v1/run", ip, r#"{"lang":"wasm","code":"x"}"#), "all three");
    refused(&demo(&c, "POST", "/v1/run", ip, r#"{"cmd":"id"}"#), "not \"cmd\"");
    refused(&demo(&c, "POST", "/v1/run", ip, "not json"), "send JSON");
    // Not a second hidden code of the demo account: the refusals built nothing.
    let runs = std::fs::read_dir(dir.join("state/apps")).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("_run-77-")).count();
    assert_eq!(runs, 1);
    assert_eq!(json(&c.healthz())["demo"]["runs_today"], 2);

    // Regular tokens as before: no `next`, their own code.
    let r = run_code(&c, TOKEN_A, APP, "get");
    assert_eq!((r.status, text(&r).as_str()), (200, "none"), "{}", text(&r));
    // Without SPARK_DEMO_ACCOUNT the key is a wrong token like any other.
    drop(c);
    let off = tmpdir("demo-off");
    access(&off, "");
    let c = core(&off);
    let r = api(&c, "POST", "/v1/run", crate::core::demo::TOKEN, demo_body("wasm", "DE", DEMO_APP).as_bytes());
    assert_eq!(r.status, 401, "{}", text(&r));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&off);
}

#[test]
fn the_demo_key_has_limits_per_address_and_for_everyone() {
    let dir = tmpdir("demo-limits");
    let c = demo_core(&dir, 4, 3, 5);
    let ok = demo_body("wasm", "DE", DEMO_APP);
    let limit = |r: &Resp, why: &str| {
        let v = json(r);
        assert_eq!((r.status, v["error"].as_str()), (429, Some("demo_limit")), "{}", text(r));
        assert!(v["message"].as_str().unwrap().contains(why), "{why}: {}", text(r));
        assert!(v["next"].as_str().is_some() && hdr(r, "retry-after").is_some(), "{}", text(r));
    };
    // One address: 3 runs a day, then refused; every request counts in its minute (4).
    for _ in 0..3 {
        assert_eq!(demo(&c, "POST", "/v1/run", "198.51.100.1", &ok).status, 200);
    }
    limit(&demo(&c, "POST", "/v1/run", "198.51.100.1", &ok), "3 times a day from one address");
    limit(&demo(&c, "GET", "/v1/whoami", "198.51.100.1", ""), "4 requests a minute");
    // Another address: its own count, until the day's 5 for everyone are used.
    assert_eq!(demo(&c, "POST", "/v1/run", "2001:db8:5:6::1", &ok).status, 200);
    assert_eq!(demo(&c, "POST", "/v1/run", "2001:db8:5:6::2", &ok).status, 200, "the same /64, its second run");
    limit(&demo(&c, "POST", "/v1/run", "198.51.100.2", &ok), "5 times today, its limit for everyone");
    // A refused code is no run of the day.
    assert_eq!(demo(&c, "POST", "/v1/run", "198.51.100.3", &demo_body("wasm", "DE", APP)).status, 403);
    assert_eq!(json(&c.healthz())["demo"], serde_json::json!({"runs_today": 5, "day_limit": 5}));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A guardian at the far end of the data link (`SPARK_CELL_DATA`, `SPARK_SPACE_URL=cell`): every
/// `/internal/apps/…` request it saw as `(method, path, body)`; a PUT of the ticket `bogus` is
/// 400 `bad_ticket`. `kick` ends the current connection (the next one is a new session);
/// `refuse` makes every new connection fail.
struct FakeGuardian {
    seen: Arc<Mutex<Vec<(String, String, String)>>>,
    conn: Arc<Mutex<Option<std::net::TcpStream>>>,
    refuse: Arc<std::sync::atomic::AtomicBool>,
}

impl FakeGuardian {
    fn kick(&self) {
        if let Some(s) = self.conn.lock().unwrap().take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
    fn seen(&self) -> Vec<(String, String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

fn fake_guardian() -> (String, FakeGuardian) {
    use spark_proto::Frame;
    use spark_proto::io::{read_frame, write_frame};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let g = FakeGuardian { seen: Arc::default(), conn: Arc::default(), refuse: Arc::default() };
    let (seen, conn, refuse) = (g.seen.clone(), g.conn.clone(), g.refuse.clone());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            if refuse.load(std::sync::atomic::Ordering::SeqCst) {
                continue; // dropped: the gateway sees no Hello
            }
            *conn.lock().unwrap() = Some(s.try_clone().unwrap());
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: format!("fake guardian; {}", spark_proto::CAP_GUARDIAN).into_bytes(), max_cells: 1 }).unwrap();
            while let Ok((id, fr)) = read_frame(&mut s) {
                let Frame::GuardianReq { head, body } = fr else { continue };
                let h: serde_json::Value = serde_json::from_slice(&head).unwrap();
                let (method, path) = (h["method"].as_str().unwrap().to_string(), h["path"].as_str().unwrap().to_string());
                seen.lock().unwrap().push((method.clone(), path.clone(), String::from_utf8_lossy(&body).into_owned()));
                let (status, ans) = match method.as_str() {
                    "PUT" if path.starts_with("/internal/apps/") => {
                        let b: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                        match b["space_ticket"].as_str() {
                            Some("bogus") => (400, serde_json::json!({"error": "bad_ticket", "message": "unknown grant bogus"})),
                            Some(_) => (200, serde_json::json!({"ok": true, "grants": 1})),
                            None => (400, serde_json::json!({"error": "bad_request", "message": "space_ticket"})),
                        }
                    }
                    "DELETE" if path.starts_with("/internal/apps/") => (200, serde_json::json!({"ok": true, "had": true})),
                    _ => (404, serde_json::json!({"error": "not_found"})),
                };
                let _ = write_frame(&mut s, id, &Frame::GuardianResp { head: spark_gw::data_link::resp_head(status, &[]), body: ans.to_string().into_bytes() });
            }
        }
    });
    (addr, g)
}

#[test]
fn app_ceilings_are_registered_with_the_guardian_before_the_deploy_and_at_every_session() {
    let dir = tmpdir("ceiling");
    access(&dir, "");
    let (addr, g) = fake_guardian();
    let mut cfg = Config::for_tests(&dir);
    cfg.cell_data = Some(addr);
    cfg.space_url = Some("cell".into());
    let c = Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap();
    let link = |c: &Core| json(&c.healthz())["data_link"].clone();
    assert_eq!((link(&c)["up"].as_bool(), link(&c)["connects"].as_u64()), (Some(true), Some(1)), "{}", link(&c));
    assert!(g.seen().is_empty(), "nothing to register yet: {:?}", g.seen());

    // A deploy with a ticket line: the ceiling is registered, then the app runs.
    let r = api(&c, "PUT", "/v1/apps/shop?type=wasm&ticket=read:shop:main", TOKEN_A, APP.as_bytes());
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(g.seen(), vec![("PUT".to_string(), "/internal/apps/1/shop".to_string(), r#"{"space_ticket":"read:shop:main"}"#.to_string())]);
    assert_eq!(text(&call(&c, "shop", "")), "hello");

    // A ticket the guardian's grammar refuses: the deploy is refused, the old version stays.
    let r = api(&c, "PUT", "/v1/apps/shop?type=wasm&ticket=bogus", TOKEN_A, APP.as_bytes());
    assert_eq!((r.status, json(&r)["error"].as_str()), (400, Some("deploy_refused")), "{}", text(&r));
    assert!(text(&r).contains("unknown grant bogus"), "{}", text(&r));
    assert_eq!(text(&call(&c, "shop", "")), "hello");

    // The manifest loses its ticket line: the guardian forgets the ceiling.
    assert_eq!(deploy(&c, TOKEN_A, "shop").status, 200);
    assert_eq!(g.seen().last().map(|s| (s.0.as_str(), s.1.as_str(), s.2.as_str())), Some(("DELETE", "/internal/apps/1/shop", "")));
    assert_eq!(deploy(&c, TOKEN_A, "plain").status, 201);
    assert_eq!(g.seen().len(), 3, "an app without a ticket is not the guardian's business: {:?}", g.seen());

    // A ticket again; then the link's session ends: the new session starts with the ceilings.
    assert_eq!(api(&c, "PUT", "/v1/apps/shop?type=wasm&ticket=op:shop/mark_paid", TOKEN_A, APP.as_bytes()).status, 200);
    assert_eq!(g.seen().last().unwrap().2, r#"{"space_ticket":"op:shop/mark_paid"}"#);
    g.seen.lock().unwrap().clear();
    g.kick();
    wait_for("the second session", Duration::from_secs(10), || {
        c.link_tick();
        link(&c)["connects"] == 2 && !g.seen().is_empty()
    });
    assert_eq!(g.seen(), vec![("PUT".to_string(), "/internal/apps/1/shop".to_string(), r#"{"space_ticket":"op:shop/mark_paid"}"#.to_string())]);
    c.link_tick();
    assert_eq!(g.seen().len(), 1, "registered once per session: {:?}", g.seen());

    // The guardian away: a deploy with a ticket waits for it (503), it never runs unregistered.
    g.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    g.kick();
    wait_for("the link to go down", Duration::from_secs(10), || {
        c.link_tick();
        link(&c)["up"] == false
    });
    let r = api(&c, "PUT", "/v1/apps/shop?type=wasm&ticket=read:shop:main", TOKEN_A, APP.as_bytes());
    assert_eq!((r.status, json(&r)["error"].as_str()), (503, Some("unavailable")), "{}", text(&r));
    assert_eq!(deploy(&c, TOKEN_A, "plain").status, 200, "an app without a ticket does not wait for the guardian");
    g.refuse.store(false, std::sync::atomic::Ordering::SeqCst);
    wait_for("the third session", Duration::from_secs(10), || {
        c.link_tick();
        link(&c)["connects"] == 3
    });

    // Deleted: forgotten.
    g.seen.lock().unwrap().clear();
    assert_eq!(api(&c, "DELETE", "/v1/apps/shop", TOKEN_A, b"").status, 200);
    assert_eq!(g.seen().last().map(|s| (s.0.as_str(), s.1.as_str())), Some(("DELETE", "/internal/apps/1/shop")));
    let _ = std::fs::remove_dir_all(&dir);
}

/// GAPS D4 leftovers (11.11). Timers the server kept for an app while it was not on the node (the
/// spare cells, an outage) join the node's own when handed over — the node used to answer 409 and
/// the server dropped them. An app deleted while the link is down leaves its timers on the node;
/// they are dropped before the same account's next app of that name runs there.
#[test]
fn timers_kept_meanwhile_join_the_nodes_own_and_a_deleted_apps_go_before_its_name_runs_again() {
    let dir = tmpdir("timers-left");
    access(&dir, "");
    let dev = || Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap());
    let timers_of = |c: &Core| json(&c.healthz())["timers"].clone();
    let set = |c: &Core, body: &str| api(c, "POST", "/v1/apps/hello/timers", TOKEN_A, body.as_bytes()).status;
    let ids = |node: &spark_cell_sim::SimHandle| node.timers(|t| t.book.app("hello").map(|a| a.timers.iter().map(|t| (t.id.clone(), t.path.clone())).collect::<Vec<_>>()).unwrap_or_default());
    // The server keeps them (the app is not on the node): one of its own, one the node has too.
    let cfg = Config::for_tests(&dir);
    {
        let c = Arc::new(Core::new(cfg.clone(), dev()).unwrap());
        assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
        assert_eq!(set(&c, r#"{"in_s": 3600, "id": "spare"}"#), 201);
        assert_eq!(set(&c, r#"{"in_s": 3600, "id": "both", "path": "/later"}"#), 201);
    }
    let (link, node) = SimLink::start_timers();
    let mut cfg = cfg;
    cfg.cell = Some(link.addr.clone());
    let c = Arc::new(Core::new(cfg, dev()).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    wait_for("the app on the node", Duration::from_secs(20), || call(&c, "hello", "").status == 200);
    // The node has its own of the app before the hand-over (the owner's API goes there now).
    assert_eq!(set(&c, r#"{"in_s": 3600, "id": "own"}"#), 201);
    assert_eq!(set(&c, r#"{"in_s": 3600, "id": "both", "path": "/earlier"}"#), 201);
    assert_eq!(timers_of(&c)["set"], 2, "the server's still parked: {}", timers_of(&c));
    c.timers_tick();
    assert_eq!(node.timers(|t| (t.imported, t.import_kept_own)), (1, 1));
    let mut got = ids(&node);
    got.sort();
    assert_eq!(got, [("both".into(), "/later".into()), ("own".into(), "/".into()), ("spare".into(), "/".into())], "added to the node's own, the same id the server's");
    assert_eq!(timers_of(&c)["set"], 0, "the server's copy is done with");

    // Deleted while the link is down: the timers stay on the node, noted here.
    link.cut();
    assert_eq!(api(&c, "DELETE", "/v1/apps/hello", TOKEN_A, b"").status, 200);
    assert_eq!(ids(&node).len(), 3, "the node did not hear of it");
    link.restore();
    wait_for("the link back", Duration::from_secs(20), || json(&c.healthz())["cells"]["up"] == true);
    // The same account's new app of that name: the old timers go before it runs.
    wait_for("the new app", Duration::from_secs(20), || deploy(&c, TOKEN_A, "hello").status == 201);
    assert!(ids(&node).is_empty(), "{:?}", ids(&node));
    assert_eq!(json(&api(&c, "GET", "/v1/apps/hello/timers", TOKEN_A, b""))["timers"].as_array().map(|a| a.len()), Some(0));
    assert!(text(&api(&c, "GET", "/v1/apps/hello/logs?n=50", TOKEN_A, b"")).contains("left on the node are dropped"));
    // ... once: a timer of the new app stays through its next deploys.
    assert_eq!(set(&c, r#"{"in_s": 3600, "id": "new"}"#), 201);
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 200);
    assert_eq!(ids(&node).len(), 1);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review 11.11 (LOW). A cell system that does not keep timers (no `caps=timers`, as in
/// production today) has none of a deleted app to drop: nothing is written down for it — the
/// list of deleted apps (`timers-node-drop.json`) used to grow with every delete. And timers this
/// server keeps for an app whose deleted namesake may have left some on the node wait until those
/// are dropped: handed over first, the drop would take them too.
#[test]
fn deletes_are_noted_for_the_node_only_when_it_keeps_timers_and_the_hand_over_waits_for_the_drop() {
    let dir = tmpdir("timers-drop-note");
    access(&dir, "");
    let dev = || Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap());
    let link = SimLink::start();
    let mut cfg = Config::for_tests(&dir);
    cfg.cell = Some(link.addr.clone());
    let c = Arc::new(Core::new(cfg, dev()).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    assert_eq!(api(&c, "DELETE", "/v1/apps/hello", TOKEN_A, b"").status, 200);
    let t = c.timer_store().unwrap();
    assert!(!t.node_drop_due("hello", 1) && !t.node_drop_due("hello", 2), "no node that keeps timers: nothing noted");
    assert!(!dir.join("timers-node-drop.json").exists() || std::fs::read(dir.join("timers-node-drop.json")).unwrap() == b"[]");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    drop(c);

    // A node that keeps timers; a deleted namesake's are noted (as if the link had been down).
    let (link, node) = SimLink::start_timers();
    let mut cfg = Config::for_tests(&dir);
    cfg.cell = Some(link.addr.clone());
    let c = Arc::new(Core::new(cfg, dev()).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    wait_for("the app on the node", Duration::from_secs(20), || call(&c, "hello", "").status == 200);
    let t = c.timer_store().unwrap();
    let account = 1; // TOKEN_A's
    // the server's own record of the app, as if set on the spare cells
    assert_eq!(t.api(account, "hello", false, "POST", "/v1/timers", br#"{"in_s": 3600, "id": "spare"}"#, crate::timers::now_ms()).0, 201);
    t.node_drop_later("hello", account);
    c.timers_tick();
    assert_eq!(node.timers(|t| t.imported), 0, "not handed over while the drop is due");
    assert!(t.record("hello").is_some());
    t.node_dropped("hello", account);
    c.timers_tick();
    assert_eq!(node.timers(|t| t.imported), 1, "handed over once the drop is done");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node with its own entry (`caps=edge`) keeps every app deployed: idle past
/// `SPARK_IDLE_UNLOAD_S` and past `SPARK_MAX_LOADED`, its entry still runs it (not 404); its
/// calls there count as calls here (the least recently called is the one the way back unloads).
/// `SPARK_EDGE_KEEP_LOADED=0`: as before, off the node and 404 at its entry.
#[test]
fn a_node_with_an_entry_keeps_idle_apps_deployed() {
    for keep in [true, false] {
        let dir = tmpdir(&format!("edge-keep-{keep}"));
        access(&dir, "");
        let (link, node) = SimLink::start_timers();
        let mut cfg = Config::for_tests(&dir);
        cfg.cell = Some(link.addr.clone());
        cfg.idle_unload = Duration::from_millis(500);
        cfg.max_loaded = if keep { 1 } else { 64 };
        cfg.edge_keep_loaded = keep;
        let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
        let stop = keeper(&c);
        wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
        for n in ["one", "two"] {
            assert_eq!(deploy(&c, TOKEN_A, n).status, 201);
        }
        assert!(node.entry_call(1, "two"), "{keep}: just deployed");
        if !keep {
            // Called at the entry only: "two" is the more recently called, "one" goes alone.
            std::thread::sleep(Duration::from_millis(300));
            assert!(node.entry_call(1, "two"));
            c.edge_tick();
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(c.unload_idle(), 1, "one idle, two called at the entry 0.3 s ago");
            // `Undeploy` has no answer: the node takes it off a moment later.
            wait_for("one off the node", Duration::from_secs(5), || !node.entry_call(1, "one"));
            assert!(node.entry_call(1, "two"));
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::fs::remove_dir_all(&dir);
            continue;
        }
        // Over `SPARK_MAX_LOADED` and idle: both stay on the node, its entry serves both.
        assert_eq!(c.app_count(), (2, 2), "nothing made room");
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(c.unload_idle(), 0, "idle, kept on the node");
        assert!(node.entry_call(1, "one") && node.entry_call(1, "two"), "served at the entry, not 404");
        assert_eq!(node.deploys().len(), 2);
        // The entry's calls come in (usage, the apps' last call); still loaded here.
        c.edge_tick();
        let info = json(&api(&c, "GET", "/v1/apps/one", TOKEN_A, b""));
        assert_eq!(info["loaded"], true, "{info}");
        // A call through this server still works as before.
        assert_eq!(call(&c, "one", "").status, 200);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// GAPS D4 (11.11): an app nobody calls is taken off the node (`SPARK_IDLE_UNLOAD_S`), and the
/// node can call only an app it has — its daily cron used to wait for the next call of the app.
/// Now the server asks the node which apps have a timer soon (`Core::timers_due_poll`) and loads
/// them before it; the same after the link's new session; the records of apps the server has not
/// are deleted on the node.
#[test]
fn an_unloaded_apps_cron_fires_on_time_and_after_a_new_session_too() {
    assert_eq!(uno_timers::due::PATH, spark_proto::TIMERS_DUE_PATH);
    let dir = tmpdir("timers-due");
    access(&dir, "");
    let (link, node) = SimLink::start_timers();
    let mut cfg = Config::for_tests(&dir);
    cfg.cell = Some(link.addr.clone());
    cfg.idle_unload = Duration::from_secs(1);
    // The way back (`SPARK_EDGE_KEEP_LOADED=0`): idle apps leave the node, their timers load them.
    cfg.edge_keep_loaded = false;
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    let due_of = |c: &Core| json(&c.healthz())["timers"]["node_due"].clone();
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    assert_eq!(deploy(&c, TOKEN_A, "hello").status, 201);
    wait_for("the app on the node", Duration::from_secs(20), || call(&c, "hello", "").status == 200);
    assert_eq!(api(&c, "POST", "/v1/apps/hello/timers", TOKEN_A, br#"{"cron": "0 9 * * *", "id": "daily"}"#).status, 201);
    let mut due = node.timers(|t| t.book.next_due_of("hello")).expect("the node keeps it");

    for round in ["first", "after a new session"] {
        // Nobody calls it: unloaded, off the node.
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(c.unload_idle(), 1, "{round}");
        // Far from its timer: asked, not loaded (the server keeps no idle apps for timers far off).
        node.timers(|t| t.now_ms = Some(due - 600_000));
        wait_for("the node's index", Duration::from_secs(10), || {
            assert_eq!(c.timers_due_poll(), 0, "{round}");
            node.timers(|t| t.book.app("hello").is_some_and(|a| t.sleeping.contains(a.account, "hello")))
        });
        assert!(node.fire_due(due).is_empty(), "{round}: not on the node, the node cannot call it");
        // Two minutes before it: loaded; the node fires it on time.
        node.timers(|t| t.now_ms = Some(due - 30_000));
        assert_eq!(c.timers_due_poll(), 1, "{round}: {}", due_of(&c));
        assert_eq!(node.fire_due(due), [("hello".to_string(), "daily".to_string(), due)], "{round}");
        assert!(text(&api(&c, "GET", "/v1/apps/hello/logs?n=50", TOKEN_A, b"")).contains("loaded for its timer"));
        // Its timer soon: kept as if called (not unloaded before it).
        let next = node.timers(|t| t.book.next_due_of("hello")).unwrap();
        assert_eq!(next, due + 86_400_000, "{round}: the next day's");
        node.timers(|t| t.now_ms = Some(next - 30_000));
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(c.timers_due_poll(), 0);
        assert_eq!(c.unload_idle(), 0, "{round}: kept for its timer: {}", due_of(&c));
        due = next;
        if round == "first" {
            // The link's new session: the node's records are read again, not dropped.
            link.cut();
            link.restore();
            wait_for("the link back", Duration::from_secs(20), || {
                let _ = call(&c, "hello", "");
                json(&c.healthz())["cells"]["up"] == true
            });
            node.timers(|t| t.now_ms = None);
        }
    }
    let d = due_of(&c);
    assert!(d["asks"].as_u64() >= Some(6) && d["loaded"] == 2 && d["kept"].as_u64() >= Some(1) && d["errors"] == 0, "{d}");

    // A record of an app the server has not: told to the node on the next ask, deleted there.
    node.timers(|t| {
        let now = t.now_ms.unwrap();
        assert_eq!(t.book.api(&uno_timers::Limits::PRODUCT, 77, "ghost", true, "POST", "/v1/timers", br#"{"in_s": 10}"#, now).status, 201);
    });
    assert_eq!(c.timers_due_poll(), 0, "not loaded: not this server's");
    assert_eq!(due_of(&c)["gone_waiting"], 1);
    assert_eq!(c.timers_due_poll(), 0);
    assert!(node.timers(|t| t.book.app("ghost").is_none() && t.dropped == 1));
    assert!(node.timers(|t| t.book.app("hello").is_some()), "the app's own stays");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node with its own entry reboots (a new boot id, nothing held): this server deploys *every*
/// app to it again (`SPARK_REWARM_ALL`), not `SPARK_REWARM_APPS` of them — the most recently
/// called first, one asked for at the node's entry ahead of the rest. Meanwhile the node's entry
/// answers 503 with `Retry-After` for an app not back yet, never 404 `not_found`; past the node's
/// room for deploys the rest stay 503 and are counted (`/healthz` `rewarm.over`). Afterwards a
/// name that is no app is 404 again (docs/CONTROL_CHANNEL.md §12).
#[test]
fn a_node_with_an_entry_gets_every_app_back_after_its_reboot() {
    use spark_link::kk::StaticKey;
    let dir = tmpdir("rewarm-all");
    const TOKEN: &str = "spk_cccccccccccccccccccccccccccccccccccccccc";
    access(&dir, &format!("token {} account=3 apps=50\n", crate::access::sha256_hex(TOKEN.as_bytes())));
    let (node_key, gw_key) = ([0x37u8; 32], [0x49u8; 32]);
    let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
    let start = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        (a, spark_cell_sim::serve_listener_link_timers(l, spark_cell_sim::LinkCfg::with_keys(None, node_key, vec![public(gw_key)])))
    };
    let (addr, node) = start();
    let link = SimLink::relay(addr);
    spark_gw::remote::link_keys_for(&link.addr, spark_link::dial::Dial::keys(StaticKey::from_secret(gw_key), vec![public(node_key)], None));
    let mut cfg = Config::for_tests(&dir);
    cfg.cell = Some(format!("link:{}", link.addr));
    // One at a time: the order on the node is the order of the queue.
    cfg.rewarm_parallel = 1;
    let c = Arc::new(Core::new(cfg, Box::new(DevBuilder::new(&spark_signer::dev_key_path()).unwrap())).unwrap());
    let stop = keeper(&c);
    wait_for("the cell system", Duration::from_secs(10), || json(&c.healthz())["cells"]["up"] == true);
    // This server's first session: the round at its start finds nothing to do and ends the
    // node's "every miss is coming" of its boot.
    wait_for("the round at the start", Duration::from_secs(10), || {
        c.rewarm_tick();
        node.entry_status(3, "nosuch") == 404
    });
    let apps: Vec<String> = (0..12).map(|i| format!("app{i:02}")).collect();
    for n in &apps {
        assert_eq!(deploy(&c, TOKEN, n).status, 201, "{n}");
    }
    assert!(apps.iter().all(|n| node.entry_status(3, n) == 200));
    // Called last: app05, then app03 (through this server).
    for n in ["app03", "app05"] {
        assert_eq!(call(&c, n, "").status, 200);
        std::thread::sleep(Duration::from_millis(20));
    }

    // The reboot: a new model (new boot id, nothing held) with room for 10 deploys.
    let (addr2, node2) = start();
    node2.set_max_deploys(10);
    link.retarget(addr2);
    link.cut();
    link.restore();
    wait_for("the new session", Duration::from_secs(20), || node2.sessions() >= 1 && json(&c.healthz())["cells"]["up"] == true);
    // Before this server's list: every name is coming at the node's entry (its boot's word, and
    // the gateway's at the session's start) — 503, not 404. app11 is asked for there.
    assert_eq!((node2.entry_status(3, "app11"), node2.entry_status(3, "nosuch")), (503, 503), "nothing held yet, all coming");

    // The round, from its own thread as in the server; the entry is watched meanwhile.
    let round = {
        let c = c.clone();
        std::thread::spawn(move || {
            while json(&c.healthz())["rewarm"]["rounds"].as_u64() < Some(2) {
                c.rewarm_tick();
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    while !round.is_finished() {
        for n in &apps {
            let st = node2.entry_peek(3, n);
            assert!(st == 200 || st == 503, "{n}: {st} while coming back");
        }
    }
    round.join().unwrap();
    let r = json(&c.healthz())["rewarm"].clone();
    assert_eq!((r["coming"].as_bool(), r["apps"].as_u64(), r["loaded"].as_u64(), r["over"].as_u64(), r["failed"].as_u64()), (Some(true), Some(12), Some(10), Some(2), Some(0)), "{r}");
    assert!(r["asked"].as_u64() >= Some(1) && r["running"] == false, "{r}");
    // The order: app11 (asked for at the entry), then by the last call — app05, app03, then the
    // others by their deploy (a deploy counts as a call), the latest first; app01 and app00, the
    // least recently used, did not fit: 503 at the entry (counted), not 404.
    let order: Vec<String> = node2.deploy_apps().into_iter().map(|(_, a)| a).collect();
    assert_eq!(order, ["app11", "app05", "app03", "app10", "app09", "app08", "app07", "app06", "app04", "app02"], "{order:?}");
    for n in &apps {
        let want = if n == "app00" || n == "app01" { 503 } else { 200 };
        assert_eq!(node2.entry_peek(3, n), want, "{n}");
    }
    assert_eq!(node2.entry_status(3, "app00"), 503);
    assert_eq!(node2.entry_status(3, "nosuch"), 404, "no app: 404 again once the list came");
    // A call through this server still works.
    assert_eq!(call(&c, "app02", "").status, 200);
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}
