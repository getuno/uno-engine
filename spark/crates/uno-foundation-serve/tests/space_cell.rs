// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `space.*` end to end (M1_SPEC §16 item 4, without hardware): an app deployed to a local Spark
//! front (`spark-serve`, the in-process cell, the same gateway code as production) imports
//! `spark.space_query` / `space_op` / `space_head`; the gateway sends them to the real host N
//! (`uno_foundation_serve::serve`) over its internal entry; the Guardian checks the function's
//! ceiling (`?ticket=` of the deploy) and the user's ticket of the request, or mints a service
//! ticket, and answers with the space's policy, ops and invariants.
//!
//! Needs the suites' TEST signing key (`make sign-keys`, i.e. `cargo run -p spark-signer -- keygen
//! build/sign`), as spark-serve's own tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use spark_serve::builder::DevBuilder;
use spark_serve::config::Config as ServeConfig;
use spark_serve::core::{Core, Req, Resp};
use uno_foundation_serve::{MemServed, Served, serve};
use uno_guardian::internal::InternalConfig;
use uno_guardian::kv::KvLimits;
use uno_guardian::{Config, Guardian, MemStore, Request, ticket};
use uno_jsrun::{JsOps, JsUpstream, Limits};

const SVC_TOKEN: &str = "fnd-gw-service-0123456789abcdef0123456789";
const SPK_TOKEN: &str = "spk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EXPIRES: &str = "2030-01-01T00:00:00Z";

/// Body: one letter, then the request JSON. `q…` → `space_query("bank:main", …)`, `o…` →
/// `space_op`, `h` → `space_head`. Answers the Guardian's JSON, or the host call's error code
/// as one digit (`3` = denied, `7` = unavailable).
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
  (data (i32.const 32) "bank:main")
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

struct Fnd {
    url: String,
    served: Arc<MemServed>,
    key: uno_guardian::biscuit_auth::KeyPair,
    _stop: tokio::sync::oneshot::Sender<()>,
}

fn guardian_host() -> Fnd {
    let key = uno_guardian::biscuit_auth::KeyPair::new();
    let mint = uno_guardian::biscuit_auth::KeyPair::from(&key.private());
    let g = Guardian::new(
        MemStore::new(),
        Box::new(JsOps { limits: Limits::OP }) as Box<dyn uno_guardian::OpRunner + Send + Sync>,
        Box::new(JsUpstream { limits: Limits::RUN }) as Box<dyn uno_guardian::Upstream + Send + Sync>,
        uno_guardian::SystemClock,
        Config { root: key.public(), public_url: None },
    );
    let served = Arc::new(Served::new(g, Some(InternalConfig::new(SVC_TOKEN, KvLimits::default(), Some(mint)).unwrap())));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (atx, arx) = std::sync::mpsc::channel();
    let s = served.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            atx.send(l.local_addr().unwrap()).unwrap();
            serve(l, s, async {
                let _ = rx.await;
            })
            .await;
        });
    });
    let addr = arx.recv_timeout(Duration::from_secs(10)).unwrap();
    Fnd { url: format!("http://{addr}"), served, key, _stop: tx }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The demo bank (foundation/demo/bank), as assemble.py puts it together, seeded by the admin.
fn seed_bank(f: &Fnd) {
    let d = root().join("foundation/demo/bank");
    let mut def: Value = serde_json::from_str(&std::fs::read_to_string(d.join("bank.json")).unwrap()).unwrap();
    def["policy"] = json!(std::fs::read_to_string(d.join("bank.cedar")).unwrap());
    def["ops"]["transfer"]["code"] = json!(std::fs::read_to_string(d.join("transfer.js")).unwrap());
    // The account of the apps (SPK_TOKEN): a function reaches only its own account's spaces.
    def["owner"] = json!(7);
    let admin = ticket::issue(&f.key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXPIRES).unwrap();
    let call = |method: &str, path: &str, body: &Value| {
        let r = f.served.g.handle(&Request {
            method: method.into(),
            path: path.into(),
            headers: vec![("authorization".into(), format!("Bearer {admin}"))],
            body: serde_json::to_vec(body).unwrap(),
            ..Default::default()
        });
        assert_eq!(r.status, 200, "{method} {path}: {}", String::from_utf8_lossy(&r.body));
    };
    call("PUT", "/v1/spaces/bank:main", &def);
    let seeds = serde_json::from_str::<Vec<Value>>(&std::fs::read_to_string(d.join("seed.json")).unwrap()).unwrap();
    let seeded = seeds.len() as u64;
    for s in seeds {
        call("POST", "/v1/spaces/bank:main/op", &s);
    }
}

fn spark_front(tag: &str, fnd: &Fnd) -> (Core, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("fnd-space-cell-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let h = spark_serve::access::sha256_hex(SPK_TOKEN.as_bytes());
    std::fs::write(dir.join("access.conf"), format!("token {h} account=7 apps=10 label=wallet-owner\n")).unwrap();
    let mut cfg = ServeConfig::for_tests(&dir);
    cfg.space_url = Some(fnd.url.clone());
    // A JS component (StarlingMonkey inside) is ~13 MB.
    cfg.wasm_max = 32 << 20;
    std::fs::write(&cfg.space_token_file, SVC_TOKEN).unwrap();
    std::fs::set_permissions(&cfg.space_token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let key = spark_signer::dev_key_path();
    let b = DevBuilder::new(&key).unwrap_or_else(|e| panic!("{e}: run `make sign-keys` first (the suites' TEST key)"));
    (Core::new(cfg, Box::new(b)).unwrap(), dir)
}

fn req(method: &str, host: &str, path: &str, auth: Option<&str>, body: &[u8]) -> Req {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = vec![("host".to_string(), host.to_string())];
    if let Some(t) = auth {
        headers.push(("authorization".into(), format!("Bearer {t}")));
    }
    Req { method: method.into(), host: host.into(), path: path.into(), query: query.into(), scheme: "https".into(), headers, body: body.to_vec() }
}

fn deploy(c: &Core, name: &str, ticket: Option<&str>) {
    let q = ticket.map(|t| format!("&ticket={}", t.replace(' ', "%20"))).unwrap_or_default();
    let r = c.dispatch(req("PUT", "api.spark.test", &format!("/v1/apps/{name}?type=wasm{q}"), Some(SPK_TOKEN), APP.as_bytes()));
    assert!(r.status == 200 || r.status == 201, "deploy {name}: {} {}", r.status, String::from_utf8_lossy(&r.body));
}

fn call(c: &Core, app: &str, user: Option<&str>, body: &str) -> Resp {
    let r = c.dispatch(req("POST", &format!("{app}.spark.test"), "/", user, body.as_bytes()));
    assert_eq!(r.status, 200, "{app}: {}", String::from_utf8_lossy(&r.body));
    r
}

fn as_json(r: &Resp) -> Value {
    serde_json::from_slice(&r.body).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&r.body)}))
}

fn ids(v: &Value) -> Vec<String> {
    v["rows"].as_array().unwrap_or_else(|| panic!("no rows: {v}")).iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
}

#[test]
fn an_app_reads_and_writes_a_space_through_the_space_import() {
    let f = guardian_host();
    seed_bank(&f);
    let (c, dir) = spark_front("rw", &f);
    deploy(&c, "wallet", Some("read:bank:main, op:bank/transfer"));
    let alice = ticket::issue(&f.key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();

    // With alice's ticket on the request: the policy sees alice.
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"q{"table":"accounts"}"#));
    assert_eq!(ids(&v), ["alice"], "{v}");
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":250},"id":"cell-1"}"#));
    assert_eq!(v["ok"], json!(true), "{v}");
    let pos = v["pos"].as_u64().unwrap();
    let e = f.served.g.entry("bank:main", pos).unwrap().unwrap();
    assert_eq!((e.by.as_str(), e.op.as_str()), ("alice", "transfer"));
    let head = as_json(&call(&c, "wallet", Some(&alice), "h"));
    assert_eq!(head["pos"].as_u64(), Some(pos), "{head}");
    // A retry from the app with the same id writes nothing new.
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":250},"id":"cell-1"}"#));
    assert_eq!(v["pos"].as_u64(), Some(pos));
    // The invariant (balance >= 0) is the Guardian's: a refusal is an answer for the app.
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":999999},"id":"cell-2"}"#));
    assert_eq!((v["error"].as_str(), v["status"].as_u64()), (Some("invariant_failed"), Some(422)), "{v}");

    // No user's ticket: the function's service ticket (fn:7:wallet), which the policy does not
    // name — it sees no account and moves no money.
    let v = as_json(&call(&c, "wallet", None, r#"q{"table":"accounts"}"#));
    assert!(ids(&v).is_empty(), "{v}");
    let v = as_json(&call(&c, "wallet", None, r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":1},"id":"cell-3"}"#));
    assert_eq!(v["error"].as_str(), Some("denied_by_policy"), "{v}");
    // bob's ticket cannot move alice's money, whatever the function's ceiling.
    let bob = ticket::issue(&f.key, "bob", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let v = as_json(&call(&c, "wallet", Some(&bob), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":1},"id":"cell-4"}"#));
    assert_eq!(v["error"].as_str(), Some("denied_by_policy"), "{v}");

    // A read-only ceiling: alice's ticket does not let the function write.
    deploy(&c, "reader", Some("read:bank"));
    let v = as_json(&call(&c, "reader", Some(&alice), r#"q{"table":"accounts"}"#));
    assert_eq!(ids(&v), ["alice"]);
    let v = as_json(&call(&c, "reader", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":1},"id":"cell-5"}"#));
    assert_eq!((v["error"].as_str(), v["status"].as_u64()), (Some("ticket_invalid"), Some(403)), "{v}");

    // No ticket line at all: no spaces (DENIED, the Guardian is not asked).
    deploy(&c, "plain", None);
    assert_eq!(String::from_utf8_lossy(&call(&c, "plain", Some(&alice), "h").body), "3");

    // The journal holds: two transfers of alice, nothing from the refusals.
    let v = f.served.g.verify("bank:main").unwrap();
    assert_eq!((v["ok"].as_bool(), v["pos"].as_u64()), (Some(true), Some(pos)), "{v}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_guardian_that_is_down_is_unavailable_for_the_app() {
    let f = guardian_host();
    let (c, dir) = {
        // A front pointed at a port nobody listens on.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let dead = Fnd { url: format!("http://127.0.0.1:{port}"), served: f.served.clone(), key: uno_guardian::biscuit_auth::KeyPair::new(), _stop: tokio::sync::oneshot::channel().0 };
        spark_front("down", &dead)
    };
    deploy(&c, "wallet", Some("read:bank:main"));
    let t = std::time::Instant::now();
    assert_eq!(String::from_utf8_lossy(&call(&c, "wallet", None, "h").body), "7");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    let _ = std::fs::remove_dir_all(dir);
}

/// The guest built from `guest/hostfns` (Rust SDK `uno_spark::space`): `SPARK_HOSTFNS_WASM`, or
/// beside this test's target directory.
fn hostfns_wasm() -> Vec<u8> {
    let p = std::env::var_os("SPARK_HOSTFNS_WASM").map(PathBuf::from).unwrap_or_else(|| {
        let exe = std::env::current_exe().unwrap();
        exe.ancestors().nth(3).unwrap().join("wasm32-unknown-unknown/release/spark_guest_hostfns.wasm")
    });
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}; build it: (cd guest/hostfns && cargo build --release --target wasm32-unknown-unknown)", p.display()))
}

#[test]
#[ignore = "needs guest/hostfns built for wasm32-unknown-unknown (see hostfns_wasm)"]
fn the_rust_sdk_reads_and_writes_a_space() {
    let f = guardian_host();
    seed_bank(&f);
    let (c, dir) = spark_front("rust", &f);
    let r = c.dispatch(req("PUT", "api.spark.test", "/v1/apps/rusty?type=wasm&ticket=read:bank:main,op:bank/transfer", Some(SPK_TOKEN), &hostfns_wasm()));
    assert!(r.status == 200 || r.status == 201, "{}", String::from_utf8_lossy(&r.body));
    let alice = ticket::issue(&f.key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let ops = json!({"ops": [
        {"op": "space_query", "space": "bank:main", "req": {"table": "accounts"}},
        {"op": "space_op", "space": "bank:main", "name": "transfer", "args": {"from": "alice", "to": "bob", "amount": 10}, "id": "rs-1"},
        {"op": "space_head", "space": "bank:main"},
        {"op": "space_op", "space": "bank:main", "name": "transfer", "args": {"from": "alice", "to": "bob", "amount": 999999}, "id": "rs-2"},
        {"op": "space_query", "space": "shop:main", "req": {"table": "x"}},
    ]});
    let v = as_json(&call(&c, "rusty", Some(&alice), &ops.to_string()));
    let res = v["results"].as_array().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(ids(&res[0]["ok"]), ["alice"], "{v}");
    assert_eq!(res[1]["ok"]["ok"], json!(true), "{v}");
    assert_eq!(res[2]["ok"]["pos"], res[1]["ok"]["pos"], "{v}");
    assert_eq!((res[3]["refused"].as_str(), res[3]["status"].as_u64()), (Some("invariant_failed"), Some(422)), "{v}");
    assert_eq!(res[4]["refused"].as_str(), Some("ticket_invalid"), "outside the ceiling: {v}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
#[ignore = "needs the JS test app built: node tools/js/build.mjs crates/uno-foundation-serve/tests/js/space-app.js <out.wasm>, then SPARK_SPACE_JS_WASM=<out.wasm>"]
fn the_js_sdk_reads_and_writes_a_space() {
    let p = std::env::var("SPARK_SPACE_JS_WASM").expect("SPARK_SPACE_JS_WASM=<the built tests/js/space-app.js>");
    let wasm = std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    let f = guardian_host();
    seed_bank(&f);
    let (c, dir) = spark_front("js", &f);
    let r = c.dispatch(req("PUT", "api.spark.test", "/v1/apps/jsy?type=wasm&ticket=read:bank:main,op:bank/transfer", Some(SPK_TOKEN), &wasm));
    assert!(r.status == 200 || r.status == 201, "{} {}", r.status, String::from_utf8_lossy(&r.body));
    let alice = ticket::issue(&f.key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let v = as_json(&call(&c, "jsy", Some(&alice), ""));
    assert_eq!(ids(&v["mine"]["ok"]), ["alice"], "{v}");
    assert_eq!(v["pay"]["ok"]["ok"], json!(true), "{v}");
    assert_eq!(v["again"]["ok"]["pos"], v["pay"]["ok"]["pos"], "the retry id is honoured: {v}");
    assert_eq!(v["head"]["ok"]["pos"], v["pay"]["ok"]["pos"], "{v}");
    assert_eq!((v["overdraft"]["refused"].as_str(), v["overdraft"]["status"].as_u64()), (Some("invariant_failed"), Some(422)), "{v}");
    assert_eq!(v["outside"]["refused"].as_str(), Some("ticket_invalid"), "{v}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
#[ignore = "needs the Python test app built: tools/py/build.py crates/uno-foundation-serve/tests/py space_app <out.wasm>, then SPARK_SPACE_PY_WASM=<out.wasm>"]
fn the_python_sdk_reads_and_writes_a_space() {
    let p = std::env::var("SPARK_SPACE_PY_WASM").expect("SPARK_SPACE_PY_WASM=<the built tests/py/space_app.py>");
    let wasm = std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    let f = guardian_host();
    seed_bank(&f);
    let (c, dir) = spark_front("py", &f);
    let r = c.dispatch(req("PUT", "api.spark.test", "/v1/apps/pyy?type=wasm&ticket=read:bank:main,op:bank/transfer", Some(SPK_TOKEN), &wasm));
    assert!(r.status == 200 || r.status == 201, "{} {}", r.status, String::from_utf8_lossy(&r.body));
    let alice = ticket::issue(&f.key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let v = as_json(&call(&c, "pyy", Some(&alice), ""));
    assert_eq!(ids(&v["mine"]["ok"]), ["alice"], "{v}");
    assert_eq!(v["pay"]["ok"]["ok"], json!(true), "{v}");
    assert_eq!(v["again"]["ok"]["pos"], v["pay"]["ok"]["pos"], "the retry id is honoured: {v}");
    assert_eq!(v["head"]["ok"]["pos"], v["pay"]["ok"]["pos"], "{v}");
    assert_eq!((v["overdraft"]["refused"].as_str(), v["overdraft"]["status"].as_u64()), (Some("invariant_failed"), Some(422)), "{v}");
    assert_eq!(v["outside"]["refused"].as_str(), Some("ticket_invalid"), "{v}");
    let _ = std::fs::remove_dir_all(dir);
}

/// KV as a view, from an app: a Spark front in KV service mode (`SPARK_KV=service`) pointed at the
/// Guardian; the app's `kv.*` host calls become journal entries of `kv:<account>`.
#[test]
#[ignore = "needs guest/hostfns built for wasm32-unknown-unknown (see hostfns_wasm)"]
fn an_apps_kv_lands_in_the_guardians_journal() {
    use std::os::unix::fs::PermissionsExt;
    let f = guardian_host();
    let dir = std::env::temp_dir().join(format!("fnd-space-cell-kv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let h = spark_serve::access::sha256_hex(SPK_TOKEN.as_bytes());
    std::fs::write(dir.join("access.conf"), format!("token {h} account=7 apps=10 label=kv-owner\n")).unwrap();
    let mut cfg = ServeConfig::for_tests(&dir);
    cfg.kv = spark_serve::config::KvMode::Service;
    cfg.kv_url = Some(f.url.clone());
    std::fs::write(&cfg.kv_token_file, SVC_TOKEN).unwrap();
    std::fs::set_permissions(&cfg.kv_token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let b = DevBuilder::new(&spark_signer::dev_key_path()).unwrap();
    let c = Core::new(cfg, Box::new(b)).unwrap();
    let r = c.dispatch(req("PUT", "api.spark.test", "/v1/apps/counter?type=wasm", Some(SPK_TOKEN), &hostfns_wasm()));
    assert!(r.status == 200 || r.status == 201, "{}", String::from_utf8_lossy(&r.body));
    let ops = json!({"ops": [
        {"op": "kv_put", "key": "greeting", "value": "hello"},
        {"op": "kv_get", "key": "greeting"},
        {"op": "kv_incr", "key": "hits", "delta": 2},
        {"op": "kv_incr", "key": "hits", "delta": 3},
        {"op": "kv_list", "prefix": ""},
    ]});
    let v = as_json(&call(&c, "counter", None, &ops.to_string()));
    let res = v["results"].as_array().unwrap_or_else(|| panic!("{v}"));
    let version = res[0]["ok"].as_u64().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(res[1]["ok"].as_str(), Some("hello"), "{v}");
    assert_eq!((res[2]["ok"].as_i64(), res[3]["ok"].as_i64()), (Some(2), Some(5)), "{v}");
    let keys: Vec<&str> = res[4]["ok"]["keys"].as_array().unwrap().iter().map(|k| k["key"].as_str().unwrap()).collect();
    assert_eq!(keys, ["greeting", "hits"], "{v}");
    // The account's KV is the space kv:7 of the Guardian: every write is an entry, the chain holds.
    let g = &f.served.g;
    let e = g.entry("kv:7", version).unwrap().unwrap();
    assert_eq!((e.op.as_str(), e.args["key"].as_str(), e.by.as_str()), ("put", Some("greeting"), "gw:7"));
    let v = g.verify("kv:7").unwrap();
    assert_eq!(v["ok"], json!(true), "{v}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Serve `served` over HTTP on a loopback port, as the Uno Foundation host does; the URL and the
/// sender that stops it.
fn serve_http<S, P>(served: Arc<Served<S, P>>) -> (String, tokio::sync::oneshot::Sender<()>)
where
    S: uno_guardian::Store + uno_foundation_serve::CopySource + Send + Sync + 'static,
    P: uno_guardian::Policy + Send + Sync + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (atx, arx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            atx.send(l.local_addr().unwrap()).unwrap();
            serve(l, served, async {
                let _ = rx.await;
            })
            .await;
        });
    });
    let addr = arx.recv_timeout(Duration::from_secs(10)).unwrap();
    (format!("http://{addr}"), tx)
}

/// The front whose `space.*` calls go over the data link to the cell system at `data` (the
/// guardian PD answers), with the copy keeper at `keeper` for the node's tunnelled copy stream.
fn spark_front_over_the_link(tag: &str, data: &str, keeper: &str) -> (Core, PathBuf) {
    let dir = std::env::temp_dir().join(format!("fnd-space-cell-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let h = spark_serve::access::sha256_hex(SPK_TOKEN.as_bytes());
    std::fs::write(dir.join("access.conf"), format!("token {h} account=7 apps=10 label=wallet-owner\n")).unwrap();
    let mut cfg = ServeConfig::for_tests(&dir);
    cfg.space_url = Some("cell".into());
    cfg.cell_data = Some(data.to_string());
    cfg.repl_local = Some(keeper.to_string());
    cfg.wasm_max = 32 << 20;
    let key = spark_signer::dev_key_path();
    let b = DevBuilder::new(&key).unwrap_or_else(|e| panic!("{e}: run `make sign-keys` first (the suites' TEST key)"));
    (Core::new(cfg, Box::new(b)).unwrap(), dir)
}

/// The data service's node behind a cell system (M1_SPEC §16; the engine's conditions
/// engine-z28y): an app's `space.*` calls travel over the gateway's data link as `GuardianReq` to
/// the system's guardian — the native model hands them to host N as HTTP — and the node's copy of
/// the journal reaches the keeper on the gateway's side through `Repl` segments tunnelled over the
/// same link, so a write is answered only after the keeper's ACK came back through it.
#[test]
fn space_calls_go_over_the_data_link_and_the_copy_reaches_the_keeper_through_it() {
    use spark_cell_sim::data::{DataCfg, DataHub, serve_data, serve_repl_node};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use uno_foundation_serve::filestore::{FileStore, open_full};
    use uno_foundation_serve::replsink::CopyPolicy;
    use uno_repl::sign::NodeKey;
    use uno_repl::{recv, replicator};

    const PSK: [u8; 32] = [7; 32];
    const STREAM: &str = "fnd-n";
    let node_key = || NodeKey::from_seed(&[1; 32]);
    let keeper_key = || NodeKey::from_seed(&[2; 32]);
    let root = std::env::temp_dir().join(format!("fnd-data-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    // 1. The copy keeper (uno-repl-recv) on the gateway's side of the link.
    let mut kcfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], root.join("keeper"));
    kcfg.quiet = true;
    kcfg.read_timeout = Duration::from_millis(500);
    let keeper = recv::Server::new(kcfg);
    let kl = TcpListener::bind("127.0.0.1:0").unwrap();
    let kaddr = kl.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let keeper_thread = {
        let (k, s) = (keeper.clone(), stop.clone());
        std::thread::spawn(move || k.serve(kl, &s).unwrap())
    };

    // 2. The model's node listener: on the system, the storage PD's replicator talks to the
    // broker; here the node connects to this port as if to its keeper.
    let nl = TcpListener::bind("127.0.0.1:0").unwrap();
    let naddr = nl.local_addr().unwrap();

    // 3. Host N, its journal copied there (strict: a write is answered after the keeper's ACK).
    let mut rcfg = replicator::Config::new(&naddr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    rcfg.quiet = true;
    rcfg.read_timeout = Duration::from_millis(500);
    rcfg.backoff_max = Duration::from_millis(100);
    let (store, _) = open_full(&root.join("state"), "", 64, uno_foundation_serve::logsink::Policy { bytes: 1 << 20, batches: 40 }, Some(rcfg), None).unwrap();
    let key = uno_guardian::biscuit_auth::KeyPair::new();
    let mint = uno_guardian::biscuit_auth::KeyPair::from(&key.private());
    let g = Guardian::new(
        store,
        Box::new(JsOps { limits: Limits::OP }) as Box<dyn uno_guardian::OpRunner + Send + Sync>,
        Box::new(JsUpstream { limits: Limits::RUN }) as Box<dyn uno_guardian::Upstream + Send + Sync>,
        uno_guardian::SystemClock,
        Config { root: key.public(), public_url: None },
    );
    let served: Arc<Served<FileStore, uno_guardian::HostPolicy>> = Arc::new(Served {
        g,
        internal: Some(InternalConfig::new(SVC_TOKEN, KvLimits::default(), Some(mint)).unwrap()),
        copy: Some(CopyPolicy { strict: true, timeout: Duration::from_secs(5), addr: naddr.to_string(), stream: STREAM.into() }),
    });
    let (url, _stop_http) = serve_http(served.clone());

    // 4. The model's data link; its guardian is host N over HTTP with the service token.
    let hub = DataHub::new(DataCfg { guardian_url: Some(url.clone()), guardian_token: Some(SVC_TOKEN.into()), repl: true, timeout: Duration::from_secs(10) });
    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
    let daddr = dl.local_addr().unwrap();
    {
        let h = hub.clone();
        std::thread::spawn(move || serve_data(dl, h, None));
    }
    {
        let h = hub.clone();
        std::thread::spawn(move || serve_repl_node(nl, h));
    }

    // Before the gateway is on the link the node's copy connections are refused — the keeper is
    // known away (no answer waits for a keeper known away), and a
    // write (strict) is refused at once: 503 copy_unavailable, not after the copy timeout (5 s).
    let admin = ticket::issue(&key, "admin", "bank", &["bank:main"], &["read", "op", "admin"], EXPIRES).unwrap();
    let put = |body: &Value| ureq::put(&format!("{url}/v1/spaces/bank:main")).set("authorization", &format!("Bearer {admin}")).timeout(Duration::from_secs(20)).set("content-type", "application/json").send_bytes(&serde_json::to_vec(body).unwrap());
    let d = root_dir().join("foundation/demo/bank");
    let mut def: Value = serde_json::from_str(&std::fs::read_to_string(d.join("bank.json")).unwrap()).unwrap();
    def["policy"] = json!(std::fs::read_to_string(d.join("bank.cedar")).unwrap());
    def["ops"]["transfer"]["code"] = json!(std::fs::read_to_string(d.join("transfer.js")).unwrap());
    // The account of the apps (SPK_TOKEN): a function reaches only its own account's spaces.
    def["owner"] = json!(7);
    let t = std::time::Instant::now();
    let r = match put(&def) {
        Err(ureq::Error::Status(s, r)) => (s, r.into_string().unwrap()),
        other => panic!("{other:?}"),
    };
    assert_eq!(r.0, 503, "{}", r.1);
    assert!(r.1.contains("copy_unavailable"), "{}", r.1);
    // (previously it waited the whole timeout for the ACK; a first write racing the replicator's
    // first connection is let go the moment that connection is refused — well under the timeout)
    assert!(t.elapsed() < Duration::from_secs(2), "a keeper known away is not waited for: {:?}", t.elapsed());

    // 5. The front: `space.*` over the data link, the keeper reachable for the tunnel. Core::new
    // runs the first link tick: the link comes up with both caps, the node's next copy
    // connection is tunnelled, and the node catches the keeper up.
    let (c, dir) = spark_front_over_the_link("link", &daddr.to_string(), &kaddr.to_string());

    // 6. The bank seeded over HTTP: every write answered `node+copy` — its ACK came back from the
    // keeper through the gateway's tunnel. The keeper is back only once the node's connection is
    // synced and caught up; until then strict says 503 copy_unavailable at once with
    // `retry-after` (nothing written, safe to repeat) — a client repeats, as this one does.
    let t = std::time::Instant::now();
    let r = loop {
        match put(&def) {
            Err(ureq::Error::Status(503, r)) if t.elapsed() < Duration::from_secs(20) => {
                assert!(r.header("retry-after").is_some(), "503 without retry-after");
                let body = r.into_string().unwrap();
                assert!(body.contains("copy_unavailable"), "{body}");
                std::thread::sleep(Duration::from_millis(100));
            }
            other => break other.unwrap(),
        }
    };
    eprintln!("the keeper back for host N's writes {:?} after the link came up", t.elapsed());
    let durability = r.header("x-uno-durability").map(str::to_string);
    assert_eq!(durability.as_deref(), Some("node+copy"), "{}", r.into_string().unwrap());
    let seeds = serde_json::from_str::<Vec<Value>>(&std::fs::read_to_string(d.join("seed.json")).unwrap()).unwrap();
    let seeded = seeds.len() as u64;
    for s in seeds {
        let r = ureq::post(&format!("{url}/v1/spaces/bank:main/op")).set("authorization", &format!("Bearer {admin}")).set("content-type", "application/json").send_bytes(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(r.header("x-uno-durability"), Some("node+copy"));
    }

    // 7. The app, as over HTTP (an_app_reads_and_writes_a_space_through_the_space_import).
    deploy(&c, "wallet", Some("read:bank:main, op:bank/transfer"));
    let alice = ticket::issue(&key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"q{"table":"accounts"}"#));
    assert_eq!(ids(&v), ["alice"], "{v}");
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":250},"id":"link-1"}"#));
    assert_eq!(v["ok"], json!(true), "{v}");
    let pos = v["pos"].as_u64().unwrap();
    let head = as_json(&call(&c, "wallet", Some(&alice), "h"));
    assert_eq!(head["pos"].as_u64(), Some(pos), "{head}");
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":250},"id":"link-1"}"#));
    assert_eq!(v["pos"].as_u64(), Some(pos), "a retry writes nothing new");
    let v = as_json(&call(&c, "wallet", Some(&alice), r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":999999},"id":"link-2"}"#));
    assert_eq!((v["error"].as_str(), v["status"].as_u64()), (Some("invariant_failed"), Some(422)), "{v}");
    let v = as_json(&call(&c, "wallet", None, r#"o{"op":"transfer","args":{"from":"alice","to":"bob","amount":1},"id":"link-3"}"#));
    assert_eq!(v["error"].as_str(), Some("denied_by_policy"), "{v}");
    assert!(hub.requests.load(Ordering::Relaxed) >= 6, "{} requests reached the model's guardian", hub.requests.load(Ordering::Relaxed));

    // 8. The keeper holds every batch the node wrote, through the tunnel: same chain head.
    let repl = uno_foundation_serve::CopySource::replicator(&served.g.store).unwrap();
    repl.wait(repl.last(), Duration::from_secs(5)).unwrap();
    assert_eq!(keeper.state(STREAM), Some((repl.last(), repl.head())));
    // the space, its seeds, one transfer — the write refused in step 4 left nothing
    assert_eq!(repl.last(), 1 + seeded + 1, "batches");
    assert!(hub.node_conns.load(Ordering::Relaxed) >= 1);
    let v = served.g.verify("bank:main").unwrap();
    assert_eq!((v["ok"].as_bool(), v["pos"].as_u64()), (Some(true), Some(pos)), "{v}");

    stop.store(true, Ordering::Relaxed);
    keeper_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(root);
}

fn root_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
