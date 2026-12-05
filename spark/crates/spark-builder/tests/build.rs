// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The builder end to end, on this machine's toolchains (crates/spark-builder/env-local.sh;
//! crates/spark-builder/smoke.sh runs these). Without the toolchains a test says so and passes,
//! unless SPARK_BUILDER_REQUIRE=1 (the smoke script sets it).
//!
//! What a build produced is deployed into an in-process gateway (`Gateway::deploy_signed`, the
//! production path) and called: the envelope, the artifact and the file tree fit together. The
//! signing key is the suites' TEST key (`spark-signer keygen build/sign`, which the gateway of
//! this tree trusts); the builder treats it exactly as a production key.
use spark_builder::{BuildError, BuildRequest, Builder, BuilderConfig, Built, Limits, SourceKind};
use spark_gw::backends::{DirStorage, MemKv, MockAi, MockDb};
use spark_gw::exec::{Services, Spark};
use spark_gw::fetch::{FetchPolicy, Fetcher};
use spark_gw::plan::Plan;
use spark_gw::{Gateway, HttpIn};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn require() -> bool {
    std::env::var("SPARK_BUILDER_REQUIRE").is_ok_and(|v| v == "1")
}

/// A builder whose scratch folder goes away with it.
struct TestBuilder(Builder);

impl std::ops::Deref for TestBuilder {
    type Target = Builder;
    fn deref(&self) -> &Builder {
        &self.0
    }
}

impl Drop for TestBuilder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0.config().work_dir);
    }
}

fn builder_with(f: impl FnOnce(&mut BuilderConfig)) -> Option<TestBuilder> {
    let mut cfg = BuilderConfig::from_env();
    cfg.work_dir = std::env::temp_dir().join(format!("sb-test-{}-{}", std::process::id(), rand_tag()));
    // As in production: the build subprocesses do not see the signing key.
    let key = spark_signer::dev_key_path();
    if key.exists() {
        cfg.hide_paths.push(key.clone());
    }
    f(&mut cfg);
    let signer = match spark_signer::BuildSigner::load(&key) {
        Ok(s) => s,
        Err(e) if !require() => {
            eprintln!("skipped: no signing key ({e})");
            return None;
        }
        Err(e) => panic!("{e}"),
    };
    match Builder::new(cfg, signer) {
        Ok(b) => Some(TestBuilder(b)),
        Err(e) if !require() => {
            eprintln!("skipped: {e}");
            None
        }
        Err(e) => panic!("{e}"),
    }
}

fn builder() -> Option<TestBuilder> {
    builder_with(|_| {})
}

fn rand_tag() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

fn seq() -> u64 {
    spark_gw::dev_seq()
}

fn req(kind: SourceKind, name: &str, source: Vec<u8>) -> BuildRequest {
    BuildRequest { account: 42, name: name.into(), seq: seq(), kind, source, file_name: None, entry: None }
}

fn gateway() -> Gateway {
    let root = std::env::temp_dir().join(format!("sb-test-storage-{}", std::process::id()));
    Gateway::new(Services {
        kv: Arc::new(MemKv::default()),
        storage: Arc::new(DirStorage { root }),
        db: Arc::new(MockDb),
        ai: Arc::new(MockAi),
        fetch: Fetcher::new(FetchPolicy::default()),
        machines: Arc::new(spark_gw::uno_machines::UnoMachines::off()),
        timers: None,
        exit: None,
        space: Arc::new(spark_gw::backends::NoSpace),
    })
}

fn spark(name: &str) -> Spark {
    Spark {
        account: 42,
        name: name.into(),
        plan: Plan::Free,
        env: HashMap::new(),
        secrets: Default::default(),
        kv: vec!["default".into()],
        dbs: vec![],
        storage: false,
        ai: false,
        // This host is not a node: the checks are about the build, not the tariff's 10 ms.
        dev_cpu_ms: Some(5000),
        dev_cell_mem: None,
        always_on: false,
        dev_idle_ms: None,
        space_ticket: None,
        kv_space: None,
        exit_ip: None,
    }
}

/// Deploy by the signed manifest and send one request; the status and the body.
fn deploy_and_call(b: Built, method: &str, body: &[u8]) -> (u16, String) {
    let gw = gateway();
    let name = b.name.clone();
    gw.deploy_signed(spark(&name), &b.envelope, &b.cwasm, b.bundle).unwrap_or_else(|e| panic!("deploy_signed: {e}"));
    let o = gw.handle(&name, HttpIn { method: method.into(), url: format!("https://{name}.spark.local/"), headers: vec![("content-type".into(), "application/json".into())], body: body.to_vec() });
    (o.status, String::from_utf8_lossy(&o.body).into_owned())
}

fn tgz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut t = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
    for (p, d) in files {
        let mut h = tar::Header::new_gnu();
        let name = &mut h.as_old_mut().name;
        name[..p.len()].copy_from_slice(p.as_bytes());
        h.set_size(d.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_cksum();
        t.append(&h, *d).unwrap();
    }
    t.into_inner().unwrap().finish().unwrap()
}

const JS_HELLO: &str = "export default { async fetch(request, env) { return new Response('hello from js, ' + (await request.text())); } };\n";

#[test]
fn js_hello_builds_signs_deploys_and_answers() {
    let Some(b) = builder() else { return };
    let built = b.build(req(SourceKind::Js, "js-hello", JS_HELLO.into())).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("js hello: {}", built.report);
    assert!(built.manifest.component);
    assert_eq!(built.manifest.seq, built.seq);
    assert_eq!(built.report.steps.iter().map(|s| s.name).collect::<Vec<_>>(), ["queue", "unpack", "js", "check+compile+sign"]);
    let (status, body) = deploy_and_call(built, "POST", b"world");
    assert_eq!((status, body.as_str()), (200, "hello from js, world"));
}

#[test]
fn python_archive_with_files_builds_and_answers() {
    let Some(b) = builder() else { return };
    let main = b"import helper\nfrom spark import Response\n\ndef fetch(request, env):\n    with open('/greeting.txt') as f:\n        return Response(helper.shout(f.read().strip()))\n";
    let helper = b"def shout(s):\n    return s.upper() + '!'\n";
    let src = tgz(&[("bot/main.py", main), ("bot/helper.py", helper), ("bot/files/greeting.txt", b"hello from python\n")]);
    let built = b.build(req(SourceKind::Python, "py-hello", src)).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("python hello: {}", built.report);
    assert!(built.report.bundle_files > 1000, "the stdlib goes into the bundle: {}", built.report.bundle_files);
    assert!(built.manifest.bundle.is_some());
    let (status, body) = deploy_and_call(built, "GET", b"");
    assert_eq!((status, body.as_str()), (200, "HELLO FROM PYTHON!"));
}

/// A Rust guest (ABI `spark` v1, `guest/hostfns`, built for wasm32-unknown-unknown by smoke.sh).
#[test]
fn rust_core_module_builds_and_answers() {
    let Some(b) = builder() else { return };
    let Some(path) = std::env::var_os("SPARK_TEST_RUST_WASM") else {
        assert!(!require(), "SPARK_TEST_RUST_WASM is not set");
        return eprintln!("skipped: SPARK_TEST_RUST_WASM is not set");
    };
    let wasm = std::fs::read(&path).unwrap();
    let built = b.build(req(SourceKind::Wasm, "rust-hostfns", wasm)).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("rust (core module): {}", built.report);
    assert!(!built.manifest.component);
    let (status, body) = deploy_and_call(built, "POST", br#"{"ops":[{"op":"kv_put","key":"k","value":"v"},{"op":"kv_get","key":"k"}]}"#);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(r#"{"ok":"v"}"#), "{body}");
}

#[test]
fn js_syntax_error_is_reported_in_the_participants_terms() {
    let Some(b) = builder() else { return };
    let mut r = req(SourceKind::Js, "js-bad", b"export default { fetch(r) { return new Response(\"x\" } };\n".to_vec());
    r.file_name = Some("bot.js".into());
    let e = b.build(r).err().expect("a syntax error builds");
    let m = e.public_message();
    eprintln!("{m}");
    assert!(matches!(e, BuildError::Code(_)), "{e:?}");
    assert!(m.contains("bot.js:1:52") && m.contains("Expected \")\""), "{m}");
    for internal in [b.config().work_dir.to_str().unwrap(), b.config().tools_root.to_str().unwrap(), "node_modules", "    at "] {
        assert!(!m.contains(internal), "{internal:?} in {m}");
    }
}

#[test]
fn python_error_at_import_is_reported() {
    let Some(b) = builder() else { return };
    let e = b.build(req(SourceKind::Python, "py-bad", b"import nosuchmod\n".to_vec())).err().expect("builds");
    let m = e.public_message();
    assert!(matches!(e, BuildError::Code(_)), "{e:?}");
    assert!(m.contains("ModuleNotFoundError: No module named 'nosuchmod'") && m.contains("File \"app.py\", line 1"), "{m}");
    assert!(!m.contains("build.py") && !m.contains(b.config().work_dir.to_str().unwrap()), "{m}");
}

#[test]
fn an_archive_reaching_outside_is_refused_before_anything_runs() {
    let Some(b) = builder() else { return };
    let marker = std::env::temp_dir().join("sb-escape.js");
    let _ = std::fs::remove_file(&marker);
    let e = b.build(req(SourceKind::Js, "js-escape", tgz(&[("index.js", JS_HELLO.as_bytes()), ("../../../../../../tmp/sb-escape.js", b"x")]))).err().expect("builds");
    assert!(matches!(&e, BuildError::Source(m) if m.contains("`..` is not allowed")), "{e:?}");
    assert!(!marker.exists());
}

#[test]
fn too_large_a_source_is_refused() {
    let Some(b) = builder() else { return };
    let big = vec![b' '; (Limits::default().max_source_bytes + 1) as usize];
    let e = b.build(req(SourceKind::Js, "js-big", big)).err().expect("builds");
    assert!(matches!(&e, BuildError::Source(m) if m.contains("the limit is 10 MiB")), "{e:?}");
}

/// One function whose locals are all live around a loop: small, passes the deploy check, and
/// costs the register allocator a superlinear time (n = 5000: ~30 s of one core here).
fn compile_bomb(n: usize) -> Vec<u8> {
    let ops = n * 10;
    let mut s = String::from("(module (func (export \"f\") (param i64) (result i64) (local");
    s += &" i64".repeat(n);
    s += ") (loop $l";
    for i in 0..ops {
        s += &format!(" (local.set {} (i64.add (local.get {}) (local.get {})))", (i * 13 + 5) % n + 1, i % n + 1, (i * 7 + 3) % n + 1);
    }
    s += " (br_if $l (i64.ne (local.get 0) (i64.const 0))))";
    for j in 0..n {
        s += &format!(" (local.set 0 (i64.xor (local.get 0) (local.get {})))", j + 1);
    }
    s += " (local.get 0)))";
    wat::parse_str(&s).unwrap()
}

#[test]
fn a_compile_bomb_is_cut_by_the_compile_limit() {
    let Some(b) = builder_with(|c| {
        c.limits.compile_wall = Duration::from_secs(4);
        c.limits.compile_cpu_secs = 3;
    }) else {
        return;
    };
    let wasm = compile_bomb(5000);
    eprintln!("compile bomb: {} bytes of wasm", wasm.len());
    assert!(spark_deploy::check_wasm(&wasm).is_ok(), "the bomb must pass the deploy check");
    let t = Instant::now();
    let e = b.build(req(SourceKind::Wasm, "bomb", wasm)).err().expect("the bomb was compiled");
    let took = t.elapsed();
    eprintln!("{} after {} ms", e.public_message(), took.as_millis());
    assert!(matches!(&e, BuildError::Limit(m) if m.contains("3 s of CPU") || m.contains("longer than 4 s")), "{e:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(std::fs::read_dir(&b.config().work_dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("job-")).count(), 0, "a job directory was left behind");
}

/// spark-serve's `POST /v1/run`: a quick build stops at its own compile wall (the builder's stays
/// 90 s) and says it is too heavy, not that the code is wrong.
#[test]
fn a_quick_build_stops_at_its_compile_wall() {
    let Some(b) = builder() else { return };
    let t = Instant::now();
    let e = b.build_quick(req(SourceKind::Wasm, "quick-bomb", compile_bomb(5000)), Duration::from_secs(2)).err().expect("the bomb was compiled");
    let took = t.elapsed();
    eprintln!("{} after {} ms", e.public_message(), took.as_millis());
    assert!(matches!(&e, BuildError::Heavy(m) if m.contains("longer than 2 s")), "{e:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    // A small module is built as usual.
    let ok = b.build_quick(req(SourceKind::Wasm, "quick-ok", wat::parse_str("(module (memory (export \"memory\") 1) (func (export \"spark_handle\") (result i32) (i32.const 0)))").unwrap()), Duration::from_secs(2));
    assert!(ok.is_ok(), "{:?}", ok.err());
}

#[test]
fn an_artifact_over_the_size_limit_is_cut() {
    let Some(b) = builder_with(|c| c.limits.max_cwasm_bytes = 256 << 10) else { return };
    let e = b.build(req(SourceKind::Wasm, "fat", compile_bomb(2000))).err().expect("compiled");
    assert!(matches!(&e, BuildError::Limit(m) if m.contains("compiled code is larger than 256 KiB")), "{e:?}");
}

#[test]
fn a_start_function_is_refused_by_the_deploy_check() {
    let Some(b) = builder() else { return };
    let wasm = wat::parse_str("(module (func $s) (start $s) (func (export \"spark_handle\") (result i32) (i32.const 0)))").unwrap();
    let e = b.build(req(SourceKind::Wasm, "start", wasm)).err().expect("compiled");
    assert!(matches!(&e, BuildError::Refused(m) if m.contains("start function")), "{e:?}");
}

#[test]
fn a_full_builder_says_busy_after_the_queue_wait() {
    let Some(b) = builder_with(|c| {
        c.max_parallel = 1;
        c.limits.queue_wait = Duration::from_millis(200);
    }) else {
        return;
    };
    let b = Arc::new(b);
    let b2 = b.clone();
    let first = std::thread::spawn(move || b2.build(req(SourceKind::Js, "q1", JS_HELLO.into())).map(|_| ()));
    std::thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    let e = b.build(req(SourceKind::Js, "q2", JS_HELLO.into())).err().expect("two builds ran at once");
    assert!(matches!(e, BuildError::Busy { .. }), "{e:?}");
    assert!(t.elapsed() < Duration::from_secs(2));
    first.join().unwrap().unwrap();
}

/// spark-serve's spare cells (docs/FAILOVER.md): an app built for the cells' CPU gets a copy for
/// this host from the same source, by the same path (deploy check, pinned compiler under the
/// limits, signature). The cells in this process take the copy and refuse the cells' artifact.
#[test]
fn a_host_copy_is_built_beside_the_cells_artifact() {
    let Some(b) = builder_with(|c| c.target = Some("x86_64-unknown-none".into())) else { return };
    let wasm = wat::parse_str(
        "(module (import \"spark\" \"respond\" (func $respond (param i32 i32 i32 i32) (result i64))) (memory (export \"memory\") 1) \
         (data (i32.const 0) \"{\\22status\\22:200}\") (data (i32.const 32) \"hi\") \
         (func (export \"spark_handle\") (result i32) (drop (call $respond (i32.const 0) (i32.const 14) (i32.const 32) (i32.const 2))) (i32.const 0)))",
    )
    .unwrap();
    let cells = b.build(req(SourceKind::Wasm, "twin", wasm.clone())).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cells.manifest.target(), "x86_64-unknown-none");
    let host = b.build_host(req(SourceKind::Wasm, "twin", wasm)).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("host copy: {}", host.report);
    assert_eq!(host.manifest.target(), spark_manifest::OWN_TARGET);
    assert!(!host.own_engine && host.runtime.is_none());
    assert_ne!(cells.cwasm, host.cwasm, "two targets, two artifacts");
    let gw = gateway();
    let e = gw.deploy_signed(spark("twin"), &cells.envelope, &cells.cwasm, cells.bundle).err().expect("the cells' artifact was taken by the cells in this process");
    eprintln!("the cells' artifact here: {e}");
    let (status, body) = deploy_and_call(host, "GET", b"");
    assert_eq!((status, body.as_str()), (200, "hi"));
}
