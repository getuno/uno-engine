// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Spark example in Rust on `wasm32-wasip1`: the standard library over WASI (env, files, clocks,
//! println!, sleep, exit) plus the `uno-spark` SDK for KV and fetch. Same body commands and the
//! same JSON report as guest/c-hello (see there) except `exit_after` (the SDK answers when the
//! handler returns); checked by `spark-gw langs`.
use serde_json::{Map, Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uno_spark::{Request, Response, kv};

uno_spark::main!(handle);

// Rust std has no stable way to just read OS randomness; ask WASI directly.
#[link(wasm_import_module = "wasi_snapshot_preview1")]
unsafe extern "C" {
    fn random_get(buf: *mut u8, len: usize) -> i32;
}

fn arg<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    body.lines().find_map(|l| match l.split_once(' ') {
        Some((k, v)) if k == name => Some(v),
        None if l == name => Some(""),
        _ => None,
    })
}

fn err_text(e: std::io::Error) -> String {
    e.to_string()
}

fn handle(req: Request) -> Response {
    let body = String::from_utf8_lossy(&req.body).into_owned();
    if arg(&body, "ping").is_some() {
        return Response::text(200, "pong");
    }
    // the density bench (docs/DEMO_BENCH.md): hold the CPU for this many ms, then answer
    if let Some(ms) = arg(&body, "spin").and_then(|v| v.parse::<u64>().ok()) {
        let t = Instant::now();
        let mut x = 0u64;
        while t.elapsed() < Duration::from_millis(ms) {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        }
        return Response::text(200, &format!("pong {}", x & 1));
    }
    if let Some(code) = arg(&body, "exit_before") {
        std::process::exit(code.parse().unwrap_or(1));
    }
    println!("hello from rust");
    eprintln!("stderr line from rust");

    let mut r = Map::new();
    r.insert("lang".into(), json!("rust"));
    r.insert("greeting".into(), json!(std::env::var("GREETING").ok()));
    r.insert("env_keys".into(), json!(std::env::vars().map(|(k, _)| k).collect::<Vec<_>>()));
    match kv::incr("default", "hits", 1) {
        Ok(n) => r.insert("hits".into(), json!(n)),
        Err(e) => r.insert("kv_error".into(), json!(e.name())),
    };
    if let Some(url) = arg(&body, "fetch") {
        match uno_spark::fetch("GET", url, &[], b"") {
            Ok(x) => {
                r.insert("fetch_status".into(), json!(x.status));
                r.insert("fetch_body".into(), json!(String::from_utf8_lossy(&x.body)));
            }
            Err(e) => {
                r.insert("fetch_status".into(), json!(e.name()));
            }
        }
    }

    let m0 = Instant::now();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    r.insert("realtime_ms".into(), json!(now.as_millis() as u64));
    let mut rnd = [0u8; 16];
    if unsafe { random_get(rnd.as_mut_ptr(), rnd.len()) } == 0 {
        r.insert("random".into(), json!(rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    }
    match std::fs::read_to_string("/data/hello.txt") {
        Ok(t) => r.insert("file".into(), json!(t)),
        Err(e) => r.insert("file_error".into(), json!(err_text(e))),
    };
    let mut dir: Vec<String> = std::fs::read_dir("/data")
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    dir.sort();
    r.insert("dir".into(), json!(dir));
    r.insert("write_error".into(), json!(std::fs::write("/data/new.txt", b"x").err().map(err_text)));
    r.insert("escape_error".into(), json!(std::fs::read("/../etc/passwd").err().map(err_text)));
    if let Some(ms) = arg(&body, "sleep_ms") {
        let t0 = Instant::now();
        std::thread::sleep(Duration::from_millis(ms.parse().unwrap_or(0)));
        r.insert("slept_ms".into(), json!(t0.elapsed().as_millis() as u64));
    }
    r.insert("monotonic_ok".into(), json!(Instant::now() >= m0));

    Response::json(200, &Value::Object(r))
}
