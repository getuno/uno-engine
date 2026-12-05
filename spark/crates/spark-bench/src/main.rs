// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-client overhead and speed of Spark cells (docs/DEMO_BENCH.md).
//!
//! The same apps (bench/apps: Rust, JS, Python) through the same gateway code, on either cell
//! backend: the in-process cell (Linux + Wasmtime, this process) or a remote cell system (the seL4
//! node, `SPARK_CELL=<addr>`). A client is one app of one account.
//!
//!   spark-bench prepare <out-dir> <rust-hello.wasm>
//!       builds the three apps with spark-builder (JS and Python on the shared runtime) for the
//!       cells' target (`SPARK_BENCH_TARGET`, default this host) into <out-dir>/<lang>.{cwasm,bundle}
//!   spark-bench run <dir> <lang> [clients N] [conc C] [secs S] [settle S] [spin MS] [hot K] [tag T]
//!       deploys N clients of <lang> (tag T > 0: names b<lang>-t<T>-<i>, accounts 10000 + T*100000 + i, so that
//!       runs against one long-lived cell system deploy new clients, not the last run's again), measures memory (RSS/PSS of this process, or the cell
//!       system's counters), first calls, idle CPU, calls/s with p50/p99 and the memory of C
//!       requests at once; one JSON object on stdout
use serde_json::{Value, json};
use spark_core::vfs::Bundle;
use spark_gw::backends::{DirStorage, MemKv, MockAi, MockDb};
use spark_gw::exec::{Services, Spark};
use spark_gw::fetch::{FetchPolicy, Fetcher};
use spark_gw::plan::Plan;
use spark_gw::secrets::Secrets;
use spark_gw::{Gateway, HttpIn, HttpOut};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("spark-bench: {m}");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("prepare") if args.len() == 4 => prepare(Path::new(&args[2]), Path::new(&args[3])),
        Some("run") if args.len() >= 4 => run(Path::new(&args[2]), &args[3], &args[4..]),
        _ => die("usage: spark-bench prepare <out-dir> <rust-hello.wasm> | run <dir> <rust|js|python> [clients N] [conc C] [secs S] [settle S] [spin MS] [hot K] [tag T]"),
    }
}

// ------------------------------------------------------------------ prepare

fn prepare(out: &Path, rust_wasm: &Path) {
    let mut cfg = spark_builder::BuilderConfig::from_env();
    cfg.target = std::env::var("SPARK_BENCH_TARGET").ok().filter(|t| !t.is_empty());
    cfg.shared_runtime = true;
    let key = std::env::var("SPARK_BENCH_KEY").map(std::path::PathBuf::from).unwrap_or_else(|_| spark_signer::dev_key_path());
    let signer = spark_signer::BuildSigner::load(&key).unwrap_or_else(|e| die(e));
    let b = spark_builder::Builder::new(cfg, signer).unwrap_or_else(|e| die(e));
    std::fs::create_dir_all(out).unwrap_or_else(|e| die(e));
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bench/apps");
    let srcs: [(&str, spark_builder::SourceKind, std::path::PathBuf, &str); 3] = [
        ("rust", spark_builder::SourceKind::Wasm, rust_wasm.to_path_buf(), "app.wasm"),
        ("js", spark_builder::SourceKind::Js, root.join("js/index.js"), "index.js"),
        ("python", spark_builder::SourceKind::Python, root.join("python/app.py"), "app.py"),
    ];
    for (lang, kind, src, file) in srcs {
        let source = std::fs::read(&src).unwrap_or_else(|e| die(format!("{}: {e}", src.display())));
        let t = Instant::now();
        let built = b
            .build(spark_builder::BuildRequest { account: 1, name: format!("bench-{lang}"), seq: 1, kind, source, file_name: Some(file.into()), entry: None })
            .unwrap_or_else(|e| die(format!("{lang}: {e:?}")));
        let blob = built.bundle.to_blob();
        std::fs::write(out.join(format!("{lang}.cwasm")), &built.cwasm).unwrap_or_else(|e| die(e));
        std::fs::write(out.join(format!("{lang}.bundle")), &blob).unwrap_or_else(|e| die(e));
        eprintln!(
            "[prepare] {lang}: code {} KiB{}, bundle {} KiB, {} ms",
            built.cwasm.len() >> 10,
            if built.runtime.is_some() { " (shared runtime)" } else { "" },
            blob.len() >> 10,
            t.elapsed().as_millis()
        );
    }
}

// ------------------------------------------------------------------ run

/// Resident memory of this process (`/proc/self/smaps_rollup`), KiB: Rss, Pss, private dirty.
fn mem_kib() -> (u64, u64, u64) {
    let s = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
    let f = |k: &str| s.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse().ok()).unwrap_or(0);
    (f("Rss:"), f("Pss:"), f("Private_Dirty:"))
}

/// CPU of this process so far (user + system), µs.
fn cpu_us() -> u64 {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) };
    let tv = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    tv(r.ru_utime) + tv(r.ru_stime)
}

fn pct(v: &mut [u64], p: f64) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[(((v.len() - 1) as f64) * p).round() as usize]
}

fn spark(account: u64, name: String) -> Spark {
    Spark {
        account,
        name,
        plan: Plan::Small,
        env: HashMap::new(),
        secrets: Secrets::default(),
        kv: vec![],
        dbs: vec![],
        storage: false,
        ai: false,
        dev_cpu_ms: Some(1000),
        dev_cell_mem: None,
        always_on: false,
        dev_idle_ms: None,
        space_ticket: None,
        kv_space: None,
        exit_ip: None,
    }
}

fn ask(gw: &Gateway, name: &str, body: &str) -> (u64, HttpOut) {
    let t = Instant::now();
    let o = gw.handle(name, HttpIn { method: "POST".into(), url: format!("https://{name}.spark.local/"), headers: vec![], body: body.as_bytes().to_vec() });
    (t.elapsed().as_micros() as u64, o)
}

fn ok(o: &HttpOut) -> bool {
    o.status == 200 && o.body.starts_with(b"pong")
}

struct Snap {
    rss: u64,
    pss: u64,
    dirty: u64,
    cells: Vec<(String, u64)>,
}

fn snap(gw: &Gateway) -> Snap {
    let (rss, pss, dirty) = mem_kib();
    Snap { rss, pss, dirty, cells: if gw.is_remote() { gw.cell_stats() } else { vec![] } }
}

fn snap_json(s: &Snap) -> Value {
    json!({"rss_kib": s.rss, "pss_kib": s.pss, "private_dirty_kib": s.dirty, "cells": s.cells.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<serde_json::Map<_, _>>()})
}

/// (Δ RSS, Δ PSS) per client, KiB, from `a` to `b` over `n` clients.
fn per(a: &Snap, b: &Snap, n: u64) -> Value {
    let d = |x: u64, y: u64| (y as f64 - x as f64) / n.max(1) as f64;
    json!({"rss_kib": d(a.rss, b.rss), "pss_kib": d(a.pss, b.pss), "private_dirty_kib": d(a.dirty, b.dirty)})
}

fn run(dir: &Path, lang: &str, opts: &[String]) {
    let opt = |k: &str, d: u64| opts.windows(2).find(|w| w[0] == k).and_then(|w| w[1].parse().ok()).unwrap_or(d);
    let (n, conc, secs, settle, spin) = (opt("clients", 100), opt("conc", 8), opt("secs", 20), opt("settle", 30), opt("spin", 200));
    let hot = opt("hot", n).clamp(1, n.max(1));
    let tag = opt("tag", 0);
    let code = std::fs::read(dir.join(format!("{lang}.cwasm"))).unwrap_or_else(|e| die(format!("{lang}.cwasm: {e} (spark-bench prepare first)")));
    let blob = std::fs::read(dir.join(format!("{lang}.bundle"))).unwrap_or_else(|e| die(e));
    let bundle = || if blob.is_empty() { Bundle::empty() } else { Bundle::from_blob_copied(&blob).unwrap_or_else(|e| die(e)) };

    let tmp = std::env::temp_dir().join(format!("spark-bench-{}", std::process::id()));
    let svc = Services {
        kv: Arc::new(MemKv::default()),
        storage: Arc::new(DirStorage { root: tmp.clone() }),
        db: Arc::new(MockDb),
        ai: Arc::new(MockAi),
        fetch: Fetcher::new(FetchPolicy::default()),
        machines: Arc::new(spark_gw::uno_machines::UnoMachines::off()),
        timers: None,
        exit: None,
        space: Arc::new(spark_gw::backends::NoSpace),
    };
    let mut gw = match std::env::var("SPARK_CELL").ok().filter(|a| !a.is_empty()) {
        Some(addr) => Gateway::new_remote(svc, &addr).unwrap_or_else(|e| die(format!("cell system at {addr}: {e}"))),
        None => Gateway::new(svc),
    };
    let signer = spark_signer::TestSigner::load(&spark_signer::dev_key_path()).unwrap_or_else(|e| die(e));
    gw.set_dev_signer(Box::new(move |m| signer.sign(m).to_vec()));
    let backend = if gw.is_remote() { gw.system_label() } else { "in-process cell (Linux + Wasmtime)".into() };
    eprintln!("[run] {lang}: {n} clients, backend {backend}");

    let s0 = snap(&gw);
    let names: Vec<String> = (0..n).map(|i| if tag > 0 { format!("b{lang}-t{tag}-{i}") } else { format!("b{lang}-{i}") }).collect();
    let mut deploy_us = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let t = Instant::now();
        gw.deploy(spark(10_000 + tag * 100_000 + i as u64, name.clone()), &code, bundle()).unwrap_or_else(|e| die(format!("deploy {name}: {e}")));
        deploy_us.push(t.elapsed().as_micros() as u64);
    }
    let s1 = snap(&gw);
    eprintln!("[run] deployed: RSS {} -> {} MiB", s0.rss >> 10, s1.rss >> 10);

    // the first call of every client
    let mut first_us = Vec::new();
    let mut first_bad = 0u64;
    for name in &names {
        let (us, o) = ask(&gw, name, "ping");
        if !ok(&o) {
            first_bad += 1;
            if first_bad <= 3 {
                eprintln!("[run] first call {name}: {} {:?} {}", o.status, o.error_code, String::from_utf8_lossy(&o.body[..o.body.len().min(200)]));
            }
        }
        first_us.push(us);
    }
    let s2 = snap(&gw);

    // idle: nobody calls; the process's CPU and memory over `settle` seconds
    let c0 = cpu_us();
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(settle));
    let idle_cpu_us = cpu_us() - c0;
    let idle_wall_us = t0.elapsed().as_micros() as u64;
    let s3 = snap(&gw);

    // calls/s: `conc` callers, each going round the first `hot` clients
    let stop = AtomicBool::new(false);
    let bad = AtomicU64::new(0);
    let c1 = cpu_us();
    let t1 = Instant::now();
    let mut lat: Vec<u64> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..conc)
            .map(|t| {
                let (gw, names, stop, bad) = (&gw, &names, &stop, &bad);
                sc.spawn(move || {
                    let mut v = Vec::new();
                    let mut k = t;
                    while !stop.load(Ordering::Relaxed) {
                        let (us, o) = ask(gw, &names[(k % hot) as usize], "ping");
                        if !ok(&o) {
                            bad.fetch_add(1, Ordering::Relaxed);
                        }
                        v.push(us);
                        k += conc;
                    }
                    v
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(secs));
        stop.store(true, Ordering::Relaxed);
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let load_wall = t1.elapsed().as_secs_f64();
    let load_cpu_us = cpu_us() - c1;
    let calls = lat.len() as u64;

    // memory of `conc` requests at once, each holding the CPU for `spin` ms
    let s4 = snap(&gw);
    let peak = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let mut spin_us: Vec<u64> = std::thread::scope(|sc| {
        let sampler = sc.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                peak.fetch_max(mem_kib().0, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let hs: Vec<_> = (0..conc)
            .map(|t| {
                let (gw, names) = (&gw, &names);
                sc.spawn(move || ask(gw, &names[(t % n) as usize], &format!("spin {spin}")))
            })
            .collect();
        let r: Vec<u64> = hs
            .into_iter()
            .map(|h| {
                let (us, o) = h.join().unwrap();
                if !ok(&o) {
                    eprintln!("[run] spin: {} {:?}", o.status, o.error_code);
                }
                us
            })
            .collect();
        done.store(true, Ordering::Relaxed);
        sampler.join().unwrap();
        r
    });
    let peak = peak.load(Ordering::Relaxed);

    let r = json!({
        "lang": lang,
        "backend": backend,
        "clients": n, "tag": tag, "conc": conc, "hot": hot, "secs": secs, "settle_s": settle, "spin_ms": spin,
        "code_bytes": code.len(), "bundle_bytes": blob.len(),
        "deploy_us": {"p50": pct(&mut deploy_us, 0.5), "p99": pct(&mut deploy_us, 0.99), "max": pct(&mut deploy_us, 1.0)},
        "first_call_us": {"p50": pct(&mut first_us, 0.5), "p99": pct(&mut first_us, 0.99), "max": pct(&mut first_us, 1.0), "bad": first_bad},
        "mem": {"start": snap_json(&s0), "deployed": snap_json(&s1), "called_once": snap_json(&s2), "idle": snap_json(&s3), "before_spin": snap_json(&s4), "spin_peak_rss_kib": peak},
        "per_client_kib": {"deployed": per(&s0, &s1, n), "called_once": per(&s0, &s2, n), "idle": per(&s0, &s3, n)},
        "per_active_request_rss_kib": (peak as f64 - s4.rss as f64) / conc.max(1) as f64,
        "idle_cpu": {"us": idle_cpu_us, "wall_us": idle_wall_us, "per_client_ppm": idle_cpu_us as f64 * 1e6 / idle_wall_us.max(1) as f64 / n.max(1) as f64},
        "load": {"calls": calls, "bad": bad.load(Ordering::Relaxed), "calls_per_s": calls as f64 / load_wall, "cpu_us_per_call": load_cpu_us as f64 / calls.max(1) as f64,
                 "p50_us": pct(&mut lat, 0.5), "p99_us": pct(&mut lat, 0.99), "max_us": pct(&mut lat, 1.0)},
        "spin_us": {"p50": pct(&mut spin_us, 0.5), "max": pct(&mut spin_us, 1.0)},
    });
    println!("{r}");
    let _ = std::fs::remove_dir_all(&tmp);
}
