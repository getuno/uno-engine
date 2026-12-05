// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! spark-serve — the Spark preview front (docs/PREVIEW.md, docs/PREVIEW_RUNBOOK.md).
//!
//!   spark-serve [run]     serve (settings from the environment: deploy/spark-serve.env.example)
//!   spark-serve check     read the settings, the access file, the key and the state; serve nothing
//!   spark-serve token --account <n> [--apps <n>] [--plan free] [--label <text>] [--append <access file>]
//!                         a new token: printed once, only its hash goes to the access file
//!   spark-serve owners [--apply] [--assign SPACE=ACCOUNT]… [--by WHO]
//!                         owners for the spaces made before owners existed (GAPS D2): the dry
//!                         run lists them with the proposed account; --apply writes them, once

use spark_serve::builder::{self, Builder, NoBuilder};
use spark_serve::config::Config;
use spark_serve::core::Core;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn make_builder(cfg: &Config) -> Result<Box<dyn Builder>, String> {
    match cfg.builder.as_str() {
        "none" => Ok(Box::new(NoBuilder)),
        "dev" => dev_builder(cfg),
        "preview" => {
            let key = cfg.sign_key.as_ref().ok_or("SPARK_SIGN_KEY is not set: the preview signing key made at installation (docs/PREVIEW_RUNBOOK.md)")?;
            let signer = spark_signer::BuildSigner::load(key)?;
            eprintln!("[spark-serve] {}", builder::check_key(&signer.public(), cfg.allow_test_keys)?);
            let b = spark_serve::preview::PreviewBuilder::new(signer, key, cfg)?;
            eprintln!("[spark-serve] build steps cannot see: {}", b.hidden().iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
            Ok(Box::new(b))
        }
        // wasm only, through the deploy check and the pinned compiler (no JS/Python toolchains).
        "wasm" => {
            let key = cfg.sign_key.as_ref().ok_or("SPARK_SIGN_KEY is not set")?;
            let signer = spark_signer::BuildSigner::load(key)?;
            eprintln!("[spark-serve] {}", builder::check_key(&signer.public(), cfg.allow_test_keys)?);
            let compiler = spark_deploy::Compiler::from_env(cfg.cell_target.as_deref()).map_err(|e| e.to_string())?;
            Ok(Box::new(builder::WasmCliBuilder { compiler, signer, scratch: cfg.state_dir.join("build") }))
        }
        other => Err(format!("SPARK_BUILDER={other:?}: preview, wasm, dev or none")),
    }
}

#[cfg(feature = "dev-builder")]
fn dev_builder(cfg: &Config) -> Result<Box<dyn Builder>, String> {
    if let Some(t) = &cfg.cell_target {
        return Err(format!("SPARK_BUILDER=dev compiles for this host, the cells run {t}: use the preview builder"));
    }
    let key = cfg.sign_key.clone().unwrap_or_else(spark_signer::dev_key_path);
    let b = builder::DevBuilder::new(&key)?;
    eprintln!("[spark-serve] DEV builder: {}", builder::check_key(&b.public(), true)?);
    Ok(Box::new(b))
}

#[cfg(not(feature = "dev-builder"))]
fn dev_builder(_: &Config) -> Result<Box<dyn Builder>, String> {
    Err("SPARK_BUILDER=dev needs a binary built with --features dev-builder".into())
}

fn start() -> Result<(Config, Arc<Core>), String> {
    let cfg = Config::from_env()?;
    // The node keys that answered KK, kept between runs: no fallback to the shared key for them
    // on either line to the node (review 11.11, LOW-4). Written only when a KK session is made.
    spark_gw::remote::link_kk_seen_file(cfg.state_dir.join("link-kk-seen"));
    // The last report of the node's entry counted, kept between runs: a report counted just
    // before a restart is not counted again (docs/CONTROL_CHANNEL.md §2.2).
    spark_gw::remote::node_reports_counted_file(cfg.state_dir.join("node-reports-counted"));
    let builder = make_builder(&cfg)?;
    let t = std::time::Instant::now();
    let core = Arc::new(Core::new(cfg.clone(), builder)?);
    let (apps, _) = core.app_count();
    eprintln!(
        "[spark-serve] state {}: {apps} apps (each loaded on its first call), read in {} ms; access: {}; builder: {}; KV: {:?}",
        cfg.state_dir.display(),
        t.elapsed().as_millis(),
        core.reload_access()?,
        core.builder_label(),
        cfg.kv
    );
    Ok((cfg, core))
}

fn periodic(stop: Arc<AtomicBool>, every: Duration, f: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            let t = std::time::Instant::now();
            while t.elapsed() < every && !stop.load(Ordering::Acquire) {
                std::thread::sleep(every.min(Duration::from_millis(200)));
            }
            if !stop.load(Ordering::Acquire) {
                f();
            }
        }
    });
}

fn run() -> Result<(), String> {
    let (cfg, core) = start()?;
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores.clamp(2, 4))
        .max_blocking_threads(cfg.max_inflight + cfg.max_builds + 64)
        .thread_name("spark-serve-io")
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    if let Some(kv) = core.kv().cloned() {
        periodic(stop.clone(), cfg.kv_snapshot_every, move || {
            if let Err(e) = kv.save() {
                eprintln!("[spark-serve] KV snapshot FAILED: {e}");
            }
        });
    }
    if core.kv_move().is_some() {
        // The apps' KV to the node, one account after the other (docs/KV_MIGRATION.md).
        let c = core.clone();
        periodic(stop.clone(), Duration::from_secs(2), move || while c.kv_move_tick() {});
        // the node's marks (version floors, fences) to a node that came back: at once, not after
        // the move under way on the thread above
        let m = core.kv_move().cloned();
        periodic(stop.clone(), Duration::from_millis(200), move || {
            if let Some(m) = &m {
                m.remark();
            }
        });
    }
    if !cfg.idle_unload.is_zero() {
        let c = core.clone();
        periodic(stop.clone(), (cfg.idle_unload / 4).clamp(Duration::from_secs(1), Duration::from_secs(30)), move || {
            let n = c.unload_idle();
            if n > 0 {
                let (apps, loaded) = c.app_count();
                eprintln!("[spark-serve] unloaded {n} idle apps; {loaded} of {apps} loaded");
            }
        });
    }
    if cfg.timers {
        let c = core.clone();
        periodic(stop.clone(), Duration::from_secs(1), move || c.timers_tick());
    }
    if cfg.cell.is_some() {
        let c = core.clone();
        periodic(stop.clone(), cfg.link_every, move || c.link_tick());
        // What a node that keeps its deploys held for the process before this one is taken over,
        // once (docs/CONTROL_CHANNEL.md §7); nothing to do afterwards.
        let c = core.clone();
        periodic(stop.clone(), Duration::from_millis(500), move || c.adopt_tick());
        if cfg.rewarm_apps > 0 || cfg.rewarm_all {
            let c = core.clone();
            periodic(stop.clone(), Duration::from_secs(2), move || c.rewarm_tick());
        }
        if cfg.spare && cfg.spare_copies > 0 {
            // Host copies of apps with an engine of their own for the spare cells (docs/FAILOVER.md).
            let c = core.clone();
            periodic(stop.clone(), Duration::from_secs(2), move || c.spare_copies_tick());
        }
        if !cfg.cell_stats_every.is_zero() {
            let c = core.clone();
            periodic(stop.clone(), cfg.cell_stats_every, move || c.cell_stats_tick());
        }
        // The seL4 node's own HTTPS entry, if it has one: its counts into the meter, new grants.
        let c = core.clone();
        periodic(stop.clone(), spark_gw::EDGE_SYNC, move || c.edge_tick());
        if let Some(a) = &cfg.acme {
            let nc = Arc::new(spark_serve::node_cert::NodeCert::new(a, &cfg.domain, &cfg.state_dir)?);
            let said = if a.node_csr { ", and when the node says a new request" } else { "" };
            eprintln!("[spark-serve] node certificate: ACME at {}, checked every {} s{said}", a.directory, a.every.as_secs());
            let (c, n) = (core.clone(), nc.clone());
            periodic(stop.clone(), a.every, move || c.node_cert_tick(&n));
            if a.node_csr {
                let c = core.clone();
                periodic(stop.clone(), spark_gw::EDGE_SYNC, move || c.node_cert_said(&nc));
            }
        }
    }
    let c = core.clone();
    periodic(stop.clone(), cfg.usage_every, move || {
        if let Err(e) = c.usage.flush() {
            eprintln!("[spark-serve] usage: {e}");
        }
    });
    let res: Result<(), String> = rt.block_on(async {
        use tokio::signal::unix::{SignalKind, signal};
        let std_l = std::net::TcpListener::bind(cfg.listen).map_err(|e| format!("listen on {}: {e}", cfg.listen))?;
        std_l.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = tokio::net::TcpListener::from_std(std_l).map_err(|e| e.to_string())?;
        eprintln!("[spark-serve] listening on {} for *.{} (API at api.{})", listener.local_addr().map_err(|e| e.to_string())?, cfg.domain, cfg.domain);
        let (tx, rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(spark_serve::http::serve(listener, core.clone(), rx));
        let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
        let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = int.recv() => break,
                _ = hup.recv() => {
                    let c = core.clone();
                    match tokio::task::spawn_blocking(move || c.reload_access()).await {
                        Ok(Ok(s)) => eprintln!("[spark-serve] access file reloaded: {s}"),
                        Ok(Err(e)) => eprintln!("[spark-serve] access file NOT reloaded, the previous one stays: {e}"),
                        Err(e) => eprintln!("[spark-serve] reload: {e}"),
                    }
                }
            }
        }
        eprintln!("[spark-serve] stopping: no new connections, finishing calls (up to {} s)", cfg.drain.as_secs());
        core.draining.store(true, Ordering::Release);
        let _ = tx.send(true);
        let _ = server.await;
        Ok(())
    });
    stop.store(true, Ordering::Release);
    core.finish(cfg.drain);
    rt.shutdown_timeout(Duration::from_secs(1));
    eprintln!("[spark-serve] stopped");
    res
}

fn token(args: &[String]) -> Result<(), String> {
    let mut account = None;
    let mut extra = String::new();
    let mut append = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--account" => account = Some(val()?.parse::<u64>().map_err(|_| "--account is a number")?),
            "--apps" => extra += &format!(" apps={}", val()?.parse::<u32>().map_err(|_| "--apps is a number")?),
            "--plan" => extra += &format!(" plan={}", val()?.parse::<spark_gw::plan::Plan>()?.as_str()),
            "--label" => {
                let l = val()?;
                if l.is_empty() || l.contains(|c: char| c.is_whitespace() || c == '#') {
                    return Err("--label: one word, no spaces or '#'".into());
                }
                extra += &format!(" label={l}");
            }
            "--append" => append = Some(val()?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    let account = account.filter(|&a| a > 0).ok_or("--account <n> (a positive number) is required")?;
    let token = spark_serve::access::new_token();
    let line = format!("token {} account={account}{extra}", spark_serve::access::sha256_hex(token.as_bytes()));
    spark_serve::access::Access::parse(&line).map_err(|e| format!("internal: {e}"))?;
    match append {
        Some(path) => {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&path).map_err(|e| format!("{path}: {e}"))?;
            writeln!(f, "{line}").map_err(|e| format!("{path}: {e}"))?;
            eprintln!("added to {path}: {line}\nnow: systemctl reload spark-serve");
        }
        None => eprintln!("add this line to the access file, then systemctl reload spark-serve:\n{line}"),
    }
    // The token itself: shown once, kept nowhere.
    println!("{token}");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        None | Some("run") => run(),
        Some("check") => start().map(|_| eprintln!("[spark-serve] check passed")),
        Some("token") => token(&args[2..]),
        Some("owners") => spark_serve::owners::main(&args[2..]),
        _ => Err("usage: spark-serve [run] | check | token --account <n> [--apps <n>] [--plan free] [--label <word>] [--append <access file>] | owners [--apply] [--assign SPACE=ACCOUNT]... [--by WHO]".into()),
    };
    if let Err(e) = res {
        eprintln!("spark-serve: {e}");
        std::process::exit(1);
    }
}
