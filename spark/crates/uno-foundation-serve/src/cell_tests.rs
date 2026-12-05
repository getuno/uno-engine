// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Ops in their own cells (`cell.rs`, guest/fnd-oprun): the op module is taken from
//! `FND_OPRUN_WASM`, else from where `scripts/fnd-oprun-build.sh` puts it; without it the tests
//! print SKIPPED (they are not `#[ignore]`: on a machine with the module built they run every time).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::json;
use uno_guardian::biscuit_auth::KeyPair;
use uno_guardian::ops::wrap_js;
use uno_guardian::{Config, Guardian, OpRunner, RunError};
use uno_jsrun::JsUpstream;

use crate::cell::CellOps;
use crate::heads::{self, FixedClock, GOf};

fn module() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("FND_OPRUN_WASM") {
        return Some(PathBuf::from(p));
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    [root.join("guest/fnd-oprun/target/wasm32-wasip1/release/fnd_oprun.wasm"), home.join(".cache/uno-vmm-build/fnd-ds/guest-oprun/wasm32-wasip1/release/fnd_oprun.wasm")]
        .into_iter()
        .find(|p| p.is_file())
}

macro_rules! module_or_skip {
    () => {
        match module() {
            Some(p) => p,
            None => {
                eprintln!("SKIPPED: no fnd_oprun.wasm (scripts/fnd-oprun-build.sh, or FND_OPRUN_WASM)");
                return;
            }
        }
    };
}

fn cell(instructions: Option<u64>, limits: spark_proto::InvokeLimits) -> Option<CellOps> {
    Some(CellOps::open(&module()?, limits, instructions).unwrap())
}

const INPUT: &str = r#"{"args": {"by": 2}, "rows": {"a": {"n": 5}}, "me": {"user": "alice"}}"#;

fn run(c: &CellOps, source: &str) -> Result<serde_json::Value, RunError> {
    c.run("js", "sha256:x", &wrap_js(source), &serde_json::from_str(INPUT).unwrap())
}

#[test]
fn the_module_reaches_nothing_but_its_input() {
    let m = module_or_skip!();
    let foreign = CellOps::foreign_imports(&m).unwrap();
    assert!(foreign.is_empty(), "the op cell imports host functions it must not have: {foreign:?}");
}

#[test]
fn an_op_runs_in_its_own_cell() {
    let _ = module_or_skip!();
    let c = cell(None, CellOps::LIMITS).unwrap();
    // The op's answer, as the in-process runner gives it.
    let t = Instant::now();
    let v = run(&c, "export function apply({args, rows}) { return { a: { n: rows.a.n + args.by } } }").unwrap();
    let first = t.elapsed();
    assert_eq!(v, json!({"ok": true, "set": {"a": {"n": 7}}}));
    let t = Instant::now();
    let v = run(&c, "export function check({me}) { return me.user === 'bob' || 'not bob' }\nexport function apply() { return {} }").unwrap();
    let second = t.elapsed();
    assert_eq!(v, json!({"ok": false, "error": "check_failed", "message": "not bob"}));
    let v = run(&c, "export function apply() { throw new Error('boom') }").unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"], "op_failed");
    assert!(v["message"].as_str().unwrap().contains("boom"));
    // Code that does not run at all: 422 from the cell → Failed, with the reason.
    let e = run(&c, "export function apply( {").unwrap_err();
    assert!(matches!(&e, RunError::Failed(m) if m.contains("op cell 422")), "{e:?}");
    let e = c.run("py", "", "def apply(): pass", &json!({})).unwrap_err();
    assert!(matches!(&e, RunError::Failed(m) if m.contains("js")), "{e:?}");
    // Nothing is shared between ops: a global set by one is not seen by the next.
    run(&c, "globalThis.leak = 1; export function apply() { return {} }").unwrap();
    let v = run(&c, "export function apply() { return { a: { leaked: typeof globalThis.leak } } }").unwrap();
    assert_eq!(v["set"]["a"]["leaked"], "undefined");
    println!("op in its own cell: first {} ms, second {} ms, {} ops, guest CPU total {} ms (emulator, this build)", first.as_millis(), second.as_millis(), c.runs.load(Ordering::Relaxed), c.cpu_us.load(Ordering::Relaxed) / 1000);
}

#[test]
fn a_runaway_op_is_stopped_by_the_cell_not_only_by_boa() {
    let _ = module_or_skip!();
    // boa's own budget first (the default instructions): a 422 with boa's reason.
    let c = cell(None, CellOps::LIMITS).unwrap();
    let e = run(&c, "export function apply() { while (true) {} }").unwrap_err();
    assert!(matches!(&e, RunError::Failed(m) if m.contains("op cell 422")), "{e:?}");
    // boa's instruction budget out of the way (its loop-iteration backstop is 10M; this loop
    // does ~9M heavy iterations, minutes of CPU): the runtime's CPU deadline stops the cell.
    let c = cell(Some(u64::MAX / 4), spark_proto::InvokeLimits { cpu_us: 50_000, wall_us: 2_000_000, mem_bytes: 128 << 20 }).unwrap();
    let t = Instant::now();
    let e = run(&c, "export function apply() { let s = 0; for (let i = 0; i < 9e6; i++) { s += JSON.parse(JSON.stringify({a: [i, i + 1, Math.sqrt(i)]})).a[2] } return { a: { n: s } } }").unwrap_err();
    let took = t.elapsed();
    assert!(matches!(&e, RunError::Failed(m) if m.contains("CPU budget")), "{e:?}");
    assert!(took.as_millis() < 1500, "stopped after {took:?}, the CPU budget was 50 ms");
    assert_eq!(c.stopped.load(Ordering::Relaxed), 1);
    // Memory: the ceiling of the cell, not of this process.
    let c = cell(Some(u64::MAX / 4), spark_proto::InvokeLimits { cpu_us: 2_000_000, wall_us: 4_000_000, mem_bytes: 48 << 20 }).unwrap();
    let e = run(&c, "const a = []; export function apply() { for (;;) a.push(new Array(1 << 18).fill(1.5)) }").unwrap_err();
    assert!(matches!(&e, RunError::Failed(_)), "{e:?}");
    println!("runaway op stopped by the cell in {} ms; memory hog: {e:?} (emulator)", took.as_millis());
    // The cell is still good after the stops.
    let v = run(&c, "export function apply({rows}) { return { a: { n: rows.a.n } } }").unwrap();
    assert_eq!(v["set"]["a"]["n"], 5);
}

#[test]
fn the_demo_heads_are_the_same_over_the_op_cell() {
    let _ = module_or_skip!();
    let dir = std::env::temp_dir().join(format!("fnd-cell-heads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let key = KeyPair::new();
    let (store, _) = crate::filestore::open_sized(&dir, "file", 64).unwrap();
    let ops = cell(None, CellOps::LIMITS).unwrap();
    let g: GOf<CellOps> = Guardian::new(store, ops, JsUpstream::default(), FixedClock(AtomicU64::new(heads::T0)), Config { root: key.public(), public_url: Some("https://fnd.test".into()) });
    let t = Instant::now();
    let (bank, tracker, all) = heads::drive(&g, &key);
    let took = t.elapsed();
    assert_eq!((bank.0, bank.1.as_str()), heads::BANK_HEAD);
    assert_eq!((tracker.0, tracker.1.as_str()), heads::TRACKER_HEAD);
    assert_eq!(all, heads::ALL_ENTRIES);
    let runs = g.runner.runs.load(Ordering::Relaxed);
    println!("demo workload over the op cell: {runs} ops in cells, {} ms total, guest CPU {} ms (emulator)", took.as_millis(), g.runner.cpu_us.load(Ordering::Relaxed) / 1000);
    assert!(runs >= 4, "{runs} ops ran in cells");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ops_of_many_spaces_run_in_cells_at_once() {
    let _ = module_or_skip!();
    let c = std::sync::Arc::new(cell(None, CellOps::LIMITS).unwrap());
    let t = Instant::now();
    let hs: Vec<_> = (0..8)
        .map(|i| {
            let c = c.clone();
            std::thread::spawn(move || {
                for j in 0..10 {
                    let v = c.run("js", "", &wrap_js(&format!("export function apply({{rows}}) {{ return {{ a: {{ n: rows.a.n * {i} + {j} }} }} }}")), &serde_json::from_str(INPUT).unwrap()).unwrap();
                    assert_eq!(v["set"]["a"]["n"], 5 * i + j);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let took = t.elapsed();
    println!("80 ops in cells on 8 threads: {} ms, {:.1} ms per op per thread (emulator)", took.as_millis(), took.as_secs_f64() * 1000.0 / 10.0);
    assert_eq!(c.runs.load(Ordering::Relaxed), 80);
}

