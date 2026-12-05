// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Row filtering (M1 round 3): full Cedar per row vs a `RowRule` from Cedar partial evaluation
//! evaluated in the core — natively and with the engine in Wasmtime. tracker.cedar, `read` of
//! `tasks` by a member of two of four projects (half the rows visible).
//!
//!   cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module,predicates --crate-type cdylib
//!   cargo run --release -p uno-policy-host --example bench_rows

use std::hint::black_box;
use std::time::Instant;

use serde_json::{Map, Value, json};
use uno_guardian_core::RowRules;
use uno_guardian_core::policy::Policy;
use uno_policy::NativePolicy;
use uno_policy::biscuit_auth::KeyPair;
use uno_policy_host::{Options, PolicyHost, default_wasm_path};

const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");
const SP: &str = "tracker:acme";

fn m(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

/// Median time of `iters` calls, in µs.
fn med(iters: usize, mut f: impl FnMut()) -> f64 {
    let mut t: Vec<f64> = (0..iters)
        .map(|_| {
            let s = Instant::now();
            f();
            s.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(|a, b| a.partial_cmp(b).unwrap());
    t[t.len() / 2]
}

fn row(i: usize) -> (String, Map<String, Value>) {
    let r = json!({
        "project": (["P1", "P2", "P3", "P4"][i % 4]),
        "assignee": (["bob", "alice", "carol"][i % 3]),
        "status": (["todo", "doing", "done"][i % 3]),
        "title": format!("Task number {i}"),
        "estimate": i % 13,
    });
    (format!("T-{i}"), m(r))
}

fn main() {
    let key = KeyPair::new();
    let hex = key.public().to_bytes_hex();
    let wasm = std::fs::read(default_wasm_path()).expect("build uno_policy.wasm with predicates first (see the header)");
    let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1", "P3"]}));

    let native = NativePolicy::new(key.public());
    let native_rules = RowRules::new(NativePolicy::new(key.public()));
    let host = PolicyHost::from_wasm(&wasm, &hex, Options::default()).unwrap();
    let wasm_full = host.policy();
    let host2 = PolicyHost::from_wasm(&wasm, &hex, Options::default()).unwrap();
    let wasm_rules = RowRules::new(host2.policy());
    let engines: [(&str, &dyn Policy); 4] =
        [("native full Cedar", &native), ("native RowRules", &native_rules), ("wasmtime full Cedar", &wasm_full), ("wasmtime RowRules", &wasm_rules)];
    let ids: Vec<String> = engines.iter().map(|(_, p)| p.compile(SP, TRACKER).unwrap()).collect();

    // The rule itself: partial evaluation + conversion, once per (policy, principal, action).
    let n = native.row_rule(SP, &ids[0], &bob, "read").unwrap().expect("representable");
    println!("rule: {} permits, {} forbids", n.permits.len(), n.forbids.len());
    println!("make the rule (partial eval), native:   {:>9.1} µs", med(200, || drop(black_box(native.row_rule(SP, &ids[0], &bob, "read")))));
    println!("make the rule (partial eval), wasmtime: {:>9.1} µs", med(200, || drop(black_box(wasm_full.row_rule(SP, &ids[2], &bob, "read")))));
    println!();

    for count in [20usize, 1_000, 100_000] {
        let rows: Vec<(String, Map<String, Value>)> = (0..count).map(row).collect();
        let refs: Vec<(&str, &Map<String, Value>)> = rows.iter().map(|(i, r)| (i.as_str(), r)).collect();
        let want = native.filter_rows(SP, &ids[0], &bob, "read", "tasks", &refs);
        println!("{count} rows ({} visible):", want.iter().filter(|b| **b).count());
        for ((label, p), id) in engines.iter().zip(&ids) {
            assert_eq!(p.filter_rows(SP, id, &bob, "read", "tasks", &refs), want, "{label}");
            let full = label.contains("full");
            let iters = if full { (20_000 / count).clamp(3, 200) } else { (2_000_000 / count).clamp(5, 2_000) };
            let us = med(iters, || drop(black_box(p.filter_rows(SP, id, &bob, "read", "tasks", &refs))));
            println!("  {label:<22} {:>12.1} µs/call  {:>8.3} µs/row", us, us / count as f64);
        }
    }
    let (rules, unrepresentable) = native_rules.stats();
    println!("\nrules cached: {rules} ({unrepresentable} not representable)");
}
