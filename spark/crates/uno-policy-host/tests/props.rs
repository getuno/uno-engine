// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy module in Wasmtime decides as the native engine, over random inputs (M1_SPEC §12
//! variant (c): the guardian PD asks the wasm module; hosts N and S ask the same code natively).
//! Needs the module built first (see `tests/host.rs`):
//!
//!   cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module,predicates --crate-type cdylib
//!   cargo test -p uno-policy-host --test props -- --ignored
//!
//! `PROPS_SEED` / `PROPS_SCALE` as in `crates/uno-guardian/tests/props.rs`.

use proptest::prelude::*;
use proptest::test_runner::{Config as PtConfig, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Map, Value, json};
use uno_guardian_core::policy::{Policy, Resource, TicketCheck};
use uno_policy::biscuit_auth::{Biscuit, BlockBuilder, KeyPair};
use uno_policy::{NativePolicy, ticket};
use uno_policy_host::{Options, PolicyHost, default_wasm_path};

const NOW: u64 = 1_792_000_000;
const SP: &str = "props:a";
const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");
const BANK: &str = include_str!("../../../foundation/demo/bank/bank.cedar");
const OWNERS: &str = r#"
permit(principal, action == Action::"read", resource) when { resource has owner && resource.owner == principal.id };
permit(principal, action == Action::"read", resource) when { resource.table == "accounts" && principal has role && principal.role == "auditor" };
forbid(principal, action == Action::"read", resource) when { resource has sealed && resource.sealed == true };
permit(principal, action in [Action::"insert", Action::"update"], resource) when { context has args && context.args has n && context.args.n == 1 };
"#;

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u64>().prop_map(|n| json!(n)),
        (-1e6f64..1e6).prop_map(|f| json!(f)),
        prop::sample::select(&["alice", "bob", "P1", "P2", "manager", "member", "auditor", "accounts", "tasks", ""][..]).prop_map(|s| json!(s)),
    ];
    leaf.prop_recursive(2, 8, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            prop::collection::btree_map(prop::sample::select(&["a", "n", "id", "__entity", "type"][..]), inner, 0..3)
                .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())),
        ]
    })
}

fn attrs(keys: &'static [&'static str]) -> impl Strategy<Value = Map<String, Value>> {
    let v = prop_oneof![
        3 => prop::sample::select(&["alice", "bob", "P1", "manager", "member", "auditor", "tasks", "accounts"][..]).prop_map(|s| json!(s)),
        1 => prop::collection::vec(prop::sample::select(&["P1", "P2"][..]).prop_map(|s| json!(s)), 0..3).prop_map(Value::Array),
        1 => any::<bool>().prop_map(Value::Bool),
        2 => json_value(),
    ];
    prop::collection::btree_map(prop::sample::select(keys), v, 0..5).prop_map(|m| m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn block() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(&["read", "op", "admin"][..]).prop_map(|o| format!("check if operation(\"{o}\");")),
        prop::sample::select(&[SP, "other:x"][..]).prop_map(|s| format!("check if req_space(\"{s}\");")),
        (-200i64..400).prop_map(|d| format!("check if time($t), $t <= {};", ticket::rfc3339((NOW as i64 + d) as u64))),
        Just("right(\"admin\"); user(\"admin\"); space(\"*\");".to_string()),
    ]
}

/// §12: for random principals, rows (with values Cedar cannot take), actions, contexts, the demo
/// policies and random tickets (narrowed by random blocks), the wasm module answers exactly as the
/// native engine — `allow`, `filter_rows`, `row_rule`, `verify_ticket` — and a ticket the module
/// narrows (`attenuate`) passes natively no more than its parent.
#[test]
#[ignore = "needs uno_policy.wasm (see the file header)"]
fn wasm_and_native_decide_alike() {
    let wasm_bytes = std::fs::read(default_wasm_path()).expect("build uno_policy.wasm first (see the file header)");
    let key = KeyPair::new();
    let host = PolicyHost::from_wasm(&wasm_bytes, &key.public().to_bytes_hex(), Options::default()).unwrap();
    let wasm = host.policy();
    let native = NativePolicy::new(key.public());
    let strat = (
        prop::sample::select(&[TRACKER, BANK, OWNERS][..]),
        prop::sample::select(&["alice", "bob", "admin"][..]),
        attrs(&["role", "projects", "id", "name"]),
        prop::sample::select(&["accounts", "tasks", "members"][..]),
        prop::collection::vec(attrs(&["owner", "project", "assignee", "status", "sealed", "table"]), 1..5),
        prop::sample::select(&["read", "insert", "update", "delete", "op:transfer", "op:set_status"][..]),
        json_value(),
        (prop::sample::subsequence(&["read", "op", "admin"][..], 0..=3), prop::collection::vec(block(), 0..3), prop::sample::select(&["read", "op", "admin"][..]), prop::sample::select(&[Some(SP), Some("other:x"), None][..]), -500i64..2_000_000),
    );
    let cases = 300 * std::env::var("PROPS_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1u32);
    let seed: u64 = std::env::var("PROPS_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5eed_6a2d_1a4e);
    let mut s = [7u8; 32];
    s[..8].copy_from_slice(&seed.to_le_bytes());
    let mut runner = TestRunner::new_with_rng(PtConfig { cases, failure_persistence: None, max_shrink_iters: 200, ..PtConfig::default() }, TestRng::from_seed(RngAlgorithm::ChaCha, &s));
    let r = runner.run(&strat, |(text, uid, mut principal, table, rows, action, args, (rights, blocks, op, space, at))| {
        principal.insert("id".into(), json!(uid));
        let ctx = json!({"args": args});
        let (pn, pw) = (native.compile(SP, text).unwrap(), wasm.compile(SP, text).unwrap());
        prop_assert_eq!(&pn, &pw);
        let ids: Vec<String> = (0..rows.len()).map(|i| format!("{table}-{i}")).collect();
        let refs: Vec<(&str, &Map<String, Value>)> = ids.iter().map(String::as_str).zip(rows.iter()).collect();
        for (id, row) in &refs {
            let r = Resource { table, id, row: Some(row) };
            prop_assert_eq!(native.allow(SP, &pn, &principal, action, r, &ctx), wasm.allow(SP, &pw, &principal, action, r, &ctx), "allow {} {:?}", action, row);
        }
        prop_assert_eq!(native.filter_rows(SP, &pn, &principal, action, table, &refs), wasm.filter_rows(SP, &pw, &principal, action, table, &refs));
        prop_assert_eq!(native.row_rule(SP, &pn, &principal, action), wasm.row_rule(SP, &pw, &principal, action));
        // Tickets.
        let mut code = format!("user(\"{uid}\"); app(\"props\"); space(\"{SP}\");");
        for r in &rights {
            code += &format!(" right(\"{r}\");");
        }
        code += " check if time($t), $t <= 2026-10-31T00:00:00Z;";
        let mut t = Biscuit::builder().code(code.as_str()).unwrap().build(&key).unwrap().to_base64().unwrap();
        for b in &blocks {
            t = Biscuit::from_base64(&t, key.public()).unwrap().append(BlockBuilder::new().code(b.as_str()).unwrap()).unwrap().to_base64().unwrap();
        }
        let c = Some(TicketCheck { now_s: (NOW as i64 + at) as u64, operation: op, space });
        let n = native.verify_ticket(&t, c);
        prop_assert_eq!(&n, &wasm.verify_ticket(&t, c));
        prop_assert_eq!(native.verify_ticket(&t, None), wasm.verify_ticket(&t, None));
        let narrowed = wasm.attenuate(&t, true, Some(NOW + 60)).unwrap();
        if native.verify_ticket(&narrowed, c).is_ok() {
            prop_assert!(n.is_ok() && op == "read", "the module's narrowed ticket passes {op} on {space:?}");
        }
        Ok(())
    });
    if let Err(e) = r {
        panic!("wasm_and_native_decide_alike: {e}");
    }
    eprintln!("wasm_and_native_decide_alike: {cases} random cases passed");
}
