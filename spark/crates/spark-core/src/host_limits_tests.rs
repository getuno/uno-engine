// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Runtime structural limit tests for `spark-core` (`ResourceLimiter` on `Invocation`) against
//! `docs/DEPLOY_CHECK.md` §2/§3:
//! - <= 64 tables (`MAX_TABLES`)
//! - <= 100,000 slots per table (`MAX_TABLE_ELEMENTS`)
//! - <= 64 core-module instances (`MAX_INSTANCES`)
//! - <= 16 linear memories (`MAX_MEMORIES`)
//!
//! Two layers of tests:
//! 1. Always-run unit + deploy-gate checks (no Cranelift or external `wasmtime` CLI required):
//!    - verifies every at-limit and over-limit `.wasm` fixture passes `spark_deploy::check_wasm`;
//!    - directly tests `Invocation`'s `ResourceLimiter` methods (`tables`, `table_growing`,
//!      `instances`, `memories`, `memory_growing`, `memory_grow_failed`) and `ended()` outcome
//!      classification on exact boundary and over-limit inputs.
//! 2. End-to-end `Compiler` + `Runner::invoke` checks: run automatically whenever
//!    `SPARK_WASMTIME_CLI` is set (the pinned Wasmtime 49.0.2 compiler used by `spark-deploy`).

extern crate std;

use super::*;
use crate::vfs::Bundle;
use crate::wt::CodePlacement;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spark_proto::{ErrCode, HostCall, HostResult, InvokeLimits, Outcome};

struct NoopIo;
impl HostIo for NoopIo {
    fn call(&mut self, _call: HostCall, _wall_left_us: u64) -> HostResult {
        Err(ErrCode::BadArg)
    }
    fn wait(&mut self, _us: u64) {}
    fn log(&mut self, _level: u8, _text: &[u8]) {}
}

fn test_clock() -> Clock {
    fn now() -> u64 {
        1_000_000
    }
    Clock { now, ticks_per_sec: 1_000_000 }
}

fn default_limits() -> InvokeLimits {
    InvokeLimits { cpu_us: 1_000_000, wall_us: 5_000_000, mem_bytes: 128 << 20 }
}

fn empty_req() -> Request {
    Request { head: Vec::new(), body: Vec::new(), seed: [1; 32], realtime_ns: 0, env: Vec::new() }
}

/// A component's handler reads the request head first: give it a valid one, so that a refusal
/// can only come from instantiation (the limits under test).
fn get_req() -> Request {
    let head = spark_proto::ReqHead { method: "GET".into(), url: "https://a.example/".into(), headers: Vec::new() };
    Request { head: spark_proto::head_to_bytes(&head), ..empty_req() }
}

fn make_invocation(limits: InvokeLimits) -> Invocation {
    Invocation::new(Box::new(NoopIo), test_clock(), limits, empty_req(), Arc::new(Bundle::empty()))
}

fn parse_and_check(wat_src: &str) -> Vec<u8> {
    let wasm = wat::parse_str(wat_src).expect("valid WAT fixture");
    spark_deploy::check_wasm(&wasm).expect("fixture must pass spark_deploy::check_wasm");
    wasm
}

/// Minimal component exporting `wasi:http/incoming-handler@0.2.12` (so `p2::prepare` accepts it)
/// plus `extra_instances` instantiations of an empty core module `$empty`.
fn component_with_instances(extra_instances: usize) -> String {
    let insts = "(core instance (instantiate $empty))\n".repeat(extra_instances);
    format!(
        r#"(component
  (import "wasi:http/types@0.2.12" (instance $types
    (export "incoming-request" (type (sub resource)))
    (export "response-outparam" (type (sub resource)))
  ))
  (alias export $types "incoming-request" (type $in-req))
  (alias export $types "response-outparam" (type $out-param))

  (core module $empty)
  {insts}

  (core module $handler
    (func (export "handle") (param i32 i32))
  )
  (core instance $h (instantiate $handler))
  (func $lifted
    (param "request" (own $in-req))
    (param "response-out" (own $out-param))
    (canon lift (core func $h "handle"))
  )
  (instance $ih
    (export "handle" (func $lifted))
  )
  (export "wasi:http/incoming-handler@0.2.12" (instance $ih))
)"#
    )
}

fn wat_tables(n: usize) -> String {
    format!(
        "(module (memory (export \"memory\") 1) {} (func (export \"spark_handle\") (result i32) (i32.const 0)))",
        "(table 1 funcref) ".repeat(n)
    )
}

fn wat_table_slots(slots: usize) -> String {
    format!(
        "(module (memory (export \"memory\") 1) (table {slots} funcref) (func (export \"spark_handle\") (result i32) (i32.const 0)))"
    )
}

fn wat_memories(n: usize) -> String {
    assert!(n >= 1);
    format!(
        "(module (memory (export \"memory\") 1) {} (func (export \"spark_handle\") (result i32) (i32.const 0)))",
        "(memory 1) ".repeat(n - 1)
    )
}

/// If `SPARK_WASMTIME_CLI` is configured in the environment, compile `wasm` with `spark-deploy`
/// and run it through `Runner::invoke`; otherwise return `None` so hosts without the compiler CLI
/// still run all deploy-gate and `ResourceLimiter` checks.
fn try_compile_and_invoke(wasm: &[u8], limits: InvokeLimits) -> Option<Finished> {
    let compiler = spark_deploy::Compiler::from_env(None).ok()?;
    let dir = std::env::temp_dir().join("spark-core-runtime-limits");
    let (_checked, cwasm) = compiler.build_bytes(wasm, &dir).expect("spark-deploy compile");
    let runner = Runner::new(&CodePlacement::Os).expect("runner");
    let art = unsafe { runner.load_any_os(&cwasm) }.expect("load_any_os");
    let prep = runner.prepare_any(&art, Bundle::empty()).expect("prepare_any");
    Some(runner.invoke(&prep, Box::new(NoopIo), test_clock(), limits, get_req()))
}

#[test]
fn check_wasm_passes_all_runtime_bound_fixtures() {
    // All four structural dimensions at the limit and at limit + 1 pass spark_deploy::check_wasm,
    // confirming enforcement belongs to spark-core's ResourceLimiter (DEPLOY_CHECK.md §2/§3).
    let _ = parse_and_check(&wat_tables(64));
    let _ = parse_and_check(&wat_tables(65));

    let _ = parse_and_check(&wat_table_slots(100_000));
    let _ = parse_and_check(&wat_table_slots(100_001));

    let _ = parse_and_check(&wat_memories(16));
    let _ = parse_and_check(&wat_memories(17));

    // 63 empty + 1 handler = 64 core instances; 64 empty + 1 handler = 65 core instances.
    let _ = parse_and_check(&component_with_instances(63));
    let _ = parse_and_check(&component_with_instances(64));

    // 64 tables of 1 slot each that can grow at runtime up to 100k each (6.4M slots total).
    let grow_64 = format!(
        "(module (memory (export \"memory\") 1) {} (func (export \"spark_handle\") (result i32) (i32.const 0)))",
        "(table 1 100000 funcref) ".repeat(64)
    );
    let _ = parse_and_check(&grow_64);
}

#[test]
fn limiter_structural_caps_match_deploy_check_spec() {
    let inv = make_invocation(default_limits());
    assert_eq!(inv.tables(), 64, "MAX_TABLES must match DEPLOY_CHECK.md (64)");
    assert_eq!(inv.memories(), 16, "MAX_MEMORIES must match DEPLOY_CHECK.md (16)");
    assert_eq!(inv.instances(), 64, "MAX_INSTANCES must match DEPLOY_CHECK.md (64)");
}

#[test]
fn limiter_table_growing_enforces_100k_per_table_without_panic() {
    let mut inv = make_invocation(default_limits());

    // Allowed at 0, 1, and exact boundary 100,000.
    assert_eq!(inv.table_growing(0, 0, None).unwrap(), true);
    assert_eq!(inv.table_growing(0, 1, None).unwrap(), true);
    assert_eq!(inv.table_growing(1, 100_000, Some(100_000)).unwrap(), true);

    // Refused at 100,001 and usize::MAX without panicking.
    assert_eq!(inv.table_growing(0, 100_001, None).unwrap(), false);
    assert_eq!(inv.table_growing(100_000, 100_001, None).unwrap(), false);
    assert_eq!(inv.table_growing(0, usize::MAX, None).unwrap(), false);

    // Slots are charged to the memory limit, 8 bytes each.
    assert_eq!(inv.mem_total, 100_000 * 8);
    assert!(!inv.mem_denied);
}

#[test]
fn limiter_tables_count_toward_the_memory_limit() {
    // 2 MiB limit: two full tables (2 x 800,000 B) fit, the third does not.
    let mut inv = make_invocation(spark_proto::InvokeLimits { mem_bytes: 2 << 20, ..default_limits() });
    assert!(inv.table_growing(0, 100_000, None).unwrap());
    assert!(inv.table_growing(0, 100_000, None).unwrap());
    assert_eq!(inv.mem_total, 1_600_000);
    assert!(!inv.table_growing(0, 100_000, None).unwrap());
    assert!(inv.mem_denied, "a table over the limit is the guest's oom");
    assert_eq!(inv.mem_total, 1_600_000);
    // Memories and tables share the limit: 1 more MiB of memory no longer fits.
    assert!(!inv.memory_growing(0, 1 << 20, None).unwrap());
}

#[test]
fn limiter_memory_growing_enforces_tariff_and_host_held_without_panic() {
    let mut limits = default_limits();
    limits.mem_bytes = 2 << 20; // 2 MiB
    let mut inv = make_invocation(limits.clone());

    // Grow memory #1 to 1 MiB, then memory #2 to 1 MiB -> exactly at 2 MiB limit.
    assert_eq!(inv.memory_growing(0, 1 << 20, None).unwrap(), true);
    assert_eq!(inv.mem_total, 1 << 20);
    assert_eq!(inv.mem_peak, 1 << 20);
    assert_eq!(inv.memory_growing(0, 1 << 20, None).unwrap(), true);
    assert_eq!(inv.mem_total, 2 << 20);
    assert_eq!(inv.mem_peak, 2 << 20);
    assert!(!inv.mem_denied);

    // Growing by one more Wasm page (64 KiB) exceeds 2 MiB -> refused + mem_denied.
    assert_eq!(inv.memory_growing(1 << 20, (1 << 20) + 65536, None).unwrap(), false);
    assert!(inv.mem_denied);
    assert_eq!(inv.mem_total, 2 << 20);

    // Overflowing desired size does not panic and refuses cleanly.
    let mut inv2 = make_invocation(limits.clone());
    assert_eq!(inv2.memory_growing(0, usize::MAX, None).unwrap(), false);
    assert!(inv2.mem_denied);

    // Host-held component bytes count toward mem_bytes.
    let mut inv3 = make_invocation(limits.clone());
    let mut charge = crate::p2::held::Charge::new(&inv3.p2.meter);
    charge.add(1 << 20);
    assert_eq!(inv3.host_held(), 1 << 20);
    assert_eq!(inv3.memory_growing(0, 1 << 20, None).unwrap(), true);
    assert_eq!(inv3.mem_peak, 2 << 20);
    assert_eq!(inv3.memory_growing(1 << 20, (1 << 20) + 65536, None).unwrap(), false);
    assert!(inv3.mem_denied);
    drop(charge);
    assert_eq!(inv3.host_held(), 0);

    // Platform backing failure (memory_grow_failed) marks mem_denied without panic.
    let mut inv4 = make_invocation(limits);
    inv4.memory_grow_failed(wasmtime::Error::msg("host allocation failed")).unwrap();
    assert!(inv4.mem_denied);
}

#[test]
fn ended_classifies_memory_vs_structural_limit_refusal() {
    let mut inv = make_invocation(default_limits());

    // Structural limit refusal (e.g. >64 tables / >100k slots / >64 instances / >16 memories)
    // leaves mem_denied = false -> Outcome::Trap with the underlying message.
    let mut err = None;
    let out = ended(&inv, &mut err, "instantiate: resource limit exceeded: table count too high".into());
    assert_eq!(out, Outcome::Trap);
    assert!(err.as_deref().unwrap().contains("table"));

    // Memory limit refusal sets mem_denied = true -> Outcome::Oom.
    inv.mem_denied = true;
    let mut err2 = None;
    let out2 = ended(&inv, &mut err2, "instantiate: failed to grow memory".into());
    assert_eq!(out2, Outcome::Oom);
    assert!(err2.as_deref().unwrap().contains("memory"));
}

#[test]
fn e2e_runtime_limits_when_wasmtime_cli_present() {
    // 1. Tables: 64 OK, 65 refused.
    if let Some(res) = try_compile_and_invoke(&parse_and_check(&wat_tables(64)), default_limits()) {
        assert_eq!(res.outcome, Outcome::NoResponse, "64 tables should succeed: {:?}", res.error);
    } else {
        return; // SPARK_WASMTIME_CLI not set on this host
    }
    let bad_tables = try_compile_and_invoke(&parse_and_check(&wat_tables(65)), default_limits()).unwrap();
    assert_eq!(bad_tables.outcome, Outcome::Trap, "65 tables must fail: {:?}", bad_tables.error);
    let err = bad_tables.error.expect("error message expected");
    assert!(err.to_lowercase().contains("table") || err.to_lowercase().contains("limit"), "got: {err}");

    // 2. Table slots: 100,000 OK, 100,001 refused, runtime table.grow above 100k returns -1.
    let ok_slots = try_compile_and_invoke(&parse_and_check(&wat_table_slots(100_000)), default_limits()).unwrap();
    assert_eq!(ok_slots.outcome, Outcome::NoResponse, "100k slots should succeed: {:?}", ok_slots.error);
    let bad_slots = try_compile_and_invoke(&parse_and_check(&wat_table_slots(100_001)), default_limits()).unwrap();
    assert_eq!(bad_slots.outcome, Outcome::Trap, "100,001 slots must fail: {:?}", bad_slots.error);

    let grow_wat = r#"(module
        (memory (export "memory") 1)
        (table $t 1 funcref)
        (func (export "spark_handle") (result i32)
            (i32.ne (table.grow $t (ref.null func) (i32.const 100000)) (i32.const -1))
        )
    )"#;
    let grow_res = try_compile_and_invoke(&parse_and_check(grow_wat), default_limits()).unwrap();
    assert_eq!(grow_res.outcome, Outcome::NoResponse, "table.grow >100k must return -1: {:?}", grow_res.error);

    // 3. Linear memories: 16 OK, 17 refused, initial memory > tariff -> Oom.
    let ok_mem = try_compile_and_invoke(&parse_and_check(&wat_memories(16)), default_limits()).unwrap();
    assert_eq!(ok_mem.outcome, Outcome::NoResponse, "16 memories should succeed: {:?}", ok_mem.error);
    let bad_mem = try_compile_and_invoke(&parse_and_check(&wat_memories(17)), default_limits()).unwrap();
    assert_eq!(bad_mem.outcome, Outcome::Trap, "17 memories must fail: {:?}", bad_mem.error);

    let oom_wat = r#"(module (memory (export "memory") 64) (func (export "spark_handle") (result i32) (i32.const 0)))"#;
    let mut tight = default_limits();
    tight.mem_bytes = 2 << 20;
    let oom_res = try_compile_and_invoke(&parse_and_check(oom_wat), tight).unwrap();
    assert_eq!(oom_res.outcome, Outcome::Oom, "initial memory > tariff must yield Oom: {:?}", oom_res.error);

    // 4. Core instances in component: 64 OK (63 empty + 1 handler), 65 refused.
    let ok_inst = try_compile_and_invoke(&parse_and_check(&component_with_instances(63)), default_limits()).unwrap();
    assert_eq!(ok_inst.outcome, Outcome::NoResponse, "64 core instances should succeed: {:?}", ok_inst.error);
    let bad_inst = try_compile_and_invoke(&parse_and_check(&component_with_instances(64)), default_limits()).unwrap();
    assert_eq!(bad_inst.outcome, Outcome::Trap, "65 core instances must fail: {:?}", bad_inst.error);
}
