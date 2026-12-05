// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Review tests of `Refusal::DefinedTooHeavy`.
//!
//! Demonstrates what still passes `check_wasm` (compile-time / instantiation work that is not
//! counted by `defined` or `out.start`) and verifies that alias/export paths for heavy core
//! modules are properly refused.

#![cfg(feature = "wat")]

use spark_deploy::{Refusal, START_BUDGET, check_wasm};

fn wasm(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("valid WAT fixture")
}

#[test]
fn passive_element_segment_counts_toward_defined() {
    // A closed bypass: 400,000 passive elements compile in 3.2 s into a 7.2 MB .cwasm (measured
    // on a build host), so they count once toward the compile budget (not toward start-up).
    let src = format!(
        "(module (table 10 funcref) (func) (elem func{}))",
        " 0".repeat(400_000)
    );
    let r = check_wasm(&wasm(&src)).unwrap_err();
    assert!(matches!(&r, Refusal::DefinedTooHeavy { work } if work.elements == 400_000), "{r:?}");
    // Under the budget it passes, and start-up stays free of them.
    let small = format!("(module (table 10 funcref) (func) (elem func{}))", " 0".repeat(1_000));
    let checked = check_wasm(&wasm(&small)).unwrap();
    assert_eq!(checked.start.elements, 0);
    assert!(checked.start.units() < START_BUDGET);
}

#[test]
fn bypass_declared_element_segment_not_counted() {
    // ElementKind::Declared is also skipped by `if let ElementKind::Active { .. }`.
    let src = format!(
        "(module (func) (elem declare func{}))",
        " 0".repeat(400_000)
    );
    let checked = check_wasm(&wasm(&src)).expect("declared elem currently bypasses check_wasm");
    assert_eq!(checked.active_elements, 0);
    assert_eq!(checked.start.elements, 0);
}

#[test]
fn bypass_passive_data_segment_over_budget_not_counted() {
    // Over START_BUDGET (10,000,000) bytes in a PASSIVE data segment passes check_wasm with
    // active_data_bytes == 0 and start.data_bytes == 0.
    // Build a minimal valid core module binary with one passive data segment of 10,000,001 bytes
    // directly (faster than WAT string escaping).
    let payload_len: usize = (START_BUDGET as usize) + 1;
    let mut bin = Vec::with_capacity(payload_len + 64);
    bin.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    // Section 12: DataCount = 1 (required by validator for passive data segments)
    bin.push(12);
    bin.push(1);
    bin.push(1);
    // Section 11: Data section, 1 segment: flag=1 (passive), len=payload_len, bytes=0x41...
    let mut sec = Vec::with_capacity(payload_len + 16);
    sec.push(1); // count = 1
    sec.push(1); // kind = passive
    encode_uleb(&mut sec, payload_len as u64);
    sec.resize(sec.len() + payload_len, 0x41);
    bin.push(11);
    encode_uleb(&mut bin, sec.len() as u64);
    bin.extend_from_slice(&sec);

    let checked = check_wasm(&bin).expect("passive 10+ MB data segment currently bypasses check_wasm");
    assert_eq!(checked.active_data_bytes, 0);
    assert_eq!(checked.start.data_bytes, 0);
}

#[test]
fn bypass_uninstantiated_nested_component_fanout_not_counted() {
    // `defined` in b8a8c53e only adds core modules (`if !done.component`), never nested components.
    // A small core module $m (2,000 active elements = 201,000 units, 2% of START_BUDGET) can be
    // instantiated 10 x 10 x 10 = 1,000 times inside an uninstantiated (or exported) nested
    // component $c3 -> 201,000,000 units (20x START_BUDGET) of component instantiation plan!
    // Because $c3 is never instantiated at top level, out.start == 0 and defined == 201,000 -> Ok!
    let mod_body = format!(
        "(table 10 funcref) (func) (elem (i32.const 0) func{})",
        " 0".repeat(2_000)
    );
    let inst_m = "(core instance (instantiate $m))".repeat(10);
    let inst_c1 = "(instance (instantiate $c1))".repeat(10);
    let inst_c2 = "(instance (instantiate $c2))".repeat(10);
    let src = format!(
        "(component
            (core module $m {mod_body})
            (component $c1
                (alias outer 1 $m (core module $m))
                {inst_m})
            (component $c2
                (alias outer 1 $c1 (component $c1))
                {inst_c1})
            (component $c3
                (alias outer 1 $c2 (component $c2))
                {inst_c2})
            (export \"heavy-comp\" (component $c3))
        )"
    );
    let checked = check_wasm(&wasm(&src))
        .expect("uninstantiated/exported nested component fan-out currently bypasses check_wasm");
    assert_eq!(checked.nested_components, 3);
    assert_eq!(checked.core_modules, 1);
    assert_eq!(checked.start.units(), 0);
}

#[test]
fn bypass_large_code_section_many_functions_not_counted() {
    // CodeSection / FunctionSection are ignored by check_wasm (`_ => {}`), so thousands of
    // functions that Cranelift must compile count as 0 extra units (only 1,000 for 1 instance).
    let funcs = "(func (result i32) (i32.const 42))".repeat(5_000);
    let src = format!("(module {funcs})");
    let checked = check_wasm(&wasm(&src)).expect("5,000 functions currently pass with 1,000 units");
    assert_eq!(checked.start.units(), 10_000);
}

#[test]
fn verify_alias_and_export_of_heavy_core_module_are_caught() {
    // Positive check on b8a8c53e: exporting or outer-aliasing a heavy core module without
    // instantiating it DOES trigger DefinedTooHeavy because the module definition itself is counted.
    let body = format!(
        "(table 10 funcref) (func) (elem (i32.const 0) func{})",
        " 0".repeat(340_000)
    );
    let exported = format!("(component (core module $m {body}) (export \"m\" (core module $m)))");
    assert!(matches!(
        check_wasm(&wasm(&exported)),
        Err(Refusal::DefinedTooHeavy { work }) if work.elements == 340_000
    ));

    // InstanceExport of a core module instantiated via alias fails closed with StartUnknown.
    let inst_export = "(component
        (component $c
            (core module $m)
            (export \"m\" (core module $m)))
        (instance $i (instantiate $c))
        (alias export $i \"m\" (core module $m2))
        (core instance (instantiate $m2)))";
    assert!(matches!(check_wasm(&wasm(inst_export)), Err(Refusal::StartUnknown { .. })));
}

fn encode_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}
