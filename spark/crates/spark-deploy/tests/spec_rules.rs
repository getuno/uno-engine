// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Specification tests for `spark-deploy` covering every refusal rule in `docs/DEPLOY_CHECK.md`.
use spark_deploy::{
    BuildError, COST_INSTANCE, Compiler, Refusal, START_BUDGET, StartWork, check_wasm,
};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(name: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("spark-deploy-spec-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Pure-byte minimal valid core module (no wat feature needed).
const MIN_CORE_MODULE: &[u8] = b"\0asm\x01\0\0\0";
/// Core module with a start function (type ()->(), 1 func, start 0, empty body).
const CORE_WITH_START: &[u8] = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x08\x01\0\x0a\x04\x01\x02\0\x0b";

/// Append an unsigned LEB128 integer.
fn push_leb(out: &mut Vec<u8>, mut v: u64) {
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

/// Wrap `body` as a section `id` in a core module or component.
fn push_section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    push_leb(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// Hand-crafted component containing a component-level `start` section (section id 9):
/// preamble + start section (func_idx=0, args=0, results=0).
fn component_with_start_bytes() -> Vec<u8> {
    let mut b = b"\0asm\x0d\0\x01\0".to_vec();
    // ComponentStartSection (id 9): func_index=0, arguments=[], results=0
    push_section(&mut b, 9, &[0x00, 0x00, 0x00]);
    b
}

/// Core module with a single table of `initial` funcref slots (no wat needed).
fn module_with_table(initial: u64) -> Vec<u8> {
    let mut b = MIN_CORE_MODULE.to_vec();
    let mut sec = Vec::new();
    push_leb(&mut sec, 1); // 1 table
    sec.push(0x70); // funcref
    sec.push(0x00); // limits: min only
    push_leb(&mut sec, initial);
    push_section(&mut b, 4, &sec);
    b
}

/// Core module with `n` active data bytes (1 memory + 1 active data segment of `n` zero bytes).
fn module_with_active_data(n: usize) -> Vec<u8> {
    let mut b = MIN_CORE_MODULE.to_vec();
    // Memory section (id 5): 1 memory, min=1 page
    push_section(&mut b, 5, &[1, 0x00, 1]);
    // Data section (id 11): 1 active segment, mem 0, offset i32.const 0 end, `n` bytes
    let mut sec = Vec::with_capacity(n + 16);
    push_leb(&mut sec, 1);
    sec.push(0x00); // active, mem 0
    sec.extend_from_slice(&[0x41, 0x00, 0x0b]); // i32.const 0; end
    push_leb(&mut sec, n as u64);
    sec.resize(sec.len() + n, 0);
    push_section(&mut b, 11, &sec);
    b
}

/// Spec §2: NotWasm & Malformed refusals (works without `wat` feature too).
#[test]
fn spec_refuses_not_wasm_and_malformed_binaries() {
    for bad in [
        &b""[..],
        b"\0asm",
        b"(module)",
        b"\x7fELF\x02\x01\x01\0",
        b"\0asm\x02\0\0\0",       // unknown core version
        b"\0asm\x0d\0\x02\0",     // unknown component layer
    ] {
        assert_eq!(check_wasm(bad), Err(Refusal::NotWasm), "expected NotWasm for {bad:?}");
    }
    assert!(Refusal::NotWasm.to_string().contains("not a WebAssembly binary"));

    // Valid minimal core module passes; adding an incomplete section or truncated payload fails Malformed
    assert!(check_wasm(MIN_CORE_MODULE).is_ok());
    let mut bad_sec = MIN_CORE_MODULE.to_vec();
    bad_sec.extend_from_slice(&[1, 10, 1]); // claims 10 bytes, only 1 present
    assert!(matches!(check_wasm(&bad_sec), Err(Refusal::Malformed { .. })));

    // Invalid LEB128 section size -> Malformed
    let mut bad_leb = MIN_CORE_MODULE.to_vec();
    bad_leb.extend_from_slice(&[1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    assert!(matches!(check_wasm(&bad_leb), Err(Refusal::Malformed { .. })));

    // Trailing unparseable byte (section header without length) -> Malformed
    let mut trailing = MIN_CORE_MODULE.to_vec();
    trailing.push(1);
    assert!(matches!(check_wasm(&trailing), Err(Refusal::Malformed { .. })));
}

/// Spec §2: Component-level `start` section is refused at top-level and inside nested components.
#[test]
fn spec_refuses_component_start_section() {
    let top = component_with_start_bytes();
    let r = check_wasm(&top).unwrap_err();
    assert_eq!(r, Refusal::ComponentStart { location: "The component".into() });
    assert!(r.to_string().contains("has a component start function: not supported"), "{r}");

    // Nested inside an outer component (ComponentSection id = 4)
    let mut nested = b"\0asm\x0d\0\x01\0".to_vec();
    push_section(&mut nested, 4, &top);
    let r2 = check_wasm(&nested).unwrap_err();
    assert_eq!(r2, Refusal::ComponentStart { location: "Component #0 of the component".into() });
    assert!(r2.to_string().contains("has a component start function"), "{r2}");
}

/// Spec §2 & §5: Exact START_BUDGET boundary (`== START_BUDGET` passes, `START_BUDGET + 1` fails),
/// plus saturation on huge table initial sizes (no u64 wrap-around).
#[test]
fn spec_start_budget_exact_boundary_and_overflow_safety() {
    // 1. Exact boundary via active data bytes:
    //    units = COST_INSTANCE (10_000) + data_bytes * COST_DATA_BYTE (1)
    let exact_data = (START_BUDGET - COST_INSTANCE) as usize;
    let ok = check_wasm(&module_with_active_data(exact_data)).expect("exactly START_BUDGET must pass");
    assert_eq!(ok.start.units(), START_BUDGET);

    let over = check_wasm(&module_with_active_data(exact_data + 1)).unwrap_err();
    assert!(
        matches!(over, Refusal::StartTooHeavy { work } if work.units() == START_BUDGET + 1),
        "START_BUDGET + 1 must be refused: {over:?}"
    );
    assert!(over.to_string().contains(&format!("the limit is {START_BUDGET}")), "{over}");

    // 2. Huge table initial slots: saturating_mul must NOT wrap around to pass START_BUDGET!
    //    u32::MAX slots * 8 = 34_359_738_360 > START_BUDGET (33_554_432)
    let huge_tbl = check_wasm(&module_with_table(u32::MAX as u64)).unwrap_err();
    assert!(matches!(huge_tbl, Refusal::StartTooHeavy { .. }), "{huge_tbl:?}");

    // 3. Direct StartWork::units() saturation check against u64::MAX
    let saturated = StartWork {
        instances: u64::MAX,
        data_bytes: u64::MAX,
        elements: u64::MAX,
        globals: u64::MAX,
        imports: u64::MAX,
        table_slots: u64::MAX,
    };
    assert_eq!(saturated.units(), u64::MAX);
}

/// Spec §2 & §7: Compiler::build refuses before invoking compiler, scrubs temp path on compile error,
/// removes stale outputs, and CLI `spark-deploy check` returns 0/1/2 cleanly.
#[test]
fn spec_compiler_build_and_cli_refusal_behavior() {
    let dir = scratch("compiler-cli");
    let out = dir.join("out.cwasm");
    let stale_msg = b"stale-artifact";

    // 1. Refused binary does not invoke compiler and removes any pre-existing output file
    std::fs::write(&out, stale_msg).unwrap();
    let comp_missing = Compiler { wasmtime_cli: "/nonexistent/wasmtime".into(), target: None };
    assert!(matches!(
        comp_missing.build(CORE_WITH_START, &out),
        Err(BuildError::Refused(Refusal::StartFunction { .. }))
    ));
    assert!(!out.exists(), "refused binary must delete stale output");

    // 2. Failing compiler returns BuildError::Compile with temp filename scrubbed to <module>
    let fail_cli = dir.join("fail-wasmtime");
    std::fs::write(
        &fail_cli,
        "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in *.checked.wasm) f=$a;; esac; done\necho \"validation error in $f: bad opcode\" >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&fail_cli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let comp_fail = Compiler { wasmtime_cli: fail_cli, target: Some("x86_64-unknown-none".into()) };
    match comp_fail.build(MIN_CORE_MODULE, &out) {
        Err(BuildError::Compile(msg)) => {
            assert!(msg.contains("<module>"), "temp path should be scrubbed: {msg}");
            assert!(!msg.contains(".checked.wasm"), "raw temp path leaked: {msg}");
        }
        other => panic!("expected BuildError::Compile, got {other:?}"),
    }
    assert!(!out.exists());

    // 3. CLI `spark-deploy check`: exit 0 on ok, exit 1 on refused, exit 2 on missing file
    let ok_path = dir.join("ok.wasm");
    let bad_path = dir.join("start.wasm");
    std::fs::write(&ok_path, MIN_CORE_MODULE).unwrap();
    std::fs::write(&bad_path, CORE_WITH_START).unwrap();

    let o_ok = Command::new(env!("CARGO_BIN_EXE_spark-deploy"))
        .args(["check", ok_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o_ok.status.code(), Some(0), "{o_ok:?}");

    let o_bad = Command::new(env!("CARGO_BIN_EXE_spark-deploy"))
        .args(["check", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o_bad.status.code(), Some(1), "{o_bad:?}");
    assert!(String::from_utf8_lossy(&o_bad.stdout).contains("deploy refused:"));

    let o_miss = Command::new(env!("CARGO_BIN_EXE_spark-deploy"))
        .args(["check", dir.join("nope.wasm").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(o_miss.status.code(), Some(2), "{o_miss:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "wat")]
mod wat_spec {
    use super::*;
    use spark_deploy::{COST_DATA_BYTE, COST_ELEMENT, COST_GLOBAL, COST_IMPORT, COST_TABLE_SLOT, Kind, MAX_NESTING};

    fn wasm(text: &str) -> Vec<u8> {
        wat::parse_str(text).expect("fixture parses")
    }

    /// Spec §2: Exact MAX_NESTING boundary — 8 component levels (1 outer + 7 nested) pass;
    /// 9 component levels fail with TooDeep. A core module inside 8 component levels passes.
    #[test]
    fn spec_nesting_exact_boundary() {
        let wrap = |levels: usize, inner: &str| -> String {
            let mut s = inner.to_string();
            for _ in 0..levels {
                s = format!("(component {s})");
            }
            s
        };
        // MAX_NESTING = 8 total component levels (outer + 7 nested) -> OK
        let ok8 = check_wasm(&wasm(&wrap(MAX_NESTING, ""))).expect("8 component levels must pass");
        assert_eq!((ok8.kind, ok8.nested_components), (Kind::Component, (MAX_NESTING - 1) as u32));

        // 8 component levels containing a core module -> OK (MAX_NESTING checks components)
        let ok8_mod = check_wasm(&wasm(&wrap(MAX_NESTING, "(core module)"))).expect("core module at depth 8 passes");
        assert_eq!(ok8_mod.core_modules, 1);

        // MAX_NESTING + 1 = 9 component levels -> TooDeep
        let err9 = check_wasm(&wasm(&wrap(MAX_NESTING + 1, ""))).unwrap_err();
        assert_eq!(err9, Refusal::TooDeep);
        assert!(err9.to_string().contains(&format!("deeper than {MAX_NESTING} levels")), "{err9}");
    }

    /// Spec §2: Instantiating a module or component obtained from an instance export
    /// (`ComponentAlias::InstanceExport`), via an outer alias to an import, or via an export
    /// alias to an import MUST all be refused as `Refusal::StartUnknown`.
    #[test]
    fn spec_refuses_unknown_from_instance_export_and_aliases() {
        // 1. Core module taken out of an imported instance (`alias export $inst "m" (core module)`)
        let from_inst_mod = r#"
            (component
                (import "i" (instance $inst (export "m" (core module))))
                (alias export $inst "m" (core module $m))
                (core instance (instantiate $m)))
        "#;
        let r = check_wasm(&wasm(from_inst_mod)).unwrap_err();
        assert_eq!(r, Refusal::StartUnknown { location: "The component".into() });
        assert!(r.to_string().contains("imports or takes out of an instance"), "{r}");

        // 2. Component taken out of an imported instance (`alias export $inst "c" (component)`)
        let from_inst_comp = r#"
            (component
                (import "i" (instance $inst (export "c" (component))))
                (alias export $inst "c" (component $c))
                (instance (instantiate $c)))
        "#;
        assert_eq!(
            check_wasm(&wasm(from_inst_comp)),
            Err(Refusal::StartUnknown { location: "The component".into() })
        );

        // 3. Outer alias of an imported module instantiated inside a nested component
        let outer_unknown = r#"
            (component
                (import "m" (core module $m))
                (component $inner
                    (alias outer 1 $m (core module $om))
                    (core instance (instantiate $om)))
                (instance (instantiate $inner)))
        "#;
        assert_eq!(
            check_wasm(&wasm(outer_unknown)),
            Err(Refusal::StartUnknown { location: "Component #0 of the component".into() })
        );

        // 4. Imported module re-exported then instantiated via the export index
        let exported_unknown = r#"
            (component
                (import "m" (core module $m))
                (export $m2 "m2" (core module $m))
                (core instance (instantiate $m2)))
        "#;
        assert_eq!(
            check_wasm(&wasm(exported_unknown)),
            Err(Refusal::StartUnknown { location: "The component".into() })
        );
    }

    /// Spec §3 & §5: Every single cost factor (globals, imports, table slots, active elements,
    /// active data, instances) counts per docs/DEPLOY_CHECK.md §5; passive data and
    /// passive/declarative elements cost 0.
    #[test]
    fn spec_each_cost_driver_and_passive_zero_cost() {
        // Passive data + passive/declarative elements must contribute 0 active work
        let passive = r#"
            (module
                (memory 1)
                (table 0 funcref)
                (func $f)
                (data "passive payload bytes")
                (elem funcref (ref.func $f))
                (elem declare func $f))
        "#;
        let c = check_wasm(&wasm(passive)).unwrap();
        assert_eq!(c.active_data_bytes, 0);
        assert_eq!(c.active_elements, 0);
        assert_eq!(c.start, StartWork { instances: 1, ..StartWork::default() });

        // Globals over budget: 400_000 globals * 100 = 40_000_000 > 33_554_432 (via 40x10_000)
        let mut ten_k_globals = String::from("(component (core module $g");
        for _ in 0..10_000 {
            ten_k_globals.push_str(" (global i32 (i32.const 0))");
        }
        ten_k_globals.push(')');
        for _ in 0..34 {
            ten_k_globals.push_str(" (core instance (instantiate $g))");
        }
        ten_k_globals.push(')');
        let r_glob = check_wasm(&wasm(&ten_k_globals)).unwrap_err();
        assert!(
            matches!(r_glob, Refusal::StartTooHeavy { work } if work.globals == 340_000 && work.globals * COST_GLOBAL > START_BUDGET),
            "{r_glob:?}"
        );

        // Imports over budget: 2_000 imports * 90 instances = 180_000 imports * 200 = 36_000_000 > START_BUDGET
        let mut env_funcs = String::from("(core module $env");
        let mut mod_imports = String::from("(core module $m");
        for i in 0..2_000 {
            env_funcs.push_str(&format!(" (func (export \"f{i}\"))"));
            mod_imports.push_str(&format!(" (import \"e\" \"f{i}\" (func))"));
        }
        env_funcs.push(')');
        mod_imports.push(')');
        let mut imp_comp = format!("(component {env_funcs} {mod_imports} (core instance $e (instantiate $env))");
        for _ in 0..85 {
            imp_comp.push_str(" (core instance (instantiate $m (with \"e\" (instance $e))))");
        }
        imp_comp.push(')');
        let r_imp = check_wasm(&wasm(&imp_comp)).unwrap_err();
        assert!(
            matches!(r_imp, Refusal::StartTooHeavy { work } if work.imports == 170_000 && work.imports * COST_IMPORT > START_BUDGET),
            "{r_imp:?}"
        );

        // Verify exact constants match docs/DEPLOY_CHECK.md §5
        assert_eq!(START_BUDGET, 33_554_432);
        assert_eq!(COST_DATA_BYTE, 1);
        assert_eq!(COST_ELEMENT, 100);
        assert_eq!(COST_GLOBAL, 100);
        assert_eq!(COST_IMPORT, 200);
        assert_eq!(COST_TABLE_SLOT, 8);
        assert_eq!(COST_INSTANCE, 10_000);
    }
}
