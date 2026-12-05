// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `uno-policy-aot <uno_policy.wasm> <out.cwasm> [--target x86_64-unknown-none]`: the policy module
//! compiled ahead of time for the guardian PD (DATA_LINK.md §5.2 (3)), the way Spark's cells are
//! compiled for seL4 (`spark_deploy::engine_flags` + `cpu_flags`): the PD's engine settings
//! (`spark_core::wt::config`: no signal traps, no reservations or guard pages, no CoW), the wasm
//! features the cells' engine has off, and for x86_64 SSE3…SSE4.2 — the soft-float runtime must
//! never be asked for a float helper (`spark_core::x86abi`); the artifact is checked for that
//! before it is written. Without `--target`: this host's own target (the std host's tests).
//!
//! Called from `cell-system/Makefile` (`SPARK_POLICY=1`); the artifact lands in `guardian.elf`'s
//! `.rodata`, page-aligned, and runs in place.
//!
//! `--cell`: not the policy module but a module for a cell of the system — `fnd-oprun`, the one the
//! guardian's custom ops run in (DATA_LINK.md §5.2 (6)), compiled as `spark-deploy build` would
//! (no fuel, epoch interruption) where the `wasmtime` CLI is not around; the gateway deploys it
//! (`FND_OPRUN_CWASM`).

use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut target: Option<String> = None;
    let mut cell = false;
    let mut files = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--target" {
            target = it.next();
        } else if a == "--cell" {
            cell = true;
        } else {
            files.push(a);
        }
    }
    let [input, output] = files.as_slice() else {
        eprintln!("usage: uno-policy-aot <in.wasm> <out.cwasm> [--target x86_64-unknown-none] [--cell]\n  --cell: a module for a cell of the system (fnd-oprun: no fuel, epoch interruption), not the policy module");
        exit(2);
    };
    let wasm = match std::fs::read(input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{input}: {e}");
            exit(1);
        }
    };
    let out = if cell { uno_policy_host::precompile_cell_for(target.as_deref(), &wasm) } else { uno_policy_host::precompile_for(target.as_deref(), &wasm) };
    match out {
        Ok(cwasm) => {
            if let Err(e) = std::fs::write(output, &cwasm) {
                eprintln!("{output}: {e}");
                exit(1);
            }
            println!("{output}: {} bytes for {}{} ({} bytes of wasm)", cwasm.len(), target.as_deref().unwrap_or("this host"), if cell { ", a cell's module" } else { "" }, wasm.len());
        }
        Err(e) => {
            eprintln!("uno-policy-aot: {e}");
            exit(1);
        }
    }
}
