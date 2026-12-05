// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-deploy` — the deploy front as a command (crates/spark-deploy/src/lib.rs):
//!
//!   spark-deploy check <x.wasm>...                         the deploy check alone
//!   spark-deploy build [--target <triple>] <x.wasm> -o <x.cwasm>
//!                                                          check, then compile for a cell
//!                                                          (compiler: $SPARK_WASMTIME_CLI)
//!   spark-deploy wat2wasm <x.wat> <x.wasm>                 text → binary, for test fixtures
//!   spark-deploy cpu-flags <triple>                        the compiler arguments `build` adds for that
//!                                                          cell's CPU (for scripts that make test
//!                                                          fixtures with the bare compiler)
//!
//! `build` has no option that skips the check.

use spark_deploy::{BuildError, Compiler, check_wasm, cpu_flags};
use std::path::Path;
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "usage:\n  spark-deploy check <x.wasm>...\n  spark-deploy build [--target <triple>] <x.wasm> -o <x.cwasm>\n  spark-deploy wat2wasm <x.wat> <x.wasm>\n  spark-deploy cpu-flags <triple>"
    );
    exit(2)
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| {
        eprintln!("spark-deploy: {path}: {e}");
        exit(2)
    })
}

fn name(path: &str) -> &str {
    Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or(path)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") if args.len() >= 2 => {
            let mut refused = false;
            for path in &args[1..] {
                match check_wasm(&read(path)) {
                    Ok(c) => println!("spark-deploy: {}: ok — {c}", name(path)),
                    Err(r) => {
                        refused = true;
                        println!("spark-deploy: {}: deploy refused: {r}", name(path));
                    }
                }
            }
            exit(if refused { 1 } else { 0 });
        }
        Some("build") => {
            let (mut target, mut input, mut out) = (None, None, None);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--target" => target = Some(it.next().unwrap_or_else(|| usage()).clone()),
                    "-o" => out = Some(it.next().unwrap_or_else(|| usage()).clone()),
                    s if s.starts_with('-') => usage(),
                    _ if input.is_none() => input = Some(a.clone()),
                    _ => usage(),
                }
            }
            let (Some(input), Some(out)) = (input, out) else { usage() };
            let compiler = Compiler::from_env(target.as_deref()).unwrap_or_else(|e| {
                eprintln!("spark-deploy: {e}");
                exit(2)
            });
            match compiler.build(&read(&input), Path::new(&out)) {
                Ok(c) => println!("spark-deploy: {} -> {out}: {c}", name(&input)),
                Err(e) => {
                    eprintln!("spark-deploy: {}: {e}", name(&input));
                    exit(if matches!(e, BuildError::Internal(_)) { 2 } else { 1 });
                }
            }
        }
        Some("cpu-flags") if args.len() == 2 => println!("{}", cpu_flags(Some(&args[1])).join(" ")),
        #[cfg(feature = "wat")]
        Some("wat2wasm") if args.len() == 3 => match wat::parse_file(&args[1]) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(&args[2], bytes) {
                    eprintln!("spark-deploy: {}: {e}", args[2]);
                    exit(2);
                }
            }
            Err(e) => {
                eprintln!("spark-deploy: {e}");
                exit(1);
            }
        },
        _ => usage(),
    }
}
