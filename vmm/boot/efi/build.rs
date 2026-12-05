// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Compiles fb/fbcon.c (the manager's framebuffer console) for the UEFI target and links it in as a
//! static library. clang only (the MS x64 ABI of `x86_64-unknown-windows` is what the UEFI target
//! uses); general registers only, like the Rust target itself (no SSE, no x87).
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let fb = root.join("fb");
    for f in ["fbcon.c", "fbcon.h", "font8x16.h"] {
        println!("cargo:rerun-if-changed={}", fb.join(f).display());
    }
    println!("cargo:rerun-if-env-changed=UNO_EFI_CC");
    // the DMA band: when the system's file (E1, manager/sys/ram_band.txt: "0x6e000000 0x70000000") is in this tree,
    // UNO_RAM_BAND in main.rs must say the same
    let band_txt = root.join("manager/sys/ram_band.txt");
    let main_rs = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("src/main.rs");
    println!("cargo:rerun-if-changed={}", band_txt.display());
    println!("cargo:rerun-if-changed={}", main_rs.display());
    if let Ok(t) = std::fs::read_to_string(&band_txt) {
        let v: Vec<u64> = t
            .split_whitespace()
            .take(2)
            .map(|w| u64::from_str_radix(w.trim_start_matches("0x"), 16).expect("ram_band.txt: hex numbers"))
            .collect();
        let src = std::fs::read_to_string(&main_rs).unwrap();
        let line = src.lines().find(|l| l.starts_with("const UNO_RAM_BAND: (u64, u64) = (")).expect("main.rs: no UNO_RAM_BAND");
        let inner = &line[line.find("= (").unwrap() + 3..line.rfind(')').unwrap()];
        let ours: Vec<u64> = inner.split(',').map(|w| u64::from_str_radix(w.trim().trim_start_matches("0x").replace('_', "").as_str(), 16).unwrap()).collect();
        assert_eq!(v, ours, "UNO_RAM_BAND in boot/efi/src/main.rs is not manager/sys/ram_band.txt");
    }
    let target = env::var("TARGET").unwrap();
    assert!(target == "x86_64-unknown-uefi", "uno-efi-loader builds only for x86_64-unknown-uefi (got {target})");
    let cc = env::var("UNO_EFI_CC").unwrap_or_else(|_| "clang".to_string());
    let obj = out.join("fbcon.o");
    let st = Command::new(&cc)
        .args([
            "--target=x86_64-unknown-windows",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-builtin",
            "-mno-red-zone",
            "-mgeneral-regs-only",
            "-fshort-wchar",
            "-O2",
            "-Wall",
            "-Werror",
            "-c",
        ])
        .arg(fb.join("fbcon.c"))
        .arg("-o")
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| panic!("{cc}: {e} (set UNO_EFI_CC to a clang)"));
    assert!(st.success(), "{cc} failed on fb/fbcon.c");
    let lib = out.join("libfbcon.a");
    let _ = std::fs::remove_file(&lib);
    let st = Command::new("ar").arg("rcs").arg(&lib).arg(&obj).status().expect("ar");
    assert!(st.success(), "ar failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=fbcon");
}
