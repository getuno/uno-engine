// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Bakes the trusted signing keys and the image policy into the build (docs/ARTIFACT_SIGNING.md §3).
//!
//! Source: the file named by `SPARK_SIGN_PUBKEYS`, else `<repo>/build/sign/trusted.keys` (made by
//! `make sign-keys` with a TEST key, outside git). Lines:
//!   ed25519 <64 hex public key> test|prod <label>
//!   min-epoch <u32>          (optional, default 0)
//!   cpu-features <u64>       (optional, default 0: baseline only; decimal or 0x…)
//! No file at the default place: the build trusts no key and refuses every artifact. A file that
//! does not parse, or a named file that is missing, fails the build. `SPARK_SIGN_PROD=1` fails the
//! build unless there is at least one key and none is a test key.
use std::fmt::Write as _;
use std::path::PathBuf;

fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let h = (b[2 * i] as char).to_digit(16)?;
        let l = (b[2 * i + 1] as char).to_digit(16)?;
        out[i] = (h * 16 + l) as u8;
    }
    Some(out)
}

fn num(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=SPARK_SIGN_PUBKEYS");
    println!("cargo:rerun-if-env-changed=SPARK_SIGN_PROD");
    let named = std::env::var("SPARK_SIGN_PUBKEYS").ok().filter(|s| !s.is_empty());
    let path = match &named {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../build/sign/trusted.keys"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if named.is_some() => panic!("SPARK_SIGN_PUBKEYS={}: {e}", path.display()),
        Err(_) => String::new(),
    };
    let (mut keys, mut min_epoch, mut cpu) = (Vec::<([u8; 32], bool)>::new(), 0u32, 0u64);
    for (n, line) in text.lines().enumerate() {
        let bad = |why: &str| -> ! { panic!("{}:{}: {why}", path.display(), n + 1) };
        let f: Vec<&str> = line.split('#').next().unwrap().split_whitespace().collect();
        match f.as_slice() {
            [] => {}
            ["ed25519", key, class, ..] => {
                let key = hex32(key).unwrap_or_else(|| bad("public key is not 64 hex digits"));
                let test = match *class {
                    "test" => true,
                    "prod" => false,
                    _ => bad("key class must be `test` or `prod`"),
                };
                if keys.iter().any(|(k, _)| *k == key) {
                    bad("duplicate key");
                }
                keys.push((key, test));
            }
            ["min-epoch", v] => min_epoch = num(v).and_then(|v| u32::try_from(v).ok()).unwrap_or_else(|| bad("min-epoch is not a u32")),
            ["cpu-features", v] => cpu = num(v).unwrap_or_else(|| bad("cpu-features is not a u64")),
            _ => bad("unknown line"),
        }
    }
    if keys.len() > 8 {
        panic!("{}: more than 8 trusted keys", path.display());
    }
    if std::env::var("SPARK_SIGN_PROD").as_deref() == Ok("1") {
        if keys.is_empty() {
            panic!("SPARK_SIGN_PROD=1: {} holds no signing key", path.display());
        }
        if keys.iter().any(|(_, test)| *test) {
            panic!("SPARK_SIGN_PROD=1: {} holds a TEST signing key; a production image must trust production keys only", path.display());
        }
    }
    let mut out = String::from("pub static KEYS: &[TrustedKey] = &[\n");
    for (key, test) in &keys {
        writeln!(out, "    TrustedKey {{ key: {key:?}, test: {test} }},").unwrap();
    }
    writeln!(out, "];\npub const MIN_EPOCH: u32 = {min_epoch};\npub const CPU_FEATURES: u64 = {cpu};").unwrap();
    let dst = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("baked.rs");
    std::fs::write(dst, out).unwrap();
}
