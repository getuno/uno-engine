// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Bakes the trusted image keys and the minimum epoch into the build (docs/IMAGE_SIGNING.md §4).
//!
//! Source: the file named by `UNO_IMAGE_PUBKEYS`, else `<repo>/build/image-sign/trusted.keys` (made by
//! `uno-image-sign keygen-test build/image-sign`, outside git). Lines:
//!   ed25519 <64 hex public key> test|prod <label>
//!   min-epoch <u32>          (optional, default 0)
//! No file at the default place: the build trusts no key and refuses every image. A file that does
//! not parse, or a named file that is missing, fails the build. `UNO_IMAGE_PROD=1` fails the build
//! unless there is at least one key and none is a test key.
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

fn main() {
    println!("cargo:rerun-if-env-changed=UNO_IMAGE_PUBKEYS");
    println!("cargo:rerun-if-env-changed=UNO_IMAGE_PROD");
    let named = std::env::var("UNO_IMAGE_PUBKEYS").ok().filter(|s| !s.is_empty());
    let path = match &named {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../build/image-sign/trusted.keys"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if named.is_some() => panic!("UNO_IMAGE_PUBKEYS={}: {e}", path.display()),
        Err(_) => String::new(),
    };
    let (mut keys, mut min_epoch) = (Vec::<([u8; 32], bool)>::new(), 0u32);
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
            ["min-epoch", v] => min_epoch = v.parse().unwrap_or_else(|_| bad("min-epoch is not a u32")),
            _ => bad("unknown line"),
        }
    }
    if keys.len() > 8 {
        panic!("{}: more than 8 trusted keys", path.display());
    }
    if std::env::var("UNO_IMAGE_PROD").as_deref() == Ok("1") {
        if keys.is_empty() {
            panic!("UNO_IMAGE_PROD=1: {} holds no image key", path.display());
        }
        if keys.iter().any(|(_, test)| *test) {
            panic!("UNO_IMAGE_PROD=1: {} holds a TEST image key; an image for real hardware must trust production keys only", path.display());
        }
    }
    let mut out = String::from("pub static KEYS: &[TrustedKey] = &[\n");
    for (key, test) in &keys {
        writeln!(out, "    TrustedKey {{ key: {key:?}, test: {test} }},").unwrap();
    }
    writeln!(out, "];\npub const MIN_EPOCH: u32 = {min_epoch};").unwrap();
    let dst = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("baked.rs");
    std::fs::write(dst, out).unwrap();
}
