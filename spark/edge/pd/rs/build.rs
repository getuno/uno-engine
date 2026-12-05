// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The public demo's TLS key and chain (docs/DEMO_NODE.md §2.3), built in when both are given:
//! SPARK_DEMO_TLS_KEY (PKCS#8 PEM, P-256) and SPARK_DEMO_TLS_CHAIN (PEM, leaf first). They go to
//! OUT_DIR as the key's DER and the chain as (u32 LE length, DER)...; both files are empty otherwise,
//! and the edge then makes its own key (C2). The key ends up in the image: the image and this
//! target directory stay on the build host (§2.3).
use std::{env, fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

fn b64(s: &str) -> Vec<u8> {
    let v = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("PEM: bad base64 {c}"),
    };
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    // '=' only as the padding at the very end (at most two), and no lone 6-bit tail
    let pad = s.iter().rev().take_while(|&&c| c == b'=').count();
    assert!(pad <= 2, "PEM: more than two '=' at the end");
    let s = &s[..s.len() - pad];
    assert!(!s.contains(&b'='), "PEM: '=' inside the base64");
    assert!(s.len() % 4 != 1, "PEM: base64 cut short (length % 4 == 1)");
    let mut out = Vec::new();
    for ch in s.chunks(4) {
        let n = ch.iter().enumerate().fold(0u32, |a, (i, &c)| a | (u32::from(v(c)) << (18 - 6 * i)));
        out.extend_from_slice(&n.to_be_bytes()[1..ch.len()]);
    }
    out
}

/// The DER of each PEM block labelled `label`, in order.
fn pem(text: &str, label: &str) -> Vec<Vec<u8>> {
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(&begin) {
        let body = &rest[i + begin.len()..];
        let j = body.find(&end).unwrap_or_else(|| panic!("PEM: {label} without its end"));
        out.push(b64(&body[..j]));
        rest = &body[j + end.len()..];
    }
    out
}

fn main() {
    println!("cargo:rerun-if-env-changed=SPARK_DEMO_TLS_KEY");
    println!("cargo:rerun-if-env-changed=SPARK_DEMO_TLS_CHAIN");
    let out = env::var("OUT_DIR").unwrap();
    let (mut key, mut chain) = (Vec::new(), Vec::new());
    match (env::var("SPARK_DEMO_TLS_KEY"), env::var("SPARK_DEMO_TLS_CHAIN")) {
        (Ok(k), Ok(c)) if !k.is_empty() && !c.is_empty() => {
            println!("cargo:rerun-if-changed={k}");
            println!("cargo:rerun-if-changed={c}");
            let ks = pem(&fs::read_to_string(&k).unwrap_or_else(|e| panic!("SPARK_DEMO_TLS_KEY: {e}")), "PRIVATE KEY");
            assert!(ks.len() == 1, "SPARK_DEMO_TLS_KEY: want one PKCS#8 PRIVATE KEY block (tls.sh key makes it)");
            key = ks.into_iter().next().unwrap();
            let cs = pem(&fs::read_to_string(&c).unwrap_or_else(|e| panic!("SPARK_DEMO_TLS_CHAIN: {e}")), "CERTIFICATE");
            assert!(!cs.is_empty(), "SPARK_DEMO_TLS_CHAIN: no CERTIFICATE");
            for d in cs {
                chain.extend_from_slice(&(d.len() as u32).to_le_bytes());
                chain.extend_from_slice(&d);
            }
        }
        (Ok(k), _) | (_, Ok(k)) if !k.is_empty() => panic!("SPARK_DEMO_TLS_KEY and SPARK_DEMO_TLS_CHAIN go together"),
        _ => {}
    }
    secret(&Path::new(&out).join("demo_tls_key.der"), &key);
    secret(&Path::new(&out).join("demo_tls_chain.bin"), &chain);
}

/// Write `data` readable by the owner only. The file is made anew: an old one keeps its old mode.
fn secret(path: &Path, data: &[u8]) {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("{}: {e}", path.display()),
        _ => {}
    }
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    f.write_all(data).unwrap();
}
