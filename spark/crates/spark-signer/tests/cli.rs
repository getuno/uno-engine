// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The `spark-signer` command, as an operator or a script would run it (docs/ARTIFACT_SIGNING.md
//! §2): there is no way to a signature under a ready `.cwasm` with a key that is not a test key,
//! and the build path signs nothing for a binary the deploy check refuses.
use spark_signer::{KEY_FILE, PROD_KEY_TAG, keygen};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A module with a start function, by hand: type () -> (), one function, start = it.
const WITH_START: &[u8] = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x08\x01\0\x0a\x04\x01\x02\0\x0b";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spark-signer-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A production key as a file: the tag, and a seed that is nobody's key.
fn prod_key(dir: &Path) -> PathBuf {
    let path = dir.join("prod.key");
    std::fs::write(&path, format!("{PROD_KEY_TAG} {}\n", "5a".repeat(32))).unwrap();
    path
}

fn signer(args: &[&str]) -> Output {
    // No compiler in the environment: what these tests show must not need one.
    Command::new(env!("CARGO_BIN_EXE_spark-signer")).args(args).env_remove("SPARK_SIGN_KEY").env("SPARK_WASMTIME_CLI", "/nonexistent/wasmtime").output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn a_ready_cwasm_is_signed_with_a_test_key_only() {
    let dir = scratch("test-sign");
    let (code, out) = (dir.join("any.cwasm"), dir.join("any.sig"));
    std::fs::write(&code, b"compiled by somebody, checked by nobody").unwrap();
    let run = |cmd: &str, key: &Path| signer(&[cmd, "--account", "7", "--app", "shop-bot", "--seq", "1", "--kind", "module", "--code", s(&code), "--target", "x86_64-unknown-none", "--key", s(key), "--out", s(&out)]);
    // A production key: the test path does nothing with it.
    let prod = prod_key(&dir);
    let o = run("test-sign-cwasm", &prod);
    assert!(!o.status.success() && !out.exists(), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a Spark TEST signing key"), "{o:?}");
    // The command that used to sign any manifest is gone, whatever the key.
    keygen(&dir).unwrap();
    for key in [&prod, &dir.join(KEY_FILE)] {
        let o = run("sign", key);
        assert!(!o.status.success() && !out.exists(), "{o:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("usage:"), "{o:?}");
    }
    // The suites' test key: signed, and the tool says what that signature is worth.
    let o = run("test-sign-cwasm", &dir.join(KEY_FILE));
    assert!(o.status.success(), "{o:?}");
    assert_eq!(std::fs::read(&out).unwrap().len(), spark_manifest::ENVELOPE_LEN);
    assert!(String::from_utf8_lossy(&o.stderr).contains("TEST signature under an artifact nothing has checked"), "{o:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_build_path_signs_nothing_for_a_binary_with_a_start_function() {
    let dir = scratch("build-sign");
    let (wasm, cwasm, out) = (dir.join("app.wasm"), dir.join("app.cwasm"), dir.join("app.sig"));
    std::fs::write(&wasm, WITH_START).unwrap();
    keygen(&dir).unwrap();
    for key in [prod_key(&dir), dir.join(KEY_FILE)] {
        // Leftovers of an earlier, accepted build must not survive a refusal either.
        std::fs::write(&cwasm, b"stale").unwrap();
        std::fs::write(&out, b"stale").unwrap();
        let o = signer(&["build-sign", "--account", "7", "--app", "shop-bot", "--seq", "1", "--wasm", s(&wasm), "--target", "x86_64-unknown-none", "--key", s(&key), "--out-cwasm", s(&cwasm), "--out", s(&out)]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        assert!(err.contains("deploy refused: The module has a start function") && err.contains("nothing is signed"), "{err}");
        assert!(!cwasm.exists() && !out.exists(), "a refused binary left files behind");
    }
    // A ready artifact offered as the "binary" is no WebAssembly binary: refused the same way.
    std::fs::write(&wasm, b"\x7fELF a precompiled artifact").unwrap();
    let o = signer(&["build-sign", "--account", "7", "--app", "shop-bot", "--seq", "1", "--wasm", s(&wasm), "--target", "x86_64-unknown-none", "--key", s(&prod_key(&dir)), "--out-cwasm", s(&cwasm), "--out", s(&out)]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(!cwasm.exists() && !out.exists());
    // And the build path has no option that takes a ready artifact.
    let o = signer(&["build-sign", "--account", "7", "--app", "shop-bot", "--seq", "1", "--code", s(&wasm), "--key", s(&prod_key(&dir)), "--out-cwasm", s(&cwasm), "--out", s(&out)]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(!cwasm.exists() && !out.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
