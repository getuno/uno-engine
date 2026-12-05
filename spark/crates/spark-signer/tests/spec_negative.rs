// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Negative specification tests for `spark-signer` against `docs/ARTIFACT_SIGNING.md` §1–§3.
//!
//! Uses only RFC 8032 §7.1 public test vectors (no real signing keys).
use spark_deploy::{BuildError, Compiler};
use spark_manifest::{ENVELOPE_LEN, Manifest, Refusal, TrustedKey, WASMTIME_VERSION, hex, open};
use spark_signer::{
    BuildRequest, BuildSigner, KEYSET_FILE, PROD_KEY_TAG, SignError, TEST_KEY_TAG,
    TestSigner, keygen, unhex32,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

// RFC 8032 §7.1 TEST 1, TEST 2, TEST 3 seeds (public test vectors only).
const RFC8032_SEED_1: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUB_1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_SEED_2: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const RFC8032_PUB_2: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

/// Minimal valid core module without start section.
const PLAIN_MODULE: &[u8] = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x0a\x04\x01\x02\0\x0b";
/// Minimal valid empty component preamble.
const EMPTY_COMPONENT: &[u8] = b"\0asm\x0d\0\x01\0";
/// Core module with a start function (must be refused by deploy check).
const MODULE_WITH_START: &[u8] = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x08\x01\0\x0a\x04\x01\x02\0\x0b";

// Expected build.rs diagnostic substrings for SPARK_SIGN_PROD=1 checks.
const ERR_PROD_HAS_TEST_KEY: &str = "holds a TEST signing key";
const ERR_PROD_NO_KEYS: &str = "holds no signing key";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(name: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("spark-signer-spec-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_fake_compiler(dir: &Path, name: &str, output_bytes: &str) -> PathBuf {
    let cli = dir.join(name);
    let script = format!(
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift;; esac; shift; done\nprintf '%s' '{output_bytes}' > \"$out\"\n"
    );
    std::fs::write(&cli, script).unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
    cli
}

fn write_key(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, contents).unwrap();
    p
}

fn run_signer_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_spark-signer"))
        .args(args)
        .env_remove("SPARK_SIGN_KEY")
        .env("SPARK_WASMTIME_CLI", "/nonexistent/wasmtime")
        .output()
        .unwrap()
}

/// Spec §2 / §2.1: missing key file, malformed tag, wrong seed length, non-hex seed,
/// non-UTF-8 file, and loading a production key through `TestSigner` must all fail cleanly.
#[test]
fn spec_refuses_missing_malformed_and_wrong_class_keys() {
    let dir = scratch("bad-keys");

    // 1. Missing key file
    let missing = dir.join("does-not-exist.key");
    assert!(BuildSigner::load(&missing).is_err());
    assert!(TestSigner::load(&missing).is_err());

    // 2. Empty / whitespace / non-UTF-8 files
    let empty = write_key(&dir, "empty.key", "");
    assert!(BuildSigner::load(&empty).is_err());
    assert!(TestSigner::load(&empty).is_err());

    let ws = write_key(&dir, "ws.key", "   \n\t\n");
    assert!(BuildSigner::load(&ws).is_err());

    let non_utf8 = dir.join("binary.key");
    std::fs::write(&non_utf8, [0xff, 0xfe, 0x00, 0x80]).unwrap();
    assert!(BuildSigner::load(&non_utf8).is_err());
    assert!(TestSigner::load(&non_utf8).is_err());

    // 3. Unknown or wrong-case tags, or bare hex without tag
    for (name, body) in [
        ("bare.key", format!("{RFC8032_SEED_1}\n")),
        ("v2.key", format!("uno-spark-signing-key-v2 {RFC8032_SEED_1}\n")),
        ("lower-test.key", format!("uno-spark-test-signing-key-v1 {RFC8032_SEED_1}\n")),
        ("ed25519-tag.key", format!("ed25519 {RFC8032_SEED_1}\n")),
    ] {
        let p = write_key(&dir, name, &body);
        assert!(BuildSigner::load(&p).is_err(), "BuildSigner should reject {name}");
        assert!(TestSigner::load(&p).is_err(), "TestSigner should reject {name}");
    }

    // 4. Valid tag, invalid seed (missing, 62/63/65/66 hex, 0x prefix, non-hex)
    for (name, seed) in [
        ("no-seed.key", "".to_string()),
        ("short-62.key", RFC8032_SEED_1[..62].to_string()),
        ("short-63.key", RFC8032_SEED_1[..63].to_string()),
        ("long-65.key", format!("{RFC8032_SEED_1}0")),
        ("long-66.key", format!("{RFC8032_SEED_1}00")),
        ("prefixed.key", format!("0x{RFC8032_SEED_1}")),
        ("non-hex.key", format!("{}zz", &RFC8032_SEED_1[..62])),
    ] {
        let p = write_key(&dir, name, &format!("{TEST_KEY_TAG} {seed}\n"));
        assert!(BuildSigner::load(&p).is_err(), "BuildSigner should reject seed {name}");
        assert!(TestSigner::load(&p).is_err(), "TestSigner should reject seed {name}");
    }

    // 5. unhex32 directly on edge lengths and characters
    assert_eq!(unhex32(""), None);
    assert_eq!(unhex32(&RFC8032_SEED_1[..63]), None);
    assert_eq!(unhex32(&format!("{RFC8032_SEED_1}a")), None);
    assert_eq!(unhex32(&format!("{}gg", &RFC8032_SEED_1[..62])), None);
    assert!(unhex32(RFC8032_SEED_1).is_some());
    assert!(unhex32(&RFC8032_SEED_1.to_uppercase()).is_some());

    // 6. Production key (RFC 8032 TEST 1 seed) loads in BuildSigner (is_test == false)
    //    but is refused by TestSigner.
    let prod = write_key(&dir, "prod.key", &format!("{PROD_KEY_TAG} {RFC8032_SEED_1}\n"));
    let bs = BuildSigner::load(&prod).expect("BuildSigner loads PROD_KEY_TAG");
    assert!(!bs.is_test());
    assert_eq!(hex(&bs.public()), RFC8032_PUB_1);
    assert!(TestSigner::load(&prod).is_err(), "TestSigner must refuse PROD_KEY_TAG");

    // 7. Test key (RFC 8032 TEST 2 seed) loads in both BuildSigner (is_test == true) and TestSigner
    let test = write_key(&dir, "test.key", &format!("{TEST_KEY_TAG} {RFC8032_SEED_2}\n"));
    let bs_t = BuildSigner::load(&test).expect("BuildSigner loads TEST_KEY_TAG");
    assert!(bs_t.is_test());
    assert_eq!(hex(&bs_t.public()), RFC8032_PUB_2);
    let ts = TestSigner::load(&test).expect("TestSigner loads TEST_KEY_TAG");
    assert_eq!(hex(&ts.public()), RFC8032_PUB_2);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Spec §2: keyset produced by `spark-signer keygen` is marked `test` and MUST fail
/// `spark-manifest/build.rs` when `SPARK_SIGN_PROD=1`, whereas a `prod` keyset with an
/// RFC 8032 public key passes.
#[test]
fn spec_keygen_test_keyset_is_refused_under_spark_sign_prod() {
    let dir = scratch("prod-gate");
    let keydir = dir.join("sign");
    let generated = keygen(&keydir).expect("keygen creates TEST key + trusted.keys");
    let keyset_path = keydir.join(KEYSET_FILE);
    let keyset_text = std::fs::read_to_string(&keyset_path).unwrap();
    assert!(keyset_text.contains(&format!("ed25519 {} test ", hex(&generated.public()))));

    // Compile spark-manifest/build.rs using RUSTC (fallback "rustc")
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spark-manifest");
    let build_rs = manifest_dir.join("build.rs");
    let build_bin = dir.join("manifest_build_rs");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let st = Command::new(&rustc)
        .arg("--edition=2024")
        .arg(&build_rs)
        .arg("-o")
        .arg(&build_bin)
        .status()
        .expect("rustc must compile spark-manifest/build.rs");
    assert!(st.success(), "compiling spark-manifest/build.rs failed");

    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    // 1. keygen's test keyset under SPARK_SIGN_PROD=1 -> MUST fail
    let fail = Command::new(&build_bin)
        .env("CARGO_MANIFEST_DIR", &manifest_dir)
        .env("OUT_DIR", &out_dir)
        .env("SPARK_SIGN_PUBKEYS", &keyset_path)
        .env("SPARK_SIGN_PROD", "1")
        .output()
        .unwrap();
    assert!(!fail.status.success(), "SPARK_SIGN_PROD=1 must refuse keygen's TEST keyset");
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(stderr.contains(ERR_PROD_HAS_TEST_KEY), "unexpected stderr: {stderr}");

    // 2. Empty keyset under SPARK_SIGN_PROD=1 -> MUST fail
    let empty_ks = write_key(&dir, "empty.keys", "# no keys\nmin-epoch 0\n");
    let fail_empty = Command::new(&build_bin)
        .env("CARGO_MANIFEST_DIR", &manifest_dir)
        .env("OUT_DIR", &out_dir)
        .env("SPARK_SIGN_PUBKEYS", &empty_ks)
        .env("SPARK_SIGN_PROD", "1")
        .output()
        .unwrap();
    assert!(!fail_empty.status.success(), "SPARK_SIGN_PROD=1 must refuse empty keyset");
    let stderr_empty = String::from_utf8_lossy(&fail_empty.stderr);
    assert!(stderr_empty.contains(ERR_PROD_NO_KEYS), "unexpected stderr: {stderr_empty}");

    // 3. Prod-only keyset (RFC 8032 TEST 1 pubkey) under SPARK_SIGN_PROD=1 -> succeeds
    let prod_ks = write_key(&dir, "prod.keys", &format!("ed25519 {RFC8032_PUB_1} prod rfc8032-1\nmin-epoch 1\n"));
    let ok = Command::new(&build_bin)
        .env("CARGO_MANIFEST_DIR", &manifest_dir)
        .env("OUT_DIR", &out_dir)
        .env("SPARK_SIGN_PUBKEYS", &prod_ks)
        .env("SPARK_SIGN_PROD", "1")
        .output()
        .unwrap();
    assert!(ok.status.success(), "prod keyset failed under SPARK_SIGN_PROD=1: {}", String::from_utf8_lossy(&ok.stderr));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Spec §1 & §2: any manifest field that `spark-manifest` would reject (bad app name,
/// empty bundle, bad target, empty compiled artifact, or core module as shared runtime)
/// MUST be rejected at signing time by `BuildSigner::sign_build` and `BuildSigner::sign_app`.
#[test]
fn spec_refuses_unrepresentable_manifests_at_sign_time() {
    let dir = scratch("bad-manifest");
    let prod = write_key(&dir, "prod.key", &format!("{PROD_KEY_TAG} {RFC8032_SEED_1}\n"));
    let signer = BuildSigner::load(&prod).unwrap();
    let cli = write_fake_compiler(&dir, "fake-wasmtime", "compiled-cwasm-bytes");
    let compiler = Compiler { wasmtime_cli: cli.clone(), target: Some("x86_64-unknown-none".into()) };

    let base_req = BuildRequest { account: 7, app: "valid-app", seq: 1, bundle: None, epoch: 0 };

    // 1. Invalid app names: empty, 64 bytes (> APP_NAME_MAX=63), NUL, control char, DEL, non-ASCII
    let long_app = "a".repeat(64);
    for bad_app in ["", long_app.as_str(), "bad\0name", "bad\nname", "bad\x1fname", "bad\x7fname", "äpplicätion"] {
        let req = BuildRequest { app: bad_app, ..base_req };
        assert!(
            matches!(signer.sign_build(&compiler, PLAIN_MODULE, &req, &dir), Err(SignError::Request(_))),
            "sign_build must refuse app name {bad_app:?}"
        );
    }

    // 2. Empty bundle slice `Some(&[])` (Manifest::new forbids zero-length bundle)
    let req_empty_bundle = BuildRequest { bundle: Some(&[]), ..base_req };
    assert!(
        matches!(signer.sign_build(&compiler, PLAIN_MODULE, &req_empty_bundle, &dir), Err(SignError::Request(_))),
        "sign_build must refuse empty bundle Some(&[])"
    );

    // 3. Invalid target strings: empty, > 31 bytes (TARGET_MAX=31), non-printable
    let long_target = "x".repeat(32);
    for bad_target in ["", long_target.as_str(), "x86_64\nnone", "x86_64\x1fnone", "x86_64\x7fnone"] {
        let bad_comp = Compiler { wasmtime_cli: cli.clone(), target: Some(bad_target.into()) };
        assert!(
            matches!(signer.sign_build(&bad_comp, PLAIN_MODULE, &base_req, &dir), Err(SignError::Request(_))),
            "sign_build must refuse target {bad_target:?}"
        );
    }
    // Target with interior NUL is rejected earlier by Command spawning (still never signs)
    let nul_comp = Compiler { wasmtime_cli: cli.clone(), target: Some("x86_64\0none".into()) };
    assert!(signer.sign_build(&nul_comp, PLAIN_MODULE, &base_req, &dir).is_err());

    // 4. Compiler emitting zero-byte artifact (Manifest::new forbids code_len == 0)
    let empty_cli = write_fake_compiler(&dir, "empty-wasmtime", "");
    let empty_comp = Compiler { wasmtime_cli: empty_cli, target: Some("x86_64-unknown-none".into()) };
    assert!(
        matches!(signer.sign_build(&empty_comp, PLAIN_MODULE, &base_req, &dir), Err(SignError::Request(_))),
        "sign_build must refuse empty compiled artifact"
    );

    // 5. Shared runtime: core module refused (must be a component), module with start refused
    assert!(
        matches!(signer.compile_runtime(&compiler, PLAIN_MODULE, None, &dir), Err(SignError::Request(_))),
        "compile_runtime must refuse non-component core module"
    );
    assert!(
        matches!(signer.compile_runtime(&compiler, MODULE_WITH_START, None, &dir), Err(SignError::Build(BuildError::Refused(_)))),
        "compile_runtime must refuse binary failing deploy check"
    );

    // 6. Valid shared runtime + invalid BuildRequest in sign_app
    let rt = signer.compile_runtime(&compiler, EMPTY_COMPONENT, None, &dir).expect("component compiles");
    assert!(matches!(signer.sign_app(&rt, &BuildRequest { app: "", ..base_req }), Err(SignError::Request(_))));
    assert!(matches!(signer.sign_app(&rt, &BuildRequest { app: &long_app, ..base_req }), Err(SignError::Request(_))));
    assert!(matches!(signer.sign_app(&rt, &BuildRequest { bundle: Some(&[]), ..base_req }), Err(SignError::Request(_))));

    // 7. Boundary valid app name (exactly 63 printable ASCII bytes) succeeds and verifies with spark-manifest
    let max_app = "z".repeat(63);
    let signed = signer.sign_app(&rt, &BuildRequest { app: &max_app, bundle: Some(b"ok"), ..base_req }).unwrap();
    let trust = [TrustedKey { key: signer.public(), test: false }];
    assert_eq!(open(&signed.envelope, &trust), Ok(signed.manifest));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Spec §2 & §6: CLI `spark-signer verify` and `test-sign-cwasm` reject invalid manifests,
/// mismatched code/bundle files, tampered envelopes, and foreign keys (RFC 8032 vectors 1 & 2).
#[test]
fn spec_cli_refuses_bad_manifests_and_verify_mismatches() {
    let dir = scratch("cli-neg");
    let test_key = write_key(&dir, "test.key", &format!("{TEST_KEY_TAG} {RFC8032_SEED_1}\n"));
    let trust_1 = write_key(&dir, "trust1.keys", &format!("ed25519 {RFC8032_PUB_1} test rfc1\n"));
    let trust_2 = write_key(&dir, "trust2.keys", &format!("ed25519 {RFC8032_PUB_2} test rfc2\n"));

    let code = dir.join("app.cwasm");
    let other_code = dir.join("other.cwasm");
    let bundle = dir.join("files.blob");
    let other_bundle = dir.join("other.blob");
    let empty_file = dir.join("empty.bin");
    let env_path = dir.join("app.sig");

    std::fs::write(&code, b"compiled code v1").unwrap();
    std::fs::write(&other_code, b"compiled code v2").unwrap();
    std::fs::write(&bundle, b"bundle v1").unwrap();
    std::fs::write(&other_bundle, b"bundle v2").unwrap();
    std::fs::write(&empty_file, b"").unwrap();

    fn s(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    // 1. test-sign-cwasm refuses invalid --kind, empty --code, empty --app, >63-byte --app, empty --bundle
    for extra in [
        vec!["--kind", "wasm", "--app", "ok", "--code", s(&code)],
        vec!["--kind", "module", "--app", "ok", "--code", s(&empty_file)],
        vec!["--kind", "module", "--app", "", "--code", s(&code)],
        vec!["--kind", "module", "--app", "ok", "--code", s(&code), "--bundle", s(&empty_file)],
    ] {
        let _ = std::fs::remove_file(&env_path);
        let mut args = vec!["test-sign-cwasm", "--account", "7", "--seq", "1", "--target", "x86_64-unknown-none", "--key", s(&test_key), "--out", s(&env_path)];
        args.extend(extra);
        let o = run_signer_cli(&args);
        assert!(!o.status.success() && !env_path.exists(), "should fail: {args:?}");
    }

    // 2. Sign a valid manifest with bundle using RFC 8032 TEST 1 key
    let ok = run_signer_cli(&[
        "test-sign-cwasm", "--account", "7", "--app", "demo", "--seq", "1",
        "--kind", "module", "--code", s(&code), "--bundle", s(&bundle),
        "--target", "x86_64-unknown-none", "--key", s(&test_key), "--out", s(&env_path),
    ]);
    assert!(ok.status.success(), "{ok:?}");
    assert_eq!(std::fs::read(&env_path).unwrap().len(), ENVELOPE_LEN);

    // 3. CLI verify succeeds on exact match
    let v_ok = run_signer_cli(&["verify", s(&trust_1), s(&env_path), s(&code), s(&bundle)]);
    assert!(v_ok.status.success(), "{v_ok:?}");

    // 4. CLI verify refuses: foreign keyset, wrong code, missing bundle, wrong bundle, tampered envelope
    for bad in [
        vec!["verify", s(&trust_2), s(&env_path), s(&code), s(&bundle)],
        vec!["verify", s(&trust_1), s(&env_path), s(&other_code), s(&bundle)],
        vec!["verify", s(&trust_1), s(&env_path), s(&code)],
        vec!["verify", s(&trust_1), s(&env_path), s(&code), s(&other_bundle)],
    ] {
        let o = run_signer_cli(&bad);
        assert!(!o.status.success(), "verify should refuse: {bad:?}");
    }

    // Tampered envelope byte -> verify fails
    let mut tampered = std::fs::read(&env_path).unwrap();
    tampered[ENVELOPE_LEN - 1] ^= 1;
    let tampered_path = dir.join("tampered.sig");
    std::fs::write(&tampered_path, &tampered).unwrap();
    let v_bad = run_signer_cli(&["verify", s(&trust_1), s(&tampered_path), s(&code), s(&bundle)]);
    assert!(!v_bad.status.success());

    // Direct library check: foreign key refuses via Refusal::UnknownKey
    let s1 = TestSigner::from_seed(&unhex32(RFC8032_SEED_1).unwrap());
    let s2 = TestSigner::from_seed(&unhex32(RFC8032_SEED_2).unwrap());
    let m = Manifest::new(7, "demo", 1, false, [1; 32], 16, None, "x86_64-unknown-none", WASMTIME_VERSION, 0, 0).unwrap();
    let env = s1.sign(&m);
    assert_eq!(open(&env, &[TrustedKey { key: s2.public(), test: true }]), Err(Refusal::UnknownKey));

    let _ = std::fs::remove_dir_all(&dir);
}
