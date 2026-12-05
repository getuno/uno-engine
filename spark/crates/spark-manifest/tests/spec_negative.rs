// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Negative specification tests for `spark-manifest` covering every refusal rule in
//! `docs/ARTIFACT_SIGNING.md` §1–§6, signed strictly with RFC 8032 §7.1 public test vector seeds.
use ed25519_dalek::{Signer, SigningKey};
use spark_manifest::{
    key_id, open, seal, Manifest, Policy, Refusal, Replay, Staged, TrustedKey, ENVELOPE_LEN,
    KEY_ID_LEN, MANIFEST_LEN, WASMTIME_VERSION,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// RFC 8032 §7.1 TEST 1 secret key (public test vector — never a real key).
const RFC8032_SEED_1: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// RFC 8032 §7.1 TEST 2 secret key (public test vector — never a real key).
const RFC8032_SEED_2: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];

fn sk1() -> SigningKey {
    SigningKey::from_bytes(&RFC8032_SEED_1)
}

fn sk2() -> SigningKey {
    SigningKey::from_bytes(&RFC8032_SEED_2)
}

fn trusted(sk: &SigningKey, test: bool) -> TrustedKey {
    TrustedKey { key: sk.verifying_key().to_bytes(), test }
}

fn sign_manifest(sk: &SigningKey, raw: &[u8; MANIFEST_LEN]) -> [u8; ENVELOPE_LEN] {
    let sig = sk.sign(raw).to_bytes();
    seal(key_id(&sk.verifying_key().to_bytes()), &sig, raw)
}

fn valid_manifest() -> Manifest {
    Manifest::new(
        42,
        "shop-bot",
        10,
        true,
        [0x11; 32],
        65_536,
        Some(([0x22; 32], 4_096)),
        "x86_64-unknown-none",
        WASMTIME_VERSION,
        0,
        5,
    )
    .unwrap()
}

fn base_policy() -> Policy<'static> {
    Policy {
        target: "x86_64-unknown-none",
        wasmtime: WASMTIME_VERSION,
        cpu_features: 0,
        min_epoch: 5,
    }
}

/// Rule: foreign key, empty keyset, spoofed key-id, tampered byte, and non-canonical S+L sig.
#[test]
fn spec_refuses_foreign_key_spoofed_id_tampering_and_noncanonical_sig() {
    let k1 = sk1();
    let k2 = sk2();
    let raw = valid_manifest().encode();
    let env_k1 = sign_manifest(&k1, &raw);
    let env_k2 = sign_manifest(&k2, &raw);
    let trust_k1 = [trusted(&k1, true)];

    assert_eq!(open(&env_k1, &trust_k1), Ok(valid_manifest()));

    // Unsigned, malformed length, empty trusted keyset
    assert_eq!(open(&[], &trust_k1), Err(Refusal::Unsigned));
    assert_eq!(open(&env_k1[..ENVELOPE_LEN - 1], &trust_k1), Err(Refusal::Malformed));
    assert_eq!(open(&env_k1, &[]), Err(Refusal::NoKeys));

    // Foreign key (RFC 8032 TEST 2) refused as UnknownKey
    assert_eq!(open(&env_k2, &trust_k1), Err(Refusal::UnknownKey));

    // Foreign key spoofing k1's key_id -> refused as BadSignature
    let mut spoofed = env_k2;
    spoofed[..KEY_ID_LEN].copy_from_slice(&trust_k1[0].id());
    assert_eq!(open(&spoofed, &trust_k1), Err(Refusal::BadSignature));

    // Single-bit flip in manifest bytes and in signature bytes -> BadSignature
    let mut flipped_msg = env_k1;
    flipped_msg[ENVELOPE_LEN - 10] ^= 0x01;
    assert_eq!(open(&flipped_msg, &trust_k1), Err(Refusal::BadSignature));
    let mut flipped_sig = env_k1;
    flipped_sig[KEY_ID_LEN + 5] ^= 0x80;
    assert_eq!(open(&flipped_sig, &trust_k1), Err(Refusal::BadSignature));

    // Non-canonical signature S + L (Ed25519 group order) refused by verify_strict
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut noncanon = env_k1;
    let s = &mut noncanon[KEY_ID_LEN + 32..KEY_ID_LEN + 64];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = s[i] as u16 + L[i] as u16 + carry;
        s[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(open(&noncanon, &trust_k1), Err(Refusal::BadSignature));
}

/// Rule: signed but malformed manifest fields (magic, format, flags, reserved, zero lengths, padding).
#[test]
fn spec_refuses_signed_malformed_manifest_fields() {
    let k1 = sk1();
    let trust_k1 = [trusted(&k1, true)];
    let base = valid_manifest().encode();

    let check_signed = |mutate: &dyn Fn(&mut [u8; MANIFEST_LEN]), want: Refusal, label: &str| {
        let mut raw = base;
        mutate(&mut raw);
        let env = sign_manifest(&k1, &raw);
        assert_eq!(open(&env, &trust_k1), Err(want), "{label}");
    };

    check_signed(&|b| b[0] ^= 1, Refusal::Malformed, "bad magic");
    check_signed(&|b| b[12] = 2, Refusal::Format, "unknown format 2");
    check_signed(&|b| b[14] = 2, Refusal::Malformed, "bad component flag");
    check_signed(&|b| b[15] = 2, Refusal::Malformed, "bad bundle flag");
    check_signed(&|b| b[236] = 1, Refusal::Malformed, "reserved byte 236");
    check_signed(&|b| b[15] = 0, Refusal::Malformed, "no-bundle flag with non-zero bundle bytes");
    check_signed(&|b| b[128..136].fill(0), Refusal::Malformed, "zero code_len");
    check_signed(&|b| b[168..176].fill(0), Refusal::Malformed, "bundle flag=1 with zero bundle_len");
    check_signed(&|b| b[95] = b'a', Refusal::Malformed, "non-zero byte after app NUL");
    check_signed(&|b| b[32..96].fill(b'a'), Refusal::Malformed, "app without NUL terminator");
}

/// Rule: identity check (wrong account or wrong app name -> Refusal::Identity).
#[test]
fn spec_refuses_wrong_account_or_app_name() {
    let m = valid_manifest();
    assert_eq!(m.is_for(42, b"shop-bot"), Ok(()));
    assert_eq!(m.is_for(43, b"shop-bot"), Err(Refusal::Identity));
    assert_eq!(m.is_for(42, b"other-bot"), Err(Refusal::Identity));
    assert_eq!(m.is_for(42, b"shop-bo"), Err(Refusal::Identity));
    assert_eq!(m.is_for(42, b"shop-bot2"), Err(Refusal::Identity));
    assert_eq!(m.is_for(42, b"Shop-bot"), Err(Refusal::Identity));
    assert_eq!(m.is_for(42, b""), Err(Refusal::Identity));
}

/// Rule: hash/length and role checks (wrong hash, wrong len, bundle staged as code, kind swap).
#[test]
fn spec_refuses_wrong_hash_length_and_role_confusion() {
    let m = valid_manifest(); // component=true, code=[0x11;32] len=65536, bundle=[0x22;32] len=4096
    assert_eq!(m.admits(&[0x11; 32], 65_536, Staged::Component), Ok(()));
    assert_eq!(m.admits(&[0x22; 32], 4_096, Staged::Bundle), Ok(()));

    // Wrong code hash (single bit flip) or wrong code length -> NotNamed
    let mut bad_code_hash = [0x11; 32];
    bad_code_hash[31] ^= 1;
    assert_eq!(m.admits(&bad_code_hash, 65_536, Staged::Component), Err(Refusal::NotNamed));
    assert_eq!(m.admits(&[0x11; 32], 65_535, Staged::Component), Err(Refusal::NotNamed));

    // Wrong bundle hash or length -> NotNamed
    let mut bad_bundle_hash = [0x22; 32];
    bad_bundle_hash[0] ^= 1;
    assert_eq!(m.admits(&bad_bundle_hash, 4_096, Staged::Bundle), Err(Refusal::NotNamed));
    assert_eq!(m.admits(&[0x22; 32], 4_097, Staged::Bundle), Err(Refusal::NotNamed));

    // Role confusion: customer bundle is NEVER admitted as executable code (Module or Component)
    assert_eq!(m.admits(&[0x22; 32], 4_096, Staged::Module), Err(Refusal::Kind));
    assert_eq!(m.admits(&[0x22; 32], 4_096, Staged::Component), Err(Refusal::Kind));
    // Component code cannot be staged as Module or Bundle
    assert_eq!(m.admits(&[0x11; 32], 65_536, Staged::Module), Err(Refusal::Kind));
    assert_eq!(m.admits(&[0x11; 32], 65_536, Staged::Bundle), Err(Refusal::Kind));

    // Module manifest without bundle refuses Component staging and refuses any Bundle
    let mod_only = Manifest::new(
        42,
        "core-mod",
        1,
        false,
        [0x33; 32],
        1024,
        None,
        "x86_64-unknown-none",
        WASMTIME_VERSION,
        0,
        5,
    )
    .unwrap();
    assert_eq!(mod_only.admits(&[0x33; 32], 1024, Staged::Module), Ok(()));
    assert_eq!(mod_only.admits(&[0x33; 32], 1024, Staged::Component), Err(Refusal::Kind));
    assert_eq!(mod_only.admits(&[0x22; 32], 4_096, Staged::Bundle), Err(Refusal::NotNamed));
}

/// Rule: epoch revocation, deploy sequence rollback (Replay), target, wasmtime, and CPU features.
#[test]
fn spec_refuses_epoch_replay_target_wasmtime_and_cpu_features() {
    let m = valid_manifest(); // epoch=5, seq=10
    let p = base_policy();
    assert_eq!(m.allowed_by(&p), Ok(()));

    // Epoch below policy min_epoch -> Refusal::Epoch
    assert_eq!(m.allowed_by(&Policy { min_epoch: 6, ..p }), Err(Refusal::Epoch));
    // Target mismatch -> Refusal::Target
    assert_eq!(m.allowed_by(&Policy { target: "aarch64-unknown-none", ..p }), Err(Refusal::Target));
    // Wasmtime version mismatch -> Refusal::Wasmtime
    assert_eq!(m.allowed_by(&Policy { wasmtime: "49.0.1", ..p }), Err(Refusal::Wasmtime));
    // Extra CPU feature bit not allowed by policy -> Refusal::CpuFeatures
    let mut avx = m;
    avx.cpu_features = 1 << 6;
    assert_eq!(avx.allowed_by(&p), Err(Refusal::CpuFeatures));

    // Replay / rollback guard per (account, app)
    let mut replay = Replay::new(2);
    assert_eq!(replay.admit(&m), Ok(()));
    assert_eq!(replay.admit(&m), Ok(())); // same seq allowed on reconnect
    let mut older = m;
    older.seq = 9;
    assert_eq!(replay.admit(&older), Err(Refusal::Replay));
    let mut newer = m;
    newer.seq = 11;
    assert_eq!(replay.admit(&newer), Ok(()));
    assert_eq!(replay.admit(&m), Err(Refusal::Replay)); // 10 is now older than 11
}

/// Rule (ARTIFACT_SIGNING.md §2 & §3): build.rs under `SPARK_SIGN_PROD=1` MUST refuse any TEST key
/// and an empty key file, while accepting prod-only keys and rejecting >8 or duplicate keys.
#[test]
fn spec_build_rs_refuses_test_key_and_empty_keys_under_spark_sign_prod() {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("spark-manifest-buildrs-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _c = Cleanup(tmp.clone());

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let build_rs = manifest_dir.join("build.rs");
    let bin = tmp.join("build_rs_bin");
    let compile = Command::new("rustc")
        .args(["--edition=2024", "-o"])
        .arg(&bin)
        .arg(&build_rs)
        .output()
        .expect("rustc must compile build.rs");
    assert!(compile.status.success(), "compile build.rs failed: {}", String::from_utf8_lossy(&compile.stderr));

    let run_build_rs = |keys_text: &str, prod: bool| -> std::process::Output {
        let kf = tmp.join("trusted.keys");
        std::fs::write(&kf, keys_text).unwrap();
        let out_dir = tmp.join("out");
        let _ = std::fs::remove_dir_all(&out_dir);
        std::fs::create_dir_all(&out_dir).unwrap();
        let mut cmd = Command::new(&bin);
        cmd.env("CARGO_MANIFEST_DIR", &manifest_dir)
            .env("OUT_DIR", &out_dir)
            .env("SPARK_SIGN_PUBKEYS", &kf);
        if prod {
            cmd.env("SPARK_SIGN_PROD", "1");
        } else {
            cmd.env_remove("SPARK_SIGN_PROD");
        }
        cmd.output().expect("run compiled build.rs")
    };

    let pk1_hex = spark_manifest::hex(&sk1().verifying_key().to_bytes());
    let pk2_hex = spark_manifest::hex(&sk2().verifying_key().to_bytes());

    // 1. SPARK_SIGN_PROD=1 with a test key -> MUST fail
    let r = run_build_rs(&format!("ed25519 {pk1_hex} test rfc8032-1\n"), true);
    assert!(!r.status.success(), "SPARK_SIGN_PROD=1 must refuse a test key");
    assert!(String::from_utf8_lossy(&r.stderr).contains("holds a TEST signing key"));

    // 2. SPARK_SIGN_PROD=1 with prod + test mixed -> MUST fail
    let r = run_build_rs(&format!("ed25519 {pk1_hex} prod rfc8032-1\ned25519 {pk2_hex} test rfc8032-2\n"), true);
    assert!(!r.status.success(), "SPARK_SIGN_PROD=1 must refuse mixed prod+test keys");
    assert!(String::from_utf8_lossy(&r.stderr).contains("holds a TEST signing key"));

    // 3. SPARK_SIGN_PROD=1 with empty keyfile -> MUST fail
    let r = run_build_rs("# empty\n", true);
    assert!(!r.status.success(), "SPARK_SIGN_PROD=1 must refuse empty keys");
    assert!(String::from_utf8_lossy(&r.stderr).contains("holds no signing key"));

    // 4. SPARK_SIGN_PROD=1 with prod-only key -> succeeds and writes test: false
    let r = run_build_rs(&format!("ed25519 {pk1_hex} prod rfc8032-1\nmin-epoch 3\n"), true);
    assert!(r.status.success(), "prod-only key should succeed: {}", String::from_utf8_lossy(&r.stderr));
    let baked = std::fs::read_to_string(tmp.join("out/baked.rs")).unwrap();
    assert!(baked.contains("test: false"));
    assert!(baked.contains("MIN_EPOCH: u32 = 3"));

    // 5. Duplicate key -> refused
    let r = run_build_rs(&format!("ed25519 {pk1_hex} test a\ned25519 {pk1_hex} test b\n"), false);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("duplicate key"));

    // 6. More than 8 trusted keys -> refused
    let mut nine = String::new();
    for i in 1u8..=9 {
        let sk = SigningKey::from_bytes(&[i; 32]);
        nine.push_str(&format!("ed25519 {} prod k{i}\n", spark_manifest::hex(&sk.verifying_key().to_bytes())));
    }
    let r = run_build_rs(&nine, true);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("more than 8 trusted keys"));
}
