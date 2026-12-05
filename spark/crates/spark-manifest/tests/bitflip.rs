// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic exhaustive bitflip, truncation, and trailing-byte tests for the 312-byte
//! `spark-manifest` signed envelope (`docs/ARTIFACT_SIGNING.md`).
//!
//! Uses only RFC 8032 §7.1 public test vectors (never a real key).

use ed25519_dalek::{Signer, SigningKey};
use spark_manifest::{
    key_id, open, seal, Manifest, Refusal, TrustedKey, ENVELOPE_LEN, KEY_ID_LEN, MANIFEST_LEN,
    SIG_LEN, WASMTIME_VERSION,
};

/// RFC 8032 §7.1 TEST 1 secret key (public test vector).
const RFC8032_SEED_1: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// RFC 8032 §7.1 TEST 2 secret key (public test vector).
const RFC8032_SEED_2: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];

fn golden_envelope() -> (Manifest, [u8; ENVELOPE_LEN], TrustedKey) {
    let sk = SigningKey::from_bytes(&RFC8032_SEED_1);
    let pk = sk.verifying_key().to_bytes();
    let m = Manifest::new(
        42,
        "golden-app",
        7,
        true,
        [0x11; 32],
        65_536,
        Some(([0x22; 32], 4_096)),
        "x86_64-unknown-none",
        WASMTIME_VERSION,
        0,
        1,
    )
    .expect("valid golden manifest");
    let raw: [u8; MANIFEST_LEN] = m.encode();
    let sig = sk.sign(&raw).to_bytes();
    let env = seal(key_id(&pk), &sig, &raw);
    assert_eq!(env.len(), 312);
    assert_eq!(KEY_ID_LEN + SIG_LEN + MANIFEST_LEN, ENVELOPE_LEN);
    (m, env, TrustedKey { key: pk, test: true })
}

#[test]
fn golden_envelope_all_2496_single_bitflips_refused() {
    let (expected, env, trust1) = golden_envelope();
    let sk2 = SigningKey::from_bytes(&RFC8032_SEED_2);
    let trust2 = TrustedKey { key: sk2.verifying_key().to_bytes(), test: false };
    let trust = [trust1, trust2];

    // Unmodified golden envelope must open cleanly.
    assert_eq!(open(&env, &trust), Ok(expected));

    let mut checked = 0usize;
    for byte_idx in 0..ENVELOPE_LEN {
        for bit in 0..8u8 {
            let mut mutated = env;
            mutated[byte_idx] ^= 1u8 << bit;
            let res = open(&mutated, &trust);
            let want = if byte_idx < KEY_ID_LEN {
                Refusal::UnknownKey
            } else {
                Refusal::BadSignature
            };
            assert_eq!(
                res,
                Err(want),
                "bitflip at byte {byte_idx} bit {bit} must be refused with {want:?}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 2_496);
}

#[test]
fn golden_envelope_all_truncations_0_to_311_and_extra_bytes_refused() {
    let (expected, env, trust1) = golden_envelope();
    let trust = [trust1];
    assert_eq!(open(&env, &trust), Ok(expected));

    // Empty slice -> Unsigned.
    assert_eq!(open(&[], &trust), Err(Refusal::Unsigned));

    // Every non-empty truncation 1..=311 -> Malformed, no panic.
    for len in 1..ENVELOPE_LEN {
        assert_eq!(
            open(&env[..len], &trust),
            Err(Refusal::Malformed),
            "truncated envelope of length {len} must be refused"
        );
    }

    // Extra trailing bytes (313 with 0x00 / 0x01 / 0xff, 314, 320, 624) -> Malformed, no panic.
    for extra in [0x00u8, 0x01, 0xff] {
        let mut with_one = env.to_vec();
        with_one.push(extra);
        assert_eq!(with_one.len(), 313);
        assert_eq!(
            open(&with_one, &trust),
            Err(Refusal::Malformed),
            "313-byte envelope (extra 0x{extra:02x}) must be refused"
        );
    }
    for extra_len in [2usize, 8, 312] {
        let mut oversized = env.to_vec();
        oversized.extend(std::iter::repeat_n(0u8, extra_len));
        assert_eq!(
            open(&oversized, &trust),
            Err(Refusal::Malformed),
            "{}-byte envelope must be refused",
            oversized.len()
        );
    }
}
