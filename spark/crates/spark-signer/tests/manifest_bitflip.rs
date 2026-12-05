// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic exhaustive bitflip, truncation, and trailing-byte tests across
//! `spark-signer` -> `spark-manifest::open` (`docs/ARTIFACT_SIGNING.md`).
//!
//! Uses only RFC 8032 §7.1 TEST 1 public test vector seed (never a real key).

use spark_manifest::{open, Manifest, Refusal, TrustedKey, ENVELOPE_LEN, KEY_ID_LEN, WASMTIME_VERSION};
use spark_signer::TestSigner;

/// RFC 8032 §7.1 TEST 1 secret key (public test vector).
const RFC8032_SEED_1: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

#[test]
fn signer_golden_envelope_2496_bitflips_truncations_and_extra_byte() {
    let signer = TestSigner::from_seed(&RFC8032_SEED_1);
    let trust = [TrustedKey { key: signer.public(), test: true }];

    let manifest = Manifest::new(
        1001,
        "bitflip-demo",
        1,
        false,
        [0xaa; 32],
        16_384,
        None,
        "x86_64-unknown-none",
        WASMTIME_VERSION,
        0,
        0,
    )
    .expect("valid manifest");

    let env = signer.sign(&manifest);
    assert_eq!(env.len(), ENVELOPE_LEN);
    assert_eq!(ENVELOPE_LEN, 312);
    // Signing is deterministic (RFC 8032 Ed25519): signing again yields identical bytes.
    assert_eq!(env, signer.sign(&manifest));
    assert_eq!(open(&env, &trust), Ok(manifest));

    // All 312 * 8 = 2,496 single-bit flips must fail cleanly without panic.
    let mut flips = 0usize;
    for byte_idx in 0..ENVELOPE_LEN {
        for bit in 0..8u8 {
            let mut bad = env;
            bad[byte_idx] ^= 1u8 << bit;
            let expected_err = if byte_idx < KEY_ID_LEN {
                Refusal::UnknownKey
            } else {
                Refusal::BadSignature
            };
            assert_eq!(
                open(&bad, &trust),
                Err(expected_err),
                "signer envelope bitflip byte={byte_idx} bit={bit}"
            );
            flips += 1;
        }
    }
    assert_eq!(flips, 2_496);

    // Every truncation 0..=311 must fail cleanly.
    assert_eq!(open(&env[..0], &trust), Err(Refusal::Unsigned));
    for cut in 1..ENVELOPE_LEN {
        assert_eq!(open(&env[..cut], &trust), Err(Refusal::Malformed), "cut {cut}");
    }

    // Extra byte (313 bytes) must fail cleanly.
    let mut extra = env.to_vec();
    extra.push(0x00);
    assert_eq!(open(&extra, &trust), Err(Refusal::Malformed));
    *extra.last_mut().unwrap() = 0xff;
    assert_eq!(open(&extra, &trust), Err(Refusal::Malformed));
}
