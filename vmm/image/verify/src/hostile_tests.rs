// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Property-style hostile-image tests for `uno-image-verify` (fixed-seed PRNG, zero extra deps).
use super::*;

/// Deterministic SplitMix64 PRNG so every hostile property test is 100% reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn range(&mut self, lo: u64, hi_excl: u64) -> u64 {
        debug_assert!(lo < hi_excl);
        lo + self.next_u64() % (hi_excl - lo)
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.next_u64() as u8);
        }
        out
    }
}

/// Build a compact valid signed image with deterministic random payloads of sizes `sizes`.
fn make_signed_image(
    rng: &mut Rng,
    k: &SigningKey,
    version: u64,
    epoch: u32,
    kinds_and_sizes: &[(Kind, usize)],
) -> (Vec<u8>, Header) {
    let parts: Vec<(Kind, Vec<u8>)> = kinds_and_sizes.iter().map(|&(kind, sz)| (kind, rng.bytes(sz))).collect();
    let comps = layout(&parts);
    let h = Header::new(version, epoch, T, b"hostile-seed-1", &comps).unwrap();
    let f = file_with(k, &h.encode().unwrap(), &parts, &comps);
    (f, h)
}

/// Single-bit flips across EVERY byte of key_id, signature, header (including component table),
/// and every component body byte (covering all 8 bit positions) must be rejected.
#[test]
fn hostile_every_single_bit_flip_is_rejected() {
    let mut rng = Rng::new(0x51a7_0001);
    let k = key(42);
    let keys = [trusted(&k, false)];
    let pol = policy(&keys);

    let (img, hdr) = make_signed_image(
        &mut rng,
        &k,
        10,
        2,
        &[(Kind::Kernel, 37), (Kind::System, 41), (Kind::Data, 19), (Kind::KernelX2apic, 23)],
    );
    assert!(verify_image(&img, &pol).is_ok());

    // 1. Key ID bytes: every byte & every bit -> UnknownKey (fails before Ed25519, instant)
    for byte in 0..KEY_ID_LEN {
        for bit in 0..8u8 {
            let mut m = img.clone();
            m[byte] ^= 1 << bit;
            assert_eq!(verify_image(&m, &pol), Err(Error::UnknownKey), "key_id byte={byte} bit={bit}");
        }
    }

    // 2. Signature bytes: every byte (all 8 bit positions cycled across bytes + all 8 bits on first/last)
    for byte in KEY_ID_LEN..ENVELOPE_LEN {
        let bit = ((byte + rng.next_u64() as usize) % 8) as u8;
        let mut m = img.clone();
        m[byte] ^= 1 << bit;
        assert_eq!(verify_image(&m, &pol), Err(Error::BadSignature), "sig byte={byte} bit={bit}");
    }
    for byte in [KEY_ID_LEN, ENVELOPE_LEN - 1] {
        for bit in 0..8u8 {
            let mut m = img.clone();
            m[byte] ^= 1 << bit;
            assert_eq!(verify_image(&m, &pol), Err(Error::BadSignature), "sig boundary byte={byte} bit={bit}");
        }
    }

    // 3. Header + component table bytes (72..456): every byte with PRNG bit (covering all 8 bit positions)
    for byte in ENVELOPE_LEN..PREFIX_LEN {
        let bit = (rng.next_u64() % 8) as u8;
        let mut m = img.clone();
        m[byte] ^= 1 << bit;
        assert_eq!(verify_image(&m, &pol), Err(Error::BadSignature), "header byte={byte} bit={bit}");
    }

    // 4. Every byte of every component body -> HashMismatch
    for c in hdr.components() {
        let start = c.offset as usize;
        let end = (c.offset + c.len) as usize;
        for byte in start..end {
            let bit = (rng.next_u64() % 8) as u8;
            let mut m = img.clone();
            m[byte] ^= 1 << bit;
            assert_eq!(verify_image(&m, &pol), Err(Error::HashMismatch), "{:?} byte={byte} bit={bit}", c.kind);
        }
    }
}

/// Randomized single-bit flips across multi-page components verify larger offsets too.
#[test]
fn hostile_random_bit_flips_on_multipage_image() {
    let mut rng = Rng::new(0x51a7_0002);
    let k = key(7);
    let keys = [trusted(&k, false)];
    let pol = policy(&keys);
    let (img, hdr) = make_signed_image(
        &mut rng,
        &k,
        25,
        5,
        &[(Kind::Kernel, 5000), (Kind::System, 9000), (Kind::Data, 4097)],
    );
    assert!(verify_image(&img, &pol).is_ok());

    for c in hdr.components() {
        for _ in 0..64 {
            let byte = rng.range(c.offset, c.offset + c.len) as usize;
            let bit = rng.range(0, 8) as u8;
            let mut m = img.clone();
            m[byte] ^= 1 << bit;
            assert_eq!(verify_image(&m, &pol), Err(Error::HashMismatch));
        }
    }
}

/// Truncating a valid signed image at every prefix length 0..PREFIX_LEN, every page/component
/// boundary, and 128 PRNG lengths in PREFIX_LEN..img.len() must fail without panicking.
#[test]
fn hostile_truncation_at_every_length_never_panics() {
    let mut rng = Rng::new(0x51a7_0003);
    let k = key(3);
    let keys = [trusted(&k, false)];
    let pol = policy(&keys);

    let (img, hdr) = make_signed_image(
        &mut rng,
        &k,
        10,
        2,
        &[(Kind::Kernel, 128), (Kind::System, 256), (Kind::Data, 17)],
    );
    assert!(verify_image(&img, &pol).is_ok());

    // Exhaustive over all sub-prefix lengths 0..PREFIX_LEN (every length -> Error::Short).
    for len in 0..PREFIX_LEN {
        assert_eq!(verify_image(&img[..len], &pol), Err(Error::Short), "truncation at len={len}");
    }

    // Boundary lengths + 128 deterministic PRNG lengths in PREFIX_LEN..img.len() -> Error::FileLength.
    let mut post_lens = std::vec![PREFIX_LEN, PREFIX_LEN + 1, ALIGN as usize - 1, ALIGN as usize, img.len() - 2, img.len() - 1];
    for c in hdr.components() {
        let off = c.offset as usize;
        let end = (c.offset + c.len) as usize;
        post_lens.extend([off - 1, off, off + 1, end - 1, end]);
    }
    for _ in 0..128 {
        post_lens.push(rng.range(PREFIX_LEN as u64, img.len() as u64) as usize);
    }
    for len in post_lens {
        if len < img.len() {
            assert_eq!(verify_image(&img[..len], &pol), Err(Error::FileLength), "truncation at len={len}");
        }
    }

    // Also test open() with mismatched file_len values (including 0, near-boundary, and u64::MAX).
    for bad_len in [0u64, 1, PREFIX_LEN as u64, img.len() as u64 - 1, img.len() as u64 + 1, img.len() as u64 + ALIGN, u64::MAX] {
        assert_eq!(open(&img[..PREFIX_LEN], bad_len, &pol), Err(Error::FileLength), "bad_len={bad_len}");
    }
}

/// Property test: overlapping, out-of-order, unaligned, sub-ALIGN, overflowing, and out-of-file
/// component layouts are always refused even when validly signed by a trusted key.
#[test]
fn hostile_overlapping_and_out_of_bounds_components_are_refused() {
    let mut rng = Rng::new(0x51a7_0004);
    let k = key(11);
    let keys = [trusted(&k, false)];
    let pol = policy(&keys);

    let (base_img, base_hdr) = make_signed_image(
        &mut rng,
        &k,
        10,
        2,
        &[(Kind::Kernel, 100), (Kind::System, 200), (Kind::Data, 50)],
    );
    let base_raw = base_hdr.encode().unwrap();
    let off_pos = |i: usize| COMP_AT + i * COMP_LEN + 8;
    let len_pos = |i: usize| COMP_AT + i * COMP_LEN + 16;

    let sign_header_into_file = |hdr_bytes: &[u8; HEADER_LEN], file_size: usize| -> Vec<u8> {
        let mut f = std::vec![0u8; file_size.max(PREFIX_LEN)];
        f[..KEY_ID_LEN].copy_from_slice(&key_id(&k.verifying_key().to_bytes()));
        f[KEY_ID_LEN..ENVELOPE_LEN].copy_from_slice(&k.sign(hdr_bytes).to_bytes());
        f[ENVELOPE_LEN..PREFIX_LEN].copy_from_slice(hdr_bytes);
        f
    };

    for case in 0..150u64 {
        let mut b = base_raw;
        match case % 6 {
            0 => {
                // Overlapping: component 1 starts inside or equal to component 0's page range
                let c0_pages = rng.range(1, 5);
                let c0_len = (c0_pages - 1) * ALIGN + rng.range(1, ALIGN);
                let bad_off1 = rng.range(1, 1 + c0_pages) * ALIGN; // < (1 + c0_pages) * ALIGN
                b[off_pos(0)..off_pos(0) + 8].copy_from_slice(&ALIGN.to_le_bytes());
                b[len_pos(0)..len_pos(0) + 8].copy_from_slice(&c0_len.to_le_bytes());
                b[off_pos(1)..off_pos(1) + 8].copy_from_slice(&bad_off1.to_le_bytes());
                let f = sign_header_into_file(&b, base_img.len());
                assert_eq!(verify_image(&f, &pol), Err(Error::BadLayout), "overlap case={case}");
            }
            1 => {
                // Out-of-order: component 2 offset < component 1 offset
                b[off_pos(0)..off_pos(0) + 8].copy_from_slice(&(ALIGN).to_le_bytes());
                b[off_pos(1)..off_pos(1) + 8].copy_from_slice(&(3 * ALIGN).to_le_bytes());
                b[off_pos(2)..off_pos(2) + 8].copy_from_slice(&(2 * ALIGN).to_le_bytes());
                let f = sign_header_into_file(&b, 5 * ALIGN as usize);
                assert_eq!(verify_image(&f, &pol), Err(Error::BadLayout), "out-of-order case={case}");
            }
            2 => {
                // Unaligned offset (non-zero remainder mod ALIGN)
                let rem = rng.range(1, ALIGN);
                let idx = (case as usize) % 3;
                let base_off = (idx as u64 + 1) * ALIGN + rem;
                b[off_pos(idx)..off_pos(idx) + 8].copy_from_slice(&base_off.to_le_bytes());
                let f = sign_header_into_file(&b, base_img.len());
                assert_eq!(verify_image(&f, &pol), Err(Error::BadLayout), "unaligned case={case}");
            }
            3 => {
                // Component starts inside the header page (< ALIGN)
                let bad_off = rng.range(0, ALIGN);
                b[off_pos(0)..off_pos(0) + 8].copy_from_slice(&bad_off.to_le_bytes());
                let f = sign_header_into_file(&b, base_img.len());
                assert_eq!(verify_image(&f, &pol), Err(Error::BadLayout), "under-ALIGN case={case}");
            }
            4 => {
                // Arithmetic overflow on offset + len or end + (ALIGN - 1)
                let idx = (case as usize) % 3;
                let hi = u64::MAX - rng.range(0, ALIGN - 1);
                b[len_pos(idx)..len_pos(idx) + 8].copy_from_slice(&hi.to_le_bytes());
                let f = sign_header_into_file(&b, base_img.len());
                assert_eq!(verify_image(&f, &pol), Err(Error::BadLayout), "overflow case={case}");
            }
            _ => {
                // Out-of-file bounds: well-formed layout whose last component extends past the file
                let extra_pages = rng.range(1, 16);
                let big_off = (3 + extra_pages) * ALIGN;
                b[off_pos(2)..off_pos(2) + 8].copy_from_slice(&big_off.to_le_bytes());
                let f = sign_header_into_file(&b, base_img.len());
                assert_eq!(verify_image(&f, &pol), Err(Error::FileLength), "oob-file case={case}");
            }
        }
    }
}

/// Property test: epoch revocation and version anti-rollback across randomized + boundary values,
/// including precedence (epoch checked before version).
#[test]
fn hostile_version_and_epoch_rollback_property() {
    let mut rng = Rng::new(0x51a7_0005);
    let k = key(19);
    let keys = [trusted(&k, false)];

    let boundary_cases = [
        (0u64, 1u64, 0u32, 0u32),
        (0, 1, 0, 1),
        (u64::MAX - 1, u64::MAX, u32::MAX, u32::MAX),
        (u64::MAX, u64::MAX, u32::MAX - 1, u32::MAX),
        (u64::MAX, u64::MAX, u32::MAX, u32::MAX),
        (10, 10, 2, 2),
    ];

    let mut cases: Vec<(u64, u64, u32, u32)> = boundary_cases.to_vec();
    for _ in 0..120 {
        let min_v = rng.next_u64();
        let v = match rng.range(0, 4) {
            0 => min_v.saturating_sub(1),
            1 => min_v,
            2 => min_v.saturating_add(1),
            _ => rng.next_u64(),
        };
        let min_e = rng.next_u64() as u32;
        let e = match rng.range(0, 4) {
            0 => min_e.saturating_sub(1),
            1 => min_e,
            2 => min_e.saturating_add(1),
            _ => rng.next_u64() as u32,
        };
        cases.push((v, min_v, e, min_e));
    }

    for (version, min_version, epoch, min_epoch) in cases {
        let (img, _) = make_signed_image(
            &mut rng,
            &k,
            version,
            epoch,
            &[(Kind::Kernel, 32), (Kind::System, 32)],
        );
        let pol = Policy { keys: &keys, min_epoch, target: T, min_version };
        let res = verify_image(&img, &pol);
        if epoch < min_epoch {
            assert_eq!(res, Err(Error::EpochRevoked), "v={version}/{min_version} e={epoch}/{min_epoch}");
        } else if version < min_version {
            assert_eq!(res, Err(Error::Rollback), "v={version}/{min_version} e={epoch}/{min_epoch}");
        } else {
            assert!(res.is_ok(), "expected ok for v={version}/{min_version} e={epoch}/{min_epoch}: {res:?}");
        }
    }
}

/// Property test: images signed by test keys are refused by Policy::baked (when not baked) and by
/// any production policy lacking the test key; when explicitly trusted, `test_key` is reported true.
#[test]
fn hostile_test_key_rejected_by_baked_and_prod_policies() {
    let mut rng = Rng::new(0x51a7_0006);
    let prod_keys = [trusted(&key(100), false), trusted(&key(101), false)];
    assert!(!trusts_test_key(&prod_keys));

    for seed in 1u8..=24 {
        let test_k = key(seed);
        let (img, _) = make_signed_image(
            &mut rng,
            &test_k,
            10,
            2,
            &[(Kind::Kernel, 32), (Kind::System, 32)],
        );

        // Policy::baked without this test key must refuse.
        if !BAKED_KEYS.iter().any(|bk| bk.key == test_k.verifying_key().to_bytes()) {
            assert_eq!(
                verify_image(&img, &Policy::baked(T, 0)),
                Err(Error::UnknownKey),
                "Policy::baked must reject unbaked test key seed={seed}"
            );
        }

        // Production policy with only non-test keys must refuse.
        let prod_pol = Policy { keys: &prod_keys, min_epoch: 0, target: T, min_version: 0 };
        assert_eq!(verify_image(&img, &prod_pol), Err(Error::UnknownKey));

        // Even if the test key is mixed into a policy alongside prod keys, `Verified::test_key`
        // and `trusts_test_key` must accurately flag it as a test key.
        let mixed = [prod_keys[0], trusted(&test_k, true), prod_keys[1]];
        assert!(trusts_test_key(&mixed));
        let mixed_pol = Policy { keys: &mixed, min_epoch: 0, target: T, min_version: 0 };
        let v = verify_image(&img, &mixed_pol).unwrap();
        assert!(v.test_key);
    }
}
