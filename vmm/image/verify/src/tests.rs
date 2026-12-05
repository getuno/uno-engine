// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::vec::Vec;

#[path = "hostile_tests.rs"]
mod hostile_tests;

const T: &[u8] = b"x86_64-uefi-laptop";

// synthetic test keys ([seed; 32]), not real ones
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn trusted(k: &SigningKey, test: bool) -> TrustedKey {
    TrustedKey { key: k.verifying_key().to_bytes(), test }
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// kernel 5000 bytes at 4096, system 9000 at 12288, data 1 byte at 24576.
fn parts() -> Vec<(Kind, Vec<u8>)> {
    std::vec![
        (Kind::Kernel, (0..5000u32).map(|i| (i * 7) as u8).collect()),
        (Kind::System, (0..9000u32).map(|i| (i * 13 + 1) as u8).collect()),
        (Kind::Data, std::vec![0x5a]),
    ]
}

fn layout(parts: &[(Kind, Vec<u8>)]) -> Vec<Component> {
    let mut at = ALIGN;
    parts
        .iter()
        .map(|(kind, b)| {
            let c = Component { kind: *kind, offset: at, len: b.len() as u64, sha256: sha(b) };
            at = (at + b.len() as u64).div_ceil(ALIGN) * ALIGN;
            c
        })
        .collect()
}

/// A file with `header` bytes (possibly malformed) signed by `k`, components from `parts`.
fn file_with(k: &SigningKey, header: &[u8; HEADER_LEN], parts: &[(Kind, Vec<u8>)], comps: &[Component]) -> Vec<u8> {
    let end = comps.iter().map(|c| c.offset + c.len).max().unwrap_or(ALIGN);
    let mut f = std::vec![0u8; end.div_ceil(ALIGN) as usize * ALIGN as usize];
    f[..KEY_ID_LEN].copy_from_slice(&key_id(&k.verifying_key().to_bytes()));
    f[KEY_ID_LEN..ENVELOPE_LEN].copy_from_slice(&k.sign(header).to_bytes());
    f[ENVELOPE_LEN..PREFIX_LEN].copy_from_slice(header);
    for ((_, b), c) in parts.iter().zip(comps) {
        f[c.offset as usize..c.offset as usize + b.len()].copy_from_slice(b);
    }
    f
}

fn good_header(version: u64, epoch: u32) -> (Header, Vec<(Kind, Vec<u8>)>, Vec<Component>) {
    let p = parts();
    let c = layout(&p);
    (Header::new(version, epoch, T, b"3f0491c 2026-11-26", &c).unwrap(), p, c)
}

fn good_file(k: &SigningKey, version: u64, epoch: u32) -> Vec<u8> {
    let (h, p, c) = good_header(version, epoch);
    file_with(k, &h.encode().unwrap(), &p, &c)
}

fn policy<'a>(keys: &'a [TrustedKey]) -> Policy<'a> {
    Policy { keys, min_epoch: 2, target: T, min_version: 10 }
}

#[test]
fn a_good_image_verifies_and_reports_its_key_class() {
    let k = key(1);
    let keys = [trusted(&key(9), false), trusted(&k, true)];
    let f = good_file(&k, 10, 2);
    let v = verify_image(&f, &policy(&keys)).unwrap();
    assert!(v.test_key);
    assert_eq!(v.header.version, 10);
    assert_eq!(v.header.target_str(), "x86_64-uefi-laptop");
    assert_eq!(v.header.build_str(), "3f0491c 2026-11-26");
    assert_eq!(v.header.components().count(), 3);
    assert_eq!(v.header.component(Kind::System).unwrap().offset, 3 * ALIGN);
    assert_eq!(f.len() as u64, 7 * ALIGN);
}

#[test]
fn components_can_be_checked_in_any_chunks() {
    let k = key(1);
    let keys = [trusted(&k, false)];
    let f = good_file(&k, 11, 3);
    let v = open(&f[..PREFIX_LEN], f.len() as u64, &policy(&keys)).unwrap();
    for c in v.header.components() {
        let b = &f[c.offset as usize..(c.offset + c.len) as usize];
        let mut h = ComponentHasher::new(c);
        for chunk in b.chunks(333) {
            h.update(chunk).unwrap();
        }
        h.finish().unwrap();
    }
}

#[test]
fn any_changed_header_byte_breaks_the_signature() {
    let k = key(1);
    let keys = [trusted(&k, false)];
    let f = good_file(&k, 10, 2);
    for i in ENVELOPE_LEN..PREFIX_LEN {
        for bit in [0x01u8, 0x80] {
            let mut g = f.clone();
            g[i] ^= bit;
            assert_eq!(verify_image(&g, &policy(&keys)), Err(Error::BadSignature), "byte {i}");
        }
    }
    for i in KEY_ID_LEN..ENVELOPE_LEN {
        let mut g = f.clone();
        g[i] ^= 1;
        assert_eq!(verify_image(&g, &policy(&keys)), Err(Error::BadSignature), "signature byte {i}");
    }
}

#[test]
fn a_non_canonical_signature_is_refused() {
    // S + L (group order) verifies under a lax verifier; verify_strict must refuse it.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x10,
    ];
    let k = key(1);
    let keys = [trusted(&k, false)];
    let mut f = good_file(&k, 10, 2);
    let s = &mut f[KEY_ID_LEN + 32..ENVELOPE_LEN];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = s[i] as u16 + L[i] as u16 + carry;
        s[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(verify_image(&f, &policy(&keys)), Err(Error::BadSignature));
}

#[test]
fn an_unknown_key_and_an_empty_key_set_refuse() {
    let f = good_file(&key(1), 10, 2);
    assert_eq!(verify_image(&f, &policy(&[trusted(&key(2), false)])), Err(Error::UnknownKey));
    assert_eq!(verify_image(&f, &policy(&[])), Err(Error::UnknownKey));
    let mut g = f.clone();
    g[0] ^= 1;
    assert_eq!(verify_image(&g, &policy(&[trusted(&key(1), false)])), Err(Error::UnknownKey));
}

#[test]
fn component_bytes_and_file_length_are_checked() {
    let k = key(1);
    let keys = [trusted(&k, false)];
    let f = good_file(&k, 10, 2);
    let v = verify_image(&f, &policy(&keys)).unwrap();
    for c in v.header.components() {
        for at in [c.offset, c.offset + c.len - 1] {
            let mut g = f.clone();
            g[at as usize] ^= 1;
            assert_eq!(verify_image(&g, &policy(&keys)), Err(Error::HashMismatch), "{:?} at {at}", c.kind);
        }
    }
    // padding is not signed and not read
    let mut g = f.clone();
    g[(4096 + 5000) as usize] = 0xff;
    assert!(verify_image(&g, &policy(&keys)).is_ok());
    assert_eq!(verify_image(&f[..f.len() - 1], &policy(&keys)), Err(Error::FileLength));
    let mut longer = f.clone();
    longer.extend(std::iter::repeat(0).take(4096));
    assert_eq!(verify_image(&longer, &policy(&keys)), Err(Error::FileLength));
    assert_eq!(verify_image(&f[..PREFIX_LEN - 1], &policy(&keys)), Err(Error::Short));
}

#[test]
fn target_epoch_and_version_policy() {
    let k = key(1);
    let keys = [trusted(&k, false)];
    let f = good_file(&k, 10, 2);
    let mut p = policy(&keys);
    p.target = b"x86_64-uefi-laptop2";
    assert_eq!(verify_image(&f, &p), Err(Error::WrongTarget));
    p.target = b"x86_64-uefi-lapto";
    assert_eq!(verify_image(&f, &p), Err(Error::WrongTarget));
    p = policy(&keys);
    p.min_epoch = 3;
    assert_eq!(verify_image(&f, &p), Err(Error::EpochRevoked));
    p = policy(&keys);
    p.min_version = 11;
    assert_eq!(verify_image(&f, &p), Err(Error::Rollback));
    p.min_version = 10; // the same version is a reinstall
    assert!(verify_image(&f, &p).is_ok());
}

#[test]
fn streaming_refuses_too_many_and_too_few_bytes() {
    let c = Component { kind: Kind::Kernel, offset: ALIGN, len: 4, sha256: sha(b"abcd") };
    let mut h = ComponentHasher::new(&c);
    h.update(b"abc").unwrap();
    assert_eq!(h.update(b"de"), Err(Error::LengthMismatch));
    let mut h = ComponentHasher::new(&c);
    h.update(b"abc").unwrap();
    assert_eq!(h.finish(), Err(Error::LengthMismatch));
    let mut h = ComponentHasher::new(&c);
    h.update(b"abce").unwrap();
    assert_eq!(h.finish(), Err(Error::HashMismatch));
}

/// Signed but malformed headers: the signature does not make a bad header acceptable.
#[test]
fn signed_malformed_headers_are_refused() {
    let k = key(1);
    let keys = [trusted(&k, false)];
    let (h, p, c) = good_header(10, 2);
    let base = h.encode().unwrap();
    let check = |mutate: &dyn Fn(&mut [u8; HEADER_LEN]), want: Error, what: &str| {
        let mut b = base;
        mutate(&mut b);
        let f = file_with(&k, &b, &p, &c);
        assert_eq!(verify_image(&f, &policy(&keys)), Err(want), "{what}");
    };
    let reserved: Vec<usize> = [15usize]
        .into_iter()
        .chain(28..32)
        .chain(TAIL_AT..HEADER_LEN)
        .chain((0..3).flat_map(|i| (COMP_AT + i * COMP_LEN + 2)..(COMP_AT + i * COMP_LEN + 8)))
        .chain((COMP_AT + 3 * COMP_LEN)..TAIL_AT)
        .collect();
    for i in reserved {
        check(&|b| b[i] = 1, Error::Reserved, "reserved byte");
    }
    check(&|b| b[0] ^= 1, Error::BadMagic, "magic");
    check(&|b| b[12] = 2, Error::BadFormat, "format 2");
    check(&|b| b[14] = 0, Error::BadCount, "count 0");
    check(&|b| b[14] = 5, Error::BadCount, "count 5");
    check(&|b| b[14] = 2, Error::Reserved, "count 2 with 3 entries");
    check(&|b| b[COMP_AT] = 5, Error::BadKind, "kind 5");
    check(&|b| b[COMP_AT] = 4, Error::MissingKernel, "the kernel's entry says kernel-x2apic: no first kernel");
    check(&|b| b[COMP_AT] = 0, Error::BadKind, "kind 0");
    check(&|b| b[COMP_AT + 2 * COMP_LEN] = 1, Error::DuplicateKind, "two kernels");
    check(&|b| b[COMP_AT] = 3, Error::DuplicateKind, "data twice");
    let off = |i: usize| COMP_AT + i * COMP_LEN + 8;
    let len = |i: usize| COMP_AT + i * COMP_LEN + 16;
    check(&|b| b[off(0)..off(0) + 8].copy_from_slice(&0u64.to_le_bytes()), Error::BadLayout, "kernel over the header");
    check(&|b| b[off(1)..off(1) + 8].copy_from_slice(&(3 * ALIGN + 8).to_le_bytes()), Error::BadLayout, "unaligned");
    check(&|b| b[off(1)..off(1) + 8].copy_from_slice(&ALIGN.to_le_bytes()), Error::BadLayout, "overlap");
    check(&|b| b[len(0)..len(0) + 8].copy_from_slice(&0u64.to_le_bytes()), Error::BadLayout, "zero length");
    check(&|b| b[len(0)..len(0) + 8].copy_from_slice(&(2 * ALIGN + 1).to_le_bytes()), Error::BadLayout, "kernel runs into system");
    check(&|b| b[len(2)..len(2) + 8].copy_from_slice(&u64::MAX.to_le_bytes()), Error::BadLayout, "overflow");
    check(&|b| b[off(2)..off(2) + 8].copy_from_slice(&(u64::MAX - ALIGN + 1).to_le_bytes()), Error::BadLayout, "end at the top");
    check(&|b| b[32] = b'X', Error::BadName, "upper-case target");
    check(&|b| b[32..64].fill(0), Error::BadName, "empty target");
    check(&|b| b[32..64].fill(b'a'), Error::BadName, "target without NUL");
    check(&|b| b[63] = b'a', Error::BadName, "byte after the target's NUL");
    check(&|b| b[64] = 0x7f, Error::BadName, "build not printable");
    check(&|b| b[95] = b'a', Error::BadName, "byte after the build's NUL");
    // the last data component grows by 4 KiB: signed, well formed, but the file is too short
    check(&|b| b[len(2)..len(2) + 8].copy_from_slice(&(ALIGN + 1).to_le_bytes()), Error::FileLength, "file shorter than the layout");
}

#[test]
fn kernel_and_system_are_required() {
    let p = parts();
    let c = layout(&p);
    assert_eq!(Header::new(1, 0, T, b"", &c[1..]), Err(Error::MissingKernel));
    assert_eq!(Header::new(1, 0, T, b"", &c[..1]), Err(Error::MissingSystem));
    assert_eq!(Header::new(1, 0, T, b"", &[]), Err(Error::BadCount));
    let five = [c[0], c[1], c[2], c[2], c[2]];
    assert_eq!(Header::new(1, 0, T, b"", &five), Err(Error::BadCount));
    assert_eq!(Header::new(1, 0, &[b'a'; 32], b"", &c), Err(Error::BadName));
    assert!(Header::new(1, 0, T, b"", &c[..2]).is_ok());
}

#[test]
fn encode_decode_round_trip() {
    let (h, _, _) = good_header(u64::MAX, u32::MAX);
    let b = h.encode().unwrap();
    assert_eq!(Header::decode(&b), Ok(h));
    assert_eq!(b.len(), 384);
    assert_eq!(&b[..12], b"UNOVMMIMAGE\0");
}

#[test]
fn the_default_build_trusts_no_key() {
    // build.rs without UNO_IMAGE_PUBKEYS and without build/image-sign/trusted.keys bakes nothing
    if BAKED_KEYS.is_empty() {
        let f = good_file(&key(1), 10, 2);
        assert_eq!(verify_image(&f, &Policy::baked(T, 0)), Err(Error::UnknownKey));
        assert!(!trusts_test_key(BAKED_KEYS));
    }
}

#[test]
fn a_second_kernel_for_x2apic_verifies_and_a_duplicate_is_refused() {
    let k = key(1);
    let keys = [trusted(&k, false)];
    let mut p = parts();
    p.push((Kind::KernelX2apic, (0..4000u32).map(|i| (i * 3 + 5) as u8).collect()));
    let c = layout(&p);
    let h = Header::new(12, 2, T, b"x2apic", &c).unwrap();
    let f = file_with(&k, &h.encode().unwrap(), &p, &c);
    let v = verify_image(&f, &policy(&keys)).unwrap();
    assert_eq!(v.header.components().count(), 4);
    let x = v.header.component(Kind::KernelX2apic).unwrap();
    assert_eq!(&f[x.offset as usize..(x.offset + x.len) as usize], &p[3].1[..]);
    assert_eq!(Kind::from_u16(4), Some(Kind::KernelX2apic));
    assert_eq!(Kind::KernelX2apic.name(), "kernel-x2apic");
    assert_eq!(Kind::from_u16(5), None);
    // a fifth component does not fit, two x2APIC kernels are refused
    let mut d = parts();
    d[2] = (Kind::KernelX2apic, std::vec![1]);
    d.push((Kind::KernelX2apic, std::vec![2]));
    assert_eq!(Header::new(12, 2, T, b"x2apic", &layout(&d)).err(), Some(Error::DuplicateKind));
    // without the first kernel the image is still refused: x2APIC is the extra one
    let only = std::vec![(Kind::KernelX2apic, std::vec![1u8; 10]), (Kind::System, std::vec![2u8; 10])];
    assert_eq!(Header::new(12, 2, T, b"x2apic", &layout(&only)).err(), Some(Error::MissingKernel));
}
