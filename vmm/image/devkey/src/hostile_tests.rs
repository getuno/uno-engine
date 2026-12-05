// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Hostile-input and secret non-leakage tests for `uno-devkey` (G6).
use super::*;
use sha2::{Digest, Sha256};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Hostile key blocks: every truncation length 0..BLOCK_LEN, every single-byte corruption
/// after the marker, every single-bit flip of the marker (foreign markers), repeated markers,
/// and malformed carried-image headers near EOF -> refused without panic and buffer untouched.
#[test]
fn hostile_truncated_corrupted_foreign_and_repeated_blocks() {
    let key: Key = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0x23));

    // 1. Every truncation length 0..BLOCK_LEN of a valid blank block
    let mut full = MARKER.to_vec();
    full.resize(BLOCK_LEN, 0);
    for cut in 0..BLOCK_LEN {
        let mut slice = full[..cut].to_vec();
        let before = slice.clone();
        let expected = if cut < MARKER.len() { Block::Absent } else { Block::NotBlank(0) };
        assert_eq!(find(&slice), expected, "cut={cut}");
        assert_eq!(write_key(&mut slice, &key), expected, "write_key cut={cut}");
        assert_eq!(slice, before, "buffer mutated on cut={cut}");
    }

    // 2. Every single non-zero byte anywhere in bytes 16..64 (key area and reserved tail)
    for pos in MARKER.len()..BLOCK_LEN {
        let mut buf = vec![0x33; 13];
        buf.extend_from_slice(&full);
        buf.extend_from_slice(&[0x44; 19]);
        buf[13 + pos] = 0x01;
        let before = buf.clone();
        assert_eq!(find(&buf), Block::NotBlank(13), "pos={pos}");
        assert_eq!(write_key(&mut buf, &key), Block::NotBlank(13), "pos={pos}");
        assert_eq!(buf, before, "buffer mutated on dirty pos={pos}");
    }

    // 3. Foreign markers: every single-bit flip of MARKER + lookalike markers
    for byte_idx in 0..MARKER.len() {
        for bit in 0..8u8 {
            let mut m = MARKER;
            m[byte_idx] ^= 1 << bit;
            let mut buf = m.to_vec();
            buf.resize(BLOCK_LEN, 0);
            let before = buf.clone();
            assert_eq!(find(&buf), Block::Absent, "flipped byte {byte_idx} bit {bit}");
            assert_eq!(write_key(&mut buf, &key), Block::Absent);
            assert_eq!(buf, before);
        }
    }
    for foreign in [
        *b"UNO-DEVICE-KEY/2",
        *b"UNO-DEVICE-KEY/0",
        *b"UNO-DEVICE-KEY/\0",
        *b"uno-device-key/1",
        screen::MARKER,
    ] {
        let mut buf = foreign.to_vec();
        buf.resize(BLOCK_LEN, 0);
        assert_eq!(find(&buf), Block::Absent);
    }

    // Prefix overlap right before real marker: `UNO-DEVICE-KEY/` immediately followed by real block
    let mut overlap = b"UNO-DEVICE-KEY/".to_vec();
    overlap.extend_from_slice(&full);
    assert_eq!(find(&overlap), Block::One(15));

    // 4. Repeated markers: 2..=6 copies (back-to-back, 1-byte gap, blank + dirty mix)
    for copies in 2..=6usize {
        let mut buf = Vec::new();
        for c in 0..copies {
            buf.extend_from_slice(&full);
            if c % 2 == 1 {
                // corrupt tail of alternate copies — still counts as Many
                let last = buf.len() - 1;
                buf[last] = 0xff;
            }
            buf.push(0x99);
        }
        let before = buf.clone();
        assert_eq!(find(&buf), Block::Many(copies), "copies={copies}");
        assert_eq!(write_key(&mut buf, &key), Block::Many(copies));
        assert_eq!(buf, before);
    }

    // 5. Truncated / corrupted carried-image magic near EOF must not panic
    for extra in [0usize, 1, 12, 72, 100, uno_image::HEADER_LEN - 1, uno_image::HEADER_LEN] {
        let mut buf = vec![0xaa; extra];
        buf.extend_from_slice(&uno_image::MAGIC);
        buf.extend_from_slice(&[0xff; 20]);
        assert_eq!(find(&buf), Block::Absent);
    }

    // 6. Hostile screen blocks: every truncation 0..screen::BLOCK_LEN and dirty tail 17..32
    let mut sblock = screen::MARKER.to_vec();
    sblock.resize(screen::BLOCK_LEN, 0);
    for cut in 0..screen::BLOCK_LEN {
        let mut slice = sblock[..cut].to_vec();
        let before = slice.clone();
        let expected = if cut < screen::MARKER.len() { Block::Absent } else { Block::NotBlank(0) };
        assert_eq!(screen::find(&slice), expected, "screen cut={cut}");
        assert_eq!(screen::write_format(&mut slice, screen::Format::Rgb), expected);
        assert_eq!(slice, before);
    }
    for pos in (screen::FORMAT_AT + 1)..screen::BLOCK_LEN {
        let mut buf = sblock.clone();
        buf[pos] = 0x80;
        let before = buf.clone();
        assert_eq!(screen::write_format(&mut buf, screen::Format::Bgr), Block::NotBlank(0));
        assert_eq!(buf, before);
    }

    // 7. Hostile check_file lengths including u64::MAX
    assert_eq!(check_file(u64::MAX, &key), Err(FileBad::Length(u64::MAX)));
    assert_eq!(check_file(32, &[]), Err(FileBad::Length(0)));
    assert_eq!(check_file(32, &[0u8; 32]), Err(FileBad::Zeros));
}

/// Security invariant: the device key (neither raw bytes, hex chunks, nor its SHA-256 hash)
/// NEVER appears in any `Debug`/`Display`/error string produced by `uno-devkey`.
#[test]
fn secret_key_never_leaks_in_debug_or_error_outputs() {
    // High-entropy distinctive secret key (no trivial bytes like 0x00/0x01/0x20)
    let secret: Key = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
        0x73, 0x91, 0xa4, 0xc8, 0x5f, 0x2b, 0xe6, 0x19,
        0x84, 0xd2, 0x3a, 0x6c, 0xf1, 0x47, 0x9e, 0x0b,
        0x52, 0xb8, 0x6d, 0xc3, 0x1f, 0xa9, 0x4e, 0x77,
    ];
    let secret_hex = hex_lower(&secret);
    let secret_hash: [u8; 32] = Sha256::digest(secret).into();
    let hash_hex = hex_lower(&secret_hash);

    // Collect every forbidden token (full hex, 4-byte chunks, full & 8-byte hash prefix, case-insensitive)
    let mut forbidden: Vec<String> = vec![
        secret_hex.clone(),
        hash_hex.clone(),
        hash_hex[..16].into(),
        hash_hex[..8].into(),
    ];
    for chunk in secret.chunks_exact(4) {
        forbidden.push(hex_lower(chunk));
        // Also decimal tuple fragment like "222, 173, 190, 239"
        forbidden.push(format!("{}, {}, {}, {}", chunk[0], chunk[1], chunk[2], chunk[3]));
    }

    let assert_no_leak = |label: &str, text: &str| {
        let lower = text.to_ascii_lowercase();
        for pat in &forbidden {
            assert!(
                !lower.contains(&pat.to_ascii_lowercase()),
                "secret leaked in {label}: pattern {pat:?} found in {text:?}"
            );
        }
    };

    // 1. write_key / find return values on every Block variant
    let mut valid_sys = MARKER.to_vec();
    valid_sys.resize(BLOCK_LEN, 0);
    let b_one = write_key(&mut valid_sys, &secret);
    assert_no_leak("Block::One", &format!("{b_one:?}"));

    // Second write_key on buffer that now holds `secret` -> Block::NotBlank
    let b_not_blank = write_key(&mut valid_sys, &secret);
    assert_no_leak("Block::NotBlank", &format!("{b_not_blank:?}"));

    // Absent, Many, OnlyCarried
    let mut empty = vec![0u8; 32];
    assert_no_leak("Block::Absent", &format!("{:?}", write_key(&mut empty, &secret)));
    let mut many = MARKER.to_vec();
    many.extend_from_slice(&MARKER);
    assert_no_leak("Block::Many", &format!("{:?}", write_key(&mut many, &secret)));
    assert_no_leak("Block::OnlyCarried", &format!("{:?}", Block::OnlyCarried(1)));

    // 2. check_file errors when given slices containing `secret` bytes
    let mut overlong = secret.to_vec();
    overlong.push(0x99);
    for (label, res) in [
        ("FileBad::Length(short)", check_file(31, &secret[..31])),
        ("FileBad::Length(mismatch)", check_file(32, &secret[..16])),
        ("FileBad::Length(overlong)", check_file(33, &overlong)),
        ("FileBad::Zeros", check_file(32, &[0u8; 32])),
    ] {
        let err = res.unwrap_err();
        assert_no_leak(label, &format!("{err:?}"));
    }

    // 3. mix() Sources Debug + Display/as_str
    let other: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    for (rng, rdrand) in [(Some(&secret), Some(&other)), (Some(&secret), None), (None, Some(&secret))] {
        let (derived, src) = mix(rng, rdrand).unwrap();
        let derived_hex = hex_lower(&derived);
        let derived_hash = hex_lower(&Sha256::digest(derived));
        let dbg = format!("{src:?}");
        let disp = src.as_str();
        assert_no_leak("Sources Debug", &dbg);
        assert_no_leak("Sources as_str", disp);
        assert!(!dbg.to_ascii_lowercase().contains(&derived_hex[..8]));
        assert!(!dbg.to_ascii_lowercase().contains(&derived_hash[..8]));
        assert!(!disp.to_ascii_lowercase().contains(&derived_hex[..8]));
        assert!(!disp.to_ascii_lowercase().contains(&derived_hash[..8]));
    }
}
