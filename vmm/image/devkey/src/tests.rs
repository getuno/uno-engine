// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
extern crate std;
use super::*;
use std::vec;
use std::vec::Vec;

#[path = "hostile_tests.rs"]
mod hostile_tests;

fn blank_block() -> Vec<u8> {
    let mut b = MARKER.to_vec();
    b.resize(BLOCK_LEN, 0);
    b
}

/// A system component: `pre` filler bytes, the blank block, `post` filler bytes.
fn sys_with_block(pre: usize, post: usize) -> Vec<u8> {
    let mut s: Vec<u8> = (0..pre).map(|i| (i * 7 + 3) as u8).collect();
    s.extend(blank_block());
    s.extend((0..post).map(|i| (i * 11 + 5) as u8));
    s
}

const KEY: Key = [0xa5; 32]; // a synthetic test key, not a real one

#[test]
fn absent() {
    assert_eq!(find(&[]), Block::Absent);
    assert_eq!(find(&MARKER[..15]), Block::Absent);
    let mut s = vec![0u8; 4096];
    s[100..115].copy_from_slice(&MARKER[..15]);
    assert_eq!(find(&s), Block::Absent);
    let before = s.clone();
    assert_eq!(write_key(&mut s, &KEY), Block::Absent);
    assert_eq!(s, before);
}

#[test]
fn one_block_anywhere() {
    for (pre, post) in [(0, 0), (0, 100), (1, 0), (4093, 7), (1 << 16, 1 << 12)] {
        let mut s = sys_with_block(pre, post);
        assert_eq!(find(&s), Block::One(pre), "pre {pre} post {post}");
        let before = s.clone();
        assert_eq!(write_key(&mut s, &KEY), Block::One(pre));
        // only bytes 16..48 of the block changed, and they are the key
        assert_eq!(&s[pre + KEY_AT..pre + KEY_AT + KEY_LEN], &KEY);
        assert_eq!(&s[..pre + KEY_AT], &before[..pre + KEY_AT]);
        assert_eq!(&s[pre + KEY_AT + KEY_LEN..], &before[pre + KEY_AT + KEY_LEN..]);
        assert_eq!(&s[pre..pre + 16], &MARKER);
    }
}

#[test]
fn written_block_is_found_again_but_not_blank() {
    // a copy in memory written once: a second write_key refuses (the loader writes once per boot)
    let mut s = sys_with_block(10, 10);
    assert_eq!(write_key(&mut s, &KEY), Block::One(10));
    let after = s.clone();
    assert_eq!(write_key(&mut s, &[0x5a; 32]), Block::NotBlank(10));
    assert_eq!(s, after);
}

#[test]
fn not_blank() {
    // a byte in the tail 48..64
    let mut s = sys_with_block(8, 8);
    s[8 + 63] = 1;
    assert_eq!(find(&s), Block::NotBlank(8));
    let before = s.clone();
    assert_eq!(write_key(&mut s, &KEY), Block::NotBlank(8));
    assert_eq!(s, before);
    // the component ends inside the block
    let mut s = vec![1u8; 20];
    s.extend(MARKER);
    s.extend([0u8; 40]);
    assert_eq!(find(&s), Block::NotBlank(20));
    // the marker as the very last bytes
    let mut s = vec![1u8; 3];
    s.extend(MARKER);
    assert_eq!(find(&s), Block::NotBlank(3));
}

#[test]
fn many() {
    let mut s = sys_with_block(5, 30);
    s.extend(blank_block());
    assert_eq!(find(&s), Block::Many(2));
    let before = s.clone();
    assert_eq!(write_key(&mut s, &KEY), Block::Many(2));
    assert_eq!(s, before);
    // a bare marker elsewhere (a string, not a block) also makes it ambiguous
    let mut s = sys_with_block(64, 64);
    s.extend(MARKER);
    s.push(b'!');
    assert_eq!(find(&s), Block::Many(2));
    // back to back
    let mut s = MARKER.to_vec();
    s.extend(MARKER);
    s.extend([0u8; 64]);
    assert_eq!(find(&s), Block::Many(2));
    let mut s = vec![];
    for _ in 0..5 {
        s.extend(blank_block());
    }
    assert_eq!(find(&s), Block::Many(5));
}

#[test]
fn near_misses_do_not_count() {
    let mut s = sys_with_block(32, 32);
    // a marker with one byte changed, and one with a trailing NUL variant of the version
    let mut m = MARKER;
    m[15] = b'2';
    s.extend(m);
    let mut m = MARKER;
    m[0] = b'u';
    s.extend(m);
    s.extend(b"UNO-DEVICE-KEY/");
    assert_eq!(find(&s), Block::One(32));
}

#[test]
fn file_checks() {
    assert_eq!(check_file(32, &KEY), Ok(KEY));
    assert_eq!(check_file(0, &[]), Err(FileBad::Length(0)));
    assert_eq!(check_file(31, &KEY[..31]), Err(FileBad::Length(31)));
    assert_eq!(check_file(33, &[1u8; 33]), Err(FileBad::Length(33)));
    assert_eq!(check_file(1 << 20, &[1u8; 33]), Err(FileBad::Length(1 << 20)));
    assert_eq!(check_file(32, &[0u8; 32]), Err(FileBad::Zeros));
    // the size said 32 but fewer or more bytes came
    assert_eq!(check_file(32, &KEY[..30]), Err(FileBad::Length(30)));
    assert_eq!(check_file(32, &[1u8; 33]), Err(FileBad::Length(33)));
    // one non-zero byte is a key (a weak-looking key is still the laptop's key: not ours to judge after the fact)
    let mut k = [0u8; 32];
    k[31] = 1;
    assert_eq!(check_file(32, &k), Ok(k));
}

#[test]
fn plausibility() {
    assert!(!plausible(&[0u8; 32]));
    assert!(!plausible(&[0xff; 32]));
    let mut r = [0u8; 32];
    for w in r.chunks_mut(8) {
        w.copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    }
    assert!(!plausible(&r));
    r[31] ^= 1;
    assert!(plausible(&r));
    let s: [u8; 32] = core::array::from_fn(|i| (i * 37 + 1) as u8);
    assert!(plausible(&s));
}

#[test]
fn mixing() {
    let a: [u8; 32] = core::array::from_fn(|i| (i * 37 + 1) as u8);
    let b: [u8; 32] = core::array::from_fn(|i| (i * 53 + 9) as u8);
    assert_eq!(mix(None, None), None);
    // stuck sources are no sources
    assert_eq!(mix(Some(&[0; 32]), Some(&[0xff; 32])), None);
    let (kb, sb) = mix(Some(&a), Some(&b)).unwrap();
    let (kr, sr) = mix(Some(&a), None).unwrap();
    let (kd, sd) = mix(None, Some(&a)).unwrap();
    assert_eq!((sb, sr, sd), (Sources::Both, Sources::RngOnly, Sources::RdrandOnly));
    // the same bytes from a different source give a different key; the key is not a source's bytes
    assert_ne!(kr, kd);
    assert_ne!(kb, kr);
    assert_ne!(kr, a);
    // deterministic in its inputs
    assert_eq!(mix(Some(&a), Some(&b)).unwrap().0, kb);
    assert_ne!(mix(Some(&b), Some(&a)).unwrap().0, kb);
    // a stuck RDRAND next to a good RNG: the RNG alone
    assert_eq!(mix(Some(&a), Some(&[0xff; 32])), Some((kr, Sources::RngOnly)));
    // the made key passes the file check, so the next boot loads it
    assert_eq!(check_file(32, &kb), Ok(kb));
}

#[test]
fn the_loader_flow_on_a_fake_system() {
    // first boot: block found, key made, written; the copy has the key where the broker reads it
    let mut sys = sys_with_block(12345, 678);
    let rng: [u8; 32] = core::array::from_fn(|i| (i * 3 + 7) as u8);
    let (key, _) = mix(Some(&rng), None).unwrap();
    assert_eq!(write_key(&mut sys, &key), Block::One(12345));
    assert_eq!(&sys[12345 + 16..12345 + 48], &key);
    // second boot: a fresh copy of the same system, the key from the file
    let mut sys2 = sys_with_block(12345, 678);
    let k2 = check_file(32, &key).unwrap();
    write_key(&mut sys2, &k2);
    assert_eq!(sys, sys2);
}

/// A signed image as the installer carries it (manager/sys/payload.S): key id and signature (zeros here, nothing
/// checks them), the header, the components at 4 KiB boundaries; its system component holds a blank block.
fn carried_image() -> Vec<u8> {
    use uno_image::{Component, Header, Kind, ALIGN, ENVELOPE_LEN};
    let sys = sys_with_block(300, 200);
    let a = ALIGN as usize;
    let comps = [
        Component { kind: Kind::Kernel, offset: ALIGN, len: 100, sha256: [1; 32] },
        Component { kind: Kind::System, offset: 2 * ALIGN, len: sys.len() as u64, sha256: [2; 32] },
    ];
    let h = Header::new(1, 0, b"x86_64-uefi-laptop", b"test", &comps).unwrap();
    let mut img = vec![0u8; ENVELOPE_LEN];
    img.extend(h.encode().unwrap());
    img.resize(2 * a, 0x11);
    img.extend(&sys);
    img.resize(h.file_len() as usize, 0);
    img
}

#[test]
fn carried_blocks_are_not_the_systems() {
    // the installer: its own manager has no block, the payload's system has one -> nothing to write
    let mut inst: Vec<u8> = (0..5000).map(|i| (i * 13 + 1) as u8).collect();
    inst.extend(carried_image());
    inst.extend([0x77; 999]);
    assert_eq!(find(&inst), Block::OnlyCarried(1));
    let before = inst.clone();
    assert_eq!(write_key(&mut inst, &KEY), Block::OnlyCarried(1));
    assert_eq!(inst, before);
    // the payload cut by the end of the component still counts as carried
    let cut = &before[..5000 + 2 * 4096 + 400];
    assert_eq!(find(cut), Block::OnlyCarried(1));
    // a live system that also carries an installer's payload: its own block, before or after the payload
    let mut live = sys_with_block(700, 100);
    live.extend(carried_image());
    assert_eq!(find(&live), Block::One(700));
    let mut live2 = carried_image();
    let own = live2.len() + 33;
    live2.extend(sys_with_block(33, 10));
    assert_eq!(find(&live2), Block::One(own));
    assert_eq!(write_key(&mut live2, &KEY), Block::One(own));
    assert_eq!(&live2[own + 16..own + 48], &KEY);
    // two blocks of its own are still two
    let mut two = sys_with_block(10, 10);
    two.extend(carried_image());
    two.extend(blank_block());
    assert_eq!(find(&two), Block::Many(2));
}

#[test]
fn a_stray_magic_is_not_an_image() {
    // the manager's own constant UNOVMMIMAGE\0 (it checks updates) with no header after it: the block counts
    let mut s = uno_image::MAGIC.to_vec();
    s.extend([0xff; 500]);
    let at = s.len();
    s.extend(blank_block());
    assert_eq!(find(&s), Block::One(at));
    // the magic at the very start: no room for the envelope before it, not an image either
    let mut s2 = carried_image()[uno_image::ENVELOPE_LEN..].to_vec();
    s2.truncate(1000);
    let at2 = s2.len();
    s2.extend(blank_block());
    assert_eq!(find(&s2), Block::One(at2));
}

fn screen_block() -> Vec<u8> {
    let mut b = screen::MARKER.to_vec();
    b.resize(screen::BLOCK_LEN, 0);
    b
}

#[test]
fn screen_block_found_and_written() {
    use screen::{find as sfind, write_format, Format, FORMAT_AT};
    // the broker's .data with both blocks: each is found by its own marker, the other one not touched
    let mut s: Vec<u8> = (0..900).map(|i| (i * 5 + 1) as u8).collect();
    let at = s.len();
    s.extend(screen_block());
    s.extend([0x42; 100]);
    let key_at = s.len();
    s.extend(blank_block());
    assert_eq!(sfind(&s), Block::One(at));
    assert_eq!(find(&s), Block::One(key_at));
    let before = s.clone();
    for (f, v) in [(Format::Bgr, 1u8), (Format::Rgb, 2), (Format::Unset, 0), (Format::Rgb, 2)] {
        // every boot writes it again: a byte already set is still the place
        assert_eq!(write_format(&mut s, f), Block::One(at));
        assert_eq!(s[at + FORMAT_AT], v);
        let mut diff: Vec<usize> = (0..s.len()).filter(|&i| s[i] != before[i]).collect();
        diff.retain(|&i| i != at + FORMAT_AT);
        assert!(diff.is_empty());
    }
    // the screen block is 32 bytes: the 12 ASCII bytes alone (no NUL padding) are not the marker
    let mut t = b"UNO-SCREEN/1xxxx".to_vec();
    t.resize(64, 0);
    assert_eq!(sfind(&t), Block::Absent);
}

#[test]
fn screen_block_rules() {
    use screen::{find as sfind, write_format, Format, FORMAT_AT};
    assert_eq!(sfind(&[]), Block::Absent);
    assert_eq!(sfind(&blank_block()), Block::Absent);
    // not blank after the format byte, or cut by the end: not written
    let mut s = screen_block();
    s[FORMAT_AT + 3] = 9;
    let before = s.clone();
    assert_eq!(write_format(&mut s, Format::Bgr), Block::NotBlank(0));
    assert_eq!(s, before);
    let cut = &screen_block()[..20];
    assert_eq!(sfind(cut), Block::NotBlank(0));
    // twice: not touched
    let mut two = screen_block();
    two.extend([7; 10]);
    two.extend(screen_block());
    let before = two.clone();
    assert_eq!(write_format(&mut two, Format::Rgb), Block::Many(2));
    assert_eq!(two, before);
    // inside the image the installer carries: not the system's
    let mut inst: Vec<u8> = vec![0x33; 4000];
    let mut img = carried_image();
    let sys_at = 2 * 4096 + 10;
    img[sys_at..sys_at + 32].copy_from_slice(&screen_block());
    inst.extend(&img);
    assert_eq!(sfind(&inst), Block::OnlyCarried(1));
    let own = inst.len();
    inst.extend(screen_block());
    assert_eq!(sfind(&inst), Block::One(own));
}
