// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
extern crate std;
use super::*;
use std::vec;
use std::vec::Vec;

#[path = "hostile_tests.rs"]
mod hostile_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum T {
    Ram,
    Boot,
    Loader,
    Reserved,
    Runtime,
}
fn usable(t: T) -> bool {
    matches!(t, T::Ram | T::Boot | T::Loader)
}
fn chk(m: &[(u64, u64, T)]) -> Result<(), NotRam<T>> {
    check(m.iter().copied(), BAND.0, BAND.1, usable)
}
const MIB: u64 = 1 << 20;
/// The loader's UNO_RAM_BAND (boot/efi/src/main.rs), as E1 gave it 26.11.
const BAND: (u64, u64) = (0x6E00_0000, 0x7000_0000);

#[test]
fn loader_constant_is_this_one() {
    // the tests use the very value the loader has (and the system's file, when this tree has it)
    let main = include_str!("../../../boot/efi/src/main.rs");
    assert!(main.contains("const UNO_RAM_BAND: (u64, u64) = (0x6E00_0000, 0x7000_0000);"));
    assert!(BAND.0 < BAND.1 && BAND.0 % 4096 == 0 && BAND.1 % 4096 == 0);
    // below the q35/SMM TSEG E1 found (0x7C00_0000..0x8000_0000)
    assert!(BAND.1 <= 0x7C00_0000);
}

#[test]
fn one_big_ram_region() {
    assert_eq!(chk(&[(16 * MIB, 0x7B00_0000, T::Ram)]), Ok(()));
    // exactly the band
    assert_eq!(chk(&[(BAND.0, BAND.1, T::Ram)]), Ok(()));
}

#[test]
fn ram_types_pieced_together_unsorted() {
    let m = [
        (0x6F00_0000, 0x8000_0000, T::Boot),
        (0x1000_0000, 0x6E80_0000, T::Ram),
        (0x6E80_0000, 0x6F00_0000, T::Loader),
    ];
    assert_eq!(chk(&m), Ok(()));
}

#[test]
fn tseg_style_reserve_in_the_band() {
    // the firmware's memory inside: refused at its first address
    let m = [(0x100_0000, 0x6F00_0000, T::Ram), (0x6F00_0000, 0x6F10_0000, T::Reserved), (0x6F10_0000, 0x8000_0000, T::Ram)];
    assert_eq!(chk(&m), Err(NotRam::Held(0x6F00_0000, T::Reserved)));
    // runtime services data at the very start
    let m = [(0x6E00_0000, 0x6E00_1000, T::Runtime), (0x6E00_1000, 0x8000_0000, T::Ram)];
    assert_eq!(chk(&m), Err(NotRam::Held(0x6E00_0000, T::Runtime)));
    // the last page
    let m = [(0, BAND.1 - 4096, T::Ram), (BAND.1 - 4096, BAND.1, T::Reserved)];
    assert_eq!(chk(&m), Err(NotRam::Held(BAND.1 - 4096, T::Reserved)));
}

#[test]
fn holes() {
    // RAM ends inside the band (a machine with ~1.75 GiB)
    let m = [(0x100_0000, 0x6F00_0000, T::Ram)];
    assert_eq!(chk(&m), Err(NotRam::Hole(0x6F00_0000)));
    // RAM ends below it
    let m = [(0x100_0000, 0x4000_0000, T::Ram)];
    assert_eq!(chk(&m), Err(NotRam::Hole(BAND.0)));
    // a gap between two RAM regions
    let m = [(0, 0x6E80_0000, T::Ram), (0x6E90_0000, 0x8000_0000, T::Ram)];
    assert_eq!(chk(&m), Err(NotRam::Hole(0x6E80_0000)));
    // empty map
    assert_eq!(chk(&[]), Err(NotRam::Hole(BAND.0)));
}

#[test]
fn reserved_outside_the_band_is_fine() {
    let m = [
        (0, 0x9F000, T::Ram),
        (0x9F000, 0x100000, T::Reserved),
        (0x100000, 0x7C00_0000, T::Ram),
        (0x7C00_0000, 0x8000_0000, T::Reserved),
        (0xFFC0_0000, 0x1_0000_0000, T::Reserved),
    ];
    assert_eq!(chk(&m), Ok(()));
}

#[test]
fn many_small_pieces_in_reverse() {
    // 4 KiB descriptors, worst order: still covered
    let mut m: Vec<(u64, u64, T)> = (BAND.0..BAND.1).step_by(4096 * 64).map(|a| (a, a + 4096 * 64, T::Ram)).collect();
    m.reverse();
    assert_eq!(chk(&m), Ok(()));
    let bad = m.len() / 2;
    m[bad].2 = T::Reserved;
    let at = m[bad].0;
    assert_eq!(chk(&m), Err(NotRam::Held(at, T::Reserved)));
    let e = vec![(0u64, 1u64, T::Ram)];
    assert_eq!(check(e.iter().copied(), 0, 0, usable), Ok(()));
}

fn ram(t: T) -> bool {
    t == T::Ram
}
const FLOOR: u64 = 16 * MIB;
const LIMIT: u64 = 1 << 32;

#[test]
fn place_below_the_band_as_before() {
    // the usual case: the lowest run above 16 MiB, far below the band
    let m = [(0x10_0000, 0x7B00_0000, T::Ram)];
    assert_eq!(place(m.iter().copied(), 200 * MIB, FLOOR, LIMIT, BAND, ram), Some(FLOOR));
}

#[test]
fn place_never_touches_the_band() {
    // the only RAM above 16 MiB starts just below the band: a module that would cross it goes after it
    let m = [(0x6D00_0000, 0x7B00_0000, T::Ram)];
    let need = 32 * MIB;
    let at = place(m.iter().copied(), need, FLOOR, LIMIT, BAND, ram).unwrap();
    assert_eq!(at, BAND.1);
    assert!(!overlaps(at, at + need, BAND));
    // one that fits before it stays before it
    assert_eq!(place(m.iter().copied(), 16 * MIB, FLOOR, LIMIT, BAND, ram), Some(0x6D00_0000));
    // exactly up to the band's start is fine
    assert_eq!(place(m.iter().copied(), BAND.0 - 0x6D00_0000, FLOOR, LIMIT, BAND, ram), Some(0x6D00_0000));
    // a region that starts inside the band
    let m = [(0x6F00_0000, 0x7400_0000, T::Ram)];
    assert_eq!(place(m.iter().copied(), 16 * MIB, FLOOR, LIMIT, BAND, ram), Some(BAND.1));
    // no room after it in that region: elsewhere, or nothing
    let m = [(0x6D00_0000, 0x7100_0000, T::Ram)];
    assert_eq!(place(m.iter().copied(), 32 * MIB, FLOOR, LIMIT, BAND, ram), None);
    let m = [(0x6D00_0000, 0x7100_0000, T::Ram), (0x1_0000_0000 - 64 * MIB, 0x1_0000_0000, T::Ram)];
    assert_eq!(place(m.iter().copied(), 32 * MIB, FLOOR, LIMIT, BAND, ram), Some(0x1_0000_0000 - 64 * MIB));
}

#[test]
fn place_keeps_its_other_rules() {
    // only free types count, the lowest fit wins, the floor and the 4 GiB limit hold
    let m = [
        (0x2000_0000, 0x3000_0000, T::Boot),
        (0x4000_0000, 0x4800_0000, T::Ram),
        (0x0080_0000, 0x0500_0000, T::Ram),
        (0x1_0000_0000, 0x2_0000_0000, T::Ram),
    ];
    // 0x0100_0000..0x0500_0000 (64 MiB from the floor) is the lowest
    assert_eq!(place(m.iter().copied(), 64 * MIB, FLOOR, LIMIT, BAND, ram), Some(FLOOR));
    // more than 64 MiB: the next RAM run (128 MiB), not the bigger boot-services one
    assert_eq!(place(m.iter().copied(), 100 * MIB, FLOOR, LIMIT, BAND, ram), Some(0x4000_0000));
    // more than 128 MiB: nothing below 4 GiB
    assert_eq!(place(m.iter().copied(), 130 * MIB, FLOOR, LIMIT, BAND, ram), None);
    // a start that is not page-aligned is rounded up
    let m = [(0x0400_0123, 0x0800_0000, T::Ram)];
    assert_eq!(place(m.iter().copied(), 16 * MIB, FLOOR, LIMIT, BAND, ram), Some(0x0400_1000));
}

#[test]
fn overlap_edges() {
    assert!(!overlaps(BAND.0 - 4096, BAND.0, BAND));
    assert!(overlaps(BAND.0 - 4096, BAND.0 + 1, BAND));
    assert!(overlaps(BAND.1 - 1, BAND.1 + 4096, BAND));
    assert!(!overlaps(BAND.1, BAND.1 + 4096, BAND));
}
