// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Hostile memory-map boundary and band-intersection tests for `uno-ramband` (G6).
use super::*;

#[test]
fn hostile_check_at_memory_edges_and_degenerate_maps() {
    // 1. Band at bottom edge [0, 4096) and [0, 1)
    assert_eq!(check([(0, 4096, T::Ram)].into_iter(), 0, 4096, usable), Ok(()));
    assert_eq!(check([(0, 1, T::Ram)].into_iter(), 0, 1, usable), Ok(()));
    assert_eq!(check([(1, 4096, T::Ram)].into_iter(), 0, 4096, usable), Err(NotRam::Hole(0)));
    assert_eq!(check([(0, 4096, T::Reserved)].into_iter(), 0, 4096, usable), Err(NotRam::Held(0, T::Reserved)));

    // 2. Band at top edge of 64-bit address space [u64::MAX - 4095, u64::MAX)
    let top_lo = u64::MAX - 4095;
    let top_hi = u64::MAX;
    assert_eq!(check([(0, u64::MAX, T::Ram)].into_iter(), top_lo, top_hi, usable), Ok(()));
    assert_eq!(check([(top_lo, top_hi, T::Ram)].into_iter(), top_lo, top_hi, usable), Ok(()));
    // 1-byte hole at the very last representable address u64::MAX - 1
    assert_eq!(
        check([(top_lo, top_hi - 1, T::Ram)].into_iter(), top_lo, top_hi, usable),
        Err(NotRam::Hole(top_hi - 1))
    );
    // 1-byte reserved slice at u64::MAX - 1
    assert_eq!(
        check(
            [(top_lo, top_hi - 1, T::Ram), (top_hi - 1, top_hi, T::Reserved)].into_iter(),
            top_lo,
            top_hi,
            usable
        ),
        Err(NotRam::Held(top_hi - 1, T::Reserved))
    );
    // Split across top edge in reverse order
    let mid = top_lo + 2048;
    assert_eq!(
        check([(mid, top_hi, T::Boot), (top_lo, mid, T::Loader)].into_iter(), top_lo, top_hi, usable),
        Ok(())
    );

    // 3. Empty or inverted band (lo >= hi): trivially Ok without panicking
    assert_eq!(check([(0, 0, T::Reserved)].into_iter(), 0, 0, usable), Ok(()));
    assert_eq!(check([].into_iter(), u64::MAX, u64::MAX, usable), Ok(()));
    assert_eq!(check([].into_iter(), 0x2000, 0x1000, usable), Ok(()));

    // 4. Degenerate map entries (empty s == e, inverted s > e) never cause infinite loops
    let degen = [
        (0x1000, 0x1000, T::Ram),
        (0x3000, 0x1000, T::Ram),
        (u64::MAX, u64::MAX, T::Ram),
        (0x1000, 0x2000, T::Ram),
    ];
    assert_eq!(check(degen.into_iter(), 0x1000, 0x3000, usable), Err(NotRam::Hole(0x2000)));

    // 5. Overlapping usable entries extend coverage cleanly
    let overlapping_ram = [
        (0x1000, 0x2500, T::Ram),
        (0x2000, 0x3500, T::Boot),
        (0x3000, 0x4000, T::Loader),
    ];
    assert_eq!(check(overlapping_ram.into_iter(), 0x1000, 0x4000, usable), Ok(()));

    // 6. Overlapping Reserved entry at start of band refuses immediately
    let overlap_bad = [(0x1000, 0x2000, T::Reserved), (0x1000, 0x4000, T::Ram)];
    assert_eq!(
        check(overlap_bad.into_iter(), 0x1000, 0x4000, usable),
        Err(NotRam::Held(0x1000, T::Reserved))
    );
    assert_eq!(NotRam::Held(0x1234, T::Reserved).addr(), 0x1234);
    assert_eq!(NotRam::<T>::Hole(0x5678).addr(), 0x5678);
}

#[test]
fn hostile_overlaps_and_place_edge_intersections() {
    // 1. overlaps() exhaustive edge cases (touching, 1-byte overlap, containment, u64 extremes)
    let b = (0x2000u64, 0x4000u64);
    assert!(!overlaps(0, 0x2000, b));
    assert!(overlaps(0, 0x2001, b));
    assert!(overlaps(0x1fff, 0x2001, b));
    assert!(overlaps(0x2000, 0x2001, b));
    assert!(overlaps(0x2000, 0x4000, b));
    assert!(overlaps(0x2500, 0x3500, b)); // contained inside band
    assert!(overlaps(0x1000, 0x5000, b)); // contains band
    assert!(overlaps(0x3fff, 0x4000, b));
    assert!(overlaps(0x3fff, 0x5000, b));
    assert!(!overlaps(0x4000, 0x5000, b));
    assert!(!overlaps(0x4000, u64::MAX, b));

    // Empty ranges never overlap a non-empty band (wait: a == a_end strictly inside band has a < b.1 && a > b.0!)
    // Specifically check touching boundaries at 0 and u64::MAX:
    assert!(!overlaps(0, 0, (0, 4096)));
    assert!(!overlaps(u64::MAX - 4096, u64::MAX, (0, u64::MAX - 4096)));
    assert!(overlaps(u64::MAX - 4096, u64::MAX, (u64::MAX - 1, u64::MAX)));

    // 2. place() at bottom edge (floor = 0) and top edge (near u64::MAX, page-aligned)
    let top_page = u64::MAX & !4095; // 0xffff_ffff_ffff_f000
    assert_eq!(
        place([(0, 0x4000, T::Ram)].into_iter(), 0x1000, 0, 0x4000, (0, 0x1000), ram),
        Some(0x1000)
    );
    // Band covers the entire region -> None
    assert_eq!(
        place([(0x1000, 0x5000, T::Ram)].into_iter(), 0x1000, 0, 0x5000, (0x1000, 0x5000), ram),
        None
    );
    // Band covers [0x2000, 0x4000) inside [0x1000, 0x5000): need 0x1000 fits before at 0x1000;
    // need 0x1001 fails before (would cross 0x2000) and fails after (only 0x1000 left at 0x4000..0x5000) -> None!
    assert_eq!(
        place([(0x1000, 0x5000, T::Ram)].into_iter(), 0x1000, 0x1000, 0x5000, (0x2000, 0x4000), ram),
        Some(0x1000)
    );
    assert_eq!(
        place([(0x1000, 0x5000, T::Ram)].into_iter(), 0x1001, 0x1000, 0x5000, (0x2000, 0x4000), ram),
        None
    );
    // Exact fit after band: [0x1000, 0x6000) with band [0x2000, 0x4000), need 0x2000 -> placed at 0x4000
    assert_eq!(
        place([(0x1000, 0x6000, T::Ram)].into_iter(), 0x2000, 0x1000, 0x6000, (0x2000, 0x4000), ram),
        Some(0x4000)
    );

    // 3. Top-of-u64 placement and huge `need = u64::MAX` (no overflow panic)
    assert_eq!(
        place([(top_page - 0x4000, top_page, T::Ram)].into_iter(), 0x2000, top_page - 0x4000, u64::MAX, (top_page - 0x4000, top_page - 0x2000), ram),
        Some(top_page - 0x2000)
    );
    assert_eq!(
        place([(0x1000, u64::MAX, T::Ram)].into_iter(), u64::MAX, 0x1000, u64::MAX, (0x2000, 0x4000), ram),
        None
    );
    // Region completely above limit -> None
    assert_eq!(
        place([(0x8000, 0x10000, T::Ram)].into_iter(), 0x1000, 0, 0x8000, (0, 0), ram),
        None
    );
    // Degenerate / inverted entries in place() -> safely skipped
    assert_eq!(
        place([(0x5000, 0x1000, T::Ram), (0x2000, 0x2000, T::Ram)].into_iter(), 0x1000, 0, 0x10000, (0, 0), ram),
        None
    );
}

/// The three bugs G6 found without touching the code (lead's fixes, 4.12).
#[test]
fn g6_found_overflow_unaligned_after_band_and_empty_ranges() {
    // 1. An entry that starts in the last page: rounding up does not fit in a u64. Before: a panic with the release
    //    profile's overflow checks (in the loader), or, wrapping, a start of 0 below the entry. Now the entry is skipped.
    let last = u64::MAX - 100;
    assert_eq!(place([(last, u64::MAX, T::Ram)].into_iter(), 1, 0, u64::MAX, (0, 0), ram), None);
    assert_eq!(place([(0x1000, 0x3000, T::Ram)].into_iter(), 0x1000, last, u64::MAX, (0, 0), ram), None);
    // 2. A band that ends inside a page: the run after it starts on the next page, not at the band's end.
    assert_eq!(
        place([(0x1000, 0x8000, T::Ram)].into_iter(), 0x2000, 0x1000, 0x8000, (0x1000, 0x2800), ram),
        Some(0x3000)
    );
    // ...and a band that ends in the last page leaves nothing after it.
    assert_eq!(place([(0x1000, u64::MAX, T::Ram)].into_iter(), 0x1000, 0x1000, u64::MAX, (0x1000, last), ram), None);
    // 3. Empty ranges and empty bands share no byte, wherever they lie.
    let b = (0x2000u64, 0x4000u64);
    assert!(!overlaps(0x3000, 0x3000, b));
    assert!(!overlaps(0x2000, 0x2000, b));
    assert!(!overlaps(0x3000, 0x1000, b)); // inverted
    assert!(!overlaps(0x1000, 0x5000, (0x3000, 0x3000)));
    assert!(overlaps(0x3fff, 0x4000, b));
}
