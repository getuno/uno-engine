// Copyright 2026, Uno (uno-vmm)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani bounded proofs for `uno_ramband::{place, check, overlaps}` (G10).
//!
//! Run on a host with `cargo-kani`:
//!   cd image && cargo kani -p uno-ramband --exact \
//!     --harness kani_proofs::place_invariants_4_entries \
//!     --harness kani_proofs::check_sound_and_complete_4_entries

use super::*;

#[kani::proof]
#[kani::unwind(6)]
fn place_invariants_4_entries() {
    let entries: [(u64, u64, bool); 4] = kani::any();
    let need: u64 = kani::any();
    let floor: u64 = kani::any();
    let limit: u64 = kani::any();
    let band: (u64, u64) = kani::any();

    let res = place(entries.iter().copied(), need, floor, limit, band, |f| f);
    if let Some(at) = res {
        // 1. Page-aligned.
        assert!(at % 4096 == 0, "result must be 4 KiB page-aligned");
        // 2. At or above floor.
        assert!(at >= floor, "result must not be below floor");
        // 3. [at, at + need) does not overflow and ends at or below limit.
        let end = at.checked_add(need).expect("at + need must not overflow");
        assert!(end <= limit, "result range must not exceed limit");
        // 4. Does not intersect band.
        assert!(!overlaps(at, end, band), "result range must not overlap band");
        // 5. Lies wholly inside a single free entry.
        let mut inside_one = false;
        for (s, e, free) in entries {
            if free && s <= at && end <= e {
                inside_one = true;
            }
        }
        assert!(inside_one, "result range must lie wholly inside one free entry");
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn check_sound_and_complete_4_entries() {
    let entries: [(u64, u64, bool); 4] = kani::any();
    let lo: u64 = kani::any();
    let hi: u64 = kani::any();

    let res = check(entries.iter().copied(), lo, hi, |u| u);

    // Soundness: if check() returns Ok(()), EVERY byte addr in [lo, hi) must lie in a usable entry.
    if res.is_ok() {
        if lo < hi {
            let addr: u64 = kani::any();
            kani::assume(lo <= addr && addr < hi);
            let mut covered_usable = false;
            for (s, e, u) in entries {
                if u && s <= addr && addr < e {
                    covered_usable = true;
                }
            }
            assert!(covered_usable, "Ok implies every byte in [lo, hi) is covered by a usable entry");
        }
    } else if let Err(not_ram) = res {
        // On Err, the reported address lies inside [lo, hi) and is either uncovered or non-usable.
        let bad = not_ram.addr();
        assert!(lo <= bad && bad < hi, "error address must lie within [lo, hi)");
        match not_ram {
            NotRam::Hole(a) => {
                for (s, e, _) in entries {
                    assert!(!(s <= a && a < e), "Hole address must not be covered by any entry");
                }
            }
            NotRam::Held(a, t) => {
                assert!(!t, "Held error must report a non-usable entry type");
                let mut found = false;
                for (s, e, u) in entries {
                    if !u && s <= a && a < e {
                        found = true;
                    }
                }
                assert!(found, "Held address must belong to an actual non-usable entry");
            }
        }
    }
}
