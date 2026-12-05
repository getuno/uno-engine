// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Exhaustive small-domain state-machine verification of `uno-abstate` (docs/AB_SLOTS.md,
//! docs/AB_STAND.md).
//!
//! Two complementary deterministic checks:
//! 1. Full enumeration of all consistent records in small bounds (`version 0..=3`, `tries 0..=3`,
//!    all 4 states, `ok_once`, `preferred`, `highest_ok 0..=3`, `seq` odd/even) across every
//!    transition (`decide`, `healthy`, `image_failed`, `begin_stage`, `commit_stage`).
//! 2. Reachable-state BFS from `Record::install` under normal boots, watchdog hangs, verification
//!    failures of unproven images, power cuts during staging, and update offers `0..=3`.

use super::*;
use std::collections::{BTreeSet, VecDeque};
use std::vec::Vec;

const MAX_VER: u64 = 3;

/// Every consistent `SlotInfo` for a given `highest_ok` within `version 0..=MAX_VER`, `tries 0..=TRIES`.
fn all_consistent_slots(highest_ok: u64) -> Vec<SlotInfo> {
    let mut out = Vec::new();
    // Empty: version=0, tries_left=0, ok_once=false
    out.push(SlotInfo::EMPTY);
    // Pending: any version, any tries_left, any ok_once
    for version in 0..=MAX_VER {
        for tries_left in 0..=TRIES {
            for ok_once in [false, true] {
                out.push(SlotInfo { version, state: State::Pending, tries_left, ok_once, boots: 0, last_fail: 0 });
            }
        }
    }
    // Good: version <= highest_ok, any tries_left, ok_once=true
    for version in 0..=highest_ok {
        for tries_left in 0..=TRIES {
            out.push(SlotInfo { version, state: State::Good, tries_left, ok_once: true, boots: 0, last_fail: 0 });
        }
    }
    // Bad: any version, tries_left=0, any ok_once
    for version in 0..=MAX_VER {
        for ok_once in [false, true] {
            out.push(SlotInfo { version, state: State::Bad, tries_left: 0, ok_once, boots: 0, last_fail: 0 });
        }
    }
    out
}

fn slot_usable(s: &SlotInfo) -> bool {
    matches!(s.state, State::Pending | State::Good) && s.tries_left > 0
}

fn slot_worked(s: &SlotInfo) -> bool {
    s.ok_once && s.state != State::Empty
}

fn assert_wire_valid(r: &Record, check_codec: bool) {
    assert!(r.is_consistent(), "inconsistent record: {r:?}");
    if check_codec {
        let enc = r.encode();
        assert_eq!(Record::decode(&enc), Some(*r), "encode/decode mismatch for {r:?}");
    }
}

/// Exhaustive enumeration of every consistent record within `version 0..=3`, `tries 0..=3`,
/// `highest_ok 0..=3`, all states, both `preferred` slots, and odd/even `seq`.
///
/// Mutants caught:
/// - M1: `decide` does not decrement `tries_left` on normal boot, or decrements on `last_resort`.
/// - M2: `decide` omits `highest_ok` floor (`min_version`) for `Pending` slots, or sets non-zero for `Good`.
/// - M3: `decide` triggers `last_resort` when the other slot is still usable, or picks the lower-version `ok_once` slot.
/// - M4: `decide` forgets to turn a 0-try `Pending`/`Good` slot into `Bad`, or fails to update `preferred`.
/// - M5: any state-mutating transition fails to strictly increment `seq`.
/// - M6: `healthy` allows marking an `Empty` slot, fails to restore `TRIES`, or fails to raise `highest_ok`.
/// - M7: `begin_stage` / `commit_stage` allows staging from a non-`Good` slot, below `highest_ok`, or without emptying target.
#[test]
fn exhaustive_all_consistent_records_and_events() {
    let mut records_checked = 0u64;
    let mut normal_boots = 0u64;
    let mut last_resort_boots = 0u64;
    let mut nothing_boots = 0u64;
    let mut healthy_writes = 0u64;
    let mut stage_ok = 0u64;
    let mut commit_ok = 0u64;

    for highest_ok in 0..=MAX_VER {
        let slots = all_consistent_slots(highest_ok);
        for &sa in &slots {
            for &sb in &slots {
                for preferred in [Slot::A, Slot::B] {
                    for seq in [1u64, 2u64] {
                        let check_codec = seq == 1;
                        let r = Record { seq, preferred, highest_ok, slots: [sa, sb] };
                        assert!(r.is_consistent(), "generator produced inconsistent record: {r:?}");
                        records_checked += 1;

                        let pref_usable = slot_usable(r.slot(preferred));
                        let other_usable = slot_usable(r.slot(preferred.other()));
                        let any_worked = slot_worked(&sa) || slot_worked(&sb);

                        // --- Event 1: decide(&r) ---
                        match decide(&r) {
                            Boot::Slot { slot, record, version, min_version, last_resort } => {
                                assert_wire_valid(&record, check_codec);
                                // seq strictly grows on every write
                                assert_eq!(record.seq, r.seq + 1, "decide seq must grow by 1: {r:?}");
                                // alternating copy_offset
                                assert_ne!(copy_offset(record.seq), copy_offset(r.seq));
                                assert_eq!(record.preferred, slot);
                                assert_eq!(record.highest_ok, r.highest_ok);
                                assert_eq!(version, r.slot(slot).version);
                                assert_eq!(record.slot(slot).boots, r.slot(slot).boots + 1);
                                // tries never underflows and stays within 0..=TRIES
                                assert!(record.slot(Slot::A).tries_left <= TRIES);
                                assert!(record.slot(Slot::B).tries_left <= TRIES);
                                assert_ne!(record.slot(slot).state, State::Empty);

                                if !last_resort {
                                    normal_boots += 1;
                                    // Preferred wins if usable; otherwise other must be usable
                                    let expected_slot = if pref_usable { preferred } else { preferred.other() };
                                    assert!(pref_usable || other_usable, "normal boot with no usable slot: {r:?}");
                                    assert_eq!(slot, expected_slot, "wrong slot priority: {r:?}");
                                    // Exactly 1 try consumed; original had >= 1 try so no underflow
                                    assert!(r.slot(slot).tries_left >= 1);
                                    assert_eq!(record.slot(slot).tries_left, r.slot(slot).tries_left - 1);
                                    // Pending requires min_version == highest_ok; Good uses 0
                                    let expected_min = if r.slot(slot).state == State::Pending { r.highest_ok } else { 0 };
                                    assert_eq!(min_version, expected_min, "wrong min_version: {r:?}");
                                    // Any 0-try Pending/Good slot must have transitioned to Bad
                                    for s in [Slot::A, Slot::B] {
                                        if matches!(r.slot(s).state, State::Pending | State::Good) && r.slot(s).tries_left == 0 {
                                            assert_eq!(record.slot(s).state, State::Bad, "0-try slot not marked Bad: {r:?}");
                                        }
                                    }
                                } else {
                                    last_resort_boots += 1;
                                    // Last resort ONLY when BOTH slots are unusable
                                    assert!(!pref_usable && !other_usable, "last_resort while a slot is usable: {r:?}");
                                    assert!(any_worked, "last_resort with no ok_once slot: {r:?}");
                                    assert!(slot_worked(r.slot(slot)), "last_resort chose non-ok_once slot: {r:?}");
                                    // Takes no try (tries_left stays 0)
                                    assert_eq!(record.slot(slot).tries_left, 0);
                                    assert_eq!(min_version, 0);
                                    // If both worked, chooses the higher version (preferred on tie)
                                    let other = slot.other();
                                    if slot_worked(r.slot(other)) {
                                        assert!(
                                            r.slot(slot).version >= r.slot(other).version,
                                            "last_resort chose lower version: {r:?} -> {slot:?}"
                                        );
                                        if r.slot(slot).version == r.slot(other).version {
                                            assert_eq!(slot, preferred, "last_resort tie did not pick preferred: {r:?}");
                                        }
                                    }
                                }
                            }
                            Boot::Nothing => {
                                nothing_boots += 1;
                                assert!(!pref_usable && !other_usable, "Nothing while a slot is usable: {r:?}");
                                // Invariant: if any slot was ok_once (and non-empty), it must stay bootable
                                assert!(!any_worked, "Nothing despite an ok_once slot: {r:?}");
                            }
                        }

                        // --- Event 2: healthy(&r, running) ---
                        for running in [Slot::A, Slot::B] {
                            let cur = *r.slot(running);
                            match healthy(&r, running) {
                                None => {
                                    assert!(
                                        cur.state == State::Empty
                                            || (cur.state == State::Good && cur.tries_left == TRIES && r.highest_ok >= cur.version),
                                        "healthy returned None unexpectedly for {running:?} in {r:?}"
                                    );
                                }
                                Some(h) => {
                                    healthy_writes += 1;
                                    assert_ne!(cur.state, State::Empty, "healthy must refuse Empty slot: {r:?}");
                                    assert!(
                                        !(cur.state == State::Good && cur.tries_left == TRIES && r.highest_ok >= cur.version),
                                        "healthy wrote redundantly for {running:?} in {r:?}"
                                    );
                                    assert_wire_valid(&h, check_codec);
                                    assert_eq!(h.seq, r.seq + 1);
                                    assert_eq!(h.slot(running).state, State::Good);
                                    assert_eq!(h.slot(running).tries_left, TRIES);
                                    assert!(h.slot(running).ok_once);
                                    assert_eq!(h.slot(running).last_fail, 0);
                                    assert_eq!(h.highest_ok, r.highest_ok.max(cur.version));
                                    assert!(h.highest_ok >= r.highest_ok);
                                    assert_eq!(h.slot(running.other()), r.slot(running.other()));
                                    // Marked healthy => definitely bootable now
                                    assert!(!matches!(decide(&h), Boot::Nothing));
                                }
                            }
                        }

                        // --- Event 3: image_failed(&r, s, code) ---
                        for s in [Slot::A, Slot::B] {
                            let f = image_failed(&r, s, 42);
                            assert_wire_valid(&f, check_codec);
                            assert_eq!(f.seq, r.seq + 1);
                            assert_eq!(f.slot(s).state, State::Bad);
                            assert_eq!(f.slot(s).tries_left, 0);
                            assert!(!f.slot(s).ok_once);
                            assert_eq!(f.slot(s).last_fail, 42);
                            assert_eq!(f.slot(s.other()), r.slot(s.other()));
                            // If the other slot was ok_once, it remains bootable
                            if slot_worked(r.slot(s.other())) {
                                assert!(!matches!(decide(&f), Boot::Nothing));
                            }
                        }

                        // --- Event 4: offer new image (begin_stage & commit_stage) ---
                        for running in [Slot::A, Slot::B] {
                            let target = running.other();
                            for offer_v in 0..=MAX_VER {
                                match begin_stage(&r, running, offer_v) {
                                    Ok((t, b)) => {
                                        stage_ok += 1;
                                        assert_eq!(t, target);
                                        assert_eq!(r.slot(running).state, State::Good);
                                        assert!(offer_v >= r.highest_ok);
                                        assert_wire_valid(&b, check_codec);
                                        assert_eq!(b.seq, r.seq + 1);
                                        assert_eq!(b.preferred, running);
                                        assert_eq!(b.slot(target).state, State::Empty);
                                        assert_eq!(b.slot(target).tries_left, 0);
                                        assert!(!b.slot(target).ok_once);
                                        assert_eq!(b.slot(running), r.slot(running));
                                        // Running Good slot stays bootable even after target is emptied
                                        assert!(!matches!(decide(&b), Boot::Nothing));

                                        // Committing the staged version succeeds and preserves running Good slot
                                        let c = commit_stage(&b, target, offer_v).expect("commit after begin must succeed");
                                        assert_wire_valid(&c, check_codec);
                                        assert_eq!(c.seq, b.seq + 1);
                                        assert_eq!(c.preferred, target);
                                        assert_eq!(c.slot(target).state, State::Pending);
                                        assert_eq!(c.slot(target).version, offer_v);
                                        assert_eq!(c.slot(target).tries_left, TRIES);
                                        assert!(!c.slot(target).ok_once);
                                        assert_eq!(c.slot(running), b.slot(running));
                                        // Next decide boots target with version >= min_version
                                        match decide(&c) {
                                            Boot::Slot { slot, version, min_version, last_resort, .. } => {
                                                assert_eq!(slot, target);
                                                assert!(!last_resort);
                                                assert_eq!(version, offer_v);
                                                assert_eq!(min_version, c.highest_ok);
                                                assert!(version >= min_version);
                                            }
                                            Boot::Nothing => panic!("decide after commit_stage returned Nothing"),
                                        }
                                    }
                                    Err(StageError::RunningNotGood) => {
                                        assert_ne!(r.slot(running).state, State::Good);
                                    }
                                    Err(StageError::Rollback) => {
                                        assert_eq!(r.slot(running).state, State::Good);
                                        assert!(offer_v < r.highest_ok);
                                    }
                                    Err(StageError::NotBegun) => {
                                        panic!("begin_stage must never return NotBegun");
                                    }
                                }

                                // Direct commit_stage on arbitrary record `r`
                                match commit_stage(&r, target, offer_v) {
                                    Ok(c) => {
                                        commit_ok += 1;
                                        assert_eq!(r.slot(target).state, State::Empty);
                                        assert_eq!(r.slot(running).state, State::Good);
                                        assert!(offer_v >= r.highest_ok);
                                        assert_wire_valid(&c, check_codec);
                                        assert_eq!(c.seq, r.seq + 1);
                                    }
                                    Err(StageError::NotBegun) => assert_ne!(r.slot(target).state, State::Empty),
                                    Err(StageError::RunningNotGood) => {
                                        assert_eq!(r.slot(target).state, State::Empty);
                                        assert_ne!(r.slot(running).state, State::Good);
                                    }
                                    Err(StageError::Rollback) => {
                                        assert_eq!(r.slot(target).state, State::Empty);
                                        assert_eq!(r.slot(running).state, State::Good);
                                        assert!(offer_v < r.highest_ok);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 41,936 consistent records in 0..=3 bounds (20,968 state tuples x 2 seq parities)
    assert_eq!(records_checked, 41_936);
    assert!(normal_boots > 30_000, "normal_boots={normal_boots}");
    assert!(last_resort_boots > 1_000, "last_resort_boots={last_resort_boots}");
    assert!(nothing_boots > 1_000, "nothing_boots={nothing_boots}");
    assert!(healthy_writes > 50_000, "healthy_writes={healthy_writes}");
    assert!(stage_ok > 20_000, "stage_ok={stage_ok}");
    assert!(commit_ok > 500, "commit_ok={commit_ok}");
}

/// Canonical state key ignoring `seq`, `boots`, and `last_fail` so BFS explores every
/// reachable A/B automaton state from `Record::install` completely and deterministically.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct SlotKey {
    version: u64,
    state: u8,
    tries_left: u8,
    ok_once: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct StateKey {
    preferred: u8,
    highest_ok: u64,
    a: SlotKey,
    b: SlotKey,
}

fn state_key(r: &Record) -> StateKey {
    let sk = |s: &SlotInfo| SlotKey {
        version: s.version,
        state: match s.state {
            State::Empty => 0,
            State::Pending => 1,
            State::Good => 2,
            State::Bad => 3,
        },
        tries_left: s.tries_left,
        ok_once: s.ok_once,
    };
    StateKey {
        preferred: r.preferred.index() as u8,
        highest_ok: r.highest_ok,
        a: sk(&r.slots[0]),
        b: sk(&r.slots[1]),
    }
}

/// Reachable-state BFS from `Record::install(v)` (`v` in `1..=3`) across all operational
/// events: normal boot + healthy, boot hang (watchdog reset), verification failure of an
/// unproven image, staging power-cut (`begin_stage` only), and full update (`begin_stage` +
/// `commit_stage`) for versions `0..=3`.
///
/// Proves end-to-end invariants across the entire reachable graph:
/// - No reachable `decide` EVER boots a slot with `version < min_version`.
/// - Once any slot has ever become healthy (`highest_ok > 0`), at least one previously-ok
///   slot ALWAYS remains bootable (reachable `Boot::Nothing` is impossible once `highest_ok > 0`).
/// - `highest_ok` never decreases along any transition.
#[test]
fn exhaustive_reachable_bfs_preserves_safety_invariants() {
    let mut visited: BTreeSet<StateKey> = BTreeSet::new();
    let mut queue: VecDeque<Record> = VecDeque::new();

    for v in 1..=MAX_VER {
        let init = Record::install(v);
        if visited.insert(state_key(&init)) {
            queue.push_back(init);
        }
    }

    let mut edges = 0u64;
    let mut seen_last_resort = false;
    let mut seen_rollback_to_old = false;

    while let Some(r) = queue.pop_front() {
        assert!(r.is_consistent(), "unreachable/inconsistent state: {r:?}");
        let had_ok_slot = r.slots.iter().any(slot_worked);
        // Once any image has been healthy, at least one ok_once slot must exist in every reachable state
        if r.highest_ok > 0 {
            assert!(had_ok_slot, "lost all ok_once slots after highest_ok > 0: {r:?}");
        }

        let mut push = |next: Record, prev_highest_ok: u64| {
            edges += 1;
            assert!(next.is_consistent());
            assert!(next.seq > r.seq, "seq must strictly increase");
            assert!(next.highest_ok >= prev_highest_ok, "highest_ok decreased");
            if visited.insert(state_key(&next)) {
                queue.push_back(next);
            }
        };

        // 1. Power-on -> decide(&r)
        match decide(&r) {
            Boot::Nothing => {
                // Must be impossible once any slot has ever been healthy
                assert_eq!(r.highest_ok, 0, "Boot::Nothing after a healthy boot: {r:?}");
                assert!(!had_ok_slot);
            }
            Boot::Slot { slot, record, version, min_version, last_resort } => {
                // Core safety invariant: never boot a slot below min_version
                assert!(
                    version >= min_version,
                    "booted slot {slot:?} v{version} < min_version {min_version} from {r:?}"
                );
                if last_resort {
                    seen_last_resort = true;
                    assert!(!slot_usable(r.slot(Slot::A)) && !slot_usable(r.slot(Slot::B)));
                }
                if r.slot(slot.other()).state == State::Bad && r.slot(slot).state == State::Good {
                    seen_rollback_to_old = true;
                }

                // 1a. Boot hangs (watchdog reset before healthy)
                push(record, r.highest_ok);

                // 1b. Boot succeeds and manager marks healthy
                if let Some(h) = healthy(&record, slot) {
                    push(h, record.highest_ok);
                }

                // 1c. Verification failure of an unproven (never-healthy) image
                if !r.slot(slot).ok_once {
                    let failed = image_failed(&record, slot, 7);
                    push(failed, record.highest_ok);
                }

                // 1d. Update offered while `slot` is running (if healthy)
                let running_rec = healthy(&record, slot).unwrap_or(record);
                for offer_v in 0..=MAX_VER {
                    if let Ok((target, staged)) = begin_stage(&running_rec, slot, offer_v) {
                        // Power cut after begin_stage before commit_stage
                        push(staged, running_rec.highest_ok);
                        // Full commit_stage
                        let committed = commit_stage(&staged, target, offer_v).unwrap();
                        push(committed, staged.highest_ok);
                    }
                }
            }
        }
    }

    assert!(visited.len() > 200, "too few reachable states explored: {}", visited.len());
    assert!(edges > 1_000);
    assert!(seen_last_resort, "BFS should reach last_resort state");
    assert!(seen_rollback_to_old, "BFS should reach rollback-to-good state");
}
