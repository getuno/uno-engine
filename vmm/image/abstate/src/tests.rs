// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
extern crate std;
use super::*;
use std::vec::Vec;

#[path = "exhaustive_tests.rs"]
mod exhaustive_tests;

/// The `uno-state` partition: two copies.
#[derive(Clone)]
struct Disk {
    copies: [[u8; RECORD_LEN]; 2],
    writes: u32,
    /// The write with this number is cut by a power loss: its copy is left torn.
    cut_at: Option<u32>,
}

impl Disk {
    fn installed(version: u64) -> Disk {
        let mut d = Disk { copies: [[0; RECORD_LEN]; 2], writes: 0, cut_at: None };
        d.write(&Record::install(version)).unwrap();
        d
    }
    /// Err(()): the power went out during this write.
    fn write(&mut self, r: &Record) -> Result<(), ()> {
        assert!(r.is_consistent(), "{r:?}");
        let k = (copy_offset(r.seq) / COPY_STRIDE) as usize;
        self.writes += 1;
        if self.cut_at == Some(self.writes) {
            let mut torn = r.encode();
            torn[100..].fill(0xA5); // half a write
            self.copies[k] = torn;
            return Err(());
        }
        self.copies[k] = r.encode();
        Ok(())
    }
    fn record(&self) -> Option<Record> {
        pick(&self.copies[0], &self.copies[1])
    }
}

/// What is really in a slot: the image's version, whether it verifies, whether the system on it
/// works (reaches "healthy"), or hangs (the watchdog resets the machine).
#[derive(Clone, Copy, Debug)]
struct Image {
    version: u64,
    verifies: bool,
    works: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Healthy(Slot),
    Hung(Slot),
    LastResort(Slot, bool),
    Nothing,
    PowerCut,
}

/// One power-on: the loader as docs/AB_SLOTS.md §3 says, then the manager.
fn power_on(d: &mut Disk, img: &[Option<Image>; 2]) -> Outcome {
    let Some(mut r) = d.record() else { return Outcome::Nothing };
    for _ in 0..3 {
        match decide(&r) {
            Boot::Nothing => return Outcome::Nothing,
            Boot::Slot { slot, record, version, min_version, last_resort } => {
                if d.write(&record).is_err() {
                    return Outcome::PowerCut;
                }
                r = record;
                let ok = img[slot.index()].filter(|i| i.verifies && i.version == version && i.version >= min_version);
                let Some(i) = ok else {
                    r = image_failed(&r, slot, 7);
                    if d.write(&r).is_err() {
                        return Outcome::PowerCut;
                    }
                    continue;
                };
                if !i.works {
                    return if last_resort { Outcome::LastResort(slot, false) } else { Outcome::Hung(slot) };
                }
                if let Some(h) = healthy(&r, slot) {
                    if d.write(&h).is_err() {
                        return Outcome::PowerCut;
                    }
                }
                return if last_resort { Outcome::LastResort(slot, true) } else { Outcome::Healthy(slot) };
            }
        }
    }
    panic!("the loader looped more than twice")
}

/// The manager stages an update from the running slot: begin, copy the bytes, commit.
fn update(d: &mut Disk, img: &mut [Option<Image>; 2], running: Slot, new: Image) -> Result<(), StageError> {
    let r = d.record().unwrap();
    let (target, r) = begin_stage(&r, running, new.version)?;
    if d.write(&r).is_err() {
        return Ok(());
    }
    img[target.index()] = Some(new); // the bytes, written and read back
    let r = commit_stage(&r, target, new.version)?;
    let _ = d.write(&r);
    Ok(())
}

const fn good(version: u64) -> Image {
    Image { version, verifies: true, works: true }
}

#[test]
fn crc_is_the_zlib_one_and_copies_alternate() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!((copy_offset(1), copy_offset(2), copy_offset(3)), (COPY_STRIDE, 0, COPY_STRIDE));
}

#[test]
fn install_boot_healthy_update_works() {
    let mut img = [Some(good(1)), None];
    let mut d = Disk::installed(1);
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
    let r = d.record().unwrap();
    assert_eq!((r.slot(Slot::A).state, r.slot(Slot::A).tries_left, r.highest_ok), (State::Good, TRIES, 1));
    // next boots stay on A and keep its tries full
    for _ in 0..5 {
        assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
    }
    assert_eq!(d.record().unwrap().slot(Slot::A).tries_left, TRIES);

    update(&mut d, &mut img, Slot::A, good(2)).unwrap();
    let r = d.record().unwrap();
    assert_eq!((r.preferred, r.slot(Slot::B).state, r.slot(Slot::B).version), (Slot::B, State::Pending, 2));
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::B));
    let r = d.record().unwrap();
    assert_eq!((r.slot(Slot::B).state, r.highest_ok, r.slot(Slot::A).state), (State::Good, 2, State::Good));
}

#[test]
fn a_hanging_update_rolls_back_after_three_boots() {
    let mut img = [Some(good(1)), None];
    let mut d = Disk::installed(1);
    power_on(&mut d, &img);
    update(&mut d, &mut img, Slot::A, Image { version: 2, verifies: true, works: false }).unwrap();
    for _ in 0..TRIES {
        assert_eq!(power_on(&mut d, &img), Outcome::Hung(Slot::B));
    }
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
    let r = d.record().unwrap();
    assert_eq!((r.preferred, r.slot(Slot::B).state, r.highest_ok), (Slot::A, State::Bad, 1));
    // and it stays on A
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
    // the next update goes into B again
    update(&mut d, &mut img, Slot::A, good(3)).unwrap();
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::B));
}

#[test]
fn an_image_that_does_not_verify_costs_no_boot() {
    let mut img = [Some(good(1)), None];
    let mut d = Disk::installed(1);
    power_on(&mut d, &img);
    update(&mut d, &mut img, Slot::A, Image { version: 2, verifies: false, works: true }).unwrap();
    // the same power-on falls back to A
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
    let r = d.record().unwrap();
    assert_eq!((r.slot(Slot::B).state, r.slot(Slot::B).last_fail, r.slot(Slot::B).ok_once), (State::Bad, 7, false));
    // the version in the slot is not the one staged (a swapped disk): also refused
    let mut img2 = img;
    update(&mut d, &mut img2, Slot::A, good(5)).unwrap();
    img2[1] = Some(good(4));
    assert_eq!(power_on(&mut d, &img2), Outcome::Healthy(Slot::A));
}

#[test]
fn a_good_slot_that_starts_hanging_hands_over_to_the_other() {
    let mut img = [Some(good(1)), None];
    let mut d = Disk::installed(1);
    power_on(&mut d, &img);
    update(&mut d, &mut img, Slot::A, good(2)).unwrap();
    power_on(&mut d, &img); // B healthy
    img[1].as_mut().unwrap().works = false; // e.g. its data went bad
    for _ in 0..TRIES {
        assert_eq!(power_on(&mut d, &img), Outcome::Hung(Slot::B));
    }
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
}

#[test]
fn when_both_fail_the_last_healthy_image_still_boots() {
    let mut img = [Some(good(1)), None];
    let mut d = Disk::installed(1);
    power_on(&mut d, &img);
    update(&mut d, &mut img, Slot::A, Image { version: 2, verifies: true, works: false }).unwrap();
    img[0].as_mut().unwrap().works = false; // and A hangs too (a bad day on the network, say)
    for _ in 0..TRIES {
        assert_eq!(power_on(&mut d, &img), Outcome::Hung(Slot::B));
    }
    for _ in 0..TRIES {
        assert_eq!(power_on(&mut d, &img), Outcome::Hung(Slot::A));
    }
    // B never worked; A did: A boots, marked as the last resort, takes no try
    assert_eq!(power_on(&mut d, &img), Outcome::LastResort(Slot::A, false));
    assert_eq!(power_on(&mut d, &img), Outcome::LastResort(Slot::A, false));
    // the day is over: A works again and is good with full tries
    img[0].as_mut().unwrap().works = true;
    assert_eq!(power_on(&mut d, &img), Outcome::LastResort(Slot::A, true));
    assert_eq!(power_on(&mut d, &img), Outcome::Healthy(Slot::A));
    assert_eq!(d.record().unwrap().slot(Slot::A).tries_left, TRIES);
}

#[test]
fn an_install_that_never_works_ends_in_nothing() {
    let img = [Some(Image { version: 1, verifies: true, works: false }), None];
    let mut d = Disk::installed(1);
    for _ in 0..TRIES {
        assert_eq!(power_on(&mut d, &img), Outcome::Hung(Slot::A));
    }
    assert_eq!(power_on(&mut d, &img), Outcome::Nothing);
    // and a disk with no valid copy: nothing either
    let mut z = Disk { copies: [[0; RECORD_LEN]; 2], writes: 0, cut_at: None };
    assert_eq!(power_on(&mut z, &img), Outcome::Nothing);
}

#[test]
fn staging_is_refused_from_an_unproven_slot_for_an_older_version_and_without_begin() {
    let mut d = Disk::installed(1);
    let r = d.record().unwrap();
    assert_eq!(begin_stage(&r, Slot::A, 2), Err(StageError::RunningNotGood)); // A not healthy yet
    let img = [Some(good(5)), None];
    let mut d5 = Disk::installed(5);
    power_on(&mut d5, &img);
    let r = d5.record().unwrap();
    assert_eq!(begin_stage(&r, Slot::A, 4), Err(StageError::Rollback));
    assert!(begin_stage(&r, Slot::A, 5).is_ok()); // the same version: a reinstall
    assert_eq!(commit_stage(&r, Slot::A, 6), Err(StageError::NotBegun)); // A is not empty
    let (t, b) = begin_stage(&r, Slot::A, 6).unwrap();
    assert_eq!(commit_stage(&b, t, 4), Err(StageError::Rollback));
    assert!(commit_stage(&b, t, 6).is_ok());
    let _ = d.write(&r);
}

#[test]
fn healthy_twice_writes_once() {
    let img = [Some(good(1)), None];
    let mut d = Disk::installed(1);
    power_on(&mut d, &img);
    let r = d.record().unwrap();
    assert_eq!(healthy(&r, Slot::A), None);
    assert_eq!(healthy(&r, Slot::B), None); // empty
}

/// A power cut at every single write of a long life: after each, the machine still comes up on an
/// image that works, and the state is never lost.
#[test]
fn a_power_cut_at_any_write_never_loses_the_way_back() {
    let life = |d: &mut Disk| -> (Vec<Outcome>, [Option<Image>; 2]) {
        let mut img = [Some(good(1)), None];
        let mut out = Vec::new();
        out.push(power_on(d, &img));
        out.push(power_on(d, &img));
        let run = |d: &Disk| d.record().unwrap().preferred;
        let r = run(d);
        if d.record().unwrap().slot(r).state == State::Good {
            let _ = update(d, &mut img, r, Image { version: 2, verifies: true, works: false });
        }
        for _ in 0..6 {
            out.push(power_on(d, &img));
        }
        let r = run(d);
        if d.record().unwrap().slot(r).state == State::Good {
            let _ = update(d, &mut img, r, good(3));
        }
        for _ in 0..3 {
            out.push(power_on(d, &img));
        }
        (out, img)
    };
    let mut clean = Disk::installed(1);
    let total = {
        life(&mut clean);
        clean.writes
    };
    assert!(total > 10);
    for cut in 2..=total {
        let mut d = Disk::installed(1);
        d.cut_at = Some(cut);
        let (mut out, img) = life(&mut d);
        assert!(d.record().is_some(), "cut at write {cut}: no valid copy left");
        assert!(!out.contains(&Outcome::Nothing), "cut at write {cut}: {out:?}");
        // one more power-on, no cut: where the life left the machine
        d.cut_at = None;
        out.push(power_on(&mut d, &img));
        let last = out.last().unwrap();
        assert!(matches!(last, Outcome::Healthy(_)), "cut at write {cut}: ends {last:?} ({out:?})");
    }
}

#[test]
fn decode_refuses_torn_and_malformed_copies() {
    let mut r = Record::install(3);
    r.slots[1] = SlotInfo { version: 2, state: State::Good, tries_left: 2, ok_once: true, boots: 9, last_fail: 0 };
    r.highest_ok = 2;
    let b = r.encode();
    assert_eq!(Record::decode(&b), Some(r));
    // every single bit flipped: refused
    for i in 0..RECORD_LEN * 8 {
        let mut x = b;
        x[i / 8] ^= 1 << (i % 8);
        assert_eq!(Record::decode(&x), None, "bit {i}");
    }
    // valid CRC but a broken field: refused
    let fix = |mut x: [u8; RECORD_LEN]| {
        let c = crc32(&x[..RECORD_LEN - 4]);
        x[RECORD_LEN - 4..].copy_from_slice(&c.to_le_bytes());
        x
    };
    let field = |off: usize, v: u8| {
        let mut x = b;
        x[off] = v;
        Record::decode(&fix(x))
    };
    assert_eq!(field(16, 2), None); // preferred
    assert_eq!(field(20, 1), None); // reserved
    assert_eq!(field(32 + 8, 4), None); // state
    assert_eq!(field(32 + 9, TRIES + 1), None); // tries
    assert_eq!(field(32 + 10, 2), None); // ok_once
    assert_eq!(field(32 + 11, 1), None); // reserved
    assert_eq!(field(32 + 25, 1), None); // reserved in the slot
    assert_eq!(field(200, 1), None); // reserved tail
    assert_eq!(field(0, b'X'), None); // magic
    // invariants: a good slot above highest_ok, a bad slot with tries, a non-empty empty slot, seq 0
    assert_eq!(field(64, 3), None); // B version 3 > highest_ok 2
    let mut bad = r;
    bad.slots[1].state = State::Bad;
    assert_eq!(Record::decode(&bad.encode()), None);
    let mut e = r;
    e.slots[1] = SlotInfo { version: 1, ..SlotInfo::EMPTY };
    assert_eq!(Record::decode(&e.encode()), None);
    let mut s0 = r;
    s0.seq = 0;
    assert_eq!(Record::decode(&s0.encode()), None);
    // pick: the higher valid seq; a torn copy is skipped
    let mut newer = r;
    newer.seq = 2;
    assert_eq!(pick(&r.encode(), &newer.encode()).unwrap().seq, 2);
    assert_eq!(pick(&newer.encode(), &r.encode()).unwrap().seq, 2);
    let mut torn = newer.encode();
    torn[300] = 1;
    assert_eq!(pick(&torn, &r.encode()).unwrap().seq, 1);
}

/// Random records (valid ones and random bytes): every decision keeps the invariants, encodes to
/// what decodes back, and never panics.
#[test]
fn every_decision_keeps_the_invariants() {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let check = |r: &Record| {
        assert!(r.is_consistent(), "{r:?}");
        assert_eq!(Record::decode(&r.encode()), Some(*r));
    };
    let mut seen = [0u32; 4];
    for _ in 0..200_000 {
        let mut b = [0u8; RECORD_LEN];
        b[..8].copy_from_slice(&MAGIC);
        b[8..16].copy_from_slice(&(rnd() % 1000 + 1).to_le_bytes());
        b[16] = (rnd() % 2) as u8;
        b[24..32].copy_from_slice(&(rnd() % 6).to_le_bytes());
        for i in 0..2 {
            let o = 32 + i * 32;
            b[o..o + 8].copy_from_slice(&(rnd() % 6).to_le_bytes());
            b[o + 8] = (rnd() % 4) as u8;
            b[o + 9] = (rnd() % u64::from(TRIES + 1)) as u8;
            b[o + 10] = (rnd() % 2) as u8;
            b[o + 12..o + 16].copy_from_slice(&(rnd() as u32).to_le_bytes());
        }
        let c = crc32(&b[..RECORD_LEN - 4]);
        b[RECORD_LEN - 4..].copy_from_slice(&c.to_le_bytes());
        let Some(r) = Record::decode(&b) else { continue };
        match decide(&r) {
            Boot::Slot { slot, record, version, min_version, last_resort } => {
                check(&record);
                seen[usize::from(last_resort)] += 1;
                assert_eq!(record.seq, r.seq + 1);
                assert_eq!(record.preferred, slot);
                assert_eq!(record.slot(slot).version, version);
                assert!(record.slot(slot).state != State::Empty);
                if !last_resort {
                    assert_eq!(record.slot(slot).tries_left + 1, r.slot(slot).tries_left);
                    if record.slot(slot).state == State::Pending {
                        assert_eq!(min_version, r.highest_ok);
                    }
                } else {
                    assert!(record.slot(slot).ok_once);
                }
                let f = image_failed(&record, slot, 1);
                check(&f);
                if let Some(h) = healthy(&record, slot) {
                    check(&h);
                    assert_eq!(h.slot(slot).state, State::Good);
                }
            }
            Boot::Nothing => {
                seen[2] += 1;
                assert!(r.slots.iter().all(|s| !s.ok_once || s.state == State::Empty));
                assert!(r.slots.iter().all(|s| !usable(s)));
            }
        }
        for run in [Slot::A, Slot::B] {
            let v = rnd() % 7;
            if let Ok((t, b2)) = begin_stage(&r, run, v) {
                check(&b2);
                assert_eq!(t, run.other());
                let c2 = commit_stage(&b2, t, v).unwrap();
                check(&c2);
                assert_eq!((c2.preferred, c2.slot(t).state, c2.slot(run).state), (t, State::Pending, State::Good));
            }
        }
        seen[3] += 1;
    }
    assert!(seen.iter().all(|&n| n > 100), "{seen:?}");
}
