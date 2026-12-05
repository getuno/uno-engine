// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A/B slot state (docs/AB_SLOTS.md).
//!
//! The internal disk has two system slots, A and B, and a small `uno-state` partition. On it, two
//! copies of a 512-byte record say which slot to boot and how each slot is doing. Both sides write
//! it:
//! - our EFI loader (B), before every boot: it takes an attempt off the slot it is about to boot
//!   ([`decide`]), and marks a slot bad when its image does not verify ([`image_failed`]);
//! - the manager (C), once the system it booted works: the slot is healthy ([`healthy`]); and when
//!   an update arrives, to stage it into the other slot ([`begin_stage`], [`commit_stage`]).
//!
//! A hang anywhere after the manager starts ends in a reset by the chipset watchdog
//! (docs/TCO_WATCHDOG.md). The attempt was already spent, nobody marked it healthy, so after
//! [`TRIES`] such boots the loader goes back to the other slot by itself.
//!
//! Why not an EFI variable: under seL4 the manager has no UEFI runtime services, so it could not
//! write one. The loader reads and writes the partition through Block I/O, the manager through its
//! NVMe driver.
//!
//! Torn writes: the record with sequence number n goes to copy n % 2 ([`copy_offset`]). A write
//! cut by power loss can only spoil the copy being written; the other one still holds n − 1, and
//! [`pick`] takes the valid copy with the highest n. A CRC-32 tells a torn copy from a whole one.
//! The CRC is not a defence against an attacker: whoever can write the disk can write the slots
//! too, and the signatures of the images (docs/IMAGE_SIGNING.md) are what stops that.
#![no_std]
#![forbid(unsafe_code)]

/// Bytes of one copy of the record.
pub const RECORD_LEN: usize = 512;
/// Copy k (0 or 1) starts at k × COPY_STRIDE bytes into the `uno-state` partition.
pub const COPY_STRIDE: u64 = 4096;
pub const MAGIC: [u8; 8] = *b"UNOABST1";
/// Boots a slot gets to prove itself (and, once healthy, consecutive unhealthy boots it survives).
pub const TRIES: u8 = 3;

const SLOT_OFF: usize = 32;
const SLOT_LEN: usize = 32;
const CRC_OFF: usize = RECORD_LEN - 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn index(self) -> usize {
        match self {
            Slot::A => 0,
            Slot::B => 1,
        }
    }
    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
    pub fn letter(self) -> char {
        match self {
            Slot::A => 'A',
            Slot::B => 'B',
        }
    }
    fn from_byte(b: u8) -> Option<Slot> {
        match b {
            0 => Some(Slot::A),
            1 => Some(Slot::B),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Nothing usable in the slot (never written, or being written).
    Empty,
    /// A new image, not yet healthy: it has `tries_left` boots to get there.
    Pending,
    /// Has been healthy; `tries_left` counts consecutive boots without a healthy mark.
    Good,
    /// Ran out of tries, or its image did not verify.
    Bad,
}

impl State {
    fn byte(self) -> u8 {
        match self {
            State::Empty => 0,
            State::Pending => 1,
            State::Good => 2,
            State::Bad => 3,
        }
    }
    fn from_byte(b: u8) -> Option<State> {
        match b {
            0 => Some(State::Empty),
            1 => Some(State::Pending),
            2 => Some(State::Good),
            3 => Some(State::Bad),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    /// The image version written into the slot (the signed header's `version`); 0 when empty.
    pub version: u64,
    pub state: State,
    pub tries_left: u8,
    /// The slot has been healthy at least once with this image.
    pub ok_once: bool,
    /// Boots of this slot, for the screen and the log (saturating).
    pub boots: u32,
    /// Why the slot went bad (loader or manager code; 0: none).
    pub last_fail: u32,
}

impl SlotInfo {
    pub const EMPTY: SlotInfo = SlotInfo { version: 0, state: State::Empty, tries_left: 0, ok_once: false, boots: 0, last_fail: 0 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    /// The slot the loader tries first.
    pub preferred: Slot,
    /// Highest image version that has been healthy on this machine: an update older than it is a
    /// rollback and is refused (docs/IMAGE_SIGNING.md §5).
    pub highest_ok: u64,
    pub slots: [SlotInfo; 2],
}

/// Where the copy for this sequence number goes, in bytes from the start of the partition.
pub fn copy_offset(seq: u64) -> u64 {
    (seq % 2) * COPY_STRIDE
}

/// CRC-32 (IEEE 802.3, reflected, as zlib): torn-write detection only.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

fn u64_at(b: &[u8; RECORD_LEN], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

fn u32_at(b: &[u8; RECORD_LEN], o: usize) -> u32 {
    let mut x = [0u8; 4];
    x.copy_from_slice(&b[o..o + 4]);
    u32::from_le_bytes(x)
}

impl Record {
    /// What the installer writes (to [`copy_offset`]`(1)`, and zeroes the other copy): the new
    /// image in A, not yet healthy, B empty.
    pub fn install(version: u64) -> Record {
        let a = SlotInfo { version, state: State::Pending, tries_left: TRIES, ..SlotInfo::EMPTY };
        Record { seq: 1, preferred: Slot::A, highest_ok: 0, slots: [a, SlotInfo::EMPTY] }
    }

    pub fn slot(&self, s: Slot) -> &SlotInfo {
        &self.slots[s.index()]
    }

    fn slot_mut(&mut self, s: Slot) -> &mut SlotInfo {
        &mut self.slots[s.index()]
    }

    /// Layout (little endian): 0 magic, 8 seq, 16 preferred (0 A, 1 B), 17..24 zero, 24 highest_ok,
    /// 32 and 64 the slots A and B (0 version u64, 8 state, 9 tries_left, 10 ok_once, 11 zero,
    /// 12 boots u32, 16 last_fail u32, 20..32 zero), 96..508 zero, 508 CRC-32 of bytes 0..508.
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut b = [0u8; RECORD_LEN];
        b[0..8].copy_from_slice(&MAGIC);
        b[8..16].copy_from_slice(&self.seq.to_le_bytes());
        b[16] = self.preferred.index() as u8;
        b[24..32].copy_from_slice(&self.highest_ok.to_le_bytes());
        for (i, s) in self.slots.iter().enumerate() {
            let o = SLOT_OFF + i * SLOT_LEN;
            b[o..o + 8].copy_from_slice(&s.version.to_le_bytes());
            b[o + 8] = s.state.byte();
            b[o + 9] = s.tries_left;
            b[o + 10] = u8::from(s.ok_once);
            b[o + 12..o + 16].copy_from_slice(&s.boots.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&s.last_fail.to_le_bytes());
        }
        let c = crc32(&b[..CRC_OFF]);
        b[CRC_OFF..].copy_from_slice(&c.to_le_bytes());
        b
    }

    /// One copy: `None` if torn, foreign, or breaking an invariant ([`Record::is_consistent`]).
    pub fn decode(b: &[u8; RECORD_LEN]) -> Option<Record> {
        if b[0..8] != MAGIC || crc32(&b[..CRC_OFF]) != u32_at(b, CRC_OFF) {
            return None;
        }
        if b[17..24].iter().any(|&x| x != 0) || b[SLOT_OFF + 2 * SLOT_LEN..CRC_OFF].iter().any(|&x| x != 0) {
            return None;
        }
        let preferred = Slot::from_byte(b[16])?;
        let mut slots = [SlotInfo::EMPTY; 2];
        for (i, s) in slots.iter_mut().enumerate() {
            let o = SLOT_OFF + i * SLOT_LEN;
            if b[o + 11] != 0 || b[o + 20..o + 32].iter().any(|&x| x != 0) || b[o + 10] > 1 {
                return None;
            }
            *s = SlotInfo {
                version: u64_at(b, o),
                state: State::from_byte(b[o + 8])?,
                tries_left: b[o + 9],
                ok_once: b[o + 10] == 1,
                boots: u32_at(b, o + 12),
                last_fail: u32_at(b, o + 16),
            };
        }
        let r = Record { seq: u64_at(b, 8), preferred, highest_ok: u64_at(b, 24), slots };
        r.is_consistent().then_some(r)
    }

    /// Invariants every record written by this crate keeps: tries within TRIES; an empty slot is
    /// all zero but its counters; a good slot has been healthy and its version is ≤ highest_ok; a
    /// bad slot has no tries left; seq ≥ 1.
    pub fn is_consistent(&self) -> bool {
        self.seq >= 1
            && self.slots.iter().all(|s| {
                s.tries_left <= TRIES
                    && match s.state {
                        State::Empty => s.version == 0 && s.tries_left == 0 && !s.ok_once,
                        State::Pending => true,
                        State::Good => s.ok_once && s.version <= self.highest_ok,
                        State::Bad => s.tries_left == 0,
                    }
            })
    }

    fn bump(mut self) -> Record {
        self.seq = self.seq.saturating_add(1);
        self
    }
}

/// The record to trust: the valid copy with the higher sequence number (`None`: neither is valid —
/// the loader shows that on screen and boots nothing).
pub fn pick(copy0: &[u8; RECORD_LEN], copy1: &[u8; RECORD_LEN]) -> Option<Record> {
    match (Record::decode(copy0), Record::decode(copy1)) {
        (Some(a), Some(b)) => Some(if b.seq > a.seq { b } else { a }),
        (a, b) => a.or(b),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    /// Write `record` to [`copy_offset`]`(record.seq)` and flush it, THEN read the slot's image
    /// into memory, verify it with `uno_image::Policy::baked(target, min_version)` and require its
    /// header version to equal `version`; boot that very copy. On any verification failure:
    /// [`image_failed`], write, [`decide`] again.
    Slot { slot: Slot, record: Record, version: u64, min_version: u64, last_resort: bool },
    /// Neither slot can be booted: say so on screen with both slots' state, boot nothing.
    Nothing,
}

fn usable(s: &SlotInfo) -> bool {
    matches!(s.state, State::Pending | State::Good) && s.tries_left > 0
}

/// The loader, every power-on: which slot, with the attempt already taken off.
///
/// 1. A pending or good slot with no tries left becomes bad.
/// 2. The preferred slot, else the other one, if usable: one try less, it becomes preferred.
///    A pending image must not be older than `highest_ok`; a good one was accepted before.
/// 3. Neither usable: the slot that has been healthy with the highest version, as a last resort,
///    without taking a try (a bad update must not leave the machine dead when the old image
///    worked, e.g. after a bad network day). It is marked so on screen.
/// 4. Nothing ever worked: [`Boot::Nothing`].
pub fn decide(r: &Record) -> Boot {
    let mut r = *r;
    for s in r.slots.iter_mut() {
        if matches!(s.state, State::Pending | State::Good) && s.tries_left == 0 {
            s.state = State::Bad;
        }
    }
    for s in [r.preferred, r.preferred.other()] {
        let info = *r.slot(s);
        if usable(&info) {
            let min_version = if info.state == State::Pending { r.highest_ok } else { 0 };
            let m = r.slot_mut(s);
            m.tries_left -= 1;
            m.boots = m.boots.saturating_add(1);
            r.preferred = s;
            return Boot::Slot { slot: s, record: r.bump(), version: info.version, min_version, last_resort: false };
        }
    }
    let worked = |s: Slot| r.slot(s).ok_once && r.slot(s).state != State::Empty;
    let last = match (worked(r.preferred), worked(r.preferred.other())) {
        (true, true) => Some(if r.slot(r.preferred.other()).version > r.slot(r.preferred).version { r.preferred.other() } else { r.preferred }),
        (true, false) => Some(r.preferred),
        (false, true) => Some(r.preferred.other()),
        (false, false) => None,
    };
    match last {
        Some(s) => {
            let version = r.slot(s).version;
            let m = r.slot_mut(s);
            m.boots = m.boots.saturating_add(1);
            r.preferred = s;
            Boot::Slot { slot: s, record: r.bump(), version, min_version: 0, last_resort: true }
        }
        None => Boot::Nothing,
    }
}

/// The loader: the slot's image did not verify (signature, hash, version, target). It is bad now,
/// whatever tries it had; write the result and [`decide`] again.
pub fn image_failed(r: &Record, s: Slot, code: u32) -> Record {
    let mut r = *r;
    let m = r.slot_mut(s);
    m.state = State::Bad;
    m.tries_left = 0;
    m.ok_once = false;
    m.last_fail = code;
    r.bump()
}

/// The manager, once the system it was booted from works (criteria: docs/AB_SLOTS.md §4): the
/// running slot is good, its tries are full again, and its version counts for rollback
/// protection. `None`: nothing to write (already so) or nothing that can be marked (an empty
/// slot: the loader never boots one).
pub fn healthy(r: &Record, running: Slot) -> Option<Record> {
    let mut r = *r;
    let cur = *r.slot(running);
    if cur.state == State::Empty {
        return None;
    }
    if cur.state == State::Good && cur.tries_left == TRIES && r.highest_ok >= cur.version {
        return None;
    }
    let m = r.slot_mut(running);
    m.state = State::Good;
    m.tries_left = TRIES;
    m.ok_once = true;
    m.last_fail = 0;
    r.highest_ok = r.highest_ok.max(cur.version);
    Some(r.bump())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageError {
    /// The running slot is not good yet: overwriting the other slot would lose the way back.
    RunningNotGood,
    /// The update is older than the highest version that has been healthy here.
    Rollback,
    /// commit without begin: the target slot was not emptied first.
    NotBegun,
}

impl StageError {
    pub fn as_str(self) -> &'static str {
        match self {
            StageError::RunningNotGood => "the running slot is not healthy yet",
            StageError::Rollback => "older than the highest healthy version",
            StageError::NotBegun => "target slot not emptied before writing",
        }
    }
}

/// The manager, before writing an update's bytes: the other slot becomes empty (write this record
/// first, so a power loss mid-copy never leaves a half-written image labelled good). The update's
/// version is checked here too, so nothing is erased for an update that would be refused.
pub fn begin_stage(r: &Record, running: Slot, version: u64) -> Result<(Slot, Record), StageError> {
    if r.slot(running).state != State::Good {
        return Err(StageError::RunningNotGood);
    }
    if version < r.highest_ok {
        return Err(StageError::Rollback);
    }
    let target = running.other();
    let mut r = *r;
    *r.slot_mut(target) = SlotInfo { boots: r.slot(target).boots, ..SlotInfo::EMPTY };
    r.preferred = running;
    Ok((target, r.bump()))
}

/// The manager, after the image is written AND read back and verified in full: the slot is pending
/// with full tries and preferred; reboot to try it.
pub fn commit_stage(r: &Record, target: Slot, version: u64) -> Result<Record, StageError> {
    if r.slot(target).state != State::Empty {
        return Err(StageError::NotBegun);
    }
    if r.slot(target.other()).state != State::Good {
        return Err(StageError::RunningNotGood);
    }
    if version < r.highest_ok {
        return Err(StageError::Rollback);
    }
    let mut r = *r;
    let boots = r.slot(target).boots;
    *r.slot_mut(target) = SlotInfo { version, state: State::Pending, tries_left: TRIES, ok_once: false, boots, last_fail: 0 };
    r.preferred = target;
    Ok(r.bump())
}

#[cfg(test)]
mod tests;
