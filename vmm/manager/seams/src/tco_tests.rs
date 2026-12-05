// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The TCO register sequence (sel4/mgr/src/tco.rs) against a model of the chipset that behaves like
//! QEMU's ICH9 (hw/acpi/tco.c) and the PCH datasheets: the timer counts ticks of 0.6 s, the first
//! expiry sets TIMEOUT and reloads, an expiry with TIMEOUT still set is the second one: SECOND_TO_STS,
//! and a reset unless NO_REBOOT. `per_access` ticks pass on every register access, so an arming
//! order that leaves a window (NO_REBOOT clear while an old TIMEOUT is set and the timer runs) resets.
use super::tco::*;

struct Chip {
    ver: Ver,
    counter: u16,
    tmr: u16,
    cnt1: u16,
    sts1: u16,
    sts2: u16,
    gcs: u32,
    /// the firmware locked NO_REBOOT: clears are ignored
    locked: bool,
    /// nothing at this base: reads all ones, writes go nowhere
    absent: bool,
    per_access: u32,
    resets: u32,
    nmi_now_written: bool,
}

impl Chip {
    /// QEMU q35 at power-on: running, value 4, NO_REBOOT set, TIMEOUT long set.
    fn qemu(ver: Ver) -> Chip {
        Chip {
            ver,
            counter: 1,
            tmr: 4,
            cnt1: if ver == Ver::V6 { CNT1_NO_REBOOT_V6 } else { 0 },
            sts1: STS1_TIMEOUT,
            sts2: STS2_SECOND_TO,
            gcs: if ver == Ver::V2 { GCS_NO_REBOOT_V2 } else { 0 },
            locked: false,
            absent: false,
            per_access: 0,
            resets: 0,
            nmi_now_written: false,
        }
    }
    fn no_reboot(&self) -> bool {
        match self.ver {
            Ver::V2 => self.gcs & GCS_NO_REBOOT_V2 != 0,
            Ver::V6 => self.cnt1 & CNT1_NO_REBOOT_V6 != 0,
        }
    }
    fn tick(&mut self) {
        if self.cnt1 & CNT1_HLT != 0 {
            return;
        }
        self.counter = self.counter.saturating_sub(1);
        if self.counter > 0 {
            return;
        }
        if self.sts1 & STS1_TIMEOUT != 0 {
            self.sts2 |= STS2_SECOND_TO;
            if !self.no_reboot() {
                self.resets += 1;
            }
        }
        self.sts1 |= STS1_TIMEOUT;
        self.counter = self.tmr & 0x3ff;
    }
    fn advance(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.tick();
        }
    }
}

impl Io for Chip {
    fn in16(&mut self, off: u16) -> Option<u16> {
        self.advance(self.per_access);
        if self.absent {
            return Some(0xffff);
        }
        Some(match off {
            RLD => self.counter,
            STS1 => self.sts1,
            STS2 => self.sts2,
            CNT1 => self.cnt1,
            TMR => self.tmr,
            _ => panic!("read of an unknown TCO register {off:#x}"),
        })
    }
    fn out16(&mut self, off: u16, v: u16) -> Option<()> {
        self.advance(self.per_access);
        if self.absent {
            return Some(());
        }
        match off {
            RLD => self.counter = self.tmr & 0x3ff,
            STS1 => self.sts1 &= !v,
            STS2 => self.sts2 &= !v,
            CNT1 => {
                if v & CNT1_NMI_NOW != 0 {
                    self.nmi_now_written = true;
                }
                let keep = if self.locked { self.cnt1 & CNT1_NO_REBOOT_V6 } else { 0 };
                self.cnt1 = if self.locked { (v & !CNT1_NO_REBOOT_V6) | keep } else { v };
            }
            TMR => self.tmr = v,
            _ => panic!("write of an unknown TCO register {off:#x}"),
        }
        Some(())
    }
    fn gcs_read(&mut self) -> Option<u32> {
        assert_eq!(self.ver, Ver::V2, "GCS is version 2 only");
        Some(if self.absent { !0 } else { self.gcs })
    }
    fn gcs_write(&mut self, v: u32) -> Option<()> {
        assert_eq!(self.ver, Ver::V2, "GCS is version 2 only");
        if !self.absent && !self.locked {
            self.gcs = v;
        }
        Some(())
    }
}

fn armed_ok(c: &Chip, ticks: u16) {
    assert_eq!(c.resets, 0, "reset while arming");
    assert!(!c.no_reboot());
    assert_eq!(c.cnt1 & CNT1_HLT, 0, "not running");
    assert_eq!(c.tmr & 0x3ff, ticks);
    assert_eq!(c.sts1 & STS1_TIMEOUT, 0);
    assert!(!c.nmi_now_written, "NMI_NOW written as 1");
}

#[test]
fn ticks_cover_the_range_and_never_reset_later_than_asked() {
    assert_eq!(ticks_for(4), None);
    assert_eq!(ticks_for(5), Some(4));
    assert_eq!(ticks_for(30), Some(25));
    assert_eq!(ticks_for(1200), Some(1000));
    assert_eq!(ticks_for(1201), None);
    for s in MIN_TIMEOUT_S..=MAX_TIMEOUT_S {
        let t = ticks_for(s).unwrap();
        assert!(reset_after_ms(t) <= s * 1000 && reset_after_ms(t) + 1200 > s * 1000, "{s} s");
    }
}

#[test]
fn arming_from_qemus_power_on_state_does_not_reset_even_with_slow_accesses() {
    for ver in [Ver::V2, Ver::V6] {
        for per_access in [0, 1, 2, 5] {
            let mut c = Chip::qemu(ver);
            c.per_access = per_access;
            let a = arm(&mut c, ver, 30).unwrap();
            assert_eq!(a.ticks, 25);
            assert_eq!(a.reset_after_ms, 30_000);
            assert!(a.prev_by_watchdog, "SECOND_TO_STS was set at power-on in this model");
            c.per_access = 0;
            armed_ok(&c, 25);
            assert_eq!(c.sts2 & STS2_SECOND_TO, 0);
        }
    }
}

#[test]
fn the_model_catches_a_wrong_order() {
    // clear NO_REBOOT first, as a naive driver would: QEMU's old TIMEOUT resets at the next expiry
    let mut c = Chip::qemu(Ver::V2);
    c.per_access = 1;
    let g = c.gcs_read().unwrap();
    c.gcs_write(g & !GCS_NO_REBOOT_V2).unwrap();
    c.out16(TMR, 25).unwrap();
    assert!(c.resets > 0, "the model must punish the window");
}

#[test]
fn reloads_keep_it_alive_and_silence_resets_on_time() {
    for ver in [Ver::V2, Ver::V6] {
        let mut c = Chip::qemu(ver);
        let a = arm(&mut c, ver, 30).unwrap();
        // the loop reloads 4 times per timeout: 25 ticks × 2 = 50 ticks to reset; every 12 ticks
        for _ in 0..200 {
            c.advance(12);
            kick(&mut c).unwrap();
        }
        assert_eq!(c.resets, 0);
        // no more reloads: reset after exactly 2 × ticks
        c.advance(2 * u32::from(a.ticks) - 1);
        assert_eq!(c.resets, 0, "too early");
        c.advance(1);
        assert_eq!(c.resets, 1, "not at 2 × ticks");
    }
}

#[test]
fn a_locked_no_reboot_is_reported_and_leaves_the_timer_halted() {
    for ver in [Ver::V2, Ver::V6] {
        let mut c = Chip::qemu(ver);
        c.locked = true;
        assert_eq!(arm(&mut c, ver, 30), Err(ArmError::NoRebootLocked));
        assert_ne!(c.cnt1 & CNT1_HLT, 0, "left running");
        c.advance(10_000);
        assert_eq!(c.resets, 0);
    }
}

#[test]
fn no_tco_at_the_base_is_reported() {
    let mut c = Chip::qemu(Ver::V2);
    c.absent = true;
    assert_eq!(arm(&mut c, Ver::V2, 30), Err(ArmError::TimerReadback));
    assert_eq!(arm(&mut c, Ver::V2, 4), Err(ArmError::Range));
}

#[test]
fn re_arming_with_another_timeout_works_while_running() {
    let mut c = Chip::qemu(Ver::V2);
    arm(&mut c, Ver::V2, 300).unwrap();
    c.advance(100);
    let a = arm(&mut c, Ver::V2, 10).unwrap();
    armed_ok(&c, 8);
    c.advance(2 * u32::from(a.ticks));
    assert_eq!(c.resets, 1);
}

#[test]
fn the_schedule_reloads_four_times_per_timeout_and_stops_once() {
    let a = Armed { ticks: 25, reset_after_ms: 30_000, prev_by_watchdog: false };
    let s0 = 1_000_000_000u64;
    let mut s = Schedule::new(s0, &a, 0);
    assert_eq!(s.period_ns, 7_500_000_000);
    assert_eq!(s.due(s0 + 7_499_999_999), Due::No);
    assert_eq!(s.due(s0 + 7_500_000_000), Due::Kick);
    assert_eq!(s.next(), s0 + 15_000_000_000);
    assert_eq!(s.stop_at_ns, u64::MAX);
    let mut t = Schedule::new(s0, &a, 90);
    assert_eq!(t.next(), s0 + 7_500_000_000);
    assert_eq!(t.due(s0 + 90_000_000_000), Due::Stop);
    assert_eq!(t.due(s0 + 99_000_000_000), Due::No);
    assert_eq!(t.next(), u64::MAX);
}

#[test]
fn the_chipset_says_where_its_tco_is() {
    // QEMU q35 + OVMF: PMBASE 0x601 (bit 0: I/O space), RCBA 0xfed1c001 (bit 0: enabled)
    assert_eq!(found_v2(0x601, 0xfed1_c001), Found::At { base: 0x660, rcba: 0xfed1_c000 });
    // the low bits of PMBASE and RCBA are not the address
    assert_eq!(found_v2(0x47f, 0xfed1_ffff), Found::At { base: 0x460, rcba: 0xfed1_c000 });
    assert_eq!(found_v2(0x1, 0xfed1_c001), Found::NoBase);
    assert_eq!(found_v2(u32::MAX, 0xfed1_c001), Found::NoBase); // no device at 00:1f.0
    assert_eq!(found_v2(0x601, 0xfed1_c000), Found::RcbaOff);
    assert_eq!(found_v2(0x601, u32::MAX), Found::RcbaOff);
    // Cannon Lake and later: TCOBASE 0x401 (bit 0: I/O), TCOCTL bit 8 TCO_BASE_EN
    assert_eq!(found_v6(0x401, 0x100), Found::At { base: 0x400, rcba: 0 });
    assert_eq!(found_v6(0x41f, 0x1ff), Found::At { base: 0x400, rcba: 0 });
    assert_eq!(found_v6(0x401, 0x0ff), Found::BaseOff);
    assert_eq!(found_v6(0x401, u32::MAX), Found::BaseOff);
    assert_eq!(found_v6(0x1f, 0x100), Found::NoBase);
    assert_eq!(found_v6(u32::MAX, 0x100), Found::NoBase);
}
