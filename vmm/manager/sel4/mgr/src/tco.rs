// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The chipset's hardware watchdog (Intel TCO), docs/TCO_WATCHDOG.md.
//!
//! A laptop target has a battery: a smart plug cannot power-cycle it, so a hung system must
//! reset itself. The manager arms the TCO timer at start (a long boot timeout), re-arms it with the
//! run timeout when its serving loop starts, and reloads it from that loop. If seL4 or the manager
//! hangs, the timer runs out twice and the chipset resets the machine; the loader then counts a
//! failed attempt of the slot (A/B).
//!
//! Register logic only: no seL4 here, so the same file is tested on the host (manager/seams) against
//! a model of the chipset. Offsets from the TCO I/O base (Linux `iTCO_wdt.c`, Intel PCH datasheets):
//!
//! | off | reg | used bits |
//! |---|---|---|
//! | 0x00 | TCO_RLD | write: reload the timer |
//! | 0x04 | TCO1_STS | 3 TIMEOUT (first expiry, write 1 to clear) |
//! | 0x06 | TCO2_STS | 1 SECOND_TO_STS (the reset came from us), 2 BOOT_STS (write 1 to clear) |
//! | 0x08 | TCO1_CNT | 11 TMR_HLT, 8 NMI_NOW (writing 1 toggles it: always written 0), 0 NO_REBOOT (version 6) |
//! | 0x12 | TCO_TMR | 9..0 timer value, ticks of 0.6 s |
//!
//! The timer resets the machine at its second expiry: reset after 2 × value × 0.6 s.
//! NO_REBOOT ("expiry does not reset") is where the chipset generation keeps it:
//! - version 2 (ICH9 of QEMU q35, C610/X99 of the Intel reference machine): bit 5 of GCS, memory at RCBA + 0x3410;
//! - version 6 (Cannon Lake PCH and later, the laptops of 2018+): bit 0 of TCO1_CNT;
//! - version 4/5 (Sunrise/Union Point, 2015-2017): behind the hidden P2SB bridge — not supported,
//!   the manager says so on screen (no watchdog) instead of pretending.
//!
//! Order of arming matters: QEMU's ICH9 timer runs from power-on with NO_REBOOT set, so its TIMEOUT
//! is long set; clearing NO_REBOOT first would reset at the next expiry, within 2.4 s. So: halt,
//! clear the status bits, set the value, reload, and only then clear NO_REBOOT and let it run.

pub const RLD: u16 = 0x00;
pub const STS1: u16 = 0x04;
pub const STS2: u16 = 0x06;
pub const CNT1: u16 = 0x08;
pub const TMR: u16 = 0x12;
/// The I/O window the manager is given: 32 ports from the TCO base.
pub const PORTS: u16 = 0x20;

pub const STS1_TIMEOUT: u16 = 1 << 3;
pub const STS2_SECOND_TO: u16 = 1 << 1;
pub const STS2_BOOT: u16 = 1 << 2;
pub const CNT1_HLT: u16 = 1 << 11;
pub const CNT1_NMI_NOW: u16 = 1 << 8;
pub const CNT1_NO_REBOOT_V6: u16 = 1 << 0;
pub const GCS_NO_REBOOT_V2: u32 = 1 << 5;
/// Offset of GCS in the RCBA block (version 2); the manager maps the page RCBA + 0x3000.
pub const GCS_OFF: u64 = 0x3410;

/// Ticks of the timer: 4..=0x3ff (values 0-3 are ignored by the chipset).
pub const MIN_TICKS: u64 = 4;
pub const MAX_TICKS: u64 = 0x3ff;
/// Seconds from the last reload to the reset that the build may ask for (2 × ticks × 0.6 s).
pub const MIN_TIMEOUT_S: u64 = 5;
pub const MAX_TIMEOUT_S: u64 = 1200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ver {
    V2,
    V6,
}

impl Ver {
    pub fn from_u64(v: u64) -> Option<Ver> {
        match v {
            2 => Some(Ver::V2),
            6 => Some(Ver::V6),
            _ => None,
        }
    }
}

/// The chipset as the manager reaches it: 16-bit ports from the TCO base and, for version 2, the
/// 32-bit GCS register. `None`: the access itself failed (no capability, a kernel error).
pub trait Io {
    fn in16(&mut self, off: u16) -> Option<u16>;
    fn out16(&mut self, off: u16, v: u16) -> Option<()>;
    fn gcs_read(&mut self) -> Option<u32>;
    fn gcs_write(&mut self, v: u32) -> Option<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmError {
    /// A port or GCS access failed.
    Io,
    /// The timeout is outside MIN_TIMEOUT_S..=MAX_TIMEOUT_S.
    Range,
    /// The timer value did not read back (no TCO at this base?).
    TimerReadback,
    /// NO_REBOOT stays set: the firmware locked it. A hang is then cured only by the power button.
    NoRebootLocked,
    /// TMR_HLT stays set: the timer does not run.
    HaltStuck,
}

impl ArmError {
    pub fn as_str(self) -> &'static str {
        match self {
            ArmError::Io => "port access failed",
            ArmError::Range => "timeout out of range",
            ArmError::TimerReadback => "timer value does not read back (no TCO at this base?)",
            ArmError::NoRebootLocked => "NO_REBOOT locked by the firmware",
            ArmError::HaltStuck => "timer does not start (TMR_HLT stuck)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Armed {
    pub ticks: u16,
    /// Milliseconds from a reload to the reset (2 × ticks × 600).
    pub reset_after_ms: u64,
    /// SECOND_TO_STS was set at arming: the previous boot ended by this watchdog (as far as the
    /// chipset keeps it over a reset).
    pub prev_by_watchdog: bool,
}

/// Where the chipset itself says the TCO is: PCI config of the LPC bridge 00:1f.0 (version 2:
/// PMBASE 0x40, RCBA 0xf0) or of the SMBus controller 00:1f.4 (version 6: TCOBASE 0x50, TCOCTL 0x54).
/// The build's base (from the inventory) must match it, or the manager does not touch the ports.
pub const LPC_BDF: u16 = 0x1f << 3;
pub const SMBUS_BDF: u16 = 0x1f << 3 | 4;
pub const LPC_PMBASE: u8 = 0x40;
pub const LPC_RCBA: u8 = 0xf0;
pub const SMBUS_TCOBASE: u8 = 0x50;
pub const SMBUS_TCOCTL: u8 = 0x54;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// TCO I/O base, and RCBA (version 2; 0 for version 6).
    At { base: u16, rcba: u64 },
    /// The firmware left the ACPI/TCO I/O range unset.
    NoBase,
    /// Version 2: RCBA (and with it GCS, the NO_REBOOT bit) is off.
    RcbaOff,
    /// Version 6: TCO_BASE_EN is clear.
    BaseOff,
}

/// Version 2: TCO = PMBASE (bits 15..7) + 0x60; RCBA = bits 31..14 when bit 0 (enable) is set.
pub fn found_v2(pmbase: u32, rcba: u32) -> Found {
    let pm = pmbase & 0xff80;
    if pm == 0 || pmbase == u32::MAX {
        return Found::NoBase;
    }
    if rcba & 1 == 0 || rcba == u32::MAX {
        return Found::RcbaOff;
    }
    Found::At { base: (pm + 0x60) as u16, rcba: u64::from(rcba & 0xffff_c000) }
}

/// Version 6: TCO = TCOBASE bits 15..5 when TCOCTL bit 8 (TCO_BASE_EN) is set.
pub fn found_v6(tcobase: u32, tcoctl: u32) -> Found {
    let b = tcobase & 0xffe0;
    if b == 0 || tcobase == u32::MAX {
        return Found::NoBase;
    }
    if tcoctl & (1 << 8) == 0 || tcoctl == u32::MAX {
        return Found::BaseOff;
    }
    Found::At { base: b as u16, rcba: 0 }
}

/// Ticks for a reset `timeout_s` seconds after the last reload, rounded down (never later).
pub fn ticks_for(timeout_s: u64) -> Option<u16> {
    if !(MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&timeout_s) {
        return None;
    }
    let t = timeout_s * 10 / 12;
    (MIN_TICKS..=MAX_TICKS).contains(&t).then_some(t as u16)
}

pub fn reset_after_ms(ticks: u16) -> u64 {
    u64::from(ticks) * 1200
}

fn cnt1<I: Io>(io: &mut I) -> Option<u16> {
    Some(io.in16(CNT1)? & !CNT1_NMI_NOW)
}

/// Stops the timer (TMR_HLT). Used before a re-arm and when arming fails half-way.
pub fn halt<I: Io>(io: &mut I) -> Option<()> {
    let c = cnt1(io)?;
    io.out16(CNT1, c | CNT1_HLT)
}

/// Arms the watchdog: reset `timeout_s` seconds (rounded down to 1.2 s) after the last reload.
pub fn arm<I: Io>(io: &mut I, ver: Ver, timeout_s: u64) -> Result<Armed, ArmError> {
    let ticks = ticks_for(timeout_s).ok_or(ArmError::Range)?;
    let r = arm_steps(io, ver, ticks);
    if r.is_err() {
        let _ = halt(io);
    }
    r
}

fn arm_steps<I: Io>(io: &mut I, ver: Ver, ticks: u16) -> Result<Armed, ArmError> {
    let io_err = || ArmError::Io;
    // 1. halt, so nothing below can race an expiry
    halt(io).ok_or_else(io_err)?;
    // 2. status: remember whether the last reset was ours, then clear (write 1 to clear)
    let sts2 = io.in16(STS2).ok_or_else(io_err)?;
    io.out16(STS1, STS1_TIMEOUT).ok_or_else(io_err)?;
    io.out16(STS2, STS2_SECOND_TO | STS2_BOOT).ok_or_else(io_err)?;
    // 3. the value
    let tmr = io.in16(TMR).ok_or_else(io_err)?;
    io.out16(TMR, (tmr & !0x3ff) | ticks).ok_or_else(io_err)?;
    if io.in16(TMR).ok_or_else(io_err)? & 0x3ff != ticks {
        return Err(ArmError::TimerReadback);
    }
    // 4. reload to the new value
    io.out16(RLD, 1).ok_or_else(io_err)?;
    // 5. let an expiry reset the machine
    match ver {
        Ver::V2 => {
            let g = io.gcs_read().ok_or_else(io_err)?;
            io.gcs_write(g & !GCS_NO_REBOOT_V2).ok_or_else(io_err)?;
            if io.gcs_read().ok_or_else(io_err)? & GCS_NO_REBOOT_V2 != 0 {
                return Err(ArmError::NoRebootLocked);
            }
        }
        Ver::V6 => {
            let c = cnt1(io).ok_or_else(io_err)?;
            io.out16(CNT1, c & !CNT1_NO_REBOOT_V6).ok_or_else(io_err)?;
            if cnt1(io).ok_or_else(io_err)? & CNT1_NO_REBOOT_V6 != 0 {
                return Err(ArmError::NoRebootLocked);
            }
        }
    }
    // 6. reload once more and run
    io.out16(RLD, 1).ok_or_else(io_err)?;
    io.out16(STS1, STS1_TIMEOUT).ok_or_else(io_err)?;
    let c = cnt1(io).ok_or_else(io_err)?;
    io.out16(CNT1, c & !CNT1_HLT).ok_or_else(io_err)?;
    if cnt1(io).ok_or_else(io_err)? & CNT1_HLT != 0 {
        return Err(ArmError::HaltStuck);
    }
    Ok(Armed { ticks, reset_after_ms: reset_after_ms(ticks), prev_by_watchdog: sts2 & STS2_SECOND_TO != 0 })
}

/// Reloads the timer (and clears a first expiry, should one have slipped in).
pub fn kick<I: Io>(io: &mut I) -> Option<()> {
    io.out16(RLD, 1)?;
    io.out16(STS1, STS1_TIMEOUT)
}

/// When to reload: four times per timeout, so one late turn of the loop never resets the machine.
/// `stop_at_ns` (test builds): from then on the loop stops reloading, to prove the reset.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    pub period_ns: u64,
    pub next_ns: u64,
    pub stop_at_ns: u64,
    pub stopped: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    No,
    Kick,
    /// The test stop: say it once, never reload again.
    Stop,
}

impl Schedule {
    pub fn new(now_ns: u64, armed: &Armed, stop_after_s: u64) -> Schedule {
        let period_ns = (armed.reset_after_ms * 1_000_000 / 4).max(1);
        let stop_at_ns = if stop_after_s == 0 { u64::MAX } else { now_ns.saturating_add(stop_after_s.saturating_mul(1_000_000_000)) };
        Schedule { period_ns, next_ns: now_ns.saturating_add(period_ns), stop_at_ns, stopped: false }
    }

    pub fn due(&mut self, now_ns: u64) -> Due {
        if self.stopped {
            return Due::No;
        }
        if now_ns >= self.stop_at_ns {
            self.stopped = true;
            return Due::Stop;
        }
        if now_ns < self.next_ns {
            return Due::No;
        }
        self.next_ns = now_ns.saturating_add(self.period_ns);
        Due::Kick
    }

    /// The loop's next wake-up for the watchdog (`u64::MAX`: none).
    pub fn next(&self) -> u64 {
        if self.stopped {
            u64::MAX
        } else {
            self.next_ns.min(self.stop_at_ns)
        }
    }
}
