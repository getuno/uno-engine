// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-ctl 1.6 (docs/GUEST_TIME.md): the machine's RTC (MC146818, I/O ports 0x70/0x71) as the
//! manager reads it once at start, for the service VM's clock (its VMM's RTC shows that time plus
//! what passed since; the service VM's Linux sets its clock from it at boot). The VMs of uno-ctl get
//! their time from the client (`CREATE.wall_clock_ns`), not from here.
//!
//! Pure: the registers in, Unix seconds out. Host tests and the Kani proof live in manager/seams
//! (the same file, `#[path]`).

/// Register numbers of the MC146818 (the CMOS index written to port 0x70).
pub const REG_SECONDS: u8 = 0x0;
pub const REG_MINUTES: u8 = 0x2;
pub const REG_HOURS: u8 = 0x4;
pub const REG_DAY: u8 = 0x7;
pub const REG_MONTH: u8 = 0x8;
pub const REG_YEAR: u8 = 0x9;
pub const REG_A: u8 = 0xA;
pub const REG_B: u8 = 0xB;
/// Register A bit 7: an update is in progress (the time registers may be inconsistent).
pub const A_UIP: u8 = 0x80;
/// Register B bit 2: binary, not BCD. Bit 1: 24-hour, not 12-hour (then hours bit 7 = PM).
pub const B_BINARY: u8 = 0x04;
pub const B_24H: u8 = 0x02;

/// What the time registers held: seconds, minutes, hours, day of month, month, year (two digits)
/// as read, and register B (their format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRegs {
    pub sec: u8,
    pub min: u8,
    pub hour: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    pub b: u8,
}

/// Seconds of 2000-01-01T00:00:00Z: the RTC's two-digit year is taken as 20YY.
#[allow(dead_code)] // the bounds of the tests and proofs (manager/seams)
pub const Y2000: u64 = 946_684_800;
/// Seconds of 2100-01-01T00:00:00Z: nothing at or past it comes out of `unix_seconds`.
pub const Y2100: u64 = 4_102_444_800;

fn bcd(v: u8) -> Option<u8> {
    let (hi, lo) = (v >> 4, v & 0xf);
    (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
}

/// Days from 1970-01-01 to `y`-`m`-`d` (proleptic Gregorian; H. Hinnant's `days_from_civil`), for
/// 2000 <= y <= 2099, 1 <= m <= 12, 1 <= d <= 31: no negative intermediate in that range.
pub fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Unix seconds of what the RTC says (UTC, years 2000..2099), or `None` where a register holds no
/// valid value in the format register B names (a broken or unset clock).
pub fn unix_seconds(r: RtcRegs) -> Option<u64> {
    let conv = |v: u8| if r.b & B_BINARY != 0 { Some(v) } else { bcd(v) };
    let sec = u64::from(conv(r.sec)?);
    let min = u64::from(conv(r.min)?);
    let hour = if r.b & B_24H != 0 {
        u64::from(conv(r.hour)?)
    } else {
        // 12-hour: 12 AM is 0 h, 12 PM is 12 h
        let h = u64::from(conv(r.hour & 0x7f)?);
        if h == 0 || h > 12 {
            return None;
        }
        h % 12 + if r.hour & 0x80 != 0 { 12 } else { 0 }
    };
    let day = u64::from(conv(r.day)?);
    let month = u64::from(conv(r.month)?);
    let year = 2000 + u64::from(conv(r.year)?);
    if sec > 59 || min > 59 || hour > 23 || year > 2099 || !(1..=12).contains(&month) {
        return None;
    }
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec)
}
