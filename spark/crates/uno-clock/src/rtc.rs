// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The CMOS real-time clock (MC146818 registers, I/O ports 0x70/0x71 on every x86 server and in
//! QEMU): read at boot, so the node has wall time of its own. Kept in UTC (Linux's default, QEMU's
//! `-rtc base=utc`); an RTC kept in local time is a step the gateway's readings correct by the
//! agreement rule ([`crate::follow`]), said on the console.
//!
//! What can go wrong and what happens: an update in progress (UIP) — waited out, and the read is
//! repeated until two in a row agree; a flat battery or an unset clock (a year before
//! [`YEAR_MIN`] or nonsense fields) — `None`, the node waits for the gateway as before.

/// Register numbers.
pub const SEC: u8 = 0x00;
pub const MIN: u8 = 0x02;
pub const HOUR: u8 = 0x04;
pub const DAY: u8 = 0x07;
pub const MONTH: u8 = 0x08;
pub const YEAR: u8 = 0x09;
pub const STATUS_A: u8 = 0x0a;
pub const STATUS_B: u8 = 0x0b;
/// The century register most firmware (and QEMU) keeps; ACPI's FADT names it, 0x32 in practice.
pub const CENTURY: u8 = 0x32;

/// Earlier than this the RTC was never set (or its battery is flat): not a time.
pub const YEAR_MIN: u64 = 2026;
pub const YEAR_MAX: u64 = 2099;

/// The fields as the chip holds them (BCD or binary, 12 or 24 h, per status B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Regs {
    pub sec: u8,
    pub min: u8,
    pub hour: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    pub century: u8,
    pub status_b: u8,
}

fn bcd(v: u8) -> Option<u64> {
    let (hi, lo) = (v >> 4, v & 0x0f);
    (hi <= 9 && lo <= 9).then_some(u64::from(hi) * 10 + u64::from(lo))
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian; H. Hinnant's `days_from_civil`).
pub fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// Unix seconds of what the chip holds, or `None` when it is not a time.
pub fn decode(r: Regs) -> Option<u64> {
    let binary = r.status_b & 0x04 != 0;
    let h24 = r.status_b & 0x02 != 0;
    let num = |v: u8| if binary { Some(u64::from(v)) } else { bcd(v) };
    let pm = !h24 && r.hour & 0x80 != 0;
    let (sec, min, day, month, yy) = (num(r.sec)?, num(r.min)?, num(r.day)?, num(r.month)?, num(r.year)?);
    let mut hour = num(r.hour & 0x7f)?;
    if !h24 {
        if !(1..=12).contains(&hour) {
            return None;
        }
        hour = hour % 12 + if pm { 12 } else { 0 };
    }
    // a century register that is not one (0, 0xff, out of range): this century
    let century = num(r.century).filter(|c| (20..=20).contains(c)).unwrap_or(20);
    let year = century * 100 + yy;
    if !(YEAR_MIN..=YEAR_MAX).contains(&year) || yy > 99 || !(1..=12).contains(&month) {
        return None;
    }
    if day == 0 || day > days_in_month(year, month) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Read the chip through `reg(n)` (select register `n` on 0x70, read 0x71): wait out an update,
/// read until two reads in a row agree. `None`: no agreement, or not a time ([`decode`]).
pub fn read(mut reg: impl FnMut(u8) -> u8) -> Option<u64> {
    let snap = |reg: &mut dyn FnMut(u8) -> u8| -> Option<Regs> {
        // an update takes < 2 ms; the bound only keeps a broken chip from hanging the boot
        let mut n = 0;
        while reg(STATUS_A) & 0x80 != 0 {
            n += 1;
            if n > 1_000_000 {
                return None;
            }
        }
        Some(Regs {
            sec: reg(SEC),
            min: reg(MIN),
            hour: reg(HOUR),
            day: reg(DAY),
            month: reg(MONTH),
            year: reg(YEAR),
            century: reg(CENTURY),
            status_b: reg(STATUS_B),
        })
    };
    let mut last = snap(&mut reg)?;
    for _ in 0..8 {
        let r = snap(&mut reg)?;
        if r == last {
            return decode(r);
        }
        last = r;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs_bcd(y: u8, mo: u8, d: u8, h: u8, mi: u8, s: u8) -> Regs {
        Regs { sec: s, min: mi, hour: h, day: d, month: mo, year: y, century: 0x20, status_b: 0x02 }
    }

    #[test]
    fn a_bcd_24h_clock_reads_as_unix_time() {
        // 2026-11-10 04:30:15 UTC = 1 794 285 015
        assert_eq!(decode(regs_bcd(0x26, 0x11, 0x10, 0x04, 0x30, 0x15)), Some(1_794_285_015));
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // a leap day
        assert_eq!(decode(regs_bcd(0x28, 0x02, 0x29, 0x00, 0x00, 0x00)), Some(days_from_civil(2028, 2, 29) * 86_400));
    }

    #[test]
    fn binary_and_12_hour_clocks_read_the_same() {
        let bin = Regs { sec: 15, min: 30, hour: 16, day: 10, month: 11, year: 26, century: 20, status_b: 0x06 };
        let pm = Regs { sec: 0x15, min: 0x30, hour: 0x80 | 0x04, day: 0x10, month: 0x11, year: 0x26, century: 0x20, status_b: 0 };
        let t = decode(bin).unwrap();
        assert_eq!(decode(pm), Some(t));
        // 12 AM is midnight, 12 PM noon
        let am12 = Regs { hour: 0x12, ..pm };
        let pm12 = Regs { hour: 0x80 | 0x12, ..pm };
        assert_eq!(decode(am12), Some(t - 16 * 3600));
        assert_eq!(decode(pm12), Some(t - 4 * 3600));
    }

    #[test]
    fn an_unset_clock_or_nonsense_is_not_a_time() {
        // a flat battery: 2000-01-01
        assert_eq!(decode(regs_bcd(0x00, 0x01, 0x01, 0x00, 0x00, 0x00)), None);
        // not BCD, no 31 November, no hour 24, no month 13
        assert_eq!(decode(regs_bcd(0x2a, 0x11, 0x10, 0x04, 0x30, 0x15)), None);
        assert_eq!(decode(regs_bcd(0x26, 0x11, 0x31, 0x04, 0x30, 0x15)), None);
        assert_eq!(decode(regs_bcd(0x26, 0x11, 0x10, 0x24, 0x30, 0x15)), None);
        assert_eq!(decode(regs_bcd(0x26, 0x13, 0x10, 0x04, 0x30, 0x15)), None);
        assert_eq!(decode(regs_bcd(0x27, 0x02, 0x29, 0x04, 0x30, 0x15)), None);
        // a century register that reads 0 or 0xff: this century
        assert_eq!(decode(Regs { century: 0xff, ..regs_bcd(0x26, 0x11, 0x10, 0x04, 0x30, 0x15) }), Some(1_794_285_015));
        assert_eq!(decode(Regs { century: 0, ..regs_bcd(0x26, 0x11, 0x10, 0x04, 0x30, 0x15) }), Some(1_794_285_015));
    }

    /// A chip in memory: the first `uip` reads of status A see the update flag; at read `roll_after` the seconds roll.
    struct Chip {
        r: [u8; 128],
        uip: u32,
        roll_after: u32,
        reads: u32,
    }

    impl Chip {
        fn reg(&mut self, n: u8) -> u8 {
            self.reads += 1;
            if self.reads == self.roll_after {
                self.r[SEC as usize] = 0x16;
            }
            if n == STATUS_A && self.uip > 0 {
                self.uip -= 1;
                return 0x80;
            }
            self.r[n as usize]
        }
    }

    #[test]
    fn an_update_is_waited_out_and_a_torn_read_is_read_again() {
        let mut c = Chip { r: [0; 128], uip: 5, roll_after: 8, reads: 0 };
        for (n, v) in [(SEC, 0x15), (MIN, 0x30), (HOUR, 0x04), (DAY, 0x10), (MONTH, 0x11), (YEAR, 0x26), (CENTURY, 0x20), (STATUS_B, 0x02)] {
            c.r[n as usize] = v;
        }
        // the seconds roll during the first read: the time read is after the roll
        assert_eq!(read(|n| c.reg(n)), Some(1_794_285_016));
        // a chip stuck in an update: no time, and the boot goes on
        let mut stuck = Chip { r: [0; 128], uip: u32::MAX, roll_after: 0, reads: 0 };
        assert_eq!(read(|n| stuck.reg(n)), None);
    }
}
