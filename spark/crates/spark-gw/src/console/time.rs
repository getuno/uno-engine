// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! UTC calendar arithmetic for the console link: the accounting period is the calendar month in
//! UTC and a usage line is keyed by the UTC day (docs/S2_CONSOLE_LINK.md §6). No time-zone
//! database and no dependency: days since the Unix epoch ↔ civil date (proleptic Gregorian).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wall clock in seconds since the Unix epoch. Injected so tests can cross a month boundary.
pub type WallClock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> WallClock {
    Arc::new(|| SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// Days since 1970-01-01 of a Unix time.
pub fn day_of(unix_s: u64) -> u32 {
    (unix_s / 86_400) as u32
}

/// (year, month 1..=12, day 1..=31) of a day number.
pub fn civil(day: u32) -> (i64, u32, u32) {
    let z = day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

/// Day number of a civil date, `None` if there is no such date (or it is before 1970).
pub fn day_number(y: i64, m: u32, d: u32) -> Option<u32> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(1970..=9999).contains(&y) {
        return None;
    }
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy.rem_euclid(400);
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let n = era * 146_097 + doe - 719_468;
    let n = u32::try_from(n).ok()?;
    // Round trip rejects 31 April, 30 February and the like.
    (civil(n) == (y, m, d)).then_some(n)
}

/// `YYYY-MM-DD` of a day number: the `day` field of a usage line.
pub fn day_string(day: u32) -> String {
    let (y, m, d) = civil(day);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Day number of a `YYYY-MM-DD` string (exactly that shape).
pub fn parse_day(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return None;
    }
    day_number(s[0..4].parse().ok()?, s[5..7].parse().ok()?, s[8..10].parse().ok()?)
}

/// The accounting period of a Unix time: (year, month) in UTC.
pub fn month_of(unix_s: u64) -> (i64, u32) {
    let (y, m, _) = civil(day_of(unix_s));
    (y, m)
}

pub fn prev_month((y, m): (i64, u32)) -> (i64, u32) {
    if m == 1 { (y - 1, 12) } else { (y, m - 1) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(day_string(day_of(951_782_400)), "2000-02-29");
        assert_eq!(day_string(day_of(1_791_504_000)), "2026-10-09");
        assert_eq!(day_string(day_of(1_791_504_000 + 86_399)), "2026-10-09");
        assert_eq!(day_string(day_of(1_791_504_000 + 86_400)), "2026-10-10");
        assert_eq!(month_of(1_793_491_199), (2026, 10), "31 October 23:59:59 UTC");
        assert_eq!(month_of(1_793_491_200), (2026, 11), "1 November 00:00:00 UTC");
        assert_eq!(prev_month((2027, 1)), (2026, 12));
        assert_eq!(prev_month((2026, 11)), (2026, 10));
    }

    #[test]
    fn every_day_round_trips() {
        // 1970 … 2200, all leap-year rules included (2000 is a leap year, 2100 is not).
        for n in 0..84_000u32 {
            let (y, m, d) = civil(n);
            assert_eq!(day_number(y, m, d), Some(n), "{y}-{m}-{d}");
            assert_eq!(parse_day(&day_string(n)), Some(n));
        }
    }

    #[test]
    fn bad_days_are_refused() {
        for s in ["2026-02-30", "2026-04-31", "2100-02-29", "2026-13-01", "2026-00-10", "2026-1-01", "26-10-09", "2026/10/09", "2026-10-9x", "", "1969-12-31"] {
            assert_eq!(parse_day(s), None, "{s:?}");
        }
        assert!(parse_day("2000-02-29").is_some());
        assert!(parse_day("2028-02-29").is_some());
    }
}
