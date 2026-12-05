// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager's TSC calibration against the timer driver (HPET), the arithmetic only: selftest.rs reads
//! the clocks, this file decides what the readings mean. The same treatment as v13/patches/libvmm/0009
//! (docs/reviews/TSC_CAL_0009.md S5): every pair of clocks is read as a bracket (TSC, driver's ns, TSC)
//! `TRIES` times and the narrowest bracket is taken, the TSC at its middle; the rate is the median of
//! `RUNS` runs of `RUN_NS`. Since the cells' VMMs take this rate instead of measuring their own
//! (cell_config.tsc_hz, docs/TSC_FROM_MANAGER.md), it is the only one on the node: a late reading here
//! would be every VM's error. Pure, so manager/seams tests it on the host.

/// Brackets per clock pair, runs, and the length of a run (5 x 20 ms: what the single 100 ms pair took).
pub const TRIES: usize = 5;
pub const RUNS: usize = 5;
pub const RUN_NS: u64 = 20_000_000;

/// One try at reading both clocks: the TSC before the driver's answer, the answer (ns), the TSC after.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bracket {
    pub before: u64,
    pub ns: u64,
    pub after: u64,
}

/// Both clocks at one moment: the driver's ns, the TSC at the middle of its bracket, the bracket's width
/// in TSC ticks (how far off the TSC can be).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub ns: u64,
    pub tsc: u64,
    pub width: u64,
}

/// The narrowest of the tries (the first of equal ones; the first try is always taken if nothing is
/// narrower). The TSC wraps modulo 2^64 like the hardware's: width and middle are computed that way.
pub fn narrowest(tries: &[Bracket]) -> Reading {
    let mut best = Reading::default();
    for (k, t) in tries.iter().enumerate() {
        let w = t.after.wrapping_sub(t.before);
        if k == 0 || w < best.width {
            best = Reading { ns: t.ns, tsc: t.before.wrapping_add(w / 2), width: w };
        }
    }
    best
}

/// The TSC rate (Hz) between two readings: dt / dn * 10^9 + (dt % dn) * 10^9 / dn, which has no u64
/// overflow for dn below 18 s (review S3: dt * 10^9 overflows past 3.7 s of a 5 GHz TSC). 0: the run
/// says nothing (the driver's clock did not move forward, or the run is too long to compute).
pub fn rate(pre: Reading, post: Reading) -> u64 {
    const G: u64 = 1_000_000_000;
    let dt = post.tsc.wrapping_sub(pre.tsc);
    let Some(dn) = post.ns.checked_sub(pre.ns).filter(|&d| d != 0 && d < 18 * G) else { return 0 };
    (dt / dn).checked_mul(G).and_then(|a| a.checked_add(dt % dn * G / dn)).unwrap_or(0)
}

/// The median of the runs that say something (rate != 0), and the least and greatest of them; all 0 if
/// none does. Sorts `hz`.
pub fn median(hz: &mut [u64]) -> (u64, u64, u64) {
    for i in 1..hz.len() {
        let mut j = i;
        while j > 0 && hz[j - 1] > hz[j] {
            hz.swap(j - 1, j);
            j -= 1;
        }
    }
    let zeros = hz.iter().take_while(|&&h| h == 0).count();
    let ok = &hz[zeros..];
    match (ok.first(), ok.last()) {
        (Some(&lo), Some(&hi)) => (ok[ok.len() / 2], lo, hi),
        _ => (0, 0, 0),
    }
}

/// The greatest TSC tolerance a cell is given (s1/tsc_plan.h `S1_TSC_TOLERANCE_MAX_PPM`: the VMM cuts to it too).
pub const TOL_PPM_MAX: u64 = 100_000;

/// The TSC tolerance of a RESTORE for `CellConfig::tsc_tol_ppm` (docs/TSC_TOLERANCE.md), from the manager's
/// setting: the build's `UNO_TSC_TOL_PPM` (`make M1S_TSC_TOL_PPM=N`), decimal ppm, 1..=`TOL_PPM_MAX`. Not
/// set, empty or "0": 0, the VMM's own default (500 ppm, 1 % in a build for QEMU TCG). Anything else does
/// not build (a const panic), so a typo cannot ship a node with an unintended tolerance.
pub const fn tol_ppm(setting: Option<&str>) -> u64 {
    let Some(s) = setting else { return 0 };
    let b = s.as_bytes();
    let mut v: u64 = 0;
    let mut i = 0;
    while i < b.len() {
        let d = b[i];
        assert!(d.is_ascii_digit(), "UNO_TSC_TOL_PPM: decimal ppm (e.g. 10000 for 1 %)");
        v = v * 10 + (d - b'0') as u64;
        assert!(v <= TOL_PPM_MAX, "UNO_TSC_TOL_PPM: at most 100000 ppm (10 %)");
        i += 1;
    }
    v
}

/// Whether the manager gives the cells its TSC rate (`CellConfig::tsc_hz`), from the build's `UNO_TSC_HANDOVER`
/// (`make M1S_TSC_HANDOVER=0`): not set, empty or "1": yes; "0": no, every cell's VMM measures its own as before
/// docs/TSC_FROM_MANAGER.md (a check of what that measurement costs: docs/TSC_BARE_METAL.md). Anything else does
/// not build. The manager's own clock runs on its calibration either way.
pub const fn handover(setting: Option<&str>) -> bool {
    let Some(s) = setting else { return true };
    let b = s.as_bytes();
    assert!(b.len() <= 1 && (b.is_empty() || b[0] == b'0' || b[0] == b'1'), "UNO_TSC_HANDOVER: 0 or 1");
    b.is_empty() || b[0] == b'1'
}

/// More rounds of the calibration when one gives no rate (all its runs said nothing): a cell given no rate
/// measures its own at every start and RESTORE (bare metal 23.11: ~2 s each with libvmm's busy loop).
pub const ROUNDS: usize = 3;

/// The core's clock, Hz, from a loop of `cycles` core cycles (a chain of dependent instructions: one cycle
/// each, whatever the clock) that took `dt` TSC ticks at `tsc_hz`: the TSC runs at a fixed rate, the core
/// at the one its P-state gives it (seL4 does not set P-states: the firmware's). 0: nothing to say.
pub fn core_hz(cycles: u64, dt: u64, tsc_hz: u64) -> u64 {
    if dt == 0 || tsc_hz == 0 {
        return 0;
    }
    u64::try_from(u128::from(cycles) * u128::from(tsc_hz) / u128::from(dt)).unwrap_or(0)
}
