// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The system's DMA band (docs/DEVICE_KEY.md §5). The DMA regions of the USB stack and the broker sit at fixed
//! physical addresses in one band (`UNO_RAM_BAND` in boot/efi/src/main.rs; the system's own copy is E1's
//! manager/sys/ram_band.txt, scripts/m1/ram_band_check.py compares them). seL4 hands out an address that is not RAM in its memory map as device memory,
//! without a word: on q35 with SMM the firmware reserves 0x7C00_0000..0x8000_0000 (TSEG), the regions were there,
//! and the system hung with no network. So our EFI loader checks, before `ExitBootServices`, that the firmware's
//! memory map has RAM over the whole band, and refuses to boot with one line on the screen when it has not
//! ([`check`]); and it never puts into the band anything of its own that is still needed after the kernel starts:
//! the boot module and the room after it where the kernel copies the userland image ([`place`]), the multiboot2
//! information and the hand-off stub ([`overlaps`]).
//!
//! "RAM" is what the loader gives the kernel as usable (main.rs `mb_type`: conventional, boot-services code and
//! data, loader code and data); anything else, and a hole, is refused.
#![no_std]
#![forbid(unsafe_code)]

/// What is at the first address of `[lo, hi)` that is not usable RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRam<T> {
    /// A descriptor of this type covers it.
    Held(u64, T),
    /// No descriptor covers it.
    Hole(u64),
}

impl<T> NotRam<T> {
    pub fn addr(&self) -> u64 {
        match *self {
            NotRam::Held(a, _) | NotRam::Hole(a) => a,
        }
    }
}

/// Checks that every byte of `[lo, hi)` lies in an entry `(start, end, type)` whose type `usable` accepts. The
/// entries need not be sorted (UEFI does not promise it) and are not expected to overlap; the iterator is walked
/// again until nothing extends the covered part. `Err` names the first address that is not RAM.
pub fn check<T: Copy, I>(entries: I, lo: u64, hi: u64, usable: impl Fn(T) -> bool) -> Result<(), NotRam<T>>
where
    I: Iterator<Item = (u64, u64, T)> + Clone,
{
    let mut covered = lo;
    while covered < hi {
        let mut progressed = false;
        for (s, e, t) in entries.clone() {
            if s <= covered && covered < e {
                if !usable(t) {
                    return Err(NotRam::Held(covered, t));
                }
                covered = e;
                progressed = true;
                if covered >= hi {
                    break;
                }
            }
        }
        if !progressed {
            return Err(NotRam::Hole(covered));
        }
    }
    Ok(())
}

/// `[a, a_end)` and `[band.0, band.1)` share a byte. An empty range (or band) shares none, wherever it lies.
pub const fn overlaps(a: u64, a_end: u64, band: (u64, u64)) -> bool {
    a < a_end && band.0 < band.1 && a < band.1 && a_end > band.0
}

/// `x` rounded up to a page, `None` when that does not fit in a u64 (the release profile keeps overflow checks:
/// in the loader an overflow would be a panic before `ExitBootServices`).
const fn page_up(x: u64) -> Option<u64> {
    match x.checked_add(4095) {
        Some(v) => Some(v & !4095),
        None => None,
    }
}

/// Where the boot module goes: the lowest page-aligned start at or above `floor` such that `[start, start + need)`
/// lies in one entry that `free` accepts, ends at or below `limit`, and does not touch `band`. A run that would
/// cross the band starts after it instead (in the same entry, when it still fits there).
pub fn place<T: Copy, I>(entries: I, need: u64, floor: u64, limit: u64, band: (u64, u64), free: impl Fn(T) -> bool) -> Option<u64>
where
    I: Iterator<Item = (u64, u64, T)>,
{
    let mut best: Option<u64> = None;
    for (s, e, t) in entries {
        if !free(t) {
            continue;
        }
        let e = e.min(limit);
        let Some(mut at) = page_up(s.max(floor)) else { continue };
        if overlaps(at, at.saturating_add(need), band) {
            // past the band, on a page boundary even when the band ends inside a page
            let Some(after) = page_up(band.1) else { continue };
            at = at.max(after);
        }
        if e > at && e - at >= need && best.map_or(true, |b| at < b) {
            best = Some(at);
        }
    }
    best
}

#[cfg(test)]
mod tests;
#[cfg(kani)]
mod kani_proofs;
