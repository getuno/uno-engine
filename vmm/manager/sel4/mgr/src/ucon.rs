// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager's side of a VM's console ring (UCON, docs/V13_VMM_REPORT.md §2.4): which bytes to
//! copy, as pure arithmetic over the header words the VMM wrote. The VMM is a C program in another
//! protection domain and may be compromised, so every word it wrote is taken as hostile: whatever
//! `size` and `head` say, the reader stays inside the data area and never overflows. Proved for all
//! inputs by Kani: manager/seams (`cargo kani -p uno-seams --harness ucon_plan_total`).

/// Header bytes in front of the data area (magic u32, size u32, head u64, the rest reserved).
pub const HEADER: u64 = 64;

/// What to copy: `n` bytes starting at ring position `from`; `lost` bytes were overwritten before
/// the reader came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub from: u64,
    pub n: usize,
    pub lost: u64,
}

/// `None` if the header is not usable: `size` is not a power of two or does not fit `window`
/// (the bytes mapped for the ring, header included). `tail` is where the reader stopped last time,
/// `out_len` how many bytes it can take now.
pub fn plan(size: u32, head: u64, tail: u64, out_len: usize, window: u64) -> Option<Plan> {
    let size = u64::from(size);
    if size == 0 || !size.is_power_of_two() || size.checked_add(HEADER)? > window {
        return None;
    }
    // a new VMM in the slot writes from 0 again (the slot's generation changed): start over
    let mut from = if head < tail { 0 } else { tail };
    let mut lost = 0;
    if head - from > size {
        lost = head - from - size;
        from = head - size;
    }
    let n = usize::try_from(head - from).unwrap_or(usize::MAX).min(out_len);
    Some(Plan { from, n, lost })
}

/// Byte offset of the `i`-th byte of `p` from the start of the ring window (`i < p.n`).
pub fn offset(p: &Plan, i: usize, size: u32) -> u64 {
    HEADER + (p.from + i as u64) % u64::from(size)
}

/// Where the reader stops after copying `p`.
pub fn next_tail(p: &Plan) -> u64 {
    p.from + p.n as u64
}
