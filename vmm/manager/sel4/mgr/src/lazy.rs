// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Gap 5.1 (docs/SNAP_CELL_51.md §2.2): which RAM chunks of a cell are *deferred* — backed by a
//! frame the VMM can write, not yet in the guest's nested page tables. One bit per RAM index, set
//! when the manager maps the chunk for the VMM only, taken away exactly once when the VMM says the
//! chunk is filled (`MEM_POPULATE`) or the chunk is revoked. Pure: no seL4, no pointers; the index
//! comes from the VMM (through the model), so every function takes any `u32`. Proved by Kani:
//! manager/seams, harnesses `lazy_deferred_*`.

/// RAM chunks a lazily restored VM may have (= the S1 format's limit, backend.rs `SNAP_RAM_MAX`).
pub const LAZY_RAM_MAX: u32 = 512;
const WORDS: usize = (LAZY_RAM_MAX / 64) as usize;

/// The deferred RAM indices of one cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deferred([u64; WORDS]);

/// The word and the bit of RAM index `g`; `None`: no such index.
fn at(g: u32) -> Option<(usize, u64)> {
    (g < LAZY_RAM_MAX).then_some(((g / 64) as usize, 1u64 << (g % 64)))
}

impl Deferred {
    pub const NONE: Deferred = Deferred([0; WORDS]);

    /// From raw words (the proofs start from any state; only manager/seams uses it).
    #[allow(dead_code)]
    pub const fn from_words(words: [u64; WORDS]) -> Self {
        Deferred(words)
    }

    /// Is `g` deferred? An index out of range never is.
    pub fn get(&self, g: u32) -> bool {
        at(g).is_some_and(|(w, bit)| self.0.get(w).is_some_and(|x| x & bit != 0))
    }

    /// Mark `g` deferred. `false`: no such index, nothing is marked (the caller must not defer it).
    pub fn set(&mut self, g: u32) -> bool {
        match at(g).and_then(|(w, bit)| self.0.get_mut(w).map(|x| (x, bit))) {
            Some((x, bit)) => {
                *x |= bit;
                true
            }
            None => false,
        }
    }

    /// Take the mark of `g` away. `true`: it was deferred — the one time the chunk may be mapped
    /// for the guest; `false`: it was not (never deferred, populated already, or no such index).
    pub fn take(&mut self, g: u32) -> bool {
        match at(g).and_then(|(w, bit)| self.0.get_mut(w).map(|x| (x, bit))) {
            Some((x, bit)) if *x & bit != 0 => {
                *x &= !bit;
                true
            }
            _ => false,
        }
    }

    /// How many indices are deferred (the host tests and proofs of manager/seams).
    #[allow(dead_code)]
    pub fn count(&self) -> u32 {
        self.0.iter().map(|x| x.count_ones()).sum()
    }
}
