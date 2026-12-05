// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's time page: the PD that owns the clock (the cell manager: the RTC port, the
//! gateway's policies) publishes its offset `unix_ms − tsc_ms` here; the guardian and the edge
//! map it read-only and take it as their first reading ([`crate::follow`]). The offset is over the
//! raw TSC in milliseconds (`tsc / (MHz × 1000)`, the bootinfo's frequency), which every PD reads
//! the same — one counter, one offset.
//!
//! A reader never trusts more than a time from it: a page with the wrong magic or a zero offset
//! is "no time yet".

use core::sync::atomic::{AtomicU64, Ordering};

/// "UNOCLK01", little-endian.
pub const MAGIC: u64 = u64::from_le_bytes(*b"UNOCLK01");

/// Where the published time came from.
pub const SRC_RTC: u64 = 1;
pub const SRC_GATEWAY: u64 = 2;
/// The Roughtime servers' agreement: authenticated; readers follow the page from then on.
pub const SRC_ROUGHTIME: u64 = 3;

#[repr(C)]
pub struct Page {
    magic: AtomicU64,
    offset_ms: AtomicU64,
    source: AtomicU64,
    /// bumped on every publish (a reader can see that the owner followed a step)
    seq: AtomicU64,
}

impl Page {
    /// # Safety
    /// `base` is a mapped, 8-byte aligned page of at least `size_of::<Page>()` bytes that lives as
    /// long as the PD.
    pub unsafe fn at(base: usize) -> &'static Page {
        unsafe { &*(base as *const Page) }
    }

    /// The owner: the current offset (0 = unknown) and its source.
    pub fn publish(&self, offset_ms: u64, source: u64) {
        self.offset_ms.store(offset_ms, Ordering::Relaxed);
        self.source.store(source, Ordering::Relaxed);
        self.seq.fetch_add(1, Ordering::Relaxed);
        self.magic.store(MAGIC, Ordering::Release);
    }

    /// A reader: `(offset_ms, source)` once the owner has a time.
    pub fn read(&self) -> Option<(u64, u64)> {
        if self.magic.load(Ordering::Acquire) != MAGIC {
            return None;
        }
        let off = self.offset_ms.load(Ordering::Relaxed);
        (off != 0).then(|| (off, self.source.load(Ordering::Relaxed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_says_nothing_until_published_and_then_the_offset() {
        let mem = [0u64; 512];
        let p = unsafe { Page::at(mem.as_ptr() as usize) };
        assert_eq!(p.read(), None);
        p.publish(0, SRC_RTC);
        assert_eq!(p.read(), None);
        p.publish(1_794_285_015_000 - 42, SRC_RTC);
        assert_eq!(p.read(), Some((1_794_285_015_000 - 42, SRC_RTC)));
    }
}
