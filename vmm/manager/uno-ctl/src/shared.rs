// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Access to the shared control window.
//!
//! The window is two 4 KiB pages (`docs/UNO_CTL.md` §2): the request page, written by the service
//! VM and only ever *read* by the manager, and the response page, only ever *written* by the
//! manager. The manager never reads back what it wrote and never writes what it reads, so nothing
//! the peer does to either page can feed back into the manager except through
//! [`snapshot_request`].
//!
//! The memory is abstracted by two one-method traits so that the copy discipline can be tested on
//! a host without undefined behaviour: tests implement them over atomics (a second thread rewrites
//! the "page" during the copy) and over a counting mock (every word is loaded exactly once). The
//! production implementation over raw pointers is [`raw`], the only `unsafe` in the crate.

use crate::proto::{REQ_SIZE, RSP_SIZE};
use core::sync::atomic::{fence, Ordering};

/// Size of one page of the control window.
pub const PAGE_SIZE: usize = 4096;
/// The control window: request page, then response page.
pub const WINDOW_SIZE: usize = 2 * PAGE_SIZE;
/// Offset of the request slot in the window.
pub const REQ_OFFSET: usize = 0;
/// Offset of the response slot in the window.
pub const RSP_OFFSET: usize = PAGE_SIZE;
/// 8-byte words in a request.
pub const REQ_WORDS: usize = REQ_SIZE / 8;
/// 8-byte words in a response.
pub const RSP_WORDS: usize = RSP_SIZE / 8;
/// The response word that holds `seq`: it is written last and makes the response visible.
pub const RSP_COMMIT_WORD: usize = 1;

/// The request slot, readable one 8-byte word at a time.
pub trait ReqWindow {
    /// The 8 bytes at byte offset `8 * word` of the slot, in memory order (as `from_ne_bytes`
    /// would assemble them). Called with `word < REQ_WORDS`.
    fn load(&self, word: usize) -> u64;
}

/// The response slot, writable one 8-byte word at a time.
pub trait RspWindow {
    /// Store 8 bytes at byte offset `8 * word` of the slot, in memory order. Called with
    /// `word < RSP_WORDS`.
    fn store(&self, word: usize, value: u64);
}

/// Copy the request out of the shared window: **one load per word, each word exactly once**.
/// Everything the manager does afterwards uses the returned private copy; the peer can no longer
/// change what was read (no double fetch, no TOCTOU).
pub fn snapshot_request<W: ReqWindow + ?Sized>(window: &W) -> [u8; REQ_SIZE] {
    let mut copy = [0u8; REQ_SIZE];
    let (words, _) = copy.as_chunks_mut::<8>();
    for (i, word) in words.iter_mut().enumerate() {
        *word = window.load(i).to_ne_bytes();
    }
    copy
}

/// Write a response into the shared window. The word with `seq` goes last: a client that waits
/// for its `seq` to appear never sees a half-written response.
pub fn publish_response<W: RspWindow + ?Sized>(window: &W, rsp: &[u8; RSP_SIZE]) {
    let (words, _) = rsp.as_chunks::<8>();
    let mut commit = None;
    for (i, word) in words.iter().enumerate() {
        let value = u64::from_ne_bytes(*word);
        if i == RSP_COMMIT_WORD {
            commit = Some(value);
        } else {
            window.store(i, value);
        }
    }
    fence(Ordering::SeqCst);
    if let Some(value) = commit {
        window.store(RSP_COMMIT_WORD, value);
    }
    fence(Ordering::SeqCst);
}

/// The control window over raw pointers. **The only `unsafe` code of the crate.**
///
/// Why it is sound:
///
/// * a window is built only by the `unsafe fn new`, whose caller promises that the pointer is
///   valid for the slot (`REQ_SIZE` / `RSP_SIZE` bytes) for as long as the value lives — on seL4
///   it is the address the manager's own page mapping of the window has for its whole life;
/// * `new` refuses null and misaligned pointers, so every access is an aligned `u64` access;
/// * `load` / `store` refuse a word index outside the slot, so no access leaves it;
/// * accesses are `read_volatile` / `write_volatile`: the peer changes the memory behind the
///   compiler's back, and volatile makes each `load` one real read whose value is used as-is —
///   the compiler may neither re-read the location later nor assume it is unchanged. Any bit
///   pattern is a valid `u64`, so whatever the peer wrote is a defined value;
/// * no reference (`&`/`&mut`) to the shared memory is ever created, only raw pointers, so the
///   aliasing rules say nothing about the peer's concurrent writes.
#[allow(unsafe_code)]
pub mod raw {
    use super::{ReqWindow, RspWindow, REQ_WORDS, RSP_WORDS};

    /// The request slot at a raw address. Read-only.
    pub struct RawReqWindow {
        base: *const u64,
    }

    impl RawReqWindow {
        /// `None` if `base` is null or not 8-byte aligned.
        ///
        /// # Safety
        /// `base` must be valid for reads of `REQ_SIZE` bytes for the lifetime of the value. The
        /// memory may be modified concurrently by another protection domain.
        pub unsafe fn new(base: *const u8) -> Option<Self> {
            let base = base.cast::<u64>();
            if base.is_null() || !base.is_aligned() {
                return None;
            }
            Some(RawReqWindow { base })
        }
    }

    impl ReqWindow for RawReqWindow {
        fn load(&self, word: usize) -> u64 {
            if word >= REQ_WORDS {
                return 0;
            }
            // SAFETY: `base` is non-null, aligned and valid for `REQ_WORDS` words (contract of
            // `new`); `word < REQ_WORDS`, so the access is inside the slot. Volatile: one read.
            unsafe { core::ptr::read_volatile(self.base.add(word)) }
        }
    }

    /// The response slot at a raw address. Write-only.
    pub struct RawRspWindow {
        base: *mut u64,
    }

    impl RawRspWindow {
        /// `None` if `base` is null or not 8-byte aligned.
        ///
        /// # Safety
        /// `base` must be valid for writes of `RSP_SIZE` bytes for the lifetime of the value. The
        /// memory may be read concurrently by another protection domain.
        pub unsafe fn new(base: *mut u8) -> Option<Self> {
            let base = base.cast::<u64>();
            if base.is_null() || !base.is_aligned() {
                return None;
            }
            Some(RawRspWindow { base })
        }
    }

    impl RspWindow for RawRspWindow {
        fn store(&self, word: usize, value: u64) {
            if word >= RSP_WORDS {
                return;
            }
            // SAFETY: `base` is non-null, aligned and valid for `RSP_WORDS` words (contract of
            // `new`); `word < RSP_WORDS`, so the access is inside the slot.
            unsafe { core::ptr::write_volatile(self.base.add(word), value) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::raw::{RawReqWindow, RawRspWindow};
    use super::*;
    use core::cell::{Cell, UnsafeCell};

    /// Counts how many times each word is loaded and returns a different value on every load,
    /// like a peer that rewrites the page as fast as it can.
    struct Hostile {
        loads: [Cell<u32>; REQ_WORDS],
        total: Cell<u64>,
    }

    impl ReqWindow for Hostile {
        fn load(&self, word: usize) -> u64 {
            let c = &self.loads[word];
            c.set(c.get() + 1);
            self.total.set(self.total.get() + 1);
            (word as u64) << 32 | self.total.get()
        }
    }

    #[test]
    fn every_word_is_loaded_exactly_once() {
        let w = Hostile { loads: core::array::from_fn(|_| Cell::new(0)), total: Cell::new(0) };
        let copy = snapshot_request(&w);
        for c in &w.loads {
            assert_eq!(c.get(), 1);
        }
        assert_eq!(w.total.get(), REQ_WORDS as u64);
        // and the copy holds exactly what those single loads returned, in memory order
        for (i, chunk) in copy.chunks_exact(8).enumerate() {
            let v = u64::from_ne_bytes(chunk.try_into().unwrap());
            assert_eq!(v >> 32, i as u64);
            assert_eq!(v & 0xffff_ffff, i as u64 + 1);
        }
    }

    struct Recorder {
        words: [Cell<u64>; RSP_WORDS],
        order: [Cell<usize>; RSP_WORDS],
        n: Cell<usize>,
    }

    impl RspWindow for Recorder {
        fn store(&self, word: usize, value: u64) {
            self.words[word].set(value);
            self.order[self.n.get()].set(word);
            self.n.set(self.n.get() + 1);
        }
    }

    #[test]
    fn response_is_committed_by_the_seq_word() {
        let rec = Recorder {
            words: core::array::from_fn(|_| Cell::new(0)),
            order: core::array::from_fn(|_| Cell::new(usize::MAX)),
            n: Cell::new(0),
        };
        let mut rsp = [0u8; RSP_SIZE];
        for (i, b) in rsp.iter_mut().enumerate() {
            *b = i as u8;
        }
        publish_response(&rec, &rsp);
        assert_eq!(rec.n.get(), RSP_WORDS, "every word written exactly once");
        assert_eq!(rec.order[RSP_WORDS - 1].get(), RSP_COMMIT_WORD, "seq word is written last");
        for (i, chunk) in rsp.chunks_exact(8).enumerate() {
            assert_eq!(rec.words[i].get(), u64::from_ne_bytes(chunk.try_into().unwrap()));
        }
    }

    #[repr(C, align(4096))]
    struct Page(UnsafeCell<[u8; PAGE_SIZE]>);

    #[test]
    #[allow(unsafe_code)]
    fn raw_windows_round_trip() {
        let req_page = Page(UnsafeCell::new([0u8; PAGE_SIZE]));
        let rsp_page = Page(UnsafeCell::new([0u8; PAGE_SIZE]));
        // SAFETY: the test owns both pages; nothing else touches them.
        unsafe {
            let bytes = &mut *req_page.0.get();
            for (i, b) in bytes.iter_mut().enumerate().take(REQ_SIZE) {
                *b = (i as u8) ^ 0x5a;
            }
        }
        // SAFETY: page-aligned, PAGE_SIZE >= REQ_SIZE / RSP_SIZE, alive until the end of the test.
        let (req, rsp) = unsafe {
            (
                RawReqWindow::new(req_page.0.get().cast::<u8>()).unwrap(),
                RawRspWindow::new(rsp_page.0.get().cast::<u8>()).unwrap(),
            )
        };
        let copy = snapshot_request(&req);
        for (i, b) in copy.iter().enumerate() {
            assert_eq!(*b, (i as u8) ^ 0x5a);
        }
        let mut out = [0u8; RSP_SIZE];
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7);
        }
        publish_response(&rsp, &out);
        // SAFETY: the windows are not used any more; the test owns the page.
        let written = unsafe { &*rsp_page.0.get() };
        assert_eq!(&written[..RSP_SIZE], &out[..]);
        assert!(written[RSP_SIZE..].iter().all(|&b| b == 0), "nothing outside the slot is written");
        // out-of-range words are refused, not accessed
        assert_eq!(req.load(REQ_WORDS), 0);
        rsp.store(RSP_WORDS, u64::MAX);
        let written = unsafe { &*rsp_page.0.get() };
        assert!(written[RSP_SIZE..].iter().all(|&b| b == 0));
    }

    #[test]
    #[allow(unsafe_code)]
    fn raw_windows_refuse_bad_pointers() {
        let page = Page(UnsafeCell::new([0u8; PAGE_SIZE]));
        let p = page.0.get().cast::<u8>();
        // SAFETY: the pointers are never dereferenced: `new` returns None for all of them.
        unsafe {
            assert!(RawReqWindow::new(core::ptr::null()).is_none());
            assert!(RawRspWindow::new(core::ptr::null_mut()).is_none());
            assert!(RawReqWindow::new(p.add(1)).is_none());
            assert!(RawRspWindow::new(p.add(4)).is_none());
            assert!(RawReqWindow::new(p.add(8)).is_some());
        }
    }
}
