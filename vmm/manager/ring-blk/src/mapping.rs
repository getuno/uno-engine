// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The ring window as the device maps it. No Rust reference to the shared bytes is ever formed:
//! the VMM of the cell writes them concurrently, so every access is a volatile copy through a
//! raw pointer, bounds-checked against the window. Shared by both programs of the crate.
//!
//! F-SINK (gap 8.1): with it, read-only, the ring board (page 4 of the uno-ctl device, written by the
//! manager): the device maps it at offset `WINDOW` (svm/guest/uno_ctl.c). Its word of the window is
//! what `Window::board` reads; without the board mapped it reads 0 (no VM: nothing is served).
#![allow(dead_code)]
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr;
use std::sync::atomic::{fence, Ordering};

use crate::sys;
use uno_ring::{ring_board_offset, RING_BOARD_SIZE, WINDOW};
use uno_ring_blk::Window;

pub struct Mapped {
    base: *mut u8,
    /// The window's u32 on the ring board (null: the board is not mapped).
    board: *const u32,
}

/// The window's address in this process (no access through it: only for the kernel's I/O).
#[derive(Clone, Copy)]
pub struct Place(u64);

impl Place {
    /// The address of `len` bytes at `off`, after checking that they lie inside the window: what
    /// the kernel gets for an I/O into or out of the window.
    pub fn addr(self, off: u64, len: u64) -> u64 {
        assert!(off <= WINDOW && len <= WINDOW - off, "ring window range {off:#x}+{len:#x} outside the window");
        self.0 + off
    }
}

impl Mapped {
    /// Map the whole window of `dev` shared, read-write. The mapping lives until the process ends.
    pub fn map(dev: &File) -> io::Result<Mapped> {
        // SAFETY: the kernel picks a fresh address range; nothing in this process aliases it.
        let p = unsafe {
            sys::mmap(ptr::null_mut(), WINDOW as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_SHARED, dev.as_raw_fd(), 0)
        };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Mapped { base: p.cast(), board: ptr::null() })
    }

    /// F-SINK: map the ring board of `dev` read-only (the page at offset `WINDOW`) and read window
    /// `window`'s word from it from now on. The mapping lives until the process ends.
    pub fn map_board(&mut self, dev: &File, window: u32) -> io::Result<()> {
        let off = ring_board_offset(window).ok_or_else(|| io::Error::other(format!("no board word for window {window}")))?;
        // SAFETY: as in `map`; one page, read-only.
        let p = unsafe {
            sys::mmap(ptr::null_mut(), RING_BOARD_SIZE as usize, sys::PROT_READ, sys::MAP_SHARED, dev.as_raw_fd(), WINDOW as i64)
        };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `off + 4 <= RING_BOARD_SIZE` (ring_board_offset), 4-aligned in a page-aligned mapping.
        self.board = unsafe { p.cast::<u8>().add(off as usize).cast::<u32>() };
        Ok(())
    }

    /// Where the window is, for addresses handed to the kernel ([`Place::addr`]).
    pub fn place(&self) -> Place {
        Place(self.base as u64)
    }

    fn at(&self, off: u64, len: usize) -> *mut u8 {
        self.place().addr(off, len as u64) as *mut u8
    }

    /// `touch`: the whole window copied out and back with the C library's `memcpy`.
    pub fn memcpy_round_trip(&self) {
        let mut buf = vec![0u8; WINDOW as usize];
        // SAFETY: both ranges are WINDOW bytes: the mapping and `buf`; they do not overlap.
        unsafe {
            sys::memcpy(buf.as_mut_ptr().cast(), self.base.cast(), WINDOW as usize);
            sys::memcpy(self.base.cast(), buf.as_ptr().cast(), WINDOW as usize);
        }
    }

    /// The window as a byte slice for a system call that reads it (`pwrite` from it) or writes it.
    /// SAFETY of the callers: only passed straight to the kernel, never read or written as Rust data.
    pub fn raw(&self) -> (*mut u8, usize) {
        (self.base, WINDOW as usize)
    }
}

// Aligned runs go as volatile u64 words, the rest byte by byte. x86 keeps the memory order; the
// fences stop the compiler from moving accesses across.
impl Window for Mapped {
    fn read(&self, off: u64, buf: &mut [u8]) {
        let src = self.at(off, buf.len());
        if src as usize % 8 == 0 && buf.len() % 8 == 0 {
            for (i, w) in buf.chunks_exact_mut(8).enumerate() {
                // SAFETY: in bounds (`at`), 8-aligned.
                let v = unsafe { ptr::read_volatile(src.add(i * 8).cast::<u64>()) };
                w.copy_from_slice(&v.to_ne_bytes());
            }
        } else {
            for (i, b) in buf.iter_mut().enumerate() {
                // SAFETY: in bounds (`at`).
                *b = unsafe { ptr::read_volatile(src.add(i)) };
            }
        }
    }

    fn write(&mut self, off: u64, buf: &[u8]) {
        let dst = self.at(off, buf.len());
        if dst as usize % 8 == 0 && buf.len() % 8 == 0 {
            for (i, w) in buf.chunks_exact(8).enumerate() {
                let v = u64::from_ne_bytes(w.try_into().unwrap());
                // SAFETY: in bounds (`at`), 8-aligned.
                unsafe { ptr::write_volatile(dst.add(i * 8).cast::<u64>(), v) };
            }
        } else {
            for (i, b) in buf.iter().enumerate() {
                // SAFETY: in bounds (`at`).
                unsafe { ptr::write_volatile(dst.add(i), *b) };
            }
        }
    }

    fn load_u32(&self, off: u64) -> u32 {
        assert!(off % 4 == 0, "unaligned ring index at {off:#x}");
        // SAFETY: in bounds (`at`), 4-aligned (the mapping is page-aligned).
        u32::from_le(unsafe { ptr::read_volatile(self.at(off, 4).cast::<u32>()) })
    }

    fn store_u32(&mut self, off: u64, v: u32) {
        assert!(off % 4 == 0, "unaligned ring index at {off:#x}");
        // SAFETY: as in `load_u32`.
        unsafe { ptr::write_volatile(self.at(off, 4).cast::<u32>(), v.to_le()) };
    }

    fn load_u16(&self, off: u64) -> u16 {
        assert!(off % 2 == 0, "unaligned ring index at {off:#x}");
        // SAFETY: in bounds (`at`), 2-aligned (the mapping is page-aligned).
        u16::from_le(unsafe { ptr::read_volatile(self.at(off, 2).cast::<u16>()) })
    }

    fn store_u16(&mut self, off: u64, v: u16) {
        assert!(off % 2 == 0, "unaligned ring index at {off:#x}");
        // SAFETY: as in `load_u16`.
        unsafe { ptr::write_volatile(self.at(off, 2).cast::<u16>(), v.to_le()) };
    }

    fn fence_acquire(&self) {
        fence(Ordering::Acquire);
    }

    fn fence_release(&self) {
        fence(Ordering::Release);
    }

    fn fence_full(&self) {
        fence(Ordering::SeqCst);
    }

    fn board(&self) -> u32 {
        if self.board.is_null() {
            return 0;
        }
        // SAFETY: the word `map_board` found, in the read-only board mapping; the manager writes it
        // (aligned u32 stores), so one volatile aligned load.
        u32::from_le(unsafe { ptr::read_volatile(self.board) })
    }
}
