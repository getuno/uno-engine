// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark broker PD (docs/NET_PHASE2.md), Rust half.
//!
//! The broker is where bytes from outside are parsed: the transport, the channel and the
//! gateway's `spark-proto` frames. It holds no rights over cells or their memory. What it hands
//! to the cell manager is a queue of fixed-format messages over a shared ring (`spark-bmsg`); what
//! it gets back are complete frames to forward. The transport-independent part is
//! `spark_bmsg::bridge::Core` (tested on the host); this crate adds the PD's allocator and the
//! transports: the serial line here (`broker_serial_main`), the network in `net.rs`.
#![no_std]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use spark_bmsg::bridge::{Core, Line};
use spark_bmsg::{Reader, Writer};

// ---------------------------------------------------------------- C half (broker.c)
unsafe extern "C" {
    fn bk_heap(base: *mut usize, size: *mut usize);
    fn bk_rings(to_mgr: *mut usize, from_mgr: *mut usize, cap: *mut usize);
    fn bk_notify_mgr();
}
#[cfg(not(feature = "net"))]
unsafe extern "C" {
    /// One byte from the serial line, or -1 if none is waiting.
    fn bk_uart_getc() -> i32;
    fn bk_uart_putc(c: u8);
}

#[cfg(feature = "net")]
mod net;

// ---------------------------------------------------------------- allocator over the broker heap
struct Sbrk;
struct Brk {
    next: usize,
    end: usize,
}
struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
static BRK: SyncCell<Brk> = SyncCell(UnsafeCell::new(Brk { next: 0, end: 0 }));

unsafe impl dlmalloc::Allocator for Sbrk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let st = unsafe { &mut *BRK.0.get() };
        let size = (size + 0xffff) & !0xffff;
        if st.next + size > st.end {
            return (ptr::null_mut(), 0, 0);
        }
        let p = st.next;
        st.next += size;
        (p as *mut u8, size, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        ptr::null_mut()
    }
    fn free_part(&self, _: *mut u8, _: usize, _: usize) -> bool {
        false
    }
    fn free(&self, _: *mut u8, _: usize) -> bool {
        false
    }
    fn can_release_part(&self, _: u32) -> bool {
        false
    }
    fn allocates_zeros(&self) -> bool {
        false
    }
    fn page_size(&self) -> usize {
        0x10000
    }
}
struct Heap(UnsafeCell<dlmalloc::Dlmalloc<Sbrk>>);
unsafe impl Sync for Heap {}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).malloc(l.size(), l.align()) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe { (*self.0.get()).calloc(l.size(), l.align()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { (*self.0.get()).free(p, l.size(), l.align()) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        unsafe { (*self.0.get()).realloc(p, l.size(), l.align(), n) }
    }
}
#[global_allocator]
static HEAP: Heap = Heap(UnsafeCell::new(dlmalloc::Dlmalloc::new_with_allocator(Sbrk)));

/// Largest frame taken from the gateway (as the manager took before the split): an artifact chunk
/// or a request; what a cell cannot hold is answered here, not passed on.
const MAX_FRAME_IN: usize = 4 + spark_proto::MAX_FRAME;

/// Set the allocator up and build the core over the two rings shared with the manager.
fn start() -> Core {
    let (mut base, mut size): (usize, usize) = (0, 0);
    unsafe { bk_heap(&mut base, &mut size) };
    unsafe { *BRK.0.get() = Brk { next: base, end: base + size } };
    let (mut to_mgr, mut from_mgr, mut cap): (usize, usize, usize) = (0, 0, 0);
    unsafe { bk_rings(&mut to_mgr, &mut from_mgr, &mut cap) };
    unsafe { Core::new(Writer::new(to_mgr as *mut u8, cap), Reader::new(from_mgr as *mut u8, cap), MAX_FRAME_IN) }
}

// ---------------------------------------------------------------- serial transport
#[cfg(not(feature = "net"))]
mod serial {
use super::*;

/// The emulator's serial line (PL011 / COM1 on `-serial`): reliable, private, one "session" for
/// the life of the machine, no channel protection. Writes block; the 8-byte preamble lets the
/// gateway find the first frame after the loader's noise on the same line.
struct Serial;
impl Line for Serial {
    fn room(&mut self) -> usize {
        usize::MAX
    }
    fn send(&mut self, bytes: &[u8]) {
        for &b in bytes {
            unsafe { bk_uart_putc(b) };
        }
    }
    fn opened(&mut self) {
        self.send(&spark_proto::PREAMBLE);
    }
}

/// The broker on a serial line. It polls the UART, so this PD runs below every cell (it gets the
/// CPU when the manager and the cells wait) and never returns.
#[unsafe(no_mangle)]
pub extern "C" fn broker_serial_main() -> ! {
    let mut core = start();
    let mut line = Serial;
    core.session_begin();
    let mut buf = [0u8; 512];
    loop {
        let mut notify = core.pump_out(&mut line);
        notify |= core.pump_in();
        if core.want_input() {
            let mut n = 0;
            while n < buf.len() {
                let c = unsafe { bk_uart_getc() };
                if c < 0 {
                    break;
                }
                buf[n] = c as u8;
                n += 1;
            }
            if n > 0 {
                // A frame that does not decode is skipped; the line carries on (as it always did).
                let _ = core.feed(&buf[..n], false);
                notify |= core.pump_in();
            }
        }
        if notify {
            unsafe { bk_notify_mgr() };
        }
    }
}
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
