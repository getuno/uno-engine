// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The loader's screen: fb/fbcon.c (the manager's font and look) on the GOP framebuffer, every byte
//! also to COM1 (0x3f8) for QEMU's serial log. A laptop has no COM1: the port reads 0xff, the writes
//! go nowhere, the wait is bounded.
use core::arch::asm;
use core::ffi::{c_char, c_int, c_void};
use core::fmt;

#[repr(C)]
pub struct Fbcon {
    base: u64,
    width: u32,
    height: u32,
    pitch: u32,
    scale: u32,
    cols: u32,
    rows: u32,
    top: u32,
    scroll_step: u32,
    cx: u32,
    cy: u32,
    attr: u32,
    ch: [[u8; 128]; 48],
    at: [[u8; 128]; 48],
}

pub const NORMAL: u32 = 0;
pub const BRIGHT: u32 = 1;
pub const DIM: u32 = 2;
pub const GOOD: u32 = 3;
pub const BAD: u32 = 4;
pub const TITLE: u32 = 5;

extern "C" {
    fn fbcon_init(c: *mut Fbcon, base: *mut c_void, width: u32, height: u32, pitch: u32, scale: u32) -> c_int;
    fn fbcon_set_top(c: *mut Fbcon, top: u32);
    fn fbcon_set_attr(c: *mut Fbcon, attr: u32);
    fn fbcon_putc(c: *mut Fbcon, ch: c_char);
    fn fbcon_write_at(c: *mut Fbcon, row: u32, col: u32, s: *const c_char, attr: u32, pad: c_int);
}

static mut CON: Fbcon = unsafe { core::mem::zeroed() };
static mut CON_READY: bool = false;

/// Rows 0..HEADER_ROWS are the fixed header (title left, facts right); the log scrolls below.
pub const HEADER_ROWS: u32 = 2;

fn outb(port: u16, v: u8) {
    unsafe { asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags)) }
}
fn inb(port: u16) -> u8 {
    let v: u8;
    unsafe { asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack, preserves_flags)) }
    v
}

const COM1: u16 = 0x3f8;

pub fn com1_putc(b: u8) {
    for _ in 0..20_000 {
        if inb(COM1 + 5) & 0x20 != 0 {
            break;
        }
    }
    outb(COM1, b);
}

/// Takes the framebuffer: `base` is its address in this address space (identity mapped under UEFI).
pub fn init(base: *mut u8, width: u32, height: u32, pitch: u32) -> bool {
    let scale = if width >= 2048 { 4 } else { 2 };
    unsafe {
        CON_READY = false;
        if fbcon_init(&raw mut CON, base.cast(), width, height, pitch, scale) != 0 {
            return false;
        }
        fbcon_set_top(&raw mut CON, HEADER_ROWS);
        CON_READY = true;
    }
    true
}

pub fn ready() -> bool {
    unsafe { CON_READY }
}

pub fn cols() -> u32 {
    unsafe { (*(&raw const CON)).cols }
}

pub fn set_attr(attr: u32) {
    if ready() {
        unsafe { fbcon_set_attr(&raw mut CON, attr) }
    }
}

/// A fixed header cell: `s` at (row, col), the rest of the row blanked in `attr` when `pad`.
pub fn write_at(row: u32, col: u32, s: &str, attr: u32, pad: bool) {
    if !ready() {
        return;
    }
    let mut z = [0u8; 129];
    let n = s.len().min(128);
    z[..n].copy_from_slice(&s.as_bytes()[..n]);
    unsafe { fbcon_write_at(&raw mut CON, row, col, z.as_ptr().cast(), attr, pad as c_int) }
}

/// `s` right-aligned on `row` in `attr` (the header's right side).
pub fn write_right(row: u32, s: &str, attr: u32) {
    let c = cols();
    let n = s.len() as u32;
    if n < c {
        write_at(row, c - n, s, attr, true);
    }
}

pub struct Out;

impl fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if b == b'\n' {
                com1_putc(b'\r');
            }
            com1_putc(b);
            crate::bootlog::capture(b);
            if ready() {
                unsafe { fbcon_putc(&raw mut CON, b as c_char) }
            }
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments) {
    let _ = fmt::Write::write_fmt(&mut Out, args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::screen::_print(format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { { $crate::screen::_print(format_args!($($arg)*)); $crate::print!("\n"); } };
}

/// A line in `attr`, then back to normal.
pub fn line(attr: u32, args: fmt::Arguments) {
    set_attr(attr);
    _print(args);
    _print(format_args!("\n"));
    set_attr(NORMAL);
}

/// Formats into a fixed buffer (for header cells, which take a NUL-terminated string).
pub struct Buf<const N: usize> {
    pub b: [u8; N],
    pub n: usize,
}

impl<const N: usize> Buf<N> {
    pub const fn new() -> Self {
        Buf { b: [0; N], n: 0 }
    }
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.n]).unwrap_or("?")
    }
}

impl<const N: usize> fmt::Write for Buf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = N - self.n;
        let n = s.len().min(room);
        self.b[self.n..self.n + n].copy_from_slice(&s.as_bytes()[..n]);
        self.n += n;
        if n < s.len() { Err(fmt::Error) } else { Ok(()) }
    }
}
