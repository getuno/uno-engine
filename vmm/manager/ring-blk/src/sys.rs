// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The C library functions the backends need (glibc, x86_64), declared by hand; shared by the
//! programs of the crate (`uno-ring-blk`, `uno-ring-net`, `uno-ring-snap`), each using its part.
#![allow(dead_code)]
use std::ffi::c_void;

pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const MAP_SHARED: i32 = 1;
pub const MAP_POPULATE: i32 = 0x8000;
pub const POLLIN: i16 = 1;
pub const EFD_CLOEXEC: i32 = 0o2000000;
pub const EFD_NONBLOCK: i32 = 0o4000;
/// `_IOW(0x94, 9, int)`
pub const FICLONE: u64 = 0x4004_9409;

#[repr(C)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

extern "C" {
    pub fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, len: usize) -> i32;
    pub fn syscall(n: i64, ...) -> i64;
    pub fn poll(fds: *mut PollFd, n: u64, timeout_ms: i32) -> i32;
    pub fn eventfd(init: u32, flags: i32) -> i32;
    pub fn ioctl(fd: i32, req: u64, ...) -> i32;
    pub fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    // R5 (uno-ring-snap): a file straight to or from a mapped snapshot slot
    pub fn read(fd: i32, buf: *mut c_void, n: usize) -> isize;
    pub fn write(fd: i32, buf: *const c_void, n: usize) -> isize;
    pub fn lseek(fd: i32, off: i64, whence: i32) -> i64;
}

// R4 (uno-ring-net): the tap device and the bridge
pub const AF_INET: i32 = 2;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_CLOEXEC: i32 = 0o2000000;
/// `_IOW('T', 202, int)`
pub const TUNSETIFF: u64 = 0x4004_54ca;
pub const IFF_TAP: i16 = 0x0002;
pub const IFF_NO_PI: i16 = 0x1000;
pub const IFF_UP: i16 = 0x1;
pub const SIOCGIFFLAGS: u64 = 0x8913;
pub const SIOCSIFFLAGS: u64 = 0x8914;
pub const SIOCGIFINDEX: u64 = 0x8933;
pub const SIOCBRADDBR: u64 = 0x89a0;
pub const SIOCBRADDIF: u64 = 0x89a2;
pub const IFNAMSIZ: usize = 16;

/// `struct ifreq` (40 bytes): the name, then a union (flags: i16, ifindex: i32, ...).
#[repr(C)]
pub struct IfReq {
    pub name: [u8; IFNAMSIZ],
    pub data: [u8; 24],
}

extern "C" {
    pub fn socket(domain: i32, ty: i32, proto: i32) -> i32;
    pub fn close(fd: i32) -> i32;
}

// gap 2.4 (uno-ring-net --mmds): the inherited MMDS tap made non-blocking, not passed on
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_SETFD: i32 = 2;
pub const FD_CLOEXEC: i32 = 1;

extern "C" {
    pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
}

// docs/X1_G1_HW.md day 2 (uno-ring-net): the wake's marks on CLOCK_MONOTONIC (the clock of unoctl's now_us)
pub const CLOCK_MONOTONIC: i32 = 1;

#[repr(C)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

extern "C" {
    pub fn clock_gettime(clock: i32, ts: *mut Timespec) -> i32;
}
