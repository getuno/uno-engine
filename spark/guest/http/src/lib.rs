// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Spark S0 HTTP guest. ABI (tiny, no WASI):
//!   input_ptr() -> i32   address of the request buffer (host copies the raw HTTP request here)
//!   output_ptr() -> i32  address of the response buffer
//!   handle(len) -> i32   parse request of `len` bytes, write a full HTTP response, return its length
//! Imports: spark.log(ptr, len)
#![no_std]

#[link(wasm_import_module = "spark")]
unsafe extern "C" {
    fn log(ptr: *const u8, len: usize);
}

const IN_CAP: usize = 8192;
const OUT_CAP: usize = 8192;
static mut INPUT: [u8; IN_CAP] = [0; IN_CAP];
static mut OUTPUT: [u8; OUT_CAP] = [0; OUT_CAP];

#[unsafe(no_mangle)]
pub extern "C" fn input_ptr() -> *const u8 {
    (&raw const INPUT).cast()
}
#[unsafe(no_mangle)]
pub extern "C" fn output_ptr() -> *const u8 {
    (&raw const OUTPUT).cast()
}

struct W {
    buf: &'static mut [u8; OUT_CAP],
    len: usize,
}
impl W {
    fn s(&mut self, s: &[u8]) {
        for &b in s {
            if self.len < OUT_CAP {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
    }
    fn n(&mut self, mut v: u64) {
        let mut t = [0u8; 20];
        let mut i = 20;
        loop {
            i -= 1;
            t[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        let tmp = t;
        self.s(&tmp[i..]);
    }
}

fn count_primes(n: u32) -> u64 {
    let mut c = 0;
    for i in 2..n {
        let mut d = 2;
        let mut p = true;
        while d * d <= i {
            if i % d == 0 {
                p = false;
                break;
            }
            d += 1;
        }
        if p {
            c += 1;
        }
    }
    c
}

#[unsafe(no_mangle)]
pub extern "C" fn handle(len: u32) -> u32 {
    let all: &[u8; IN_CAP] = unsafe { &*(&raw const INPUT) };
    let input: &[u8] = &all[..(len as usize).min(IN_CAP)];
    // "GET /path HTTP/1.1" -> path
    let mut parts = input.split(|&b| b == b' ');
    let method = parts.next().unwrap_or(b"?");
    let path = parts.next().unwrap_or(b"/");
    // optional ?n=NUMBER
    let mut n: u32 = 1000;
    if let Some(q) = path.iter().position(|&b| b == b'=') {
        let mut v: u32 = 0;
        for &b in &path[q + 1..] {
            if b.is_ascii_digit() && v < 1_000_000 {
                v = v * 10 + (b - b'0') as u32;
            } else {
                break;
            }
        }
        n = v;
    }
    let primes = count_primes(n);

    // body first (into the tail of the buffer), then headers with the right Content-Length
    let mut body = W { buf: unsafe { &mut *(&raw mut OUTPUT) }, len: 4096 };
    body.s(b"Hello from WebAssembly on seL4!\nmethod=");
    body.s(method);
    body.s(b" path=");
    body.s(path);
    body.s(b"\nprimes below ");
    body.n(n as u64);
    body.s(b" = ");
    body.n(primes);
    body.s(b"\n");
    let body_len = body.len - 4096;

    let mut out = W { buf: unsafe { &mut *(&raw mut OUTPUT) }, len: 0 };
    out.s(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: ");
    out.n(body_len as u64);
    out.s(b"\r\n\r\n");
    let hdr = out.len;
    unsafe {
        let o = &mut *(&raw mut OUTPUT);
        o.copy_within(4096..4096 + body_len, hdr);
    }
    let total = hdr + body_len;

    let msg = b"handled one HTTP request";
    unsafe { log(msg.as_ptr(), msg.len()) };
    total as u32
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
