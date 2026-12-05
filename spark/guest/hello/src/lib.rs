// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Spark S0 guest. Exports:
//!   noop() -> i32              — empty call, measures call overhead
//!   run(n) -> i64              — counts primes below n, logs the result via host `spark.log`
//!   fib(n) -> i64              — naive recursive Fibonacci, pure CPU benchmark
#![no_std]

#[link(wasm_import_module = "spark")]
unsafe extern "C" {
    /// Host function: print `len` bytes at `ptr` (guest linear memory).
    fn log(ptr: *const u8, len: usize);
}

struct Buf {
    data: [u8; 96],
    len: usize,
}

impl Buf {
    const fn new() -> Self {
        Buf { data: [0; 96], len: 0 }
    }
    fn push_str(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if self.len < self.data.len() {
                self.data[self.len] = b;
                self.len += 1;
            }
        }
    }
    fn push_u64(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for &b in &tmp[i..] {
            if self.len < self.data.len() {
                self.data[self.len] = b;
                self.len += 1;
            }
        }
    }
    fn emit(&self) {
        unsafe { log(self.data.as_ptr(), self.len) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn noop() -> i32 {
    0
}

fn is_prime(n: u32) -> bool {
    if n < 2 {
        return false;
    }
    let mut d = 2u32;
    while d * d <= n {
        if n % d == 0 {
            return false;
        }
        d += 1;
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn run(n: u32) -> u64 {
    let mut count = 0u64;
    let mut i = 0u32;
    while i < n {
        if is_prime(i) {
            count += 1;
        }
        i += 1;
    }
    let mut b = Buf::new();
    b.push_str("hello from wasm: primes below ");
    b.push_u64(n as u64);
    b.push_str(" = ");
    b.push_u64(count);
    b.emit();
    count
}

#[unsafe(no_mangle)]
pub extern "C" fn fib(n: u32) -> u64 {
    if n < 2 { n as u64 } else { fib(n - 1) + fib(n - 2) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
