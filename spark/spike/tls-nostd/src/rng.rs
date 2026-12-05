// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Randomness and cycles from the CPU: RDRAND (retried, as Intel advises) and RDTSC. On seL4 a PD
//! may run both (unprivileged instructions); `probe` says whether the CPU has RDRAND.

/// RDRAND failed 10 times in a row (Intel SDM: practically never) or the CPU has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRandom;

pub fn probe() -> bool {
    // CPUID.01H:ECX.RDRAND[bit 30]
    let r = core::arch::x86_64::__cpuid(1);
    r.ecx & (1 << 30) != 0
}

#[target_feature(enable = "rdrand")]
unsafe fn rdrand64() -> Option<u64> {
    let mut v = 0u64;
    for _ in 0..10 {
        if core::arch::x86_64::_rdrand64_step(&mut v) == 1 {
            return Some(v);
        }
    }
    None
}

pub fn fill(buf: &mut [u8]) -> Result<(), NoRandom> {
    if !probe() {
        return Err(NoRandom);
    }
    for chunk in buf.chunks_mut(8) {
        let v = unsafe { rdrand64() }.ok_or(NoRandom)?;
        chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
    }
    Ok(())
}

pub fn cycles() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// rand_core for the RustCrypto crates (X25519 ephemeral keys).
pub struct Rng;

impl rand_core::RngCore for Rng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // No randomness is not a state to go on from: a key from zeros would be worse than a stop.
        fill(dest).expect("RDRAND");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        fill(dest).map_err(|_| rand_core::Error::from(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap()))
    }
}

impl rand_core::CryptoRng for Rng {}
