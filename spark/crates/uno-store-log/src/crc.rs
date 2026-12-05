// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! CRC-32C (Castagnoli, reflected polynomial 0x82F63B78), the checksum of every on-disk structure.
//!
//! Why crc32c and not xxhash: it is a real error-detecting code with guarantees for the errors a
//! disk produces (all bursts up to 32 bits, all odd-bit errors, Hamming distance >= 4 well past
//! our 1 MiB records), it is what NVMe end-to-end protection, ext4, btrfs and iSCSI use, and it
//! has a CPU instruction on x86_64 (SSE4.2) and aarch64 (CRC). xxhash is faster in plain
//! software but is a hash, not a code: no detection guarantee for small bit flips.
//!
//! Software path: slice-by-8 tables built at compile time (no_std, ~1.5-2 GB/s). Hardware path:
//! x86_64 `crc32q` when the `std` feature can detect SSE4.2 at run time (inside the seL4 PD the
//! software path runs unless the image is built with `+sse4.2`).

const POLY: u32 = 0x82F6_3B78;

const fn make_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 0;
    while i < 256 {
        let mut s = 1;
        while s < 8 {
            let prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][(prev & 0xFF) as usize];
            s += 1;
        }
        i += 1;
    }
    t
}

static TABLES: [[u32; 256]; 8] = make_tables();

fn update_sw(mut crc: u32, mut data: &[u8]) -> u32 {
    while data.len() >= 8 {
        let lo = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) ^ crc;
        let hi = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        crc = TABLES[7][(lo & 0xFF) as usize]
            ^ TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ TABLES[4][(lo >> 24) as usize]
            ^ TABLES[3][(hi & 0xFF) as usize]
            ^ TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ TABLES[0][(hi >> 24) as usize];
        data = &data[8..];
    }
    for &b in data {
        crc = (crc >> 8) ^ TABLES[0][((crc ^ b as u32) & 0xFF) as usize];
    }
    crc
}

#[cfg(all(feature = "std", target_arch = "x86_64"))]
#[target_feature(enable = "sse4.2")]
unsafe fn update_hw(crc: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};
    let mut c = crc as u64;
    let mut chunks = data.chunks_exact(8);
    for ch in &mut chunks {
        c = _mm_crc32_u64(c, u64::from_le_bytes([ch[0], ch[1], ch[2], ch[3], ch[4], ch[5], ch[6], ch[7]]));
    }
    let mut c = c as u32;
    for &b in chunks.remainder() {
        c = _mm_crc32_u8(c, b);
    }
    c
}

/// Continues a running CRC state (start with [`INIT`], finish with [`finish`]).
#[inline]
pub fn update(state: u32, data: &[u8]) -> u32 {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    {
        if std::is_x86_feature_detected!("sse4.2") {
            // SAFETY: the feature is present on this CPU.
            return unsafe { update_hw(state, data) };
        }
    }
    update_sw(state, data)
}

pub const INIT: u32 = 0xFFFF_FFFF;

#[inline]
pub fn finish(state: u32) -> u32 {
    !state
}

/// Plain CRC-32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    finish(update(INIT, data))
}

/// A CRC seeded with the disk uuid: data from another format of the same device (or bytes a
/// client planted inside a payload) does not checksum as one of our records.
#[derive(Clone, Copy, Debug)]
pub struct Seed(u32);

impl Seed {
    pub fn new(uuid: &[u8; 16]) -> Seed {
        Seed(update(INIT, uuid))
    }
    pub fn state(self) -> u32 {
        self.0
    }
    pub fn crc(self, data: &[u8]) -> u32 {
        finish(update(self.0, data))
    }
    pub fn crc2(self, a: &[u8], b: &[u8]) -> u32 {
        finish(update(update(self.0, a), b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // RFC 3720 B.4 / the usual check value.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn sw_matches_dispatch_on_all_lengths() {
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i.wrapping_mul(2654435761u32) >> 13) as u8).collect();
        for n in 0..data.len() {
            assert_eq!(update_sw(INIT, &data[..n]), update(INIT, &data[..n]), "len {n}");
        }
        // Streaming in pieces equals one shot.
        let one = crc32c(&data);
        let s = update(update(INIT, &data[..333]), &data[333..]);
        assert_eq!(finish(s), one);
    }
}
