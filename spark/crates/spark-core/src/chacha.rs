// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! ChaCha20 keystream (RFC 8439): the only source of `random_get` bytes in a cell.
//!
//! The 32-byte seed comes from the gateway in `INVOKE` (fresh from its CSPRNG for every call), so a
//! cell needs no entropy of its own and an invocation can be replayed bit for bit from its seed.
//! Full 20 rounds rather than ChaCha8/12: guests ask for a few dozen bytes per call (runtime hash
//! seeds, UUIDs, nonces), so the cheaper variants would save nothing measurable while giving up
//! the standard, test-vector-checked construction.
//!
//! Layout: key = seed, 96-bit nonce = 0, block counter starts at 0. The counter is kept as 64 bits
//! and its high half goes into the first nonce word, so the stream never repeats (the first 2^32
//! blocks are exactly RFC 8439 with a zero nonce).

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// One 64-byte ChaCha20 block (RFC 8439 §2.3).
pub fn block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    init[4..12].copy_from_slice(key);
    init[12] = counter;
    init[13..].copy_from_slice(nonce);
    let mut s = init;
    for _ in 0..10 {
        quarter(&mut s, 0, 4, 8, 12);
        quarter(&mut s, 1, 5, 9, 13);
        quarter(&mut s, 2, 6, 10, 14);
        quarter(&mut s, 3, 7, 11, 15);
        quarter(&mut s, 0, 5, 10, 15);
        quarter(&mut s, 1, 6, 11, 12);
        quarter(&mut s, 2, 7, 8, 13);
        quarter(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for (i, w) in s.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.wrapping_add(init[i]).to_le_bytes());
    }
    out
}

fn words<const N: usize>(b: &[u8]) -> [u32; N] {
    let mut w = [0u32; N];
    for (i, x) in w.iter_mut().enumerate() {
        *x = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    }
    w
}

/// Deterministic random stream of one invocation.
pub struct ChaCha20 {
    key: [u32; 8],
    counter: u64,
    buf: [u8; 64],
    /// Bytes of `buf` already handed out (64 = empty).
    used: usize,
}

impl ChaCha20 {
    pub fn new(seed: &[u8; 32]) -> ChaCha20 {
        ChaCha20 { key: words(seed), counter: 0, buf: [0; 64], used: 64 }
    }

    pub fn fill(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.used == 64 {
                self.buf = block(&self.key, self.counter as u32, &[(self.counter >> 32) as u32, 0, 0]);
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            let n = out.len().min(64 - self.used);
            out[..n].copy_from_slice(&self.buf[self.used..self.used + n]);
            self.used += n;
            out = &mut out[n..];
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn hex(s: &str) -> alloc::vec::Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 8439 §2.3.2: key 00..1f, nonce 00:00:00:09:00:00:00:4a:00:00:00:00, counter 1.
    #[test]
    fn rfc8439_block_vector() {
        let key: alloc::vec::Vec<u8> = (0u8..32).collect();
        let nonce = hex("000000090000004a00000000");
        let got = block(&words(&key), 1, &words(&nonce));
        let want = hex(concat!(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e",
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        ));
        assert_eq!(&got[..], &want[..]);
    }

    /// RFC 8439 appendix A.1, test vectors #1 and #2 (all-zero key and nonce, counters 0 and 1),
    /// read through the stream in uneven pieces.
    #[test]
    fn zero_key_stream_in_pieces() {
        let want = hex(concat!(
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
            "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
            "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed",
            "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"
        ));
        let mut rng = ChaCha20::new(&[0; 32]);
        let mut got = alloc::vec![0u8; 128];
        let mut off = 0;
        for n in [1usize, 7, 56, 3, 61] {
            rng.fill(&mut got[off..off + n]);
            off += n;
        }
        assert_eq!(off, 128);
        assert_eq!(got, want);
    }

    #[test]
    fn same_seed_same_stream_other_seed_other_stream() {
        let (mut a, mut b, mut c) = (ChaCha20::new(&[7; 32]), ChaCha20::new(&[7; 32]), ChaCha20::new(&[8; 32]));
        let (mut x, mut y, mut z) = ([0u8; 100], [0u8; 100], [0u8; 100]);
        a.fill(&mut x);
        b.fill(&mut y);
        c.fill(&mut z);
        assert_eq!(x, y);
        assert_ne!(x, z);
    }
}
