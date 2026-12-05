// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Bounds-checked cursors over byte slices.
//!
//! All multi-byte integers on the wire are little-endian. Neither cursor indexes a slice: every
//! access goes through `split_first_chunk` / `split_at_checked`, which return `None` instead of
//! panicking. A field is consumed when it is read, so the parser cannot read the same bytes twice.

/// The input ended before the field did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Short;

/// Read cursor.
pub struct Rd<'a> {
    rest: &'a [u8],
}

impl<'a> Rd<'a> {
    /// Start at the first byte of `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Rd { rest: bytes }
    }

    /// Bytes not yet consumed.
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Consume exactly `N` bytes.
    pub fn bytes<const N: usize>(&mut self) -> Result<[u8; N], Short> {
        match self.rest.split_first_chunk::<N>() {
            Some((head, tail)) => {
                self.rest = tail;
                Ok(*head)
            }
            None => Err(Short),
        }
    }

    /// Consume one byte.
    pub fn u8(&mut self) -> Result<u8, Short> {
        self.bytes::<1>().map(u8::from_le_bytes)
    }

    /// Consume a little-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, Short> {
        self.bytes::<2>().map(u16::from_le_bytes)
    }

    /// Consume a little-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, Short> {
        self.bytes::<4>().map(u32::from_le_bytes)
    }

    /// Consume a little-endian `u64`.
    pub fn u64(&mut self) -> Result<u64, Short> {
        self.bytes::<8>().map(u64::from_le_bytes)
    }

    /// Consume `n` reserved bytes; `Ok(true)` if all of them are zero.
    pub fn zeros(&mut self, n: usize) -> Result<bool, Short> {
        match self.rest.split_at_checked(n) {
            Some((head, tail)) => {
                self.rest = tail;
                Ok(head.iter().all(|&b| b == 0))
            }
            None => Err(Short),
        }
    }

    /// Consume everything that is left; `true` if all of it is zero.
    pub fn rest_is_zero(&mut self) -> bool {
        let all_zero = self.rest.iter().all(|&b| b == 0);
        self.rest = &[];
        all_zero
    }
}

/// Write cursor over a buffer that starts zeroed. Writing past the end does not panic: it marks
/// the cursor as failed (see [`Wr::ok`]) and drops the write.
pub struct Wr<'a> {
    rest: &'a mut [u8],
    ok: bool,
}

impl<'a> Wr<'a> {
    /// Start at the first byte of `bytes`.
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Wr { rest: bytes, ok: true }
    }

    /// Append exactly `N` bytes.
    pub fn bytes<const N: usize>(&mut self, value: [u8; N]) {
        let rest = core::mem::take(&mut self.rest);
        match rest.split_first_chunk_mut::<N>() {
            Some((head, tail)) => {
                *head = value;
                self.rest = tail;
            }
            None => self.ok = false,
        }
    }

    /// Append one byte.
    pub fn u8(&mut self, v: u8) {
        self.bytes(v.to_le_bytes());
    }

    /// Append a little-endian `u16`.
    pub fn u16(&mut self, v: u16) {
        self.bytes(v.to_le_bytes());
    }

    /// Append a little-endian `u32`.
    pub fn u32(&mut self, v: u32) {
        self.bytes(v.to_le_bytes());
    }

    /// Append a little-endian `u64`.
    pub fn u64(&mut self, v: u64) {
        self.bytes(v.to_le_bytes());
    }

    /// Leave `n` reserved bytes as they are (zero).
    pub fn skip(&mut self, n: usize) {
        let rest = core::mem::take(&mut self.rest);
        match rest.split_at_mut_checked(n) {
            Some((_, tail)) => self.rest = tail,
            None => self.ok = false,
        }
    }

    /// `false` if any write did not fit. A correct layout never overflows; the encoders assert it.
    pub const fn ok(&self) -> bool {
        self.ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_in_order_and_stop_at_the_end() {
        let data = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 0, 0];
        let mut r = Rd::new(&data);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(0x0302));
        assert_eq!(r.u32(), Ok(0x0706_0504));
        assert_eq!(r.u64(), Ok(0x0f0e_0d0c_0b0a_0908));
        assert_eq!(r.remaining(), 3);
        assert_eq!(r.u32(), Err(Short));
        // a failed read consumes nothing
        assert_eq!(r.remaining(), 3);
        assert_eq!(r.zeros(4), Err(Short));
        assert_eq!(r.zeros(2), Ok(true));
        assert!(r.rest_is_zero());
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.u8(), Err(Short));
    }

    #[test]
    fn zeros_detects_garbage() {
        let data = [0u8, 0, 1, 0];
        assert_eq!(Rd::new(&data).zeros(4), Ok(false));
        assert_eq!(Rd::new(&data).zeros(2), Ok(true));
        assert!(!Rd::new(&data).rest_is_zero());
        assert_eq!(Rd::new(&[]).zeros(0), Ok(true));
    }

    #[test]
    fn write_never_overruns() {
        let mut buf = [0u8; 8];
        let mut w = Wr::new(&mut buf);
        w.u16(0xBBAA);
        w.skip(2);
        w.u32(0x4433_2211);
        assert!(w.ok());
        w.u8(0xFF);
        assert!(!w.ok());
        assert_eq!(buf, [0xAA, 0xBB, 0, 0, 0x11, 0x22, 0x33, 0x44]);

        let mut small = [0u8; 3];
        let mut w = Wr::new(&mut small);
        w.u32(0xFFFF_FFFF);
        assert!(!w.ok());
        w.u8(1); // after a failure nothing more is written
        assert!(!w.ok());
        assert_eq!(small, [0, 0, 0]);
    }
}
