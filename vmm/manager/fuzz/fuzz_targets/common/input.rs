// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A cursor over the fuzzer's bytes: every take succeeds (zeros past the end), so any input is a run.
#![allow(dead_code)]

pub struct Input<'a> {
    data: &'a [u8],
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Input { data }
    }
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        let n = N.min(self.data.len());
        b[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        b
    }
    pub fn slice(&mut self, max: usize) -> &'a [u8] {
        let n = max.min(self.data.len());
        let (a, b) = self.data.split_at(n);
        self.data = b;
        a
    }
    pub fn u8(&mut self) -> u8 {
        self.bytes::<1>()[0]
    }
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.bytes())
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }
    pub fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes())
    }
    pub fn bool(&mut self) -> bool {
        self.u8() & 1 != 0
    }
    /// A u32 index near `base` most of the time (so queues are neither always empty nor always hostile),
    /// an arbitrary one otherwise.
    pub fn index_near(&mut self, base: u32) -> u32 {
        let sel = self.u8();
        match sel % 4 {
            0 => self.u32(),
            1 => base.wrapping_add(u32::from(self.u16() % 1100)),
            2 => base.wrapping_sub(u32::from(self.u8() % 8)),
            _ => base.wrapping_add(u32::from(sel >> 2)),
        }
    }
    pub fn index16_near(&mut self, base: u16) -> u16 {
        let sel = self.u8();
        match sel % 4 {
            0 => self.u16(),
            1 => base.wrapping_add(self.u16() % 600),
            2 => base.wrapping_sub(u16::from(self.u8() % 8)),
            _ => base.wrapping_add(u16::from(sel >> 2)),
        }
    }
}
