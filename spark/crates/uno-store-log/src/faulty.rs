// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! An in-memory block device with the failures of a real disk with a volatile write cache
//! (M1_SPEC §18, "fault-injection write stand"):
//!
//! - writes land in a volatile cache; [`FaultyBlockDevice::flush`] moves them to the media;
//! - a power cut ([`FaultyBlockDevice::power_cut`]) decides for every un-flushed block on its own
//!   (so later writes may survive while earlier ones are lost = reordering): lost, persisted, torn
//!   (each 512-byte sector old or new), or torn with garbage in a sector;
//! - a crash can be armed at the N-th device operation: that write is partly accepted and every
//!   later call fails with [`DevError::Dead`] until the power cut;
//! - bit flips on the media ([`FaultyBlockDevice::flip_bit`]), I/O errors on demand.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::dev::{BLOCK, BlockDevice, DevError, check_range};
use crate::rng::Rng;

const SECTOR: usize = 512;

/// What a power cut does to one un-flushed block (weights, any scale).
#[derive(Clone, Copy, Debug)]
pub struct CutModel {
    pub lost: u64,
    pub persisted: u64,
    pub torn: u64,
    pub garbage: u64,
}

impl Default for CutModel {
    fn default() -> Self {
        CutModel { lost: 4, persisted: 4, torn: 1, garbage: 1 }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CutStats {
    pub lost: u64,
    pub persisted: u64,
    pub torn: u64,
    pub garbage: u64,
}

pub struct FaultyBlockDevice {
    media: Vec<u8>,
    cache: BTreeMap<u64, Vec<u8>>,
    ops: u64,
    crash_at: Option<u64>,
    io_error_at: Option<u64>,
    dead: bool,
    rng: Rng,
    pub model: CutModel,
    pub flushes: u64,
    pub writes: u64,
}

impl FaultyBlockDevice {
    pub fn new(blocks: u64, seed: u64) -> FaultyBlockDevice {
        FaultyBlockDevice {
            media: vec![0; blocks as usize * BLOCK],
            cache: BTreeMap::new(),
            ops: 0,
            crash_at: None,
            io_error_at: None,
            dead: false,
            rng: Rng::new(seed),
            model: CutModel::default(),
            flushes: 0,
            writes: 0,
        }
    }

    /// Device operations so far (reads, writes, flushes).
    pub fn ops(&self) -> u64 {
        self.ops
    }

    /// The `n`-th operation from now crashes (0 = the next one).
    pub fn crash_after(&mut self, n: u64) {
        self.crash_at = Some(self.ops + n);
    }

    /// The `n`-th operation from now fails with [`DevError::Io`] (the device stays alive).
    pub fn io_error_after(&mut self, n: u64) {
        self.io_error_at = Some(self.ops + n);
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Blocks written but not flushed.
    pub fn unflushed(&self) -> usize {
        self.cache.len()
    }

    /// Power loss: resolves every un-flushed block by [`CutModel`], revives the device.
    pub fn power_cut(&mut self) -> CutStats {
        let mut st = CutStats::default();
        let m = self.model;
        let total = m.lost + m.persisted + m.torn + m.garbage;
        let cache = core::mem::take(&mut self.cache);
        for (lba, new) in cache {
            let at = lba as usize * BLOCK;
            let old = &mut self.media[at..at + BLOCK];
            let r = self.rng.below(total.max(1));
            if r < m.lost {
                st.lost += 1;
            } else if r < m.lost + m.persisted {
                old.copy_from_slice(&new);
                st.persisted += 1;
            } else if r < m.lost + m.persisted + m.torn {
                for s in 0..BLOCK / SECTOR {
                    if self.rng.chance(1, 2) {
                        old[s * SECTOR..(s + 1) * SECTOR].copy_from_slice(&new[s * SECTOR..(s + 1) * SECTOR]);
                    }
                }
                st.torn += 1;
            } else {
                for s in 0..BLOCK / SECTOR {
                    if self.rng.chance(1, 2) {
                        old[s * SECTOR..(s + 1) * SECTOR].copy_from_slice(&new[s * SECTOR..(s + 1) * SECTOR]);
                    }
                }
                let s = self.rng.below((BLOCK / SECTOR) as u64) as usize;
                let mut junk = [0u8; SECTOR];
                self.rng.fill(&mut junk);
                old[s * SECTOR..(s + 1) * SECTOR].copy_from_slice(&junk);
                st.garbage += 1;
            }
        }
        self.dead = false;
        self.crash_at = None;
        self.io_error_at = None;
        st
    }

    /// Power loss where `persist(lba)` decides each un-flushed block (true = it reached the media).
    pub fn power_cut_by(&mut self, mut persist: impl FnMut(u64) -> bool) {
        let cache = core::mem::take(&mut self.cache);
        for (lba, new) in cache {
            if persist(lba) {
                let at = lba as usize * BLOCK;
                self.media[at..at + BLOCK].copy_from_slice(&new);
            }
        }
        self.dead = false;
        self.crash_at = None;
        self.io_error_at = None;
    }

    /// Flips one bit on the media (bit `bit` of block `lba`), as media decay would.
    pub fn flip_bit(&mut self, lba: u64, bit: usize) {
        let at = lba as usize * BLOCK + (bit / 8) % BLOCK;
        self.media[at] ^= 1 << (bit % 8);
    }

    /// The durable bytes of the media (what survives any power cut).
    pub fn media(&self) -> &[u8] {
        &self.media
    }

    pub fn media_mut(&mut self) -> &mut [u8] {
        &mut self.media
    }

    fn tick(&mut self) -> Result<bool, DevError> {
        if self.dead {
            return Err(DevError::Dead);
        }
        let op = self.ops;
        self.ops += 1;
        if self.io_error_at == Some(op) {
            self.io_error_at = None;
            return Err(DevError::Io);
        }
        Ok(self.crash_at == Some(op))
    }
}

impl BlockDevice for FaultyBlockDevice {
    fn blocks(&self) -> u64 {
        (self.media.len() / BLOCK) as u64
    }

    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        let n = check_range(self.blocks(), lba, buf.len())?;
        if self.tick()? {
            self.dead = true;
            return Err(DevError::Dead);
        }
        for i in 0..n {
            let dst = &mut buf[i as usize * BLOCK..(i as usize + 1) * BLOCK];
            match self.cache.get(&(lba + i)) {
                Some(b) => dst.copy_from_slice(b),
                None => {
                    let at = (lba + i) as usize * BLOCK;
                    dst.copy_from_slice(&self.media[at..at + BLOCK]);
                }
            }
        }
        Ok(())
    }

    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        let n = check_range(self.blocks(), lba, buf.len())?;
        let crash = self.tick()?;
        self.writes += 1;
        for i in 0..n {
            // A crashing write: each of its blocks may or may not have reached the cache.
            if crash && self.rng.chance(1, 2) {
                continue;
            }
            self.cache.insert(lba + i, buf[i as usize * BLOCK..(i as usize + 1) * BLOCK].to_vec());
        }
        if crash {
            self.dead = true;
            return Err(DevError::Dead);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), DevError> {
        if self.tick()? {
            // Died during the flush: some blocks may have reached the media already; the power
            // cut decides that per block, which is the same thing.
            self.dead = true;
            return Err(DevError::Dead);
        }
        self.flushes += 1;
        let cache = core::mem::take(&mut self.cache);
        for (lba, b) in cache {
            let at = lba as usize * BLOCK;
            self.media[at..at + BLOCK].copy_from_slice(&b);
        }
        Ok(())
    }
}
