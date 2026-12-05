// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The block device the log runs over: 4 KiB blocks by LBA, plus FLUSH. In the seL4 PD this is
//! the sDDF blk queue (`READ`/`WRITE`/`FLUSH`, M1_SPEC §13.3); natively a file
//! ([`crate::FileBlockDevice`]); in tests an in-memory model with faults ([`crate::FaultyBlockDevice`]).

use alloc::vec;
use alloc::vec::Vec;

/// The transfer and on-disk block size. Every structure is laid out in these.
pub const BLOCK: usize = 4096;

/// A device failure. The log never retries silently: after one of these it refuses further
/// writes (M1_SPEC §13.5, the guardian answers `503 storage_failed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevError {
    /// The request failed (I/O error, timeout, controller reset).
    Io,
    /// Outside the device.
    OutOfRange,
    /// The device is gone (the fault model after a simulated power cut).
    Dead,
}

pub trait BlockDevice {
    /// Size in 4 KiB blocks.
    fn blocks(&self) -> u64;
    /// Reads `buf.len() / BLOCK` blocks starting at `lba`. `buf.len()` is a multiple of [`BLOCK`].
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError>;
    /// Writes whole blocks. Not durable until [`BlockDevice::flush`] returns (volatile cache).
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError>;
    /// Makes every write that completed before this call durable (NVMe FLUSH / fdatasync).
    fn flush(&mut self) -> Result<(), DevError>;
    /// `false` when the device has no volatile write cache (NVMe VWC=0, power-loss protection):
    /// then a completed write is durable and the log skips FLUSH.
    fn volatile_cache(&self) -> bool {
        true
    }
    /// A hint: `blocks` blocks at `lba` are most likely read next (the replay's next snapshot
    /// chunk). A device that reads asynchronously may start reading them now, so the reading
    /// overlaps with whatever the caller does until then; `blocks == 0` drops such a read. Never
    /// changes what a read or a write sees. The default does nothing.
    fn prefetch(&mut self, _lba: u64, _blocks: u64) {}
    /// Write with Force Unit Access. sDDF has no FUA (M1_SPEC §13.5), so the default is
    /// write + flush; a device that has it may override. The log itself only uses write + flush.
    fn write_fua(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        self.write(lba, buf)?;
        self.flush()
    }
}

impl<D: BlockDevice + ?Sized> BlockDevice for &mut D {
    fn blocks(&self) -> u64 {
        (**self).blocks()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        (**self).read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        (**self).write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        (**self).flush()
    }
    fn volatile_cache(&self) -> bool {
        (**self).volatile_cache()
    }
    fn write_fua(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        (**self).write_fua(lba, buf)
    }
    fn prefetch(&mut self, lba: u64, blocks: u64) {
        (**self).prefetch(lba, blocks)
    }
}

pub(crate) fn check_range(blocks: u64, lba: u64, len: usize) -> Result<u64, DevError> {
    if len % BLOCK != 0 {
        return Err(DevError::OutOfRange);
    }
    let n = (len / BLOCK) as u64;
    match lba.checked_add(n) {
        Some(end) if end <= blocks => Ok(n),
        _ => Err(DevError::OutOfRange),
    }
}

/// A plain RAM disk: writes are durable at once (no cache). For benchmarks and simple tests.
pub struct MemDevice {
    data: Vec<u8>,
}

impl MemDevice {
    pub fn new(blocks: u64) -> MemDevice {
        MemDevice { data: vec![0; blocks as usize * BLOCK] }
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl BlockDevice for MemDevice {
    fn blocks(&self) -> u64 {
        (self.data.len() / BLOCK) as u64
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        check_range(self.blocks(), lba, buf.len())?;
        let at = lba as usize * BLOCK;
        buf.copy_from_slice(&self.data[at..at + buf.len()]);
        Ok(())
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        check_range(self.blocks(), lba, buf.len())?;
        let at = lba as usize * BLOCK;
        self.data[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), DevError> {
        Ok(())
    }
    fn volatile_cache(&self) -> bool {
        false
    }
}
