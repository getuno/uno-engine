// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A file (or raw block device node) as the block device: `pwrite` + `fdatasync` (host N).

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

use crate::dev::{BLOCK, BlockDevice, DevError, check_range};

pub struct FileBlockDevice {
    file: File,
    blocks: u64,
}

impl FileBlockDevice {
    /// Opens (creating, mode 0600) `path` and makes it `size` bytes (rounded down to blocks).
    /// An existing larger file keeps its size.
    pub fn open(path: &Path, size: u64) -> std::io::Result<FileBlockDevice> {
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)?;
        let have = file.metadata()?.len();
        if have < size {
            file.set_len(size)?;
        }
        let blocks = have.max(size) / BLOCK as u64;
        Ok(FileBlockDevice { file, blocks })
    }

    /// A second handle on the same file (host N writes a prepared batch with it while the log
    /// keeps taking appends).
    pub fn try_clone(&self) -> std::io::Result<FileBlockDevice> {
        Ok(FileBlockDevice { file: self.file.try_clone()?, blocks: self.blocks })
    }

    /// Like [`FileBlockDevice::open`], but the new space is written with zeros rather than
    /// left sparse: the filesystem allocates it now, so a full disk shows up here, not as a
    /// failed write in the middle of serving.
    pub fn open_preallocated(path: &Path, size: u64) -> std::io::Result<FileBlockDevice> {
        let have = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let dev = FileBlockDevice::open(path, size)?;
        let zero = vec![0u8; 1 << 20];
        let mut at = have / BLOCK as u64 * BLOCK as u64;
        let end = dev.blocks * BLOCK as u64;
        while at < end {
            let n = (end - at).min(zero.len() as u64) as usize;
            dev.file.write_all_at(&zero[..n], at)?;
            at += n as u64;
        }
        dev.file.sync_all()?;
        Ok(dev)
    }

    /// Opens an existing file at its current size.
    pub fn open_existing(path: &Path) -> std::io::Result<FileBlockDevice> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let blocks = file.metadata()?.len() / BLOCK as u64;
        Ok(FileBlockDevice { file, blocks })
    }
}

impl BlockDevice for FileBlockDevice {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        check_range(self.blocks, lba, buf.len())?;
        self.file.read_exact_at(buf, lba * BLOCK as u64).map_err(|_| DevError::Io)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        check_range(self.blocks, lba, buf.len())?;
        self.file.write_all_at(buf, lba * BLOCK as u64).map_err(|_| DevError::Io)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        self.file.sync_data().map_err(|_| DevError::Io)
    }
}
