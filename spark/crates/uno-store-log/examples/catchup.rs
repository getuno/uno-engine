// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The copy keeper's catch-up read right after a restart: a node's journal, reopened and
//! replayed, then the read of a batch one behind the last — by the walk from the tail and from the
//! mark the replay left ([`BatchLog::hint`]), with the bytes and device reads each costs.
//!
//! `catchup make <path> <mib> [view_mib]`: batches of 4-12 KiB, a streamed checkpoint of `view_mib`
//! MiB (default 64) after the first quarter, `mib` MiB of batches in all; the stand's geometry
//! (64 MiB segments, 2 MiB mirror slots). `catchup read <path>`: reopen, replay, the two reads.
use std::time::Instant;

use uno_store_log::{BatchLog, BatchRead, BatchReader, BlockDevice, DevError, FileBlockDevice, FormatOptions};

struct Counting<D> {
    d: D,
    read: u64,
    reads: u64,
}

impl<D: BlockDevice> BlockDevice for Counting<D> {
    fn blocks(&self) -> u64 {
        self.d.blocks()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        self.read += buf.len() as u64;
        self.reads += 1;
        self.d.read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        self.d.write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        self.d.flush()
    }
    fn volatile_cache(&self) -> bool {
        self.d.volatile_cache()
    }
}

fn batch(i: u64) -> Vec<u8> {
    let mut b = vec![(i % 251) as u8; 4096 + (i as usize * 977) % 8192];
    b.extend_from_slice(&i.to_le_bytes());
    b
}

fn make(path: &std::path::Path, mib: u64, view_mib: u64) {
    let size = ((mib + 3 * view_mib) * 6 / 5 + 256 << 20) + (2 + 2 * 513) * 4096;
    let _ = std::fs::remove_file(path);
    let dev = FileBlockDevice::open(path, size).unwrap();
    let o = FormatOptions { disk_uuid: [0x11; 16], node_uuid: [0x22; 16], seg_blocks: 16384, mirror_blocks: 513 };
    let mut bl = BatchLog::format(dev, o).unwrap();
    let t = Instant::now();
    let (mut bytes, mut ck) = (0u64, false);
    let mut i = 0u64;
    while bytes < mib << 20 {
        i += 1;
        let b = batch(i);
        bytes += b.len() as u64;
        bl.append(&b).unwrap();
        if i % 64 == 0 {
            bl.flush(i).unwrap();
        }
        if !ck && bytes >= mib << 18 {
            ck = true;
            bl.flush(i).unwrap();
            let piece = vec![0xA5u8; 1 << 20];
            bl.checkpoint_begin(i, view_mib << 20).unwrap();
            for _ in 0..view_mib {
                bl.checkpoint_data(&piece).unwrap();
            }
            bl.checkpoint_end().unwrap();
        }
    }
    bl.flush(i).unwrap();
    println!("made {} in {:.1} s: {i} batches, {} MiB", path.display(), t.elapsed().as_secs_f64(), bytes >> 20);
}

fn read(path: &std::path::Path) {
    let t = Instant::now();
    let dev = Counting { d: FileBlockDevice::open_existing(path).unwrap(), read: 0, reads: 0 };
    let mut bl = BatchLog::open(dev).unwrap();
    bl.replay_with_snapshot(|_| Ok(())).unwrap();
    let last = bl.last();
    println!("open + replay {:.2} s, {} marks, last batch {last}", t.elapsed().as_secs_f64(), bl.marks());
    let want = last - 1;
    for hinted in [false, true] {
        let mut rd = BatchReader::new();
        let (h1, h2) = if hinted { (bl.hint(want), bl.hint(last)) } else { (None, None) };
        let d = bl.log_mut().device_mut();
        let (b0, r0) = (d.read, d.reads);
        let t = Instant::now();
        let r = rd.read_hinted(d, want, h1).unwrap();
        let ms = t.elapsed().as_secs_f64() * 1e3;
        let (b1, r1) = (d.read, d.reads);
        assert_eq!(r, BatchRead::Found(batch(want)));
        // the next one, as the catch-up streams it
        let r2 = rd.read_hinted(d, last, h2).unwrap();
        assert_eq!(r2, BatchRead::Found(batch(last)));
        println!(
            "{}: batch {want} in {ms:.1} ms, {:.3} MiB in {} device reads; then batch {last}: {:.3} MiB in {} reads",
            if hinted { "from the mark" } else { "walk from the tail" },
            (b1 - b0) as f64 / (1u64 << 20) as f64,
            r1 - r0,
            (d.read - b1) as f64 / (1u64 << 20) as f64,
            d.reads - r1,
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = std::path::Path::new(a.get(2).map(String::as_str).unwrap_or("/tmp/uno-store-log-catchup.img"));
    match a.get(1).map(String::as_str) {
        Some("make") => {
            let m = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(1536);
            let v = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(64);
            make(path, m, v);
        }
        Some("read") => read(path),
        _ => eprintln!("usage: catchup make <path> <mib> [view_mib] | catchup read <path>"),
    }
}
