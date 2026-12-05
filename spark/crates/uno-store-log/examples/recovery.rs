// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Recovery time of a big journal file: open, then replay, with the bytes each reads.
//!
//! `recovery make <path> <view_mib> [rounds] [tail_mib]` writes a journal like a node's: rounds of
//! 1 KiB commits (16 MiB each) and a streamed checkpoint of `view_mib` MiB, then `tail_mib` MiB of
//! commits; geometry of the stand (64 MiB segments, 2 MiB mirror slots, 1 MiB chunks).
//! `recovery open <path>` opens and replays it, printing times and bytes read. For a cold run drop
//! the file's pages first (`posix_fadvise(DONTNEED)`, e.g. from python), the bench does not.
use std::time::Instant;

use uno_store_log::{BlockDevice, DevError, Entry, FileBlockDevice, FormatOptions, Log};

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

fn fill(buf: &mut [u8], seed: &mut u64) {
    for c in buf.chunks_mut(8) {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        let b = seed.to_le_bytes();
        c.copy_from_slice(&b[..c.len()]);
    }
}

fn commits<D: BlockDevice>(log: &mut Log<D>, mib: u64) {
    let p = vec![0x5Au8; 1024];
    for i in 0..mib * 1024 {
        let l = log.append(&p).unwrap();
        if i % 256 == 255 {
            log.flush(l).unwrap();
        }
    }
    log.flush(log.last_lsn()).unwrap();
}

fn make(path: &std::path::Path, view_mib: u64, rounds: u64, tail_mib: u64) {
    let journal = (3 * view_mib + 16 * rounds + tail_mib) * 6 / 5 + 512;
    let size = (journal << 20) + (2 + 2 * 513) * 4096;
    let _ = std::fs::remove_file(path);
    let dev = FileBlockDevice::open(path, size).unwrap();
    let o = FormatOptions { disk_uuid: [0x11; 16], node_uuid: [0x22; 16], seg_blocks: 16384, mirror_blocks: 513 };
    let mut log = Log::format(dev, o).unwrap();
    let t = Instant::now();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut piece = vec![0u8; 1 << 20];
    for _ in 0..rounds {
        commits(&mut log, 16);
        let total = view_mib << 20;
        let snap = log.last_lsn();
        log.checkpoint_begin(snap, total).unwrap();
        for _ in 0..view_mib {
            fill(&mut piece, &mut seed);
            log.checkpoint_data(&piece).unwrap();
        }
        log.checkpoint_end().unwrap();
    }
    commits(&mut log, tail_mib);
    let (used, all) = log.segments_used();
    println!("made {} in {:.1} s: segments {used}/{all}, last lsn {}", path.display(), t.elapsed().as_secs_f64(), log.last_lsn());
}

fn open(path: &std::path::Path) {
    let t = Instant::now();
    let dev = Counting { d: FileBlockDevice::open_existing(path).unwrap(), read: 0, reads: 0 };
    let mut log = Log::open(dev).unwrap();
    let t_open = t.elapsed().as_secs_f64();
    let (open_read, open_reads) = (log.device().read, log.device().reads);
    let (mut snap, mut commits, mut n) = (0u64, 0u64, 0u64);
    while let Some(e) = log.replay_next(1 << 20).unwrap() {
        match e {
            Entry::Snapshot { data, .. } => snap += data.len() as u64,
            Entry::Commit { .. } => commits += 1,
        }
        n += 1;
    }
    let t_all = t.elapsed().as_secs_f64();
    let r = *log.recovery();
    let replay_read = log.device().read - open_read;
    println!(
        "open {:.2} s (read {:.0} MiB in {} reads), replay {:.2} s (read {:.0} MiB), total {:.2} s; journal walked {:.0} MiB, {} records; snapshot {:.0} MiB, {} commits, {n} items; {:?}",
        t_open,
        open_read as f64 / (1u64 << 20) as f64,
        open_reads,
        t_all - t_open,
        replay_read as f64 / (1u64 << 20) as f64,
        t_all,
        r.bytes as f64 / (1u64 << 20) as f64,
        r.records,
        snap as f64 / (1u64 << 20) as f64,
        commits,
        r
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = std::path::Path::new(a.get(2).map(String::as_str).unwrap_or("/tmp/uno-store-log-recovery.img"));
    match a.get(1).map(String::as_str) {
        Some("make") => {
            let v = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(1024);
            let r = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(2);
            let t = a.get(5).and_then(|s| s.parse().ok()).unwrap_or(64);
            make(path, v, r, t);
        }
        Some("open") => open(path),
        _ => eprintln!("usage: recovery make <path> <view_mib> [rounds] [tail_mib] | recovery open <path>"),
    }
}
