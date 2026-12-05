// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Fuzz entry points (M1_SPEC §18: record and segment parsing, recovery from a random disk
//! image). The cargo-fuzz targets in `fuzz/` call these; `cargo test` runs them over inputs
//! from a deterministic PRNG, so they are exercised without cargo-fuzz installed.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::crc::Seed;
use crate::dev::{BLOCK, MemDevice};
use crate::format::*;
use crate::log::{Entry, FormatOptions, Log};
use crate::rng::Rng;

/// Arbitrary bytes through every decoder: record headers at each 8-byte offset, superblock,
/// segment header, mirror header, checkpoint payload. Must not panic.
pub fn fuzz_parse(data: &[u8]) {
    let seed = Seed::new(&[0; 16]);
    let mut off = 0;
    while off + REC_HEADER <= data.len() {
        if let Some(h) = decode_rec(seed, &data[off..]) {
            let _ = h.size();
        }
        off += 8;
    }
    let mut blk = [0u8; BLOCK];
    let n = data.len().min(BLOCK);
    blk[..n].copy_from_slice(&data[..n]);
    let _ = decode_sb(&blk);
    let _ = decode_seg(&[0; 16], &blk);
    let _ = decode_mirror(&[0; 16], &blk);
    if data.len() >= CKPT_PAYLOAD {
        let _ = decode_ckpt(&data[..CKPT_PAYLOAD]);
    }
}

/// Builds a small journal driven by the input (geometry, appends, flushes, checkpoints), then
/// overwrites device bytes at input-chosen places with input bytes, then opens and replays.
/// Must not panic or hang; if recovery succeeds, every replayed COMMIT must be exactly the bytes
/// appended under that LSN (corruption is never returned as data).
pub fn fuzz_recover(data: &[u8]) {
    let mut it = data.iter().copied();
    let mut next = move || it.next().unwrap_or(0);
    let seg_blocks = 4 + (next() % 8) as u32;
    let mirror_blocks = 4 + (next() % 6) as u32;
    let seg_count = 4 + (next() % 6) as u64;
    let blocks = 2 + 2 * mirror_blocks as u64 + seg_count * seg_blocks as u64;
    let mut dev = MemDevice::new(blocks);
    let opts = FormatOptions { disk_uuid: [0xA5; 16], node_uuid: [0; 16], seg_blocks, mirror_blocks };
    let Ok(mut log) = Log::format(&mut dev, opts) else { return };
    let mut appended: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let ops = next() as usize;
    for i in 0..ops {
        match next() % 8 {
            0..=4 => {
                let len = next() as usize * (1 + (next() % 4) as usize);
                let mut p = alloc::vec![0u8; len];
                Rng::new(i as u64).fill(&mut p);
                match log.append(&p) {
                    Ok(l) => {
                        appended.insert(l, p);
                    }
                    Err(_) => {
                        let l = log.last_lsn();
                        let _ = log.checkpoint(l, &l.to_le_bytes());
                    }
                }
            }
            5 | 6 => {
                let _ = log.flush(log.last_lsn());
            }
            _ => {
                let l = log.last_lsn();
                let _ = log.checkpoint(l, &l.to_le_bytes());
            }
        }
    }
    let _ = log.flush(log.last_lsn());
    drop(log);
    // Damage: (offset u32, len u8, bytes...) records until the input ends.
    let total = dev.bytes().len();
    loop {
        let (a, b, c, d) = (next(), next(), next(), next());
        let len = next() as usize % 16;
        if a == 0 && b == 0 && c == 0 && d == 0 && len == 0 {
            break;
        }
        let at = u32::from_le_bytes([a, b, c, d]) as usize % total;
        for k in 0..len {
            if at + k < total {
                dev.bytes_mut()[at + k] = next();
            }
        }
    }
    let Ok(mut log) = Log::open(&mut dev) else { return };
    let _ = log.replay(|e| -> Result<(), ()> {
        if let Entry::Commit { lsn, data } = e {
            assert_eq!(appended.get(&lsn).map(|v| &v[..]), Some(data), "replayed lsn {lsn} is not what was appended");
        }
        Ok(())
    });
}

/// Recovery from a damaged image of a real journal: a fixed journal (appends, flushes, two
/// checkpoints, a wrapped ring) is built, then the input overwrites the image: `u32 offset`
/// (modulo the image size) followed by the bytes to put there. Must not panic or hang; a
/// successful replay returns only COMMITs that were appended (by content).
pub fn fuzz_image(data: &[u8]) {
    let (mut dev, appended) = image_base();
    if data.len() >= 4 {
        let total = dev.bytes().len();
        let at = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize % total;
        let n = (data.len() - 4).min(total - at);
        dev.bytes_mut()[at..at + n].copy_from_slice(&data[4..4 + n]);
    }
    if let Ok(mut log) = Log::open(&mut dev) {
        let _ = log.replay(|e| -> Result<(), ()> {
            if let Entry::Commit { lsn, data } = e {
                assert_eq!(appended.get(&lsn).map(|v| &v[..]), Some(data), "replayed lsn {lsn} is not what was appended");
            }
            Ok(())
        });
        let _ = log.append(b"x");
        let _ = log.flush(log.last_lsn());
    }
}

fn image_base() -> (MemDevice, BTreeMap<u64, Vec<u8>>) {
    let mut dev = MemDevice::new(2 + 2 * 6 + 6 * 8);
    let opts = FormatOptions { disk_uuid: [0x3C; 16], node_uuid: [0; 16], seg_blocks: 8, mirror_blocks: 6 };
    let mut appended = BTreeMap::new();
    let mut log = Log::format(&mut dev, opts).expect("format");
    let mut rng = Rng::new(7);
    for i in 0..400u64 {
        let mut p = alloc::vec![0u8; rng.below(700) as usize];
        rng.fill(&mut p);
        let l = log.append(&p).expect("append");
        appended.insert(l, p);
        if i % 7 == 6 {
            log.flush(l).expect("flush");
        }
        if i % 60 == 59 {
            log.checkpoint(l, &l.to_le_bytes()).expect("checkpoint");
        }
    }
    log.flush(log.last_lsn()).expect("flush");
    drop(log);
    (dev, appended)
}
