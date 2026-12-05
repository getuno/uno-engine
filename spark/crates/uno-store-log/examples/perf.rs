// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Latency and throughput: `cargo run --release -p uno-store-log --features std --example perf
//! -- [file=/tmp/uno-store-log-perf.img]`. In-memory device and a preallocated file (pwrite +
//! fdatasync). On tmpfs fdatasync is nearly free: the file numbers show the CPU cost of the
//! format, not a disk.

use std::time::Instant;

use uno_store_log::{BlockDevice, FileBlockDevice, FormatOptions, Log, MemDevice};

fn pct(v: &mut [u64], p: f64) -> u64 {
    v.sort_unstable();
    v[((v.len() as f64 - 1.0) * p) as usize]
}

fn opts() -> FormatOptions {
    // 16 MiB segments, 1 MiB mirror slot.
    FormatOptions { disk_uuid: *b"perf-uuid-000001", node_uuid: [0; 16], seg_blocks: 4096, mirror_blocks: 257 }
}

fn latency<D: BlockDevice>(name: &str, log: &mut Log<D>, n: usize, size: usize) {
    let p = vec![0x5Au8; size];
    let mut ns = Vec::with_capacity(n);
    for i in 0..n {
        let t = Instant::now();
        let l = log.append(&p).unwrap();
        log.flush(l).unwrap();
        ns.push(t.elapsed().as_nanos() as u64);
        if i % 5000 == 4999 {
            let l = log.last_lsn();
            log.checkpoint(l, &[1u8; 4096]).unwrap();
        }
    }
    let sum: u64 = ns.iter().sum();
    println!(
        "{name}: append+flush {size} B x{n}: p50 {:.1} us, p99 {:.1} us, mean {:.1} us",
        pct(&mut ns, 0.5) as f64 / 1e3,
        pct(&mut ns, 0.99) as f64 / 1e3,
        sum as f64 / n as f64 / 1e3
    );
}

fn group<D: BlockDevice>(name: &str, log: &mut Log<D>, batch: usize, size: usize, secs: f64) {
    let p = vec![0x33u8; size];
    let t = Instant::now();
    let (mut batches, mut appends) = (0u64, 0u64);
    while t.elapsed().as_secs_f64() < secs {
        let mut l = 0;
        for _ in 0..batch {
            l = log.append(&p).unwrap();
        }
        log.flush(l).unwrap();
        batches += 1;
        appends += batch as u64;
        if batches % 64 == 0 {
            let (used, total) = log.segments_used();
            if used * 2 >= total {
                let l = log.last_lsn();
                log.checkpoint(l, &[1u8; 4096]).unwrap();
            }
        }
    }
    let s = t.elapsed().as_secs_f64();
    println!(
        "{name}: group commit {batch} x {size} B: {:.0} flushes/s, {:.0} appends/s, {:.1} MB/s",
        batches as f64 / s,
        appends as f64 / s,
        appends as f64 * size as f64 / s / 1e6
    );
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/tmp/uno-store-log-perf.img".into());
    let path = std::path::Path::new(&path);
    let size = 128u64 << 20;

    let mut mem = MemDevice::new(size / 4096);
    let mut log = Log::format(&mut mem, opts()).unwrap();
    latency("mem ", &mut log, 50_000, 256);
    for b in [1, 8, 64, 256] {
        group("mem ", &mut log, b, 256, 1.0);
    }
    drop(log);

    let _ = std::fs::remove_file(path);
    let dev = FileBlockDevice::open(path, size).unwrap();
    let mut log = Log::format(dev, opts()).unwrap();
    latency("file", &mut log, 20_000, 256);
    for b in [1, 8, 64, 256] {
        group("file", &mut log, b, 256, 1.0);
    }
    // Recovery: ~48 MiB of 1 KiB commits after the last checkpoint.
    let l = log.last_lsn();
    log.checkpoint(l, &[1u8; 4096]).unwrap();
    let p = vec![0x77u8; 1000];
    let mut n = 0u64;
    for i in 0..48_000 {
        let l = log.append(&p).unwrap();
        if i % 256 == 255 {
            log.flush(l).unwrap();
        }
        n += 1;
    }
    log.flush(log.last_lsn()).unwrap();
    drop(log);
    let t = Instant::now();
    let dev = FileBlockDevice::open_existing(path).unwrap();
    let mut log = Log::open(dev).unwrap();
    let t_open = t.elapsed();
    let mut seen = 0u64;
    log.replay(|_| -> Result<(), ()> {
        seen += 1;
        Ok(())
    })
    .unwrap();
    let t_all = t.elapsed();
    let r = *log.recovery();
    println!(
        "file: recovery of {} records / {:.1} MiB walked: open {:.0} ms, open+replay {:.0} ms ({} entries, {} commits written)",
        r.records,
        r.bytes as f64 / (1 << 20) as f64,
        t_open.as_secs_f64() * 1e3,
        t_all.as_secs_f64() * 1e3,
        seen,
        n
    );
    drop(log);
    let _ = std::fs::remove_file(path);
}
