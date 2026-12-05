// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's start after a crash through its whole sink stack on the host: the
//! Storage PD in its native harness over a device in memory (recovery), the snapshot and the
//! tail streamed over the fnd-log rings (2 MiB, as on the node) to `LinkSink`, decoded into the
//! guardian's view by `MemStore::with_sink`. Time inside the pump (the Storage PD, its mock
//! driver, the device) is told apart from the guardian's own (frames off the ring, the decode).
//!
//!   cargo run --release -p uno-guardian-link --example restart_chain [-- KEYS [TAIL]]
//!
//! KEYS (default 300 000) rows of 1 200 B (K4b's KV rows: 800 B in base64) in batches of 100,
//! then a checkpoint, then TAIL (default 3642) batches of one row.

#[path = "../tests/common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::*;
use uno_guardian_core::{MemStore, Store};
use uno_storage_pd::harness::{Harness, HarnessConfig};
use uno_storage_pd::link::{LinkSink, Pump};
use uno_storage_pd::pd::Config;
use uno_store_log::FormatOptions;

struct Timed {
    h: Harness<SharedDev>,
    spent: Duration,
    pumps: u64,
}
impl Pump for Timed {
    fn pump(&mut self) {
        let t = Instant::now();
        self.h.pump();
        self.spent += t.elapsed();
        self.pumps += 1;
    }
}

fn cfg() -> HarnessConfig {
    HarnessConfig {
        queue_capacity: 128,
        data_blocks: 1024,
        ring_size: 2 << 20,
        reorder: false,
        seed: 3,
        pd: Config {
            format_blank: Some(FormatOptions { disk_uuid: [5; 16], node_uuid: [6; 16], seg_blocks: SEG_BLOCKS * 16, mirror_blocks: MIRROR_BLOCKS }),
            ckpt_bytes: 1 << 40,
            ckpt_batches: 1 << 40,
            snap_chunk: 64 << 10,
        },
    }
}

fn main() {
    let args: Vec<usize> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let keys = args.first().copied().unwrap_or(300_000);
    let tail = args.get(1).copied().unwrap_or(3642);
    let row = 1200usize;
    let bytes = keys * (row + 30);
    // room: the fill, the snapshot, the tail, with slack (16 MiB segments)
    let segs = ((3 * bytes) >> 20) / 16 + 8;
    let dev = SharedDev(std::rc::Rc::new(std::cell::RefCell::new(uno_store_log::MemDevice::new(2 + 2 * MIRROR_BLOCKS as u64 + segs as u64 * 16 * SEG_BLOCKS as u64))));

    let t = Instant::now();
    {
        let (h, link) = Harness::boot(dev.clone(), cfg());
        let (s, _) = MemStore::with_sink(LinkSink::open(link, h).unwrap()).unwrap();
        fill(&s, 0, keys / 100, 100, row);
        s.checkpoint().unwrap().unwrap();
        fill(&s, 10_000_000, tail, 1, row);
    }
    println!("fill [host]: {keys} keys of {row} B + {tail} batches after the checkpoint, {:.1} s", t.elapsed().as_secs_f64());

    let gib = |b: f64| b / (1u64 << 30) as f64;
    let t = Instant::now();
    let (h, link) = Harness::boot(dev.clone(), cfg());
    let t_boot = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let sink = LinkSink::open(link, Timed { h, spent: Duration::ZERO, pumps: 0 }).unwrap();
    let t_open = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (s, n) = MemStore::with_sink(sink).unwrap();
    let t_load = t.elapsed().as_secs_f64();
    let (spent, pumps) = s.sink().with_pump(|p| (p.spent.as_secs_f64(), p.pumps));
    let f = s.list("").unwrap().len();
    let view = keys as f64 * (row + 20) as f64;
    println!("start [host], view {f} keys ≈ {:.3} GiB, tail {n} batches:", gib(view));
    println!("  Storage PD boot (recovery: the journal's scan)   {t_boot:>7.3} s  = {:.3} s/GiB of view", t_boot / gib(view));
    println!("  LinkSink::open (Hello, the replay's first item)  {t_open:>7.3} s");
    println!("  snapshot + tail → view (MemStore::with_sink)     {t_load:>7.3} s  = {:.3} s/GiB, {:.3} s/M keys", t_load / gib(view), t_load / (keys as f64 / 1e6));
    println!("    of which in the pump (Storage PD + device)     {spent:>7.3} s  ({pumps} pumps)");
    println!("    of which the guardian (frames, decode, apply)  {:>7.3} s", t_load - spent);
}
