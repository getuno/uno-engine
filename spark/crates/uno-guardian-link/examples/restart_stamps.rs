// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's start after a crash with the copy on, through its whole sink stack on the host
//! (head stamps): `MemStore` → `ReplSink` → `LinkSink` → the Storage PD in its native
//! harness over a device in memory. A journal is written by the copy's own sink (stamps every
//! `STAMP_EVERY` bytes), then started twice: once folding every replayed batch as the code did
//! before the stamps (`lazy_max(0)`: each stamp is checked, none taken — the cost of the full
//! fold), once as the node does now (the head of the last stamp taken, only what follows it
//! hashed). Both must end on the same chain head.
//!
//!   cargo run --release -p uno-guardian-link --example restart_stamps [-- KEYS [TAIL]]
//!
//! KEYS (default 800 000) rows of 1 200 B in batches of 100, then a checkpoint, then TAIL (default
//! 6170) batches of 90 rows — the shape of the K4b stand's journal (946 MiB snapshot, 6170
//! batches / 665 MiB of tail).

#[path = "../tests/common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::*;
use uno_guardian_core::{MemStore, Store};
use uno_guardian_link::repl::ReplSink;
use uno_storage_pd::harness::{Harness, HarnessConfig};
use uno_storage_pd::link::{LinkSink, Pump};
use uno_storage_pd::pd::Config;
use uno_store_log::FormatOptions;

struct Timed {
    h: Harness<SharedDev>,
    spent: Duration,
}
impl Pump for Timed {
    fn pump(&mut self) {
        let t = Instant::now();
        self.h.pump();
        self.spent += t.elapsed();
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
    let keys = args.first().copied().unwrap_or(800_000);
    let tail = args.get(1).copied().unwrap_or(6170);
    let (row, tail_rows) = (1200usize, 90usize);
    let bytes = (2 * keys + tail * tail_rows) * (row + 40);
    let segs = (bytes + bytes / 3) / (16 << 20) + 8;
    let dev = SharedDev(std::rc::Rc::new(std::cell::RefCell::new(uno_store_log::MemDevice::new(2 + 2 * MIRROR_BLOCKS as u64 + segs as u64 * 16 * SEG_BLOCKS as u64))));
    let mib = |b: u64| b as f64 / (1u64 << 20) as f64;

    let t = Instant::now();
    let want = {
        let (h, link) = Harness::boot(dev.clone(), cfg());
        let c = copy();
        let (s, _) = MemStore::with_sink(ReplSink::new(LinkSink::open(link, h).unwrap(), c.clone())).unwrap();
        fill(&s, 0, keys / 100, 100, row);
        s.checkpoint().unwrap().unwrap();
        fill(&s, 10_000_000, tail, tail_rows, row);
        c.chain_head()
    };
    println!("fill [host]: {keys} keys of {row} B, a checkpoint, {tail} batches of {tail_rows} rows; {:.1} s; chain head at {}", t.elapsed().as_secs_f64(), want.0);

    for (name, lazy) in [("full fold (as before the stamps)", Some(0usize)), ("head stamps (now)", None)] {
        let t = Instant::now();
        let (h, link) = Harness::boot(dev.clone(), cfg());
        let t_boot = t.elapsed().as_secs_f64();
        let sink = LinkSink::open(link, Timed { h, spent: Duration::ZERO }).unwrap();
        let c = copy();
        if let Some(n) = lazy {
            c.lazy_max(n);
        }
        let t = Instant::now();
        let (s, n) = MemStore::with_sink(ReplSink::new(sink, c.clone())).unwrap();
        let t_load = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let head = c.chain_head();
        let t_head = t.elapsed().as_secs_f64();
        assert_eq!(head, want, "the restart's chain head is the one written");
        let pump = s.sink().inner().with_pump(|p| p.spent.as_secs_f64());
        let st = c.stamp_stats();
        println!("start [host], {name}: tail {n} batches");
        println!("  Storage PD boot (recovery)                 {t_boot:>7.3} s");
        println!("  snapshot + tail → view                     {t_load:>7.3} s (in the pump {pump:.3} s, the guardian {:.3} s)", t_load - pump);
        println!("  the head first asked (the rest folded)     {t_head:>7.3} s");
        println!("  stamps {} taken, {} checked, {} mismatched; hashed {:.1} MiB, skipped {:.1} MiB", st.taken, st.checked, st.mismatched, mib(st.hashed_bytes), mib(st.skipped_bytes));
        println!("  restart (boot + load + head)               {:>7.3} s; head = the written one", t_boot + t_load + t_head);
        drop(s);
    }
}
