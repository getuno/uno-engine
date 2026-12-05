// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's sink stack on the host: `MemStore` → the copy's `ReplSink` → `LinkSink` → the
//! Storage PD in its native harness over a device in memory that outlives a boot.

#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use uno_guardian_core::{Batch, BatchResult, MemStore, Store, Write};
use uno_guardian_link::repl::{Copy, CopyConfig, EngineConfig, NodeKey, ReplSink};
use uno_storage_pd::harness::{Harness, HarnessConfig};
use uno_storage_pd::link::LinkSink;
use uno_storage_pd::pd::Config;
use uno_store_log::{BlockDevice, DevError, FormatOptions, MemDevice};

/// A device that survives the harness: a boot after another sees what the first one wrote.
#[derive(Clone)]
pub struct SharedDev(pub Rc<RefCell<MemDevice>>);

impl BlockDevice for SharedDev {
    fn blocks(&self) -> u64 {
        self.0.borrow().blocks()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        self.0.borrow_mut().read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        self.0.borrow_mut().write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        self.0.borrow_mut().flush()
    }
}

pub const SEG_BLOCKS: u32 = 256; // 1 MiB segments
pub const MIRROR_BLOCKS: u32 = 66;

pub fn device(segs: u64) -> SharedDev {
    SharedDev(Rc::new(RefCell::new(MemDevice::new(2 + 2 * MIRROR_BLOCKS as u64 + segs * SEG_BLOCKS as u64))))
}

pub fn harness_cfg() -> HarnessConfig {
    HarnessConfig {
        queue_capacity: 32,
        data_blocks: 64,
        ring_size: 1 << 20,
        reorder: true,
        seed: 3,
        pd: Config {
            format_blank: Some(FormatOptions { disk_uuid: [5; 16], node_uuid: [6; 16], seg_blocks: SEG_BLOCKS, mirror_blocks: MIRROR_BLOCKS }),
            // The tests checkpoint when they want to.
            ckpt_bytes: 1 << 40,
            ckpt_batches: 1 << 40,
            snap_chunk: 64 << 10,
        },
    }
}

pub type Sink = LinkSink<Harness<SharedDev>>;

/// Boots the Storage PD on `dev` and opens the Guardian's sink.
pub fn open(dev: &SharedDev) -> Sink {
    let (h, link) = Harness::boot(dev.clone(), harness_cfg());
    LinkSink::open(link, h).expect("the storage opens")
}

pub fn copy() -> Arc<Copy> {
    let engine = EngineConfig::new([7; 32], NodeKey::from_seed(&[1; 32]), NodeKey::from_seed(&[2; 32]).public(), "node-a");
    Copy::new(CopyConfig { engine, strict: false, timeout_ms: 500, random: || [0x5a; 32] })
}

/// Commits `n` batches of `rows` rows of `value` bytes each (keys from `from`).
pub fn fill<S: Store>(s: &S, from: usize, n: usize, rows: usize, value: usize) {
    for b in 0..n {
        let ver = s.get("s/a:b/head").unwrap().map(|(_, v)| v).unwrap_or(0);
        let writes = (0..rows)
            .map(|r| {
                let i = from + b * rows + r;
                Write::Put { key: format!("s/a:b/r/{i:08}"), value: (0..value).map(|j| (i * 31 + j) as u8).collect() }
            })
            .collect();
        let batch = Batch { space: "a:b".into(), pos: (from / rows.max(1) + b) as u64, entry: None, writes, head: ("s/a:b/head".into(), ver, format!("{b}").into_bytes()) };
        assert!(matches!(s.batch(&batch).unwrap(), BatchResult::Applied { .. }));
    }
    s.sync(s.watermark()).unwrap();
}

/// Every key, value and version.
pub fn dump<S: Store>(s: &S) -> Vec<(String, Vec<u8>, u64)> {
    s.list("").unwrap().into_iter().map(|k| {
        let (v, ver) = s.get(&k).unwrap().unwrap();
        (k, v, ver)
    }).collect()
}

pub type Node = MemStore<ReplSink<Sink>>;

/// A boot of the node on `dev`: the store replayed through the copy's sink.
pub fn boot(dev: &SharedDev) -> (Node, Arc<Copy>) {
    let c = copy();
    let (s, _) = MemStore::with_sink(ReplSink::new(open(dev), c.clone())).expect("replay");
    (s, c)
}

/// The view of the seed's checkpoint, read back from the journal in pieces (`SeedSnap::Journal`).
pub fn read_seed<S: uno_guardian_link::repl::Checkpoints>(s: &S, upto: u64, total: u64) -> Vec<u8> {
    use uno_guardian_core::SnapshotRead;
    let mut out = Vec::new();
    while (out.len() as u64) < total {
        match s.read_seed(upto, out.len() as u64, 1 << 20) {
            SnapshotRead::Found { total: t, data } if t == total && !data.is_empty() => out.extend_from_slice(&data),
            other => panic!("at {} of {total}: {other:?}", out.len()),
        }
    }
    out
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(b).into()
}
