// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's start after a crash on a real disk image of the stand, on the host: the
//! Storage PD in its native harness over the image's partition (recovery), the snapshot and the
//! tail over the rings to `LinkSink`, into the guardian's view. Says what the journal holds (the
//! snapshot's bytes, the tail's batches and bytes) and what each step costs, the copy's chain
//! hash of the tail (SHA-256 of every replayed batch, as `ReplSink::replay` does) included.
//!
//! A third start goes through the copy's own sink (`ReplSink`, head stamps): on a journal
//! written before the stamps it folds the whole tail as before; on one with stamps it hashes only
//! what follows the last one.
//!
//!   cargo run --release -p uno-guardian-link --example restart_disk -- DISK.IMG
//!
//! DISK.IMG: a COPY of the stand's NVMe image (GPT, partition 1 = the journal). The recovery may
//! write to it (a torn tail is cut), so never point it at a disk another run owns.

use std::cell::Cell;
use std::time::{Duration, Instant};

use uno_guardian_core::{JournalRead, JournalSink, Lsn, MemStore, Replay, SnapSource, SnapshotRead, StoreResult};
use uno_guardian_link::repl::{Copy, CopyConfig, EngineConfig, NodeKey, ReplSink, Unheaded};
use uno_storage_pd::harness::{Harness, HarnessConfig};
use uno_storage_pd::link::{LinkSink, Pump};
use uno_storage_pd::pd::Config;
use uno_store_log::FileBlockDevice;
use uno_store_log::{BLOCK, BlockDevice, DevError};

/// Partition 1 of a GPT disk image.
struct Part {
    dev: FileBlockDevice,
    first: u64,
    blocks: u64,
}

impl Part {
    fn open(path: &str) -> Part {
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::open(path).unwrap();
        let mut hdr = [0u8; 512];
        f.read_exact_at(&mut hdr, 512).unwrap();
        assert_eq!(&hdr[..8], b"EFI PART", "{path}: no GPT");
        let entries = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let mut e = [0u8; 128];
        f.read_exact_at(&mut e, entries * 512).unwrap();
        let (lo, hi) = (u64::from_le_bytes(e[32..40].try_into().unwrap()), u64::from_le_bytes(e[40..48].try_into().unwrap()));
        let (first, blocks) = (lo * 512 / BLOCK as u64, ((hi + 1) * 512 - lo * 512) / BLOCK as u64);
        Part { dev: FileBlockDevice::open_existing(std::path::Path::new(path)).unwrap(), first, blocks }
    }
}

impl BlockDevice for Part {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        self.dev.read(self.first + lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        self.dev.write(self.first + lba, buf)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        self.dev.flush()
    }
}

struct Timed {
    h: Harness<Part>,
    spent: Duration,
}
impl Pump for Timed {
    fn pump(&mut self) {
        let t = Instant::now();
        self.h.pump();
        self.spent += t.elapsed();
    }
}

/// The sink as the PD stacks it, counting what goes by; `hash`: the copy's chain step on every
/// replayed batch (what `ReplSink::replay` adds on a node with a copy).
struct Count<J> {
    inner: J,
    hash: bool,
    snap: Cell<u64>,
    tail: Cell<(u64, u64)>,
    sha: Cell<Duration>,
}

impl<J: JournalSink> JournalSink for Count<J> {
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        self.inner.append(b)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.inner.flush(lsn)
    }
    fn read_batch(&self, lsn: Lsn) -> StoreResult<JournalRead> {
        self.inner.read_batch(lsn)
    }
    fn max_batch(&self) -> Option<usize> {
        self.inner.max_batch()
    }
    fn reads_snapshots(&self) -> bool {
        self.inner.reads_snapshots()
    }
    fn read_snapshot(&self, upto: Lsn, offset: u64, max: usize) -> StoreResult<SnapshotRead> {
        self.inner.read_snapshot(upto, offset, max)
    }
    fn journal_bytes(&self) -> u64 {
        self.inner.journal_bytes()
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        let it = self.inner.replay()?;
        let mut head = uno_repl::GENESIS;
        Ok(Box::new(it.map(move |item| {
            let (lsn, bytes) = item?;
            let (n, b) = self.tail.get();
            self.tail.set((n + 1, b + bytes.len() as u64));
            if self.hash {
                let t = Instant::now();
                head = uno_repl::batch_hash(&head, lsn, "", &bytes);
                self.sha.set(self.sha.get() + t.elapsed());
            }
            Ok((lsn, bytes))
        })))
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        self.inner.snapshot()
    }
    fn wants_checkpoint(&self) -> bool {
        self.inner.wants_checkpoint()
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        self.inner.checkpoint(snapshot, upto)
    }
    fn streams_checkpoints(&self) -> bool {
        self.inner.streams_checkpoints()
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        self.inner.checkpoint_stream(snap, upto)
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        self.inner.snapshot_stream(&mut |upto, piece| {
            self.snap.set(self.snap.get() + piece.len() as u64);
            each(upto, piece)
        })
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: restart_disk DISK.IMG (a copy)");
    // the stand's Storage PD (cell-system: --seg-blocks 16384 --ckpt-mib 4 --ckpt-batches 10000 --snap-chunk-kib 64)
    let cfg = HarnessConfig {
        queue_capacity: 128,
        data_blocks: 1024,
        ring_size: 2 << 20,
        reorder: false,
        seed: 3,
        pd: Config { format_blank: None, ckpt_bytes: 4 << 20, ckpt_batches: 10_000, snap_chunk: 64 << 10 },
    };
    let gib = |b: f64| b / (1u64 << 30) as f64;
    let mib = |b: u64| b as f64 / (1u64 << 20) as f64;
    for hash in [false, true] {
        let t = Instant::now();
        let (h, link) = Harness::boot(Part::open(&path), cfg);
        let t_boot = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let sink = LinkSink::open(link, Timed { h, spent: Duration::ZERO }).unwrap();
        let t_open = t.elapsed().as_secs_f64();
        let count = Count { inner: Unheaded(sink), hash, snap: Cell::new(0), tail: Cell::new((0, 0)), sha: Cell::new(Duration::ZERO) };
        let t = Instant::now();
        let (s, _) = MemStore::with_sink(count).unwrap();
        let t_load = t.elapsed().as_secs_f64();
        let c = s.sink();
        let pump = c.inner.0.with_pump(|p| p.spent.as_secs_f64());
        let (n, tb) = c.tail.get();
        let (keys, view) = (s.len(), c.snap.get() + tb);
        let sha = c.sha.get().as_secs_f64();
        println!("start [host, Intel] on {path}{}:", if hash { ", the copy's chain hash on" } else { "" });
        println!("  journal: snapshot {:.1} MiB, tail {n} batches {:.1} MiB; view {keys} keys", mib(c.snap.get()), mib(tb));
        println!("  Storage PD boot (recovery: the scan)       {t_boot:>7.3} s");
        println!("  LinkSink::open                             {t_open:>7.3} s");
        println!("  snapshot + tail → view                     {t_load:>7.3} s = {:.3} s/GiB read, {:.3} s/M keys", t_load / gib(view as f64), t_load / (keys as f64 / 1e6));
        println!("    in the pump (Storage PD, file reads)     {pump:>7.3} s");
        println!("    the chain hash of the tail (SHA-256)     {sha:>7.3} s{}", if hash { format!(" = {:.0} MB/s", tb as f64 / sha.max(1e-9) / 1e6) } else { String::new() });
        println!("    the guardian (frames, decode, apply)     {:>7.3} s", t_load - pump - sha);
        let t = Instant::now();
        drop(s);
        println!("  (dropping the view {:.3} s)", t.elapsed().as_secs_f64());
    }
    // the copy's sink as the node stacks it (MemStore → ReplSink → LinkSink): its own fold
    let t = Instant::now();
    let (h, link) = Harness::boot(Part::open(&path), cfg);
    let t_boot = t.elapsed().as_secs_f64();
    let sink = LinkSink::open(link, Timed { h, spent: Duration::ZERO }).unwrap();
    let count = Count { inner: sink, hash: false, snap: Cell::new(0), tail: Cell::new((0, 0)), sha: Cell::new(Duration::ZERO) };
    let engine = EngineConfig::new([7; 32], NodeKey::from_seed(&[1; 32]), NodeKey::from_seed(&[2; 32]).public(), "node-a");
    let copy = Copy::new(CopyConfig { engine, strict: false, timeout_ms: 500, random: || [0x5a; 32] });
    let t = Instant::now();
    let (s, _) = MemStore::with_sink(ReplSink::new(count, copy.clone())).unwrap();
    let t_load = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (last, _) = copy.chain_head();
    let t_head = t.elapsed().as_secs_f64();
    let st = copy.stamp_stats();
    let c = s.sink().inner();
    let pump = c.inner.with_pump(|p| p.spent.as_secs_f64());
    let (n, tb) = c.tail.get();
    println!("start [host, Intel] on {path}, the copy's sink (ReplSink, head stamps):");
    println!("  journal: tail {n} batches {:.1} MiB; chain head at {last}", mib(tb));
    println!("  Storage PD boot                            {t_boot:>7.3} s");
    println!("  snapshot + tail → view                     {t_load:>7.3} s (in the pump {pump:.3} s)");
    println!("  the head first asked (the rest folded)     {t_head:>7.3} s");
    println!("  stamps: {} taken, {} checked, {} mismatched; tail hashed {:.1} MiB, skipped {:.1} MiB", st.taken, st.checked, st.mismatched, mib(st.hashed_bytes), mib(st.skipped_bytes));
    println!("  restart total (boot + load + head)         {:>7.3} s", t_boot + t_load + t_head);
}
