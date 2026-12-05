// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `FND_STORE=log:<path>`: host N journals into `uno-store-log` — the same on-disk format the
//! Storage PD writes to NVMe (M1_SPEC §13.4, §15 "one format everywhere") — over a preallocated file
//! (`pwrite` + `fdatasync`). The default stays `<state>/store.log` (one JSON line per commit).
//!
//! - A new file is formatted (random disk uuid). If `<state>/store.log` exists, its batches are
//!   copied in first, so a demo state directory moves over as is.
//! - An existing file is only ever opened, never re-formatted: a damaged journal is an error at
//!   start (`Corrupt`), not an empty store.
//! - Size: `FND_STORE_SIZE` MiB (default 1024), fixed at format and allocated then (zeros, not a
//!   sparse file: a full disk fails the start, not a write later).
//! - Checkpoints: the store snapshots its view when this sink asks (`wants_checkpoint`): after
//!   `FND_CHECKPOINT_MIB` MiB (default 64; tests use the file size / 8) or
//!   `FND_CHECKPOINT_BATCHES` batches (default 100000) since the last one, or when half the ring
//!   is live. The journal's segments are then reused: the file never fills while checkpoints
//!   keep up.
//! - Group commit without stalling appends: a flush takes the pending batch out under the log
//!   lock, writes it and `fdatasync`s through a second file handle without the lock, then marks
//!   it durable. Appends go on into the next block meanwhile; one flush in flight at a time.
//! - Replay is collect-then-apply on the opening thread. A walk‖apply pipeline (a thread reads and
//!   CRCs, the store decodes behind it over a channel) was measured on a build host and dropped: the store's
//!   side slows by 2× while the two overlap (allocator and cache contention), so the whole gets no
//!   faster warm and is slower cold; a warm 600 MiB tail is ≈ 0.7 s walk + 0.7 s apply. See
//!   `replay_bench` below for the measuring aid (acceptance 4pno).

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use uno_guardian::sink::Replay;
use uno_guardian::{JournalSink, Lsn, StoreError, StoreResult};
use uno_store_log::{BatchEntry, BatchLog, BlockDevice, FileBlockDevice, FormatOptions};

pub struct LogSink {
    log: Mutex<BatchLog<FileBlockDevice>>,
    /// A second handle on the file: the flush leader writes and syncs with it, without `log`.
    io: Mutex<FileBlockDevice>,
    /// The flush leader (and checkpoints): one batch in flight at a time.
    leader: Mutex<()>,
    durable: AtomicU64,
    loaded: Mutex<Option<Vec<(Lsn, Vec<u8>)>>>,
    snapshot: Mutex<Option<(Lsn, Vec<u8>)>>,
    policy: Policy,
    /// Bytes and batches appended since the last checkpoint; ring half full.
    since_bytes: AtomicU64,
    since_batches: AtomicU64,
    /// Size of the last snapshot: the next checkpoint waits for at least that much journal, so
    /// snapshot writing stays a bounded share of all writes as the view grows.
    last_snap: AtomicU64,
    /// Said once that a checkpoint no longer fits.
    warned_full: AtomicBool,
    pub syncs: AtomicU64,
    pub checkpoints: AtomicU64,
}

/// When to ask for a checkpoint.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub bytes: u64,
    pub batches: u64,
}

impl Policy {
    /// From `FND_CHECKPOINT_MIB` / `FND_CHECKPOINT_BATCHES`; the byte default is
    /// min(64 MiB, file / 8).
    pub fn from_env(size_mib: u64) -> Policy {
        let var = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
        Policy {
            bytes: var("FND_CHECKPOINT_MIB").map(|m| m << 20).unwrap_or(((size_mib << 20) / 8).min(64 << 20)),
            batches: var("FND_CHECKPOINT_BATCHES").unwrap_or(100_000),
        }
    }
}

fn err(e: uno_store_log::Error) -> StoreError {
    eprintln!("[fnd] uno-store-log: {e}");
    if matches!(e, uno_store_log::Error::Full) {
        return StoreError::full(format!("uno-store-log: {e}"));
    }
    StoreError(format!("uno-store-log: {e}"))
}

/// The snapshot the next checkpoint would write, estimated from the last one and what was
/// appended since (the views grow by at most the batches that changed them, plus key overhead).
fn next_snapshot_estimate(last_snap: u64, since_bytes: u64) -> u64 {
    last_snap + since_bytes + since_bytes / 4
}

/// The checkpoint policy proper, shared by the host sink and (in shape) the Storage PD:
/// `fits` — the estimated snapshot still fits the ring; `free`/`need` — free segments and the
/// segments the checkpoint takes. Nothing is asked for when nothing was appended (no checkpoint
/// loop), nor when it would not fit (the tail stays in the journal, replay covers it; appends
/// are refused with `journal full` once the ring is full — not a failure).
fn policy_wants(p: &Policy, since_bytes: u64, since_batches: u64, last_snap: u64, used: u32, total: u32, fits: bool, need: u64) -> bool {
    if since_batches == 0 || !fits {
        return false;
    }
    let free = total.saturating_sub(used) as u64;
    since_bytes >= p.bytes.max(last_snap)
        || since_batches >= p.batches
        || (used * 2 > total && since_bytes >= last_snap / 2)
        // Early: the ring is getting tight — checkpoint while it still fits with room to spare.
        || free <= need + need / 2 + 1
}

fn random_uuid() -> Result<[u8; 16], String> {
    use std::io::Read as _;
    let mut u = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut u)).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(u)
}

/// How a new journal of `size_mib` is formatted (here and by the Storage PD under `pdsim:`): a
/// random disk uuid; small files (tests) get small segments, the default is 64 MiB.
pub(crate) fn format_options(size_mib: u64) -> Result<FormatOptions, String> {
    let mut o = FormatOptions::new(random_uuid()?);
    if size_mib < 512 {
        o.seg_blocks = ((size_mib << 20) / 4096 / 8).clamp(64, 16384) as u32;
        // Mirror slots of 512 KiB (records up to ~500 KiB) instead of 2 MiB.
        o.mirror_blocks = 129;
    }
    Ok(o)
}

impl LogSink {
    /// Opens the journal at `path`, formatting it if the file is new. `legacy` — batches to copy
    /// into a new journal (the old `store.log`).
    pub fn open(path: &Path, size_mib: u64, policy: Policy, legacy: impl FnOnce() -> Result<Vec<Vec<u8>>, String>) -> Result<LogSink, String> {
        let p = path.display();
        if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let fresh = std::fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
        let mut log = if fresh {
            let dev = FileBlockDevice::open_preallocated(path, size_mib << 20).map_err(|e| format!("{p}: {e}"))?;
            let mut log = BatchLog::format(dev, format_options(size_mib)?).map_err(|e| format!("{p}: format: {e}"))?;
            let old = legacy()?;
            if !old.is_empty() {
                for b in &old {
                    log.append(b).map_err(|e| format!("{p}: import: {e}"))?;
                }
                log.flush(log.last()).map_err(|e| format!("{p}: import: {e}"))?;
                eprintln!("[fnd] {p}: imported {} batches from store.log", old.len());
            }
            // Re-open so the imported batches come back through replay like on any start.
            drop(log);
            let dev = FileBlockDevice::open_existing(path).map_err(|e| format!("{p}: {e}"))?;
            BatchLog::open(dev).map_err(|e| format!("{p}: {e}"))?
        } else {
            let dev = FileBlockDevice::open_existing(path).map_err(|e| format!("{p}: {e}"))?;
            BatchLog::open(dev).map_err(|e| format!("{p}: {e}"))?
        };
        let mut batches = Vec::new();
        let mut snap: Option<(Lsn, Vec<u8>)> = None;
        let t0 = std::time::Instant::now();
        log.replay_with_snapshot(|e| {
            match e {
                BatchEntry::Snapshot { batch_lsn, data, .. } => snap.get_or_insert_with(|| (batch_lsn, Vec::new())).1.extend_from_slice(data),
                BatchEntry::Batch { lsn, data } => batches.push((lsn, data.to_vec())),
            }
            Ok(())
        })
        .map_err(|e| format!("{p}: replay: {e}"))?;
        let r = *log.log().recovery();
        eprintln!(
            "[fnd] {p}: uno-store-log epoch {}, {} records ({} KiB) walked in {:.2} s, snapshot {}, {} batches after it{}{}",
            r.epoch,
            r.records,
            r.bytes / 1024,
            t0.elapsed().as_secs_f64(),
            snap.as_ref().map(|(u, b)| format!("at batch {u} ({} KiB)", b.len() / 1024)).unwrap_or_else(|| "none".into()),
            batches.len(),
            if r.mirror_repaired { ", last batch repaired from the mirror" } else { "" },
            if r.headers_repaired > 0 { format!(", {} segment header(s) repaired", r.headers_repaired) } else { String::new() }
        );
        let durable = log.durable();
        let io = log.log().device().try_clone().map_err(|e| format!("{p}: {e}"))?;
        // The checkpoint policy continues where the journal stands (the executor's finding
        // wgm3: counters that restart from zero let a tight ring fill up before the policy fires).
        let (since_bytes, since_batches) = log.log().since_checkpoint();
        let last_snap = log.log().last_snapshot_len().unwrap_or(0);
        let (used, total) = log.log().segments_used();
        if !log.log().checkpoint_fits(next_snapshot_estimate(last_snap, since_bytes)) {
            eprintln!("[fnd] {p}: a checkpoint of the views (~{} KiB) does not fit the journal ({used} of {total} segments live): writes stop with 507 storage_full when the ring is full — move the node to a larger journal", next_snapshot_estimate(last_snap, since_bytes) / 1024);
        }
        Ok(LogSink {
            log: Mutex::new(log),
            io: Mutex::new(io),
            leader: Mutex::new(()),
            durable: AtomicU64::new(durable),
            loaded: Mutex::new(Some(batches)),
            snapshot: Mutex::new(snap),
            policy,
            since_bytes: AtomicU64::new(since_bytes),
            since_batches: AtomicU64::new(since_batches),
            last_snap: AtomicU64::new(last_snap),
            warned_full: AtomicBool::new(false),
            syncs: AtomicU64::new(0),
            checkpoints: AtomicU64::new(0),
        })
    }
}

impl LogSink {
    /// `(live segments, segments in the ring)`.
    pub fn segments_used(&self) -> (u32, u32) {
        lock(&self.log).log().segments_used()
    }

    /// `(segment seq being written, segments in the ring)`: seq > ring size = the ring wrapped.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn ring(&self) -> (u64, u32) {
        let g = lock(&self.log);
        (g.log().segment_seq(), g.log().segments_used().1)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl JournalSink for LogSink {
    fn max_batch(&self) -> Option<usize> {
        Some(lock(&self.log).max_batch())
    }
    fn append(&self, batch: &[u8]) -> StoreResult<Lsn> {
        let mut g = lock(&self.log);
        let lsn = g.append(batch).map_err(err)?;
        drop(g);
        self.since_bytes.fetch_add(batch.len() as u64 + 48, Ordering::Relaxed);
        self.since_batches.fetch_add(1, Ordering::Relaxed);
        Ok(lsn)
    }

    /// Group commit: callers already covered return at once; otherwise one leader takes the
    /// pending batch (under the log lock, briefly), writes and syncs it with its own handle
    /// (appends continue meanwhile), then marks it durable. Followers that queued behind the
    /// leader find their LSN covered or lead the next batch.
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        if self.durable.load(Ordering::Acquire) >= lsn {
            return Ok(());
        }
        let _lead = lock(&self.leader);
        if self.durable.load(Ordering::Acquire) >= lsn {
            return Ok(());
        }
        let prepared = lock(&self.log).prepare_flush().map_err(err)?;
        let Some((p, target)) = prepared else {
            // Nothing pending: an internal flush (a full batch) already wrote it.
            let d = lock(&self.log).durable();
            self.durable.fetch_max(d, Ordering::AcqRel);
            return Ok(());
        };
        let ok = {
            let mut io = lock(&self.io);
            p.writes.iter().all(|(lba, buf)| io.write(*lba, buf).is_ok()) && io.flush().is_ok()
        };
        lock(&self.log).complete_flush(p.last_lsn, target, ok).map_err(err)?;
        self.syncs.fetch_add(1, Ordering::Relaxed);
        // Each flush starts a fresh 4 KiB block: count the padding toward the journal's growth.
        self.since_bytes.fetch_add(4096, Ordering::Relaxed);
        self.durable.fetch_max(target, Ordering::AcqRel);
        if target < lsn {
            // Appended after this batch was taken: one more round.
            drop(_lead);
            return self.flush(lsn);
        }
        Ok(())
    }

    fn replay(&self) -> StoreResult<Replay<'_>> {
        let v = lock(&self.loaded).take().unwrap_or_default();
        Ok(Box::new(v.into_iter().map(Ok)))
    }

    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        Ok(lock(&self.snapshot).take())
    }

    fn wants_checkpoint(&self) -> bool {
        let since = self.since_bytes.load(Ordering::Relaxed);
        let batches = self.since_batches.load(Ordering::Relaxed);
        let snap = self.last_snap.load(Ordering::Relaxed);
        let est = next_snapshot_estimate(snap, since);
        let (used, total, fits, need) = {
            let g = lock(&self.log);
            let l = g.log();
            let (used, total) = l.segments_used();
            (used, total, l.checkpoint_fits(est), l.checkpoint_segments(est))
        };
        if !fits && !self.warned_full.swap(true, Ordering::Relaxed) {
            eprintln!("[fnd] uno-store-log: a checkpoint of the views (~{} KiB, {need} segments) does not fit the journal ({used} of {total} segments live): the tail stays in the journal; writes stop with 507 storage_full when the ring is full — move the node to a larger journal", est / 1024);
        }
        policy_wants(&self.policy, since, batches, snap, used, total, fits, need)
    }

    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        let _lead = lock(&self.leader);
        let mut g = lock(&self.log);
        g.checkpoint_upto(snapshot, upto).map_err(err)?;
        let d = g.durable();
        drop(g);
        self.durable.fetch_max(d, Ordering::AcqRel);
        self.since_bytes.store(0, Ordering::Relaxed);
        self.since_batches.store(0, Ordering::Relaxed);
        self.last_snap.store(snapshot.len() as u64, Ordering::Relaxed);
        self.warned_full.store(false, Ordering::Relaxed);
        self.checkpoints.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eight threads append and flush at once: every flush returns only when its batch is
    /// durable, appends never wait for a flush's disk work, group commit shares flushes, and a
    /// reopen gives every batch back, dense and intact.
    #[test]
    fn concurrent_appends_and_flushes() {
        let dir = std::env::temp_dir().join(format!("fnd-logsink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("j.img");
        let policy = Policy { bytes: u64::MAX, batches: u64::MAX };
        let sink = std::sync::Arc::new(LogSink::open(&path, 64, policy, || Ok(Vec::new())).unwrap());
        assert!(sink.replay().unwrap().next().is_none());
        let threads: Vec<_> = (0..8u8)
            .map(|t| {
                let s = sink.clone();
                std::thread::spawn(move || {
                    for i in 0..400u32 {
                        let mut b = vec![t; 1 + (i as usize * 37) % 900];
                        b.extend_from_slice(&i.to_le_bytes());
                        let lsn = s.append(&b).unwrap();
                        s.flush(lsn).unwrap();
                        assert!(s.durable.load(Ordering::Acquire) >= lsn);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let syncs = sink.syncs.load(Ordering::Relaxed);
        assert!(syncs < 3200, "group commit shared flushes: {syncs}");
        drop(sink);
        let sink = LogSink::open(&path, 64, policy, || unreachable!()).unwrap();
        let got: Vec<_> = sink.replay().unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(got.len(), 3200);
        let mut per = [0u32; 8];
        for (i, (lsn, b)) in got.iter().enumerate() {
            assert_eq!(*lsn, i as u64 + 1);
            let t = b[0] as usize;
            let n = u32::from_le_bytes(b[b.len() - 4..].try_into().unwrap());
            assert_eq!(n, per[t], "thread {t}: its batches in order");
            assert_eq!(b.len(), 1 + (n as usize * 37) % 900 + 4);
            per[t] += 1;
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn tmp(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fnd-logsink-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Acceptance finding wgm3. A 16 MiB file is a ring of 7 segments of 2 MiB. With views that
    /// stay around 300 KiB, 40 MiB of batches go through: the policy checkpoints early enough
    /// that the ring never fills, and after a reopen it continues from the journal's counters.
    #[test]
    fn bounded_views_never_fill_the_ring_and_the_policy_survives_a_reopen() {
        let dir = tmp("bounded");
        let path = dir.join("j.img");
        let policy = Policy { bytes: u64::MAX, batches: u64::MAX };
        let sink = LogSink::open(&path, 16, policy, || Ok(Vec::new())).unwrap();
        assert_eq!(sink.segments_used().1, 7);
        let view = vec![5u8; 300 << 10];
        let batch = vec![1u8; 100 << 10];
        let mut cps = 0;
        for _ in 0..400 {
            let upto = sink.append(&batch).unwrap_or_else(|e| panic!("append refused: {e}"));
            sink.flush(upto).unwrap();
            if sink.wants_checkpoint() {
                sink.checkpoint(&view, upto).unwrap();
                cps += 1;
            }
        }
        assert!(cps >= 5, "{cps}");
        let (used, total) = sink.segments_used();
        assert!(used < total, "{used}/{total}");
        let since_batches = sink.since_batches.load(Ordering::Relaxed);
        drop(sink);
        let sink = LogSink::open(&path, 16, policy, || unreachable!()).unwrap();
        assert_eq!(sink.since_batches.load(Ordering::Relaxed), since_batches, "the counters continue");
        let snap = sink.last_snap.load(Ordering::Relaxed);
        assert!(snap >= view.len() as u64 && snap <= view.len() as u64 + 64, "the snapshot as written (with the batch log's framing): {snap}");
        assert!(sink.since_bytes.load(Ordering::Relaxed) >= since_batches * (100 << 10));
        assert!(sink.replay().unwrap().count() as u64 == since_batches);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Replay speed (acceptance 4pno: a 1 GB tail must come back in ≤ 5 s; the executor measured
    /// ≈ 220 MiB/s on a build host's disk). Ignored: run by hand,
    /// `FND_BENCH_PATH=/tmp/j.img FND_BENCH_TAIL_MIB=600 cargo test -p uno-foundation-serve --release
    /// replay_bench -- --ignored --nocapture`. Fills a journal with transfer-like batches, then
    /// times the three stages of a restart: the journal walk (`LogSink::open`), the batches'
    /// decode + apply into the view (`MemStore::with_sink`), and the whole.
    #[test]
    #[ignore]
    fn replay_bench() {
        use uno_guardian::{Batch, MemStore, Write};
        let path = std::path::PathBuf::from(std::env::var("FND_BENCH_PATH").unwrap_or_else(|_| "/tmp/fnd-replay-bench.img".into()));
        let tail_mib: u64 = std::env::var("FND_BENCH_TAIL_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(600);
        let size_mib = (tail_mib * 3).max(64);
        let phase = std::env::var("FND_BENCH_PHASE").unwrap_or_else(|_| "both".into());
        let policy = Policy { bytes: u64::MAX, batches: u64::MAX };
        let t = std::time::Instant::now();
        let (n, bytes) = if phase == "replay" {
            // Filled by an earlier `FND_BENCH_PHASE=fill` run (and the page cache dropped meanwhile).
            (0, std::fs::read_to_string(path.with_extension("n")).unwrap().trim().parse::<u64>().unwrap())
        } else {
            let _ = std::fs::remove_file(&path);
            let sink = LogSink::open(&path, size_mib, policy, || Ok(Vec::new())).unwrap();
            let (mut n, mut bytes) = (0u64, 0u64);
            let payload: Vec<u8> = (0..400u32).map(|i| (i * 7) as u8).collect();
            while bytes < tail_mib << 20 {
                let pos = n + 1;
                let b = Batch {
                    space: "shop:main".into(),
                    pos,
                    entry: Some((format!("s/shop:main/j/{pos:016}"), payload[..200].to_vec())),
                    writes: vec![
                        Write::Put { key: format!("s/shop:main/r/transfer/t-{pos}"), value: payload.clone() },
                        Write::Put { key: format!("s/shop:main/i/{:064x}", pos), value: pos.to_le_bytes().to_vec() },
                    ],
                    head: ("s/shop:main/head".into(), n, format!("{pos}").into_bytes()),
                };
                let e = uno_guardian::batch::encode(&b);
                bytes += e.len() as u64 + 48;
                let lsn = sink.append(&e).unwrap();
                if pos % 64 == 0 {
                    sink.flush(lsn).unwrap();
                }
                n += 1;
            }
            sink.flush(n).unwrap();
            std::fs::write(path.with_extension("n"), format!("{bytes}")).unwrap();
            eprintln!("filled: {n} batches, {} MiB in {:.1} s", bytes >> 20, t.elapsed().as_secs_f64());
            (n, bytes)
        };
        if phase == "fill" {
            return;
        }
        // Drop the page cache's help where we can (no sudo: this is best effort — the figure is the
        // warm-cache one, i.e. the code's own cost; the disk's is on top).
        let t = std::time::Instant::now();
        let sink = LogSink::open(&path, size_mib, policy, || unreachable!()).unwrap();
        let walk = t.elapsed();
        let t2 = std::time::Instant::now();
        let (store, replayed) = MemStore::with_sink(sink).unwrap();
        let apply = t2.elapsed();
        let total = t.elapsed();
        let mib = (bytes >> 20) as f64;
        eprintln!(
            "replay of {} MiB / {replayed} batches: walk {:.2} s ({:.0} MiB/s), decode+apply {:.2} s ({:.0} MiB/s), total {:.2} s ({:.0} MiB/s); {} keys",
            bytes >> 20,
            walk.as_secs_f64(),
            mib / walk.as_secs_f64(),
            apply.as_secs_f64(),
            mib / apply.as_secs_f64(),
            total.as_secs_f64(),
            mib / total.as_secs_f64(),
            store.len()
        );
        if n > 0 {
            assert_eq!(replayed as u64, n);
        }
        if phase == "both" {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(path.with_extension("n"));
        }
    }

    /// Views that grow with every batch: once a snapshot can no longer fit the ring the sink
    /// stops asking for checkpoints, the appends end in a `journal full` refusal (not a
    /// failure: nothing written, everything durable so far replays), and a reopen says the same.
    #[test]
    fn growing_views_end_in_a_refusal_not_a_dead_node() {
        let dir = tmp("growing");
        let path = dir.join("j.img");
        let policy = Policy { bytes: u64::MAX, batches: u64::MAX };
        let sink = LogSink::open(&path, 16, policy, || Ok(Vec::new())).unwrap();
        let batch = vec![1u8; 100 << 10];
        let mut view: Vec<u8> = Vec::new();
        let mut durable = 0;
        let mut refused = None;
        for _ in 0..400 {
            match sink.append(&batch) {
                Ok(l) => {
                    sink.flush(l).unwrap();
                    durable = l;
                    view.extend_from_slice(&batch);
                }
                Err(e) => {
                    refused = Some(e);
                    break;
                }
            }
            if sink.wants_checkpoint() {
                sink.checkpoint(&view, durable).unwrap_or_else(|e| panic!("a wanted checkpoint fits: {e}"));
            }
        }
        let e = refused.expect("the ring fills up when the views keep growing");
        assert!(e.is_full(), "{e}");
        assert!(!sink.wants_checkpoint(), "no checkpoint can fit now");
        assert!(sink.append(&batch).unwrap_err().is_full(), "the same refusal again");
        let n = durable;
        drop(sink);
        let sink = LogSink::open(&path, 16, policy, || unreachable!()).unwrap();
        let (upto, snap) = sink.snapshot().unwrap().expect("a snapshot was written before the ring filled");
        let after = sink.replay().unwrap().count() as u64;
        assert_eq!(upto + after, n, "everything durable comes back: snapshot at {upto} + {after} batches");
        assert!(snap.len() as u64 == upto * (100 << 10));
        assert!(!sink.wants_checkpoint());
        assert!(sink.append(&batch).unwrap_err().is_full());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
