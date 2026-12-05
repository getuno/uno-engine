// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `FND_STORE=pdsim:<path>`: host N over the Storage PD itself — the PD's real code
//! (`uno-storage-pd`) running in this process on its native harness (the sDDF queues and the
//! fnd-log rings in memory, a mock sDDF driver completing requests out of order) over a file.
//! The Guardian talks `fnd-log` through `LinkSink`: the same frames it will send the PD on seL4.
//! The bytes on disk are `uno-store-log`'s, so a file written here opens as `log:<path>` and the
//! other way round — and it is the format on the NVMe partition of the seL4 stand.
//!
//! - A new (empty) file is preallocated (`FND_STORE_SIZE` MiB, default 1024) and left blank: the
//!   PD formats it on its first boot (`Config::format_blank`), as it formats a blank partition.
//!   If `<state>/store.log` exists, its batches are imported first (as `log:` does): the file is
//!   formatted here, the batches appended, and the PD opens the result.
//! - Checkpoints: the PD's policy (`Durable.want_checkpoint`), from `FND_CHECKPOINT_MIB` /
//!   `FND_CHECKPOINT_BATCHES` as for `log:`; the Guardian obeys it (`wants_checkpoint`).
//! - One request at a time: every append, flush and checkpoint pumps driver and PD until nothing
//!   moves; a flush is the file's `fdatasync`. Slower than `log:` (no group commit across
//!   requests) — this is the PD's path end to end, not the fast path.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use uno_guardian::sink::{Replay, SnapSource};
use uno_guardian::{JournalSink, Lsn, StoreResult};
use uno_storage_pd::harness::{Harness, HarnessConfig};
use uno_storage_pd::link::LinkSink;
use uno_storage_pd::pd::Config;
use uno_store_log::{BatchLog, FileBlockDevice};

use crate::logsink::{Policy, format_options};

pub struct PdSink {
    link: LinkSink<Harness<FileBlockDevice>>,
    /// Flushes asked of the PD (each one an `fdatasync` when it was not durable already).
    pub syncs: AtomicU64,
    pub checkpoints: AtomicU64,
}

impl PdSink {
    /// Boots the PD on the file at `path` (a new file is preallocated; `legacy` — batches of the
    /// old `store.log` to copy into a new journal) and collects the replay.
    pub fn open(path: &Path, size_mib: u64, policy: Policy, legacy: impl FnOnce() -> Result<Vec<Vec<u8>>, String>) -> Result<PdSink, String> {
        let p = path.display();
        if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let fresh = std::fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
        let dev = if fresh {
            let dev = FileBlockDevice::open_preallocated(path, size_mib << 20).map_err(|e| format!("{p}: {e}"))?;
            let old = legacy()?;
            if old.is_empty() {
                dev // blank: the PD formats it
            } else {
                let mut log = BatchLog::format(dev, format_options(size_mib)?).map_err(|e| format!("{p}: format: {e}"))?;
                for b in &old {
                    log.append(b).map_err(|e| format!("{p}: import: {e}"))?;
                }
                log.flush(log.last()).map_err(|e| format!("{p}: import: {e}"))?;
                drop(log);
                eprintln!("[fnd] {p}: imported {} batches from store.log", old.len());
                FileBlockDevice::open_existing(path).map_err(|e| format!("{p}: {e}"))?
            }
        } else {
            FileBlockDevice::open_existing(path).map_err(|e| format!("{p}: {e}"))?
        };
        let pd = Config { format_blank: Some(format_options(size_mib)?), ckpt_bytes: policy.bytes, ckpt_batches: policy.batches, ..Config::default() };
        let (harness, link) = Harness::boot(dev, HarnessConfig { pd, ..HarnessConfig::default() });
        let link = LinkSink::open(link, harness).map_err(|e| format!("{p}: {}", e.0))?;
        Ok(PdSink { link, syncs: AtomicU64::new(0), checkpoints: AtomicU64::new(0) })
    }

    /// `(live segments, segments in the ring)` of the PD's journal.
    pub fn segments_used(&self) -> (u32, u32) {
        self.link.with_pump(|h| h.pd.log().map(|l| l.log().segments_used()).unwrap_or((0, 1)))
    }

    /// The journal's position: segment sequence number and number of segments (the ring
    /// wrapped when the first is past the second).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn ring(&self) -> (u64, u32) {
        self.link.with_pump(|h| h.pd.log().map(|l| (l.log().segment_seq(), l.log().segments_used().1)).unwrap_or((0, 0)))
    }
}

impl JournalSink for PdSink {
    fn max_batch(&self) -> Option<usize> {
        self.link.max_batch()
    }
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        self.link.append(b)
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.link.flush(lsn)
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        self.link.replay()
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        self.link.snapshot()
    }
    fn wants_checkpoint(&self) -> bool {
        self.link.wants_checkpoint()
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        self.link.checkpoint(snapshot, upto)?;
        self.checkpoints.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    // The PD's path end to end: the view streamed into fnd-log frames, the replay taken in pieces.
    fn streams_checkpoints(&self) -> bool {
        self.link.streams_checkpoints()
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        self.link.checkpoint_stream(snap, upto)?;
        self.checkpoints.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        self.link.snapshot_stream(each)
    }
}
