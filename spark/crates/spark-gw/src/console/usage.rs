// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Usage accounting for the console: the accumulator, the sub-millisecond carry, sealed batches
//! and the spool file that makes a batch survive a crash (docs/S2_CONSOLE_LINK.md §4, §6).
//!
//! The rule everything here serves: **a call is reported to the console exactly once**.
//! - A sealed batch has one `batch_id` for life. It is on disk before its first send and is sent
//!   again with the same id until the console answers; the console ignores a repeated id.
//! - Sealing moves usage out of the accumulator and into a batch in one atomic file replacement,
//!   so no crash point leaves the same call in both (or in neither).
//! - What a hard kill can lose is the usage added since the last checkpoint of the accumulator:
//!   an undercount in the customer's favour, bounded by the checkpoint interval.

use super::ids::ConsoleIds;
use super::time::day_string;
use super::{UsageBatch, UsageItem};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// What one accounting line has accumulated. Times are in microseconds, as the cell reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub calls: u64,
    pub cpu_us: u64,
    pub wall_us: u64,
    pub egress_bytes: u64,
    pub kv_reads: u64,
    pub kv_writes: u64,
    pub errors: u64,
}

impl Counters {
    fn add(&mut self, d: &Counters) {
        self.calls = self.calls.saturating_add(d.calls);
        self.cpu_us = self.cpu_us.saturating_add(d.cpu_us);
        self.wall_us = self.wall_us.saturating_add(d.wall_us);
        self.egress_bytes = self.egress_bytes.saturating_add(d.egress_bytes);
        self.kv_reads = self.kv_reads.saturating_add(d.kv_reads);
        self.kv_writes = self.kv_writes.saturating_add(d.kv_writes);
        self.errors = self.errors.saturating_add(d.errors);
    }
}

/// One line of the accumulator: a Spark on a UTC day (days since the epoch).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Key {
    pub user_id: i32,
    pub spark_id: i64,
    pub day: u32,
}

/// A batch with its id fixed, waiting for the console's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub batch: UsageBatch,
    /// When it was sealed (Unix s): a batch older than the console's idempotency window is not
    /// retried.
    pub sealed_unix: u64,
}

/// A batch the gateway will not send again: the console refused it line by line, or it outlived
/// the window in which a retry is safe. Kept on disk for a person to reconcile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantined {
    pub batch: UsageBatch,
    pub sealed_unix: u64,
    pub quarantined_unix: u64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OpenLine {
    #[serde(flatten)]
    key: Key,
    #[serde(flatten)]
    c: Counters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CarryLine {
    user_id: i32,
    spark_id: i64,
    cpu_us: u64,
    wall_us: u64,
}

pub const SPOOL_VERSION: u32 = 1;

/// The whole durable state, written as one file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolState {
    version: u32,
    /// Informational: which gateway wrote the file.
    gateway: String,
    sealed: Vec<Sealed>,
    open: Vec<OpenLine>,
    carry: Vec<CarryLine>,
    quarantine: Vec<Quarantined>,
}

/// Calls and CPU of one account inside a batch or the whole ledger.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserTotals {
    pub calls: u64,
    pub cpu_us: u64,
}

pub fn batch_totals(batch: &UsageBatch) -> HashMap<i32, UserTotals> {
    let mut m: HashMap<i32, UserTotals> = HashMap::new();
    for it in &batch.items {
        let t = m.entry(it.user_id).or_default();
        t.calls += it.calls;
        t.cpu_us += it.cpu_ms.saturating_mul(1000);
    }
    m
}

/// In-memory usage state of one gateway.
pub struct Ledger {
    gateway: String,
    max_items: usize,
    open: BTreeMap<Key, Counters>,
    /// Microseconds below one millisecond that the last seal could not put into a batch, per Spark.
    carry: BTreeMap<(i32, i64), (u64, u64)>,
    sealed: VecDeque<Sealed>,
    quarantine: Vec<Quarantined>,
    /// Memory differs from what the spool file holds.
    dirty: bool,
}

impl Ledger {
    pub fn new(gateway: &str, max_items: usize) -> Ledger {
        Ledger {
            gateway: gateway.to_string(),
            max_items: max_items.max(1),
            open: BTreeMap::new(),
            carry: BTreeMap::new(),
            sealed: VecDeque::new(),
            quarantine: Vec::new(),
            dirty: false,
        }
    }

    /// Continue from a spool file: sealed batches keep their ids, the accumulator and the carry
    /// are as they were at the last write.
    pub fn restore(gateway: &str, max_items: usize, st: SpoolState) -> Ledger {
        let mut l = Ledger::new(gateway, max_items);
        for line in st.open {
            l.open.entry(line.key).or_default().add(&line.c);
        }
        for c in st.carry {
            let e = l.carry.entry((c.user_id, c.spark_id)).or_default();
            e.0 += c.cpu_us;
            e.1 += c.wall_us;
        }
        l.sealed = st.sealed.into();
        l.quarantine = st.quarantine;
        l
    }

    pub fn state(&self) -> SpoolState {
        SpoolState {
            version: SPOOL_VERSION,
            gateway: self.gateway.clone(),
            sealed: self.sealed.iter().cloned().collect(),
            open: self.open.iter().map(|(k, c)| OpenLine { key: *k, c: *c }).collect(),
            carry: self.carry.iter().map(|(&(user_id, spark_id), &(cpu_us, wall_us))| CarryLine { user_id, spark_id, cpu_us, wall_us }).collect(),
            quarantine: self.quarantine.clone(),
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
    pub fn mark_clean(&mut self) {
        self.dirty = false;
    }
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// One billed call (or any other delta) of a Spark on a day.
    pub fn add(&mut self, ids: ConsoleIds, day: u32, d: &Counters) {
        self.open.entry(Key { user_id: ids.user_id, spark_id: ids.spark_id, day }).or_default().add(d);
        self.dirty = true;
    }

    pub fn open_lines(&self) -> usize {
        self.open.len()
    }
    pub fn sealed_len(&self) -> usize {
        self.sealed.len()
    }
    pub fn front(&self) -> Option<&Sealed> {
        self.sealed.front()
    }
    pub fn quarantine(&self) -> &[Quarantined] {
        &self.quarantine
    }

    /// Turn the accumulator (up to `max_items` lines) into one batch with the id `new_id` gives.
    /// Only when no batch is waiting: one batch in flight keeps the order. Whole milliseconds go
    /// into the batch, the rest stays in the carry of the Spark. Returns whether a batch was made.
    pub fn seal(&mut self, now_unix: u64, new_id: impl FnOnce() -> String) -> bool {
        if !self.sealed.is_empty() || self.open.is_empty() {
            return false;
        }
        let keys: Vec<Key> = self.open.keys().take(self.max_items).copied().collect();
        let mut items = Vec::with_capacity(keys.len());
        for k in keys {
            let c = self.open.remove(&k).unwrap_or_default();
            let carry = self.carry.entry((k.user_id, k.spark_id)).or_default();
            let cpu = carry.0.saturating_add(c.cpu_us);
            let wall = carry.1.saturating_add(c.wall_us);
            *carry = (cpu % 1000, wall % 1000);
            if *carry == (0, 0) {
                self.carry.remove(&(k.user_id, k.spark_id));
            }
            let item = UsageItem {
                user_id: k.user_id,
                spark_id: k.spark_id,
                day: day_string(k.day),
                calls: c.calls,
                cpu_ms: cpu / 1000,
                wall_ms: wall / 1000,
                egress_bytes: c.egress_bytes,
                kv_reads: c.kv_reads,
                kv_writes: c.kv_writes,
                errors: c.errors,
            };
            if item.calls | item.cpu_ms | item.wall_ms | item.egress_bytes | item.kv_reads | item.kv_writes | item.errors != 0 {
                items.push(item);
            }
        }
        self.dirty = true;
        if items.is_empty() {
            return false;
        }
        self.sealed.push_back(Sealed { batch: UsageBatch { batch_id: new_id(), gateway: self.gateway.clone(), items }, sealed_unix: now_unix });
        true
    }

    /// The console answered for the front batch: it is done.
    pub fn ack_front(&mut self, batch_id: &str) -> Option<UsageBatch> {
        if self.sealed.front().is_some_and(|s| s.batch.batch_id == batch_id) {
            self.dirty = true;
            return self.sealed.pop_front().map(|s| s.batch);
        }
        None
    }

    /// The console refused the front batch as a whole (`422 SPARK_BAD_BATCH`: nothing applied, id
    /// not consumed): replace it with one batch per line, each with a new id, in the same order.
    /// Returns how many batches replaced it (0 if it had a single line or is not the front).
    pub fn split_front(&mut self, batch_id: &str, mut new_id: impl FnMut() -> String) -> usize {
        if !self.sealed.front().is_some_and(|s| s.batch.batch_id == batch_id && s.batch.items.len() > 1) {
            return 0;
        }
        let Some(s) = self.sealed.pop_front() else { return 0 };
        let n = s.batch.items.len();
        for item in s.batch.items.into_iter().rev() {
            self.sealed.push_front(Sealed { batch: UsageBatch { batch_id: new_id(), gateway: s.batch.gateway.clone(), items: vec![item] }, sealed_unix: s.sealed_unix });
        }
        self.dirty = true;
        n
    }

    /// Stop sending the front batch and keep it for a person.
    pub fn quarantine_front(&mut self, batch_id: &str, reason: &str, now_unix: u64) -> Option<UsageBatch> {
        if !self.sealed.front().is_some_and(|s| s.batch.batch_id == batch_id) {
            return None;
        }
        let s = self.sealed.pop_front()?;
        self.quarantine.push(Quarantined { batch: s.batch.clone(), sealed_unix: s.sealed_unix, quarantined_unix: now_unix, reason: reason.to_string() });
        self.dirty = true;
        Some(s.batch)
    }

    /// Calls (and CPU) per account that the console has not confirmed: the accumulator and the
    /// sealed batches. Quarantined batches are not included — the console will never count them.
    pub fn unacked_by_user(&self) -> HashMap<i32, UserTotals> {
        let mut m: HashMap<i32, UserTotals> = HashMap::new();
        for (k, c) in &self.open {
            let t = m.entry(k.user_id).or_default();
            t.calls += c.calls;
            t.cpu_us += c.cpu_us;
        }
        for s in &self.sealed {
            for (u, t) in batch_totals(&s.batch) {
                let e = m.entry(u).or_default();
                e.calls += t.calls;
                e.cpu_us += t.cpu_us;
            }
        }
        m
    }
}

/// The state folder of one gateway process: a lock that keeps a second process out, and the spool
/// file replaced atomically on every write.
pub struct Spool {
    dir: PathBuf,
    _lock: File,
}

impl Spool {
    /// Open (creating) the folder, take its lock and read the spool file if there is one.
    /// A file that cannot be parsed is moved aside, never deleted or half-used.
    pub fn open(dir: &Path) -> Result<(Spool, Option<SpoolState>), String> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("state dir {}: {e}", dir.display()))?;
        let lock_path = dir.join("lock");
        let lock = OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&lock_path).map_err(|e| format!("{}: {e}", lock_path.display()))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(format!("state dir {} is in use by another gateway process", dir.display())),
            Err(fs::TryLockError::Error(e)) => return Err(format!("lock {}: {e}", lock_path.display())),
        }
        let spool = Spool { dir: dir.to_path_buf(), _lock: lock };
        let path = spool.path();
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((spool, None)),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        match serde_json::from_slice::<SpoolState>(&bytes) {
            Ok(st) if st.version == SPOOL_VERSION => Ok((spool, Some(st))),
            Ok(st) => Err(format!("{}: spool version {} is not supported by this gateway (expected {SPOOL_VERSION}); not touching it", path.display(), st.version)),
            Err(e) => {
                let aside = dir.join(format!("spool.json.corrupt-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)));
                fs::rename(&path, &aside).map_err(|e2| format!("{}: unreadable ({e}) and cannot be moved aside ({e2})", path.display()))?;
                eprintln!("[spark-gw] USAGE SPOOL UNREADABLE: {} ({e}); moved to {} for manual reconciliation, starting empty", path.display(), aside.display());
                Ok((spool, None))
            }
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("spool.json")
    }

    /// Replace the spool file: temporary file, fsync, rename, fsync of the folder. After this
    /// returns the new state survives a power cut; before the rename the old state is intact.
    pub fn write(&self, st: &SpoolState) -> io::Result<()> {
        let tmp = self.dir.join("spool.json.tmp");
        let bytes = serde_json::to_vec(st).map_err(io::Error::other)?;
        let mut f = OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, self.path())?;
        File::open(&self.dir)?.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(user_id: i32, spark_id: i64) -> ConsoleIds {
        ConsoleIds { user_id, spark_id }
    }
    fn call(cpu_us: u64, wall_us: u64) -> Counters {
        Counters { calls: 1, cpu_us, wall_us, egress_bytes: 10, ..Default::default() }
    }
    fn counter() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("b{n}")
        }
    }
    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("spark-gw-usage-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// 10 000 calls of 0.3 ms, a batch every 7 calls: every batch alone rounds to 2 ms, the sum of
    /// the batches is exactly floor(total / 1000) and what is left is below one millisecond.
    #[test]
    fn sub_millisecond_calls_add_up_across_batches() {
        let mut l = Ledger::new("gw", 500);
        let mut id = counter();
        let (mut cpu_ms, mut wall_ms, mut calls) = (0, 0, 0);
        for i in 0..10_000u64 {
            l.add(ids(7, 70), 20_000, &call(300, 999));
            if i % 7 == 6 {
                assert!(l.seal(1, &mut id));
                let b = l.ack_front(&l.front().unwrap().batch.batch_id.clone()).unwrap();
                assert_eq!(b.items.len(), 1);
                cpu_ms += b.items[0].cpu_ms;
                wall_ms += b.items[0].wall_ms;
                calls += b.items[0].calls;
            }
        }
        assert!(l.seal(1, &mut id));
        let b = l.ack_front(&l.front().unwrap().batch.batch_id.clone()).unwrap();
        cpu_ms += b.items[0].cpu_ms;
        wall_ms += b.items[0].wall_ms;
        calls += b.items[0].calls;
        assert_eq!(calls, 10_000);
        assert_eq!(cpu_ms, 10_000 * 300 / 1000, "3 000 ms, not 0 and not 10 000");
        assert_eq!(wall_ms, 10_000 * 999 / 1000);
        assert!(l.state().carry.iter().all(|c| c.cpu_us < 1000 && c.wall_us < 1000));
        assert_eq!(l.state().carry.iter().map(|c| c.cpu_us).sum::<u64>(), 0);
        assert_eq!(l.state().carry.iter().map(|c| c.wall_us).sum::<u64>(), 10_000 * 999 % 1000);
    }

    /// The carry belongs to the Spark, not to the day: it follows the Spark across midnight and
    /// never leaks to another Spark.
    #[test]
    fn carry_follows_the_spark_across_days_and_stays_per_spark() {
        let mut l = Ledger::new("gw", 500);
        let mut id = counter();
        l.add(ids(1, 10), 100, &call(700, 0));
        l.add(ids(1, 11), 100, &call(600, 0));
        assert!(l.seal(1, &mut id));
        let b = l.ack_front("b1").unwrap();
        assert_eq!(b.items.iter().map(|i| (i.spark_id, i.calls, i.cpu_ms)).collect::<Vec<_>>(), [(10, 1, 0), (11, 1, 0)]);
        l.add(ids(1, 10), 101, &call(700, 0));
        assert!(l.seal(1, &mut id));
        let b = l.ack_front("b2").unwrap();
        assert_eq!((b.items[0].spark_id, b.items[0].day.as_str(), b.items[0].cpu_ms), (10, "1970-04-12", 1), "700 + 700 µs = 1 ms on the next day");
        assert_eq!(l.state().carry, [CarryLine { user_id: 1, spark_id: 10, cpu_us: 400, wall_us: 0 }, CarryLine { user_id: 1, spark_id: 11, cpu_us: 600, wall_us: 0 }]);
    }

    #[test]
    fn one_batch_in_flight_and_order_is_kept() {
        let mut l = Ledger::new("gw", 2);
        let mut id = counter();
        for s in 1..=5 {
            l.add(ids(1, s), 100, &call(1000, 1000));
        }
        assert!(l.seal(5, &mut id));
        assert!(!l.seal(6, &mut id), "no second batch while the first is unanswered");
        assert_eq!(l.front().unwrap().batch.items.iter().map(|i| i.spark_id).collect::<Vec<_>>(), [1, 2], "max_items lines per batch");
        assert!(l.ack_front("nope").is_none(), "an ack for another id changes nothing");
        assert!(l.ack_front("b1").is_some());
        assert!(l.seal(7, &mut id));
        assert_eq!(l.front().unwrap().batch.items.iter().map(|i| i.spark_id).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(l.unacked_by_user()[&1].calls, 3);
    }

    #[test]
    fn bad_batch_is_split_into_single_lines_with_new_ids() {
        let mut l = Ledger::new("gw", 500);
        let mut id = counter();
        for s in 1..=3 {
            l.add(ids(s as i32, s), 100, &call(5000, 0));
        }
        assert!(l.seal(9, &mut id));
        assert_eq!(l.split_front("b1", &mut id), 3);
        assert_eq!(l.sealed_len(), 3);
        let got: Vec<_> = l.state().sealed.iter().map(|s| (s.batch.batch_id.clone(), s.batch.items[0].spark_id, s.sealed_unix)).collect();
        assert_eq!(got, [("b4".to_string(), 1, 9), ("b3".to_string(), 2, 9), ("b2".to_string(), 3, 9)], "same order, new ids, age kept");
        assert_eq!(l.split_front("b4", &mut id), 0, "a single line cannot be split");
        let q = l.quarantine_front("b4", "refused", 10).unwrap();
        assert_eq!(q.items[0].spark_id, 1);
        assert_eq!(l.quarantine().len(), 1);
        assert_eq!(l.unacked_by_user().get(&1), None, "quarantined calls are not pending");
        assert_eq!(l.unacked_by_user()[&2].calls, 1);
    }

    /// Whatever is written is read back exactly; a restart continues with the same batch ids.
    #[test]
    fn spool_round_trip_keeps_batch_ids_accumulator_and_carry() {
        let dir = tmp("roundtrip");
        let mut id = counter();
        let before = {
            let (spool, st) = Spool::open(&dir).unwrap();
            assert!(st.is_none());
            let mut l = Ledger::new("gw-a", 500);
            l.add(ids(1, 10), 100, &call(1500, 2500));
            l.add(ids(2, 20), 100, &call(300, 300));
            assert!(l.seal(42, &mut id));
            l.add(ids(1, 10), 100, &call(900, 100));
            spool.write(&l.state()).unwrap();
            l.state()
        };
        let (_spool, st) = Spool::open(&dir).unwrap();
        let st = st.expect("spool file");
        assert_eq!(st, before);
        let l = Ledger::restore("gw-a", 500, st);
        assert_eq!(l.front().unwrap().batch.batch_id, "b1");
        assert_eq!(l.front().unwrap().sealed_unix, 42);
        assert_eq!(l.state(), before);
        assert_eq!(l.unacked_by_user()[&1], UserTotals { calls: 2, cpu_us: 1000 + 900 });
        let _ = fs::remove_dir_all(dir);
    }

    /// Every crash point of "seal, then send": the file holds either the state before the seal or
    /// the state after it, and in both the call is there exactly once.
    #[test]
    fn a_call_is_in_the_file_exactly_once_at_every_crash_point() {
        let dir = tmp("crashpoints");
        let (spool, _) = Spool::open(&dir).unwrap();
        let mut l = Ledger::new("gw", 500);
        let mut id = counter();
        let count = |st: &SpoolState| st.open.iter().map(|o| o.c.calls).sum::<u64>() + st.sealed.iter().flat_map(|s| &s.batch.items).map(|i| i.calls).sum::<u64>();
        let on_disk = || serde_json::from_slice::<SpoolState>(&fs::read(dir.join("spool.json")).unwrap()).unwrap();
        for _ in 0..3 {
            l.add(ids(1, 10), 100, &call(100, 100));
        }
        spool.write(&l.state()).unwrap(); // checkpoint
        assert_eq!(count(&on_disk()), 3);
        assert!(l.seal(1, &mut id)); // crash here: disk still has the checkpoint
        assert_eq!((count(&on_disk()), on_disk().sealed.len()), (3, 0));
        spool.write(&l.state()).unwrap(); // crash here: disk has the sealed batch, accumulator empty
        assert_eq!((count(&on_disk()), on_disk().sealed.len(), on_disk().open.len()), (3, 1, 0));
        // A torn temporary file from a crash in the middle of a write is not the spool.
        fs::write(dir.join("spool.json.tmp"), b"{\"version\":1,\"gate").unwrap();
        assert_eq!(count(&on_disk()), 3);
        l.ack_front("b1").unwrap(); // crash here: disk still has the batch → resent with the same id
        assert_eq!(on_disk().sealed[0].batch.batch_id, "b1");
        spool.write(&l.state()).unwrap();
        assert_eq!(count(&on_disk()), 0);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn second_process_on_the_same_state_dir_is_refused_and_bad_files_are_kept() {
        let dir = tmp("lock");
        let (first, _) = Spool::open(&dir).unwrap();
        let err = Spool::open(&dir).err().expect("second open must fail");
        assert!(err.contains("in use"), "{err}");
        drop(first);
        fs::write(dir.join("spool.json"), b"not json at all").unwrap();
        let (again, st) = Spool::open(&dir).unwrap();
        assert!(st.is_none());
        let kept: Vec<_> = fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).filter(|n| n.starts_with("spool.json.corrupt-")).collect();
        assert_eq!(kept.len(), 1, "the unreadable file is moved aside, not deleted");
        drop(again);
        fs::write(dir.join("spool.json"), br#"{"version":99,"gateway":"x","sealed":[],"open":[],"carry":[],"quarantine":[]}"#).unwrap();
        let err = Spool::open(&dir).err().expect("unknown version must not be discarded");
        assert!(err.contains("version 99"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }
}
