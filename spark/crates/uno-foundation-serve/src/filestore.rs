// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The native host's store: [`MemStore`] in memory over a [`FileSink`] — every commit appended
//! to `<state>/store.log` as one line and replayed at start. No compaction: fine for the demo's
//! sizes (M1_SPEC §15: the file becomes `uno-store-log` later).
//!
//! Lines:
//! - `{"b": "<base64 batch>"}` — one commit (`uno_guardian::batch`, format v1), all or nothing:
//!   a torn last line drops the whole commit, which was never answered (answers wait for the
//!   fsync covering their line);
//! - `{"p": key, "v": base64}` / `{"d": key}` — single writes, as the demo wrote them before
//!   batches; still read, never written.
//!
//! Group commit: [`FileSink::flush`] lets one caller `fdatasync` for every line appended before
//! it started; callers already covered return at once.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use uno_guardian::batch::{self, NO_POS};
use uno_guardian::sink::{Replay, SnapSource};
use uno_guardian::{JournalSink, Lsn, MemStore, StoreError, StoreResult, Write};

/// Host N's store: over `<state>/store.log` (default), `uno-store-log` (`FND_STORE=log:<path>`)
/// or the Storage PD itself on its native harness (`FND_STORE=pdsim:<path>`),
/// with the copy keeper in front when `FND_REPL` is set ([`crate::replsink`]).
pub type FileStore = MemStore<crate::replsink::ReplSink<HostSink>>;

/// The journal behind host N's store.
pub enum HostSink {
    File(FileSink),
    Log(crate::logsink::LogSink),
    Pd(crate::pdsink::PdSink),
}

impl HostSink {
    /// Flushes that actually reached the disk (log line at start, benchmarks, tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn syncs(&self) -> u64 {
        match self {
            HostSink::File(s) => s.syncs.load(Ordering::Relaxed),
            HostSink::Log(s) => s.syncs.load(Ordering::Relaxed),
            HostSink::Pd(s) => s.syncs.load(Ordering::Relaxed),
        }
    }
}

impl crate::replsink::RingPressure for HostSink {
    fn ring_pressed(&self) -> bool {
        let (used, total) = match self {
            HostSink::File(_) => return false,
            HostSink::Log(s) => s.segments_used(),
            HostSink::Pd(s) => s.segments_used(),
        };
        used as u64 * 4 >= total as u64 * 3
    }
}

impl JournalSink for HostSink {
    fn max_batch(&self) -> Option<usize> {
        match self {
            HostSink::File(s) => s.max_batch(),
            HostSink::Log(s) => s.max_batch(),
            HostSink::Pd(s) => s.max_batch(),
        }
    }
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        match self {
            HostSink::File(s) => s.append(b),
            HostSink::Log(s) => s.append(b),
            HostSink::Pd(s) => s.append(b),
        }
    }
    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        match self {
            HostSink::File(s) => s.flush(lsn),
            HostSink::Log(s) => s.flush(lsn),
            HostSink::Pd(s) => s.flush(lsn),
        }
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        match self {
            HostSink::File(s) => s.replay(),
            HostSink::Log(s) => s.replay(),
            HostSink::Pd(s) => s.replay(),
        }
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        match self {
            HostSink::File(s) => s.snapshot(),
            HostSink::Log(s) => s.snapshot(),
            HostSink::Pd(s) => s.snapshot(),
        }
    }
    fn wants_checkpoint(&self) -> bool {
        match self {
            HostSink::File(s) => s.wants_checkpoint(),
            HostSink::Log(s) => s.wants_checkpoint(),
            HostSink::Pd(s) => s.wants_checkpoint(),
        }
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        match self {
            HostSink::File(s) => s.checkpoint(snapshot, upto),
            HostSink::Log(s) => s.checkpoint(snapshot, upto),
            HostSink::Pd(s) => s.checkpoint(snapshot, upto),
        }
    }
    fn streams_checkpoints(&self) -> bool {
        match self {
            HostSink::File(s) => s.streams_checkpoints(),
            HostSink::Log(s) => s.streams_checkpoints(),
            HostSink::Pd(s) => s.streams_checkpoints(),
        }
    }
    fn checkpoint_stream(&self, snap: &dyn SnapSource, upto: Lsn) -> StoreResult<()> {
        match self {
            HostSink::File(s) => s.checkpoint_stream(snap, upto),
            HostSink::Log(s) => s.checkpoint_stream(snap, upto),
            HostSink::Pd(s) => s.checkpoint_stream(snap, upto),
        }
    }
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        match self {
            HostSink::File(s) => s.snapshot_stream(each),
            HostSink::Log(s) => s.snapshot_stream(each),
            HostSink::Pd(s) => s.snapshot_stream(each),
        }
    }
}

pub struct FileSink {
    /// The append handle.
    file: Mutex<File>,
    /// A second handle on the same file for `fdatasync`, so a flush does not hold up appends.
    sync: File,
    /// LSN of the last line written.
    appended: AtomicU64,
    /// The flush leader's lock, and the LSN known durable.
    durable: Mutex<Lsn>,
    durable_fast: AtomicU64,
    /// Batches read at open, handed out once by `replay`.
    loaded: Mutex<Vec<Vec<u8>>>,
    /// Counters for the log line at start and for benchmarks.
    pub syncs: AtomicU64,
}

fn io(e: std::io::Error) -> StoreError {
    StoreError(format!("store.log: {e}"))
}

impl FileSink {
    /// Opens (creating) `<dir>/store.log` and reads its batches. A torn or bad line (a crash
    /// mid-write) is skipped.
    pub fn open(dir: &Path) -> Result<FileSink, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join("store.log");
        let mut batches = Vec::new();
        if let Ok(f) = File::open(&path) {
            for line in BufReader::new(f).lines() {
                let Ok(line) = line else { break };
                match parse(&line) {
                    Some(b) => batches.push(b),
                    None if line.trim().is_empty() => {}
                    None => eprintln!("[fnd] {}: skipping a bad line (torn write?)", path.display()),
                }
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            opts.mode(0o600);
            // An older log (created 0644) is narrowed too: it holds every row of every space.
            if path.exists() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
        let mut file = opts.open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        // End a torn last line so the next write starts on its own line.
        let ends_clean = std::fs::read(&path).map(|b| b.last().is_none_or(|c| *c == b'\n')).unwrap_or(true);
        if !ends_clean {
            file.write_all(b"\n").map_err(|e| format!("{}: {e}", path.display()))?;
        }
        let sync = file.try_clone().map_err(|e| format!("{}: {e}", path.display()))?;
        let n = batches.len() as Lsn;
        Ok(FileSink {
            file: Mutex::new(file),
            sync,
            appended: AtomicU64::new(n),
            durable: Mutex::new(n),
            durable_fast: AtomicU64::new(n),
            loaded: Mutex::new(batches),
            syncs: AtomicU64::new(0),
        })
    }
}

impl JournalSink for FileSink {
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        let mut line = serde_json::to_vec(&json!({"b": B64.encode(b)})).unwrap_or_default();
        line.push(b'\n');
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.write_all(&line).map_err(io)?;
        // Appends are serialised by the store's lock; the counter follows the bytes.
        Ok(self.appended.fetch_add(1, Ordering::AcqRel) + 1)
    }

    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        if self.durable_fast.load(Ordering::Acquire) >= lsn {
            return Ok(());
        }
        let mut d = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        if *d >= lsn {
            return Ok(()); // the previous leader's fsync covered us
        }
        let target = self.appended.load(Ordering::Acquire);
        self.sync.sync_data().map_err(io)?;
        self.syncs.fetch_add(1, Ordering::Relaxed);
        *d = target;
        self.durable_fast.store(target, Ordering::Release);
        Ok(())
    }

    fn replay(&self) -> StoreResult<Replay<'_>> {
        let v = std::mem::take(&mut *self.loaded.lock().unwrap_or_else(|e| e.into_inner()));
        Ok(Box::new(v.into_iter().enumerate().map(|(i, b)| Ok((i as Lsn + 1, b)))))
    }
}

/// Opens the state directory and replays it. Returns the store and the number of batches.
#[cfg_attr(not(test), allow(dead_code))]
pub fn open(dir: &Path) -> Result<(FileStore, usize), String> {
    open_with(dir, "")
}

/// `store`: `""` / `"file"` — `<dir>/store.log`; `"log:<path>"` — `uno-store-log` on a
/// preallocated file (`size_mib` from `FND_STORE_SIZE`, default 1024), formatted on first use
/// with the batches of `<dir>/store.log` copied in.
pub fn open_with(dir: &Path, store: &str) -> Result<(FileStore, usize), String> {
    let size = std::env::var("FND_STORE_SIZE").ok().and_then(|v| v.parse().ok()).unwrap_or(1024u64);
    open_sized(dir, store, size)
}

pub(crate) fn open_sized(dir: &Path, store: &str, size: u64) -> Result<(FileStore, usize), String> {
    open_policy(dir, store, size, crate::logsink::Policy::from_env(size))
}

pub(crate) fn open_policy(dir: &Path, store: &str, size: u64, policy: crate::logsink::Policy) -> Result<(FileStore, usize), String> {
    let repl = crate::replsink::config_from_env()?.map(|(c, _)| c);
    let restore = crate::restore::spec_from_env()?;
    open_full(dir, store, size, policy, repl, restore.as_ref())
}

/// The journal sink `store` names, as a start opens it, and the file it lives in.
fn host_sink(dir: &Path, store: &str, size: u64, policy: crate::logsink::Policy) -> Result<(HostSink, std::path::PathBuf), String> {
    Ok(match store {
        "" | "file" => (HostSink::File(FileSink::open(dir)?), dir.join("store.log")),
        s if s.starts_with("log:") || s.starts_with("pdsim:") => {
            let (kind, rest) = s.split_once(':').unwrap_or((s, ""));
            let path = std::path::PathBuf::from(rest);
            if path.as_os_str().is_empty() {
                return Err(format!("FND_STORE={kind}:<path>: the path is empty"));
            }
            let legacy = || -> Result<Vec<Vec<u8>>, String> {
                if !dir.join("store.log").exists() {
                    return Ok(Vec::new());
                }
                let old = FileSink::open(dir)?;
                let r = old.replay().map_err(|e| e.0)?;
                r.map(|b| b.map(|(_, v)| v).map_err(|e| e.0)).collect()
            };
            let sink = if kind == "log" {
                HostSink::Log(crate::logsink::LogSink::open(&path, size, policy, legacy)?)
            } else {
                HostSink::Pd(crate::pdsink::PdSink::open(&path, size, policy, legacy)?)
            };
            (sink, path)
        }
        other => return Err(format!("FND_STORE={other}: expected `file`, `log:<path>` or `pdsim:<path>`")),
    })
}

/// [`open_policy`] with the copy and the restore given (tests; the binary reads them from the
/// environment): first `restore` fills an empty state from a keeper's copy
/// ([`crate::restore`]), then the store opens, replays, and the copy starts.
pub fn open_full(
    dir: &Path,
    store: &str,
    size: u64,
    policy: crate::logsink::Policy,
    repl: Option<uno_repl::replicator::Config>,
    restore: Option<&crate::restore::Spec>,
) -> Result<(FileStore, usize), String> {
    if let Some(spec) = restore {
        crate::restore::run(dir, store, spec, || host_sink(dir, store, size, policy).map(|(s, _)| s))?;
    }
    let (sink, what) = host_sink(dir, store, size, policy)?;
    let sink = match repl {
        None => crate::replsink::ReplSink::passthrough(sink),
        Some(cfg) => {
            // Catch-up from the journal needs batches by LSN: store.log by line, uno-store-log
            // (log: and pdsim: write the same file format) by walking its segments.
            let source = match &sink {
                HostSink::File(_) => crate::replsink::line_source(dir),
                HostSink::Log(_) | HostSink::Pd(_) => crate::replsink::journal_source(&what),
            };
            crate::replsink::ReplSink::with_copy(sink, cfg, dir, Some(source))?
        }
    };
    let (store, n) = MemStore::with_sink(sink).map_err(|e| format!("{}: {e}", what.display()))?;
    store.sink().start();
    Ok((store, n))
}

/// A line → an encoded batch (legacy single writes become one-write batches).
pub(crate) fn parse(line: &str) -> Option<Vec<u8>> {
    let v: Value = serde_json::from_str(line).ok()?;
    if let Some(b) = v.get("b").and_then(Value::as_str) {
        let bytes = B64.decode(b).ok()?;
        batch::decode(&bytes).ok()?;
        return Some(bytes);
    }
    let w = if let Some(k) = v.get("d").and_then(Value::as_str) {
        Write::Delete { key: k.into() }
    } else {
        let key = v.get("p")?.as_str()?.to_string();
        let value = B64.decode(v.get("v")?.as_str()?).ok()?;
        Write::Put { key, value }
    };
    Some(batch::encode_writes("", NO_POS, &[w]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uno_guardian::{Batch, BatchResult, Store};

    #[test]
    fn writes_survive_a_restart_and_a_torn_line() {
        let dir = std::env::temp_dir().join(format!("fnd-filestore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let (s, n) = open(&dir).unwrap();
            assert_eq!(n, 0);
            s.put("a", b"1").unwrap();
            s.put("b", &[0, 255]).unwrap();
            assert!(s.cas("a", s.get("a").unwrap().unwrap().1, b"2").unwrap());
            s.delete("b").unwrap();
            s.put("c", b"3").unwrap();
        }
        let mut f = OpenOptions::new().append(true).open(dir.join("store.log")).unwrap();
        f.write_all(b"{\"p\":\"x\",\"v\":").unwrap();
        {
            let (s, n) = open(&dir).unwrap();
            assert_eq!(n, 5);
            assert_eq!(s.get("a").unwrap().unwrap().0, b"2");
            assert_eq!(s.get("b").unwrap(), None);
            assert_eq!(s.list("").unwrap(), vec!["a", "c"]);
            s.put("d", b"4").unwrap();
        }
        let (s, n) = open(&dir).unwrap();
        assert_eq!(n, 6, "the write after the torn line is kept");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("store.log")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(s.get("d").unwrap().unwrap().0, b"4");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_lines_batches_and_group_flush() {
        let dir = std::env::temp_dir().join(format!("fnd-filestore-b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A state directory written by the demo (single-write lines).
        std::fs::write(dir.join("store.log"), format!("{}\n{}\n", json!({"p": "old", "v": B64.encode(b"1")}), json!({"d": "gone"}))).unwrap();
        let commit = |pos: u64, ver: u64| Batch {
            space: "a:b".into(),
            pos,
            entry: Some((format!("s/a:b/j/{pos:016}"), b"{}".to_vec())),
            writes: vec![Write::Put { key: "s/a:b/r/t/1".into(), value: format!("{pos}").into_bytes() }],
            head: ("s/a:b/head".into(), ver, format!("{pos}").into_bytes()),
        };
        {
            let (s, n) = open(&dir).unwrap();
            assert_eq!(n, 2);
            assert_eq!(s.get("old").unwrap().unwrap().0, b"1");
            assert_eq!(s.batch(&commit(0, 0)).unwrap(), BatchResult::Applied { lsn: 3 });
            let v = s.get("s/a:b/head").unwrap().unwrap().1;
            assert_eq!(s.batch(&commit(1, v)).unwrap(), BatchResult::Applied { lsn: 4 });
            // One fsync for both commits; a second sync for the same LSN is free.
            s.sync(s.watermark()).unwrap();
            s.sync(3).unwrap();
            assert_eq!(s.sink().inner().syncs(), 1);
        }
        // A torn commit line at the end drops that commit whole.
        let mut f = OpenOptions::new().append(true).open(dir.join("store.log")).unwrap();
        f.write_all(b"{\"b\":\"VU5PQgEAAwBhOm").unwrap();
        let (s, n) = open(&dir).unwrap();
        assert_eq!(n, 4);
        assert_eq!(s.get("s/a:b/r/t/1").unwrap().unwrap().0, b"1");
        assert_eq!(s.get("s/a:b/head").unwrap().unwrap().0, b"1");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn log_store_imports_store_log_and_survives_restarts() {
        let dir = std::env::temp_dir().join(format!("fnd-filestore-l-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("store.log"), format!("{}\n", json!({"p": "old", "v": B64.encode(b"1")}))).unwrap();
        let spec = format!("log:{}", dir.join("journal.img").display());
        let commit = |pos: u64, ver: u64| Batch {
            space: "a:b".into(),
            pos,
            entry: Some((format!("s/a:b/j/{pos:016}"), b"{}".to_vec())),
            writes: vec![Write::Put { key: "s/a:b/r/t/1".into(), value: format!("{pos}").into_bytes() }],
            head: ("s/a:b/head".into(), ver, format!("{pos}").into_bytes()),
        };
        {
            let (s, n) = open_sized(&dir, &spec, 16).unwrap();
            assert_eq!(n, 1, "store.log imported");
            assert_eq!(s.get("old").unwrap().unwrap().0, b"1");
            assert_eq!(s.batch(&commit(0, 0)).unwrap(), BatchResult::Applied { lsn: 2 });
            let v = s.get("s/a:b/head").unwrap().unwrap().1;
            assert_eq!(s.batch(&commit(1, v)).unwrap(), BatchResult::Applied { lsn: 3 });
            s.sync(s.watermark()).unwrap();
            s.sync(2).unwrap();
            assert_eq!(s.sink().inner().syncs(), 1, "one flush for both commits");
        }
        for _ in 0..2 {
            let (s, n) = open_sized(&dir, &spec, 16).unwrap();
            assert_eq!(n, 3);
            assert_eq!(s.get("s/a:b/r/t/1").unwrap().unwrap().0, b"1");
            assert_eq!(s.get("old").unwrap().unwrap().0, b"1");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
