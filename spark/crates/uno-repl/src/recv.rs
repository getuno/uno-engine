// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The copy keeper: accepts senders over the Noise link, keeps one [`Copy`] per stream, answers
//! STATE, verifies every APPEND (signature, order, chain), writes, `fdatasync`s and only then ACKs.
//!
//! Per connection, three threads: the reader (socket → frames), the committer (frames → copy:
//! takes everything that has arrived, writes it, one fdatasync, one cumulative ACK — group
//! commit on the keeper's side) and the writer (ACK/NACK/pong → socket). A stream has one live
//! connection: a new one for the same stream displaces the old (its socket is shut down), so a
//! sender that reconnects after a half-dead link is served at once.
//!
//! Which node may write a stream: the first HELLO for a stream must carry a key from
//! [`Config::allowed`]; it is pinned in `<dir>/<stream>/node.pub` and every later HELLO must match
//! it. A HELLO that fails either check gets `NACK Stream` and the socket closed.
//!
//! A SEED (the node re-seeds a copy that fell behind its checkpoints) is taken by the reader
//! thread: the snapshot is collected in `<dir>/<stream>/seed.tmp`, its digest checked, then the
//! copy is re-seeded under the slot lock ([`Copy::reseed`]: the old segments go to `stale-*/`)
//! and the ACK for the seed's `(lsn, hash)` goes out. `Config::seeds = false` refuses them.
//!
//! A FETCH instead of HELLO (a new node restoring over the network, `uno-repl-recv fetch`) does
//! not take the stream: the copy is read from the disk as it is (seed, records after `from`),
//! streamed back as SEED/SEEDDATA + APPEND frames, closed with STATE. Who may fetch: whoever has
//! the link key and names the stream's pinned node key — the copy holds the node's data, the key
//! file holds both.
//!
//! With [`Config::history`] the keeper also keeps the history of every space ([`crate::history`],
//! docs/M6.md): one background thread folds a stream's copy into its archive when the stream is
//! opened, each time a segment of the copy is closed, and after a re-seed; and a SEED replaces
//! the copy only after everything in it is folded (else `NACK Store`). The fold reads the copy
//! and never holds the slot: ACKs do not wait for it.
//!
//! With [`Config::marks`] the keeper says in its handshake payload that it takes MARK frames
//! (docs/M6.md, M6b) and one more background thread works on them ([`crate::mark`]): the view as
//! of the node's checkpoint is built from the copy and compared with the node's digest — a
//! continuous end-to-end check — and, when the keeper also keeps the history, the copy is cut
//! there: `that view + the records after it`, the replaced files in `trimmed-*/`. The build does
//! not hold the slot; the swap does, for as long as a rename takes.

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{eprintln, format, vec};

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::time::{Duration, Instant};

use crate::acceptor::{Acceptor, Verdict};
use crate::chain::{Hash, Lsn};
use crate::copy::{Copy, MAX_SEED};
use crate::frame::{Frame, Reason};
use crate::history::{self, Archive, Budget, DirArchive};
use crate::link::{self, Event, Tx};
use crate::mark::{Built, Mark};
use crate::sign::{NodeKey, NodePub, hex, unhex};
use sha2::Digest as _;

pub struct Config {
    pub psk: [u8; 32],
    /// The keeper's signing key (ACKs).
    pub key: NodeKey,
    /// Node keys that may open a new stream.
    pub allowed: Vec<NodePub>,
    /// Where streams live: `<dir>/<stream>/copy.log`.
    pub dir: PathBuf,
    /// Silence on a link before a ping; twice that with nothing at all = the link is dead.
    pub read_timeout: Duration,
    pub boot_id: [u8; 8],
    /// Largest group written with one fdatasync.
    pub group_max: usize,
    /// Segment size of the copy ([`crate::copy::SEGMENT_BYTES`]; smaller in tests).
    pub segment_bytes: u64,
    pub quiet: bool,
    /// Take SEED frames (a node re-seeding this copy). Off: `NACK Seed`, the copy stays.
    pub seeds: bool,
    /// The copies may take this much of the disk and no more (every stream's directory, stale
    /// segments after a re-seed included): a batch or a seed that would go past it is refused
    /// with `NACK Store` and nothing is written. `None`: no limit. The disk is shared with other
    /// services on the keeper's host; it must never be the keeper that fills it.
    pub max_bytes: Option<u64>,
    /// After a re-seed, the newest this many `stale-*/` copies of a stream stay (for an operator
    /// to look at what was replaced); older ones are removed. A node re-seeds its keeper after an
    /// unclean restart: kept forever, they would fill the disk or, under `max_bytes`,
    /// stop the copy.
    pub keep_stale: usize,
    /// Keep the history of every space next to the copy (docs/M6.md). `None`: the keeper as it
    /// always was — nothing is read or written for it.
    pub history: Option<HistoryConfig>,
    /// Take the node's checkpoint marks (docs/M6.md, M6b): said in the handshake payload, so a
    /// node sends them only to a keeper started with this. Off: the keeper as it always was.
    pub marks: bool,
    /// A mark is worked on only when the copy holds at least this much beyond a view's size
    /// (there is something to cut): building the view costs the keeper the node's data in memory.
    pub marks_min_bytes: u64,
    /// The newest this many `trimmed-*/` sets of files a mark replaced stay (as `keep_stale`).
    pub keep_trimmed: usize,
    /// The scrub ([`Server`]): re-reads a stream's copy whole — CRCs, LSN order, the chain, the
    /// node's signatures — at most this many bytes a second, in the background (what an open
    /// takes from the segments' sidecars is not read then, so damage there would go unseen).
    /// 0: no scrub.
    pub scrub_rate: u64,
    /// A stream opened from sidecars is scrubbed this long after it opened (not to compete with
    /// the node's catch-up right after a keeper start).
    pub scrub_delay: Duration,
    /// And every open stream again this often. `None`: only after an open.
    pub scrub_every: Option<Duration>,
}

/// Where the histories live.
#[derive(Clone)]
pub struct HistoryConfig {
    /// The archive of a stream, given the stream's directory and its name.
    pub archive: Arc<dyn Fn(&std::path::Path, &str) -> Arc<dyn Archive> + Send + Sync>,
    /// The archive is on the copies' disk and counts against [`Config::max_bytes`].
    pub counted: bool,
}

impl HistoryConfig {
    /// `<dir>/<stream>/history/`: next to the copy, counted in the disk limit.
    pub fn local() -> HistoryConfig {
        HistoryConfig { archive: Arc::new(|dir, _| Arc::new(DirArchive::new(history::local_dir(dir)))), counted: true }
    }
    /// `<root>/<stream>/`: another disk; the copies' limit does not count it.
    pub fn in_dir(root: PathBuf) -> HistoryConfig {
        HistoryConfig { archive: Arc::new(move |_, stream| Arc::new(DirArchive::new(root.join(stream)))), counted: false }
    }
}

impl Config {
    pub fn new(psk: [u8; 32], key: NodeKey, allowed: Vec<NodePub>, dir: PathBuf) -> Config {
        let mut boot_id = [0u8; 8];
        if let Ok(r) = link::random32() {
            boot_id.copy_from_slice(&r[..8]);
        }
        Config { psk, key, allowed, dir, read_timeout: Duration::from_secs(30), boot_id, group_max: 512, segment_bytes: crate::copy::SEGMENT_BYTES, quiet: false, seeds: true, max_bytes: None, keep_stale: 1, history: None, marks: false, marks_min_bytes: 16 << 20, keep_trimmed: 1, scrub_rate: 50_000_000, scrub_delay: Duration::from_secs(30), scrub_every: Some(Duration::from_secs(24 * 3600)) }
    }
}

struct Slot {
    copy: Copy,
    acceptor: Acceptor,
    /// Bumped by every connection that takes the stream; an older connection stops.
    generation: u64,
    current: Option<TcpStream>,
    /// Bumped (under the slot's lock) whenever the copy's files change other than by appends: a
    /// re-seed, a trim, a scrub's repair. A scrub reading the files stops when it moves.
    epoch: Arc<AtomicU64>,
    /// The slot was dropped from the server's map: its copy handle is not the files' any more.
    dead: bool,
}

pub struct Server {
    cfg: Config,
    slots: Mutex<HashMap<String, Arc<Mutex<Slot>>>>,
    /// Counters (tests, the status line).
    pub connections: AtomicU64,
    pub appended: AtomicU64,
    pub syncs: AtomicU64,
    pub refused: AtomicU64,
    pub seeded: AtomicU64,
    pub fetches: AtomicU64,
    /// Bytes the copies hold on disk (what [`Config::max_bytes`] is checked against): the
    /// streams' directories as found at open, plus everything written since.
    pub held: AtomicU64,
    /// The history: background folds finished, entries added, gaps and forks found.
    pub history_folds: AtomicU64,
    pub history_entries: AtomicU64,
    pub history_gaps: AtomicU64,
    pub history_forks: AtomicU64,
    /// Streams whose copy has something to fold, for the folder thread.
    folder: Option<mpsc::Sender<String>>,
    /// Marks: taken from a node, found the same as the copy, found different, copies cut.
    pub marks: AtomicU64,
    pub marks_same: AtomicU64,
    pub marks_differ: AtomicU64,
    pub trims: AtomicU64,
    /// Marks to work on, for the marker thread.
    marker: Option<mpsc::Sender<(String, Mark)>>,
    /// The scrub: copies read whole, bytes read, damage found (`SCRUB:` in the log), copies
    /// repaired (cut at the damage; the node sends the rest again).
    pub scrubs: AtomicU64,
    pub scrub_bytes: AtomicU64,
    pub scrub_damage: AtomicU64,
    pub scrub_heals: AtomicU64,
    /// The longest a scrub held a stream's lock, in µs (appends wait that long at most for it;
    /// a repair is not counted).
    pub scrub_hold_us: AtomicU64,
    /// Streams to scrub, and when, for the scrubber thread.
    scrubber: Option<Mutex<mpsc::Sender<(String, Instant)>>>,
    /// [`Server::serve`] returned: no scrub starts, none goes on.
    stopped: AtomicBool,
    /// Held by a scrub's repair; `serve` waits for it before it returns.
    repairing: Mutex<()>,
}

/// [`Server::held`] as the history's budget.
struct Held<'a>(&'a Server);

impl Budget for Held<'_> {
    fn take(&self, bytes: u64) -> bool {
        let max = self.0.cfg.max_bytes.unwrap_or(u64::MAX);
        self.0.held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| h.checked_add(bytes).filter(|n| *n <= max)).is_ok()
    }
    fn give(&self, bytes: u64) {
        let _ = self.0.held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| Some(h.saturating_sub(bytes)));
    }
}

enum Out {
    Frame(Vec<u8>),
    Ping(u64),
    Pong([u8; 8]),
    Close,
}

/// A record's bytes beyond its batch (header, hashes, signature, CRC), for the disk limit.
const RECORD_OVERHEAD: u64 = 256;

/// Bytes of every regular file under `dir`, two levels of subdirectories included (stale-*/,
/// history/<space>/).
fn dir_bytes(dir: &std::path::Path) -> u64 {
    fn files(d: &std::path::Path, depth: u8) -> u64 {
        let Ok(rd) = std::fs::read_dir(d) else { return 0 };
        rd.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_file() => m.len(),
                Ok(m) if m.is_dir() && depth > 0 => files(&e.path(), depth - 1),
                _ => 0,
            })
            .sum()
    }
    files(dir, 2)
}

impl Server {
    pub fn new(cfg: Config) -> Arc<Server> {
        Arc::new_cyclic(|me: &Weak<Server>| {
            // The folder: one thread for all streams, alive while the server is.
            let folder = cfg.history.is_some().then(|| {
                let (tx, rx) = mpsc::channel::<String>();
                let me = me.clone();
                std::thread::spawn(move || {
                    while let Ok(stream) = rx.recv() {
                        let Some(server) = me.upgrade() else { return };
                        if let Err(e) = server.fold(&stream, false) {
                            server.log(&format!("stream {stream}: history: fold: {e} (the copy holds everything; the next fold tries again)"));
                        }
                        server.history_folds.fetch_add(1, Ordering::Relaxed);
                    }
                });
                tx
            });
            // The marker: one thread for all streams; of several marks of a stream waiting, the
            // newest is the one worth building.
            let marker = cfg.marks.then(|| {
                let (tx, rx) = mpsc::channel::<(String, Mark)>();
                let me = me.clone();
                std::thread::spawn(move || {
                    while let Ok(first) = rx.recv() {
                        let mut newest: HashMap<String, Mark> = HashMap::new();
                        for (stream, mark) in std::iter::once(first).chain(rx.try_iter()) {
                            if newest.get(&stream).is_none_or(|m| m.lsn < mark.lsn) {
                                newest.insert(stream, mark);
                            }
                        }
                        let Some(server) = me.upgrade() else { return };
                        for (stream, mark) in newest {
                            server.mark(&stream, &mark);
                        }
                    }
                });
                tx
            });
            // The scrubber: one thread for all streams, reading at most `scrub_rate` bytes a second.
            let scrubber = (cfg.scrub_rate > 0).then(|| {
                let (tx, rx) = mpsc::channel::<(String, Instant)>();
                let me = me.clone();
                let every = cfg.scrub_every;
                std::thread::spawn(move || scrubber(me, rx, every));
                Mutex::new(tx)
            });
            Server {
                cfg,
                slots: Mutex::new(HashMap::new()),
                connections: AtomicU64::new(0),
                appended: AtomicU64::new(0),
                syncs: AtomicU64::new(0),
                refused: AtomicU64::new(0),
                seeded: AtomicU64::new(0),
                fetches: AtomicU64::new(0),
                held: AtomicU64::new(0),
                history_folds: AtomicU64::new(0),
                history_entries: AtomicU64::new(0),
                history_gaps: AtomicU64::new(0),
                history_forks: AtomicU64::new(0),
                folder,
                marks: AtomicU64::new(0),
                marks_same: AtomicU64::new(0),
                marks_differ: AtomicU64::new(0),
                trims: AtomicU64::new(0),
                marker,
                scrubs: AtomicU64::new(0),
                scrub_bytes: AtomicU64::new(0),
                scrub_damage: AtomicU64::new(0),
                scrub_heals: AtomicU64::new(0),
                scrub_hold_us: AtomicU64::new(0),
                scrubber,
                stopped: AtomicBool::new(false),
                repairing: Mutex::new(()),
            }
        })
    }

    /// Asks the folder thread to fold the closed segments of `stream` (nothing without a history).
    fn kick(&self, stream: &str) {
        if let Some(f) = &self.folder {
            let _ = f.send(stream.to_string());
        }
    }

    /// Folds the copy of `stream` into its history: its seed and closed segments, or with `all`
    /// the open segment too (the caller holds the slot and has synced the copy).
    fn fold(&self, stream: &str, all: bool) -> io::Result<()> {
        if self.cfg.history.is_none() {
            return Ok(());
        }
        let lock = history::lock(&self.cfg.dir.join(stream))?;
        self.fold_locked(stream, all, &lock)
    }

    /// [`Server::fold`] under the stream's history lock, which the caller holds.
    fn fold_locked(&self, stream: &str, all: bool, lock: &std::fs::File) -> io::Result<()> {
        let Some(h) = &self.cfg.history else { return Ok(()) };
        let dir = self.cfg.dir.join(stream);
        let archive = (h.archive)(&dir, stream);
        let held = Held(self);
        let r = history::fold_copy_locked(&dir, &*archive, all, h.counted.then_some(&held as &dyn Budget), lock)?;
        self.history_entries.fetch_add(r.entries, Ordering::Relaxed);
        self.history_gaps.fetch_add(r.gaps, Ordering::Relaxed);
        self.history_forks.fetch_add(r.forks, Ordering::Relaxed);
        if r.entries > 0 || !r.notes.is_empty() {
            self.log(&format!("stream {stream}: history: {} entries added from {} records ({} object(s), {} bytes); {} gap(s), {} fork(s), {} unreadable", r.entries, r.records, r.objects, r.bytes, r.gaps, r.forks, r.unreadable));
        }
        for n in &r.notes {
            self.log(&format!("stream {stream}: history: {n}"));
        }
        Ok(())
    }

    /// A MARK arrived on the stream's live connection: checked, then left to the marker thread.
    fn mark_in(&self, slot: &Arc<Mutex<Slot>>, my_gen: u64, name: &str, mark: Mark) {
        let Some(marker) = &self.marker else {
            self.log(&format!("stream {name}: a mark (lsn {}) to a keeper that does not take them: ignored", mark.lsn));
            return;
        };
        let s = slot.lock().unwrap_or_else(|e| e.into_inner());
        if s.generation != my_gen {
            return;
        }
        if !s.acceptor.check_mark(mark.lsn, &mark.hash, mark.total, &mark.digest, &mark.sig) {
            self.refused.fetch_add(1, Ordering::Relaxed);
            self.log(&format!("stream {name}: mark (lsn {}) ignored: not signed by the node, or past the copy (lsn {})", mark.lsn, s.acceptor.last()));
            return;
        }
        drop(s);
        self.marks.fetch_add(1, Ordering::Relaxed);
        let _ = marker.send((name.to_string(), mark));
    }

    /// Works on a mark (the marker thread): builds the view as of it from the copy and compares;
    /// with a history, cuts the copy there.
    fn mark(&self, stream: &str, mark: &Mark) {
        let Some(slot) = self.slots.lock().unwrap_or_else(|e| e.into_inner()).get(stream).cloned() else { return };
        let dir = self.cfg.dir.join(stream);
        {
            let s = slot.lock().unwrap_or_else(|e| e.into_inner());
            if s.copy.bytes().saturating_sub(mark.total) < self.cfg.marks_min_bytes {
                return; // little to cut yet: a later mark
            }
        }
        // Cutting drops the records before the mark from the copy; the entries of each space's
        // history among them live on only in the history (docs/M6.md). Without one: compare only.
        let mut cut = self.cfg.history.is_some();
        if cut && self.cfg.max_bytes.is_some_and(|max| self.held.load(Ordering::Relaxed).saturating_add(mark.total) > max) {
            self.log(&format!("stream {stream}: mark (lsn {}): no room under --max-bytes to build the trimmed copy ({} bytes): compared only", mark.lsn, mark.total));
            cut = false;
        }
        let (path, last, base) = match crate::mark::build(&dir, mark, cut) {
            Ok(Built::Same { path, last, base }) => {
                self.marks_same.fetch_add(1, Ordering::Relaxed);
                match path {
                    Some(p) => (p, last, base),
                    None => {
                        self.log(&format!("stream {stream}: mark (lsn {}): the copy is the node's view there ({} bytes); not cut ({})", mark.lsn, mark.total, if self.cfg.history.is_some() { "no room" } else { "no --history: the copy is all there is of the old entries" }));
                        return;
                    }
                }
            }
            Ok(Built::Differs(why)) => {
                self.marks_differ.fetch_add(1, Ordering::Relaxed);
                self.log(&format!("stream {stream}: MARK MISMATCH at lsn {}: {why}. The copy is kept as it is and goes on; it may not restore the node's data as of that checkpoint — look into it (uno-repl-recv verify; a re-seed makes a copy the node vouches for)", mark.lsn));
                return;
            }
            Ok(Built::Skipped(why)) => {
                self.log(&format!("stream {stream}: mark (lsn {}) skipped: {why}", mark.lsn));
                return;
            }
            Err(e) => {
                self.log(&format!("stream {stream}: mark (lsn {}): {e}; the copy is kept as it is", mark.lsn));
                return;
            }
        };
        let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
        let done = (|| -> io::Result<(u64, u64)> {
            // Still the copy the file was built from? (A re-seed may have replaced it.)
            let now_base = crate::copy::seed_head_in(&crate::copy::segments(&dir)?)?.map(|x| x.lsn).unwrap_or(0);
            if now_base != base || s.copy.last() < last {
                return Err(io::Error::other("the copy was replaced meanwhile"));
            }
            s.copy.sync()?;
            // Everything about to leave the copy goes to the history first; its lock is kept
            // until the new files are in place (no fold reads half of them).
            let lock = history::lock(&dir)?;
            self.fold_locked(stream, true, &lock)?;
            // What the directory holds that is counted: all but the file being built.
            let before = dir_bytes(&dir).saturating_sub(std::fs::metadata(&path)?.len());
            let swapped = s.copy.replace_with(&path, mark.lsn, last);
            s.epoch.fetch_add(1, Ordering::Relaxed);
            swapped?;
            // The fold's state is about the copy as it is now: all of it folded, from this seed.
            let mut st = history::State::read(&dir);
            if st.folded >= mark.lsn {
                st.seed = mark.lsn;
                let _ = st.write(&dir);
            }
            drop(lock);
            if let Err(e) = crate::copy::prune_trimmed(&dir, self.cfg.keep_trimmed) {
                self.log(&format!("stream {stream}: removing old trimmed-*/: {e}"));
            }
            let after = dir_bytes(&dir);
            let _ = self.held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| Some(h.saturating_sub(before).saturating_add(after)));
            Ok((before, after))
        })();
        match done {
            Ok((before, after)) => {
                self.trims.fetch_add(1, Ordering::Relaxed);
                self.syncs.fetch_add(1, Ordering::Relaxed);
                self.log(&format!("stream {stream}: mark (lsn {}): the copy is the node's view there; cut to that view ({} bytes) and the {} record(s) after it: {} bytes; the stream's directory {before} -> {after} bytes with the replaced files in trimmed-*/ (the newest {} set(s) kept)", mark.lsn, mark.total, s.copy.last() - mark.lsn, s.copy.bytes(), self.cfg.keep_trimmed));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                self.log(&format!("stream {stream}: mark (lsn {}): not cut: {e}", mark.lsn));
                if s.copy.broken() {
                    // The files are a valid copy, shorter than this handle thinks: the stream is
                    // opened again by the node's next connection, which catches it up.
                    self.log(&format!("stream {stream}: the copy's files changed under it: closing the stream; the node reconnects and catches the copy up"));
                    s.generation += 1;
                    s.dead = true;
                    if let Some(c) = s.current.take() {
                        let _ = c.shutdown(Shutdown::Both);
                    }
                    let on_disk = dir_bytes(&dir);
                    let _ = self.held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| Some(h.saturating_sub(on_disk)));
                    drop(s);
                    self.slots.lock().unwrap_or_else(|e| e.into_inner()).remove(stream);
                }
            }
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The durable `(lsn, hash)` of a stream this keeper has open (none: not opened yet).
    pub fn state(&self, stream: &str) -> Option<(Lsn, Hash)> {
        let slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let s = slots.get(stream)?.lock().unwrap_or_else(|e| e.into_inner());
        Some((s.acceptor.last(), s.acceptor.head()))
    }

    /// Accepts until `stop` is set (checked every 50 ms). Each connection gets its threads.
    pub fn serve(self: &Arc<Self>, listener: TcpListener, stop: &AtomicBool) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, _)) => {
                    let me = self.clone();
                    std::thread::spawn(move || me.connection(s));
                }
                Err(e) if link::is_timeout(&e) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.stop_scrub();
                    return Err(e);
                }
            }
        }
        self.stop_scrub();
        Ok(())
    }

    /// No scrub goes on once this returns (one repairing a copy is let finish).
    fn stop_scrub(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        drop(self.repairing.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Asks the scrubber to read the copy of `stream` whole at `at`.
    fn scrub_at(&self, stream: &str, at: Instant) {
        if let Some(tx) = &self.scrubber {
            let _ = tx.lock().unwrap_or_else(|e| e.into_inner()).send((stream.to_string(), at));
        }
    }

    /// Reads the copy of `stream` whole, paced (the scrubber thread). The slot's lock is held
    /// only to note what to read: the segments, how much of the open one is on the disk, where
    /// the copy ends. Damage found: logged (`SCRUB:`), counted, and the copy repaired — cut at
    /// the damage as an open reading it would cut it ([`Server::repair`]).
    pub fn scrub(&self, stream: &str) {
        let Some(slot) = self.slots.lock().unwrap_or_else(|e| e.into_inner()).get(stream).cloned() else { return };
        let dir = self.cfg.dir.join(stream);
        let (files, last_len, last, head, epoch, e0, node_pub) = {
            let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
            let held = Instant::now();
            let snap = (|| {
                if s.dead || self.stopped.load(Ordering::Relaxed) {
                    return None;
                }
                // Everything appended is on the disk already (the committer syncs before it
                // lets go); this makes sure of it.
                s.copy.sync().ok()?;
                let files = crate::copy::segments(&dir).ok()?;
                if files.last().map(|p| p.as_path()) != Some(s.copy.path()) {
                    return None;
                }
                Some((files, s.copy.segment_len(), s.copy.last(), s.copy.head(), s.epoch.clone(), s.epoch.load(Ordering::Relaxed), *s.acceptor.node_pub()))
            })();
            drop(s);
            self.scrub_hold_us.fetch_max(held.elapsed().as_micros() as u64, Ordering::Relaxed);
            let Some(snap) = snap else { return };
            snap
        };
        let rate = self.cfg.scrub_rate.max(1) as f64;
        let t0 = Instant::now();
        let mut read = 0u64;
        let mut pace = |n: u64| -> bool {
            read += n;
            loop {
                if self.stopped.load(Ordering::Relaxed) || epoch.load(Ordering::Relaxed) != e0 {
                    return false;
                }
                let ahead = read as f64 / rate - t0.elapsed().as_secs_f64();
                if ahead <= 0.0 {
                    return true;
                }
                std::thread::sleep(Duration::from_secs_f64(ahead.min(0.05)));
            }
        };
        let scan = match crate::copy::scrub_files(&files, last_len, Some((stream, &node_pub)), &mut pace) {
            Ok(Some(scan)) => scan,
            Ok(None) => return, // the copy was replaced (re-seed, trim) or the keeper is stopping
            Err(e) => {
                if epoch.load(Ordering::Relaxed) == e0 {
                    self.log(&format!("stream {stream}: scrub: {e} (tried again at the next scrub)"));
                }
                return;
            }
        };
        if epoch.load(Ordering::Relaxed) != e0 {
            return;
        }
        self.scrubs.fetch_add(1, Ordering::Relaxed);
        self.scrub_bytes.fetch_add(scan.read_bytes, Ordering::Relaxed);
        let bad = match &scan.cut {
            Some(cut) => Some((scan.segments - 1, scan.last_good_bytes, cut.clone())),
            None if (scan.last, scan.head) != (last, head) => Some((files.len() - 1, last_len, format!("the files end at lsn {}, the keeper holds lsn {last}", scan.last))),
            None => None,
        };
        let Some((k, at, why)) = bad else {
            self.log(&format!("stream {stream}: scrub ok: lsn {} ({} records, {} bytes, {} segment(s), every signature) in {:.1} s", scan.last, scan.records, scan.read_bytes, scan.segments, scan.took.as_secs_f64()));
            return;
        };
        self.scrub_damage.fetch_add(1, Ordering::Relaxed);
        let name = files[k].file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        self.log(&format!("SCRUB: stream {stream}: damage in {name} at byte {at} ({why}): the copy is good up to lsn {} of {last}; cutting it there, the node sends the rest again", scan.last));
        self.repair(stream, &slot, e0, &files[k..], at);
    }

    /// Cuts the copy of `stream` where a scrub found damage: `from[0]` at byte `at` (where the
    /// first bad record starts) — as an open cuts a bad tail: that segment truncated there, the
    /// later ones removed, their sidecars with them; the copy is opened again from the files, and
    /// the node's connection is closed — it reconnects, hears where the copy ends, and sends the
    /// rest. Under the slot's lock (no append, re-seed or trim meanwhile; `e0`: the copy the scrub
    /// read must still be the one) and the history's (no fold reads the files as they change).
    fn repair(&self, stream: &str, slot: &Arc<Mutex<Slot>>, e0: u64, from: &[PathBuf], at: u64) {
        let _busy = self.repairing.lock().unwrap_or_else(|e| e.into_inner());
        let dir = self.cfg.dir.join(stream);
        let t0 = Instant::now();
        loop {
            if self.stopped.load(Ordering::Relaxed) {
                return;
            }
            let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
            if s.dead || s.epoch.load(Ordering::Relaxed) != e0 {
                self.log(&format!("stream {stream}: scrub: the copy changed meanwhile; not cut (the next scrub reads it again)"));
                return;
            }
            // A fold under way: let it finish (it takes the history's lock, then never the slot's).
            let lock = match history::try_lock(&dir) {
                Ok(Some(l)) => l,
                Ok(None) if t0.elapsed() < Duration::from_secs(600) => {
                    drop(s);
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                Ok(None) => {
                    self.log(&format!("SCRUB: stream {stream}: the history stayed locked for 10 minutes: not cut now (the next scrub tries again)"));
                    return;
                }
                Err(e) => {
                    self.log(&format!("SCRUB: stream {stream}: history lock: {e}; not cut now"));
                    return;
                }
            };
            let was = s.copy.last();
            let before = dir_bytes(&dir);
            let r = s.copy.sync().and_then(|_| {
                for p in from.iter().rev() {
                    let _ = std::fs::remove_file(crate::copy::sidecar_path(p));
                    if p != &from[0] {
                        std::fs::remove_file(p)?;
                    }
                }
                let f = std::fs::OpenOptions::new().write(true).open(&from[0])?;
                if f.metadata()?.len() > at {
                    f.set_len(at)?;
                }
                f.sync_all()?;
                Copy::open(&dir)
            });
            s.epoch.fetch_add(1, Ordering::Relaxed);
            s.generation += 1;
            if let Some(c) = s.current.take() {
                let _ = c.shutdown(Shutdown::Both);
            }
            match r {
                Ok((mut copy, scan)) => {
                    copy.segment_bytes = self.cfg.segment_bytes;
                    s.copy = copy; // the old handle has nothing buffered (synced above)
                    s.acceptor = Acceptor::new(stream, *s.acceptor.node_pub(), scan.last, scan.head);
                    drop(lock);
                    drop(s);
                    let after = dir_bytes(&dir);
                    let _ = self.held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| Some(h.saturating_sub(before).saturating_add(after)));
                    self.scrub_heals.fetch_add(1, Ordering::Relaxed);
                    self.log(&format!("SCRUB: stream {stream}: cut to lsn {} (was lsn {was}){}; the node's connection closed: it sends the rest when it reconnects", scan.last, scan.cut.map(|c| format!(", and further at open: {c}")).unwrap_or_default()));
                    self.kick(stream);
                }
                Err(e) => {
                    // The files are a copy (an open cuts them consistently), this handle is not
                    // theirs: the stream is opened again by the node's next connection.
                    self.log(&format!("SCRUB: stream {stream}: cutting the copy: {e}; the stream is closed and opened again by the next connection"));
                    s.dead = true;
                    drop(lock);
                    drop(s);
                    let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                    if slots.get(stream).is_some_and(|x| Arc::ptr_eq(x, slot)) {
                        slots.remove(stream);
                        let on_disk = dir_bytes(&dir);
                        let _ = self.held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| Some(h.saturating_sub(on_disk)));
                    }
                }
            }
            return;
        }
    }

    fn log(&self, s: &str) {
        if !self.cfg.quiet {
            eprintln!("[repl-recv] {s}");
        }
    }

    /// Opens or finds the stream's slot; checks the node key against the pin / the allowed list.
    fn slot(&self, stream: &str, node_pub: &NodePub) -> Result<Arc<Mutex<Slot>>, String> {
        let dir = self.cfg.dir.join(stream);
        let pin = dir.join("node.pub");
        match std::fs::read_to_string(&pin) {
            Ok(s) => {
                if unhex::<32>(s.trim()) != Some(*node_pub) {
                    return Err(format!("stream {stream}: node key {} is not the pinned one", hex(node_pub)));
                }
            }
            Err(_) => {
                if !self.cfg.allowed.contains(node_pub) {
                    return Err(format!("stream {stream}: node key {} is not allowed", hex(node_pub)));
                }
            }
        }
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = slots.get(stream) {
            if !s.lock().unwrap_or_else(|e| e.into_inner()).dead {
                return Ok(s.clone());
            }
            slots.remove(stream);
        }
        let (mut copy, scan) = Copy::open(&dir).map_err(|e| format!("stream {stream}: {e}"))?;
        copy.segment_bytes = self.cfg.segment_bytes;
        // A trimmed copy that was being built when the keeper stopped (M6b): never part of the copy.
        let _ = std::fs::remove_file(dir.join(crate::mark::TMP));
        if let Some(cut) = &scan.cut {
            self.log(&format!("stream {stream}: cut the tail ({cut}); durable up to lsn {}", scan.last));
        }
        if !pin.exists() {
            write_private(&pin, hex(node_pub).as_bytes()).map_err(|e| format!("stream {stream}: pin: {e}"))?;
        }
        self.log(&format!(
            "stream {stream}: open, lsn {} ({} records, {} bytes, {} segment(s): {} from sidecars, {} read, {} bytes read) in {} ms{}",
            scan.last,
            scan.records,
            scan.good_bytes,
            scan.segments.max(1),
            scan.sidecars,
            scan.scanned,
            scan.read_bytes,
            scan.took.as_millis(),
            if copy.sidecar_errors > 0 { format!("; {} sidecar(s) could not be written", copy.sidecar_errors) } else { String::new() }
        ));
        let on_disk = dir_bytes(&dir);
        let held = self.held.fetch_add(on_disk, Ordering::Relaxed) + on_disk;
        if let Some(max) = self.cfg.max_bytes {
            self.log(&format!("copies hold {held} bytes of {max} allowed"));
        }
        let slot = Arc::new(Mutex::new(Slot { copy, acceptor: Acceptor::new(stream, *node_pub, scan.last, scan.head), generation: 0, current: None, epoch: Arc::new(AtomicU64::new(0)), dead: false }));
        slots.insert(stream.to_string(), slot.clone());
        // Whatever the copy held while nobody folded it (an older keeper, a fold cut short).
        self.kick(stream);
        // What the open took from sidecars without reading it: read in the background.
        if scan.sidecars > 0 {
            self.scrub_at(stream, Instant::now() + self.cfg.scrub_delay);
        }
        Ok(slot)
    }

    fn connection(self: Arc<Self>, stream: TcpStream) {
        self.connections.fetch_add(1, Ordering::Relaxed);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut hello = [0u8; 16];
        hello[..8].copy_from_slice(&self.cfg.boot_id);
        if self.cfg.marks {
            hello[crate::frame::HELLO_CAPS] |= crate::frame::CAP_MARKS;
        }
        let (tx, mut rx) = match link::accept(stream, &self.cfg.psk, &hello) {
            Ok(x) => x,
            Err(_) => return, // not our key: say nothing
        };
        let peer = tx.stream().peer_addr().map(|a| a.to_string()).unwrap_or_default();
        // The sender's HELLO must come first — or a reader's FETCH.
        let (name, node_pub) = match rx.recv() {
            Ok(Event::Frame(f)) => match Frame::decode(&f) {
                Ok(Frame::Hello { stream, node_pub }) => (stream, node_pub),
                Ok(Frame::Fetch { stream, node_pub, from }) => {
                    self.fetch(tx, &peer, &stream, &node_pub, from);
                    return;
                }
                _ => return,
            },
            _ => return,
        };
        let (out_tx, out_rx) = mpsc::channel::<Out>();
        let writer = std::thread::spawn(move || writer_loop(tx, out_rx));
        let slot = match self.slot(&name, &node_pub) {
            Ok(s) => s,
            Err(why) => {
                self.log(&format!("{peer}: refused: {why}"));
                self.refused.fetch_add(1, Ordering::Relaxed);
                let _ = out_tx.send(Out::Frame(Frame::Nack { expected: 0, hash: [0; 32], reason: Reason::Stream }.encode()));
                let _ = out_tx.send(Out::Close);
                let _ = writer.join();
                return;
            }
        };
        let my_gen = {
            let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
            s.generation += 1;
            if let Some(old) = s.current.replace(rx_clone(&rx)) {
                let _ = old.shutdown(Shutdown::Both); // displaced
            }
            let _ = out_tx.send(Out::Frame(s.acceptor.state().encode()));
            s.generation
        };
        self.log(&format!("{peer}: stream {name} taken (gen {my_gen})"));
        let (fr_tx, fr_rx) = mpsc::channel::<Frame>();
        let committer = {
            let (me, slot, out) = (self.clone(), slot.clone(), out_tx.clone());
            std::thread::spawn(move || me.committer(slot, my_gen, fr_rx, out))
        };
        let _ = rx.set_read_timeout(Some(self.cfg.read_timeout));
        let mut idle = 0u32;
        let mut seq = 0u64;
        let mut seed: Option<SeedIn> = None;
        // A refused seed: its data keeps coming for a while; it is dropped, the link stays up so
        // the NACK reaches the sender (closing now would reset the socket under unread bytes).
        let mut seed_refused = false;
        loop {
            match rx.recv() {
                Ok(Event::Frame(f)) => {
                    idle = 0;
                    match Frame::decode(&f) {
                        Ok(a @ Frame::Append { .. }) => {
                            if fr_tx.send(a).is_err() {
                                break; // the committer stopped (displaced or refused)
                            }
                        }
                        Ok(Frame::Seed { lsn, hash, total, digest, sig }) => {
                            match self.seed_begin(&slot, my_gen, &name, lsn, hash, total, digest, sig) {
                                Ok(si) => seed = Some(si),
                                Err(r) => {
                                    self.refused.fetch_add(1, Ordering::Relaxed);
                                    let nack = slot.lock().unwrap_or_else(|e| e.into_inner()).acceptor.nack(r);
                                    let _ = out_tx.send(Out::Frame(nack.encode()));
                                    seed_refused = true;
                                }
                            }
                        }
                        Ok(Frame::Mark { lsn, hash, total, digest, sig }) => self.mark_in(&slot, my_gen, &name, Mark { lsn, hash, total, digest, sig }),
                        Ok(Frame::SeedData { .. }) if seed_refused => {}
                        Ok(Frame::SeedData { offset, data }) => {
                            let Some(si) = seed.as_mut() else {
                                self.log(&format!("{peer}: seed data without a seed"));
                                let _ = out_tx.send(Out::Frame(Frame::Nack { expected: 0, hash: [0; 32], reason: Reason::Format }.encode()));
                                break;
                            };
                            if offset != si.got || si.got + data.len() as u64 > si.total {
                                self.log(&format!("{peer}: seed data out of order (offset {offset}, have {})", si.got));
                                let _ = out_tx.send(Out::Frame(Frame::Nack { expected: 0, hash: [0; 32], reason: Reason::Format }.encode()));
                                break;
                            }
                            if let Err(e) = si.file.write_all(&data) {
                                self.log(&format!("stream {name}: seed: write: {e}"));
                                let nack = slot.lock().unwrap_or_else(|e| e.into_inner()).acceptor.nack(Reason::Store);
                                let _ = out_tx.send(Out::Frame(nack.encode()));
                                break;
                            }
                            si.hasher.update(&data);
                            si.got += data.len() as u64;
                            if si.got == si.total {
                                let si = seed.take().unwrap();
                                match self.seed_finish(&slot, my_gen, &name, si) {
                                    Ok(ack) => {
                                        self.seeded.fetch_add(1, Ordering::Relaxed);
                                        let _ = out_tx.send(Out::Frame(ack.encode()));
                                    }
                                    Err(r) => {
                                        self.refused.fetch_add(1, Ordering::Relaxed);
                                        let nack = slot.lock().unwrap_or_else(|e| e.into_inner()).acceptor.nack(r);
                                        let _ = out_tx.send(Out::Frame(nack.encode()));
                                        seed_refused = true;
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(why) => {
                            self.log(&format!("{peer}: bad frame: {why}"));
                            let _ = out_tx.send(Out::Frame(Frame::Nack { expected: 0, hash: [0; 32], reason: Reason::Format }.encode()));
                            break;
                        }
                    }
                }
                Ok(Event::Ping(echo)) => {
                    idle = 0;
                    let _ = out_tx.send(Out::Pong(echo));
                }
                Ok(Event::Pong(_)) => idle = 0,
                Ok(Event::Idle) => {
                    idle += 1;
                    if idle >= 2 {
                        break;
                    }
                    seq += 1;
                    let _ = out_tx.send(Out::Ping(seq));
                }
                Ok(Event::Closed(_)) | Err(_) => break,
            }
        }
        drop(fr_tx);
        if let Some(si) = seed.take() {
            drop(si.file);
            let _ = std::fs::remove_file(&si.path);
        }
        let _ = committer.join();
        let _ = out_tx.send(Out::Close);
        let _ = writer.join();
        self.log(&format!("{peer}: stream {name} closed (gen {my_gen})"));
    }

    /// Streams the copy of `stream` after `from` to a reader: the seed (if the copy starts from
    /// one past `from`), then the records as APPEND frames, then STATE where the copy ends. Read
    /// from the disk as it is (the live sender may be appending: we stop at the last whole record).
    fn fetch(&self, mut tx: Tx, peer: &str, stream: &str, node_pub: &NodePub, from: Lsn) {
        let dir = self.cfg.dir.join(stream);
        let pinned = std::fs::read_to_string(dir.join("node.pub")).ok().and_then(|s| unhex::<32>(s.trim()));
        if pinned != Some(*node_pub) {
            self.log(&format!("{peer}: fetch of {stream} refused: not the pinned node key"));
            self.refused.fetch_add(1, Ordering::Relaxed);
            let _ = tx.send_frame(&Frame::Nack { expected: 0, hash: [0; 32], reason: Reason::Stream }.encode());
            tx.close(0);
            return;
        }
        self.fetches.fetch_add(1, Ordering::Relaxed);
        let r = (|| -> io::Result<(u64, Lsn, Hash)> {
            let files = crate::copy::segments(&dir)?;
            let (mut last, mut head) = (0, crate::chain::GENESIS);
            let mut n = 0u64;
            if let Some(seed) = crate::copy::seed_in(&files)? {
                if seed.lsn > from {
                    tx.send_frame(&Frame::Seed { lsn: seed.lsn, hash: seed.hash, total: seed.total, digest: seed.digest, sig: seed.sig }.encode())?;
                    for (i, piece) in seed.snapshot.chunks(1 << 20).enumerate() {
                        tx.send_frame(&Frame::SeedData { offset: (i as u64) << 20, data: piece.to_vec() }.encode())?;
                    }
                    if seed.total == 0 {
                        tx.send_frame(&Frame::SeedData { offset: 0, data: Vec::new() }.encode())?;
                    }
                }
                last = seed.lsn;
                head = seed.hash;
            }
            for rec in crate::copy::records_in(files) {
                if rec.lsn <= from {
                    last = rec.lsn;
                    head = rec.hash;
                    continue;
                }
                tx.send_frame(&Frame::Append { lsn: rec.lsn, prev: rec.prev, space: rec.space, batch: rec.batch, sig: rec.sig }.encode())?;
                last = rec.lsn;
                head = rec.hash;
                n += 1;
            }
            tx.send_frame(&Frame::State { lsn: last, hash: head }.encode())?;
            Ok((n, last, head))
        })();
        match r {
            Ok((n, last, _)) => self.log(&format!("{peer}: fetch of {stream} after lsn {from}: {n} records sent, copy ends at lsn {last}")),
            Err(e) => self.log(&format!("{peer}: fetch of {stream}: {e}")),
        }
        tx.close(0);
    }

    /// Judges a SEED and opens the temporary file for its snapshot.
    #[allow(clippy::too_many_arguments)]
    fn seed_begin(&self, slot: &Arc<Mutex<Slot>>, my_gen: u64, name: &str, lsn: Lsn, hash: Hash, total: u64, digest: Hash, sig: crate::sign::Sig) -> Result<SeedIn, Reason> {
        let s = slot.lock().unwrap_or_else(|e| e.into_inner());
        if s.generation != my_gen {
            return Err(Reason::Stream);
        }
        match s.acceptor.check_seed(lsn, &hash, total, &digest, &sig) {
            Verdict::Accept { .. } => {}
            Verdict::Refuse(r) => {
                self.log(&format!("stream {name}: seed (lsn {lsn}) refused: {r:?} (have lsn {})", s.acceptor.last()));
                return Err(r);
            }
            Verdict::Duplicate => return Err(Reason::Seed),
        }
        if !self.cfg.seeds {
            self.log(&format!("stream {name}: seed (lsn {lsn}) refused: seeding is off on this keeper"));
            return Err(Reason::Seed);
        }
        if total > MAX_SEED {
            self.log(&format!("stream {name}: seed (lsn {lsn}) refused: {total} bytes is too large"));
            return Err(Reason::Seed);
        }
        if let Some(max) = self.cfg.max_bytes {
            let need = self.held.load(Ordering::Relaxed) + total;
            if need > max {
                self.log(&format!("stream {name}: seed (lsn {lsn}) refused: the copies would take {need} bytes, {max} allowed"));
                return Err(Reason::Store);
            }
        }
        let path = s.copy.dir().join("seed.tmp");
        drop(s);
        let file = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(true).open(&path).map_err(|e| {
            self.log(&format!("stream {name}: seed: {}: {e}", path.display()));
            Reason::Store
        })?;
        self.log(&format!("stream {name}: seed (lsn {lsn}, {total} bytes) arriving"));
        Ok(SeedIn { lsn, hash, total, digest, sig, path, file: std::io::BufWriter::with_capacity(1 << 20, file), hasher: sha2::Sha256::new(), got: 0 })
    }

    /// The whole snapshot is in: check its digest, re-seed the copy, answer the ACK.
    fn seed_finish(&self, slot: &Arc<Mutex<Slot>>, my_gen: u64, name: &str, si: SeedIn) -> Result<Frame, Reason> {
        let SeedIn { lsn, hash, total, digest, sig, path, mut file, hasher, .. } = si;
        let done = (|| -> io::Result<std::fs::File> {
            use std::io::{Seek, Write as _};
            file.flush()?;
            let mut f = file.into_inner().map_err(|e| e.into_error())?;
            f.seek(std::io::SeekFrom::Start(0))?;
            Ok(f)
        })();
        let mut f = match done {
            Ok(f) => f,
            Err(e) => {
                self.log(&format!("stream {name}: seed: {e}"));
                let _ = std::fs::remove_file(&path);
                return Err(Reason::Store);
            }
        };
        if <[u8; 32]>::from(hasher.finalize()) != digest {
            self.log(&format!("stream {name}: seed (lsn {lsn}): the snapshot does not match its digest"));
            let _ = std::fs::remove_file(&path);
            return Err(Reason::Seed);
        }
        let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
        if s.generation != my_gen {
            let _ = std::fs::remove_file(&path);
            return Err(Reason::Stream);
        }
        // Checked again under the lock: the committer may have moved the chain meanwhile.
        if lsn <= s.acceptor.last() {
            let _ = std::fs::remove_file(&path);
            return Err(Reason::Seed);
        }
        // The copy about to be replaced may hold entries nothing else does (the node has trimmed
        // them): they go to the history first, or the copy stays. The history's lock is kept
        // until the new seed is all on the disk: no fold reads half of it.
        let mut history_lock = None;
        if self.cfg.history.is_some() {
            let folded = s.copy.sync().and_then(|_| history::lock(s.copy.dir())).and_then(|l| {
                self.fold_locked(name, true, &l)?;
                Ok(l)
            });
            match folded {
                Ok(l) => history_lock = Some(l),
                Err(e) => {
                    self.log(&format!("stream {name}: seed (lsn {lsn}) refused: the history could not take the copy it replaces: {e}"));
                    let _ = std::fs::remove_file(&path);
                    return Err(Reason::Store);
                }
            }
        }
        let reseeded = s.copy.reseed(lsn, &hash, total, &digest, &sig, &mut f);
        s.epoch.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = reseeded {
            self.log(&format!("stream {name}: seed (lsn {lsn}): re-seed: {e}"));
            let _ = std::fs::remove_file(&path);
            return Err(Reason::Store);
        }
        drop(f);
        drop(history_lock);
        let _ = std::fs::remove_file(&path);
        s.acceptor.reseed(lsn, hash);
        // The new copy on top of the old segments (the newest keep_stale sets of them stay in stale-*/).
        self.held.fetch_add(total + RECORD_OVERHEAD, Ordering::Relaxed);
        self.syncs.fetch_add(1, Ordering::Relaxed);
        let freed = match crate::copy::prune_stale(s.copy.dir(), self.cfg.keep_stale) {
            Ok(b) => b,
            Err(e) => {
                self.log(&format!("stream {name}: removing old stale-*/: {e}"));
                0
            }
        };
        self.held.fetch_sub(freed.min(self.held.load(Ordering::Relaxed)), Ordering::Relaxed);
        self.log(&format!("stream {name}: re-seeded at lsn {lsn} ({total} bytes); the replaced copy is in stale-*/ (the newest {} kept, {freed} bytes of older ones removed)", self.cfg.keep_stale));
        // The seed's own entries (each space's window as of now): in the background.
        self.kick(name);
        let sig = self.cfg.key.sign_ack(name, lsn, &hash);
        Ok(Frame::Ack { lsn, hash, sig })
    }

    /// Takes what has arrived, writes it all, one fdatasync, one ACK.
    fn committer(&self, slot: Arc<Mutex<Slot>>, my_gen: u64, frames: mpsc::Receiver<Frame>, out: mpsc::Sender<Out>) {
        let stream_name;
        {
            let s = slot.lock().unwrap_or_else(|e| e.into_inner());
            stream_name = s.acceptor.stream().to_string();
        }
        while let Ok(first) = frames.recv() {
            let mut group = vec![first];
            while group.len() < self.cfg.group_max {
                match frames.try_recv() {
                    Ok(f) => group.push(f),
                    Err(_) => break,
                }
            }
            let mut s = slot.lock().unwrap_or_else(|e| e.into_inner());
            if s.generation != my_gen {
                return; // displaced: another connection owns the stream now
            }
            let segment = s.copy.segment();
            let mut appended = 0u64;
            let mut answer = false;
            let mut refusal: Option<Reason> = None;
            for f in group {
                let Frame::Append { lsn, prev, space, batch, sig } = f else { continue };
                match s.acceptor.check(lsn, &prev, &space, &batch, &sig) {
                    Verdict::Accept { hash } => {
                        if let Some(max) = self.cfg.max_bytes {
                            let need = self.held.load(Ordering::Relaxed) + batch.len() as u64 + RECORD_OVERHEAD;
                            if need > max {
                                self.log(&format!("stream {stream_name}: refused lsn {lsn}: the copies would take {need} bytes, {max} allowed (raise --max-bytes or free the disk)"));
                                refusal = Some(Reason::Store);
                                break;
                            }
                        }
                        let before = s.copy.bytes();
                        if let Err(e) = s.copy.append(lsn, &prev, &hash, &space, &batch, &sig) {
                            self.log(&format!("stream {stream_name}: write: {e}"));
                            refusal = Some(Reason::Store);
                            break;
                        }
                        self.held.fetch_add(s.copy.bytes().saturating_sub(before), Ordering::Relaxed);
                        s.acceptor.advance(lsn, hash);
                        appended += 1;
                        answer = true;
                    }
                    Verdict::Duplicate => answer = true,
                    Verdict::Refuse(r) => {
                        refusal = Some(r);
                        break;
                    }
                }
            }
            if appended > 0 {
                if let Err(e) = s.copy.sync() {
                    self.log(&format!("stream {stream_name}: fdatasync: {e}"));
                    refusal = Some(Reason::Store);
                    answer = false;
                } else {
                    self.syncs.fetch_add(1, Ordering::Relaxed);
                    self.appended.fetch_add(appended, Ordering::Relaxed);
                }
            }
            if s.copy.segment() != segment {
                self.kick(&stream_name); // a segment was closed: its records can be folded
            }
            if answer {
                let (lsn, hash) = (s.acceptor.last(), s.acceptor.head());
                let sig = self.cfg.key.sign_ack(&stream_name, lsn, &hash);
                let _ = out.send(Out::Frame(Frame::Ack { lsn, hash, sig }.encode()));
            }
            if let Some(r) = refusal {
                self.refused.fetch_add(1, Ordering::Relaxed);
                self.log(&format!("stream {stream_name}: refused: {r:?} (have lsn {})", s.acceptor.last()));
                let _ = out.send(Out::Frame(s.acceptor.nack(r).encode()));
                if r.is_final() {
                    // Close the link after the NACK is on the wire (the writer closes once it has
                    // sent it; a plain shutdown here raced it and the sender saw a dropped link,
                    // not the refusal, and reconnected forever); the reader is stopped now.
                    let _ = out.send(Out::Close);
                    if let Some(c) = &s.current {
                        let _ = c.shutdown(Shutdown::Read);
                    }
                    return;
                }
            }
        }
    }
}

/// A seed arriving over one connection.
struct SeedIn {
    lsn: Lsn,
    hash: Hash,
    total: u64,
    digest: Hash,
    sig: crate::sign::Sig,
    path: PathBuf,
    file: std::io::BufWriter<std::fs::File>,
    hasher: sha2::Sha256,
    got: u64,
}

fn rx_clone(rx: &link::Rx) -> TcpStream {
    rx.stream().try_clone().expect("clone socket")
}

fn writer_loop(mut tx: Tx, out: mpsc::Receiver<Out>) {
    while let Ok(o) = out.recv() {
        let r = match o {
            Out::Frame(b) => tx.send_frame(&b),
            Out::Ping(seq) => tx.ping(seq),
            Out::Pong(echo) => tx.pong(&echo),
            Out::Close => {
                tx.close(0);
                return;
            }
        };
        if r.is_err() {
            tx.shutdown();
            return;
        }
    }
    tx.shutdown();
}

/// Writes a small file 0600 (the pin).
pub fn write_private(path: &std::path::Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.write_all(b"\n")?;
    f.sync_all()
}

/// `KEY=value` lines (quotes optional, `#` comments) — the `.env` files keys live in.
pub fn env_file(path: &std::path::Path) -> io::Result<HashMap<String, String>> {
    let text = std::fs::read_to_string(path)?;
    let mut m = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').trim_matches('\'');
            m.insert(k.trim().trim_start_matches("export ").to_string(), v.to_string());
        }
    }
    Ok(m)
}

/// The scrubber thread: streams to scrub as they are asked for (after an open, at a time), and
/// every open stream every `every`. One at a time; ends with the server.
fn scrubber(me: Weak<Server>, rx: mpsc::Receiver<(String, Instant)>, every: Option<Duration>) {
    let mut due: Vec<(Instant, String)> = Vec::new();
    let mut periodic = every.map(|e| Instant::now() + e);
    loop {
        let now = Instant::now();
        let next = due.iter().map(|d| d.0).chain(periodic).min();
        let got = match next {
            Some(t) if t <= now => None,
            Some(t) => match rx.recv_timeout(t - now) {
                Ok(x) => Some(x),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            },
            None => match rx.recv() {
                Ok(x) => Some(x),
                Err(_) => return,
            },
        };
        if let Some((stream, at)) = got {
            match due.iter_mut().find(|d| d.1 == stream) {
                Some(d) => d.0 = d.0.min(at),
                None => due.push((at, stream)),
            }
            continue;
        }
        let Some(server) = me.upgrade() else { return };
        if server.stopped.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        if periodic.is_some_and(|p| p <= now) {
            let names: Vec<String> = server.slots.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
            for n in names {
                match due.iter_mut().find(|d| d.1 == n) {
                    Some(d) => d.0 = d.0.min(now),
                    None => due.push((now, n)),
                }
            }
            periodic = every.map(|e| now + e);
        }
        due.sort();
        while due.first().is_some_and(|d| d.0 <= Instant::now()) {
            let (_, stream) = due.remove(0);
            if server.stopped.load(Ordering::Relaxed) {
                return;
            }
            server.scrub(&stream);
        }
    }
}
