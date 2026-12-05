// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! M6b (docs/M6.md): the copy between re-seeds does not grow. A real guardian writes through its
//! journal sink; its batches go to a real keeper over a socket by the threadless sender
//! ([`uno_repl::engine::Engine`], what the node's guardian runs); at a checkpoint the node sends
//! a MARK — the view's length and SHA-256 — and the keeper, which builds the same view from its
//! copy, cuts the copy to it. What must hold: the view the keeper builds is the node's, byte
//! for byte; the cut copy verifies with the node's key as any seeded copy; the history stays
//! whole; and a keeper or a node that knows nothing of marks works as it did.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::Digest as _;
use uno_guardian_core::engine::{Draft, Step};
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use uno_guardian_core::{Clock, Guardian, JournalSink, MemSink, MemStore, OpRunner, RunError, Upstream, UpstreamReply};
use uno_repl::chain::{self, GENESIS, Hash, Lsn};
use uno_repl::copy::{self, Copy};
use uno_repl::engine::{Config, Engine, Need, Out};
use uno_repl::history::{self, Archive, DirArchive, State};
use uno_repl::mark::{self, Built, Mark};
use uno_repl::recv::{self, HistoryConfig, Server};
use uno_repl::replicator::{self, Replicator, Source};
use uno_repl::sign::{NodeKey, hex, unhex};

const STREAM: &str = "node-m";
const PSK: [u8; 32] = [7; 32];
const LEDGER: &str = "app:ledger";
const CACHE: &str = "kv:cache";

fn node_key() -> NodeKey {
    NodeKey::from_seed(&[1; 32])
}
fn keeper_key() -> NodeKey {
    NodeKey::from_seed(&[2; 32])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("uno-repl-marks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn until(timeout: Duration, f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < timeout {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    f()
}

fn sha256(b: &[u8]) -> Hash {
    sha2::Sha256::digest(b).into()
}

/// The parts of a guardian a commit never calls.
struct Never;
impl OpRunner for Never {
    fn run(&self, _: &str, _: &str, _: &str, _: &Value) -> Result<Value, RunError> {
        unreachable!()
    }
}
impl Upstream for Never {
    fn run(&self, _: &str, _: &str, _: &[u8], _: &dyn Fn(&uno_guardian_core::Request) -> uno_guardian_core::Response) -> Result<UpstreamReply, RunError> {
        unreachable!()
    }
}
impl Policy for Never {
    fn verify_ticket(&self, _: &str, _: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        unreachable!()
    }
    fn attenuate(&self, _: &str, _: bool, _: Option<u64>) -> Result<String, TicketError> {
        unreachable!()
    }
    fn compile(&self, _: &str, _: &str) -> Result<PolicyId, CompileError> {
        unreachable!()
    }
    fn allow(&self, _: &str, _: &str, _: &serde_json::Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        unreachable!()
    }
}
struct Tick;
impl Clock for Tick {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

type G = Guardian<MemStore<MemSink>, Never, Never, Tick, Never>;

/// A node: the guardian over a journal sink in memory, trimming every space to `window` entries;
/// and, kept by the test, every entry it ever wrote.
struct Node {
    g: G,
    truth: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Node {
    fn new(window: u64) -> Node {
        let cfg = uno_guardian_core::Config { history: window, history_total: 0, history_min: 1, ..Default::default() };
        Node { g: Guardian::new(MemStore::with_sink_empty(MemSink::new()), Never, Never, Tick, Never, cfg), truth: BTreeMap::new() }
    }
    /// `n` more commits to `space`, each with `pad` bytes of text in its row.
    fn write(&mut self, space: &str, n: usize, pad: usize) {
        for _ in 0..n {
            let i = self.g.journal(space).unwrap().last().map_or(0, |e| e.pos + 1);
            let mut set = serde_json::Map::new();
            set.insert("n".into(), json!(i));
            set.insert("pad".into(), json!("x".repeat(pad)));
            let draft = || Draft { id: format!("w-{i}"), by: "u:1".into(), op: "put".into(), args: json!({"i": i}), diff: vec![uno_space::Change::set("t", &format!("r{}", i % 4), set.clone())], blobs: vec![] };
            self.g.commit(space, |_| Ok(Step::Write(draft()))).unwrap();
            let e = self.g.journal(space).unwrap().pop().unwrap();
            assert_eq!(e.pos, i);
            self.truth.entry(space.into()).or_default().push(e.to_canonical().into_bytes());
        }
    }
    fn batches(&self) -> Vec<Vec<u8>> {
        self.g.store.sink().batches()
    }
    fn last(&self) -> Lsn {
        self.batches().len() as Lsn
    }
    /// `(pos, hash)` of the newest entry of `space`.
    fn head(&self, space: &str) -> (u64, Hash) {
        let e = self.g.journal(space).unwrap().pop().unwrap();
        (e.pos, unhex::<32>(&e.hash).unwrap())
    }
    /// A checkpoint now: `(upto, the view snapshot)`.
    fn snapshot(&self) -> (Lsn, Vec<u8>) {
        self.g.store.checkpoint().unwrap().unwrap();
        self.g.store.sink().snapshot().unwrap().unwrap()
    }
}

fn space_of(batch: &[u8]) -> String {
    uno_guardian_core::batch::decode(batch).unwrap().space
}

/// The chain over `batches`: `[i]` is the hash after batch `i` (LSN `i`), `[0]` the genesis.
fn hashes(batches: &[Vec<u8>]) -> Vec<Hash> {
    let mut v = vec![GENESIS];
    for (i, b) in batches.iter().enumerate() {
        let h = chain::batch_hash(v.last().unwrap(), i as Lsn + 1, &space_of(b), b);
        v.push(h);
    }
    v
}

struct Keeper {
    server: Arc<Server>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Keeper {
    fn start(dir: &Path, tune: impl FnOnce(&mut recv::Config)) -> Keeper {
        let mut cfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.to_path_buf());
        cfg.quiet = std::env::var("E2E_LOUD").is_err();
        cfg.read_timeout = Duration::from_millis(500);
        cfg.segment_bytes = 4096;
        tune(&mut cfg);
        let server = Server::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, st2) = (server.clone(), stop.clone());
        let thread = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
        Keeper { server, addr, stop, thread: Some(thread) }
    }
    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
    fn n(&self, c: &std::sync::atomic::AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
    /// `(marks taken, found the same, found different, copies cut)`.
    fn marks(&self) -> (u64, u64, u64, u64) {
        let s = &self.server;
        (self.n(&s.marks), self.n(&s.marks_same), self.n(&s.marks_differ), self.n(&s.trims))
    }
}

/// A keeper that takes marks, keeps the history, and works on every mark however little there
/// is to cut.
fn with_marks(cfg: &mut recv::Config) {
    cfg.marks = true;
    cfg.marks_min_bytes = 0;
    cfg.history = Some(HistoryConfig::local());
}

/// The node's sender as its guardian runs it: the engine, the journal it answers from, and the
/// socket its bytes are carried over.
struct Sender {
    e: Engine,
    journal: Vec<(String, Vec<u8>)>,
    addr: SocketAddr,
    sock: Option<TcpStream>,
    now: u64,
    ephemeral: u8,
}

impl Sender {
    /// A sender whose journal holds all the node has written.
    fn new(addr: SocketAddr, node: &Node) -> Sender {
        let journal: Vec<(String, Vec<u8>)> = node.batches().into_iter().map(|b| (space_of(&b), b)).collect();
        let hs = hashes(&node.batches());
        let mut c = Config::new(PSK, node_key(), keeper_key().public(), STREAM);
        c.read_timeout_ms = 2_000;
        c.backoff_max_ms = 400;
        Sender { e: Engine::new(c, journal.len() as Lsn, *hs.last().unwrap()), journal, addr, sock: None, now: 1_000, ephemeral: 0 }
    }

    fn turn(&mut self) {
        let mut guard = 0;
        while let Some(need) = self.e.poll(self.now) {
            match need {
                Need::Connect => {
                    self.ephemeral = self.ephemeral.wrapping_add(1);
                    let mut eph = [0x42u8; 32];
                    eph[0] = self.ephemeral;
                    self.e.connect(self.now, eph);
                }
                Need::Anchor { .. } => self.e.give_anchor(self.now, Some((0, GENESIS))),
                Need::Batch(l) => {
                    let b = self.journal.get((l - 1) as usize).map(|(s, b)| (s.as_str(), b.as_slice()));
                    self.e.give_batch(self.now, l, b);
                }
                other => panic!("the engine asks for {other:?}: no seed in these tests"),
            }
            guard += 1;
            assert!(guard < 10_000, "the engine keeps asking");
        }
        while let Some(out) = self.e.take_output(usize::MAX) {
            match out {
                Out::Data(d) => {
                    if self.sock.is_none() {
                        let s = TcpStream::connect(self.addr).unwrap();
                        s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
                        s.set_nodelay(true).unwrap();
                        self.sock = Some(s);
                    }
                    if self.sock.as_mut().unwrap().write_all(&d).is_err() {
                        self.sock = None;
                        self.e.on_closed(self.now);
                    }
                }
                Out::Close => self.sock = None,
            }
        }
        if let Some(s) = self.sock.as_mut() {
            let mut buf = [0u8; 65536];
            match s.read(&mut buf) {
                Ok(0) => {
                    self.sock = None;
                    self.e.on_closed(self.now);
                }
                Ok(n) => self.e.on_bytes(self.now, &buf[..n]),
                Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => {
                    self.sock = None;
                    self.e.on_closed(self.now);
                }
            }
        }
        self.now += 1;
    }

    fn run_until(&mut self, budget: Duration, done: impl Fn(&Engine) -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < budget {
            self.turn();
            if done(&self.e) {
                return true;
            }
        }
        false
    }

    /// Sends what the node wrote since, and waits for the keeper's ACK of all of it.
    fn follow(&mut self, node: &Node) {
        for b in node.batches().into_iter().skip(self.journal.len()) {
            let space = space_of(&b);
            while !self.e.has_room(b.len()) {
                self.turn();
            }
            self.e.push(&space, &b);
            self.journal.push((space, b));
        }
        let last = self.journal.len() as Lsn;
        assert!(self.run_until(Duration::from_secs(30), |e| e.is_synced() && e.acked() == last), "acked {} of {last}: {:?} {:?}", self.e.acked(), self.e.status(), self.e.last_error());
    }

    /// The node takes a checkpoint and describes it to the keeper. Returns `(upto, the view)`.
    fn mark(&mut self, node: &Node) -> (Lsn, Vec<u8>) {
        let (upto, snap) = node.snapshot();
        let hash = hashes(&node.batches())[upto as usize];
        self.e.set_mark(upto, hash, snap.len() as u64, sha256(&snap));
        (upto, snap)
    }

    /// Runs the link until the keeper's counters say `done`.
    fn settle(&mut self, k: &Keeper, done: impl Fn((u64, u64, u64, u64)) -> bool) {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(30) && !done(k.marks()) {
            self.turn();
        }
        assert!(done(k.marks()), "marks (taken, same, differ, cut) = {:?}; sent {}", k.marks(), self.e.marks());
    }
}

fn archive(dir: &Path) -> DirArchive {
    DirArchive::new(history::local_dir(dir))
}

/// The history of `space` is all the node ever wrote, checked from the first entry.
fn assert_whole(a: &dyn Archive, node: &Node, space: &str) {
    let got = history::log(a, space, 0, usize::MAX).unwrap().entries;
    assert!(got == node.truth[space], "{space}: {} entries of {}", got.len(), node.truth[space].len());
    let v = history::verify(a, space, Some(node.head(space))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["node"].as_str(), v["base"].as_u64()), (Some(true), Some("matches"), Some(0)), "{space}: {v}");
    assert_eq!(v["hash"], hex(&node.head(space).1).as_str());
}

/// The directories `<kind>-*/` of a stream directory.
fn aside(dir: &Path, kind: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with(kind)).collect();
    v.sort();
    v
}

/// The copy's own files: `(name, length)`.
fn listing(dir: &Path) -> Vec<(String, u64)> {
    copy::segments(dir).unwrap().iter().map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::metadata(p).unwrap().len())).collect()
}

fn walk(d: &Path) -> u64 {
    std::fs::read_dir(d).map(|rd| rd.flatten().map(|e| if e.path().is_dir() { walk(&e.path()) } else { e.metadata().map(|m| m.len()).unwrap_or(0) }).sum()).unwrap_or(0)
}

/// What a node restored from the copy in `files` holds: the view after its seed and records, as
/// a node's start replays them.
fn restored_view(files: Vec<PathBuf>) -> (Lsn, Vec<u8>) {
    let sink = MemSink::new();
    let mut last = 0;
    if let Some(seed) = copy::seed_in(&files).unwrap() {
        sink.checkpoint(&seed.snapshot, seed.lsn).unwrap();
        last = seed.lsn;
    }
    for r in copy::records_in(files) {
        assert_eq!(sink.append(&r.batch).unwrap(), r.lsn);
        last = r.lsn;
    }
    sink.flush(last).unwrap();
    let (store, _) = MemStore::with_sink(sink.restarted()).unwrap();
    store.checkpoint().unwrap().unwrap();
    store.sink().snapshot().unwrap().unwrap()
}

/// The whole of it: a mark that matches cuts the copy to the node's view and the records after
/// it; the cut copy is verified with the node's key as a seeded copy is, an old keeper opens it,
/// a node restored from it holds what the node holds; the history is whole across the cut; the
/// next mark is built from the cut copy and cuts again; the set of files before that is pruned.
#[test]
fn a_mark_that_matches_cuts_the_copy_to_the_nodes_view() {
    let dir = tmp("cut");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 40, 100);
    node.write(CACHE, 6, 100);
    let k = Keeper::start(&dir, with_marks);
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    assert!(s.e.takes_marks(), "the keeper said it takes marks");
    assert!(listing(&sdir).len() > 2, "{:?}", listing(&sdir));
    let before = walk(&sdir);
    // The first checkpoint.
    let (upto, view) = s.mark(&node);
    assert_eq!(upto, node.last());
    s.settle(&k, |m| m.3 == 1);
    assert_eq!((k.marks(), s.e.marks()), ((1, 1, 0, 1), 1));
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed.map(|x| x.0), scan.last, scan.records, scan.cut.clone(), scan.segments), (Some(upto), upto, 0, None, 1), "{scan:?}");
    let seed = copy::seed_in(&copy::segments(&sdir).unwrap()).unwrap().unwrap();
    assert!(seed.snapshot == view, "the copy's seed is the node's view");
    assert!(uno_repl::sign::verify_seed(&node_key().public(), STREAM, upto, &seed.hash, seed.total, &seed.digest, &seed.sig), "signed by the node");
    assert_eq!(k.server.state(STREAM).unwrap(), (upto, hashes(&node.batches())[upto as usize]), "the copy says what it said");
    // The files it replaced: the whole copy from batch 1, set aside.
    let old = aside(&sdir, "trimmed-");
    assert_eq!(old.len(), 1);
    let was = copy::scan_files(&copy::segments(&old[0]).unwrap(), Some((STREAM, &node_key().public()))).unwrap();
    assert_eq!((was.seed, was.records, was.last, was.cut), (None, upto, upto, None));
    assert!(!sdir.join(mark::TMP).exists());
    // The history took everything before the copy let go of it.
    assert_eq!(State::read(&sdir).seed, upto);
    let a = archive(&sdir);
    assert_whole(&a, &node, LEDGER);
    assert_whole(&a, &node, CACHE);
    // What the keeper counts against its disk limit is what is there.
    let (held, on_disk) = (k.n(&k.server.held), walk(&sdir));
    assert!(held.abs_diff(on_disk) <= 8192, "{held} held, {on_disk} on disk (was {before})");
    // The node goes on: records after the seed, as after any re-seed.
    node.write(LEDGER, 25, 100);
    node.write(CACHE, 30, 100);
    s.follow(&node);
    let total = node.last();
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed.map(|x| x.0), scan.last, scan.records, scan.cut.clone()), (Some(upto), total, total - upto, None));
    // A node restored from this copy holds what the node holds.
    let (at, now) = node.snapshot();
    assert_eq!(at, total);
    let (at2, back) = restored_view(copy::segments(&sdir).unwrap());
    assert_eq!(at2, total);
    assert!(back == now, "restored: {} bytes, the node: {} bytes", back.len(), now.len());
    // The second checkpoint: built from the first one's view and the records since.
    node.write(LEDGER, 3, 100);
    s.follow(&node);
    let (upto2, view2) = s.mark(&node);
    node.write(CACHE, 2, 100); // and the node does not wait for the keeper
    s.follow(&node);
    s.settle(&k, |m| m.3 == 2);
    assert_eq!((k.marks(), s.e.marks()), ((2, 2, 0, 2), 2));
    let total = node.last();
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed.map(|x| x.0), scan.last, scan.records, scan.cut.clone()), (Some(upto2), total, total - upto2, None));
    assert!(copy::seed_in(&copy::segments(&sdir).unwrap()).unwrap().unwrap().snapshot == view2);
    // One set of replaced files is kept: the copy as it was before this cut (seeded at `upto`).
    let old = aside(&sdir, "trimmed-");
    assert_eq!(old.len(), 1, "{old:?}");
    let was = copy::scan_files(&copy::segments(&old[0]).unwrap(), Some((STREAM, &node_key().public()))).unwrap();
    assert_eq!((was.seed.map(|x| x.0), was.cut), (Some(upto), None));
    assert!(was.last >= upto2 && was.last <= total);
    let view_all = history::view(&a, Some(&sdir), None).unwrap();
    assert_whole(&view_all, &node, LEDGER);
    assert_whole(&view_all, &node, CACHE);
    drop(view_all);
    let (held, on_disk) = (k.n(&k.server.held), walk(&sdir));
    assert!(held.abs_diff(on_disk) <= 8192, "{held} held, {on_disk} on disk");
    assert_eq!((k.n(&k.server.refused), s.e.connects()), (0, 1), "one connection all along");
    let head = k.server.state(STREAM).unwrap();
    k.stop();
    // A keeper that knows nothing of marks (the one before M6b, or a roll back) opens the cut
    // copy as the seeded copy it is, and the same node goes on with it — sending no mark.
    let k = Keeper::start(&dir, |_| {});
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    assert_eq!(k.server.state(STREAM).unwrap(), head);
    assert!(!s.e.takes_marks());
    node.write(LEDGER, 4, 100);
    s.follow(&node);
    s.mark(&node);
    node.write(LEDGER, 2, 100);
    s.follow(&node);
    assert_eq!((k.marks(), s.e.marks(), k.n(&k.server.refused), s.e.connects()), ((0, 0, 0, 0), 0, 0, 1));
    assert_eq!(k.server.state(STREAM).unwrap().0, node.last());
    assert_eq!(aside(&sdir, "trimmed-").len(), 1, "left alone");
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A mark the copy does not come to — the view differs, or the chain at that LSN — changes
/// nothing: the keeper counts it, says so, keeps every file as it is, and the stream goes on.
/// The next mark that matches is taken as usual.
#[test]
fn a_mark_that_differs_leaves_the_copy_as_it_is() {
    let dir = tmp("differs");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 30, 100);
    let k = Keeper::start(&dir, with_marks);
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    let files = listing(&sdir);
    let (upto, snap) = node.snapshot();
    let hash = hashes(&node.batches())[upto as usize];
    // The node's view is not what its batches come to (one byte of it).
    let mut other = snap.clone();
    *other.last_mut().unwrap() ^= 1;
    s.e.set_mark(upto, hash, snap.len() as u64, sha256(&other));
    s.settle(&k, |m| m.2 == 1);
    assert_eq!(k.marks(), (1, 0, 1, 0));
    assert_eq!(listing(&sdir), files);
    assert!(aside(&sdir, "trimmed-").is_empty() && !sdir.join(mark::TMP).exists());
    // Another length.
    node.write(LEDGER, 1, 100);
    s.follow(&node);
    let (upto, snap) = node.snapshot();
    let hash = hashes(&node.batches())[upto as usize];
    s.e.set_mark(upto, hash, snap.len() as u64 + 1, sha256(&snap));
    s.settle(&k, |m| m.2 == 2);
    // The chain at that LSN is not the keeper's.
    node.write(LEDGER, 1, 100);
    s.follow(&node);
    let (upto, snap) = node.snapshot();
    s.e.set_mark(upto, [9; 32], snap.len() as u64, sha256(&snap));
    s.settle(&k, |m| m.2 == 3);
    assert_eq!(k.marks(), (3, 0, 3, 0));
    assert!(aside(&sdir, "trimmed-").is_empty() && !sdir.join(mark::TMP).exists());
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed, scan.last, scan.cut.clone()), (None, node.last(), None));
    // The stream is as alive as it was, and a true mark is taken.
    node.write(LEDGER, 5, 100);
    s.follow(&node);
    let (upto, _) = s.mark(&node);
    s.settle(&k, |m| m.3 == 1);
    assert_eq!((k.marks(), s.e.connects(), k.n(&k.server.refused)), ((4, 1, 3, 1), 1, 0));
    assert_eq!(copy::verify(&sdir, STREAM, &node_key().public()).unwrap().seed.map(|x| x.0), Some(upto));
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without `--history` the copy is the only place the entries a node has trimmed live in: the
/// keeper compares and never cuts.
#[test]
fn without_a_history_marks_are_compared_and_nothing_is_cut() {
    let dir = tmp("compare");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 30, 100);
    let k = Keeper::start(&dir, |cfg| {
        cfg.marks = true;
        cfg.marks_min_bytes = 0;
    });
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    let files = listing(&sdir);
    s.mark(&node);
    s.settle(&k, |m| m.1 == 1);
    node.write(LEDGER, 3, 100);
    s.follow(&node);
    s.mark(&node);
    s.settle(&k, |m| m.1 == 2);
    assert_eq!(k.marks(), (2, 2, 0, 0));
    assert_eq!(listing(&sdir)[..files.len() - 1], files[..files.len() - 1]);
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed, scan.last, scan.records, scan.cut.clone()), (None, node.last(), node.last(), None));
    assert!(aside(&sdir, "trimmed-").is_empty() && !sdir.join(mark::TMP).exists() && !sdir.join("history").exists());
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A copy that holds little beyond a view is not worth building one for: marks are counted and
/// left alone until the copy has grown by `marks_min_bytes`.
#[test]
fn a_mark_is_worked_on_only_when_there_is_something_to_cut() {
    let dir = tmp("min");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 10, 100);
    let k = Keeper::start(&dir, |cfg| {
        with_marks(cfg);
        cfg.marks_min_bytes = 64 << 10;
    });
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    s.mark(&node);
    s.settle(&k, |m| m.0 == 1);
    node.write(LEDGER, 1, 100);
    s.follow(&node);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(k.marks(), (1, 0, 0, 0));
    // The copy grows past the view by more than that.
    node.write(LEDGER, 120, 1000);
    s.follow(&node);
    let (upto, _) = s.mark(&node);
    s.settle(&k, |m| m.3 == 1);
    assert_eq!(k.marks(), (2, 1, 0, 1));
    assert_eq!(copy::verify(&sdir, STREAM, &node_key().public()).unwrap().seed.map(|x| x.0), Some(upto));
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A node that knows nothing of marks (the sender before M6b reads only the first 8 bytes of the
/// keeper's handshake payload) with a keeper that takes them: the stream as it always was.
#[test]
fn a_node_that_sends_no_marks_and_a_keeper_that_takes_them() {
    let dir = tmp("oldnode");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 30, 100);
    let k = Keeper::start(&dir, with_marks);
    let batches = node.batches();
    let hs = hashes(&batches);
    let journal: Vec<(String, Vec<u8>)> = batches.iter().map(|b| (space_of(b), b.clone())).collect();
    let mut cfg = replicator::Config::new(&k.addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = std::env::var("E2E_LOUD").is_err();
    cfg.read_timeout = Duration::from_millis(500);
    cfg.anchor = Some(Box::new(|k| Some((k, GENESIS)).filter(|_| k == 0)));
    let source: Source = Box::new(move |lsn| journal.get(lsn as usize - 1).cloned());
    let r = Replicator::start(cfg, hs.len() as Lsn - 1, *hs.last().unwrap(), source);
    let total = batches.len() as Lsn;
    assert!(until(Duration::from_secs(30), || k.server.state(STREAM).map(|(l, _)| l) == Some(total)), "{:?}", k.server.state(STREAM));
    assert_eq!(k.marks(), (0, 0, 0, 0));
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed, scan.last, scan.cut.clone()), (None, total, None));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A mark the node did not sign, or one past what the keeper holds, is dropped at the door.
#[test]
fn a_mark_past_the_copy_is_not_taken() {
    let dir = tmp("past");
    let mut node = Node::new(8);
    node.write(LEDGER, 10, 100);
    let k = Keeper::start(&dir, with_marks);
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    let (upto, snap) = node.snapshot();
    // The engine itself holds a mark until the keeper has acknowledged up to it; a mark of an
    // LSN that never comes is never sent.
    s.e.set_mark(upto + 5, [3; 32], snap.len() as u64, sha256(&snap));
    for _ in 0..200 {
        s.turn();
    }
    assert_eq!((s.e.marks(), k.marks()), (0, (0, 0, 0, 0)));
    // A newer mark replaces the one waiting.
    node.write(LEDGER, 6, 100);
    s.follow(&node);
    assert!(s.run_until(Duration::from_secs(5), |e| e.marks() == 1), "the mark of lsn {} goes out once the keeper has it", upto + 5);
    s.settle(&k, |m| m.2 == 1); // its chain hash was made up
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Appends the batches of LSNs `from..=to` to the copy, as the keeper does once it accepted them.
fn feed(copy: &mut Copy, batches: &[Vec<u8>], from: Lsn, to: Lsn) {
    let hs = hashes(batches);
    for lsn in from..=to {
        let b = &batches[lsn as usize - 1];
        let sig = node_key().sign_append(STREAM, &hs[lsn as usize]);
        copy.append(lsn, &hs[lsn as usize - 1], &hs[lsn as usize], &space_of(b), b, &sig).unwrap();
    }
    copy.sync().unwrap();
}

fn open_copy(dir: &Path) -> Copy {
    let (mut c, _) = Copy::open(dir).unwrap();
    c.segment_bytes = 4096;
    c
}

fn mark_of(node: &Node) -> (Mark, Vec<u8>) {
    let (lsn, snap) = node.snapshot();
    let hash = hashes(&node.batches())[lsn as usize];
    let (total, digest) = (snap.len() as u64, sha256(&snap));
    (Mark { lsn, hash, total, digest, sig: node_key().sign_seed(STREAM, lsn, &hash, total, &digest) }, snap)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for p in copy::segments(from).unwrap() {
        std::fs::copy(&p, to.join(p.file_name().unwrap())).unwrap();
    }
}

/// The swap itself, without a keeper: records that arrive while the trimmed copy is being built
/// are carried over; and whatever a crash in the middle leaves on the disk — the old copy with
/// the new file next to it, the old copy without its newest segments, segment 0 alone — opens as
/// a copy, with the keeper of any version: shorter at worst, never wrong.
#[test]
fn a_cut_carries_late_records_over_and_every_state_between_is_a_copy() {
    let dir = tmp("swap");
    std::fs::create_dir_all(&dir).unwrap();
    let mut node = Node::new(8);
    node.write(LEDGER, 40, 100);
    let mut c = open_copy(&dir);
    feed(&mut c, &node.batches(), 1, node.last());
    let (m, view) = mark_of(&node);
    node.write(LEDGER, 7, 100);
    feed(&mut c, &node.batches(), m.lsn + 1, m.lsn + 3);
    // Marks of no use to this copy.
    let far = Mark { lsn: m.lsn + 20, ..m.clone() };
    assert!(matches!(mark::build(&dir, &far, true).unwrap(), Built::Skipped(_)));
    let wrong = Mark { digest: [1; 32], ..m.clone() };
    assert!(matches!(mark::build(&dir, &wrong, true).unwrap(), Built::Differs(_)));
    assert!(!dir.join(mark::TMP).exists());
    // Built with three records after the mark; four more arrive before the swap.
    let Built::Same { path: Some(path), last, base } = mark::build(&dir, &m, true).unwrap() else { panic!("not the same") };
    assert_eq!((last, base), (m.lsn + 3, 0));
    feed(&mut c, &node.batches(), m.lsn + 4, m.lsn + 7);
    let total = node.last();
    let segs = copy::segments(&dir).unwrap();
    assert!(segs.len() >= 3, "{segs:?}");
    // The states a crash can leave. The new file is there, the old segments go one by one from the top.
    for gone in 0..segs.len() {
        let d = dir.join(format!("crash-{gone}"));
        copy_dir(&dir, &d);
        std::fs::copy(&path, d.join(mark::TMP)).unwrap();
        for p in copy::segments(&d).unwrap().iter().rev().take(gone) {
            std::fs::remove_file(p).unwrap();
        }
        let s = copy::verify(&d, STREAM, &node_key().public()).unwrap();
        let left = copy::records_in(copy::segments(&d).unwrap()).last().unwrap().lsn;
        assert_eq!((s.seed, s.cut.clone(), s.last, s.records), (None, None, left, left), "{gone} segment(s) gone");
        assert!(if gone == 0 { left == total } else { left < total });
        let (again, scan) = Copy::open(&d).unwrap();
        assert_eq!((again.last(), scan.cut), (left, None));
    }
    // The swap.
    c.replace_with(&path, m.lsn, last).unwrap();
    assert!(!c.broken() && !path.exists());
    assert_eq!((c.last(), c.records(), c.head()), (total, total - m.lsn, hashes(&node.batches())[total as usize]));
    let s = copy::verify(&dir, STREAM, &node_key().public()).unwrap();
    assert_eq!((s.seed.map(|x| x.0), s.last, s.records, s.cut.clone(), s.segments), (Some(m.lsn), total, 7, None, 1));
    assert!(copy::seed_in(&copy::segments(&dir).unwrap()).unwrap().unwrap().snapshot == view);
    assert_eq!(c.bytes(), std::fs::metadata(c.path()).unwrap().len());
    let old = aside(&dir, "trimmed-");
    assert_eq!(old.len(), 1);
    assert_eq!(copy::segments(&old[0]).unwrap().len(), segs.len());
    // The copy goes on in the same handle, and opens again where it was.
    node.write(LEDGER, 30, 100);
    feed(&mut c, &node.batches(), total + 1, node.last());
    drop(c);
    let (c, scan) = Copy::open(&dir).unwrap();
    assert_eq!((c.last(), scan.seed.map(|x| x.0), scan.cut.clone(), scan.records), (node.last(), Some(m.lsn), None, node.last() - m.lsn));
    assert!(scan.segments > 1);
    // The closed segments, the trimmed segment 0 among them, open from their sidecars, and come
    // to what reading them all does; no sidecar of a replaced segment is left.
    assert_eq!((scan.sidecars, scan.scanned), (scan.segments - 1, 1), "{scan:?}");
    let full = copy::scan(&dir, None).unwrap();
    assert_eq!((full.last, full.head, full.records, full.good_bytes, full.seed), (scan.last, scan.head, scan.records, scan.good_bytes, scan.seed));
    let ends = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".end")).count();
    assert_eq!(ends, scan.segments, "one per segment (the open one's written by this open)");
    let (at, back) = restored_view(copy::segments(&dir).unwrap());
    let (now_at, now) = node.snapshot();
    assert!((at, &back) == (now_at, &now));
    // A mark at or before the copy's seed has nothing to say about it.
    assert!(matches!(mark::build(&dir, &m, true).unwrap(), Built::Skipped(_)));
    // The trimmed file is for the copy it was built from only.
    let (m2, _) = mark_of(&node);
    let Built::Same { path: Some(path), last, .. } = mark::build(&dir, &m2, true).unwrap() else { panic!("not the same") };
    let other = dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    let mut o = open_copy(&other);
    feed(&mut o, &node.batches(), 1, 5);
    assert!(o.replace_with(&path, m2.lsn, last).is_err());
    assert!(!o.broken() && aside(&other, "trimmed-").is_empty());
    assert_eq!(copy::verify(&other, STREAM, &node_key().public()).unwrap().last, 5);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A keeper's scrub settings for these tests: none on its own; `rate` bytes a second when asked.
fn scrub_by_hand(cfg: &mut recv::Config, rate: u64) {
    cfg.scrub_rate = rate;
    cfg.scrub_delay = Duration::from_secs(3600);
    cfg.scrub_every = None;
}

/// A trim while a scrub reads the copy: the scrub stops, finds nothing, cuts nothing; the
/// trimmed copy is whole and the history too.
#[test]
fn a_trim_during_a_scrub_stops_it() {
    let dir = tmp("scrub-trim");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 40, 100);
    let k = Keeper::start(&dir, with_marks);
    Sender::new(k.addr, &node).follow(&node);
    k.stop();
    let k = Keeper::start(&dir, |c| {
        with_marks(c);
        scrub_by_hand(c, 2000); // seconds for the copy
    });
    let mut s = Sender::new(k.addr, &node);
    s.follow(&node);
    let server = k.server.clone();
    let scrub = std::thread::spawn(move || server.scrub(STREAM));
    std::thread::sleep(Duration::from_millis(200));
    assert!(!scrub.is_finished());
    s.mark(&node);
    s.settle(&k, |m| m.3 == 1);
    let t = Instant::now();
    scrub.join().unwrap();
    assert!(t.elapsed() < Duration::from_millis(500), "stopped at once");
    let sc = &k.server;
    assert_eq!((k.n(&sc.scrubs), k.n(&sc.scrub_damage), k.n(&sc.scrub_heals)), (0, 0, 0));
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.seed.map(|x| x.0), scan.last, scan.cut), (Some(node.last()), node.last(), None));
    assert_whole(&archive(&sdir), &node, LEDGER);
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Damage found while a fold holds the history: the repair waits for the fold (the copy's
/// files do not change under it), then cuts; the node sends the rest, the history is whole.
#[test]
fn a_repair_waits_for_a_fold() {
    let dir = tmp("scrub-fold");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 60, 100);
    let with_history = |c: &mut recv::Config| c.history = Some(HistoryConfig::local());
    let k = Keeper::start(&dir, with_history);
    Sender::new(k.addr, &node).follow(&node);
    k.stop();
    let segs = copy::segments(&sdir).unwrap();
    assert!(segs.len() > 3);
    let mut x = std::fs::read(&segs[1]).unwrap();
    let mid = x.len() / 2;
    x[mid] ^= 1;
    std::fs::write(&segs[1], &x).unwrap();
    let fold = history::lock(&sdir).unwrap(); // a fold under way
    let k = Keeper::start(&dir, |c| {
        with_history(c);
        scrub_by_hand(c, 1 << 40);
        c.scrub_delay = Duration::ZERO;
    });
    let mut s = Sender::new(k.addr, &node);
    let found = |k: &Keeper| (k.n(&k.server.scrub_damage), k.n(&k.server.scrub_heals));
    assert!(s.run_until(Duration::from_secs(10), |_| found(&k) == (1, 0)), "{:?}", found(&k));
    s.run_until(Duration::from_millis(500), |_| false);
    assert_eq!(found(&k), (1, 0), "waits for the fold");
    assert_eq!(copy::segments(&sdir).unwrap().len(), segs.len(), "the files are as they were");
    drop(fold);
    assert!(s.run_until(Duration::from_secs(10), |_| found(&k) == (1, 1)), "{:?}", found(&k));
    s.follow(&node);
    let scan = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((scan.last, scan.cut), (node.last(), None));
    node.write(LEDGER, 5, 100);
    s.follow(&node);
    assert!(until(Duration::from_secs(10), || history::fold_copy(&sdir, &archive(&sdir), true, None).is_ok()));
    assert_whole(&archive(&sdir), &node, LEDGER);
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}
