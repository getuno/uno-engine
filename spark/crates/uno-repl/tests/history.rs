// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The keeper's history (docs/M6.md) against the real pieces: a guardian that trims its journal
//! to a window writes through its journal sink; its batches and snapshots go into a copy — put
//! there directly, or sent to a keeper over sockets — and the history folded out of the copy must
//! be, entry for entry, what the guardian's journal held before it trimmed.

use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::Digest as _;
use uno_guardian_core::engine::{Draft, Step};
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use uno_guardian_core::{Clock, Guardian, JournalSink, MemSink, MemStore, OpRunner, RunError, Upstream, UpstreamReply};
use uno_repl::chain::{self, Hash, Lsn};
use uno_repl::copy::{self, Copy};
use uno_repl::history::{self, Archive, DirArchive, State};
use uno_repl::recv::{self, HistoryConfig, Server};
use uno_repl::replicator::{self, Replicator, Source, Status};
use uno_repl::sign::{NodeKey, hex, unhex};

const STREAM: &str = "node-h";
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
    let d = std::env::temp_dir().join(format!("uno-repl-history-{name}-{}", std::process::id()));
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
    fn over(store: MemStore<MemSink>, window: u64) -> Node {
        let cfg = uno_guardian_core::Config { history: window, history_total: 0, history_min: 1, ..Default::default() };
        Node { g: Guardian::new(store, Never, Never, Tick, Never, cfg), truth: BTreeMap::new() }
    }
    fn new(window: u64) -> Node {
        Node::over(MemStore::with_sink_empty(MemSink::new()), window)
    }
    /// `n` more commits to `space`.
    fn write(&mut self, space: &str, n: usize, tag: &str) {
        for _ in 0..n {
            let i = self.g.journal(space).unwrap().last().map_or(0, |e| e.pos + 1);
            let mut set = serde_json::Map::new();
            set.insert("n".into(), json!(i));
            set.insert("tag".into(), json!(tag));
            let draft = || Draft { id: format!("{tag}-{i}"), by: "u:1".into(), op: "put".into(), args: json!({"i": i, "tag": tag}), diff: vec![uno_space::Change::set("t", &format!("r{}", i % 4), set.clone())], blobs: vec![] };
            self.g.commit(space, |_| Ok(Step::Write(draft()))).unwrap();
            let e = self.g.journal(space).unwrap().pop().unwrap();
            assert_eq!(e.pos, i);
            let all = self.truth.entry(space.into()).or_default();
            all.truncate(i as usize); // a node restored from an older state writes over what it lost
            all.push(e.to_canonical().into_bytes());
        }
    }
    fn batches(&self) -> Vec<Vec<u8>> {
        self.g.store.sink().batches()
    }
    /// `(pos, hash)` of the newest entry of `space`.
    fn head(&self, space: &str) -> (u64, Hash) {
        let e = self.g.journal(space).unwrap().pop().unwrap();
        (e.pos, unhex::<32>(&e.hash).unwrap())
    }
    fn base(&self, space: &str) -> u64 {
        self.g.base(space).unwrap().pos
    }
    /// A checkpoint now: `(upto, the view snapshot)` — what a re-seed sends.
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
    let mut v = vec![chain::GENESIS];
    for (i, b) in batches.iter().enumerate() {
        let h = chain::batch_hash(v.last().unwrap(), i as Lsn + 1, &space_of(b), b);
        v.push(h);
    }
    v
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

/// Re-seeds the copy with `snapshot` as of `upto`, as the keeper does with a SEED.
fn reseed(copy: &mut Copy, batches: &[Vec<u8>], upto: Lsn, snapshot: &[u8]) {
    let hash = hashes(batches)[upto as usize];
    let digest: Hash = sha2::Sha256::digest(snapshot).into();
    let sig = node_key().sign_seed(STREAM, upto, &hash, snapshot.len() as u64, &digest);
    copy.reseed(upto, &hash, snapshot.len() as u64, &digest, &sig, &mut &snapshot[..]).unwrap();
}

fn open_copy(dir: &Path, segment_bytes: u64) -> Copy {
    let (mut c, _) = Copy::open(dir).unwrap();
    c.segment_bytes = segment_bytes;
    c
}

fn archive(dir: &Path) -> DirArchive {
    DirArchive::new(history::local_dir(dir))
}

fn entries(a: &dyn Archive, space: &str) -> Vec<Vec<u8>> {
    history::log(a, space, 0, usize::MAX).unwrap().entries
}

/// The history of `space` is the whole of what the node wrote, verified from genesis, and ends
/// where the node's journal does.
fn assert_whole(a: &dyn Archive, node: &Node, space: &str) {
    assert_eq!(entries(a, space).len(), node.truth[space].len(), "{space}");
    assert!(entries(a, space) == node.truth[space], "{space}: the entries differ");
    let v = history::verify(a, space, Some(node.head(space))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["node"].as_str(), v["base"].as_u64(), v["pos"].as_u64()), (Some(true), Some("matches"), Some(0), Some(node.head(space).0)), "{space}: {v}");
    assert_eq!(v["hash"], hex(&node.head(space).1).as_str());
}

/// The node trims; the copy has every batch; the history folded out of it is the whole journal.
#[test]
fn the_history_is_what_the_node_wrote_before_it_trimmed() {
    let dir = tmp("whole");
    let mut node = Node::new(8);
    for round in 0..20 {
        node.write(LEDGER, 3, "a");
        node.write(CACHE, 1 + round % 2, "c");
        if round == 4 {
            node.write("app:quiet", 3, "q");
        }
    }
    assert_eq!((node.truth[LEDGER].len(), node.base(LEDGER)), (60, 52), "the node holds a window");
    assert_eq!(node.g.journal(LEDGER).unwrap().len(), 8);
    // The node says where the rest is — and nothing of the kind for a space it holds whole.
    let v = node.g.verify(LEDGER).unwrap();
    assert_eq!((v["ok"].as_bool(), v["base"].as_u64(), v["older"].as_str()), (Some(true), Some(52), Some("copy")), "{v}");
    assert!(node.g.verify("app:quiet").unwrap().get("older").is_none());
    let batches = node.batches();
    let mut copy = open_copy(&dir, 4096);
    feed(&mut copy, &batches, 1, batches.len() as Lsn);
    assert!(copy.segment() >= 3, "several segments: {}", copy.segment());
    let a = archive(&dir);
    // The closed segments first, as the keeper does while the copy is written.
    let r = history::fold_copy(&dir, &a, false, None).unwrap();
    assert!(r.entries > 0 && (r.gaps, r.forks, r.unreadable, r.late) == (0, 0, 0, 0), "{r:?}");
    assert!(entries(&a, LEDGER).len() < 60, "the open segment is not folded yet");
    // A reader sees the rest through the copy; nothing is written for it.
    let before = a.list("").unwrap();
    let view = history::view(&a, Some(&dir), None).unwrap();
    for s in [LEDGER, CACHE, "app:quiet"] {
        assert_whole(&view, &node, s);
    }
    let only = history::view(&a, Some(&dir), Some(CACHE)).unwrap();
    assert_whole(&only, &node, CACHE);
    assert_eq!(a.list("").unwrap(), before);
    // Everything, as before a re-seed.
    let r2 = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!(r.entries + r2.entries, (60 + 30 + 3) as u64);
    for s in [LEDGER, CACHE, "app:quiet"] {
        assert_whole(&a, &node, s);
    }
    let st = State::read(&dir);
    assert_eq!((st.folded, st.hash), (batches.len() as Lsn, *hashes(&batches).last().unwrap()));
    // Again: nothing to do, nothing read twice.
    let r3 = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!((r3.records, r3.entries, r3.objects), (0, 0, 0));
    // The state is lost, or is another copy's: the copy is read again and nothing changes.
    let objects = a.list("").unwrap();
    for other in [None, Some(State { seed: 0, folded: 7, hash: [9; 32] }), Some(State { seed: 3, folded: 5, hash: hashes(&batches)[5] })] {
        match other {
            None => std::fs::remove_file(State::path(&dir)).unwrap(),
            Some(s) => s.write(&dir).unwrap(),
        }
        let r4 = history::fold_copy(&dir, &a, true, None).unwrap();
        assert_eq!((r4.records, r4.entries, r4.known, r4.objects), (batches.len() as u64, 0, 93, 0), "{r4:?}");
        assert_eq!(a.list("").unwrap(), objects);
        assert_eq!(State::read(&dir), st);
    }
    // The copy itself was only read.
    let s = copy::verify(&dir, STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (batches.len() as u64, None));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A re-seed: the snapshot's windows continue what the keeper holds (joined), or start past it
/// (the node trimmed entries the keeper never got: a gap with its exact positions).
#[test]
fn a_reseed_joins_the_history_or_marks_the_gap() {
    let dir = tmp("reseed");
    let mut node = Node::new(8);
    node.write(LEDGER, 30, "a");
    node.write(CACHE, 6, "c");
    let k1 = node.batches().len() as Lsn;
    let mut copy = open_copy(&dir, 1 << 20);
    feed(&mut copy, &node.batches(), 1, k1);
    // The keeper is away; the node goes on: a little in one space, more than a window in another.
    node.write(LEDGER, 5, "a");
    node.write(CACHE, 30, "c");
    node.write("app:new", 4, "n");
    let (upto, snap) = node.snapshot();
    node.write(LEDGER, 2, "a");
    let batches = node.batches();
    assert_eq!(upto, batches.len() as Lsn - 2);
    assert_eq!((node.base(LEDGER), node.base(CACHE)), (29, 28));
    // What the keeper does with the SEED: the old copy into the history, then the new copy.
    let a = archive(&dir);
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!(r.entries, 36);
    reseed(&mut copy, &batches, upto, &snap);
    feed(&mut copy, &batches, upto + 1, batches.len() as Lsn);
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!((r.gaps, r.forks, r.late, r.unreadable), (1, 0, 0, 0), "{:?}", r.notes);
    assert!(r.notes.iter().any(|n| n.contains("kv:cache: GAP: positions 6..27")), "{:?}", r.notes);
    assert_eq!(State::read(&dir).seed, upto);
    // The space with a little news: one chain from genesis across the re-seed.
    assert_whole(&a, &node, LEDGER);
    assert_whole(&a, &node, "app:new");
    // The space the node trimmed past the keeper: what exists is there, the hole is named.
    let v = history::verify(&a, CACHE, Some(node.head(CACHE))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str(), v["node"].as_str(), v["pos"].as_u64()), (Some(false), Some("history_gap"), Some("matches"), Some(35)), "{v}");
    assert_eq!(v["gaps"], json!([[6, 27]]));
    let l = history::log(&a, CACHE, 0, usize::MAX).unwrap();
    assert_eq!(l.gaps, vec![(6, 27)]);
    let want: Vec<Vec<u8>> = node.truth[CACHE][..6].iter().chain(&node.truth[CACHE][28..]).cloned().collect();
    assert!(l.entries == want);
    // The copy set aside by the re-seed folded in again (an operator's `history fold --from`):
    // nothing new, nothing breaks.
    let stale: Vec<PathBuf> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with("stale-")).collect();
    assert_eq!(stale.len(), 1);
    let r = history::fold_other(&dir, &stale[0], &a, None).unwrap();
    assert_eq!((r.records, r.entries, r.known, r.forks, r.gaps), (k1, 0, 36, 0, 0), "{r:?}");
    assert_whole(&a, &node, LEDGER);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A keeper that gets its history only after a re-seed already replaced a copy: the history
/// starts at the snapshot's windows and says so; the copy the re-seed set aside brings the rest.
#[test]
fn a_stale_copy_fills_in_what_an_earlier_reseed_set_aside() {
    let dir = tmp("stale");
    let mut node = Node::new(8);
    node.write(LEDGER, 40, "a");
    let k1 = node.batches().len() as Lsn;
    let mut copy = open_copy(&dir, 1 << 20);
    feed(&mut copy, &node.batches(), 1, k1 - 5);
    node.write(LEDGER, 3, "a");
    let (upto, snap) = node.snapshot();
    let batches = node.batches();
    reseed(&mut copy, &batches, upto, &snap); // no history yet: the old copy only goes to stale-*/
    let a = archive(&dir);
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!((r.late, r.entries), (1, 8));
    let v = history::verify(&a, LEDGER, None).unwrap();
    assert_eq!((v["error"].as_str(), v["base"].as_u64()), (Some("not_from_genesis"), Some(35)), "{v}");
    let stale = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).find(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with("stale-")).unwrap();
    let r = history::fold_other(&dir, &stale, &a, None).unwrap();
    assert_eq!((r.entries, r.forks, r.gaps), (35, 0, 0), "{:?}", r.notes);
    assert_whole(&a, &node, LEDGER);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The node comes back with another history of the same positions (restored from something
/// older, it went on differently): nothing held is replaced; the new entries are a line of their
/// own; `verify` says so.
#[test]
fn a_reseed_with_another_history_is_a_fork_and_the_old_line_stays() {
    let dir = tmp("fork");
    let mut node = Node::new(8);
    node.write(LEDGER, 20, "a");
    node.write(CACHE, 5, "c");
    let old_batches = node.batches();
    let old_truth = node.truth.clone();
    let mut copy = open_copy(&dir, 1 << 20);
    feed(&mut copy, &old_batches, 1, old_batches.len() as Lsn);
    // The node as of batch 15 (ledger position 14), restarted there, writes other entries.
    let (store, replayed) = MemStore::with_sink(MemSink::from_batches(old_batches[..15].to_vec())).unwrap();
    assert_eq!(replayed, 15);
    let mut back = Node::over(store, 8);
    back.truth.insert(LEDGER.into(), old_truth[LEDGER][..15].to_vec());
    back.write(LEDGER, 12, "b");
    back.write(CACHE, 5, "c"); // the same cache entries again: the same content, the same hashes
    back.write(CACHE, 2, "c");
    let (upto, snap) = back.snapshot();
    assert!(upto > old_batches.len() as Lsn);
    let a = archive(&dir);
    history::fold_copy(&dir, &a, true, None).unwrap();
    reseed(&mut copy, &back.batches(), upto, &snap);
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!((r.forks, r.gaps), (1, 0), "{:?}", r.notes);
    assert!(r.notes.iter().any(|n| n.contains("app:ledger: FORK at position 19")), "{:?}", r.notes);
    let v = history::verify(&a, LEDGER, Some(back.head(LEDGER))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str(), v["node"].as_str(), v["pos"].as_u64()), (Some(false), Some("history_fork"), Some("matches"), Some(26)), "{v}");
    assert_eq!(v["forks"], json!([{"line": 1, "pos": 19}]));
    // Both stories are on the disk: the old line whole, the new one from where they part in
    // the snapshot's window.
    let names = a.list("app:ledger/").unwrap();
    let line0: Vec<&String> = names.iter().filter(|n| n.contains("/0000.")).collect();
    assert_eq!(line0.len(), 1);
    let held = history::Object::decode(&a.get(line0[0]).unwrap().unwrap()).unwrap();
    assert!(held.entries.iter().map(|e| e.1.clone()).collect::<Vec<_>>() == old_truth[LEDGER]);
    let log = entries(&a, LEDGER);
    assert!(log[..19] == old_truth[LEDGER][..19] && log[19..] == back.truth[LEDGER][19..]);
    // The space whose entries are the same is no fork.
    assert_whole(&a, &back, CACHE);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An archive whose `put` fails after a number of calls (a crash, a full or broken disk).
struct Flaky {
    inner: DirArchive,
    puts_left: AtomicI64,
}

impl Archive for Flaky {
    fn put(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        if self.puts_left.fetch_sub(1, Ordering::SeqCst) <= 0 {
            return Err(io::Error::other("the archive is away"));
        }
        self.inner.put(name, bytes)
    }
    fn get(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.inner.get(name)
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        self.inner.list(prefix)
    }
    fn delete(&self, name: &str) -> io::Result<()> {
        self.inner.delete(name)
    }
}

/// A fold cut short anywhere — after any number of objects, before its state is written — and
/// run again gives the same history; a torn record at the end of the copy ends the fold there.
#[test]
fn a_fold_cut_short_anywhere_and_run_again_gives_the_same_history() {
    let mut node = Node::new(8);
    for _ in 0..25 {
        node.write(LEDGER, 2, "a");
        node.write(CACHE, 1, "c");
        node.write("app:third", 1, "t");
    }
    let batches = node.batches();
    let whole = tmp("cut-whole");
    let mut copy = open_copy(&whole, 2048);
    feed(&mut copy, &batches, 1, batches.len() as Lsn);
    drop(copy);
    let reference = archive(&whole);
    history::fold_copy(&whole, &reference, true, None).unwrap();
    for fail_after in 0..3 {
        let dir = tmp(&format!("cut-{fail_after}"));
        let mut copy = open_copy(&dir, 2048);
        // The copy arrives in three parts; each fold is cut short once.
        let third = batches.len() as Lsn / 3;
        for (from, to) in [(1, third), (third + 1, 2 * third), (2 * third + 1, batches.len() as Lsn)] {
            feed(&mut copy, &batches, from, to);
            let flaky = Flaky { inner: archive(&dir), puts_left: AtomicI64::new(fail_after) };
            let e = history::fold_copy(&dir, &flaky, true, None).unwrap_err();
            assert_eq!(e.to_string(), "the archive is away");
            // … and once more after everything is written but the state (the old one is put back).
            let old_state = std::fs::read(State::path(&dir)).ok();
            let r = history::fold_copy(&dir, &archive(&dir), true, None).unwrap();
            assert!(r.entries > 0);
            match old_state {
                Some(b) => std::fs::write(State::path(&dir), b).unwrap(),
                None => std::fs::remove_file(State::path(&dir)).unwrap(),
            }
            let r = history::fold_copy(&dir, &archive(&dir), true, None).unwrap();
            assert_eq!((r.entries, r.objects, r.forks, r.gaps), (0, 0, 0, 0), "{r:?}");
        }
        let a = archive(&dir);
        for s in [LEDGER, CACHE, "app:third"] {
            assert_whole(&a, &node, s);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
    // A record half written at the end of the open segment (the keeper died in a write).
    let dir = tmp("cut-torn");
    let mut copy = open_copy(&dir, 1 << 20);
    feed(&mut copy, &batches, 1, batches.len() as Lsn);
    drop(copy);
    let seg = copy::segments(&dir).unwrap().pop().unwrap();
    let len = std::fs::metadata(&seg).unwrap().len();
    std::fs::OpenOptions::new().write(true).open(&seg).unwrap().set_len(len - 9).unwrap();
    let a = archive(&dir);
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!(r.records, batches.len() as u64 - 1);
    assert_eq!(State::read(&dir).folded, batches.len() as Lsn - 1);
    let v = history::verify(&a, "app:third", None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["pos"].as_u64()), (Some(true), Some(23)), "{v}");
    for d in [whole, dir] {
        std::fs::remove_dir_all(&d).unwrap();
    }
}

/// Records that are not the guardian's batches, and a seed that is not a view snapshot (another
/// writer, a future format): counted, left out, never an error that stops the copy's fold.
#[test]
fn records_that_are_not_batches_are_counted_and_do_not_stop_the_fold() {
    let dir = tmp("foreign");
    let mut node = Node::new(8);
    node.write(LEDGER, 6, "a");
    let mut batches = node.batches();
    batches.insert(2, b"batch 3\n".to_vec());
    let mut cut = batches[4].clone();
    cut.truncate(cut.len() / 2);
    batches.insert(4, cut);
    // `feed` names the space by decoding; these do not decode.
    let mut copy = open_copy(&dir, 1 << 20);
    let mut head = chain::GENESIS;
    for (i, b) in batches.iter().enumerate() {
        let lsn = i as Lsn + 1;
        let space = uno_guardian_core::batch::decode(b).map(|d| d.space).unwrap_or_else(|_| "sp".into());
        let hash = chain::batch_hash(&head, lsn, &space, b);
        copy.append(lsn, &head, &hash, &space, b, &node_key().sign_append(STREAM, &hash)).unwrap();
        head = hash;
    }
    copy.sync().unwrap();
    let a = archive(&dir);
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!((r.records, r.entries, r.unreadable), (8, 6, 2), "{:?}", r.notes);
    assert_whole(&a, &node, LEDGER);
    // A seed whose snapshot is something else.
    let junk: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let digest: Hash = sha2::Sha256::digest(&junk).into();
    copy.reseed(20, &[5; 32], junk.len() as u64, &digest, &[0; 64], &mut &junk[..]).unwrap();
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    assert_eq!((r.unreadable, r.entries), (1, 0), "{:?}", r.notes);
    assert!(r.notes.iter().any(|n| n.contains("the seed at lsn 20 is not read")), "{:?}", r.notes);
    assert_eq!(State::read(&dir).seed, 20);
    assert_whole(&a, &node, LEDGER);
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---- the keeper over sockets ----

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
    fn at(&self, lsn: Lsn) -> bool {
        until(Duration::from_secs(30), || self.server.state(STREAM).map(|(l, _)| l) == Some(lsn))
    }
}

type Journal = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn journal(node: &Node) -> Journal {
    Arc::new(Mutex::new(node.batches().into_iter().map(|b| (space_of(&b), b)).collect()))
}

/// The node's sender: its journal no longer has the batches up to `base` (they are in
/// `snapshot`, as a checkpoint leaves them), so a keeper behind `base` is re-seeded.
fn sender(addr: SocketAddr, node: &Node, base: Lsn, snapshot: Option<Vec<u8>>) -> Replicator {
    let j = journal(node);
    let hs = hashes(&node.batches());
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = std::env::var("E2E_LOUD").is_err();
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    let hs2 = hs.clone();
    cfg.anchor = Some(Box::new(move |k| (k >= base).then(|| (k, hs2[k as usize]))));
    let h = hs[base as usize];
    cfg.seed = Some(Box::new(move || snapshot.clone().map(|s| (base, h, s))));
    let source: Source = Box::new(move |lsn| if lsn > base { j.lock().unwrap().get(lsn as usize - 1).cloned() } else { None });
    Replicator::start(cfg, hs.len() as Lsn - 1, *hs.last().unwrap(), source)
}

fn wait_failed(r: &Replicator) -> String {
    let mut why = String::new();
    assert!(
        until(Duration::from_secs(5), || matches!(r.status(), Status::Failed(_))),
        "the sender did not fail: {:?}",
        r.status()
    );
    if let Status::Failed(e) = r.status() {
        why = e;
    }
    why
}

/// The keeper with `--history`: the copy is folded as its segments close, behind the ACKs; a
/// SEED replaces the copy only after the old one is folded; the history continues across it.
#[test]
fn the_keeper_folds_as_segments_close_and_keeps_the_history_across_a_reseed() {
    let dir = tmp("keeper");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 40, "a");
    node.write(CACHE, 6, "c");
    let k1 = node.batches().len() as Lsn;
    let tune = |cfg: &mut recv::Config| {
        cfg.history = Some(HistoryConfig::local());
        cfg.segment_bytes = 4096;
        cfg.max_bytes = Some(64 << 20);
    };
    let k = Keeper::start(&dir, tune);
    let r = sender(k.addr, &node, 0, None);
    assert!(k.at(k1), "{:?}", k.server.state(STREAM));
    // Folded in the background: every closed segment, sooner or later.
    let a = archive(&sdir);
    let closed_upto = || copy::records_in(copy::segments(&sdir).unwrap().into_iter().rev().skip(1).rev().collect()).last().map(|r| r.lsn).unwrap_or(0);
    assert!(closed_upto() > 0);
    assert!(until(Duration::from_secs(30), || State::read(&sdir).folded == closed_upto()), "{:?} / {}", State::read(&sdir), closed_upto());
    // The fold writes its state before the server counts the entries: wait for the count too.
    assert!(until(Duration::from_secs(30), || k.server.history_entries.load(Ordering::Relaxed) > 0));
    assert_eq!(history::verify(&a, LEDGER, None).unwrap()["ok"], true);
    // A reader next to the running keeper sees all of it.
    let view = history::view(&a, Some(&sdir), None).unwrap();
    assert_whole(&view, &node, LEDGER);
    assert_whole(&view, &node, CACHE);
    drop(view);
    // What the archive takes is counted in the keeper's disk limit.
    let on_disk = |d: &Path| -> u64 { walk(d) };
    assert!(k.server.held.load(Ordering::Relaxed) >= on_disk(&sdir).saturating_sub(4096), "{} held, {} on disk", k.server.held.load(Ordering::Relaxed), on_disk(&sdir));
    r.stop();
    k.stop();
    // The node goes on alone past a checkpoint: the keeper must be re-seeded.
    node.write(LEDGER, 5, "a");
    node.write(CACHE, 30, "c");
    let (upto, snap) = node.snapshot();
    node.write(LEDGER, 3, "a");
    let total = node.batches().len() as Lsn;
    let k = Keeper::start(&dir, tune);
    let r = sender(k.addr, &node, upto, Some(snap));
    assert!(k.at(total), "{:?}", k.server.state(STREAM));
    assert_eq!((r.seeds(), k.server.seeded.load(Ordering::Relaxed)), (1, 1));
    // The seed is folded in the background; then the history is whole again where it can be.
    assert!(until(Duration::from_secs(30), || State::read(&sdir).seed == upto), "{:?}", State::read(&sdir));
    let view = history::view(&a, Some(&sdir), None).unwrap();
    assert_whole(&view, &node, LEDGER);
    let v = history::verify(&view, CACHE, Some(node.head(CACHE))).unwrap();
    assert_eq!((v["error"].as_str(), v["node"].as_str()), (Some("history_gap"), Some("matches")), "{v}");
    assert_eq!(v["gaps"], json!([[6, 27]]));
    assert_eq!((k.server.history_gaps.load(Ordering::Relaxed), k.server.history_forks.load(Ordering::Relaxed)), (1, 0));
    // The copy is the seeded one, verifiable as before; the replaced one is in stale-*/.
    let s = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((s.seed.map(|x| x.0), s.last, s.cut), (Some(upto), total, None));
    assert!(std::fs::read_dir(&sdir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("stale-")));
    r.stop();
    k.stop();
    // The operator's commands, with the keeper stopped.
    let bin = env!("CARGO_BIN_EXE_uno-repl-recv");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(bin).args(args).args(["--dir", dir.to_str().unwrap(), "--stream", STREAM]).output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let (code, out, err) = run(&["history", "fold", "--open"]);
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, _) = run(&["history", "status"]);
    assert!(code == Some(0) && out.contains(&format!("app:ledger\tpositions 0..{}", node.head(LEDGER).0)), "{out}");
    let (code, out, _) = run(&["history", "log", "--space", LEDGER, "--from", "3", "--limit", "2"]);
    let l: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, l["entries"].as_array().unwrap().len(), l["entries"][0]["pos"].as_u64(), l["base"].as_u64(), l["source"].as_str()), (Some(0), 2, Some(3), Some(0), Some("copy")), "{out}");
    assert_eq!(serde_json::to_vec(&l["entries"][1]).unwrap().len(), node.truth[LEDGER][4].len());
    let (pos, hash) = node.head(LEDGER);
    let (code, out, _) = run(&["history", "verify", "--space", LEDGER, "--pos", &pos.to_string(), "--hash", &hex(&hash)]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, v["ok"].as_bool(), v["node"].as_str()), (Some(0), Some(true), Some("matches")), "{out}");
    let (code, out, _) = run(&["history", "verify", "--space", LEDGER, "--pos", &pos.to_string(), "--hash", &"ab".repeat(32)]);
    assert!(code == Some(1) && out.contains("node_differs"), "{out}");
    // Every space: one of them has a gap, so the answer is not ok.
    let (code, out, _) = run(&["history", "verify"]);
    assert!(code == Some(1) && out.lines().count() == 2 && out.contains("history_gap"), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn walk(d: &Path) -> u64 {
    std::fs::read_dir(d).map(|rd| rd.flatten().map(|e| if e.path().is_dir() { walk(&e.path()) } else { e.metadata().map(|m| m.len()).unwrap_or(0) }).sum()).unwrap_or(0)
}

/// The history cannot take the old copy (its archive is away): the SEED is refused with `NACK
/// Store`, the copy stays as it is — never thrown away with entries only it holds. Once the
/// archive is back, the same seed goes through and the history is whole.
#[test]
fn a_seed_is_refused_while_the_history_cannot_take_the_copy_it_replaces() {
    let dir = tmp("refuse");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 20, "a");
    let k1 = node.batches().len() as Lsn;
    let away = Arc::new(AtomicBool::new(false));
    let away2 = away.clone();
    let tune = move |cfg: &mut recv::Config| {
        let away = away2.clone();
        cfg.history = Some(HistoryConfig {
            archive: Arc::new(move |dir, _| Arc::new(Flaky { inner: archive(dir), puts_left: AtomicI64::new(if away.load(Ordering::Relaxed) { 0 } else { i64::MAX }) })),
            counted: false,
        });
    };
    let k = Keeper::start(&dir, tune.clone());
    let r = sender(k.addr, &node, 0, None);
    assert!(k.at(k1));
    r.stop();
    node.write(LEDGER, 6, "a");
    let (upto, snap) = node.snapshot();
    away.store(true, Ordering::Relaxed);
    let r = sender(k.addr, &node, upto, Some(snap.clone()));
    let why = wait_failed(&r);
    assert!(why.contains("refused the seed") && why.contains("Store"), "{why}");
    r.stop();
    assert_eq!(k.server.state(STREAM).unwrap().0, k1, "the copy stays where it was");
    assert_eq!(k.server.seeded.load(Ordering::Relaxed), 0);
    let s = copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
    assert_eq!((s.seed, s.records, s.cut), (None, k1, None));
    assert!(!std::fs::read_dir(&sdir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("stale-")));
    // The archive is back.
    away.store(false, Ordering::Relaxed);
    let r = sender(k.addr, &node, upto, Some(snap));
    assert!(k.at(upto), "{:?}", k.server.state(STREAM));
    assert!(until(Duration::from_secs(30), || State::read(&sdir).seed == upto));
    assert_whole(&archive(&sdir), &node, LEDGER);
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without `--history` the keeper is the keeper it was: nothing is folded, no file appears.
#[test]
fn without_history_the_keeper_leaves_no_trace() {
    let dir = tmp("off");
    let sdir = dir.join(STREAM);
    let mut node = Node::new(8);
    node.write(LEDGER, 30, "a");
    let k = Keeper::start(&dir, |cfg| cfg.segment_bytes = 4096);
    let r = sender(k.addr, &node, 0, None);
    assert!(k.at(node.batches().len() as Lsn));
    r.stop();
    k.stop();
    let mut names: Vec<String> = std::fs::read_dir(&sdir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert!(names.iter().all(|n| n == "node.pub" || (n.starts_with("copy.") && (n.ends_with(".log") || n.ends_with(".end")))), "{names:?}");
    assert!(names.len() > 3, "{names:?}");
    // And its history can still be made later, from the copy as it is.
    let a = archive(&sdir);
    history::fold_copy(&sdir, &a, true, None).unwrap();
    assert_whole(&a, &node, LEDGER);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What the history costs next to the copy (prints; `cargo test … -- --ignored --nocapture cost`).
#[test]
#[ignore = "a measurement, not a check"]
fn cost_of_the_history_on_this_host() {
    let dir = tmp("cost");
    let mut node = Node::new(256);
    let spaces = ["app:ledger", "kv:cache", "app:orders", "app:audit"];
    let per_space = 5_000;
    let t = Instant::now();
    for _ in 0..per_space / 50 {
        for s in spaces {
            node.write(s, 50, "a");
        }
    }
    let wrote = t.elapsed();
    let batches = node.batches();
    let mut copy = open_copy(&dir, copy::SEGMENT_BYTES);
    feed(&mut copy, &batches, 1, batches.len() as Lsn);
    drop(copy);
    let copy_bytes = walk(&dir);
    let a = archive(&dir);
    let t = Instant::now();
    let r = history::fold_copy(&dir, &a, true, None).unwrap();
    let folded = t.elapsed();
    let archive_bytes = walk(&history::local_dir(&dir));
    let t = Instant::now();
    for s in spaces {
        assert_eq!(history::verify(&a, s, Some(node.head(s))).unwrap()["ok"], true);
    }
    let verified = t.elapsed();
    let t = Instant::now();
    let page = history::log(&a, spaces[0], 1_000, 100).unwrap();
    let paged = t.elapsed();
    assert_eq!(page.entries.len(), 100);
    let (_, snap) = node.snapshot();
    println!(
        "{} entries in {} spaces (the node wrote them in {wrote:?}; its view snapshot with a window of 256: {} KiB)\ncopy {} KiB, history {} KiB in {} objects ({:.0} % of the copy; {} bytes an entry)\nfold {folded:?} ({:.0} entries/s), verify from genesis {verified:?} ({:.0} entries/s), a page of 100 from the middle {paged:?}",
        r.entries,
        spaces.len(),
        snap.len() >> 10,
        copy_bytes >> 10,
        archive_bytes >> 10,
        r.objects,
        archive_bytes as f64 * 100.0 / copy_bytes as f64,
        archive_bytes / r.entries,
        r.entries as f64 / folded.as_secs_f64(),
        r.entries as f64 / verified.as_secs_f64(),
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
