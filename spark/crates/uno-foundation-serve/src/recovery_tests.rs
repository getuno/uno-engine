// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Losing the node, and the keeper being away, end to end over host N's own stack (M1_SPEC §14,
//! §13.6): a keeper (`uno-repl` `Server`) on localhost, the demo story through the guardian, then
//! - the node's state and journal deleted, a new node restored from the keeper's copy
//!   (`FND_RESTORE`): same heads, same journals, verify ok, the copy continues on the same stream;
//!   damaged or foreign copies refused before anything is written;
//! - the keeper cut off while the node writes in `degrade` (small window: the hole is refilled
//!   from the journal), then back: the copy catches up from `uno-store-log` (`log:` and the
//!   Storage PD under `pdsim:`), every batch once, export == the journal's batches.

use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uno_guardian::biscuit_auth::KeyPair;
use uno_guardian::{Store, ticket};
use uno_repl::chain::{GENESIS, Hash, batch_hash};
use uno_repl::copy;
use uno_repl::recv::{self, Server};
use uno_repl::replicator::{self, Status};
use uno_repl::sign::NodeKey;

use crate::filestore::{FileStore, open_full};
use crate::heads::{G, call, drive, guardian, head};
/// These tests run on the real clock: tickets far in the future (`heads::EXPIRES` is for a fixed clock
/// and ran out on 31.10).
const EXPIRES: &str = "2030-01-01T00:00:00Z";
use crate::logsink::Policy;
use crate::restore::Spec;

const PSK: [u8; 32] = [7; 32];
const STREAM: &str = "fnd-n";

fn node_key() -> NodeKey {
    NodeKey::from_seed(&[1; 32])
}
fn keeper_key() -> NodeKey {
    NodeKey::from_seed(&[2; 32])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fnd-recovery-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Keeper {
    server: Arc<Server>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Keeper {
    fn start(dir: &Path) -> Keeper {
        let mut cfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.to_path_buf());
        cfg.quiet = std::env::var_os("FND_TEST_LOUD").is_none();
        cfg.read_timeout = Duration::from_millis(500);
        let server = Server::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, st2) = (server.clone(), stop.clone());
        let thread = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
        Keeper { server, addr, stop, thread: Some(thread) }
    }
    fn state(&self) -> (u64, Hash) {
        self.server.state(STREAM).unwrap_or((0, GENESIS))
    }
    fn appended(&self) -> u64 {
        self.server.appended.load(Ordering::Relaxed)
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A TCP gate in front of the keeper: `down` cuts every live connection and turns new ones
/// away (the keeper is unreachable), `up` lets them through again.
struct Gate {
    addr: SocketAddr,
    down: Arc<AtomicBool>,
    live: Arc<Mutex<Vec<TcpStream>>>,
}

impl Gate {
    fn start(target: SocketAddr) -> Gate {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let live: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let (d2, l2) = (down.clone(), live.clone());
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(a) = s else { continue };
                if d2.load(Ordering::Relaxed) {
                    let _ = a.shutdown(Shutdown::Both);
                    continue;
                }
                let Ok(b) = TcpStream::connect(target) else { continue };
                l2.lock().unwrap().extend([a.try_clone().unwrap(), b.try_clone().unwrap()]);
                for (mut from, mut to) in [(a.try_clone().unwrap(), b.try_clone().unwrap()), (b, a)] {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(Shutdown::Both);
                        let _ = from.shutdown(Shutdown::Both);
                    });
                }
            }
        });
        Gate { addr, down, live }
    }
    fn down(&self) {
        self.down.store(true, Ordering::Relaxed);
        for c in self.live.lock().unwrap().drain(..) {
            let _ = c.shutdown(Shutdown::Both);
        }
    }
    fn up(&self) {
        self.down.store(false, Ordering::Relaxed);
    }
}

fn repl_cfg(addr: SocketAddr, window: Option<usize>) -> replicator::Config {
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = std::env::var_os("FND_TEST_LOUD").is_none();
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(100);
    if let Some(n) = window {
        // degrade: the window spills into the journal instead of holding writes back.
        cfg.window = uno_repl::Window { max_entries: n, max_bytes: 1 << 20, overflow: uno_repl::Overflow::Detach };
    }
    cfg
}

fn store_spec(kind: &str, state: &Path) -> String {
    match kind {
        "file" => String::new(),
        k => format!("{k}:{}", state.join("journal.img").display()),
    }
}

/// A checkpoint every 40 batches (and 1 MiB): several of them in every test.
const POLICY: Policy = Policy { bytes: 1 << 20, batches: 40 };
const SIZE_MIB: u64 = 64;

fn open(kind: &str, state: &Path, repl: Option<replicator::Config>, restore: Option<&Spec>) -> Result<(FileStore, usize), String> {
    open_full(state, &store_spec(kind, state), SIZE_MIB, POLICY, repl, restore)
}

fn admin(key: &KeyPair, space: &str, app: &str) -> String {
    ticket::issue(key, "admin", app, &[space], &["read", "op", "admin"], EXPIRES).unwrap()
}

/// `n` transfers back and forth on bank:main (one batch each).
fn transfers(g: &G, key: &KeyPair, tag: &str, n: usize) {
    let alice = ticket::issue(key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let bob = ticket::issue(key, "bob", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    for i in 0..n {
        let (t, from, to) = if i % 2 == 0 { (&alice, "alice", "bob") } else { (&bob, "bob", "alice") };
        let body = json!({"op": "transfer", "args": {"from": from, "to": to, "amount": 1}, "id": format!("{tag}-{i}")});
        let r = call(g, "POST", "/v1/spaces/bank:main/op", t, Some(body));
        assert_eq!(r.status, 200, "{tag} {i}: {}", String::from_utf8_lossy(&r.body));
    }
}

/// What a client can see of both demo spaces: heads, whole journals, verify.
fn snapshot(g: &G, key: &KeyPair) -> Vec<Value> {
    let mut out = Vec::new();
    for (space, app) in [("bank:main", "bank"), ("tracker:acme", "tracker")] {
        let t = admin(key, space, app);
        out.push(json!(head(g, space, &t)));
        out.push(call(g, "GET", &format!("/v1/spaces/{space}/log?limit=10000"), &t, None).json_body());
        let v = call(g, "GET", &format!("/v1/spaces/{space}/verify"), &t, None).json_body();
        assert_eq!(v["ok"], true, "{space}: {v}");
        out.push(v);
    }
    out
}

fn wait_status(g: &G, want: Status, timeout: Duration) {
    let r = g.store.sink().copy().unwrap();
    let t = Instant::now();
    while r.status() != want {
        assert!(t.elapsed() < timeout, "copy status {:?}, want {want:?}", r.status());
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn restore_after_losing_the_node(kind: &str) {
    let root = tmp(&format!("restore-{kind}"));
    let (kdir, state) = (root.join("keeper"), root.join("state"));
    let k = Keeper::start(&kdir);
    let key = KeyPair::new();

    // 1. The node works with its keeper (strict: every batch acknowledged before we go on).
    let (before, head_before) = {
        let (store, _) = open(kind, &state, Some(repl_cfg(k.addr, None)), None).unwrap();
        let g = guardian(store, &key);
        drive(&g, &key);
        transfers(&g, &key, "before", 120);
        let last = g.store.watermark();
        g.store.sink().copy().unwrap().wait(last, Duration::from_secs(10)).unwrap();
        assert_eq!(k.state(), g.store.sink().chain_head(), "the keeper has every batch");
        (snapshot(&g, &key), g.store.sink().chain_head())
    };
    let n = head_before.0;
    println!("{kind}: node wrote {n} batches");

    // 2. The node is lost: state directory and journal gone.
    std::fs::remove_dir_all(&state).unwrap();
    let exported = root.join("fnd-n.copy");
    let mut f = std::fs::File::create(&exported).unwrap();
    assert_eq!(copy::export_records(&kdir.join(STREAM), &mut f).unwrap(), n);
    f.sync_all().unwrap();
    drop(f);
    let spec = Spec { from: exported.clone(), stream: STREAM.into(), node_pub: node_key().public(), fetch: None };

    // 3. Copies that must be refused — and leave the state empty.
    let refused = |from: &Path, stream: &str, node_pub: [u8; 32], what: &str| {
        let s = Spec { from: from.to_path_buf(), stream: stream.into(), node_pub, fetch: None };
        let e = open(kind, &state, None, Some(&s)).err().unwrap_or_else(|| panic!("{what}: restored"));
        println!("{kind}: {what}: {e}");
        assert!(e.contains("does not verify") && e.contains("refusing"), "{what}: {e}");
        for p in ["store.log", "repl.head", "journal.img", "restore.partial", "restore.done"] {
            assert!(!state.join(p).exists(), "{what}: {p} written");
        }
    };
    let bytes = std::fs::read(&exported).unwrap();
    let flipped = root.join("flipped.copy");
    let mut b = bytes.clone();
    b[bytes.len() / 2] ^= 0x20;
    std::fs::write(&flipped, &b).unwrap();
    refused(&flipped, STREAM, node_key().public(), "a flipped byte");
    // Re-chained and re-signed by another key, CRCs right: only the signatures tell.
    let forged = root.join("forged.copy");
    let other = NodeKey::from_seed(&[9; 32]);
    let mut out = Vec::new();
    let mut prev = GENESIS;
    for r in copy::records(&kdir.join(STREAM)).unwrap() {
        let mut batch = r.batch.clone();
        if r.lsn == n / 2 {
            *batch.last_mut().unwrap() ^= 1;
        }
        let h = batch_hash(&prev, r.lsn, &r.space, &batch);
        out.extend(copy::encode_record(r.lsn, &prev, &r.space, &batch, &other.sign_append(STREAM, &h)));
        prev = h;
    }
    std::fs::write(&forged, &out).unwrap();
    refused(&forged, STREAM, node_key().public(), "re-signed by another key");
    refused(&exported, "other-stream", node_key().public(), "signed for another stream");
    refused(&kdir.join(STREAM), STREAM, other.public(), "not this node's key");

    // 4. A new node from the copy: the same views, journals and chain; the copy goes on.
    let t = Instant::now();
    let (store, replayed) = open(kind, &state, Some(repl_cfg(k.addr, None)), Some(&spec)).unwrap();
    let took = t.elapsed();
    println!("{kind}: restored {n} batches and opened (replayed {replayed}) in {} ms", took.as_millis());
    assert_eq!(store.sink().chain_head(), head_before, "the chain head is the lost node's");
    let g = guardian(store, &key);
    assert_eq!(snapshot(&g, &key), before, "heads, journals and verify as before the loss");
    wait_status(&g, Status::Synced, Duration::from_secs(5));
    let kept = k.appended();
    transfers(&g, &key, "after", 20);
    let last = g.store.watermark();
    assert_eq!(last, n + 20);
    g.store.sink().copy().unwrap().wait(last, Duration::from_secs(10)).unwrap();
    assert_eq!(k.state(), g.store.sink().chain_head());
    assert_eq!(k.appended() - kept, 20, "the keeper wrote only the new batches: no fork, nothing twice");
    let s = copy::verify(&kdir.join(STREAM), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (n + 20, None));
    let after = snapshot(&g, &key);
    drop(g);

    // 5. FND_RESTORE still set at the next start: the state is opened as is.
    let (store, _) = open(kind, &state, Some(repl_cfg(k.addr, None)), Some(&spec)).unwrap();
    let g = guardian(store, &key);
    assert_eq!(snapshot(&g, &key), after);
    drop(g);
    // A state that is not empty and was not restored: refused, never overwritten.
    std::fs::remove_file(state.join("restore.done")).unwrap();
    let e = open(kind, &state, None, Some(&spec)).err().unwrap();
    assert!(e.contains("not empty"), "{e}");
    drop(k);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn restore_after_losing_the_node_file() {
    restore_after_losing_the_node("file");
}

#[test]
fn restore_after_losing_the_node_log() {
    restore_after_losing_the_node("log");
}

#[test]
fn restore_after_losing_the_node_pdsim() {
    restore_after_losing_the_node("pdsim");
}

/// Ops while the keeper is away (one batch each).
const AWAY: usize = 150;

fn catch_up_after_the_keeper_was_away(kind: &str) {
    let root = tmp(&format!("catchup-{kind}"));
    let (kdir, state) = (root.join("keeper"), root.join("state"));
    let k = Keeper::start(&kdir);
    let gate = Gate::start(k.addr);
    let key = KeyPair::new();
    let (store, _) = open(kind, &state, Some(repl_cfg(gate.addr, Some(8))), None).unwrap();
    let g = guardian(store, &key);
    drive(&g, &key);
    let r = g.store.sink().copy().unwrap().clone();
    r.wait(g.store.watermark(), Duration::from_secs(10)).unwrap_or_else(|e| panic!("{kind}: before the outage: {e}; acked {} of {}, {:?}", r.acked(), r.last(), r.status()));
    let at = k.state().0;
    // The keeper is unreachable; the node goes on (degrade), the window of 8 spills over.
    gate.down();
    let t = Instant::now();
    transfers(&g, &key, "away", AWAY);
    println!("{kind}: {AWAY} ops with the keeper away in {} ms", t.elapsed().as_millis());
    let last = g.store.watermark();
    assert!(r.hole() > AWAY as u64 - 10, "most of it only in the journal: hole {}", r.hole());
    assert_eq!(k.state().0, at, "nothing reached the keeper");
    // Back: the hole is read from the journal, the window follows.
    gate.up();
    let t = Instant::now();
    r.wait(last, Duration::from_secs(30)).unwrap();
    let took = t.elapsed();
    println!("{kind}: keeper back at lsn {at}: {} batches caught up in {} ms", last - at, took.as_millis());
    assert_eq!(k.state(), g.store.sink().chain_head());
    assert_eq!(k.appended(), last, "every batch written once");
    assert_eq!(r.hole(), 0);
    let s = copy::verify(&kdir.join(STREAM), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (last, None));
    // export == the journal's batches, for every batch the journal still holds (checkpoints
    // were held back while the keeper was away, so that is at least everything since).
    let mut exported = Vec::new();
    copy::export(&kdir.join(STREAM), &mut exported).unwrap();
    let records: Vec<_> = copy::records(&kdir.join(STREAM)).unwrap().collect();
    assert_eq!(exported, records.iter().flat_map(|r| r.batch.clone()).collect::<Vec<u8>>());
    let src = match kind {
        "file" => crate::replsink::line_source(&state),
        _ => crate::replsink::journal_source(&state.join("journal.img")),
    };
    let mut compared = 0;
    for rec in &records {
        if let Some((space, b)) = src(rec.lsn) {
            assert_eq!((&space, &b), (&rec.space, &rec.batch), "lsn {}", rec.lsn);
            compared += 1;
        }
    }
    println!("{kind}: export == journal for {compared} of {last} batches (the journal still holds them all: checkpoints waited for the copy)");
    assert!(compared as u64 >= last - at, "{compared}");
    // And the copy keeps up again.
    transfers(&g, &key, "again", 5);
    r.wait(g.store.watermark(), Duration::from_secs(10)).unwrap();
    assert_eq!(k.state(), g.store.sink().chain_head());
    drop(g);
    drop(k);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn catch_up_after_the_keeper_was_away_log() {
    catch_up_after_the_keeper_was_away("log");
}

#[test]
fn catch_up_after_the_keeper_was_away_pdsim() {
    catch_up_after_the_keeper_was_away("pdsim");
}

#[test]
fn catch_up_after_the_keeper_was_away_file() {
    catch_up_after_the_keeper_was_away("file");
}

/// The keeper's copy fell behind what the journal still holds: the node kept checkpointing
/// while the keeper was fine, then the keeper came back with an old copy (its disk restored from
/// a backup). No catch-up can read the gap, so the node re-seeds the keeper with its newest
/// checkpoint's snapshot; the old copy is kept aside; the chain continues; a node lost after
/// that is restored from the seeded copy with the same heads; `FND_REPL_SEED=never` fails instead.
fn reseed_when_the_keeper_fell_behind(kind: &str) {
    let root = tmp(&format!("reseed-{kind}"));
    let (kdir, state, old) = (root.join("keeper"), root.join("state"), root.join("keeper-old"));
    let key = KeyPair::new();
    // 1. Node and keeper in step; the keeper's disk is backed up early.
    let early = {
        let k = Keeper::start(&kdir);
        let (store, _) = open(kind, &state, Some(repl_cfg(k.addr, None)), None).unwrap();
        let g = guardian(store, &key);
        drive(&g, &key);
        transfers(&g, &key, "early", 10);
        let last = g.store.watermark();
        g.store.sink().copy().unwrap().wait(last, Duration::from_secs(10)).unwrap();
        drop(g);
        drop(k);
        copy_dir(&kdir, &old);
        last
    };
    // 2. Many more batches and several checkpoints with the keeper in step (so nothing held them
    //    back): the journal no longer reaches back to `early`.
    let head_before = {
        let k = Keeper::start(&kdir);
        let (store, _) = open(kind, &state, Some(repl_cfg(k.addr, None)), None).unwrap();
        let g = guardian(store, &key);
        transfers(&g, &key, "more", 200);
        let last = g.store.watermark();
        g.store.sink().copy().unwrap().wait(last, Duration::from_secs(10)).unwrap();
        assert_eq!(k.state(), g.store.sink().chain_head());
        let snap = g.store.sink().seed_snapshot().expect("a checkpoint was written");
        assert!(snap.0 > early + 40, "checkpoints moved past the old copy: newest at {} (old copy at {early})", snap.0);
        g.store.sink().chain_head()
    };
    println!("{kind}: node at lsn {}, old copy at lsn {early}", head_before.0);
    // 3. The keeper comes back with the old copy.
    std::fs::remove_dir_all(&kdir).unwrap();
    std::fs::rename(&old, &kdir).unwrap();
    let k = Keeper::start(&kdir);
    // `never`: the node fails for good, the keeper's copy is untouched.
    {
        let mut cfg = repl_cfg(k.addr, None);
        cfg.seed = Some(Box::new(|| None));
        let (store, _) = open(kind, &state, Some(cfg), None).unwrap();
        let g = guardian(store, &key);
        let r = g.store.sink().copy().unwrap();
        let t = Instant::now();
        let why = loop {
            if let Status::Failed(e) = r.status() {
                break e;
            }
            assert!(t.elapsed() < Duration::from_secs(5), "{:?}", r.status());
            std::thread::sleep(Duration::from_millis(5));
        };
        println!("{kind}: FND_REPL_SEED=never: {why}");
        assert!(why.contains("no snapshot"), "{why}");
        assert_eq!(k.state().0, early);
    }
    // `auto`: re-seeded with the newest checkpoint, caught up, in step.
    let (store, _) = open(kind, &state, Some(repl_cfg(k.addr, None)), None).unwrap();
    let g = guardian(store, &key);
    let r = g.store.sink().copy().unwrap().clone();
    let t = Instant::now();
    r.wait(g.store.watermark(), Duration::from_secs(20)).unwrap_or_else(|e| panic!("{kind}: {e}; {:?}", r.status()));
    wait_status(&g, Status::Synced, Duration::from_secs(5));
    // The seed is the newest checkpoint, which may sit before the journal's end (the policy
    // continues across restarts, so the last checkpoint is not necessarily at the last batch):
    // the batches after it are re-sent from the journal once the link is up — wait for the
    // keeper to have them all.
    while k.state() != head_before {
        assert!(t.elapsed() < Duration::from_secs(10), "{kind}: keeper at {:?}, node at {:?}, {:?}", k.state(), head_before, r.status());
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("{kind}: keeper re-seeded and caught up in {} ms", t.elapsed().as_millis());
    assert_eq!(r.seeds(), 1);
    let s = copy::verify(&kdir.join(STREAM), STREAM, &node_key().public()).unwrap();
    let seed_at = s.seed.expect("the copy starts from a seed").0;
    assert_eq!((s.last, s.cut.clone()), (head_before.0, None), "{s:?}");
    assert_eq!(s.records, head_before.0 - seed_at);
    let stale: Vec<PathBuf> = std::fs::read_dir(kdir.join(STREAM)).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with("stale-")).collect();
    assert_eq!(stale.len(), 1);
    assert_eq!(copy::scan_files(&copy::source_files(&stale[0]).unwrap(), Some((STREAM, &node_key().public()))).unwrap().last, early, "the old copy is kept whole");
    transfers(&g, &key, "after", 20);
    let last = g.store.watermark();
    r.wait(last, Duration::from_secs(10)).unwrap();
    assert_eq!(k.state(), g.store.sink().chain_head());
    let after = snapshot(&g, &key);
    let head_after = g.store.sink().chain_head();
    drop(g);
    // 4. The node is lost; a new one is restored from the seeded copy.
    std::fs::remove_dir_all(&state).unwrap();
    // Over the link this time: no file carried, the keeper serves its copy (seed + records).
    let spec = Spec { from: state.join("restore.fetch.copy"), stream: STREAM.into(), node_pub: node_key().public(), fetch: Some(crate::restore::Fetch { addr: k.addr.to_string(), psk: PSK, timeout: Duration::from_secs(10) }) };
    let e = open("file", &state, None, Some(&spec)).err().unwrap();
    assert!(e.contains("seed") && e.contains("checkpoints"), "{e}");
    for p in ["store.log", "repl.head", "journal.img", "restore.partial", "restore.done"] {
        assert!(!state.join(p).exists(), "{p} written");
    }
    let t = Instant::now();
    let (store, replayed) = open(kind, &state, Some(repl_cfg(k.addr, None)), Some(&spec)).unwrap();
    println!("{kind}: restored from the seeded copy over the link (replayed {replayed}) in {} ms", t.elapsed().as_millis());
    assert!(state.join("restore.fetch.copy").exists(), "the fetched copy stays for an audit");
    assert_eq!(store.sink().chain_head(), head_after);
    let g = guardian(store, &key);
    assert_eq!(snapshot(&g, &key), after, "heads, journals and verify as before the loss");
    wait_status(&g, Status::Synced, Duration::from_secs(5));
    let kept = k.appended();
    transfers(&g, &key, "again", 5);
    g.store.sink().copy().unwrap().wait(g.store.watermark(), Duration::from_secs(10)).unwrap();
    assert_eq!(k.state(), g.store.sink().chain_head());
    assert_eq!(k.appended() - kept, 5, "no fork, nothing twice");
    assert_eq!(g.store.sink().copy().unwrap().seeds(), 0, "no second seed");
    drop(g);
    drop(k);
    std::fs::remove_dir_all(&root).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        let t = to.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

#[test]
fn reseed_when_the_keeper_fell_behind_log() {
    reseed_when_the_keeper_fell_behind("log");
}

#[test]
fn reseed_when_the_keeper_fell_behind_pdsim() {
    reseed_when_the_keeper_fell_behind("pdsim");
}

/// `(status, header, body)` of one HTTP call.
fn http(method: &str, url: &str, t: &str, body: Option<&Value>) -> (u16, Vec<(String, String)>, Value) {
    let req = ureq::request(method, url).set("authorization", &format!("Bearer {t}")).set("content-type", "application/json").timeout(Duration::from_secs(20));
    let r = match body {
        Some(b) => req.send_string(&b.to_string()),
        None => req.call(),
    };
    let r = match r {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("{method} {url}: {e}"),
    };
    let headers = r.headers_names().into_iter().map(|h| (h.clone(), r.header(&h).unwrap_or("").to_string())).collect();
    let status = r.status();
    let text = r.into_string().unwrap_or_default();
    (status, headers, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// [`http`] until it is not `503 copy_unavailable` (an ACK slower than the timeout under load;
/// the same request is safe to repeat).
fn http_retry(method: &str, url: &str, t: &str, body: Option<&Value>) -> (u16, Vec<(String, String)>, Value) {
    for _ in 0..50 {
        let r = http(method, url, t, body);
        if r.0 != 503 || r.2["error"] != "copy_unavailable" {
            return r;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{method} {url}: copy_unavailable 50 times")
}

fn hdr<'a>(h: &'a [(String, String)], k: &str) -> Option<&'a str> {
    h.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
}

/// Strict, the keeper away (its connection cut, new ones turned away — known away at
/// once): writes get `503 copy_unavailable` at once, refused before the store (at most the one in
/// flight when the cut landed is on the node), none waits the timeout; the store never turns
/// read-only; the keeper back and caught up, the same ids and new writes succeed — no restart,
/// the copy verifies. (A full window — a keeper connected but slow — refuses the same way.)
#[test]
fn strict_keeper_away_refuses_writes_at_once_then_back() {
    use uno_guardian::{Config, Guardian, SystemClock};
    use uno_jsrun::{JsOps, JsUpstream, Limits};
    const WINDOW: usize = 8;
    let root = tmp("strict-window");
    let (kdir, state) = (root.join("keeper"), root.join("state"));
    let k = Keeper::start(&kdir);
    let gate = Gate::start(k.addr);
    let key = KeyPair::new();
    let mut cfg = repl_cfg(gate.addr, None);
    cfg.window.max_entries = WINDOW;
    let (store, _) = open("log", &state, Some(cfg), None).unwrap();
    let g = Guardian::new(
        store,
        Box::new(JsOps { limits: Limits { wall: Duration::from_secs(10), ..Limits::OP } }) as Box<dyn uno_guardian::OpRunner + Send + Sync>,
        Box::new(JsUpstream { limits: Limits::RUN }) as Box<dyn uno_guardian::Upstream + Send + Sync>,
        SystemClock,
        Config { root: key.public(), public_url: None },
    );
    let policy = crate::replsink::CopyPolicy { strict: true, timeout: Duration::from_millis(500), addr: gate.addr.to_string(), stream: STREAM.into() };
    let served = Arc::new(crate::Served { g, internal: None, copy: Some(policy) });
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (atx, arx) = std::sync::mpsc::channel();
    let s = served.clone();
    let server = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            atx.send(l.local_addr().unwrap()).unwrap();
            crate::serve(l, s, async {
                let _ = rx.await;
            })
            .await;
        });
    });
    let api = format!("http://{}/v1", arx.recv_timeout(Duration::from_secs(10)).unwrap());

    // The bank, seeded, with the keeper there.
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../foundation/demo/bank");
    let mut def: Value = serde_json::from_str(&std::fs::read_to_string(d.join("bank.json")).unwrap()).unwrap();
    def["policy"] = json!(std::fs::read_to_string(d.join("bank.cedar")).unwrap());
    def["ops"]["transfer"]["code"] = json!(std::fs::read_to_string(d.join("transfer.js")).unwrap());
    let adm = admin(&key, "bank:main", "bank");
    assert_eq!(http_retry("PUT", &format!("{api}/spaces/bank:main"), &adm, Some(&def)).0, 200);
    let seed: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(d.join("seed.json")).unwrap()).unwrap();
    for op in &seed {
        let (st, h, _) = http_retry("POST", &format!("{api}/spaces/bank:main/op"), &adm, Some(op));
        assert_eq!((st, hdr(&h, "x-uno-durability")), (200, Some("node+copy")));
    }
    let alice = ticket::issue(&key, "alice", "bank", &["bank:main"], &["read", "op"], EXPIRES).unwrap();
    let pay = |i: usize| json!({"op": "transfer", "args": {"from": "alice", "to": "bob", "amount": 1}, "id": format!("pay-{i}")});
    let r = served.g.store.sink().copy().unwrap().clone();
    r.wait(served.g.store.watermark(), Duration::from_secs(10)).unwrap();
    let base = served.g.store.watermark();

    // The keeper is away: 3 × the window of writes. All 503 with Retry-After, at once; refused
    // before the store (the first may have been on its way when the cut landed).
    gate.down();
    let t = Instant::now();
    while !r.away() && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(r.away(), "the cut makes the keeper known away");
    let away = 3 * WINDOW;
    let mut written = 0;
    for i in 0..away {
        let t = Instant::now();
        let (st, h, b) = http("POST", &format!("{api}/spaces/bank:main/op"), &alice, Some(&pay(i)));
        assert!(t.elapsed() < Duration::from_millis(400), "write {i}: not held to the timeout ({:?})", t.elapsed());
        assert_eq!((st, b["error"].as_str(), hdr(&h, "retry-after")), (503, Some("copy_unavailable"), Some("1")), "write {i}: {b}");
        if b["message"].as_str().unwrap_or("").contains("is on this node") {
            written += 1;
        } else {
            assert!(b["message"].as_str().unwrap().contains("nothing was written"), "{b}");
        }
    }
    assert_eq!(written, 0, "known away before the first write: nothing reached the node");
    assert_eq!(served.g.store.watermark(), base, "refused writes left nothing in the store");
    assert!(served.g.store.get("s/bank:main/head").is_ok(), "the store is not failed");
    let (downs, _, _) = r.away_counts();
    assert_eq!(downs, 1);

    // The keeper is back and caught up: the same ids and new writes succeed, no restart.
    gate.up();
    let t = Instant::now();
    while r.away() && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!r.away(), "back");
    for i in 0..away {
        let (st, h, b) = http_retry("POST", &format!("{api}/spaces/bank:main/op"), &alice, Some(&pay(i)));
        assert_eq!(st, 200, "retry {i}: {b}");
        assert_eq!(hdr(&h, "x-uno-durability"), Some("node+copy"));
    }
    let (st, _, b) = http_retry("POST", &format!("{api}/spaces/bank:main/query"), &alice, Some(&json!({"table": "accounts"})));
    assert_eq!(st, 200, "{b}");
    assert_eq!(served.g.store.watermark(), base + away as u64, "each payment once");
    assert_eq!(k.state(), served.g.store.sink().chain_head());
    let s = copy::verify(&kdir.join(STREAM), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (base + away as u64, None));
    let (st, _, v) = http("GET", &format!("{api}/spaces/bank:main/verify"), &adm, None);
    assert_eq!((st, &v["ok"]), (200, &json!(true)), "{v}");
    let _ = tx.send(());
    server.join().unwrap();
    drop(served);
    drop(k);
    std::fs::remove_dir_all(&root).unwrap();
}
