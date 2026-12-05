// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The sender and the keeper over real sockets on localhost, with a proxy in between that can
//! cut the link or damage bytes: the brief's list — break, repeat, reorder, keeper crash,
//! tampering, a keeper that lost its disk, a stranger's key, a fork — and the cost on localhost.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use uno_repl::chain::{self, Lsn};
use uno_repl::copy;
use uno_repl::recv::{self, Server};
use uno_repl::replicator::{self, Replicator, Source, Status, WaitError};
use uno_repl::sign::NodeKey;

const STREAM: &str = "node-test";
const PSK: [u8; 32] = [7; 32];

fn node_key() -> NodeKey {
    NodeKey::from_seed(&[1; 32])
}
fn keeper_key() -> NodeKey {
    NodeKey::from_seed(&[2; 32])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("uno-repl-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

struct Keeper {
    server: Arc<Server>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Keeper {
    fn start(dir: &PathBuf, allowed: Vec<[u8; 32]>) -> Keeper {
        Keeper::start_with(dir, allowed, |_| {})
    }
    fn start_with(dir: &PathBuf, allowed: Vec<[u8; 32]>, tune: impl FnOnce(&mut recv::Config)) -> Keeper {
        let mut cfg = recv::Config::new(PSK, keeper_key(), allowed, dir.clone());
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
    fn wait_state(&self, lsn: Lsn, timeout: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < timeout {
            if self.server.state(STREAM).map(|(l, _)| l) == Some(lsn) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

/// The node's local journal: what the source reads for a resync.
type Journal = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn journal_of(n: usize) -> Journal {
    Arc::new(Mutex::new((1..=n).map(|i| ("sp".to_string(), format!("batch {i}\n").into_bytes())).collect()))
}

fn source(j: &Journal) -> Source {
    let j = j.clone();
    Box::new(move |lsn| j.lock().unwrap().get(lsn as usize - 1).cloned())
}

fn fold(j: &Journal) -> (Lsn, [u8; 32]) {
    let j = j.lock().unwrap();
    chain::fold(j.iter().map(|(s, b)| (s.as_str(), b.as_slice())))
}

fn sender(addr: SocketAddr, j: &Journal, key: NodeKey, keeper_pub: [u8; 32]) -> Replicator {
    let (last, head) = fold(j);
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, key, keeper_pub, STREAM);
    cfg.quiet = true;
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    Replicator::start(cfg, last, head, source(j))
}

/// Appends to the local journal and the window, as host N does (the local write is the Vec).
fn append(r: &Replicator, j: &Journal, n: usize) -> Lsn {
    let mut last = 0;
    for _ in 0..n {
        let mut g = j.lock().unwrap();
        let i = g.len() + 1;
        let b = format!("batch {i}\n").into_bytes();
        r.reserve(b.len(), Duration::from_secs(5)).unwrap();
        g.push(("sp".into(), b.clone()));
        last = r.append("sp", &b);
    }
    last
}

/// A TCP proxy that can cut every live connection (`cut`) or flip one byte of the next chunk
/// (`corrupt`). New connections through it work again at once — unless `refuse` (closed at
/// once: the keeper unreachable). `stall`: live connections stay open and carry nothing (a
/// keeper silent on an open link).
struct Proxy {
    addr: SocketAddr,
    cut: Arc<AtomicU64>,
    corrupt: Arc<AtomicBool>,
    refuse: Arc<AtomicBool>,
    stall: Arc<AtomicBool>,
}

impl Proxy {
    fn start(target: SocketAddr) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cut = Arc::new(AtomicU64::new(0));
        let corrupt = Arc::new(AtomicBool::new(false));
        let refuse = Arc::new(AtomicBool::new(false));
        let stall = Arc::new(AtomicBool::new(false));
        let (c2, k2, r2, s2) = (cut.clone(), corrupt.clone(), refuse.clone(), stall.clone());
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                if r2.load(Ordering::Relaxed) {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                let Ok(t) = TcpStream::connect(target) else { continue };
                let epoch = c2.load(Ordering::Relaxed);
                for (a, b) in [(s.try_clone().unwrap(), t.try_clone().unwrap()), (t, s)] {
                    let (c, k, st) = (c2.clone(), k2.clone(), s2.clone());
                    std::thread::spawn(move || pump(a, b, epoch, c, k, st));
                }
            }
        });
        Proxy { addr, cut, corrupt, refuse, stall }
    }
    fn cut(&self) {
        self.cut.fetch_add(1, Ordering::Relaxed);
    }
}

fn pump(mut from: TcpStream, mut to: TcpStream, epoch: u64, cut: Arc<AtomicU64>, corrupt: Arc<AtomicBool>, stall: Arc<AtomicBool>) {
    let _ = from.set_read_timeout(Some(Duration::from_millis(20)));
    let mut buf = [0u8; 8192];
    loop {
        if cut.load(Ordering::Relaxed) != epoch {
            let _ = from.shutdown(std::net::Shutdown::Both);
            let _ = to.shutdown(std::net::Shutdown::Both);
            return;
        }
        if stall.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        match from.read(&mut buf) {
            Ok(0) => {
                let _ = to.shutdown(std::net::Shutdown::Both);
                return;
            }
            Ok(n) => {
                if corrupt.swap(false, Ordering::Relaxed) {
                    buf[n / 2] ^= 0x55;
                }
                if to.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return,
        }
    }
}

fn copy_path(dir: &PathBuf) -> PathBuf {
    dir.join(STREAM)
}

/// The one segment of a small stream.
fn segment0(dir: &PathBuf) -> PathBuf {
    copy::segments(&dir.join(STREAM)).unwrap().remove(0)
}

#[test]
fn copies_every_batch_acks_after_fsync_and_resumes_after_restart() {
    let dir = tmp("basic");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let j = journal_of(0);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 200);
    r.wait(last, Duration::from_secs(5)).unwrap();
    assert_eq!(r.status(), Status::Synced);
    let (lsn, head) = fold(&j);
    assert_eq!(k.server.state(STREAM), Some((lsn, head)));
    // On disk, verified back to the node's key, and exported = the journal bytes.
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.last, s.head, s.records, s.cut), (200, head, 200, None));
    let mut out = Vec::new();
    copy::export(&copy_path(&dir), &mut out).unwrap();
    assert_eq!(out, j.lock().unwrap().iter().flat_map(|(_, b)| b.clone()).collect::<Vec<u8>>());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join(STREAM)).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(segment0(&dir)).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Group commit on the keeper: far fewer fsyncs than batches.
    let syncs = k.server.syncs.load(Ordering::Relaxed);
    assert!(syncs <= 200, "{syncs}");
    r.stop();
    // A new sender over the same journal: STATE says "all there", nothing resent, then more.
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 5);
    r.wait(last, Duration::from_secs(5)).unwrap();
    assert_eq!(k.server.state(STREAM).unwrap().0, 205);
    assert_eq!(k.server.appended.load(Ordering::Relaxed), 205, "nothing written twice");
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn link_break_and_damaged_bytes_lose_nothing() {
    let dir = tmp("break");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let p = Proxy::start(k.addr);
    let j = journal_of(0);
    let r = sender(p.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 50);
    r.wait(last, Duration::from_secs(5)).unwrap();
    // The link dies with batches in flight: the sender reconnects and resends from STATE.
    p.cut();
    let last = append(&r, &j, 50);
    r.wait(last, Duration::from_secs(10)).unwrap();
    assert!(r.connects() >= 2, "reconnected");
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j));
    // Bytes damaged in flight: the AEAD refuses the record, the session ends, reconnect, resend.
    p.corrupt.store(true, Ordering::Relaxed);
    let last = append(&r, &j, 50);
    r.wait(last, Duration::from_secs(10)).unwrap();
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j));
    assert_eq!(k.server.refused.load(Ordering::Relaxed), 0, "damage never reaches the protocol");
    assert_eq!(k.server.appended.load(Ordering::Relaxed), 150, "no duplicates on disk");
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (150, None));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keeper_crash_restart_and_lost_disk() {
    let dir = tmp("crash");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let j = journal_of(0);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 100);
    r.wait(last, Duration::from_secs(5)).unwrap();
    r.stop();
    k.stop();
    // The keeper restarts (same disk): it scans the copy and continues from 100.
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 10);
    r.wait(last, Duration::from_secs(5)).unwrap();
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j));
    assert_eq!(k.server.appended.load(Ordering::Relaxed), 10);
    r.stop();
    k.stop();
    // The keeper lost its disk: STATE 0, the sender replays its journal, then continues.
    std::fs::remove_dir_all(&dir).unwrap();
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    assert!(k.wait_state(110, Duration::from_secs(5)), "resynced from the journal");
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j));
    let last = append(&r, &j, 3);
    r.wait(last, Duration::from_secs(5)).unwrap();
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j));
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.last, s.cut), (113, 113, None));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn torn_tail_on_disk_is_cut_and_damage_is_found() {
    let dir = tmp("torn");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let j = journal_of(0);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 10);
    r.wait(last, Duration::from_secs(5)).unwrap();
    r.stop();
    k.stop();
    let path = segment0(&dir);
    let good = std::fs::read(&path).unwrap();
    // A torn record (a crash mid-write): cut at open, the 10 before it stay.
    let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&good[..good.len() / 3]).unwrap();
    drop(f);
    let (c, s) = copy::Copy::open(&dir.join(STREAM)).unwrap();
    assert_eq!((c.last(), s.records), (10, 10));
    assert!(s.cut.is_some(), "{:?}", s.cut);
    drop(c);
    assert_eq!(std::fs::read(&path).unwrap(), good, "truncated back to the good bytes");
    // A flipped byte inside: the CRC finds it, verify stops there.
    let mut bad = good.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert!(s.last < 10 && s.cut.is_some(), "{s:?}");
    // The open segment's sidecar (a checkpoint of its good part) is what a keeper's open trusts
    // up to its end — the first and last records it names are intact — so the open does not see
    // damage below it; the audit does (above). Without the sidecar the open reads it all:
    assert!(copy::sidecar_path(&path).exists());
    std::fs::remove_file(copy::sidecar_path(&path)).unwrap();
    // the keeper then refuses to continue from a damaged copy silently: it cuts and the sender
    // resends what is missing from its window / journal.
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    assert!(k.wait_state(10, Duration::from_secs(5)));
    assert_eq!(copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap().cut, None);
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn strangers_forks_and_wrong_keeper_are_final() {
    let dir = tmp("keys");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let j = journal_of(0);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 10);
    r.wait(last, Duration::from_secs(5)).unwrap();
    r.stop();
    let failed = |r: &Replicator| {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(5) {
            if let Status::Failed(e) = r.status() {
                return e;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("not failed: {:?}", r.status())
    };
    // A node with a key that is not the pinned one.
    let r = sender(k.addr, &j, NodeKey::from_seed(&[9; 32]), keeper_key().public());
    assert!(failed(&r).contains("refused"), "stranger");
    assert_eq!(r.wait(11, Duration::from_secs(1)), Err(WaitError::Failed(failed(&r))), "nothing past the journal can ever be confirmed");
    r.stop();
    // Our key, another history of the same length: a fork, not an overwrite.
    let other = journal_of(10);
    other.lock().unwrap()[9].1 = b"something else\n".to_vec();
    let r = sender(k.addr, &other, node_key(), keeper_key().public());
    assert!(failed(&r).contains("fork"));
    r.stop();
    // Our key, a journal shorter than the copy: the keeper is ahead of us.
    let short = journal_of(5);
    let r = sender(k.addr, &short, node_key(), keeper_key().public());
    assert!(failed(&r).contains("older than the copy"));
    r.stop();
    // The right node, the wrong keeper key: ACKs do not verify, nothing counts as durable.
    let r = sender(k.addr, &j, node_key(), NodeKey::from_seed(&[8; 32]).public());
    append(&r, &j, 1);
    assert!(failed(&r).contains("keeper signature"));
    r.stop();
    assert_eq!(k.server.state(STREAM).unwrap().0, 11, "the batch itself was fine and is kept");
    // The copy is untouched by all of it.
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (11, None));
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn window_gives_back_pressure_when_the_keeper_is_away() {
    let dir = tmp("window");
    let j = journal_of(0);
    let (last, head) = fold(&j);
    let mut cfg = replicator::Config::new("127.0.0.1:1", PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = true;
    cfg.window = uno_repl::outbox::Window { max_entries: 4, max_bytes: 1 << 20, overflow: uno_repl::Overflow::Wait };
    let r = Replicator::start(cfg, last, head, source(&j));
    for _ in 0..4 {
        r.reserve(8, Duration::from_millis(100)).unwrap();
        r.append("sp", b"x");
    }
    assert_eq!(r.reserve(8, Duration::from_millis(100)), Err(WaitError::Timeout));
    assert_eq!(r.wait(1, Duration::from_millis(100)), Err(WaitError::Timeout));
    assert_eq!(r.status(), Status::Connecting);
    r.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Polls `f` every 5 ms until it holds or `timeout` passes.
fn until(timeout: Duration, f: impl Fn() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < timeout {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    f()
}

/// Host N, keeper unreachable (its connection cannot be made) — known away at once;
/// `confirm` does not wait for it, `wait` (the plain one) still does.
#[test]
fn confirm_does_not_wait_for_a_keeper_that_cannot_be_reached() {
    let j = journal_of(0);
    let r = sender("127.0.0.1:1".parse().unwrap(), &j, node_key(), keeper_key().public());
    assert!(until(Duration::from_secs(2), || r.away()), "the refused connection makes it away");
    let last = append(&r, &j, 1);
    let t = Instant::now();
    assert_eq!(r.confirm(last, Duration::from_secs(1)), Err(WaitError::Away));
    assert!(t.elapsed() < Duration::from_millis(50), "{:?}", t.elapsed());
    assert_eq!(r.wait(last, Duration::from_millis(100)), Err(WaitError::Timeout), "wait is unchanged");
    assert_eq!(r.away_counts(), (1, 0, 1));
    r.stop();
}

/// Host N, link open, keeper silent. The first answer waits its timeout once;
/// one that waits meanwhile is let go at that moment; the next ones do not wait at all.
#[test]
fn confirm_a_silent_keeper_costs_one_timeout_not_one_per_answer() {
    let dir = tmp("silent");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let p = Proxy::start(k.addr);
    let j = journal_of(0);
    let r = Arc::new(sender(p.addr, &j, node_key(), keeper_key().public()));
    let l = append(&r, &j, 1);
    r.wait(l, Duration::from_secs(5)).unwrap();
    assert!(until(Duration::from_secs(5), || !r.away()));
    p.stall.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(50)); // every pump past its read: nothing crosses now
    let l1 = append(&r, &j, 1);
    let t = Instant::now();
    let r2 = r.clone();
    let first = std::thread::spawn(move || r2.confirm(l1, Duration::from_millis(300)));
    std::thread::sleep(Duration::from_millis(100));
    let l2 = append(&r, &j, 1);
    let second = r.confirm(l2, Duration::from_millis(2_000));
    let first = first.join().unwrap();
    let took = t.elapsed();
    assert_eq!((first, second), (Err(WaitError::Timeout), Err(WaitError::Away)));
    assert!(took >= Duration::from_millis(300) && took < Duration::from_millis(600), "one timeout, not the second's 2 s: {took:?}");
    let t = Instant::now();
    assert_eq!(r.confirm(l2, Duration::from_secs(1)), Err(WaitError::Away));
    assert!(t.elapsed() < Duration::from_millis(50));
    assert!(r.away());
    p.stall.store(false, Ordering::Relaxed);
    Arc::try_unwrap(r).ok().unwrap().stop();
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Host N, keeper back. Until it confirmed what was appended while it was away it
/// is still away (the catch-up first); then an answer waits for its ACK again.
#[test]
fn confirm_waits_again_once_the_keeper_is_back_and_caught_up() {
    let dir = tmp("back");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let p = Proxy::start(k.addr);
    let j = journal_of(0);
    let r = sender(p.addr, &j, node_key(), keeper_key().public());
    let l = append(&r, &j, 1);
    r.wait(l, Duration::from_secs(5)).unwrap();
    p.refuse.store(true, Ordering::Relaxed);
    p.cut();
    assert!(until(Duration::from_secs(2), || r.away()));
    for _ in 0..5 {
        let l = append(&r, &j, 1);
        assert_eq!(r.confirm(l, Duration::from_secs(1)), Err(WaitError::Away));
    }
    p.refuse.store(false, Ordering::Relaxed);
    assert!(until(Duration::from_secs(5), || !r.away()), "back");
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j), "caught up before answers wait again");
    let l = append(&r, &j, 1);
    let t = Instant::now();
    r.confirm(l, Duration::from_secs(2)).unwrap();
    assert!(t.elapsed() < Duration::from_millis(500));
    let (downs, ups, unheld) = r.away_counts();
    assert!(downs >= 1 && ups >= 1 && unheld == 5, "{downs} {ups} {unheld}");
    r.stop();
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Host N, link flaps three times. Away from each break (no answer waits its
/// timeout), back after each catch-up, and every batch reaches the keeper in the end.
#[test]
fn confirm_a_flapping_link_costs_no_timeouts() {
    let dir = tmp("flap");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let p = Proxy::start(k.addr);
    let j = journal_of(0);
    let r = sender(p.addr, &j, node_key(), keeper_key().public());
    for cycle in 0..3 {
        let l = append(&r, &j, 1);
        r.wait(l, Duration::from_secs(5)).unwrap_or_else(|e| panic!("cycle {cycle}: {e}"));
        p.refuse.store(true, Ordering::Relaxed);
        p.cut();
        assert!(until(Duration::from_secs(2), || r.away()), "cycle {cycle}");
        let l = append(&r, &j, 1);
        let t = Instant::now();
        assert_eq!(r.confirm(l, Duration::from_secs(1)), Err(WaitError::Away), "cycle {cycle}");
        assert!(t.elapsed() < Duration::from_millis(50));
        p.refuse.store(false, Ordering::Relaxed);
        assert!(until(Duration::from_secs(5), || !r.away()), "cycle {cycle}: back");
    }
    let l = append(&r, &j, 1);
    r.wait(l, Duration::from_secs(5)).unwrap();
    let (downs, ups, unheld) = r.away_counts();
    assert!(downs >= 3 && ups >= 3 && unheld == 3, "{downs} {ups} {unheld}");
    assert_eq!(k.server.state(STREAM).unwrap(), fold(&j));
    r.stop();
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The keeper's disk limit (`--max-bytes`): the copies never grow past it. A batch that would is
/// refused `NACK Store` and not written — the sender's copy fails (final), the keeper's state and
/// its directory stay under the limit; after a restart with a larger limit the same sender resumes
/// and everything arrives.
#[test]
fn the_disk_limit_refuses_what_does_not_fit_and_a_raised_limit_resumes() {
    let dir = tmp("maxbytes");
    // A record of a few bytes takes ~150 bytes on disk (hashes, signature, framing) and is
    // admitted only while ~256 more fit: a dozen or so fit in 2 KiB, forty do not.
    let limit = 2 << 10;
    let k = Keeper::start_with(&dir, vec![node_key().public()], |c| c.max_bytes = Some(limit));
    let j = journal_of(0);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 40);
    let why = wait_failed(&r);
    assert!(why.contains("Store"), "{why}");
    let (lsn, _) = k.server.state(STREAM).unwrap();
    assert!(lsn >= 3 && lsn < last, "the keeper took {lsn} of {last} batches under a {limit}-byte limit");
    assert!(k.server.refused.load(Ordering::Relaxed) >= 1);
    let held = k.server.held.load(Ordering::Relaxed);
    assert!(held <= limit, "held {held} > {limit}");
    let on_disk: u64 = std::fs::read_dir(dir.join(STREAM)).unwrap().flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum();
    assert!(on_disk <= limit, "on disk {on_disk} > {limit}");
    r.stop();
    k.stop();

    // Raised limit: the sender resumes from STATE and the rest arrives.
    let k = Keeper::start_with(&dir, vec![node_key().public()], |c| c.max_bytes = Some(limit * 100));
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    assert!(k.wait_state(last, Duration::from_secs(5)), "the keeper did not catch up: {:?}", k.server.state(STREAM));
    // The stream was opened on the first connection: its bytes on disk were counted then, and
    // everything written since on top.
    assert!(k.server.held.load(Ordering::Relaxed) > on_disk, "the limit counts what is on disk at open");
    r.stop();
    k.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The cost of the copy on localhost: a local write + fdatasync, with and without waiting for
/// the keeper. Printed; run with `--nocapture`.
#[test]
fn cost_on_localhost() {
    let dir = tmp("cost");
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let j = journal_of(0);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    r.wait(0, Duration::from_secs(2)).unwrap();
    let n = 300;
    let local = dir.join("local.log");
    std::fs::create_dir_all(&dir).unwrap();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&local).unwrap();
    let line = b"{\"b\":\"VU5PQgEAAwBhOmIHAAAAAAAAAAMAAAAB\"}\n";
    let mut t_local = Vec::with_capacity(n);
    let mut t_copy = Vec::with_capacity(n);
    for i in 0..n {
        let t = Instant::now();
        f.write_all(line).unwrap();
        f.sync_data().unwrap();
        let a = t.elapsed();
        r.reserve(line.len(), Duration::from_secs(5)).unwrap();
        j.lock().unwrap().push(("sp".into(), line.to_vec()));
        let lsn = r.append("sp", line);
        r.wait(lsn, Duration::from_secs(5)).unwrap();
        let b = t.elapsed();
        if i >= 20 {
            t_local.push(a);
            t_copy.push(b);
        }
    }
    let pct = |v: &mut Vec<Duration>, p: f64| {
        v.sort();
        v[((v.len() - 1) as f64 * p) as usize]
    };
    eprintln!(
        "localhost, {} writes: local write+fdatasync p50 {:?} p99 {:?}; with the copy's ACK p50 {:?} p99 {:?}; keeper fsyncs {}",
        t_local.len(),
        pct(&mut t_local, 0.5),
        pct(&mut t_local, 0.99),
        pct(&mut t_copy, 0.5),
        pct(&mut t_copy, 0.99),
        k.server.syncs.load(Ordering::Relaxed)
    );
    // Pipelined: many appends, one wait — the keeper groups them.
    let t = Instant::now();
    let last = append(&r, &j, 1000);
    r.wait(last, Duration::from_secs(10)).unwrap();
    let el = t.elapsed();
    eprintln!("pipelined 1000 batches: {:?} total, {:.0} batches/s, keeper fsyncs total {}", el, 1000.0 / el.as_secs_f64(), k.server.syncs.load(Ordering::Relaxed));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Degrade with the keeper away for long: the window (8 here) overflows into the journal, the
/// node never stalls, and when the keeper comes back everything is re-sent from the journal.
#[test]
fn detach_overflow_catches_up_from_the_journal() {
    let dir = tmp("detach");
    let j = journal_of(0);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener); // nobody there yet
    let (last, head) = fold(&j);
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = true;
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    cfg.window = uno_repl::Window { max_entries: 8, max_bytes: 1 << 20, overflow: uno_repl::Overflow::Detach };
    let r = Replicator::start(cfg, last, head, source(&j));
    let t = Instant::now();
    let last = append(&r, &j, 100);
    assert!(t.elapsed() < Duration::from_secs(1), "no stall: {:?}", t.elapsed());
    assert_eq!((last, r.acked(), r.hole()), (100, 0, 92));
    // The keeper appears on that address (a fresh disk): catch-up 1..=92 from the journal, 93..=100 from the window.
    let mut kcfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.clone());
    kcfg.quiet = true;
    let server = Server::new(kcfg);
    let listener = TcpListener::bind(addr).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2) = (server.clone(), stop.clone());
    let kt = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
    r.wait(100, Duration::from_secs(10)).unwrap();
    assert_eq!((r.acked(), r.hole()), (100, 0));
    assert_eq!(server.state(STREAM).unwrap(), fold(&j));
    assert_eq!(server.appended.load(Ordering::Relaxed), 100, "each batch once");
    // More overflow while connected but after a cut: still nothing lost.
    let p = Proxy::start(addr);
    r.stop();
    let (last, head) = fold(&j);
    let mut cfg = replicator::Config::new(&p.addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = true;
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    cfg.window = uno_repl::Window { max_entries: 8, max_bytes: 1 << 20, overflow: uno_repl::Overflow::Detach };
    let r = Replicator::start(cfg, last, head, source(&j));
    r.wait(100, Duration::from_secs(5)).unwrap();
    p.cut();
    let last = append(&r, &j, 50);
    r.wait(last, Duration::from_secs(10)).unwrap();
    assert_eq!(server.state(STREAM).unwrap(), fold(&j));
    assert_eq!(server.appended.load(Ordering::Relaxed), 150);
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (150, None));
    r.stop();
    stop.store(true, Ordering::Relaxed);
    kt.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Segments: the copy rolls to a new file every `segment_bytes`; the chain runs across files,
/// closed segments are listed for the archiver, a cut in a middle segment drops what follows.
#[test]
fn segments_roll_chain_across_files_and_cut_drops_later_ones() {
    let dir = tmp("segments");
    let mut cfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.clone());
    cfg.quiet = true;
    cfg.segment_bytes = 2048;
    let server = Server::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2) = (server.clone(), stop.clone());
    let kt = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
    let j = journal_of(0);
    let r = sender(addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 120);
    r.wait(last, Duration::from_secs(5)).unwrap();
    let segs = copy::segments(&copy_path(&dir)).unwrap();
    assert!(segs.len() >= 5, "{} segments", segs.len());
    assert!(segs[0].ends_with("copy.000000.log") && segs[1].ends_with("copy.000001.log"));
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.segments, s.cut), (120, segs.len(), None));
    let mut out = Vec::new();
    assert_eq!(copy::export(&copy_path(&dir), &mut out).unwrap(), 120);
    assert_eq!(out, j.lock().unwrap().iter().flat_map(|(_, b)| b.clone()).collect::<Vec<u8>>());
    r.stop();
    stop.store(true, Ordering::Relaxed);
    kt.join().unwrap();
    // Closed segments never change: the keeper restarts and keeps writing the last one.
    let before: Vec<Vec<u8>> = segs[..segs.len() - 1].iter().map(|p| std::fs::read(p).unwrap()).collect();
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 5);
    r.wait(last, Duration::from_secs(5)).unwrap();
    r.stop();
    k.stop();
    let after: Vec<Vec<u8>> = segs[..segs.len() - 1].iter().map(|p| std::fs::read(p).unwrap()).collect();
    assert_eq!(before, after);
    assert_eq!(copy::scan(&copy_path(&dir), None).unwrap().records, 125);
    // Damage in segment 1: everything from there is cut, later segments removed, the sender refills.
    let p1 = segs[1].clone();
    let mut bad = std::fs::read(&p1).unwrap();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    std::fs::write(&p1, &bad).unwrap();
    let s = copy::scan(&copy_path(&dir), None).unwrap();
    assert!(s.cut.as_deref().unwrap().starts_with("copy.000001.log"), "{s:?}");
    // The keeper's open trusts the closed segment's sidecar (its first and last records are
    // intact) and does not read the middle; the audit does, and says so.
    assert!(copy::sidecar_path(&p1).exists());
    let (_, s) = copy::Copy::open(&copy_path(&dir)).unwrap();
    assert_eq!((s.records, s.cut.is_none(), s.scanned), (125, true, 1), "{s:?}");
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert!(s.cut.as_deref().unwrap().starts_with("copy.000001.log"), "{s:?}");
    // Without the sidecar (an older keeper's copy) the open reads it whole and cuts there.
    std::fs::remove_file(copy::sidecar_path(&p1)).unwrap();
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    assert!(k.wait_state(125, Duration::from_secs(5)));
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.records, s.cut), (125, None));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Chain hashes of a journal: `hashes[i]` is the head after batch `i` (`hashes[0]` = genesis).
fn hashes(j: &Journal) -> Vec<[u8; 32]> {
    let j = j.lock().unwrap();
    let mut v = vec![chain::GENESIS];
    for (i, (s, b)) in j.iter().enumerate() {
        let h = chain::batch_hash(v.last().unwrap(), i as Lsn + 1, s, b);
        v.push(h);
    }
    v
}

/// A sender whose journal was checkpointed: batches `1..=base` are gone (folded into
/// `snapshot`, as of `(base, hashes[base])`); the anchor reaches back only to `base`.
fn checkpointed_sender(addr: SocketAddr, j: &Journal, base: Lsn, snapshot: Option<Vec<u8>>, seeds: bool) -> Replicator {
    let (last, head) = fold(j);
    let hs = hashes(j);
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = true;
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    cfg.window = uno_repl::Window { max_entries: 8, max_bytes: 1 << 20, overflow: uno_repl::Overflow::Detach };
    cfg.quiet = std::env::var("E2E_LOUD").is_err();
    let hs2 = hs.clone();
    cfg.anchor = Some(Box::new(move |k| (k >= base).then(|| (k, hs2[k as usize]))));
    if seeds {
        let h = hs[base as usize];
        cfg.seed = Some(Box::new(move || snapshot.clone().map(|s| (base, h, s))));
    }
    let src = source(j);
    let truncated: Source = Box::new(move |lsn| if lsn > base { src(lsn) } else { None });
    Replicator::start(cfg, last, head, truncated)
}

/// Polls until the sender failed for good: the reason.
fn wait_failed(r: &Replicator) -> String {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(5) {
        if let Status::Failed(e) = r.status() {
            return e;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the sender did not fail: {:?}", r.status())
}

/// The keeper fell behind the node's checkpoints: the node re-seeds it with a snapshot, the old
/// copy is kept aside, the chain continues from the seed and everything after it is verifiable;
/// the keeper restarts on the seeded copy; a keeper with seeding off refuses and the node fails.
#[test]
fn reseed_a_keeper_that_fell_behind_the_checkpoints() {
    let dir = tmp("reseed");
    let j = journal_of(0);
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 20);
    r.wait(last, Duration::from_secs(5)).unwrap();
    r.stop();
    k.stop();
    // The node went on alone to lsn 50 and checkpointed at 40: batches 1..=40 are only in the snapshot.
    for i in 21..=50 {
        j.lock().unwrap().push(("sp".into(), format!("batch {i}\n").into_bytes()));
    }
    let snapshot: Vec<u8> = (0..(3 << 20) + 17).map(|i| (i % 251) as u8).collect(); // > 3 pieces
    let hs = hashes(&j);
    // Seeding off on the keeper: the node fails for good, the copy stays at 20.
    let mut kcfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.clone());
    kcfg.quiet = std::env::var("E2E_LOUD").is_err();
    kcfg.seeds = false;
    let server = Server::new(kcfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2) = (server.clone(), stop.clone());
    let kt = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
    let r = checkpointed_sender(addr, &j, 40, Some(snapshot.clone()), true);
    let e = wait_failed(&r);
    assert!(e.contains("refused the seed") && e.contains("Seed"), "{e}");
    assert_eq!(server.state(STREAM).unwrap().0, 20);
    assert_eq!(server.refused.load(Ordering::Relaxed), 1);
    r.stop();
    stop.store(true, Ordering::Relaxed);
    kt.join().unwrap();
    assert_eq!(copy::scan(&copy_path(&dir), None).unwrap().records, 20, "the copy is untouched");
    // No snapshot to seed with: fails too.
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = checkpointed_sender(k.addr, &j, 40, None, true);
    let e = wait_failed(&r);
    assert!(e.contains("no snapshot"), "{e}");
    r.stop();
    let r = checkpointed_sender(k.addr, &j, 40, None, false);
    let e = wait_failed(&r);
    assert!(e.contains("re-seed the keeper"), "{e}");
    r.stop();
    // The real thing: seed at 40, catch up 41..=42 from the journal, 43..=50 from the window.
    let r = checkpointed_sender(k.addr, &j, 40, Some(snapshot.clone()), true);
    assert!(k.wait_state(50, Duration::from_secs(10)), "{:?}", k.server.state(STREAM));
    assert_eq!(r.seeds(), 1);
    assert_eq!(k.server.seeded.load(Ordering::Relaxed), 1);
    assert_eq!(k.server.state(STREAM).unwrap(), (50, hs[50]));
    let last = append(&r, &j, 5);
    r.wait(last, Duration::from_secs(5)).unwrap();
    let s = copy::verify(&copy_path(&dir), STREAM, &node_key().public()).unwrap();
    assert_eq!((s.seed, s.last, s.records, s.cut.clone()), (Some((40, hs[40])), 55, 15, None), "{s:?}");
    let segs = copy::segments(&copy_path(&dir)).unwrap();
    let seed = copy::seed_in(&segs).unwrap().unwrap();
    assert_eq!((seed.lsn, seed.hash, seed.total as usize), (40, hs[40], snapshot.len()));
    assert_eq!(seed.snapshot, snapshot);
    let lsns: Vec<Lsn> = copy::records(&copy_path(&dir)).unwrap().map(|r| r.lsn).collect();
    assert_eq!(lsns, (41..=55).collect::<Vec<_>>());
    // The old copy is kept aside, whole.
    let stale: Vec<PathBuf> = std::fs::read_dir(copy_path(&dir)).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with("stale-")).collect();
    assert_eq!(stale.len(), 1, "{stale:?}");
    let old = copy::scan_files(&copy::source_files(&stale[0]).unwrap(), Some((STREAM, &node_key().public()))).unwrap();
    assert_eq!((old.records, old.last, old.cut), (20, 20, None));
    // Export: batches alone cannot rebuild a seeded copy; the records file carries the seed.
    let mut out = Vec::new();
    assert!(copy::export(&copy_path(&dir), &mut out).is_err());
    let exported = dir.join("exported.copy");
    let mut f = std::fs::File::create(&exported).unwrap();
    assert_eq!(copy::export_records(&copy_path(&dir), &mut f).unwrap(), 16);
    drop(f);
    let files = copy::source_files(&exported).unwrap();
    let s2 = copy::scan_files(&files, Some((STREAM, &node_key().public()))).unwrap();
    assert_eq!((s2.seed, s2.last, s2.records, s2.cut), (Some((40, hs[40])), 55, 15, None));
    assert_eq!(copy::seed_in(&files).unwrap().unwrap().snapshot, snapshot);
    // The keeper restarts on the seeded copy and goes on.
    r.stop();
    k.stop();
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = checkpointed_sender(k.addr, &j, 40, Some(snapshot.clone()), true);
    let last = append(&r, &j, 3);
    r.wait(last, Duration::from_secs(5)).unwrap();
    assert_eq!(r.seeds(), 0, "no second seed");
    assert_eq!(k.server.state(STREAM).unwrap(), (58, hashes(&j)[58]));
    // A seed must be the first record: one in the middle is a cut.
    r.stop();
    k.stop();
    let seg = segment0(&dir);
    let mut bytes = std::fs::read(&seg).unwrap();
    let head_len = copy::SEED_HEAD_LEN;
    let seed_rec = bytes[..head_len + snapshot.len()].to_vec();
    bytes.extend_from_slice(&seed_rec);
    std::fs::write(&seg, &bytes).unwrap();
    let s3 = copy::scan(&copy_path(&dir), None).unwrap();
    assert!(s3.cut.as_deref().unwrap().contains("not at the start"), "{s3:?}");
    assert_eq!(s3.last, 58);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The copy over the link: a reader with the link key and the stream's node key gets the seed
/// and the records after `from`, in the segment format — the same bytes `export --format copy`
/// writes; the live sender is not displaced; a stranger's key is refused.
#[test]
fn fetch_the_copy_over_the_link() {
    let dir = tmp("fetch");
    let j = journal_of(0);
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = sender(k.addr, &j, node_key(), keeper_key().public());
    let last = append(&r, &j, 30);
    r.wait(last, Duration::from_secs(5)).unwrap();
    // Everything from the start, while the sender stays connected.
    let mut out = Vec::new();
    let got = uno_repl::fetch::fetch(&k.addr.to_string(), &PSK, STREAM, &node_key().public(), 0, Duration::from_secs(5), &mut out).unwrap();
    assert_eq!((got.records, got.seed, got.last), (30, None, 30));
    let mut exported = Vec::new();
    copy::export_records(&copy_path(&dir), &mut exported).unwrap();
    assert_eq!(out, exported, "the fetch is the export, byte for byte");
    let last = append(&r, &j, 5);
    r.wait(last, Duration::from_secs(5)).unwrap_or_else(|e| panic!("the sender was displaced by the fetch: {e}"));
    assert_eq!(k.server.fetches.load(Ordering::Relaxed), 1);
    // Only the tail.
    let mut tail = Vec::new();
    let got = uno_repl::fetch::fetch(&k.addr.to_string(), &PSK, STREAM, &node_key().public(), 33, Duration::from_secs(5), &mut tail).unwrap();
    assert_eq!((got.records, got.last), (2, 35));
    let f = dir.join("tail.copy");
    std::fs::write(&f, &tail).unwrap();
    let lsns: Vec<Lsn> = copy::records_in(vec![f]).map(|r| r.lsn).collect();
    assert_eq!(lsns, Vec::<Lsn>::new(), "records_in wants dense LSNs from 1 (a tail is for an operator's diff)");
    // A stranger's node key, or the wrong PSK: nothing.
    let e = uno_repl::fetch::fetch(&k.addr.to_string(), &PSK, STREAM, &key_of(9).public(), 0, Duration::from_secs(5), &mut Vec::new()).unwrap_err();
    assert!(e.to_string().contains("refused"), "{e}");
    assert!(uno_repl::fetch::fetch(&k.addr.to_string(), &[8; 32], STREAM, &node_key().public(), 0, Duration::from_secs(2), &mut Vec::new()).is_err());
    r.stop();
    k.stop();
    // A seeded copy: the seed comes first, then the records after it; a restore-shaped file.
    let hs = hashes(&j);
    for i in 36..=60 {
        j.lock().unwrap().push(("sp".into(), format!("batch {i}\n").into_bytes()));
    }
    let hs2 = hashes(&j);
    let snapshot: Vec<u8> = (0..70_000).map(|i| (i % 7) as u8).collect();
    let k = Keeper::start(&dir, vec![node_key().public()]);
    let r = checkpointed_sender(k.addr, &j, 50, Some(snapshot.clone()), true);
    assert!(k.wait_state(60, Duration::from_secs(10)));
    assert_eq!(hs[35], hashes(&j)[35]);
    let mut out = Vec::new();
    let got = uno_repl::fetch::fetch(&k.addr.to_string(), &PSK, STREAM, &node_key().public(), 0, Duration::from_secs(5), &mut out).unwrap();
    assert_eq!((got.records, got.seed, got.last, got.head), (10, Some(50), 60, hs2[60]));
    let f = dir.join("seeded.copy");
    std::fs::write(&f, &out).unwrap();
    let files = copy::source_files(&f).unwrap();
    let s = copy::scan_files(&files, Some((STREAM, &node_key().public()))).unwrap();
    assert_eq!((s.seed, s.last, s.records, s.cut), (Some((50, hs2[50])), 60, 10, None));
    assert_eq!(copy::seed_in(&files).unwrap().unwrap().snapshot, snapshot);
    // After the seed: no seed is sent.
    let mut out = Vec::new();
    let got = uno_repl::fetch::fetch(&k.addr.to_string(), &PSK, STREAM, &node_key().public(), 55, Duration::from_secs(5), &mut out).unwrap();
    assert_eq!((got.records, got.seed, got.last), (5, None, 60));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

fn key_of(n: u8) -> NodeKey {
    NodeKey::from_seed(&[n; 32])
}
