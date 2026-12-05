// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The keeper's scrub: a stream opened from its segments' sidecars is read whole in the
//! background — CRCs, the chain, the node's signatures — at a set rate; damage the sidecars hid
//! from the open is found, logged and repaired the way an open reading it would (cut there; the
//! node sends the rest again). Appends wait for it only while it notes what to read.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use uno_repl::chain::{self, Lsn};
use uno_repl::copy;
use uno_repl::recv::{self, Server};
use uno_repl::replicator::{self, Replicator, Source};
use uno_repl::sign::NodeKey;

const STREAM: &str = "node-scrub";
const PSK: [u8; 32] = [7; 32];

fn node_key() -> NodeKey {
    NodeKey::from_seed(&[1; 32])
}
fn keeper_key() -> NodeKey {
    NodeKey::from_seed(&[2; 32])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("uno-repl-scrub-{name}-{}", std::process::id()));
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
        cfg.segment_bytes = 2048;
        // No scrub unless a test asks for one.
        cfg.scrub_delay = Duration::from_secs(3600);
        cfg.scrub_every = None;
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
        until(Duration::from_secs(10), || self.server.state(STREAM).map(|(l, _)| l) == Some(lsn))
    }
    fn n(&self, c: &std::sync::atomic::AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
    /// `(scrubs done, damage found, copies repaired)`.
    fn scrubs(&self) -> (u64, u64, u64) {
        let s = &self.server;
        (self.n(&s.scrubs), self.n(&s.scrub_damage), self.n(&s.scrub_heals))
    }
}

/// Scrub right after an open, as fast as it goes.
fn scrub_now(cfg: &mut recv::Config) {
    cfg.scrub_delay = Duration::ZERO;
    cfg.scrub_rate = 1 << 40;
}

type Journal = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

fn source(j: &Journal) -> Source {
    let j = j.clone();
    Box::new(move |lsn| j.lock().unwrap().get(lsn as usize - 1).cloned())
}

fn hashes(j: &Journal) -> Vec<[u8; 32]> {
    let j = j.lock().unwrap();
    let mut v = vec![chain::GENESIS];
    for (i, (s, b)) in j.iter().enumerate() {
        let h = chain::batch_hash(v.last().unwrap(), i as Lsn + 1, s, b);
        v.push(h);
    }
    v
}

fn sender(addr: SocketAddr, j: &Journal) -> Replicator {
    let hs = hashes(j);
    let last = hs.len() as Lsn - 1;
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = true;
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    Replicator::start(cfg, last, hs[last as usize], source(j))
}

/// `n` batches of `size` bytes, through the sender; waits for the last ACK.
fn append(r: &Replicator, j: &Journal, n: usize, size: usize) -> Lsn {
    let mut last = 0;
    for _ in 0..n {
        let mut g = j.lock().unwrap();
        let i = g.len() + 1;
        let mut b = format!("batch {i}\n").into_bytes();
        b.resize(size.max(b.len()), b'.');
        r.reserve(b.len(), Duration::from_secs(5)).unwrap();
        g.push(("sp".into(), b.clone()));
        last = r.append("sp", &b);
    }
    r.wait(last, Duration::from_secs(10)).unwrap();
    last
}

fn copy_path(dir: &Path) -> PathBuf {
    dir.join(STREAM)
}

/// A copy of `n` batches of `size` bytes in `dir` (in 2 KiB segments), the keeper stopped.
fn build(dir: &Path, n: usize, size: usize) -> Journal {
    build_in(dir, n, size, 2048)
}

/// [`build`] in segments of `segment_bytes`.
fn build_in(dir: &Path, n: usize, size: usize, segment_bytes: u64) -> Journal {
    let j: Journal = Arc::new(Mutex::new(Vec::new()));
    let k = Keeper::start(dir, |c| c.segment_bytes = segment_bytes);
    let r = sender(k.addr, &j);
    append(&r, &j, n, size);
    r.stop();
    k.stop();
    j
}

fn verified(dir: &Path) -> copy::Scan {
    copy::verify(&copy_path(dir), STREAM, &node_key().public()).unwrap()
}

#[test]
fn damage_a_sidecar_vouches_for_is_found_and_the_copy_heals() {
    let dir = tmp("heal");
    let j = build(&dir, 120, 40);
    let segs = copy::segments(&copy_path(&dir)).unwrap();
    assert!(segs.len() > 4);
    // A flipped byte in the middle of a closed segment: its sidecar still fits (first and last
    // records intact), so an open does not see it.
    let mut x = std::fs::read(&segs[1]).unwrap();
    let mid = x.len() / 2;
    x[mid] ^= 1;
    std::fs::write(&segs[1], &x).unwrap();
    let k = Keeper::start(&dir, scrub_now);
    let r = sender(k.addr, &j);
    assert!(until(Duration::from_secs(10), || k.scrubs().2 == 1), "{:?}", k.scrubs());
    assert_eq!(k.scrubs(), (1, 1, 1));
    // Cut there; the node sent the rest again.
    assert!(k.at(120));
    let last = append(&r, &j, 5, 40);
    assert_eq!(last, 125);
    let s = verified(&dir);
    assert_eq!((s.records, s.last, s.cut), (125, 125, None));
    r.stop();
    k.stop();
    // The repaired copy opens from its sidecars and scrubs clean.
    let k = Keeper::start(&dir, scrub_now);
    let r = sender(k.addr, &j);
    assert!(until(Duration::from_secs(10), || k.scrubs().0 == 1));
    assert_eq!(k.scrubs(), (1, 0, 0));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A record whose CRC and chain hold but whose signature is not the node's: only the scrub's
/// signature check sees it (the open checks no signature).
#[test]
fn the_scrub_checks_the_node_signatures() {
    let dir = tmp("sig");
    let j = build(&dir, 120, 40);
    let segs = copy::segments(&copy_path(&dir)).unwrap();
    let recs: Vec<copy::Record> = copy::records_after(vec![segs[1].clone()], 0).collect();
    assert!(recs.len() >= 3);
    let mut bytes = std::fs::read(&segs[1]).unwrap();
    let off: usize = recs[..1].iter().map(|r| copy::encode_record(r.lsn, &r.prev, &r.space, &r.batch, &r.sig).len()).sum();
    let r1 = &recs[1];
    let forged = copy::encode_record(r1.lsn, &r1.prev, &r1.space, &r1.batch, &[0; 64]);
    bytes[off..off + forged.len()].copy_from_slice(&forged);
    std::fs::write(&segs[1], &bytes).unwrap();
    assert_eq!(copy::scan(&copy_path(&dir), None).unwrap().cut, None, "CRCs and the chain hold");
    let k = Keeper::start(&dir, scrub_now);
    let r = sender(k.addr, &j);
    assert!(until(Duration::from_secs(10), || k.scrubs().2 == 1), "{:?}", k.scrubs());
    assert_eq!(k.scrubs(), (1, 1, 1));
    // Cut at the forged record; the node sent its own again.
    assert!(k.at(120));
    let s = verified(&dir);
    assert_eq!((s.records, s.last, s.cut), (120, 120, None));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_scrub_is_paced() {
    let dir = tmp("pace");
    let j = build(&dir, 128, 16 << 10); // ~2 MiB
    let bytes = copy::scan(&copy_path(&dir), None).unwrap().good_bytes;
    let k = Keeper::start(&dir, |c| c.scrub_rate = 4_000_000);
    let r = sender(k.addr, &j);
    assert!(k.at(128));
    let t = Instant::now();
    k.server.scrub(STREAM);
    let slow = t.elapsed();
    assert_eq!(k.scrubs(), (1, 0, 0));
    let want = Duration::from_secs_f64(bytes as f64 / 4e6);
    eprintln!("scrub of {bytes} bytes at 4 MB/s: {slow:?} (want about {want:?})");
    assert!(slow >= want.mul_f64(0.9) && slow < want * 3 + Duration::from_secs(2), "{slow:?} for {want:?}");
    r.stop();
    k.stop();
    let k = Keeper::start(&dir, |c| c.scrub_rate = 1 << 40);
    let r = sender(k.addr, &j);
    assert!(k.at(128));
    let t = Instant::now();
    k.server.scrub(STREAM);
    let fast = t.elapsed();
    eprintln!("unpaced: {fast:?}");
    assert!(fast < slow / 2, "{fast:?} vs {slow:?}");
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Confirmations while a scrub reads the copy: it holds the stream's lock only to note what to
/// read. `SCRUB_BENCH_MB` (default 8) of copy, read at `SCRUB_BENCH_RATE` bytes/s (default 4 MB/s).
#[test]
fn appends_do_not_wait_for_a_scrub() {
    let mb: usize = std::env::var("SCRUB_BENCH_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
    let rate: u64 = std::env::var("SCRUB_BENCH_RATE").ok().and_then(|s| s.parse().ok()).unwrap_or(4_000_000);
    let dir = tmp("latency");
    let j = build_in(&dir, mb * 64, 16 << 10, 4 << 20);
    let k = Keeper::start(&dir, |c| {
        c.scrub_rate = rate;
        c.segment_bytes = 4 << 20;
    });
    let r = sender(k.addr, &j);
    let at = hashes(&j).len() as Lsn - 1;
    assert!(k.at(at));
    let lat = |n: usize| -> Vec<Duration> {
        (0..n)
            .map(|_| {
                let t = Instant::now();
                append(&r, &j, 1, 200);
                t.elapsed()
            })
            .collect()
    };
    let stats = |mut v: Vec<Duration>| {
        v.sort();
        (v[v.len() / 2], v[v.len() * 99 / 100], *v.last().unwrap())
    };
    let before = stats(lat(200));
    let server = k.server.clone();
    let scrub = std::thread::spawn(move || {
        let t = Instant::now();
        server.scrub(STREAM);
        t.elapsed()
    });
    std::thread::sleep(Duration::from_millis(50));
    let mut during = Vec::new();
    while !scrub.is_finished() {
        during.extend(lat(10));
    }
    let took = scrub.join().unwrap();
    assert_eq!(k.scrubs(), (1, 0, 0));
    // As long again without a scrub, for the tail the machine has anyway.
    let t = Instant::now();
    let mut after = Vec::new();
    while t.elapsed() < took {
        after.extend(lat(10));
    }
    let after = stats(after);
    let hold = k.n(&k.server.scrub_hold_us);
    let n = during.len();
    let during = stats(during);
    eprintln!("confirmations (median, p99, max): without a scrub {before:?}; during a {took:?} scrub of {mb} MiB at {rate} B/s ({n} of them) {during:?}; as long after it {after:?}; the scrub held the stream's lock at most {hold} µs");
    assert!(n >= 20, "{n}");
    assert!(hold < 20_000, "{hold} µs");
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A checkpointed sender: batches `1..=base` gone from its journal, a snapshot as of `base`.
fn seeding_sender(addr: SocketAddr, j: &Journal, base: Lsn, snapshot: Vec<u8>, seeds: bool) -> Replicator {
    let hs = hashes(j);
    let last = hs.len() as Lsn - 1;
    let mut cfg = replicator::Config::new(&addr.to_string(), PSK, node_key(), keeper_key().public(), STREAM);
    cfg.quiet = true;
    cfg.read_timeout = Duration::from_millis(500);
    cfg.backoff_max = Duration::from_millis(200);
    cfg.window = uno_repl::Window { max_entries: 8, max_bytes: 1 << 20, overflow: uno_repl::Overflow::Detach };
    let hs2 = hs.clone();
    cfg.anchor = Some(Box::new(move |k| (k >= base).then(|| (k, hs2[k as usize]))));
    if seeds {
        let h = hs[base as usize];
        cfg.seed = Some(Box::new(move || Some((base, h, snapshot.clone()))));
    }
    let src = source(j);
    Replicator::start(cfg, last, hs[last as usize], Box::new(move |lsn| if lsn > base { src(lsn) } else { None }))
}

/// A re-seed while a scrub reads the copy: the scrub stops (the files it reads are not the copy
/// any more), finds nothing, cuts nothing; the seeded copy is whole.
#[test]
fn a_reseed_during_a_scrub_stops_it() {
    let dir = tmp("reseed");
    let j = build(&dir, 20, 100);
    for i in 21..=50 {
        j.lock().unwrap().push(("sp".into(), format!("batch {i}\n").into_bytes()));
    }
    let k = Keeper::start(&dir, |c| c.scrub_rate = 1000); // ~4 s for the copy
    // A sender that cannot catch the keeper up opens the stream and gives up.
    let r = seeding_sender(k.addr, &j, 40, Vec::new(), false);
    assert!(until(Duration::from_secs(5), || k.server.state(STREAM).is_some()));
    r.stop();
    let server = k.server.clone();
    let scrub = std::thread::spawn(move || server.scrub(STREAM));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!scrub.is_finished());
    let snapshot: Vec<u8> = (0..800u32).map(|i| i as u8).collect(); // scrubbed in ~1 s below
    let r = seeding_sender(k.addr, &j, 40, snapshot, true);
    assert!(k.at(50));
    let t = Instant::now();
    scrub.join().unwrap();
    assert!(t.elapsed() < Duration::from_millis(500), "stopped at once, not read to the end");
    assert_eq!(k.scrubs(), (0, 0, 0));
    let s = verified(&dir);
    assert_eq!((s.seed.map(|x| x.0), s.last, s.cut), (Some(40), 50, None));
    // The seeded copy scrubs clean.
    k.server.scrub(STREAM);
    assert_eq!(k.scrubs(), (1, 0, 0));
    r.stop();
    k.stop();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn open_streams_are_scrubbed_again_and_again() {
    let dir = tmp("periodic");
    let j = build(&dir, 30, 100);
    let k = Keeper::start(&dir, |c| c.scrub_every = Some(Duration::from_millis(300)));
    let r = sender(k.addr, &j);
    assert!(k.at(30));
    assert!(until(Duration::from_secs(5), || k.scrubs().0 >= 3), "{:?}", k.scrubs());
    assert_eq!(k.scrubs().1, 0);
    r.stop();
    k.stop();
    // Stopped: no scrub goes on.
    let n = k_scrubs_after_stop(&dir, &j);
    assert_eq!(n, 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A keeper that scrubs at once, stopped before: none runs.
fn k_scrubs_after_stop(dir: &Path, j: &Journal) -> u64 {
    let k = Keeper::start(dir, |c| {
        c.scrub_delay = Duration::from_millis(300);
        c.scrub_rate = 1 << 40;
    });
    let r = sender(k.addr, j);
    assert!(k.at(30));
    r.stop();
    let server = k.server.clone();
    k.stop();
    std::thread::sleep(Duration::from_millis(600));
    server.scrubs.load(Ordering::Relaxed)
}
