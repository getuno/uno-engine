// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The copy's sidecars (`copy.NNNNNN.end`): a keeper's open reads only what no sidecar covers,
//! and comes to exactly what a full scan does — or, where a sidecar is missing, bad or stale,
//! reads the segment as before. The audit (`verify`) never uses them.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::Digest as _;
use uno_repl::chain::{self, Hash, Lsn};
use uno_repl::copy::{self, Copy, Scan, SegSummary};
use uno_repl::recv::{self, Server};
use uno_repl::replicator::{self, Replicator};
use uno_repl::sign::NodeKey;

const STREAM: &str = "sc";

fn key() -> NodeKey {
    NodeKey::from_seed(&[7; 32])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("uno-repl-sidecar-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Appends `n` signed records of `size` bytes (their content depends on `tag`), syncing every 7.
fn feed(c: &mut Copy, n: u64, size: usize, tag: u8) {
    for i in 0..n {
        let lsn = c.last() + 1;
        let batch: Vec<u8> = (0..size).map(|j| tag ^ (lsn as u8) ^ (j as u8)).collect();
        let prev = c.head();
        let hash = chain::batch_hash(&prev, lsn, "sp", &batch);
        c.append(lsn, &prev, &hash, "sp", &batch, &key().sign_append(STREAM, &hash)).unwrap();
        if i % 7 == 6 {
            c.sync().unwrap();
        }
    }
    c.sync().unwrap();
}

fn open(dir: &Path) -> (Copy, Scan) {
    let (mut c, s) = Copy::open(dir).unwrap();
    c.segment_bytes = 4096;
    c.checkpoint_bytes = 1 << 40; // the open segment's sidecar only when it is closed
    (c, s)
}

/// Damage done to a clone of a copy.
type Spoil<'a> = Box<dyn Fn(&Path) + 'a>;

type State = (Lsn, Hash, u64, u64, usize, u64, Option<(Lsn, Hash)>, bool);

/// What a scan says about the copy (not how it got there).
fn state(s: &Scan) -> State {
    (s.last, s.head, s.records, s.good_bytes, s.segments, s.last_good_bytes, s.seed, s.cut.is_some())
}

fn sidecars(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.contains(".end")).collect();
    v.sort();
    v
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()).map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap())).collect();
    v.sort();
    v
}

fn clone_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        if e.path().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// A copy of `segs`+ segments (4 KiB each) in `dir`.
fn build(dir: &Path, tag: u8) -> Copy {
    let (mut c, _) = open(dir);
    feed(&mut c, 60, 300, tag);
    assert!(copy::segments(dir).unwrap().len() >= 4);
    c
}

/// Opens `dir` the fast way and a clone of it the old way (every segment read): both must come
/// to the same copy, files and all (sidecars aside). Returns the fast scan.
fn same_as_full(dir: &Path, name: &str) -> Scan {
    let other = dir.with_file_name(format!("{}-full-{name}", dir.file_name().unwrap().to_string_lossy()));
    clone_dir(dir, &other);
    let (c, fast) = Copy::open(dir).unwrap();
    let (o, full) = Copy::open_full(&other).unwrap();
    assert_eq!(state(&fast), state(&full), "{name}");
    assert_eq!((c.last(), c.head(), c.records(), c.bytes()), (o.last(), o.head(), o.records(), o.bytes()), "{name}");
    let logs = |d: &Path| files(d).into_iter().filter(|(n, _)| n.ends_with(".log")).collect::<Vec<_>>();
    assert!(logs(dir) == logs(&other), "{name}: the segments differ after the open");
    assert_eq!(full.sidecars, 0);
    std::fs::remove_dir_all(&other).unwrap();
    fast
}

#[test]
fn a_reopen_reads_only_the_open_segment() {
    let dir = tmp("reopen");
    let c = build(&dir, 1);
    drop(c);
    let n = copy::segments(&dir).unwrap().len();
    // One sidecar per closed segment, written when it was closed.
    assert_eq!(sidecars(&dir).len(), n - 1, "{:?}", sidecars(&dir));
    let s = same_as_full(&dir, "plain");
    assert_eq!((s.sidecars, s.scanned), (n - 1, 1));
    assert_eq!(s.read_bytes, std::fs::metadata(copy::segments(&dir).unwrap().last().unwrap()).unwrap().len());
    // The open writes the open segment's sidecar (a checkpoint): the next open reads nothing.
    let (mut c, s) = open(&dir);
    assert_eq!((s.sidecars, s.scanned, s.read_bytes), (n, 0, 0));
    // The handle the fast open made goes on as one that read everything.
    feed(&mut c, 40, 300, 1);
    let (last, head) = (c.last(), c.head());
    drop(c);
    let s = same_as_full(&dir, "after more");
    assert_eq!((s.last, s.head, s.records, s.cut), (last, head, 100, None));
    assert_eq!(s.scanned, 1);
    let v = copy::verify(&dir, STREAM, &key().public()).unwrap();
    assert_eq!((v.last, v.head, v.cut, v.sidecars, v.scanned), (last, head, None, 0, copy::segments(&dir).unwrap().len()));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_open_segment_is_checkpointed_as_it_grows() {
    let dir = tmp("checkpoint");
    let (mut c, _) = Copy::open(&dir).unwrap();
    c.segment_bytes = 1 << 20;
    c.checkpoint_bytes = 2048;
    feed(&mut c, 50, 300, 3); // ~17 KiB, one segment
    let written = c.bytes();
    drop(c);
    assert_eq!(copy::segments(&dir).unwrap().len(), 1);
    let sum = SegSummary::read(&copy::segments(&dir).unwrap()[0]).unwrap();
    assert!(sum.len <= written && written - sum.len < 2048 + 7 * 400, "{sum:?} of {written}");
    let s = same_as_full(&dir, "checkpointed");
    assert_eq!((s.sidecars, s.scanned, s.read_bytes), (1, 1, written - sum.len));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_old_copy_without_sidecars_is_read_whole_once() {
    let dir = tmp("old");
    drop(build(&dir, 1));
    for n in sidecars(&dir) {
        std::fs::remove_file(dir.join(n)).unwrap();
    }
    let n = copy::segments(&dir).unwrap().len();
    let s = same_as_full(&dir, "old");
    assert_eq!((s.sidecars, s.scanned), (0, n));
    assert_eq!(sidecars(&dir).len(), n, "every segment has one now, the open one too");
    let (_, s) = open(&dir);
    assert_eq!((s.sidecars, s.scanned, s.read_bytes, s.cut), (n, 0, 0, None));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_bad_or_foreign_sidecar_is_never_trusted() {
    let base = tmp("bad");
    let a = base.join("a");
    let b = base.join("b");
    drop(build(&a, 1));
    drop(build(&b, 2)); // the same layout, other bytes
    let segs = copy::segments(&b).unwrap();
    let n = segs.len();
    let end = |i: usize| copy::sidecar_path(&segs[i]);
    let cases: Vec<(&str, Spoil<'_>)> = vec![
        ("flipped byte", Box::new(|d: &Path| {
            let p = d.join(end(1).file_name().unwrap());
            let mut x = std::fs::read(&p).unwrap();
            x[30] ^= 1;
            std::fs::write(&p, x).unwrap();
        })),
        ("torn", Box::new(|d: &Path| {
            let p = d.join(end(1).file_name().unwrap());
            let x = std::fs::read(&p).unwrap();
            std::fs::write(&p, &x[..10]).unwrap();
        })),
        ("another copy's, same length and start", Box::new(|d: &Path| {
            std::fs::copy(a.join(end(0).file_name().unwrap()), d.join(end(0).file_name().unwrap())).unwrap();
        })),
        ("another segment's", Box::new(|d: &Path| {
            std::fs::copy(d.join(end(1).file_name().unwrap()), d.join(end(2).file_name().unwrap())).unwrap();
        })),
        ("missing", Box::new(|d: &Path| std::fs::remove_file(d.join(end(1).file_name().unwrap())).unwrap())),
    ];
    for (name, spoil) in cases {
        let d = base.join(name.replace([' ', '\'', ','], "_"));
        clone_dir(&b, &d);
        spoil(&d);
        let s = same_as_full(&d, name);
        assert_eq!((s.sidecars, s.scanned, s.cut.is_none()), (n - 2, 2, true), "{name}: one closed segment and the open one read");
        // Written again, right: the next open reads nothing.
        let (_, s) = open(&d);
        assert_eq!((s.sidecars, s.read_bytes), (n, 0), "{name}");
    }
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_crash_around_a_roll_leaves_a_copy_that_opens_right() {
    let base = tmp("crash");
    let src = base.join("src");
    drop(build(&src, 1));
    let segs = copy::segments(&src).unwrap();
    let n = segs.len();
    // Closed, but its sidecar never made it to the disk.
    let d = base.join("no-sidecar");
    clone_dir(&src, &d);
    std::fs::remove_file(d.join(copy::sidecar_path(&segs[n - 2]).file_name().unwrap())).unwrap();
    let s = same_as_full(&d, "no sidecar");
    assert_eq!((s.sidecars, s.scanned), (n - 2, 2));
    // The sidecar is there, the next segment is not: the closed one is the open one again.
    let d = base.join("no-next");
    clone_dir(&src, &d);
    std::fs::remove_file(d.join(segs[n - 1].file_name().unwrap())).unwrap();
    let s = same_as_full(&d, "no next segment");
    assert_eq!((s.sidecars, s.scanned, s.read_bytes, s.segments), (n - 1, 0, 0, n - 1));
    let (mut c, _) = open(&d);
    feed(&mut c, 30, 300, 1);
    drop(c);
    assert_eq!(copy::verify(&d, STREAM, &key().public()).unwrap().cut, None);
    same_as_full(&d, "no next segment, then more");
    // A sidecar write cut short leaves its temporary file: removed, nothing else changes.
    let d = base.join("tmp-left");
    clone_dir(&src, &d);
    std::fs::write(d.join("copy.000001.end.tmp"), b"half").unwrap();
    let s = same_as_full(&d, "tmp left");
    assert_eq!(s.sidecars, n - 1);
    assert!(!d.join("copy.000001.end.tmp").exists());
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_torn_or_bad_tail_is_cut_as_before() {
    let base = tmp("tail");
    let src = base.join("src");
    let (mut c, _) = Copy::open(&src).unwrap();
    c.segment_bytes = 4096;
    c.checkpoint_bytes = 1024;
    feed(&mut c, 60, 300, 1);
    drop(c);
    drop(Copy::open(&src).unwrap()); // the open segment's sidecar covers all of it now
    let segs = copy::segments(&src).unwrap();
    let last = segs.last().unwrap().file_name().unwrap().to_owned();
    let good = std::fs::read(segs.last().unwrap()).unwrap();
    assert!(SegSummary::read(segs.last().unwrap()).is_some(), "the open segment has a checkpoint");
    // A torn record past the checkpoint.
    let d = base.join("torn");
    clone_dir(&src, &d);
    let mut torn = good.clone();
    torn.extend_from_slice(&good[..100]);
    std::fs::write(d.join(&last), &torn).unwrap();
    let s = same_as_full(&d, "torn");
    assert!(s.cut.is_some() && s.sidecars == segs.len());
    assert_eq!(std::fs::read(d.join(&last)).unwrap(), good);
    // Cut below the checkpoint (the file shorter than its sidecar says): read whole, cut there.
    let d = base.join("short");
    clone_dir(&src, &d);
    std::fs::write(d.join(&last), &good[..good.len() / 2 + 7]).unwrap(); // mid-record
    let s = same_as_full(&d, "short");
    assert!(s.cut.is_some() && s.sidecars == segs.len() - 1, "{s:?}");
    // A record past the checkpoint that does not chain on.
    let d = base.join("fork");
    clone_dir(&src, &d);
    let sum = SegSummary::read(segs.last().unwrap()).unwrap();
    let mut forked = good[..sum.len as usize].to_vec();
    forked.extend(copy::encode_record(sum.last + 1, &[9; 32], "sp", b"x", &[0; 64]));
    std::fs::write(d.join(&last), &forked).unwrap();
    let s = same_as_full(&d, "fork");
    assert_eq!((s.cut.is_some(), s.last, s.last_good_bytes), (true, sum.last, sum.len));
    // An empty open segment after a closed one whose next record does not chain.
    let d = base.join("empty-open");
    clone_dir(&src, &d);
    std::fs::write(d.join(&last), copy::encode_record(segs.len() as u64 * 1000, &[9; 32], "sp", b"x", &[0; 64])).unwrap();
    let _ = std::fs::remove_file(d.join(copy::sidecar_path(segs.last().unwrap()).file_name().unwrap()));
    let s = same_as_full(&d, "unchained open segment");
    assert_eq!((s.cut.is_some(), s.last_good_bytes), (true, 0));
    // The same with the open segment's old sidecar left there: it does not fit, and it goes.
    let d = base.join("empty-open-stale");
    clone_dir(&src, &d);
    std::fs::write(d.join(&last), copy::encode_record(segs.len() as u64 * 1000, &[9; 32], "sp", b"x", &[0; 64])).unwrap();
    let s = same_as_full(&d, "unchained open segment, stale sidecar");
    assert_eq!((s.cut.is_some(), s.last_good_bytes, s.sidecars), (true, 0, segs.len() - 1));
    assert!(!d.join(copy::sidecar_path(segs.last().unwrap()).file_name().unwrap()).exists());
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_cut_in_a_closed_segment_drops_the_later_ones_with_their_sidecars() {
    let dir = tmp("closed-cut");
    drop(build(&dir, 1));
    let segs = copy::segments(&dir).unwrap();
    let mut x = std::fs::read(&segs[1]).unwrap();
    let mid = x.len() / 2;
    x[mid] ^= 1;
    std::fs::write(&segs[1], &x).unwrap();
    std::fs::remove_file(copy::sidecar_path(&segs[1])).unwrap(); // an older keeper's copy
    let s = same_as_full(&dir, "closed cut");
    assert_eq!((s.cut.is_some(), s.segments), (true, 2));
    assert_eq!(copy::segments(&dir).unwrap().len(), 2);
    // Segment 0's sidecar stays; segment 1 (open now) has its checkpoint; none of a gone one.
    assert_eq!(sidecars(&dir), ["copy.000000.end", "copy.000001.end"]);
    let (_, s) = open(&dir);
    assert_eq!((s.cut, s.read_bytes), (None, 0));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn verify_still_finds_damage_a_sidecar_covers() {
    let dir = tmp("verify");
    drop(build(&dir, 1));
    let segs = copy::segments(&dir).unwrap();
    let mut x = std::fs::read(&segs[1]).unwrap();
    let mid = x.len() / 2;
    x[mid] ^= 1;
    std::fs::write(&segs[1], &x).unwrap();
    let (c, s) = open(&dir);
    assert_eq!((s.cut, s.records), (None, 60), "the open trusts the sidecar");
    drop(c);
    let v = copy::verify(&dir, STREAM, &key().public()).unwrap();
    assert!(v.cut.as_deref().is_some_and(|c| c.starts_with("copy.000001.log")), "{v:?}");
    assert!(copy::scan(&dir, None).unwrap().cut.is_some(), "scan (status) reads it all too");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_reseed_takes_the_sidecars_aside_and_the_seed_is_not_read_again() {
    let dir = tmp("reseed");
    let mut c = build(&dir, 1);
    let old = copy::segments(&dir).unwrap().len();
    let snapshot: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
    let (lsn, hash) = (c.last(), c.head());
    let digest: Hash = sha2::Sha256::digest(&snapshot).into();
    let sig = key().sign_seed(STREAM, lsn, &hash, snapshot.len() as u64, &digest);
    c.reseed(lsn, &hash, snapshot.len() as u64, &digest, &sig, &mut &snapshot[..]).unwrap();
    // The old segments and their sidecars side by side in stale-*/; the seed has its own.
    let stale = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).find(|p| p.is_dir()).unwrap();
    let names: Vec<String> = files(&stale).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names.iter().filter(|n| n.ends_with(".log")).count(), old);
    assert_eq!(names.iter().filter(|n| n.ends_with(".end")).count(), old - 1);
    assert_eq!(copy::scan_files(&copy::source_files(&stale).unwrap(), Some((STREAM, &key().public()))).unwrap().cut, None);
    assert_eq!(sidecars(&dir), ["copy.000000.end"]);
    drop(c);
    let s = same_as_full(&dir, "seed only");
    assert_eq!((s.seed, s.sidecars, s.read_bytes), (Some((lsn, hash)), 1, 0));
    // The seed segment is closed by the next record; later opens never read it.
    let (mut c, _) = open(&dir);
    feed(&mut c, 30, 300, 4);
    drop(c);
    let s = same_as_full(&dir, "seed and more");
    assert_eq!((s.seed, s.sidecars, s.records), (Some((lsn, hash)), copy::segments(&dir).unwrap().len() - 1, 30));
    let v = copy::verify(&dir, STREAM, &key().public()).unwrap();
    assert_eq!((v.cut, v.seed, v.records), (None, Some((lsn, hash)), 30));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// From a keeper's start to the node's first write confirmed: the stream is opened on the
/// node's connection. `(last, head)`: where the copy ends.
fn first_ack(base: &Path, last: Lsn, head: Hash) -> (Duration, Lsn, Hash) {
    let psk = [3u8; 32];
    let keeper = NodeKey::from_seed(&[8; 32]);
    let t0 = Instant::now();
    let mut cfg = recv::Config::new(psk, keeper.clone(), vec![key().public()], base.to_path_buf());
    cfg.quiet = false;
    let server = Server::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, st2) = (server.clone(), stop.clone());
    let th = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
    let b = format!("first write after {last}").into_bytes();
    let b2 = b.clone();
    let mut rc = replicator::Config::new(&addr.to_string(), psk, key(), keeper.public(), STREAM);
    rc.quiet = true;
    let r = Replicator::start(rc, last, head, Box::new(move |l| (l == last + 1).then(|| ("sp".to_string(), b2.clone()))));
    r.reserve(b.len(), Duration::from_secs(5)).unwrap();
    let lsn = r.append("sp", &b);
    r.wait(lsn, Duration::from_secs(120)).unwrap();
    let took = t0.elapsed();
    let (l, h) = (r.last(), r.head());
    r.stop();
    stop.store(true, Ordering::Relaxed);
    th.join().unwrap();
    (took, l, h)
}

/// A measurement on this host (release): the keeper's open of a large copy with and without
/// sidecars, and from a keeper's start to the node's first write confirmed. `SIDECAR_BENCH_MB`
/// (default 200) of records after a seed of a quarter of that (at most 1 GiB), in 64 MiB
/// segments, under `SIDECAR_BENCH_DIR` (default the system temp dir); `SIDECAR_BENCH_OBJECTS`
/// (default 2000) files in `history/` (what the keeper counts at open).
#[test]
#[ignore = "a measurement, not a check"]
fn open_time_of_a_large_copy() {
    let mb: u64 = std::env::var("SIDECAR_BENCH_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(200);
    let objects: u64 = std::env::var("SIDECAR_BENCH_OBJECTS").ok().and_then(|s| s.parse().ok()).unwrap_or(2000);
    let root = std::env::var("SIDECAR_BENCH_DIR").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    let base = root.join(format!("uno-repl-sidecar-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dir = base.join(STREAM);
    let (mut c, _) = Copy::open(&dir).unwrap();
    let seed_len = ((mb << 20) / 4).min(copy::MAX_SEED);
    let snapshot: Vec<u8> = (0..seed_len).map(|i| (i * 31) as u8).collect();
    let digest: Hash = sha2::Sha256::digest(&snapshot).into();
    let hash = [5; 32];
    c.reseed(1000, &hash, seed_len, &digest, &key().sign_seed(STREAM, 1000, &hash, seed_len, &digest), &mut &snapshot[..]).unwrap();
    drop(snapshot);
    let t = Instant::now();
    let batch: Vec<u8> = (0..64 * 1024).map(|i| i as u8).collect();
    let n = (mb << 20) / batch.len() as u64;
    for i in 0..n {
        let lsn = c.last() + 1;
        let prev = c.head();
        let h = chain::batch_hash(&prev, lsn, "sp", &batch);
        c.append(lsn, &prev, &h, "sp", &batch, &[0; 64]).unwrap();
        if i % 16 == 15 {
            c.sync().unwrap();
        }
    }
    c.sync().unwrap();
    let bytes = c.bytes();
    drop(c);
    let hist = dir.join("history").join("sp");
    std::fs::create_dir_all(&hist).unwrap();
    for i in 0..objects {
        std::fs::write(hist.join(format!("obj-{i:06}")), [0u8; 512]).unwrap();
    }
    eprintln!("built {} MiB (seed {} MiB) in {} segments in {:?}; {objects} files in history/", bytes >> 20, seed_len >> 20, copy::segments(&dir).unwrap().len(), t.elapsed());
    let best = |f: &dyn Fn() -> Scan| (0..3).map(|_| f()).min_by_key(|s| s.took).unwrap();
    let fast = best(&|| Copy::open(&dir).unwrap().1);
    eprintln!("open with sidecars: {:?} ({} from sidecars, {} read, {} bytes read)", fast.took, fast.sidecars, fast.scanned, fast.read_bytes);
    let (took, last, head) = first_ack(&base, fast.last, fast.head);
    eprintln!("keeper start -> first write confirmed, with sidecars: {took:?}");
    let (took2, _, _) = first_ack(&base, last, head);
    eprintln!("again: {took2:?}");
    // As before this change: every segment read (the sidecars written again each time).
    let drop_sidecars = || {
        for n in sidecars(&dir) {
            std::fs::remove_file(dir.join(n)).unwrap();
        }
    };
    let full = best(&|| {
        drop_sidecars();
        Copy::open(&dir).unwrap().1
    });
    eprintln!("open without sidecars (every segment read): {:?} ({} bytes read)", full.took, full.read_bytes);
    drop_sidecars();
    let (took3, _, _) = first_ack(&base, full.last, full.head);
    eprintln!("keeper start -> first write confirmed, without sidecars: {took3:?}");
    assert_eq!((fast.records + 2, fast.seed), (full.records, full.seed));
    std::fs::remove_dir_all(&base).unwrap();
}
