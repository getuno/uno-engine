// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The keeper's copy with its sidecars (`copy.NNNNNN.end`):
//! a copy built as the keeper builds it — small segments, a seed or not, checkpoints of the open
//! segment, reopens on the way (old sidecars kept aside) — then damaged as the fuzzer says:
//! sidecars flipped, forged with a good CRC (any field), swapped between segments, an old one put
//! back, deleted, replaced by any bytes, a half-written one left; segments cut, grown with junk or
//! with a record that continues the chain, deleted, a bit flipped in them.
//!
//! Checked: no panic and no error where the full scan has none. Where no bit of a segment was
//! flipped, `Copy::open` (sidecars trusted where they fit) comes to exactly what `Copy::open_full`
//! (every segment read) of the same files does — the state, the handle and the segments after the
//! open — and so does the next open. Where a bit was flipped inside what a sidecar vouches for
//! (by design not looked for at open), the scrub (`scrub_files`) finds the damage, and the cut a
//! keeper makes then (`recv.rs` `repair`) leaves the copy a full scan would.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sha2::Digest as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use uno_repl::chain::{self, Hash, Lsn, GENESIS};
use uno_repl::copy::{self, Copy, Scan};

const END_LEN: usize = 161;

struct In<'a>(&'a [u8]);
impl In<'_> {
    fn u8(&mut self) -> u8 {
        let Some((&b, rest)) = self.0.split_first() else { return 0 };
        self.0 = rest;
        b
    }
    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    fn u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        for x in &mut b {
            *x = self.u8();
        }
        u64::from_le_bytes(b)
    }
    fn take(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a.to_vec()
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// A sidecar's fields, as `SegSummary` lays them out (its doc comment and `encode`).
#[derive(Clone, Debug)]
struct End {
    seg: u64,
    len: u64,
    from: (Lsn, Hash),
    last: Lsn,
    head: Hash,
    records: u64,
    last_off: u64,
    seed: Option<(Lsn, Hash)>,
}

impl End {
    fn parse(b: &[u8]) -> Option<End> {
        if b.len() != END_LEN {
            return None;
        }
        let u = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let h = |at: usize| -> Hash { b[at..at + 32].try_into().unwrap() };
        Some(End { seg: u(4), len: u(12), from: (u(20), h(28)), last: u(60), head: h(68), records: u(100), last_off: u(108), seed: (b[116] == 1).then(|| (u(117), h(125))) })
    }

    fn encode(&self, flag: u8) -> Vec<u8> {
        let mut out = b"UE\x01\x00".to_vec();
        for x in [self.seg, self.len, self.from.0] {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out.extend_from_slice(&self.from.1);
        out.extend_from_slice(&self.last.to_le_bytes());
        out.extend_from_slice(&self.head);
        out.extend_from_slice(&self.records.to_le_bytes());
        out.extend_from_slice(&self.last_off.to_le_bytes());
        let (sl, sh) = self.seed.unwrap_or((0, [0; 32]));
        out.push(if self.seed.is_some() { 1 } else { flag });
        out.extend_from_slice(&sl.to_le_bytes());
        out.extend_from_slice(&sh);
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(out.len(), END_LEN);
        out
    }
}

/// One record put in the copy: its segment, offset, end, lsn and chain.
#[derive(Clone, Copy, Debug)]
struct At {
    seg: u64,
    off: u64,
    end: u64,
    lsn: Lsn,
    hash: Hash,
}

type State = (Lsn, Hash, u64, u64, usize, u64, Option<(Lsn, Hash)>, bool);

fn state(s: &Scan) -> State {
    (s.last, s.head, s.records, s.good_bytes, s.segments, s.last_good_bytes, s.seed, s.cut.is_some())
}

fn logs(d: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d).unwrap().flatten().filter(|e| e.path().is_file()).map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())).filter(|(n, _)| n.ends_with(".log")).map(|(n, p)| (n, std::fs::read(p).unwrap())).collect();
    v.sort();
    v
}

fn clone_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        if e.path().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn seg_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("copy.{n:06}.log"))
}

static RUN: AtomicU64 = AtomicU64::new(0);

/// A fresh directory for one run (tmpfs where there is one), gone at the end of it.
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Tmp {
        let base = if Path::new("/dev/shm").is_dir() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
        let d = base.join(format!("uno-repl-fuzz-{}-{}", std::process::id(), RUN.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sig(lsn: Lsn) -> [u8; 64] {
    [lsn as u8; 64]
}

fn add(c: &mut Copy, ats: &mut Vec<At>, size: usize, tag: u8) {
    let lsn = c.last() + 1;
    let batch: Vec<u8> = (0..size).map(|j| tag ^ (lsn as u8) ^ (j as u8)).collect();
    let prev = c.head();
    let hash = chain::batch_hash(&prev, lsn, "sp", &batch);
    c.append(lsn, &prev, &hash, "sp", &batch, &sig(lsn)).unwrap();
    let n = copy::encode_record(lsn, &prev, "sp", &batch, &sig(lsn)).len() as u64;
    let end = c.segment_len();
    ats.push(At { seg: c.segment(), off: end - n, end, lsn, hash });
}

fn open(dir: &Path, seg: u64, ck: u64) -> std::io::Result<(Copy, Scan)> {
    let (mut c, s) = Copy::open(dir)?;
    c.segment_bytes = seg;
    c.checkpoint_bytes = ck;
    Ok((c, s))
}

fuzz_target!(|data: &[u8]| {
    let mut i = In(data);
    let tmp = Tmp::new();
    let a = tmp.0.join("a");
    let b = tmp.0.join("b");

    // --- the copy, as a keeper writes it
    let seg_bytes = 512 + i.u8() as u64 * 32;
    let ck = match i.u8() % 3 {
        0 => 1 << 40, // the open segment's sidecar only when it is closed
        1 => 256 + i.u8() as u64 * 16,
        _ => 1,
    };
    let n_recs = (i.u8() % 64) as usize;
    let size = 1 + i.u8() as usize * 2;
    let flags = i.u8();
    let (mut c, _) = open(&a, seg_bytes, ck).unwrap();
    let mut ats: Vec<At> = Vec::new();
    if flags & 1 != 0 {
        // a seed first (a re-seed of an empty copy)
        let snapshot: Vec<u8> = (0..(i.u16() % 3000) as u32).map(|x| x as u8).collect();
        let lsn = 1 + i.u8() as u64;
        let hash: Hash = sha2::Sha256::digest([lsn as u8]).into();
        let digest: Hash = sha2::Sha256::digest(&snapshot).into();
        c.reseed(lsn, &hash, snapshot.len() as u64, &digest, &[1; 64], &mut &snapshot[..]).unwrap();
        // the stale-*/ it made: out of the way (an open ignores directories)
        for e in std::fs::read_dir(&a).unwrap().flatten() {
            if e.path().is_dir() {
                std::fs::remove_dir_all(e.path()).unwrap();
            }
        }
    }
    let mut kept: Vec<(u64, Vec<u8>)> = Vec::new();
    for k in 0..n_recs {
        add(&mut c, &mut ats, size + (k * 37) % (size + 1), flags);
        let w = i.u8();
        if w & 3 == 0 {
            c.sync().unwrap();
        }
        if w & 0x1c == 0 {
            // the keeper stops and starts again: the sidecars of the moment kept aside
            c.sync().unwrap();
            drop(c);
            for e in std::fs::read_dir(&a).unwrap().flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if let Some(n) = name.strip_prefix("copy.").and_then(|r| r.strip_suffix(".end")).and_then(|n| n.parse().ok()) {
                    kept.push((n, std::fs::read(e.path()).unwrap()));
                }
            }
            let (c2, s) = open(&a, seg_bytes, ck).unwrap();
            assert!(s.cut.is_none(), "a copy as written opens whole: {:?}", s.cut);
            c = c2;
        }
    }
    c.sync().unwrap();
    let written = (c.last(), c.head(), c.records());
    drop(c);
    let s = copy::scan(&a, None).unwrap();
    assert_eq!((s.last, s.head, s.records, s.cut.is_none()), (written.0, written.1, written.2, true), "the copy as written scans whole");

    // --- the damage
    let segs = || copy::segments(&a).unwrap();
    let mut rot = false;
    for _ in 0..1 + i.u8() % 6 {
        if i.done() {
            break;
        }
        let op = i.u8();
        let list = segs();
        if list.is_empty() {
            break;
        }
        let pick = |x: u8| list[x as usize % list.len()].clone();
        let p = pick(i.u8());
        let end = copy::sidecar_path(&p);
        match op % 12 {
            // a sidecar: a bit flipped
            0 => {
                if let Ok(mut v) = std::fs::read(&end) {
                    if !v.is_empty() {
                        let at = i.u16() as usize % v.len();
                        v[at] ^= 1 << (i.u8() % 8);
                        std::fs::write(&end, v).unwrap();
                    }
                }
            }
            // forged, its CRC good: one field off
            1 | 2 => {
                if let Some(mut e) = std::fs::read(&end).ok().and_then(|v| End::parse(&v)) {
                    let d = match i.u8() % 4 {
                        0 => 1u64,
                        1 => u64::MAX,
                        2 => i.u16() as u64,
                        _ => i.u64(),
                    };
                    let mut flag = 0;
                    match i.u8() % 11 {
                        0 => e.seg = e.seg.wrapping_add(d),
                        1 => e.len = e.len.wrapping_add(d),
                        2 => e.from.0 = e.from.0.wrapping_add(d),
                        3 => e.from.1[d as usize % 32] ^= 1,
                        4 => e.last = e.last.wrapping_add(d),
                        5 => e.head[d as usize % 32] ^= 1,
                        6 => e.records = e.records.wrapping_add(d),
                        7 => e.last_off = e.last_off.wrapping_add(d),
                        8 => e.seed = match e.seed {
                            Some(_) => None,
                            None => Some((e.from.0, e.from.1)),
                        },
                        9 => flag = 2 + (d as u8 % 254),
                        _ => {
                            // a prefix of the segment, its numbers consistent: a checkpoint
                            let mine: Vec<&At> = ats.iter().filter(|x| seg_path(&a, x.seg) == p && x.end <= e.len).collect();
                            if let Some(lastr) = mine.get(d as usize % mine.len().max(1)) {
                                let k = mine.iter().position(|x| x.lsn == lastr.lsn).unwrap() as u64 + 1;
                                e.len = lastr.end;
                                e.last = lastr.lsn;
                                e.head = lastr.hash;
                                e.last_off = lastr.off;
                                e.records = k;
                            }
                        }
                    }
                    std::fs::write(&end, e.encode(flag)).unwrap();
                }
            }
            // another segment's sidecar, or one of an earlier moment
            3 => {
                let q = copy::sidecar_path(&pick(i.u8()));
                if let Ok(v) = std::fs::read(&q) {
                    std::fs::write(&end, v).unwrap();
                }
            }
            4 => {
                if !kept.is_empty() {
                    let (_, v) = &kept[i.u8() as usize % kept.len()];
                    std::fs::write(&end, v).unwrap();
                }
            }
            5 => {
                let _ = std::fs::remove_file(&end);
            }
            // any bytes, of a sidecar's length or not
            6 => {
                let n = if i.u8() & 1 == 0 { END_LEN } else { i.u8() as usize };
                let v = i.take(n);
                std::fs::write(&end, v).unwrap();
                if i.u8() & 1 == 0 {
                    std::fs::write(end.with_extension("end.tmp"), b"half").unwrap();
                }
            }
            // a segment: cut
            7 => {
                let len = std::fs::metadata(&p).unwrap().len();
                let at = match i.u8() % 3 {
                    0 if len > 0 => len - 1 - (i.u8() as u64 % len),
                    1 => {
                        // at a record's boundary
                        let mine: Vec<&At> = ats.iter().filter(|x| seg_path(&a, x.seg) == p).collect();
                        mine.get(i.u8() as usize % mine.len().max(1)).map_or(0, |x| x.off)
                    }
                    _ => 0,
                };
                let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
                f.set_len(at.min(len)).unwrap();
            }
            // grown: junk, or a record that continues its chain
            8 => {
                let mut v = std::fs::read(&p).unwrap();
                if i.u8() & 1 == 0 {
                    let n = 1 + i.u8() as usize;
                    v.extend_from_slice(&i.take(n));
                } else {
                    let last = ats.iter().filter(|x| seg_path(&a, x.seg) == p && x.end <= v.len() as u64).last().copied();
                    let (lsn, prev) = last.map_or((1, GENESIS), |x| (x.lsn + 1, x.hash));
                    let n = 1 + i.u8() as usize;
                    let batch = i.take(n);
                    v.extend_from_slice(&copy::encode_record(lsn, &prev, "sp", &batch, &sig(lsn)));
                }
                std::fs::write(&p, v).unwrap();
            }
            9 => {
                std::fs::remove_file(&p).unwrap();
            }
            // a bit flipped in a segment
            _ => {
                let mut v = std::fs::read(&p).unwrap();
                if !v.is_empty() {
                    let at = (i.u16() as usize * 7 + i.u8() as usize) % v.len();
                    v[at] ^= 1 << (i.u8() % 8);
                    std::fs::write(&p, v).unwrap();
                    rot = true;
                }
            }
        }
    }

    // --- the open that trusts the sidecars, and a full scan of the same files
    clone_dir(&a, &b);
    let fast = Copy::open(&a);
    let full = Copy::open_full(&b);
    let (fc, fs, oc, os) = match (fast, full) {
        (Ok((fc, fs)), Ok((oc, os))) => (fc, fs, oc, os),
        (Err(_), Err(_)) => return,
        (f, o) => panic!("open {:?}, open_full {:?}", f.err(), o.err()),
    };
    assert_eq!(os.sidecars, 0);
    if std::env::var_os("FUZZ_DEBUG").is_some() {
        eprintln!("written {written:?}; segments {}; open: sidecars {} scanned {} {:?}; full {:?}; rot {rot}", segs().len(), fs.sidecars, fs.scanned, state(&fs), state(&os));
    }
    let same = state(&fs) == state(&os) && (fc.last(), fc.head(), fc.records(), fc.bytes()) == (oc.last(), oc.head(), oc.records(), oc.bytes()) && logs(&a) == logs(&b);
    if !rot {
        assert_eq!(state(&fs), state(&os), "open vs full scan (sidecars {}, scanned {}): {:?} / {:?}", fs.sidecars, fs.scanned, fs.cut, os.cut);
        assert!(same, "the handles or the segments after the open differ");
    }
    let open_state = state(&fs);
    drop((fc, oc));
    if same {
        // the next open: the same, whatever sidecars the first wrote
        let (c2, s2) = Copy::open(&a).unwrap();
        let mut want = open_state;
        want.7 = false; // the cut, if any, is made
        let mut got = state(&s2);
        got.7 = s2.cut.is_some();
        assert_eq!((got.0, got.1, got.2, got.3, got.6, got.7), (want.0, want.1, want.2, want.3, want.6, want.7), "a reopen comes to the same copy");
        drop(c2);
        return;
    }
    // rot inside what a sidecar vouched for: the open trusted it; the scrub reads it all
    let files = copy::segments(&a).unwrap();
    let last_len = files.last().map_or(0, |p| std::fs::metadata(p).unwrap().len());
    let scan = copy::scrub_files(&files, last_len, None, &mut |_| true).unwrap().expect("not stopped");
    let bad = match &scan.cut {
        Some(_) => Some((scan.segments - 1, scan.last_good_bytes)),
        None if (scan.last, scan.head) != (open_state.0, open_state.1) => Some((files.len() - 1, last_len)),
        None => None,
    };
    let Some((k, at)) = bad else {
        panic!("the open trusted damage the scrub does not see: open {open_state:?}, full {:?}", state(&os));
    };
    // the keeper's cut (recv.rs `repair`)
    let from = &files[k..];
    for p in from.iter().rev() {
        let _ = std::fs::remove_file(copy::sidecar_path(p));
        if p != &from[0] {
            std::fs::remove_file(p).unwrap();
        }
    }
    let f = std::fs::OpenOptions::new().write(true).open(&from[0]).unwrap();
    if f.metadata().unwrap().len() > at {
        f.set_len(at).unwrap();
    }
    drop(f);
    let (c3, s3) = Copy::open(&a).unwrap();
    let (o3, s4) = Copy::open_full(&b).unwrap();
    assert_eq!((s3.last, s3.head, s3.records, s3.good_bytes, s3.seed), (s4.last, s4.head, s4.records, s4.good_bytes, s4.seed), "cut where the scrub found it: the copy a full scan leaves");
    assert!(logs(&a) == logs(&b), "the segments after the cut");
    drop((c3, o3));
});
