// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The write fault bench of M1_SPEC §18: random workloads over [`FaultyBlockDevice`] with
//! crashes at random device operations (inside appends, flushes, checkpoints, superblock
//! updates and recovery itself), power cuts that lose / tear / garble / reorder un-flushed
//! blocks, and, in some runs, bit flips in live segments, a CHECKPOINT block, a superblock or
//! a mirror slot. After every recovery the replayed state is checked against a model.
//!
//! Expectation: recovery to at least the last acknowledged LSN with exactly the data appended,
//! or an explicit error. Crash-only runs must never end in an error.

use alloc::vec::Vec;

use crate::dev::{BLOCK, BlockDevice, DevError};
use crate::faulty::FaultyBlockDevice;
use crate::log::{Entry, Error, FormatOptions, Log, ReplayError};
use crate::rng::Rng;

#[cfg(feature = "std")]
macro_rules! trace { ($($a:tt)*) => { if std::env::var_os("UNO_STORE_TRACE").is_some() { std::eprintln!($($a)*); } } }
#[cfg(not(feature = "std"))]
macro_rules! trace { ($($a:tt)*) => {} }

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub runs: u64,
    pub crash_only_runs: u64,
    pub flip_runs: u64,
    /// Recovered to >= the acknowledged LSN with the exact data.
    pub ok: u64,
    /// Explicit error in a run with bit flips (allowed).
    pub flip_explicit_errors: u64,
    /// Explicit error without bit flips (must be 0).
    pub crash_explicit_errors: u64,
    /// Fewer LSNs than acknowledged, no error (must be 0).
    pub silent_loss: u64,
    /// Data differs from what was appended, no error (must be 0).
    pub silent_corrupt: u64,
    /// An unexpected error kind (harness or log bug; must be 0).
    pub unexpected: u64,
    pub recoveries: u64,
    pub crashes: u64,
    pub crashes_in_open: u64,
    pub clean_restarts: u64,
    pub appends: u64,
    pub flushes: u64,
    pub checkpoints: u64,
    pub mirror_repairs: u64,
    pub fallbacks: u64,
    pub blocks_lost: u64,
    pub blocks_torn: u64,
    pub blocks_garbage: u64,
    pub blocks_persisted: u64,
    pub flips_superblock: u64,
    pub flips_mirror: u64,
    pub flips_checkpoint: u64,
    pub flips_segment: u64,
    pub first_failure_seed: Option<u64>,
    /// The first unexpected error, for debugging.
    pub first_unexpected: Option<Error>,
    /// The first silent loss: (recovered end lsn, acknowledged lsn, flipped lba or u64::MAX).
    pub first_loss: Option<(u64, u64, u64)>,
    last_flip: u64,
}

impl Stats {
    pub fn failures(&self) -> u64 {
        self.crash_explicit_errors + self.silent_loss + self.silent_corrupt + self.unexpected
    }
}

/// Runs `runs` independent runs; run `i` uses seed `seed + i`.
pub fn run(seed: u64, runs: u64, flip_percent: u64) -> Stats {
    let mut st = Stats::default();
    for i in 0..runs {
        let before = st.failures();
        run_one(seed.wrapping_add(i), flip_percent, &mut st);
        if st.failures() > before && st.first_failure_seed.is_none() {
            st.first_failure_seed = Some(seed.wrapping_add(i));
        }
    }
    st
}

fn mix(h: u64, lsn: u64, data: &[u8]) -> u64 {
    let mut x = h ^ lsn.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for &b in data {
        x = (x ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    x ^= data.len() as u64;
    x = (x ^ (x >> 31)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^ (x >> 29)
}

fn payload(lsn: u64, epoch_salt: u64, len: usize) -> Vec<u8> {
    let mut v = alloc::vec![0u8; len];
    Rng::new(lsn ^ epoch_salt.rotate_left(17)).fill(&mut v);
    v
}

struct Model {
    /// (lsn, hash after this commit), increasing lsn.
    commits: Vec<(u64, u64)>,
    acked: u64,
}

impl Model {
    fn at(&self, lsn: u64) -> (u64, u64, u64) {
        // (last commit lsn <= lsn, hash, count)
        let n = self.commits.partition_point(|(l, _)| *l <= lsn);
        if n == 0 { (0, 0, 0) } else { (self.commits[n - 1].0, self.commits[n - 1].1, n as u64) }
    }
    fn hash(&self) -> u64 {
        self.commits.last().map(|c| c.1).unwrap_or(0)
    }
}

fn view(m: &Model, snap_lsn: u64, filler: usize) -> Vec<u8> {
    let (last, h, n) = m.at(snap_lsn);
    let mut v = Vec::with_capacity(40 + filler);
    v.extend_from_slice(&snap_lsn.to_le_bytes());
    v.extend_from_slice(&last.to_le_bytes());
    v.extend_from_slice(&h.to_le_bytes());
    v.extend_from_slice(&n.to_le_bytes());
    v.extend_from_slice(&(filler as u64).to_le_bytes());
    let mut f = alloc::vec![0u8; filler];
    Rng::new(h ^ snap_lsn).fill(&mut f);
    v.extend_from_slice(&f);
    v
}

enum Verdict {
    Ok,
    Explicit,
    SilentLoss,
    SilentCorrupt,
    Unexpected,
    /// The device died during recovery (an armed crash): cut power and recover again.
    Crashed,
}

/// Opens, replays, checks against the model; on success resets the model to what was recovered.
fn recover<'a>(dev: &'a mut FaultyBlockDevice, m: &mut Model, st: &mut Stats) -> (Verdict, Option<Log<&'a mut FaultyBlockDevice>>) {
    let mut log = match Log::open(&mut *dev) {
        Ok(l) => l,
        Err(Error::Corrupt { .. }) | Err(Error::NoSuperblock) => return (Verdict::Explicit, None),
        Err(Error::Io(DevError::Dead)) => return (Verdict::Crashed, None),
        Err(e) => {
            st.first_unexpected.get_or_insert(e);
            return (Verdict::Unexpected, None);
        }
    };
    st.recoveries += 1;
    let r = *log.recovery();
    trace!("[fb] recover: end {} epoch {} ckpt {:?} repaired {} fell_back {} (model acked {})", r.end_lsn, r.epoch, r.checkpoint, r.mirror_repaired, r.fell_back, m.acked);
    if r.mirror_repaired {
        st.mirror_repairs += 1;
    }
    if r.fell_back {
        st.fallbacks += 1;
    }
    let mut snap = Vec::new();
    let mut snap_total = None;
    let mut h = 0u64;
    let mut n = 0u64;
    let mut last = 0u64;
    let mut bad = false;
    let res = log.replay(|e| -> Result<(), ()> {
        match e {
            Entry::Snapshot { lsn, offset, total, data } => {
                if offset != snap.len() as u64 {
                    return Err(());
                }
                snap.extend_from_slice(data);
                snap_total = Some((lsn, total));
                if snap.len() as u64 == total {
                    if snap.len() < 40 || u64::from_le_bytes(snap[0..8].try_into().unwrap()) != lsn {
                        return Err(());
                    }
                    last = u64::from_le_bytes(snap[8..16].try_into().unwrap());
                    h = u64::from_le_bytes(snap[16..24].try_into().unwrap());
                    n = u64::from_le_bytes(snap[24..32].try_into().unwrap());
                    let fl = u64::from_le_bytes(snap[32..40].try_into().unwrap()) as usize;
                    let mut f = alloc::vec![0u8; fl];
                    Rng::new(h ^ lsn).fill(&mut f);
                    if snap.len() != 40 + fl || snap[40..] != f[..] {
                        return Err(());
                    }
                }
            }
            Entry::Commit { lsn, data } => {
                if lsn <= last {
                    return Err(());
                }
                h = mix(h, lsn, data);
                n += 1;
                last = lsn;
            }
        }
        Ok(())
    });
    match res {
        Ok(()) => {}
        Err(ReplayError::Visitor(())) => bad = true,
        Err(ReplayError::Log(Error::Corrupt { .. })) => return (Verdict::Explicit, None),
        Err(ReplayError::Log(Error::Io(DevError::Dead))) => return (Verdict::Crashed, None),
        Err(ReplayError::Log(e)) => {
            st.first_unexpected.get_or_insert(e);
            return (Verdict::Unexpected, None);
        }
    }
    if let Some((_, total)) = snap_total {
        if snap.len() as u64 != total {
            bad = true;
        }
    }
    if r.end_lsn < m.acked {
        st.first_loss.get_or_insert((r.end_lsn, m.acked, st.last_flip));
        return (Verdict::SilentLoss, None);
    }
    let (ml, mh, mn) = m.at(last);
    if bad || ml != last || mh != h || mn != n {
        return (Verdict::SilentCorrupt, None);
    }
    // The recovered history is the truth from now on; all of it is durable.
    m.commits.truncate(mn as usize);
    m.acked = log.durable_lsn();
    (Verdict::Ok, Some(log))
}

fn run_one(seed: u64, flip_percent: u64, st: &mut Stats) {
    let mut rng = Rng::new(seed);
    st.runs += 1;
    let seg_blocks = rng.range(4, 16) as u32;
    let mirror_blocks = rng.range(4, 12) as u32;
    let seg_count = rng.range(5, 12);
    let blocks = 2 + 2 * mirror_blocks as u64 + seg_count * seg_blocks as u64;
    let mut dev = FaultyBlockDevice::new(blocks, seed ^ 0xD15C);
    let mut uuid = [0u8; 16];
    rng.fill(&mut uuid);
    let opts = FormatOptions { disk_uuid: uuid, node_uuid: [7; 16], seg_blocks, mirror_blocks };
    let flips = rng.chance(flip_percent, 100);
    st.last_flip = u64::MAX;
    if flips {
        st.flip_runs += 1;
    } else {
        st.crash_only_runs += 1;
    }
    let mut m = Model { commits: Vec::new(), acked: 0 };
    if Log::format(&mut dev, opts).is_err() {
        st.unexpected += 1;
        return;
    }
    let cycles = rng.range(1, 4);
    let seg_data = (seg_blocks as usize - 1) * BLOCK;
    for cycle in 0..cycles {
        let last_cycle = cycle + 1 == cycles;
        // Recover (sometimes crashing inside recovery first).
        if cycle > 0 && rng.chance(1, 5) {
            dev.crash_after(rng.below(40));
            let r = Log::open(&mut dev).map(|_| ());
            if dev.is_dead() || r.is_err() {
                st.crashes_in_open += 1;
                cut(&mut dev, st);
            } else {
                dev.power_cut();
            }
        }
        let (v, log) = recover(&mut dev, &mut m, st);
        if !record(v, false, st, false) {
            return;
        }
        let mut log = log.unwrap();
        // Workload, maybe with a crash armed at a random device operation.
        let ops = rng.range(1, 150);
        let crash = rng.chance(9, 10);
        if crash {
            let n = rng.below(ops * 2 + 4);
            trace!("[fb] cycle {cycle}: crash armed after {n} device ops ({ops} ops planned)");
            log.device_mut().crash_after(n);
        } else {
            trace!("[fb] cycle {cycle}: no crash armed ({ops} ops planned)");
        }
        let salt = log.recovery().epoch as u64;
        let mut live = log.live_lbas();
        let mut ck = log.checkpoint_lba();
        let mut slot = Some(log);
        for _ in 0..ops {
            let log = slot.as_mut().unwrap();
            let r = rng.below(100);
            let res: Result<(), Error> = if r < 62 {
                let off = log.position().1 as usize;
                let to_block = BLOCK - off % BLOCK;
                let len = if rng.chance(1, 10) {
                    rng.below(seg_data as u64 / 2) as usize
                } else if rng.chance(1, 5) && to_block >= 48 {
                    // End exactly on a block boundary (the next record starts a block: the case
                    // where a stale record of a crashed epoch could line up with the chain).
                    to_block - 40 - rng.below(8) as usize
                } else {
                    rng.below(300) as usize
                };
                let lsn = log.last_lsn() + 1;
                let p = payload(lsn, salt, len.min(log.max_record()));
                match log.append(&p) {
                    Ok(l) => {
                        trace!("[fb] append lsn {l} len {} at {:?}", p.len(), log.position());
                        debug_assert_eq!(l, lsn);
                        let h = mix(m.hash(), l, &p);
                        m.commits.push((l, h));
                        st.appends += 1;
                        Ok(())
                    }
                    Err(Error::Full) => checkpoint(log, &mut m, &mut rng, st, true),
                    Err(e) => Err(e),
                }
            } else if r < 90 {
                st.flushes += 1;
                let r = log.flush(log.last_lsn()).map(|d| m.acked = m.acked.max(d));
                trace!("[fb] flush -> {:?}; acked {} durable {}", r.as_ref().err(), m.acked, log.durable_lsn());
                r
            } else if r < 98 {
                checkpoint(log, &mut m, &mut rng, st, false)
            } else {
                // A clean process restart: the device keeps its cache, nothing is cut.
                st.clean_restarts += 1;
                trace!("[fb] clean restart");
                slot = None;
                let (v, l) = recover(&mut dev, &mut m, st);
                if let Verdict::Crashed = v {
                    break;
                }
                if !record(v, false, st, false) {
                    return;
                }
                slot = l;
                Ok(())
            };
            let log = slot.as_mut().unwrap();
            live = log.live_lbas();
            ck = log.checkpoint_lba().or(ck);
            match res {
                Ok(()) => {}
                Err(Error::Io(_)) | Err(Error::Failed) => break,
                Err(Error::Full) => {}
                Err(e) => {
                    st.first_unexpected.get_or_insert(e);
                    st.unexpected += 1;
                    return;
                }
            }
        }
        drop(slot);
        // Power cut (whether or not the armed crash fired).
        st.crashes += 1;
        trace!("[fb] power cut (dead {}, unflushed {})", dev.is_dead(), dev.unflushed());
        cut(&mut dev, st);
        if last_cycle && flips {
            flip(&mut dev, &mut rng, &live, ck, mirror_blocks, st);
        }
    }
    let (v, _) = recover(&mut dev, &mut m, st);
    record(v, flips, st, true);
}

fn cut(dev: &mut FaultyBlockDevice, st: &mut Stats) {
    let c = dev.power_cut();
    st.blocks_lost += c.lost;
    st.blocks_torn += c.torn;
    st.blocks_garbage += c.garbage;
    st.blocks_persisted += c.persisted;
}

fn checkpoint(log: &mut Log<&mut FaultyBlockDevice>, m: &mut Model, rng: &mut Rng, st: &mut Stats, after_full: bool) -> Result<(), Error> {
    let lo = log.last_checkpoint().map(|c| c.1).unwrap_or(0);
    let hi = log.last_lsn();
    let snap = if after_full || rng.chance(2, 3) { hi } else { rng.range(lo.min(hi), hi) };
    let filler = if rng.chance(1, 3) { rng.below(log.chunk_size() as u64 * 3) as usize } else { rng.below(64) as usize };
    let v = view(m, snap, filler);
    let r = if rng.chance(1, 2) {
        log.checkpoint(snap, &v)
    } else {
        // Streamed in pieces of random sizes; sometimes dropped half-way (a snapshot damaged in
        // transit): its chunks stay in the journal without a CHECKPOINT and must be ignored.
        let chunk = log.chunk_size() as u64;
        let abort_at = rng.chance(1, 6).then(|| rng.below(v.len() as u64 + 1) as usize);
        let r = (|| {
            log.checkpoint_begin(snap, v.len() as u64)?;
            let mut at = 0;
            while at < v.len() {
                if abort_at.is_some_and(|a| at >= a) {
                    break;
                }
                let n = (rng.range(1, 2 * chunk) as usize).min(v.len() - at);
                log.checkpoint_data(&v[at..at + n])?;
                at += n;
            }
            if abort_at.is_some() {
                log.checkpoint_abort();
                return Ok(None);
            }
            log.checkpoint_end().map(Some)
        })();
        if r.is_err() {
            log.checkpoint_abort();
        }
        match r {
            Ok(None) => {
                trace!("[fb] checkpoint snap {snap} filler {filler} aborted");
                return Ok(());
            }
            Ok(Some(l)) => Ok(l),
            Err(e) => Err(e),
        }
    };
    trace!("[fb] checkpoint snap {snap} filler {filler} -> {:?}; durable {}", r.as_ref().err(), log.durable_lsn());
    match r {
        Ok(_) => {
            st.checkpoints += 1;
            m.acked = m.acked.max(log.durable_lsn());
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn flip(dev: &mut FaultyBlockDevice, rng: &mut Rng, live: &[(u64, u64)], ck: Option<u64>, mirror_blocks: u32, st: &mut Stats) {
    let class = rng.below(5);
    let lba = match (class, ck) {
        (2, Some(c)) => {
            st.flips_checkpoint += 1;
            c
        }
        (3, _) => {
            st.flips_superblock += 1;
            rng.below(2)
        }
        (4, _) => {
            st.flips_mirror += 1;
            2 + rng.below(2 * mirror_blocks as u64)
        }
        _ => {
            st.flips_segment += 1;
            if live.is_empty() {
                0
            } else {
                let (start, n) = live[rng.below(live.len() as u64) as usize];
                start + rng.below(n)
            }
        }
    };
    let lba = lba.min(dev.blocks() - 1);
    st.last_flip = lba;
    trace!("[fb] flip class {class} lba {lba} (live {live:?}, ck {ck:?})");
    for _ in 0..rng.range(1, 3) {
        let bit = rng.below((BLOCK * 8) as u64) as usize;
        dev.flip_bit(lba, bit);
    }
}

/// Counts a recovery's verdict; only the last recovery of a run counts an `ok`.
fn record(v: Verdict, flips: bool, st: &mut Stats, last: bool) -> bool {
    match v {
        Verdict::Ok => {
            st.ok += last as u64;
            true
        }
        Verdict::Explicit if flips => {
            st.flip_explicit_errors += 1;
            false
        }
        Verdict::Explicit => {
            st.crash_explicit_errors += 1;
            false
        }
        Verdict::SilentLoss => {
            st.silent_loss += 1;
            false
        }
        Verdict::SilentCorrupt => {
            st.silent_corrupt += 1;
            false
        }
        Verdict::Unexpected | Verdict::Crashed => {
            st.unexpected += 1;
            false
        }
    }
}
