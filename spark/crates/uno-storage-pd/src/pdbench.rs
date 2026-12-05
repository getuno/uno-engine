// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The §18 write fault bench through the Storage PD: Guardian link → fnd-log → PD event loop →
//! sDDF queues → mock driver (out-of-order completions) → [`FaultyBlockDevice`] (lost, torn,
//! garbled, reordered un-flushed blocks; a crash at a random device operation — inside a flight,
//! a checkpoint, recovery; bit flips in some runs). After every boot the replay the Guardian
//! receives (snapshot + batches) is checked against a model: at least every acknowledged batch,
//! exactly the bytes appended, or an explicit error.

use alloc::vec::Vec;

use uno_store_log::faulty::FaultyBlockDevice;
use uno_store_log::rng::Rng;
use uno_store_log::{BLOCK, BlockDevice, FormatOptions};

use crate::harness::{Harness, HarnessConfig};
use crate::link::GuardianLink;
use crate::pd::Config;
use crate::proto::{E_FULL, E_STORAGE_FAILED};

/// A loop of the bench that spins this many times without progress is a livelock of the PD, the link or the
/// harness - the bench stops with a message instead of hanging (that happened on 22.10: 200 runs never finished).
const SPIN_LIMIT: u64 = 20_000_000;

/// `PDBENCH_TRACE=1 … --example pdbench`: one line per step of the bench on stderr (std builds only).
#[cfg(feature = "std")]
fn trace(args: core::fmt::Arguments<'_>) {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("PDBENCH_TRACE").is_some()) {
        std::eprintln!("[pdbench] {args}");
    }
}
#[cfg(not(feature = "std"))]
fn trace(_args: core::fmt::Arguments<'_>) {}
macro_rules! trace { ($($t:tt)*) => { trace(format_args!($($t)*)) } }

#[inline]
fn spin(n: &mut u64, what: &str, h: &Harness<FaultyBlockDevice>, link: &GuardianLink) {
    *n += 1;
    if *n == SPIN_LIMIT {
        panic!(
            "pdbench: livelock in `{what}` after {SPIN_LIMIT} iterations: device dead={} link ready={} error={:?} last={} durable={} checkpointed={} want_ckpt={} pd flights={}",
            h.device_mut().is_dead(), link.ready, link.error, link.last, link.durable, link.checkpointed, link.want_checkpoint, h.pd.flights
        );
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub runs: u64,
    pub crash_only_runs: u64,
    pub flip_runs: u64,
    pub ok: u64,
    pub flip_explicit_errors: u64,
    pub crash_explicit_errors: u64,
    pub silent_loss: u64,
    pub silent_corrupt: u64,
    pub unexpected: u64,
    pub boots: u64,
    pub crashes: u64,
    pub clean_restarts: u64,
    /// Runs where the ring filled up (explicit `E_FULL`, not a correctness failure).
    pub full: u64,
    pub appends: u64,
    pub flushes_acked: u64,
    pub checkpoints: u64,
    pub flights: u64,
    pub driver_requests: u64,
    pub first_failure_seed: Option<u64>,
}

impl Stats {
    pub fn failures(&self) -> u64 {
        self.crash_explicit_errors + self.silent_loss + self.silent_corrupt + self.unexpected
    }
}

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

/// Hash after each batch: `hashes[n]` = state after batch n (`hashes[0]` = 0).
struct Model {
    hashes: Vec<u64>,
    acked: u64,
}

fn view(m: &Model, upto: u64, filler: usize) -> Vec<u8> {
    let h = m.hashes[upto as usize];
    let mut v = Vec::with_capacity(24 + filler);
    v.extend_from_slice(&upto.to_le_bytes());
    v.extend_from_slice(&h.to_le_bytes());
    v.extend_from_slice(&(filler as u64).to_le_bytes());
    let mut f = alloc::vec![0u8; filler];
    Rng::new(h ^ upto).fill(&mut f);
    v.extend_from_slice(&f);
    v
}

#[allow(dead_code)] // the devices are kept for debugging
enum Verdict {
    Ok(Harness<FaultyBlockDevice>, GuardianLink),
    Explicit(FaultyBlockDevice),
    Loss(FaultyBlockDevice),
    Corrupt(FaultyBlockDevice),
}

/// Boots the PD, takes the replay, checks it; on success the model becomes what was recovered.
fn boot(dev: FaultyBlockDevice, cfg: HarnessConfig, m: &mut Model, st: &mut Stats) -> Verdict {
    st.boots += 1;
    trace!("boot: Harness::boot (device dead={})", dev.is_dead());
    let (mut h, mut link) = Harness::boot(dev, cfg);
    trace!("boot: booted, waiting for hello");
    let mut n = 0;
    while !link.hello() {
        h.run();
        spin(&mut n, "boot: hello", &h, &link);
    }
    trace!("boot: hello done, waiting for ready/error");
    let mut n = 0;
    loop {
        h.run();
        link.poll();
        if link.ready || link.error.is_some() {
            break;
        }
        spin(&mut n, "boot: waiting for ready/error", &h, &link);
    }
    trace!("boot: ready={} error={:?} dead={} snapshot={} batches={} last={}", link.ready, link.error.as_ref().map(|e| (e.code, core::str::from_utf8(&e.msg).unwrap_or("?"))), h.device_mut().is_dead(), link.snapshot.is_some(), link.batches.len(), link.last);
    if link.error.is_some() {
        return Verdict::Explicit(h.into_device());
    }
    // Rebuild the state from the replay.
    let (mut hash, mut last) = (0u64, 0u64);
    if let Some((upto, bytes)) = link.snapshot.take() {
        if bytes.len() < 24 || u64::from_le_bytes(bytes[0..8].try_into().unwrap()) != upto {
            return Verdict::Corrupt(h.into_device());
        }
        hash = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let fl = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let mut f = alloc::vec![0u8; fl];
        Rng::new(hash ^ upto).fill(&mut f);
        if bytes.len() != 24 + fl || bytes[24..] != f[..] {
            return Verdict::Corrupt(h.into_device());
        }
        last = upto;
    }
    for (lsn, b) in link.batches.drain(..) {
        if lsn != last + 1 {
            return Verdict::Corrupt(h.into_device());
        }
        hash = mix(hash, lsn, &b);
        last = lsn;
    }
    if last != link.last {
        return Verdict::Corrupt(h.into_device());
    }
    if last < m.acked {
        return Verdict::Loss(h.into_device());
    }
    if last as usize >= m.hashes.len() || m.hashes[last as usize] != hash {
        return Verdict::Corrupt(h.into_device());
    }
    m.hashes.truncate(last as usize + 1);
    m.acked = last;
    Verdict::Ok(h, link)
}

fn run_one(seed: u64, flip_percent: u64, st: &mut Stats) {
    let mut rng = Rng::new(seed);
    st.runs += 1;
    trace!("run seed={seed}");
    let seg_blocks = rng.range(8, 40) as u32;
    let mirror_blocks = rng.range(6, 24) as u32;
    let seg_count = rng.range(8, 16);
    let blocks = 2 + 2 * mirror_blocks as u64 + seg_count * seg_blocks as u64;
    let mut dev = FaultyBlockDevice::new(blocks, seed ^ 0x5D);
    let mut uuid = [0u8; 16];
    rng.fill(&mut uuid);
    let fmt = FormatOptions { disk_uuid: uuid, node_uuid: [3; 16], seg_blocks, mirror_blocks };
    let cfg = HarnessConfig {
        queue_capacity: [4u32, 16, 128][rng.below(3) as usize],
        data_blocks: rng.range(4, 128) as usize,
        ring_size: 1 << 20,
        reorder: true,
        seed,
        pd: Config { format_blank: Some(fmt), ckpt_bytes: rng.range(8 << 10, 64 << 10), ckpt_batches: 1000, snap_chunk: 4096 },
    };
    trace!("geometry: seg_blocks={seg_blocks} mirror_blocks={mirror_blocks} seg_count={seg_count} blocks={blocks} queue_capacity={} data_blocks={} ckpt_bytes={}", cfg.queue_capacity, cfg.data_blocks, cfg.pd.ckpt_bytes);
    let flips = rng.chance(flip_percent, 100);
    if flips {
        st.flip_runs += 1;
    } else {
        st.crash_only_runs += 1;
    }
    let max_batch = ((mirror_blocks as usize - 2) * BLOCK).min((seg_blocks as usize - 1) * BLOCK) - 40 - 8;
    let mut m = Model { hashes: alloc::vec![0], acked: 0 };
    let cycles = rng.range(1, 4);
    for cycle in 0..cycles {
        // Sometimes the crash hits recovery itself.
        let crash_in_boot = cycle > 0 && rng.chance(1, 6);
        if crash_in_boot {
            dev.crash_after(rng.below(60));
        }
        // A crash during recovery - armed for this boot (`crash_in_boot`) or left over from the previous
        // cycle's arming after a clean restart - is a crash like any other: power cut, boot again.
        let (mut h, mut link) = match boot(dev, cfg, &mut m, st) {
            Verdict::Ok(h, l) => (h, l),
            Verdict::Explicit(mut d) if d.is_dead() => {
                trace!("boot crashed during recovery (armed in boot: {crash_in_boot}): power cut, booting again");
                d.power_cut();
                st.crashes += 1;
                match boot(d, cfg, &mut m, st) {
                    Verdict::Ok(h, l) => (h, l),
                    v => return record(v, false, st),
                }
            }
            v => return record(v, false, st),
        };
        h.device_mut().crash_after(1 << 60); // disarm
        let ops = rng.range(1, 120);
        if rng.chance(9, 10) {
            let n = rng.below(ops * 3 + 4);
            h.device_mut().crash_after(n);
        }
        trace!("cycle {cycle}/{cycles}: ops={ops}");
        for op in 0..ops {
            if link.error.is_some() {
                break;
            }
            let r = rng.below(100);
            trace!("op {op}: r={r} want_ckpt={} last={} durable={} ckpt={}", link.want_checkpoint, link.last, link.durable, link.checkpointed);
            if link.want_checkpoint || r >= 88 {
                let lo = link.checkpointed;
                let upto = if rng.chance(2, 3) { link.last } else { rng.range(lo, link.last) };
                let fl = if rng.chance(1, 3) { rng.below(6000) as usize } else { rng.below(64) as usize };
                trace!("checkpoint upto={upto} filler={fl}");
                link.start_checkpoint(upto, view(&m, upto, fl));
                let mut n = 0;
                loop {
                    let sent = link.push_checkpoint();
                    h.run();
                    link.poll();
                    if link.error.is_some() || (sent && link.checkpointed >= upto) {
                        break;
                    }
                    spin(&mut n, "checkpoint", &h, &link);
                }
                if link.error.is_none() {
                    // A checkpoint makes everything appended durable.
                    m.acked = m.acked.max(link.durable);
                    st.checkpoints += 1;
                }
            } else if r < 60 {
                let len = if rng.chance(1, 10) { rng.below(max_batch as u64) as usize } else { rng.below(400) as usize };
                let mut b = alloc::vec![0u8; len];
                rng.fill(&mut b);
                trace!("append len={len}");
                let mut n = 0;
                let lsn = loop {
                    if let Some(l) = link.try_append(&b) {
                        break Some(l);
                    }
                    h.run();
                    link.poll();
                    if link.error.is_some() {
                        break None;
                    }
                    spin(&mut n, "append", &h, &link);
                };
                let Some(lsn) = lsn else { break };
                let prev = *m.hashes.last().unwrap();
                m.hashes.push(mix(prev, lsn, &b));
                st.appends += 1;
            } else {
                let lsn = link.last;
                trace!("flush lsn={lsn}");
                let mut n = 0;
                while !link.try_flush(lsn) {
                    h.run();
                    link.poll();
                    if link.error.is_some() {
                        break;
                    }
                    spin(&mut n, "flush", &h, &link);
                }
                h.run();
                link.poll();
                if link.durable >= lsn && link.error.is_none() {
                    m.acked = m.acked.max(lsn);
                    st.flushes_acked += 1;
                }
            }
        }
        trace!("cycle end: final run");
        h.run();
        link.poll();
        st.flights += h.pd.flights;
        if let Some(c) = h.pd.client_mut() {
            st.driver_requests += c.platform.driver.requests;
        }
        dev = h.into_device();
        let dead = dev.is_dead();
        if let Some(e) = &link.error {
            if e.code == E_FULL {
                st.full += 1;
            } else if !(dead && e.code == E_STORAGE_FAILED) {
                st.unexpected += 1;
                return;
            }
        }
        if dead || rng.chance(9, 10) {
            st.crashes += 1;
            dev.power_cut();
        } else {
            st.clean_restarts += 1;
        }
        if cycle + 1 == cycles && flips {
            let lba = rng.below(dev.blocks());
            for _ in 0..rng.range(1, 3) {
                dev.flip_bit(lba, rng.below((BLOCK * 8) as u64) as usize);
            }
        }
    }
    trace!("final boot");
    // The crash armed during the last cycle may still be pending: then it hits recovery itself, which is
    // a legitimate crash (counted as one), and the real final boot comes after the power cut.
    let v = match boot(dev, cfg, &mut m, st) {
        Verdict::Explicit(mut d) if d.is_dead() => {
            trace!("final boot: crashed during recovery, power cut, booting again");
            d.power_cut();
            st.crashes += 1;
            boot(d, cfg, &mut m, st)
        }
        v => v,
    };
    record(v, flips, st);
}

fn record(v: Verdict, flips: bool, st: &mut Stats) {
    match v {
        Verdict::Ok(..) => st.ok += 1,
        Verdict::Explicit(_) if flips => st.flip_explicit_errors += 1,
        Verdict::Explicit(_) => st.crash_explicit_errors += 1,
        Verdict::Loss(_) => st.silent_loss += 1,
        Verdict::Corrupt(_) => st.silent_corrupt += 1,
    }
}
