// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::vec;
use alloc::vec::Vec;

use crate::faulty::CutModel;
use crate::rng::Rng;
use crate::*;

fn opts(seg_blocks: u32, mirror_blocks: u32) -> FormatOptions {
    FormatOptions { disk_uuid: [1; 16], node_uuid: [2; 16], seg_blocks, mirror_blocks }
}

fn collect<D: BlockDevice>(log: &mut Log<D>) -> (Vec<u8>, Vec<(u64, Vec<u8>)>) {
    let mut snap = Vec::new();
    let mut commits = Vec::new();
    log.replay(|e| -> Result<(), ()> {
        match e {
            Entry::Snapshot { data, .. } => snap.extend_from_slice(data),
            Entry::Commit { lsn, data } => commits.push((lsn, data.to_vec())),
        }
        Ok(())
    })
    .unwrap();
    (snap, commits)
}

#[test]
fn roundtrip_and_reopen() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    assert_eq!(log.recovery().end_lsn, 0);
    let a = log.append(b"one").unwrap();
    let b = log.append(&[7u8; 5000]).unwrap();
    let c = log.append(b"").unwrap();
    assert_eq!((a, b, c), (1, 2, 3));
    assert_eq!(log.flush(c).unwrap(), 3);
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 3);
    let (snap, commits) = collect(&mut log);
    assert!(snap.is_empty());
    assert_eq!(commits, vec![(1, b"one".to_vec()), (2, vec![7u8; 5000]), (3, vec![])]);
    // Continue after reopen; the new epoch resumes on a fresh block.
    log.append(b"four").unwrap();
    log.flush(4).unwrap();
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    let (_, commits) = collect(&mut log);
    assert_eq!(commits.len(), 4);
    assert_eq!(commits[3], (4, b"four".to_vec()));
}

#[test]
fn group_commit_is_one_flush() {
    let mut dev = FaultyBlockDevice::new(2 + 2 * 64 + 8 * 64, 1);
    let mut log = Log::format(&mut dev, opts(64, 64)).unwrap();
    let f0 = log.device().flushes;
    for i in 0..100u32 {
        log.append(&i.to_le_bytes()).unwrap();
    }
    log.flush(50).unwrap();
    assert_eq!(log.device().flushes - f0, 1, "one FLUSH for 100 appends");
    assert_eq!(log.durable_lsn(), 100, "the flush covers everything appended");
    log.flush(100).unwrap();
    assert_eq!(log.device().flushes - f0, 1, "already durable: no I/O");
}

#[test]
fn unflushed_is_lost_flushed_survives() {
    let mut dev = FaultyBlockDevice::new(2 + 16 + 8 * 16, 3);
    dev.model = CutModel { lost: 1, persisted: 0, torn: 0, garbage: 0 };
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    for i in 0..10u8 {
        log.append(&[i; 100]).unwrap();
    }
    log.flush(10).unwrap();
    for i in 10..20u8 {
        log.append(&[i; 100]).unwrap();
    }
    log.device_mut(); // nothing flushed after lsn 10
    drop(log);
    dev.power_cut();
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 10);
    let (_, c) = collect(&mut log);
    assert_eq!(c.len(), 10);
}

#[test]
fn torn_tail_then_resume_then_recover_again() {
    for seed in 0..200 {
        let mut dev = FaultyBlockDevice::new(2 + 16 + 8 * 16, seed);
        dev.model = CutModel { lost: 1, persisted: 1, torn: 1, garbage: 1 };
        let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
        let mut rng = Rng::new(seed);
        for i in 0..20u64 {
            log.append(&vec![i as u8; rng.below(900) as usize]).unwrap();
        }
        log.flush(20).unwrap();
        for i in 20..40u64 {
            log.append(&vec![i as u8; rng.below(900) as usize]).unwrap();
            if i == 30 {
                // write some blocks without a flush
                let _ = log.device_mut();
            }
        }
        // Push the un-flushed batch to the device cache without a FLUSH: crash at the flush.
        log.device_mut().crash_after(1_000_000);
        drop(log);
        dev.power_cut();
        let mut log = Log::open(&mut dev).unwrap();
        let end = log.recovery().end_lsn;
        assert!(end >= 20);
        let (_, c) = collect(&mut log);
        assert_eq!(c.len() as u64, end);
        log.append(b"after").unwrap();
        log.flush(end + 1).unwrap();
        drop(log);
        dev.power_cut();
        let mut log = Log::open(&mut dev).unwrap();
        assert_eq!(log.recovery().end_lsn, end + 1);
        let (_, c) = collect(&mut log);
        assert_eq!(c.last().unwrap().1, b"after");
    }
}

/// A stale record of a crashed epoch sits exactly where the next epoch's chain continues, with
/// the LSN the chain expects. Only the epoch rule keeps it out.
#[test]
fn stale_record_of_a_crashed_epoch_is_not_adopted() {
    let mut dev = FaultyBlockDevice::new(2 + 16 + 8 * 16, 5);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    for _ in 0..3 {
        log.append(b"durable").unwrap();
    }
    log.flush(3).unwrap();
    let (seg, off) = log.position();
    assert_eq!(off % BLOCK as u64, 0);
    let b1 = log.geometry().seg_lba(seg) + off / BLOCK as u64;
    // One batch: r4 (48 B) + r5 (4048 B) fill block b1 exactly, r6 starts block b1+1.
    log.append(&[4u8; 8]).unwrap();
    log.append(&[5u8; 4008]).unwrap();
    log.append(b"old-six").unwrap();
    log.device_mut().crash_after(2); // data write lands in the cache, then the device dies
    assert!(log.flush(6).is_err());
    drop(log);
    // b1 lost, b1+1 (holding r6) persisted, everything else lost.
    dev.power_cut_by(|lba| lba == b1 + 1);
    let log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 3);
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    // The new epoch writes r4', r5' of the same sizes and flushes: the chain reaches b1+1
    // expecting lsn 6, where the old r6 sits.
    log.append(&[0x44; 8]).unwrap();
    log.append(&[0x55; 4008]).unwrap();
    log.flush(5).unwrap();
    assert_eq!(log.position().1 % BLOCK as u64, 0);
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 5, "the old r6 must not be adopted");
    let (_, c) = collect(&mut log);
    assert_eq!(c.len(), 5);
    assert_eq!(c[3].1, vec![0x44; 8]);
}

#[test]
fn checkpoint_bounds_replay_and_reuses_segments() {
    let mut dev = MemDevice::new(2 + 16 + 6 * 8);
    let mut log = Log::format(&mut dev, opts(8, 8)).unwrap();
    let mut state: u64 = 0;
    let mut cps = 0;
    for i in 1..=3000u64 {
        let l = match log.append(&i.to_le_bytes()) {
            Ok(l) => l,
            Err(Error::Full) => panic!("full at {i}"),
            Err(e) => panic!("{e:?}"),
        };
        state = state.wrapping_add(i);
        if i % 100 == 0 {
            log.checkpoint(l, &state.to_le_bytes()).unwrap();
            cps += 1;
        }
    }
    assert_eq!(cps, 30);
    log.flush(log.last_lsn()).unwrap();
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    assert!(log.recovery().checkpoint.is_some());
    assert!(log.recovery().segments <= 6);
    let mut got = 0u64;
    let mut n = 0;
    log.replay(|e| -> Result<(), ()> {
        match e {
            Entry::Snapshot { data, .. } => got = u64::from_le_bytes(data.try_into().unwrap()),
            Entry::Commit { data, .. } => {
                got = got.wrapping_add(u64::from_le_bytes(data.try_into().unwrap()));
                n += 1;
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(got, state);
    assert_eq!(n, 0, "the last checkpoint was at the last append");
}

#[test]
fn full_without_checkpoint() {
    let mut dev = MemDevice::new(2 + 8 + 4 * 4);
    let mut log = Log::format(&mut dev, opts(4, 4)).unwrap();
    let mut full = false;
    for _ in 0..1000 {
        match log.append(&[0u8; 1000]) {
            Ok(_) => {}
            Err(Error::Full) => {
                full = true;
                break;
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(full);
    // A checkpoint frees space (the first one keeps everything for fallback; the second frees).
    let l = log.last_lsn();
    let _ = log.checkpoint(l, b"s");
}

#[test]
fn since_checkpoint_and_fit_survive_a_reopen() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 8);
    let mut log = Log::format(&mut dev, opts(8, 8)).unwrap();
    for _ in 0..5 {
        log.append(&[1u8; 1000]).unwrap();
    }
    log.flush(5).unwrap();
    assert_eq!(log.since_checkpoint().1, 5, "no checkpoint yet: everything counts");
    assert_eq!(log.last_snapshot_len(), None);
    log.checkpoint(5, &[9u8; 3000]).unwrap();
    let (bytes, batches) = log.since_checkpoint();
    assert!(bytes < 2 * BLOCK as u64 && batches == 0, "only the checkpoint record and its block: {bytes}");
    assert_eq!(log.last_snapshot_len(), Some(3000));
    for _ in 0..3 {
        log.append(&[2u8; 1000]).unwrap();
    }
    log.flush(8).unwrap();
    let (bytes, batches) = log.since_checkpoint();
    assert!(bytes >= 3 * 1000 && bytes < 3 * 8 * BLOCK as u64, "{bytes}");
    assert_eq!(batches, 3);
    assert!(log.checkpoint_fits(3000));
    assert!(!log.checkpoint_fits(100 << 20), "a snapshot larger than the ring never fits");
    assert!(log.checkpoint_segments(10 * 8 * BLOCK as u64) >= 10);
    drop(log);
    // After a reopen the counters continue from the journal, not from zero.
    let log = Log::open(&mut dev).unwrap();
    let (bytes, batches) = log.since_checkpoint();
    assert!(bytes >= 3 * 1000, "{bytes}");
    assert_eq!(batches, 3);
    assert_eq!(log.last_snapshot_len(), Some(3000));
}

#[test]
fn a_checkpoint_that_cannot_fit_is_refused_and_the_log_goes_on() {
    let mut dev = MemDevice::new(2 + 8 + 4 * 4);
    let mut log = Log::format(&mut dev, opts(4, 4)).unwrap();
    // A 4-block mirror slot puts every 1000-byte record in its own block: 3 per segment.
    let mut lsn = 0;
    for _ in 0..6 {
        lsn = log.append(&[0u8; 1000]).unwrap();
    }
    log.flush(lsn).unwrap();
    assert_eq!(log.segments_used(), (2, 4));
    let too_big = vec![7u8; 3 * 4 * BLOCK];
    assert!(!log.checkpoint_fits(too_big.len() as u64));
    assert!(matches!(log.checkpoint(lsn, &too_big), Err(Error::Full)));
    assert_eq!(log.segments_used(), (2, 4), "nothing of it was written");
    assert!(!log.is_failed(), "no room is not a failure");
    assert_eq!(log.last_checkpoint(), None, "nothing of it was written");
    let next = log.append(&[1u8; 1000]).unwrap();
    assert_eq!(next, lsn + 1);
    log.flush(next).unwrap();
    assert!(log.checkpoint_fits(100));
    log.checkpoint(next, b"small").unwrap();
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    let (snap, commits) = collect(&mut log);
    assert_eq!(snap, b"small");
    assert!(commits.is_empty());
}

#[test]
fn flipped_acknowledged_record_is_an_explicit_error() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    for i in 0..30u32 {
        log.append(&[i as u8; 300]).unwrap();
        if i % 3 == 2 {
            log.flush(log.last_lsn()).unwrap();
        }
    }
    let g = log.geometry();
    drop(log);
    // A bit in the middle of segment 0's records (an early acknowledged batch).
    let at = (g.seg_lba(0) as usize + 1) * BLOCK + 500;
    dev.bytes_mut()[at] ^= 0x10;
    match Log::open(&mut dev) {
        Err(Error::Corrupt { lsn, .. }) => assert!(lsn <= 3, "lsn {lsn}"),
        other => panic!("expected Corrupt, got {:?}", other.map(|l| l.recovery().end_lsn)),
    }
}

#[test]
fn flipped_last_batch_is_repaired_from_mirror() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    for i in 0..5u32 {
        log.append(&[i as u8; 300]).unwrap();
    }
    log.flush(5).unwrap();
    let g = log.geometry();
    drop(log);
    let at = (g.seg_lba(0) as usize + 1) * BLOCK + 40 + 300 * 2;
    dev.bytes_mut()[at] ^= 0x01;
    let mut log = Log::open(&mut dev).unwrap();
    assert!(log.recovery().mirror_repaired);
    assert_eq!(log.recovery().end_lsn, 5);
    let (_, c) = collect(&mut log);
    assert_eq!(c.len(), 5);
}

/// The acceptance's find (foundation-eheb, 30.10): a segment header is one block for all the records
/// of its segment. Here an earlier epoch opened segment 1 (header persisted, its record lost), the
/// next epoch resumed inside it and acknowledged a batch there; then the header rots. Before the fix
/// the chain ended at the segment boundary, the mirror held only the record block, and the
/// evidence scan skipped segments without a header: acknowledged data vanished silently.
#[test]
fn damaged_segment_header_is_inferred_from_its_first_record() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    // Fill segment 0 (15 data blocks, three batches of five) so the next record opens segment 1.
    fill_segment(&mut log);
    log.append(&[1u8; 2 * BLOCK]).unwrap(); // opens segment 1
    log.flush(4).unwrap();
    assert_eq!(log.position().0, 1, "the writer is in segment 1");
    let g = log.geometry();
    drop(log);
    // A later epoch writes the acknowledged batch inside segment 1; the header is from the epoch before.
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 4);
    for i in 0..3u8 {
        log.append(&[10 + i; 300]).unwrap();
    }
    log.flush(7).unwrap();
    drop(log);
    // The header block of segment 1 rots.
    let at = g.seg_lba(1) as usize * BLOCK + 20;
    dev.bytes_mut()[at] ^= 0x04;
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 7, "every acknowledged LSN is back");
    assert_eq!(log.recovery().headers_repaired, 1);
    let (_, c) = collect(&mut log);
    assert_eq!(c.iter().map(|(l, _)| *l).collect::<Vec<_>>(), (1..=7).collect::<Vec<_>>());
    assert_eq!(c[6].1, vec![12u8; 300]);
    // The writer goes on in the repaired segment; the next open needs no inference.
    log.append(&[9u8; 100]).unwrap();
    log.flush(8).unwrap();
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!((log.recovery().end_lsn, log.recovery().headers_repaired), (8, 0));
    let (_, c) = collect(&mut log);
    assert_eq!(c.len(), 8);
}

/// Three flushed records of five blocks each: segment 0 of a 16-block segment is full.
fn fill_segment<D: BlockDevice>(log: &mut Log<D>) {
    for _ in 0..3 {
        log.append(&vec![7u8; 5 * BLOCK - 40]).unwrap();
        log.flush(log.last_lsn()).unwrap();
    }
    assert_eq!(log.position(), (0, 16 * BLOCK as u64));
}

/// The same rotten header, but the segment's first record is torn as well (not the last batch, so
/// the mirror does not hold it) while a later batch in the segment was acknowledged: the chain
/// cannot enter, and the records inside must still make the loss explicit.
#[test]
fn damaged_segment_header_and_first_record_are_an_explicit_error() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    fill_segment(&mut log);
    log.append(&[1u8; 300]).unwrap(); // opens segment 1
    log.flush(4).unwrap();
    log.append(&[2u8; 300]).unwrap();
    log.flush(5).unwrap(); // the mirror now holds lsn 5, not 4
    let g = log.geometry();
    drop(log);
    let seg1 = g.seg_lba(1) as usize * BLOCK;
    dev.bytes_mut()[seg1 + 20] ^= 0x04; // the header
    dev.bytes_mut()[seg1 + BLOCK + 40 + 100] ^= 0x01; // lsn 4's payload
    match Log::open(&mut dev) {
        Err(Error::Corrupt { lsn, .. }) => assert_eq!(lsn, 4),
        other => panic!("expected Corrupt, got {:?}", other.map(|l| l.recovery().end_lsn)),
    }
}

#[test]
fn one_superblock_copy_is_enough() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    log.append(b"x").unwrap();
    log.flush(1).unwrap();
    drop(log);
    for lba in 0..2 {
        let mut d2 = MemDevice::new(2 + 16 + 8 * 16);
        d2.bytes_mut().copy_from_slice(dev.bytes());
        d2.bytes_mut()[lba * BLOCK + 100] ^= 0xFF;
        let log = Log::open(&mut d2).unwrap();
        assert_eq!(log.recovery().end_lsn, 1);
    }
    dev.bytes_mut()[100] ^= 1;
    dev.bytes_mut()[BLOCK + 100] ^= 1;
    assert_eq!(Log::open(&mut dev).err(), Some(Error::NoSuperblock));
}

#[test]
fn damaged_snapshot_falls_back_to_previous_checkpoint() {
    let mut dev = MemDevice::new(2 + 16 + 16 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    let mut sum = 0u64;
    for i in 1..=10u64 {
        log.append(&i.to_le_bytes()).unwrap();
        sum += i;
    }
    log.checkpoint(10, &[sum.to_le_bytes(), [0xAB; 8]].concat()).unwrap();
    for i in 11..=20u64 {
        log.append(&i.to_le_bytes()).unwrap();
        sum += i;
    }
    let cp2 = log.checkpoint(20, &[sum.to_le_bytes(), [0xCD; 8]].concat()).unwrap();
    for i in 21..=25u64 {
        log.append(&(i + 100).to_le_bytes()).unwrap();
    }
    log.flush(log.last_lsn()).unwrap();
    // Flip a byte inside the second snapshot's chunk payload (the chunk is the record before cp2).
    let lba = log.checkpoint_lba().unwrap();
    drop(log);
    // The chunk record precedes the CHECKPOINT record; find the 0xCD pattern backwards.
    let base = lba as usize * BLOCK;
    let lo = base.saturating_sub(BLOCK);
    let pos = (lo..base + BLOCK).rev().find(|&p| dev.bytes()[p..p + 8] == [0xCD; 8]).expect("chunk bytes");
    dev.bytes_mut()[pos] ^= 0x40;
    let mut log = Log::open(&mut dev).unwrap();
    let r = *log.recovery();
    assert!(r.fell_back, "{r:?}");
    assert_ne!(r.checkpoint.unwrap().0, cp2);
    let (snap, commits) = collect(&mut log);
    assert_eq!(&snap[8..], &[0xAB; 8]);
    let mut s = u64::from_le_bytes(snap[..8].try_into().unwrap());
    for (_, d) in &commits[..10] {
        s += u64::from_le_bytes(d[..].try_into().unwrap());
    }
    assert_eq!(s, (1..=20).sum::<u64>());
    assert_eq!(commits.len(), 15);
}

#[test]
fn io_error_makes_the_log_read_only() {
    let mut dev = FaultyBlockDevice::new(2 + 16 + 8 * 16, 9);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    log.append(b"a").unwrap();
    log.device_mut().io_error_after(0);
    assert_eq!(log.flush(1), Err(Error::Io(DevError::Io)));
    assert!(log.is_failed());
    assert_eq!(log.append(b"b"), Err(Error::Failed));
    assert_eq!(log.flush(1), Err(Error::Failed));
}

#[test]
fn batch_log_has_the_journal_sink_contract() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut bl = BatchLog::format(&mut dev, opts(16, 8)).unwrap();
    let f0 = 0;
    assert_eq!(bl.append(b"batch-1").unwrap(), 1);
    assert_eq!(bl.append(b"batch-2").unwrap(), 2);
    bl.flush(1).unwrap();
    assert_eq!(bl.durable(), 2, "one flush covered both");
    // A checkpoint takes record LSNs but batch LSNs stay dense.
    assert_eq!(bl.append(b"batch-3").unwrap(), 3);
    bl.flush(3).unwrap();
    let _ = f0;
    drop(bl);
    let mut bl = BatchLog::open(&mut dev).unwrap();
    assert!(bl.append(b"x").is_err(), "replay first");
    let got = bl.replay().unwrap();
    assert_eq!(got, vec![(1, b"batch-1".to_vec()), (2, b"batch-2".to_vec()), (3, b"batch-3".to_vec())]);
    assert_eq!(bl.append(b"batch-4").unwrap(), 4);
    bl.checkpoint(b"VIEW@4").unwrap();
    assert_eq!(bl.append(b"batch-5").unwrap(), 5);
    bl.flush(5).unwrap();
    drop(bl);
    let mut bl = BatchLog::open(&mut dev).unwrap();
    let mut snap = Vec::new();
    let mut batches = Vec::new();
    bl.replay_with_snapshot(|e| {
        match e {
            BatchEntry::Snapshot { batch_lsn, offset, data, .. } => {
                assert_eq!(batch_lsn, 4);
                assert_eq!(offset as usize, snap.len());
                snap.extend_from_slice(data);
            }
            BatchEntry::Batch { lsn, data } => batches.push((lsn, data.to_vec())),
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(snap, b"VIEW@4");
    assert_eq!(batches, vec![(5, b"batch-5".to_vec())]);
    assert_eq!(bl.append(b"batch-6").unwrap(), 6);
}

#[test]
fn old_format_data_is_not_read() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 16);
    let mut log = Log::format(&mut dev, opts(16, 8)).unwrap();
    for i in 0..50u8 {
        log.append(&[i; 200]).unwrap();
    }
    log.flush(50).unwrap();
    drop(log);
    let mut o = opts(16, 8);
    o.disk_uuid = [9; 16];
    let mut log = Log::format(&mut dev, o).unwrap();
    assert_eq!(log.recovery().end_lsn, 0);
    let (_, c) = collect(&mut log);
    assert!(c.is_empty());
}

fn bench_runs() -> u64 {
    option_env!("FND_FAULT_RUNS").and_then(|v| v.parse().ok()).unwrap_or(400)
}

#[test]
fn fault_bench_small() {
    let st = faultbench::run(0xF00D, bench_runs(), 30);
    assert_eq!(st.failures(), 0, "{st:#?}");
    assert!(st.ok > 0);
}

/// The full §18 bench: `cargo test -p uno-store-log --release -- --ignored fault_bench_10k`.
#[test]
#[ignore]
fn fault_bench_10k() {
    let st = faultbench::run(0x5EED_0000, 10_000, 30);
    std::println!("{st:#?}");
    assert_eq!(st.failures(), 0, "{st:#?}");
}

#[test]
fn fuzz_targets_as_tests() {
    let mut rng = Rng::new(42);
    for i in 0..400 {
        let len = rng.below(if i % 4 == 0 { 9000 } else { 600 }) as usize;
        let mut d = vec![0u8; len];
        rng.fill(&mut d);
        fuzzing::fuzz_parse(&d);
        if i % 8 == 0 {
            // Offset into the live part of the image, small overwrite.
            let mut e = d.clone();
            e.truncate(4 + (i % 13));
            fuzzing::fuzz_image(&e);
        }
        // Structured: small ops count, a few damage records.
        if d.len() > 8 {
            d[3] %= 60;
        }
        fuzzing::fuzz_recover(&d);
    }
}

#[cfg(feature = "std")]
#[test]
fn file_device_roundtrip() {
    let path = std::env::temp_dir().join(std::format!("uno-store-log-{}.img", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let dev = FileBlockDevice::open(&path, 4 << 20).unwrap();
        let mut log = Log::format(dev, opts(64, 16)).unwrap();
        for i in 0..100u32 {
            log.append(&i.to_le_bytes()).unwrap();
        }
        log.flush(100).unwrap();
    }
    let dev = FileBlockDevice::open_existing(&path).unwrap();
    let mut log = Log::open(dev).unwrap();
    assert_eq!(log.recovery().end_lsn, 100);
    let (_, c) = collect(&mut log);
    assert_eq!(c.len(), 100);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn prepared_flush_lets_appends_continue() {
    let mut dev = FaultyBlockDevice::new(2 + 16 + 8 * 16, 11);
    dev.model = CutModel { lost: 1, persisted: 0, torn: 0, garbage: 0 };
    let mut bl = BatchLog::format(&mut dev, opts(16, 8)).unwrap();
    bl.append(b"a").unwrap();
    bl.append(b"b").unwrap();
    let (p, target) = bl.prepare_flush().unwrap().unwrap();
    assert_eq!(target, 2);
    // While the batch is "on its way", appends go on into the next block.
    bl.append(b"c").unwrap();
    assert!(bl.log_mut().flush(3).is_err(), "no second flush while one is in flight");
    for (lba, buf) in &p.writes {
        bl.log_mut().device_mut().write(*lba, buf).unwrap();
    }
    bl.log_mut().device_mut().flush().unwrap();
    bl.complete_flush(p.last_lsn, target, true).unwrap();
    assert_eq!(bl.durable(), 2);
    drop(bl);
    dev.power_cut(); // "c" was never flushed
    let mut bl = BatchLog::open(&mut dev).unwrap();
    assert_eq!(bl.replay().unwrap(), vec![(1, b"a".to_vec()), (2, b"b".to_vec())]);
    assert_eq!(bl.append(b"c2").unwrap(), 3);
}

#[test]
fn batch_checkpoints_keep_a_small_ring_going_and_restarts_agree() {
    // 24 segments of 8 blocks (~670 KiB of journal); every flush starts a fresh block, so the
    // ring holds ~170 flushes. Write ~35x that, checkpointing as of an older batch while newer
    // ones are already appended.
    let mut dev = MemDevice::new(2 + 16 + 24 * 8);
    let mut bl = BatchLog::format(&mut dev, opts(8, 8)).unwrap();
    let mut sum = 0u64;
    let mut sums = vec![0u64];
    for i in 1..=6000u64 {
        let l = match bl.append(&[&i.to_le_bytes()[..], &[0u8; 500]].concat()) {
            Ok(l) => l,
            Err(e) => panic!("{e:?} at {i}: segments {:?}, last checkpoint {:?}", bl.log().segments_used(), bl.log().last_checkpoint()),
        };
        assert_eq!(l, i);
        sum = sum.wrapping_add(i);
        sums.push(sum);
        if i % 3 == 0 {
            bl.flush(i).unwrap();
        }
        if i % 100 == 0 {
            let upto = i - 5;
            bl.checkpoint_upto(&sums[upto as usize].to_le_bytes(), upto).unwrap();
        }
        if i % 1500 == 0 {
            bl.flush(i).unwrap();
            drop(bl);
            bl = BatchLog::open(&mut dev).unwrap();
            let mut got = 0u64;
            let mut last = 0;
            bl.replay_with_snapshot(|e| {
                match e {
                    BatchEntry::Snapshot { batch_lsn, data, .. } => {
                        got = u64::from_le_bytes(data.try_into().unwrap());
                        last = batch_lsn;
                    }
                    BatchEntry::Batch { lsn, data } => {
                        assert_eq!(lsn, last + 1);
                        last = lsn;
                        got = got.wrapping_add(u64::from_le_bytes(data[..8].try_into().unwrap()));
                    }
                }
                Ok(())
            })
            .unwrap();
            assert_eq!((last, got), (i, sum));
        }
    }
}

/// Batches by batch LSN from a live journal (the copy keeper's catch-up, M1_SPEC §14): in
/// order, across segments and checkpoints; past the end is `NotYet` until a flush writes it;
/// what a checkpoint freed is `Gone`, never another batch.
#[test]
fn batch_reader_streams_a_live_journal() {
    let mut dev = MemDevice::new(2 + 16 + 12 * 16);
    let mut bl = BatchLog::format(&mut dev, opts(16, 8)).unwrap();
    let batch = |i: u64| {
        let mut b = vec![(i % 251) as u8; 1500 + (i as usize * 37) % 700];
        b.extend_from_slice(&i.to_le_bytes());
        b
    };
    // What a read gave, short: the batch's own number, or the outcome (panics print this, not 2 KiB).
    let got = |r: BatchRead| match r {
        BatchRead::Found(b) => {
            let n = u64::from_le_bytes(b[b.len() - 8..].try_into().unwrap());
            assert_eq!(b, batch(n), "batch {n} intact");
            alloc::format!("batch {n}")
        }
        other => alloc::format!("{other:?}"),
    };
    let mut rd = BatchReader::new();
    for i in 1..=60u64 {
        assert_eq!(bl.append(&batch(i)).unwrap(), i);
        if i % 7 == 0 {
            bl.flush(i).unwrap();
        }
        if i == 30 {
            bl.checkpoint(b"VIEW@30").unwrap();
        }
    }
    // 56 is the last flushed batch; 57..60 are only in memory.
    for i in 1..=56u64 {
        assert_eq!(got(rd.read(bl.log_mut().device_mut(), i).unwrap()), alloc::format!("batch {i}"));
    }
    assert_eq!(rd.read(bl.log_mut().device_mut(), 57).unwrap(), BatchRead::NotYet);
    bl.flush(60).unwrap();
    assert_eq!(got(rd.read(bl.log_mut().device_mut(), 57).unwrap()), "batch 57", "a block read before the flush is read again");
    // Backwards: a new walk from the oldest live segment. The first checkpoint freed nothing.
    assert_eq!(got(rd.read(bl.log_mut().device_mut(), 3).unwrap()), "batch 3");
    // The second checkpoint frees what only the first one needed: batches <= 30 may be gone.
    for i in 61..=70u64 {
        bl.append(&batch(i)).unwrap();
    }
    bl.checkpoint(b"VIEW@70").unwrap();
    match rd.read(bl.log_mut().device_mut(), 1).unwrap() {
        BatchRead::Gone { oldest } => assert!(oldest > 1 && oldest <= 31, "oldest {oldest}"),
        other => panic!("batch 1 after two checkpoints: {other:?}"),
    }
    for i in 31..=70u64 {
        assert_eq!(got(rd.read(bl.log_mut().device_mut(), i).unwrap()), alloc::format!("batch {i}"));
    }
    assert_eq!(rd.read(bl.log_mut().device_mut(), 71).unwrap(), BatchRead::NotYet);
    // After a reopen (new epoch) the numbering and the walk continue.
    drop(bl);
    let mut bl = BatchLog::open(&mut dev).unwrap();
    bl.replay_with_snapshot(|_| Ok(())).unwrap();
    bl.append(&batch(71)).unwrap();
    bl.flush(71).unwrap();
    let mut rd = BatchReader::new();
    for i in 31..=71u64 {
        assert_eq!(got(rd.read(bl.log_mut().device_mut(), i).unwrap()), alloc::format!("batch {i}"), "after reopen");
    }
}

/// A fresh journal seeded with a snapshot taken elsewhere (a node restored from a seeded copy):
/// the first append is `upto + 1`, a reopen replays the snapshot then the batches after it; a
/// journal that already has batches or a snapshot refuses a snapshot ahead of them.
#[test]
fn a_fresh_journal_starts_from_a_foreign_snapshot() {
    let mut dev = MemDevice::new(2 + 16 + 8 * 8);
    let mut bl = BatchLog::format(&mut dev, opts(8, 8)).unwrap();
    bl.checkpoint_upto(b"view@40", 40).unwrap();
    assert_eq!((bl.last(), bl.durable()), (40, 40));
    assert_eq!(bl.append(b"41").unwrap(), 41);
    assert_eq!(bl.append(b"42").unwrap(), 42);
    bl.flush(42).unwrap();
    assert!(bl.checkpoint_upto(b"x", 39).is_err(), "behind the snapshot");
    assert!(bl.checkpoint_upto(b"x", 43).is_err(), "past the last batch");
    drop(bl);
    let mut bl = BatchLog::open(&mut dev).unwrap();
    let mut seen = Vec::new();
    bl.replay_with_snapshot(|e| {
        match e {
            BatchEntry::Snapshot { batch_lsn, data, .. } => seen.push((batch_lsn, data.to_vec())),
            BatchEntry::Batch { lsn, data } => seen.push((lsn, data.to_vec())),
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec![(40, b"view@40".to_vec()), (41, b"41".to_vec()), (42, b"42".to_vec())]);
    assert_eq!(bl.last(), 42);
    assert!(bl.checkpoint_upto(b"x", 50).is_err(), "not fresh any more");
    // A journal with batches is not fresh either.
    let mut dev2 = MemDevice::new(2 + 16 + 8 * 8);
    let mut bl2 = BatchLog::format(&mut dev2, opts(8, 8)).unwrap();
    bl2.append(b"1").unwrap();
    assert!(bl2.checkpoint_upto(b"x", 5).is_err());
}

// ---- streamed checkpoints and the resumable replay ----

fn golden_pattern(n: usize, seed: u64) -> Vec<u8> {
    let mut v = vec![0u8; n];
    Rng::new(seed).fill(&mut v);
    v
}

/// Batches, three checkpoints (several chunks across mirror-slot flushes; exactly two chunks; an
/// empty view), a tail. `ckpt` writes one checkpoint. Deterministic: the same calls give the
/// same bytes on the disk.
fn golden_image(mut ckpt: impl FnMut(&mut BatchLog<&mut MemDevice>, &[u8], u64)) -> MemDevice {
    let mut dev = MemDevice::new(2 + 2 * 12 + 10 * 64);
    let o = FormatOptions { disk_uuid: [9; 16], node_uuid: [8; 16], seg_blocks: 64, mirror_blocks: 12 };
    let mut bl = BatchLog::format(&mut dev, o).unwrap();
    let chunk = bl.log().chunk_size();
    let mut n = 0u64;
    let mut app = |bl: &mut BatchLog<&mut MemDevice>, k: u64| {
        for _ in 0..k {
            n += 1;
            bl.append(&golden_pattern(10 + (n as usize * 337) % 2000, n)).unwrap();
            if n % 7 == 0 {
                bl.flush(n).unwrap();
            }
        }
    };
    app(&mut bl, 40);
    ckpt(&mut bl, &golden_pattern(100_003, 1001), 30);
    app(&mut bl, 20);
    ckpt(&mut bl, &golden_pattern(2 * chunk - 8, 1002), 60);
    app(&mut bl, 10);
    ckpt(&mut bl, b"", 65);
    app(&mut bl, 5);
    let last = bl.last();
    bl.flush(last).unwrap();
    drop(bl);
    dev
}

/// crc32c of the image the code before streamed checkpoints (f386ca17, whole-buffer
/// `checkpoint_upto`) wrote for [`golden_image`].
const GOLDEN_CRC: u32 = 0xb7cd_71f9;

/// Writes a checkpoint in pieces of random sizes (1 byte .. two chunks).
fn streamed<D: BlockDevice>(bl: &mut BatchLog<D>, view: &[u8], upto: u64, rng: &mut Rng) {
    let chunk = bl.log().chunk_size() as u64;
    bl.checkpoint_begin(upto, view.len() as u64).unwrap();
    let mut at = 0;
    while at < view.len() {
        let n = (rng.range(1, 2 * chunk) as usize).min(view.len() - at);
        bl.checkpoint_data(&view[at..at + n]).unwrap();
        at += n;
    }
    bl.checkpoint_end().unwrap();
}

#[test]
fn streamed_checkpoints_write_the_bytes_the_old_writer_wrote() {
    // Old writer → the same image as now: recovery of either is recovery of the same bytes.
    let whole = golden_image(|bl, view, upto| bl.checkpoint_upto(view, upto).unwrap());
    assert_eq!(crc::crc32c(whole.bytes()), GOLDEN_CRC, "the whole-buffer checkpoint writes what f386ca17 wrote");
    for seed in 0..8 {
        let mut rng = Rng::new(seed);
        let dev = golden_image(|bl, view, upto| streamed(bl, view, upto, &mut rng));
        assert!(dev.bytes() == whole.bytes(), "pieces of seed {seed} write other bytes");
    }
    // Recovery: the empty view as of batch 65, then batches 66..70.
    let mut dev = whole;
    let mut bl = BatchLog::open(&mut dev).unwrap();
    let mut snap = None;
    let mut batches = Vec::new();
    bl.replay_with_snapshot(|e| {
        match e {
            BatchEntry::Snapshot { batch_lsn, total, data, .. } => {
                assert_eq!((batch_lsn, total, data.len()), (65, 0, 0));
                snap = Some(batch_lsn);
            }
            BatchEntry::Batch { lsn, data } => batches.push((lsn, data.to_vec())),
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(snap, Some(65));
    let want: Vec<(u64, Vec<u8>)> = (66..=75).map(|n| (n, golden_pattern(10 + (n as usize * 337) % 2000, n))).collect();
    assert_eq!(batches, want);
}

/// The resumable replay gives what the one-shot replay gives, in pieces of at most `max`.
#[test]
fn replay_in_pieces_is_the_replay() {
    let mut dev = MemDevice::new(2 + 2 * 12 + 10 * 64);
    let o = FormatOptions { disk_uuid: [4; 16], node_uuid: [8; 16], seg_blocks: 64, mirror_blocks: 12 };
    let mut log = Log::format(&mut dev, o).unwrap();
    for i in 0..30u64 {
        log.append(&golden_pattern(100 + i as usize * 50, i)).unwrap();
    }
    let view = golden_pattern(log.chunk_size() * 3 + 77, 5);
    log.checkpoint(20, &view).unwrap();
    for i in 30..40u64 {
        log.append(&golden_pattern(100 + i as usize * 50, i)).unwrap();
    }
    log.flush(log.last_lsn()).unwrap();
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    let (snap, commits) = collect(&mut log);
    assert_eq!(snap, view);
    for max in [1usize, 100, 4096, 1 << 30] {
        let mut log = Log::open(&mut dev).unwrap();
        let (mut s, mut c) = (Vec::new(), Vec::new());
        while let Some(e) = log.replay_next(max).unwrap() {
            match e {
                Entry::Snapshot { offset, total, data, .. } => {
                    assert!(data.len() <= max && offset == s.len() as u64 && total == view.len() as u64);
                    s.extend_from_slice(data);
                }
                Entry::Commit { lsn, data } => c.push((lsn, data.to_vec())),
            }
        }
        assert_eq!((&s, &c), (&snap, &commits), "max {max}");
        assert!(log.replay_next(max).unwrap().is_none(), "the end stays the end");
        log.append(b"after").unwrap();
    }
}

/// A checkpoint dropped half-way (a snapshot damaged in transit) leaves chunk records without a
/// CHECKPOINT: recovery ignores them, in the middle of the journal and at its end, and later
/// checkpoints are not confused by them.
#[test]
fn an_aborted_checkpoint_leaves_chunks_recovery_ignores() {
    for tail in [false, true] {
        let mut dev = MemDevice::new(2 + 2 * 12 + 10 * 64);
        let o = FormatOptions { disk_uuid: [3; 16], node_uuid: [8; 16], seg_blocks: 64, mirror_blocks: 12 };
        let mut bl = BatchLog::format(&mut dev, o).unwrap();
        let mut want = Vec::new();
        for i in 1..=20u64 {
            let b = golden_pattern(300, i);
            bl.append(&b).unwrap();
            want.push((i, b));
        }
        bl.checkpoint_upto(b"view@10", 10).unwrap();
        let durable = bl.log().durable_lsn();
        let chunk = bl.log().chunk_size();
        bl.checkpoint_begin(20, 5 * chunk as u64).unwrap();
        assert!(bl.append(b"no").is_err() && bl.prepare_flush().is_err(), "nothing between the chunks");
        bl.checkpoint_data(&golden_pattern(4 * chunk, 7)).unwrap();
        assert!(bl.log().durable_lsn() > durable, "some chunks reached the disk");
        bl.checkpoint_abort();
        if !tail {
            for i in 21..=25u64 {
                let b = golden_pattern(300, i);
                bl.append(&b).unwrap();
                want.push((i, b));
            }
        }
        let last = bl.last();
        bl.flush(last).unwrap();
        drop(bl);
        let mut bl = BatchLog::open(&mut dev).unwrap();
        assert!(!bl.log().recovery().fell_back);
        let (mut snap, mut got) = (None, Vec::new());
        bl.replay_with_snapshot(|e| {
            match e {
                BatchEntry::Snapshot { batch_lsn, data, .. } => snap = Some((batch_lsn, data.to_vec())),
                BatchEntry::Batch { lsn, data } => got.push((lsn, data.to_vec())),
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(snap, Some((10, b"view@10".to_vec())));
        assert_eq!(got, want[10..].to_vec());
        // The journal goes on: a new checkpoint, then a recovery to it.
        let next = bl.append(b"x").unwrap();
        bl.checkpoint_upto(b"view@next", next).unwrap();
        drop(bl);
        let mut bl = BatchLog::open(&mut dev).unwrap();
        let mut snap = None;
        bl.replay_with_snapshot(|e| {
            if let BatchEntry::Snapshot { batch_lsn, data, .. } = e {
                snap = Some((batch_lsn, data.to_vec()));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(snap, Some((next, b"view@next".to_vec())));
    }
}

/// A crash at every device operation inside a streamed checkpoint (and with every cut model):
/// recovery gives the previous checkpoint and the tail, or the new checkpoint — never an error,
/// never anything acknowledged missing — and the journal takes a checkpoint again afterwards.
#[test]
fn a_crash_anywhere_inside_a_streamed_checkpoint_recovers() {
    let blocks = 2 + 2 * 12 + 10 * 64;
    let o = FormatOptions { disk_uuid: [6; 16], node_uuid: [8; 16], seg_blocks: 64, mirror_blocks: 12 };
    let batch = |i: u64| golden_pattern(200 + (i as usize * 97) % 900, i);
    let mut completed = false;
    let mut crashes = 0;
    for n in 0..400u64 {
        let mut dev = FaultyBlockDevice::new(blocks, n);
        dev.model = CutModel { lost: 1 + n % 3, persisted: 1 + n % 2, torn: n % 2, garbage: n % 5 / 4 };
        let mut bl = BatchLog::format(&mut dev, o).unwrap();
        for i in 1..=30u64 {
            bl.append(&batch(i)).unwrap();
        }
        bl.checkpoint_upto(b"view@15", 15).unwrap();
        for i in 31..=40u64 {
            bl.append(&batch(i)).unwrap();
        }
        bl.flush(40).unwrap();
        // The new snapshot: about four chunks, in pieces; a crash armed at operation n of it.
        let view = golden_pattern(4 * bl.log().chunk_size() + 1234, 40);
        bl.log_mut().device_mut().crash_after(n);
        let mut rng = Rng::new(n);
        let chunk = bl.log().chunk_size() as u64;
        let r = (|| {
            bl.checkpoint_begin(40, view.len() as u64)?;
            let mut at = 0;
            while at < view.len() {
                let k = (rng.range(1, 2 * chunk) as usize).min(view.len() - at);
                bl.checkpoint_data(&view[at..at + k])?;
                at += k;
            }
            bl.checkpoint_end()
        })();
        drop(bl);
        if r.is_ok() && !dev.is_dead() {
            completed = true;
        } else {
            crashes += 1;
        }
        dev.crash_after(1 << 60); // disarm
        dev.power_cut();
        let mut bl = BatchLog::open(&mut dev).unwrap_or_else(|e| panic!("crash at op {n}: {e:?}"));
        let (mut snap, mut got) = (None, Vec::new());
        bl.replay_with_snapshot(|e| {
            match e {
                BatchEntry::Snapshot { batch_lsn, offset, data, .. } => {
                    let s = snap.get_or_insert((batch_lsn, Vec::new()));
                    assert_eq!(offset, s.1.len() as u64);
                    s.1.extend_from_slice(data);
                }
                BatchEntry::Batch { lsn, data } => got.push((lsn, data.to_vec())),
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("crash at op {n}: replay {e:?}"));
        let want_after = |from: u64| (from + 1..=40).map(|i| (i, batch(i))).collect::<Vec<_>>();
        match snap {
            Some((15, s)) => {
                assert_eq!(s, b"view@15", "op {n}");
                assert_eq!(got, want_after(15), "op {n}: the tail after the old checkpoint");
            }
            Some((40, s)) => {
                assert!(s == view, "op {n}: the new snapshot whole");
                assert!(got.is_empty(), "op {n}");
            }
            other => panic!("op {n}: snapshot {:?}", other.map(|s| (s.0, s.1.len()))),
        }
        // The journal goes on after the crash: another checkpoint, and it is the one recovered.
        let l = bl.append(b"after").unwrap();
        bl.checkpoint_upto(b"view@after", l).unwrap();
        drop(bl);
        let mut bl = BatchLog::open(&mut dev).unwrap();
        let mut s2 = None;
        bl.replay_with_snapshot(|e| {
            if let BatchEntry::Snapshot { batch_lsn, data, .. } = e {
                s2 = Some((batch_lsn, data.to_vec()));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(s2, Some((l, b"view@after".to_vec())), "op {n}");
        if completed {
            break;
        }
    }
    assert!(completed, "the checkpoint never completed in 400 operations");
    assert!(crashes > 10, "{crashes} crash points");
}

/// The whole view of the checkpoint as of `upto`, read back in pieces of at most `max` bytes.
fn read_view<D: BlockDevice>(bl: &mut BatchLog<D>, upto: u64, max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        match bl.snapshot_read(upto, out.len() as u64, max).unwrap() {
            SnapRead::Gone => return None,
            SnapRead::Found { total, data } => {
                assert!(data.len() <= max);
                if data.is_empty() {
                    assert_eq!(out.len() as u64, total, "an empty piece only at the end");
                    return Some(out);
                }
                out.extend_from_slice(data);
                assert!(out.len() as u64 <= total);
            }
        }
    }
}

/// A snapshot is read back from the media by offset (review 11.11, HIGH-1 (d): the copy's seed
/// streamed from the journal instead of a second copy of the view in the guardian's heap): the
/// newest checkpoint and the one before it, byte for byte, in pieces of any size and from any
/// offset, while appends, flushes and a prepared flush go on; a checkpoint two behind is `Gone`,
/// never other bytes; after a reopen the replayed snapshot reads back too.
#[test]
fn a_snapshot_reads_back_in_pieces_while_the_journal_goes_on() {
    let mut dev = MemDevice::new(2 + 2 * 12 + 24 * 64);
    let o = FormatOptions { disk_uuid: [9; 16], node_uuid: [8; 16], seg_blocks: 64, mirror_blocks: 12 };
    let mut bl = BatchLog::format(&mut dev, o).unwrap();
    let chunk = bl.log().chunk_size();
    let mut rng = Rng::new(77);
    assert_eq!(bl.snapshot_read(1, 0, 100).unwrap(), SnapRead::Gone, "no checkpoint yet");
    let mut n = 0u64;
    let mut app = |bl: &mut BatchLog<&mut MemDevice>, k: u64| {
        for _ in 0..k {
            n += 1;
            bl.append(&golden_pattern(10 + (n as usize * 337) % 2000, n)).unwrap();
            if n % 7 == 0 {
                bl.flush(n).unwrap();
            }
        }
    };
    app(&mut bl, 40);
    // several chunks, the last one short
    let v1 = golden_pattern(5 * chunk + 1234, 2001);
    streamed(&mut bl, &v1, 30, &mut rng);
    assert_eq!(read_view(&mut bl, 30, 1000).as_deref(), Some(&v1[..]));
    assert_eq!(read_view(&mut bl, 30, usize::MAX).as_deref(), Some(&v1[..]), "a piece ends at its chunk's end");
    assert_eq!(bl.snapshot_read(29, 0, 100).unwrap(), SnapRead::Gone, "no checkpoint as of that batch");
    // any offset, forward and back; the bytes are the view's at that offset
    for _ in 0..200 {
        let at = rng.range(0, v1.len() as u64 + 10);
        let max = rng.range(1, 3 * chunk as u64) as usize;
        match bl.snapshot_read(30, at, max).unwrap() {
            SnapRead::Found { total, data } => {
                assert_eq!(total, v1.len() as u64);
                let at = (at as usize).min(v1.len());
                assert_eq!(data, &v1[at..at + data.len()]);
                assert_eq!(data.is_empty(), at == v1.len());
            }
            SnapRead::Gone => panic!("the newest checkpoint is live"),
        }
    }
    // the journal goes on between the pieces: appends, flushes, a prepared flush in flight
    let mut got = Vec::new();
    while got.len() < v1.len() {
        match bl.snapshot_read(30, got.len() as u64, 700).unwrap() {
            SnapRead::Found { data, .. } => got.extend_from_slice(data),
            SnapRead::Gone => panic!("live"),
        }
        app(&mut bl, 1);
        if got.len() % 3 == 0 {
            if let Some((p, target)) = bl.prepare_flush().unwrap() {
                // one more piece while the batch is in flight
                if let SnapRead::Found { data, .. } = bl.snapshot_read(30, got.len() as u64, 300).unwrap() {
                    got.extend_from_slice(data);
                }
                for (lba, buf) in &p.writes {
                    bl.log_mut().device_mut().write(*lba, buf).unwrap();
                }
                bl.complete_flush(p.last_lsn, target, true).unwrap();
            }
        }
    }
    assert!(got == v1, "the view read back while the journal was written");
    // a second checkpoint: both read back, the pieces of the two interleaved
    let upto2 = bl.last() - 3;
    let v2 = golden_pattern(2 * chunk, 2002);
    streamed(&mut bl, &v2, upto2, &mut rng);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    while a.len() < v1.len() || b.len() < v2.len() {
        for (upto, want, out) in [(30, &v1, &mut a), (upto2, &v2, &mut b)] {
            match bl.snapshot_read(upto, out.len() as u64, 5000).unwrap() {
                SnapRead::Found { total, data } => {
                    assert_eq!(total, want.len() as u64);
                    out.extend_from_slice(data);
                }
                SnapRead::Gone => panic!("the newest and the previous checkpoint are both live"),
            }
        }
    }
    assert!(a == v1 && b == v2);
    // an empty view, and now the first one is two behind: gone, whatever the media still holds
    app(&mut bl, 5);
    let upto3 = bl.last();
    streamed(&mut bl, b"", upto3, &mut rng);
    assert_eq!(bl.snapshot_read(upto3, 0, 100).unwrap(), SnapRead::Found { total: 0, data: &[] });
    assert_eq!(bl.snapshot_read(30, 0, 100).unwrap(), SnapRead::Gone);
    assert_eq!(read_view(&mut bl, upto2, 4096).as_deref(), Some(&v2[..]), "the previous one still reads");
    // after a restart the replayed snapshot reads back; the one before it is not tracked
    app(&mut bl, 9);
    let upto4 = bl.last() - 2;
    let v4 = golden_pattern(3 * chunk + 17, 2004);
    streamed(&mut bl, &v4, upto4, &mut rng);
    let last = bl.last();
    bl.flush(last).unwrap();
    drop(bl);
    let mut bl = BatchLog::open(&mut dev).unwrap();
    bl.replay_with_snapshot(|_| Ok(())).unwrap();
    assert_eq!(read_view(&mut bl, upto4, 9999).as_deref(), Some(&v4[..]));
    assert_eq!(bl.snapshot_read(upto3, 0, 100).unwrap(), SnapRead::Gone);
    // and the journal still takes a checkpoint and reads that one
    let l = bl.append(b"after").unwrap();
    streamed(&mut bl, b"view after", l, &mut rng);
    assert_eq!(read_view(&mut bl, l, 3).as_deref(), Some(&b"view after"[..]));
    assert_eq!(read_view(&mut bl, upto4, 1 << 20).as_deref(), Some(&v4[..]));
}

/// A chunk of a live snapshot damaged on the media is an error of the read (the caller starts
/// over from a fresh checkpoint), never wrong bytes; the journal's writes are not failed by it.
#[test]
fn a_damaged_chunk_fails_the_read_not_the_journal() {
    let mut dev = MemDevice::new(2 + 2 * 12 + 24 * 64);
    let o = FormatOptions { disk_uuid: [9; 16], node_uuid: [8; 16], seg_blocks: 64, mirror_blocks: 12 };
    let mut bl = BatchLog::format(&mut dev, o).unwrap();
    let chunk = bl.log().chunk_size();
    let mut rng = Rng::new(5);
    let l = bl.append(b"one").unwrap();
    let v = golden_pattern(4 * chunk, 3001);
    streamed(&mut bl, &v, l, &mut rng);
    assert_eq!(read_view(&mut bl, l, 1 << 20).as_deref(), Some(&v[..]));
    // flip a byte of the view's third chunk on the media: find it by its bytes
    let needle = v[2 * chunk + 100..2 * chunk + 132].to_vec();
    let blocks = bl.log().device().blocks();
    let mut hit = None;
    let mut buf = vec![0u8; BLOCK];
    for lba in 0..blocks {
        bl.log_mut().device_mut().read(lba, &mut buf).unwrap();
        if let Some(i) = buf.windows(needle.len()).position(|w| w == needle) {
            hit = Some((lba, i));
        }
    }
    // the last hit is the chunk in its segment (an earlier one may be the mirror slot's image)
    let (lba, i) = hit.expect("the chunk is on the media");
    bl.log_mut().device_mut().read(lba, &mut buf).unwrap();
    buf[i] ^= 0x40;
    bl.log_mut().device_mut().write(lba, &buf).unwrap();
    let mut at = 0u64;
    let failed = loop {
        match bl.snapshot_read(l, at, 1 << 20) {
            Ok(SnapRead::Found { data, .. }) if !data.is_empty() => {
                assert_eq!(data, &v[at as usize..at as usize + data.len()], "what is given is the view");
                at += data.len() as u64;
            }
            Ok(_) => break false,
            Err(_) => break true,
        }
    };
    assert!(failed, "the damaged chunk is not handed out");
    assert!(at <= 2 * chunk as u64 + 8, "the read stopped at the damaged chunk, at {at}");
    // the journal goes on
    let l2 = bl.append(b"two").unwrap();
    bl.flush(l2).unwrap();
    streamed(&mut bl, b"fresh", l2, &mut rng);
    assert_eq!(read_view(&mut bl, l2, 100).as_deref(), Some(&b"fresh"[..]));
}

// ---- recovery reads the journal once: open walks snapshot chunks by header ----

use crate::format::REC_HEADER;

/// Counts the bytes read through it.
struct Counting<'a> {
    d: &'a mut MemDevice,
    read: u64,
}

impl BlockDevice for Counting<'_> {
    fn blocks(&self) -> u64 {
        self.d.blocks()
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
        self.read += buf.len() as u64;
        self.d.read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
        self.d.write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        self.d.flush()
    }
    fn volatile_cache(&self) -> bool {
        self.d.volatile_cache()
    }
}

/// Production-like chunks (about 1 MiB) in 4 MiB segments.
const BIG_SEG: u32 = 1024;
const BIG_MIR: u32 = 260;

fn big_dev() -> MemDevice {
    MemDevice::new(2 + 2 * BIG_MIR as u64 + 12 * BIG_SEG as u64)
}

fn bigger_dev() -> MemDevice {
    MemDevice::new(2 + 2 * BIG_MIR as u64 + 24 * BIG_SEG as u64)
}

struct Built {
    /// `(checkpoint lsn, snapshot lsn)` of every checkpoint, oldest first.
    cps: Vec<(u64, u64)>,
    views: Vec<Vec<u8>>,
    commits: Vec<(u64, Vec<u8>)>,
    chunk: usize,
}

/// `n` rounds of 20 commits and a checkpoint of a 3.5-chunk view, then (if `tail`) 5 more commits.
fn build(dev: &mut MemDevice, n: usize, tail: bool) -> Built {
    build_v(dev, n, tail, 3)
}

/// [`build`] with views of `view_chunks` + 0.5 chunks.
fn build_v(dev: &mut MemDevice, n: usize, tail: bool, view_chunks: usize) -> Built {
    let mut log = Log::format(&mut *dev, opts(BIG_SEG, BIG_MIR)).unwrap();
    let chunk = log.chunk_size();
    let mut b = Built { cps: Vec::new(), views: Vec::new(), commits: Vec::new(), chunk };
    let commit = |log: &mut Log<&mut MemDevice>, b: &mut Built, k: usize, i: usize| {
        let d = alloc::format!("batch {k}-{i}").into_bytes();
        let l = log.append(&d).unwrap();
        b.commits.push((l, d));
    };
    for k in 0..n {
        for i in 0..20 {
            commit(&mut log, &mut b, k, i);
        }
        log.flush(log.last_lsn()).unwrap();
        let v = golden_pattern(view_chunks * chunk + chunk / 2, 100 + k as u64);
        let snap = log.last_lsn();
        let c = log.checkpoint(snap, &v).unwrap();
        b.cps.push((c, snap));
        b.views.push(v);
    }
    if tail {
        for i in 0..5 {
            commit(&mut log, &mut b, n, i);
        }
        log.flush(log.last_lsn()).unwrap();
    }
    b
}

/// Flips a bit of the last copy of `needle` on the media (the segment's, not the mirror slot's).
fn flip_last(dev: &mut MemDevice, needle: &[u8]) {
    let bytes = dev.bytes();
    let first = needle[0];
    let mut hit = None;
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if bytes[i] == first && &bytes[i..i + needle.len()] == needle {
            hit = Some(i);
        }
        i += 1;
    }
    let at = hit.expect("the bytes are on the media");
    dev.bytes_mut()[at] ^= 0x40;
}

fn view_needle(b: &Built, k: usize, chunk_no: usize) -> Vec<u8> {
    let at = chunk_no * b.chunk + 100;
    b.views[k][at..at + 32].to_vec()
}

fn expect_replay<D: BlockDevice>(log: &mut Log<D>, b: &Built, k: usize) {
    let (snap, commits) = collect(log);
    assert!(snap == b.views[k], "the snapshot of checkpoint {k}");
    let want: Vec<_> = b.commits.iter().filter(|(l, _)| *l > b.cps[k].1).cloned().collect();
    assert_eq!(commits, want);
}

#[test]
fn open_reads_only_the_chosen_snapshot_and_replay_reads_it_once() {
    let mut mem = bigger_dev();
    let b = build_v(&mut mem, 2, true, 16);
    let snap = b.views[1].len() as u64;
    let mut dev = Counting { d: &mut mem, read: 0 };
    let mut log = Log::open(&mut dev).unwrap();
    let r = *log.recovery();
    assert_eq!(r.checkpoint, Some(b.cps[1]));
    assert!(!r.fell_back);
    assert_eq!(r.snapshot_checked, snap);
    let opened = log.device().read;
    // The walk reads headers and COMMITs; the newest snapshot is read once to check it; the older
    // one is not read at all (before: everything, ≥ both snapshots). Besides: both mirror slots and
    // the evidence scan (Recovery 4) — the rest of the end segment and the next one when its header
    // is unreadable: up to two segments.
    let other = 2 * BIG_MIR as u64 * BLOCK as u64 + 2 * BIG_SEG as u64 * BLOCK as u64 + (1 << 20);
    assert!(opened < snap + other && opened < 2 * snap, "open read {opened} for a snapshot of {snap}");
    expect_replay(&mut log, &b, 1);
    let replayed = log.device().read - opened;
    // The snapshot once, the COMMIT part by headers over the chunks (before: the snapshot twice).
    // Besides: a read window past each pass's last record, the COMMITs.
    assert!(replayed < snap + (3 << 20) && replayed < snap + snap / 4, "replay read {replayed} for a snapshot of {snap}");
}

#[test]
fn a_damaged_chunk_outside_the_mirror_is_found_at_open_and_falls_back() {
    for chunk_no in [0, 1, 3] {
        let mut dev = big_dev();
        let b = build(&mut dev, 2, true);
        let n = view_needle(&b, 1, chunk_no);
        flip_last(&mut dev, &n);
        let mut log = Log::open(&mut dev).unwrap();
        let r = *log.recovery();
        assert!(r.fell_back && !r.mirror_repaired, "chunk {chunk_no}: {r:?}");
        assert_eq!(r.checkpoint, Some(b.cps[0]));
        expect_replay(&mut log, &b, 0);
        drop(log);
        // The next open sees the same journal: the same choice.
        let mut log = Log::open(&mut dev).unwrap();
        assert_eq!(log.recovery().checkpoint, Some(b.cps[0]));
        expect_replay(&mut log, &b, 0);
    }
}

#[test]
fn a_damaged_chunk_of_the_last_batch_is_repaired_from_the_mirror() {
    let mut dev = big_dev();
    let b = build(&mut dev, 2, false);
    // The checkpoint was the last flush: its last chunk is in the mirror slot.
    let n = view_needle(&b, 1, 3);
    flip_last(&mut dev, &n);
    let mut log = Log::open(&mut dev).unwrap();
    let r = *log.recovery();
    assert!(r.mirror_repaired && !r.fell_back, "{r:?}");
    assert_eq!(r.checkpoint, Some(b.cps[1]));
    expect_replay(&mut log, &b, 1);
}

#[test]
fn a_wrong_snapshot_crc_with_good_chunks_falls_back() {
    // Every chunk record is intact, only the snapshot CRC in the CHECKPOINT disagrees (a forged
    // record with good record CRCs): the whole-snapshot check at open is what catches it.
    let mut dev = big_dev();
    let b = build(&mut dev, 2, true);
    let seed = crate::crc::Seed::new(&[1; 16]);
    let (cp, _) = b.cps[1];
    let bytes = dev.bytes_mut();
    let mut at = None;
    let mut i = 0;
    while i + REC_HEADER <= bytes.len() {
        if let Some(h) = crate::format::decode_rec(seed, &bytes[i..i + REC_HEADER]) {
            if h.typ == crate::format::T_CHECKPOINT && h.lsn == cp {
                at = Some((i, h));
            }
        }
        i += 8;
    }
    let (i, mut h) = at.expect("the CHECKPOINT record");
    let p = i + REC_HEADER;
    bytes[p + 20] ^= 1; // snap_crc
    h.pcrc = seed.crc(&bytes[p..p + h.len as usize]);
    crate::format::encode_rec(seed, &h, &mut bytes[i..i + REC_HEADER]);
    let mut log = Log::open(&mut dev).unwrap();
    let r = *log.recovery();
    assert!(r.fell_back, "{r:?}");
    assert_eq!(r.checkpoint, Some(b.cps[0]));
    expect_replay(&mut log, &b, 0);
}

#[test]
fn both_live_snapshots_damaged_is_an_explicit_error() {
    let mut dev = big_dev();
    let b = build(&mut dev, 3, true);
    // After the third checkpoint the journal starts after the first one's snapshot LSN.
    for k in [1, 2] {
        let n = view_needle(&b, k, 1);
        flip_last(&mut dev, &n);
    }
    assert!(matches!(Log::open(&mut dev).err(), Some(Error::Corrupt { .. })));
    // One damaged: the other one is used.
    let mut dev = big_dev();
    let b = build(&mut dev, 3, true);
    let n = view_needle(&b, 2, 2);
    flip_last(&mut dev, &n);
    let mut log = Log::open(&mut dev).unwrap();
    assert!(log.recovery().fell_back);
    expect_replay(&mut log, &b, 1);
}

#[test]
fn a_snapshot_that_changes_after_open_fails_the_replay_and_hands_out_only_good_bytes() {
    let mut dev = big_dev();
    let b = build(&mut dev, 2, true);
    let n = view_needle(&b, 1, 2);
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().checkpoint, Some(b.cps[1]));
    flip_last(log.device_mut(), &n);
    let mut got = Vec::new();
    let err = loop {
        match log.replay_next(1 << 16) {
            Ok(Some(Entry::Snapshot { data, offset, .. })) => {
                assert_eq!(offset as usize, got.len());
                got.extend_from_slice(data);
            }
            Ok(Some(Entry::Commit { .. })) => panic!("commits after a damaged snapshot"),
            Ok(None) => panic!("the replay ended over a damaged snapshot"),
            Err(e) => break e,
        }
    };
    assert!(matches!(err, Error::Corrupt { .. }), "{err:?}");
    assert!(got.len() <= 2 * b.chunk && got[..] == b.views[1][..got.len()]);
}

#[test]
fn a_rotten_segment_header_inside_a_snapshot_is_inferred_and_rewritten() {
    let mut dev = big_dev();
    let b = build(&mut dev, 2, true);
    let seed = crate::crc::Seed::new(&[1; 16]);
    let area = 2 + 2 * BIG_MIR as usize;
    // A segment whose first record is a snapshot chunk of the chosen checkpoint.
    let idx = (1..12usize)
        .find(|&idx| {
            let at = (area + idx * BIG_SEG as usize + 1) * BLOCK;
            crate::format::decode_rec(seed, &dev.bytes()[at..at + REC_HEADER]).is_some_and(|h| h.typ == crate::format::T_SNAP_CHUNK && h.lsn > b.cps[0].0)
        })
        .expect("a segment that starts with a chunk");
    dev.bytes_mut()[(area + idx * BIG_SEG as usize) * BLOCK + 20] ^= 1;
    let mut log = Log::open(&mut dev).unwrap();
    let r = *log.recovery();
    assert!(r.headers_repaired == 1 && !r.fell_back, "{r:?}");
    expect_replay(&mut log, &b, 1);
    drop(log);
    let mut log = Log::open(&mut dev).unwrap();
    assert_eq!(log.recovery().headers_repaired, 0);
    expect_replay(&mut log, &b, 1);
}

// ---- the catch-up read from a known COMMIT ----

fn cbatch(i: u64) -> Vec<u8> {
    let mut b = vec![(i % 251) as u8; 3000 + (i as usize * 37) % 2000];
    b.extend_from_slice(&i.to_le_bytes());
    b
}

/// What a read gave, short; a found batch is checked against [`cbatch`].
fn cgot(r: BatchRead) -> alloc::string::String {
    match r {
        BatchRead::Found(b) => {
            let n = u64::from_le_bytes(b[b.len() - 8..].try_into().unwrap());
            assert_eq!(b, cbatch(n), "batch {n} intact");
            alloc::format!("batch {n}")
        }
        other => alloc::format!("{other:?}"),
    }
}

/// `n` batches of 3-5 KiB in 4 MiB segments, flushed every 50, a checkpoint after each of `cks`.
fn catchup_journal(dev: &mut MemDevice, n: u64, cks: &[u64]) {
    let mut bl = BatchLog::format(&mut *dev, opts(BIG_SEG, BIG_MIR)).unwrap();
    for i in 1..=n {
        assert_eq!(bl.append(&cbatch(i)).unwrap(), i);
        if i % 50 == 0 {
            bl.flush(i).unwrap();
        }
        if cks.contains(&i) {
            bl.checkpoint(b"view").unwrap();
        }
    }
    bl.flush(n).unwrap();
}

/// A read from the hint the writer gives.
fn rh<D: BlockDevice>(rd: &mut BatchReader, bl: &mut BatchLog<D>, lsn: u64) -> BatchRead {
    let h = bl.hint(lsn);
    rd.read_hinted(bl.log_mut().device_mut(), lsn, h).unwrap()
}

/// The walk from the tail, on a fresh reader: the oracle.
fn walked<D: BlockDevice>(dev: &mut D, lsn: u64) -> alloc::string::String {
    cgot(BatchReader::new().read(dev, lsn).unwrap())
}

/// Right after a restart the keeper of the copy is a batch or two behind: the first read costs
/// about one read window from the nearest mark the replay left, not a walk of the live tail.
#[test]
fn catch_up_read_right_after_replay_is_about_one_read() {
    let mut dev = bigger_dev();
    catchup_journal(&mut dev, 6000, &[1000]);
    let mut c = Counting { d: &mut dev, read: 0 };
    let mut bl = BatchLog::open(&mut c).unwrap();
    bl.replay_with_snapshot(|_| Ok(())).unwrap();
    assert!(bl.marks() > 10 && bl.marks() < 200, "{} marks", bl.marks());
    // before: the walk from the oldest live segment
    bl.log_mut().device_mut().read = 0;
    assert_eq!(walked(bl.log_mut().device_mut(), 5999), "batch 5999");
    let walk = bl.log_mut().device_mut().read;
    // after: from the mark
    let mut rd = BatchReader::new();
    bl.log_mut().device_mut().read = 0;
    let h = bl.hint(5999);
    assert!(h.is_some_and(|h| h.batch() <= 5999 && h.batch() > 5800), "{h:?}");
    assert_eq!(cgot(rd.read_hinted(bl.log_mut().device_mut(), 5999, h).unwrap()), "batch 5999");
    let hinted = bl.log_mut().device_mut().read;
    // the superblock (2 blocks) and at most two read windows of 256 KiB from the mark
    assert!(hinted <= 2 * 4096 + 2 * 256 * 1024 + 8 * 4096, "hinted read {hinted} bytes");
    assert!(walk >= 20 * hinted, "walk {walk} bytes, hinted {hinted}");
    std::eprintln!("catch-up read of batch 5999 of 6000 after replay: walk {walk} B, from the mark {hinted} B");
    assert_eq!((rd.hint_hits, rd.hint_misses), (1, 0));
    // the next one goes on from there (no hint needed: the reader stands right before it)
    bl.log_mut().device_mut().read = 0;
    assert_eq!(cgot(rh(&mut rd, &mut bl, 6000)), "batch 6000");
    assert!(bl.log_mut().device_mut().read <= 256 * 1024 + 4096);
    assert_eq!(rh(&mut rd, &mut bl, 6001), BatchRead::NotYet);
    // appended after the restart: marked by the append, read from the mark once durable
    for i in 6001..=6100 {
        bl.append(&cbatch(i)).unwrap();
    }
    assert!(bl.hint(6100).unwrap().batch() <= 6000, "not durable: no mark past it");
    bl.flush(6100).unwrap();
    let mut rd = BatchReader::new();
    bl.log_mut().device_mut().read = 0;
    assert_eq!(cgot(rh(&mut rd, &mut bl, 6099)), "batch 6099");
    assert!(bl.log_mut().device_mut().read <= 2 * 4096 + 2 * 256 * 1024 + 8 * 4096);
    // backwards: from the mark again, not the tail
    bl.log_mut().device_mut().read = 0;
    assert_eq!(cgot(rh(&mut rd, &mut bl, 3000)), "batch 3000");
    assert!(bl.log_mut().device_mut().read <= 2 * 4096 + 2 * 256 * 1024 + 8 * 4096);
    assert_eq!((rd.hint_hits, rd.hint_misses), (2, 0));
}

/// Through segment recycling and checkpoints: every read from a hint answers what the walk from
/// the tail answers; a hint kept from before its segment was freed and reused is a miss, never
/// another batch; marks of freed segments go.
#[test]
fn catch_up_hints_through_rotation_and_checkpoints() {
    let mut dev = big_dev();
    let mut bl = BatchLog::format(&mut dev, opts(BIG_SEG, BIG_MIR)).unwrap();
    let mut live = BatchReader::new();
    let mut next = 1u64;
    let mut old = None;
    let n = 15000u64;
    for i in 1..=n {
        bl.append(&cbatch(i)).unwrap();
        if i % 50 == 0 {
            bl.flush(i).unwrap();
            // the keeper follows the node, a little behind
            while next + 20 <= i {
                assert_eq!(cgot(rh(&mut live, &mut bl, next)), alloc::format!("batch {next}"));
                next += 1;
            }
        }
        if i == 200 {
            bl.flush(i).unwrap();
            old = bl.hint(150);
            assert!(old.is_some());
        }
        if i % 1500 == 0 {
            bl.checkpoint(b"view").unwrap();
            for l in [i, i - 700, i.saturating_sub(2900).max(1), 1] {
                let h = bl.hint(l);
                let d = bl.log_mut().device_mut();
                let mut rd = BatchReader::new();
                assert_eq!(cgot(rd.read_hinted(d, l, h).unwrap()), walked(d, l), "batch {l} after the checkpoint at {i}");
                assert_eq!(rd.hint_misses, 0, "a mark of a live segment matches");
            }
        }
    }
    assert!(live.hint_hits > 0);
    // recycled: the first segments were freed and written again
    let d = bl.log_mut().device_mut();
    assert!(walked(d, 1).starts_with("Gone"), "{}", walked(d, 1));
    assert!(bl.hint(150).is_none(), "the marks of freed segments are gone");
    let old = old.unwrap();
    for l in [150, n - 10, n] {
        let mut rd = BatchReader::new();
        let d = bl.log_mut().device_mut();
        assert_eq!(cgot(rd.read_hinted(d, l, Some(old)).unwrap()), walked(d, l), "a stale hint, batch {l}");
        assert_eq!(rd.hint_misses, 1, "the stale hint is seen as such");
    }
    assert!(bl.marks() < 2 * 48, "{} marks over a 48 MiB journal", bl.marks());
}

/// A hint that does not point at the COMMIT it names (another offset, record or batch LSN, a
/// position outside the journal) is a miss: the walk answers, never a wrong batch. No hint: the
/// walk, as before.
#[test]
fn catch_up_forged_hints_and_misses_fall_back_to_the_walk() {
    let mut dev = bigger_dev();
    catchup_journal(&mut dev, 3000, &[]);
    let mut bl = BatchLog::open(&mut dev).unwrap();
    bl.replay_with_snapshot(|_| Ok(())).unwrap();
    for lsn in [2500u64, 2999] {
        let h = bl.hint(lsn).unwrap();
        let (b, r) = (h.batch(), h.rec_for_test());
        let forged = [
            h.forged(b, r, 8),
            h.forged(b, r, 4096),
            h.forged(b, r, -4096),
            h.forged(b, r, 1 << 40),
            h.forged(b + 1, r, 0),
            h.forged(b, r + 1, 0),
            h.forged(b - 1, r - 1, 0),
            h.forged(b, r, -(h.pos_off_for_test() as i64)),
        ];
        for f in forged {
            let mut rd = BatchReader::new();
            let d = bl.log_mut().device_mut();
            assert_eq!(cgot(rd.read_hinted(d, lsn, Some(f)).unwrap()), alloc::format!("batch {lsn}"), "{f:?}");
            assert_eq!((rd.hint_hits, rd.hint_misses), (0, 1), "{f:?}");
        }
        // a hint past the batch asked is not used; none at all: the walk
        let mut rd = BatchReader::new();
        let d = bl.log_mut().device_mut();
        assert_eq!(cgot(rd.read_hinted(d, lsn - 300, Some(h)).unwrap()), alloc::format!("batch {}", lsn - 300));
        assert_eq!(cgot(rd.read_hinted(d, lsn, None).unwrap()), alloc::format!("batch {lsn}"));
        assert_eq!((rd.hint_hits, rd.hint_misses), (0, 0));
    }
    // a batch older than every mark: no hint, the walk
    let first = bl.hint(u64::MAX).map(|_| ()).and(bl.hint(1));
    let d = bl.log_mut().device_mut();
    assert_eq!(cgot(BatchReader::new().read_hinted(d, 1, first).unwrap()), "batch 1");
}
