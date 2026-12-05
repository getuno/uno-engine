// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! M1 criterion: 1 000 cycles of "create and destroy 50 VMs" — the resource accounting returns
//! exactly to where it started, every cycle.

mod common;
use common::*;
use uno_ctl::testkit::Rng;
use uno_ctl::*;
use vm_model::*;

const VMS: u32 = 50;

/// Create VM number `i` with a random shape and take it through a random bit of life.
fn live_a_little(w: &mut World, rng: &mut Rng, i: u32) {
    let id = 1 + u64::from(i);
    let mem = 1 + rng.below(16) as u32;
    let mut c = create_spec(i, mem, 1 + rng.below(4) as u16);
    c.vcpu_possible = c.vcpu_online + rng.below(3) as u16;
    c.mem_possible_bytes = c.mem_max_bytes + rng.below(3) * CHUNK_BYTES;
    if i % 5 == 0 {
        c.disk2_ring = 3 * i + 2;
    }
    let from_snapshot = rng.chance(1, 2);
    let mut lazy_pending = false;
    if from_snapshot {
        c.boot_mode = BootMode::Snapshot;
        c.boot_arg = 0;
    }
    w.ok(id, Command::Create(c));
    if rng.chance(1, 10) {
        return; // created and never started
    }
    if from_snapshot {
        w.ok(id, Command::Restore(Restore::plain(rng.chance(1, 2), 1 + u64::from(i))));
        w.ok(id, Command::Resume);
        if rng.chance(1, 10) {
            return; // destroyed in the middle of a restore
        }
        w.touch(id, 0, rng.below(u64::from(mem) + 1) as u32 / 2);
        w.report(id, VmmReport::RestoreReady { ok: true }).unwrap();
        if w.vm_stats(id).last_op_status == OP_IN_PROGRESS {
            // lazy: the rest is loaded in the background; sometimes it finishes, sometimes not
            if rng.chance(1, 2) {
                w.report(id, VmmReport::RestoreComplete).unwrap();
            } else {
                lazy_pending = true;
            }
        }
    } else {
        w.ok(id, Command::Resume);
    }
    let slot = w.slot(id);
    // the guest touches some of what is not backed yet
    let have = (w.vm_stats(id).mem_ram_bytes / CHUNK_BYTES) as u32;
    let more = rng.below(u64::from(mem - have) + 1) as u32;
    w.touch(id, have, more);
    match rng.below(10) {
        0 => {
            w.ok(id, Command::Pause);
        }
        1 => {
            let snapshot = Command::Snapshot(Snapshot {
                resume_after: rng.chance(1, 2),
                incremental: false,
                snapshot_handle: 77,
                parent_handle: 0,
            });
            if lazy_pending {
                w.err(id, snapshot, Status::Busy);
            } else {
                w.ok(id, snapshot);
                if rng.chance(1, 2) {
                    w.report(id, VmmReport::SnapshotDone { ok: true, pages: 512 }).unwrap();
                }
            }
        }
        2 => w.report(id, VmmReport::GuestPoweroff).unwrap(),
        3 => w.m.vm_fault(slot),
        4 => w.m.budget_timeout(slot, 0),
        5 => {
            // balloon: give some memory back
            let have = have + more;
            for gpa in 0..rng.below(u64::from(have) + 1) as u32 {
                assert_eq!(w.m.vmm_mem_release(slot, w.now, gpa), Ok(()));
            }
        }
        6 => {
            w.ok(id, Command::SetBudget(Budget { quota_us: 20_000 * u32::from(c.vcpu_online), period_us: 100_000 }));
        }
        _ => {}
    }
}

#[test]
fn thousand_cycles_of_fifty_vms_leak_nothing() {
    // 4 GiB pool: 50 VMs x (5 metadata + up to 16 RAM chunks) fit with room to spare
    let mut w = world(Config::new(2048, 16));
    let initial = w.m.accounting();
    let mut rng = Rng::new(0x5EED_C0DE);
    let cycles = 1_000u64;
    for cycle in 0..cycles {
        for i in 0..VMS {
            live_a_little(&mut w, &mut rng, i);
        }
        assert_eq!(w.m.accounting().live, VMS);
        if cycle % 50 == 0 {
            w.check();
        }
        // destroy all 50, in a different order every cycle
        let stride = [1u32, 3, 7, 9, 11, 13, 17, 19][cycle as usize % 8];
        for k in 0..VMS {
            let id = 1 + u64::from((k * stride + cycle as u32) % VMS);
            w.ok(id, Command::Destroy);
        }
        let acc = w.m.accounting();
        assert_eq!((acc.live, acc.destroying), (0, VMS), "cycle {cycle}");
        w.drain();
        // exactly the initial state: every chunk, every ppm of CPU, every ring window, no events
        assert_eq!(w.m.accounting(), initial, "cycle {cycle}");
        assert!(w.m.backend().held.is_empty(), "cycle {cycle}: the backend still holds memory");
        assert!(w.m.backend().vms.is_empty(), "cycle {cycle}: the backend still has VMs");
    }
    w.check();
    let n = w.node_stats();
    assert_eq!(n.creates_total, cycles * u64::from(VMS));
    assert_eq!((n.vms_live, n.vms_destroying, n.vms_quarantined), (0, 0, 0));
    assert_eq!(n.pool_free_bytes, n.pool_total_bytes);
    assert_eq!((n.committed_bytes, n.cpu_committed_ppm, n.rate_limited), (0, 0, 0));
    println!(
        "churn: {cycles} cycles x {VMS} VMs = {} created and destroyed, {} chunk revokes, accounting back to the start every cycle",
        n.creates_total,
        w.m.backend().revokes
    );
}

/// The same without waiting for the reclaim: the next generation is created while the previous
/// one is still being revoked, on a pool that is too small for two generations at once.
#[test]
fn cycles_overlapping_with_the_reclaim_leak_nothing() {
    let cfg = Config { reclaim_chunks_per_tick: 64, commit_limit_chunks: 4096, ..Config::new(1280, 16) };
    let mut w = world(cfg);
    let initial = w.m.accounting();
    let mut rng = Rng::new(0x5EED_0E11);
    let (mut waits, mut created) = (0u64, 0u64);
    for cycle in 0..300u64 {
        for i in 0..VMS {
            let id = 1 + u64::from(i);
            let c = create_spec(i, 16, 1 + rng.below(4) as u16);
            // the pool or the table may be short until the reclaim catches up: tick and retry
            loop {
                let rsp = w.call(id, Command::Create(c));
                match rsp.status {
                    Status::Ok => break,
                    Status::NoMemory | Status::NoSlots => {
                        waits += 1;
                        assert!(w.m.tick(w.now) || w.m.accounting().destroying == 0, "nothing to wait for");
                    }
                    other => panic!("cycle {cycle}, VM {id}: {other:?}"),
                }
            }
            created += 1;
            w.ok(id, Command::Resume);
            let slot = w.slot(id);
            // touch until the VM is full or the pool is empty
            for gpa in 0..16 {
                match w.m.vmm_mem_request(slot, w.now, gpa) {
                    Ok(()) => {}
                    Err(VmmDeny::NoMemory) => {
                        waits += 1;
                        w.m.tick(w.now);
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        if cycle % 25 == 0 {
            w.check();
        }
        for i in 0..VMS {
            w.ok(1 + u64::from(i), Command::Destroy);
            if rng.chance(1, 8) {
                w.m.tick(w.now);
            }
        }
    }
    w.drain();
    w.events(); // POOL_LOW notices
    assert_eq!(w.m.accounting(), initial);
    assert!(w.m.backend().held.is_empty());
    assert!(waits > 0, "the reclaim was never behind: the test did not overlap anything");
    w.check();
    println!("churn/overlap: {created} VMs created, {waits} requests found the pool still being reclaimed");
}
