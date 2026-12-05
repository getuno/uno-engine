// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! F1 in the manager model: `FORK` of a running VM with copy on write (`docs/F1_FORK_DESIGN.md`).
//! The model backend plays the kernel objects and records every breach of the fork contract: a
//! chunk shared across accounts, a shared chunk some holder can still write, a chunk revoked while
//! a VM maps it, a chunk handed out again while it is shared. On seL4 the backend does not fork yet,
//! so the manager there answers `NOT_IMPLEMENTED` (checked here with `fork: false` as well).

mod common;
use common::*;
use uno_ctl::testkit::Rng;
use uno_ctl::*;
use vm_model::*;

const SRC: u64 = 1;
const CHILD: u64 = 2;

fn fork_world() -> World<'static> {
    world_fork(Config::new(1024, 4))
}

fn fork_cmd(child_id: u64, n: u32, child_paused: bool) -> Command {
    let c = create_spec(n, 1, 1);
    Command::Fork(Fork {
        child_paused,
        child_id,
        disk_ring: c.disk_ring,
        net_ring: c.net_ring,
        disk2_ring: c.disk2_ring,
        guest_mac: [2, 0, 0, 0xF0, 0, n as u8],
        guest_ip4: [10, 31, 0, n as u8],
    })
}

/// A running VM with `touched` chunks of RAM backed (16 at most).
fn running_vm(w: &mut World, id: u64, touched: u32) {
    w.ok(id, Command::Create(create_spec(id as u32, 16, 2)));
    w.ok(id, Command::Resume);
    w.touch(id, 0, touched);
}

fn cow(w: &mut World, id: u64, gpa: u32) -> Result<(), VmmDeny> {
    let slot = w.slot(id);
    w.now += 1;
    w.m.vmm_mem_cow(slot, w.now, gpa)
}

fn release(w: &mut World, id: u64, gpa: u32) -> Result<(), VmmDeny> {
    let slot = w.slot(id);
    w.now += 1;
    w.m.vmm_mem_release(slot, w.now, gpa)
}

fn chunk_at(w: &World, id: u64, gpa: u32) -> Option<Chunk> {
    w.m.backend().ram_lookup(w.slot(id), gpa)
}

fn holders(w: &World, chunk: Chunk) -> usize {
    w.m.backend().shared.get(&chunk).map_or(0, |h| h.len())
}

#[test]
fn fork_shares_every_chunk_read_only_and_both_run() {
    let mut w = fork_world();
    running_vm(&mut w, SRC, 6);
    let free_before = w.m.accounting().pool_free;
    let committed_before = w.m.accounting().committed_chunks;
    let rsp = w.ok(SRC, fork_cmd(CHILD, 9, false));
    w.check();
    assert_ne!(rsp.incarnation, 0);
    let stats = w.call(CHILD, Command::Stats);
    assert_eq!(stats.incarnation, rsp.incarnation, "FORK answers with the child's incarnation");
    assert_eq!(w.state(SRC), Some(VmState::Running), "the source runs on");
    assert_eq!(w.state(CHILD), Some(VmState::Running));
    let (src, child) = (w.slot(SRC), w.slot(CHILD));
    let b = w.m.backend();
    assert_eq!(b.vms[&child].forked_from, Some(src));
    for gpa in 0..6 {
        let c = b.vms[&src].ram[&gpa];
        assert_eq!(b.vms[&child].ram[&gpa], c, "the child maps the very chunk");
        assert!(b.vms[&src].ro.contains(&gpa) && b.vms[&child].ro.contains(&gpa), "read-only in both");
        assert_eq!(holders(&w, c), 2);
    }
    // the child's RAM costs no chunk, only its metadata; it is committed like a CREATE
    let meta = u64::from(w.m.config().meta_base_chunks + w.m.config().meta_chunks_per_gib);
    assert_eq!(u64::from(free_before - w.m.accounting().pool_free), meta);
    assert_eq!(w.m.accounting().committed_chunks, committed_before + meta + 16);
    assert_eq!(w.vm_stats(CHILD).mem_max_bytes, 16 * CHUNK_BYTES);
}

#[test]
fn a_write_copies_and_the_last_holder_takes_the_chunk_back() {
    let mut w = fork_world();
    running_vm(&mut w, SRC, 4);
    w.ok(SRC, fork_cmd(CHILD, 9, true));
    assert_eq!(w.state(CHILD), Some(VmState::Paused), "flag 0: the child stays paused");
    let old = chunk_at(&w, SRC, 1).unwrap();

    // the source writes first: it gets a copy, the child keeps the original
    let free = w.m.accounting().pool_free;
    assert_eq!(cow(&mut w, SRC, 1), Ok(()));
    w.check();
    let copy = chunk_at(&w, SRC, 1).unwrap();
    assert_ne!(copy, old);
    assert_eq!(chunk_at(&w, CHILD, 1), Some(old));
    assert_eq!(w.m.accounting().pool_free, free - 1);
    assert!(!w.m.backend().vms[&w.slot(SRC)].ro.contains(&1), "the copy is writable");
    assert_eq!(holders(&w, old), 1);

    // the child writes next: it is the last holder, no copy
    assert_eq!(cow(&mut w, CHILD, 1), Ok(()));
    w.check();
    assert_eq!(chunk_at(&w, CHILD, 1), Some(old));
    assert_eq!(w.m.accounting().pool_free, free - 1, "no second copy");
    assert_eq!(w.m.backend().held.get(&old), Some(&w.slot(CHILD)), "the original is the child's own again");
    assert_eq!((w.m.backend().cows, w.m.backend().adoptions), (1, 1));

    // nothing left to break on either side
    assert_eq!(cow(&mut w, SRC, 1), Err(VmmDeny::Mapping));
    assert_eq!(cow(&mut w, CHILD, 1), Err(VmmDeny::Mapping));
    assert_eq!(cow(&mut w, CHILD, 7), Err(VmmDeny::Mapping), "not backed");
    assert_eq!(cow(&mut w, CHILD, 16), Err(VmmDeny::Range));
    w.check();
}

#[test]
fn destroying_either_side_leaves_the_other_its_memory() {
    for first in [SRC, CHILD] {
        let mut w = fork_world();
        let initial = w.m.accounting();
        running_vm(&mut w, SRC, 8);
        w.ok(SRC, fork_cmd(CHILD, 9, false));
        assert_eq!(cow(&mut w, SRC, 0), Ok(()));
        assert_eq!(cow(&mut w, CHILD, 5), Ok(()));
        let second = if first == SRC { CHILD } else { SRC };
        w.ok(first, Command::Destroy);
        w.drain();
        w.check();
        // the survivor still maps all 8 chunks; nothing it maps was revoked or handed out
        assert_eq!((0..8).filter(|g| chunk_at(&w, second, *g).is_some()).count(), 8);
        // what it shared is now its alone: a write takes it back without a copy
        let free = w.m.accounting().pool_free;
        for gpa in 0..8 {
            assert!(matches!(cow(&mut w, second, gpa), Ok(()) | Err(VmmDeny::Mapping)));
        }
        assert_eq!(w.m.accounting().pool_free, free, "the last holder never copies");
        w.ok(second, Command::Destroy);
        w.drain();
        w.check();
        assert_eq!(w.m.accounting(), initial, "first {first}: accounting back at the start");
        assert!(w.m.backend().held.is_empty() && w.m.backend().shared.is_empty());
    }
}

#[test]
fn a_fork_of_a_fork_and_release_by_reference() {
    let mut w = fork_world();
    let initial = w.m.accounting();
    running_vm(&mut w, SRC, 3);
    w.ok(SRC, fork_cmd(CHILD, 9, false));
    w.ok(CHILD, fork_cmd(3, 10, false));
    w.check();
    let c = chunk_at(&w, SRC, 2).unwrap();
    assert_eq!(holders(&w, c), 3);
    assert_eq!(chunk_at(&w, 3, 2), Some(c));
    // MEM_RELEASE of a shared chunk drops one reference; the last one revokes it
    let revokes = w.m.backend().revokes;
    assert_eq!(release(&mut w, SRC, 2), Ok(()));
    assert_eq!(release(&mut w, CHILD, 2), Ok(()));
    assert_eq!(w.m.backend().revokes, revokes, "still mapped by VM 3");
    let free = w.m.accounting().pool_free;
    assert_eq!(release(&mut w, 3, 2), Ok(()));
    assert_eq!(w.m.backend().revokes, revokes + 1);
    assert_eq!(w.m.accounting().pool_free, free + 1);
    w.check();
    for id in [CHILD, SRC, 3] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    assert_eq!(w.m.accounting(), initial);
}

#[test]
fn fork_refusals() {
    // a backend or a pool that cannot share: NOT_IMPLEMENTED, as on seL4 today
    let mut w = world(Config::new(1024, 4));
    running_vm(&mut w, SRC, 1);
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::NotImplemented);
    let mut w = fork_world();
    w.m.backend_mut().fork = false;
    running_vm(&mut w, SRC, 1);
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::NotImplemented);

    let mut w = fork_world();
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::NoSuchVm);
    let mut c = create_spec(1, 16, 2);
    c.budget.quota_us = 100_000;
    w.ok(SRC, Command::Create(c));
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::BadState); // Created: nothing to copy yet
    w.ok(SRC, Command::Resume);
    w.ok(4, Command::Create(create_spec(4, 16, 1)));
    w.err(SRC, fork_cmd(4, 9, false), Status::Exists);
    w.err(SRC, fork_cmd(CHILD, 4, false), Status::RingBusy); // VM 4's rings
    // R3: windows no VM has but the service VM still holds
    let held = create_spec(9, 1, 1).disk_ring;
    w.m.backend_mut().rings_held.insert(held);
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::RingBusy);
    w.m.backend_mut().rings_held.clear();
    // a SET_VCPUS under way: the child's shape is not settled
    w.ok(SRC, Command::SetVcpus { vcpu_online: 1 });
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::Busy);
    assert_eq!(w.report(SRC, VmmReport::VcpusApplied { online: 1 }), Ok(()));
    w.ok(SRC, fork_cmd(CHILD, 9, false));
    w.check();

    // the commit limit counts the child like a CREATE of the source's size
    let mut w = world_fork(Config { commit_limit_chunks: 30, ..Config::new(1024, 4) });
    running_vm(&mut w, SRC, 1);
    w.err(SRC, fork_cmd(CHILD, 9, false), Status::Overcommit);
    w.check();
}

#[test]
fn fork_of_a_vm_with_a_device_is_refused() {
    let mut w = fork_world();
    w.m.backend_mut().features |= FEATURE_PCI_PASSTHROUGH;
    w.m.backend_mut().devs.insert(0x0300);
    let mut c = create_spec(1, 16, 1);
    c.pci_dev = PCI_DEV_PRESENT | 0x0300;
    w.ok(SRC, Command::Create(c));
    w.ok(SRC, Command::Resume);
    let rsp = w.err(SRC, fork_cmd(CHILD, 9, false), Status::NotImplemented);
    assert_eq!(rsp.detail, Field::PciDev.wire());
    w.check();
}

#[test]
fn every_backend_failure_of_a_fork_is_contained() {
    // fail the n-th call of each fork operation in a fork + writes + destroy scenario: the
    // invariants hold, no contract is broken, and at the end everything is back unless a revoke
    // failed (then the memory is held back by a quarantine)
    for op in FORK_OPS.into_iter().chain([Op::ArenaGrant, Op::VmCreate, Op::VmPause, Op::VmRun, Op::ChunkRevoke]) {
        for n in 1..=8 {
            let mut w = fork_world();
            let initial = w.m.accounting();
            running_vm(&mut w, SRC, 5);
            w.m.backend_mut().fail_at.insert(op, n);
            let forked = w.call(SRC, fork_cmd(CHILD, 9, false)).status == Status::Ok;
            w.check();
            for (id, gpa) in [(SRC, 0), (CHILD, 0), (SRC, 3), (CHILD, 4), (CHILD, 1)] {
                if w.m.slot_of(id).is_some() {
                    let _ = cow(&mut w, id, gpa);
                    w.check();
                }
            }
            if forked && w.m.slot_of(CHILD).is_some() {
                let _ = release(&mut w, CHILD, 2);
                w.check();
            }
            for id in [SRC, CHILD] {
                if w.m.slot_of(id).is_some() {
                    w.ok(id, Command::Destroy);
                }
            }
            w.drain();
            w.check();
            let end = w.m.accounting();
            assert_eq!((end.live, end.destroying, end.committed_chunks), (0, 0, 0), "{op:?} #{n}");
            if end.quarantined == 0 {
                assert_eq!(end.pool_free, initial.pool_free, "{op:?} #{n}: memory lost without a quarantine");
                assert!(w.m.backend().held.is_empty() && w.m.backend().shared.is_empty(), "{op:?} #{n}");
            }
        }
    }
}

#[test]
fn random_forks_writes_and_destroys_keep_every_invariant() {
    // a lineage of up to 6 VMs of one account forking, writing, releasing and dying in random
    // order; now and then a VM of another account joins (it must never see a shared chunk)
    let (mut total_forks, mut cows, mut adoptions) = (0u32, 0u64, 0u64);
    for seed in 0..40u64 {
        let mut rng = Rng::new(0xF0_4C + seed);
        let mut w = world_fork(Config { reclaim_chunks_per_tick: 3, reclaim_scan_per_tick: 40, ..Config::new(512, 4) });
        let initial = w.m.accounting();
        let mut next_id = 1u64;
        let mut ring = 0u32;
        let mut forks = 0u32;
        for _ in 0..400 {
            let ids: Vec<u64> = (1..next_id).filter(|id| w.m.slot_of(*id).is_some()).collect();
            match rng.below(10) {
                0 if ids.len() < 6 => {
                    let mut c = create_spec(ring, 8, 1);
                    ring += 1;
                    c.tenant = 1 + rng.below(2);
                    let id = next_id;
                    next_id += 1;
                    if w.call(id, Command::Create(c)).status == Status::Ok {
                        let _ = w.call(id, Command::Resume);
                    }
                }
                1 | 2 if !ids.is_empty() && ids.len() < 6 => {
                    let src = rng.pick(&ids);
                    let id = next_id;
                    next_id += 1;
                    if w.call(src, fork_cmd(id, ring, rng.chance(1, 3))).status == Status::Ok {
                        forks += 1;
                    }
                    ring += 1;
                }
                3..=5 if !ids.is_empty() => {
                    let id = rng.pick(&ids);
                    let slot = w.slot(id);
                    let gpa = rng.below(9) as u32;
                    w.now += 1;
                    let _ = w.m.vmm_mem_request(slot, w.now, gpa);
                    let _ = cow(&mut w, id, rng.below(9) as u32);
                }
                6 if !ids.is_empty() => {
                    let id = rng.pick(&ids);
                    let _ = release(&mut w, id, rng.below(9) as u32);
                }
                7 if !ids.is_empty() => {
                    let _ = w.call(rng.pick(&ids), Command::Destroy);
                }
                _ => {
                    w.m.tick(w.now);
                }
            }
            w.now += 50;
            w.check();
        }
        assert!(forks > 3, "seed {seed}: only {forks} forks");
        total_forks += forks;
        for id in 1..next_id {
            if w.m.slot_of(id).is_some() {
                w.ok(id, Command::Destroy);
            }
        }
        w.drain();
        w.check();
        assert_eq!(w.m.accounting(), initial, "seed {seed}");
        assert!(w.m.backend().held.is_empty() && w.m.backend().shared.is_empty(), "seed {seed}");
        cows += w.m.backend().cows;
        adoptions += w.m.backend().adoptions;
    }
    println!("{total_forks} forks, {cows} copies on write, {adoptions} chunks taken back without a copy");
    assert!(cows > 100 && adoptions > 100);
}
