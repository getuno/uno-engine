// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-ctl 1.1: resources of a running VM — `SET_VCPUS` (vCPUs on and off, the CPU quota split
//! anew) and `SET_MEM_MAX` (the RAM ceiling up and down in 2 MiB chunks). What is checked every
//! time: the accounting invariants, that the VM never holds more CPU budget than its quota (sum of
//! the budgets the backend was told), and that destroying the VM — in the middle of a change or
//! after it — gives back exactly what it took.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

const PERIOD: u32 = 100_000;

fn node() -> World<'static> {
    // 2 GiB pool, 4 cores
    world(Config::new(1024, 4))
}

/// A running VM with `possible` vCPUs, `online` of them on, `quota_us` per 100 ms, 8 chunks of
/// RAM (ceiling) out of `mem_possible`.
fn running_vm(w: &mut World, id: u64, online: u16, possible: u16, quota_us: u32, mem_possible: u32) -> Slot {
    let mut c = create_spec(id as u32, 8, 1);
    c.vcpu_online = online;
    c.vcpu_possible = possible;
    c.budget = Budget { quota_us, period_us: PERIOD };
    c.mem_possible_bytes = u64::from(mem_possible) * CHUNK_BYTES;
    w.ok(id, Command::Create(c));
    w.ok(id, Command::Resume);
    w.check();
    w.slot(id)
}

fn set_vcpus(n: u16) -> Command {
    Command::SetVcpus { vcpu_online: n }
}

fn set_mem(chunks: u32) -> Command {
    Command::SetMemMax { mem_max_bytes: u64::from(chunks) * CHUNK_BYTES }
}

/// vCPU -> budget the backend holds for the VM in `slot`.
fn budgets(w: &World, slot: Slot) -> Vec<(u16, u32)> {
    w.m.backend().vms[&slot].vcpus.iter().map(|(v, (_, b, _))| (*v, *b)).collect()
}

/// The pending events of one kind for `vm_id`: their `arg`s.
fn args(w: &mut World, vm_id: u64, kind: EventKind) -> Vec<u64> {
    w.events().into_iter().filter(|e| e.vm_id == vm_id && e.kind == kind).map(|e| e.arg).collect()
}

/// The VM never holds more CPU than its quota, and the invariants hold.
fn within_quota(w: &mut World, slot: Slot, quota_us: u32) {
    w.check();
    assert!(w.m.backend().budget_sum(slot) <= u64::from(quota_us), "budgets {:?} above the quota", budgets(w, slot));
}

/// The accounting without the event count (events are fetched or not, as the test goes).
fn acct(w: &World) -> Accounting {
    Accounting { events_pending: 0, ..w.m.accounting() }
}

fn last_cmd(w: &World, slot: Slot) -> Option<VmmCmd> {
    w.m.backend().vms[&slot].cmds.last().copied()
}

#[test]
fn vcpus_1_2_4_2_1_with_the_quota_split_anew() {
    let mut w = node();
    let quota = 100_000; // one core's worth for the whole VM
    let slot = running_vm(&mut w, 1, 1, 4, quota, 8);
    assert_eq!(budgets(&w, slot), vec![(0, 100_000)]);
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target, s.vcpu_possible), (1, 1, 4));

    // ---- up 1 -> 2: budgets at once, the VMM told, done when the VMM says so
    w.ok(1, set_vcpus(2));
    assert_eq!(budgets(&w, slot), vec![(0, 50_000), (1, 50_000)]);
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetVcpus { online: 2 }));
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target), (2, 2));
    assert_eq!(&w.m.accounting().core_ppm[..4], &[500_000, 500_000, 0, 0], "a new vCPU on the least loaded core");
    within_quota(&mut w, slot, quota);
    assert!(args(&mut w, 1, EventKind::VcpusDone).is_empty(), "not done before the VMM says so");
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 2 }), Ok(()));
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![2]);
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 2 }), Err(VmmDeny::BadState), "nothing in progress");

    // ---- up 2 -> 4
    w.ok(1, set_vcpus(4));
    assert_eq!(budgets(&w, slot), vec![(0, 25_000), (1, 25_000), (2, 25_000), (3, 25_000)]);
    assert_eq!(&w.m.accounting().core_ppm[..4], &[250_000; 4]);
    within_quota(&mut w, slot, quota);
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 4 }), Ok(()));
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![4]);

    // ---- down 4 -> 2: nothing is taken before the guest lets go
    w.ok(1, set_vcpus(2));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetVcpus { online: 2 }));
    assert_eq!(budgets(&w, slot).len(), 4, "the leaving vCPUs keep their budget for now");
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target), (4, 2));
    // the cores are charged for what comes: 50 % for the staying ones, 25 % for the leaving ones
    assert_eq!(&w.m.accounting().core_ppm[..4], &[500_000, 500_000, 250_000, 250_000]);
    within_quota(&mut w, slot, quota);
    w.err(1, Command::SetBudget(Budget { quota_us: 50_000, period_us: PERIOD }), Status::Busy);
    w.ok(1, set_vcpus(2)); // the same change again: nothing new
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 4 }), Err(VmmDeny::BadState), "not the target");
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 3 }), Err(VmmDeny::BadState));
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 2 }), Ok(()));
    assert_eq!(budgets(&w, slot), vec![(0, 50_000), (1, 50_000)]);
    assert_eq!(w.m.backend().vms[&slot].parked.iter().copied().collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(&w.m.accounting().core_ppm[..4], &[500_000, 500_000, 0, 0]);
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target), (2, 2));
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![2]);
    within_quota(&mut w, slot, quota);

    // ---- down 2 -> 1
    w.ok(1, set_vcpus(1));
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 1 }), Ok(()));
    assert_eq!(budgets(&w, slot), vec![(0, 100_000)]);
    assert_eq!(&w.m.accounting().core_ppm[..4], &[1_000_000, 0, 0, 0]);
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![1]);
    within_quota(&mut w, slot, quota);

    // LIST shows the vCPUs that may run
    let Body::List(page) = w.ok(0, Command::List { cursor: 0 }).body else { panic!() };
    assert_eq!(page.as_slice()[0].vcpu_online, 1);
}

#[test]
fn set_vcpus_refusals_change_nothing() {
    let mut w = node();
    let slot = running_vm(&mut w, 1, 2, 4, 200_000, 8);
    let before = w.m.accounting();
    let calls = w.m.backend().calls;
    let inv = |f: Field| f.wire();

    // more than possible
    assert_eq!(w.err(1, set_vcpus(5), Status::InvalidArg).detail, inv(Field::VcpuOnline));
    // 200 ms over 1 vCPU would be 2 cores' worth for one vCPU
    assert_eq!(w.err(1, set_vcpus(1), Status::InvalidArg).detail, inv(Field::CpuQuota));
    // no such VM, a stale incarnation
    w.err(9, set_vcpus(2), Status::NoSuchVm);
    assert_eq!(w.call_on(0, 1, 77, set_vcpus(3)).status, Status::Stale);
    assert_eq!(w.m.accounting(), before);
    assert_eq!(w.m.backend().calls, calls);

    // a quota too small for the new split (100 us per vCPU at least)
    let mut c = create_spec(2, 4, 1);
    c.vcpu_possible = 4;
    c.budget = Budget { quota_us: 300, period_us: 1_000 };
    w.ok(2, Command::Create(c));
    assert_eq!(w.err(2, set_vcpus(4), Status::InvalidArg).detail, inv(Field::CpuQuota));
    w.ok(2, set_vcpus(3));
    w.ok(2, Command::Destroy);

    // states: busy while a snapshot is written, refused once stopped
    w.ok(1, Command::Snapshot(Snapshot { resume_after: true, incremental: false, snapshot_handle: 5, parent_handle: 0 }));
    w.err(1, set_vcpus(3), Status::Busy);
    assert_eq!(w.report(1, VmmReport::SnapshotDone { ok: true, pages: 1 }), Ok(()));
    w.m.vm_fault(slot);
    w.err(1, set_vcpus(3), Status::BadState);
    w.ok(1, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(w.m.accounting().committed_chunks, 0);
}

#[test]
fn set_vcpus_respects_the_core_cap() {
    // two cores, at most one full core each
    let mut w = world(Config { core_cap_ppm: 1_000_000, ..Config::new(1024, 2) });
    let one = |w: &mut World, id: u64, online: u16, possible: u16, quota_us: u32| {
        let mut c = create_spec(id as u32, 4, 1);
        c.vcpu_online = online;
        c.vcpu_possible = possible;
        c.budget = Budget { quota_us, period_us: PERIOD };
        w.ok(id, Command::Create(c));
    };
    one(&mut w, 1, 1, 1, 70_000); // 70 % on core 0
    one(&mut w, 3, 1, 1, 70_000); // 70 % on core 1
    one(&mut w, 2, 2, 2, 60_000); // 30 % on each core
    assert_eq!(&w.m.accounting().core_ppm[..2], &[1_000_000, 1_000_000]);
    w.check();
    let before = w.m.accounting();
    let calls = w.m.backend().calls;
    // one vCPU of VM 2 would take 60 % of a core that has 30 % left
    w.err(2, set_vcpus(1), Status::NoCpu);
    assert_eq!(w.m.accounting(), before);
    assert_eq!(w.m.backend().calls, calls);
    // vCPUs stay on their cores: once VM 1 (on the core of VM 2's vCPU 0) is gone it fits
    w.ok(1, Command::Destroy);
    w.drain();
    w.ok(2, Command::Resume);
    w.ok(2, set_vcpus(1));
    assert_eq!(w.report(2, VmmReport::VcpusApplied { online: 1 }), Ok(()));
    w.check();
    assert!(w.m.accounting().core_ppm.iter().all(|l| *l <= 1_000_000));
}

#[test]
fn a_vm_that_never_ran_changes_at_once() {
    let mut w = node();
    let mut c = create_spec(1, 4, 1);
    c.vcpu_online = 4;
    c.vcpu_possible = 4;
    c.budget = Budget { quota_us: 100_000, period_us: PERIOD };
    w.ok(1, Command::Create(c));
    let slot = w.slot(1);
    w.ok(1, set_vcpus(1));
    // no guest to wait for: done, budgets moved, the VMM told (it boots with this)
    assert_eq!(budgets(&w, slot), vec![(0, 100_000)]);
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetVcpus { online: 1 }));
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![1]);
    w.ok(1, set_vcpus(3));
    assert_eq!(budgets(&w, slot), vec![(0, 33_333), (1, 33_333), (2, 33_333)]);
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![3]);
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 3 }), Err(VmmDeny::BadState));
    within_quota(&mut w, slot, 100_000);
    w.ok(1, Command::Resume);
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target), (3, 3));
}

#[test]
fn a_new_set_vcpus_replaces_the_one_in_progress() {
    let mut w = node();
    let quota = 100_000;
    let slot = running_vm(&mut w, 1, 4, 4, quota, 8);
    // down to 1, the guest is slow; then the service VM changes its mind: 3
    w.ok(1, set_vcpus(1));
    w.ok(1, set_vcpus(3));
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target), (4, 3));
    within_quota(&mut w, slot, quota);
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 1 }), Err(VmmDeny::BadState), "an answer to the old one");
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 3 }), Ok(()));
    assert_eq!(budgets(&w, slot), vec![(0, 33_333), (1, 33_333), (2, 33_333)]);
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![3]);
    // down to 2 and, before the guest answers, back up to 4: nothing is taken away at all
    w.ok(1, set_vcpus(2));
    w.ok(1, set_vcpus(4));
    assert_eq!(budgets(&w, slot), vec![(0, 25_000), (1, 25_000), (2, 25_000), (3, 25_000)]);
    let s = w.vm_stats(1);
    assert_eq!((s.vcpu_online, s.vcpu_target), (4, 4));
    within_quota(&mut w, slot, quota);
    assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 4 }), Ok(()));
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone), vec![4]);
    assert!(w.m.backend().vms[&slot].parked.is_empty(), "vCPU 3, parked before, has its budget back");
}

#[test]
fn destroy_in_every_phase_of_set_vcpus_leaks_nothing() {
    let mut w = node();
    let initial = w.m.accounting();
    // 0: parked vCPUs (a finished down); 1: a down in progress; 2: an up in progress;
    // 3: stopped (VMM fault) in the middle of a down; 4: paused in the middle of a down
    for phase in 0..5 {
        let id = 10 + phase;
        let slot = running_vm(&mut w, id, 4, 4, 100_000, 8);
        w.touch(id, 0, 4);
        match phase {
            0 => {
                w.ok(id, set_vcpus(1));
                assert_eq!(w.report(id, VmmReport::VcpusApplied { online: 1 }), Ok(()));
            }
            1 => {
                w.ok(id, set_vcpus(2));
            }
            2 => {
                w.ok(id, set_vcpus(1));
                assert_eq!(w.report(id, VmmReport::VcpusApplied { online: 1 }), Ok(()));
                w.ok(id, set_vcpus(3));
            }
            3 => {
                w.ok(id, set_vcpus(1));
                w.m.vm_fault(slot);
                assert_eq!(w.state(id), Some(VmState::Stopped));
            }
            _ => {
                w.ok(id, set_vcpus(1));
                w.ok(id, Command::Pause);
            }
        }
        w.check();
        w.ok(id, Command::Destroy);
        w.drain();
        w.check();
        let _ = w.events();
        assert_eq!(w.m.accounting(), initial, "phase {phase}");
    }
}

#[test]
fn hundred_cycles_up_and_down() {
    let mut w = node();
    let quota = 200_000;
    let slot = running_vm(&mut w, 1, 2, 8, quota, 8);
    let start = acct(&w);
    for cycle in 0..100u16 {
        let up = 3 + cycle % 6; // 3..8
        w.ok(1, set_vcpus(up));
        within_quota(&mut w, slot, quota);
        assert_eq!(w.report(1, VmmReport::VcpusApplied { online: up }), Ok(()));
        w.ok(1, set_vcpus(2));
        within_quota(&mut w, slot, quota);
        assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 2 }), Ok(()));
        assert_eq!(budgets(&w, slot), vec![(0, 100_000), (1, 100_000)]);
        assert_eq!(acct(&w), start, "cycle {cycle}");
    }
    assert_eq!(args(&mut w, 1, EventKind::VcpusDone).len(), 1, "events coalesce: one record");
}

#[test]
fn backend_failures_during_set_vcpus_stop_the_vm_and_destroy_gives_all_back() {
    let mut w = node();
    let initial = w.m.accounting();
    for (op, step) in [(Op::VcpuConfigure, 1), (Op::VcpuConfigure, 3), (Op::VmmCommand, 1), (Op::VcpuPark, 1)] {
        let slot = running_vm(&mut w, 1, 2, 4, 100_000, 8);
        w.touch(1, 0, 2);
        w.m.backend_mut().fail_at.insert(op, step);
        let st = if op == Op::VcpuPark {
            // up, then down: the failure comes when the guest's answer arrives
            w.ok(1, set_vcpus(1));
            assert_eq!(w.report(1, VmmReport::VcpusApplied { online: 1 }), Err(VmmDeny::Backend));
            Status::Backend
        } else {
            w.call(1, set_vcpus(4)).status
        };
        assert_eq!(st, Status::Backend, "{op:?}");
        let s = w.vm_stats(1);
        assert_eq!((s.state, s.stop_reason), (VmState::Stopped, StopReason::Backend), "{op:?}");
        w.check();
        assert!(w.m.backend().vms[&slot].killed);
        w.ok(1, Command::Destroy);
        w.drain();
        w.check();
        let _ = w.events();
        assert_eq!(w.m.accounting(), initial, "{op:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// SET_MEM_MAX
// ---------------------------------------------------------------------------------------------

#[test]
fn memory_ceiling_up_and_down_in_chunks() {
    let mut w = node();
    let slot = running_vm(&mut w, 1, 1, 1, 100_000, 32);
    let meta = w.vm_stats(1).mem_meta_bytes / CHUNK_BYTES;
    w.touch(1, 0, 8);
    assert_eq!(w.m.vmm_mem_request(slot, w.now, 8), Err(VmmDeny::Ceiling));
    assert_eq!(w.m.accounting().committed_chunks, meta + 8);

    // ---- up 8 -> 16: at once; the memory still comes on first touch
    let free = w.m.accounting().pool_free;
    w.ok(1, set_mem(16));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetMemMax { chunks: 16 }));
    assert_eq!(w.m.accounting().committed_chunks, meta + 16);
    assert_eq!(w.m.accounting().pool_free, free, "nothing is taken from the pool by the command");
    let s = w.vm_stats(1);
    assert_eq!((s.mem_max_bytes, s.mem_target_bytes, s.mem_ram_bytes), (16 * CHUNK_BYTES, 16 * CHUNK_BYTES, 8 * CHUNK_BYTES));
    assert_eq!(s.balloon_target_bytes, 16 * CHUNK_BYTES, "an untouched balloon target follows the ceiling");
    assert_eq!(args(&mut w, 1, EventKind::MemDone), vec![16 * CHUNK_BYTES]);
    w.touch(1, 8, 8);
    assert_eq!(w.m.vmm_mem_request(slot, w.now, 16), Err(VmmDeny::Ceiling));
    w.check();

    // ---- down 16 -> 4: the guest holds 16, the ceiling follows it down chunk by chunk
    w.ok(1, set_mem(4));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetMemMax { chunks: 4 }));
    let s = w.vm_stats(1);
    assert_eq!((s.mem_max_bytes, s.mem_target_bytes), (16 * CHUNK_BYTES, 4 * CHUNK_BYTES));
    assert!(args(&mut w, 1, EventKind::MemDone).is_empty());
    w.check();
    for (i, gpa) in (4..16).rev().enumerate() {
        assert_eq!(w.m.vmm_mem_request(slot, w.now, 20), Err(VmmDeny::Ceiling), "no new memory while shrinking");
        assert_eq!(w.m.vmm_mem_release(slot, w.now, gpa), Ok(()));
        let left = 15 - i as u64;
        assert_eq!(w.m.accounting().committed_chunks, meta + left.max(4));
        assert_eq!(w.vm_stats(1).mem_max_bytes, left.max(4) * CHUNK_BYTES);
        w.check();
    }
    assert_eq!(args(&mut w, 1, EventKind::MemDone), vec![4 * CHUNK_BYTES]);
    let s = w.vm_stats(1);
    assert_eq!((s.mem_max_bytes, s.mem_ram_bytes, s.balloon_target_bytes), (4 * CHUNK_BYTES, 4 * CHUNK_BYTES, 4 * CHUNK_BYTES));

    // ---- a ceiling below what is held but released in time: up again cancels the shrink
    w.ok(1, set_mem(2));
    assert_eq!(w.vm_stats(1).mem_max_bytes, 4 * CHUNK_BYTES);
    w.ok(1, set_mem(6));
    assert_eq!(w.vm_stats(1).mem_max_bytes, 6 * CHUNK_BYTES);
    assert_eq!(args(&mut w, 1, EventKind::MemDone), vec![6 * CHUNK_BYTES]);
    w.ok(1, set_mem(6)); // the same again: nothing new
    w.check();
    // the balloon stays within the ceiling
    w.ok(1, Command::BalloonTarget { target_bytes: 6 * CHUNK_BYTES });
    w.err(1, Command::BalloonTarget { target_bytes: 8 * CHUNK_BYTES }, Status::InvalidArg);
}

#[test]
fn memory_ceiling_refusals_change_nothing() {
    // a pool of 64 chunks, commitments up to 96
    let mut w = world(Config { commit_limit_chunks: 96, ..Config::new(64, 2) });
    let slot = running_vm(&mut w, 1, 1, 1, 100_000, 128);
    let before = w.m.accounting();
    let calls = w.m.backend().calls;
    // above mem_possible; zero is refused by the parser already
    assert_eq!(w.err(1, set_mem(129), Status::InvalidArg).detail, Field::MemMax.wire());
    // above the commit limit (meta 5 + 8 now; +84 would be 97)
    w.err(1, set_mem(92), Status::Overcommit);
    assert_eq!(w.m.accounting(), before);
    assert_eq!(w.m.backend().calls, calls);
    // the pool cannot back the growth right now (64 - 5 meta = 59 free; growth 60): no memory, POOL_LOW
    let free = w.m.accounting().pool_free;
    assert_eq!(free, 59);
    w.err(1, set_mem(8 + 60), Status::NoMemory);
    let ev = w.events();
    assert_eq!((ev.len(), ev[0].kind, ev[0].code), (1, EventKind::PoolLow, POOL_EXHAUSTED));
    let mut after = w.m.accounting();
    after.events_pending = before.events_pending;
    assert_eq!(after, before);
    // exactly what the pool has: fine
    w.ok(1, set_mem(8 + 59));
    w.check();
    // states
    w.ok(1, Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: 5, parent_handle: 0 }));
    w.err(1, set_mem(8), Status::Busy);
    assert_eq!(w.report(1, VmmReport::SnapshotDone { ok: true, pages: 1 }), Ok(()));
    w.ok(1, set_mem(8)); // paused: fine
    w.m.vm_fault(slot);
    w.err(1, set_mem(10), Status::BadState);
    w.check();
}

#[test]
fn memory_ceiling_backend_failure_rolls_back_and_stops_the_vm() {
    let mut w = node();
    let initial = w.m.accounting();
    for target in [16u32, 4] {
        let slot = running_vm(&mut w, 1, 1, 1, 100_000, 32);
        w.touch(1, 0, 8);
        let before = w.m.accounting();
        w.m.backend_mut().fail_at.insert(Op::VmmCommand, 1);
        w.err(1, set_mem(target), Status::Backend);
        let s = w.vm_stats(1);
        assert_eq!((s.state, s.stop_reason), (VmState::Stopped, StopReason::Backend));
        assert_eq!((s.mem_max_bytes, s.mem_target_bytes), (8 * CHUNK_BYTES, 8 * CHUNK_BYTES), "rolled back");
        let mut after = w.m.accounting();
        after.events_pending = before.events_pending;
        assert_eq!(after, before, "the accounting is as before the command");
        assert!(w.m.backend().vms[&slot].killed);
        w.check();
        w.ok(1, Command::Destroy);
        w.drain();
        let _ = w.events();
        assert_eq!(w.m.accounting(), initial);
    }
}

#[test]
fn destroy_while_the_ceiling_moves_leaks_nothing() {
    let mut w = node();
    let initial = w.m.accounting();
    for shrink in [false, true] {
        let slot = running_vm(&mut w, 1, 1, 1, 100_000, 64);
        w.touch(1, 0, 8);
        if shrink {
            w.ok(1, set_mem(2));
            assert_eq!(w.m.vmm_mem_release(slot, w.now, 7), Ok(()));
            assert_eq!(w.vm_stats(1).mem_max_bytes, 7 * CHUNK_BYTES);
        } else {
            w.ok(1, set_mem(40));
            w.touch(1, 8, 20);
        }
        w.check();
        w.ok(1, Command::Destroy);
        w.drain();
        w.check();
        let _ = w.events();
        assert_eq!(w.m.accounting(), initial, "shrink {shrink}");
        assert!(w.m.backend().held.is_empty());
    }
}

#[test]
fn hundred_memory_cycles() {
    let mut w = node();
    let slot = running_vm(&mut w, 1, 1, 1, 100_000, 64);
    w.touch(1, 0, 8);
    let start = acct(&w);
    for cycle in 0..100u32 {
        let up = 9 + cycle % 50;
        w.ok(1, set_mem(up));
        w.touch(1, 8, up - 8);
        w.ok(1, set_mem(8));
        for gpa in (8..up).rev() {
            assert_eq!(w.m.vmm_mem_release(slot, w.now, gpa), Ok(()));
        }
        w.check();
        assert_eq!(acct(&w), start, "cycle {cycle}");
    }
    assert_eq!(args(&mut w, 1, EventKind::MemDone), vec![8 * CHUNK_BYTES], "events coalesce: one record");
}

// ---------------------------------------------------------------------------------------------
// SET_MEM_MAX on a backend that plugs memory (B3: virtio-mem). The guest boots with the CREATE
// ceiling; above it the VMM asks for a chunk only when the guest plugs a block, and gives one
// back when the guest unplugs it. Over when the RAM held is the target, or given up where it
// stands when the guest stops making progress (or the pool runs out on the way up).
// ---------------------------------------------------------------------------------------------

const STALL: u64 = 1_000_000;

/// A node whose backend plugs memory, a stall limit of 1 s.
fn plug_node(cfg: Config) -> World<'static> {
    let mut w = world(Config { mem_stall_us: STALL, ..cfg });
    w.m.backend_mut().plug = true;
    w
}

/// A running VM that booted with 8 chunks (its floor) out of `mem_possible`, all of them held.
fn booted(w: &mut World, id: u64, mem_possible: u32) -> Slot {
    let slot = running_vm(w, id, 1, 1, 100_000, mem_possible);
    w.touch(id, 0, 8);
    w.check();
    slot
}

/// `MEM_DONE` records of `vm_id`: (code, arg in chunks).
fn mem_done(w: &mut World, vm_id: u64) -> Vec<(u16, u64)> {
    w.events()
        .into_iter()
        .filter(|e| e.vm_id == vm_id && e.kind == EventKind::MemDone)
        .map(|e| (e.code, e.arg / CHUNK_BYTES))
        .collect()
}

fn release(w: &mut World, slot: Slot, gpas: impl Iterator<Item = u32>) {
    for gpa in gpas {
        w.now += 1;
        assert_eq!(w.m.vmm_mem_release(slot, w.now, gpa), Ok(()), "release gpa chunk {gpa}");
    }
}

/// (mem_max, mem_target, ram) in chunks.
fn mem3(w: &mut World, vm_id: u64) -> (u64, u64, u64) {
    let s = w.vm_stats(vm_id);
    (s.mem_max_bytes / CHUNK_BYTES, s.mem_target_bytes / CHUNK_BYTES, s.mem_ram_bytes / CHUNK_BYTES)
}

#[test]
fn plug_up_and_down_are_over_when_the_guest_has_done_it() {
    let mut w = plug_node(Config::new(1024, 4));
    let slot = booted(&mut w, 1, 64);
    let meta = w.vm_stats(1).mem_meta_bytes / CHUNK_BYTES;

    // ---- up 8 -> 24: committed at once, MEM_DONE only when the guest has plugged all 16
    w.ok(1, set_mem(24));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetMemMax { chunks: 24 }));
    assert_eq!(w.m.accounting().committed_chunks, meta + 24);
    assert_eq!(mem3(&mut w, 1), (24, 24, 8));
    assert!(w.m.next_deadline_us().is_some());
    for gpa in 8..24 {
        assert!(mem_done(&mut w, 1).is_empty(), "not over before chunk {gpa}");
        w.touch(1, gpa, 1);
        w.check();
    }
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_OK, 24)]);
    assert_eq!(w.m.next_deadline_us(), None);
    assert_eq!(w.m.vmm_mem_request(slot, w.now, 24), Err(VmmDeny::Ceiling));

    // ---- down 24 -> 10: the ceiling follows the unplugged chunks, MEM_DONE at 10
    w.ok(1, set_mem(10));
    assert_eq!(mem3(&mut w, 1), (24, 10, 24));
    release(&mut w, slot, (11..24).rev());
    assert!(mem_done(&mut w, 1).is_empty());
    assert_eq!(w.m.accounting().committed_chunks, meta + 11);
    release(&mut w, slot, [10].into_iter());
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_OK, 10)]);
    assert_eq!(mem3(&mut w, 1), (10, 10, 10));
    assert_eq!(w.m.accounting().committed_chunks, meta + 10);
    w.check();

    // ---- the floor and the span
    assert_eq!(w.err(1, set_mem(7), Status::InvalidArg).detail, Field::MemMax.wire(), "below the boot RAM");
    assert_eq!(w.err(1, set_mem(65), Status::InvalidArg).detail, Field::MemMax.wire());
    w.ok(1, set_mem(8));
    release(&mut w, slot, [9, 8].into_iter());
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_OK, 8)]);
    w.check();
}

#[test]
fn a_guest_without_a_driver_is_given_up_and_nothing_stays_committed() {
    let mut w = plug_node(Config::new(1024, 4));
    let slot = booted(&mut w, 1, 64);
    let start = acct(&w);
    w.ok(1, set_mem(40));
    let at = w.now;
    assert_eq!(w.m.next_deadline_us(), Some(at + STALL));
    w.now = at + STALL - 1;
    w.m.tick(w.now);
    assert!(mem_done(&mut w, 1).is_empty(), "not before the stall limit");
    w.now = at + STALL;
    w.m.tick(w.now);
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_STALLED, 8)]);
    assert_eq!(mem3(&mut w, 1), (8, 8, 8));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetMemMax { chunks: 8 }), "the VMM stops asking the guest");
    assert_eq!(acct(&w), start, "the growth is no longer committed");
    assert_eq!(w.m.vmm_mem_request(slot, w.now, 8), Err(VmmDeny::Ceiling));
    assert_eq!(w.m.next_deadline_us(), None);
    w.check();
}

#[test]
fn a_guest_that_stops_half_way_keeps_what_it_has() {
    let mut w = plug_node(Config::new(1024, 4));
    let slot = booted(&mut w, 1, 64);
    let meta = w.vm_stats(1).mem_meta_bytes / CHUNK_BYTES;
    // up: 5 of 12 chunks, each one in less than the stall limit (progress re-arms the deadline)
    w.ok(1, set_mem(20));
    for gpa in 8..13 {
        w.now += STALL - 10;
        w.m.tick(w.now);
        w.touch(1, gpa, 1);
    }
    assert!(mem_done(&mut w, 1).is_empty());
    w.now += STALL;
    w.m.tick(w.now);
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_STALLED, 13)]);
    assert_eq!(mem3(&mut w, 1), (13, 13, 13));
    assert_eq!(w.m.accounting().committed_chunks, meta + 13);

    // down: a stubborn guest gives 2 of 5 chunks back, then nothing
    w.ok(1, set_mem(8));
    release(&mut w, slot, [12, 11].into_iter());
    assert_eq!(mem3(&mut w, 1), (11, 8, 11));
    w.now += STALL;
    w.m.tick(w.now);
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_STALLED, 11)]);
    assert_eq!(mem3(&mut w, 1), (11, 11, 11));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetMemMax { chunks: 11 }));
    assert_eq!(w.m.accounting().committed_chunks, meta + 11);
    w.check();
    // a late unplug after the give-up is still taken back
    release(&mut w, slot, [10].into_iter());
    assert_eq!(mem3(&mut w, 1), (11, 11, 10));
    w.check();
    // and the guest may plug it again up to the ceiling
    w.touch(1, 10, 1);
    w.check();
}

#[test]
fn time_the_guest_cannot_run_does_not_count() {
    let mut w = plug_node(Config::new(1024, 4));
    let _slot = booted(&mut w, 1, 64);
    w.ok(1, set_mem(16));
    w.ok(1, Command::Pause);
    assert_eq!(w.m.next_deadline_us(), None, "nothing to give up while paused");
    w.now += 10 * STALL;
    w.m.tick(w.now);
    assert!(mem_done(&mut w, 1).is_empty());
    w.ok(1, Command::Resume);
    let resumed = w.now;
    w.now = resumed + STALL - 1;
    w.m.tick(w.now);
    assert!(mem_done(&mut w, 1).is_empty(), "the limit starts anew at RESUME");
    w.now = resumed + STALL;
    w.m.tick(w.now);
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_STALLED, 8)]);
    w.check();

    // a VM that never ran: the change waits for the guest, whatever the time
    let mut c = create_spec(2, 8, 1);
    c.mem_possible_bytes = 64 * CHUNK_BYTES;
    w.ok(2, Command::Create(c));
    w.ok(2, set_mem(12));
    w.now += 10 * STALL;
    w.m.tick(w.now);
    assert!(mem_done(&mut w, 2).is_empty());
    w.ok(2, Command::Resume);
    w.touch(2, 0, 12);
    assert_eq!(mem_done(&mut w, 2), vec![(MEM_DONE_OK, 12)]);
    w.check();
}

#[test]
fn the_pool_running_out_on_the_way_up_ends_the_change() {
    // 64 chunks; a VM booted with 8, another one that takes what is left after the check
    let mut w = plug_node(Config { commit_limit_chunks: 1000, ..Config::new(64, 2) });
    let slot = booted(&mut w, 1, 64);
    let free = w.m.accounting().pool_free;
    w.ok(1, set_mem(8 + free)); // exactly what the pool has now: accepted
    w.touch(1, 8, 3);
    // somebody else takes the rest of the pool
    let mut c = create_spec(2, 64, 1);
    c.mem_possible_bytes = 64 * CHUNK_BYTES;
    w.ok(2, Command::Create(c));
    w.ok(2, Command::Resume);
    let left = w.m.accounting().pool_free;
    w.touch(2, 0, left);
    let _ = w.events();
    assert_eq!(w.m.vmm_mem_request(slot, w.now, 11), Err(VmmDeny::NoMemory));
    let ev = w.events();
    assert!(ev.iter().any(|e| e.kind == EventKind::PoolLow && e.code == POOL_EXHAUSTED));
    let done: Vec<_> = ev.iter().filter(|e| e.kind == EventKind::MemDone).map(|e| (e.code, e.arg / CHUNK_BYTES)).collect();
    assert_eq!(done, vec![(MEM_DONE_NO_MEMORY, 11)]);
    assert_eq!(mem3(&mut w, 1), (11, 11, 11));
    assert_eq!(last_cmd(&w, slot), Some(VmmCmd::SetMemMax { chunks: 11 }));
    w.check();
}

#[test]
fn a_new_set_mem_max_replaces_the_one_under_way() {
    let mut w = plug_node(Config::new(1024, 4));
    let slot = booted(&mut w, 1, 64);
    w.ok(1, set_mem(30));
    w.touch(1, 8, 4); // 12 held
    w.ok(1, set_mem(30)); // the same: nothing new
    w.ok(1, set_mem(10)); // now down: the ceiling is what is held
    assert_eq!(mem3(&mut w, 1), (12, 10, 12));
    release(&mut w, slot, [11, 10].into_iter());
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_OK, 10)]);
    // the target set to exactly what is held: over at once
    w.ok(1, set_mem(16));
    w.touch(1, 10, 2);
    w.ok(1, set_mem(12));
    assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_OK, 12)]);
    assert_eq!(w.m.next_deadline_us(), None);
    w.check();
}

#[test]
fn destroy_or_a_crash_during_a_plug_change_leaks_nothing() {
    let mut w = plug_node(Config::new(1024, 4));
    let initial = w.m.accounting();
    for (i, how) in ["destroy-up", "destroy-down", "crash-up", "crash-down"].iter().enumerate() {
        let id = 1 + i as u64;
        let slot = booted(&mut w, id, 64);
        w.ok(id, set_mem(16));
        w.touch(id, 8, 8);
        if how.ends_with("up") {
            w.ok(id, set_mem(40));
            w.touch(id, 16, 5);
        } else {
            w.ok(id, set_mem(8));
            release(&mut w, slot, [15, 14].into_iter());
        }
        assert!(w.m.next_deadline_us().is_some());
        if how.starts_with("crash") {
            w.m.vm_fault(slot);
            assert_eq!(w.m.next_deadline_us(), None);
            w.now += 10 * STALL;
            w.m.tick(w.now);
            w.check();
        }
        w.ok(id, Command::Destroy);
        w.drain();
        w.check();
        let _ = w.events();
        assert_eq!(w.m.accounting(), initial, "{how}");
        assert!(w.m.backend().held.is_empty());
    }
}

#[test]
fn hundred_plug_cycles_come_back_to_the_start() {
    let mut w = plug_node(Config::new(1024, 4));
    let slot = booted(&mut w, 1, 128);
    let start = acct(&w);
    for cycle in 0..100u32 {
        w.now += 1_000_000; // the VMM's request bucket refills
        let up = 9 + (cycle * 7) % 100;
        w.ok(1, set_mem(up));
        w.touch(1, 8, up - 8);
        w.ok(1, set_mem(8));
        release(&mut w, slot, (8..up).rev());
        w.check();
        assert_eq!(acct(&w), start, "cycle {cycle}");
        assert_eq!(mem_done(&mut w, 1), vec![(MEM_DONE_OK, 8)], "cycle {cycle}: up and down, coalesced");
    }
}

#[test]
fn without_the_feature_set_mem_max_is_not_implemented() {
    let mut w = node();
    w.m.backend_mut().features &= !FEATURE_SET_MEM_MAX;
    let rsp = w.ok(0, Command::Hello);
    let Body::Hello(h) = rsp.body else { panic!("not hello") };
    assert_eq!(h.features & FEATURE_SET_MEM_MAX, 0);
    let _slot = running_vm(&mut w, 1, 1, 1, 100_000, 32);
    w.err(1, set_mem(16), Status::NotImplemented);
    w.check();
}

#[test]
fn a_ceiling_the_image_cannot_boot_with_is_refused_before_anything_is_allocated() {
    let mut w = plug_node(Config::new(1024, 4));
    w.m.backend_mut().boot_limit = Some(16);
    let start = acct(&w);
    let mut c = create_spec(1, 17, 1);
    c.mem_possible_bytes = 64 * CHUNK_BYTES;
    assert_eq!(w.err(1, Command::Create(c), Status::InvalidArg).detail, Field::MemMax.wire());
    assert_eq!(acct(&w), start, "nothing allocated");
    let mut c = create_spec(1, 16, 1);
    c.mem_possible_bytes = 64 * CHUNK_BYTES;
    w.ok(1, Command::Create(c));
    w.check();
}
