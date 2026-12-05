// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests of the manager model: every command, every state, the accounting.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

fn small_world() -> World<'static> {
    // 2 GiB pool, 4 cores
    world(Config::new(1024, 4))
}

fn snap(resume_after: bool) -> Command {
    Command::Snapshot(Snapshot { resume_after, incremental: false, snapshot_handle: 0x51, parent_handle: 0 })
}

fn restore(lazy: bool) -> Command {
    Command::Restore(Restore::plain(lazy, 0x51))
}

#[test]
fn cold_boot_lifecycle() {
    let mut w = small_world();
    let before = w.m.accounting();

    let c = create_spec(0, 64, 2);
    let rsp = w.ok(7, Command::Create(c));
    assert_eq!(rsp.incarnation, 1);
    // 4 chunks base + 1 per GiB of mem_possible (64 chunks = 128 MiB -> 1)
    assert_eq!(rsp.body, Body::Created { meta_bytes: 5 * CHUNK_BYTES });
    assert_eq!(w.state(7), Some(VmState::Created));
    let slot = w.slot(7);
    {
        let vm = &w.m.backend().vms[&slot];
        let spec = vm.spec.unwrap();
        assert_eq!((spec.vm_id, spec.incarnation, spec.tenant), (7, 1, 1));
        assert_eq!((spec.vcpu_online, spec.vcpu_possible), (2, 2));
        assert_eq!((spec.mem_max_chunks, spec.mem_possible_chunks), (64, 64));
        assert_eq!(spec.rings, [0, 1, RING_NONE]);
        assert_eq!((spec.boot_mode, spec.boot_arg), (BootMode::Boot, 0x1000));
        assert_eq!((spec.guest_mac, spec.guest_ip4), (c.guest_mac, c.guest_ip4));
        assert_eq!(vm.arena.len(), 5, "metadata chunks are in the arena before anything is created");
        assert!(!vm.running);
        // quota / N: 200 ms per 100 ms for 2 vCPUs = one full core each, on different cores
        assert_eq!(vm.vcpus[&0], (0, 100_000, 100_000));
        assert_eq!(vm.vcpus[&1], (1, 100_000, 100_000));
    }
    let acc = w.m.accounting();
    assert_eq!(acc.pool_free, 1024 - 5);
    assert_eq!(acc.committed_chunks, 5 + 64);
    assert_eq!(&acc.core_ppm[..4], &[1_000_000, 1_000_000, 0, 0]);
    assert_eq!((acc.rings_in_use, acc.live), (2, 1));
    w.check();

    // a VM that has never run cannot be paused; RESUME starts the cold boot
    w.err(7, Command::Pause, Status::BadState);
    w.ok(7, Command::Resume);
    assert_eq!(w.state(7), Some(VmState::Running));
    assert!(w.m.backend().vms[&slot].running);
    w.ok(7, Command::Resume); // idempotent
    w.ok(7, Command::Pause);
    assert_eq!(w.state(7), Some(VmState::Paused));
    assert!(!w.m.backend().vms[&slot].running);
    w.ok(7, Command::Pause); // idempotent
    w.ok(7, Command::Resume);

    // the guest touches memory: chunks come from the pool on first touch
    w.touch(7, 0, 10);
    let s = w.vm_stats(7);
    assert_eq!(s.state, VmState::Running);
    assert_eq!(s.mem_ram_bytes, 10 * CHUNK_BYTES);
    assert_eq!(s.mem_meta_bytes, 5 * CHUNK_BYTES);
    assert_eq!((s.mem_max_bytes, s.mem_possible_bytes), (64 * CHUNK_BYTES, 64 * CHUNK_BYTES));
    assert_eq!(s.balloon_target_bytes, 64 * CHUNK_BYTES);
    assert_eq!((s.vcpu_online, s.vcpu_possible, s.tenant), (2, 2, 1));
    assert_eq!(s.budget, c.budget);
    assert_eq!((s.last_op, s.last_op_status), (0, OP_NONE));
    assert_eq!(w.m.accounting().pool_free, 1024 - 15);
    w.check();

    // DESTROY answers at once: the VM is stopped and every promise is released ...
    let revokes_before = w.m.backend().revokes;
    let rsp = w.ok(7, Command::Destroy);
    assert_eq!(rsp.incarnation, 1);
    assert_eq!(w.state(7), None);
    assert!(w.m.backend().vms[&slot].killed);
    assert_eq!(w.m.backend().revokes, revokes_before, "no revoke on the reply path of DESTROY");
    let acc = w.m.accounting();
    assert_eq!((acc.committed_chunks, acc.rings_in_use, acc.live, acc.destroying), (0, 0, 0, 1));
    assert_eq!(&acc.core_ppm[..4], &[0, 0, 0, 0]);
    assert_eq!(acc.pool_free, 1024 - 15, "... the memory comes back in the background");
    w.err(7, Command::Stats, Status::NoSuchVm);
    w.check();

    // ... and after the background reclaim everything is exactly as it was
    w.drain();
    assert_eq!(w.m.backend().revokes, revokes_before + 15);
    assert!(w.m.backend().held.is_empty());
    assert!(w.m.backend().vms.is_empty());
    assert_eq!(w.m.accounting(), before);
    w.check();
}

/// Create VM `id` (ring set `n`) and drive it into `state`. `from_snapshot` picks the kind of
/// `Created`.
fn vm_in(w: &mut World, id: u64, n: u32, state: VmState, from_snapshot: bool) {
    let mut c = create_spec(n, 16, 1);
    if from_snapshot || state == VmState::Restoring {
        c.boot_mode = BootMode::Snapshot;
        c.boot_arg = 0;
    }
    w.ok(id, Command::Create(c));
    match state {
        VmState::Created => {}
        VmState::Restoring => {
            w.ok(id, restore(true));
        }
        VmState::Running | VmState::Paused | VmState::Snapshotting | VmState::Stopped => {
            if from_snapshot {
                w.ok(id, restore(false));
                w.report(id, VmmReport::RestoreReady { ok: true }).unwrap();
            }
            w.ok(id, Command::Resume);
            match state {
                VmState::Paused => {
                    w.ok(id, Command::Pause);
                }
                VmState::Snapshotting => {
                    w.ok(id, snap(false));
                }
                VmState::Stopped => w.report(id, VmmReport::GuestPoweroff).unwrap(),
                _ => {}
            }
        }
    }
    assert_eq!(w.state(id), Some(state));
}

/// The transition table of UNO_CTL.md §6, cell by cell.
#[test]
fn every_command_in_every_state() {
    use uno_ctl::Status::{BadState, Busy, Ok as Good};
    use uno_ctl::VmState::*;
    let budget = Command::SetBudget(Budget { quota_us: 50_000, period_us: 100_000 });
    let balloon = Command::BalloonTarget { target_bytes: 8 * CHUNK_BYTES };
    // (state, created from a snapshot) x command -> (status, state afterwards)
    let table: Vec<((VmState, bool), Vec<(Command, Status, VmState)>)> = vec![
        (
            (Created, false),
            vec![
                (Command::Pause, BadState, Created),
                (Command::Resume, Good, Running),
                (snap(false), BadState, Created),
                (restore(true), BadState, Created),
                (budget, Good, Created),
                (balloon, Good, Created),
            ],
        ),
        (
            (Created, true),
            vec![
                (Command::Pause, BadState, Created),
                (Command::Resume, BadState, Created),
                (snap(false), BadState, Created),
                (restore(true), Good, Restoring),
                (budget, Good, Created),
                (balloon, Good, Created),
            ],
        ),
        (
            (Restoring, true),
            vec![
                (Command::Pause, Good, Restoring),
                (Command::Resume, Good, Restoring),
                (snap(false), Busy, Restoring),
                (restore(true), Busy, Restoring),
                (budget, Good, Restoring),
                (balloon, Good, Restoring),
            ],
        ),
        (
            (Running, false),
            vec![
                (Command::Pause, Good, Paused),
                (Command::Resume, Good, Running),
                (snap(false), Good, Snapshotting),
                (restore(true), BadState, Running),
                (budget, Good, Running),
                (balloon, Good, Running),
            ],
        ),
        (
            (Paused, false),
            vec![
                (Command::Pause, Good, Paused),
                (Command::Resume, Good, Running),
                (snap(true), Good, Snapshotting),
                (restore(true), BadState, Paused),
                (budget, Good, Paused),
                (balloon, Good, Paused),
            ],
        ),
        (
            (Snapshotting, false),
            vec![
                (Command::Pause, Good, Snapshotting),
                (Command::Resume, Good, Snapshotting),
                (snap(false), Busy, Snapshotting),
                (restore(true), Busy, Snapshotting),
                (budget, Good, Snapshotting),
                (balloon, Good, Snapshotting),
            ],
        ),
        (
            (Stopped, false),
            vec![
                (Command::Pause, BadState, Stopped),
                (Command::Resume, BadState, Stopped),
                (snap(false), BadState, Stopped),
                (restore(true), BadState, Stopped),
                (budget, BadState, Stopped),
                (balloon, BadState, Stopped),
            ],
        ),
    ];
    let mut cells = 0;
    for ((state, from_snapshot), row) in table {
        for (cmd, status, after) in row {
            let mut w = small_world();
            let before = w.m.accounting();
            vm_in(&mut w, 5, 0, state, from_snapshot);
            let rsp = w.call(5, cmd);
            assert_eq!(rsp.status, status, "{cmd:?} in {state:?} (from snapshot: {from_snapshot})");
            assert_eq!(rsp.incarnation, 1);
            if status == BadState {
                assert_eq!(rsp.detail, u32::from(state.wire()), "BadState names the current state");
            }
            assert_eq!(w.state(5), Some(after), "{cmd:?} in {state:?}");
            w.check();
            // in every state: STATS answers, a second CREATE is refused, DESTROY works
            assert_eq!(w.vm_stats(5).state, after);
            let dup = w.err(5, Command::Create(create_spec(9, 16, 1)), Status::Exists);
            assert_eq!(dup.incarnation, 1, "Exists reports the incarnation that is there");
            w.ok(5, Command::Destroy);
            assert_eq!(w.state(5), None);
            w.drain();
            w.events();
            assert_eq!(w.m.accounting(), before, "{cmd:?} in {state:?}: accounting after destroy");
            w.check();
            cells += 1;
        }
    }
    assert_eq!(cells, 42);
}

#[test]
fn wake_from_snapshot_lazy() {
    let mut w = small_world();
    let mut c = create_spec(0, 64, 2);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(1, Command::Create(c));
    let slot = w.slot(1);

    // node-agent: CREATE, RESTORE{lazy}, (MMDS), RESUME — without waiting for anything
    w.ok(1, restore(true));
    let restore = VmmCmd::Restore { handle: 0x51, lazy: true, guest_mac: [0; 6], identity_mask: 0 };
    assert_eq!(w.m.backend().vms[&slot].cmds, vec![restore]);
    assert_eq!(w.state(1), Some(VmState::Restoring));
    let s = w.vm_stats(1);
    assert_eq!((s.last_op, s.last_op_status), (Opcode::Restore.wire(), OP_IN_PROGRESS));
    w.ok(1, Command::Resume);
    assert_eq!(w.state(1), Some(VmState::Restoring), "RESUME during a restore means: run as soon as ready");
    assert!(!w.m.backend().vms[&slot].running);

    // the VMM loads the working set, asking for memory as it goes
    w.touch(1, 0, 8);
    assert_eq!(w.report(1, VmmReport::RestoreReady { ok: true }), Ok(()));
    assert_eq!(w.state(1), Some(VmState::Running));
    assert!(w.m.backend().vms[&slot].running);
    assert_eq!(w.vm_stats(1).last_op_status, OP_IN_PROGRESS, "lazy: pages are still being loaded");
    // a snapshot of a VM whose memory is still partly in the old snapshot is refused
    w.err(1, snap(false), Status::Busy);

    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].vm_id, ev[0].incarnation, ev[0].kind, ev[0].code), (1, 1, EventKind::RestoreReady, 0));

    // a report that does not fit the state is refused and changes nothing
    assert_eq!(w.report(1, VmmReport::RestoreReady { ok: true }), Err(VmmDeny::BadState));
    assert_eq!(w.report(1, VmmReport::SnapshotDone { ok: true, pages: 1 }), Err(VmmDeny::BadState));
    assert_eq!(w.state(1), Some(VmState::Running));

    w.touch(1, 8, 20);
    assert_eq!(w.report(1, VmmReport::RestoreComplete), Ok(()));
    assert_eq!(w.report(1, VmmReport::RestoreComplete), Err(VmmDeny::BadState), "only once");
    assert_eq!(w.vm_stats(1).last_op_status, OP_DONE);
    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind, EventKind::RestoreComplete);
    w.ok(1, snap(true));
    w.check();
}

#[test]
fn restore_without_lazy_and_restore_failure() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Created, true);
    w.ok(1, restore(false));
    // PAUSE after RESUME during the restore: the last word wins
    w.ok(1, Command::Resume);
    w.ok(1, Command::Pause);
    assert_eq!(w.report(1, VmmReport::RestoreReady { ok: true }), Ok(()));
    assert_eq!(w.state(1), Some(VmState::Paused));
    assert_eq!(w.vm_stats(1).last_op_status, OP_DONE);
    let kinds: Vec<_> = w.events().iter().map(|e| e.kind).collect();
    assert_eq!(kinds, vec![EventKind::RestoreReady, EventKind::RestoreComplete]);

    vm_in(&mut w, 2, 1, VmState::Restoring, true);
    assert_eq!(w.report(2, VmmReport::RestoreReady { ok: false }), Ok(()));
    assert_eq!(w.state(2), Some(VmState::Stopped));
    let s = w.vm_stats(2);
    assert_eq!((s.stop_reason, s.last_op_status), (StopReason::RestoreFailed, OP_FAILED));
    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].vm_id, ev[0].kind, ev[0].code), (2, EventKind::VmCrashed, u16::from(StopReason::RestoreFailed.wire())));
    w.check();
}

#[test]
fn snapshot_live_and_hibernate() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running, false);
    let slot = w.slot(1);

    // live snapshot: pause, write, resume
    w.ok(1, snap(true));
    assert_eq!(w.state(1), Some(VmState::Snapshotting));
    assert!(!w.m.backend().vms[&slot].running, "the vCPUs are paused while the VMM writes");
    assert_eq!(
        w.m.backend().vms[&slot].cmds,
        vec![VmmCmd::Snapshot { handle: 0x51, parent: 0, incremental: false, drain_ms: 10_000 }]
    );
    assert_eq!(w.report(1, VmmReport::SnapshotDone { ok: true, pages: 1234 }), Ok(()));
    assert_eq!(w.state(1), Some(VmState::Running));
    assert!(w.m.backend().vms[&slot].running);
    let s = w.vm_stats(1);
    assert_eq!((s.last_op, s.last_op_status, s.last_op_arg), (Opcode::Snapshot.wire(), OP_DONE, 1234));
    let ev = w.events();
    assert_eq!((ev.len(), ev[0].kind, ev[0].code, ev[0].arg), (1, EventKind::SnapshotDone, 0, 1234));

    // hibernate: snapshot without resume, then destroy
    w.ok(
        1,
        Command::Snapshot(Snapshot { resume_after: false, incremental: true, snapshot_handle: 0x52, parent_handle: 0x51 }),
    );
    assert_eq!(
        w.m.backend().vms[&slot].cmds.last(),
        Some(&VmmCmd::Snapshot { handle: 0x52, parent: 0x51, incremental: true, drain_ms: 10_000 })
    );
    assert_eq!(w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }), Ok(()));
    assert_eq!(w.state(1), Some(VmState::Paused));
    w.ok(1, Command::Destroy);

    // a failed snapshot leaves the VM as it was asked to be
    vm_in(&mut w, 2, 1, VmState::Running, false);
    w.ok(2, snap(true));
    assert_eq!(w.report(2, VmmReport::SnapshotDone { ok: false, pages: 0 }), Ok(()));
    assert_eq!(w.state(2), Some(VmState::Running));
    assert_eq!(w.vm_stats(2).last_op_status, OP_FAILED);
    let ev = w.events();
    assert_eq!((ev.len(), ev[0].vm_id, ev[0].kind, ev[0].code), (1, 2, EventKind::SnapshotDone, 1));

    // the guest powers off during a snapshot: the VM stops, the operation is failed
    w.ok(2, snap(true));
    assert_eq!(w.report(2, VmmReport::GuestReboot), Ok(()));
    let s = w.vm_stats(2);
    assert_eq!((s.state, s.stop_reason, s.last_op_status), (VmState::Stopped, StopReason::GuestReboot, OP_FAILED));
    let ev = w.events();
    assert_eq!((ev.len(), ev[0].kind, ev[0].code), (1, EventKind::GuestShutdown, 2));
    w.check();
}

#[test]
fn create_is_refused_without_side_effects() {
    let mut w = small_world();
    w.ok(1, Command::Create(create_spec(0, 64, 2)));
    let before = w.m.accounting();
    let calls = w.m.backend().calls;
    let refused = |w: &mut World, id: u64, c: Create, status: Status, detail: u32| {
        let rsp = w.err(id, Command::Create(c), status);
        assert_eq!(rsp.detail, detail, "{status:?}");
        assert_eq!(w.m.accounting(), before);
        assert_eq!(w.m.backend().calls, calls, "the backend was not touched");
        assert_eq!(w.state(id).is_some(), id == 1);
        w.check();
    };

    // rings 0 and 1 belong to VM 1
    refused(&mut w, 2, create_spec(0, 8, 1), Status::RingBusy, Field::DiskRing.wire());
    let mut c = create_spec(5, 8, 1);
    c.net_ring = 1;
    refused(&mut w, 2, c, Status::RingBusy, Field::NetRing.wire());
    let mut c = create_spec(5, 8, 1);
    c.disk2_ring = 0;
    refused(&mut w, 2, c, Status::RingBusy, Field::Disk2Ring.wire());
    // R3: a window no VM has, but the service VM still holds (an old backend has its device open)
    w.m.backend_mut().rings_held.insert(9);
    let mut c = create_spec(5, 8, 1);
    c.net_ring = 9;
    refused(&mut w, 2, c, Status::RingBusy, Field::NetRing.wire());
    w.m.backend_mut().rings_held.clear();
    let mut c = create_spec(5, 8, 1);
    c.disk_ring = RING_WINDOWS;
    refused(&mut w, 2, c, Status::InvalidArg, Field::DiskRing.wire());
    let mut c = create_spec(5, 8, 1);
    c.disk2_ring = u32::MAX - 1;
    refused(&mut w, 2, c, Status::InvalidArg, Field::Disk2Ring.wire());

    // commit limit: 1024 + 25 % = 1280 chunks; VM 1 holds 69
    refused(&mut w, 2, create_spec(5, 1207, 1), Status::Overcommit, 0);
    w.ok(2, Command::Create(create_spec(5, 1204, 1))); // 4 + 3 metadata + 1204 = 1211 = 1280 - 69
    w.ok(2, Command::Destroy);
    w.drain();
    assert_eq!(w.m.accounting(), before);

    // node limits
    let mut tight = world(Config { vcpu_possible_limit: 8, mem_possible_limit_chunks: 512, ..Config::new(1024, 4) });
    let mut c = create_spec(0, 8, 1);
    c.vcpu_possible = 9;
    assert_eq!(tight.err(1, Command::Create(c), Status::InvalidArg).detail, Field::VcpuPossible.wire());
    let mut c = create_spec(0, 8, 1);
    c.mem_possible_bytes = 513 * CHUNK_BYTES;
    assert_eq!(tight.err(1, Command::Create(c), Status::InvalidArg).detail, Field::MemPossible.wire());
    assert_eq!(tight.m.accounting().live, 0);
    tight.check();
}

#[test]
fn table_full_and_slots_come_back() {
    // 256 VMs x 5 metadata chunks
    let mut w = world(Config::new(4096, 8));
    let before = w.m.accounting();
    for n in 0..MAX_VMS as u32 {
        let rsp = w.ok(1000 + u64::from(n), Command::Create(create_spec(n, 1, 1)));
        assert_eq!(rsp.incarnation, u64::from(n) + 1);
    }
    assert_eq!(w.m.accounting().live, 256);
    w.check();
    // ring windows 768.. are still free, the table is not
    let mut c = create_spec(0, 1, 1);
    (c.disk_ring, c.net_ring) = (1000, 1001);
    w.err(5000, Command::Create(c), Status::NoSlots);

    // a destroyed VM frees its id at once, its slot after the reclaim
    w.ok(1000, Command::Destroy);
    w.err(5000, Command::Create(c), Status::NoSlots);
    w.drain();
    let rsp = w.ok(5000, Command::Create(c));
    assert_eq!(rsp.incarnation, 257);
    assert_eq!(w.node_stats().vms_live, 256);

    for n in 1..MAX_VMS as u32 {
        w.ok(1000 + u64::from(n), Command::Destroy);
    }
    w.ok(5000, Command::Destroy);
    w.drain();
    assert_eq!(w.m.accounting(), before);
    w.check();
}

#[test]
fn incarnations_guard_against_stale_commands() {
    let mut w = small_world();
    let first = w.ok(1, Command::Create(create_spec(0, 8, 1))).incarnation;
    // the right incarnation, or none, is accepted
    assert_eq!(w.call_on(0, 1, first, Command::Resume).status, Status::Ok);
    assert_eq!(w.call_on(0, 1, 0, Command::Pause).status, Status::Ok);
    let rsp = w.call_on(0, 1, first + 1, Command::Resume);
    assert_eq!((rsp.status, rsp.incarnation), (Status::Stale, first), "Stale reports the current one");
    assert_eq!(w.state(1), Some(VmState::Paused));

    // same id, new life: commands aimed at the old one do nothing
    w.ok(1, Command::Destroy);
    let second = w.ok(1, Command::Create(create_spec(0, 8, 1))).incarnation;
    assert_eq!(second, first + 1, "the id is reusable immediately, before the reclaim");
    assert_eq!(w.m.accounting().destroying, 1);
    assert_eq!(w.call_on(0, 1, first, Command::Destroy).status, Status::Stale);
    assert_eq!(w.state(1), Some(VmState::Created));
    assert_eq!(w.call_on(0, 1, second, Command::Destroy).status, Status::Ok);

    for cmd in [Command::Destroy, Command::Pause, Command::Resume, Command::Stats, snap(false), restore(false)] {
        w.err(1, cmd, Status::NoSuchVm);
        w.err(77, cmd, Status::NoSuchVm);
    }
    w.drain();
    w.check();
}

#[test]
fn budgets_are_quota_over_n_per_vcpu() {
    let mut w = world(Config { core_cap_ppm: 1_000_000, ..Config::new(1024, 2) });
    // 2 vCPUs, one full core each: both cores are full
    w.ok(1, Command::Create(create_spec(0, 8, 2)));
    assert_eq!(&w.m.accounting().core_ppm[..2], &[1_000_000, 1_000_000]);
    let before = w.m.accounting();
    let one = |q: u32, p: u32| Budget { quota_us: q, period_us: p };
    let mut c = create_spec(1, 8, 1);
    c.budget = one(1_000, 100_000);
    w.err(2, Command::Create(c), Status::NoCpu);
    assert_eq!(w.m.accounting(), before);

    // halve VM 1: 100 ms per 100 ms over 2 vCPUs = 50 ms each
    w.ok(1, Command::SetBudget(one(100_000, 100_000)));
    let slot = w.slot(1);
    assert_eq!(w.m.backend().vms[&slot].vcpus[&0], (0, 50_000, 100_000));
    assert_eq!(w.m.backend().vms[&slot].vcpus[&1], (1, 50_000, 100_000));
    assert_eq!(&w.m.accounting().core_ppm[..2], &[500_000, 500_000]);
    assert_eq!(w.vm_stats(1).budget, one(100_000, 100_000));

    // a second VM: 3 vCPUs sharing 30 ms per 20 ms -> 10 ms each = half a core each.
    // Two fit (one per core), the third has no core left: refused as a whole.
    let mut c = create_spec(1, 8, 3);
    c.budget = one(30_000, 20_000);
    w.err(2, Command::Create(c), Status::NoCpu);
    assert_eq!(&w.m.accounting().core_ppm[..2], &[500_000, 500_000]);
    // 15 ms per 20 ms -> 5 ms each = a quarter of a core each: placed on the least loaded core
    c.budget = one(15_000, 20_000);
    w.ok(2, Command::Create(c));
    let slot2 = w.slot(2);
    let placed: Vec<_> = (0..3).map(|v| w.m.backend().vms[&slot2].vcpus[&v]).collect();
    assert_eq!(placed, vec![(0, 5_000, 20_000), (1, 5_000, 20_000), (0, 5_000, 20_000)]);
    assert_eq!(&w.m.accounting().core_ppm[..2], &[1_000_000, 750_000]);

    // VM 1 cannot go back to full cores while VM 2 is there ...
    w.err(1, Command::SetBudget(one(200_000, 100_000)), Status::NoCpu);
    assert_eq!(&w.m.accounting().core_ppm[..2], &[1_000_000, 750_000]);
    // ... lowering always works, and odd quotas round down (never above the quota in total)
    w.ok(2, Command::SetBudget(one(1_000, 20_000)));
    assert_eq!(w.m.backend().vms[&w.slot(2)].vcpus[&2], (0, 333, 20_000));
    assert_eq!(&w.m.accounting().core_ppm[..2], &[500_000 + 2 * 16_650, 500_000 + 16_650]);
    // a quota that leaves less than 100 us per vCPU, or more than a core per vCPU, is refused
    assert_eq!(w.err(2, Command::SetBudget(one(299, 20_000)), Status::InvalidArg).detail, Field::CpuQuota.wire());
    assert_eq!(w.err(2, Command::SetBudget(one(60_003, 20_000)), Status::InvalidArg).detail, Field::CpuQuota.wire());
    assert_eq!(w.vm_stats(2).budget, one(1_000, 20_000));
    w.check();

    w.ok(1, Command::Destroy);
    w.ok(2, Command::Destroy);
    assert_eq!(&w.m.accounting().core_ppm[..2], &[0, 0]);
    w.drain();
    w.check();
}

#[test]
fn balloon_target_is_forwarded_within_the_ceiling() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running, false);
    w.ok(1, Command::BalloonTarget { target_bytes: 4 * CHUNK_BYTES });
    assert_eq!(w.m.backend().vms[&w.slot(1)].cmds, vec![VmmCmd::BalloonTarget { chunks: 4 }]);
    assert_eq!(w.vm_stats(1).balloon_target_bytes, 4 * CHUNK_BYTES);
    w.ok(1, Command::BalloonTarget { target_bytes: 16 * CHUNK_BYTES });
    let rsp = w.err(1, Command::BalloonTarget { target_bytes: 17 * CHUNK_BYTES }, Status::InvalidArg);
    assert_eq!(rsp.detail, Field::BalloonTarget.wire());
    assert_eq!(w.vm_stats(1).balloon_target_bytes, 16 * CHUNK_BYTES);
    w.check();
}

#[test]
fn reserved_commands_are_recognised_but_not_implemented() {
    let mut w = small_world();
    // SET_VCPUS and SET_MEM_MAX (1.1) are refused the same way where the backend cannot do them
    w.m.backend_mut().features = 0;
    vm_in(&mut w, 1, 0, VmState::Running, false);
    let before = w.m.accounting();
    let calls = w.m.backend().calls;
    let fork = Command::Fork(Fork {
        child_paused: false,
        child_id: 2,
        disk_ring: 10,
        net_ring: 11,
        disk2_ring: RING_NONE,
        guest_mac: [2, 0, 0, 0, 0, 2],
        guest_ip4: [10, 30, 0, 2],
    });
    for cmd in [
        fork,
        Command::SetVcpus { vcpu_online: 1 },
        Command::SetMemMax { mem_max_bytes: 8 * CHUNK_BYTES },
        Command::DirtyLog(DirtyLog { op: DirtyOp::Start, handle: 0 }),
        // 1.3, where the VMM cannot do them
        Command::Power { action: PowerAction::AcpiButton, grace_ms: 1_000 },
        Command::SetGuestAddr { guest_mac: [2, 0, 0, 0, 0, 1], guest_ip4: [10, 0, 0, 1] },
        // 1.4: a clone with a new identity, where the VMM cannot do it (the detail names the flags)
        Command::Restore(Restore {
            lazy: true,
            snapshot_handle: 0x51,
            guest_mac: [2, 0, 0, 0, 0, 7],
            identity_mask: 0xF,
        }),
    ] {
        w.err(1, cmd, Status::NotImplemented);
        w.err(99, cmd, Status::NotImplemented);
    }
    let fresh = Command::Restore(Restore { lazy: false, snapshot_handle: 0x51, guest_mac: [0; 6], identity_mask: 0x2 });
    assert_eq!(w.err(99, fresh, Status::NotImplemented).detail, Field::Flags.wire());
    // 1.3: a console ring or a CPU profile in CREATE is refused, naming the field, not ignored
    let console = Create { console_ring: CONSOLE_RING_PRESENT | 40, ..create_spec(3, 8, 1) };
    assert_eq!(w.err(3, Command::Create(console), Status::NotImplemented).detail, Field::ConsoleRing.wire());
    let profile = Create { cpu_profile: 0xC0DE, ..create_spec(3, 8, 1) };
    assert_eq!(w.err(3, Command::Create(profile), Status::NotImplemented).detail, Field::CpuProfile.wire());
    assert_eq!(w.state(3), None);
    assert_eq!(w.m.accounting(), before);
    assert_eq!(w.m.backend().calls, calls);
    assert_eq!(w.state(1), Some(VmState::Running));
    assert_eq!(w.state(2), None);
}

#[test]
fn memory_on_first_touch_within_the_ceiling() {
    let mut w = small_world();
    let mut c = create_spec(0, 8, 1);
    c.mem_possible_bytes = 32 * CHUNK_BYTES;
    w.ok(1, Command::Create(c));
    w.ok(1, Command::Resume);
    let slot = w.slot(1);
    let free0 = w.m.accounting().pool_free;
    let t = w.now;

    assert_eq!(w.m.vmm_mem_request(slot, t, 32), Err(VmmDeny::Range), "outside the RAM span");
    assert_eq!(w.m.vmm_mem_request(slot, t, u32::MAX), Err(VmmDeny::Range));
    // sparse touches are fine, anywhere in the span
    for gpa in [0, 31, 7, 20, 1, 2, 3, 4] {
        assert_eq!(w.m.vmm_mem_request(slot, t, gpa), Ok(()));
    }
    assert_eq!(w.m.vmm_mem_request(slot, t, 7), Err(VmmDeny::Ceiling), "the ceiling comes first");
    assert_eq!(w.m.vmm_mem_request(slot, t, 9), Err(VmmDeny::Ceiling), "mem_max = 8 chunks");
    assert_eq!(w.m.accounting().pool_free, free0 - 8);
    assert_eq!(w.vm_stats(1).mem_ram_bytes, 8 * CHUNK_BYTES);

    // the guest gives two back (balloon): they return to the pool through a revoke
    let revokes = w.m.backend().revokes;
    assert_eq!(w.m.vmm_mem_release(slot, t, 31), Ok(()));
    assert_eq!(w.m.vmm_mem_release(slot, t, 31), Err(VmmDeny::Mapping), "not backed any more");
    assert_eq!(w.m.vmm_mem_release(slot, t, 30), Err(VmmDeny::Mapping), "never backed");
    assert_eq!(w.m.vmm_mem_release(slot, t, 0), Ok(()));
    assert_eq!(w.m.backend().revokes, revokes + 2);
    assert_eq!(w.m.accounting().pool_free, free0 - 6);
    assert_eq!(w.m.vmm_mem_request(slot, t, 7), Err(VmmDeny::Mapping), "already backed");
    assert_eq!(w.m.vmm_mem_request(slot, t, 9), Ok(()));
    assert_eq!(w.m.vmm_mem_request(slot, t, 0), Ok(()));
    assert_eq!(w.m.vmm_mem_request(slot, t, 31), Err(VmmDeny::Ceiling));
    w.check();

    // slots that hold no VM, or a stopped one, get nothing
    assert_eq!(w.m.vmm_mem_request(200, t, 0), Err(VmmDeny::BadState));
    assert_eq!(w.m.vmm_mem_request(u16::MAX, t, 0), Err(VmmDeny::BadState));
    assert_eq!(w.m.vmm_mem_release(200, t, 0), Err(VmmDeny::BadState));
    assert_eq!(w.m.vmm_report(200, t, VmmReport::GuestPoweroff), Err(VmmDeny::BadState));
    w.m.vm_fault(slot);
    assert_eq!(w.state(1), Some(VmState::Stopped));
    assert_eq!(w.m.vmm_mem_request(slot, t, 12), Err(VmmDeny::BadState));
    assert_eq!(w.m.vmm_mem_release(slot, t, 1), Err(VmmDeny::BadState));
    // ... and a destroyed one neither, also while its memory is still being reclaimed
    w.ok(1, Command::Destroy);
    assert_eq!(w.m.vmm_mem_request(slot, t, 12), Err(VmmDeny::BadState));
    assert_eq!(w.m.vmm_report(slot, t, VmmReport::GuestPoweroff), Err(VmmDeny::BadState));
    w.m.vm_fault(slot);
    w.m.budget_timeout(slot, 0);
    w.drain();
    assert_eq!(w.m.accounting().pool_free, 1024);
    w.check();
}

#[test]
fn pool_low_and_exhausted_events() {
    // 64 chunks, low watermark 4, high 8
    let mut w = world(Config { commit_limit_chunks: 1000, ..Config::new(64, 2) });
    w.ok(1, Command::Create(create_spec(0, 100, 1))); // 5 metadata chunks -> 59 free
    w.ok(1, Command::Resume);
    let slot = w.slot(1);
    w.touch(1, 0, 55);
    assert_eq!(w.m.accounting().pool_free, 4);
    assert_eq!(w.m.events_pending(), 0, "at the watermark, not below");
    w.touch(1, 55, 1);
    assert_eq!(w.m.events_pending(), 1);
    assert_eq!(w.m.backend().signals, 1, "the doorbell rang");
    w.touch(1, 56, 2);
    assert_eq!(w.m.events_pending(), 1, "one event per crossing, not per chunk");
    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].vm_id, ev[0].kind, ev[0].code, ev[0].count), (0, EventKind::PoolLow, POOL_LOW, 1));
    assert_eq!(ev[0].arg, 3 * CHUNK_BYTES, "free bytes when it was raised");

    // still low: no new event until the pool has recovered above the high watermark
    w.touch(1, 58, 1);
    assert_eq!(w.m.events_pending(), 0);
    assert_eq!(w.m.accounting().pool_free, 0);

    // exhausted: the request is refused (the VMM retries later) and the node is told, once
    let t = w.now;
    for _ in 0..3 {
        assert_eq!(w.m.vmm_mem_request(slot, t, 60), Err(VmmDeny::NoMemory));
    }
    assert_eq!(w.state(1), Some(VmState::Running), "the VM is not killed for the node's shortage");
    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].kind, ev[0].code, ev[0].count, ev[0].arg), (EventKind::PoolLow, POOL_EXHAUSTED, 3, 0));
    // a CREATE that cannot get its metadata is refused the same way
    w.err(2, Command::Create(create_spec(1, 1, 1)), Status::NoMemory);
    assert_eq!(w.events()[0].code, POOL_EXHAUSTED);

    // recovery to >= 8 free re-arms the low watermark
    for gpa in 0..7 {
        assert_eq!(w.m.vmm_mem_release(slot, t, gpa), Ok(()));
    }
    assert_eq!(w.m.accounting().pool_free, 7);
    w.touch(1, 0, 4);
    assert_eq!(w.m.events_pending(), 0, "not re-armed yet: free never reached the high watermark");
    for gpa in [0, 1, 2, 3, 7, 8, 9, 10, 11] {
        assert_eq!(w.m.vmm_mem_release(slot, t, gpa), Ok(()));
    }
    assert_eq!(w.m.accounting().pool_free, 8 + 4);
    w.touch(1, 0, 9);
    let ev = w.events();
    assert_eq!((ev.len(), ev[0].code, ev[0].arg), (1, POOL_LOW, 3 * CHUNK_BYTES));
    assert_eq!(w.m.backend().signals, 4);
    w.check();
}

#[test]
fn reclaim_is_bounded_per_tick() {
    let mut w = world(Config { reclaim_chunks_per_tick: 4, ..Config::new(1024, 4) });
    let before = w.m.accounting();
    vm_in(&mut w, 1, 0, VmState::Running, false);
    w.touch(1, 0, 11); // 5 metadata + 11 RAM = 16 chunks
    vm_in(&mut w, 2, 1, VmState::Running, false);
    w.touch(2, 0, 3);
    w.ok(1, Command::Destroy);
    let mut free = w.m.accounting().pool_free;
    for round in 1..=4 {
        // 16 chunks at 4 per tick: the 4th tick takes the last ones and frees the slot
        assert_eq!(w.m.tick(w.now), round < 4, "tick {round}");
        assert_eq!(w.m.accounting().pool_free, free + 4, "exactly 4 revokes per tick");
        free += 4;
        w.check();
        // the neighbour is served between the ticks
        assert_eq!(w.vm_stats(2).mem_ram_bytes, 3 * CHUNK_BYTES);
    }
    assert_eq!(w.m.accounting().destroying, 0);
    assert!(!w.m.tick(w.now), "nothing to do is cheap and stays false");

    // The scan budget bounds a tick as well. VM 1 owns chunks 0..4 and, far away, chunk 210:
    // at 64 pool entries per tick the reclaim needs 4 ticks to get there.
    let mut w2 = world(Config { reclaim_scan_per_tick: 64, ..Config::new(1024, 4) });
    let mut big = create_spec(1, 256, 1);
    big.budget = Budget { quota_us: 1_000, period_us: 1_000 };
    vm_in(&mut w2, 1, 0, VmState::Running, false);
    w2.ok(2, Command::Create(big));
    w2.touch(2, 0, 200); // chunks 5..9 (metadata) and 10..209
    w2.touch(1, 0, 1); // chunk 210
    w2.ok(1, Command::Destroy);
    assert_eq!(w2.drain(), 4);
    assert_eq!(w2.m.accounting().pool_free, 1024 - 205);
    w2.check();

    w.ok(2, Command::Destroy);
    w.drain();
    assert_eq!(w.m.accounting(), before);
}

#[test]
fn backend_failures_roll_back_or_stop_the_vm() {
    // CREATE: a failure at any step leaves nothing behind
    for (op, nth) in [
        (Op::ArenaGrant, 1),
        (Op::ArenaGrant, 3),
        (Op::ArenaGrant, 5),
        (Op::VmCreate, 1),
        (Op::VcpuConfigure, 1),
        (Op::VcpuConfigure, 2),
    ] {
        let mut w = small_world();
        w.ok(9, Command::Create(create_spec(9, 8, 1)));
        let before = w.m.accounting();
        w.m.backend_mut().fail_at.insert(op, nth);
        let rsp = w.err(1, Command::Create(create_spec(0, 64, 2)), Status::Backend);
        assert_eq!((rsp.detail, rsp.incarnation), (0xBAD, 0), "{op:?} #{nth}");
        assert_eq!(w.state(1), None);
        w.check();
        w.drain();
        assert_eq!(w.m.accounting(), before, "{op:?} #{nth}");
        assert_eq!(w.state(9), Some(VmState::Created), "the neighbour is untouched");
        // and the same request succeeds afterwards
        w.ok(1, Command::Create(create_spec(0, 64, 2)));
        w.check();
    }

    // on a live VM: the VM is stopped (its state is unknown), the node is told, DESTROY cleans up
    let cases: Vec<(Op, Box<dyn Fn(&mut World) -> bool>)> = vec![
        (Op::VmRun, Box::new(|w: &mut World| w.call(1, Command::Resume).status == Status::Backend)),
        (Op::VmPause, Box::new(|w: &mut World| w.call(1, Command::Pause).status == Status::Backend)),
        (Op::VmPause, Box::new(|w: &mut World| w.call(1, snap(true)).status == Status::Backend)),
        (Op::VmmCommand, Box::new(|w: &mut World| w.call(1, snap(true)).status == Status::Backend)),
        (
            Op::VmmCommand,
            Box::new(|w: &mut World| w.call(1, Command::BalloonTarget { target_bytes: CHUNK_BYTES }).status == Status::Backend),
        ),
        (
            Op::VcpuConfigure,
            Box::new(|w: &mut World| {
                w.call(1, Command::SetBudget(Budget { quota_us: 1000, period_us: 1000 })).status == Status::Backend
            }),
        ),
        (
            Op::RamMap,
            Box::new(|w: &mut World| {
                let (slot, t) = (w.slot(1), w.now);
                w.m.vmm_mem_request(slot, t, 10) == Err(VmmDeny::Backend)
            }),
        ),
        (
            Op::ChunkRevoke,
            Box::new(|w: &mut World| {
                let (slot, t) = (w.slot(1), w.now);
                w.m.vmm_mem_release(slot, t, 2) == Err(VmmDeny::Backend)
            }),
        ),
    ];
    for (i, (op, act)) in cases.iter().enumerate() {
        let mut w = small_world();
        let before = w.m.accounting();
        vm_in(&mut w, 2, 5, VmState::Running, false);
        w.touch(2, 0, 3);
        vm_in(&mut w, 1, 0, if *op == Op::VmRun { VmState::Paused } else { VmState::Running }, false);
        w.touch(1, 0, 4);
        w.m.backend_mut().fail_at.insert(*op, 1);
        assert!(act(&mut w), "case {i}: {op:?} must surface as a backend error");
        let s = w.vm_stats(1);
        assert_eq!((s.state, s.stop_reason), (VmState::Stopped, StopReason::Backend), "case {i}: {op:?}");
        assert!(w.m.backend().vms[&w.slot(1)].killed);
        let ev = w.events();
        assert_eq!(ev.len(), 1, "case {i}");
        assert_eq!((ev[0].vm_id, ev[0].kind, ev[0].code), (1, EventKind::VmCrashed, 5));
        // the neighbour runs on
        assert_eq!(w.vm_stats(2).state, VmState::Running);
        assert!(w.m.backend().vms[&w.slot(2)].running);
        w.check();
        w.ok(1, Command::Destroy);
        w.ok(2, Command::Destroy);
        w.drain();
        assert_eq!(w.m.accounting(), before, "case {i}: {op:?}");
        assert!(w.m.backend().held.is_empty());
        w.check();
    }
}

#[test]
fn memory_that_cannot_be_revoked_is_never_reused() {
    let mut w = world(Config { commit_limit_chunks: 1000, ..Config::new(64, 2) });
    vm_in(&mut w, 1, 0, VmState::Running, false);
    w.touch(1, 0, 6); // 5 metadata + 6 RAM = chunks 0..11
    w.ok(1, Command::Destroy);
    // the 4th revoke of the reclaim fails
    w.m.backend_mut().fail_at.insert(Op::ChunkRevoke, 4);
    w.drain();
    let acc = w.m.accounting();
    assert_eq!((acc.destroying, acc.quarantined, acc.live), (0, 1, 0));
    assert_eq!(acc.pool_free, 64 - 8, "3 chunks came back; the failed one and the 7 after it are held back");
    let n = w.node_stats();
    assert_eq!((n.vms_quarantined, n.pool_free_bytes), (1, 56 * CHUNK_BYTES));
    w.check();

    // the node keeps working with what is left, and never hands out a held-back chunk
    // (the model backend records a breach if a chunk changes hands without a revoke)
    for round in 0..20u32 {
        for n in 0..4u32 {
            vm_in(&mut w, 10 + u64::from(n), 1 + n, VmState::Running, false);
            w.touch(10 + u64::from(n), 0, 9); // 4 x 14 = 56: the whole rest of the pool
        }
        assert_eq!(w.m.accounting().pool_free, 0, "round {round}");
        w.check();
        for n in 0..4u32 {
            w.ok(10 + u64::from(n), Command::Destroy);
        }
        w.drain();
        assert_eq!(w.m.accounting().pool_free, 56);
    }
    assert_eq!(w.m.backend().held.len(), 8, "the backend still holds exactly the quarantined chunks");
    w.events();
    w.check();
}

#[test]
fn killing_one_vm_does_not_touch_its_neighbours() {
    let mut w = small_world();
    for n in 0..5u32 {
        vm_in(&mut w, 1 + u64::from(n), n, VmState::Running, false);
        w.touch(1 + u64::from(n), 0, 4 + n);
    }
    let snapshot_of = |w: &mut World, id: u64| {
        let s = w.vm_stats(id);
        let slot = w.slot(id);
        let b = &w.m.backend().vms[&slot];
        (s, b.running, b.killed, b.arena.clone(), b.ram.clone(), b.vcpus.clone())
    };
    let neighbours: Vec<_> = [1u64, 2, 4, 5].iter().map(|id| snapshot_of(&mut w, *id)).collect();

    // the VMM cell of VM 3 dies
    let victim = w.slot(3);
    w.m.vm_fault(victim);
    w.m.vm_fault(victim); // a second fault report changes nothing
    let s = w.vm_stats(3);
    assert_eq!((s.state, s.stop_reason), (VmState::Stopped, StopReason::VmmFault));
    assert_eq!(s.mem_ram_bytes, 6 * CHUNK_BYTES, "a stopped VM keeps its memory until DESTROY");
    let ev = w.events();
    assert_eq!(ev.len(), 1, "one event, for the victim only");
    assert_eq!((ev[0].vm_id, ev[0].kind, ev[0].code, ev[0].count), (3, EventKind::VmCrashed, 3, 1));
    for (i, id) in [1u64, 2, 4, 5].iter().enumerate() {
        assert_eq!(snapshot_of(&mut w, *id), neighbours[i], "VM {id} after its neighbour crashed");
    }

    // ... and is destroyed and reclaimed, with the neighbours running through all of it
    w.ok(3, Command::Destroy);
    w.drain();
    for (i, id) in [1u64, 2, 4, 5].iter().enumerate() {
        assert_eq!(snapshot_of(&mut w, *id), neighbours[i], "VM {id} after its neighbour was reclaimed");
        w.touch(*id, 15, 1);
        w.ok(*id, Command::Pause);
        w.ok(*id, Command::Resume);
    }
    assert_eq!(w.m.backend().kills, 2, "only the victim was ever killed (stop + destroy)");
    w.check();
}

#[test]
fn events_are_bounded_coalesced_and_fair() {
    let mut w = small_world();
    for n in 0..20u32 {
        vm_in(&mut w, 100 + u64::from(n), n, VmState::Running, false);
    }
    assert_eq!(w.m.backend().signals, 0);

    // a vCPU that hits its budget every period: thousands of timeouts, one pending record
    let noisy = w.slot(100);
    for i in 0..5000u32 {
        w.m.budget_timeout(noisy, 0);
        assert_eq!(w.m.events_pending(), 1, "after {i} timeouts");
    }
    assert_eq!(w.m.backend().signals, 1, "the doorbell rings once per empty -> non-empty, not per event");
    // every response says that events are waiting
    assert_eq!(w.ok(101, Command::Stats).events_pending, 1);
    assert_eq!(w.err(999, Command::Pause, Status::NoSuchVm).events_pending, 1);
    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].vm_id, ev[0].kind, ev[0].count, ev[0].arg), (100, EventKind::BudgetExhausted, 5000, 0));
    assert_eq!(w.vm_stats(100).cpu_throttled, 5000);
    assert_eq!(w.node_stats().events_coalesced, 4999);
    // timeouts of vCPUs that do not exist are ignored
    w.m.budget_timeout(noisy, 1);
    w.m.budget_timeout(noisy, u16::MAX);
    w.m.budget_timeout(255, 0);
    assert_eq!(w.m.events_pending(), 0);

    // everybody has something to say; the noisy VM keeps talking between the polls
    for n in 0..20u64 {
        let slot = w.slot(100 + n);
        w.m.budget_timeout(slot, 0);
    }
    assert_eq!(w.m.events_pending(), 20);
    assert_eq!(w.m.backend().signals, 2);
    let mut seen = vec![];
    let mut polls = 0;
    loop {
        let rsp = w.ok(0, Command::Event);
        polls += 1;
        let Body::Events(page) = rsp.body else { panic!() };
        seen.extend(page.as_slice().iter().map(|e| e.vm_id));
        w.m.budget_timeout(noisy, 0); // never quiet
        if seen.len() >= 20 {
            assert!(rsp.more || w.m.events_pending() == 1);
            break;
        }
        assert!(rsp.more);
        assert_eq!(page.count as usize, EVENT_MAX, "full pages while there is a backlog");
    }
    assert_eq!(polls, 4, "20 records at 6 per page");
    for n in 0..20u64 {
        assert!(seen.contains(&(100 + n)), "VM {} was starved by the noisy one", 100 + n);
    }
    assert!(seen.iter().filter(|id| **id == 100).count() <= 2);
    w.events();

    // several kinds for one VM: delivered separately, lowest kind first
    w.ok(105, snap(true));
    w.report(105, VmmReport::SnapshotDone { ok: true, pages: 9 }).unwrap();
    let s105 = w.slot(105);
    w.m.budget_timeout(s105, 0);
    w.m.vm_fault(s105);
    let kinds: Vec<_> = w.events().iter().map(|e| e.kind).collect();
    assert_eq!(kinds, vec![EventKind::VmCrashed, EventKind::BudgetExhausted, EventKind::SnapshotDone]);

    // events of a destroyed VM are dropped with it
    let s106 = w.slot(106);
    w.m.budget_timeout(s106, 0);
    w.m.vm_fault(s106);
    assert_eq!(w.m.events_pending(), 2);
    w.ok(106, Command::Destroy);
    assert_eq!(w.m.events_pending(), 0);
    assert!(w.events().is_empty());
    w.drain();
    w.check();
}

#[test]
fn list_pages_through_the_table() {
    let mut w = small_world();
    let rsp = w.ok(0, Command::List { cursor: 0 });
    assert_eq!((rsp.more, rsp.body), (false, Body::List(ListPage::EMPTY)));

    for n in 0..25u32 {
        let state = [VmState::Created, VmState::Running, VmState::Paused, VmState::Stopped][n as usize % 4];
        vm_in(&mut w, 500 + u64::from(n), n, state, false);
    }
    // a destroyed VM is not listed, also while it is being reclaimed
    w.ok(503, Command::Destroy);

    let mut cursor = 0;
    let mut all = vec![];
    let mut pages = 0;
    loop {
        let rsp = w.ok(0, Command::List { cursor });
        let Body::List(page) = rsp.body else { panic!() };
        pages += 1;
        all.extend_from_slice(page.as_slice());
        if !rsp.more {
            assert_eq!(page.next_cursor, 0);
            break;
        }
        assert_eq!(page.count as usize, LIST_MAX);
        assert!(page.next_cursor > cursor);
        cursor = page.next_cursor;
    }
    assert_eq!(pages, 3, "24 VMs at 9 per page");
    assert_eq!(all.len(), 24);
    for n in (0..25u64).filter(|n| *n != 3) {
        let e = all.iter().find(|e| e.vm_id == 500 + n).unwrap_or_else(|| panic!("VM {} not listed", 500 + n));
        assert_eq!(Some(e.state), w.state(500 + n));
        assert_eq!(e.incarnation, n + 1);
        assert_eq!(e.vcpu_online, 1);
        let stopped = e.state == VmState::Stopped;
        assert_eq!(e.stop_reason, if stopped { StopReason::GuestPoweroff } else { StopReason::None });
    }
    // the end of the table and beyond
    let rsp = w.ok(0, Command::List { cursor: MAX_VMS as u32 });
    assert_eq!((rsp.more, rsp.body), (false, Body::List(ListPage::EMPTY)));
    let rsp = w.err(0, Command::List { cursor: MAX_VMS as u32 + 1 }, Status::InvalidArg);
    assert_eq!(rsp.detail, Field::Cursor.wire());
    w.err(0, Command::List { cursor: u32::MAX }, Status::InvalidArg);
}

#[test]
fn hello_and_node_stats() {
    let mut w = world(Config { vcpu_possible_limit: 16, ..Config::new(1024, 4) });
    let rsp = w.ok(0, Command::Hello);
    assert_eq!(
        rsp.body,
        Body::Hello(Hello {
            req_size: 256,
            rsp_size: 256,
            max_vcpus: 16,
            max_vms: 256,
            ring_windows: 1024,
            chunk_bytes: CHUNK_BYTES,
            features: FEATURES_KNOWN & !FEATURE_PCI_PASSTHROUGH,
        })
    );
    vm_in(&mut w, 1, 0, VmState::Running, false);
    w.touch(1, 0, 3);
    w.m.backend_mut().vms.get_mut(&0).unwrap().consumed_us = 123_456;
    assert_eq!(w.vm_stats(1).cpu_consumed_us, 123_456);
    vm_in(&mut w, 2, 1, VmState::Paused, false);
    w.ok(2, Command::Destroy);
    let n = w.node_stats();
    assert_eq!(
        n,
        NodeStats {
            slots_total: 256,
            vms_live: 1,
            vms_destroying: 1,
            vms_quarantined: 0,
            cores: 4,
            pool_total_bytes: 1024 * CHUNK_BYTES,
            pool_free_bytes: (1024 - 5 - 3 - 5) * CHUNK_BYTES,
            committed_bytes: (5 + 16) * CHUNK_BYTES,
            commit_limit_bytes: 1280 * CHUNK_BYTES,
            cpu_committed_ppm: 1_000_000,
            rate_limited: 0,
            events_coalesced: 0,
            creates_total: 2,
            iommu_events: 0,
        }
    );
}

#[test]
fn the_channel_end_to_end_through_the_shared_window() {
    let mut w = small_world();
    let (req_page, rsp_page) = (CountingPage::new(), RspPage::new());

    // before the first request the page is zero: a notification finds nothing
    assert_eq!(w.m.serve(0, 10, &req_page, &rsp_page), Served::Idle);
    assert_eq!((req_page.loads.get(), rsp_page.stores.get()), (32, 0));

    let req = Request {
        hdr: Header { ver_minor: VERSION_MINOR, seq: 1, vm_id: 3, incarnation: 0 },
        cmd: Command::Create(create_spec(0, 8, 1)),
    };
    req_page.write(&req.encode());
    assert_eq!(w.m.serve(0, 20, &req_page, &rsp_page), Served::Replied);
    assert_eq!(req_page.loads.get(), 64, "the request was read once, word by word");
    assert_eq!(rsp_page.stores.get(), 32, "the response was written once, word by word");
    let rsp = Response::decode(&rsp_page.read()).unwrap();
    assert_eq!((rsp.seq, rsp.status, rsp.incarnation), (1, Status::Ok, 1));
    assert_eq!(w.state(3), Some(VmState::Created));

    // the same request again (a repeated notification) is not executed twice
    assert_eq!(w.m.serve(0, 30, &req_page, &rsp_page), Served::Idle);
    assert_eq!(rsp_page.stores.get(), 32);
    assert_eq!(w.m.accounting().live, 1);

    // garbage with a new seq gets a well-formed error
    let mut junk = [0xA5u8; REQ_SIZE];
    junk[8..12].copy_from_slice(&2u32.to_le_bytes());
    req_page.write(&junk);
    assert_eq!(w.m.serve(0, 40, &req_page, &rsp_page), Served::Replied);
    let rsp = Response::decode(&rsp_page.read()).unwrap();
    assert_eq!((rsp.seq, rsp.status, rsp.opcode), (2, Status::BadMagic, 0xA5A5));

    // a wrong major version is answered with the version this manager speaks
    let mut old = Request { hdr: Header { seq: 3, ..req.hdr }, cmd: Command::Stats }.encode();
    old[4] = 9;
    req_page.write(&old);
    assert_eq!(w.m.serve(0, 50, &req_page, &rsp_page), Served::Replied);
    let raw = rsp_page.read();
    let rsp = Response::decode(&raw).unwrap();
    assert_eq!((rsp.seq, rsp.status, rsp.detail), (3, Status::Version, 1 << 16 | u32::from(VERSION_MINOR)));
    assert_eq!(u16::from_le_bytes([raw[4], raw[5]]), VERSION_MAJOR);

    // an unknown channel is ignored
    assert_eq!(w.m.serve(MAX_CTL, 60, &req_page, &rsp_page), Served::Idle);
    assert_eq!(w.m.handle_raw(99, 60, &junk), Outcome::Idle);
    w.check();
}

#[test]
fn configuration_is_validated() {
    let pool = |n: usize| {
        let owner: &'static mut [u16] = Box::leak(vec![0u16; n].into_boxed_slice());
        let free: &'static mut [u32] = Box::leak(vec![0u32; n].into_boxed_slice());
        Pool::new(owner, free).unwrap()
    };
    let try_cfg = |cfg: Config, n: usize| Manager::new(cfg, Mock::default(), pool(n)).err();
    let good = Config::new(64, 4);
    assert_eq!(try_cfg(good, 64), None);
    assert_eq!(try_cfg(good, 63), Some(ConfigError::PoolSize));
    assert_eq!(try_cfg(Config { cores: 0, ..good }, 64), Some(ConfigError::Cores));
    assert_eq!(try_cfg(Config { cores: 65, ..good }, 64), Some(ConfigError::Cores));
    assert_eq!(try_cfg(Config { pool_low_chunks: 9, ..good }, 64), Some(ConfigError::Watermarks));
    assert_eq!(try_cfg(Config { pool_high_chunks: 65, ..good }, 64), Some(ConfigError::Watermarks));
    assert_eq!(try_cfg(Config { reclaim_chunks_per_tick: 0, ..good }, 64), Some(ConfigError::Reclaim));
    assert_eq!(try_cfg(Config { reclaim_scan_per_tick: 0, ..good }, 64), Some(ConfigError::Reclaim));
    assert_eq!(try_cfg(Config { vcpu_possible_limit: 0, ..good }, 64), Some(ConfigError::Limits));
    assert_eq!(try_cfg(Config { vcpu_possible_limit: 65, ..good }, 64), Some(ConfigError::Limits));
    assert_eq!(try_cfg(Config { mem_possible_limit_chunks: 0, ..good }, 64), Some(ConfigError::Limits));
    // a pool that is not entirely free is refused too
    let mut used = pool(64);
    used.alloc(0, false).unwrap();
    assert_eq!(Manager::new(good, Mock::default(), used).err(), Some(ConfigError::PoolSize));
}

/// uno-ctl 1.1: a PCI device for a VM. Only a device the node has; never two VMs at once; the device
/// stays busy until the destroyed VM is reclaimed; what the IOMMU logs is charged to the VM that holds
/// the device.
#[test]
fn pci_device_is_given_to_one_vm_at_a_time() {
    let mut w = small_world();
    const DEV: u16 = 0x0038; // 00:07.0
    let with_dev = |n: u32, dev: u32| Create { pci_dev: dev, ..create_spec(n, 8, 1) };
    // a node without devices does not advertise them and refuses any
    w.m.backend_mut().features &= !FEATURE_PCI_PASSTHROUGH;
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    assert_eq!(h.features & FEATURE_PCI_PASSTHROUGH, 0);
    let r = w.err(1, Command::Create(with_dev(0, PCI_DEV_PRESENT | u32::from(DEV))), Status::InvalidArg);
    assert_eq!(r.detail, Field::PciDev.wire());

    w.m.backend_mut().devs.insert(DEV);
    w.m.backend_mut().features |= FEATURE_PCI_PASSTHROUGH;
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    assert_eq!(h.features & FEATURE_PCI_PASSTHROUGH, FEATURE_PCI_PASSTHROUGH);
    let before = w.m.accounting();
    // another device than the node's: refused, nothing changes
    let r = w.err(1, Command::Create(with_dev(0, PCI_DEV_PRESENT | 0x0040)), Status::InvalidArg);
    assert_eq!(r.detail, Field::PciDev.wire());
    assert_eq!(w.m.accounting(), before);

    w.ok(1, Command::Create(with_dev(0, PCI_DEV_PRESENT | u32::from(DEV))));
    let slot1 = w.slot(1);
    assert_eq!(w.m.backend().vms[&slot1].spec.unwrap().pci_dev, Some(DEV));
    assert_eq!(w.vm_stats(1).pci_dev, PCI_DEV_PRESENT | u32::from(DEV));
    // the same device for a second VM: busy, and the refusal leaves nothing behind
    let mid = w.m.accounting();
    let r = w.err(2, Command::Create(with_dev(1, PCI_DEV_PRESENT | u32::from(DEV))), Status::DeviceBusy);
    assert_eq!(r.detail, Field::PciDev.wire());
    assert_eq!(w.m.accounting(), mid);
    // a VM without a device is fine next to it
    w.ok(3, Command::Create(create_spec(2, 8, 1)));
    assert_eq!(w.m.backend().vms[&w.slot(3)].spec.unwrap().pci_dev, None);

    // the IOMMU refuses something of the device: charged to VM 1, an event for it
    w.m.backend_mut().iommu_log.push_back(IommuEvent { bdf: DEV, kind: 2, addr: 0x1234 });
    w.m.backend_mut().iommu_log.push_back(IommuEvent { bdf: 0x0040, kind: 2, addr: 0 }); // nobody's
    w.m.tick(w.now);
    assert_eq!(w.vm_stats(1).iommu_faults, 1);
    assert_eq!(w.vm_stats(3).iommu_faults, 0);
    assert_eq!(w.node_stats().iommu_events, 2);
    let ev: Vec<_> = w.events().into_iter().filter(|e| e.kind == EventKind::IommuFault).collect();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].vm_id, ev[0].code, ev[0].arg), (1, 2, (u64::from(DEV) << 48) | 0x1234));

    // destroyed: the device is busy until the slot is reclaimed, then free for a new VM
    w.ok(1, Command::Destroy);
    assert!(w.m.backend().vms[&slot1].killed, "DESTROY kills (silences) on the reply path");
    w.m.backend_mut().iommu_log.push_back(IommuEvent { bdf: DEV, kind: 2, addr: 0 });
    let r = w.err(2, Command::Create(with_dev(1, PCI_DEV_PRESENT | u32::from(DEV))), Status::DeviceBusy);
    assert_eq!(r.detail, Field::PciDev.wire());
    w.drain();
    assert_eq!(w.node_stats().iommu_events, 3, "a record for a destroyed VM's device still counts");
    assert!(w.events().iter().all(|e| e.kind != EventKind::IommuFault), "but is no event of a VM that is gone");
    w.ok(2, Command::Create(with_dev(1, PCI_DEV_PRESENT | u32::from(DEV))));
    assert_eq!(w.vm_stats(2).iommu_faults, 0);
    w.ok(2, Command::Destroy);
    w.ok(3, Command::Destroy);
    w.drain();
    assert_eq!(w.m.accounting(), before);
    w.check();
}
