// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Gap 5.1, step 5 in the manager model (docs/SNAP_CELL_51.md §4, "Step 5"): the clone of a running
//! VM whose vCPU and device state is its VMM's (a cell on seL4). `FORK` is asynchronous there: the
//! source is paused and its VMM saves the state, no RAM, into a state window; at its `SnapshotDone`
//! the manager makes the source's RAM read-only and shares it with the child (the walk of F1), maps
//! the window read-only into the child's cell and its VMM starts from it, over the shared RAM, with
//! the child's MAC; `RESTORE_READY` + `RESTORE_COMPLETE` of the child end it. What must hold:
//! the child sees the source's RAM as of the save, every later write of either side is its own
//! (copy on write), a `DESTROY` in any order at any moment gives everything back, a failure on the
//! way stops the child with `RESTORE_FAILED` and leaves the source as it was, and `POPULATE` (5.1)
//! never meets a shared chunk. The mock backend keeps what the guests wrote into each chunk, so
//! isolation is checked on the data too: the mutant backend that leaves shared chunks writable is
//! caught there. With an image that hands the child's addresses to its guest agent
//! (`fork_identity`, CLONE_IDENTITY §6.4) the child's VMM ends with `IdentityDone` (MAC + IPv4),
//! which becomes the child's `IDENTITY_DONE` event — once, and only after the child's VMM started.

mod common;
use common::*;
use uno_ctl::testkit::Rng;
use uno_ctl::*;
use vm_model::*;

const SRC: u64 = 1;
const CHILD: u64 = 2;
const RAM: u32 = 8;
/// The state window: one chunk (the header, the vCPU and device state, the chunk table).
const WIN: u32 = 1;

fn world51() -> World<'static> {
    let mut w = world_fork(Config::new(512, 4));
    w.m.backend_mut().fork_window = Some(WIN);
    w
}

/// The same, with a VMM image that reports a fork child's identity change (`CELL_CAP_FORK_IDENTITY`).
fn world51_ident() -> World<'static> {
    let mut w = world51();
    w.m.backend_mut().fork_ident = true;
    w
}

/// MAC + static IPv4: what the child's VMM asks its agent for when FORK gave both addresses.
const MAC_IP4: u32 = IDENTITY_MAC | IDENTITY_IPV4;

fn identity(w: &mut World, id: u64) -> (u32, u32, u16, u8) {
    let s = w.vm_stats(id);
    (s.identity_mask, s.identity_applied, s.identity_code, s.identity_state)
}

fn identity_events(w: &mut World, id: u64) -> Vec<(u16, u64)> {
    w.events().iter().filter(|e| e.vm_id == id && e.kind == EventKind::IdentityDone).map(|e| (e.code, e.arg)).collect()
}

fn fork_cmd(child_id: u64, child_paused: bool) -> Command {
    let c = create_spec(child_id as u32, RAM, 1);
    Command::Fork(Fork {
        child_paused,
        child_id,
        disk_ring: c.disk_ring,
        net_ring: c.net_ring,
        disk2_ring: c.disk2_ring,
        guest_mac: [2, 0, 0, 0x51, 5, child_id as u8],
        guest_ip4: [10, 51, 5, child_id as u8],
    })
}

/// A running VM with all of its RAM backed, chunk `g` holding `1000 * id + g`.
fn running_vm(w: &mut World, id: u64) {
    w.ok(id, Command::Create(create_spec(id as u32, RAM, 1)));
    w.ok(id, Command::Resume);
    w.touch(id, 0, RAM);
    for g in 0..RAM {
        write(w, id, g, 1000 * id + u64::from(g)).unwrap();
    }
}

/// A write of the guest (or its VMM): where the chunk is read-only, the fault, the VMM's
/// `MEM_COW`, the write again.
fn write(w: &mut World, id: u64, g: u32, v: u64) -> Result<(), VmmDeny> {
    let slot = w.slot(id);
    if w.m.backend_mut().guest_write(slot, g, v).is_ok() {
        return Ok(());
    }
    w.now += 1;
    w.m.vmm_mem_cow(slot, w.now, g)?;
    w.m.backend_mut().guest_write(slot, g, v).map_err(|()| VmmDeny::Mapping)
}

fn read(w: &World, id: u64, g: u32) -> Option<u64> {
    w.m.backend().guest_read(w.slot(id), g)
}

fn pool_free(w: &World) -> u32 {
    w.m.accounting().pool_free
}

fn kinds(w: &mut World, id: u64) -> Vec<(EventKind, u16)> {
    w.events().iter().filter(|e| e.vm_id == id).map(|e| (e.kind, e.code)).collect()
}

fn last_cmd(w: &World, id: u64) -> Option<VmmCmd> {
    w.m.backend().vms[&w.slot(id)].cmds.last().copied()
}

/// The whole fork: `FORK`, the source's save, the child's restore (a child to stay paused: held
/// until its `RESUME`, which starts its VMM; it then runs).
fn fork(w: &mut World, child_paused: bool) {
    w.ok(SRC, fork_cmd(CHILD, child_paused));
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    if child_paused {
        w.ok(CHILD, Command::Resume);
    }
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
}

#[test]
fn a_running_vm_is_cloned_through_a_state_window() {
    let mut w = world51();
    let free0 = pool_free(&w);
    running_vm(&mut w, SRC);
    let _ = w.events();
    let free_src = pool_free(&w);

    // FORK: the child is built and waits; the source is paused, its VMM saves into the window
    let rsp = w.ok(SRC, fork_cmd(CHILD, false));
    w.check();
    assert_ne!(rsp.incarnation, 0);
    assert_eq!(w.call(CHILD, Command::Stats).incarnation, rsp.incarnation);
    assert_eq!(w.state(SRC), Some(VmState::Snapshotting));
    assert_eq!(w.state(CHILD), Some(VmState::Restoring));
    assert_eq!(last_cmd(&w, SRC), Some(VmmCmd::ForkSave { drain_ms: w.m.config().snap_drain_ms }));
    assert!(!w.m.backend().vms[&w.slot(SRC)].running);
    assert!(w.m.backend().vms[&w.slot(CHILD)].ram.is_empty(), "nothing shared before the state is saved");
    assert!(w.m.backend().vms[&w.slot(SRC)].ro.is_empty(), "the source's VMM may still write (the disk drains)");
    assert_eq!(w.m.snap_windows().0, 1);
    for s in [w.vm_stats(SRC), w.vm_stats(CHILD)] {
        assert_eq!((s.last_op, s.last_op_status), (Opcode::Fork.wire(), OP_IN_PROGRESS));
    }
    // a write of the source's VMM while it saves (the disk's last answers): before the fork's moment
    write(&mut w, SRC, 3, 77).unwrap();

    // the state is saved: the RAM is shared read-only, the source runs on, the child's VMM starts
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.check();
    assert_eq!(w.state(SRC), Some(VmState::Running), "the source continues");
    assert_eq!(w.state(CHILD), Some(VmState::Restoring));
    assert_eq!(last_cmd(&w, CHILD), Some(VmmCmd::ForkRestore { guest_mac: [2, 0, 0, 0x51, 5, CHILD as u8] }));
    let (src, child) = (w.slot(SRC), w.slot(CHILD));
    let b = w.m.backend();
    assert_eq!(b.vms[&child].forked_from, Some(src));
    for g in 0..RAM {
        assert_eq!(b.vms[&child].ram[&g], b.vms[&src].ram[&g], "the child maps the very chunk");
        assert!(b.vms[&src].ro.contains(&g) && b.vms[&child].ro.contains(&g), "read-only in both");
    }
    let s = w.vm_stats(SRC);
    assert_eq!((s.last_op, s.last_op_status), (Opcode::Fork.wire(), OP_DONE));
    // no SNAPSHOT_DONE: the source took no snapshot anybody can name
    assert_eq!(kinds(&mut w, SRC), vec![]);

    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
    assert_eq!(w.state(CHILD), Some(VmState::Running));
    let s = w.vm_stats(CHILD);
    assert_eq!((s.last_op, s.last_op_status), (Opcode::Fork.wire(), OP_DONE));
    assert_eq!(kinds(&mut w, CHILD), vec![(EventKind::RestoreReady, 0), (EventKind::RestoreComplete, 0)]);
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0), "the state window is freed once the child has its state");
    // the child's RAM costs no chunk: only its metadata
    let meta = w.m.config().meta_base_chunks + w.m.config().meta_chunks_per_gib;
    assert_eq!(free_src - pool_free(&w), meta);

    // the data: the child has the source's RAM as of the save, then each side its own writes
    for g in 0..RAM {
        let want = if g == 3 { 77 } else { 1000 * SRC + u64::from(g) };
        assert_eq!(read(&w, CHILD, g), Some(want), "chunk {g}");
    }
    write(&mut w, CHILD, 1, 0xC1).unwrap();
    write(&mut w, SRC, 2, 0x51).unwrap();
    w.check();
    assert_eq!((read(&w, SRC, 1), read(&w, CHILD, 1)), (Some(1001), Some(0xC1)), "the child's write is its own");
    assert_eq!((read(&w, SRC, 2), read(&w, CHILD, 2)), (Some(0x51), Some(1002)), "the source's write is its own");
    assert_eq!(w.m.backend().cows, 2);

    w.ok(SRC, Command::Destroy);
    w.ok(CHILD, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&w), free0);
}

#[test]
fn destroy_in_either_order_at_any_moment_gives_the_pool_back() {
    // 0: before the save is done; 1: between the save and the child's restore; 2: after both,
    // with copies made on both sides
    for moment in 0..3 {
        for first in [SRC, CHILD] {
            let mut w = world51();
            let free0 = pool_free(&w);
            running_vm(&mut w, SRC);
            w.ok(SRC, fork_cmd(CHILD, false));
            if moment >= 1 {
                w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
            }
            if moment >= 2 {
                w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
                write(&mut w, SRC, 0, 1).unwrap();
                write(&mut w, CHILD, 5, 2).unwrap();
            }
            w.check();
            let second = if first == SRC { CHILD } else { SRC };
            w.ok(first, Command::Destroy);
            w.drain();
            w.check();
            match (moment, second) {
                // the source goes while saving: the child never gets a state
                (0, CHILD) => {
                    assert_eq!(w.state(CHILD), Some(VmState::Stopped));
                    assert_eq!(w.vm_stats(CHILD).stop_reason, StopReason::RestoreFailed);
                }
                (1, CHILD) => assert_eq!(w.state(CHILD), Some(VmState::Restoring), "it has its state and RAM"),
                (_, CHILD) => assert_eq!(w.state(CHILD), Some(VmState::Running)),
                (0, SRC) => {
                    // the child went first: the save ends, nobody to give the state to
                    assert_eq!(w.state(SRC), Some(VmState::Snapshotting));
                    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
                    assert_eq!(w.state(SRC), Some(VmState::Running));
                    assert_eq!(w.vm_stats(SRC).last_op_status, OP_FAILED);
                    assert!(w.m.backend().vms[&w.slot(SRC)].ro.is_empty(), "nothing was shared");
                }
                (_, SRC) => assert_eq!(w.state(SRC), Some(VmState::Running)),
                _ => unreachable!(),
            }
            // the survivor's data is whole
            if second == SRC {
                for g in 0..RAM {
                    let want = if moment == 2 && g == 0 { 1 } else { 1000 * SRC + u64::from(g) };
                    assert_eq!(read(&w, SRC, g), Some(want), "moment {moment} chunk {g}");
                }
            }
            w.ok(second, Command::Destroy);
            w.drain();
            w.check();
            assert_eq!(pool_free(&w), free0, "moment {moment}, {first} first");
            assert_eq!(w.m.snap_windows(), (0, 0));
        }
    }
}

#[test]
fn a_failed_save_stops_the_child_and_the_source_runs_on() {
    for drain_timeout in [false, true] {
        let mut w = world51();
        let free0 = pool_free(&w);
        running_vm(&mut w, SRC);
        w.ok(SRC, fork_cmd(CHILD, false));
        let _ = w.events();
        let report =
            if drain_timeout { VmmReport::SnapshotDrainTimeout } else { VmmReport::SnapshotDone { ok: false, pages: 0 } };
        w.report(SRC, report).unwrap();
        w.check();
        assert_eq!(w.state(SRC), Some(VmState::Running));
        assert_eq!(w.vm_stats(SRC).last_op_status, OP_FAILED);
        assert!(w.m.backend().vms[&w.slot(SRC)].ro.is_empty(), "the source's RAM stays its own, writable");
        assert_eq!(w.state(CHILD), Some(VmState::Stopped));
        let s = w.vm_stats(CHILD);
        assert_eq!((s.stop_reason, s.last_op_status), (StopReason::RestoreFailed, OP_FAILED));
        assert!(kinds(&mut w, CHILD).contains(&(EventKind::VmCrashed, u16::from(StopReason::RestoreFailed.wire()))));
        w.ok(CHILD, Command::Destroy);
        w.ok(SRC, Command::Destroy);
        w.drain();
        w.check();
        assert_eq!(pool_free(&w), free0);
    }
}

#[test]
fn a_failed_restore_of_the_child_leaves_the_source_its_memory() {
    let mut w = world51();
    let free0 = pool_free(&w);
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, false));
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.report(CHILD, VmmReport::RestoreReady { ok: false }).unwrap();
    w.check();
    assert_eq!(w.state(CHILD), Some(VmState::Stopped));
    assert_eq!(w.vm_stats(CHILD).stop_reason, StopReason::RestoreFailed);
    w.ok(CHILD, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(w.m.snap_windows(), (0, 0));
    // the source is the last holder of every chunk: its writes take them back, no copy
    let free = pool_free(&w);
    for g in 0..RAM {
        write(&mut w, SRC, g, 5).unwrap();
    }
    assert_eq!(pool_free(&w), free);
    assert_eq!(w.m.backend().cows, 0);
    w.ok(SRC, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&w), free0);
}

#[test]
fn nothing_else_reaches_the_child_or_the_source_while_the_fork_is_under_way() {
    let mut w = world51();
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, false));
    let child = w.slot(CHILD);
    // the child's VMM has nothing to report nor ask for before the state is saved
    assert_eq!(w.report(CHILD, VmmReport::RestoreReady { ok: true }), Err(VmmDeny::BadState));
    w.now += 1;
    assert_eq!(w.m.vmm_mem_request(child, w.now, 0), Err(VmmDeny::BadState));
    // the wire: the child is being restored, the source snapshotted
    w.err(CHILD, Command::Restore(Restore::plain(false, 7)), Status::Busy);
    let snap = Snapshot { resume_after: true, incremental: false, snapshot_handle: 7, parent_handle: 0 };
    w.err(SRC, Command::Snapshot(snap), Status::Busy);
    assert_ne!(w.call(SRC, fork_cmd(3, false)).status, Status::Ok);
    w.check();
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    // after the save: the child's RAM is the source's, it asks for none of its own
    w.now += 1;
    assert_eq!(w.m.vmm_mem_request(child, w.now, 0), Err(VmmDeny::Ceiling));
    // a second SnapshotDone of the source is no report of anything
    assert_eq!(w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }), Err(VmmDeny::BadState));
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
}

#[test]
fn pause_resume_and_the_paused_flag() {
    // flag 0 of FORK: the child stays paused, and its VMM is not started before its RESUME (finding
    // B of step 5: the service VM brings the child's disk and network backends up in between)
    let mut w = world51();
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, true));
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.check();
    assert_eq!(w.state(SRC), Some(VmState::Running), "the source runs on");
    assert_eq!(w.state(CHILD), Some(VmState::Restoring), "the child is held");
    assert!(
        !w.m.backend().vms[&w.slot(CHILD)].cmds.iter().any(|c| matches!(c, VmmCmd::ForkRestore { .. })),
        "no VMM of the held child before its RESUME"
    );
    let (src, child) = (w.slot(SRC), w.slot(CHILD));
    for g in 0..RAM {
        let b = w.m.backend();
        assert_eq!(b.vms[&child].ram[&g], b.vms[&src].ram[&g], "the RAM is shared at the fork's moment all the same");
    }
    let s = w.vm_stats(CHILD);
    assert_eq!((s.last_op, s.last_op_status), (Opcode::Fork.wire(), OP_IN_PROGRESS));
    assert_eq!(w.report(CHILD, VmmReport::RestoreReady { ok: true }), Err(VmmDeny::BadState), "nothing from it yet");
    // a PAUSE keeps it held; SNAPSHOT is busy
    w.ok(CHILD, Command::Pause);
    assert_eq!(w.state(CHILD), Some(VmState::Restoring));
    // the source writes meanwhile: a copy on write, the child keeps the fork's moment
    write(&mut w, SRC, 1, 99).unwrap();
    w.check();
    w.ok(CHILD, Command::Resume);
    assert_eq!(last_cmd(&w, CHILD), Some(VmmCmd::ForkRestore { guest_mac: [2, 0, 0, 0x51, 5, CHILD as u8] }));
    assert_eq!(w.state(CHILD), Some(VmState::Restoring));
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
    assert_eq!(w.state(CHILD), Some(VmState::Running));
    assert_eq!(read(&w, CHILD, 1), Some(1000 * SRC + 1), "the child does not see the source's write after the fork");
    assert_eq!(read(&w, SRC, 1), Some(99));

    // a held child destroyed before its RESUME gives everything back
    let mut w = world51();
    let free0 = pool_free(&w);
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, true));
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.ok(CHILD, Command::Destroy);
    w.ok(SRC, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&w), free0, "the pool comes back");
    assert_eq!(w.m.snap_windows(), (0, 0));

    // a PAUSE of either while the fork is under way is kept for its end
    let mut w = world51();
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, false));
    w.ok(SRC, Command::Pause);
    w.ok(CHILD, Command::Pause);
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    assert_eq!(w.state(SRC), Some(VmState::Paused));
    // the child, paused meanwhile, is held as with the flag: it starts at its RESUME
    assert_eq!(w.state(CHILD), Some(VmState::Restoring));
    assert_eq!(w.report(CHILD, VmmReport::RestoreReady { ok: true }), Err(VmmDeny::BadState));
    w.ok(CHILD, Command::Resume);
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(CHILD), Some(VmState::Running));
    // and a child that was told to run before the save ends is not held
    let mut w = world51();
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, true));
    w.ok(CHILD, Command::Resume);
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    assert!(matches!(last_cmd(&w, CHILD), Some(VmmCmd::ForkRestore { .. })));
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(CHILD), Some(VmState::Running));
    w.check();

    // a paused source is forked too, and stays paused
    let mut w = world51();
    running_vm(&mut w, SRC);
    w.ok(SRC, Command::Pause);
    fork(&mut w, false);
    assert_eq!((w.state(SRC), w.state(CHILD)), (Some(VmState::Paused), Some(VmState::Running)));
}

#[test]
fn forks_of_two_vms_at_once_and_a_fork_of_a_fork() {
    let mut w = world51();
    let free0 = pool_free(&w);
    running_vm(&mut w, SRC);
    running_vm(&mut w, 3);
    // two state windows with the same internal handle: each fork its own
    w.ok(SRC, fork_cmd(CHILD, false));
    w.ok(3, fork_cmd(4, false));
    assert_eq!(w.m.snap_windows().0, 2);
    w.report(3, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.report(4, VmmReport::RestoreReady { ok: true }).unwrap();
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
    assert_eq!(read(&w, 4, 1), Some(3001));
    assert_eq!(read(&w, CHILD, 1), Some(1001));
    // the child forks again: three VMs on the chunks it has not written
    write(&mut w, CHILD, 0, 9).unwrap();
    w.ok(CHILD, fork_cmd(5, false));
    w.report(CHILD, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.report(5, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
    let c = w.m.backend().ram_lookup(w.slot(SRC), 1).unwrap();
    assert_eq!(w.m.backend().shared[&c].len(), 3);
    assert_eq!((read(&w, 5, 0), read(&w, 5, 1)), (Some(9), Some(1001)));
    for id in [SRC, CHILD, 3, 4, 5] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    assert_eq!(pool_free(&w), free0);
}

#[test]
fn populate_and_copy_on_write_never_meet() {
    // a VM still loading its RAM from a snapshot (5.1) is not forked: E_BUSY, nothing changes
    let mut w = world51();
    w.m.backend_mut().snap_need = Some(Some(RAM + 1));
    w.m.backend_mut().lazy_ok = true;
    running_vm(&mut w, 9);
    w.ok(9, Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: 0x51, parent_handle: 0 }));
    w.report(9, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
    let mut c = create_spec(SRC as u32, RAM, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(SRC, Command::Create(c));
    w.ok(SRC, Command::Restore(Restore::plain(true, 0x51)));
    w.ok(SRC, Command::Resume);
    w.touch(SRC, 0, RAM);
    w.report(SRC, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(SRC), Some(VmState::Running));
    let free = pool_free(&w);
    w.err(SRC, fork_cmd(CHILD, false), Status::Busy);
    assert_eq!(pool_free(&w), free);
    assert_eq!(w.state(CHILD), None);
    w.check();
    // once every chunk is the guest's, the fork goes
    let slot = w.slot(SRC);
    for g in 0..RAM {
        w.now += 1;
        w.m.vmm_mem_populate(slot, w.now, g).unwrap();
    }
    w.report(SRC, VmmReport::RestoreComplete).unwrap();
    fork(&mut w, false);
    assert_eq!(w.state(CHILD), Some(VmState::Running));
}

/// The isolation of the data: after the fork no write of one side is seen by the other.
fn isolated(w: &mut World) -> bool {
    let before: Vec<_> = (0..RAM).map(|g| (read(w, SRC, g), read(w, CHILD, g))).collect();
    for g in 0..RAM {
        let (id, v) = if g % 2 == 0 { (SRC, 0x5000 + u64::from(g)) } else { (CHILD, 0xC000 + u64::from(g)) };
        if write(w, id, g, v).is_err() {
            return false;
        }
    }
    (0..RAM).all(|g| {
        let (s0, c0) = before[g as usize];
        let (s1, c1) = (read(w, SRC, g), read(w, CHILD, g));
        if g % 2 == 0 {
            c1 == c0 && s1 == Some(0x5000 + u64::from(g))
        } else {
            s1 == s0 && c1 == Some(0xC000 + u64::from(g))
        }
    })
}

#[test]
fn the_mutant_that_leaves_shared_chunks_writable_is_caught() {
    for mutant in [false, true] {
        let mut w = world51();
        w.m.backend_mut().mutant_rw = mutant;
        running_vm(&mut w, SRC);
        fork(&mut w, false);
        assert_eq!(isolated(&mut w), !mutant, "mutant {mutant}: a write of one side seen by the other");
    }
}

#[test]
fn random_walk_keeps_the_invariants_and_the_data() {
    let (mut forks, mut cows, mut failed, mut idents) = (0u32, 0u64, 0u32, 0u32);
    for seed in 0..200u64 {
        let mut rng = Rng::new(0x51_5000 + seed);
        let mut w = world51();
        // every other seed: an image whose fork children report their identity change (CLONE_IDENTITY §6.4)
        w.m.backend_mut().fork_ident = seed % 2 == 1;
        let free0 = pool_free(&w);
        // what each guest must read: (vm id, gpa) -> value
        let mut want = std::collections::BTreeMap::new();
        let mut alive: Vec<u64> = vec![];
        let mut next_id = 10u64;
        for id in [SRC, 3] {
            running_vm(&mut w, id);
            for g in 0..RAM {
                want.insert((id, g), 1000 * id + u64::from(g));
            }
            alive.push(id);
        }
        // forks under way: (child, source, the state saved)
        let mut pending: Vec<(u64, u64, bool)> = vec![];
        for _step in 0..120 {
            let pick = |rng: &mut Rng, v: &[u64]| v.get(rng.below(v.len().max(1) as u64) as usize).copied();
            match rng.below(13) {
                0 | 1 => {
                    let Some(src) = pick(&mut rng, &alive) else { continue };
                    let child = next_id;
                    next_id += 1;
                    if w.call(src, fork_cmd(child, rng.chance(1, 3))).status == Status::Ok {
                        pending.push((child, src, false));
                        alive.push(child);
                    }
                }
                2 => {
                    // the source's save ends, well or not
                    let Some(i) = pending.iter().position(|p| !p.2) else { continue };
                    let (child, src, _) = pending[i];
                    pending[i].2 = true;
                    if w.m.slot_of(src).is_none() {
                        continue;
                    }
                    let ok = rng.chance(9, 10);
                    if w.report(src, VmmReport::SnapshotDone { ok, pages: 0 }).is_ok() && ok {
                        // the child has the source's RAM as of now
                        for g in 0..RAM {
                            if let Some(v) = want.get(&(src, g)).copied() {
                                want.insert((child, g), v);
                            }
                        }
                    }
                }
                3 => {
                    let Some(i) = (!pending.is_empty()).then(|| rng.below(pending.len() as u64) as usize) else { continue };
                    let (child, _, saved) = pending[i];
                    // a child held for its RESUME (finding B): the service VM's backends are up, it resumes it
                    if saved && rng.chance(1, 2) {
                        let _ = w.call(child, Command::Resume);
                    }
                    let ok = rng.chance(9, 10);
                    if w.report(child, VmmReport::RestoreReady { ok }).is_ok() {
                        pending.remove(i);
                        forks += u32::from(ok);
                    }
                }
                4 => {
                    let Some(id) = pick(&mut rng, &alive) else { continue };
                    let cmd = if rng.chance(1, 2) { Command::Pause } else { Command::Resume };
                    let _ = w.call(id, cmd);
                }
                12 => {
                    // a VMM's identity report: valid for the change under way, or anything
                    let Some(id) = pick(&mut rng, &alive) else { continue };
                    let (mask, _, _, state) = identity(&mut w, id);
                    let (code, applied) = if rng.chance(2, 3) && mask != 0 {
                        let applied = rng.below(u64::from(mask) + 1) as u32 & mask;
                        let code = if applied == mask { IDENTITY_DONE_APPLIED } else { 1 + rng.below(2) as u16 };
                        (code, applied)
                    } else {
                        (rng.below(4) as u16, rng.below(64) as u32)
                    };
                    let valid = state == IDENTITY_IN_PROGRESS
                        && w.state(id) != Some(VmState::Stopped)
                        && applied & !mask == 0
                        && code <= IDENTITY_DONE_UNSUPPORTED
                        && (code == IDENTITY_DONE_APPLIED) == (applied == mask);
                    let _ = w.events();
                    match w.report(id, VmmReport::IdentityDone { code, applied }) {
                        Ok(()) => {
                            assert!(valid, "seed {seed}: VM {id} took {code} {applied:#x} for {mask:#x} state {state}");
                            assert_eq!(identity_events(&mut w, id), vec![(code, u64::from(applied))], "seed {seed}");
                            assert_eq!(identity(&mut w, id), (mask, applied, code, IDENTITY_DONE));
                            idents += 1;
                        }
                        Err(e) => assert!(!valid || e == VmmDeny::RateLimited, "seed {seed}: VM {id} refused {code} {applied:#x}: {e:?}"),
                    }
                }
                5 => {
                    let Some(id) = pick(&mut rng, &alive) else { continue };
                    w.ok(id, Command::Destroy);
                    alive.retain(|a| *a != id);
                    pending.retain(|p| p.0 != id);
                    want.retain(|(v, _), _| *v != id);
                    if rng.chance(1, 2) {
                        w.drain();
                    }
                }
                _ => {
                    // a write of a guest that runs (or of its VMM): its own from now on
                    let Some(id) = pick(&mut rng, &alive) else { continue };
                    if !matches!(w.state(id), Some(VmState::Running | VmState::Paused)) {
                        continue;
                    }
                    let g = rng.below(u64::from(RAM)) as u32;
                    let v = rng.next_u64();
                    let c0 = w.m.backend().cows;
                    if write(&mut w, id, g, v).is_ok() {
                        want.insert((id, g), v);
                        cows += w.m.backend().cows - c0;
                    }
                }
            }
            w.check();
            // the data: every VM that runs reads what it (or its source before the fork) wrote
            for &id in &alive {
                if matches!(w.state(id), Some(VmState::Running | VmState::Paused)) {
                    for g in 0..RAM {
                        assert_eq!(read(&w, id, g), want.get(&(id, g)).copied(), "seed {seed}: VM {id} chunk {g}");
                    }
                } else if w.state(id) == Some(VmState::Stopped) {
                    failed += 1;
                }
            }
        }
        for id in alive {
            w.ok(id, Command::Destroy);
        }
        w.drain();
        w.check();
        assert_eq!(w.m.snap_windows(), (0, 0), "seed {seed}");
        assert_eq!(pool_free(&w), free0, "seed {seed}");
    }
    assert!(forks > 120 && cows > 450 && failed > 0 && idents > 30, "{forks} {cows} {failed} {idents}");
}

#[test]
fn a_held_fork_child_reports_its_new_identity_once_after_its_resume() {
    let mut w = world51_ident();
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, true));
    // before the save, and while the child is held: nothing asked yet, nothing taken
    assert_eq!(identity(&mut w, CHILD), (0, 0, 0, IDENTITY_NONE));
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.check();
    assert_eq!(identity(&mut w, CHILD), (0, 0, 0, IDENTITY_NONE), "held: its VMM has not started");
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
    // its RESUME starts its VMM: from now on the manager waits for the identity report
    w.ok(CHILD, Command::Resume);
    assert!(matches!(last_cmd(&w, CHILD), Some(VmmCmd::ForkRestore { .. })));
    w.check();
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, 0, 0, IDENTITY_IN_PROGRESS));
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(CHILD), Some(VmState::Running));
    assert_eq!(identity_events(&mut w, CHILD), vec![], "no IDENTITY_DONE before the report");
    // the VMM is not believed beyond the contract: bits not asked for, "applied" that is not all
    // of it, a code it does not have
    for (code, applied) in [(0, MAC_IP4 | 0x2), (2, 0x20), (0, IDENTITY_MAC), (1, MAC_IP4), (3, 0), (0, 0)] {
        assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code, applied }), Err(VmmDeny::BadState), "{code} {applied:#x}");
    }
    w.check();
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, 0, 0, IDENTITY_IN_PROGRESS));
    // the agent set both addresses
    w.report(CHILD, VmmReport::IdentityDone { code: IDENTITY_DONE_APPLIED, applied: MAC_IP4 }).unwrap();
    w.check();
    assert_eq!(identity_events(&mut w, CHILD), vec![(IDENTITY_DONE_APPLIED, u64::from(MAC_IP4))]);
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, MAC_IP4, IDENTITY_DONE_APPLIED, IDENTITY_DONE));
    // once
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 1, applied: 0 }), Err(VmmDeny::BadState));
    assert_eq!(identity_events(&mut w, CHILD), vec![]);
    // the source asked for nothing and takes nothing
    assert_eq!(identity(&mut w, SRC), (0, 0, 0, IDENTITY_NONE));
    assert_eq!(w.report(SRC, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
    w.check();
}

#[test]
fn a_fork_child_that_runs_at_once_reports_no_agent_too() {
    let mut w = world51_ident();
    running_vm(&mut w, SRC);
    w.ok(SRC, fork_cmd(CHILD, false));
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 1, applied: 0 }), Err(VmmDeny::BadState), "before the save");
    w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    // its VMM starts at the save: the identity change is under way from then
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, 0, 0, IDENTITY_IN_PROGRESS));
    w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
    // the session did not start, or no agent answered (cell_vmm.c's not-started path)
    w.report(CHILD, VmmReport::IdentityDone { code: IDENTITY_DONE_NO_AGENT, applied: 0 }).unwrap();
    w.check();
    assert_eq!(identity_events(&mut w, CHILD), vec![(IDENTITY_DONE_NO_AGENT, 0)]);
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, 0, IDENTITY_DONE_NO_AGENT, IDENTITY_DONE));
    // an agent that set the MAC alone (an old one that knows UXI1 only would close: code 2, 0)
    let mut w = world51_ident();
    running_vm(&mut w, SRC);
    fork(&mut w, false);
    w.report(CHILD, VmmReport::IdentityDone { code: IDENTITY_DONE_UNSUPPORTED, applied: IDENTITY_MAC }).unwrap();
    assert_eq!(identity_events(&mut w, CHILD), vec![(IDENTITY_DONE_UNSUPPORTED, u64::from(IDENTITY_MAC))]);
    w.check();
}

#[test]
fn the_identity_mask_follows_the_addresses_fork_gave() {
    // FORK without an IPv4 address: the MAC alone; without both: nothing is asked, nothing is taken
    for (ip4, mac, want) in [([0u8; 4], [2u8, 0, 0, 0x51, 5, 2], IDENTITY_MAC), ([10, 51, 5, 2], [0; 6], IDENTITY_IPV4), ([0; 4], [0; 6], 0)]
    {
        let mut w = world51_ident();
        running_vm(&mut w, SRC);
        let Command::Fork(mut f) = fork_cmd(CHILD, false) else { unreachable!() };
        f.guest_ip4 = ip4;
        f.guest_mac = mac;
        w.ok(SRC, Command::Fork(f));
        w.report(SRC, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
        w.report(CHILD, VmmReport::RestoreReady { ok: true }).unwrap();
        w.check();
        let state = if want == 0 { IDENTITY_NONE } else { IDENTITY_IN_PROGRESS };
        assert_eq!(identity(&mut w, CHILD), (want, 0, 0, state), "mask {want:#x}");
        assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
        if want != 0 {
            w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: want }).unwrap();
            assert_eq!(identity_events(&mut w, CHILD), vec![(0, u64::from(want))]);
        } else {
            assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 1, applied: 0 }), Err(VmmDeny::BadState));
            assert_eq!(identity_events(&mut w, CHILD), vec![]);
        }
        w.check();
    }
}

#[test]
fn an_image_without_the_identity_report_leaves_the_child_as_before() {
    // CELL_CAP_FORK without CELL_CAP_FORK_IDENTITY (a build without CELL_VSOCK): no report comes, none is waited for
    let mut w = world51();
    running_vm(&mut w, SRC);
    fork(&mut w, true);
    assert_eq!(identity(&mut w, CHILD), (0, 0, 0, IDENTITY_NONE));
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
    // and the child forks again at once
    w.ok(CHILD, fork_cmd(5, false));
    w.check();
}

#[test]
fn a_fork_child_forks_again_once_its_identity_change_is_over() {
    let mut w = world51_ident();
    running_vm(&mut w, SRC);
    fork(&mut w, false);
    // as after RESTORE{FRESH_IDENTITY}: the agent's session is under way, FORK waits for its end
    w.err(CHILD, fork_cmd(5, false), Status::Busy);
    assert_eq!(w.state(5), None);
    w.check();
    w.report(CHILD, VmmReport::IdentityDone { code: IDENTITY_DONE_APPLIED, applied: MAC_IP4 }).unwrap();
    w.ok(CHILD, fork_cmd(5, true));
    w.report(CHILD, VmmReport::SnapshotDone { ok: true, pages: 0 }).unwrap();
    w.ok(5, Command::Resume);
    w.report(5, VmmReport::RestoreReady { ok: true }).unwrap();
    w.check();
    // the grandchild has its own change, with its own addresses; the child's stays done
    assert_eq!(identity(&mut w, 5), (MAC_IP4, 0, 0, IDENTITY_IN_PROGRESS));
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, MAC_IP4, 0, IDENTITY_DONE));
    w.report(5, VmmReport::IdentityDone { code: IDENTITY_DONE_APPLIED, applied: MAC_IP4 }).unwrap();
    assert_eq!(identity_events(&mut w, 5), vec![(0, u64::from(MAC_IP4))]);
    // a child that stops before the report: no event, identity_state stays 1
    let mut w = world51_ident();
    running_vm(&mut w, SRC);
    fork(&mut w, false);
    w.report(CHILD, VmmReport::GuestPoweroff).unwrap();
    assert_eq!(w.state(CHILD), Some(VmState::Stopped));
    assert_eq!(w.report(CHILD, VmmReport::IdentityDone { code: 0, applied: MAC_IP4 }), Err(VmmDeny::BadState));
    assert_eq!(identity(&mut w, CHILD), (MAC_IP4, 0, 0, IDENTITY_IN_PROGRESS));
    assert_eq!(identity_events(&mut w, CHILD), vec![]);
    w.check();
}
