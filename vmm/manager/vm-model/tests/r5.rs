// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! R5 of gap 2.3 in the manager model: snapshot windows go to the service VM. After a `SNAPSHOT` the
//! window is mapped read-only at the service VM's slot with the window's number and its header says
//! "save" (the backend there writes the pair's file); a `RESTORE` with no window in memory gets a new
//! one, mapped writable there, "restore" (the backend fills it from the file) and the VMM gets the
//! `RESTORE` only once the service VM said it is full (`Manager::snap_file_done`).

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

const WIN: u32 = 9;

fn r5_world() -> World<'static> {
    let mut w = world(Config::new(256, 4));
    w.m.backend_mut().snap_need = Some(Some(WIN));
    w.m.backend_mut().snap_svm_on = true;
    w
}

fn snap(handle: u64) -> Command {
    Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: handle, parent_handle: 0 })
}

fn running_vm(w: &mut World, id: u64) {
    w.ok(id, Command::Create(create_spec(id as u32, 8, 1)));
    w.ok(id, Command::Resume);
}

fn snapshot_vm(w: &mut World, id: u64) {
    let mut c = create_spec(id as u32, 8, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(id, Command::Create(c));
}

fn pool_free(w: &mut World) -> u64 {
    w.node_stats().pool_free_bytes / CHUNK_BYTES
}

/// The service VM's slots: (slot, chunks mapped, all writable, the header).
fn svm(w: &World) -> Vec<(u32, u32, bool, Option<SnapBoard>)> {
    let b = w.m.backend();
    let mut v = vec![];
    for s in 0..MAX_SNAPS as u32 {
        let m: Vec<_> = b.snap_svm_mapped.range((s, 0)..(s + 1, 0)).map(|(_, m)| *m).collect();
        if !m.is_empty() || b.snap_boards.contains_key(&s) {
            v.push((s, m.len() as u32, m.iter().all(|(_, wr)| *wr), b.snap_boards.get(&s).copied()));
        }
    }
    v
}

fn restores_sent(w: &World, id: u64) -> usize {
    let slot = w.slot(id);
    w.m.backend().vms[&slot].cmds.iter().filter(|c| matches!(c, VmmCmd::Restore { .. })).count()
}

#[test]
fn save_to_a_file_then_restore_from_it_leaves_nothing_behind() {
    let mut w = r5_world();
    let free0 = pool_free(&mut w);
    running_vm(&mut w, 1);
    let mut src = 1;
    for cycle in 0..5u64 {
        let handle = 0x500 + cycle;
        w.ok(src, snap(handle));
        assert!(svm(&w).is_empty(), "not in the service VM while the VMM writes it");
        w.report(src, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
        let s = svm(&w);
        assert_eq!(s.len(), 1, "{s:?}");
        let (slot_w, n, writable, board) = s[0];
        let b = board.expect("a header");
        assert!(n == WIN && !writable && b.op == SnapFileOp::Save && b.handle == handle && b.chunks == WIN);
        assert_eq!((b.vm_id, b.slot), (src, w.slot(src)));
        w.check();
        // DESTROY does not take the window: the file is not written yet
        w.ok(src, Command::Destroy);
        w.drain();
        assert_eq!(svm(&w).len(), 1);
        w.check();
        // an answer for another generation does nothing
        assert_eq!(w.m.snap_file_done(slot_w, b.gen.wrapping_add(1), true), Err(VmmDeny::BadState));
        assert_eq!(svm(&w).len(), 1);
        w.m.snap_file_done(slot_w, b.gen, true).unwrap();
        assert!(svm(&w).is_empty(), "the window left the service VM");
        w.drain();
        assert_eq!(w.m.snap_windows(), (0, 0), "written: the snapshot lives in its file, the pool has the chunks");
        w.check();
        // the same answer again is refused
        assert_eq!(w.m.snap_file_done(slot_w, b.gen, true), Err(VmmDeny::BadState));

        // RESTORE: a new window, writable in the service VM; the VMM waits for it
        let dst = 10 + cycle;
        snapshot_vm(&mut w, dst);
        w.ok(dst, Command::Restore(Restore::plain(false, handle)));
        w.ok(dst, Command::Resume);
        assert_eq!(w.state(dst), Some(VmState::Restoring));
        assert_eq!(restores_sent(&w, dst), 0, "no RESTORE to the VMM before the window is filled");
        let s = svm(&w);
        let (slot_w, n, writable, board) = s[0];
        let b = board.expect("a header");
        assert!(s.len() == 1 && n == WIN && writable && b.op == SnapFileOp::Restore && b.handle == handle);
        assert_eq!((b.vm_id, b.slot), (dst, w.slot(dst)));
        assert!(w.m.backend().snap_mapped.is_empty(), "not in the cell while the service VM fills it");
        w.check();
        w.m.snap_file_done(slot_w, b.gen, true).unwrap();
        assert!(svm(&w).is_empty());
        assert_eq!(restores_sent(&w, dst), 1);
        let cell: Vec<_> = w.m.backend().snap_mapped.values().copied().collect();
        assert!(cell.len() == WIN as usize && cell.iter().all(|(s, _, wr)| *s == w.slot(dst) && !*wr), "{cell:?}");
        w.check();
        w.report(dst, VmmReport::RestoreReady { ok: true }).unwrap();
        assert_eq!(w.state(dst), Some(VmState::Running));
        assert!(w.m.backend().snap_mapped.is_empty(), "out of the cell");
        w.drain();
        assert_eq!(w.m.snap_windows(), (0, 0), "filled from the file: freed once restored, the next SNAPSHOT has the room");
        w.check();
        src = dst;
    }
    w.ok(src, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(w.m.snap_windows(), (0, 0));
    assert!(w.m.backend().snap_frames.is_empty());
    assert_eq!(pool_free(&mut w), free0);
}

#[test]
fn a_file_not_written_keeps_the_snapshot_in_memory() {
    let mut w = r5_world();
    running_vm(&mut w, 1);
    w.ok(1, snap(0x51));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    let (slot_w, _, _, b) = svm(&w)[0];
    w.m.snap_file_done(slot_w, b.unwrap().gen, false).unwrap();
    assert!(svm(&w).is_empty());
    assert_eq!(w.m.snap_windows(), (1, WIN));
    w.check();
    // a RESTORE finds it in memory (read-only into the cell at once, nothing in the service VM)
    snapshot_vm(&mut w, 2);
    w.ok(2, Command::Restore(Restore::plain(false, 0x51)));
    assert!(svm(&w).is_empty());
    assert_eq!(restores_sent(&w, 2), 1);
    w.report(2, VmmReport::RestoreReady { ok: true }).unwrap();
    for id in [1, 2] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    assert_eq!(w.m.snap_windows(), (0, 0));
}

#[test]
fn a_file_that_cannot_be_loaded_or_restored_stops_the_vm_and_the_pool_is_back() {
    let mut w = r5_world();
    let free0 = pool_free(&mut w);
    // the service VM could not fill the window (no file, too large, damaged header)
    snapshot_vm(&mut w, 1);
    w.ok(1, Command::Restore(Restore::plain(false, 0x61)));
    let (slot_w, _, _, b) = svm(&w)[0];
    w.m.snap_file_done(slot_w, b.unwrap().gen, false).unwrap();
    assert_eq!(w.state(1), Some(VmState::Stopped));
    assert_eq!(w.vm_stats(1).stop_reason, StopReason::RestoreFailed);
    assert!(svm(&w).is_empty());
    assert_eq!(restores_sent(&w, 1), 0);
    w.check();
    // filled, but the VMM finds the snapshot damaged
    snapshot_vm(&mut w, 2);
    w.ok(2, Command::Restore(Restore::plain(false, 0x62)));
    let (slot_w, _, _, b) = svm(&w)[0];
    w.m.snap_file_done(slot_w, b.unwrap().gen, true).unwrap();
    w.report(2, VmmReport::RestoreReady { ok: false }).unwrap();
    assert_eq!(w.vm_stats(2).stop_reason, StopReason::RestoreFailed);
    w.check();
    // destroyed while the service VM fills its window: the window goes with it
    snapshot_vm(&mut w, 3);
    w.ok(3, Command::Restore(Restore::plain(false, 0x63)));
    let (slot_w, _, _, b) = svm(&w)[0];
    w.ok(3, Command::Destroy);
    assert!(svm(&w).is_empty());
    assert_eq!(w.m.snap_file_done(slot_w, b.unwrap().gen, true), Err(VmmDeny::BadState), "too late");
    for id in [1, 2] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    assert_eq!(w.m.snap_windows(), (0, 0));
    assert_eq!(pool_free(&mut w), free0);
}

#[test]
fn a_slot_the_service_vm_still_holds_gets_no_window() {
    let mut w = r5_world();
    running_vm(&mut w, 1);
    w.m.backend_mut().snap_svm_held.insert(0);
    w.ok(1, snap(0x71));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    assert_eq!(svm(&w)[0].0, 1, "slot 0 is held: the next one");
    w.check();
    // every free one held: E_RING_BUSY, and the VM runs on
    w.m.backend_mut().snap_svm_held.extend(0..MAX_SNAPS as u32);
    w.ok(1, Command::Resume);
    w.err(1, snap(0x72), Status::RingBusy);
    assert_eq!(w.state(1), Some(VmState::Running));
    snapshot_vm(&mut w, 2);
    w.err(2, Command::Restore(Restore::plain(false, 0x73)), Status::RingBusy);
    assert_eq!(w.state(2), Some(VmState::Created));
    w.m.backend_mut().snap_svm_held.clear();
    w.ok(2, Command::Restore(Restore::plain(false, 0x73)));
    for id in [1, 2] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    // the saved one is still waiting for its file
    assert_eq!(w.m.snap_windows(), (1, WIN));
}

#[test]
fn without_a_service_vm_nothing_changes() {
    let mut w = r5_world();
    w.m.backend_mut().snap_svm_on = false;
    running_vm(&mut w, 1);
    w.ok(1, snap(0x81));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    assert!(svm(&w).is_empty());
    snapshot_vm(&mut w, 2);
    w.err(2, Command::Restore(Restore::plain(false, 0x82)), Status::InvalidArg);
    w.check();
}

// ---- the snapshot tail (uno-ctl 1.5): a drain that times out, SNAPSHOT_DROP ----

fn drop_snap(handle: u64) -> Command {
    Command::SnapshotDrop { snapshot_handle: handle }
}

fn snap_resume(handle: u64) -> Command {
    Command::Snapshot(Snapshot { resume_after: true, incremental: false, snapshot_handle: handle, parent_handle: 0 })
}

#[test]
fn a_disk_that_does_not_drain_fails_the_snapshot_and_the_vm_goes_on() {
    let mut w = world(Config { snap_drain_ms: 1_234, ..Config::new(256, 4) });
    w.m.backend_mut().snap_need = Some(Some(WIN));
    w.m.backend_mut().snap_svm_on = true;
    let free0 = pool_free(&mut w);
    running_vm(&mut w, 1);
    let slot = w.slot(1);
    // the deadline goes to the VMM with the SAVE
    w.ok(1, snap_resume(0x91));
    assert_eq!(
        w.m.backend().vms[&slot].cmds.last(),
        Some(&VmmCmd::Snapshot { handle: 0x91, parent: 0, incremental: false, drain_ms: 1_234 })
    );
    assert_eq!(w.m.snap_windows(), (1, WIN));
    w.events();
    // the VMM gave up: nothing written, the window is freed, the VM runs on as asked
    w.report(1, VmmReport::SnapshotDrainTimeout).unwrap();
    assert_eq!(w.state(1), Some(VmState::Running));
    assert!(w.m.backend().vms[&slot].running);
    let s = w.vm_stats(1);
    assert_eq!(
        (s.last_op, s.last_op_status, s.last_op_arg),
        (Opcode::Snapshot.wire(), OP_FAILED, u64::from(SNAPSHOT_DONE_DRAIN_TIMEOUT))
    );
    let ev = w.events();
    assert_eq!((ev.len(), ev[0].vm_id, ev[0].kind, ev[0].code, ev[0].arg), (1, 1, EventKind::SnapshotDone, 2, 0));
    assert!(svm(&w).is_empty(), "nothing for the service VM to write");
    assert!(w.m.backend().snap_mapped.is_empty(), "out of the cell");
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0));
    w.check();
    // twice is refused: the snapshot is over
    assert_eq!(w.report(1, VmmReport::SnapshotDrainTimeout), Err(VmmDeny::BadState));

    // without RESUME_AFTER the VM stays paused, as SNAPSHOT asked
    w.ok(1, snap(0x92));
    w.report(1, VmmReport::SnapshotDrainTimeout).unwrap();
    assert_eq!(w.state(1), Some(VmState::Paused));
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0));

    // the backend is back: the next SNAPSHOT of the same handle is taken and goes to the service VM
    w.ok(1, snap(0x92));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    assert_eq!(w.vm_stats(1).last_op_status, OP_DONE);
    let (slot_w, _, _, b) = svm(&w)[0];
    w.m.snap_file_done(slot_w, b.unwrap().gen, true).unwrap();
    w.ok(1, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(w.m.snap_windows(), (0, 0));
    assert_eq!(pool_free(&mut w), free0);
}

#[test]
fn snapshot_drop_frees_what_memory_holds() {
    let mut w = r5_world();
    let free0 = pool_free(&mut w);
    let committed0 = w.m.accounting().committed_chunks;
    // the manager's own: announced whatever the backend says
    w.m.backend_mut().features = 0;
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    assert_eq!(h.features, FEATURE_SNAPSHOT_DROP);
    w.m.backend_mut().features = FEATURES_KNOWN;

    running_vm(&mut w, 1);
    // during the SAVE: busy, nothing changes
    w.ok(1, snap(0xA1));
    let r = w.err(0, drop_snap(0xA1), Status::Busy);
    assert_eq!(r.detail, Field::SnapshotHandle.wire());
    assert_eq!(w.m.snap_windows(), (1, WIN));
    // saved, the service VM writing its file: dropped at once, the commitment free at once
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    let (slot_w, _, _, b) = svm(&w)[0];
    let gen = b.unwrap().gen;
    assert!(w.m.accounting().committed_chunks > committed0 + 8);
    w.ok(0, drop_snap(0xA1));
    assert!(svm(&w).is_empty(), "the window left the service VM");
    assert_eq!(w.m.snap_file_done(slot_w, gen, true), Err(VmmDeny::BadState), "a late answer is refused");
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0));
    w.check();
    // gone: not there any more, as for a handle never taken
    let r = w.err(0, drop_snap(0xA1), Status::InvalidArg);
    assert_eq!(r.detail, Field::SnapshotHandle.wire());
    w.err(0, drop_snap(0xDEAD), Status::InvalidArg);
    // node-wide: a VM id in the header is refused by the parser
    let r = w.err(1, drop_snap(0xA1), Status::InvalidArg);
    assert_eq!(r.detail, Field::VmId.wire());

    // a file that could not be written: the snapshot stays in memory until SNAPSHOT_DROP
    w.ok(1, Command::Resume);
    w.ok(1, snap(0xA2));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    let (slot_w, _, _, b) = svm(&w)[0];
    w.m.snap_file_done(slot_w, b.unwrap().gen, false).unwrap();
    assert_eq!(w.m.snap_windows(), (1, WIN));
    w.ok(0, drop_snap(0xA2));
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0));
    w.check();

    // a RESTORE reading it: busy; once restored the window is the clone's (bound) and can go too
    w.ok(1, Command::Resume);
    w.ok(1, snap(0xA3));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 7 }).unwrap();
    let (slot_w, _, _, b) = svm(&w)[0];
    w.m.snap_file_done(slot_w, b.unwrap().gen, false).unwrap();
    snapshot_vm(&mut w, 2);
    w.ok(2, Command::Restore(Restore::plain(false, 0xA3)));
    w.err(0, drop_snap(0xA3), Status::Busy);
    w.report(2, VmmReport::RestoreReady { ok: true }).unwrap();
    w.ok(2, Command::Resume);
    w.ok(0, drop_snap(0xA3));
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0));
    assert_eq!(w.state(2), Some(VmState::Running), "the clone does not need it");
    w.check();

    // a RESTORE from the snapshot's file is not the snapshot in memory: not touched
    snapshot_vm(&mut w, 3);
    w.ok(3, Command::Restore(Restore::plain(false, 0xA4)));
    w.err(0, drop_snap(0xA4), Status::InvalidArg);
    assert_eq!(svm(&w).len(), 1, "still being filled");
    for id in [1, 2, 3] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    assert_eq!(w.m.snap_windows(), (0, 0));
    assert_eq!(w.m.accounting().committed_chunks, committed0);
    assert_eq!(pool_free(&mut w), free0);
}
