// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! C5.1 in the manager model: snapshot windows (docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1). The backend
//! asks for a window of pool chunks; the manager owns them (committed, counted to no VM), maps them
//! into the VMM cell for one SAVE or one RESTORE and frees them by the stand rule: the VM restored
//! from a window takes it with it when destroyed.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

const WIN: u32 = 9;

fn snap_world() -> World<'static> {
    let mut w = world(Config::new(256, 4));
    w.m.backend_mut().snap_need = Some(Some(WIN));
    w
}

fn snap(handle: u64, resume_after: bool) -> Command {
    Command::Snapshot(Snapshot { resume_after, incremental: false, snapshot_handle: handle, parent_handle: 0 })
}

fn restore(handle: u64) -> Command {
    Command::Restore(Restore::plain(false, handle))
}

fn running_vm(w: &mut World, id: u64) {
    w.ok(id, Command::Create(create_spec(id as u32, 8, 1)));
    w.ok(id, Command::Resume);
    assert_eq!(w.state(id), Some(VmState::Running));
}

fn restored_vm(w: &mut World, id: u64, handle: u64) {
    let mut c = create_spec(id as u32, 8, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(id, Command::Create(c));
    w.ok(id, restore(handle));
}

/// (slot, write) of every mapped window chunk, in index order.
fn mapped(w: &World) -> Vec<(Slot, u32, bool)> {
    let mut v: Vec<_> = w.m.backend().snap_mapped.values().copied().collect();
    v.sort();
    v
}

fn pool_free(w: &mut World) -> u64 {
    w.node_stats().pool_free_bytes / CHUNK_BYTES
}

#[test]
fn snapshot_destroy_restore_cycles_leave_nothing_behind() {
    let mut w = snap_world();
    let free0 = pool_free(&mut w);
    running_vm(&mut w, 1);
    let mut src = 1;
    for cycle in 0..5u64 {
        let handle = 0x100 + cycle;
        let free_before = w.m.backend().snap_frames.len();
        w.ok(src, snap(handle, false));
        let slot = w.slot(src);
        assert_eq!(w.state(src), Some(VmState::Snapshotting));
        assert_eq!(w.m.backend().snap_frames.len(), free_before + WIN as usize, "a window of {WIN} chunks");
        let m = mapped(&w);
        assert_eq!(m.len(), WIN as usize);
        assert!(m.iter().enumerate().all(|(i, (s, idx, wr))| *s == slot && *idx == i as u32 && *wr), "{m:?}");
        w.check();
        w.report(src, VmmReport::SnapshotDone { ok: true, pages: 77 }).unwrap();
        assert_eq!(w.state(src), Some(VmState::Paused));
        assert!(mapped(&w).is_empty(), "the window leaves the cell with the report");
        w.check();
        w.ok(src, Command::Destroy);
        w.drain();
        w.check();

        let dst = 10 + cycle;
        restored_vm(&mut w, dst, handle);
        let slot = w.slot(dst);
        assert_eq!(w.state(dst), Some(VmState::Restoring));
        let m = mapped(&w);
        assert!(m.len() == WIN as usize && m.iter().all(|(s, _, wr)| *s == slot && !*wr), "read-only: {m:?}");
        w.check();
        w.ok(dst, Command::Resume);
        w.report(dst, VmmReport::RestoreReady { ok: true }).unwrap();
        assert_eq!(w.state(dst), Some(VmState::Running));
        assert!(mapped(&w).is_empty());
        // the window it came from is its own now: not for another RESTORE
        let mut c = create_spec(99, 8, 1);
        c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
        w.ok(99, Command::Create(c));
        let r = w.err(99, restore(handle), Status::InvalidArg);
        assert_eq!(r.detail, Field::SnapshotHandle.wire());
        w.ok(99, Command::Destroy);
        w.check();
        src = dst;
    }
    w.ok(src, Command::Destroy);
    w.drain();
    w.check();
    assert!(w.m.backend().snap_frames.is_empty(), "every window revoked");
    assert_eq!(pool_free(&mut w), free0);
    assert_eq!(w.m.snap_windows(), (0, 0));
}

#[test]
fn failures_free_or_keep_the_window_by_the_rule() {
    let mut w = snap_world();
    let free0 = pool_free(&mut w);
    running_vm(&mut w, 1);
    // a failed save: freed
    w.ok(1, snap(0x51, true));
    w.report(1, VmmReport::SnapshotDone { ok: false, pages: 0 }).unwrap();
    assert_eq!(w.state(1), Some(VmState::Running), "a failed snapshot does not hurt the VM");
    w.drain();
    assert!(w.m.backend().snap_frames.is_empty());
    w.check();
    // the VM dies during the save: freed
    w.ok(1, snap(0x52, false));
    w.report(1, VmmReport::GuestPoweroff).unwrap();
    assert_eq!(w.state(1), Some(VmState::Stopped));
    assert!(mapped(&w).is_empty());
    w.drain();
    assert!(w.m.backend().snap_frames.is_empty());
    w.check();
    w.ok(1, Command::Destroy);

    // a good one, then the same handle again replaces it
    running_vm(&mut w, 2);
    w.ok(2, snap(0x53, true));
    w.report(2, VmmReport::SnapshotDone { ok: true, pages: 5 }).unwrap();
    w.ok(2, snap(0x53, true));
    w.report(2, VmmReport::SnapshotDone { ok: true, pages: 6 }).unwrap();
    w.drain();
    assert_eq!(w.m.snap_windows(), (1, WIN));
    w.check();

    // a restore that fails (a damaged window): the VM stops, the window stays bound to it
    restored_vm(&mut w, 3, 0x53);
    w.report(3, VmmReport::RestoreReady { ok: false }).unwrap();
    assert_eq!(w.state(3), Some(VmState::Stopped));
    assert_eq!(w.vm_stats(3).stop_reason, StopReason::RestoreFailed);
    assert!(mapped(&w).is_empty());
    w.check();
    // unknown handle
    let mut c = create_spec(4, 8, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(4, Command::Create(c));
    w.err(4, restore(0x53), Status::InvalidArg);
    w.err(4, restore(0x99), Status::InvalidArg);
    // destroyed while restoring: unmapped and freed with it
    w.ok(2, snap(0x54, false));
    w.report(2, VmmReport::SnapshotDone { ok: true, pages: 6 }).unwrap();
    w.ok(4, restore(0x54));
    w.ok(4, Command::Destroy);
    assert!(mapped(&w).is_empty());
    for id in [2, 3] {
        w.ok(id, Command::Destroy);
    }
    w.drain();
    w.check();
    assert!(w.m.backend().snap_frames.is_empty());
    assert_eq!(pool_free(&mut w), free0);
}

#[test]
fn windows_are_committed_memory() {
    let mut w = world(Config::new(64, 4));
    w.m.backend_mut().snap_need = Some(Some(30));
    running_vm(&mut w, 1);
    w.ok(1, snap(1, true));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 1 }).unwrap();
    // 64 chunks: the VM (8 + meta) and one window of 30 fit, a second window does not
    let r = w.call(1, snap(2, true));
    assert!(matches!(r.status, Status::Overcommit | Status::NoMemory), "{r:?}");
    assert_eq!(w.state(1), Some(VmState::Running), "refused before the VM was paused");
    w.check();
    w.ok(1, Command::Destroy);
    w.drain();
    w.check();
}

#[test]
fn a_vmm_without_snapshots_is_not_implemented_and_the_vm_runs_on() {
    let mut w = snap_world();
    w.m.backend_mut().snap_need = Some(None);
    running_vm(&mut w, 1);
    w.err(1, snap(1, true), Status::NotImplemented);
    assert_eq!(w.state(1), Some(VmState::Running));
    let mut c = create_spec(2, 8, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(2, Command::Create(c));
    w.err(2, restore(1), Status::NotImplemented);
    w.check();
}
