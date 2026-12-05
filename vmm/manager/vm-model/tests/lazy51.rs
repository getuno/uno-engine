// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Gap 5.1, steps 1 and 2 in the manager model (docs/SNAP_CELL_51.md §2.2): the lazy restore of a VM under
//! the manager. The manager owns every mapping, the VMM the contents: RAM the VMM of a lazily
//! restored VM asks for is *deferred* (the VMM can fill it, the guest does not see it) until the VMM
//! says `MEM_POPULATE`; the snapshot window stays in the cell until `RESTORE_COMPLETE`, which is
//! believed only when nothing is deferred any more. What must hold: a chunk reaches the guest's page
//! tables once, the accounting is that of ordinary RAM, and a `DESTROY` at any moment gives
//! everything back.

mod common;
use common::*;
use uno_ctl::testkit::Rng;
use uno_ctl::*;
use vm_model::*;

const WIN: u32 = 9;
const RAM: u32 = 8;

fn lazy_world(svm: bool, lazy_ok: bool) -> World<'static> {
    let mut w = world(Config::new(256, 4));
    w.m.backend_mut().snap_need = Some(Some(WIN));
    w.m.backend_mut().snap_svm_on = svm;
    w.m.backend_mut().lazy_ok = lazy_ok;
    w
}

fn pool_free(w: &mut World) -> u64 {
    w.node_stats().pool_free_bytes / CHUNK_BYTES
}

/// A snapshot of a running VM with handle `handle` in a window in memory; the VM is destroyed.
fn snapshot_in_memory(w: &mut World, id: u64, handle: u64) {
    w.ok(id, Command::Create(create_spec(id as u32, RAM, 1)));
    w.ok(id, Command::Resume);
    w.touch(id, 0, RAM);
    w.ok(
        id,
        Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: handle, parent_handle: 0 }),
    );
    w.report(id, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
    if w.m.backend().snap_svm_on {
        // R5: the service VM writes it to its file, the window goes back to the pool
        let (slot_w, gen) = w.m.backend().snap_boards.iter().map(|(s, b)| (*s, b.gen)).next().expect("a header");
        w.m.snap_file_done(slot_w, gen, true).unwrap();
    }
    w.ok(id, Command::Destroy);
    w.drain();
    w.check();
}

/// `CREATE{SNAPSHOT}` + `RESTORE{lazy}` + `RESUME`; the VMM then asks for all of its RAM.
fn restore_into(w: &mut World, id: u64, handle: u64, lazy: bool) -> Slot {
    let mut c = create_spec(id as u32, RAM, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(id, Command::Create(c));
    w.ok(id, Command::Restore(Restore::plain(lazy, handle)));
    w.ok(id, Command::Resume);
    if w.m.backend().snap_svm_on {
        // the service VM fills the new window from the file
        let (slot_w, gen) = w.m.backend().snap_boards.iter().map(|(s, b)| (*s, b.gen)).next().expect("a header");
        w.m.snap_file_done(slot_w, gen, true).unwrap();
    }
    assert_eq!(w.state(id), Some(VmState::Restoring));
    w.touch(id, 0, RAM);
    w.slot(id)
}

fn populate(w: &mut World, id: u64, g: u32) -> Result<(), VmmDeny> {
    let slot = w.slot(id);
    w.now += 1;
    w.m.vmm_mem_populate(slot, w.now, g)
}

fn deferred(w: &World, slot: Slot) -> (u32, usize) {
    (w.m.ram_deferred(slot), w.m.backend().vms.get(&slot).map_or(0, |vm| vm.deferred.len()))
}

fn window_in_cell(w: &World, slot: Slot) -> usize {
    w.m.backend().snap_mapped.values().filter(|(s, _, write)| *s == slot && !*write).count()
}

fn kinds(w: &mut World, id: u64) -> Vec<EventKind> {
    w.events().iter().filter(|e| e.vm_id == id).map(|e| e.kind).collect()
}

#[test]
fn lazy_restore_defers_ram_and_populates_each_chunk_once() {
    let mut w = lazy_world(false, true);
    let free0 = pool_free(&mut w);
    snapshot_in_memory(&mut w, 1, 0x51);
    let slot = restore_into(&mut w, 10, 0x51, true);
    // every chunk is backed and counted like ordinary RAM, none of them is in the guest's tables
    assert_eq!(deferred(&w, slot), (RAM, RAM as usize));
    let s = w.vm_stats(10);
    assert_eq!(s.mem_ram_bytes, u64::from(RAM) * CHUNK_BYTES, "deferred RAM is the VM's RAM");
    assert_eq!(pool_free(&mut w), free0 - u64::from(RAM) - u64::from(WIN) - s.mem_meta_bytes / CHUNK_BYTES);
    w.check();
    // the VMM may fill and show chunks before it says RESTORED (a working set)
    populate(&mut w, 10, 0).unwrap();
    assert_eq!(deferred(&w, slot), (RAM - 1, RAM as usize - 1));
    w.check();

    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(10), Some(VmState::Running));
    assert_eq!(window_in_cell(&w, slot), WIN as usize, "the window stays in the cell: the rest is read from it");
    assert_eq!(w.vm_stats(10).last_op_status, OP_IN_PROGRESS);
    assert_eq!(kinds(&mut w, 10), [EventKind::RestoreReady]);
    w.check();

    // not complete while a chunk is deferred, whatever the VMM says
    assert_eq!(w.report(10, VmmReport::RestoreComplete), Err(VmmDeny::BadState));
    assert_eq!(w.vm_stats(10).last_op_status, OP_IN_PROGRESS);
    // the rest of the snapshot is not in the VM's memory yet: no snapshot of it, no fork
    w.err(
        10,
        Command::Snapshot(Snapshot { resume_after: true, incremental: false, snapshot_handle: 0x52, parent_handle: 0 }),
        Status::Busy,
    );

    // once per chunk, only chunks of the VM, only deferred ones
    populate(&mut w, 10, 3).unwrap();
    assert_eq!(populate(&mut w, 10, 3), Err(VmmDeny::Mapping), "a chunk is mapped for the guest once");
    assert_eq!(populate(&mut w, 10, 0), Err(VmmDeny::Mapping));
    assert_eq!(populate(&mut w, 10, RAM), Err(VmmDeny::Range));
    assert_eq!(populate(&mut w, 10, u32::MAX), Err(VmmDeny::Range));
    assert_eq!(deferred(&w, slot), (RAM - 2, RAM as usize - 2));
    // PAUSE and RESUME work in between
    w.ok(10, Command::Pause);
    populate(&mut w, 10, 1).unwrap();
    w.ok(10, Command::Resume);
    w.check();
    for g in [2, 4, 5, 6, 7] {
        populate(&mut w, 10, g).unwrap();
    }
    assert_eq!(deferred(&w, slot), (0, 0));
    assert_eq!(w.m.backend().vms[&slot].populated, RAM);
    assert_eq!(populate(&mut w, 10, 7), Err(VmmDeny::Mapping));
    assert_eq!(window_in_cell(&w, slot), WIN as usize, "until the VMM says it is done");

    w.report(10, VmmReport::RestoreComplete).unwrap();
    assert_eq!(window_in_cell(&w, slot), 0, "the window leaves the cell");
    assert_eq!(w.vm_stats(10).last_op_status, OP_DONE);
    assert_eq!(kinds(&mut w, 10), [EventKind::RestoreComplete]);
    assert_eq!(w.report(10, VmmReport::RestoreComplete), Err(VmmDeny::BadState), "once");
    assert_eq!(populate(&mut w, 10, 2), Err(VmmDeny::Mapping));
    w.check();
    // the VM is an ordinary one from here on: it can be snapshotted
    w.ok(
        10,
        Command::Snapshot(Snapshot { resume_after: true, incremental: false, snapshot_handle: 0x52, parent_handle: 0 }),
    );
    w.report(10, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
    w.ok(10, Command::Destroy);
    w.ok(0, Command::SnapshotDrop { snapshot_handle: 0x52 });
    w.drain();
    w.check();
    assert_eq!(pool_free(&mut w), free0);
    assert_eq!(w.m.snap_windows(), (0, 0));
}

/// Step 3: `STATS.last_op_arg` of a `RESTORE` counts the RAM chunks still in the snapshot — the
/// engine and node-agent see how much of a lazy wake is still to come; 0 for an eager one.
#[test]
fn stats_count_the_chunks_still_in_the_snapshot() {
    let mut w = lazy_world(false, true);
    snapshot_in_memory(&mut w, 1, 0x51);
    restore_into(&mut w, 10, 0x51, true);
    let s = w.vm_stats(10);
    assert_eq!((s.last_op, s.last_op_status, s.last_op_arg), (Opcode::Restore.wire(), OP_IN_PROGRESS, u64::from(RAM)));
    populate(&mut w, 10, 0).unwrap();
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.vm_stats(10).last_op_arg, u64::from(RAM) - 1, "RESTORE_READY: the rest is still in the snapshot");
    for g in 1..RAM {
        populate(&mut w, 10, g).unwrap();
        let s = w.vm_stats(10);
        assert_eq!((s.last_op_status, s.last_op_arg), (OP_IN_PROGRESS, u64::from(RAM - 1 - g)), "chunk {g}");
    }
    w.report(10, VmmReport::RestoreComplete).unwrap();
    let s = w.vm_stats(10);
    assert_eq!((s.last_op_status, s.last_op_arg), (OP_DONE, 0));
    // the next operation's own arg (pages written by a SNAPSHOT) is untouched
    w.ok(
        10,
        Command::Snapshot(Snapshot { resume_after: true, incremental: false, snapshot_handle: 0x52, parent_handle: 0 }),
    );
    w.report(10, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
    assert_eq!(w.vm_stats(10).last_op_arg, 100);
    w.check();

    // eager (no LAZY): nothing is ever left in the snapshot
    let mut w = lazy_world(false, true);
    snapshot_in_memory(&mut w, 1, 0x51);
    restore_into(&mut w, 10, 0x51, false);
    assert_eq!(w.vm_stats(10).last_op_arg, 0);
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    let s = w.vm_stats(10);
    assert_eq!((s.last_op_status, s.last_op_arg), (OP_DONE, 0));

    // a damaged chunk found later: the VM stops, the chunks never loaded are still counted
    let mut w = lazy_world(false, true);
    snapshot_in_memory(&mut w, 1, 0x51);
    restore_into(&mut w, 10, 0x51, true);
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    populate(&mut w, 10, 0).unwrap();
    w.report(10, VmmReport::RestoreReady { ok: false }).unwrap();
    let s = w.vm_stats(10);
    assert_eq!((s.state, s.last_op_status), (VmState::Stopped, OP_FAILED));
    assert_eq!(s.last_op_arg, u64::from(RAM) - 1);
    w.check();
}

#[test]
fn without_the_backend_or_the_flag_the_restore_is_the_eager_one() {
    // a backend that does not defer: RESTORE{lazy} is what it was (the VMM loads everything)
    let mut w = lazy_world(false, false);
    snapshot_in_memory(&mut w, 1, 0x51);
    let slot = restore_into(&mut w, 10, 0x51, true);
    assert_eq!(deferred(&w, slot), (0, 0));
    assert_eq!(populate(&mut w, 10, 0), Err(VmmDeny::Mapping));
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(window_in_cell(&w, slot), 0, "the window leaves the cell at RESTORED");
    assert_eq!(w.report(10, VmmReport::RestoreReady { ok: false }), Err(VmmDeny::BadState), "no late failure here");
    w.report(10, VmmReport::RestoreComplete).unwrap();
    assert_eq!(kinds(&mut w, 10), [EventKind::RestoreReady, EventKind::RestoreComplete]);
    w.check();

    // a backend that defers, a RESTORE without LAZY: eager too
    let mut w = lazy_world(false, true);
    snapshot_in_memory(&mut w, 1, 0x51);
    let slot = restore_into(&mut w, 10, 0x51, false);
    assert_eq!(deferred(&w, slot), (0, 0));
    assert_eq!(populate(&mut w, 10, 0), Err(VmmDeny::Mapping));
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(window_in_cell(&w, slot), 0);
    assert_eq!(w.vm_stats(10).last_op_status, OP_DONE);
    assert_eq!(kinds(&mut w, 10), [EventKind::RestoreReady, EventKind::RestoreComplete]);
    w.check();

    // a VM that booted cold has nothing deferred, whatever the backend can do
    w.ok(20, Command::Create(create_spec(20, RAM, 1)));
    w.ok(20, Command::Resume);
    w.touch(20, 0, RAM);
    assert_eq!(deferred(&w, w.slot(20)), (0, 0));
    assert_eq!(populate(&mut w, 20, 0), Err(VmmDeny::Mapping));
    w.check();
}

#[test]
fn destroy_at_any_moment_of_a_lazy_restore_gives_everything_back() {
    for svm in [false, true] {
        // 0: before RESTORED; 1: right after it; 2: half populated; 3: all populated, not complete
        for moment in 0..4 {
            let mut w = lazy_world(svm, true);
            let free0 = pool_free(&mut w);
            snapshot_in_memory(&mut w, 1, 0x51);
            let slot = restore_into(&mut w, 10, 0x51, true);
            if moment >= 1 {
                w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
            }
            if moment >= 2 {
                for g in 0..RAM / 2 {
                    populate(&mut w, 10, g).unwrap();
                }
            }
            if moment >= 3 {
                for g in RAM / 2..RAM {
                    populate(&mut w, 10, g).unwrap();
                }
            }
            assert_eq!(window_in_cell(&w, slot), WIN as usize, "svm {svm} moment {moment}");
            w.check();
            w.ok(10, Command::Destroy);
            assert_eq!(window_in_cell(&w, slot), 0, "svm {svm} moment {moment}: the window left the cell with the VM");
            w.drain();
            w.check();
            assert_eq!(w.m.snap_windows(), (0, 0), "svm {svm} moment {moment}");
            assert_eq!(pool_free(&mut w), free0, "svm {svm} moment {moment}");
            assert!(w.m.backend().held.is_empty() && w.m.backend().snap_frames.is_empty());
        }
    }
}

#[test]
fn a_window_filled_from_a_file_is_freed_at_restore_complete_not_before() {
    let mut w = lazy_world(true, true);
    let free0 = pool_free(&mut w);
    snapshot_in_memory(&mut w, 1, 0x51);
    assert_eq!(w.m.snap_windows(), (0, 0), "the snapshot lives in its file");
    let slot = restore_into(&mut w, 10, 0x51, true);
    assert_eq!(w.m.snap_windows(), (1, WIN));
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    w.drain();
    assert_eq!(w.m.snap_windows(), (1, WIN), "RESTORE_READY: the VMM still reads it");
    assert_eq!(window_in_cell(&w, slot), WIN as usize);
    // the snapshot cannot be dropped from under the VM
    w.err(0, Command::SnapshotDrop { snapshot_handle: 0x51 }, Status::Busy);
    for g in 0..RAM {
        populate(&mut w, 10, g).unwrap();
    }
    w.report(10, VmmReport::RestoreComplete).unwrap();
    w.drain();
    assert_eq!(w.m.snap_windows(), (0, 0), "RESTORE_COMPLETE: the pool has the window's chunks");
    w.check();
    w.ok(10, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&mut w), free0);
}

#[test]
fn damaged_data_found_after_restore_ready_stops_the_vm() {
    let mut w = lazy_world(false, true);
    let free0 = pool_free(&mut w);
    snapshot_in_memory(&mut w, 1, 0x51);
    let slot = restore_into(&mut w, 10, 0x51, true);
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    populate(&mut w, 10, 0).unwrap();
    assert_eq!(kinds(&mut w, 10), [EventKind::RestoreReady]);
    // the VMM: chunk 1 of the snapshot does not match its hash
    w.report(10, VmmReport::RestoreReady { ok: false }).unwrap();
    let s = w.vm_stats(10);
    assert_eq!((s.state, s.stop_reason, s.last_op_status), (VmState::Stopped, StopReason::RestoreFailed, OP_FAILED));
    assert_eq!(window_in_cell(&w, slot), 0);
    assert_eq!(kinds(&mut w, 10), [EventKind::VmCrashed]);
    // a stopped VM's VMM gets nothing more
    assert_eq!(populate(&mut w, 10, 1), Err(VmmDeny::BadState));
    assert_eq!(w.report(10, VmmReport::RestoreComplete), Err(VmmDeny::BadState));
    w.check();
    w.ok(10, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&mut w), free0);
}

#[test]
fn a_backend_failure_while_populating_stops_the_vm_and_loses_nothing() {
    let mut w = lazy_world(false, true);
    let free0 = pool_free(&mut w);
    snapshot_in_memory(&mut w, 1, 0x51);
    let slot = restore_into(&mut w, 10, 0x51, true);
    w.report(10, VmmReport::RestoreReady { ok: true }).unwrap();
    populate(&mut w, 10, 0).unwrap();
    w.m.backend_mut().fail_at.insert(Op::RamPopulate, 1);
    assert_eq!(populate(&mut w, 10, 1), Err(VmmDeny::Backend));
    let s = w.vm_stats(10);
    assert_eq!((s.state, s.stop_reason), (VmState::Stopped, StopReason::Backend));
    assert_eq!(window_in_cell(&w, slot), 0);
    w.check();
    w.ok(10, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&mut w), free0);
    assert_eq!(w.m.snap_windows(), (0, 0));
}

/// A random walk over the calls of a hostile VMM and the controller around lazy restores: the
/// invariants hold after every step, the backend never sees a chunk mapped for the guest twice, and
/// at the end everything is back in the pool.
#[test]
fn random_walk_keeps_the_invariants() {
    let (mut populated, mut completed, mut late_failures) = (0u32, 0u32, 0u32);
    for seed in 0..40u64 {
        let mut rng = Rng::new(0x51_0000 + seed);
        let svm = seed % 2 == 1;
        let mut w = lazy_world(svm, true);
        let free0 = pool_free(&mut w);
        let mut handle = 0x50;
        for round in 0..6u64 {
            // a new snapshot every round: one in memory goes with the VM restored from it
            handle += 1;
            snapshot_in_memory(&mut w, 100 + round, handle);
            let id = 10 + round;
            let lazy = rng.chance(4, 5);
            let mut c = create_spec(id as u32, RAM, 1);
            c.boot_mode = BootMode::Snapshot;
            c.boot_arg = 0;
            w.ok(id, Command::Create(c));
            w.ok(id, Command::Restore(Restore::plain(lazy, handle)));
            if rng.chance(1, 2) {
                w.ok(id, Command::Resume);
            }
            if svm {
                let (slot_w, gen) = w.m.backend().snap_boards.iter().map(|(s, b)| (*s, b.gen)).next().expect("a header");
                w.m.snap_file_done(slot_w, gen, true).unwrap();
            }
            let slot = w.slot(id);
            for _step in 0..80 {
                w.now += 1;
                let now = w.now;
                let g = rng.below(u64::from(RAM) + 2) as u32;
                match rng.below(10) {
                    0..=2 => {
                        let _ = w.m.vmm_mem_request(slot, now, g);
                    }
                    3..=5 => {
                        let before = w.m.ram_deferred(slot);
                        let r = w.m.vmm_mem_populate(slot, now, g);
                        let after = w.m.ram_deferred(slot);
                        assert_eq!(after, if r.is_ok() { before - 1 } else { before }, "seed {seed}");
                        populated += u32::from(r.is_ok());
                    }
                    6 => {
                        // not too early: RAM asked for after RESTORED is ordinary RAM, not deferred
                        if rng.chance(1, 3) {
                            let _ = w.m.vmm_report(slot, now, VmmReport::RestoreReady { ok: true });
                        }
                    }
                    7 => {
                        let was = w.m.ram_deferred(slot);
                        if w.m.vmm_report(slot, now, VmmReport::RestoreComplete).is_ok() {
                            assert_eq!(was, 0, "seed {seed}: complete with deferred chunks");
                            completed += 1;
                        }
                    }
                    8 => {
                        let cmd = if rng.chance(1, 2) { Command::Pause } else { Command::Resume };
                        let _ = w.call(id, cmd);
                    }
                    _ => {
                        if rng.chance(1, 8) {
                            let running = matches!(w.state(id), Some(VmState::Running | VmState::Paused));
                            let r = w.m.vmm_report(slot, now, VmmReport::RestoreReady { ok: false });
                            late_failures += u32::from(running && r.is_ok());
                        }
                    }
                }
                let (model, mock) = deferred(&w, slot);
                assert_eq!(model as usize, mock, "seed {seed}: the manager's count and the backend's set");
                w.check();
            }
            w.ok(id, Command::Destroy);
            w.drain();
            w.check();
            assert_eq!(window_in_cell(&w, slot), 0, "seed {seed}");
        }
        w.drain();
        w.check();
        assert_eq!(w.m.snap_windows(), (0, 0), "seed {seed}");
        assert_eq!(pool_free(&mut w), free0, "seed {seed}");
    }
    // the walk does reach what it is about
    assert!(populated > 250 && completed > 20 && late_failures > 10, "{populated} {completed} {late_failures}");
}

/// Step 2 (docs/SNAP_CELL_51.md §6): 100 cycles of sleep and wake from the service VM's file, every
/// wake lazy. Each cycle the VM restored before is asked for a SNAPSHOT while half of its RAM is
/// still deferred: `E_BUSY`, and nothing changes (pool, windows, events, state, `last_op_status`);
/// on odd cycles it is paused in the middle and the rest comes while it is paused (cell_vmm.c
/// `lazy_finish`); once `RESTORE_COMPLETE` is in, the SNAPSHOT goes to the file, the VM goes, and a
/// new one wakes from the file. At the end the pool is what it was.
#[test]
fn a_hundred_lazy_sleep_and_wake_cycles_from_the_file() {
    const CYCLES: u64 = 100;
    let mut w = lazy_world(true, true);
    let free0 = pool_free(&mut w);
    let mut id = 1;
    w.ok(id, Command::Create(create_spec(id as u32, RAM, 1)));
    w.ok(id, Command::Resume);
    w.touch(id, 0, RAM);
    let with_one = pool_free(&mut w);
    let mut busy = 0;
    for k in 0..CYCLES {
        let handle = 0x5100 + k;
        if k > 0 {
            // the VM woke lazily last cycle; half of its RAM is still in the snapshot
            let slot = w.slot(id);
            assert_eq!(w.m.ram_deferred(slot), RAM - RAM / 2, "cycle {k}");
            let (free, windows) = (pool_free(&mut w), w.m.snap_windows());
            let st = w.vm_stats(id);
            assert_eq!((st.state, st.last_op_status), (VmState::Running, OP_IN_PROGRESS), "cycle {k}");
            w.err(
                id,
                Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: handle, parent_handle: 0 }),
                Status::Busy,
            );
            busy += 1;
            let st2 = w.vm_stats(id);
            assert_eq!((st2.state, st2.last_op_status, st2.last_op), (st.state, st.last_op_status, st.last_op), "cycle {k}");
            assert_eq!((pool_free(&mut w), w.m.snap_windows()), (free, windows), "cycle {k}: a refused SNAPSHOT takes nothing");
            assert!(kinds(&mut w, id).is_empty(), "cycle {k}: and says nothing");
            assert_eq!(window_in_cell(&w, slot), WIN as usize, "cycle {k}");
            let paused = k % 2 == 1;
            if paused {
                w.ok(id, Command::Pause);
            }
            for g in RAM / 2..RAM {
                populate(&mut w, id, g).unwrap();
            }
            w.report(id, VmmReport::RestoreComplete).unwrap();
            assert_eq!(kinds(&mut w, id), [EventKind::RestoreComplete], "cycle {k}");
            let st = w.vm_stats(id);
            let want = if paused { VmState::Paused } else { VmState::Running };
            assert_eq!((st.state, st.last_op_status), (want, OP_DONE), "cycle {k}");
            w.drain();
            assert_eq!(w.m.snap_windows(), (0, 0), "cycle {k}: the window from the file is back in the pool");
            w.check();
        }
        // sleep: SNAPSHOT to the file, DESTROY
        w.ok(
            id,
            Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: handle, parent_handle: 0 }),
        );
        w.report(id, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
        let (slot_w, gen) = w.m.backend().snap_boards.iter().map(|(s, b)| (*s, b.gen)).next().expect("a header");
        w.m.snap_file_done(slot_w, gen, true).unwrap();
        w.ok(id, Command::Destroy);
        w.drain();
        w.check();
        assert_eq!(pool_free(&mut w), free0, "cycle {k}");
        assert_eq!(w.m.snap_windows(), (0, 0), "cycle {k}");
        // wake, lazily: the state first, half of the RAM by the guest's faults
        id += 1;
        let slot = restore_into(&mut w, id, handle, true);
        assert_eq!(deferred(&w, slot), (RAM, RAM as usize), "cycle {k}");
        w.report(id, VmmReport::RestoreReady { ok: true }).unwrap();
        assert_eq!(kinds(&mut w, id), [EventKind::RestoreReady], "cycle {k}");
        for g in 0..RAM / 2 {
            populate(&mut w, id, g).unwrap();
        }
        w.check();
    }
    assert_eq!(busy, CYCLES - 1);
    for g in RAM / 2..RAM {
        populate(&mut w, id, g).unwrap();
    }
    w.report(id, VmmReport::RestoreComplete).unwrap();
    w.drain();
    assert_eq!(pool_free(&mut w), with_one, "one VM again, as before the first cycle");
    w.ok(id, Command::Destroy);
    w.drain();
    w.check();
    assert_eq!(pool_free(&mut w), free0);
    assert_eq!(w.m.snap_windows(), (0, 0));
}
