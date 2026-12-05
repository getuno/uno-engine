// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A snapshot of a VM whose RAM was grown by plugging (virtio-mem: SET_MEM_MAX up, blocks
//! plugged) restored into a new VM (docs/MEM_SNAPSHOT_RESTORE.md).
//!
//! The restored VM is created as the snapshot's VM was: `CREATE{SNAPSHOT}` with the same boot RAM
//! (`mem_max`, the VMM's layout and SET_MEM_MAX's floor) and the same `mem_possible` (the plug
//! region). The plugged blocks are above the boot RAM: the VMM asks for them while it loads the
//! snapshot, within the ceiling, like any plug. So the control plane raises the ceiling with an
//! ordinary `SET_MEM_MAX` on the `Created` VM, before `RESTORE`: committed, checked against the
//! commit limit, the pool and `mem_possible` like any other. The manager never raises a ceiling on
//! its own, and `RESTORE` does not change it.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

const WIN: u32 = 9;
const BOOT: u32 = 8;
const POSSIBLE: u32 = 24;
const STALL: u64 = 1_000_000;

fn node(cfg: Config) -> World<'static> {
    let mut w = world(Config { mem_stall_us: STALL, ..cfg });
    w.m.backend_mut().plug = true;
    w.m.backend_mut().snap_need = Some(Some(WIN));
    w
}

fn spec(id: u64, snapshot: bool) -> Create {
    let mut c = create_spec(id as u32, BOOT, 1);
    c.mem_possible_bytes = u64::from(POSSIBLE) * CHUNK_BYTES;
    if snapshot {
        c.boot_mode = BootMode::Snapshot;
        c.boot_arg = 0;
    }
    c
}

fn set_mem(chunks: u32) -> Command {
    Command::SetMemMax { mem_max_bytes: u64::from(chunks) * CHUNK_BYTES }
}

fn snap(handle: u64) -> Command {
    Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: handle, parent_handle: 0 })
}

fn restore(handle: u64) -> Command {
    Command::Restore(Restore::plain(false, handle))
}

/// (mem_max, mem_target, ram) in chunks.
fn mem3(w: &mut World, vm_id: u64) -> (u64, u64, u64) {
    let s = w.vm_stats(vm_id);
    (s.mem_max_bytes / CHUNK_BYTES, s.mem_target_bytes / CHUNK_BYTES, s.mem_ram_bytes / CHUNK_BYTES)
}

/// (committed, pool free) in chunks.
fn node2(w: &mut World) -> (u64, u64) {
    let s = w.node_stats();
    (s.committed_bytes / CHUNK_BYTES, s.pool_free_bytes / CHUNK_BYTES)
}

/// `MEM_DONE` records of `vm_id`: (code, arg in chunks).
fn mem_done(w: &mut World, vm_id: u64) -> Vec<(u16, u64)> {
    w.events()
        .into_iter()
        .filter(|e| e.vm_id == vm_id && e.kind == EventKind::MemDone)
        .map(|e| (e.code, e.arg / CHUNK_BYTES))
        .collect()
}

/// VM 1 boots with BOOT chunks, grows to `BOOT + plugged` by plugging, is snapshotted under
/// `handle` and destroyed: what is left is the snapshot window.
fn grown_snapshot(w: &mut World, handle: u64, plugged: u32) {
    w.ok(1, Command::Create(spec(1, false)));
    w.ok(1, Command::Resume);
    w.touch(1, 0, BOOT);
    w.ok(1, set_mem(BOOT + plugged));
    w.touch(1, BOOT, plugged);
    assert_eq!(mem3(w, 1), (u64::from(BOOT + plugged), u64::from(BOOT + plugged), u64::from(BOOT + plugged)));
    assert_eq!(mem_done(w, 1), vec![(MEM_DONE_OK, u64::from(BOOT + plugged))]);
    w.ok(1, snap(handle));
    w.report(1, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
    w.ok(1, Command::Destroy);
    w.drain();
    w.check();
}

/// The VMM of a restored VM: the boot RAM first (cell_vmm.c `start()`), then the snapshot's
/// plugged blocks (`vmem_rec_restore` → `vmem_plug`), as long as the manager gives them.
fn vmm_loads(w: &mut World, vm_id: u64, plugged: u32) -> Result<(), (u32, VmmDeny)> {
    w.touch(vm_id, 0, BOOT);
    let slot = w.slot(vm_id);
    for b in 0..plugged {
        w.now += 1;
        w.m.vmm_mem_request(slot, w.now, BOOT + b).map_err(|e| (b, e))?;
    }
    Ok(())
}

#[test]
fn restore_at_the_boot_ceiling_refuses_the_plugged_blocks_and_changes_nothing() {
    let mut w = node(Config::new(256, 4));
    grown_snapshot(&mut w, 0x41, 16);
    let (committed0, free0) = node2(&mut w);

    w.ok(2, Command::Create(spec(2, true)));
    w.ok(2, restore(0x41));
    assert_eq!(w.state(2), Some(VmState::Restoring));
    // RESTORE itself does not move the ceiling: the Ceiling invariant, not a special case
    assert_eq!(mem3(&mut w, 2), (u64::from(BOOT), u64::from(BOOT), 0));
    assert_eq!(vmm_loads(&mut w, 2, 16), Err((0, VmmDeny::Ceiling)));
    assert_eq!(mem3(&mut w, 2), (u64::from(BOOT), u64::from(BOOT), u64::from(BOOT)));
    w.check();
    // the VMM refuses the snapshot (vmem_rec_restore): the VM stops, everything comes back
    w.report(2, VmmReport::RestoreReady { ok: false }).unwrap();
    assert_eq!(w.state(2), Some(VmState::Stopped));
    assert_eq!(w.vm_stats(2).stop_reason, StopReason::RestoreFailed);
    w.ok(2, Command::Destroy);
    w.drain();
    w.check();
    let (committed1, free1) = node2(&mut w);
    assert!(committed1 <= committed0 && free1 >= free0, "nothing leaked: {committed1} {free1} vs {committed0} {free0}");
}

#[test]
fn set_mem_max_before_restore_lets_the_plugged_blocks_in() {
    let mut w = node(Config::new(256, 4));
    grown_snapshot(&mut w, 0x42, 16);

    w.ok(2, Command::Create(spec(2, true)));
    let (c_created, free_created) = node2(&mut w);
    // the raise on the Created VM: committed at once, nothing allocated, no MEM_DONE yet
    w.ok(2, set_mem(POSSIBLE));
    let (c_raised, free_raised) = node2(&mut w);
    assert_eq!(c_raised, c_created + u64::from(POSSIBLE - BOOT), "the raise is committed like any SET_MEM_MAX");
    assert_eq!(free_raised, free_created, "a check, not an allocation");
    assert_eq!(mem3(&mut w, 2), (u64::from(POSSIBLE), u64::from(POSSIBLE), 0));
    assert!(mem_done(&mut w, 2).is_empty());
    w.check();

    w.ok(2, restore(0x42));
    assert_eq!(mem3(&mut w, 2), (u64::from(POSSIBLE), u64::from(POSSIBLE), 0), "RESTORE keeps the ceiling");
    assert_eq!(vmm_loads(&mut w, 2, 16), Ok(()));
    w.check();
    // the RAM held is the target: the SET_MEM_MAX is over while the VM is still restoring
    assert_eq!(mem_done(&mut w, 2), vec![(MEM_DONE_OK, u64::from(POSSIBLE))]);
    // nothing above the ceiling, nothing above mem_possible
    let slot = w.slot(2);
    w.now += 1;
    assert_eq!(w.m.vmm_mem_request(slot, w.now, POSSIBLE), Err(VmmDeny::Range));
    w.ok(2, Command::Resume);
    w.report(2, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(2), Some(VmState::Running));
    // no deadline is left to give the change up later
    w.now += 10 * STALL;
    w.drain();
    assert!(mem_done(&mut w, 2).is_empty());
    assert_eq!(mem3(&mut w, 2), (u64::from(POSSIBLE), u64::from(POSSIBLE), u64::from(POSSIBLE)));
    w.check();

    // the restored VM resizes as any: down to the boot RAM (its floor), not below
    w.err(2, set_mem(BOOT - 1), Status::InvalidArg);
    w.ok(2, set_mem(BOOT));
    w.check();
    w.ok(2, Command::Destroy);
    w.drain();
    w.check();
    assert!(w.m.backend().snap_frames.is_empty(), "every window revoked");
}

#[test]
fn the_raise_before_restore_is_bounded_like_any_set_mem_max() {
    // mem_possible and the floor
    let mut w = node(Config::new(256, 4));
    grown_snapshot(&mut w, 0x43, 16);
    w.ok(2, Command::Create(spec(2, true)));
    let before = node2(&mut w);
    let r = w.err(2, set_mem(POSSIBLE + 1), Status::InvalidArg);
    assert_eq!(r.detail, Field::MemMax.wire());
    w.err(2, set_mem(BOOT - 1), Status::InvalidArg);
    assert_eq!(node2(&mut w), before);
    assert_eq!(mem3(&mut w, 2), (u64::from(BOOT), u64::from(BOOT), 0));
    w.check();

    // the commit limit: the node cannot promise the snapshot's RAM — refused, nothing changed, and
    // the RESTORE that follows anyway gets no block above the boot RAM
    let cfg = Config::new(256, 4);
    let limit = cfg.commit_limit_chunks;
    let mut w = node(cfg);
    grown_snapshot(&mut w, 0x44, 16);
    w.ok(2, Command::Create(spec(2, true)));
    // another VM's promise takes all but 15 chunks of the limit (its metadata: 4 + 1 per GiB)
    let (committed, _) = node2(&mut w);
    let filler = (limit - committed - 5 - 15) as u32;
    let mut c = create_spec(3, filler, 1);
    c.disk_ring = 200;
    c.net_ring = 201;
    w.ok(3, Command::Create(c));
    let before = node2(&mut w);
    assert!(limit - before.0 < u64::from(POSSIBLE - BOOT), "room {} of the commit limit", limit - before.0);
    w.err(2, set_mem(POSSIBLE), Status::Overcommit);
    assert_eq!(node2(&mut w), before);
    w.ok(2, restore(0x44));
    assert_eq!(vmm_loads(&mut w, 2, 16), Err((0, VmmDeny::Ceiling)));
    w.check();

    // the pool: fewer free chunks than the raise
    let mut small = node(Config { commit_limit_chunks: 10_000, ..Config::new(64, 2) });
    grown_snapshot(&mut small, 0x45, 16);
    small.ok(2, Command::Create(spec(2, true)));
    for id in 3..20 {
        if node2(&mut small).1 < u64::from(POSSIBLE - BOOT) {
            break;
        }
        small.ok(id, Command::Create(create_spec(id as u32, 4, 1)));
        small.ok(id, Command::Resume);
        small.touch(id, 0, 4);
    }
    let (_, free) = node2(&mut small);
    assert!(free < u64::from(POSSIBLE - BOOT), "the pool is short: {free}");
    small.err(2, set_mem(POSSIBLE), Status::NoMemory);
    assert_eq!(mem3(&mut small, 2), (u64::from(BOOT), u64::from(BOOT), 0));
    small.check();
}

#[test]
fn a_raise_above_what_the_snapshot_plugged_is_given_up_once_the_vm_runs() {
    let mut w = node(Config::new(256, 4));
    // the snapshot has 8 blocks plugged; the client raises to mem_possible anyway (always enough)
    grown_snapshot(&mut w, 0x46, 8);
    w.ok(2, Command::Create(spec(2, true)));
    w.ok(2, set_mem(POSSIBLE));
    let (c_raised, _) = node2(&mut w);
    w.ok(2, restore(0x46));
    assert_eq!(vmm_loads(&mut w, 2, 8), Ok(()));
    assert!(mem_done(&mut w, 2).is_empty(), "16 chunks held of 24: not over");
    // restoring and paused: the deadline does not run
    w.now += 10 * STALL;
    w.drain();
    assert!(mem_done(&mut w, 2).is_empty());
    w.report(2, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(2), Some(VmState::Paused));
    w.ok(2, Command::Resume);
    // running, the guest plugs nothing more (its device asks for what the snapshot asked): given up
    // where it stands, the extra commitment goes
    w.now += 2 * STALL;
    w.drain();
    assert_eq!(mem_done(&mut w, 2), vec![(MEM_DONE_STALLED, u64::from(BOOT + 8))]);
    assert_eq!(mem3(&mut w, 2), (u64::from(BOOT + 8), u64::from(BOOT + 8), u64::from(BOOT + 8)));
    let (c_after, _) = node2(&mut w);
    assert_eq!(c_after, c_raised - u64::from(POSSIBLE - BOOT - 8));
    w.check();
}
