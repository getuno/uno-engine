// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm C5.1: the controller's snapshot script (docs/C5_CELL_SNAPSHOT_DESIGN.md §5, suite bit 4).
//! A Linux guest boots; then, `c5_cycles` times: `SNAPSHOT` (eager, into the manager's window),
//! `DESTROY` of the VM, `CREATE{SNAPSHOT}` of a new one, `RESTORE` + `RESUME`: the guest goes on in
//! the new cell. That the guest *continued* (its beat counter on port 0x5e1 goes on from the
//! snapshot's, its userland did not start again) is the VMM's to see: it prints `UNO_C5 RESUMED ...
//! continued` (scripts/m1/steps/snap.json counts them) or `UNO_C5 FAIL`. Then the negative test: a
//! snapshot whose window the manager damages (a tagged handle, a stand hook of the seL4 backend) is
//! refused by the VMM, the VM is stopped with `RESTORE_FAILED` and never runs.
//!
//! Gap 5.1, step 1 (docs/SNAP_CELL_51.md; since step 3 every `RESTORE{lazy}` is lazy, no node switch):
//! then `RESTORE{lazy}`. `RESTORE_READY` comes when the state is loaded, the guest runs while most
//! of its RAM is still in the snapshot (the VMM prints how much: `UNO_C5 LAZY ... still in the
//! snapshot`), `RESTORE_COMPLETE` when the last chunk is the guest's. `DESTROY` of a VM whose RAM is
//! still deferred (never run, and just started) gives everything back; a damaged snapshot is found
//! when its damaged chunk is loaded — after `RESTORE_READY` — and stops the VM with `RESTORE_FAILED`.
//!
//! Step 2: `RESTORE_COMPLETE` comes within `LAZY_MS` of `RESUME` (the VMM's background runs on a timer
//! of its own; `snap.json` sees the timer's chunks). `SNAPSHOT` in the middle of the loading: `E_BUSY`
//! (UNO_CTL.md §6), nothing changes; a `PAUSE` there makes the VMM load the rest at once, so
//! `RESTORE_COMPLETE` comes while the VM is paused, and then the `SNAPSHOT` is taken and restores.
//! Step 3: `STATS.last_op_arg` of the `RESTORE` counts the RAM chunks still in the snapshot — all of
//! the RAM of the VM that never ran (nothing loads until it runs), 0 after `RESTORE_COMPLETE`.
use uno_ctl::{EventRecord, Fork, Opcode, Snapshot, OP_DONE, OP_IN_PROGRESS};

use super::*;

/// RAM of the test guest (one window: RAM + 1 chunk; the pool holds the source, its window and the
/// new VM at once).
const C5_RAM_BYTES: u64 = 192 << 20;
const C5_FIRST_ID: u64 = 500;
/// A Linux boot on the emulator to its shell is ~7 s; the beat starts there. On the Intel reference machine's
/// TCG (12.11) the first beat came ~30 s after CREATE, and later than 40 s with the server loaded;
/// snap.json wants it in the first snapshot.
const BOOT_MS: u64 = 90_000;
/// After RUN: the guest beats once a second, the VMM checks the first beat. 3 s missed a beat on the
/// loaded Intel reference machine's TCG (12.11, cycle 2: no beat, snap.json's `guest continued 3` timed out).
const RUN_MS: u64 = 8_000;
const OP_MS: u64 = 120_000;
/// manager/sel4/mgr/src/backend.rs SNAP_DAMAGE_TAG.
const DAMAGE_TAG: u64 = 0xBAD5 << 48;
/// Gap 5.1: lazy snapshot/destroy/restore cycles after the eager ones.
const LAZY_CYCLES: u64 = 3;
/// RESTORE_COMPLETE of a lazy restore, from RESUME: the bound (step 2: the VMM's background runs on
/// its own timer, 2 ms a tick, so an idle guest is loaded too; ~1 s on the emulator for 96 chunks).
const LAZY_MS: u64 = 30_000;

/// Gap 5.1 step 5: how long both of a fork's guests run before one of them goes, and the other after
/// it (the VMM prints `UNO_F5 BEATS` every 4 beats in order since the fork; snap.json wants one after
/// each DESTROY).
const FORK_RUN_MS: u64 = 15_000;

/// What a VM reported after a lazy RESTORE: when (controller clock, ns), and its crash record.
#[derive(Clone, Copy, Debug, Default)]
struct LazySeen {
    ready: Option<u64>,
    complete: Option<u64>,
    crashed: Option<EventRecord>,
}

impl Ctl {
    fn create_c5(&mut self, vm_id: u64, mode: BootMode) -> Option<(Status, u32)> {
        self.cmd(
            vm_id,
            Command::Create(Create {
                tenant: 5,
                mem_max_bytes: C5_RAM_BYTES,
                mem_possible_bytes: C5_RAM_BYTES,
                budget: Budget { quota_us: 10_000, period_us: 10_000 },
                vcpu_online: 1,
                vcpu_possible: 1,
                boot_mode: mode,
                disk_ring: (vm_id % 1000) as u32,
                net_ring: RING_NONE,
                disk2_ring: RING_NONE,
                boot_arg: 0,
                guest_mac: [2, 0, 0, 0, 5, vm_id as u8],
                guest_ip4: [10, 0, 5, vm_id as u8],
                pci_dev: 0,
                console_ring: 0,
                cpu_profile: 0,
                wall_clock_ns: 0,
            }),
        )
        .map(|r| (r.status, r.detail))
    }

    /// The first record of `kind` (or of the VM's crash) for `vm_id` (other records are dropped),
    /// bounded.
    fn c5_event(&mut self, vm_id: u64, kind: EventKind, timeout_ms: u64) -> Option<EventRecord> {
        let mut waited = 0;
        while waited <= timeout_ms {
            if let Some(Response { body: Body::Events(page), .. }) = self.cmd(0, Command::Event) {
                if let Some(e) = page.as_slice().iter().find(|e| e.vm_id == vm_id && (e.kind == kind || e.kind == EventKind::VmCrashed)) {
                    return Some(*e);
                }
            }
            self.sleep_ns(20 * MS);
            waited += 20;
        }
        None
    }

    /// The records of `vm_id` after a lazy RESTORE (others are dropped), until `until` or its
    /// crash is seen; bounded. (RESTORE_READY and RESTORE_COMPLETE may come in one page.)
    fn c5_lazy_events(&mut self, vm_id: u64, until: EventKind, timeout_ms: u64) -> LazySeen {
        let mut seen = LazySeen::default();
        let mut waited = 0;
        while waited <= timeout_ms {
            if let Some(Response { body: Body::Events(page), .. }) = self.cmd(0, Command::Event) {
                let now = self.now_ns();
                for e in page.as_slice().iter().filter(|e| e.vm_id == vm_id) {
                    match e.kind {
                        EventKind::RestoreReady => seen.ready = seen.ready.or(Some(now)),
                        EventKind::RestoreComplete => seen.complete = seen.complete.or(Some(now)),
                        EventKind::VmCrashed => seen.crashed = seen.crashed.or(Some(*e)),
                        _ => {}
                    }
                }
                let done = match until {
                    EventKind::RestoreReady => seen.ready.is_some(),
                    EventKind::RestoreComplete => seen.complete.is_some(),
                    _ => false,
                };
                if done || seen.crashed.is_some() {
                    break;
                }
            }
            self.sleep_ns(20 * MS);
            waited += 20;
        }
        seen
    }

    /// Until no VM is being destroyed (its memory and windows are back in the pool).
    fn c5_quiet(&mut self, timeout_ms: u64) -> bool {
        for _ in 0..timeout_ms / 10 {
            if self.node().is_some_and(|n| n.vms_destroying == 0) {
                return true;
            }
            self.sleep_ns(10 * MS);
        }
        false
    }

    /// SNAPSHOT of `vm_id` into `handle`, until SNAPSHOT_DONE: the pages written (`None`: why not
    /// is printed).
    fn c5_snapshot(&mut self, vm_id: u64, handle: u64, resume_after: bool) -> Option<u64> {
        let s = Snapshot { resume_after, incremental: false, snapshot_handle: handle, parent_handle: 0 };
        let r = self.cmd(vm_id, Command::Snapshot(s)).map(|r| (r.status, r.detail));
        if r.map(|r| r.0) != Some(Status::Ok) {
            println!("CTL|INFO: c5: SNAPSHOT of vm {} {:#x}: {:?}", vm_id, handle, r);
            return None;
        }
        match self.c5_event(vm_id, EventKind::SnapshotDone, OP_MS) {
            Some(e) if e.kind == EventKind::SnapshotDone && e.code == 0 => Some(e.arg),
            e => {
                println!("CTL|INFO: c5: SNAPSHOT of vm {} {:#x}: SNAPSHOT_DONE {:?}", vm_id, handle, e);
                None
            }
        }
    }
}

pub(super) fn run(c: &mut Ctl) {
    let cycles = c.cfg.c5_cycles.max(1);
    let Some(node0) = c.node() else {
        println!("CTL|FAIL: c5: the manager does not answer STATS");
        c.failed += 1;
        return;
    };
    let free0 = node0.pool_free_bytes;
    if c.cfg.vm == 0 {
        println!("CTL|INFO: c5: this stand boots no VMs (ctl vm=0): nothing to test");
        return;
    }

    // ---- the guest boots
    let mut src = C5_FIRST_ID;
    let created = c.create_c5(src, BootMode::Boot);
    let resumed = c.status(src, Command::Resume);
    c.sleep_ns(BOOT_MS * MS);
    let v = c.vm(src);
    println!("CTL|INFO: c5: vm {} created {:?}, resumed {:?}, STATS {:?}", src, created, resumed, v.map(|v| v.state));
    c.check(
        "c5: a Linux guest boots for the snapshots",
        created.map(|r| r.0) == Some(Status::Ok) && resumed == Some(Status::Ok) && v.is_some_and(|v| v.state == VmState::Running),
    );

    // ---- snapshot, destroy, restore into a new cell, run: `cycles` times
    let (mut done, mut save_ms, mut restore_ms, mut pages) = (0u64, 0u64, 0u64, 0u64);
    for i in 0..cycles {
        let handle = 0x100 + i;
        let t0 = c.now_ns();
        let saved = c.c5_snapshot(src, handle, false);
        let t1 = c.now_ns();
        let Some(p) = saved else {
            println!("CTL|INFO: c5: cycle {}: no snapshot", i);
            break;
        };
        let destroyed = c.status(src, Command::Destroy);
        let quiet = c.c5_quiet(OP_MS);
        let dst = C5_FIRST_ID + 1 + i;
        let t2 = c.now_ns();
        let created = c.create_c5(dst, BootMode::Snapshot);
        let restore = c.cmd(dst, Command::Restore(Restore::plain(false, handle))).map(|r| (r.status, r.detail));
        let resumed = c.status(dst, Command::Resume);
        let ready = c.c5_event(dst, EventKind::RestoreReady, OP_MS);
        let t3 = c.now_ns();
        c.sleep_ns(RUN_MS * MS);
        let v = c.vm(dst);
        let running = v.is_some_and(|v| v.state == VmState::Running);
        if destroyed != Some(Status::Ok)
            || !quiet
            || created.map(|r| r.0) != Some(Status::Ok)
            || restore.map(|r| r.0) != Some(Status::Ok)
            || resumed != Some(Status::Ok)
            || ready.map(|e| e.kind) != Some(EventKind::RestoreReady)
            || !running
        {
            println!(
                "CTL|INFO: c5: cycle {}: destroy {:?} quiet {} create {:?} restore {:?} resume {:?} ready {:?} STATS {:?}",
                i,
                destroyed,
                quiet,
                created,
                restore,
                resumed,
                ready,
                v.map(|v| (v.state, v.stop_reason))
            );
            src = dst;
            break;
        }
        let (s_ms, r_ms) = ((t1 - t0) / MS, (t3 - t2) / MS);
        println!("CTL|INFO: c5: cycle {}: {} pages saved in {} ms, restored and running in {} ms (vm {} -> {})", i, p, s_ms, r_ms, src, dst);
        save_ms += s_ms;
        restore_ms += r_ms;
        pages = p;
        done += 1;
        src = dst;
    }
    println!(
        "CTL|TIME c5: {} of {} cycles; per cycle: SNAPSHOT to SNAPSHOT_DONE {} ms, CREATE+RESTORE+RESUME to RESTORE_READY {} ms; {} RAM pages in the last snapshot (eager, emulator)",
        done,
        cycles,
        save_ms / done.max(1),
        restore_ms / done.max(1),
        pages
    );
    c.check("c5: snapshot, destroy, restore into a new cell, run: every cycle", done == cycles);

    // ---- a damaged snapshot: RESTORE fails cleanly, the VM never runs; the source runs on
    let bad = DAMAGE_TAG | 1;
    let saved = c.c5_snapshot(src, bad, true);
    let neg = C5_FIRST_ID + 1 + cycles;
    let created = c.create_c5(neg, BootMode::Snapshot);
    let restore = c.cmd(neg, Command::Restore(Restore::plain(false, bad))).map(|r| r.status);
    let resumed = c.status(neg, Command::Resume);
    let crashed = c.c5_event(neg, EventKind::VmCrashed, OP_MS);
    let v = c.vm(neg);
    let s = c.vm(src);
    println!(
        "CTL|INFO: c5: damaged snapshot: saved {:?}; create {:?} restore {:?} resume {:?}; event {:?}; STATS {:?}; source {:?}",
        saved,
        created,
        restore,
        resumed,
        crashed,
        v.map(|v| (v.state, v.stop_reason, v.cpu_consumed_us)),
        s.map(|v| v.state)
    );
    c.check(
        "c5: a damaged snapshot is refused by the VMM: RESTORE_FAILED, the VM does not run, the source runs on",
        saved.is_some()
            && created.map(|r| r.0) == Some(Status::Ok)
            && restore == Some(Status::Ok)
            && crashed.is_some_and(|e| e.code == u16::from(StopReason::RestoreFailed.wire()))
            && v.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::RestoreFailed)
            && s.is_some_and(|v| v.state == VmState::Running),
    );

    // ---- gap 5.1: lazy restores. The stopped VM of the damaged snapshot goes first: room in the pool.
    let neg_gone = c.status(neg, Command::Destroy) == Some(Status::Ok) && c.c5_quiet(OP_MS);
    let mut id = neg;
    let (mut lazy_done, mut ready_ms, mut complete_ms) = (0u64, 0u64, 0u64);
    for i in 0..LAZY_CYCLES {
        let handle = 0x200 + i;
        let saved = c.c5_snapshot(src, handle, false);
        let destroyed = c.status(src, Command::Destroy);
        let quiet = c.c5_quiet(OP_MS);
        id += 1;
        let dst = id;
        let t0 = c.now_ns();
        let created = c.create_c5(dst, BootMode::Snapshot);
        let restore = c.cmd(dst, Command::Restore(Restore::plain(true, handle))).map(|r| (r.status, r.detail));
        let resumed = c.status(dst, Command::Resume);
        let seen = c.c5_lazy_events(dst, EventKind::RestoreComplete, LAZY_MS);
        c.sleep_ns(RUN_MS * MS);
        let v = c.vm(dst);
        let ok = neg_gone
            && saved.is_some()
            && destroyed == Some(Status::Ok)
            && quiet
            && created.map(|r| r.0) == Some(Status::Ok)
            && restore.map(|r| r.0) == Some(Status::Ok)
            && resumed == Some(Status::Ok)
            && seen.ready.is_some()
            && seen.complete.is_some()
            && seen.crashed.is_none()
            && v.is_some_and(|v| v.state == VmState::Running);
        src = dst;
        if !ok {
            println!(
                "CTL|INFO: c5: lazy cycle {}: first destroy {} saved {:?} destroy {:?} quiet {} create {:?} restore {:?} resume {:?} events {:?} STATS {:?}",
                i,
                neg_gone,
                saved,
                destroyed,
                quiet,
                created,
                restore,
                resumed,
                seen,
                v.map(|v| (v.state, v.stop_reason))
            );
            break;
        }
        let (r_ms, c_ms) = ((seen.ready.unwrap_or(t0) - t0) / MS, (seen.complete.unwrap_or(t0) - t0) / MS);
        println!("CTL|INFO: c5: lazy cycle {}: RESTORE_READY after {} ms, RESTORE_COMPLETE after {} ms (vm {})", i, r_ms, c_ms, dst);
        ready_ms += r_ms;
        complete_ms += c_ms;
        lazy_done += 1;
    }
    println!(
        "CTL|TIME c5 lazy: {} of {} cycles; per cycle: CREATE+RESTORE{{lazy}}+RESUME to RESTORE_READY {} ms (eager: {} ms), to RESTORE_COMPLETE {} ms (emulator)",
        lazy_done,
        LAZY_CYCLES,
        ready_ms / lazy_done.max(1),
        restore_ms / done.max(1),
        complete_ms / lazy_done.max(1)
    );
    c.check("c5: lazy restore: the guest runs before its RAM is loaded, RESTORE_COMPLETE when it all is: every cycle", lazy_done == LAZY_CYCLES);

    // ---- DESTROY of a lazily restored VM whose RAM is still deferred: first one that never ran (all of
    // its RAM; a SNAPSHOT of it is refused: part of it is in the other snapshot), then one that just started
    let free1 = c.node().map(|n| n.pool_free_bytes);
    let mut torn = 0;
    for (k, run) in [false, true].into_iter().enumerate() {
        let handle = 0x300 + k as u64;
        let saved = c.c5_snapshot(src, handle, true);
        id += 1;
        let created = c.create_c5(id, BootMode::Snapshot);
        let restore = c.status(id, Command::Restore(Restore::plain(true, handle)));
        let resumed = if run { c.status(id, Command::Resume) } else { None };
        let seen = c.c5_lazy_events(id, EventKind::RestoreReady, OP_MS);
        let v = c.vm(id);
        // (the VM that runs may be complete by now: only the paused one is asked)
        let busy = if run {
            None
        } else {
            c.status(id, Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: 0x3ff, parent_handle: 0 }))
        };
        let destroyed = c.status(id, Command::Destroy);
        let quiet = c.c5_quiet(OP_MS);
        let free = c.node().map(|n| n.pool_free_bytes);
        let s = c.vm(src);
        println!(
            "CTL|INFO: c5: lazy, DESTROY {}: saved {:?} create {:?} restore {:?} resume {:?} events {:?} STATS {:?} SNAPSHOT {:?}; destroy {:?} quiet {}; pool {:?} -> {:?}; source {:?}",
            if run { "just after RESUME" } else { "before RESUME" },
            saved,
            created,
            restore,
            resumed,
            seen,
            v.map(|v| v.state),
            busy,
            destroyed,
            quiet,
            free1,
            free,
            s.map(|v| v.state)
        );
        if saved.is_some()
            && created.map(|r| r.0) == Some(Status::Ok)
            && restore == Some(Status::Ok)
            && seen.ready.is_some()
            && seen.crashed.is_none()
            && (run || (seen.complete.is_none() && v.is_some_and(|v| v.state == VmState::Paused) && busy == Some(Status::Busy)))
            && (!run || resumed == Some(Status::Ok))
            && destroyed == Some(Status::Ok)
            && quiet
            && free1.is_some()
            && free == free1
            && s.is_some_and(|v| v.state == VmState::Running)
        {
            torn += 1;
        }
    }
    c.check("c5: lazy restore: DESTROY with RAM still in the snapshot gives everything back, the source runs on", torn == 2);

    // ---- step 2: SNAPSHOT in the middle of a lazy restore. A VM that never ran loads nothing: SNAPSHOT
    // E_BUSY (part of its RAM is in the other snapshot), nothing changes. RESUME and PAUSE at once: the
    // VMM loads the rest at the PAUSE, RESTORE_COMPLETE comes while it is paused; then the SNAPSHOT is
    // taken, and a lazy restore of it runs and completes
    let handle = 0x400;
    let saved = c.c5_snapshot(src, handle, true);
    id += 1;
    let mid = id;
    let created = c.create_c5(mid, BootMode::Snapshot);
    let restore = c.status(mid, Command::Restore(Restore::plain(true, handle)));
    let ready = c.c5_lazy_events(mid, EventKind::RestoreReady, OP_MS);
    let snap0 = Snapshot { resume_after: true, incremental: false, snapshot_handle: handle + 1, parent_handle: 0 };
    let busy = c.status(mid, Command::Snapshot(snap0));
    let v0 = c.vm(mid);
    let t0 = c.now_ns();
    let resumed = c.status(mid, Command::Resume);
    let paused = c.status(mid, Command::Pause);
    let seen = c.c5_lazy_events(mid, EventKind::RestoreComplete, LAZY_MS);
    let v1 = c.vm(mid);
    let pause_ms = (seen.complete.unwrap_or(t0) - t0) / MS;
    let taken = if seen.complete.is_some() { c.c5_snapshot(mid, handle + 1, true) } else { None };
    // room in the pool: `mid` goes (with the window it restored from; the new snapshot stays)
    let mid_gone = c.status(mid, Command::Destroy) == Some(Status::Ok) && c.c5_quiet(OP_MS);
    id += 1;
    let again = id;
    let t1 = c.now_ns();
    let created2 = c.create_c5(again, BootMode::Snapshot);
    let restore2 = c.status(again, Command::Restore(Restore::plain(true, handle + 1)));
    let resumed2 = c.status(again, Command::Resume);
    let seen2 = taken.and(Some(c.c5_lazy_events(again, EventKind::RestoreComplete, LAZY_MS)));
    let again_ms = seen2.and_then(|s| s.complete).map(|t| (t - t1) / MS);
    c.sleep_ns(RUN_MS * MS);
    let v2 = c.vm(again);
    let s = c.vm(src);
    println!(
        "CTL|INFO: c5: lazy, SNAPSHOT in the middle: saved {:?}; vm {} create {:?} restore {:?} ready {:?} SNAPSHOT {:?} STATS {:?}; RESUME {:?} PAUSE {:?}: events {:?} after {} ms, STATS {:?}; SNAPSHOT then {:?}, destroyed {}; vm {} create {:?} restore {:?} resume {:?} events {:?} STATS {:?}; source {:?}",
        saved,
        mid,
        created,
        restore,
        ready,
        busy,
        v0.map(|v| (v.state, v.last_op_status, v.last_op_arg, v.mem_ram_bytes >> 21)),
        resumed,
        paused,
        seen,
        pause_ms,
        v1.map(|v| (v.state, v.last_op_status, v.last_op_arg)),
        taken,
        mid_gone,
        again,
        created2,
        restore2,
        resumed2,
        seen2,
        v2.map(|v| (v.state, v.stop_reason)),
        s.map(|v| v.state)
    );
    println!(
        "CTL|TIME c5 lazy mid: RESUME+PAUSE to RESTORE_COMPLETE {} ms (paused: the VMM loads the rest), CREATE+RESTORE{{lazy}}+RESUME of the snapshot taken after it to RESTORE_COMPLETE {} ms (emulator)",
        pause_ms,
        again_ms.unwrap_or(0)
    );
    c.check(
        "c5: lazy restore: SNAPSHOT while RAM is still loading is E_BUSY and changes nothing; a PAUSE loads the rest (RESTORE_COMPLETE while paused), then the SNAPSHOT is taken and restores",
        saved.is_some()
            && created.map(|r| r.0) == Some(Status::Ok)
            && restore == Some(Status::Ok)
            && ready.ready.is_some()
            && ready.complete.is_none()
            && busy == Some(Status::Busy)
            && v0.is_some_and(|v| v.state == VmState::Paused)
            && resumed == Some(Status::Ok)
            && paused == Some(Status::Ok)
            && seen.complete.is_some()
            && seen.crashed.is_none()
            && v1.is_some_and(|v| v.state == VmState::Paused)
            // step 3: STATS counts the chunks still in the snapshot — all of the RAM of the VM that
            // never ran (the VMM's own reads of the state may have loaded a few), none at the end
            && v0.is_some_and(|v| {
                v.last_op == Opcode::Restore.wire()
                    && v.last_op_status == OP_IN_PROGRESS
                    && v.last_op_arg > 0
                    && v.last_op_arg <= v.mem_ram_bytes >> 21
            })
            && v1.is_some_and(|v| v.last_op == Opcode::Restore.wire() && v.last_op_status == OP_DONE && v.last_op_arg == 0)
            && taken.is_some()
            && mid_gone
            && created2.map(|r| r.0) == Some(Status::Ok)
            && restore2 == Some(Status::Ok)
            && resumed2 == Some(Status::Ok)
            && seen2.is_some_and(|s| s.ready.is_some() && s.complete.is_some() && s.crashed.is_none())
            && v2.is_some_and(|v| v.state == VmState::Running)
            && s.is_some_and(|v| v.state == VmState::Running),
    );
    // the pool: room for the damaged one below
    if !(c.status(again, Command::Destroy) == Some(Status::Ok) && c.c5_quiet(OP_MS)) {
        println!("CTL|INFO: c5: lazy, SNAPSHOT in the middle: vm {} did not go", again);
    }

    // ---- a damaged snapshot restored lazily: found when the damaged chunk is loaded, after RESTORE_READY
    let bad = DAMAGE_TAG | 2;
    let saved = c.c5_snapshot(src, bad, true);
    id += 1;
    let created = c.create_c5(id, BootMode::Snapshot);
    let restore = c.status(id, Command::Restore(Restore::plain(true, bad)));
    let resumed = c.status(id, Command::Resume);
    let seen = c.c5_lazy_events(id, EventKind::RestoreComplete, LAZY_MS);
    let v = c.vm(id);
    let s = c.vm(src);
    println!(
        "CTL|INFO: c5: lazy, damaged snapshot: saved {:?}; create {:?} restore {:?} resume {:?}; events {:?}; STATS {:?}; source {:?}",
        saved,
        created,
        restore,
        resumed,
        seen,
        v.map(|v| (v.state, v.stop_reason)),
        s.map(|v| v.state)
    );
    c.check(
        "c5: lazy restore of a damaged snapshot: RESTORE_READY, then RESTORE_FAILED when the damage is reached, no RESTORE_COMPLETE; the source runs on",
        saved.is_some()
            && created.map(|r| r.0) == Some(Status::Ok)
            && restore == Some(Status::Ok)
            && resumed == Some(Status::Ok)
            && seen.ready.is_some()
            && seen.complete.is_none()
            && seen.crashed.is_some_and(|e| e.code == u16::from(StopReason::RestoreFailed.wire()))
            && v.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::RestoreFailed)
            && s.is_some_and(|v| v.state == VmState::Running),
    );

    // ---- gap 5.1 step 5: the clone of the running source, twice (the child goes first, then the source).
    // The stopped VM of the damaged snapshot goes first: room in the pool.
    if !(c.status(id, Command::Destroy) == Some(Status::Ok) && c.c5_quiet(OP_MS)) {
        println!("CTL|INFO: c5: lazy, damaged: vm {} did not go", id);
    }
    id += 1;
    let child = id;
    id += 1;
    fork_cycle(c, src, child, true);
    fork_cycle(c, src, id, false);

    // ---- nothing left: VMs and windows
    c.destroy_all();
    let settled = c.settled(free0, 60_000);
    c.check("c5: every VM and snapshot window is gone, the pool is back", settled.is_some());
}

/// Gap 5.1 step 5 (docs/SNAP_CELL_51.md, "Step 5"): `FORK` of the running `src` into `child`: the
/// source's VMM saves its state alone, the manager shares the RAM read-only with the child, whose VMM
/// starts from the state with its own MAC (and, in a G41 image, a new VM generation ID); both run on,
/// each write a copy. That each guest's RAM is its own is the VMMs' to see: every beat of each the
/// last + 1 (`UNO_F5 BEATS`, snap.json), before and after the other one is destroyed (`child_first`:
/// the child, else the source). The pool comes back when both are gone (the final check).
fn fork_cycle(c: &mut Ctl, src: u64, child: u64, child_first: bool) {
    let n = if child_first { 1 } else { 2 };
    let free_before = c.node().map(|n| n.pool_free_bytes);
    let t0 = c.now_ns();
    let f = Fork {
        child_paused: false,
        child_id: child,
        // as every C5 VM (create_c5): the VMM's disk device, nothing behind its ring
        disk_ring: (child % 1000) as u32,
        net_ring: RING_NONE,
        disk2_ring: RING_NONE,
        guest_mac: [2, 0, 0, 0x51, 5, child as u8],
        guest_ip4: [10, 0, 5, child as u8],
    };
    let forked = c.cmd(src, Command::Fork(f)).map(|r| (r.status, r.detail, r.incarnation));
    if forked.map(|r| r.0) == Some(Status::NotImplemented) {
        // a VMM without CELL_CAP_FORK (an image without CELL_COW; SVM and VT-x M1 images have it). Not a check
        // here: the stand's steps (snap_fork.json) want the fork's lines, so a FORK lost there still fails it
        println!("CTL|INFO: c5 fork {}: FORK not offered by this VMM ({:?}), skipped", n, forked);
        return;
    }
    if forked.map(|r| r.0) != Some(Status::Ok) {
        println!("CTL|INFO: c5 fork {}: FORK {:?}", n, forked);
        c.check("c5 fork: FORK of the running guest", false);
        return;
    }
    let seen = c.c5_lazy_events(child, EventKind::RestoreComplete, OP_MS);
    let t1 = c.now_ns();
    let (vs, vc) = (c.vm(src), c.vm(child));
    c.sleep_ns(FORK_RUN_MS * MS);
    let free_both = c.node().map(|n| n.pool_free_bytes);
    let (vs2, vc2) = (c.vm(src), c.vm(child));
    let (first, second) = if child_first { (child, src) } else { (src, child) };
    let gone = c.status(first, Command::Destroy);
    let quiet = c.c5_quiet(OP_MS);
    println!(
        "CTL|INFO: c5 fork {}: the {} is destroyed first ({:?}, quiet {}), the {} runs on",
        n,
        if child_first { "child" } else { "source" },
        gone,
        quiet,
        if child_first { "source" } else { "child" }
    );
    c.sleep_ns(FORK_RUN_MS * MS);
    let v_second = c.vm(second);
    let free_after = c.node().map(|n| n.pool_free_bytes);
    let fork_done = |v: Option<VmStats>| {
        v.is_some_and(|v| v.state == VmState::Running && v.last_op == Opcode::Fork.wire() && v.last_op_status == OP_DONE)
    };
    println!(
        "CTL|INFO: c5 fork {}: FORK {:?}; child events {:?}; STATS source {:?} child {:?}; after {} s {:?} {:?}; pool free MiB before {:?}, both running {:?}, one left {:?}",
        n,
        forked,
        seen,
        vs.map(|v| (v.state, v.last_op, v.last_op_status)),
        vc.map(|v| (v.state, v.last_op, v.last_op_status, v.mem_ram_bytes >> 20)),
        FORK_RUN_MS / 1000,
        vs2.map(|v| v.state),
        vc2.map(|v| v.state),
        free_before.map(|b| b >> 20),
        free_both.map(|b| b >> 20),
        free_after.map(|b| b >> 20)
    );
    println!(
        "CTL|TIME c5 fork {}: FORK of a running {} MiB guest to the child's RESTORE_COMPLETE {} ms; the child's RAM and copies cost {} MiB of the pool after {} s of both running (emulator)",
        n,
        C5_RAM_BYTES >> 20,
        (t1 - t0) / 1_000_000,
        free_before.zip(free_both).map_or(0, |(a, b)| a.saturating_sub(b) >> 20),
        FORK_RUN_MS / 1000
    );
    // the child first: the source holds what it held (its copies replaced shared chunks one for one)
    let pool_ok = !child_first || free_before == free_after;
    c.check(
        if child_first {
            "c5 fork: FORK of the running guest: the child runs from its state over the shared RAM, both run on; DESTROY of the child, the source runs on, the pool as before"
        } else {
            "c5 fork: FORK again: both run on; DESTROY of the source, the child runs on"
        },
        forked.is_some_and(|r| r.0 == Status::Ok && r.2 != 0)
            && seen.ready.is_some()
            && seen.complete.is_some()
            && seen.crashed.is_none()
            && fork_done(vs)
            && fork_done(vc)
            && fork_done(vs2)
            && fork_done(vc2)
            && vc.is_some_and(|v| v.mem_ram_bytes == C5_RAM_BYTES)
            && gone == Some(Status::Ok)
            && quiet
            && fork_done(v_second)
            && pool_ok,
    );
    if !child_first {
        let _ = c.status(second, Command::Destroy);
        let _ = c.c5_quiet(OP_MS);
    }
}
