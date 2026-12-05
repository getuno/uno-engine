// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm: the controller's PAUSE script (docs/PAUSE_REWIND_FIX.md, suite bit 5). A Linux guest that
//! keeps its vCPU busy (mostly in its kernel) is paused and resumed `pause_cycles` times, with short
//! and varied pauses and runs. The VM is created with `boot_arg` bit 9 (the PAUSE test VM): the
//! manager pauses it by `TCB_Suspend` of the VMM's thread, as it does for every image without the
//! cooperative HOLD of C5.1, so most pauses catch the thread inside `VMEnter`. Before the kernel fix
//! a resume restarted that `VMEnter` with its old message registers and the guest ran again from an
//! old RIP (with an old pending event): it crashed or misbehaved. That the guest *continued* is the
//! VMM's to see (manager/sys/cell_vmm.c `CELL_MODE_PAUSE_TEST`): every beat on port 0x5e1 is the
//! last one + 1 and the userland never starts again (`UNO_PAUSE FAIL` otherwise, fatal for
//! scripts/m1/run.py, as are an Oops or a panic of the guest); scripts/m1/steps/pause.json wants
//! the VMM's beat lines after the cycles.
use super::*;

const PAUSE_VM: u64 = 600;
const PAUSE_RAM_BYTES: u64 = 192 << 20;
/// manager/sel4/mgr/src/backend.rs BOOT_ARG_PAUSE_TEST, manager/sys/cell_vmm.c CELL_MODE_PAUSE_TEST.
const PAUSE_TEST: u64 = 2 << 8;
/// A Linux boot on the emulator to its shell is ~7 s; the beat and the busy load start there.
const BOOT_MS: u64 = 20_000;
/// After the cycles: the guest beats on (the VMM logs every 8th beat).
const AFTER_MS: u64 = 12_000;

pub(super) fn run(c: &mut Ctl) {
    let cycles = c.cfg.pause_cycles.max(1);
    let Some(node0) = c.node() else {
        println!("CTL|FAIL: pause: the manager does not answer STATS");
        c.failed += 1;
        return;
    };
    let free0 = node0.pool_free_bytes;
    if c.cfg.vm == 0 {
        println!("CTL|INFO: pause: this stand boots no VMs (ctl vm=0): nothing to test");
        return;
    }

    // ---- the guest boots and gets busy
    let created = c.create(PAUSE_VM, IMAGE_VMM | PAUSE_TEST, PAUSE_RAM_BYTES, 10_000).map(|r| r.status);
    let resumed = c.status(PAUSE_VM, Command::Resume);
    c.sleep_ns(BOOT_MS * MS);
    let v = c.vm(PAUSE_VM);
    println!("CTL|INFO: pause: vm {} created {:?}, resumed {:?}, STATS {:?}", PAUSE_VM, created, resumed, v.map(|v| v.state));
    c.check(
        "pause: a busy Linux guest boots",
        created == Some(Status::Ok) && resumed == Some(Status::Ok) && v.is_some_and(|v| v.state == VmState::Running),
    );

    // ---- PAUSE / RESUME, `cycles` times: paused 1..16 ms, then running 20..180 ms (both vary)
    let t0 = c.now_ns();
    let mut done = 0u64;
    let mut cpu_last = v.map_or(0, |v| v.cpu_consumed_us);
    let mut ran = 0u64; // cycles in which the guest got CPU time between two pauses
    for i in 0..cycles {
        let paused = c.status(PAUSE_VM, Command::Pause);
        let p = c.vm(PAUSE_VM);
        c.sleep_ns((1 + (i * 7) % 16) * MS);
        let resumed = c.status(PAUSE_VM, Command::Resume);
        c.sleep_ns((20 + (i * 37) % 161) * MS);
        let r = c.vm(PAUSE_VM);
        let ok = paused == Some(Status::Ok)
            && p.is_some_and(|v| v.state == VmState::Paused)
            && resumed == Some(Status::Ok)
            && r.is_some_and(|v| v.state == VmState::Running);
        if !ok {
            println!(
                "CTL|INFO: pause: cycle {}: pause {:?} STATS {:?}, resume {:?} STATS {:?}",
                i,
                paused,
                p.map(|v| (v.state, v.stop_reason)),
                resumed,
                r.map(|v| (v.state, v.stop_reason))
            );
            break;
        }
        let cpu = r.map_or(0, |v| v.cpu_consumed_us);
        if cpu > cpu_last {
            ran += 1;
        }
        cpu_last = cpu;
        done += 1;
        if done <= 10 || done % 50 == 0 {
            println!("CTL|INFO: pause: {} cycles, the guest ran in {} of them", done, ran);
        }
    }
    let t1 = c.now_ns();
    println!(
        "CTL|TIME pause: {} of {} cycles in {} ms (paused 1..16 ms, then running 20..180 ms; the guest got CPU time in {} of them; emulator)",
        done,
        cycles,
        (t1 - t0) / MS,
        ran
    );

    // ---- the guest goes on: still running, no crash recorded
    c.sleep_ns(AFTER_MS * MS);
    let v = c.vm(PAUSE_VM);
    let mut crashed = false;
    if let Some(Response { body: Body::Events(page), .. }) = c.cmd(0, Command::Event) {
        crashed = page.as_slice().iter().any(|e| e.vm_id == PAUSE_VM && e.kind == EventKind::VmCrashed);
    }
    println!("CTL|INFO: pause: after the cycles: STATS {:?}, a crash recorded {}", v.map(|v| (v.state, v.stop_reason, v.cpu_consumed_us)), crashed);
    c.check(
        "pause: PAUSE/RESUME of a running guest (TCB_Suspend), every cycle, the VM runs on",
        done == cycles && !crashed && v.is_some_and(|v| v.state == VmState::Running),
    );

    // ---- nothing left
    c.destroy_all();
    let settled = c.settled(free0, 60_000);
    c.check("pause: the VM is gone, the pool is back", settled.is_some());
}
