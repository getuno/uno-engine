// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm B3: the controller's memory script — the RAM of running guests resized with
//! `SET_MEM_MAX` (uno-ctl 1.1) on the manager's virtio-mem VMM, seen only through the protocol:
//! the command's status, the `MEM_DONE` event (code and bytes), the VM's and the node's statistics.
//! What the guests themselves see (MemTotal, a load that checks its memory, the new memory used)
//! their agent (manager/sys/b3agent.c) prints on the console as `B3G[mN]` lines, which
//! scripts/b3/console_check.py checks after the run.
//!
//! Four scripts (`b3_kind`): 0 the checks — growth, shrink, refusals that change nothing, cycles
//! under load, a guest that does not give memory back, a guest without the driver, destroy in the
//! middle of a change, nothing left behind; 1 timings — +1, +4, +16 GiB and back (QEMU TCG); 2 a large
//! boot RAM (gap 4.3) — a VM created with the configured boot RAM (above 3 GiB part of it is at 4 GiB)
//! boots with all of it (the guest's agent compares, `B3G[m0] BOOTRAM`) and still resizes; 3 the same on the
//! VMMs without virtio-mem (gap 4.3): a VM on the plain VMM image with `b3_boot_mib`, one on the SMP VMM image
//! with `b3_possible_mib` (0: none; the stand builds that image with M1S_TESTS bit 8): each boots, its init
//! compares the RAM Linux got with the VM's (`UNO_GUEST RAM ... ok`, manager/sys/guest_init, m2_guest_init) and
//! then answers — the ACPI power button, a `SET_VCPUS` up — and the VM is destroyed with nothing left.
use uno_ctl::{EventKind, Hello, FEATURE_SET_MEM_MAX, MEM_DONE_OK, MEM_DONE_STALLED};

use super::*;

/// The VMM with virtio-mem (manager/sel4/mgr/src/backend.rs `IMAGE_VMM_MEM`); the agent's mode in
/// bits 8..15 of `boot_arg`.
const IMAGE_VMM_MEM: u64 = 3;
const MODE_LOAD: u64 = 0;
const MODE_STUBBORN: u64 = 1;
const MODE_NO_DRIVER: u64 = 2;
const MODE_QUIET: u64 = 3;
const VM_A: u64 = 60;
const VM_S: u64 = 61;
const VM_N: u64 = 62;
const VM_O: u64 = 63;
const VM_T: u64 = 64;
const VM_B: u64 = 65;
const VM_X: u64 = 66;
const VM_P: u64 = 67;
const VM_Q: u64 = 68;
const MIB: u64 = 1 << 20;
/// One core per VM: the guest's vCPU is the VMM's thread.
const QUOTA_US: u32 = 100_000;
const PERIOD_US: u32 = 100_000;
/// The manager gives a change up after this long without progress (vm_model Config::mem_stall_us).
const STALL_MS: u64 = 20_000;

impl Ctl {
    /// Script 3: a VM without virtio-mem on image `image` with `mem` bytes of RAM and `vcpus` possible (one online).
    fn create_plain(&mut self, vm_id: u64, image: u64, mem: u64, vcpus: u16) -> Option<Status> {
        self.status(
            vm_id,
            Command::Create(Create {
                tenant: 3,
                mem_max_bytes: mem,
                mem_possible_bytes: mem,
                budget: Budget { quota_us: QUOTA_US, period_us: PERIOD_US },
                vcpu_online: 1,
                vcpu_possible: vcpus,
                boot_mode: BootMode::Boot,
                disk_ring: (vm_id % 1000) as u32,
                net_ring: RING_NONE,
                disk2_ring: RING_NONE,
                boot_arg: image,
                guest_mac: [2, 0, 0, 0, 3, vm_id as u8],
                guest_ip4: [10, 0, 3, vm_id as u8],
                pci_dev: 0,
                console_ring: 0,
                cpu_profile: 0,
                wall_clock_ns: 0,
            }),
        )
    }

    fn create_mem(&mut self, vm_id: u64, mode: u64, boot: u64, possible: u64) -> Option<Status> {
        self.status(
            vm_id,
            Command::Create(Create {
                tenant: 3,
                mem_max_bytes: boot,
                mem_possible_bytes: possible,
                budget: Budget { quota_us: QUOTA_US, period_us: PERIOD_US },
                vcpu_online: 1,
                vcpu_possible: 1,
                boot_mode: BootMode::Boot,
                disk_ring: (vm_id % 1000) as u32,
                net_ring: RING_NONE,
                disk2_ring: RING_NONE,
                boot_arg: IMAGE_VMM_MEM | mode << 8,
                guest_mac: [2, 0, 0, 0, 3, vm_id as u8],
                guest_ip4: [10, 0, 3, vm_id as u8],
                pci_dev: 0,
                console_ring: 0,
                cpu_profile: 0,
                wall_clock_ns: 0,
            }),
        )
    }

    /// Poll `EVENT` until `MEM_DONE` for `vm_id` comes: its (code, bytes). Other events are printed.
    fn wait_mem(&mut self, vm_id: u64, timeout_ms: u64) -> Option<(u16, u64)> {
        let t0 = self.now_ns();
        while (self.now_ns() - t0) / MS <= timeout_ms {
            if let Some(Response { body: Body::Events(page), .. }) = self.cmd(0, Command::Event) {
                let mut found = None;
                for e in page.as_slice() {
                    if e.vm_id == vm_id && e.kind == EventKind::MemDone {
                        found = Some((e.code, e.arg));
                    } else {
                        println!("CTL|INFO: b3: event {:?} for VM {} (code {}, arg {})", e.kind, e.vm_id, e.code, e.arg);
                    }
                }
                if found.is_some() {
                    return found;
                }
            }
            self.sleep_ns(50 * MS);
        }
        None
    }

    /// One `SET_MEM_MAX` to its event: (status, event, ms from the command to the event).
    fn set_mem(&mut self, vm_id: u64, bytes: u64, timeout_ms: u64) -> (Option<Status>, Option<(u16, u64)>, u64) {
        let t0 = self.now_ns();
        let st = self.status(vm_id, Command::SetMemMax { mem_max_bytes: bytes });
        let ev = if st == Some(Status::Ok) { self.wait_mem(vm_id, timeout_ms) } else { None };
        (st, ev, (self.now_ns() - t0) / MS)
    }

    /// A change that is over with `MEM_DONE` OK at `bytes`, and the VM's statistics agree.
    fn mem_to(&mut self, vm_id: u64, bytes: u64, timeout_ms: u64, quiet: bool) -> bool {
        let before = self.vm(vm_id);
        let (st, ev, ms) = self.set_mem(vm_id, bytes, timeout_ms);
        let after = self.vm(vm_id);
        let ok = st == Some(Status::Ok)
            && ev == Some((MEM_DONE_OK, bytes))
            && after.is_some_and(|v| {
                v.mem_ram_bytes == bytes && v.mem_max_bytes == bytes && v.mem_target_bytes == bytes && v.state == VmState::Running
            });
        if !quiet || !ok {
            println!(
                "CTL|RESULT b3 SET_MEM_MAX VM {} {} -> {} MiB: {:?}, MEM_DONE {:?} after {} ms (controller clock, QEMU TCG, not hardware); RAM {:?} -> {:?} MiB, ceiling {:?} MiB, state {:?}",
                vm_id,
                before.map_or(0, |v| v.mem_target_bytes / MIB),
                bytes / MIB,
                st,
                ev.map(|(c, b)| (c, b / MIB)),
                ms,
                before.map(|v| v.mem_ram_bytes / MIB),
                after.map(|v| v.mem_ram_bytes / MIB),
                after.map(|v| v.mem_max_bytes / MIB),
                after.map(|v| v.state)
            );
        }
        ok
    }

    /// The first change of a fresh guest: until its driver is up the manager gives every change up
    /// as stalled (and takes nothing); try again until one is done. Returns the attempts it took.
    fn first_mem(&mut self, vm_id: u64, bytes: u64, attempts: u32) -> Option<u32> {
        for i in 1..=attempts {
            let (st, ev, ms) = self.set_mem(vm_id, bytes, 3 * STALL_MS + 60_000);
            println!(
                "CTL|INFO: b3: VM {} first SET_MEM_MAX {} MiB, attempt {}: {:?}, MEM_DONE {:?} after {} ms",
                vm_id,
                bytes / MIB,
                i,
                st,
                ev.map(|(c, b)| (c, b / MIB)),
                ms
            );
            match ev {
                Some((MEM_DONE_OK, b)) if b == bytes => return Some(i),
                Some((MEM_DONE_STALLED, _)) => {}
                _ => return None,
            }
        }
        None
    }

    fn committed(&mut self) -> u64 {
        self.node().map_or(u64::MAX, |n| n.committed_bytes)
    }
}

pub fn run(c: &mut Ctl) {
    let boot = c.cfg.b3_boot_mib * MIB;
    let possible = c.cfg.b3_possible_mib * MIB;
    let hello = c.cmd(0, Command::Hello);
    let Some(node0) = c.node() else {
        c.check("b3: the manager answers", false);
        return;
    };
    let free0 = node0.pool_free_bytes;
    let feat = matches!(hello, Some(Response { status: Status::Ok, body: Body::Hello(Hello { features, .. }), .. })
        if features & FEATURE_SET_MEM_MAX != 0);
    println!(
        "CTL|INFO: b3: HELLO {:?}; pool {} MiB free of {} MiB; test VM: boots with {} MiB, up to {} MiB",
        hello.map(|r| r.body),
        free0 >> 20,
        node0.pool_total_bytes >> 20,
        boot / MIB,
        possible / MIB
    );
    c.check("b3: HELLO announces SET_MEM_MAX", feat);
    if c.cfg.b3_kind == 1 {
        timings(c, boot, possible, free0);
    } else if c.cfg.b3_kind == 2 {
        big_boot(c, boot, possible, free0);
    } else if c.cfg.b3_kind == 3 {
        plain_big(c, boot, possible, free0);
    } else {
        checks(c, boot, possible, free0);
    }
}

fn checks(c: &mut Ctl, boot: u64, possible: u64, free0: u64) {
    let mid = (boot + possible) / 2 / (128 * MIB) * (128 * MIB);
    // ---- VM A: a guest with a load; refusals first (they change nothing, the guest boots meanwhile)
    let created = c.create_mem(VM_A, MODE_LOAD, boot, possible);
    let resumed = c.status(VM_A, Command::Resume);
    let s0 = c.vm(VM_A);
    let com0 = c.committed();
    let over = c.cmd(VM_A, Command::SetMemMax { mem_max_bytes: possible + CHUNK_BYTES });
    let under = c.cmd(VM_A, Command::SetMemMax { mem_max_bytes: boot - CHUNK_BYTES });
    let s1 = c.vm(VM_A);
    let com1 = c.committed();
    let invalid = |r: Option<Response>| matches!(r, Some(Response { status: Status::InvalidArg, detail, .. }) if detail == Field::MemMax.wire());
    let refused = invalid(over) && invalid(under);
    let same = s0.map(|v| (v.mem_max_bytes, v.mem_target_bytes, v.mem_ram_bytes)) == s1.map(|v| (v.mem_max_bytes, v.mem_target_bytes, v.mem_ram_bytes))
        && com0 == com1;
    println!(
        "CTL|INFO: b3: VM {} created {:?}, resumed {:?}: RAM {:?} MiB, ceiling {:?} MiB, possible {:?} MiB; above possible -> {:?}, below the boot RAM -> {:?}; unchanged: {}",
        VM_A,
        created,
        resumed,
        s0.map(|v| v.mem_ram_bytes / MIB),
        s0.map(|v| v.mem_max_bytes / MIB),
        s0.map(|v| v.mem_possible_bytes / MIB),
        over.map(|r| r.status),
        under.map(|r| r.status),
        same
    );
    c.check(
        "b3: a VM with virtio-mem is created and boots; SET_MEM_MAX above possible or below the boot RAM is refused and changes nothing",
        created == Some(Status::Ok)
            && resumed == Some(Status::Ok)
            // the boot RAM is backed as the guest first touches it
            && s0.is_some_and(|v| v.mem_max_bytes == boot && v.mem_possible_bytes == possible && v.mem_ram_bytes <= boot)
            && refused
            && same,
    );

    // ---- growth and shrink: boot -> mid (the first waits for the guest's driver) -> possible -> mid -> boot
    let t0 = c.now_ns();
    let first = c.first_mem(VM_A, mid, 40);
    println!("CTL|INFO: b3: guest grown to {} MiB {} ms after RESUME ({:?} attempts)", mid / MIB, (c.now_ns() - t0) / MS, first);
    // the agent checks the new memory (USE): let it finish before the next change
    c.sleep_ns(20_000 * MS);
    let mut steps = first.is_some();
    steps &= c.mem_to(VM_A, possible, 600_000, false);
    c.sleep_ns(20_000 * MS);
    steps &= c.mem_to(VM_A, mid, 600_000, false);
    steps &= c.mem_to(VM_A, boot, 600_000, false);
    c.check(
        "b3: SET_MEM_MAX up and down (boot -> half -> possible -> half -> boot) under load, each over with MEM_DONE OK and the RAM held = the target",
        steps,
    );

    // ---- gap 4.3: a boot RAM above 1 GiB (the PCI window used to start there) is taken; above the VM table
    // (17 GiB possible) it is refused. The large boot itself: script 2 (`big_boot`).
    let above_1g = c.create_mem(VM_X, MODE_QUIET, 1536 * MIB, possible.max(2048 * MIB));
    let above_1g_gone = c.status(VM_X, Command::Destroy);
    // gone (and its commitment with it) before the overcommit check reads the node
    for _ in 0..200 {
        if c.vm(VM_X).is_none() {
            break;
        }
        c.sleep_ns(50 * MS);
    }
    let too_big = c.create_mem(VM_X + 1, MODE_QUIET, 8705 * CHUNK_BYTES, 8705 * CHUNK_BYTES);
    println!(
        "CTL|INFO: b3: CREATE with 1536 MiB of boot RAM on the virtio-mem VMM -> {:?} (destroyed {:?}); with 17 GiB + 2 MiB -> {:?}",
        above_1g, above_1g_gone, too_big
    );
    c.check(
        "b3: CREATE with more than 1 GiB of boot RAM on the virtio-mem VMM is taken, above the VM table (17 GiB) refused (INVALID_ARG)",
        above_1g == Some(Status::Ok) && above_1g_gone == Some(Status::Ok) && too_big == Some(Status::InvalidArg),
    );

    // ---- refusal: more than the node can commit (a VM that never runs asks for all it may have)
    let o_created = c.create_mem(VM_O, MODE_QUIET, boot, 8704 * CHUNK_BYTES);
    let o0 = c.vm(VM_O);
    let com_o = c.committed();
    let big = c.status(VM_O, Command::SetMemMax { mem_max_bytes: 8704 * CHUNK_BYTES });
    let o1 = c.vm(VM_O);
    let com_o1 = c.committed();
    let o_destroyed = c.status(VM_O, Command::Destroy);
    println!(
        "CTL|INFO: b3: VM {} (17 GiB possible, never run) created {:?}; SET_MEM_MAX 17 GiB -> {:?}; ceiling {:?} -> {:?} MiB, committed {} -> {} MiB; destroyed {:?}",
        VM_O,
        o_created,
        big,
        o0.map(|v| v.mem_max_bytes / MIB),
        o1.map(|v| v.mem_max_bytes / MIB),
        com_o / MIB,
        com_o1 / MIB,
        o_destroyed
    );
    c.check(
        "b3: SET_MEM_MAX beyond what the node can give is refused (OVERCOMMIT / NO_MEMORY) and changes nothing",
        o_created == Some(Status::Ok)
            && matches!(big, Some(Status::Overcommit | Status::NoMemory))
            && o0.map(|v| v.mem_max_bytes) == o1.map(|v| v.mem_max_bytes)
            && com_o == com_o1
            && o_destroyed == Some(Status::Ok),
    );

    // ---- cycles under load: boot -> mid -> boot, the accounting back where it was after each
    let base = c.node().map(|n| (n.pool_free_bytes, n.committed_bytes));
    let mut cycles = 0u64;
    let mut same = true;
    let tc = c.now_ns();
    let (mut up_ms, mut down_ms) = (0u64, 0u64);
    for i in 0..c.cfg.b3_cycles {
        let t = c.now_ns();
        if !c.mem_to(VM_A, mid, 600_000, true) {
            println!("CTL|INFO: b3: cycle {} up failed", i);
            break;
        }
        let t2 = c.now_ns();
        up_ms += (t2 - t) / MS;
        if !c.mem_to(VM_A, boot, 600_000, true) {
            println!("CTL|INFO: b3: cycle {} down failed", i);
            break;
        }
        down_ms += (c.now_ns() - t2) / MS;
        let n = c.node().map(|n| (n.pool_free_bytes, n.committed_bytes));
        if n != base {
            same = false;
            println!("CTL|INFO: b3: cycle {}: node (free, committed) {:?}, was {:?}", i, n, base);
        }
        cycles += 1;
    }
    println!(
        "CTL|RESULT b3 cycles: {} of {} ({} -> {} -> {} MiB under the guest's load) in {} ms, on average up {} ms, down {} ms (QEMU TCG, not hardware); node accounting {}",
        cycles,
        c.cfg.b3_cycles,
        boot / MIB,
        mid / MIB,
        boot / MIB,
        (c.now_ns() - tc) / MS,
        up_ms / cycles.max(1),
        down_ms / cycles.max(1),
        if same { "unchanged after every cycle" } else { "CHANGED" }
    );
    c.check("b3: up/down cycles under load, the accounting back where it was after each", cycles == c.cfg.b3_cycles && same);

    // ---- destroy in the middle of a change (up), then VM A is gone with all its memory
    let up = c.status(VM_A, Command::SetMemMax { mem_max_bytes: possible });
    c.sleep_ns(1_500 * MS);
    let mid_a = c.vm(VM_A);
    let d_a = c.status(VM_A, Command::Destroy);
    let settled_a = c.settled(free0, 60_000);
    println!(
        "CTL|RESULT b3 destroy during SET_MEM_MAX up: {:?}, RAM {:?} MiB of target {:?} MiB at DESTROY {:?}; pool free {} MiB -> {:?} MiB",
        up,
        mid_a.map(|v| v.mem_ram_bytes / MIB),
        mid_a.map(|v| v.mem_target_bytes / MIB),
        d_a,
        free0 >> 20,
        settled_a.map(|n| n.pool_free_bytes >> 20)
    );
    c.check(
        "b3: a VM destroyed in the middle of SET_MEM_MAX leaves nothing behind",
        up == Some(Status::Ok) && d_a == Some(Status::Ok) && settled_a.is_some_and(|n| n.committed_bytes == 0),
    );

    // ---- a guest that does not give memory back: the shrink is given up where it stands
    let s_created = c.create_mem(VM_S, MODE_STUBBORN, boot, mid);
    let s_resumed = c.status(VM_S, Command::Resume);
    let s_first = c.first_mem(VM_S, mid, 40);
    // the agent takes up to 640 MiB once it sees the new memory (tens of seconds under TCG)
    c.sleep_ns(60_000 * MS);
    let com_s = c.committed();
    let (st, ev, ms) = c.set_mem(VM_S, boot, 600_000);
    let s_after = c.vm(VM_S);
    let com_s1 = c.committed();
    println!(
        "CTL|RESULT b3 stubborn guest: created {:?}, resumed {:?}, grown to {} MiB after {:?} attempts; SET_MEM_MAX {} MiB -> {:?}, MEM_DONE {:?} after {} ms; RAM {:?} MiB, ceiling {:?} MiB, target {:?} MiB, state {:?}; committed {} -> {} MiB",
        s_created,
        s_resumed,
        mid / MIB,
        s_first,
        boot / MIB,
        st,
        ev.map(|(c, b)| (c, b / MIB)),
        ms,
        s_after.map(|v| v.mem_ram_bytes / MIB),
        s_after.map(|v| v.mem_max_bytes / MIB),
        s_after.map(|v| v.mem_target_bytes / MIB),
        s_after.map(|v| v.state),
        com_s / MIB,
        com_s1 / MIB
    );
    let kept = ev.map_or(0, |(_, b)| b);
    c.check(
        "b3: a guest that does not give memory back: MEM_DONE STALLED with what it keeps, ceiling and commitment follow, the VM runs on",
        s_created == Some(Status::Ok)
            && s_first.is_some()
            && st == Some(Status::Ok)
            && matches!(ev, Some((MEM_DONE_STALLED, b)) if b > boot && b <= mid)
            && s_after.is_some_and(|v| v.mem_ram_bytes == kept && v.mem_max_bytes == kept && v.mem_target_bytes == kept && v.state == VmState::Running)
            && com_s1 == com_s - (mid - kept),
    );
    let d_s = c.status(VM_S, Command::Destroy);

    // ---- a guest without the driver: the growth is given up, nothing stays committed
    let n_created = c.create_mem(VM_N, MODE_NO_DRIVER, boot, mid);
    let n_resumed = c.status(VM_N, Command::Resume);
    // the guest boots to its agent (~30 s under TCG), which reports that it has no driver
    c.sleep_ns(40_000 * MS);
    let com_n = c.committed();
    let (st, ev, ms) = c.set_mem(VM_N, mid, 3 * STALL_MS + 60_000);
    let n_after = c.vm(VM_N);
    let com_n1 = c.committed();
    println!(
        "CTL|RESULT b3 guest without the virtio-mem driver: created {:?}, resumed {:?}; SET_MEM_MAX {} MiB -> {:?}, MEM_DONE {:?} after {} ms; RAM {:?} MiB, ceiling {:?} MiB, target {:?} MiB, state {:?}; committed {} -> {} MiB",
        n_created,
        n_resumed,
        mid / MIB,
        st,
        ev.map(|(c, b)| (c, b / MIB)),
        ms,
        n_after.map(|v| v.mem_ram_bytes / MIB),
        n_after.map(|v| v.mem_max_bytes / MIB),
        n_after.map(|v| v.mem_target_bytes / MIB),
        n_after.map(|v| v.state),
        com_n / MIB,
        com_n1 / MIB
    );
    c.check(
        "b3: a guest that never plugs: MEM_DONE STALLED at the boot RAM, the ceiling and the commitment rolled back",
        n_created == Some(Status::Ok)
            && st == Some(Status::Ok)
            && ev == Some((MEM_DONE_STALLED, boot))
            // the manager's clock, not the controller's, counts the 20 s: allow them to differ a little
            && ms >= STALL_MS * 9 / 10
            && n_after.is_some_and(|v| v.mem_ram_bytes == boot && v.mem_max_bytes == boot && v.mem_target_bytes == boot && v.state == VmState::Running)
            && com_n1 == com_n,
    );
    // its agent's lines (no driver, MemTotal unchanged) reach the console before it goes
    c.sleep_ns(15_000 * MS);
    let d_n = c.status(VM_N, Command::Destroy);
    let settled = c.settled(free0, 60_000);
    println!(
        "CTL|RESULT b3 end: destroyed {:?} {:?}; pool free {} MiB -> {:?} MiB, committed {:?}, quarantined {:?}",
        d_s,
        d_n,
        free0 >> 20,
        settled.map(|n| n.pool_free_bytes >> 20),
        settled.map(|n| n.committed_bytes),
        settled.map(|n| n.vms_quarantined)
    );
    c.check(
        "b3: every VM destroyed, the pool whole again",
        d_s == Some(Status::Ok) && d_n == Some(Status::Ok) && settled.is_some_and(|n| n.committed_bytes == 0 && n.vms_quarantined == 0),
    );
}

fn timings(c: &mut Ctl, boot: u64, possible: u64, free0: u64) {
    let created = c.create_mem(VM_T, MODE_QUIET, boot, possible);
    let resumed = c.status(VM_T, Command::Resume);
    // warm-up: the guest's driver is up once a first small change is done
    let warm = c.first_mem(VM_T, boot + 128 * MIB, 40);
    let back = c.mem_to(VM_T, boot, 600_000, false);
    c.check("b3 timings: the guest is up and resizes", created == Some(Status::Ok) && resumed == Some(Status::Ok) && warm.is_some() && back);
    let mut ok = true;
    for gib in [1u64, 4, 16] {
        let to = boot + (gib << 30);
        if to > possible {
            println!("CTL|INFO: b3: +{} GiB is above possible ({} MiB): skipped", gib, possible / MIB);
            continue;
        }
        c.sleep_ns(5_000 * MS);
        let t = c.now_ns();
        let up = c.mem_to(VM_T, to, 1_800_000, true);
        let up_ms = (c.now_ns() - t) / MS;
        c.sleep_ns(10_000 * MS);
        let t = c.now_ns();
        let down = c.mem_to(VM_T, boot, 1_800_000, true);
        let down_ms = (c.now_ns() - t) / MS;
        println!(
            "CTL|RESULT b3 time +{} GiB: up {} ms ({}), down {} ms ({}) — SET_MEM_MAX to MEM_DONE, controller clock, QEMU TCG emulation, not hardware",
            gib,
            up_ms,
            if up { "OK" } else { "FAILED" },
            down_ms,
            if down { "OK" } else { "FAILED" }
        );
        ok &= up && down;
    }
    c.check("b3 timings: +1, +4, +16 GiB and back, each over with MEM_DONE OK", ok);
    let d = c.status(VM_T, Command::Destroy);
    let settled = c.settled(free0, 120_000);
    c.check("b3 timings: the VM destroyed, the pool whole again", d == Some(Status::Ok) && settled.is_some_and(|n| n.committed_bytes == 0));
}

/// Gap 4.3: a VM created with a large boot RAM (`boot`; above 3 GiB the rest is at 4 GiB) boots with all of it
/// — the guest's agent compares what Linux sees with it and writes the RAM from 4 GiB (`B3G[m0] BOOTRAM`,
/// scripts/m1/steps/b3_big.json) — and virtio-mem works on top: up to `possible`, back, half way, back.
fn big_boot(c: &mut Ctl, boot: u64, possible: u64, free0: u64) {
    let created = c.create_mem(VM_B, MODE_LOAD, boot, possible);
    let resumed = c.status(VM_B, Command::Resume);
    let s0 = c.vm(VM_B);
    println!(
        "CTL|INFO: b3 big: VM {} created {:?}, resumed {:?}: RAM {:?} MiB, ceiling {:?} MiB, possible {:?} MiB",
        VM_B,
        created,
        resumed,
        s0.map(|v| v.mem_ram_bytes / MIB),
        s0.map(|v| v.mem_max_bytes / MIB),
        s0.map(|v| v.mem_possible_bytes / MIB)
    );
    c.check(
        "b3 big: a VM with virtio-mem is created with the large boot RAM and starts",
        created == Some(Status::Ok)
            && resumed == Some(Status::Ok)
            && s0.is_some_and(|v| v.mem_max_bytes == boot && v.mem_possible_bytes == possible && v.mem_ram_bytes <= boot),
    );
    if possible <= boot {
        let d = c.status(VM_B, Command::Destroy);
        let settled = c.settled(free0, 120_000);
        c.check("b3 big: the VM destroyed, the pool whole again", d == Some(Status::Ok) && settled.is_some_and(|n| n.committed_bytes == 0));
        return;
    }
    let mid = (boot + (possible - boot) / 2) / CHUNK_BYTES * CHUNK_BYTES;
    // the first change waits for the guest's driver (and the agent's BOOTRAM check, up to 1 GiB written)
    let t0 = c.now_ns();
    let first = c.first_mem(VM_B, possible, 60);
    let up = c.vm(VM_B);
    println!(
        "CTL|INFO: b3 big: grown to {} MiB {} ms after RESUME ({:?} attempts): RAM {:?} MiB",
        possible / MIB,
        (c.now_ns() - t0) / MS,
        first,
        up.map(|v| v.mem_ram_bytes / MIB)
    );
    // the agent writes and reads back its RAM from 4 GiB (BOOTRAM: under TCG ~10 s per GiB) and uses the new
    // memory (USE): let it finish before the shrink (it holds nearly all the guest's memory meanwhile)
    let high_gib = boot.saturating_sub(3 << 30) >> 30;
    c.sleep_ns((20_000 + 25_000 * high_gib) * MS);
    let mut steps = first.is_some() && up.is_some_and(|v| v.mem_ram_bytes == possible);
    steps &= c.mem_to(VM_B, boot, 1_200_000, false);
    steps &= c.mem_to(VM_B, mid, 1_200_000, false);
    c.sleep_ns(10_000 * MS);
    steps &= c.mem_to(VM_B, boot, 1_200_000, false);
    // the agent's MEMTOTAL / MEMDRIFT lines reach the console before it goes
    c.sleep_ns(15_000 * MS);
    c.check(
        "b3 big: SET_MEM_MAX on the guest booted with the large RAM: up to possible, back, half way, back, each over with MEM_DONE OK and the RAM held = the target",
        steps,
    );
    let d = c.status(VM_B, Command::Destroy);
    let settled = c.settled(free0, 120_000);
    println!(
        "CTL|RESULT b3 big: boot {} MiB, possible {} MiB; destroyed {:?}; pool free {} MiB -> {:?} MiB, committed {:?} (QEMU TCG, not hardware)",
        boot / MIB,
        possible / MIB,
        d,
        free0 >> 20,
        settled.map(|n| n.pool_free_bytes >> 20),
        settled.map(|n| n.committed_bytes)
    );
    c.check("b3 big: the VM destroyed, the pool whole again", d == Some(Status::Ok) && settled.is_some_and(|n| n.committed_bytes == 0));
}

/// Script 3 (gap 4.3): large RAM on the VMMs without virtio-mem (above 3 GiB of it at 4 GiB).
fn plain_big(c: &mut Ctl, plain: u64, smp: u64, free0: u64) {
    if plain != 0 {
        let created = c.create_plain(VM_P, IMAGE_VMM, plain, 1);
        let resumed = c.status(VM_P, Command::Resume);
        let s0 = c.vm(VM_P);
        println!("CTL|INFO: b3 plain: VM {} on the plain VMM, {} MiB: created {:?}, resumed {:?}; STATS RAM {:?} MiB, ceiling {:?} MiB",
                 VM_P, plain / MIB, created, resumed, s0.map(|v| v.mem_ram_bytes / MIB), s0.map(|v| v.mem_max_bytes / MIB));
        c.check(
            "b3 plain: a VM on the plain VMM image is created with the large RAM and starts",
            created == Some(Status::Ok) && resumed == Some(Status::Ok) && s0.is_some_and(|v| v.mem_max_bytes == plain),
        );
        // the guest's init prints its RAM check before it starts the power button helper
        let t0 = c.now_ns();
        let p = c.press_until_done(VM_P, PowerAction::AcpiButton, 0, 5_000, 2_400_000);
        let v = c.vm(VM_P);
        println!(
            "CTL|RESULT b3 plain: VM {} ({} MiB) powered off by the ACPI button {} ms after RESUME ({} presses, {} undelivered, POWER_DONE {:?}); STATS RAM {:?} MiB, {:?} (QEMU TCG, not hardware)",
            VM_P, plain / MIB, (c.now_ns() - t0) / MS, p.presses, p.undelivered, p.done,
            v.map(|v| v.mem_ram_bytes / MIB), v.map(|v| (v.state, v.stop_reason))
        );
        c.check(
            "b3 plain: its guest comes up and powers off on the ACPI button, POWER_DONE says so",
            p.done == Some(StopReason::GuestPoweroff.wire() as u16)
                && v.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::GuestPoweroff),
        );
        let d = c.status(VM_P, Command::Destroy);
        let settled = c.settled(free0, 120_000);
        c.check("b3 plain: the VM destroyed, the pool whole again", d == Some(Status::Ok) && settled.is_some_and(|n| n.committed_bytes == 0));
    }
    if smp != 0 {
        let created = c.create_plain(VM_Q, IMAGE_VMM_SMP, smp, 2);
        let resumed = c.status(VM_Q, Command::Resume);
        let s0 = c.vm(VM_Q);
        println!("CTL|INFO: b3 plain: VM {} on the SMP VMM (2 vCPUs possible), {} MiB: created {:?}, resumed {:?}; STATS RAM {:?} MiB, ceiling {:?} MiB",
                 VM_Q, smp / MIB, created, resumed, s0.map(|v| v.mem_ram_bytes / MIB), s0.map(|v| v.mem_max_bytes / MIB));
        c.check(
            "b3 plain: a VM on the SMP VMM image is created with the large RAM and starts",
            created == Some(Status::Ok) && resumed == Some(Status::Ok) && s0.is_some_and(|v| v.mem_max_bytes == smp),
        );
        // answered once the guest's agent (started after the RAM check) runs both CPUs
        let t0 = c.now_ns();
        let st = c.status(VM_Q, Command::SetVcpus { vcpu_online: 2 });
        let mut done = None;
        while done.is_none() && (c.now_ns() - t0) / MS <= 2_400_000 {
            if let Some(Response { body: Body::Events(page), .. }) = c.cmd(0, Command::Event) {
                for e in page.as_slice() {
                    if e.vm_id == VM_Q && e.kind == EventKind::VcpusDone {
                        done = Some(e.arg);
                    } else {
                        println!("CTL|INFO: b3 plain: event {:?} for VM {} (code {}, arg {})", e.kind, e.vm_id, e.code, e.arg);
                    }
                }
            }
            c.sleep_ns(500 * MS);
        }
        let v = c.vm(VM_Q);
        println!(
            "CTL|RESULT b3 plain: VM {} ({} MiB, SMP VMM) SET_VCPUS 1 -> 2: {:?}, VCPUS_DONE {:?} {} ms after RESUME; STATS RAM {:?} MiB, vCPUs {:?}, {:?} (QEMU TCG, not hardware)",
            VM_Q, smp / MIB, st, done, (c.now_ns() - t0) / MS,
            v.map(|v| v.mem_ram_bytes / MIB), v.map(|v| v.vcpu_online), v.map(|v| v.state)
        );
        c.check(
            "b3 plain: its guest comes up and takes a second vCPU (SET_VCPUS, VCPUS_DONE)",
            st == Some(Status::Ok)
                && done == Some(2)
                && v.is_some_and(|v| v.state == VmState::Running && v.vcpu_online == 2 && v.mem_ram_bytes == smp),
        );
        let d = c.status(VM_Q, Command::Destroy);
        let settled = c.settled(free0, 120_000);
        c.check("b3 plain: the SMP VM destroyed, the pool whole again", d == Some(Status::Ok) && settled.is_some_and(|n| n.committed_bytes == 0));
    }
}
