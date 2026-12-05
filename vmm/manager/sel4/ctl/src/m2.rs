// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm M2: the controller's resize script — vCPUs of a running guest switched on and off with
//! `SET_VCPUS` (uno-ctl 1.1), seen only through the protocol. What the guest itself sees (nproc, a
//! load with a checksum on every online CPU) its agent prints on the console as `UNO_M2 ...`
//! lines, which the stand's step file (scripts/m1/steps/m2.json) follows; the order is fixed by
//! the protocol: the guest's line comes before the manager's `VCPUS_DONE` event.
use uno_ctl::{EventKind, Hello};

use super::*;

/// Ids of the test VMs.
const VM_A: u64 = 50;
const VM_B: u64 = 51;
const VM_RAM: u64 = 256 << 20;
/// The whole VM gets one core's worth per period: quota / online per vCPU.
const QUOTA_US: u32 = 100_000;
const PERIOD_US: u32 = 100_000;

impl Ctl {
    fn create_smp(&mut self, vm_id: u64, online: u16, possible: u16) -> Option<Response> {
        self.cmd(
            vm_id,
            Command::Create(Create {
                tenant: 2,
                mem_max_bytes: VM_RAM,
                mem_possible_bytes: VM_RAM,
                budget: Budget { quota_us: QUOTA_US, period_us: PERIOD_US },
                vcpu_online: online,
                vcpu_possible: possible,
                boot_mode: BootMode::Boot,
                disk_ring: (vm_id % 1000) as u32,
                net_ring: RING_NONE,
                disk2_ring: RING_NONE,
                boot_arg: IMAGE_VMM_SMP,
                guest_mac: [2, 0, 0, 0, 1, vm_id as u8],
                guest_ip4: [10, 0, 1, vm_id as u8],
                pci_dev: 0,
                console_ring: 0,
                cpu_profile: 0,
                wall_clock_ns: 0,
            }),
        )
    }

    /// Poll `EVENT` until `VCPUS_DONE` for `vm_id` comes; its `arg` (vCPUs online), or `None`.
    /// Other events are printed (a crash would be one).
    fn wait_vcpus(&mut self, vm_id: u64, timeout_ms: u64) -> Option<u64> {
        let mut waited = 0;
        while waited <= timeout_ms {
            if let Some(Response { body: Body::Events(page), .. }) = self.cmd(0, Command::Event) {
                for e in page.as_slice() {
                    if e.vm_id == vm_id && e.kind == EventKind::VcpusDone {
                        return Some(e.arg);
                    }
                    println!("CTL|INFO: m2: event {:?} for VM {} (code {}, arg {})", e.kind, e.vm_id, e.code, e.arg);
                }
            }
            self.sleep_ns(100 * MS);
            waited += 100;
        }
        None
    }

    /// One `SET_VCPUS` to the end: the command, the event, the VM's statistics. Prints the time
    /// from the command to the event (controller clock; QEMU TCG, not hardware).
    fn set_vcpus(&mut self, vm_id: u64, n: u16, timeout_ms: u64, quiet: bool) -> bool {
        let before = self.vm(vm_id);
        let t0 = self.now_ns();
        let st = self.status(vm_id, Command::SetVcpus { vcpu_online: n });
        let during = self.vm(vm_id);
        let down = before.is_some_and(|v| n < v.vcpu_online);
        // while a down is under way the leaving vCPUs keep the old budget: SET_BUDGET must wait
        let busy = if down {
            self.status(vm_id, Command::SetBudget(Budget { quota_us: QUOTA_US, period_us: PERIOD_US }))
        } else {
            None
        };
        let done = self.wait_vcpus(vm_id, timeout_ms);
        let ms = (self.now_ns() - t0) / MS;
        let after = self.vm(vm_id);
        let ok = st == Some(Status::Ok)
            && done == Some(u64::from(n))
            && during.is_some_and(|v| v.vcpu_target == n && v.vcpu_online == if down { before.map_or(0, |b| b.vcpu_online) } else { n })
            && (!down || busy == Some(Status::Busy))
            && after.is_some_and(|v| v.vcpu_online == n && v.vcpu_target == n && v.state == VmState::Running);
        if !quiet || !ok {
            println!(
                "CTL|RESULT m2 SET_VCPUS {} -> {}: {:?}, VCPUS_DONE {:?} after {} ms (QEMU TCG, not hardware); during: online {:?} target {:?}{}; after: {:?}",
                before.map_or(0, |v| v.vcpu_online),
                n,
                st,
                done,
                ms,
                during.map(|v| v.vcpu_online),
                during.map(|v| v.vcpu_target),
                if down { if busy == Some(Status::Busy) { ", SET_BUDGET meanwhile: Busy" } else { ", SET_BUDGET meanwhile: NOT Busy" } } else { "" },
                after.map(|v| (v.state, v.vcpu_online, v.vcpu_target, v.cpu_consumed_us))
            );
        }
        ok
    }
}

pub fn run(c: &mut Ctl) {
    let possible = c.cfg.m2_possible.clamp(2, 8) as u16;
    // ---- the manager says it can
    let hello = c.cmd(0, Command::Hello);
    let Some(node0) = c.node() else {
        c.check("m2: the manager answers", false);
        return;
    };
    let free0 = node0.pool_free_bytes;
    let feat = matches!(hello, Some(Response { status: Status::Ok, body: Body::Hello(Hello { features, max_vcpus, .. }), .. })
        if features & FEATURE_SET_VCPUS != 0 && max_vcpus >= possible);
    println!("CTL|INFO: m2: HELLO {:?}; pool {} MiB free", hello.map(|r| r.body), free0 >> 20);
    c.check("m2: HELLO announces SET_VCPUS and enough vCPUs", feat);

    // ---- a guest with `possible` vCPUs, 1 online at boot
    let t0 = c.now_ns();
    let created = c.create_smp(VM_A, 1, possible).map(|r| r.status);
    let s0 = c.vm(VM_A);
    let resumed = c.status(VM_A, Command::Resume);
    println!(
        "CTL|INFO: m2: VM {} created {:?} ({:?}), resumed {:?}",
        VM_A,
        created,
        s0.map(|v| (v.vcpu_online, v.vcpu_target, v.vcpu_possible, v.mem_meta_bytes >> 20)),
        resumed
    );
    let mut ok = created == Some(Status::Ok)
        && resumed == Some(Status::Ok)
        && s0.is_some_and(|v| v.vcpu_online == 1 && v.vcpu_target == 1 && v.vcpu_possible == possible);
    // refusals: above possible (the parser takes 1..64); the VM does not notice
    let over = c.cmd(VM_A, Command::SetVcpus { vcpu_online: possible + 1 });
    ok &= matches!(over, Some(Response { status: Status::InvalidArg, detail, .. }) if detail == Field::VcpuOnline.wire());
    c.check("m2: a VM with several possible vCPUs is created and boots; SET_VCPUS above possible is refused", ok);

    // ---- 1 -> 2 (the first one waits for the guest to boot), 2 -> 4, 4 -> 2, 2 -> 1
    let first = c.set_vcpus(VM_A, 2, 900_000, false);
    println!("CTL|INFO: m2: guest up and running 2 vCPUs {} ms after CREATE", (c.now_ns() - t0) / MS);
    let mut steps = first;
    for n in [possible, 2, 1] {
        steps &= c.set_vcpus(VM_A, n, 180_000, false);
    }
    c.check("m2: SET_VCPUS 1 -> 2 -> 4 -> 2 -> 1, each confirmed by the guest and the event", steps);

    // ---- cycles: up to 2 (every tenth time to all `possible`) and back to 1; the accounting is
    // the same after every cycle
    let base = c.node();
    let mut cycles = 0u64;
    let mut same = true;
    let tc = c.now_ns();
    for i in 0..c.cfg.m2_cycles {
        let up = if i % 10 == 9 { possible } else { 2 };
        if !c.set_vcpus(VM_A, up, 180_000, true) || !c.set_vcpus(VM_A, 1, 180_000, true) {
            println!("CTL|INFO: m2: cycle {} failed", i);
            break;
        }
        let n = c.node();
        if n.map(|n| (n.pool_free_bytes, n.cpu_committed_ppm)) != base.map(|n| (n.pool_free_bytes, n.cpu_committed_ppm)) {
            same = false;
            println!("CTL|INFO: m2: cycle {}: node {:?}, was {:?}", i, n, base);
        }
        cycles += 1;
        if cycles % 10 == 0 {
            println!("CTL|INFO: m2: {} cycles in {} ms", cycles, (c.now_ns() - tc) / MS);
        }
    }
    println!(
        "CTL|RESULT m2 cycles: {} of {} (up to 2, every tenth to {}, and back to 1) in {} ms (QEMU TCG); node accounting {}",
        cycles,
        c.cfg.m2_cycles,
        possible,
        (c.now_ns() - tc) / MS,
        if same { "unchanged after every cycle" } else { "CHANGED" }
    );
    c.check("m2: up/down cycles, the accounting back where it was after each", cycles == c.cfg.m2_cycles && same);

    // let the guest's console catch up (its printk prints after the agent's confirmation at times)
    c.sleep_ns(3_000 * MS);
    // ---- destroy with parked vCPUs (VM A: 1 of `possible` online) and in the middle of a down
    // (VM B: all online at boot, SET_VCPUS 1 and DESTROY before the guest answers)
    let b_created = c.create_smp(VM_B, possible, possible).map(|r| r.status);
    let b_resumed = c.status(VM_B, Command::Resume);
    c.sleep_ns(2_000 * MS);
    let b_down = c.status(VM_B, Command::SetVcpus { vcpu_online: 1 });
    let b_mid = c.vm(VM_B);
    let mid_node = c.node();
    let d_a = c.status(VM_A, Command::Destroy);
    let d_b = c.status(VM_B, Command::Destroy);
    let settled = c.settled(free0, 30_000);
    println!(
        "CTL|RESULT m2 destroy: VM {} with parked vCPUs -> {:?}; VM {} created {:?} resumed {:?}, SET_VCPUS 1 {:?} (online {:?}, target {:?}), cpu committed {:?} ppm -> {:?}; pool free {} MiB -> {:?} MiB",
        VM_A,
        d_a,
        VM_B,
        b_created,
        b_resumed,
        b_down,
        b_mid.map(|v| v.vcpu_online),
        b_mid.map(|v| v.vcpu_target),
        mid_node.map(|n| n.cpu_committed_ppm),
        settled.map(|n| n.cpu_committed_ppm),
        free0 >> 20,
        settled.map(|n| n.pool_free_bytes >> 20)
    );
    c.check(
        "m2: VMs destroyed with parked vCPUs and in the middle of SET_VCPUS leave nothing behind",
        d_a == Some(Status::Ok)
            && b_created == Some(Status::Ok)
            && b_down == Some(Status::Ok)
            && b_mid.is_some_and(|v| v.vcpu_online == possible && v.vcpu_target == 1)
            && d_b == Some(Status::Ok)
            && settled.is_some_and(|n| n.cpu_committed_ppm == 0 && n.vms_quarantined == 0),
    );
}
