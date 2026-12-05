// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm V13: the controller's uno-ctl 1.3 script (docs/V13_VMM_REPORT.md §2.7) — the four
//! features of 1.3 on real VMs, seen only through the protocol: a console ring the manager reads
//! (the guest's lines reach the log as `VM<slot>| ...`, which scripts/m1/steps/ctl13.json
//! follows), `SET_GUEST_ADDR`, `POWER` with both actions and with a grace period that runs out,
//! and a CPU profile the VMM refuses. The script runs after the M1 script (suite bit 3) and only
//! exercises what `HELLO` announces; a feature that is not announced is reported as `SKIP`.
use uno_ctl::{EventRecord, CPU_REFUSED_UNKNOWN, POWER_DONE_UNDELIVERED};

use super::*;

/// Ids of the test VMs: A has the console ring and gets the ACPI button, B gets Ctrl+Alt+Del, C
/// is the guest that ignores the button (grace), D asks for a CPU profile nobody has.
const VM_A: u64 = 60;
const VM_B: u64 = 61;
const VM_C: u64 = 62;
const VM_D: u64 = 63;
/// `boot_arg` bit 8: the guest's init does not start the power button helper (manager/sys/guest_init).
const DEAF: u64 = 1 << 8;
/// A profile hash no VMM knows.
const BOGUS_PROFILE: u64 = 0x5649_3344_4445_4131;
const CONSOLE_WINDOW: u32 = 40;
/// A Linux boot on the emulator, with margin.
const BOOT_MS: u64 = 900_000;
/// A press that the booting guest lost is repeated after this long.
const PRESS_EVERY_MS: u64 = 5_000;
const GRACE_MS: u32 = 20_000;

/// What pressing the button until `POWER_DONE` came to.
pub(super) struct Pressed {
    pub(super) presses: u32,
    /// `POWER_DONE` 0: the VMM could not deliver the press (the guest was still booting).
    pub(super) undelivered: u32,
    /// `POWER_DONE` with a stop reason.
    pub(super) done: Option<u16>,
    /// `STATS.power_pending` showed the action after the first press.
    pub(super) pending_seen: bool,
    pub(super) ms: u64,
}

impl Ctl {
    fn create13(&mut self, vm_id: u64, boot_arg: u64, console_ring: u32, cpu_profile: u64) -> Option<Response> {
        self.cmd(
            vm_id,
            Command::Create(Create {
                tenant: 3,
                mem_max_bytes: VM_RAM_BYTES,
                mem_possible_bytes: VM_RAM_BYTES,
                budget: Budget { quota_us: 10_000, period_us: 10_000 },
                vcpu_online: 1,
                vcpu_possible: 1,
                boot_mode: BootMode::Boot,
                disk_ring: (vm_id % 1000) as u32,
                net_ring: RING_NONE,
                disk2_ring: RING_NONE,
                boot_arg,
                guest_mac: [2, 0, 0, 0, 0, vm_id as u8],
                guest_ip4: [10, 0, 0, vm_id as u8],
                pci_dev: 0,
                console_ring,
                cpu_profile,
                wall_clock_ns: 0,
            }),
        )
    }

    /// The `POWER_DONE` of `vm_id` in the next page of events, if any (other records are dropped:
    /// nothing else is waited for meanwhile).
    fn power_done(&mut self, vm_id: u64) -> Option<EventRecord> {
        match self.cmd(0, Command::Event) {
            Some(Response { body: Body::Events(page), .. }) => {
                page.as_slice().iter().find(|e| e.vm_id == vm_id && e.kind == EventKind::PowerDone).copied()
            }
            _ => None,
        }
    }

    /// Press the button until `POWER_DONE` says the VM stopped (or that its grace ran out). A guest
    /// that is still booting loses the press — the GED pin or IRQ 1 is masked, the i8042 has no
    /// driver — and the VMM says so (`POWER_DONE` 0), or the guest's driver is not bound yet and
    /// nothing happens: the press is repeated every `every_ms`, bounded by `timeout_ms`.
    pub(super) fn press_until_done(&mut self, vm_id: u64, action: PowerAction, grace_ms: u32, every_ms: u64, timeout_ms: u64) -> Pressed {
        let t0 = self.now_ns();
        let mut p = Pressed { presses: 0, undelivered: 0, done: None, pending_seen: false, ms: 0 };
        let mut since_press = every_ms;
        while p.done.is_none() && p.ms <= timeout_ms {
            if since_press >= every_ms {
                let r = self.status(vm_id, Command::Power { action, grace_ms });
                p.presses += 1;
                since_press = 0;
                if r != Some(Status::Ok) {
                    println!("CTL|INFO: v13: POWER {:?} of vm {}: {:?}", action, vm_id, r);
                    break;
                }
                if p.presses == 1 {
                    p.pending_seen = self.vm(vm_id).is_some_and(|v| v.power_pending == Some(action));
                }
            }
            self.sleep_ns(500 * MS);
            since_press += 500;
            p.ms = (self.now_ns() - t0) / MS;
            if let Some(e) = self.power_done(vm_id) {
                if e.code == POWER_DONE_UNDELIVERED {
                    p.undelivered += 1;
                } else {
                    p.done = Some(e.code);
                }
            }
        }
        p
    }

    fn skip(&mut self, name: &str, why: &str) {
        println!("CTL|TEST {}: SKIP ({})", name, why);
    }
}

pub(super) fn run(c: &mut Ctl) {
    let Some(Response { body: Body::Hello(h), .. }) = c.cmd(0, Command::Hello) else {
        println!("CTL|FAIL: v13: the manager does not answer HELLO");
        c.failed += 1;
        return;
    };
    let f = h.features;
    let Some(node0) = c.node() else {
        println!("CTL|FAIL: v13: the manager does not answer STATS");
        c.failed += 1;
        return;
    };
    let free0 = node0.pool_free_bytes;
    let has = |bit: u64| if f & bit != 0 { "yes" } else { "no" };
    println!(
        "CTL|INFO: v13: features {:#x}: POWER {}, GUEST_ADDR {}, CONSOLE_RING {}, CPU_PROFILE {}",
        f,
        has(FEATURE_POWER),
        has(FEATURE_GUEST_ADDR),
        has(FEATURE_CONSOLE_RING),
        has(FEATURE_CPU_PROFILE)
    );
    const V13: u64 = FEATURE_POWER | FEATURE_GUEST_ADDR | FEATURE_CONSOLE_RING | FEATURE_CPU_PROFILE;
    c.check("v13: HELLO announces POWER, GUEST_ADDR, CONSOLE_RING and CPU_PROFILE", f & V13 == V13);
    if c.cfg.vm == 0 {
        println!("CTL|INFO: v13: this stand boots no VMs (ctl vm=0): nothing to test");
        return;
    }

    // ---- A (console ring) and B boot; the manager reads A's ring and prints the guest's lines
    let con = if f & FEATURE_CONSOLE_RING != 0 { CONSOLE_RING_PRESENT | CONSOLE_WINDOW } else { 0 };
    let a = c.create13(VM_A, IMAGE_VMM, con, 0).map(|r| r.status);
    let a_run = c.status(VM_A, Command::Resume);
    let a0 = c.vm(VM_A);
    let b = c.create13(VM_B, IMAGE_VMM, 0, 0).map(|r| r.status);
    let b_run = c.status(VM_B, Command::Resume);
    println!(
        "CTL|INFO: v13: vm {} (console ring {:#x}) created {:?}, resumed {:?}, STATS {:?}; vm {} created {:?}, resumed {:?}",
        VM_A,
        con,
        a,
        a_run,
        a0.map(|v| (v.state, v.console_ring)),
        VM_B,
        b,
        b_run
    );
    c.check(
        "v13: VMs with and without a console ring are created and run",
        a == Some(Status::Ok)
            && a_run == Some(Status::Ok)
            && b == Some(Status::Ok)
            && b_run == Some(Status::Ok)
            && a0.is_some_and(|v| v.state == VmState::Running && v.console_ring == con),
    );
    if con == 0 {
        c.skip("v13: the console ring", "CONSOLE_RING not announced");
    }

    // ---- SET_GUEST_ADDR on the running A: both addresses, half of them, a multicast MAC
    if f & FEATURE_GUEST_ADDR != 0 {
        let set = c.status(VM_A, Command::SetGuestAddr { guest_mac: [2, 0, 0, 0, 0, 0xA0], guest_ip4: [10, 0, 0, 160] });
        let s1 = c.vm(VM_A);
        let half = c.status(VM_A, Command::SetGuestAddr { guest_mac: [0; 6], guest_ip4: [10, 0, 0, 160] });
        let s2 = c.vm(VM_A);
        let bad = c
            .cmd(VM_A, Command::SetGuestAddr { guest_mac: [1, 0, 0, 0, 0, 1], guest_ip4: [10, 0, 0, 160] })
            .map(|r| (r.status, r.detail));
        let gone = c.status(99, Command::SetGuestAddr { guest_mac: [2, 0, 0, 0, 0, 99], guest_ip4: [10, 0, 0, 99] });
        println!(
            "CTL|INFO: v13: SET_GUEST_ADDR {:?} -> {:?}; zero MAC {:?} -> {:?}; multicast MAC {:?}; no such VM {:?}",
            set,
            s1.map(|v| (v.guest_mac, v.guest_ip4)),
            half,
            s2.map(|v| (v.guest_mac, v.guest_ip4)),
            bad,
            gone
        );
        c.check(
            "v13: SET_GUEST_ADDR takes both addresses, then half of them, refuses a multicast MAC",
            set == Some(Status::Ok)
                && s1.is_some_and(|v| v.guest_mac == [2, 0, 0, 0, 0, 0xA0] && v.guest_ip4 == [10, 0, 0, 160])
                && half == Some(Status::Ok)
                && s2.is_some_and(|v| v.guest_mac == [0; 6] && v.guest_ip4 == [10, 0, 0, 160])
                && bad == Some((Status::InvalidArg, Field::GuestMac.wire()))
                && gone == Some(Status::NoSuchVm),
        );
    } else {
        c.skip("v13: SET_GUEST_ADDR", "GUEST_ADDR not announced");
    }

    // ---- POWER: the ACPI button on A, Ctrl+Alt+Del on B, the grace on the deaf C
    if f & FEATURE_POWER != 0 {
        let p = c.press_until_done(VM_A, PowerAction::AcpiButton, 0, PRESS_EVERY_MS, BOOT_MS);
        let va = c.vm(VM_A);
        println!(
            "CTL|RESULT v13 POWER 1 (ACPI button) on vm {}: {} presses, {} undelivered, POWER_DONE {:?} after {} ms; STATS {:?}",
            VM_A,
            p.presses,
            p.undelivered,
            p.done,
            p.ms,
            va.map(|v| (v.state, v.stop_reason, v.power_pending))
        );
        c.check(
            "v13: the ACPI power button powers the guest off, POWER_DONE says so",
            p.done == Some(StopReason::GuestPoweroff.wire() as u16)
                && p.pending_seen
                && va.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::GuestPoweroff && v.power_pending.is_none()),
        );

        let p = c.press_until_done(VM_B, PowerAction::CtrlAltDel, 0, PRESS_EVERY_MS, BOOT_MS);
        let vb = c.vm(VM_B);
        println!(
            "CTL|RESULT v13 POWER 2 (Ctrl+Alt+Del) on vm {}: {} presses, {} undelivered, POWER_DONE {:?} after {} ms; STATS {:?}",
            VM_B,
            p.presses,
            p.undelivered,
            p.done,
            p.ms,
            vb.map(|v| (v.state, v.stop_reason, v.power_pending))
        );
        c.check(
            "v13: Ctrl+Alt+Del on the keyboard controller reboots the guest, POWER_DONE says so",
            p.done == Some(StopReason::GuestReboot.wire() as u16)
                && vb.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::GuestReboot),
        );
        let _ = c.status(VM_A, Command::Destroy);
        let _ = c.status(VM_B, Command::Destroy);
        let settled = c.settled(free0, 30_000);
        c.check("v13: the two VMs are destroyed, the pool is back", settled.is_some());

        // C ignores the button (its init does not start the helper): one press with a grace, no more
        let cc = c.create13(VM_C, IMAGE_VMM | DEAF, 0, 0).map(|r| r.status);
        let c_run = c.status(VM_C, Command::Resume);
        let p = c.press_until_done(VM_C, PowerAction::AcpiButton, GRACE_MS, u64::MAX, u64::from(GRACE_MS) + 60_000);
        let vc = c.vm(VM_C);
        println!(
            "CTL|RESULT v13 POWER 1 with a {} ms grace on the deaf vm {} (created {:?}, resumed {:?}): POWER_DONE {:?} after {} ms, pending seen {}; STATS {:?}",
            GRACE_MS,
            VM_C,
            cc,
            c_run,
            p.done,
            p.ms,
            p.pending_seen,
            vc.map(|v| (v.state, v.stop_reason, v.power_pending))
        );
        c.check(
            "v13: a guest that ignores the button is stopped when the grace runs out (POWER_FORCED)",
            cc == Some(Status::Ok)
                && c_run == Some(Status::Ok)
                && p.done == Some(StopReason::PowerForced.wire() as u16)
                && p.pending_seen
                && p.ms >= u64::from(GRACE_MS)
                && vc.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::PowerForced && v.power_pending.is_none()),
        );
        let _ = c.status(VM_C, Command::Destroy);
    } else {
        c.skip("v13: POWER", "POWER not announced");
        let _ = c.status(VM_A, Command::Destroy);
        let _ = c.status(VM_B, Command::Destroy);
    }

    // ---- D: a CPU profile no VMM knows is refused at start, with the reason's class
    if f & FEATURE_CPU_PROFILE != 0 {
        let d = c.create13(VM_D, IMAGE_VMM, 0, BOGUS_PROFILE).map(|r| r.status);
        let d_run = c.status(VM_D, Command::Resume);
        let crashed = c.wait_event(VM_D, EventKind::VmCrashed, 120_000, 200);
        let vd = c.vm(VM_D);
        println!(
            "CTL|RESULT v13 cpu_profile {:#x} on vm {}: created {:?}, resumed {:?}, VM_CRASHED {}; STATS {:?}",
            BOGUS_PROFILE,
            VM_D,
            d,
            d_run,
            crashed,
            vd.map(|v| (v.state, v.stop_reason, v.stop_arg, v.cpu_profile))
        );
        c.check(
            "v13: a CPU profile the VMM does not know stops the VM with CPU_PROFILE and says why",
            d == Some(Status::Ok)
                && d_run == Some(Status::Ok)
                && crashed
                && vd.is_some_and(|v| v.state == VmState::Stopped
                    && v.stop_reason == StopReason::CpuProfile
                    && v.stop_arg >> 56 == u64::from(CPU_REFUSED_UNKNOWN)
                    && v.cpu_profile == BOGUS_PROFILE),
        );
        let _ = c.status(VM_D, Command::Destroy);
    } else {
        c.skip("v13: CREATE.cpu_profile", "CPU_PROFILE not announced");
    }

    let settled = c.settled(free0, 30_000);
    c.check("v13: nothing left behind", settled.is_some());
}
