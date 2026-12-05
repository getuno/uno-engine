// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-ctl 1.3 in the manager model: `POWER`, `SET_GUEST_ADDR`, the console ring, the CPU profile and
//! its refusal. The model backend plays the VMM; on seL4 none of these has a VMM side yet, so the
//! manager there answers `NOT_IMPLEMENTED` (checked by `lifecycle::reserved_commands_...` and the
//! uno-ctl controller on the stand).

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

fn small_world() -> World<'static> {
    world(Config::new(1024, 4))
}

fn restore(lazy: bool) -> Command {
    Command::Restore(Restore::plain(lazy, 0x51))
}

fn power(action: PowerAction, grace_ms: u32) -> Command {
    Command::Power { action, grace_ms }
}

/// Create VM `id` (ring set `n`) and drive it into `state`.
fn vm_in(w: &mut World, id: u64, n: u32, state: VmState) {
    let mut c = create_spec(n, 16, 1);
    if state == VmState::Restoring {
        c.boot_mode = BootMode::Snapshot;
        c.boot_arg = 0;
    }
    w.ok(id, Command::Create(c));
    match state {
        VmState::Created => {}
        VmState::Restoring => {
            w.ok(id, restore(true));
        }
        _ => {
            w.ok(id, Command::Resume);
            match state {
                VmState::Paused => {
                    w.ok(id, Command::Pause);
                }
                VmState::Snapshotting => {
                    let s = Snapshot { resume_after: false, incremental: false, snapshot_handle: 9, parent_handle: 0 };
                    w.ok(id, Command::Snapshot(s));
                }
                VmState::Stopped => w.report(id, VmmReport::GuestPoweroff).unwrap(),
                _ => {}
            }
        }
    }
    assert_eq!(w.state(id), Some(state));
}

fn last_cmd(w: &World, vm_id: u64) -> Option<VmmCmd> {
    w.m.backend().vms[&w.slot(vm_id)].cmds.last().copied()
}

fn events_of(w: &mut World, vm_id: u64) -> Vec<(EventKind, u16, u64)> {
    w.events().into_iter().filter(|e| e.vm_id == vm_id).map(|e| (e.kind, e.code, e.arg)).collect()
}

#[test]
fn hello_announces_the_1_3_features_of_the_backend() {
    let mut w = small_world();
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    let all = FEATURE_POWER | FEATURE_GUEST_ADDR | FEATURE_CONSOLE_RING | FEATURE_CPU_PROFILE;
    assert_eq!(h.features & all, all);
    // a backend that says more than this version knows is not believed
    w.m.backend_mut().features = u64::MAX;
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    assert_eq!(h.features, FEATURES_KNOWN);
}

/// POWER in every state (UNO_CTL §6): a guest that runs or is paused gets the button; a VM that is
/// being restored or snapshotted is busy; one that never ran or has stopped has nobody to ask.
#[test]
fn power_in_every_state() {
    use uno_ctl::Status::{BadState, Busy, Ok as Good};
    use uno_ctl::VmState::*;
    for (state, status) in
        [(Created, BadState), (Restoring, Busy), (Running, Good), (Paused, Good), (Snapshotting, Busy), (Stopped, BadState)]
    {
        let mut w = small_world();
        let before = w.m.accounting();
        vm_in(&mut w, 5, 0, state);
        let calls = w.m.backend().vms[&w.slot(5)].cmds.len();
        let rsp = w.call(5, power(PowerAction::AcpiButton, 1_000));
        assert_eq!(rsp.status, status, "POWER in {state:?}");
        if status == BadState {
            assert_eq!(rsp.detail, u32::from(state.wire()));
        }
        assert_eq!(w.state(5), Some(state), "POWER does not change the state by itself");
        let sent = w.m.backend().vms[&w.slot(5)].cmds.len() - calls;
        assert_eq!(sent, usize::from(status == Good), "the VMM is told exactly when the answer is OK");
        assert_eq!(w.vm_stats(5).power_pending.is_some(), status == Good);
        assert_eq!(w.m.next_deadline_us().is_some(), status == Good);
        w.check();
        w.ok(5, Command::Destroy);
        w.drain();
        w.events();
        assert_eq!(w.m.accounting(), before, "POWER in {state:?}: accounting after destroy");
        assert_eq!(w.m.next_deadline_us(), None, "DESTROY ends the grace");
        w.check();
    }
}

#[test]
fn power_ends_with_the_guest_powering_off() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running);
    w.events();
    let t0 = w.now;
    w.ok(1, power(PowerAction::AcpiButton, 0));
    assert_eq!(last_cmd(&w, 1), Some(VmmCmd::Power { action: PowerAction::AcpiButton }));
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.power_pending), (VmState::Running, Some(PowerAction::AcpiButton)));
    assert_eq!(w.m.next_deadline_us(), None, "grace 0: the manager never forces it");
    // nothing happens by itself, however long it takes
    w.now += 3_600_000_000;
    w.m.tick(w.now);
    assert_eq!(w.state(1), Some(VmState::Running));
    // the guest powers off (ACPI S5 in the VMM)
    w.now = t0 + 3_602_500_000;
    w.report(1, VmmReport::GuestPoweroff).unwrap();
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.stop_reason, s.power_pending, s.stop_arg), (VmState::Stopped, StopReason::GuestPoweroff, None, 0));
    let ev = events_of(&mut w, 1);
    assert!(ev.contains(&(EventKind::GuestShutdown, 1, 0)), "{ev:?}");
    let done: Vec<_> = ev.iter().filter(|e| e.0 == EventKind::PowerDone).collect();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].1, StopReason::GuestPoweroff.wire().into());
    assert!((3_602_499..=3_602_500).contains(&done[0].2), "arg = ms since POWER: {}", done[0].2);
    w.check();
}

/// Ctrl+Alt+Del: a Linux guest without ACPI resets (`reboot=k`); the node-agent respawns, as with
/// Firecracker's SendCtrlAltDel. While paused the button waits for the guest.
#[test]
fn ctrl_alt_del_ends_with_a_reset_and_waits_for_a_paused_guest() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Paused);
    w.events();
    w.ok(1, power(PowerAction::CtrlAltDel, 0));
    assert_eq!(last_cmd(&w, 1), Some(VmmCmd::Power { action: PowerAction::CtrlAltDel }));
    assert_eq!(w.state(1), Some(VmState::Paused));
    w.ok(1, Command::Resume);
    assert_eq!(w.vm_stats(1).power_pending, Some(PowerAction::CtrlAltDel), "RESUME keeps the POWER");
    w.report(1, VmmReport::GuestReboot).unwrap();
    let ev = events_of(&mut w, 1);
    assert!(ev.contains(&(EventKind::GuestShutdown, 2, 0)));
    assert!(ev.iter().any(|e| e.0 == EventKind::PowerDone && e.1 == 2));
    w.check();
}

#[test]
fn power_grace_runs_out_and_the_manager_stops_the_vm() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running);
    vm_in(&mut w, 2, 1, VmState::Running);
    w.events();
    let before = w.m.accounting();
    let t0 = w.now + w.step_us; // the time the POWER is executed at
    w.ok(1, power(PowerAction::AcpiButton, 50));
    assert_eq!(w.m.next_deadline_us(), Some(t0 + 50_000));
    w.m.tick(t0 + 49_999);
    assert_eq!(w.state(1), Some(VmState::Running), "not before the grace is over");
    w.now = t0 + 50_000;
    w.m.tick(w.now);
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.stop_reason, s.power_pending), (VmState::Stopped, StopReason::PowerForced, None));
    assert!(w.m.backend().vms[&w.slot(1)].killed);
    assert_eq!(w.m.next_deadline_us(), None);
    // said once, by POWER_DONE alone: no VM_CRASHED, no GUEST_SHUTDOWN
    assert_eq!(events_of(&mut w, 1), vec![(EventKind::PowerDone, StopReason::PowerForced.wire().into(), 50)]);
    assert_eq!(w.state(2), Some(VmState::Running), "the other VM is not touched");
    // a stopped VM holds its resources until DESTROY, as any stopped VM
    assert_eq!(w.m.accounting(), before);
    w.check();
}

#[test]
fn a_new_power_replaces_the_one_under_way() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running);
    w.events();
    w.ok(1, power(PowerAction::AcpiButton, 50));
    let first = w.m.next_deadline_us().unwrap();
    w.now += 40_000;
    // the guest ignored the button: Ctrl+Alt+Del with a longer grace, from now
    w.ok(1, power(PowerAction::CtrlAltDel, 1_000));
    assert_eq!(last_cmd(&w, 1), Some(VmmCmd::Power { action: PowerAction::CtrlAltDel }));
    let second = w.m.next_deadline_us().unwrap();
    assert!(second > first + 900_000);
    w.m.tick(first + 1);
    assert_eq!(w.state(1), Some(VmState::Running));
    // and a POWER without grace takes the deadline away
    w.ok(1, power(PowerAction::CtrlAltDel, 0));
    assert_eq!(w.m.next_deadline_us(), None);
    w.check();
    assert!(events_of(&mut w, 1).is_empty(), "no POWER_DONE for a POWER that was replaced");
}

#[test]
fn power_the_vmm_cannot_deliver() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running);
    w.events();
    // no POWER under way: the report is out of place
    assert_eq!(w.report(1, VmmReport::PowerUndelivered), Err(VmmDeny::BadState));
    w.ok(1, power(PowerAction::AcpiButton, 30_000));
    w.now += 7_000;
    w.report(1, VmmReport::PowerUndelivered).unwrap();
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.power_pending), (VmState::Running, None), "the VM runs on");
    assert_eq!(w.m.next_deadline_us(), None, "and is not stopped when the grace would have run out");
    let ev = events_of(&mut w, 1);
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].0, ev[0].1), (EventKind::PowerDone, POWER_DONE_UNDELIVERED));
    assert!(ev[0].2 >= 7, "{}", ev[0].2);
    w.now += 60_000_000;
    w.m.tick(w.now);
    assert_eq!(w.state(1), Some(VmState::Running));
    w.check();
}

#[test]
fn power_under_way_and_the_vm_fails_otherwise() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running);
    w.events();
    w.ok(1, power(PowerAction::AcpiButton, 10_000));
    w.m.vm_fault(w.slot(1));
    let ev = events_of(&mut w, 1);
    assert!(ev.contains(&(EventKind::VmCrashed, StopReason::VmmFault.wire().into(), 0)));
    assert!(ev.iter().any(|e| e.0 == EventKind::PowerDone && e.1 == u16::from(StopReason::VmmFault.wire())));
    assert_eq!(w.m.next_deadline_us(), None);
    w.check();

    // the VMM cannot be told: E_BACKEND, the VM is stopped, no POWER under way
    vm_in(&mut w, 2, 1, VmState::Running);
    w.m.backend_mut().fail_at.insert(Op::VmmCommand, 1);
    w.err(2, power(PowerAction::AcpiButton, 10_000), Status::Backend);
    let s = w.vm_stats(2);
    assert_eq!((s.state, s.stop_reason, s.power_pending), (VmState::Stopped, StopReason::Backend, None));
    assert_eq!(w.m.next_deadline_us(), None);
    w.check();
}

/// A wake from a golden snapshot: CREATE without addresses (the filter is not armed, the guest
/// still uses the golden MAC/IP), RESTORE, RESUME, and once the guest has its own address,
/// SET_GUEST_ADDR — without waiting for any event in between.
#[test]
fn guest_addresses_are_armed_after_a_golden_wake() {
    let mut w = small_world();
    let mut c = create_spec(0, 16, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    c.guest_mac = [0; 6];
    c.guest_ip4 = [0; 4];
    w.ok(1, Command::Create(c));
    let spec = w.m.backend().vms[&w.slot(1)].spec.unwrap();
    assert_eq!((spec.guest_mac, spec.guest_ip4), ([0; 6], [0; 4]), "the VMM is told: not armed");
    let s = w.vm_stats(1);
    assert_eq!((s.guest_mac, s.guest_ip4), ([0; 6], [0; 4]));
    w.ok(1, restore(true));
    w.ok(1, Command::Resume);
    let mac = [0x02, 0, 10, 30, 1, 77];
    let ip = [10, 30, 1, 77];
    // still Restoring: the filter does not depend on the vCPUs
    w.ok(1, Command::SetGuestAddr { guest_mac: mac, guest_ip4: ip });
    assert_eq!(last_cmd(&w, 1), Some(VmmCmd::SetGuestAddr { mac, ip4: ip }));
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.guest_mac, s.guest_ip4), (VmState::Restoring, mac, ip));
    w.report(1, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(1), Some(VmState::Running));
    // the address changes again (a clone gets its own): the latest one counts
    let mac2 = [0x02, 0, 10, 30, 1, 78];
    w.ok(1, Command::SetGuestAddr { guest_mac: mac2, guest_ip4: [10, 30, 1, 78] });
    assert_eq!(w.vm_stats(1).guest_mac, mac2);
    w.check();
    // every live state but Stopped
    for state in [VmState::Created, VmState::Paused, VmState::Snapshotting] {
        let mut w = small_world();
        vm_in(&mut w, 2, 1, state);
        w.ok(2, Command::SetGuestAddr { guest_mac: mac, guest_ip4: ip });
        assert_eq!(w.state(2), Some(state));
        w.check();
    }
    let mut w = small_world();
    vm_in(&mut w, 2, 1, VmState::Stopped);
    let r = w.err(2, Command::SetGuestAddr { guest_mac: mac, guest_ip4: ip }, Status::BadState);
    assert_eq!(r.detail, u32::from(VmState::Stopped.wire()));
    assert_eq!(w.vm_stats(2).guest_mac, create_spec(1, 16, 1).guest_mac, "unchanged");
}

#[test]
fn console_ring_is_a_ring_window_like_the_others() {
    let mut w = small_world();
    let before = w.m.accounting();
    let with_console = |n: u32, window: u32| Create { console_ring: CONSOLE_RING_PRESENT | window, ..create_spec(n, 8, 1) };
    let rsp = w.ok(1, Command::Create(with_console(0, 40)));
    assert_eq!(rsp.status, Status::Ok);
    let spec = w.m.backend().vms[&w.slot(1)].spec.unwrap();
    assert_eq!((spec.rings, spec.console_ring), ([0, 1, RING_NONE], Some(40)));
    assert_eq!(w.vm_stats(1).console_ring, CONSOLE_RING_PRESENT | 40);
    assert_eq!(w.m.accounting().rings_in_use, 3);
    w.check();

    let mid = w.m.accounting();
    // window 40 as somebody's console again, or as a disk: busy, naming the field
    let r = w.err(2, Command::Create(with_console(1, 40)), Status::RingBusy);
    assert_eq!(r.detail, Field::ConsoleRing.wire());
    let r = w.err(2, Command::Create(Create { disk_ring: 40, ..create_spec(1, 8, 1) }), Status::RingBusy);
    assert_eq!(r.detail, Field::DiskRing.wire());
    // and VM 1's disk window as a console
    let r = w.err(2, Command::Create(with_console(1, 0)), Status::RingBusy);
    assert_eq!(r.detail, Field::ConsoleRing.wire());
    // beyond the node's windows
    let r = w.err(2, Command::Create(with_console(1, RING_WINDOWS)), Status::InvalidArg);
    assert_eq!(r.detail, Field::ConsoleRing.wire());
    assert_eq!(w.m.accounting(), mid, "a refused CREATE leaves nothing behind");

    // free again right after DESTROY
    w.ok(1, Command::Destroy);
    w.ok(2, Command::Create(with_console(1, 40)));
    w.ok(2, Command::Destroy);
    w.drain();
    assert_eq!(w.m.accounting(), before);
    w.check();
}

#[test]
fn cpu_profile_is_passed_to_the_vmm() {
    let mut w = small_world();
    w.ok(1, Command::Create(Create { cpu_profile: 0xC0DE_0001, ..create_spec(0, 8, 1) }));
    assert_eq!(w.m.backend().vms[&w.slot(1)].spec.unwrap().cpu_profile, 0xC0DE_0001);
    assert_eq!(w.vm_stats(1).cpu_profile, 0xC0DE_0001);
    w.ok(2, Command::Create(create_spec(1, 8, 1)));
    assert_eq!(w.vm_stats(2).cpu_profile, 0, "0: the node's default");
    w.check();
}

/// The snapshot was taken on a CPU this host does not cover: the VMM refuses the restore, the VM
/// stops with CPU_PROFILE and says why; the node-agent cold-boots instead.
#[test]
fn cpu_profile_refused_at_restore() {
    let mut w = small_world();
    let before = w.m.accounting();
    vm_in(&mut w, 1, 0, VmState::Restoring);
    w.ok(1, Command::Resume); // the wake pipeline does not wait
    w.events();
    let why = cpu_refused_cpuid(7, 0, 1, 5); // leaf 7 EBX bit 5: AVX2 missing on the host
    w.report(1, VmmReport::CpuRefused { reason: why }).unwrap();
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.stop_reason, s.stop_arg), (VmState::Stopped, StopReason::CpuProfile, why));
    assert_eq!((s.last_op, s.last_op_status), (Opcode::Restore.wire(), OP_FAILED));
    assert!(!w.m.backend().vms[&w.slot(1)].running, "never ran");
    assert_eq!(events_of(&mut w, 1), vec![(EventKind::VmCrashed, StopReason::CpuProfile.wire().into(), why)]);
    // LIST shows the reason too
    let Body::List(page) = w.ok(0, Command::List { cursor: 0 }).body else { panic!() };
    assert_eq!(page.as_slice()[0].stop_reason, StopReason::CpuProfile);
    // the answer: DESTROY, then a cold boot under the same id
    w.ok(1, Command::Destroy);
    w.ok(1, Command::Create(create_spec(0, 16, 1)));
    w.ok(1, Command::Resume);
    assert_eq!(w.vm_stats(1).stop_arg, 0);
    w.ok(1, Command::Destroy);
    w.drain();
    w.events();
    assert_eq!(w.m.accounting(), before);
    w.check();
}

/// The boot-time check (cpu_profile.c): a cold boot under a profile the host does not cover.
#[test]
fn cpu_profile_refused_at_cold_boot_and_out_of_place() {
    let mut w = small_world();
    vm_in(&mut w, 1, 0, VmState::Running);
    w.events();
    let why = cpu_refused_tsc(CPU_REFUSED_TSC_NO_SCALING, 2_100_000, 3_000_000);
    w.report(1, VmmReport::CpuRefused { reason: why }).unwrap();
    let s = w.vm_stats(1);
    assert_eq!((s.state, s.stop_reason, s.stop_arg), (VmState::Stopped, StopReason::CpuProfile, why));
    assert_eq!(cpu_refused_class(s.stop_arg), CPU_REFUSED_TSC_NO_SCALING);
    // once stopped, or before anything ran, the report is out of place
    assert_eq!(w.report(1, VmmReport::CpuRefused { reason: why }), Err(VmmDeny::BadState));
    vm_in(&mut w, 2, 1, VmState::Created);
    assert_eq!(w.report(2, VmmReport::CpuRefused { reason: why }), Err(VmmDeny::BadState));
    assert_eq!(w.state(2), Some(VmState::Created));
    w.check();
}

/// A 1.2 client (zeros where 1.3 has its fields) at a 1.3 manager: the same bytes mean what they
/// meant — no console, the node's profile, the filter armed with CREATE's addresses.
#[test]
fn a_1_2_client_sees_no_difference() {
    let mut w = small_world();
    let c = Create { console_ring: 0, cpu_profile: 0, ..create_spec(0, 16, 1) };
    let req = Request { hdr: Header { ver_minor: 2, seq: 1, vm_id: 1, incarnation: 0 }, cmd: Command::Create(c) };
    let raw = req.encode();
    assert!(raw[108..].iter().all(|&b| b == 0));
    let Outcome::Reply(rsp) = w.send_raw(0, &raw) else { panic!() };
    assert_eq!(rsp.status, Status::Ok);
    let spec = w.m.backend().vms[&w.slot(1)].spec.unwrap();
    assert_eq!((spec.console_ring, spec.cpu_profile, spec.guest_mac), (None, 0, c.guest_mac));
    assert_eq!(w.m.accounting().rings_in_use, 2);
    w.check();
}
