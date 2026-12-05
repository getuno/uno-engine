// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-ctl 1.4 in the manager model: clones with a fresh identity (`RESTORE{FRESH_IDENTITY}`,
//! `docs/CLONE_IDENTITY.md`). The model backend plays the VMM; on seL4 there is no VMM side yet, so
//! the manager there answers `NOT_IMPLEMENTED` (checked by `lifecycle::reserved_commands_...` and
//! the uno-ctl controller on the stand). By default (no flag) a clone is an exact copy, as in 1.3.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

const MAC: [u8; 6] = [0x02, 0, 10, 30, 0, 7];
const HANDLE: u64 = 0x51;

fn small_world() -> World<'static> {
    world(Config::new(1024, 4))
}

fn plain(lazy: bool) -> Command {
    Command::Restore(Restore::plain(lazy, HANDLE))
}

fn fresh(guest_mac: [u8; 6], identity_mask: u32) -> Command {
    Command::Restore(Restore { lazy: true, snapshot_handle: HANDLE, guest_mac, identity_mask })
}

/// A VM waiting for its snapshot, created the way node-agent wakes a golden snapshot: no addresses.
fn golden_vm(w: &mut World, id: u64, n: u32) {
    let mut c = create_spec(n, 16, 1);
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    c.guest_mac = [0; 6];
    c.guest_ip4 = [0; 4];
    w.ok(id, Command::Create(c));
    assert_eq!(w.state(id), Some(VmState::Created));
}

fn last_cmd(w: &World, vm_id: u64) -> Option<VmmCmd> {
    w.m.backend().vms[&w.slot(vm_id)].cmds.last().copied()
}

fn events_of(w: &mut World, vm_id: u64) -> Vec<(EventKind, u16, u64)> {
    w.events().into_iter().filter(|e| e.vm_id == vm_id).map(|e| (e.kind, e.code, e.arg)).collect()
}

fn identity(w: &mut World, vm_id: u64) -> (u32, u32, u16, u8) {
    let s = w.vm_stats(vm_id);
    (s.identity_mask, s.identity_applied, s.identity_code, s.identity_state)
}

#[test]
fn hello_announces_bit_7_of_the_backend() {
    let mut w = small_world();
    let rsp = w.ok(0, Command::Hello);
    let raw = rsp.encode();
    assert!(u16::from_le_bytes([raw[6], raw[7]]) >= 4, "ver_minor"); // 1.5 and later keep 1.4
    let Body::Hello(h) = rsp.body else { panic!() };
    assert_eq!(h.features & FEATURE_FRESH_IDENTITY, FEATURE_FRESH_IDENTITY);
    w.m.backend_mut().features &= !FEATURE_FRESH_IDENTITY;
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    assert_eq!(h.features & FEATURE_FRESH_IDENTITY, 0);
}

/// The whole path: the VMM gets the MAC and the mask with the restore job, the frame filter follows
/// the MAC at once, the guest runs, the agent does its work, `IDENTITY_DONE` says everything was applied.
#[test]
fn a_clone_with_a_fresh_identity() {
    let mut w = small_world();
    golden_vm(&mut w, 1, 0);
    w.ok(1, fresh(MAC, IDENTITY_MASK_KNOWN));
    assert_eq!(
        last_cmd(&w, 1),
        Some(VmmCmd::Restore { handle: HANDLE, lazy: true, guest_mac: MAC, identity_mask: 0xF })
    );
    assert_eq!(w.state(1), Some(VmState::Restoring));
    let s = w.vm_stats(1);
    assert_eq!((s.guest_mac, s.guest_ip4), (MAC, [0; 4]), "the filter's MAC half follows, the IPv4 half waits");
    assert_eq!(identity(&mut w, 1), (0xF, 0, 0, IDENTITY_IN_PROGRESS));
    assert_eq!((s.last_op, s.last_op_status), (Opcode::Restore.wire(), OP_IN_PROGRESS));

    // CREATE, RESTORE, RESUME back to back; the VMM loads the state
    w.ok(1, Command::Resume);
    w.report(1, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.state(1), Some(VmState::Running));
    assert_eq!(events_of(&mut w, 1), vec![(EventKind::RestoreReady, 0, 0)], "the identity is not done yet");
    assert_eq!(identity(&mut w, 1), (0xF, 0, 0, IDENTITY_IN_PROGRESS));

    // the agent in the guest answered: everything applied
    w.report(1, VmmReport::IdentityDone { code: IDENTITY_DONE_APPLIED, applied: 0xF }).unwrap();
    assert_eq!(events_of(&mut w, 1), vec![(EventKind::IdentityDone, IDENTITY_DONE_APPLIED, 0xF)]);
    assert_eq!(identity(&mut w, 1), (0xF, 0xF, IDENTITY_DONE_APPLIED, IDENTITY_DONE));
    // once
    assert_eq!(w.report(1, VmmReport::IdentityDone { code: 0, applied: 0xF }), Err(VmmDeny::BadState));
    w.report(1, VmmReport::RestoreComplete).unwrap();
    assert_eq!(events_of(&mut w, 1), vec![(EventKind::RestoreComplete, 0, 0)]);

    // node-agent arms the filter as before: the same MAC, now with the address
    w.ok(1, Command::SetGuestAddr { guest_mac: MAC, guest_ip4: [10, 30, 0, 7] });
    let s = w.vm_stats(1);
    assert_eq!((s.guest_mac, s.guest_ip4), (MAC, [10, 30, 0, 7]));
    w.check();
}

/// Only the MAC: the VMM does it alone while loading the state and reports before the guest runs.
#[test]
fn a_new_mac_needs_no_agent() {
    let mut w = small_world();
    golden_vm(&mut w, 1, 0);
    w.ok(1, fresh(MAC, IDENTITY_MAC));
    w.report(1, VmmReport::IdentityDone { code: IDENTITY_DONE_APPLIED, applied: IDENTITY_MAC }).unwrap();
    assert_eq!(w.state(1), Some(VmState::Restoring), "reported while restoring");
    w.report(1, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(events_of(&mut w, 1), vec![(EventKind::RestoreReady, 0, 0), (EventKind::IdentityDone, 0, 1)]);
    assert_eq!(identity(&mut w, 1), (0x1, 0x1, 0, IDENTITY_DONE));
    w.check();
}

/// A guest without an agent (or with the old one): only what the VMM does itself is applied, and the
/// client sees exactly that in the code and the mask.
#[test]
fn without_an_agent_only_the_vmm_part_is_applied() {
    let mut w = small_world();
    for (id, n, code) in [(1, 0, IDENTITY_DONE_NO_AGENT), (2, 1, IDENTITY_DONE_UNSUPPORTED)] {
        golden_vm(&mut w, id, n);
        w.ok(id, fresh(MAC, IDENTITY_MAC | IDENTITY_SSH_HOST_KEYS));
        w.ok(id, Command::Resume);
        w.report(id, VmmReport::RestoreReady { ok: true }).unwrap();
        w.report(id, VmmReport::IdentityDone { code, applied: IDENTITY_MAC }).unwrap();
        assert_eq!(events_of(&mut w, id).last(), Some(&(EventKind::IdentityDone, code, 1)));
        assert_eq!(identity(&mut w, id), (0x9, 0x1, code, IDENTITY_DONE));
    }
    // no MAC asked, no agent: nothing applied
    golden_vm(&mut w, 3, 2);
    w.ok(3, fresh([0; 6], IDENTITY_MACHINE_ID));
    assert_eq!(w.vm_stats(3).guest_mac, [0; 6], "no MAC: the filter is left alone");
    w.ok(3, Command::Resume);
    w.report(3, VmmReport::RestoreReady { ok: true }).unwrap();
    w.report(3, VmmReport::IdentityDone { code: IDENTITY_DONE_NO_AGENT, applied: 0 }).unwrap();
    assert_eq!(events_of(&mut w, 3).last(), Some(&(EventKind::IdentityDone, 1, 0)));
    assert_eq!(identity(&mut w, 3), (0x2, 0, 1, IDENTITY_DONE));
    w.check();
}

/// The VMM's report is held to the contract; a VM that stopped or never asked gets none.
#[test]
fn identity_reports_out_of_contract_are_refused() {
    use VmmDeny::BadState;
    let mut w = small_world();
    golden_vm(&mut w, 1, 0);
    w.ok(1, fresh(MAC, IDENTITY_MASK_KNOWN));
    w.ok(1, Command::Resume);
    w.report(1, VmmReport::RestoreReady { ok: true }).unwrap();
    for (code, applied) in [(0, 0x3), (1, 0x10), (1, 0xF), (2, 0xF), (3, 0xF), (0, 0)] {
        assert_eq!(w.report(1, VmmReport::IdentityDone { code, applied }), Err(BadState), "{code} {applied:#x}");
    }
    assert_eq!(identity(&mut w, 1), (0xF, 0, 0, IDENTITY_IN_PROGRESS));
    assert!(events_of(&mut w, 1).iter().all(|e| e.0 != EventKind::IdentityDone));

    // an exact copy asked for nothing
    golden_vm(&mut w, 2, 1);
    w.ok(2, plain(true));
    w.report(2, VmmReport::RestoreReady { ok: true }).unwrap();
    assert_eq!(w.report(2, VmmReport::IdentityDone { code: 0, applied: 0 }), Err(BadState));
    assert_eq!(identity(&mut w, 2), (0, 0, 0, IDENTITY_NONE));

    // the guest powered off before the agent answered: the change stays "under way" in STATS
    w.report(1, VmmReport::GuestPoweroff).unwrap();
    assert_eq!(w.state(1), Some(VmState::Stopped));
    assert_eq!(w.report(1, VmmReport::IdentityDone { code: 0, applied: 0xF }), Err(BadState));
    assert_eq!(identity(&mut w, 1), (0xF, 0, 0, IDENTITY_IN_PROGRESS));
    w.check();
}

/// Refusals at the command: bad fields, the flag in the wrong state, a manager without the feature.
#[test]
fn fresh_identity_refusals() {
    use uno_ctl::Status::{BadState, Busy, InvalidArg, NotImplemented, ReservedNonZero};
    let mut w = small_world();
    golden_vm(&mut w, 1, 0);
    let calls = w.m.backend().calls;

    // a multicast MAC, a mask with the MAC bit but no MAC, a MAC without its bit
    let r = w.err(1, fresh([0x03, 0, 10, 30, 0, 7], 0xF), InvalidArg);
    assert_eq!(r.detail, Field::GuestMac.wire());
    assert_eq!(w.err(1, fresh([0; 6], 0xF), InvalidArg).detail, Field::IdentityMask.wire());
    assert_eq!(w.err(1, fresh(MAC, IDENTITY_SSH_HOST_KEYS), InvalidArg).detail, Field::IdentityMask.wire());
    assert_eq!(w.err(1, fresh(MAC, 0x1F), ReservedNonZero).detail, Field::IdentityMask.wire());
    // the mask or the MAC without the flag: reserve for this request (a 1.3 client cannot send this)
    w.seq += 1;
    let h = Header { ver_minor: 4, seq: w.seq, vm_id: 1, incarnation: 0 };
    let mut raw = Request { hdr: h, cmd: fresh(MAC, 0xF) }.encode();
    raw[14] &= !(RESTORE_F_FRESH_IDENTITY as u8);
    let Outcome::Reply(rsp) = w.send_raw(0, &raw) else { panic!() };
    assert_eq!((rsp.status, rsp.detail), (ReservedNonZero, Field::GuestMac.wire()));
    w.seq += 1;
    let h = Header { ver_minor: 4, seq: w.seq, vm_id: 1, incarnation: 0 };
    let mut raw = Request { hdr: h, cmd: plain(true) }.encode();
    raw[48] = 0x2;
    let Outcome::Reply(rsp) = w.send_raw(0, &raw) else { panic!() };
    assert_eq!((rsp.status, rsp.detail), (ReservedNonZero, Field::IdentityMask.wire()));
    assert_eq!(w.state(1), Some(VmState::Created));
    assert_eq!(w.m.backend().calls, calls, "nothing reached the backend");

    // the flag changes no state rule: a VM that boots cold, one restoring, one running
    w.ok(2, Command::Create(create_spec(1, 16, 1)));
    assert_eq!(w.err(2, fresh(MAC, 0xF), BadState).detail, u32::from(VmState::Created.wire()));
    w.err(2, plain(true), BadState);
    w.ok(1, fresh(MAC, 0xF));
    w.err(1, fresh(MAC, 0xF), Busy);
    w.report(1, VmmReport::RestoreReady { ok: true }).unwrap();
    w.ok(1, Command::Resume);
    w.err(1, fresh(MAC, 0xF), BadState);
    assert_eq!(identity(&mut w, 1), (0xF, 0, 0, IDENTITY_IN_PROGRESS), "the one under way is untouched");

    // a manager whose VMM cannot do it: NOT_IMPLEMENTED naming the flags, before any state check
    w.m.backend_mut().features &= !FEATURE_FRESH_IDENTITY;
    golden_vm(&mut w, 3, 2);
    let calls = w.m.backend().calls;
    assert_eq!(w.err(3, fresh(MAC, 0xF), NotImplemented).detail, Field::Flags.wire());
    assert_eq!(w.err(3, fresh([0; 6], IDENTITY_MACHINE_ID), NotImplemented).detail, Field::Flags.wire());
    assert_eq!(w.err(2, fresh(MAC, 0xF), NotImplemented).detail, Field::Flags.wire(), "before the state check");
    assert_eq!(w.err(99, fresh(MAC, 0xF), NotImplemented).detail, Field::Flags.wire());
    assert_eq!(w.state(3), Some(VmState::Created));
    assert_eq!(w.m.backend().calls, calls);
    assert_eq!(w.vm_stats(3).guest_mac, [0; 6]);
    // an exact copy still works there
    w.ok(3, plain(false));
    assert_eq!(
        last_cmd(&w, 3),
        Some(VmmCmd::Restore { handle: HANDLE, lazy: false, guest_mac: [0; 6], identity_mask: 0 })
    );
    w.check();
}

/// A 1.3 client: its RESTORE has zeros from byte 40 and means an exact copy; the backend sees zeros;
/// STATS has zeros at 192..256; no event it does not know arrives.
#[test]
fn a_1_3_client_sees_no_difference() {
    let mut w = small_world();
    golden_vm(&mut w, 1, 0);
    w.seq += 1;
    let req = Request { hdr: Header { ver_minor: 3, seq: w.seq, vm_id: 1, incarnation: 0 }, cmd: plain(true) };
    let raw = req.encode();
    assert_eq!(raw[14], RESTORE_F_LAZY as u8);
    assert!(raw[40..].iter().all(|&b| b == 0));
    let Outcome::Reply(rsp) = w.send_raw(0, &raw) else { panic!() };
    assert_eq!(rsp.status, Status::Ok);
    assert_eq!(
        last_cmd(&w, 1),
        Some(VmmCmd::Restore { handle: HANDLE, lazy: true, guest_mac: [0; 6], identity_mask: 0 })
    );
    assert_eq!(w.vm_stats(1).guest_mac, [0; 6], "the filter is not touched");

    w.ok(1, Command::Resume);
    w.report(1, VmmReport::RestoreReady { ok: true }).unwrap();
    w.report(1, VmmReport::RestoreComplete).unwrap();
    w.ok(1, Command::SetGuestAddr { guest_mac: [2, 0, 10, 30, 0, 1], guest_ip4: [10, 30, 0, 1] });
    let stats = w.call(1, Command::Stats);
    assert_eq!(stats.status, Status::Ok);
    let raw = stats.encode();
    assert!(raw[192..].iter().all(|&b| b == 0), "STATS of an exact copy: zeros where 1.4 put its fields");
    assert_eq!(identity(&mut w, 1), (0, 0, 0, IDENTITY_NONE));
    assert!(events_of(&mut w, 1).iter().all(|e| e.0.wire() <= 11));
    w.check();
}
