// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-ctl 1.6 in the manager model: the wall clock of a VM (`CREATE.wall_clock_ns`,
//! docs/GUEST_TIME.md). The manager passes it to the backend untouched (the VMM's RTC counts from
//! it); a backend without the feature refuses a non-zero clock; 0 behaves as before 1.6.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

const NOW_NS: u64 = 1_794_404_707_000_000_000; // 2026-11-11T13:45:07Z

fn small_world() -> World<'static> {
    world(Config::new(1024, 4))
}

#[test]
fn wall_clock_is_passed_to_the_vmm() {
    let mut w = small_world();
    w.ok(1, Command::Create(Create { wall_clock_ns: NOW_NS, ..create_spec(0, 8, 1) }));
    assert_eq!(w.m.backend().vms[&w.slot(1)].spec.unwrap().wall_clock_ns, NOW_NS);
    // 0 = unknown: the VMM keeps its own idea of the time, as before 1.6
    w.ok(2, Command::Create(create_spec(1, 8, 1)));
    assert_eq!(w.m.backend().vms[&w.slot(2)].spec.unwrap().wall_clock_ns, 0);
    // CREATE(SNAPSHOT) carries the clock too: RESTORE takes the time of its CREATE
    let mut c = Create { wall_clock_ns: NOW_NS + 5_000_000_000, ..create_spec(2, 8, 1) };
    c.boot_mode = BootMode::Snapshot;
    c.boot_arg = 0;
    w.ok(3, Command::Create(c));
    assert_eq!(w.m.backend().vms[&w.slot(3)].spec.unwrap().wall_clock_ns, NOW_NS + 5_000_000_000);
    w.check();
}

#[test]
fn wall_clock_refused_by_a_backend_without_it() {
    let mut w = small_world();
    w.m.backend_mut().features &= !FEATURE_WALL_CLOCK;
    let Body::Hello(h) = w.ok(0, Command::Hello).body else { panic!() };
    assert_eq!(h.features & FEATURE_WALL_CLOCK, 0);
    let before = w.m.accounting();
    let r = w.err(1, Command::Create(Create { wall_clock_ns: NOW_NS, ..create_spec(0, 8, 1) }), Status::NotImplemented);
    assert_eq!(r.detail, Field::WallClock.wire());
    assert_eq!(w.state(1), None, "nothing created");
    assert_eq!(w.m.accounting(), before);
    // an old client (0) still works
    w.ok(1, Command::Create(create_spec(0, 8, 1)));
    w.check();
}
