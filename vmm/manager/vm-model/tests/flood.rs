// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Flood: the offender is limited and then cut off; everybody else is served.
//!
//! There are two kinds of sources: `uno-ctl` channels (the service VM) and the VMM cell of each
//! VM. Each has its own token bucket, so one source running dry never delays another.

mod common;
use common::*;
use uno_ctl::*;
use vm_model::*;

fn flood_cfg() -> Config {
    Config {
        ctl_rate_per_s: 1_000,
        ctl_burst: 10,
        ctl_mute_strikes: 5,
        ctl_mute_us: 50_000,
        vmm_rate_per_s: 1_000,
        vmm_burst: 20,
        vmm_kill_strikes: 50,
        ..Config::new(1024, 4)
    }
}

fn stats_req(seq: u32, vm_id: u64) -> [u8; REQ_SIZE] {
    Request { hdr: Header { ver_minor: VERSION_MINOR, seq, vm_id, incarnation: 0 }, cmd: Command::Stats }.encode()
}

fn status_of(o: Outcome) -> Status {
    match o {
        Outcome::Reply(r) => r.status,
        other => panic!("no reply: {other:?}"),
    }
}

#[test]
fn ctl_flood_is_limited_then_muted_while_the_rest_is_served() {
    let mut w = world(flood_cfg());
    // two VMs, set up over channel 1
    for (id, n) in [(1u64, 0u32), (2, 1)] {
        assert_eq!(w.call_on(1, id, 0, Command::Create(create_spec(n, 32, 1))).status, Status::Ok);
        assert_eq!(w.call_on(1, id, 0, Command::Resume).status, Status::Ok);
    }
    let (slot1, slot2) = (w.slot(1), w.slot(2));

    // channel 0 floods: requests as fast as they are answered, no time passes
    w.step_us = 0;
    let t0 = w.now;
    let mut seq = 1000;
    let mut next = |w: &mut World| {
        seq += 1;
        w.send_raw(0, &stats_req(seq, 1))
    };
    for i in 0..10 {
        assert_eq!(status_of(next(&mut w)), Status::Ok, "request {i} is within the burst");
    }
    // the burst is spent: refused, cheaply, with a hint when to come back
    for i in 0..4 {
        match next(&mut w) {
            Outcome::Reply(r) => {
                assert_eq!(r.status, Status::RateLimited, "request {}", 10 + i);
                assert_eq!(r.detail, 1_000, "retry in 1 ms at 1000 requests per second");
                assert_eq!((r.opcode, r.body), (Opcode::Stats.wire(), Body::None));
            }
            other => panic!("{other:?}"),
        }
    }
    // it keeps going: cut off
    let muted_until = t0 + 50_000;
    assert_eq!(next(&mut w), Outcome::Muted { until_us: muted_until });
    let pending = {
        seq += 1;
        stats_req(seq, 2)
    };
    for _ in 0..1000 {
        assert_eq!(w.send_raw(0, &pending), Outcome::Muted { until_us: muted_until });
    }
    // while muted the manager does not even read the offender's page
    let (page, out) = (CountingPage::new(), RspPage::new());
    page.write(&pending);
    assert_eq!(w.m.serve(0, w.now, &page, &out), Served::Muted { until_us: muted_until });
    assert_eq!((page.loads.get(), out.stores.get()), (0, 0));
    assert_eq!(w.node_stats_on(1).rate_limited, 5);

    // meanwhile, at the very same instant: the other channel, the VMM cells and the reclaim work
    assert_eq!(w.call_on(1, 2, 0, Command::Pause).status, Status::Ok);
    assert_eq!(w.call_on(1, 2, 0, Command::Resume).status, Status::Ok);
    assert_eq!(w.call_on(1, 3, 0, Command::Create(create_spec(2, 8, 1))).status, Status::Ok);
    assert_eq!(w.call_on(1, 3, 0, Command::Destroy).status, Status::Ok);
    for gpa in 0..10 {
        assert_eq!(w.m.vmm_mem_request(slot1, w.now, gpa), Ok(()));
        assert_eq!(w.m.vmm_mem_request(slot2, w.now, gpa), Ok(()));
    }
    w.drain();
    w.m.budget_timeout(slot2, 0);
    assert_eq!(w.m.events_pending(), 1);
    assert_eq!(w.m.accounting().live, 2);
    w.check();

    // the mute ends: the request that was waiting on the page is served, nothing was lost
    w.now = muted_until;
    assert_eq!(w.m.serve(0, w.now, &page, &out), Served::Replied);
    let rsp = Response::decode(&out.read()).unwrap();
    assert_eq!((rsp.seq, rsp.status, rsp.events_pending), (seq, Status::Ok, 1));
    assert!(matches!(rsp.body, Body::VmStats(s) if s.mem_ram_bytes == 10 * CHUNK_BYTES));
    // and the channel is a normal channel again
    w.step_us = 2_000;
    for _ in 0..100 {
        assert_eq!(w.call_on(0, 1, 0, Command::Stats).status, Status::Ok);
    }
    assert_eq!(w.node_stats().rate_limited, 5);
    w.check();
}

#[test]
fn notifications_without_requests_are_not_free() {
    let mut w = world(flood_cfg());
    w.step_us = 0;
    let raw = stats_req(1, 0);
    // the first wake-up carries a request
    assert_eq!(status_of(w.send_raw(0, &raw)), Status::Ok);
    // the next ones carry nothing new (same seq): ignored, but each costs a token
    for _ in 0..9 {
        assert_eq!(w.send_raw(0, &raw), Outcome::Idle);
    }
    for _ in 0..4 {
        assert_eq!(w.send_raw(0, &raw), Outcome::Idle, "refused quietly: there is nobody to answer");
    }
    let until = w.now + 50_000;
    assert_eq!(w.send_raw(0, &raw), Outcome::Muted { until_us: until });
    // the other channel is not affected
    assert_eq!(status_of(w.send_raw(1, &stats_req(1, 0))), Status::Ok);

    // a muted channel that goes on flooding is muted again and again; one that waits recovers
    w.now = until;
    for _ in 0..10 {
        assert_eq!(w.send_raw(0, &raw), Outcome::Idle); // 10 tokens came back during the mute
    }
    for _ in 0..4 {
        assert_eq!(w.send_raw(0, &raw), Outcome::Idle);
    }
    assert_eq!(w.send_raw(0, &raw), Outcome::Muted { until_us: until + 50_000 });
    w.now = until + 50_000 + 3_000; // 3 ms later: 10 tokens again
    assert_eq!(status_of(w.send_raw(0, &stats_req(2, 0))), Status::Ok);
}

#[test]
fn rate_limit_follows_the_clock() {
    let mut w = world(flood_cfg());
    w.step_us = 0;
    let mut seq = 0;
    let mut one = |w: &mut World| {
        seq += 1;
        status_of(w.send_raw(0, &stats_req(seq, 0)))
    };
    for _ in 0..10 {
        assert_eq!(one(&mut w), Status::Ok);
    }
    assert_eq!(one(&mut w), Status::RateLimited);
    // a client that honours `retry after` is served at the sustained rate, forever
    for _ in 0..500 {
        w.now += 1_000;
        assert_eq!(one(&mut w), Status::Ok);
    }
    // a refusal does not consume the allowance: half a period later there is still nothing, a
    // full period later there is one
    assert_eq!(one(&mut w), Status::RateLimited);
    w.now += 500;
    assert_eq!(one(&mut w), Status::RateLimited);
    w.now += 500;
    assert_eq!(one(&mut w), Status::Ok);
    assert_eq!(w.node_stats_on(1).rate_limited, 3);
}

#[test]
fn a_flooding_vmm_is_stopped_and_only_it() {
    let mut w = world(flood_cfg());
    w.step_us = 2_000; // the control channel itself is used politely in this test
    w.ok(1, Command::Create(create_spec(0, 4, 1))); // the offender: 4 chunks of RAM
    w.ok(2, Command::Create(create_spec(1, 64, 1))); // the neighbour
    w.ok(1, Command::Resume);
    w.ok(2, Command::Resume);
    let (bad, good) = (w.slot(1), w.slot(2));
    let t = w.now;

    // the offender asks for its 4 chunks, then for more, and more, as fast as it can
    for gpa in 0..4 {
        assert_eq!(w.m.vmm_mem_request(bad, t, gpa), Ok(()));
    }
    let mut refused_politely = 0;
    let mut limited = 0;
    let mut neighbour_served = 0;
    let mut i = 0u32;
    while w.state(1) == Some(VmState::Running) {
        match w.m.vmm_mem_request(bad, t, i % 4) {
            Err(VmmDeny::Ceiling) => refused_politely += 1,
            Err(VmmDeny::RateLimited) => limited += 1,
            other => panic!("{other:?}"),
        }
        // the neighbour's VMM works at the same instant, out of its own allowance
        if i < 20 {
            assert_eq!(w.m.vmm_mem_request(good, t, i), Ok(()));
            neighbour_served += 1;
        }
        i += 1;
        assert!(i < 10_000, "the offender is never stopped");
    }
    assert_eq!(refused_politely, 16, "the rest of the burst of 20");
    assert_eq!(limited, 50, "then 50 refusals in a row, and it is stopped");
    assert_eq!(neighbour_served, 20);

    let s = w.vm_stats(1);
    assert_eq!((s.state, s.stop_reason), (VmState::Stopped, StopReason::Flood));
    assert!(w.m.backend().vms[&bad].killed);
    assert_eq!(w.m.vmm_mem_request(bad, t, 0), Err(VmmDeny::BadState), "a stopped VM gets nothing");
    assert_eq!(w.m.vmm_report(bad, t, VmmReport::GuestPoweroff), Err(VmmDeny::BadState));
    let ev = w.events();
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0].vm_id, ev[0].kind, ev[0].code), (1, EventKind::VmCrashed, u16::from(StopReason::Flood.wire())));

    // the neighbour never noticed
    let s = w.vm_stats(2);
    assert_eq!((s.state, s.mem_ram_bytes), (VmState::Running, 20 * CHUNK_BYTES));
    assert!(w.m.backend().vms[&good].running && !w.m.backend().vms[&good].killed);
    w.ok(2, Command::Pause);
    w.ok(2, Command::Resume);
    // (its own burst is spent too, and comes back with time)
    assert_eq!(w.m.vmm_mem_request(good, t, 30), Err(VmmDeny::RateLimited));
    assert_eq!(w.m.vmm_mem_request(good, t + 1_000, 30), Ok(()));
    assert_eq!(w.state(2), Some(VmState::Running));
    assert_eq!(w.node_stats().rate_limited, 51);

    // reports are charged like requests: a VMM cannot flood through them either
    w.ok(3, Command::Create(create_spec(2, 8, 1)));
    w.ok(3, Command::Resume);
    let third = w.slot(3);
    let mut n = 0;
    while w.state(3) == Some(VmState::Running) {
        let r = w.m.vmm_report(third, t, VmmReport::RestoreComplete);
        assert!(matches!(r, Err(VmmDeny::BadState) | Err(VmmDeny::RateLimited)));
        n += 1;
        assert!(n < 10_000);
    }
    assert_eq!(n, 20 + 50);
    assert_eq!(w.vm_stats(3).stop_reason, StopReason::Flood);

    w.ok(1, Command::Destroy);
    w.ok(3, Command::Destroy);
    w.drain();
    assert_eq!(w.m.accounting().live, 1);
    w.check();
}
