// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! libFuzzer target: the whole manager model driven by a byte stream.
//! Same properties as vm-model/tests/fuzz_model.rs. First real run 30.10.2026 (docs/VERIFICATION_MAP.md, fuzz).
//!
//! The input is cut into records of 2 + REQ_SIZE bytes: an action selector, an argument, and a
//! request slot image. The backend is the model backend of the tests, so a chunk that changes
//! hands without a revoke is reported. Gap 5.1 step 4: snapshot windows in memory, lazy RESTOREs that defer RAM, and
//! the VMM's MEM_POPULATE (action 5 with an odd argument byte); a chunk mapped for the guest twice is reported too.
#![no_main]

#[path = "../../vm-model/tests/common/mod.rs"]
mod common;

use common::world_in;
use libfuzzer_sys::fuzz_target;
use uno_ctl::{Response, REQ_SIZE};
use vm_model::{Config, Outcome, VmmReport};

fuzz_target!(|data: &[u8]| {
    let cfg = Config { reclaim_chunks_per_tick: 8, reclaim_scan_per_tick: 64, ..Config::new(256, 4) };
    // pool storage on the stack of the iteration: world() leaks it (fine for a test, not for
    // millions of inputs under LeakSanitizer)
    let n = cfg.pool_chunks as usize;
    let (mut owner, mut free) = (vec![0u16; n], vec![0u32; n]);
    let mut w = world_in(cfg, &mut owner, &mut free);
    // gap 5.1: snapshot windows in memory and a backend that defers the RAM of a lazy RESTORE (MEM_POPULATE, action 5)
    w.m.backend_mut().snap_need = Some(Some(41));
    w.m.backend_mut().lazy_ok = true;
    for record in data.chunks_exact(2 + REQ_SIZE) {
        let (head, body) = record.split_at(2);
        let (action, arg) = (head[0], head[1]);
        let raw: &[u8; REQ_SIZE] = body.try_into().unwrap();
        w.now += u64::from(arg) * 16;
        let slot = u16::from(arg % 32);
        let gpa = u32::from(body[0] % 40);
        match action % 8 {
            0..=3 => {
                if let Outcome::Reply(rsp) = w.m.handle_raw(usize::from(arg % 2), w.now, raw) {
                    assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
                }
            }
            4 => drop(w.m.vmm_mem_request(slot, w.now, gpa)),
            5 if body[1] & 1 == 0 => drop(w.m.vmm_mem_release(slot, w.now, gpa)),
            5 => {
                // a POPULATE takes exactly one deferred chunk, or none
                let before = w.m.ram_deferred(slot);
                let r = w.m.vmm_mem_populate(slot, w.now, gpa);
                assert_eq!(w.m.ram_deferred(slot), if r.is_ok() { before - 1 } else { before });
            }
            6 => {
                let report = match body[0] % 5 {
                    0 => VmmReport::RestoreReady { ok: body[1] & 1 == 0 },
                    1 => VmmReport::SnapshotDone { ok: body[1] & 1 == 0, pages: u64::from(body[2]) },
                    2 => VmmReport::RestoreComplete,
                    3 => VmmReport::GuestPoweroff,
                    _ => VmmReport::GuestReboot,
                };
                drop(w.m.vmm_report(slot, w.now, report));
            }
            _ => {
                if body[0] & 1 == 0 {
                    w.m.tick(w.now);
                } else {
                    w.m.vm_fault(slot);
                }
            }
        }
    }
    w.check();
    for slot in 0..32u16 {
        let mock = w.m.backend().vms.get(&slot).map_or(0, |vm| vm.deferred.len());
        assert_eq!(w.m.ram_deferred(slot) as usize, mock, "slot {slot}: deferred chunks, manager and backend");
    }
});
